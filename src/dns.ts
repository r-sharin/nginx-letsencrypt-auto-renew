import { Resolver } from 'node:dns/promises';
import { existsSync, readdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import type { Group } from './config.js';
import type { Provider } from './provider.js';
import { update, type Target } from './beget.js';
import { errorText, iso, load, save } from './storage.js';

function resolver(...servers: string[]) {
  const r = new Resolver({ timeout: 3000, tries: 1 });
  r.setServers(servers);
  return r;
}
const publicDns = ['1.1.1.1', '8.8.8.8'];
async function visible({ fqdn, values }: Target, ip: string) {
  const records = (await resolver(ip).resolveTxt(fqdn)).map((parts) => parts.join(''));
  return values.every((v) => records.includes(v));
}
export async function propagated(target: Target) {
  const r = resolver(...publicDns);
  let zone = target.fqdn.slice('_acme-challenge.'.length);
  while (zone.includes('.')) {
    const names = await r.resolveNs(zone).catch((e) => {
      if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') return [];
      throw e;
    });
    if (names.length) {
      const authoritative = await Promise.all(
        names.map(async (name) => {
          const addresses = await r.resolve4(name);
          return visible(target, addresses[0]);
        }),
      );
      if (!authoritative.every(Boolean)) return false;
      const recursive = await Promise.all(publicDns.map((ip) => visible(target, ip).catch(() => false)));
      return recursive.some(Boolean);
    }
    zone = zone.slice(zone.indexOf('.') + 1);
  }
  return false;
}

type Job = {
  group: string;
  domains: string[];
  provider: Provider;
  order: string;
  targets: Target[];
  phase: 'publish' | 'wait' | 'cleanup';
  started: number;
  deadline: number;
  next: number;
};
type Progress = { running?: boolean; ready?: boolean; error?: string };
export class DnsJobs {
  private jobs = new Map<string, Job>();
  private progress = new Map<Job, Progress>();
  private writes = Promise.resolve();
  private directory: string;
  constructor(
    directory: string,
    private probe = propagated,
  ) {
    this.directory = join(directory, 'dns');
    if (existsSync(this.directory))
      for (const file of readdirSync(this.directory)) {
        if (!file.endsWith('.json')) continue;
        const job = load<Job | null>(join(this.directory, file), null);
        if (!job || job.group + '.json' !== file) throw Error('Invalid DNS journal');
        this.jobs.set(job.group, job);
        this.progress.set(job, {});
      }
  }
  private file(j: Job) {
    return join(this.directory, j.group + '.json');
  }
  private save(j: Job) {
    save(this.file(j), j);
  }
  begin(g: Group, order: string, expires: number, targets: Target[]) {
    const provider = g.provider!;
    const started = Date.now();
    const deadline = Math.min(started + provider.timeout, expires);
    if (deadline <= started) throw Error('DNS-01 authorization expired');
    const job: Job = {
      group: g.name,
      domains: g.domains,
      provider,
      order,
      targets,
      started,
      deadline,
      phase: 'publish',
      next: started,
    };
    this.save(job);
    this.jobs.set(g.name, job);
    this.progress.set(job, {});
    this.launch(job);
  }
  get(name: string) {
    return this.jobs.get(name);
  }
  status(name: string) {
    const j = this.get(name);
    if (!j) return;
    if (j.phase === 'cleanup') return { dns_cleanup_pending: true };
    return {
      dns_wait_seconds: Math.max(0, Math.floor((Date.now() - j.started) / 1000)),
      dns_timeout_seconds: Math.ceil((j.deadline - j.started) / 1000),
      next_check_at: iso(Math.min(j.deadline, j.next)),
    };
  }
  cleanup(name: string) {
    const j = this.get(name);
    if (!j || j.phase === 'cleanup') return;
    j.phase = 'cleanup';
    j.next = Date.now();
    this.save(j);
    this.launch(j);
  }
  // API changes are serialized across groups. Probes and API calls never hold
  // the application's reload/renew lock. Restart replays incomplete journal entries.
  private launch(j: Job) {
    const progress = this.progress.get(j)!;
    if (progress.running) return;
    progress.running = true;
    const phase = j.phase;
    const work = async () => {
      if (phase === 'wait') {
        const results = await Promise.all(j.targets.map((t) => this.probe(t).catch(() => false)));
        if (j.phase !== phase) return;
        progress.ready = results.every(Boolean);
        j.next = Date.now() + j.provider.interval;
      } else {
        let cleanupError: string | undefined;
        for (const target of j.targets) {
          if (j.phase !== phase || (phase === 'publish' && Date.now() >= j.deadline)) return;
          if (phase === 'cleanup') {
            if (!target.owned.length) continue;
            try {
              await update(j.provider, target, true, () => {});
            } catch (e) {
              // One unavailable zone must not block cleanup of other names in the order.
              cleanupError ??= errorText(e);
              continue;
            }
            target.owned = [];
            this.save(j);
            continue;
          }
          await update(j.provider, target, false, () => {
            if (j.phase !== 'publish' || Date.now() >= j.deadline)
              throw Error('DNS-01 publication cancelled');
            this.save(j);
          });
        }
        if (j.phase !== phase) return;
        if (phase === 'cleanup') {
          if (cleanupError !== undefined) throw Error(cleanupError);
          unlinkSync(this.file(j));
          this.jobs.delete(j.group);
          this.progress.delete(j);
          return;
        }
        j.phase = 'wait';
        j.next = Date.now() + Math.min(10000, j.provider.interval);
      }
      this.save(j);
    };
    const task = phase === 'wait' ? work() : this.writes.then(work);
    if (phase !== 'wait') this.writes = task.catch(() => {});
    void task
      .catch((e) => {
        if (phase === 'cleanup') {
          j.next = Date.now() + 60000;
          console.warn(j.group + ': DNS cleanup failed, retry in 60s: ' + errorText(e));
        } else progress.error = errorText(e);
      })
      .finally(() => {
        progress.running = false;
      });
  }
  // Called on every timer tick, including while ACME requests are rate limited.
  advance(groups: Map<string, { g: Group }>) {
    const now = Date.now();
    let wake = false;
    for (const j of this.jobs.values()) {
      const g = groups.get(j.group)?.g;
      if (
        !g?.provider ||
        g.domains.join() !== j.domains.join() ||
        JSON.stringify(g.provider) !== JSON.stringify(j.provider)
      )
        this.cleanup(j.group);
      const p = this.progress.get(j)!;
      if (j.phase !== 'cleanup') {
        if (now >= j.deadline) p.error = 'DNS-01 propagation timeout';
        if (p.error || p.ready) {
          wake = true;
          continue;
        }
      }
      if (now >= j.next) this.launch(j);
    }
    return wake;
  }
  result(name: string) {
    const j = this.get(name);
    if (!j || j.phase === 'cleanup') return;
    const p = this.progress.get(j)!;
    if (Date.now() >= j.deadline) throw Error('DNS-01 propagation timeout');
    if (p.error) throw Error(p.error);
    return p.ready;
  }
}
