import { createServer } from 'node:http';
import * as fs from 'node:fs';
import { join } from 'node:path';
import { modules } from './modules.js';
import { Scheduler, tokenDir, acmeEnabled } from './acme.js';
import {
  choose,
  activate,
  expires,
  Candidates,
  pin,
  runtime,
  mode,
  state,
  save,
  iso,
  errorText,
  latest,
  socketPath,
  type Version,
} from './storage.js';
import {
  compile,
  signature,
  Nginx,
  lastGood,
  prepare,
  saveGood,
  type Snapshot,
} from './nginx/manager.js';
import type { Group } from './config.js';

export async function start() {
  modules(true);
  fs.mkdirSync(tokenDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(runtime, 0o755);
  for (const name of fs.readdirSync(tokenDir))
    if (/^[\w-]+$/.test(name)) fs.unlinkSync(join(tokenDir, name));
  save(state + '/version.json', { version: 1 });
  const scheduler = new Scheduler();
  const warnings = new Set<string>();
  function warn(s: string) {
    if (!warnings.has(s)) {
      warnings.add(s);
      console.warn(s);
    }
  }
  let current = new Map<string, { g: Group; v: Version }>();
  let busy: Promise<unknown> = Promise.resolve();
  let timer: NodeJS.Timeout | undefined,
    stopping = false;
  const web = new Nginx(() => {
    console.error('NGINX exited unexpectedly');
    void stop(1);
  });
  function status() {
    return [...current.values()].map(({ g, v }) => {
      const retry = scheduler.wait(g);
      const dns = scheduler.dns.status(g.name);
      const ari = acmeEnabled(g) && g.renew === 'auto' ? scheduler.ari[g.name] : undefined;
      const due = scheduler.next(g, v);
      const left = expires(v) - Date.now();
      return {
        group: g.name,
        domains: g.domains.join(', '),
        source: v.source,
        challenge: acmeEnabled(g) ? g.challenge : undefined,
        dns_provider: g.provider?.name,
        ...dns,
        status:
          left <= 0
            ? 'expired'
            : dns?.next_check_at
              ? 'waiting_dns'
              : retry && acmeEnabled(g)
                ? 'retrying'
                : v.source === 'self-signed' && acmeEnabled(g)
                  ? 'pending'
                  : 'valid',
        days_left: Math.floor(left / 86400000),
        expires_at: iso(expires(v)),
        next_renewal_at: due === undefined ? null : due ? iso(due) : 'now',
        next_attempt: retry ? iso(retry.next_attempt) : null,
        last_error: retry?.last_error ?? null,
        wait_reason: retry?.reason ?? null,
        retry_after: retry?.not_before ? iso(retry.not_before) : null,
        ari_error: ari?.last_error ?? null,
        ari_next_check: ari?.next_check ? iso(ari.next_check) : null,
      };
    });
  }
  let active: Snapshot | undefined;
  async function reconcile(
    snapshot: Snapshot = compile(),
    options: {
      testOnly?: boolean;
      forceReload?: boolean;
      manualImport?: { name: string; force: boolean };
      restore?: boolean;
    } = {},
  ) {
    const { testOnly, forceReload, manualImport, restore } = options;
    const batch = new Candidates(testOnly ? fs.mkdtempSync(runtime + '/preview-') : undefined);
    try {
      const { config, render } = prepare(snapshot, warn);
      if (manualImport && !config.groups.has(manualImport.name))
        throw Error('Specify an existing group');
      const staged = new Map<string, { g: Group; v: Version }>();
      let firstOrders = 0;
      for (const g of config.groups.values()) {
        const saved =
          restore && snapshot.certificates && Object.hasOwn(snapshot.certificates, g.name)
            ? snapshot.certificates[g.name]
            : undefined;
        const v = saved
          ? batch.restore(g, saved)
          : choose(g, warn, batch, manualImport?.name === g.name ? manualImport.force : undefined);
        staged.set(g.name, { g, v });
        if (expires(v) <= Date.now()) warn(g.name + ': expired certificate');
        else if (v.source === 'self-signed' && acmeEnabled(g)) {
          warn(g.name + ': temporary self-signed certificate');
          firstOrders++;
        }
      }
      if (firstOrders >= 40 && mode === 'production')
        warn(
          firstOrders +
            ' pending orders. Check the shared limit of 50 new certificates per registered domain per 7 days: https://letsencrypt.org/docs/rate-limits/',
        );
      // Keep the old SANs live while a larger group waits for its new certificate.
      const raw = render((name, host) => {
        const { g, v } = staged.get(name)!;
        if (v.source === 'self-signed' && acmeEnabled(g)) {
          for (const source of g.ssl === 'auto'
            ? (['external', 'letsencrypt'] as const)
            : (['letsencrypt'] as const)) {
            const old = latest(g, source);
            if (old && expires(old) > Date.now() && old.cert.checkHost(host, { subject: 'never' }))
              return old.path;
          }
        }
        return v.path;
      });
      await web.apply(raw, snapshot, testOnly, forceReload);
      if (testOnly) return;
      const certificates = Object.fromEntries([...staged].map(([name, { v }]) => [name, pin(v)]));
      const confirmed = { ...snapshot, certificates };
      active = confirmed;
      current = staged;
      batch.publish(() => saveGood(raw, confirmed));
      scheduler.dns.advance(current);
      for (const { g, v } of staged.values()) activate(g, v, scheduler.next(g, v));
    } finally {
      batch.cleanup();
    }
  }
  async function renew(name?: string, force = false, manual = false) {
    if (name && !current.has(name)) throw Error('Unknown group: ' + name);
    const failures: string[] = [];
    for (const { g, v } of [...current.values()]) {
      if (stopping) break;
      if (name && name !== g.name) continue;
      if (!acmeEnabled(g)) {
        if (name) throw Error('ACME disabled for ' + name);
        continue;
      }
      try {
        if (await scheduler.run(g, v, force)) await reconcile(active);
      } catch (e) {
        failures.push(errorText(e));
        console.error(errorText(e));
      }
    }
    if (manual && failures.length) throw Error(failures.join('\n'));
  }
  function serial<T>(fn: () => Promise<T>) {
    const task = busy.then(() => {
      if (stopping) throw Error('Shutting down');
      return fn();
    });
    busy = task.catch(() => {});
    return task;
  }
  async function command(args: string[]) {
    const [cmd, ...params] = args;
    if (cmd === 'health') {
      if (!(await web.healthy())) throw Error('NGINX unhealthy');
      return 'healthy';
    }
    if (cmd === 'status') return JSON.stringify(status(), null, 2);
    const force = params.includes('--force');
    const [name, ...others] = params.filter((p) => p !== '--force');
    if (others.length || name?.startsWith('-')) throw Error('Invalid arguments');
    return serial(async () => {
      if (cmd === 'test') await reconcile(compile(), { testOnly: true });
      else if (cmd === 'reload') {
        warnings.clear();
        await reconcile(compile(), { forceReload: true });
        void serial(() => renew()).catch(console.error);
      } else if (cmd === 'import') {
        if (!current.has(name)) throw Error('Specify an existing group');
        await reconcile(compile(), { manualImport: { name, force } });
      } else if (cmd === 'renew') await renew(name, force, true);
      else throw Error('Unknown command');
      return 'OK';
    });
  }
  const server = createServer(async (req, res) => {
    try {
      let body = '';
      for await (const part of req) {
        body += part;
        if (body.length > 4096) throw Error('Request too large');
      }
      res.end(await command(JSON.parse(body)));
    } catch (e) {
      res.writeHead(400);
      res.end(errorText(e));
    }
  });
  async function stop(code: number) {
    if (stopping) return;
    stopping = true;
    clearInterval(timer);
    server.close();
    const deadline = setTimeout(() => process.exit(1), 25000);
    deadline.unref();
    await Promise.race([busy, new Promise((resolve) => setTimeout(resolve, 3000))]);
    await web.stop();
    process.exit(code);
  }
  for (const s of ['SIGINT', 'SIGTERM', 'SIGQUIT'] as const) process.on(s, () => void stop(0));
  console.log('nginx-auto-ssl starting, ACME environment: ' + mode);
  try {
    await reconcile();
  } catch (e) {
    console.error('Configuration rejected: ' + errorText(e));
    try {
      await reconcile(lastGood(), { restore: true });
      console.warn('Restored last known good configuration');
    } catch (fallback) {
      console.error('Restore failed: ' + errorText(fallback));
      await stop(1);
      return;
    }
  }
  fs.rmSync(socketPath, { force: true });
  server.listen(socketPath, () => fs.chmodSync(socketPath, 0o600));
  let last = signature(),
    pending = '',
    next = 0,
    ticking = false;
  function tick() {
    if (stopping || ticking) return;
    ticking = true;
    void serial(async () => {
      const snapshot = signature();
      if (snapshot !== last && pending !== snapshot) {
        pending = snapshot;
        return;
      }
      if (last === snapshot && Date.now() < next) {
        if (scheduler.dns.advance(current)) await renew();
        return;
      }
      if (last !== snapshot) warnings.clear();
      last = snapshot;
      pending = '';
      next = Date.now() + 60000;
      try {
        await reconcile();
      } catch (e) {
        warn('Update rejected: ' + errorText(e));
        if (active) {
          try {
            await reconcile(active);
          } catch (fallback) {
            warn('Active configuration update failed: ' + errorText(fallback));
          }
        }
      }
      await renew();
      for (const { g, v } of current.values()) {
        if (scheduler.dns.get(g.name)) continue;
        const due = scheduler.next(g, v);
        if (due === undefined) continue;
        next = Math.min(next, Math.max(due, scheduler.wait(g)?.next_attempt ?? 0));
      }
    })
      .catch((e) => warn('Update rejected: ' + errorText(e)))
      .finally(() => {
        ticking = false;
      });
  }
  timer = setInterval(tick, 2000);
  tick();
}
