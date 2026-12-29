import * as fs from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import {
  AlreadyReplaced,
  RateLimit,
  ariDeadline,
  directoryUrl,
  matchesDomain,
  retryAfter,
  type Scope,
} from './acme-http.js';
export { retryAfter } from './acme-http.js';
import acme, { type Order, type Authorization } from 'acme-client';
import { DnsJobs } from './dns.js';
import { credentials } from './provider.js';
import type { Target } from './beget.js';
import { AuthorityKeyIdentifierExtension, X509Certificate as ParsedCertificate } from '@peculiar/x509';
import type { X509Certificate } from 'node:crypto';
import { challengeRoot } from './nginx/generate.js';
import type { Group } from './config.js';
import {
  atomic,
  load,
  read,
  save,
  mode,
  state,
  data,
  latest,
  storeOrder,
  expires,
  covers,
  renewAt,
  handoverWindow,
  iso,
  errorText,
  type Version,
} from './storage.js';

const home = join(data, '_acme', mode);
export const tokenDir = join(challengeRoot, '.well-known/acme-challenge');
const hour = 3600000;
type Retry = {
  attempts: number;
  next_attempt: number;
  last_error: string;
  not_before?: number;
  limit?: Scope;
};
type Schedule = {
  fingerprint: string;
  next_check: number;
  at?: number;
  identifier?: string;
  last_error?: string;
  pause?: number;
};
type Pending = { domains: string[]; order: Order; key: string; csr: string };
export const acmeEnabled = (g: Group) => g.ssl === 'auto' || g.ssl === 'letsencrypt';
export function certificateId(cert: X509Certificate) {
  const aki = new ParsedCertificate(cert.raw).getExtension(AuthorityKeyIdentifierExtension)?.keyId;
  if (!aki) throw Error('Missing authority key identifier');
  let serial = cert.serialNumber;
  if (serial.length % 2) serial = '0' + serial;
  if (parseInt(serial.slice(0, 2), 16) >= 128) serial = '00' + serial;
  return [aki, serial].map((h) => Buffer.from(h, 'hex').toString('base64url')).join('.');
}
async function account() {
  const file = home + '/account.key';
  const info = home + '/account.json';
  const saved = load<{ account_url?: string }>(info, {});
  if (!fs.existsSync(file)) {
    if (saved.account_url) throw Error('Account key missing');
    if (process.env.ACME_AGREE_TOS !== 'true')
      throw Error('Set ACME_AGREE_TOS=true after reviewing CA terms');
    atomic(file, await acme.crypto.createPrivateEcdsaKey());
  }
  const client = new acme.Client({
    directoryUrl,
    accountKey: read(file),
    accountUrl: saved.account_url,
    backoffAttempts: 1,
  });
  if (!saved.account_url) {
    if (process.env.ACME_AGREE_TOS !== 'true') throw Error('Missing ACME_AGREE_TOS=true');
    const email = process.env.ACME_EMAIL;
    await client.createAccount({
      termsOfServiceAgreed: true,
      ...(email ? { contact: ['mailto:' + email] } : {}),
    });
    save(info, { account_url: client.getAccountUrl(), directory_url: directoryUrl });
  }
  return client;
}
// acme-client otherwise retries even 429/503 inside waitForValidStatus.
async function poll<T>(readStatus: () => Promise<T>) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await readStatus();
    } catch (e) {
      if (attempt === 9 || errorText(e) !== 'Operation is pending or processing') throw e;
      await delay(Math.min(5000, 1000 * 2 ** attempt));
    }
  }
}

export async function newOrder(
  client: Pick<acme.Client, 'createOrder'>,
  g: Group,
  replaces?: string,
  directory = state,
) {
  const marker = join(directory, 'replaced', g.name + '.json');
  const identifiers = g.domains.map((value) => ({ type: 'dns' as const, value }));
  if (replaces && load<string | null>(marker, null) !== replaces) {
    try {
      const payload = { identifiers, replaces };
      return await client.createOrder(payload);
    } catch (e) {
      if (!(e instanceof AlreadyReplaced)) throw e;
      save(marker, replaces);
      console.warn(g.name + ': predecessor already replaced, next order will omit replaces');
      if (e.until > Date.now()) throw e;
    }
  }
  return client.createOrder({ identifiers });
}

async function authorizeDns(
  client: acme.Client,
  g: Group,
  order: Order,
  auths: Authorization[],
  jobs: DnsJobs,
) {
  const targets = new Map<string, Target>();
  const challenges = [];
  let expires = Date.parse(order.expires ?? '') || Infinity;
  for (const auth of auths) {
    if (auth.status === 'valid') continue;
    const host = auth.identifier.value;
    const domain = auth.wildcard ? '*.' + host : host;
    const c = auth.challenges.find((x) => x.type === 'dns-01');
    if (
      auth.identifier.type !== 'dns' ||
      !g.domains.includes(domain) ||
      !c ||
      !/^[-_A-Za-z0-9]+$/.test(c.token)
    )
      throw Error('Invalid DNS-01 authorization for ' + domain);
    expires = Math.min(expires, Date.parse(auth.expires ?? '') || Infinity);
    const fqdn = '_acme-challenge.' + host;
    const target = targets.get(fqdn) ?? { fqdn, values: [], owned: [] };
    const value = await client.getChallengeKeyAuthorization(c);
    if (!target.values.includes(value)) target.values.push(value);
    targets.set(fqdn, target);
    challenges.push(c);
  }
  if (!targets.size) return true;
  const job = jobs.get(g.name);
  if (!job) {
    jobs.begin(g, order.url, expires, [...targets.values()]);
    return false;
  }
  if (
    job.order !== order.url ||
    [...targets.values()].some(
      (t) =>
        !job.targets.some(
          (saved) => saved.fqdn === t.fqdn && t.values.every((value) => saved.values.includes(value)),
        ),
    )
  )
    throw Error('DNS-01 order changed');
  for (const c of challenges) {
    if (c.status === 'pending') await client.completeChallenge(c);
    await poll(() => client.waitForValidStatus(c));
  }
  return true;
}

async function issue(g: Group, replaces: string | undefined, jobs: DnsJobs) {
  if (g.provider) credentials(g.provider);
  const client = await account();
  const file = state + '/orders/' + g.name + '.json';
  let record = load<Pending | null>(file, null);
  if (record && record.domains.join() === g.domains.join()) {
    try {
      record.order = await client.getOrder(record.order);
    } catch (e) {
      if (e instanceof RateLimit || !/orderNotFound|not found|does not exist/i.test(errorText(e)))
        throw e;
      record = null;
    }
    if (
      record &&
      (record.order.status === 'invalid' || Date.parse(record.order.expires ?? '') < Date.now())
    )
      record = null;
  } else record = null;
  if (!record) {
    if (g.provider && jobs.get(g.name)) throw Error('DNS-01 order expired or unavailable');
    const key = await acme.crypto.createPrivateEcdsaKey();
    const [, csr] = await acme.crypto.createCsr({ altNames: [...g.domains] }, key);
    const order = await newOrder(client, g, replaces);
    record = { domains: g.domains, order, key: key.toString(), csr: csr.toString('base64') };
    save(file, record);
  }
  let { order } = record;
  if (order.status === 'pending') {
    const auths = await client.getAuthorizations(order);
    if (g.provider) {
      if (!(await authorizeDns(client, g, order, auths, jobs))) return;
    } else {
      for (const auth of auths) {
        if (auth.status === 'valid') continue;
        const c = auth.challenges.find((x) => x.type === 'http-01');
        if (!c || !/^[-_A-Za-z0-9]+$/.test(c.token))
          throw Error('Missing HTTP-01 for ' + auth.identifier.value);
        const file = join(tokenDir, c.token);
        atomic(file, await client.getChallengeKeyAuthorization(c), 0o644);
        try {
          if (c.status === 'pending') await client.completeChallenge(c);
          await poll(() => client.waitForValidStatus(c));
        } catch (e) {
          if (e instanceof RateLimit) throw e;
          throw Error(
            'HTTP-01 ' + auth.identifier.value + ': ' + errorText(e) + ' (check DNS and port 80)',
          );
        } finally {
          fs.rmSync(file, { force: true });
        }
      }
    }
    // The polling response body does not include the order's Location URL.
    order = { ...(await poll(() => client.waitForValidStatus(order))), url: order.url };
  }
  jobs.cleanup(g.name);
  if (order.status === 'ready')
    order = await client.finalizeOrder(order, Buffer.from(record.csr, 'base64'));
  if (order.status === 'processing')
    order = { ...(await poll(() => client.waitForValidStatus(order))), url: order.url };
  const chain = await client.getCertificate(order);
  const v = storeOrder(g, { chain, key: record.key });
  fs.unlinkSync(file);
  fs.rmSync(join(state, 'replaced', g.name + '.json'), { force: true });
  return v;
}
export class Scheduler {
  readonly dns: DnsJobs;
  readonly retries: Record<string, Retry>;
  readonly ari: Record<string, Schedule>;
  private readonly retryPath: string;
  private readonly ariPath: string;
  constructor(
    directory = state,
    private readonly placeOrder = issue,
  ) {
    this.retryPath = join(directory, 'retries.json');
    this.dns = new DnsJobs(directory);
    this.ariPath = join(directory, 'ari.json');
    this.retries = Object.assign(Object.create(null), load(this.retryPath, {}));
    this.ari = Object.assign(Object.create(null), load(this.ariPath, {}));
  }
  // Old retries.json entries without a scope remain local to the original group.
  wait(g: Group, now = Date.now()) {
    if (!acmeEnabled(g)) return;
    const own = this.retries[g.name];
    let until = 0;
    let reason = 'backoff';
    let error = own?.last_error;
    for (const [name, retry] of Object.entries(this.retries)) {
      if (!retry.not_before || retry.not_before <= Math.max(now, until)) continue;
      const limit = retry.limit;
      if (
        name !== g.name &&
        !(
          limit?.scope === 'account' ||
          (limit?.scope === 'domain' && limit.names.some((domain) => matchesDomain(g, domain))) ||
          (limit?.scope === 'set' && limit.names.join() === g.domains.join())
        )
      )
        continue;
      until = retry.not_before;
      reason = 'retry_after_' + (limit?.scope ?? 'group');
      error = retry.last_error;
    }
    if (!own && !until) return;
    const next = Math.max(until, own?.next_attempt ?? 0);
    if (next > until) {
      reason = 'backoff';
      error = own?.last_error;
    }
    return { next_attempt: next, not_before: until, last_error: error, reason };
  }
  next(g: Group, current: Version, now = Date.now(), stored?: Version) {
    if (!acmeEnabled(g))
      return g.ssl === 'self-signed' ? renewAt(current.cert, g.renew, current.createdAt) : undefined;
    const le = stored ?? (current.source === 'letsencrypt' ? current : latest(g, 'letsencrypt'));
    const prepared = le && covers(le, g) && expires(le) > now;
    const v = prepared && le ? le : current;
    if (v.source === 'self-signed') return 0;
    let at = renewAt(v.cert, g.renew, v.createdAt);
    // Avoid obtaining months of unused replacement certificates for a long-lived external one.
    if (current.source === 'external') {
      const deadline = Math.min(
        expires(current) - handoverWindow,
        Math.max(renewAt(current.cert, g.renew), expires(current) - 14 * 24 * hour),
      );
      if (!prepared || deadline > now) return deadline;
    }
    // A reduced SAN set still covers every remaining name. Replace it so
    // removed names do not remain in future orders.
    if (v.cert.subjectAltName?.split(', ').length !== g.domains.length) return 0;
    const plan = this.ari[g.name];
    if (
      v.source === 'letsencrypt' &&
      g.renew === 'auto' &&
      plan?.fingerprint === v.cert.fingerprint256 &&
      plan.at
    )
      at = Math.min(plan.at, at);
    return at;
  }
  async refresh(g: Group, v: Version) {
    const now = Date.now();
    if (g.renew !== 'auto' || expires(v) <= now) return;
    const fingerprint = v.cert.fingerprint256;
    const previous = this.ari[g.name];
    if (
      previous?.fingerprint === fingerprint &&
      previous.next_check > now &&
      previous.next_check <= now + 24 * hour
    )
      return;
    if (Object.values(this.ari).some((entry) => entry.pause && entry.pause > now)) return;
    const schedule: Schedule =
      previous?.fingerprint === fingerprint ? previous : { fingerprint, next_check: 0 };
    schedule.next_check = now + 6 * hour;
    delete schedule.pause;
    delete schedule.last_error;
    try {
      const dir = await acme.axios.get(directoryUrl);
      const base = dir.data.renewalInfo;
      if (base) {
        schedule.identifier = certificateId(v.cert);
        const result = await acme.axios.get(base.replace(/\/$/, '') + '/' + schedule.identifier);
        const window = result.data.suggestedWindow;
        const a = Date.parse(window.start),
          b = Date.parse(window.end);
        if (!(a < b && b <= expires(v))) throw Error('Invalid renewal window');
        schedule.at = a + Math.floor(Math.random() * (b - a));
        schedule.next_check = ariDeadline(retryAfter(result.headers['retry-after'], now), now);
      } else {
        delete schedule.identifier;
        delete schedule.at;
      }
    } catch (e) {
      if (e instanceof RateLimit) {
        schedule.next_check = ariDeadline(e.until, now);
        if (e.scope(g).scope === 'account') schedule.pause = schedule.next_check;
      }
      schedule.last_error = errorText(e);
      console.warn(
        g.name + ': ARI unavailable, retry ' + iso(schedule.next_check) + ': ' + errorText(e),
      );
    }
    this.ari[g.name] = schedule;
    save(this.ariPath, this.ari);
  }
  async run(g: Group, active: Version, force = false) {
    if (!acmeEnabled(g)) return false;
    const previous = this.retries[g.name];
    const wait = this.wait(g);
    const job = this.dns.get(g.name);
    if (job?.phase === 'cleanup' && g.provider) {
      if (force) throw Error(g.name + ': DNS cleanup pending');
      return false;
    }
    const resume = job && job.phase !== 'cleanup';
    if (resume) {
      try {
        if (!this.dns.result(g.name)) return false;
      } catch (e) {
        this.dns.cleanup(g.name);
        if (wait?.not_before) throw e;
        this.failed(g, e);
      }
    }
    if (wait?.not_before) {
      if (force) throw Error(g.name + ': ACME Retry-After until ' + iso(wait.not_before));
      return false;
    }
    if (!resume && !force && previous?.next_attempt > Date.now()) return false;
    const v = latest(g, 'letsencrypt');
    if (v && covers(v, g)) await this.refresh(g, v);
    const due = this.next(g, active, Date.now(), v);
    if (!resume && !force && (due === undefined || due > Date.now())) return false;
    try {
      const schedule = this.ari[g.name];
      const environment = this.placeOrder === issue ? mode : 'test';
      console.log(g.name + ': ACME order (' + environment + '), ' + g.domains.length + ' names');
      const fresh = await this.placeOrder(
        g,
        v &&
          schedule?.fingerprint === v.cert.fingerprint256 &&
          g.domains.some((host) => v.cert.checkHost(host, { subject: 'never' }))
          ? schedule.identifier
          : undefined,
        this.dns,
      );
      if (!fresh) return false;
      delete this.retries[g.name];
      save(this.retryPath, this.retries);
      await this.refresh(g, fresh);
      console.log(g.name + ': issued, expires ' + iso(expires(fresh)));
      return true;
    } catch (e) {
      this.dns.cleanup(g.name);
      this.failed(g, e);
    }
  }
  private failed(g: Group, e: unknown): never {
    const attempts = (this.retries[g.name]?.attempts ?? 0) + 1;
    const delay = [60, 600, 6000, 86400][Math.min(3, attempts - 1)] * 1000;
    const rateLimit = e instanceof RateLimit || e instanceof AlreadyReplaced ? e.until : 0;
    const next_attempt = Math.max(Date.now() + delay, rateLimit);
    this.retries[g.name] = {
      attempts,
      next_attempt,
      last_error: errorText(e),
      not_before: rateLimit,
      limit: e instanceof RateLimit ? e.scope(g) : undefined,
    };
    save(this.retryPath, this.retries);
    throw Error(g.name + ': ' + errorText(e) + ', retry ' + iso(next_attempt));
  }
}
