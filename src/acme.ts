import * as fs from 'node:fs';
import { join } from 'node:path';
import acme, { type Order } from 'acme-client';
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

const directoryUrl =
  process.env.ACME_DIRECTORY_URL ??
  (mode === 'production' ? acme.directory.letsencrypt.production : acme.directory.letsencrypt.staging);
const home = join(data, '_acme', mode);
export const tokenDir = join(challengeRoot, '.well-known/acme-challenge');
const hour = 3600000;
type Retry = { attempts: number; next_attempt: number; last_error: string; not_before?: number };
type Schedule = { fingerprint: string; next_check: number; at?: number; identifier?: string };
type Pending = { domains: string[]; order: Order; key: string; csr: string };
export const acmeEnabled = (g: Group) => g.ssl === 'auto' || g.ssl === 'letsencrypt';
export function retryAfter(value: string | undefined, now = Date.now()) {
  if (!value) return 0;
  return /^\d+$/.test(value) ? now + Number(value) * 1000 : Date.parse(value) || 0;
}
// Persist the CA's retry time instead of sleeping inside the HTTP library.
const defaults = acme.axios.defaults as typeof acme.axios.defaults & {
  acmeSettings: { retryMaxAttempts: number };
};
defaults.acmeSettings.retryMaxAttempts = 0;
defaults.timeout = 15000;
let rateLimit = 0;
acme.axios.interceptors.response.use((r) => {
  if (r.status === 429 || r.status === 503) {
    rateLimit = retryAfter(r.headers['retry-after']) || Date.now() + hour;
    throw Error('ACME HTTP ' + r.status + ': ' + (r.data?.detail ?? 'retry later'));
  }
  return r;
});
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
  if (new URL(directoryUrl).protocol !== 'https:') throw Error('ACME directory must use HTTPS');
  const client = new acme.Client({
    directoryUrl,
    accountKey: read(file),
    accountUrl: saved.account_url,
    backoffMin: 1000,
    backoffMax: 5000,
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
async function issue(g: Group, replaces?: string) {
  const client = await account();
  const file = state + '/orders/' + g.name + '.json';
  let record = load<Pending | null>(file, null);
  if (record && record.domains.join() === g.domains.join()) {
    try {
      record.order = await client.getOrder(record.order);
    } catch (e) {
      if (!/orderNotFound|not found|does not exist/i.test(errorText(e))) throw e;
      record = null;
    }
    if (
      record &&
      (record.order.status === 'invalid' || Date.parse(record.order.expires ?? '') < Date.now())
    )
      record = null;
  } else record = null;
  if (!record) {
    const key = await acme.crypto.createPrivateEcdsaKey();
    const [, csr] = await acme.crypto.createCsr({ altNames: [...g.domains] }, key);
    const payload = {
      identifiers: g.domains.map((value) => ({ type: 'dns', value })),
      ...(replaces ? { replaces } : {}),
    };
    const order = await client.createOrder(payload);
    record = { domains: g.domains, order, key: key.toString(), csr: csr.toString('base64') };
    save(file, record);
  }
  let { order } = record;
  if (order.status === 'pending') {
    for (const auth of await client.getAuthorizations(order)) {
      if (auth.status === 'valid') continue;
      const c = auth.challenges.find((x) => x.type === 'http-01');
      if (!c || !/^[-_A-Za-z0-9]+$/.test(c.token))
        throw Error('Missing HTTP-01 for ' + auth.identifier.value);
      const file = join(tokenDir, c.token);
      atomic(file, await client.getChallengeKeyAuthorization(c), 0o644);
      try {
        if (c.status === 'pending') await client.completeChallenge(c);
        await client.waitForValidStatus(c);
      } finally {
        fs.rmSync(file, { force: true });
      }
    }
    // The polling response body does not include the order's Location URL.
    order = { ...(await client.waitForValidStatus(order)), url: order.url };
  }
  if (order.status === 'ready')
    order = await client.finalizeOrder(order, Buffer.from(record.csr, 'base64'));
  const chain = await client.getCertificate(order);
  const v = storeOrder(g, { chain, key: record.key });
  fs.unlinkSync(file);
  return v;
}
export class Scheduler {
  readonly retries: Record<string, Retry>;
  readonly ari: Record<string, Schedule>;
  private readonly retryPath: string;
  private readonly ariPath: string;
  constructor(
    directory = state,
    private readonly placeOrder = issue,
  ) {
    this.retryPath = join(directory, 'retries.json');
    this.ariPath = join(directory, 'ari.json');
    this.retries = Object.assign(Object.create(null), load(this.retryPath, {}));
    this.ari = Object.assign(Object.create(null), load(this.ariPath, {}));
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
    if (previous?.fingerprint === fingerprint && previous.next_check > now) return;
    const schedule: Schedule =
      previous?.fingerprint === fingerprint ? previous : { fingerprint, next_check: 0 };
    schedule.next_check = now + 6 * hour;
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
        schedule.next_check = retryAfter(result.headers['retry-after']) || schedule.next_check;
      }
    } catch (e) {
      console.warn(g.name + ': ARI unavailable, retaining local deadline: ' + errorText(e));
    }
    this.ari[g.name] = schedule;
    save(this.ariPath, this.ari);
  }
  async run(g: Group, active: Version, force = false) {
    if (!acmeEnabled(g)) return false;
    const previous = this.retries[g.name];
    if (previous?.not_before && previous.not_before > Date.now()) {
      if (force) throw Error('ACME Retry-After until ' + iso(previous.not_before));
      return false;
    }
    if (!force && previous?.next_attempt > Date.now()) return false;
    const v = latest(g, 'letsencrypt');
    rateLimit = 0;
    if (v && covers(v, g)) await this.refresh(g, v);
    const due = this.next(g, active, Date.now(), v);
    if (!force && (due === undefined || due > Date.now())) return false;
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
      );
      delete this.retries[g.name];
      save(this.retryPath, this.retries);
      await this.refresh(g, fresh);
      console.log(g.name + ': issued, expires ' + iso(expires(fresh)));
      return true;
    } catch (e) {
      const attempts = (previous?.attempts ?? 0) + 1;
      const delay = [60, 600, 6000, 86400][Math.min(3, attempts - 1)] * 1000;
      const next_attempt = Math.max(Date.now() + delay, rateLimit);
      this.retries[g.name] = { attempts, next_attempt, last_error: errorText(e), not_before: rateLimit };
      save(this.retryPath, this.retries);
      throw Error(g.name + ': ' + errorText(e) + ', retry ' + iso(next_attempt));
    }
  }
}
