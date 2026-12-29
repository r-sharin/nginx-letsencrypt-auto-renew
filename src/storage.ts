import * as fs from 'node:fs';
import { basename, dirname, relative, join } from 'node:path';
import { createPrivateKey, X509Certificate, randomUUID, createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import type { Group } from './config.js';

export const data = '/var/lib/nginx-auto-ssl',
  runtime = '/run/nginx-auto-ssl';
if (process.env.ACME_STAGING !== undefined && !['true', 'false'].includes(process.env.ACME_STAGING))
  throw Error('ACME_STAGING must be true or false');
export const socketPath = runtime + '/control.sock';
export const digest = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');
export const customDirectory = process.env.ACME_DIRECTORY_URL?.trim() || undefined;
export const mode = customDirectory
  ? 'custom-' + digest(customDirectory).slice(0, 12)
  : process.env.ACME_STAGING === 'true'
    ? 'staging'
    : 'production';
export const root = mode === 'production' ? data : join(data, '_environments', mode);
export const state = join(root, '_state');
export const iso = (ts = Date.now()) => new Date(ts).toISOString();
export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));
export function mkdir(dir: string) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}
export function read(file: string) {
  return fs.readFileSync(file, 'utf8');
}
export function load<T>(file: string, fallback: T): T {
  return fs.existsSync(file) ? JSON.parse(read(file)) : fallback;
}
export function atomic(file: string, value: string | Buffer, permissions = 0o600) {
  mkdir(dirname(file));
  const tmp = file + '.' + randomUUID();
  fs.writeFileSync(tmp, value, { mode: permissions, flag: 'wx' });
  fs.renameSync(tmp, file);
}
export const save = (file: string, obj: unknown) => atomic(file, JSON.stringify(obj, null, 2) + '\n');
function point(link: string, target: string) {
  const dest = relative(dirname(link), target);
  if (fs.existsSync(link) && fs.readlinkSync(link) === dest) return;
  const tmp = link + '.' + randomUUID();
  fs.symlinkSync(dest, tmp);
  fs.renameSync(tmp, link);
}
type Source = 'external' | 'letsencrypt' | 'self-signed';
export type Pair = { chain: string; key: string };
export type Version = {
  path: string;
  source: Source;
  cert: X509Certificate;
  chainId: string;
  createdAt: number;
};
export type Pin = { source: Source; version: string };
export const pin = (v: Version): Pin => ({ source: v.source, version: basename(v.path) });
function parseChain(value: string) {
  const block = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
  const pem = value.match(block);
  if (!pem || value.replace(block, '').trim()) throw Error('Invalid PEM chain');
  return pem.map((x) => new X509Certificate(x));
}
function validate(pair: Pair, domains: string[], now = Date.now()) {
  const chain = parseChain(pair.chain);
  const cert = chain[0];
  if (!cert.checkPrivateKey(createPrivateKey(pair.key))) throw Error('Key does not match certificate');
  if (cert.validFromDate.getTime() > now) throw Error('Certificate not yet valid');
  for (const d of domains)
    if (!cert.checkHost(d, { subject: 'never' })) throw Error('SAN does not cover ' + d);
  for (let i = 1; i < chain.length; i++)
    if (!chain[i].ca || !chain[i - 1].verify(chain[i].publicKey))
      throw Error('Invalid chain or chain order');
  return { cert, chainId: chain.map((c) => c.fingerprint256).join('/') };
}
export function check(pair: Pair, domains: string[], now = Date.now()) {
  return validate(pair, domains, now).cert;
}
function pairAt(dir: string): Pair {
  const full = join(dir, 'fullchain.pem');
  return {
    chain: fs.existsSync(full)
      ? read(full)
      : read(join(dir, 'cert.pem')).trim() + '\n' + read(join(dir, 'chain.pem')),
    key: read(join(dir, 'privkey.pem')),
  };
}
const groupDir = (name: string) => join(root, '_groups', name);
function linked(g: Group, source: Source, name: 'current' | 'pending'): Version | undefined {
  const link = join(groupDir(g.name), source, name);
  if (!fs.existsSync(link)) return;
  return readVersion(fs.realpathSync(link), source);
}
function readVersion(path: string, source: Source, domains: string[] = []): Version {
  const { cert, chainId } = validate(pairAt(path), domains);
  const createdAt = Date.parse(load(join(path, 'metadata.json'), { created_at: '' }).created_at);
  return { path, cert, chainId, source, createdAt };
}
export const covers = (v: Version, g: Group) =>
  g.domains.every((d) => v.cert.checkHost(d, { subject: 'never' }));
export const expires = (v: Version) => v.cert.validToDate.getTime();
export function latest(g: Group, source: Source): Version | undefined {
  if (source === 'letsencrypt') {
    const pending = linked(g, source, 'pending');
    if (pending && covers(pending, g) && expires(pending) > Date.now()) return pending;
  }
  return linked(g, source, 'current');
}
function install(g: Group, source: Source, pair: Pair, force = false, batch?: Candidates): Version {
  const { cert, chainId } = validate(pair, g.domains);
  const old = latest(g, source);
  if (old?.chainId === chainId) return old;
  if (cert.validToDate.getTime() <= Date.now()) throw Error('New certificate is expired');
  if (
    !force &&
    old &&
    covers(old, g) &&
    old.cert.validFromDate >= cert.validFromDate &&
    old.cert.validToDate > cert.validToDate
  )
    throw Error('Refusing older certificate');
  const home = join(batch?.preview ? join(batch.preview, g.name) : groupDir(g.name), source);
  const createdAt = Date.now();
  const path = join(home, 'versions', createdAt + '-' + randomUUID().slice(0, 8));
  mkdir(dirname(path));
  fs.mkdirSync(path, { mode: 0o700 });
  batch?.created.push(path);
  atomic(join(path, 'fullchain.pem'), pair.chain);
  atomic(join(path, 'privkey.pem'), pair.key);
  save(join(path, 'metadata.json'), {
    source,
    created_at: iso(createdAt),
    expires_at: cert.validToDate.toISOString(),
    fingerprint: cert.fingerprint256,
  });
  if (batch) batch.updates.set(home, path);
  else point(join(home, 'pending'), path);
  return { path, source, cert, chainId, createdAt };
}
// A completed order must survive a failed reload without replacing the live pair.
export function storeOrder(g: Group, pair: Pair) {
  return install(g, 'letsencrypt', pair);
}
export class Candidates {
  readonly created: string[] = [];
  readonly updates = new Map<string, string>();
  constructor(readonly preview?: string) {}

  restore(g: Group, saved: Pin) {
    if (
      !['external', 'letsencrypt', 'self-signed'].includes(saved.source) ||
      !/^\d+-[a-f0-9]{8}$/.test(saved.version)
    )
      throw Error('Invalid saved version for ' + g.name);
    const home = join(groupDir(g.name), saved.source);
    const v = readVersion(join(home, 'versions', saved.version), saved.source, g.domains);
    this.updates.set(home, v.path);
    return v;
  }
  publish(saveSnapshot: () => void) {
    // Keep confirmed files even on I/O failure. The snapshot pins all selected
    // versions in one atomic write before publishing the individual symlinks.
    this.created.length = 0;
    saveSnapshot();
    for (const [home, path] of this.updates) {
      point(join(home, 'current'), path);
      const pending = join(home, 'pending');
      if (fs.existsSync(pending) && fs.realpathSync(pending) === path) fs.unlinkSync(pending);
    }
  }
  cleanup() {
    if (this.preview) fs.rmSync(this.preview, { recursive: true, force: true });
    else for (const path of this.created) fs.rmSync(path, { recursive: true, force: true });
  }
}
function selfSigned(g: Group, batch: Candidates) {
  const dir = fs.mkdtempSync(runtime + '/temp-');
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-noenc',
        '-days',
        '30',
        '-subj',
        '/CN=nginx-auto-ssl',
        '-addext',
        'subjectAltName=' + g.domains.map((h) => 'DNS:' + h).join(','),
        '-keyout',
        dir + '/privkey.pem',
        '-out',
        dir + '/fullchain.pem',
      ],
      { stdio: 'pipe' },
    );
    return install(g, 'self-signed', pairAt(dir), false, batch);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
export function choose(
  g: Group,
  warn: (msg: string) => void,
  batch: Candidates,
  forceImport?: boolean,
): Version {
  const get = (s: Source) => {
    const v = latest(g, s);
    if (v && covers(v, g)) return v;
  };
  let external: Version | undefined;
  if (g.ssl === 'auto' || g.ssl === 'external') {
    const dir = '/certificates/' + g.name;
    external = get('external');
    if (forceImport !== undefined || fs.existsSync(dir)) {
      try {
        external = install(g, 'external', pairAt(dir), forceImport, batch);
      } catch (e) {
        if (forceImport !== undefined) throw e;
        warn(g.name + ': import rejected: ' + errorText(e));
      }
    }
  } else if (forceImport !== undefined) throw Error('External import disabled: ' + g.name);
  const le = g.ssl === 'auto' || g.ssl === 'letsencrypt' ? get('letsencrypt') : undefined;
  if (le && fs.existsSync(join(groupDir(g.name), 'letsencrypt/pending')))
    batch.updates.set(join(groupDir(g.name), 'letsencrypt'), le.path);
  const current = preferredCertificate(g, external, le);
  if (current) return current;
  const self = get('self-signed');
  if (self && Date.now() < renewAt(self.cert, g.renew, self.createdAt)) return self;
  return selfSigned(g, batch);
}
export const handoverWindow = 3600000;
export function preferredCertificate(
  g: Group,
  external?: Version,
  le?: Version,
  now = Date.now(),
): Version | undefined {
  if (g.ssl === 'external') {
    if (!external) throw Error('Missing matching external certificate for ' + g.name);
    return external;
  }
  if (g.ssl === 'letsencrypt') return le;
  if (g.ssl !== 'auto') return;
  if (!external) return le;
  if (!le || expires(external) > now + handoverWindow) return external;
  if (expires(le) > now || expires(le) > expires(external)) return le;
  return external;
}
export function renewAt(cert: X509Certificate, renew: string, createdAt?: number) {
  const life = cert.validToDate.getTime() - cert.validFromDate.getTime();
  const fraction = renew === 'auto' ? (life < 10 * 86400000 ? 0.5 : 1 / 3) : parseFloat(renew) / 100;
  const target = cert.validToDate.getTime() - life * fraction;
  if (renew === 'auto' || !createdAt) return target;
  // A CA can backdate notBefore. Anchor the minimum interval to the saved issuance.
  const pause = Math.min(3600000, (cert.validToDate.getTime() - createdAt) / 10);
  return Math.max(target, createdAt + pause);
}
export function activate(g: Group, v: Version, next?: number) {
  const home = groupDir(g.name);
  point(join(home, 'current'), v.path);
  const created = v.createdAt ? iso(v.createdAt) : undefined;
  const meta = join(home, 'metadata.json');
  const prev = load<Record<string, unknown>>(meta, {});
  const obj = {
    ...prev,
    group_name: g.name,
    domains: g.domains,
    active_source: v.source,
    active_version: v.path.split('/').at(-1),
    expires_at: iso(expires(v)),
    next_renewal_at: next ? iso(next) : null,
    ...(v.source === 'external'
      ? { last_import_at: created }
      : v.source === 'letsencrypt'
        ? { last_renewal_at: created }
        : {}),
  };
  if (JSON.stringify(prev) !== JSON.stringify(obj)) save(meta, obj);
  for (const s of ['external', 'self-signed', 'letsencrypt']) {
    const dir = join(home, s, 'versions');
    if (!fs.existsSync(dir)) continue;
    const files = fs
      .readdirSync(dir)
      .filter((x) => /^\d+-[a-f0-9]{8}$/.test(x))
      .sort()
      .reverse();
    for (const entry of files.slice(2)) {
      const path = join(dir, entry);
      const referenced = ['current', 'pending'].some((name) => {
        const link = join(home, s, name);
        return fs.existsSync(link) && fs.realpathSync(link) === path;
      });
      if (path !== v.path && !referenced) fs.rmSync(path, { recursive: true });
    }
  }
}
