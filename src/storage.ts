import * as fs from 'node:fs';
import { dirname, relative, join } from 'node:path';
import { createPrivateKey, X509Certificate, randomUUID, createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import type { Group } from './config.js';

export const data = '/var/lib/nginx-auto-ssl',
  runtime = '/run/nginx-auto-ssl';
if (process.env.ACME_STAGING !== undefined && !['true', 'false'].includes(process.env.ACME_STAGING))
  throw Error('ACME_STAGING must be true or false');
export const socketPath = runtime + '/control.sock';
export const digest = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');
export const mode = process.env.ACME_DIRECTORY_URL
  ? 'custom-' + digest(process.env.ACME_DIRECTORY_URL).slice(0, 12)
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
export type Version = { path: string; source: Source; cert: X509Certificate };
export function check(pair: Pair, domains: string[], now = Date.now()) {
  const pem = pair.chain.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  if (
    !pem ||
    pair.chain.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, '').trim()
  )
    throw Error('Invalid PEM chain');
  const chain = pem.map((x) => new X509Certificate(x));
  const cert = chain[0];
  if (!cert.checkPrivateKey(createPrivateKey(pair.key))) throw Error('Key does not match certificate');
  if (cert.validFromDate.getTime() > now) throw Error('Certificate not yet valid');
  for (const d of domains)
    if (!cert.checkHost(d, { subject: 'never' })) throw Error('SAN does not cover ' + d);
  for (let i = 1; i < chain.length; i++)
    if (!chain[i].ca || !chain[i - 1].verify(chain[i].publicKey))
      throw Error('Invalid chain or chain order');
  return cert;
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
export function latest(g: Group, source: Source): Version | undefined {
  const link = join(groupDir(g.name), source, 'current');
  if (!fs.existsSync(link)) return;
  const path = fs.realpathSync(link);
  const cert = check(pairAt(path), []);
  return { path, cert, source };
}
export const covers = (v: Version, g: Group) =>
  g.domains.every((d) => v.cert.checkHost(d, { subject: 'never' }));
export const expires = (v: Version) => v.cert.validToDate.getTime();
export function install(g: Group, source: Source, pair: Pair, force = false, preview?: string): Version {
  const cert = check(pair, g.domains);
  const old = latest(g, source);
  if (old?.cert.fingerprint256 === cert.fingerprint256) return old;
  if (cert.validToDate.getTime() <= Date.now()) throw Error('New certificate is expired');
  if (
    !force &&
    old &&
    covers(old, g) &&
    old.cert.validFromDate >= cert.validFromDate &&
    old.cert.validToDate > cert.validToDate
  )
    throw Error('Refusing older certificate');
  const home = join(preview ? join(preview, g.name) : groupDir(g.name), source);
  const path = join(home, 'versions', Date.now() + '-' + randomUUID().slice(0, 8));
  atomic(join(path, 'fullchain.pem'), pair.chain);
  atomic(join(path, 'privkey.pem'), pair.key);
  save(join(path, 'metadata.json'), {
    source,
    created_at: iso(),
    expires_at: cert.validToDate.toISOString(),
    fingerprint: cert.fingerprint256,
  });
  point(join(home, 'current'), path);
  return { path, source, cert };
}
function selfSigned(g: Group, preview?: string) {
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
    return install(g, 'self-signed', pairAt(dir), false, preview);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
export function importExternal(g: Group, force = false, preview?: string) {
  if (!['auto', 'external'].includes(g.ssl)) throw Error('External import disabled: ' + g.name);
  return install(g, 'external', pairAt('/certificates/' + g.name), force, preview);
}
export function choose(g: Group, warn: (msg: string) => void, preview?: string): Version {
  const get = (s: Source) => {
    const v = latest(g, s);
    if (v && covers(v, g)) return v;
  };
  let external: Version | undefined;
  if (g.ssl === 'auto' || g.ssl === 'external') {
    const dir = '/certificates/' + g.name;
    external = get('external');
    if (fs.existsSync(dir)) {
      try {
        external = importExternal(g, false, preview);
      } catch (e) {
        warn(g.name + ': import rejected: ' + errorText(e));
      }
    }
  }
  const le = g.ssl === 'auto' || g.ssl === 'letsencrypt' ? get('letsencrypt') : undefined;
  const current = preferredCertificate(g, external, le);
  if (current) return current;
  const self = get('self-signed');
  if (self && Date.now() < renewAt(self.cert, g.renew)) return self;
  return selfSigned(g, preview);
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
export function renewAt(cert: X509Certificate, renew: string) {
  const life = cert.validToDate.getTime() - cert.validFromDate.getTime();
  const fraction = renew === 'auto' ? (life < 10 * 86400000 ? 0.5 : 1 / 3) : parseFloat(renew) / 100;
  return cert.validToDate.getTime() - life * fraction;
}
export function activate(g: Group, v: Version, next?: number) {
  const home = groupDir(g.name);
  point(join(home, 'current'), v.path);
  const created = load<{ created_at?: string }>(join(v.path, 'metadata.json'), {}).created_at;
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
      if (path !== v.path && path !== fs.realpathSync(join(home, s, 'current')))
        fs.rmSync(path, { recursive: true });
    }
  }
}
