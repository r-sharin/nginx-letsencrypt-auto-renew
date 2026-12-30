import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { get } from 'node:https';
import { buffer } from 'node:stream/consumers';

async function download(url, redirects = 4) {
  if (redirects < 0) throw Error('Too many redirects');
  const res = await new Promise((resolve, reject) =>
    get(url, { timeout: 45000 }, resolve)
      .on('error', reject)
      .on('timeout', () => reject(Error('Timeout'))),
  );
  if (res.headers.location) {
    res.resume();
    return download(res.headers.location, redirects - 1);
  }
  if (res.statusCode !== 200) throw Error('Pebble download failed: ' + res.statusCode);
  return buffer(res);
}
const url = 'https://github.com/letsencrypt/pebble/releases/download/v2.10.3/pebble-linux-amd64.tar.gz';
const archive = await download(url);
if (
  createHash('sha256').update(archive).digest('hex') !==
  '7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2'
)
  throw Error('Pebble checksum mismatch');
const tar = (...args) => execFileSync('tar', args, { input: archive, maxBuffer: 64000000 });
const file = tar('-tzf', '-')
  .toString()
  .split(/\r?\n/)
  .find((x) => /(^|\/)pebble(-linux-amd64)?$/.test(x));
if (!file) throw Error('Missing Pebble binary');
const read = (file) => readFileSync(new URL(file, import.meta.url), 'utf8');
const script = process.argv.includes('--dns')
  ? read('./dns.sh').replace('# MOCK', () => read('./dns-mock.mjs'))
  : read('./acme.sh');
const upgrade = process.argv.includes('--upgrade');
const result = spawnSync(
  'docker',
  [
    'run',
    '--rm',
    '--pull=never',
    '--network',
    'none',
    '--volume',
    '/var/lib/nginx-auto-ssl',
    ...(upgrade ? ['--env', 'UPGRADE_FROM=0.4.0'] : []),
    '--add-host',
    'one.test:127.0.0.1',
    '--add-host',
    'two.test:127.0.0.1',
    '-i',
    '--entrypoint',
    'sh',
    process.env.TEST_IMAGE || (upgrade ? 'nginx-auto-ssl:upgrade' : 'nginx-auto-ssl:dev'),
    '-c',
    'cat > /tmp/pebble && chmod +x /tmp/pebble && timeout 105 sh -ec "$1"',
    'test',
    script,
  ],
  { input: tar('-xzOf', '-', file), stdio: ['pipe', 'inherit', 'inherit'] },
);
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
