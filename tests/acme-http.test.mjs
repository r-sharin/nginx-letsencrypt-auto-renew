import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import acme from 'acme-client';
import { Scheduler, newOrder, retryAfter } from '../dist/acme.js';
import { ariDeadline, AlreadyReplaced } from '../dist/acme-http.js';

const temp = mkdtempSync(join(tmpdir(), 'acme-http-'));
test.after(() => rmSync(temp, { recursive: true, force: true }));
const g = { name: 'web', ssl: 'letsencrypt', domains: ['www.example.test'], renew: '20%' };
const other = { ...g, name: 'other', domains: ['other.test'] };
const sibling = { ...g, name: 'sibling', domains: ['api.example.test'] };
const active = { source: 'self-signed' };
const fresh = { source: 'letsencrypt', cert: { validToDate: new Date(Date.now() + 86400000) } };

function respond(status, data, after = '3600') {
  return acme.axios.post('https://ca.invalid/order', null, {
    validateStatus: null,
    adapter: async (config) => ({ config, status, headers: { 'retry-after': after }, data }),
  });
}

test('reject HTTP before network I/O and reject downgrades on redirects', async () => {
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', "import './dist/acme.js'"], {
    env: { ...process.env, ACME_DIRECTORY_URL: 'http://ca.invalid/dir' },
    encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /must use HTTPS/);
  let called = false;
  await assert.rejects(
    acme.axios.get('http://ari.invalid/info', {
      adapter: () => {
        called = true;
      },
    }),
    /HTTPS/,
  );
  assert.equal(called, false);
  assert.throws(() => acme.axios.defaults.beforeRedirect({ href: 'http://ca.invalid/' }), /HTTPS/);
  acme.axios.defaults.beforeRedirect({ href: 'https://ca.invalid/' });
});

test('empty Compose override preserves staging and production directories', () => {
  for (const [staging, mode] of [
    ['true', 'staging'],
    ['false', 'production'],
  ]) {
    const result = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        "import {mode} from './dist/storage.js'; import {directoryUrl} from './dist/acme-http.js'; console.log(mode, directoryUrl)",
      ],
      { env: { ...process.env, ACME_STAGING: staging, ACME_DIRECTORY_URL: '' }, encoding: 'utf8' },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), mode + ' ' + acme.directory.letsencrypt[mode]);
  }
});

test('ARI bounds are independent of ACME order restrictions', () => {
  const now = Date.now();
  assert.equal(ariDeadline(now + 1000, now), now + 60000);
  assert.equal(ariDeadline(0, now), now + 6 * 3600000);
  assert.equal(ariDeadline(retryAfter('31536000', now), now), now + 86400000);
  assert.equal(retryAfter('31536000', now), now + 31536000000);
  assert.equal(retryAfter('9'.repeat(1000), now), 0);
});

for (const [status, problem, scope] of [
  [503, { detail: 'busy' }, 'account'],
  [429, { detail: 'too many new orders for this account' }, 'account'],
  [
    429,
    { detail: 'too many certificates (50) already issued for "example.test" in the last 168h' },
    'domain',
  ],
  [429, { subproblems: [{ identifier: { type: 'dns', value: 'example.test' } }] }, 'domain'],
  [429, { detail: 'too many certificates for this exact set of identifiers' }, 'set'],
])
  test(
    'persistent ' + status + ' ' + scope + ' pause: ' + (problem.detail ?? 'subproblem'),
    async () => {
      const dir = mkdtempSync(join(temp, 'limit-'));
      const scheduler = new Scheduler(dir, () => respond(status, problem));
      await assert.rejects(scheduler.run(g, active), /ACME HTTP/);
      let calls = 0;
      const restarted = new Scheduler(dir, async () => {
        calls++;
        return fresh;
      });
      const alias = { ...g, name: 'alias' };
      assert.equal(restarted.wait(alias).reason, 'retry_after_' + scope);
      await assert.rejects(restarted.run(alias, active, true), /Retry-After/);
      assert.equal(await restarted.run(alias, active), false);
      assert.equal(calls, 0);
      assert.equal(await restarted.run(sibling, active), scope === 'set');
      assert.equal(await restarted.run(other, active), scope !== 'account');
      assert.equal(restarted.wait(alias, Date.now() + 7200000), undefined);
    },
  );

test('0.3.2 group retries retain local scope', () => {
  const dir = mkdtempSync(join(temp, 'old-'));
  const until = Date.now() + 60000;
  writeFileSync(
    join(dir, 'retries.json'),
    JSON.stringify({
      web: { not_before: until, next_attempt: until, attempts: 1, last_error: 'slow down' },
    }),
  );
  const scheduler = new Scheduler(dir);
  assert.equal(scheduler.wait(g).reason, 'retry_after_group');
  assert.equal(scheduler.wait(sibling), undefined);
});

const conflict = { type: 'urn:ietf:params:acme:error:alreadyReplaced' };
test('only an exact 409 permits a single fallback, remembered for that predecessor', async () => {
  const dir = join(temp, 'conflict');
  const sent = [];
  const client = {
    async createOrder(payload) {
      sent.push(payload.replaces);
      if (payload.replaces === 'old') return respond(409, conflict, '');
      if (sent.length === 2) throw Error('unavailable');
      return { status: 'pending' };
    },
  };
  await assert.rejects(newOrder(client, g, 'old', dir), /unavailable/);
  await newOrder(client, g, 'old', dir);
  await newOrder(client, g, 'fresh', dir);
  assert.deepEqual(sent, ['old', undefined, undefined, 'fresh']);
  for (const [status, data] of [
    [400, conflict],
    [409, { detail: 'alreadyReplaced' }],
  ]) {
    let count = 0;
    await newOrder(
      {
        createOrder() {
          count++;
          return respond(status, data);
        },
      },
      g,
      'other',
      dir,
    );
    assert.equal(count, 1);
  }
  await assert.rejects(
    newOrder(
      {
        createOrder() {
          return respond(409, conflict);
        },
      },
      g,
      'limited',
      dir,
    ),
    (e) => e instanceof AlreadyReplaced && e.until > Date.now(),
  );
});
