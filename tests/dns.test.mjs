import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { Config } from '../dist/config.js';
import { plan } from '../dist/nginx/generate.js';
import { parseNginx } from '../dist/nginx/parser.js';
import { credentials, provider } from '../dist/provider.js';
import { update } from '../dist/beget.js';
import { Scheduler } from '../dist/acme.js';
import { DnsJobs, propagated } from '../dist/dns.js';
import { Resolver } from 'node:dns/promises';

const yaml = `
dns_providers:
  beget:
    propagation_timeout: 6h
    propagation_interval: 1m
  work:
    type: beget
    login: tester
    password: \${TEST_PASSWORD}
groups:
  web:
    ssl: letsencrypt
    challenge: dns-01
    dns_provider: beget
    domains: [example.test, "*.example.test"]
`;
function setup(source = yaml, markers = '') {
  const config = new Config(source);
  const out = plan(
    parseNginx(
      'http { server {\n' + markers + '\nlisten 443 ssl; server_name example.test *.example.test; } }',
    ),
    config,
  )((g) => '/certs/' + g);
  return { out, g: config.groups.get('web') };
}
test('DNS-01 YAML shorthand and aliases, TLS without port 80', () => {
  const { out, g } = setup();
  assert.equal(g.provider.timeout, 21600000);
  assert.equal(g.provider.interval, 60000);
  assert.doesNotMatch(out, /listen 80|acme-challenge/);
  assert.match(out, /ssl_certificate \/certs\/web/);
  assert.equal(
    setup(yaml.replace('dns_provider: beget', 'dns_provider: work')).g.provider.login,
    'tester',
  );
});
test('DNS-01 works from markers alone with safe wildcard redirects', () => {
  const { out, g } = setup(
    '',
    `#@@ ssl auto
#@@ group web
#@@ http redirect
#@@ challenge dns-01
#@@ dns_provider beget`,
  );
  assert.equal(g.provider.timeout, 7200000);
  assert.equal(g.provider.interval, 30000);
  assert.match(out, /listen 80/);
  assert.match(out, /\[\.\]example\[\.\]test\$/);
  assert.doesNotMatch(out, /acme-challenge|https:\/\/\*/);
});
test('invalid provider settings, wildcards and different shared policies fail closed', () => {
  for (const [a, b] of [
    ['6h', '0s'],
    ['1m', '1'],
    ['6h', '-1h'],
    ['type: beget', 'type: other'],
    ['type: beget', ''],
    ['dns_provider: beget', 'dns_provider: unknown'],
    ['dns_provider: beget', ''],
    ['challenge: dns-01', 'challenge: http-01'],
    ['*.example.test', 'x.*.example.test'],
    ['ssl: letsencrypt', 'ssl: external'],
    ['${TEST_PASSWORD}', 'literal-secret'],
    ['"*.example.test"', '{"*.example.test": {dns_provider: work}}'],
  ])
    assert.throws(
      () => setup(yaml.replace(a, b)),
      (e) => !e.message.includes('literal-secret'),
      b,
    );
});
const fqdn = '_acme-challenge.example.test';
const target = () => ({ fqdn, values: ['existing', 'new'], owned: [] });
const entry = (value, priority = 10) => ({ value, priority });
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'dns-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  process.env.TEST_PASSWORD = 'private-value';
  const g = setup(yaml.replace('dns_provider: beget', 'dns_provider: work')).g;
  const result = {
    fqdn,
    is_under_control: 1,
    is_beget_dns: 1,
    set_type: 1,
    records: {
      DNS: [entry('ns.example.test')],
      A: [entry('192.0.2.1', '0')],
      MX: [entry('mail.example.test')],
      TXT: [entry('existing')],
    },
  };
  const writes = [];
  t.mock.method(globalThis, 'fetch', async (url, { body }) => {
    const { records } = JSON.parse(body.get('input_data'));
    if (records) {
      writes.push(records);
      result.records = records;
    }
    return Response.json({
      status: 'success',
      answer: { status: 'success', result: records ? true : result },
    });
  });
  return { dir, g, result, writes };
}
test('read-modify-write preserves A, MX, pre-existing and newly added TXT', async (t) => {
  const { g, result, writes } = fixture(t);
  const record = target();
  await update(g.provider, record, false, () => assert.deepEqual(record.owned, ['new']));
  await update(g.provider, record, false, () => assert.fail());
  result.records.TXT.push(entry('added later', 30));
  await update(g.provider, record, true, () => assert.fail());
  assert.equal(writes.length, 2);
  assert.deepEqual(result.records, {
    A: [entry('192.0.2.1', '0')],
    MX: [entry('mail.example.test')],
    TXT: [entry('existing'), entry('added later', 30)],
  });
});
test('unsupported DNS sets and full TXT lists never trigger changes', async (t) => {
  const { g, result, writes } = fixture(t);
  for (const change of [
    { set_type: 3 },
    { set_type: 2 },
    { is_under_control: 0 },
    { is_beget_dns: 0 },
    { fqdn: 'other.test' },
    { records: { AAAA: [entry('::1')] } },
    { records: { TXT: [null] } },
    { records: { TXT: Array(10).fill(entry('old')) } },
  ]) {
    const before = { ...result };
    Object.assign(result, change);
    await assert.rejects(
      update(g.provider, target(), false, () => assert.fail()),
      /Beget/,
    );
    Object.assign(result, before);
  }
  assert.equal(writes.length, 0);
});
test('API errors omit credentials and response text', async (t) => {
  const { g } = fixture(t);
  assert.equal(credentials(g.provider).passwd, 'private-value');
  globalThis.fetch.mock.mockImplementation(async () =>
    Response.json({ status: 'error', error_code: 'AUTH_ERROR', error_text: 'private-value' }),
  );
  await assert.rejects(
    update(g.provider, target(), false, () => assert.fail()),
    (e) => e.message.includes('authentication') && !e.message.includes('private-value'),
  );
  assert.throws(() => provider('beget', { password: '${TEST_PASSWORD}', password_file: '/tmp/key' }));
});
test('timeout honours CA expiry, survives restart and schedules cleanup and backoff', async (t) => {
  const { dir, g, writes } = fixture(t);
  const jobs = new DnsJobs(dir);
  const until = Date.now() + 60000;
  jobs.begin(g, 'order', until, [target()]);
  await setImmediate();
  assert.equal(jobs.get('web').phase, 'wait');
  assert.equal(jobs.get('web').deadline, until);
  assert.doesNotMatch(readFileSync(join(dir, 'dns', 'web.json'), 'utf8'), /private-value/);
  const scheduler = new Scheduler(dir, () => assert.fail());
  t.mock.method(Date, 'now', () => until + 1);
  assert.equal(scheduler.dns.advance(new Map([['web', { g }]])), true);
  await assert.rejects(scheduler.run(g, {}), /propagation timeout/);
  await setImmediate();
  assert.equal(writes.length, 2);
  assert.equal(scheduler.dns.get('web'), undefined);
  assert.equal(scheduler.wait(g).reason, 'backoff');
});
test('removed group recovers cleanup after failed API request and restart', async (t) => {
  const { dir, g, writes } = fixture(t);
  const jobs = new DnsJobs(dir);
  jobs.begin(g, 'order', Infinity, [target()]);
  await setImmediate();
  globalThis.fetch.mock.mockImplementationOnce(async () => {
    throw Error('offline');
  });
  jobs.advance(new Map());
  await setImmediate();
  assert.equal(jobs.status('web').dns_cleanup_pending, true);
  const restarted = new DnsJobs(dir);
  restarted.advance(new Map());
  await setImmediate();
  assert.equal(writes.length, 2);
  assert.equal(restarted.get('web'), undefined);
});

test('waiting more than five minutes does not repeat publication or reset the deadline', async (t) => {
  const { dir, g, writes } = fixture(t);
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const groups = new Map([['web', { g }]]);
  const jobs = new DnsJobs(dir, async () => false);
  jobs.begin(g, 'order', Infinity, [target()]);
  await setImmediate();
  assert.equal(jobs.get('web').next, now + 10000);
  now += 3600000;
  assert.equal(jobs.advance(groups), false);
  await setImmediate();
  assert.equal(jobs.status('web').dns_wait_seconds, 3600);
  assert.equal(jobs.get('web').next, now + 30000);
  const resumed = new DnsJobs(dir, async () => true);
  now += 30000;
  resumed.advance(groups);
  await setImmediate();
  assert.equal(resumed.result('web'), true);
  assert.equal(writes.length, 1);
});

test('all authoritative servers and at least one recursive resolver must see every value', async (t) => {
  const answers = new Map();
  t.mock.method(Resolver.prototype, 'resolveNs', async (name) =>
    name === 'example.test' ? ['a', 'b'] : [],
  );
  t.mock.method(Resolver.prototype, 'resolve4', async (name) => [
    name === 'a' ? '192.0.2.1' : '192.0.2.2',
  ]);
  t.mock.method(Resolver.prototype, 'resolveTxt', async function () {
    return answers.get(this.getServers()[0]) ?? [['existing']];
  });
  const values = [['exis', 'ting'], ['new']];
  const record = { ...target(), fqdn: '_acme-challenge.api.example.test' };
  answers.set('192.0.2.1', values);
  answers.set('1.1.1.1', values);
  assert.equal(await propagated(record), false);
  answers.delete('1.1.1.1');
  answers.set('192.0.2.2', values);
  assert.equal(await propagated(record), false);
  answers.set('8.8.8.8', values);
  assert.equal(await propagated(record), true);
});
