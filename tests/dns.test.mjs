import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { Config } from '../dist/config.js';
import { plan } from '../dist/nginx/generate.js';
import { parseNginx } from '../dist/nginx/parser.js';
import { credentials, provider } from '../dist/provider.js';
import { checkBeget, update } from '../dist/beget.js';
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
test('Beget subdomains use parent flags and typed records for publication and cleanup', async (t) => {
  const { g } = fixture(t);
  const zone = { fqdn: 'example.test', is_under_control: true, is_beget_dns: true, set_type: 1 };
  const records = {
    A: [{ address: '192.0.2.1', ttl: 300 }],
    MX: [{ exchange: 'mail.example.test.', preference: 20, ttl: 300 }],
    TXT: [{ txtdata: 'existing', ttl: 300 }],
  };
  const child = {
    fqdn,
    is_subdomain: true,
    is_under_control: false,
    is_beget_dns: false,
    set_type: 1,
    records,
  };
  const writes = [];
  globalThis.fetch.mock.mockImplementation(async (url, { body }) => {
    const input = JSON.parse(body.get('input_data'));
    if (input.records) {
      assert.equal(input.fqdn, fqdn);
      writes.push(input.records);
      records.TXT = input.records.TXT.map(({ value }) => ({ txtdata: value, ttl: 600 }));
    }
    const result = input.records ? true : input.fqdn === fqdn ? child : zone;
    return Response.json({ status: 'success', answer: { status: 'success', result } });
  });
  const record = target();
  await update(g.provider, record, false, () => {});
  await update(g.provider, record, true, () => assert.fail());
  const original = {
    A: [{ ...entry('192.0.2.1'), ttl: 300 }],
    MX: [{ ...entry('mail.example.test.', 20), ttl: 300 }],
    TXT: [{ ...entry('existing'), ttl: 300 }],
  };
  assert.deepEqual(writes, [
    { ...original, TXT: [...original.TXT, entry('new', 20)] },
    { ...original, TXT: [{ ...entry('existing'), ttl: 600 }] },
  ]);
  zone.is_beget_dns = false;
  await assert.rejects(
    update(g.provider, target(), false, () => assert.fail()),
    /DNS is not active/,
  );
  zone.fqdn = 'other.test';
  await assert.rejects(
    checkBeget(g.provider, 'example.test'),
    /Unexpected Beget DNS response for example.test/,
  );
  assert.equal(writes.length, 2);
});
function missingChallenge(t) {
  const { g } = fixture(t);
  const settings = {
    names: [],
    roots: [{ id: '12', fqdn: 'example.test' }],
    zone: { fqdn: 'example.test', set_type: 1, is_under_control: true, is_beget_dns: true },
    calls: [],
    records: { TXT: [entry('existing')] },
    created: '',
  };
  globalThis.fetch.mock.mockImplementation(async (url, { body }) => {
    const method = new URL(url).pathname.slice('/api/'.length);
    const input = JSON.parse(body.get('input_data'));
    settings.calls.push({ method, input });
    const ok = (result) => Response.json({ status: 'success', answer: { status: 'success', result } });
    if (method === 'domain/getSubdomainList') return ok(settings.names);
    if (method === 'domain/getList') return ok(settings.roots);
    if (method === 'domain/addSubdomainVirtual') {
      settings.created = input.subdomain + '.' + settings.zone.fqdn;
      settings.names.push({ fqdn: settings.created });
      return ok(77);
    }
    if (method === 'dns/changeRecords') {
      settings.records = input.records;
      return ok(true);
    }
    if (input.fqdn === settings.zone.fqdn) return ok(settings.zone);
    if (input.fqdn === settings.created)
      return ok({
        fqdn: settings.created,
        set_type: 1,
        is_subdomain: true,
        is_under_control: false,
        is_beget_dns: false,
        records: settings.records,
      });
    if (input.fqdn === settings.alias) return ok({ fqdn: settings.alias, set_type: 3 });
    return Response.json({
      status: 'success',
      answer: { status: 'error', errors: [{ error_code: 'METHOD_FAILED' }] },
    });
  });
  return { p: g.provider, settings };
}

test('create once under the closest domain, even when an intermediate label is absent', async (t) => {
  const { p, settings: s } = missingChallenge(t);
  s.roots.push({ fqdn: 'eu.example.test', id: 23 });
  s.zone.fqdn = 'eu.example.test';
  const record = { ...target(), fqdn: '_acme-challenge.api.eu.example.test' };
  const checkpoints = [];
  await update(p, record, false, () => checkpoints.push([...record.owned]));
  assert.deepEqual(checkpoints, [[], ['new']]);
  assert.deepEqual(s.records.TXT, [entry('existing'), entry('new', 20)]);
  await update(p, record, false, () => assert.fail());
  await update(p, record, true, () => assert.fail());
  assert.deepEqual(s.records.TXT, [entry('existing')]);
  assert.deepEqual(
    s.calls.filter((c) => c.method === 'domain/addSubdomainVirtual').map((c) => c.input),
    [{ domain_id: 23, subdomain: '_acme-challenge.api' }],
  );
  assert.ok(
    s.calls.filter((c) => c.method === 'dns/changeRecords').every((c) => c.input.fqdn === record.fqdn),
  );
});

test('no creation on check, cleanup, ambiguous failure, unsupported zone or cancelled publication', async (t) => {
  const { p, settings: s } = missingChallenge(t);
  await assert.rejects(checkBeget(p, 'example.test'), /METHOD_FAILED/);
  await assert.rejects(
    update(p, { ...target(), owned: ['new'] }, true, () => assert.fail()),
    /METHOD_FAILED/,
  );
  assert.deepEqual(
    s.calls.map((c) => c.method),
    ['dns/getData', 'dns/getData'],
  );
  const publish = () => update(p, target(), false, () => assert.fail());
  s.names = [{ fqdn: fqdn.toUpperCase() + '.' }];
  await assert.rejects(publish(), /METHOD_FAILED/);
  s.names = [{}];
  await assert.rejects(publish(), /Invalid Beget domain list/);
  s.names = [];
  for (const roots of [
    [],
    [{ id: 1, fqdn: 'ample.test' }],
    [{ id: '0', fqdn: 'example.test' }],
    [...s.roots, ...s.roots],
  ]) {
    s.roots = roots;
    await assert.rejects(publish(), /parent zone/);
  }
  s.roots = [{ id: '12', fqdn: 'example.test' }];
  s.zone.is_beget_dns = false;
  await assert.rejects(publish(), /DNS is not active/);
  s.zone.is_beget_dns = true;
  s.alias = 'api.example.test';
  s.names = [{ fqdn: s.alias }];
  await assert.rejects(
    update(p, { ...target(), fqdn: '_acme-challenge.' + s.alias }, false, () => assert.fail()),
    /A\/MX\/TXT/,
  );
  await assert.rejects(
    update(p, target(), false, () => {
      throw Error('cancelled');
    }),
    /cancelled/,
  );
  assert.ok(
    !s.calls.some((c) => ['domain/addSubdomainVirtual', 'dns/changeRecords'].includes(c.method)),
  );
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
test('check-beget reads only the challenge name, even for an HTTP-01 configuration', async (t) => {
  const config = new Config(yaml.split('groups:')[0]);
  const p = config.getProvider('work');
  process.env.TEST_PASSWORD = 'a+$var%=& b';
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const req = new Request(url, options);
    requests.push([req.url, req.method, req.redirect, Object.fromEntries(await req.formData())]);
    return Response.json({
      status: 'success',
      answer: {
        status: 'success',
        result: { fqdn, is_under_control: 1, is_beget_dns: 1, set_type: 1, records: { TXT: [] } },
      },
    });
  });
  await assert.rejects(checkBeget(p, 'bad/name'), /Invalid DNS-01 domain/);
  assert.equal(
    await checkBeget(p, '*.Example.test'),
    'Beget getData ' + fqdn + ': OK (A/MX/TXT, write access not tested)',
  );
  assert.deepEqual(requests, [
    [
      'https://api.beget.com/api/dns/getData',
      'POST',
      'error',
      {
        login: 'tester',
        passwd: 'a+$var%=& b',
        input_format: 'json',
        output_format: 'json',
        input_data: JSON.stringify({ fqdn }),
      },
    ],
  ]);
});
test('Beget secret files preserve spaces and accept a UTF-8 BOM and LF or CRLF', (t) => {
  const { dir } = fixture(t);
  const file = join(dir, 'secret');
  const p = { ...provider('beget', { login: 'tester' }), password_file: file };
  assert.throws(() => credentials(p), /cannot read Beget password file/);
  for (const raw of [' abc ', ' abc \n', '\uFEFF abc \r\n']) {
    writeFileSync(file, raw);
    assert.equal(credentials(p).passwd, ' abc ');
  }
  for (const raw of ['abc\n\n', 'abc\ndef', Buffer.from('\uFEFFabc', 'utf16le')]) {
    writeFileSync(file, raw);
    assert.throws(() => credentials(p), /single UTF-8 line/);
  }
});
test('Beget reports known method errors without exposing response fields', async (t) => {
  const { g } = fixture(t);
  for (const code of ['METHOD_FAILED', 'LIMIT_ERROR', 'INVALID_DATA', 'private-value']) {
    globalThis.fetch.mock.mockImplementation(async () =>
      Response.json({
        status: 'success',
        answer: { status: 'error', errors: [{ error_code: code, error_text: 'private-value' }] },
      }),
    );
    const expected = code === 'private-value' ? 'request rejected' : code;
    await assert.rejects(
      checkBeget(g.provider, 'example.test'),
      (e) => e.message.includes(expected) && !e.message.includes('private-value'),
    );
  }
});
test('a successful Beget read does not imply write access', async (t) => {
  const { g, result } = fixture(t);
  globalThis.fetch.mock.mockImplementation(async (url) =>
    url.endsWith('/getData')
      ? Response.json({ status: 'success', answer: { status: 'success', result } })
      : new Response('private-value', { status: 403 }),
  );
  await checkBeget(g.provider, 'example.test');
  await assert.rejects(
    update(g.provider, target(), false, () => {}),
    {
      message: 'Beget changeRecords ' + fqdn + ': HTTP 403',
    },
  );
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

test('one inaccessible name does not block cleanup, restart retries only unfinished names', async (t) => {
  const { dir, g, result } = fixture(t);
  const other = '_acme-challenge.other.test';
  const records = new Map([
    [fqdn, result.records],
    [other, result.records],
  ]);
  const reads = [];
  let offline = false;
  globalThis.fetch.mock.mockImplementation(async (url, { body }) => {
    const input = JSON.parse(body.get('input_data'));
    if (input.records) records.set(input.fqdn, input.records);
    else {
      reads.push(input.fqdn);
      if (offline && input.fqdn === fqdn) throw Error('offline');
    }
    return Response.json({
      status: 'success',
      answer: {
        status: 'success',
        result: input.records ? true : { ...result, fqdn: input.fqdn, records: records.get(input.fqdn) },
      },
    });
  });
  const jobs = new DnsJobs(dir);
  jobs.begin(g, 'order', Infinity, [target(), { ...target(), fqdn: other }]);
  await setImmediate();
  assert.equal(jobs.get('web').phase, 'wait');
  offline = true;
  jobs.cleanup('web');
  await setImmediate();
  assert.equal(jobs.status('web').dns_cleanup_pending, true);
  assert.deepEqual(records.get(fqdn).TXT, [entry('existing'), entry('new', 20)]);
  assert.deepEqual(records.get(other).TXT, [entry('existing')]);
  offline = false;
  reads.length = 0;
  const restarted = new DnsJobs(dir);
  restarted.advance(new Map());
  await setImmediate();
  assert.deepEqual(reads, [fqdn]);
  assert.deepEqual(records.get(fqdn).TXT, [entry('existing')]);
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
