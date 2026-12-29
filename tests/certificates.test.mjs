import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import acme from 'acme-client';
import {
  X509CertificateGenerator,
  SubjectAlternativeNameExtension,
  AuthorityKeyIdentifierExtension,
} from '@peculiar/x509';
import { preferredCertificate, check, covers, renewAt } from '../dist/storage.js';
import { certificateId, Scheduler } from '../dist/acme.js';

const hour = 3600000,
  day = 24 * hour;
const now = Date.UTC(2026, 0, 1);
const g = { name: 'web', domains: ['one.test', 'two.test'], ssl: 'auto', renew: 'auto' };
const tempState = mkdtempSync(join(tmpdir(), 'auto-ssl-'));
test.after(() => rmSync(tempState, { recursive: true, force: true }));
async function make(source, until, domains = g.domains) {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const cert = await X509CertificateGenerator.createSelfSigned({
    keys,
    name: 'CN=unlisted.test',
    serialNumber: '0087654321',
    notBefore: new Date(now - 20 * day),
    notAfter: new Date(until),
    extensions: [
      new SubjectAlternativeNameExtension(domains.map((value) => ({ type: 'dns', value }))),
      await AuthorityKeyIdentifierExtension.create(keys.publicKey),
    ],
  });
  const key = createPrivateKey({
    key: Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey)),
    format: 'der',
    type: 'pkcs8',
  }).export({ format: 'pem', type: 'pkcs8' });
  const pair = { chain: cert.toString('pem'), key };
  return { source, cert: check(pair, domains, now - 10 * day), pair };
}

const external = await make('external', now + 10 * day);
const renewed = await make('external', now + 100 * day);
const le = await make('letsencrypt', now + 70 * day);
test('auto handover keeps the working pair until the last hour and accepts an updated external pair', () => {
  const end = external.cert.validToDate.getTime();
  assert.equal(preferredCertificate(g, external, le, end - hour - 1), external);
  assert.equal(preferredCertificate(g, external, le, end - hour), le);
  assert.equal(preferredCertificate(g, external, le, end + 1), le);
  assert.equal(preferredCertificate(g, renewed, le, end + 2), renewed);
  assert.equal(preferredCertificate(g, external, undefined, end + 2), external);
  assert.equal(preferredCertificate(g, undefined, undefined, now), undefined);
});
test('external never falls back to another source, even on expiry', () => {
  const only = { ...g, ssl: 'external' };
  assert.equal(preferredCertificate(only, external, le, now + 11 * day), external);
  assert.throws(() => preferredCertificate(only, undefined, le, now), /Missing/);
  assert.equal(preferredCertificate({ ...g, ssl: 'letsencrypt' }, external, le, now), le);
});
test('reject invalid PEM, mismatched key, future validity and missing SAN including CN-only matches', () => {
  assert.throws(
    () => check({ ...external.pair, key: le.pair.key }, g.domains, now),
    /Key does not match/,
  );
  assert.throws(() => check({ ...external.pair, chain: 'not PEM' }, g.domains, now), /Invalid PEM/);
  assert.throws(() => check(external.pair, ['unlisted.test'], now), /SAN/);
  assert.throws(() => check(external.pair, g.domains, now - 24 * day), /not yet valid/);
  assert.equal(covers(le, { ...g, domains: ['three.test'] }), false);
});
test('ARI identifier preserves DER sign padding and earlier renewal wins', () => {
  assert.match(certificateId(le.cert), /^[a-zA-Z0-9_-]+\.AIdlQyE$/);
  const scheduler = new Scheduler(tempState);
  const deadline = renewAt(le.cert, 'auto');
  scheduler.ari.web = { fingerprint: le.cert.fingerprint256, at: deadline + day };
  assert.equal(scheduler.next(g, le, now), deadline);
  scheduler.ari.web.at = deadline - day;
  assert.equal(scheduler.next(g, le, now), deadline - day);
  assert.equal(scheduler.next({ ...g, renew: '20%' }, le, now), renewAt(le.cert, '20%'));
});
test('SAN removal triggers replacement, order of names is irrelevant', () => {
  const scheduler = new Scheduler(tempState);
  assert.equal(scheduler.next({ ...g, domains: ['two.test'] }, le, now), 0);
  assert.equal(
    scheduler.next({ ...g, domains: ['two.test', 'one.test'] }, le, now),
    renewAt(le.cert, 'auto'),
  );
});
test('percentage renewals use a stable safety interval after a backdated issuance', () => {
  const policy = { ...g, renew: '99.99%' };
  const fresh = { ...le, createdAt: now };
  assert.ok(renewAt(le.cert, policy.renew) < now);
  const scheduler = new Scheduler(tempState);
  assert.equal(scheduler.next(policy, fresh, now), now + hour);
  assert.equal(new Scheduler(tempState).next(policy, fresh, now + hour), now + hour);
  assert.equal(scheduler.next({ ...policy, domains: ['one.test'] }, fresh, now), 0);
  assert.equal(scheduler.next({ ...g, renew: '20%' }, fresh, now), renewAt(le.cert, '20%'));
  const short = { validFromDate: new Date(now - hour), validToDate: new Date(now + 120000) };
  assert.equal(renewAt(short, policy.renew, now), now + 12000);
});
test('avoid ordering a new replacement while the next certificate is already available', () => {
  const scheduler = new Scheduler(tempState);
  assert.equal(scheduler.next(g, external, now, le), renewAt(le.cert, 'auto'));
  assert.equal(scheduler.next(g, renewed, now, le), now + 86 * day);
});

test('retry state survives restart, delays failing groups independently and clears on success', async () => {
  const active = { ...le, source: 'self-signed' };
  const group = { ...g, renew: '20%' };
  const dir = join(tempState, 'backoff');
  let calls = 0;
  const failed = async () => {
    calls++;
    throw Error('DNS unavailable');
  };
  const before = Date.now();
  await assert.rejects(new Scheduler(dir, failed).run(group, active), /DNS unavailable/);
  const restored = new Scheduler(dir, failed);
  assert.equal(restored.retries.web.attempts, 1);
  assert.ok(restored.retries.web.next_attempt >= before + 60000);
  assert.equal(await restored.run(group, active), false);
  assert.equal(calls, 1);
  const other = new Scheduler(dir, async () => le);
  assert.equal(await other.run({ ...group, name: 'other' }, active), true);
  await assert.rejects(restored.run(group, active, true), /DNS unavailable/);
  assert.ok(restored.retries.web.next_attempt >= before + 600000);
  assert.equal(await new Scheduler(dir, async () => le).run(group, active, true), true);
  assert.equal(new Scheduler(dir, failed).retries.web, undefined);
});

test('429 persists Retry-After even across a forced manual request', async () => {
  const dir = join(tempState, 'limited');
  const fakeOrder = async () => {
    await acme.axios.get('https://ca.invalid/directory', {
      adapter: async (config) => ({
        config,
        status: 429,
        headers: { 'retry-after': '3600' },
        data: { detail: 'slow down' },
      }),
    });
    throw Error('rate limit was ignored');
  };
  const active = { ...le, source: 'self-signed' };
  const before = Date.now();
  await assert.rejects(new Scheduler(dir, fakeOrder).run(g, active), /429/);
  const restarted = new Scheduler(dir, fakeOrder);
  assert.ok(restarted.retries.web.next_attempt >= before + hour);
  await assert.rejects(restarted.run(g, active, true), /Retry-After/);
});

test('ARI throttling survives restart without throttling the order endpoint', async (t) => {
  const dir = join(tempState, 'ari-throttle');
  const original = acme.axios.defaults.adapter;
  t.after(() => {
    acme.axios.defaults.adapter = original;
  });
  let requests = 0;
  acme.axios.defaults.adapter = async (config) => {
    requests++;
    return { config, status: 503, headers: { 'retry-after': '120' }, data: { detail: 'busy' } };
  };
  const current = await make('letsencrypt', Date.now() + day);
  const before = Date.now();
  await new Scheduler(dir).refresh(g, current);
  const s = new Scheduler(dir, async () => current);
  assert.match(s.ari.web.last_error, /503/);
  assert.ok(s.ari.web.next_check >= before + 120000);
  await s.refresh({ ...g, name: 'other' }, current);
  assert.equal(await s.run(g, current, true), true);
  assert.equal(requests, 1);
});

test('reject HTTP renewalInfo supplied by a valid directory', async (t) => {
  const original = acme.axios.defaults.adapter;
  t.after(() => {
    acme.axios.defaults.adapter = original;
  });
  let requests = 0;
  acme.axios.defaults.adapter = async (config) => {
    requests++;
    return { config, status: 200, headers: {}, data: { renewalInfo: 'http://ari.invalid/info' } };
  };
  const s = new Scheduler(join(tempState, 'ari-http'));
  await s.refresh(g, await make('letsencrypt', Date.now() + day));
  assert.equal(requests, 1);
  assert.match(s.ari.web.last_error, /HTTPS/);
  assert.equal(s.ari.web.at, undefined);
});
