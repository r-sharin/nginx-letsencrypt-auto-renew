import test from 'node:test';
import assert from 'node:assert/strict';
import { Config } from '../dist/config.js';
import { parseNginx, render } from '../dist/nginx/parser.js';
import { plan } from '../dist/nginx/generate.js';
import { renewAt } from '../dist/storage.js';
import { retryAfter } from '../dist/acme.js';

function run(text, source = '') {
  const conf = new Config(source),
    warn = [];
  const tree = parseNginx(
    'events {} http { ' + text + ' } stream { server { listen 9000 udp; proxy_pass 127.0.0.1:99; } }',
  );
  const out = plan(tree, conf, (msg) => warn.push(msg))((g) => '/certs/' + g);
  return { out, groups: conf.groups, warn };
}
const site =
  'server { listen 80; server_name one.test two.test; location / { proxy_pass http://app; } }';
const defaults = 'defaults: {ssl: auto, https: generate, http: redirect}';
test('manual is a no-op, untouched stream and quoted tokens', () => {
  const raw = site.replace('proxy_pass http://app;', `return 200 "a; #{} host";`);
  const { out, groups } = run(raw);
  assert.equal(groups.size, 0);
  assert.match(out, /listen 9000 udp/);
  assert.match(out, /a; #\{\}/);
  assert.doesNotMatch(out, /ssl_certificate|308/);
  assert.equal(render(parseNginx(out)), out);
});
test('individual certificates, stable redirect, challenge', () => {
  const { out, groups } = run(site, defaults);
  assert.deepEqual([...groups.keys()], ['one.test', 'two.test']);
  assert.equal(out.match(/listen 443 ssl/g).length, 2);
  assert.equal(out.match(/return 308/g).length, 2);
  assert.match(out, /\.well-known\/acme-challenge/);
});
test('shared group, mixed domain settings and shorthand', () => {
  const yaml =
    defaults +
    `
groups:
  website:
    domains:
      - one.test
      - two.test:
          http: manual
  three.test: {ssl: external}
`;
  const { out, groups } = run(site, yaml);
  assert.deepEqual(groups.get('website').domains, ['one.test', 'two.test']);
  assert.equal(out.match(/return 308/g).length, 1);
  assert.equal(out.match(/proxy_pass http:/g).length, 3);
  assert.deepEqual(groups.get('three.test').domains, ['three.test']);
});
test('manual TLS and HTTP coexist, no inferred redirect', () => {
  const { out } = run(site + 'server { listen 443 ssl; server_name one.test two.test; }', defaults);
  assert.doesNotMatch(out, /return 308/);
  assert.match(out, /proxy_pass http:/);
});
test('redirect without HTTPS is ignored with warning', () => {
  const { out, warn } = run(site, 'defaults: {http: redirect}');
  assert.equal(warn.length, 2);
  assert.doesNotMatch(out, /308/);
});
test('annotations and IPv6', () => {
  const { out, groups } = run(`server {
 # comment
 #@@ ssl auto
 #@@ group web
 #@@ https generate
 #@@ domain two.test http redirect
 listen [::]:80; server_name two.test one.test;
 location / { return 200; }
 }`);
  assert.match(out, /listen \[::\]:443 ssl/);
  assert.deepEqual(groups.get('web').domains, ['one.test', 'two.test']);
  assert.equal(out.match(/return 308/g).length, 1);
});
test('reject malformed settings, group paths and broken syntax', () => {
  for (const y of [
    'groups: {../bad: {}}',
    'defaults: {renew: 101%}',
    'defaults: {renew: 99.9999999999999999%}',
    'groups: {bad: {}}',
    'defaults: {foo: bar}',
  ])
    assert.throws(() => run(site, y));
  assert.throws(() => run('server { #@@ ssl typo\n listen 80; }'));
  assert.throws(() => run('server { listen 80;'));
  assert.throws(() => run(site, 'groups: {a: {domains: [one.test]}, b: {domains: [one.test]}}'));
});
test('percentage, auto and retry deadlines', () => {
  const cert = (days) => ({ validFromDate: new Date(0), validToDate: new Date(86400000 * days) });
  assert.equal(renewAt(cert(90), 'auto'), 86400000 * 60);
  assert.equal(renewAt(cert(6), 'auto'), 86400000 * 3);
  assert.equal(renewAt(cert(45), '20%'), 86400000 * 36);
  assert.equal(retryAfter('60', 1000), 61000);
  assert.equal(retryAfter('Thu, 01 Jan 1970 00:01:00 GMT'), 60000);
});
