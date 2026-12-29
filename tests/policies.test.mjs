import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Config } from '../dist/config.js';
import { parseNginx, readTree, render, tlsFiles } from '../dist/nginx/parser.js';
import { plan } from '../dist/nginx/generate.js';

test('include glob, variables and cycle detection', () => {
  const dir = mkdtempSync(join(tmpdir(), 'nginx-'));
  try {
    mkdirSync(join(dir, 'conf.d'));
    const main = join(dir, 'nginx.conf'),
      inc = join(dir, 'conf.d/site.conf');
    writeFileSync(main, 'events {} http {include conf.d/*.conf;}');
    writeFileSync(inc, 'server {listen 80; return 200 ${host};}');
    assert.ok(render(readTree(main, dir)).includes('return 200 ${host};'));
    writeFileSync(inc, 'include nginx.conf;');
    assert.throws(() => readTree(main, dir), /Recursive/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
function server(body, names = 'one.test') {
  return parseNginx('http {server {server_name ' + names + '; ' + body + ' }}');
}
test('manual PEM dependencies include static paths and omit dynamic and inline keys', () => {
  const tree = parseNginx(`http {
    ssl_trusted_certificate "/keys/issuer.pem";
    server {
      ssl_certificate /keys/site.pem;
      ssl_certificate_key /keys/site.key;
      ssl_certificate /keys/$host.crt;
      ssl_certificate_key data:$key;
    }
  }`);
  assert.deepEqual([...tlsFiles(tree)], ['/keys/issuer.pem', '/keys/site.pem', '/keys/site.key']);
});
test('overlapping groups with explicit selection', () => {
  const config = new Config(
    'defaults: {ssl: self-signed}\ngroups: {first: {domains: [one.test]}, second: {domains: [one.test, two.test]}}',
  );
  const output = plan(server('#@@ group second\n listen 443 ssl;'), config)((name) => '/certs/' + name);
  assert.match(output, /ssl_certificate \/certs\/second\//);
  assert.equal(config.groups.size, 2);
});
test('manual HTTPS receives only missing HTTP redirect', () => {
  const config = new Config('defaults: {http: redirect}');
  const out = plan(
    server('listen 443 ssl; ssl_certificate /x; ssl_certificate_key /y;'),
    config,
  )(() => assert.fail());
  assert.match(out, /listen 80;/);
  assert.match(out, /return 308 https:\/\/one.test\$request_uri;/);
  assert.equal(config.groups.size, 0);
});
test('keep existing names on the previous certificate during a SAN change', () => {
  const config = new Config('groups: {both: {ssl: auto, domains: [a.test,b.test]}}');
  const out = plan(
    server('listen 443 ssl;', 'a.test b.test'),
    config,
  )((group, host) => (host === 'a.test' ? '/previous' : '/temporary'));
  assert.match(out, /server_name a\.test;\s+ssl_certificate \/previous\//);
  assert.match(out, /server_name b\.test;\s+ssl_certificate \/temporary\//);
});
test('explicit off and wildcard names do not create orders', () => {
  const config = new Config('defaults: {ssl: auto, https: generate}');
  const tree = parseNginx(
    'http { server { listen 80; server_name *.test _; } server { #@@ ssl off\n listen 80; server_name a.test; } }',
  );
  const out = plan(tree, config, () => {})(() => assert.fail());
  assert.doesNotMatch(out, /ssl_certificate|challenge/);
  assert.equal(config.groups.size, 0);
});
test('do not generate a looping redirect or rewrite a nonstandard listener', () => {
  const settings = 'defaults: {ssl: self-signed, https: generate}';
  assert.throws(
    () => plan(server('listen 80; return 301 https://a.test;'), new Config(settings))(() => '/x'),
    /loop/,
  );
  const out = plan(server('listen 8080;'), new Config(settings))(() => assert.fail());
  assert.doesNotMatch(out, /443/);
});
