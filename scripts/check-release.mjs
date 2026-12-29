import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const read = (file) => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const { name, version } = JSON.parse(read('package.json'));
const lock = JSON.parse(read('package-lock.json'));
const tag = 'v' + version;

assert.match(version, /^\d+\.\d+\.\d+$/);
assert.equal(process.argv[2], tag, 'Expected release tag ' + tag);
assert.equal(lock.version, version);
assert.equal(lock.packages[''].version, version);
assert.ok(
  read('CHANGELOG.md')
    .split(/\r?\n/)
    .includes('## ' + tag),
  'Missing release notes for ' + tag,
);
const cli = execFileSync(process.execPath, ['dist/index.js', '--version'], { encoding: 'utf8' });
assert.equal(cli.trim(), name + ' ' + version);
console.log(name + ' ' + tag + ' checks passed');
