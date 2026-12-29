import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { parse } from 'yaml';
import { mapping } from './config.js';
import { read } from './storage.js';

export function modules(install: boolean) {
  const manifest = '/config/modules.d/packages.yaml';
  if (!existsSync(manifest)) return;
  const obj = mapping(parse(read(manifest)), manifest);
  if (Object.keys(obj).length !== 1 || !Array.isArray(obj.packages))
    throw Error('Expected packages array in ' + manifest);
  const packages: string[] = [];
  const env = process.env;
  for (const name of new Set(obj.packages)) {
    if (!['geoip', 'image-filter', 'xslt', 'njs'].includes(name))
      throw Error('Unsupported module ' + name);
    const pkg = 'nginx-module-' + name;
    try {
      execFileSync('apk', ['info', '-e', pkg], { stdio: 'ignore' });
      continue;
    } catch {}
    if (!install) throw Error('Restart to install ' + pkg);
    const nginx = env.NGINX_VERSION;
    const tag =
      name === 'njs'
        ? nginx + '.' + env.NJS_VERSION + '-r' + env.NJS_RELEASE
        : nginx + '-r' + env.DYNPKG_RELEASE;
    packages.push(pkg + '=' + tag);
  }
  if (!packages.length) return;
  const version = read('/etc/alpine-release').split('.').slice(0, 2).join('.');
  execFileSync(
    'apk',
    ['add', '--no-cache', '-X', 'https://nginx.org/packages/alpine/v' + version + '/main', ...packages],
    { stdio: 'inherit', timeout: 120000 },
  );
}
