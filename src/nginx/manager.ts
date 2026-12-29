import { existsSync, globSync, statSync, readFileSync, rmSync } from 'node:fs';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { request } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Config } from '../config.js';
import { runtime, root, atomic, digest, read, errorText, type Pin } from '../storage.js';
import { modules } from '../modules.js';
import { readTree, tlsFiles, type Directive } from './parser.js';
import { plan } from './generate.js';

const work = runtime + '/nginx.conf';
const backup = root + '/_config/last-known-good/';
const probe = runtime + '/generation.sock';
const sources = [
  '/config/**/*',
  '/certificates/**/*',
  '/etc/nginx/conf.d/**/*',
  '/etc/nginx/nginx.conf',
];
const tracks = new Set<string>();
let activeTls = new Set<string>();
export function signature() {
  const list = new Set([...sources, ...tracks].flatMap((p) => globSync(p)));
  for (const path of activeTls) list.add(path);
  return fileSignature(list);
}
function fileSignature(list: Set<string>) {
  return digest(
    [...list]
      .sort()
      .map((path) => {
        try {
          const s = statSync(path);
          return path + (s.isFile() ? digest(readFileSync(path)) : '');
        } catch {
          return path + 'missing';
        }
      })
      .join('\n'),
  );
}
export interface Snapshot {
  tree: Directive[];
  yaml: string;
  certificates?: Record<string, Pin>;
}
export function compile() {
  modules(false);
  const yaml = '/config/nginx-auto-ssl.yaml';
  const supplied = existsSync('/config/nginx.conf');
  const builtin =
    !supplied && read('/etc/nginx/nginx.conf') === read('/opt/nginx-auto-ssl/original.conf');
  const file = supplied
    ? '/config/nginx.conf'
    : builtin
      ? '/opt/nginx-auto-ssl/nginx.conf'
      : '/etc/nginx/nginx.conf';
  const prefix = builtin
    ? existsSync('/config/conf.d') || existsSync('/config/stream.d')
      ? '/config'
      : '/etc/nginx'
    : dirname(file);
  tracks.clear();
  const tree = readTree(file, prefix, tracks);
  if (!tracks.has('/config/modules.d/*.conf') && existsSync('/config/modules.d')) {
    for (const path of globSync('/config/modules.d/*.conf').sort().reverse())
      if (!tracks.has(path)) tree.unshift(...readTree(path, prefix, tracks));
  }
  for (const path of tlsFiles(tree)) tracks.add(path);
  return { tree, yaml: existsSync(yaml) ? read(yaml) : '' };
}
export function prepare(snapshot: Snapshot, warn: (s: string) => void) {
  const config = new Config(snapshot.yaml);
  const render = plan(snapshot.tree, config, warn);
  return { config, render };
}
export function lastGood(): Snapshot {
  return JSON.parse(read(backup + 'sources.json'));
}
export function saveGood(raw: string, snapshot: Snapshot) {
  for (const [file, value] of [
    ['nginx.conf', raw],
    ['sources.json', JSON.stringify(snapshot)],
  ]) {
    if (!existsSync(backup + file) || read(backup + file) !== value) atomic(backup + file, value);
  }
}

async function generation() {
  return new Promise<string>((resolve) => {
    const r = request({ socketPath: probe, path: '/', timeout: 500, agent: false }, (res) => {
      let text = '';
      res
        .on('data', (v) => (text += v))
        .on('end', () => resolve(text))
        .on('aborted', () => resolve(''));
    });
    r.on('error', () => resolve(''))
      .on('timeout', () => r.destroy())
      .end();
  });
}
export class Nginx {
  child?: ChildProcess;
  private current = '';
  private currentId = '';
  private currentHash = '';
  stopping = false;
  constructor(private died: () => void) {}
  private args(file: string) {
    return ['-p', '/etc/nginx/', '-c', file, '-g', 'daemon off;'];
  }
  private test(content: string) {
    const temp = work + '.test';
    atomic(temp, content);
    // nginx opens /dev/stdout and /dev/stderr itself. Node's socketpair pipes cannot be reopened.
    try {
      execFileSync('nginx', ['-t', '-q', ...this.args(temp)], { stdio: 'inherit', timeout: 10000 });
    } finally {
      rmSync(temp, { force: true });
    }
  }
  private async confirm(id: string) {
    for (let i = 0; i < 60; i++) {
      await delay(50);
      if (!this.child || this.stopping) return false;
      if ((await generation()) === id) return true;
    }
    return false;
  }
  async apply(raw: string, snapshot: Snapshot, testOnly = false, forceReload = false) {
    const files = tlsFiles(snapshot.tree);
    const hash = digest(raw + fileSignature(files));
    if (!testOnly && !forceReload && hash === this.currentHash && this.child) return;
    // Even an explicit reload of identical input must be confirmed by new workers.
    const id = randomUUID();
    const marker = `server { listen unix:${probe}; access_log off; location / { return 200 "${id}"; } }\n`;
    const content = snapshot.tree.some((node) => node.words[0] === 'http')
      ? raw.replace(/^http \{\n/m, (match) => match + marker)
      : raw + 'http {\n' + marker + '}\n';
    this.test(content);
    if (testOnly) return;
    const previous = this.current;
    atomic(work, content);
    if (!this.child) {
      this.child = spawn('nginx', this.args(work), { stdio: 'inherit' });
      this.child.once('error', (e) => console.error(errorText(e)));
      this.child.once('exit', () => {
        this.child = undefined;
        if (!this.stopping) this.died();
      });
    } else this.child.kill('SIGHUP');
    if (!(await this.confirm(id))) {
      if (previous) {
        atomic(work, previous);
        this.child?.kill('SIGHUP');
      }
      throw Error('NGINX did not activate candidate');
    }
    this.current = content;
    this.currentId = id;
    this.currentHash = hash;
    activeTls = files;
  }
  async healthy() {
    return !!this.child && !this.stopping && !!this.currentId && (await generation()) === this.currentId;
  }
  async stop() {
    this.stopping = true;
    if (!this.child) return;
    const worker = this.child;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => worker.kill('SIGTERM'), 20000);
      worker.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
      worker.kill('SIGQUIT');
    });
  }
}
