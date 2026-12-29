import { readFileSync, globSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

export interface Directive {
  words: string[];
  body?: Directive[];
}
export const named = (nodes: Directive[], key: string) => nodes.filter((x) => x.words[0] === key);
export const literal = (word: string) => word.replace(/^(['"])(.*)\1$/, '$2');

// Preserve NGINX token spelling. Braces and '#' in quoted values are data.
export function parseNginx(text: string, file = 'nginx.conf'): Directive[] {
  const root: Directive[] = [],
    stack = [root];
  let words: string[] = [],
    token = '',
    quote = '';
  const finish = () => {
    if (token) {
      words.push(token);
      token = '';
    }
  };
  const fail = (i: number) => {
    throw Error(file + ':' + text.slice(0, i).split('\n').length + ': incomplete NGINX directive');
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const current = stack.at(-1)!;
    if (c === '\\') {
      if (i === text.length - 1) fail(i);
      token += c + text[++i];
      continue;
    }
    if (quote) {
      token += c;
      if (c === quote) quote = '';
      continue;
    }
    if (c === '"' || c === "'") {
      token += c;
      quote = c;
      continue;
    }
    if (c === '#' && !token) {
      const end = text.indexOf('\n', i);
      const comment = text.slice(i, end < 0 ? undefined : end).trim();
      if (comment.startsWith('#@@ ')) current.push({ words: ['#@@', comment.slice(4).trim()] });
      i = end < 0 ? text.length : end;
      continue;
    }
    if (c === '{' && token.endsWith('$')) {
      const end = text.indexOf('}', i);
      if (end < 0) fail(i);
      token += text.slice(i, end + 1);
      i = end;
      continue;
    }
    if (/\s/.test(c)) {
      finish();
      continue;
    }
    if (c === ';' || c === '{') {
      finish();
      if (!words.length) fail(i);
      const node: Directive = { words };
      current.push(node);
      if (c === '{') {
        node.body = [];
        stack.push(node.body);
      }
      words = [];
      continue;
    }
    if (c === '}' && !token) {
      if (stack.length === 1 || words.length) fail(i);
      stack.pop();
      continue;
    }
    token += c;
  }
  if (quote || words.length || token || stack.length !== 1) fail(text.length);
  return root;
}
export function render(nodes: Directive[]): string {
  return nodes
    .map((n) =>
      n.words[0] === '#@@' ? '' : n.words.join(' ') + (n.body ? ' {\n' + render(n.body) + '}\n' : ';\n'),
    )
    .join('');
}
const tlsPaths = new Set([
  'ssl_certificate',
  'ssl_certificate_key',
  'ssl_trusted_certificate',
  'ssl_client_certificate',
  'ssl_dhparam',
  'ssl_password_file',
  'ssl_crl',
  'proxy_ssl_certificate',
  'proxy_ssl_certificate_key',
  'proxy_ssl_trusted_certificate',
  'proxy_ssl_crl',
  'proxy_ssl_password_file',
]);
function tlsPath(node: Directive) {
  if (!tlsPaths.has(node.words[0]) || node.words.length !== 2) return;
  const value = literal(node.words[1]);
  if (value && !value.includes('$') && !/^[a-z]+:/i.test(value)) return value;
}
export function tlsFiles(tree: Directive[], files = new Set<string>()) {
  for (const node of tree) {
    const file = tlsPath(node);
    if (file) files.add(file);
    if (node.body) tlsFiles(node.body, files);
  }
  return files;
}
export function readTree(file: string, prefix: string, tracks = new Set<string>()) {
  const read = (path: string, chain: string[]): Directive[] => {
    if (chain.includes(path) || chain.length > 32) throw Error('Recursive include: ' + path);
    tracks.add(path);
    const expand = (nodes: Directive[]): Directive[] =>
      nodes.flatMap((node) => {
        if (node.words[0] !== 'include' || node.words.length !== 2) {
          const value = tlsPath(node);
          if (value && !value.startsWith('/')) node.words[1] = '"' + resolve(prefix, value) + '"';
          if (node.body) node.body = expand(node.body);
          return [node];
        }
        const pattern = resolve(prefix, literal(node.words[1]));
        tracks.add(pattern);
        const paths = /[*?[]/.test(pattern) ? globSync(pattern).sort() : [pattern];
        return paths.flatMap((x) => read(x, [...chain, path]));
      });
    return expand(parseNginx(readFileSync(path, 'utf8'), path));
  };
  if (!existsSync(file)) throw Error('Missing config ' + file);
  return read(file, []);
}
