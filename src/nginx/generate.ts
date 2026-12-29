import { Config, dns, markers, type Group, type Policy } from '../config.js';
import { named, literal, render, parseNginx, type Directive } from './parser.js';

export const challengeRoot = '/run/nginx-auto-ssl/webroot';
const challengePrefix = '/.well-known/acme-challenge/';
const challenge = `location ^~ ${challengePrefix} { root ${challengeRoot}; default_type text/plain; try_files $uri =404; }`;
const httpPort = /^(.*:)?80$/;
const port = (d: Directive) => literal(d.words[1] ?? '');
const tls = (d: Directive) => d.words.includes('ssl');
const names = (b: Directive[]) =>
  named(b, 'server_name').flatMap((x) => x.words.slice(1).map((w) => literal(w).toLowerCase()));
const cert = (body: Directive[]) => named(body, 'ssl_certificate').length > 0;
const acme = (g?: Group) => g?.ssl === 'auto' || g?.ssl === 'letsencrypt';
type Resolved = Policy & { group: string };
type Block = {
  body: Directive[];
  hosts: string[];
  listens: Directive[];
  secure: boolean;
  plain: boolean;
  policies: Resolved[];
};

function withChallenge(body: Directive[]): Directive[] {
  if (named(body, 'location').some((d) => d.words.some((w) => literal(w).startsWith(challengePrefix))))
    throw Error('ACME challenge location already defined; remove the conflicting location');
  if (named(body, 'rewrite').length || named(body, 'if').length)
    throw Error('Server-level rewrite or if may intercept ACME challenge. Move it inside location /');
  // A server-level return executes before location selection.
  return [
    ...parseNginx(challenge),
    ...body.map((d) =>
      d.words[0] === 'return'
        ? {
            words: ['if', '($uri', '!~', '^/\\.well-known/acme-challenge/)'],
            body: [d],
          }
        : d,
    ),
  ];
}

export function plan(tree: Directive[], config: Config, warn: (s: string) => void = console.warn) {
  const http = named(tree, 'http')[0]?.body;
  if (!http) {
    config.finish();
    if (config.groups.size) throw Error('Managed groups require an http block');
    return () => render(tree);
  }
  const blocks: Block[] = named(http, 'server').map((node) => {
    const body = node.body!,
      hosts = names(body),
      listens = named(body, 'listen');
    const secure = listens.some(tls),
      plain = !listens.length || listens.some((d) => httpPort.test(port(d)) && !tls(d));
    const { global, perName } = markers(named(body, '#@@').map((d) => d.words[1]));
    for (const name of perName.keys())
      if (!hosts.includes(name)) throw Error('Unknown #@@ domain ' + name);
    if (!hosts.length && global.ssl && global.ssl !== 'off')
      throw Error('Missing server_name for #@@ ssl');
    const policies = hosts.map((host) => {
      const over = { ...global, ...perName.get(host) };
      if (!dns(host) && !over.ssl) {
        over.ssl = 'off';
        over.https = 'manual';
        over.http = 'manual';
      }
      if ((cert(body) || cert(http)) && !over.ssl) over.ssl = 'off';
      return config.resolve(host, over);
    });
    return { body, hosts, listens, secure, plain, policies };
  });
  config.finish();
  const clear = new Set(blocks.filter((b) => b.plain).flatMap((b) => b.hosts));
  const encrypted = new Set(blocks.filter((b) => b.secure).flatMap((b) => b.hosts));
  const challenges = new Set([...config.groups.values()].filter(acme).flatMap((g) => g.domains));
  const extra = new Map<string, string>();
  const endpoints = new Map<string, string>();
  for (const h of challenges) if (!clear.has(h)) extra.set(h, 'return 404;');
  for (const b of blocks.filter((block) => block.secure)) {
    b.hosts.forEach((host, i) => {
      const p = b.policies[i];
      for (const listener of b.listens.filter(tls)) {
        const key = port(listener) + '/' + host;
        const group = p.ssl === 'off' ? '' : p.group;
        if (endpoints.has(key) && endpoints.get(key) !== group) {
          throw Error('Conflicting certificate selection for ' + key);
        }
        endpoints.set(key, group);
      }
    });
  }
  return (lookup: (group: string, host: string) => string) => {
    const replacements = new Map<Directive[], string[]>();
    for (const b of blocks) {
      const { body, hosts, listens, secure, plain, policies } = b;
      const snippets: string[] = [];
      replacements.set(body, snippets);
      const parts = new Map<
        string,
        { p: Resolved; hosts: string[]; gen: boolean; redirect: boolean; auth: boolean; dir: string }
      >();
      hosts.forEach((host, i) => {
        const p = policies[i];
        const gen = plain && !encrypted.has(host) && p.https === 'generate' && p.ssl !== 'off';
        const auth = plain && challenges.has(host);
        if (plain && !encrypted.has(host) && p.https === 'generate' && p.ssl === 'off')
          warn(host + ': HTTPS generation skipped, ssl is off');
        const redirect = p.http === 'redirect';
        if (redirect && secure && !clear.has(host)) {
          if (!dns(host) || !listens.some((x) => tls(x) && /(^|:)443$/.test(port(x))))
            throw Error('Redirect requires a literal name on port 443: ' + host);
          extra.set(host, 'return 308 https://' + host + '$request_uri;');
        }
        if (redirect && plain && !gen)
          warn(
            host +
              (encrypted.has(host)
                ? ': preserving explicit HTTP configuration'
                : ': redirect skipped, no HTTPS server'),
          );
        const dir = (secure || gen) && p.ssl !== 'off' ? lookup(p.group, host) : '';
        const key = JSON.stringify([dir, gen, gen && redirect, auth]);
        if (!parts.has(key)) parts.set(key, { p, hosts: [], gen, redirect, auth, dir });
        parts.get(key)!.hosts.push(host);
      });
      if (
        !hosts.length ||
        ![...parts.values()].some((x) => x.gen || x.auth || (secure && x.p.ssl !== 'off'))
      ) {
        snippets.push(render([{ words: ['server'], body }]));
        continue;
      }
      if (parts.size > 1 && hosts.some((h) => !dns(h)))
        throw Error('Cannot split server with wildcard/regex and managed names');
      if (
        parts.size > 1 &&
        listens.some((l) =>
          l.words.slice(2).some((x) => !['ssl', 'default_server', 'http2'].includes(x)),
        )
      )
        throw Error('Split complex listen options into separate servers');
      if (plain && secure && hosts.some((h) => challenges.has(h)) && named(body, 'return').length)
        throw Error('Use separate HTTP and TLS servers for a server-level return');
      let first = true;
      for (const part of parts.values()) {
        const { p, gen, redirect, auth } = part;
        const label: Directive = { words: ['server_name', ...part.hosts] };
        const sockets = listens.map((l) =>
          first ? l : { words: l.words.filter((w) => w !== 'default_server') },
        );
        first = false;
        const rest = body.filter((d) => !['listen', 'server_name'].includes(d.words[0]));
        let existing = [...sockets, label, ...rest];
        const addTls = (nodes: Directive[]) => {
          if (cert(nodes) || named(nodes, 'ssl_certificate_key').length)
            throw Error('Remove manual SSL paths before enabling management: ' + p.group);
          const dir = part.dir;
          return [
            ...nodes,
            ...parseNginx(
              'ssl_certificate ' + dir + '/fullchain.pem; ssl_certificate_key ' + dir + '/privkey.pem;',
            ),
          ];
        };
        if (gen) {
          if (named(body, 'return').some((n) => n.words.some((w) => w.includes('https://'))))
            throw Error('Refusing to generate a possible HTTPS redirect loop for ' + p.group);
          if (
            listens.some(
              (l) =>
                !httpPort.test(port(l)) ||
                l.words
                  .slice(2)
                  .some(
                    (x) =>
                      !['default_server', 'bind', 'reuseport', 'ipv6only=on', 'ipv6only=off'].includes(
                        x,
                      ),
                  ),
            )
          )
            throw Error('Unsupported automatic listen conversion: ' + p.group);
          const tlsList = (sockets.length ? sockets : [{ words: ['listen', '80'] }]).map((l) => ({
            words: ['listen', port(l).replace(/80$/, '443'), 'ssl', ...l.words.slice(2)],
          }));
          snippets.push(render([{ words: ['server'], body: addTls([...tlsList, label, ...rest]) }]));
          if (redirect)
            existing = [
              ...sockets,
              label,
              ...parseNginx('location / { return 308 https://$host$request_uri; }'),
            ];
        } else if (secure && p.ssl !== 'off') existing = addTls(existing);
        if (auth) existing = withChallenge(existing);
        snippets.push(render([{ words: ['server'], body: existing }]));
      }
    }
    const snippets: string[] = [];
    for (const [host, action] of extra) {
      snippets.push(
        `server { listen 80; server_name ${host}; ${challenges.has(host) ? challenge : ''} location / { ${action} } }\n`,
      );
    }
    return tree
      .map((node) => {
        if (node.body !== http) return render([node]);
        const content = http
          .map((d) => (d.words[0] !== 'server' ? render([d]) : replacements.get(d.body!)!.join('')))
          .join('');
        return 'http {\n' + content + snippets.join('') + '}\n';
      })
      .join('');
  };
}
