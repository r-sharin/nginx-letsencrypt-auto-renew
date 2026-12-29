import { Config, dns, wildcard, markers, type Group, type Policy } from '../config.js';
import { named, literal, render, parseNginx, type Directive } from './parser.js';

export const challengeRoot = '/run/nginx-auto-ssl/webroot';
const challengePrefix = '/.well-known/acme-challenge/';
const challenge = `location ^~ ${challengePrefix} {
  root ${challengeRoot};
  auth_basic off;
  auth_request off;
  allow all;
  default_type text/plain;
  try_files $uri =404;
}`;
// Only reflect a host after matching exactly one DNS label under the wildcard.
function redirectRule(host: string) {
  if (!wildcard(host))
    return 'if ($host = ' + host + ') { return 308 https://' + host + '$request_uri; }';
  const suffix = host.slice(1).replaceAll('.', '[.]');
  return (
    'if ($host ~ "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?' +
    suffix +
    '$") { return 308 https://$host$request_uri; }'
  );
}
function redirectLocation(hosts: string[]) {
  const rules = hosts.map(redirectRule).join('\n');
  return `location / { ${rules} return 404; }`;
}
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

const canonical = (address: string) => address.replace(/^(?:0\.0\.0\.0|\*):/, '');
const family = (address: string) => (address.startsWith('[') ? 'v6' : 'v4');

function missingHttp(blocks: Block[], challenges: Set<string>) {
  const extra = new Map<string, Map<string, boolean>>();
  const existing = new Map<string, Set<string>>();
  for (const b of blocks.filter((b) => b.plain)) {
    for (const host of b.hosts) {
      const families = existing.get(host) ?? new Set<string>();
      if (!b.listens.length) families.add('v4');
      for (const l of b.listens) {
        if (tls(l) || !httpPort.test(port(l))) continue;
        families.add(family(port(l)));
        if (l.words.includes('ipv6only=off')) families.add('v4');
      }
      existing.set(host, families);
    }
  }
  for (const b of blocks.filter((b) => b.secure)) {
    b.hosts.forEach((host, i) => {
      const redirect = b.policies[i].http === 'redirect';
      if (!redirect && !challenges.has(host)) return;
      const listeners = b.listens.filter(
        (l) => tls(l) && /(^|:)443$/.test(port(l)) && !port(l).startsWith('unix:'),
      );
      if (redirect && !existing.has(host) && ((!dns(host) && !wildcard(host)) || !listeners.length))
        throw Error('Redirect requires a literal name on port 443: ' + host);
      for (const l of listeners) {
        const addresses = [canonical(port(l).replace(/443$/, '80'))];
        if (addresses[0] === '[::]:80' && l.words.includes('ipv6only=off')) addresses.push('80');
        for (const address of addresses) {
          if (existing.get(host)?.has(family(address))) continue;
          if (!dns(host) && !wildcard(host)) throw Error('Expected DNS name: ' + host);
          const sockets = extra.get(host) ?? new Map<string, boolean>();
          sockets.set(address, redirect || !!sockets.get(address));
          extra.set(host, sockets);
        }
      }
    });
  }
  // YAML-only names have no listener to inherit.
  for (const host of challenges)
    if (!existing.has(host) && !extra.has(host)) extra.set(host, new Map([['80', false]]));
  return extra;
}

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
      if ((cert(body) || cert(http)) && !over.ssl) over.ssl = 'off';
      return config.resolve(host, over);
    });
    return { body, hosts, listens, secure, plain, policies };
  });
  config.finish();
  const encrypted = new Set(blocks.filter((b) => b.secure).flatMap((b) => b.hosts));
  const challenges = new Set(
    [...config.groups.values()]
      .filter((g) => acme(g) && g.challenge === 'http-01')
      .flatMap((g) => g.domains),
  );
  const extra = missingHttp(blocks, challenges);
  const defaults = new Set(
    blocks
      .flatMap((b) => b.listens)
      .filter((l) => l.words.includes('default_server') || l.words.includes('default'))
      .map((l) => canonical(port(l))),
  );
  const endpoints = new Map<string, string>();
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
      if (
        parts.size > 1 &&
        hosts.some((h, i) => !dns(h) && !(wildcard(h) && policies[i].challenge === 'dns-01'))
      )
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
          const tlsList = (sockets.length ? sockets : [{ words: ['listen', '80'] }]).map((l) => {
            const address = port(l).replace(/80$/, '443');
            const options = l.words
              .slice(2)
              .filter((w) => w !== 'default_server' || !defaults.has(canonical(address)));
            return { words: ['listen', address, 'ssl', ...options] };
          });
          snippets.push(render([{ words: ['server'], body: addTls([...tlsList, label, ...rest]) }]));
          if (redirect) existing = [...sockets, label, ...parseNginx(redirectLocation(part.hosts))];
        } else if (secure && p.ssl !== 'off') existing = addTls(existing);
        if (auth) existing = withChallenge(existing);
        snippets.push(render([{ words: ['server'], body: existing }]));
      }
    }
    const snippets: string[] = [];
    for (const [host, sockets] of extra) {
      for (const [address, redirect] of sockets) {
        const location = redirect ? redirectLocation([host]) : 'location / { return 404; }';
        snippets.push(
          `server { listen ${address}; server_name ${host}; ${challenges.has(host) ? challenge : ''} ${location} }\n`,
        );
      }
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
