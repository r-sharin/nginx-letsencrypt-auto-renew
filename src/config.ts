import { isIP } from 'node:net';
import { parse } from 'yaml';
import { provider, providerName, type Provider } from './provider.js';

export type Policy = {
  ssl: 'off' | 'auto' | 'letsencrypt' | 'external' | 'self-signed';
  http: 'manual' | 'redirect';
  https: 'manual' | 'generate';
  renew: string;
  serve: 'on' | 'off';
  challenge: 'http-01' | 'dns-01';
  dns_provider?: string;
};
export type Override = Partial<Policy> & { group?: string };
export type Group = Pick<Policy, 'ssl' | 'renew' | 'challenge'> & {
  name: string;
  domains: string[];
  provider?: Provider;
};
const base: Policy = {
  ssl: 'off',
  http: 'manual',
  https: 'manual',
  renew: 'auto',
  serve: 'on',
  challenge: 'http-01',
};
const choices = {
  challenge: ['http-01', 'dns-01'],
  ssl: ['auto', 'external', 'letsencrypt', 'self-signed', 'off'],
  http: ['manual', 'redirect'],
  https: ['manual', 'generate'],
  serve: ['on', 'off'],
};
export function mapping(value: unknown, at: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw Error(at + ' must be a mapping');
  return value as Record<string, unknown>;
}
export function dns(s: string) {
  return (
    !isIP(s) &&
    s.length <= 253 &&
    s.includes('.') &&
    s.split('.').every((p) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p))
  );
}
export const wildcard = (s: string) => s.startsWith('*.') && s.length <= 253 && dns(s.slice(2));
function groupName(s: string) {
  if (!/^[a-z0-9][a-z0-9._-]{0,252}$/.test(s) || s.includes('..')) throw Error('Invalid group: ' + s);
  return s;
}
export function settings(input: unknown, at: string, extra: string[] = []): Override {
  const values = mapping(input, at);
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(values)) {
    if (extra.includes(k)) continue;
    if (typeof v !== 'string') throw Error(at + ': expected string for ' + k);
    if (k === 'dns_provider') providerName(v);
    else if (k === 'renew') {
      if (
        v !== 'auto' &&
        (!/^\d{1,2}(?:\.\d+)?%$/.test(v) || parseFloat(v) <= 0 || parseFloat(v) >= 100)
      )
        throw Error(at + ': expected auto or a percentage between 0 and 100');
    } else if (!Object.hasOwn(choices, k) || !choices[k as keyof typeof choices].includes(v))
      throw Error(at + ': invalid setting ' + k + ' ' + v);
    result[k] = v;
  }
  return result;
}
export function markers(lines: string[]) {
  const global: Override = {},
    perName = new Map<string, Override>();
  for (const line of lines) {
    const words = line.split(/\s+/);
    let target = global;
    if (words[0] === 'domain') {
      words.shift();
      const name = words.shift()?.toLowerCase() ?? '';
      if (!dns(name) && !wildcard(name)) throw Error('Invalid #@@ domain ' + name);
      target = perName.get(name) ?? {};
      perName.set(name, target);
    }
    const [k, v] = words;
    if (words.length !== 2 || Object.hasOwn(target, k)) throw Error('Invalid or duplicate #@@ ' + line);
    Object.assign(target, k === 'group' ? { group: groupName(v) } : settings({ [k]: v }, '#@@'));
  }
  return { global, perName };
}
type Member = { group: string; policy: Policy };
export class Config {
  defaults: Policy;
  private members = new Map<string, Member[]>();
  private declared = new Map<string, string[]>();
  groups = new Map<string, Group>();
  private providers = new Map<string, Provider>([['beget', provider('beget', {})]]);
  getProvider(name: string) {
    return this.providers.get(name);
  }
  constructor(source: string) {
    const doc = mapping(parse(source, { maxAliasCount: 50, prettyErrors: false }) ?? {}, 'config');
    for (const key of Object.keys(doc))
      if (!['defaults', 'groups', 'dns_providers'].includes(key)) throw Error('Unknown key: ' + key);
    for (const [name, value] of Object.entries(mapping(doc.dns_providers ?? {}, 'dns_providers')))
      this.providers.set(name, provider(name, mapping(value, name)));
    this.defaults = { ...base, ...settings(doc.defaults ?? {}, 'defaults') };
    for (const [name, value] of Object.entries(mapping(doc.groups ?? {}, 'groups'))) {
      groupName(name);
      const obj = mapping(value ?? {}, name);
      const policy = { ...this.defaults, ...settings(obj, name, ['domains']) };
      const names: string[] = [];
      const list = obj.domains === undefined ? [name] : obj.domains;
      if (!Array.isArray(list) || !list.length) throw Error('Expected domains list for ' + name);
      for (const item of list) {
        const pairs =
          typeof item === 'string' ? [[item, {}] as const] : Object.entries(mapping(item, name));
        if (pairs.length !== 1) throw Error('Expected one domain per list item in ' + name);
        const [raw, params] = pairs[0],
          host = raw.toLowerCase();
        if ((!dns(host) && !wildcard(host)) || names.includes(host))
          throw Error('Invalid or duplicate domain ' + host + ' in ' + name);
        names.push(host);
        const p = { ...policy, ...settings(params ?? {}, host) };
        if (wildcard(host) && p.challenge !== 'dns-01') throw Error('Wildcard requires dns-01: ' + host);
        if (
          list.length > 1 &&
          (p.renew !== policy.renew ||
            p.ssl !== policy.ssl ||
            p.challenge !== policy.challenge ||
            p.dns_provider !== policy.dns_provider)
        )
          throw Error('Shared ssl, renew, challenge and dns_provider must match group ' + name);
        this.members.set(host, [...(this.members.get(host) ?? []), { group: name, policy: p }]);
        if (p.serve === 'off') this.attach(name, host, p);
      }
      this.declared.set(name, names);
    }
  }
  private attach(name: string, host: string, p: Policy) {
    if (p.ssl === 'off') return;
    const provider = p.dns_provider ? this.getProvider(p.dns_provider) : undefined;
    if (p.challenge === 'dns-01') {
      if (!provider || !['auto', 'letsencrypt'].includes(p.ssl))
        throw Error(name + ': dns-01 requires a known dns_provider and ssl auto or letsencrypt');
      if (host.replace(/^\*\./, '').length + '_acme-challenge.'.length > 253)
        throw Error(name + ': DNS challenge name too long');
    } else if (p.dns_provider || wildcard(host))
      throw Error(name + ': dns_provider and wildcards require dns-01');
    const g = this.groups.get(name) ?? {
      name,
      domains: [],
      ssl: p.ssl,
      renew: p.renew,
      challenge: p.challenge,
      provider,
    };
    if (g.ssl !== p.ssl || g.renew !== p.renew || g.challenge !== p.challenge || g.provider !== provider)
      throw Error('Conflicting certificate settings in ' + name);
    if (!g.domains.includes(host)) g.domains.push(host);
    this.groups.set(name, g);
  }
  resolve(host: string, over: Override) {
    const all = this.members.get(host) ?? [];
    const choices = all.filter((m) => (over.group ? m.group === over.group : m.policy.serve === 'on'));
    if (choices.length > 1) throw Error('Ambiguous groups for ' + host + '; specify #@@ group');
    const member = choices[0];
    const name = over.group ?? member?.group ?? host;
    const p = { ...(member?.policy ?? this.defaults), ...over };
    if (
      !dns(host) &&
      !(wildcard(host) && p.challenge === 'dns-01') &&
      (!over.ssl || over.ssl === 'off')
    ) {
      p.ssl = 'off';
      p.https = 'manual';
      p.http = 'manual';
    }
    if ((all.length && !member && !over.group) || p.serve === 'off') {
      p.ssl = 'off';
      p.http = 'manual';
      p.https = 'manual';
    }
    this.seen.add(name + '/' + host);
    if (p.ssl !== 'off') {
      if (!dns(host) && !wildcard(host)) throw Error('Expected a literal DNS name: ' + host);
      if (wildcard(host) && host === name) throw Error('Specify #@@ group for wildcard ' + host);
      if (this.declared.has(name) && !this.declared.get(name)!.includes(host))
        throw Error('Undeclared member ' + host + ' in ' + name);
      this.attach(name, host, p);
    }
    return { ...p, group: name };
  }
  finish() {
    for (const [name, domains] of this.declared) {
      for (const host of domains) {
        const m = this.members.get(host)!.find((x) => x.group === name)!;
        if (m.policy.ssl !== 'off' && !this.seen.has(name + '/' + host))
          this.attach(name, host, m.policy);
      }
    }
    for (const g of this.groups.values()) {
      g.domains.sort();
      if (g.domains.length > 100) throw Error('Too many names in ' + g.name);
    }
  }
  private seen = new Set<string>();
}
