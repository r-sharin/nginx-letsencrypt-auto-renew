import acme from 'acme-client';
import { dns, type Group } from './config.js';
import { customDirectory, mode } from './storage.js';

const hour = 3600000;
function httpsUrl(value: string) {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw Error('Invalid ACME URL');
  }
  if (url.protocol !== 'https:') throw Error('ACME URL must use HTTPS');
  return value;
}

export const directoryUrl = httpsUrl(
  customDirectory ??
    (mode === 'production' ? acme.directory.letsencrypt.production : acme.directory.letsencrypt.staging),
);

export function retryAfter(value: string | undefined, now = Date.now()) {
  if (!value) return 0;
  const at = /^\d+$/.test(value) ? now + Number(value) * 1000 : Date.parse(value);
  return at > 0 && at <= 8.64e15 ? at : 0;
}

export function ariDeadline(at: number, now: number) {
  return Math.min(now + 24 * hour, Math.max(now + 60000, at || now + 6 * hour));
}

export class AlreadyReplaced extends Error {
  constructor(readonly until: number) {
    super('ACME HTTP 409: alreadyReplaced');
  }
}

type Problem = {
  type?: string;
  detail?: string;
  identifier?: { value?: string };
  subproblems?: Problem[];
};
export type Scope = { scope: 'account' | 'group' } | { scope: 'domain' | 'set'; names: string[] };

export class RateLimit extends Error {
  constructor(
    readonly status: number,
    readonly until: number,
    private problem: Problem,
  ) {
    super('ACME HTTP ' + status + ': ' + (problem?.detail || 'retry later'));
  }

  scope(g: Group): Scope {
    if (this.status === 503) return { scope: 'account' };
    const detail = String(this.problem?.detail ?? '').toLowerCase();
    if (/exact set|same set of (?:domains|identifiers)/.test(detail))
      return { scope: 'set', names: g.domains };
    // Prefer structured identifiers. Only share a suffix reported by the CA
    // when it actually contains a name in this order.
    const candidates = [
      this.problem?.identifier?.value,
      ...(Array.isArray(this.problem?.subproblems)
        ? this.problem.subproblems.map((p) => p?.identifier?.value)
        : []),
      ...Array.from(
        detail.matchAll(/\bfor\s+(?:registered domain\s+|domain\s+)?["']?([a-z0-9.-]+\.[a-z0-9-]+)\b/g),
        (m) => m[1],
      ),
    ];
    const names = new Set<string>();
    for (const raw of candidates) {
      if (typeof raw !== 'string') continue;
      const name = raw.toLowerCase();
      if (dns(name) && matchesDomain(g, name)) names.add(name);
    }
    if (names.size) return { scope: 'domain', names: [...names] };
    if (/authorization failures|failed authorizations|per domain|per identifier/.test(detail))
      return { scope: 'group' };
    // Without a narrower indication, don't keep sending orders on this account.
    return { scope: 'account' };
  }
}

export function matchesDomain(g: Group, domain: string) {
  return g.domains.some((name) => name === domain || name.endsWith('.' + domain));
}

type Response = { status: number; headers: Record<string, unknown>; data: Problem };
function checkResponse(r: Response) {
  const at = retryAfter(String(r.headers?.['retry-after'] ?? ''));
  if (r.status === 409 && r.data?.type === 'urn:ietf:params:acme:error:alreadyReplaced')
    throw new AlreadyReplaced(at);
  if (r.status === 429 || r.status === 503)
    throw new RateLimit(r.status, at || Date.now() + hour, r.data);
}

// Intercept the problem document before acme-client reduces it to a detail string.
// Its signed calls accept all HTTP statuses, while ordinary ARI GETs reject non-2xx.
const defaults = acme.axios.defaults as typeof acme.axios.defaults & {
  acmeSettings: { retryMaxAttempts: number };
};
defaults.acmeSettings.retryMaxAttempts = 0;
defaults.timeout = 15000;
defaults.beforeRedirect = (options) => {
  httpsUrl(options.href);
};
acme.axios.interceptors.request.use((config) => {
  httpsUrl(config.url ?? '');
  return config;
});
acme.axios.interceptors.response.use(
  (r) => {
    checkResponse(r);
    return r;
  },
  (error) => {
    if (error?.response) checkResponse(error.response);
    throw error;
  },
);
