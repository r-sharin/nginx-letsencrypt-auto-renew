import { credentials, type Provider } from './provider.js';
import { dns } from './config.js';

type Entry = { value: string; priority: number | string; ttl?: number };
type Records = { A: Entry[]; MX: Entry[]; TXT: Entry[] };
export type Target = { fqdn: string; values: string[]; owned: string[] };

// Only report known codes. Arbitrary API fields can contain credentials.
const errors = new Map([
  ['AUTH_ERROR', 'authentication failed (AUTH_ERROR)'],
  ['INCORRECT_REQUEST', 'incorrect request (INCORRECT_REQUEST)'],
  ['NO_SUCH_METHOD', 'unknown API method (NO_SUCH_METHOD)'],
  ['INVALID_DATA', 'invalid parameters (INVALID_DATA)'],
  ['LIMIT_ERROR', 'limit reached (LIMIT_ERROR)'],
  ['METHOD_FAILED', 'method failed (METHOD_FAILED)'],
]);

class MethodFailed extends Error {}

type Method =
  | 'dns/getData'
  | 'dns/changeRecords'
  | 'domain/getList'
  | 'domain/getSubdomainList'
  | 'domain/addSubdomainVirtual';
async function request(provider: Provider, fqdn: string, method: Method, input: object) {
  const body = new URLSearchParams({
    ...credentials(provider),
    input_format: 'json',
    output_format: 'json',
    input_data: JSON.stringify(input),
  });
  // Do not surface the response body or transport errors containing credentials.
  const label = 'Beget ' + method.split('/')[1] + ' ' + fqdn;
  const response = await fetch('https://api.beget.com/api/' + method, {
    method: 'POST',
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  }).catch(() => {
    throw Error(label + ': network error');
  });
  if (!response.ok) throw Error(label + ': HTTP ' + response.status);
  const json = (await response.json().catch(() => null)) as {
    status?: string;
    error_code?: string;
    answer?: { status?: string; result?: unknown; errors?: { error_code?: string }[] };
  } | null;
  if (json?.status !== 'success' || json.answer?.status !== 'success') {
    const code = json?.error_code ?? json?.answer?.errors?.[0]?.error_code;
    const message = label + ': ' + (errors.get(code ?? '') ?? 'request rejected');
    if (json?.status === 'success' && json.answer?.status === 'error' && code === 'METHOD_FAILED')
      throw new MethodFailed(message);
    throw Error(message);
  }
  return json.answer.result;
}

type Flag = boolean | number | string;
type DnsData = {
  fqdn: string;
  is_under_control: Flag;
  is_beget_dns: Flag;
  is_subdomain?: Flag;
  set_type: number | string;
  records: Record<string, unknown>;
};

async function getData(provider: Provider, fqdn: string) {
  const result = (await request(provider, fqdn, 'dns/getData', { fqdn })) as DnsData;
  if (result?.fqdn !== fqdn) throw Error('Unexpected Beget DNS response for ' + fqdn);
  if (result.set_type !== 1 && result.set_type !== '1')
    throw Error('Expected Beget A/MX/TXT mode for ' + fqdn);
  return result;
}

function enabled(value?: Flag) {
  return value === true || value === 1 || value === '1';
}

function unsigned(value: unknown): value is string | number {
  return (
    (typeof value === 'string' || typeof value === 'number') &&
    /^\d+$/.test(String(value)) &&
    Number.isSafeInteger(Number(value))
  );
}

function assertManaged(zone: DnsData) {
  if (!enabled(zone.is_under_control)) throw Error('Beget does not manage ' + zone.fqdn);
  if (!enabled(zone.is_beget_dns)) throw Error('Beget DNS is not active for ' + zone.fqdn);
}

async function list(
  provider: Provider,
  fqdn: string,
  method: 'domain/getList' | 'domain/getSubdomainList',
) {
  const data = await request(provider, fqdn, method, {});
  if (
    !Array.isArray(data) ||
    data.some((entry) => typeof entry?.fqdn !== 'string' || !entry.fqdn.trim())
  )
    throw Error('Invalid Beget domain list for ' + fqdn);
  return data.map(({ id, fqdn }) => ({
    id: id as unknown,
    fqdn: String(fqdn).trim().toLowerCase().replace(/\.$/, ''),
  }));
}

// A nested name need not have an entry for each intermediate label.
async function findZone(provider: Provider, fqdn: string, missing: string, failure: MethodFailed) {
  const children = await list(provider, fqdn, 'domain/getSubdomainList');
  if (children.some((x) => x.fqdn === missing)) throw failure;
  const domains = await list(provider, fqdn, 'domain/getList');
  if (domains.some((x) => x.fqdn === missing)) throw failure;
  const parents = domains
    .filter((x) => dns(x.fqdn) && fqdn.endsWith('.' + x.fqdn))
    .sort((a, b) => b.fqdn.length - a.fqdn.length);
  const root = parents[0];
  if (!root || parents[1]?.fqdn === root.fqdn || !unsigned(root.id) || Number(root.id) === 0)
    throw Error('Missing or ambiguous Beget parent zone for ' + fqdn);
  const zone = await getData(provider, root.fqdn);
  assertManaged(zone);
  // Do not create a challenge beneath a delegated or aliased subdomain.
  for (const child of children) {
    if (child.fqdn.endsWith('.' + root.fqdn) && fqdn.endsWith('.' + child.fqdn))
      await getData(provider, child.fqdn);
  }
  return { zone, id: Number(root.id) };
}

async function getChallenge(provider: Provider, fqdn: string, beforeCreate?: () => void) {
  try {
    return await getData(provider, fqdn);
  } catch (e) {
    if (!beforeCreate || !(e instanceof MethodFailed)) throw e;
    // METHOD_FAILED alone does not mean the name is missing.
    const { zone, id } = await findZone(provider, fqdn, fqdn, e);
    beforeCreate();
    await request(provider, fqdn, 'domain/addSubdomainVirtual', {
      subdomain: fqdn.slice(0, -zone.fqdn.length - 1),
      domain_id: id,
    });
    // Read back the exact name and preserve any records Beget created.
    return getData(provider, fqdn);
  }
}

async function readRecords(
  provider: Provider,
  fqdn: string,
  beforeCreate?: () => void,
): Promise<Records> {
  const result = await getChallenge(provider, fqdn, beforeCreate);
  // Beget reports both zone flags as false on managed subdomains.
  let zone = result;
  while (enabled(zone.is_subdomain)) {
    const parent = zone.fqdn.slice(zone.fqdn.indexOf('.') + 1);
    if (!dns(parent)) throw Error('Missing Beget parent zone for ' + fqdn);
    try {
      zone = await getData(provider, parent);
    } catch (e) {
      if (!(e instanceof MethodFailed)) throw e;
      zone = (await findZone(provider, fqdn, parent, e)).zone;
      break;
    }
  }
  assertManaged(zone);
  return parseRecords(result);
}

function parseRecords(result: DnsData): Records {
  const { fqdn } = result;
  const source = result.records;
  if (!source || typeof source !== 'object' || Array.isArray(source))
    throw Error('Invalid Beget records at ' + fqdn);
  for (const [type, list] of Object.entries(source)) {
    if (['DNS', 'DNS_IP', 'A', 'MX', 'TXT'].includes(type)) continue;
    if (!Array.isArray(list) || list.length) throw Error('Unsupported Beget records at ' + fqdn);
  }
  const fields = { A: 'address', MX: 'exchange', TXT: 'txtdata' };
  function entries(type: keyof Records): Entry[] {
    const list = Object.hasOwn(source, type) ? source[type] : [];
    if (!Array.isArray(list) || list.length > 10)
      throw Error('Invalid Beget ' + type + ' records at ' + fqdn);
    return list.map((item, index) => {
      // getData also returns typed DNS fields. changeRecords expects value/priority.
      const legacy = item && Object.hasOwn(item, 'value');
      const value = legacy ? item.value : item?.[fields[type]];
      const priority = legacy ? item.priority : type === 'MX' ? item?.preference : (index + 1) * 10;
      if (typeof value !== 'string' || !unsigned(priority))
        throw Error('Invalid Beget ' + type + ' records at ' + fqdn);
      if (item.ttl !== undefined) {
        if (!unsigned(item.ttl)) throw Error('Invalid Beget TTL at ' + fqdn);
        return { value, priority, ttl: Number(item.ttl) };
      }
      return { value, priority };
    });
  }
  return { A: entries('A'), MX: entries('MX'), TXT: entries('TXT').filter((r) => r.value !== '') };
}

export async function checkBeget(provider: Provider, domain: string) {
  const host = domain.toLowerCase().replace(/^\*\./, '');
  const fqdn = '_acme-challenge.' + host;
  if (!dns(host) || fqdn.length > 253) throw Error('Invalid DNS-01 domain');
  await readRecords(provider, fqdn);
  return 'Beget getData ' + fqdn + ': OK (A/MX/TXT, write access not tested)';
}

// changeRecords replaces the set. Re-read on every mutation, including retries.
export async function update(provider: Provider, target: Target, remove: boolean, journal: () => void) {
  const { fqdn, values, owned } = target;
  if (
    !fqdn.startsWith('_acme-challenge.') ||
    fqdn.length > 253 ||
    !dns(fqdn.slice('_acme-challenge.'.length)) ||
    owned.some((v) => !values.includes(v))
  )
    throw Error('Invalid DNS-01 target');
  if (!values.length || (remove && !owned.length)) return;
  const records = await readRecords(provider, fqdn, remove ? undefined : journal);
  if (remove) {
    const keep = records.TXT.filter((r) => !owned.includes(r.value));
    if (keep.length === records.TXT.length) return;
    records.TXT = keep;
  } else {
    const missing = values.filter((v) => !records.TXT.some((r) => r.value === v));
    if (!missing.length) return;
    if (records.TXT.length + missing.length > 10) throw Error('Beget TXT limit for ' + fqdn);
    for (const value of missing) {
      let priority = 10;
      while (records.TXT.some((r) => Number(r.priority) === priority)) priority += 10;
      records.TXT.push({ value, priority });
      if (!owned.includes(value)) owned.push(value);
    }
    // A crash after sending the request can leave the outcome unknown.
    journal();
  }
  if ((await request(provider, fqdn, 'dns/changeRecords', { fqdn, records })) !== true)
    throw Error('Beget update failed for ' + fqdn);
}
