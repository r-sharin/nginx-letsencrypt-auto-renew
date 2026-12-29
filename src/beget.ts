import { credentials, type Provider } from './provider.js';
import { dns } from './config.js';

type Entry = { value: string; priority: number | string };
type Records = { A: Entry[]; MX: Entry[]; TXT: Entry[] };
export type Target = { fqdn: string; values: string[]; owned: string[] };

async function request(provider: Provider, fqdn: string, records?: Records) {
  const method = records ? 'changeRecords' : 'getData';
  const body = new URLSearchParams({
    ...credentials(provider),
    input_format: 'json',
    output_format: 'json',
    input_data: JSON.stringify({ fqdn, records }),
  });
  // Do not surface the response body or transport errors containing credentials.
  const label = 'Beget ' + method + ' ' + fqdn;
  const response = await fetch('https://api.beget.com/api/dns/' + method, {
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
    answer?: { status?: string; result?: unknown };
  } | null;
  if (json?.status !== 'success' || json.answer?.status !== 'success')
    throw Error(
      label + (json?.error_code === 'AUTH_ERROR' ? ': authentication failed' : ': request rejected'),
    );
  return json.answer.result;
}

function readRecords(data: unknown, fqdn: string): Records {
  const result = data as {
    fqdn: string;
    is_under_control: number;
    is_beget_dns: number;
    set_type: number;
    records: Record<string, unknown>;
  };
  const source = result?.records;
  if (
    result?.fqdn !== fqdn ||
    Number(result.is_under_control) !== 1 ||
    Number(result.is_beget_dns) !== 1 ||
    Number(result.set_type) !== 1 ||
    !source ||
    typeof source !== 'object' ||
    Array.isArray(source)
  )
    throw Error('Expected Beget A/MX/TXT mode for ' + fqdn);
  for (const [type, list] of Object.entries(source)) {
    if (['DNS', 'DNS_IP', 'A', 'MX', 'TXT'].includes(type)) continue;
    if (!Array.isArray(list) || list.length) throw Error('Unsupported Beget records at ' + fqdn);
  }
  function entries(type: string): Entry[] {
    const list = Object.hasOwn(source, type) ? source[type] : [];
    if (
      !Array.isArray(list) ||
      list.length > 10 ||
      list.some((x) => typeof x?.value !== 'string' || !/^\d+$/.test(String(x.priority)))
    )
      throw Error('Invalid Beget ' + type + ' records at ' + fqdn);
    return list.map(({ value, priority }) => ({ value, priority }));
  }
  return { A: entries('A'), MX: entries('MX'), TXT: entries('TXT').filter((r) => r.value !== '') };
}

// changeRecords replaces the set. Re-read on every mutation, including retries.
export async function update(provider: Provider, target: Target, remove: boolean, journal: () => void) {
  const { fqdn, values, owned } = target;
  if (
    !fqdn.startsWith('_acme-challenge.') ||
    !dns(fqdn.slice('_acme-challenge.'.length)) ||
    owned.some((v) => !values.includes(v))
  )
    throw Error('Invalid DNS-01 target');
  if (remove && !owned.length) return;
  const records = readRecords(await request(provider, fqdn), fqdn);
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
  if ((await request(provider, fqdn, records)) !== true) throw Error('Beget update failed for ' + fqdn);
}
