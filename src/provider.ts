import { isUtf8 } from 'node:buffer';
import { readFileSync } from 'node:fs';

// Keep references in the configuration and the cleanup journal, never resolved secrets.
export type Provider = {
  name: string;
  login: string;
  password?: string;
  password_file?: string;
  timeout: number;
  interval: number;
};
const variable = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;
export function providerName(s: string) {
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(s)) throw Error('Invalid dns_provider name');
  return s;
}
function duration(value: unknown, fallback: number) {
  if (value === undefined) return fallback;
  const match = typeof value === 'string' && /^([1-9]\d*)(s|m|h)$/.exec(value);
  if (!match) throw Error('Expected positive propagation duration in s, m or h');
  const ms = Number(match[1]) * (match[2] === 'h' ? 3600000 : match[2] === 'm' ? 60000 : 1000);
  if (!Number.isSafeInteger(ms) || ms > 8e15) throw Error('Propagation duration too large');
  return ms;
}
export function provider(name: string, obj: Record<string, unknown>): Provider {
  providerName(name);
  for (const k of Object.keys(obj))
    if (
      ![
        'type',
        'login',
        'password',
        'password_file',
        'propagation_timeout',
        'propagation_interval',
      ].includes(k)
    )
      throw Error(name + ': unknown DNS setting ' + k);
  if ((obj.type === undefined ? name : obj.type) !== 'beget')
    throw Error(name + ': expected type beget');
  const login = obj.login === undefined ? '${BEGET_LOGIN}' : obj.login;
  if (typeof login !== 'string' || !login.trim() || (login.includes('$') && !variable.test(login)))
    throw Error(name + ': invalid Beget login');
  const { password, password_file } = obj;
  if (password !== undefined && (typeof password !== 'string' || !variable.test(password)))
    throw Error(name + ': password must reference an environment variable');
  if (
    password_file !== undefined &&
    (typeof password_file !== 'string' || !password_file.startsWith('/') || password !== undefined)
  )
    throw Error(name + ': expected an absolute password_file without password');
  if (name !== 'beget' && (!obj.login || (!password && !password_file)))
    throw Error(name + ': specify login and password or password_file');
  return {
    name,
    login,
    password,
    password_file,
    timeout: duration(obj.propagation_timeout, 7200000),
    interval: duration(obj.propagation_interval, 30000),
  };
}
export function credentials(p: Provider) {
  const resolve = (s: string) => {
    const m = variable.exec(s);
    return m ? process.env[m[1]] : s;
  };
  const login = resolve(p.login);
  const defaults = !p.password && !p.password_file;
  const file = defaults ? process.env.BEGET_PASSWORD_FILE : p.password_file;
  let passwd = defaults ? process.env.BEGET_PASSWORD : p.password && resolve(p.password);
  if (file) {
    if (passwd) throw Error(p.name + ': specify only one password source');
    let bytes: Buffer;
    try {
      bytes = readFileSync(file);
    } catch {
      throw Error(p.name + ': cannot read Beget password file');
    }
    passwd = bytes
      .toString('utf8')
      .replace(/^\uFEFF/, '')
      .replace(/\r?\n$/, '');
    if (!isUtf8(bytes) || /[\r\n\0]/.test(passwd))
      throw Error(p.name + ': expected a single UTF-8 line in Beget password file');
  }
  if (!login || !passwd) throw Error(p.name + ': missing Beget login or API password');
  return { login, passwd };
}
