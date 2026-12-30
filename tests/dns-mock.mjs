import { Resolver } from 'node:dns/promises';
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { readFileSync, writeFileSync, existsSync, appendFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const fqdn = '_acme-challenge.example.test';
const file = '/tmp/zone.json';
const created = '/tmp/created';
const current = () => JSON.parse(readFileSync(file, 'utf8'));
const original = {
  A: [{ value: '192.0.2.1', priority: 10, ttl: 300 }],
  MX: [{ value: 'mail.example.test.', priority: 20, ttl: 300 }],
  TXT: [{ value: 'keep-me', priority: 10, ttl: 300 }],
};

if (process.argv[1] === '/tmp/mock.mjs') {
  writeFileSync(file, JSON.stringify(original));
  // Answer the manager's resolver and Pebble's independent DNS validation.
  const socket = createSocket('udp4');
  function answer(query) {
    const labels = [];
    let i = 12;
    while (query[i]) {
      const len = query[i++];
      labels.push(query.toString('ascii', i, i + len));
      i += len;
    }
    const host = labels.join('.');
    const type = query.readUInt16BE(++i);
    const question = query.subarray(12, i + 4);
    const data = [];
    if (type === 1) data.push(Buffer.from([127, 0, 0, 1]));
    if (type === 2 && host === 'example.test') data.push(Buffer.from('\x02ns\x07example\x04test\x00'));
    if (type === 16 && host === fqdn && existsSync('/tmp/visible'))
      for (const { value } of current().TXT)
        data.push(Buffer.concat([Buffer.from([value.length]), Buffer.from(value)]));
    const header = Buffer.alloc(12);
    query.copy(header, 0, 0, 2);
    header.writeUInt16BE(0x8580, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(data.length, 6);
    const answers = data.flatMap((value) => {
      const rr = Buffer.alloc(12);
      rr.writeUInt16BE(0xc00c);
      rr.writeUInt16BE(type, 2);
      rr.writeUInt16BE(1, 4);
      rr.writeUInt16BE(value.length, 10);
      return [rr, value];
    });
    return Buffer.concat([header, question, ...answers]);
  }
  socket.on('message', (query, remote) => socket.send(answer(query), remote.port, remote.address));
  createServer((client) => {
    let data = Buffer.alloc(0);
    client.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      while (data.length >= 2 && data.length >= 2 + data.readUInt16BE()) {
        const end = 2 + data.readUInt16BE();
        const response = answer(data.subarray(2, end));
        const length = Buffer.alloc(2);
        length.writeUInt16BE(response.length);
        client.write(Buffer.concat([length, response]));
        data = data.subarray(end);
      }
    });
  }).listen(8053, '127.0.0.1');
  socket.bind(8053, '127.0.0.1');
} else {
  const setServers = Resolver.prototype.setServers;
  Resolver.prototype.setServers = function () {
    return setServers.call(this, ['127.0.0.1:8053']);
  };
  globalThis.fetch = async (url, { method, body, redirect }) => {
    assert.equal(method, 'POST');
    assert.equal(redirect, 'error');
    assert.equal(body.get('login'), 'tester');
    assert.equal(body.get('passwd'), 'private-api-value');
    const input = JSON.parse(body.get('input_data'));
    let result;
    if (url === 'https://api.beget.com/api/domain/getSubdomainList') {
      result = existsSync(created) ? [{ fqdn, id: 42, domain_id: 11 }] : [];
    } else if (url === 'https://api.beget.com/api/domain/getList') {
      result = [{ id: 11, fqdn: 'example.test' }];
    } else if (url === 'https://api.beget.com/api/domain/addSubdomainVirtual') {
      assert.deepEqual(input, { subdomain: '_acme-challenge', domain_id: 11 });
      writeFileSync(created, '42', { flag: 'wx' });
      result = 42;
    } else if (url === 'https://api.beget.com/api/dns/getData') {
      if (input.fqdn === 'example.test') {
        result = {
          fqdn: input.fqdn,
          is_beget_dns: true,
          is_under_control: true,
          is_subdomain: false,
          set_type: 1,
        };
      } else {
        assert.equal(input.fqdn, fqdn);
        if (!existsSync(created))
          return Response.json({
            status: 'success',
            answer: { status: 'error', errors: [{ error_code: 'METHOD_FAILED' }] },
          });
        const { A, MX, TXT } = current();
        result = {
          fqdn,
          is_beget_dns: false,
          is_under_control: false,
          is_subdomain: true,
          set_type: 1,
          records: {
            A: A.map(({ value, ttl }) => ({ address: value, ttl })),
            MX: MX.map(({ value, priority, ttl }) => ({ exchange: value, preference: priority, ttl })),
            TXT: TXT.map(({ value, ttl }) => ({ txtdata: value, ttl: ttl ?? 600 })),
          },
        };
      }
    } else {
      assert.equal(url, 'https://api.beget.com/api/dns/changeRecords');
      assert.equal(input.fqdn, fqdn);
      assert.ok(existsSync(created));
      const records = input.records;
      assert.deepEqual(records.A, original.A);
      assert.deepEqual(records.MX, original.MX);
      assert.deepEqual(records.TXT[0], original.TXT[0]);
      appendFileSync('/tmp/writes', records.TXT.length + '\n');
      writeFileSync(file, JSON.stringify(records));
      result = true;
    }
    return Response.json({ status: 'success', answer: { status: 'success', result } });
  };
}
