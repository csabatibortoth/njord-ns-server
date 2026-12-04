'use strict';

// named.transfer (AES-28, Odin as a secondary): AXFR and IXFR from a primary over TCP, signed with TSIG, every message
// of the answer checked; the records parsed; the three forms of an IXFR answer; the failures.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { after, before, test } = require('node:test');

const named = require('../lib');

const PORT = 15540;
const HOST = '127.0.0.1';
const KEY = { name: 'transfer.example.test', algorithm: 'hmac-sha256', secret: crypto.randomBytes(32) };
const keys = named.tsig.keys([KEY]);
const key = keys.get(KEY.name);
const soaOf = (serial) => new named.SOARecord('ns1.example.test', { admin: 'hostmaster.example.test', serial, refresh: 3600, retry: 600, expire: 604800, ttl: 300 });

let server;
let mode = 'axfr';
let many = 2000;
before(async () => {
  server = named.createServer();
  server.on('query', (q) => {
    const check = named.tsig.verify(q._raw.buf, keys);
    if (check && !check.ok) {
      q.setError('enotauth');
      q.setSigner(named.tsig.errorRecord(check));
      return server.send(q);
    }
    if (mode === 'refused' || q.name() !== 'example.test') {
      q.setError('erefuse');
    } else if (q.type() === 'AXFR' || mode.startsWith('axfr')) {
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('example.test', new named.NSRecord('ns1.example.test'), 3600);
      q.addAnswer('example.test', new named.MXRecord('mail.example.test', { priority: 10 }), 300);
      q.addAnswer('ns1.example.test', new named.ARecord('192.0.2.53'), 300);
      q.addAnswer('mail.example.test', new named.AAAARecord('2001:db8::25'), 300);
      q.addAnswer('www.example.test', new named.CNAMERecord('example.test'), 60);
      q.addAnswer('_sip._tcp.example.test', new named.SRVRecord('sip.example.test', 5060, { priority: 1, weight: 5 }), 60);
      for (let i = 0; i < many; i++) q.addAnswer(`h${i}.example.test`, new named.TXTRecord('x'.repeat(60)), 60);
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'current') {
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'ixfr') {
      // 5 -> 6: a deleted, b added; 6 -> 7: b changed
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('example.test', soaOf(5), 3600);
      q.addAnswer('a.example.test', new named.ARecord('192.0.2.1'), 60);
      q.addAnswer('example.test', soaOf(6), 3600);
      q.addAnswer('b.example.test', new named.ARecord('192.0.2.2'), 60);
      q.addAnswer('example.test', soaOf(6), 3600);
      q.addAnswer('b.example.test', new named.ARecord('192.0.2.2'), 60);
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('b.example.test', new named.ARecord('192.0.2.3'), 60);
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'ixfr-wrong-base') {
      // review AES-97 #1: a delta from 4 -> 7 to a client that has 5; its addition alone would fit
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('example.test', soaOf(4), 3600);
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('c.example.test', new named.ARecord('192.0.2.4'), 60);
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'ixfr-backwards') {
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('example.test', soaOf(5), 3600);
      q.addAnswer('example.test', soaOf(3), 3600);
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'ixfr-past') {
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('example.test', soaOf(5), 3600);
      q.addAnswer('example.test', soaOf(9), 3600);
      q.addAnswer('example.test', soaOf(7), 3600);
    } else if (mode === 'empty') {
      // an answer without records
    } else if (mode === 'broken') {
      q.addAnswer('example.test', soaOf(7), 3600);
      q.addAnswer('a.example.test', new named.ARecord('192.0.2.1'), 60);
      q.addAnswer('example.test', soaOf(8), 3600);
    }
    if (check) q.setSigner(named.tsig.signer(check));
    server.send(q);
  });
  await new Promise((resolve) => server.listenTcp(PORT, HOST, resolve));
});
after(() => new Promise((resolve) => server.close(resolve)));

const ask = (extra) => named.transfer({ host: HOST, port: PORT, zone: 'example.test', timeout: 3000, ...extra });

test('AXFR: the whole zone over several messages, signed and checked; every type parsed', async () => {
  mode = 'axfr';
  const result = await ask({ key });
  assert.equal(result.kind, 'axfr');
  assert.equal(result.soa.data.serial, 7);
  assert.deepEqual(result.soa.data, { host: 'ns1.example.test', admin: 'hostmaster.example.test', serial: 7, refresh: 3600, retry: 600, expire: 604800, ttl: 300 });
  assert.equal(result.records.length, 6 + many);
  const byName = (name) => result.records.find((r) => r.name === name);
  assert.deepEqual(byName('example.test'), { name: 'example.test', type: 'NS', ttl: 3600, data: { target: 'ns1.example.test' } });
  assert.deepEqual(result.records[1].data, { priority: 10, exchange: 'mail.example.test' });
  assert.deepEqual(byName('ns1.example.test').data, { target: '192.0.2.53' });
  assert.deepEqual(byName('mail.example.test').data, { target: '2001:db8::25' });
  assert.deepEqual(byName('www.example.test').data, { target: 'example.test' });
  assert.deepEqual(byName('_sip._tcp.example.test').data, { priority: 1, weight: 5, port: 5060, target: 'sip.example.test' });
  assert.deepEqual(byName('h0.example.test'), { name: 'h0.example.test', type: 'TXT', ttl: 60, data: { target: 'x'.repeat(60), strings: ['x'.repeat(60)] } });
  // without a key it works too (this server answers unsigned requests)
  assert.equal((await ask({})).records.length, 6 + many);
});

test('IXFR: the changes, step by step; the SOA alone when current; the whole zone when the primary sends it', async () => {
  mode = 'ixfr';
  const changes = await ask({ type: 'IXFR', serial: 5, key });
  assert.equal(changes.kind, 'ixfr');
  assert.equal(changes.soa.data.serial, 7);
  assert.deepEqual(changes.steps.map((s) => [s.from, s.to, s.deleted.map((r) => r.data.target), s.added.map((r) => r.data.target)]),
    [[5, 6, ['192.0.2.1'], ['192.0.2.2']], [6, 7, ['192.0.2.2'], ['192.0.2.3']]]);
  mode = 'current';
  assert.deepEqual((await ask({ type: 'IXFR', serial: 7, key })).kind, 'current');
  // review AES-97 #1: a delta that does not start from the serial asked for, goes back, or goes past the current one
  mode = 'ixfr-wrong-base';
  await assert.rejects(ask({ type: 'IXFR', serial: 5, key }), /start from serial 4, not from the serial asked for \(5\)/);
  assert.equal((await ask({ type: 'IXFR', serial: 4, key })).steps.length, 1, 'the same answer is right for a client that has 4');
  mode = 'ixfr-backwards';
  await assert.rejects(ask({ type: 'IXFR', serial: 5, key }), /from serial 5 back to 3/);
  mode = 'ixfr-past';
  await assert.rejects(ask({ type: 'IXFR', serial: 5, key }), /past the current serial 7/);
  mode = 'axfr-for-ixfr';
  const whole = await ask({ type: 'IXFR', serial: 1, key });
  assert.equal(whole.kind, 'axfr');
  assert.equal(whole.records.length, 6 + many);
});

test('failures: a refusal, a wrong key, an unsigned answer to a signed request, a broken stream, a closed port', async () => {
  mode = 'refused';
  await assert.rejects(ask({ key }), (err) => err.rcode === 'REFUSED');
  mode = 'axfr';
  const wrong = named.tsig.keys([{ ...KEY, secret: crypto.randomBytes(32) }]).get(KEY.name);
  await assert.rejects(ask({ key: wrong }), /NOTAUTH|refused the signature|not signed/);
  // the server does not know this key name at all: NOTAUTH with an unsigned TSIG (BADKEY)
  const other = named.tsig.keys([{ ...KEY, name: 'other.key' }]).get('other.key');
  await assert.rejects(ask({ key: other }), /NOTAUTH|BADKEY|another key/);
  mode = 'broken';
  await assert.rejects(ask({ type: 'IXFR', serial: 1 }), /another serial/);
  await assert.rejects(named.transfer({ host: HOST, port: 1, zone: 'example.test', timeout: 2000 }), /ECONNREFUSED/);
  await assert.rejects(ask({ zone: 'example.org' }), (err) => err.rcode === 'REFUSED');
  mode = 'empty';
  await assert.rejects(ask({ type: 'IXFR', serial: 1 }), /no records/);
  assert.throws(() => named.transfer({ host: HOST, zone: 'example.test', type: 'IXFR' }), /serial/);
});

test('a tampered answer is refused: one changed byte in a signed message', async () => {
  mode = 'axfr';
  many = 10;
  const net = require('node:net');
  // a proxy that flips one byte of the record data in the answer
  const proxy = net.createServer((client) => {
    const upstream = net.connect(PORT, HOST);
    client.pipe(upstream);
    let first = true;
    upstream.on('data', (chunk) => {
      if (first && chunk.length > 200) {
        chunk = Buffer.from(chunk);
        chunk[150] ^= 0x01;
        first = false;
      }
      client.write(chunk);
    });
    upstream.on('end', () => client.end());
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
  });
  await new Promise((resolve) => proxy.listen(15541, HOST, resolve));
  try {
    await assert.rejects(named.transfer({ host: HOST, port: 15541, zone: 'example.test', key, timeout: 3000 }), /BADSIG|signature/);
  } finally {
    proxy.close();
    many = 2000;
  }
});
