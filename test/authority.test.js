'use strict';

// The authority section (AES-26): query.addAuthority() writes records after the answers and before our OPT record,
// nsCount says how many; a multi-message answer has them in its last message, or in one of their own after it.

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const net = require('node:net');
const { Resolver } = require('node:dns').promises;
const { after, before, test } = require('node:test');

const named = require('../lib');

const PORT = 15500;
const HOST = '127.0.0.1';
const SOA = new named.SOARecord('ns1.example.test', { admin: 'hostmaster.example.test', serial: 7, refresh: 3600, retry: 600, expire: 604800, ttl: 300 });

let server;

function question(name, type, { edns = false } = {}) {
  const labels = name.split('.').flatMap((label) => [Buffer.from([label.length]), Buffer.from(label)]);
  const parts = [Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, edns ? 1 : 0]), ...labels, Buffer.from([0, 0, type, 0, 1])];
  if (edns) parts.push(Buffer.from([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]));
  return Buffer.concat(parts);
}
function udp(message) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
    socket.on('message', (answer) => { clearTimeout(timer); socket.close(); resolve(answer); });
    socket.send(message, PORT, HOST);
  });
}
const counts = (m) => ({ an: m.readUInt16BE(6), ns: m.readUInt16BE(8), ar: m.readUInt16BE(10), rcode: m[3] & 0x0f });

before(async () => {
  server = named.createServer();
  server.on('query', (q) => {
    const name = q.name();
    if (name === 'missing.example.test') {
      q.setError('enoname');
      q.addAuthority('example.test', SOA, 300);
    } else if (name === 'nodata.example.test') {
      q.addAuthority('example.test', SOA, 300);
    } else if (name === 'many.example.test') {
      for (let i = 0; i < 2000; i++) q.addAnswer(name, new named.TXTRecord('x'.repeat(100) + i), 60);
      q.addAuthority('example.test', SOA, 300);
    } else {
      q.addAnswer(name, new named.ARecord('192.0.2.1'), 60);
    }
    server.send(q);
  });
  await new Promise((resolve) => server.listen(PORT, HOST, resolve));
  await new Promise((resolve) => server.listenTcp(PORT, HOST, resolve));
});

after(() => new Promise((resolve) => server.close(resolve)));

test('NXDOMAIN with the SOA in the authority section: nsCount 1, read back by a resolver as ENOTFOUND', async () => {
  const answer = await udp(question('missing.example.test', 1));
  assert.deepEqual(counts(answer), { an: 0, ns: 1, ar: 0, rcode: 3 });
  // the record after the question: example.test SOA IN 300 (checked by its bytes)
  const at = 12 + 'missing.example.test'.length + 2 + 4; // the question: labels + root + type + class
  assert.equal(answer[at] & 0xc0, 0xc0, 'the owner name is a pointer into the question (compression)');
  assert.equal(answer.readUInt16BE(at + 2), 6, 'type SOA');
  assert.equal(answer.readUInt32BE(at + 2 + 4), 300, 'its TTL');
  const resolver = new Resolver({ tries: 1, timeout: 2000 });
  resolver.setServers([`${HOST}:${PORT}`]);
  await assert.rejects(resolver.resolve4('missing.example.test'), { code: 'ENOTFOUND' });
});

test('NODATA: no answers, NOERROR, the SOA in the authority section', async () => {
  assert.deepEqual(counts(await udp(question('nodata.example.test', 1))), { an: 0, ns: 1, ar: 0, rcode: 0 });
});

test('with EDNS the OPT record follows the authority section', async () => {
  const answer = await udp(question('missing.example.test', 1, { edns: true }));
  assert.deepEqual(counts(answer), { an: 0, ns: 1, ar: 1, rcode: 3 });
  assert.equal(answer.readUInt16BE(answer.length - 11 + 1), 41, 'the last record is the OPT one');
});

test('an answer without authority records has nsCount 0, and query.authority() lists what was added', () => {
  const q = named.Query.createQuery(named.Query.parse({ buf: question('www.example.test', 1) }, { address: HOST, port: 1 }));
  q.addAnswer('www.example.test', new named.ARecord('192.0.2.1'), 60);
  q.encode();
  assert.equal(q._raw.buf.readUInt16BE(8), 0);
  q.addAuthority('example.test', SOA, 300);
  assert.deepEqual(q.authority().map((r) => [r.name, r.type, r.ttl]), [['example.test', 'SOA', 300]]);
  q.encode();
  assert.equal(q._raw.buf.readUInt16BE(8), 1);
  assert.throws(() => q.addAuthority('example.test', SOA, -1), RangeError);
});

test('over TCP, an answer split over several messages has the authority records in the last one only', async () => {
  const message = question('many.example.test', 16);
  const prefix = Buffer.alloc(2);
  prefix.writeUInt16BE(message.length);
  const messages = await new Promise((resolve, reject) => {
    const socket = net.connect(PORT, HOST, () => socket.write(Buffer.concat([prefix, message])));
    let received = Buffer.alloc(0);
    socket.on('error', reject);
    socket.on('data', (chunk) => {
      received = Buffer.concat([received, chunk]);
      const out = [];
      let at = 0;
      while (received.length - at >= 2 && received.length - at >= 2 + received.readUInt16BE(at)) {
        out.push(received.subarray(at + 2, at + 2 + received.readUInt16BE(at)));
        at += 2 + received.readUInt16BE(at);
      }
      if (at === received.length && out.reduce((n, m) => n + m.readUInt16BE(6), 0) === 2000 && out.some((m) => m.readUInt16BE(8) > 0)) {
        socket.destroy();
        resolve(out);
      }
    });
  });
  assert.ok(messages.length > 1);
  assert.deepEqual(messages.map((m) => m.readUInt16BE(8)), [...Array(messages.length - 1).fill(0), 1]);
});

test('encodeMessages: authority records that do not fit in the last message get one of their own', () => {
  const q = named.Query.createQuery(named.Query.parse({ buf: question('x.example.test', 16) }, { address: HOST, port: 1 }));
  for (let i = 0; i < 3; i++) q.addAnswer('x.example.test', new named.TXTRecord('y'.repeat(150)), 60);
  q.addAuthority('example.test', SOA, 300);
  // room for the header, the question and three TXT records: not for the SOA as well
  const messages = q.encodeMessages(12 + 18 + 3 * (2 + 10 + 151) + 20);
  assert.deepEqual(messages.map((m) => [m.readUInt16BE(6), m.readUInt16BE(8)]), [[3, 0], [0, 1]]);
});
