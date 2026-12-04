'use strict';

// EDNS0 (AES-30, RFC 6891): a query with one OPT record of version 0 gets an answer with an OPT record of ours (UDP
// size 1232, version 0, DO clear, no options); a query without one gets none; a version above 0 is answered BADVERS
// with an OPT record of version 0; more than one OPT record, one outside the additional section, one not for the root,
// or records that can not be read are answered FORMERR without one. The last two never reach the query handler.

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const net = require('node:net');
const { after, before, test } = require('node:test');

const named = require('../lib');

const PORT = 15460;
const HOST = '127.0.0.1';
const QUESTION = '076578616d706c6503636f6d00' + '0001' + '0001'; // example.com A IN
const OPT_SIZE = 11;

let server;
const handled = [];

// header with the counts (an, ns, ar), the question, then the records given as hex
function query({ an = 0, ns = 0, ar = 0, records = '', type = '0001' } = {}) {
  const hex = (n) => n.toString(16).padStart(4, '0');
  return Buffer.from('1234' + '0100' + '0001' + hex(an) + hex(ns) + hex(ar) +
                     QUESTION.replace(/0001(0001)$/, type + '$1') + records, 'hex');
}
// an OPT record: root name, type 41, UDP size, ttl = ext rcode, version, DO
function opt({ size = 4096, version = 0, dnssecOk = false, name = '00', data = '' } = {}) {
  const ttl = ((version << 16) | (dnssecOk ? 0x8000 : 0)) >>> 0;
  return name + '0029' + size.toString(16).padStart(4, '0') + ttl.toString(16).padStart(8, '0') +
         (data.length / 2).toString(16).padStart(4, '0') + data;
}

function udp(message) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
    socket.on('message', (answer) => { clearTimeout(timer); socket.close(); resolve(answer); });
    socket.send(message, PORT, HOST);
  });
}

// the OPT record at the end of an answer: { size, extendedRcode, version, flags, rdlength }
function answerOpt(answer) {
  if (answer.readUInt16BE(10) === 0) return null;
  const at = answer.length - OPT_SIZE;
  assert.equal(answer[at], 0, 'root name');
  assert.equal(answer.readUInt16BE(at + 1), 41);
  return {
    size: answer.readUInt16BE(at + 3),
    extendedRcode: answer[at + 5],
    version: answer[at + 6],
    flags: answer.readUInt16BE(at + 7),
    rdlength: answer.readUInt16BE(at + 9),
  };
}
const rcode = (answer) => answer.readUInt16BE(2) & 0x0F;

before(async () => {
  server = named.createServer();
  server.on('query', (q) => {
    handled.push({ name: q.name(), edns: q.edns() });
    if (q.type() === 'TXT') {
      for (let i = 0; i < 40; i++) q.addAnswer(q.name(), new named.TXTRecord('t'.repeat(200) + i), 60);
    } else {
      q.addAnswer(q.name(), new named.ARecord('192.0.2.1'), 60);
    }
    server.send(q);
  });
  await new Promise((resolve) => server.listen(PORT, HOST, resolve));
  await new Promise((resolve) => server.listenTcp(PORT, HOST, resolve));
});

after(() => new Promise((resolve) => server.close(resolve)));

test('a query with OPT version 0: our OPT in the answer; the handler sees the size and DO of the client', async () => {
  handled.length = 0;
  const answer = await udp(query({ ar: 1, records: opt({ size: 4096, dnssecOk: true, data: '000a00080102030405060708' }) }));
  assert.equal(rcode(answer), 0);
  assert.equal(answer.readUInt16BE(6), 1);
  assert.deepEqual(answerOpt(answer), { size: 1232, extendedRcode: 0, version: 0, flags: 0, rdlength: 0 }, 'DO clear, the cookie option not echoed');
  assert.deepEqual(handled, [{ name: 'example.com', edns: { version: 0, udpSize: 4096, do: true } }]);
});

test('a query without OPT: no OPT in the answer, edns() is null', async () => {
  handled.length = 0;
  const answer = await udp(query());
  assert.equal(answer.readUInt16BE(10), 0);
  assert.equal(handled[0].edns, null);
});

test('EDNS version 1: BADVERS with an OPT record of version 0, and the handler is not asked', async () => {
  handled.length = 0;
  const before = server.stats().edns.badvers;
  const answer = await udp(query({ ar: 1, records: opt({ version: 1 }) }));
  assert.equal(rcode(answer), 0, 'the lower 4 bits of 16');
  assert.equal(answer.readUInt16BE(6), 0, 'no answers');
  assert.deepEqual(answerOpt(answer), { size: 1232, extendedRcode: 1, version: 0, flags: 0, rdlength: 0 }, 'extended rcode 1 << 4 = 16');
  assert.equal(handled.length, 0);
  assert.equal(server.stats().edns.badvers, before + 1);
});

for (const [what, message] of [
  ['two OPT records', () => query({ ar: 2, records: opt() + opt() })],
  ['an OPT record in the answer section', () => query({ an: 1, records: opt() })],
  ['an OPT record in the authority section', () => query({ ns: 1, ar: 0, records: opt() })],
  ['an OPT record for a name other than the root', () => query({ ar: 1, records: opt({ name: '016100' }) })],
  ['an OPT record that is cut off', () => query({ ar: 1, records: opt().slice(0, 12) })],
  ['an OPT record whose data runs past the end', () => query({ ar: 1, records: opt({ data: '0001' }).slice(0, -4) })],
]) {
  test(`${what}: FORMERR without OPT, the handler is not asked`, async () => {
    handled.length = 0;
    const before = server.stats().edns.formerr;
    const answer = await udp(message());
    assert.equal(rcode(answer), 1);
    assert.equal(answer.readUInt16BE(10), 0, 'no OPT');
    assert.equal(handled.length, 0);
    assert.equal(server.stats().edns.formerr, before + 1);
  });
}

test('other records in the additional section next to the OPT one are fine', async () => {
  // an A record for a.example before the OPT record
  const a = '0161076578616d706c6500' + '0001' + '0001' + '0000003c' + '0004' + 'c0000201';
  const answer = await udp(query({ ar: 2, records: a + opt() }));
  assert.equal(rcode(answer), 0);
  assert.equal(answerOpt(answer).size, 1232);
});

test('an answer cut short to TC (as Odin does for UDP) keeps its OPT record, and the OPT is in its size', async () => {
  const q = named.Query.createQuery(named.Query.parse({ buf: query({ ar: 1, records: opt() }) }, { address: HOST, port: 1 }));
  q.addAnswer('example.com', new named.ARecord('192.0.2.1'), 60);
  q.encode();
  const full = q._raw.len;
  q._answers = [];
  q._flags.tc = true;
  q.encode();
  assert.equal(q._raw.buf.readUInt16BE(10), 1);
  assert.equal(q._raw.len, 12 + 17 + OPT_SIZE);
  assert.equal(full, 12 + 17 + 16 + OPT_SIZE);
});

test('setError(ebadvers) needs a query with EDNS', () => {
  const q = named.Query.createQuery(named.Query.parse({ buf: query() }, { address: HOST, port: 1 }));
  assert.throws(() => q.setError('ebadvers'), /EDNS/);
});

test('over TCP, an answer split over several messages has the OPT record in each, within 65535 bytes', async () => {
  const many = [];
  server.removeAllListeners('query');
  server.on('query', (q) => {
    for (let i = 0; i < 2000; i++) many.push(i), q.addAnswer(q.name(), new named.TXTRecord('x'.repeat(100) + i), 60);
    server.send(q);
  });
  const message = query({ ar: 1, records: opt(), type: '0010' });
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
      if (at === received.length && out.reduce((n, m) => n + m.readUInt16BE(6), 0) === 2000) {
        socket.destroy();
        resolve(out);
      }
    });
  });
  assert.ok(messages.length > 1);
  for (const m of messages) {
    assert.ok(m.length <= 65535);
    assert.equal(m.readUInt16BE(10), 1);
    assert.equal(answerOpt(m).size, 1232);
  }
});

test('FORMERR and BADVERS answers are never larger than the question (they bypass a rate limiter)', async () => {
  for (const message of [
    query({ ar: 1, records: opt({ version: 1 }) }),
    query({ ar: 1, records: opt({ version: 1, data: '000a00080102030405060708' }) }),
    query({ ar: 2, records: opt() + opt() }),
    query({ an: 1, records: opt() }),
    query({ ar: 1, records: opt({ name: '016100' }) }),
  ]) {
    const answer = await udp(message);
    assert.ok(answer.length <= message.length, `${answer.length} > ${message.length}`);
  }
});
