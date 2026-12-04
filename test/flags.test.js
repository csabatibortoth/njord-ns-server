'use strict';

// The flags of an answer (AES-92): RD and CD are kept from the question; AA, TC, RA, Z and AD start clear, whatever
// the client set (a client's AD asks whether the data is authentic, RFC 6840 5.7, and is no claim of the answer).
// adRequested() tells the handler whether the client asked for AD, by AD or by DO; AD is set only by the handler.

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { after, before, test } = require('node:test');

const named = require('../lib');

const PORT = 15480;
const HOST = '127.0.0.1';
const QUESTION = '076578616d706c6503636f6d00' + '0001' + '0001';

let server;
let seen = null;
let validated = false;

function query(flags, { dnssecOk = false } = {}) {
  const opt = dnssecOk ? '00' + '0029' + '1000' + '00008000' + '0000' : '';
  return Buffer.from('1234' + flags.toString(16).padStart(4, '0') + '0001' + '0000' + '0000' +
                     (dnssecOk ? '0001' : '0000') + QUESTION + opt, 'hex');
}
function udp(message) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
    socket.on('message', (answer) => { clearTimeout(timer); socket.close(); resolve(answer); });
    socket.send(message, PORT, HOST);
  });
}
const F = { qr: 0x8000, aa: 0x0400, tc: 0x0200, rd: 0x0100, ra: 0x0080, z: 0x0040, ad: 0x0020, cd: 0x0010 };
const set = (flags) => Object.keys(F).filter((name) => flags & F[name]);

before(async () => {
  server = named.createServer();
  server.on('query', (q) => {
    seen = q.adRequested();
    if (validated && q.adRequested()) q._flags.ad = true;
    q.addAnswer(q.name(), new named.ARecord('192.0.2.1'), 60);
    server.send(q);
  });
  await new Promise((resolve) => server.listen(PORT, HOST, resolve));
});

after(() => new Promise((resolve) => server.close(resolve)));

test('every flag a client may set wrongly starts clear in the answer; RD and CD are kept', async () => {
  validated = false;
  const all = F.aa | F.tc | F.rd | F.ra | F.z | F.ad | F.cd;
  const answer = await udp(query(all));
  assert.deepEqual(set(answer.readUInt16BE(2)), ['qr', 'rd', 'cd']);
  assert.equal(seen, true, 'the client asked for AD');
});

test('AD in the question is not echoed (dig sets it by default)', async () => {
  validated = false;
  const answer = await udp(query(F.rd | F.ad));
  assert.deepEqual(set(answer.readUInt16BE(2)), ['qr', 'rd']);
});

test('adRequested: by AD, by DO, not without either', async () => {
  await udp(query(F.rd | F.ad));
  assert.equal(seen, true);
  await udp(query(F.rd, { dnssecOk: true }));
  assert.equal(seen, true, 'DO in the OPT record');
  await udp(query(F.rd));
  assert.equal(seen, false);
});

test('a handler that validated the data sets AD, for a client that asked', async () => {
  validated = true;
  try {
    assert.ok(set((await udp(query(F.rd | F.ad))).readUInt16BE(2)).includes('ad'));
    assert.ok(!set((await udp(query(F.rd))).readUInt16BE(2)).includes('ad'), 'not for a client that did not ask');
  } finally {
    validated = false;
  }
});
