'use strict';

// The additional section (AES-29): addAdditional() writes records after the authority section and before our OPT record.
const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const named = require('../lib');

const question = (name, edns) => Buffer.concat([
  Buffer.from([0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, edns ? 1 : 0]),
  ...name.split('.').flatMap((label) => [Buffer.from([label.length]), Buffer.from(label)]),
  Buffer.from([0, 0, 1, 0, 1]),
  ...(edns ? [Buffer.from([0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0])] : [])
]);

test('a referral: no answer, the NS records, and their address in the additional section', async () => {
  const server = named.createServer();
  server.on('query', (q) => {
    q.addAuthority('sub.example.test', new named.NSRecord('ns.sub.example.test'), 300);
    q.addAdditional('ns.sub.example.test', new named.ARecord('192.0.2.53'), 300);
    assert.deepEqual(q.additional().map((r) => [r.name, r.type, r.ttl]), [['ns.sub.example.test', 'A', 300]]);
    server.send(q);
  });
  await new Promise((resolve) => server.listen(15510, '127.0.0.1', resolve));
  try {
    for (const edns of [false, true]) {
      const answer = await new Promise((resolve, reject) => {
        const socket = dgram.createSocket('udp4');
        const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
        socket.on('message', (m) => { clearTimeout(timer); socket.close(); resolve(m); });
        socket.send(question('host.sub.example.test', edns), 15510, '127.0.0.1');
      });
      assert.deepEqual([6, 8, 10].map((at) => answer.readUInt16BE(at)), [0, 1, edns ? 2 : 1]);
      assert.ok(answer.includes(Buffer.from([192, 0, 2, 53])));
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
