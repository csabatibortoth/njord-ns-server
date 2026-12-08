'use strict';

// What a DNSSEC signer needs (AES-34): the data of a record as uncompressed bytes, and the DO flag of an answer.
const test = require('node:test');
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const named = require('../lib');

test('encodeRdata: the data alone, names uncompressed', () => {
  const { encodeRdata, queryTypes } = named.Protocol;
  assert.equal(encodeRdata(queryTypes.A, new named.ARecord('192.0.2.1')).toString('hex'), 'c0000201');
  const mx = encodeRdata(queryTypes.MX, new named.MXRecord('a.test', { priority: 10 }));
  assert.equal(mx.toString('hex'), '000a' + '0161' + '0474657374' + '00');
});

test('setDnssecOk() sets the DO flag of the OPT record, only when called', async () => {
  const server = named.createServer();
  server.on('query', (q) => { if (q.name() === 'signed.test') q.setDnssecOk(); server.send(q); });
  await new Promise((resolve) => server.listen(15511, '127.0.0.1', resolve));
  const ask = (label) => new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    socket.on('message', (m) => { socket.close(); resolve(m.readUInt16BE(m.length - 4)); });
    socket.send(Buffer.concat([Buffer.from([0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, label.length]), Buffer.from(label),
      Buffer.from([4, 116, 101, 115, 116, 0, 0, 1, 0, 1, 0, 0, 41, 16, 0, 0, 0, 0x80, 0, 0, 0])]), 15511, '127.0.0.1');
  });
  try {
    assert.equal(await ask('signed'), 0x8000);
    assert.equal(await ask('plain'), 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
