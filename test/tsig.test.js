'use strict';

// TSIG (RFC 8945, AES-27): requests signed by an independent implementation here (not tsig.js), answers checked by
// it; the errors BADKEY, BADSIG, BADTIME and a TSIG that is not the last record; every message of a multi-message
// answer signed; one answer larger than tcpMaxBuffered is written whole.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const net = require('node:net');
const { after, before, test } = require('node:test');

const named = require('../lib');
const { tsig } = named;

const PORT = 15530;
const HOST = '127.0.0.1';
const SECRET = crypto.randomBytes(32);
const KEY = { name: 'transfer.example.test', algorithm: 'hmac-sha256', secret: SECRET };
const keys = tsig.keys([KEY]);
const soa = new named.SOARecord('ns1.example.test', { serial: 7, ttl: 300 });

// ---- an independent client side of RFC 8945 ----
const wire = (name) => Buffer.concat([...name.split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u48 = (n) => { const b = Buffer.alloc(6); b.writeUIntBE(n, 0, 6); return b; };
const vars = (key, time, fudge = 300, error = 0, other = Buffer.alloc(0)) => Buffer.concat([wire(key.name), u16(255), Buffer.alloc(4), wire(key.algorithm), u48(time), u16(fudge), u16(error), u16(other.length), other]);
const mac = (secret, ...parts) => crypto.createHmac('sha256', secret).update(Buffer.concat(parts)).digest();
function tsigRecord(key, time, theMac, id, { error = 0, other = Buffer.alloc(0), fudge = 300 } = {}) {
  const rdata = Buffer.concat([wire(key.algorithm), u48(time), u16(fudge), u16(theMac.length), theMac, u16(id), u16(error), u16(other.length), other]);
  return Buffer.concat([wire(key.name), u16(250), u16(255), Buffer.alloc(4), u16(rdata.length), rdata]);
}
function question(name, type, id = 0x1234) {
  return Buffer.concat([Buffer.from([id >> 8, id & 255, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), wire(name), u16(type), u16(1)]);
}
// a request signed with `key` (secret may differ from the server's), at `time`
// truncate: send only the first bytes of the MAC (RFC 8945 5.2.2.1)
function signed(message, key, { time = Math.floor(Date.now() / 1000), secret = key.secret, extra = null, fudge = 300, truncate = 0 } = {}) {
  const body = extra ? Buffer.concat([message, extra]) : message;
  if (extra) body.writeUInt16BE(body.readUInt16BE(10) + 1, 10);
  const full = mac(secret, body, vars(key, time, fudge));
  const m = truncate ? full.subarray(0, truncate) : full;
  const out = Buffer.concat([body, tsigRecord(key, time, m, body.readUInt16BE(0), { fudge })]);
  out.writeUInt16BE(body.readUInt16BE(10) + 1, 10);
  return { buf: out, mac: m };
}
// the TSIG record at the end of an answer: { mac, time, error, start }
function lastTsig(message) {
  // walk to the last record: the TSIG is appended, so read it from the end by its known shape
  const keyWire = wire(KEY.name);
  const start = message.lastIndexOf(keyWire);
  const at = start + keyWire.length;
  assert.equal(message.readUInt16BE(at), 250, 'the last record is a TSIG');
  let p = at + 10 + wire(KEY.algorithm).length;
  const time = message.readUIntBE(p, 6);
  const fudge = message.readUInt16BE(p + 6);
  const size = message.readUInt16BE(p + 8);
  const m = message.subarray(p + 10, p + 10 + size);
  p += 10 + size;
  const other = message.subarray(p + 6, p + 6 + message.readUInt16BE(p + 4));
  return { mac: m, time, fudge, other, error: message.readUInt16BE(p + 2), start };
}
// the answer without its TSIG record, as it was signed
function unsignedOf(message, start) {
  const body = Buffer.from(message.subarray(0, start));
  body.writeUInt16BE(body.readUInt16BE(10) - 1, 10);
  return body;
}

function tcp(packet, { pauseMs = 0 } = {}) {
  return new Promise((resolve, reject) => {
    const prefix = u16(packet.length);
    const socket = net.connect(PORT, HOST, () => {
      socket.write(Buffer.concat([prefix, packet]));
      // a secondary that reads slowly: the answer waits in the server for it
      if (pauseMs) { socket.pause(); setTimeout(() => socket.resume(), pauseMs); }
    });
    let received = Buffer.alloc(0);
    const out = [];
    const timer = setTimeout(() => { socket.destroy(); resolve(out); }, 8000);
    socket.on('close', () => { clearTimeout(timer); resolve(out); });
    socket.on('error', reject);
    socket.on('data', (chunk) => {
      received = Buffer.concat([received, chunk]);
      while (received.length >= 2 && received.length >= 2 + received.readUInt16BE(0)) {
        out.push(received.subarray(2, 2 + received.readUInt16BE(0)));
        received = received.subarray(2 + received.readUInt16BE(0));
      }
      // an AXFR ends with its second SOA; one message answers the rest
      const count = out.reduce((n, m) => n + m.readUInt16BE(6), 0);
      if (out.length && (out[0][3] & 0x0f) !== 0 || count >= Number(process.env.WANT || 0) + 2) { clearTimeout(timer); socket.destroy(); resolve(out); }
    });
  });
}

let records = 3000;
let server;
before(async () => {
  server = named.createServer({ tcpMaxBuffered: 64 * 1024 });
  server.on('query', (q) => {
    const check = tsig.verify(q._raw.buf, keys);
    if (!check) { q.setError('erefuse'); return server.send(q); }
    if (!check.ok) {
      q.setError(check.error === 'FORMERR' ? 'eformat' : 'enotauth');
      if (check.error !== 'FORMERR') q.setSigner(tsig.errorRecord(check));
      return server.send(q);
    }
    q.addAnswer('example.test', soa, 300);
    for (let i = 0; i < records; i++) q.addAnswer(`h${i}.example.test`, new named.TXTRecord('x'.repeat(100)), 300);
    q.addAnswer('example.test', soa, 300);
    q.setSigner(tsig.signer(check));
    server.send(q);
  });
  await new Promise((resolve) => server.listenTcp(PORT, HOST, resolve));
});
after(() => new Promise((resolve) => server.close(resolve)));

test('verify: not signed is null; signed with the known key is ok; the request MAC is kept for the answer', () => {
  assert.equal(tsig.verify(question('example.test', 252), keys), null);
  const { buf, mac: m } = signed(question('example.test', 252), KEY);
  const check = tsig.verify(buf, keys);
  assert.equal(check.ok, true);
  assert.deepEqual(check.mac, m);
});

test('verify: BADKEY (unknown name or algorithm), BADSIG (other secret), BADTIME (outside the fudge), BADTRUNC, FORMERR (not last, MAC size)', () => {
  const q = question('example.test', 252);
  assert.equal(tsig.verify(signed(q, { ...KEY, name: 'other.key' }).buf, keys).error, 'BADKEY');
  assert.equal(tsig.verify(signed(q, { ...KEY, algorithm: 'hmac-sha512' }).buf, keys).error, 'BADKEY');
  assert.equal(tsig.verify(signed(q, KEY, { secret: crypto.randomBytes(32) }).buf, keys).error, 'BADSIG');
  const old = Math.floor(Date.now() / 1000) - 301;
  assert.equal(tsig.verify(signed(q, KEY, { time: old }).buf, keys).error, 'BADTIME');
  // truncated MACs (RFC 8945 5.2.2.1, 5.2.4): 16 of the 32 bytes of HMAC-SHA256 is a permitted length. A right prefix
  // passes the MAC check and is refused by the policy (full MACs only) with BADTRUNC; a wrong one is BADSIG.
  const truncated = tsig.verify(signed(q, KEY, { truncate: 16 }).buf, keys);
  assert.equal(truncated.error, 'BADTRUNC');
  assert.equal(truncated.mac.length, 16, 'kept for the signed answer');
  assert.equal(tsig.verify(signed(q, KEY, { truncate: 16, secret: crypto.randomBytes(32) }).buf, keys).error, 'BADSIG');
  // shorter than the larger of 10 and half the hash (16), or longer than the hash: malformed
  assert.equal(tsig.verify(signed(q, KEY, { truncate: 15 }).buf, keys).error, 'FORMERR');
  assert.equal(tsig.verify(signed(q, KEY, { truncate: 8 }).buf, keys).error, 'FORMERR');
  const t = Math.floor(Date.now() / 1000);
  const long = Buffer.concat([q, tsigRecord(KEY, t, Buffer.concat([mac(SECRET, q, vars(KEY, t)), Buffer.alloc(1)]), 0x1234)]);
  long.writeUInt16BE(1, 10);
  assert.equal(tsig.verify(long, keys).error, 'FORMERR');
  // the time is checked before the truncation (5.2.3 before 5.2.4)
  assert.equal(tsig.verify(signed(q, KEY, { truncate: 16, time: t - 400 }).buf, keys).error, 'BADTIME');
  // a TSIG followed by another record
  const { buf } = signed(q, KEY);
  const after = Buffer.concat([buf, Buffer.from([0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4])]);
  after.writeUInt16BE(2, 10);
  assert.equal(tsig.verify(after, keys).error, 'FORMERR');
  assert.equal(tsig.verify(Buffer.from([1, 2, 3]), keys).error, 'FORMERR');
  assert.throws(() => tsig.keys([{ name: 'k', algorithm: 'hmac-md5', secret: SECRET }]), /unknown TSIG algorithm/);
  assert.throws(() => tsig.keys([{ name: 'k', secret: Buffer.alloc(8) }]), /too short/);
});

test('a transfer over several messages: every message signed, each MAC chained to the one before (RFC 8945 5.3.1)', async () => {
  process.env.WANT = String(records);
  const { buf, mac: requestMac } = signed(question('example.test', 252), KEY);
  const messages = await tcp(buf);
  assert.ok(messages.length > 1, `${messages.length} messages`);
  assert.equal(messages.reduce((n, m) => n + m.readUInt16BE(6), 0), records + 2);
  let prior = requestMac;
  messages.forEach((message, index) => {
    assert.ok(message.length <= 65535);
    const t = lastTsig(message);
    assert.equal(t.error, 0);
    const body = unsignedOf(message, t.start);
    const expected = index === 0
      ? mac(SECRET, u16(prior.length), prior, body, vars(KEY, t.time))
      : mac(SECRET, u16(prior.length), prior, body, u48(t.time), u16(300));
    assert.deepEqual(t.mac, expected, `message ${index + 1}`);
    prior = t.mac;
  });
});

test('one answer far larger than tcpMaxBuffered (64 KiB here), to a client that reads slowly, is written whole', async () => {
  // about 5 MB: more than the socket buffers of the kernel take, so most of it waits in the server for the client
  records = 40000;
  process.env.WANT = String(records);
  try {
    const messages = await tcp(signed(question('example.test', 252), KEY).buf, { pauseMs: 400 });
    const total = messages.reduce((n, m) => n + m.length, 0);
    assert.equal(messages.reduce((n, m) => n + m.readUInt16BE(6), 0), records + 2, `${total} bytes in ${messages.length} messages`);
    assert.equal(server.stats().tcp.bufferClosed, 0);
  } finally {
    records = 3000;
  }
});

test('the error answers: NOTAUTH; unsigned TSIG for BADKEY and BADSIG; BADTIME and BADTRUNC signed (RFC 8945 5.2.3, 5.2.4)', async () => {
  const q = question('example.test', 252);
  const [badkey] = await tcp(signed(q, { ...KEY, name: 'other.key' }).buf);
  assert.equal(badkey[3] & 0x0f, 9, 'NOTAUTH');
  assert.equal(badkey.readUInt16BE(6), 0);
  const badsig = await tcp(signed(q, KEY, { secret: crypto.randomBytes(32) }).buf);
  const t = lastTsig(badsig[0]);
  assert.deepEqual([badsig[0][3] & 0x0f, t.error, t.mac.length], [9, 16, 0]);

  // BADTIME: Time Signed and Fudge are the request's (a fudge of 200, not the server's 300); Other Data is the server time
  const old = Math.floor(Date.now() / 1000) - 400;
  const request = signed(q, KEY, { time: old, fudge: 200 });
  const [badtime] = await tcp(request.buf);
  const bt = lastTsig(badtime);
  assert.deepEqual([badtime[3] & 0x0f, bt.error, bt.time, bt.fudge], [9, 18, old, 200]);
  assert.equal(bt.other.length, 6);
  const serverTime = bt.other.readUIntBE(0, 6);
  assert.ok(Math.abs(serverTime - Date.now() / 1000) < 5, 'Other Data: the time of the server');
  assert.deepEqual(bt.mac, mac(SECRET, u16(request.mac.length), request.mac, unsignedOf(badtime, bt.start), vars(KEY, old, 200, 18, u48(serverTime))), 'a valid MAC');

  // BADTRUNC: a right 16-byte MAC; the answer is signed over that truncated request MAC, with error 22
  const short = signed(q, KEY, { truncate: 16 });
  const [badtrunc] = await tcp(short.buf);
  const tr = lastTsig(badtrunc);
  assert.deepEqual([badtrunc[3] & 0x0f, badtrunc.readUInt16BE(6), tr.error, tr.mac.length, tr.other.length], [9, 0, 22, 32, 0]);
  const truncatedMac = short.mac.subarray(0, 16);
  assert.deepEqual(tr.mac, mac(SECRET, u16(16), truncatedMac, unsignedOf(badtrunc, tr.start), vars(KEY, tr.time, tr.fudge, 22)), 'a valid MAC');
});
