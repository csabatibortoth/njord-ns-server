'use strict';

// TSIG (RFC 8945): a request signed with a shared key, and an answer signed with the same key, message by message.
//
//   const keys = tsig.keys([{ name: 'transfer.example.', algorithm: 'hmac-sha256', secret: '<base64>' }]);
//   const check = tsig.verify(query._raw.buf, keys);   // null: not signed; { ok, error, key, ... }
//   if (check && check.ok) query.setSigner(tsig.signer(check));
//
// Only HMAC-SHA256, -384 and -512 are known (no MD5, no SHA-1). A truncated MAC (RFC 8945 5.2.2.1) is checked, and then
// refused by policy with BADTRUNC (5.2.4): only full MACs are accepted.

const crypto = require('node:crypto');

const TYPE_TSIG = 250;
const CLASS_ANY = 255;
const ALGORITHMS = { 'hmac-sha256': 'sha256', 'hmac-sha384': 'sha384', 'hmac-sha512': 'sha512' };
const FUDGE = 300;   // seconds the clocks may differ (RFC 8945 recommends 300)

// The error field of a TSIG record (RFC 8945 5.2); the header of such an answer has NOTAUTH
const ERRORS = { BADSIG: 16, BADKEY: 17, BADTIME: 18, BADTRUNC: 22 };

const canonical = (name) => String(name).toLowerCase().replace(/\.$/, '');

function nameToWire(name) {
  const parts = [];
  for (const label of canonical(name).split('.').filter(Boolean)) {
    const bytes = Buffer.from(label, 'ascii');
    if (bytes.length > 63) throw new RangeError('label too long: ' + label);
    parts.push(Buffer.from([bytes.length]), bytes);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u48 = (n) => { const b = Buffer.alloc(6); b.writeUIntBE(n, 0, 6); return b; };

// A name at `at`, following compression pointers: { name, next } (next: the byte after the name where it was read)
function readName(buf, at) {
  const labels = [];
  let next = -1;
  for (let jumps = 0; jumps < 64; jumps++) {
    if (at >= buf.length) throw new RangeError('name runs past the end');
    const len = buf[at];
    if (len === 0) return { name: labels.join('.').toLowerCase(), next: next === -1 ? at + 1 : next };
    if ((len & 0xC0) === 0xC0) {
      if (at + 1 >= buf.length) throw new RangeError('pointer runs past the end');
      if (next === -1) next = at + 2;
      at = ((len & 0x3F) << 8) | buf[at + 1];
      continue;
    }
    if (len > 63 || at + 1 + len > buf.length) throw new RangeError('bad label');
    labels.push(buf.toString('ascii', at + 1, at + 1 + len));
    at += 1 + len;
  }
  throw new RangeError('too many compression pointers');
}

/**
 * The keys a server knows, by their name: Map(name -> { name, algorithm, hash, secret: Buffer }).
 * keys: [{ name, algorithm = 'hmac-sha256', secret: base64 string or Buffer }]
 */
function keys(list) {
  const map = new Map();
  for (const key of list || []) {
    const algorithm = canonical(key.algorithm || 'hmac-sha256');
    if (!Object.hasOwn(ALGORITHMS, algorithm))
      throw new Error(`unknown TSIG algorithm ${key.algorithm}: one of ${Object.keys(ALGORITHMS).join(', ')}`);
    const secret = Buffer.isBuffer(key.secret) ? key.secret : Buffer.from(String(key.secret || ''), 'base64');
    if (secret.length < 16) throw new Error(`the secret of the TSIG key ${key.name} is too short (at least 16 bytes)`);
    map.set(canonical(key.name), { name: canonical(key.name), algorithm, hash: ALGORITHMS[algorithm], secret });
  }
  return map;
}

// The TSIG variables of RFC 8945 4.3.3: what the MAC covers after the message
function variables({ keyName, algorithm, timeSigned, fudge, error = 0, other = Buffer.alloc(0) }) {
  return Buffer.concat([nameToWire(keyName), u16(CLASS_ANY), Buffer.alloc(4), nameToWire(algorithm), u48(timeSigned),
    u16(fudge), u16(error), u16(other.length), other]);
}

const hmac = (key, ...parts) => crypto.createHmac(key.hash, key.secret).update(Buffer.concat(parts)).digest();

// The TSIG record of a message
function record({ keyName, algorithm, timeSigned, fudge, mac, originalId, error = 0, other = Buffer.alloc(0) }) {
  const rdata = Buffer.concat([nameToWire(algorithm), u48(timeSigned), u16(fudge), u16(mac.length), mac,
    u16(originalId), u16(error), u16(other.length), other]);
  return Buffer.concat([nameToWire(keyName), u16(TYPE_TSIG), u16(CLASS_ANY), Buffer.alloc(4), u16(rdata.length), rdata]);
}

// Skips the records of a section; returns the offset after them
function skipRecords(buf, at, count) {
  for (let i = 0; i < count; i++) {
    at = readName(buf, at).next;
    if (at + 10 > buf.length) throw new RangeError('record is cut off');
    at += 10 + buf.readUInt16BE(at + 8);
    if (at > buf.length) throw new RangeError('record data runs past the end');
  }
  return at;
}

/**
 * Checks the TSIG of a request (RFC 8945 5.2). Returns null when the request is not signed. Otherwise:
 *   { ok: true, key, mac, timeSigned, fudge, id }          signed with a known key, the MAC and the time are right
 *   { ok: false, error: 'BADKEY' | 'BADSIG' | 'BADTIME' | 'BADTRUNC' | 'FORMERR', keyName, algorithm, timeSigned, fudge, id }
 *     (with key and mac for BADTIME and BADTRUNC: the MAC was right, so the answer is signed)
 * The order is that of RFC 8945 5.2: the key, the MAC, the time, the truncation policy. A MAC longer than the hash, or
 * shorter than the larger of 10 bytes and half the hash, is malformed (FORMERR, 5.2.2.1). The TSIG record must be the
 * last record of the additional section, and the only one.
 */
function verify(buf, known, { now = Date.now() } = {}) {
  let at = 12;
  let header;
  try {
    header = { id: buf.readUInt16BE(0), qd: buf.readUInt16BE(4), an: buf.readUInt16BE(6), ns: buf.readUInt16BE(8), ar: buf.readUInt16BE(10) };
    for (let i = 0; i < header.qd; i++) at = readName(buf, at).next + 4;
    at = skipRecords(buf, at, header.an + header.ns);
    let tsigAt = -1;
    for (let i = 0; i < header.ar; i++) {
      const start = at;
      const owner = readName(buf, at);
      const type = buf.readUInt16BE(owner.next);
      at = skipRecords(buf, start, 1);
      if (type === TYPE_TSIG) {
        if (i !== header.ar - 1) return { ok: false, error: 'FORMERR' };   // not the last record
        tsigAt = start;
      }
    }
    if (tsigAt === -1) return null;

    const owner = readName(buf, tsigAt);
    let p = owner.next + 10;
    const alg = readName(buf, p);
    p = alg.next;
    const timeSigned = buf.readUIntBE(p, 6);
    const fudge = buf.readUInt16BE(p + 6);
    const macSize = buf.readUInt16BE(p + 8);
    const mac = buf.subarray(p + 10, p + 10 + macSize);
    p += 10 + macSize;
    const originalId = buf.readUInt16BE(p);
    const otherLen = buf.readUInt16BE(p + 4);
    const base = { keyName: owner.name, algorithm: alg.name, timeSigned, fudge, id: header.id };

    const key = known.get(owner.name);
    if (!key || key.algorithm !== alg.name) return { ok: false, error: 'BADKEY', ...base };
    const full = crypto.createHash(key.hash).digest().length;
    if (macSize > full || macSize < Math.max(10, full / 2)) return { ok: false, error: 'FORMERR', ...base };
    // the message as the client signed it: without the TSIG record, one record less, the original id
    const body = Buffer.from(buf.subarray(0, tsigAt));
    body.writeUInt16BE(originalId, 0);
    body.writeUInt16BE(header.ar - 1, 10);
    const expected = hmac(key, body, variables({ keyName: owner.name, algorithm: alg.name, timeSigned, fudge,
      error: buf.readUInt16BE(p + 2), other: buf.subarray(p + 6, p + 6 + otherLen) }));
    // a truncated MAC is the first bytes of the full one
    if (mac.length !== macSize || !crypto.timingSafeEqual(mac, expected.subarray(0, macSize))) return { ok: false, error: 'BADSIG', ...base };
    const seconds = Math.floor(now / 1000);
    if (Math.abs(seconds - timeSigned) > fudge) return { ok: false, error: 'BADTIME', ...base, key, mac: Buffer.from(mac) };
    if (macSize < full) return { ok: false, error: 'BADTRUNC', ...base, key, mac: Buffer.from(mac) };
    return { ok: true, key, mac: Buffer.from(mac), timeSigned, fudge, id: header.id };
  } catch {
    return { ok: false, error: 'FORMERR' };
  }
}

// The bytes a TSIG record takes in an answer: kept free in every message
function reserve(key, otherLength = 0) {
  const mac = crypto.createHash(key.hash).digest().length;
  return nameToWire(key.name).length + 10 + nameToWire(key.algorithm).length + 16 + mac + otherLength;
}

const withRecord = (message, tsigRecord) => {
  const out = Buffer.concat([message, tsigRecord]);
  out.writeUInt16BE(message.readUInt16BE(10) + 1, 10);
  return out;
};

/**
 * Signs the answer to a request that `verify` accepted: a function that takes the encoded messages and returns them
 * with a TSIG record each (RFC 8945 5.3; every message of a multi-message answer is signed, 5.3.1), and the room it
 * needs. Also for BADTIME and BADTRUNC, whose MAC was right: the answer is signed with the error. For BADTIME
 * (5.2.3) the Time Signed and the Fudge are the request's, and the Other Data holds the time of the server.
 */
function signer(check, { now = Date.now } = {}) {
  const { key } = check;
  const badtime = check.error === 'BADTIME';
  const error = check.ok ? 0 : ERRORS[check.error];
  const sign = (messages) => {
    const seconds = Math.floor(now() / 1000);
    const timeSigned = badtime ? check.timeSigned : seconds;
    const fudge = badtime ? check.fudge : FUDGE;
    const other = badtime ? u48(seconds) : Buffer.alloc(0);
    let prior = check.mac;
    return messages.map((message, index) => {
      const id = message.readUInt16BE(0);
      const mac = index === 0
        ? hmac(key, u16(prior.length), prior, message,
          variables({ keyName: key.name, algorithm: key.algorithm, timeSigned, fudge, error, other }))
        : hmac(key, u16(prior.length), prior, message, u48(timeSigned), u16(fudge));
      prior = mac;
      return withRecord(message, record({ keyName: key.name, algorithm: key.algorithm, timeSigned, fudge, mac,
        originalId: id, error, other }));
    });
  };
  return { sign, reserve: reserve(key, badtime ? 6 : 0) };
}

/**
 * The TSIG record of the answer to a request whose TSIG failed (the header says NOTAUTH). BADKEY and BADSIG (RFC 8945
 * 5.2.1, 5.2.2): unsigned, with the error and no MAC. BADTIME and BADTRUNC: signed (signer()), the MAC was right.
 * A function for setSigner, like signer(); not for FORMERR, which is answered without a TSIG.
 */
function errorRecord(check) {
  if (check.key && check.mac) return signer(check);
  const error = ERRORS[check.error];
  const sign = (messages) => messages.map((message) => withRecord(message, record({ keyName: check.keyName,
    algorithm: check.algorithm, timeSigned: check.timeSigned, fudge: check.fudge, mac: Buffer.alloc(0),
    originalId: message.readUInt16BE(0), error })));
  return { sign, reserve: 300 };
}

// ---- the client side: a signed request, and the check of its answer ----

/**
 * Signs a request (RFC 8945 4.3): returns { buf, mac } - the message with its TSIG record (ARCOUNT + 1), and the MAC,
 * which the answer is checked against. key: one entry of keys().
 */
function signRequest(message, key, { now = Date.now() } = {}) {
  const timeSigned = Math.floor(now / 1000);
  const mac = hmac(key, message, variables({ keyName: key.name, algorithm: key.algorithm, timeSigned, fudge: FUDGE }));
  const buf = withRecord(message, record({ keyName: key.name, algorithm: key.algorithm, timeSigned, fudge: FUDGE, mac,
    originalId: message.readUInt16BE(0) }));
  return { buf, mac };
}

// The TSIG record of a message, or null: { start, keyName, algorithm, timeSigned, fudge, mac, originalId, error, other }
function tsigRecordOf(buf) {
  const header = { qd: buf.readUInt16BE(4), an: buf.readUInt16BE(6), ns: buf.readUInt16BE(8), ar: buf.readUInt16BE(10) };
  let at = 12;
  for (let i = 0; i < header.qd; i++) at = readName(buf, at).next + 4;
  at = skipRecords(buf, at, header.an + header.ns);
  for (let i = 0; i < header.ar; i++) {
    const start = at;
    const owner = readName(buf, at);
    const type = buf.readUInt16BE(owner.next);
    at = skipRecords(buf, start, 1);
    if (type !== TYPE_TSIG) continue;
    if (i !== header.ar - 1) throw new Error('the TSIG record is not the last record of the answer');
    let p = owner.next + 10;
    const alg = readName(buf, p);
    p = alg.next;
    const macSize = buf.readUInt16BE(p + 8);
    const mac = buf.subarray(p + 10, p + 10 + macSize);
    const q = p + 10 + macSize;
    return { start, keyName: owner.name, algorithm: alg.name, timeSigned: buf.readUIntBE(p, 6), fudge: buf.readUInt16BE(p + 6), mac,
      originalId: buf.readUInt16BE(q), error: buf.readUInt16BE(q + 2), other: buf.subarray(q + 6, q + 6 + buf.readUInt16BE(q + 4)) };
  }
  return null;
}

/**
 * Checks the answer to a signed request, message by message (RFC 8945 5.3.1, 5.4.1): the first message must be
 * signed; a later one may be unsigned (at most 99 in a row), and the next signed one covers it. Returns
 * { check(message), finish() }: check throws when a message fails, finish throws when the last one was not signed.
 */
function responseVerifier(key, requestMac, { now = Date.now } = {}) {
  const full = crypto.createHash(key.hash).digest().length;
  let prior = requestMac;
  let first = true;
  let unsigned = [];
  const check = (message) => {
    const tsig = tsigRecordOf(message);
    if (!tsig) {
      if (first) throw new Error('the answer is not signed: the server does not know the key, or something is in between');
      unsigned.push(Buffer.from(message));
      if (unsigned.length > 99) throw new Error('more than 99 messages of the answer are not signed');
      return;
    }
    if (tsig.keyName !== key.name || tsig.algorithm !== key.algorithm) throw new Error('the answer is signed with another key or algorithm');
    if (tsig.error !== 0) {
      const name = Object.keys(ERRORS).find((n) => ERRORS[n] === tsig.error) || String(tsig.error);
      throw new Error(`the server refused the signature of the request: ${name}`);
    }
    if (tsig.mac.length !== full) throw new Error('the MAC of the answer has the wrong length');
    const body = Buffer.from(message.subarray(0, tsig.start));
    body.writeUInt16BE(tsig.originalId, 0);
    body.writeUInt16BE(body.readUInt16BE(10) - 1, 10);
    const expected = first
      ? hmac(key, u16(prior.length), prior, body, variables({ keyName: key.name, algorithm: key.algorithm,
        timeSigned: tsig.timeSigned, fudge: tsig.fudge, error: tsig.error, other: tsig.other }))
      : hmac(key, u16(prior.length), prior, ...unsigned, body, u48(tsig.timeSigned), u16(tsig.fudge));
    if (!crypto.timingSafeEqual(tsig.mac, expected)) throw new Error('the signature of the answer is wrong (BADSIG)');
    if (Math.abs(Math.floor(now() / 1000) - tsig.timeSigned) > tsig.fudge) throw new Error('the time of the answer is off by more than its fudge: check the clocks');
    prior = Buffer.from(tsig.mac);
    first = false;
    unsigned = [];
  };
  const finish = () => {
    if (first || unsigned.length) throw new Error('the last message of the answer is not signed');
  };
  return { check, finish };
}

module.exports = { keys, verify, signer, errorRecord, signRequest, responseVerifier, ALGORITHMS, ERRORS, FUDGE, TYPE_TSIG };
