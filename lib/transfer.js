'use strict';

// The client side of a zone transfer: asks a primary for a zone over TCP (AXFR, RFC 5936; IXFR, RFC 1995), signed
// with a TSIG key when one is given (every message of the answer is checked, RFC 8945), and returns its records.
//
//   const result = await named.transfer({ host: '192.0.2.53', zone: 'example.com', type: 'IXFR', serial: 2026120401,
//                                         key: named.tsig.keys([{ name, algorithm, secret }]).get(name) });
//
// result:
//   { kind: 'axfr', soa, records }                  the whole zone (also the answer to an IXFR the primary could not
//                                                   answer with changes); records without the SOA
//   { kind: 'ixfr', soa, steps: [{ from, to, deleted, added }] }   the changes since `serial`, oldest first
//   { kind: 'current', soa }                        an IXFR whose serial is the current one (or newer)
// A record: { name, type, ttl, data } - data as the record classes of this package take it: A/AAAA/CNAME/NS/PTR
// { target }, MX { exchange, priority }, SRV { target, port, priority, weight }, TXT { target, strings }, SOA { host,
// admin, serial, refresh, retry, expire, ttl } (ttl: the minimum field); CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS and DNAME
// as their classes (rdata.js); another type { rdata: '<hex>' }, named TYPE<n> when this package has no name for it.

const net = require('node:net');
const crypto = require('node:crypto');
const protocol = require('./protocol');
const tsig = require('./tsig');
const rdata = require('./rdata');

const TYPES = protocol.queryTypes;
const RCODES = { 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED', 9: 'NOTAUTH', 10: 'NOTZONE' };

const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

function wireName(name) {
  const parts = [];
  for (const label of String(name).toLowerCase().replace(/\.$/, '').split('.').filter(Boolean)) {
    const bytes = Buffer.from(label, 'ascii');
    if (bytes.length > 63) throw new RangeError('label too long: ' + label);
    parts.push(Buffer.from([bytes.length]), bytes);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

// A name at `at`, following compression pointers: { name, next }
function readName(buf, at) {
  const labels = [];
  let next = -1;
  for (let jumps = 0; jumps < 128; jumps++) {
    if (at >= buf.length) throw new RangeError('a name runs past the end of the message');
    const len = buf[at];
    if (len === 0) return { name: labels.join('.').toLowerCase(), next: next === -1 ? at + 1 : next };
    if ((len & 0xC0) === 0xC0) {
      if (next === -1) next = at + 2;
      at = ((len & 0x3F) << 8) | buf[at + 1];
      continue;
    }
    if (len > 63 || at + 1 + len > buf.length) throw new RangeError('a bad label in the message');
    labels.push(buf.toString('ascii', at + 1, at + 1 + len));
    at += 1 + len;
  }
  throw new RangeError('too many compression pointers');
}

function ipv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
  // the longest run of zero groups becomes ::
  let best = { at: -1, len: 0 };
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > best.len && j - i > 1) best = { at: i, len: j - i };
    i = j;
  }
  if (best.at === -1) return groups.join(':');
  return `${groups.slice(0, best.at).join(':')}::${groups.slice(best.at + best.len).join(':')}`;
}

// The data of a record, by its type
function rdataOf(buf, type, at, length) {
  const end = at + length;
  switch (type) {
    case 'A': return { target: [...buf.subarray(at, end)].join('.') };
    case 'AAAA': return { target: ipv6(buf.subarray(at, end)) };
    case 'CNAME': case 'NS': case 'PTR': return { target: readName(buf, at).name };
    case 'MX': return { priority: buf.readUInt16BE(at), exchange: readName(buf, at + 2).name };
    case 'SRV': return { priority: buf.readUInt16BE(at), weight: buf.readUInt16BE(at + 2), port: buf.readUInt16BE(at + 4), target: readName(buf, at + 6).name };
    case 'TXT': {
      const strings = [];
      for (let p = at; p < end; p += 1 + buf[p]) strings.push(buf.toString('utf8', p + 1, p + 1 + buf[p]));
      return { target: strings.join(''), strings };
    }
    case 'SOA': {
      const host = readName(buf, at);
      const admin = readName(buf, host.next);
      const p = admin.next;
      return { host: host.name, admin: admin.name, serial: buf.readUInt32BE(p), refresh: buf.readUInt32BE(p + 4),
        retry: buf.readUInt32BE(p + 8), expire: buf.readUInt32BE(p + 12), ttl: buf.readUInt32BE(p + 16) };
    }
    // the types of rdata.js (CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME), and any other as { rdata: hex }
    default: return rdata.decode(type, buf, at, length, readName);
  }
}

/**
 * The answer section of a message: { id, rcode, question, records }. The other sections (the TSIG record) are left.
 */
function parseAnswer(buf) {
  if (buf.length < 12) throw new RangeError('the message is shorter than its header');
  const id = buf.readUInt16BE(0);
  const rcode = buf[3] & 0x0F;
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let at = 12;
  let question = null;
  for (let i = 0; i < qd; i++) {
    const q = readName(buf, at);
    question = { name: q.name, type: buf.readUInt16BE(q.next) };
    at = q.next + 4;
  }
  const records = [];
  for (let i = 0; i < an; i++) {
    const owner = readName(buf, at);
    if (owner.next + 10 > buf.length) throw new RangeError('a record is cut off');
    const number = buf.readUInt16BE(owner.next);
    const ttl = buf.readUInt32BE(owner.next + 4);
    const length = buf.readUInt16BE(owner.next + 8);
    const start = owner.next + 10;
    if (start + length > buf.length) throw new RangeError('the data of a record runs past the end');
    const type = typeof TYPES[number] === 'string' ? TYPES[number] : `TYPE${number}`;
    records.push({ name: owner.name, type, ttl, data: rdataOf(buf, type, start, length) });
    at = start + length;
  }
  return { id, rcode, question, records };
}

// The request: an AXFR, or an IXFR with the SOA of the serial we have in the authority section (RFC 1995 3)
function request(id, zone, type, serial) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(1, 4);
  const parts = [header, wireName(zone), u16(TYPES[type]), u16(1)];
  if (type === 'IXFR') {
    header.writeUInt16BE(1, 8);
    const rdata = Buffer.concat([wireName(zone), wireName(zone), u32(serial), Buffer.alloc(16)]);
    parts.push(Buffer.from([0xC0, 12]), u16(TYPES.SOA), u16(1), u32(0), u16(rdata.length), rdata);
  }
  return Buffer.concat(parts);
}

// Reads the stream of records and says when it is complete: the state of an AXFR or IXFR answer
// RFC 1982: whether serial a is newer than b
const newer = (a, b) => a !== b && ((a - b) >>> 0) < 0x80000000;

function collector(type, serial) {
  const all = [];
  let soa = null;
  let mode = null;   // 'axfr' | 'ixfr' | 'current'
  let done = false;
  const steps = [];
  let step = null;
  let phase = null;  // 'deleted' | 'added'
  const add = (record) => {
    if (done) throw new Error('records after the end of the transfer');
    all.push(record);
    if (all.length === 1) {
      if (record.type !== 'SOA') throw new Error('the transfer does not start with the SOA record of the zone');
      soa = record;
      return;
    }
    if (all.length === 2) {
      const incremental = type === 'IXFR' && record.type === 'SOA' && record.data.serial !== soa.data.serial;
      mode = incremental ? 'ixfr' : 'axfr';
    }
    if (mode === 'axfr') {
      if (record.type === 'SOA') {
        if (record.data.serial !== soa.data.serial) throw new Error('the transfer ends with another serial than it started with');
        done = true;
      }
      return;
    }
    // ixfr: SOA(from) deleted... SOA(to) added... and so on; the end is the SOA of the newest serial after a step to it
    if (record.type === 'SOA') {
      if (phase === 'deleted') {
        // review AES-97 #1: every step goes forward, and none goes past the current serial
        if (!newer(record.data.serial, step.from)) throw new Error(`a change of the transfer goes from serial ${step.from} back to ${record.data.serial}`);
        if (newer(record.data.serial, soa.data.serial)) throw new Error(`a change of the transfer goes past the current serial ${soa.data.serial}`);
        step.to = record.data.serial;
        step.soaTo = record;
        phase = 'added';
      } else if (step && step.to === soa.data.serial) {
        done = true;
      } else {
        if (step && record.data.serial !== step.to) throw new Error('the changes of the transfer do not follow each other');
        // review AES-97 #1: the first change starts from the serial asked for, or it is not a delta of the copy held
        if (!step && record.data.serial !== serial) {
          throw new Error(`the changes of the transfer start from serial ${record.data.serial}, not from the serial asked for (${serial})`);
        }
        step = { from: record.data.serial, to: null, deleted: [], added: [] };
        steps.push(step);
        phase = 'deleted';
      }
      return;
    }
    if (!step) throw new Error('a record before the first change');
    step[phase].push(record);
  };
  // after a whole message: an IXFR answered with the SOA alone is complete (the serial asked is the current one)
  const afterMessage = () => {
    if (all.length === 0) throw new Error('the answer has no records: the primary does not hold the zone');
    if (type === 'IXFR' && all.length === 1) {
      mode = 'current';
      done = true;
    }
  };
  const result = () => {
    if (mode === 'current') return { kind: 'current', soa };
    if (mode === 'ixfr') return { kind: 'ixfr', soa, steps };
    return { kind: 'axfr', soa, records: all.slice(1, -1) };
  };
  return { add, afterMessage, isDone: () => done, result, serial };
}

/**
 * Asks a primary for a zone. options: { host, port = 53, zone, type = 'AXFR' | 'IXFR', serial (for IXFR), key (an
 * entry of tsig.keys(), optional), timeout = 30000 (ms without progress), maxBytes = 512 MiB, localAddress, connect }.
 * Rejects with an Error (err.rcode for an answer with an error code) when the transfer fails.
 */
function transfer(options) {
  const { host, port = 53, zone, type = 'AXFR', serial, key = null, timeout = 30000, maxBytes = 512 * 1024 * 1024,
    localAddress, connect = net.connect, now } = options;
  if (!['AXFR', 'IXFR'].includes(type)) throw new TypeError('type must be AXFR or IXFR');
  if (type === 'IXFR' && !Number.isInteger(serial)) throw new TypeError('an IXFR needs the serial we have');
  const name = String(zone).toLowerCase().replace(/\.$/, '');
  const id = crypto.randomInt(0x10000);
  let message = request(id, name, type, serial);
  let verifier = null;
  if (key) {
    const signed = tsig.signRequest(message, key, now ? { now: now() } : undefined);
    message = signed.buf;
    verifier = tsig.responseVerifier(key, signed.mac, now ? { now } : undefined);
  }
  const state = collector(type, serial);

  return new Promise((resolve, reject) => {
    let settled = false;
    let received = Buffer.alloc(0);
    let total = 0;
    const socket = connect({ host, port, localAddress });
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };
    socket.setTimeout(timeout, () => finish(new Error(`no answer from ${host}:${port} for ${timeout / 1000} s`)));
    socket.on('error', (err) => finish(new Error(`${host}:${port}: ${err.message}`)));
    socket.on('close', () => finish(new Error(`${host}:${port} closed the connection before the transfer was complete`)));
    socket.on('connect', () => socket.write(Buffer.concat([u16(message.length), message])));
    socket.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) return finish(new Error(`the transfer is larger than ${maxBytes} bytes`));
      received = Buffer.concat([received, chunk]);
      try {
        while (received.length >= 2 && received.length >= 2 + received.readUInt16BE(0)) {
          const one = received.subarray(2, 2 + received.readUInt16BE(0));
          received = received.subarray(2 + one.length);
          if (verifier) verifier.check(one);
          const answer = parseAnswer(one);
          if (answer.id !== id) throw new Error('an answer with another id');
          if (answer.rcode !== 0) {
            const err = new Error(`${host}:${port} answered ${RCODES[answer.rcode] || answer.rcode} for the ${type} of ${name}`);
            err.rcode = RCODES[answer.rcode] || answer.rcode;
            throw err;
          }
          if (answer.question && (answer.question.name !== name || TYPES[answer.question.type] !== type)) throw new Error('an answer for another question');
          for (const record of answer.records) state.add(record);
          state.afterMessage();
          if (state.isDone()) {
            if (verifier) verifier.finish();
            return finish(null, state.result());
          }
        }
      } catch (err) {
        finish(err);
      }
    });
  });
}

module.exports = { transfer, parseAnswer };
