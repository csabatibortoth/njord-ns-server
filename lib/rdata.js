'use strict';

// The data of the record types added in 2.6.0, on the wire, both ways: CAA (RFC 8659), TLSA (RFC 6698), SSHFP
// (RFC 4255), NAPTR (RFC 3403), SVCB and HTTPS (RFC 9460), DNAME (RFC 6672) and a type this package has no class for
// (RFC 3597: its data as hex). Names inside their data are never compressed (RFC 3597 4).
//
// The data is an object with the properties of the record classes:
//   CAA    { flags, tag, value }
//   TLSA   { usage, selector, matchingType, certificate }      certificate: hex
//   SSHFP  { algorithm, fingerprintType, fingerprint }          fingerprint: hex
//   NAPTR  { order, preference, flags, service, regexp, replacement }
//   SVCB / HTTPS { priority, target, params }                   params: see SVC_KEYS
//   DNAME  { target }
//   TYPE<n> { rdata }                                          rdata: hex, may be empty

const net = require('node:net');

const TYPE_CODES = { NAPTR: 35, DNAME: 39, SSHFP: 44, TLSA: 52, SVCB: 64, HTTPS: 65, CAA: 257 };

// The service parameters of SVCB and HTTPS (RFC 9460 14.3.2), in presentation names. A key without a name is keyNNNNN,
// its value hex.
const SVC_KEYS = { mandatory: 0, alpn: 1, 'no-default-alpn': 2, port: 3, ipv4hint: 4, ech: 5, ipv6hint: 6, dohpath: 7 };
const SVC_NAMES = Object.fromEntries(Object.entries(SVC_KEYS).map(([name, key]) => [key, name]));
// own entries only: an inherited name (constructor, toString) is not a parameter (review AES-33 #1)
const svcKey = (name) => {
  if (typeof name !== 'string') return null;
  if (Object.hasOwn(SVC_KEYS, name)) return SVC_KEYS[name];
  return /^key(\d{1,5})$/.test(name) && Number(name.slice(3)) <= 65535 ? Number(name.slice(3)) : null;
};
const svcName = (key) => (Object.hasOwn(SVC_NAMES, key) ? SVC_NAMES[key] : `key${key}`);

const HEX = /^(?:[0-9a-f]{2})*$/i;
const u8 = (n) => Buffer.from([n]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };

// A name, uncompressed; '.' and '' are the root
function wireName(name) {
  const parts = [];
  for (const label of String(name).replace(/\.$/, '').split('.').filter(Boolean)) {
    const bytes = Buffer.from(label, 'ascii');
    if (bytes.length > 63) throw new RangeError('label too long: ' + label);
    parts.push(u8(bytes.length), bytes);
  }
  parts.push(u8(0));
  return Buffer.concat(parts);
}

function charString(text) {
  const bytes = Buffer.from(String(text), 'utf8');
  if (bytes.length > 255) throw new RangeError('a character-string is longer than 255 bytes');
  return Buffer.concat([u8(bytes.length), bytes]);
}

function ipv6Bytes(address) {
  // expand :: and an embedded IPv4 address to 8 groups
  let text = address;
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const o = v4[1].split('.').map(Number);
    text = text.slice(0, -v4[1].length) + `${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const [head, tail] = text.includes('::') ? text.split('::') : [text, null];
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = tail === null ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
}

function ipv6Text(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(bytes.readUInt16BE(i).toString(16));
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

// The value of one service parameter on the wire
function svcValue(key, value) {
  switch (key) {
    case 0: return Buffer.concat([...value].map(svcKey).sort((a, b) => a - b).map(u16));
    case 1: return Buffer.concat(value.map(charString));
    case 2: return Buffer.alloc(0);
    case 3: return u16(value);
    case 4: return Buffer.concat(value.map((a) => Buffer.from(a.split('.').map(Number))));
    case 5: return Buffer.from(value, 'base64');
    case 6: return Buffer.concat(value.map(ipv6Bytes));
    case 7: return Buffer.from(value, 'utf8');
    default: return Buffer.from(value, 'hex');
  }
}

function svcParse(key, buf) {
  const list = (size, read) => {
    if (buf.length % size !== 0 || buf.length === 0) throw new RangeError(`a bad ${svcName(key)} parameter`);
    const out = [];
    for (let p = 0; p < buf.length; p += size) out.push(read(p));
    return out;
  };
  // the wire form is checked as RFC 9460 7 and 8 define it: what does not fit is refused, never made to fit
  switch (key) {
    case 0: {
      const keys = list(2, (p) => buf.readUInt16BE(p));
      if (keys.some((k, i) => k === 0 || (i > 0 && k <= keys[i - 1]))) throw new RangeError('a bad mandatory parameter');
      return keys.map(svcName);
    }
    case 1: {
      const out = [];
      for (let p = 0; p < buf.length; p += 1 + buf[p]) {
        if (buf[p] === 0 || p + 1 + buf[p] > buf.length) throw new RangeError('a bad alpn parameter');
        out.push(buf.toString('utf8', p + 1, p + 1 + buf[p]));
      }
      if (!out.length) throw new RangeError('a bad alpn parameter');
      return out;
    }
    case 2:
      // RFC 9460 7.1.1: the value of no-default-alpn is empty (review AES-33 #2)
      if (buf.length !== 0) throw new RangeError('a bad no-default-alpn parameter');
      return true;
    case 3: if (buf.length !== 2) throw new RangeError('a bad port parameter'); return buf.readUInt16BE(0);
    case 4: return list(4, (p) => [...buf.subarray(p, p + 4)].join('.'));
    case 5:
      if (!buf.length) throw new RangeError('a bad ech parameter');
      return buf.toString('base64');
    case 6: return list(16, (p) => ipv6Text(buf.subarray(p, p + 16)));
    case 7: {
      const text = buf.toString('utf8');
      if (!Buffer.from(text, 'utf8').equals(buf)) throw new RangeError('a bad dohpath parameter');
      return text;
    }
    default: return buf.toString('hex');
  }
}

/**
 * The data of a record of one of these types, as bytes. `type` is the name (CAA, ..., TYPE<n>).
 */
function encode(type, data) {
  switch (type) {
    case 'CAA': {
      const tag = Buffer.from(data.tag, 'ascii');
      return Buffer.concat([u8(data.flags), u8(tag.length), tag, Buffer.from(data.value, 'utf8')]);
    }
    case 'TLSA':
      return Buffer.concat([u8(data.usage), u8(data.selector), u8(data.matchingType), Buffer.from(data.certificate, 'hex')]);
    case 'SSHFP':
      return Buffer.concat([u8(data.algorithm), u8(data.fingerprintType), Buffer.from(data.fingerprint, 'hex')]);
    case 'NAPTR':
      return Buffer.concat([u16(data.order), u16(data.preference), charString(data.flags), charString(data.service),
        charString(data.regexp), wireName(data.replacement)]);
    case 'SVCB':
    case 'HTTPS': {
      const params = Object.entries(data.params || {}).map(([name, value]) => {
        const key = svcKey(name);
        if (key === null) throw new RangeError('unknown parameter ' + name);  // never written as another key
        return [key, value];
      })
        .sort((a, b) => a[0] - b[0])
        .map(([key, value]) => { const bytes = svcValue(key, value); return Buffer.concat([u16(key), u16(bytes.length), bytes]); });
      return Buffer.concat([u16(data.priority), wireName(data.target), ...params]);
    }
    case 'DNAME':
      return wireName(data.target);
    default:
      if (/^TYPE\d+$/.test(type)) return Buffer.from(data.rdata, 'hex');
      throw new Error('unrecognized nsdata type ' + type);
  }
}

/**
 * The data of a record of one of these types from a message: `readName(buf, at)` gives { name, next } (names in the
 * data of these types should not be compressed, a pointer is followed all the same).
 */
function decode(type, buf, at, length, readName) {
  const end = at + length;
  const need = (n) => { if (at + n > end) throw new RangeError(`the data of a ${type} record is cut off`); };
  switch (type) {
    case 'CAA': {
      need(2);
      const tagEnd = at + 2 + buf[at + 1];
      if (tagEnd > end) throw new RangeError('the data of a CAA record is cut off');
      return { flags: buf[at], tag: buf.toString('ascii', at + 2, tagEnd), value: buf.toString('utf8', tagEnd, end) };
    }
    case 'TLSA':
      need(3);
      return { usage: buf[at], selector: buf[at + 1], matchingType: buf[at + 2], certificate: buf.toString('hex', at + 3, end) };
    case 'SSHFP':
      need(2);
      return { algorithm: buf[at], fingerprintType: buf[at + 1], fingerprint: buf.toString('hex', at + 2, end) };
    case 'NAPTR': {
      need(4);
      let p = at + 4;
      const strings = [];
      for (let i = 0; i < 3; i++) {
        if (p >= end || p + 1 + buf[p] > end) throw new RangeError('the data of a NAPTR record is cut off');
        strings.push(buf.toString('utf8', p + 1, p + 1 + buf[p]));
        p += 1 + buf[p];
      }
      return { order: buf.readUInt16BE(at), preference: buf.readUInt16BE(at + 2), flags: strings[0], service: strings[1],
        regexp: strings[2], replacement: readName(buf, p).name || '.' };
    }
    case 'SVCB':
    case 'HTTPS': {
      need(3);
      const target = readName(buf, at + 2);
      const params = {};
      let last = -1;
      for (let p = target.next; p < end; ) {
        if (p + 4 > end) throw new RangeError(`the parameters of a ${type} record are cut off`);
        const key = buf.readUInt16BE(p);
        const size = buf.readUInt16BE(p + 2);
        if (key <= last) throw new RangeError(`the parameters of a ${type} record are not in order`);
        if (p + 4 + size > end) throw new RangeError(`the parameters of a ${type} record are cut off`);
        params[svcName(key)] = svcParse(key, buf.subarray(p + 4, p + 4 + size));
        last = key;
        p += 4 + size;
      }
      return { priority: buf.readUInt16BE(at), target: target.name || '.', params };
    }
    case 'DNAME':
      return { target: readName(buf, at).name };
    default:
      return { rdata: buf.toString('hex', at, end) };
  }
}

// ---- the checks of the record classes ----

const isUInt = (v, max) => Number.isInteger(v) && v >= 0 && v <= max;
const hexOf = (min, max = 65535) => (v) => typeof v === 'string' && HEX.test(v) && v.length / 2 >= min && v.length / 2 <= max;
const charStringOk = (v) => typeof v === 'string' && Buffer.byteLength(v) <= 255;

// What is wrong with the service parameters of a SVCB/HTTPS record, or null (RFC 9460 2.4.3, 7, 8)
function svcProblem(priority, params) {
  if (params === null || typeof params !== 'object' || Array.isArray(params)) return 'params must be an object';
  const names = Object.keys(params);
  if (priority === 0 && names.length) return 'an alias (priority 0) has no parameters';
  const keys = names.map(svcKey);
  if (keys.includes(null)) return `unknown parameter ${names[keys.indexOf(null)]}`;
  if (new Set(keys).size !== keys.length) return 'a parameter is given twice';
  for (const name of names) {
    const value = params[name];
    const key = svcKey(name);
    const listOf = (check) => Array.isArray(value) && value.length > 0 && value.every(check);
    const ok = {
      0: () => listOf((k) => typeof k === 'string' && svcKey(k) !== null && svcKey(k) !== 0) && new Set(value).size === value.length &&
        value.every((k) => names.includes(k)),
      1: () => listOf((id) => typeof id === 'string' && id.length > 0 && Buffer.byteLength(id) <= 255),
      2: () => value === true && Object.hasOwn(params, 'alpn'),
      3: () => isUInt(value, 65535),
      4: () => listOf((a) => net.isIPv4(a)),
      5: () => typeof value === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(value),
      6: () => listOf((a) => net.isIPv6(a) && !a.includes('%')),
      7: () => typeof value === 'string' && value.startsWith('/') && value.includes('{?dns}'),
    }[key] ?? (() => typeof value === 'string' && HEX.test(value));
    if (!ok()) return `a bad ${name} parameter`;
  }
  return null;
}

// ---- the text of a zone file (RFC 1035 5.1, RFC 3597 5, RFC 9460 2.1) ----

// A <character-string> in quotes: printable ASCII as it is, " and \ escaped, any other byte as \DDD
function quoted(bytes) {
  let out = '';
  for (const b of bytes) {
    if (b === 0x22 || b === 0x5c) out += '\\' + String.fromCharCode(b);
    else if (b >= 0x20 && b < 0x7f) out += String.fromCharCode(b);
    else out += '\\' + String(b).padStart(3, '0');
  }
  return `"${out}"`;
}
const absolute = (name) => (!name || name === '.' ? '.' : `${String(name).replace(/\.$/, '')}.`);

// One SvcParam as key=value; the commas of an alpn id escaped (RFC 9460 A.1)
function svcText(name, value) {
  const key = svcKey(name);
  switch (key) {
    case 0: return `mandatory=${[...value].sort((a, b) => svcKey(a) - svcKey(b)).join(',')}`;
    case 1: return `alpn=${quoted(Buffer.from(value.map((id) => id.replace(/\\/g, '\\\\').replace(/,/g, '\\,')).join(','), 'utf8'))}`;
    case 2: return 'no-default-alpn';
    case 3: return `port=${value}`;
    case 4:
    case 6: return `${name}=${value.join(',')}`;
    case 5: return `ech=${value}`;
    case 7: return `dohpath=${quoted(Buffer.from(value, 'utf8'))}`;
    default: return `${name}=${quoted(Buffer.from(value, 'hex'))}`;
  }
}

/**
 * The data of a record of one of these types as the text of a zone file: `0 issue "letsencrypt.org"`,
 * `1 . alpn="h2,h3" port=8443`, `\# 2 0102` for a generic record. Names are absolute (with the final dot).
 */
function toText(type, data) {
  switch (type) {
    case 'CAA': return `${data.flags} ${data.tag} ${quoted(Buffer.from(data.value, 'utf8'))}`;
    case 'TLSA': return `${data.usage} ${data.selector} ${data.matchingType} ${data.certificate.toUpperCase() || '-'}`;
    case 'SSHFP': return `${data.algorithm} ${data.fingerprintType} ${data.fingerprint.toUpperCase()}`;
    case 'NAPTR':
      return `${data.order} ${data.preference} ${[data.flags, data.service, data.regexp].map((t) => quoted(Buffer.from(t, 'utf8'))).join(' ')} ${absolute(data.replacement)}`;
    case 'SVCB':
    case 'HTTPS': {
      const params = Object.entries(data.params || {}).sort((a, b) => svcKey(a[0]) - svcKey(b[0])).map(([name, value]) => svcText(name, value));
      return [data.priority, absolute(data.target), ...params].join(' ');
    }
    case 'DNAME': return absolute(data.target);
    default:
      if (/^TYPE\d+$/.test(type) || data.rdata !== undefined) return `\\# ${data.rdata.length / 2}${data.rdata ? ` ${data.rdata}` : ''}`;
      throw new Error('unrecognized nsdata type ' + type);
  }
}

module.exports = { TYPE_CODES, SVC_KEYS, encode, decode, toText, svcProblem, isUInt, hexOf, charStringOk, wireName };
