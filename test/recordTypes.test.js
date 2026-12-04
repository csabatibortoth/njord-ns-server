'use strict';

// The record types of 2.6.0 (todo 4.1): CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME and a generic record (RFC 3597).
// Each is answered over UDP and TCP, and read back by named.transfer() exactly as it was given; the bytes on the wire
// are the ones of the RFC examples; what is wrong is refused by valid()/invalid().

const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const { after, before, test } = require('node:test');

const named = require('../lib');
const rdata = require('../lib/rdata');

const PORT = 15560;
const HOST = '127.0.0.1';
const soa = new named.SOARecord('ns1.types.test', { admin: 'hostmaster.types.test', serial: 1, refresh: 3600, retry: 600, expire: 604800, ttl: 300 });

const TLSA_HASH = 'd2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971';
const RECORDS = [
  ['types.test', new named.CAARecord('letsencrypt.org; validationmethods=dns-01', { flags: 0, tag: 'issue' })],
  ['types.test', new named.CAARecord('mailto:security@types.test', { flags: 128, tag: 'iodef' })],
  ['_443._tcp.www.types.test', new named.TLSARecord(TLSA_HASH, { usage: 3, selector: 1, matchingType: 1 })],
  ['host.types.test', new named.SSHFPRecord('a'.repeat(64), { algorithm: 4, fingerprintType: 2 })],
  ['sip.types.test', new named.NAPTRRecord('_sip._udp.types.test', { order: 100, preference: 10, flags: 'S', service: 'SIP+D2U', regexp: '' })],
  ['4.3.2.1.e164.types.test', new named.NAPTRRecord('.', { order: 10, preference: 100, flags: 'u', service: 'E2U+sip', regexp: '!^.*$!sip:info@types.test!' })],
  ['types.test', new named.HTTPSRecord('.', { priority: 1, params: { mandatory: ['alpn'], alpn: ['h2', 'h3'], port: 8443, ipv4hint: ['192.0.2.1', '192.0.2.2'], ech: 'AEX+DQBB', ipv6hint: ['2001:db8::1'] } })],
  ['alias.types.test', new named.HTTPSRecord('cdn.example.net', { priority: 0 })],
  ['_dns.types.test', new named.SVCBRecord('dns.types.test', { priority: 1, params: { alpn: ['h2'], 'no-default-alpn': true, dohpath: '/dns-query{?dns}', key65000: 'beef' } })],
  ['old.types.test', new named.DNAMERecord('new.example.net')],
  ['hinfo.types.test', new named.GenericRecord(13, '03783836054c696e7578')],
  ['private.types.test', new named.GenericRecord('TYPE65280', '')],
  ['private.types.test', new named.GenericRecord(65281, '0102030405')],
];
// what a record looks like after a transfer: its data properties
const dataOf = (record) => Object.fromEntries(Object.entries(record).filter(([k]) => !k.startsWith('_') && k !== 'typeCode'));

let server;
before(async () => {
  server = named.createServer();
  server.on('query', (q) => {
    if (q.type() === 'AXFR') {
      q.addAnswer('types.test', soa, 3600);
      for (const [name, record] of RECORDS) q.addAnswer(name, record, 300);
      q.addAnswer('types.test', soa, 3600);
    } else {
      for (const [name, record] of RECORDS) if (name === q.name() && record._type === q.type()) q.addAnswer(name, record, 300);
    }
    q._seen = q.type();
    server.send(q);
  });
  await new Promise((resolve) => server.listen(PORT, HOST, resolve));
  await new Promise((resolve) => server.listenTcp(PORT, HOST, resolve));
});
after(() => new Promise((resolve) => server.close(resolve)));

function udp(name, type) {
  const code = typeof type === 'number' ? type : named.Protocol?.queryTypes?.[type] ?? require('../lib/protocol').queryTypes[type];
  const labels = Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const q = Buffer.concat([Buffer.from([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), labels, Buffer.from([code >> 8, code & 255, 0, 1])]);
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 2000);
    socket.on('message', (answer) => { clearTimeout(timer); socket.close(); resolve(answer); });
    socket.send(q, PORT, HOST);
  });
}

test('every new type is valid, and its class is exported', () => {
  for (const [, record] of RECORDS) assert.deepEqual(record.invalid(), [], record._type);
  assert.equal(RECORDS[10][1]._type, 'HINFO', 'a generic record of a type with a name keeps the name');
  assert.equal(RECORDS[11][1]._type, 'TYPE65280');
});

test('an AXFR carries them all, and the transfer client reads each back as it was given', async () => {
  const result = await named.transfer({ host: HOST, port: PORT, zone: 'types.test', timeout: 3000 });
  assert.equal(result.records.length, RECORDS.length);
  RECORDS.forEach(([name, record], i) => {
    const got = result.records[i];
    assert.equal(got.name, name);
    assert.equal(got.type, record._type);
    assert.deepEqual(got.data, dataOf(record), `${record._type} ${name}`);
  });
});

test('the bytes on the wire are those of the RFC examples', () => {
  // RFC 8659 4.1: 0 issue "ca.example.net"
  assert.equal(rdata.encode('CAA', { flags: 0, tag: 'issue', value: 'ca.example.net' }).toString('hex'), '0005697373756563612e6578616d706c652e6e6574');
  // RFC 9460 D.2, figure 4 (no parameters, an alias): 0 foo.example.com.
  assert.equal(rdata.encode('HTTPS', { priority: 0, target: 'foo.example.com', params: {} }).toString('hex'), '000003666f6f076578616d706c6503636f6d00');
  // RFC 9460 D.2, figure 6: 16 foo.example.com. port=53
  assert.equal(rdata.encode('SVCB', { priority: 16, target: 'foo.example.com', params: { port: 53 } }).toString('hex'),
    '001003666f6f076578616d706c6503636f6d00' + '00030002' + '0035');
  // RFC 9460 D.2, figure 9: 16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1
  assert.equal(rdata.encode('SVCB', { priority: 16, target: 'foo.example.org', params: { alpn: ['h2', 'h3-19'], mandatory: ['ipv4hint', 'alpn'], ipv4hint: ['192.0.2.1'] } }).toString('hex'),
    '001003666f6f076578616d706c65036f726700' + '000000040001' + '0004' + '000100090268320568332d3139' + '00040004c0000201');
  // the order of the parameters is by key, whatever the order of the object; reading it back gives them by key too
  const bytes = rdata.encode('SVCB', { priority: 16, target: 'foo.example.org', params: { ipv4hint: ['192.0.2.1'], alpn: ['h2', 'h3-19'], mandatory: ['ipv4hint', 'alpn'] } });
  const readName = (buf, at) => {
    const labels = [];
    while (buf[at] !== 0) { labels.push(buf.toString('ascii', at + 1, at + 1 + buf[at])); at += 1 + buf[at]; }
    return { name: labels.join('.'), next: at + 1 };
  };
  const decoded = rdata.decode('SVCB', bytes, 0, bytes.length, readName);
  assert.deepEqual(Object.keys(decoded.params), ['mandatory', 'alpn', 'ipv4hint']);
  assert.deepEqual(decoded.params, { mandatory: ['alpn', 'ipv4hint'], alpn: ['h2', 'h3-19'], ipv4hint: ['192.0.2.1'] });
  // a parameter out of order on the wire is refused (RFC 9460 2.2)
  const swapped = Buffer.concat([bytes.subarray(0, 19), Buffer.from('00040004c0000201000000040001', 'hex')]);
  assert.throws(() => rdata.decode('SVCB', swapped, 0, swapped.length, readName), /not in order/);
});

test('a query for a new type is named by it; a type without a name is TYPE<n> (RFC 3597)', async () => {
  for (const [name, type, count] of [['types.test', 'CAA', 2], ['types.test', 'HTTPS', 1], ['_dns.types.test', 'SVCB', 1], ['old.types.test', 'DNAME', 1],
    ['hinfo.types.test', 'HINFO', 1], ['private.types.test', 65280, 1], ['private.types.test', 65281, 1]]) {
    const answer = await udp(name, type);
    assert.equal(answer[3] & 15, 0, `${type} NOERROR`);
    assert.equal(answer.readUInt16BE(6), count, `${type} ${name}: ${count} answer(s)`);
  }
});

test('what is wrong is refused', () => {
  const bad = (record, field) => assert.deepEqual(record.invalid(), [field], `${record._type} ${field}`);
  bad(new named.CAARecord('x', { tag: 'is sue' }), 'tag');
  bad(new named.CAARecord('x', { flags: 256 }), 'flags');
  bad(new named.TLSARecord('abcd', { matchingType: 1 }), 'certificate');      // SHA-256 is 32 bytes
  bad(new named.TLSARecord('xyz'), 'certificate');
  bad(new named.TLSARecord(TLSA_HASH, { usage: 4 }), 'usage');
  bad(new named.SSHFPRecord('ab'.repeat(32), { fingerprintType: 1 }), 'fingerprint'); // SHA-1 is 20 bytes
  bad(new named.SSHFPRecord('ab'.repeat(20), { fingerprintType: 1, algorithm: 0 }), 'algorithm');
  bad(new named.NAPTRRecord('.', { flags: 'S U' }), 'flags');
  bad(new named.NAPTRRecord('not a name'), 'replacement');
  bad(new named.HTTPSRecord('.', { priority: 0, params: { alpn: ['h2'] } }), 'params');          // an alias has none
  bad(new named.HTTPSRecord('.', { params: { 'no-default-alpn': true } }), 'params');              // needs alpn
  bad(new named.HTTPSRecord('.', { params: { mandatory: ['port'] } }), 'params');                 // port is not there
  bad(new named.HTTPSRecord('.', { params: { ipv4hint: ['2001:db8::1'] } }), 'params');
  bad(new named.HTTPSRecord('.', { params: { color: 'blue' } }), 'params');
  assert.equal(new named.HTTPSRecord('.', { params: { color: 'blue' } }).problem(), 'unknown parameter color');
  bad(new named.DNAMERecord('not a name'), 'target');
  bad(new named.GenericRecord(1, '7f000001'), 'typeCode');     // A has a class of its own
  bad(new named.GenericRecord(257, '00'), 'typeCode');         // so has CAA
  bad(new named.GenericRecord(41, ''), 'typeCode');            // OPT
  bad(new named.GenericRecord(252, ''), 'typeCode');           // AXFR, a meta type
  bad(new named.GenericRecord(99, 'xyz'), 'rdata');
  assert.throws(() => new named.GenericRecord('HINFO', '00'), /TYPE<n>/);
});

test('the recursor asks for the new types itself, of the same servers, with their own TTL', async () => {
  const recursor = named.createRecursor({ servers: [`${HOST}:${PORT}`], timeout: 1000, tries: 1 });
  const https = await recursor.lookup('types.test', 'HTTPS');
  assert.equal(https.length, 1);
  assert.equal(https[0].ttl, 300);
  assert.deepEqual(dataOf(https[0].record), dataOf(RECORDS[6][1]));
  const caa = await recursor.lookup('types.test', 'CAA');
  assert.equal(caa.length, 2);
  const priv = await recursor.lookup('private.types.test', 'TYPE65281');
  assert.equal(priv[0].record.rdata, '0102030405');
  assert.equal((await recursor.lookup('hinfo.types.test', 'HINFO'))[0].record._type, 'HINFO');
  assert.equal((await recursor.lookup('hinfo.types.test', 'TYPE13'))[0].record.rdata, '03783836054c696e7578', 'asked by number');
  await assert.rejects(recursor.lookup('nothing.types.test', 'CAA'), (err) => err.code === 'ENODATA');
  await assert.rejects(recursor.lookup('types.test', 'TYPE252'), (err) => err.code === 'ENOTIMP');
  // a query answered through the recursor
  const server2 = named.createServer();
  server2.on('query', (q) => recursor.resolve(q, () => server2.send(q)));
  await new Promise((resolve) => server2.listen(PORT + 1, HOST, resolve));
  try {
    const PORT0 = PORT;
    const answer = await new Promise((resolve, reject) => {
      const socket = dgram.createSocket('udp4');
      const labels = Buffer.from('0574797065730474657374' + '00', 'hex');
      const q = Buffer.concat([Buffer.from([0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), labels, Buffer.from([0, 65, 0, 1])]);
      const timer = setTimeout(() => { socket.close(); reject(new Error('no answer')); }, 3000);
      socket.on('message', (a) => { clearTimeout(timer); socket.close(); resolve(a); });
      socket.send(q, PORT0 + 1, HOST);
    });
    assert.equal(answer[3] & 15, 0);
    assert.equal(answer.readUInt16BE(6), 1, 'one HTTPS answer, forwarded');
  } finally {
    await new Promise((resolve) => server2.close(resolve));
  }
});

test('the text of a zone file for each type, as BIND 9.18 prints it (RFC 3597 for a generic record)', () => {
  const text = (type, data) => rdata.toText(type, data);
  assert.equal(text('CAA', { flags: 0, tag: 'issue', value: 'letsencrypt.org; validationmethods=dns-01' }), '0 issue "letsencrypt.org; validationmethods=dns-01"');
  assert.equal(text('CAA', { flags: 128, tag: 'iodef', value: 'say "hi" \\ ok' }), '128 iodef "say \\"hi\\" \\\\ ok"');
  assert.equal(text('HTTPS', { priority: 1, target: '.', params: { port: 8443, mandatory: ['port', 'alpn'], alpn: ['h2', 'h3'], ipv4hint: ['192.0.2.1', '192.0.2.2'], ipv6hint: ['2001:db8::1'] } }),
    '1 . mandatory=alpn,port alpn="h2,h3" port=8443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1');
  assert.equal(text('SVCB', { priority: 1, target: 'dns.types.test', params: { alpn: ['h2'], 'no-default-alpn': true, dohpath: '/dns-query{?dns}', key65000: '666f6f' } }),
    '1 dns.types.test. alpn="h2" no-default-alpn dohpath="/dns-query{?dns}" key65000="foo"');
  // RFC 9460 A.1: a comma and a backslash inside an alpn id, escaped twice (BIND prints the same)
  assert.equal(text('SVCB', { priority: 1, target: 'x.test', params: { alpn: ['f\\oo,bar', 'h2'] } }), '1 x.test. alpn="f\\\\\\\\oo\\\\,bar,h2"');
  assert.equal(text('HTTPS', { priority: 0, target: 'cdn.example.net', params: {} }), '0 cdn.example.net.');
  assert.equal(text('NAPTR', { order: 10, preference: 100, flags: 'u', service: 'E2U+sip', regexp: '!^.*$!sip:info@types.test!', replacement: '.' }),
    '10 100 "u" "E2U+sip" "!^.*$!sip:info@types.test!" .');
  assert.equal(text('TLSA', { usage: 3, selector: 1, matchingType: 1, certificate: TLSA_HASH }), `3 1 1 ${TLSA_HASH.toUpperCase()}`);
  assert.equal(text('SSHFP', { algorithm: 4, fingerprintType: 2, fingerprint: 'ab'.repeat(32) }), `4 2 ${'AB'.repeat(32)}`);
  assert.equal(text('DNAME', { target: 'new.example.net' }), 'new.example.net.');
  assert.equal(text('TYPE65280', { rdata: '' }), '\\# 0');
  assert.equal(text('HINFO', { rdata: '03783836' }), '\\# 4 03783836');
});

test('review AES-33 #1: an inherited name (constructor, toString, __proto__) is not an SVCB parameter', () => {
  for (const name of ['constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
    const record = new named.SVCBRecord('.', { params: { [name]: '' } });
    assert.deepEqual(record.invalid(), ['params'], name);
    assert.equal(record.problem(), `unknown parameter ${name}`);
    assert.throws(() => rdata.encode('SVCB', { priority: 1, target: '.', params: { [name]: '' } }));
  }
  const proto = new named.HTTPSRecord('.', { params: JSON.parse('{"__proto__": "00"}') });
  assert.deepEqual(proto.invalid(), ['params']);
  // nor a mandatory key, nor what no-default-alpn needs
  assert.deepEqual(new named.SVCBRecord('.', { params: { mandatory: ['constructor'], alpn: ['h2'] } }).invalid(), ['params']);
  assert.deepEqual(new named.SVCBRecord('.', { params: { 'no-default-alpn': true } }).invalid(), ['params']);
});

test('review AES-33 #2: a malformed SVCB value on the wire is refused, not made to fit (RFC 9460 7, 8)', () => {
  const readName = (buf, at) => ({ name: '', next: at + 1 });
  const svcb = (paramsHex) => Buffer.from(`0001 00 ${paramsHex}`.replace(/ /g, ''), 'hex');
  const decode = (hex) => { const b = svcb(hex); return rdata.decode('SVCB', b, 0, b.length, readName); };
  // the good forms still read
  assert.deepEqual(decode('0001 0003 026832 0002 0000').params, { alpn: ['h2'], 'no-default-alpn': true });
  for (const [what, hex] of [
    ['no-default-alpn with a value', '0001 0003 026832 0002 0001 ff'],
    ['an empty alpn', '0001 0000'],
    ['an empty alpn id', '0001 0004 00 026832'],
    ['mandatory with key 0', '0000 0002 0000'],
    ['mandatory not in order', '0000 0004 0003 0001 0001 0003 026832 0003 0002 01bb'],
    ['mandatory twice the same key', '0000 0004 0001 0001 0001 0003 026832'],
    ['an empty ech', '0005 0000'],
    ['a port of 3 bytes', '0003 0003 01bb00'],
    ['dohpath not UTF-8', '0007 0002 c328'],
  ]) assert.throws(() => decode(hex), RangeError, what);

  // in a whole message, as named.transfer() and the recursor read it
  const name = Buffer.from('057479706573' + '0474657374' + '00', 'hex');
  const bad = svcb('0001 0003 026832 0002 0001 ff');
  const message = Buffer.concat([Buffer.from([0x12, 0x34, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]), name, Buffer.from([0, 64, 0, 1]),
    Buffer.from([0xc0, 12, 0, 64, 0, 1, 0, 0, 1, 44, 0, bad.length]), bad]);
  const { parseAnswer } = require('../lib/transfer');
  assert.throws(() => parseAnswer(message), /no-default-alpn/);
});
