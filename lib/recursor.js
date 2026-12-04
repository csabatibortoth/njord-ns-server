/*

  # Recursor

  A DNS client that answers a query by asking other DNS servers. The lookups
  are made with the resolver of node, which is built on c-ares.

*/

'use strict';

const { Resolver } = require('dns').promises;
const crypto = require('crypto');
const dgram = require('dgram');
const net = require('net');

const protocol = require('./protocol');
const { parseAnswer } = require('./transfer');

const A = require('./records/a');
const AAAA = require('./records/aaaa');
const CNAME = require('./records/cname');
const MX = require('./records/mx');
const NS = require('./records/ns');
const PTR = require('./records/ptr');
const SOA = require('./records/soa');
const SRV = require('./records/srv');
const TXT = require('./records/txt');
const CAA = require('./records/caa');
const TLSA = require('./records/tlsa');
const SSHFP = require('./records/sshfp');
const NAPTR = require('./records/naptr');
const SVCB = require('./records/svcb');
const HTTPS = require('./records/https');
const DNAME = require('./records/dname');
const Generic = require('./records/generic');

// used for the records of which the resolver does not report the ttl
const DEFAULT_TTL = 60;

// what a failed lookup means for the response to our own client; anything
// that is not listed is a failure of the server
const ERRORS = {
  ENOTFOUND: 'enoname',
  ENODATA: 'enoerr',  // the name exists, but has no records of this type
  EREFUSED: 'erefuse',
  ENOTIMP: 'enotimp'
};

function targets(Record, type) {
  return (resolver, name, ttl) => resolver.resolve(name, type)
    .then((names) => names.map((target) => ({
      record: new Record(target),
      ttl: ttl
    })));
}

function addresses(Record, method) {
  return (resolver, name) => resolver[method](name, {ttl: true})
    .then((answers) => answers.map((answer) => ({
      record: new Record(answer.address),
      ttl: answer.ttl
    })));
}

// type -> function that resolves with a list of {record, ttl}
const LOOKUPS = {
  A: addresses(A, 'resolve4'),
  AAAA: addresses(AAAA, 'resolve6'),
  CNAME: targets(CNAME, 'CNAME'),
  NS: targets(NS, 'NS'),
  PTR: targets(PTR, 'PTR'),
  MX: (resolver, name, ttl) => resolver.resolveMx(name)
    .then((answers) => answers.map((mx) => ({
      record: new MX(mx.exchange, {priority: mx.priority, ttl: ttl}),
      ttl: ttl
    }))),
  SOA: (resolver, name, ttl) => resolver.resolveSoa(name)
    .then((soa) => [{
      record: new SOA(soa.nsname, {
        admin: soa.hostmaster,
        serial: soa.serial,
        refresh: soa.refresh,
        retry: soa.retry,
        expire: soa.expire,
        ttl: soa.minttl
      }),
      ttl: ttl
    }]),
  SRV: (resolver, name, ttl) => resolver.resolveSrv(name)
    .then((answers) => answers.map((srv) => ({
      record: new SRV(srv.name, srv.port, {
        priority: srv.priority,
        weight: srv.weight
      }),
      ttl: ttl
    }))),
  // the strings of a record are joined; they are split again when sent
  TXT: (resolver, name, ttl) => resolver.resolveTxt(name)
    .then((answers) => answers.map((strings) => ({
      record: new TXT(strings.join('')),
      ttl: ttl
    })))
};


// ---- the types the resolver of node can not ask for (HTTPS, SVCB, CAA, ...): asked by us, of the same servers ----

// The record for parsed data (transfer.js), or null when it can not be built
const BUILD = {
  CAA: (d) => new CAA(d.value, d),
  TLSA: (d) => new TLSA(d.certificate, d),
  SSHFP: (d) => new SSHFP(d.fingerprint, d),
  NAPTR: (d) => new NAPTR(d.replacement, d),
  SVCB: (d) => new SVCB(d.target, d),
  HTTPS: (d) => new HTTPS(d.target, d),
  DNAME: (d) => new DNAME(d.target)
};
function recordOf(type, code, data) {
  if (Object.hasOwn(BUILD, type)) return BUILD[type](data);
  if (data.rdata !== undefined && Generic.allowed(code)) return new Generic(code, data.rdata);
  return null;
}

const EDNS_SIZE = 1232;  // the UDP size of DNS flag day 2020

function question(id, name, code) {
  const labels = String(name).replace(/\.$/, '').split('.').filter(Boolean)
    .map((label) => Buffer.concat([Buffer.from([Buffer.byteLength(label)]), Buffer.from(label)]));
  const header = Buffer.from([id >> 8, id & 0xFF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);  // RD, 1 question, 1 OPT
  const opt = Buffer.from([0, 0, 41, EDNS_SIZE >> 8, EDNS_SIZE & 0xFF, 0, 0, 0, 0, 0, 0]);
  return Buffer.concat([header, ...labels, Buffer.from([0, code >> 8, code & 0xFF, 0, 1]), opt]);
}

// one server as host and port, from the form of getServers() ('192.0.2.1', '192.0.2.1:5353', '[2001:db8::1]:53')
function hostPort(server) {
  const bracket = server.match(/^\[(.+)\](?::(\d+))?$/);
  if (bracket) return { host: bracket[1], port: Number(bracket[2] || 53) };
  const v4 = server.match(/^([^:]+)(?::(\d+))?$/);
  if (v4) return { host: v4[1], port: Number(v4[2] || 53) };
  return { host: server, port: 53 };
}

function askUdp(server, message, timeout) {
  return new Promise((resolve, reject) => {
    const { host, port } = hostPort(server);
    const socket = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
    const id = message.readUInt16BE(0);
    const done = (err, answer) => { clearTimeout(timer); socket.close(); err ? reject(err) : resolve(answer); };
    const timer = setTimeout(() => done(Object.assign(new Error('no answer from ' + server), { code: 'ETIMEOUT' })), timeout);
    socket.on('error', (err) => done(err));
    // an answer from another address or with another id is not ours: wait on
    socket.on('message', (answer, from) => {
      if (from.port === port && from.address.replace(/^::ffff:/, '') === host && answer.length >= 12 && answer.readUInt16BE(0) === id)
        done(null, answer);
    });
    socket.send(message, port, host);
  });
}

function askTcp(server, message, timeout) {
  return new Promise((resolve, reject) => {
    const { host, port } = hostPort(server);
    const socket = net.connect(port, host);
    let data = Buffer.alloc(0);
    const done = (err, answer) => { clearTimeout(timer); socket.destroy(); err ? reject(err) : resolve(answer); };
    const timer = setTimeout(() => done(Object.assign(new Error('no answer from ' + server), { code: 'ETIMEOUT' })), timeout);
    socket.on('error', (err) => done(err));
    socket.on('connect', () => socket.write(Buffer.concat([Buffer.from([message.length >> 8, message.length & 0xFF]), message])));
    socket.on('data', (chunk) => {
      data = Buffer.concat([data, chunk]);
      if (data.length >= 2 && data.length >= 2 + data.readUInt16BE(0)) done(null, data.subarray(2, 2 + data.readUInt16BE(0)));
    });
  });
}

const RCODE_ERRORS = { 1: 'EFORMERR', 2: 'ESERVFAIL', 3: 'ENOTFOUND', 4: 'ENOTIMP', 5: 'EREFUSED' };

// Asks the servers in turn, each `tries` times, until one answers. Resolves with a list of {record, ttl}: the records
// of the type in the answer (also at the end of a CNAME chain), with their own TTL.
async function rawLookup(servers, name, type, { timeout, tries }) {
  const code = /^TYPE\d+$/.test(type) ? Number(type.slice(4)) : protocol.queryTypes[type];
  if (!Number.isInteger(code) || (!Object.hasOwn(BUILD, type) && !Generic.allowed(code))) {
    const err = new Error('unable to look up records of type ' + type);
    err.code = 'ENOTIMP';
    throw err;
  }
  let last = null;
  for (const server of servers) {
    for (let attempt = 0; attempt < tries; attempt++) {
      const id = crypto.randomInt(0x10000);
      const message = question(id, name, code);
      try {
        let answer = await askUdp(server, message, timeout);
        if (answer[2] & 0x02) answer = await askTcp(server, message, timeout);  // truncated: over TCP
        const parsed = parseAnswer(answer);
        if (parsed.id !== id || !parsed.question || parsed.question.type !== code ||
          parsed.question.name !== String(name).toLowerCase().replace(/\.$/, ''))
          throw Object.assign(new Error('an answer to another question'), { code: 'EBADRESP' });
        if (parsed.rcode !== 0) throw Object.assign(new Error('the server answered ' + parsed.rcode), { code: RCODE_ERRORS[parsed.rcode] || 'ESERVFAIL', final: parsed.rcode === 3 });
        const records = [];
        for (const r of parsed.records) {
          // by number: TYPE13 asked is HINFO in the answer
          const rCode = /^TYPE\d+$/.test(r.type) ? Number(r.type.slice(4)) : protocol.queryTypes[r.type];
          if (rCode !== code) continue;
          const record = recordOf(r.type, code, r.data);
          if (record && record.valid()) records.push({ record, ttl: r.ttl });
        }
        if (!records.length) throw Object.assign(new Error('no records of type ' + type), { code: 'ENODATA', final: true });
        return records;
      } catch (err) {
        if (err.final) throw err;
        last = err;
      }
    }
  }
  throw last || Object.assign(new Error('no servers'), { code: 'ESERVFAIL' });
}


class Recursor {
  // options:
  //   servers: the addresses of the servers to ask, with an optional port
  //            ('192.0.2.1', '192.0.2.1:5353', '[2001:db8::1]:53'). Defaults
  //            to the servers of the system.
  //   timeout: milliseconds to wait for an answer to each attempt
  //   tries: number of attempts made for each lookup
  //   ttl: ttl of the answers for which the server asked does not give one
  //        (it is only known for A and AAAA records). Defaults to 60.
  constructor(options) {
    options = options || {};
    if (typeof (options) !== 'object')
      throw new TypeError('options (object) required');

    const settings = {};
    if (options.timeout !== undefined)
      settings.timeout = options.timeout;
    if (options.tries !== undefined)
      settings.tries = options.tries;

    this._resolver = new Resolver(settings);
    this._raw = { timeout: options.timeout > 0 ? options.timeout : 5000, tries: options.tries > 0 ? options.tries : 2 };
    if (options.servers !== undefined)
      this._resolver.setServers(options.servers);

    this._ttl = options.ttl === undefined ? DEFAULT_TTL : options.ttl;
  }

  // the types of record that are looked up with the resolver of node; any other data type is asked for by this
  // module (CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME, and any other as a generic record)
  types() {
    return Object.keys(LOOKUPS);
  }

  servers() {
    return this._resolver.getServers();
  }

  // Looks up the records of a type for a name. Returns a promise for a list
  // of {record, ttl}, which is rejected with the error of the resolver (see
  // the error codes of the dns module of node) when the lookup fails.
  lookup(name, type) {
    if (typeof (name) !== 'string')
      return Promise.reject(new TypeError('name (string) is required'));

    if (!Object.prototype.hasOwnProperty.call(LOOKUPS, type))
      return rawLookup(this._resolver.getServers(), name || '.', type, this._raw);

    return LOOKUPS[type](this._resolver, name || '.', this._ttl);
  }

  // Answers a query of a server with the records that are found for it. A
  // lookup that fails sets the response code of the query instead, so all
  // that is left to do is to send it:
  //
  //   server.on('query', (query) => {
  //     recursor.resolve(query, () => server.send(query));
  //   });
  //
  // Returns a promise for the query when there is no callback.
  resolve(query, callback) {
    const resolved = this._resolve(query);

    if (typeof (callback) !== 'function')
      return resolved;

    resolved.then(() => {
      process.nextTick(callback, null, query);
    }, (err) => {
      process.nextTick(callback, err, query);
    });
    return undefined;
  }

  async _resolve(query) {
    const name = query.name();

    query._flags.ra = true;  // recursion is available

    try {
      for (const answer of await this.lookup(name, query.type()))
        query.addAnswer(name, answer.record, answer.ttl);
    } catch (err) {
      query.setError(ERRORS[err.code] || 'eserver');
    }

    return query;
  }

  // Cancels the lookups that are in progress, which then fail
  cancel() {
    this._resolver.cancel();
  }
}

module.exports = Recursor;
