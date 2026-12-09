'use strict';

const protocol = require('./protocol');
const validators = require('./validators');

const queryTypes = protocol.queryTypes;

const QCLASS_IN = 1;
const DEFAULT_TTL = 5;

const OPERATIONS = {
  0: 'query',
  2: 'status',
  4: 'notify',
  5: 'update'
};

// the names accepted by setError
const ERROR_CODES = {
  enoerr: protocol.DNS_ENOERR,
  eformat: protocol.DNS_EFORMAT,
  eserver: protocol.DNS_ESERVER,
  enoname: protocol.DNS_ENONAME,
  enotimp: protocol.DNS_ENOTIMP,
  erefuse: protocol.DNS_EREFUSE,
  eyxdomain: protocol.DNS_EYXDOMAIN,  // RFC 6672 2.2
  enotauth: protocol.DNS_ENOTAUTH,  // a TSIG that fails (RFC 8945 5.2)
  ebadvers: protocol.DNS_EBADVERS   // an extended code: only in an answer to a query with EDNS
};


// A record of an answer or authority section, after the checks of its arguments
function resourceRecord(name, record, ttl) {
  if (typeof (name) !== 'string')
    throw new TypeError('name (string) required');
  if (record === null || typeof (record) !== 'object')
    throw new TypeError('record (Record) required');
  if (ttl !== undefined && typeof (ttl) !== 'number')
    throw new TypeError('ttl (number) required');
  if (ttl !== undefined && !validators.ttl(ttl))
    throw new RangeError('ttl must be an integer from 0 to 2147483647');

  // a generic record (RFC 3597) of a type without a name here is TYPE<n>
  const rtype = typeof (record._type) !== 'string' ? undefined :
    /^TYPE\d+$/.test(record._type) ? Number(record._type.slice(4)) : queryTypes[record._type];
  if (typeof (rtype) !== 'number')
    throw new Error('unknown queryType: ' + record._type);

  // Note:
  //
  // You can only have multiple answers in certain circumstances in no
  // circumstance can you mix different answer types other than 'A' with
  // 'AAAA' unless they are in the 'additional' section.
  //
  // There are also restrictions on what you can answer with depending on
  // the question.
  //
  // We will not attempt to enforce that here at the moment.
  //

  return {
    name: name,
    rtype: rtype,
    rclass: QCLASS_IN,
    rttl: ttl === undefined ? DEFAULT_TTL : ttl,
    rdata: record
  };
}


class Query {
  constructor(arg) {
    if (arg === null || typeof (arg) !== 'object')
      throw new TypeError('arg (object) is missing');

    this.id = arg.id;
    this._qdCount = arg.qdCount;
    this._anCount = arg.anCount || 0;
    this._nsCount = arg.nsCount || 0;
    this._srCount = arg.srCount || 0;
    this._flags = arg.flags;
    this._question = arg.question;
    this._answers = [];
    this._authority = [];   // the authority section of the answer (addAuthority)
    this._additional = [];  // the additional section (addAdditional), before our OPT record
    this._signer = null;    // { sign(messages) -> messages, reserve } (setSigner): a TSIG on every message
    // EDNS0 of the query (see protocol readEdns): null, or { version, udpSize, do[, error] }
    this._edns = arg.edns || null;
    this._extendedRcode = 0;   // the upper 8 bits of an extended response code (BADVERS)

    this._raw = null;
    this._client = null;
    this._server = null;      // set by the server that received the query
    this._connection = null;  // the socket of a query received over TCP
  }

  // The records of the authority section, in the form of answers()
  authority() {
    return this._authority.map((r) => ({
      name: r.name,
      type: queryTypes[r.rtype],
      record: r.rdata,
      ttl: r.rttl
    }));
  }

  // The records of the additional section, in the form of answers()
  additional() {
    return this._additional.map((r) => ({
      name: r.name,
      type: queryTypes[r.rtype],
      record: r.rdata,
      ttl: r.rttl
    }));
  }

  answers() {
    return this._answers.map((r) => ({
      name: r.name,
      type: queryTypes[r.rtype],
      record: r.rdata,
      ttl: r.rttl
    }));
  }

  name() {
    return this._question.name;
  }

  // the name of the type asked for; TYPE<n> for a type without a name here (RFC 3597)
  type() {
    const name = queryTypes[this._question.type];
    return typeof (name) === 'string' ? name : `TYPE${this._question.type}`;
  }

  operation() {
    const operation = OPERATIONS[this._flags.opcode];
    if (operation === undefined)
      throw new Error('invalid operation ' + this._flags.opcode);
    return operation;
  }

  // The EDNS0 of the query: null when it had no OPT record, or { version, udpSize, do } of it. A query whose OPT record
  // is wrong is answered by the server itself (FORMERR, BADVERS) and never emitted.
  edns() {
    if (this._edns === null || this._edns.error)
      return null;
    return { version: this._edns.version, udpSize: this._edns.udpSize, do: this._edns.do };
  }

  // Whether the client asked for the AD bit: it set AD in its question (RFC 6840 5.7) or DO in its OPT record
  // (RFC 4035 3.2.3). A server sets AD only for such a client, and only for data it validated.
  adRequested() {
    return this._adRequested === true || (this._edns !== null && this._edns.do === true);
  }

  // 'tcp' or 'udp', depending on how the query was received
  transport() {
    return this._connection === null ? 'udp' : 'tcp';
  }

  // Sets the response code. `name` is one of 'enoerr', 'eformat', 'eserver',
  // 'enoname', 'enotimp' or 'erefuse', with or without a 'DNS_' prefix.
  setError(name) {
    const key = typeof (name) === 'string' ?
      name.toLowerCase().replace(/^dns_/, '') : name;
    if (!Object.prototype.hasOwnProperty.call(ERROR_CODES, key))
      throw new Error('invalid error code ' + name);
    const code = ERROR_CODES[key];
    if (code > 0x0F && this._edns === null)
      throw new Error(name + ' can only be sent in an answer to a query with EDNS');
    this._flags.rcode = code & 0x0F;
    this._extendedRcode = code >> 4;
  }

  _message() {
    // an answer to a query with an OPT record carries one (RFC 6891 6.1.1); one without, none
    const opt = this._edns === null ? null : { extendedRcode: this._extendedRcode, do: this._dnssecOk === true };
    return {
      opt: opt,
      header: {
        id: this.id,
        flags: this._flags,
        // the counts describe what is actually written: a single question,
        // our answers, our authority records, and our own OPT record when the
        // query had one (whatever else the client sent there is not echoed)
        qdCount: 1,
        anCount: this._answers.length,
        nsCount: this._authority.length,
        srCount: this._additional.length + (opt === null ? 0 : 1)
      },
      question: this._question,
      answers: this._answers,
      authority: this._authority,
      additional: this._additional
    };
  }

  encode() {
    const encoded = protocol.encode(this._message(), 'answerMessage');

    this._raw = {
      buf: encoded,
      len: encoded.length
    };
  }

  // Encodes the query as a list of messages of at most `maxSize` bytes each,
  // for a response (such as a zone transfer) that may not fit in one message.
  encodeMessages(maxSize) {
    const message = this._message();
    message.header.anCount = 0;  // counted per message
    message.header.srCount = message.opt === null ? 0 : 1;  // no additional records here

    const messages = protocol.encodeAnswerMessages(message, maxSize);

    this._raw = {
      buf: messages[0],
      len: messages[0].length
    };
    return messages;
  }

  addAnswer(name, record, ttl) {
    this._answers.push(resourceRecord(name, record, ttl));
    this._anCount++;
  }

  // Signs the answer: `signer.sign` gets the encoded messages and returns them signed (a TSIG record appended to
  // each, see tsig.js); `signer.reserve` bytes are kept free in every message for it.
  setSigner(signer) {
    if (signer !== null && (typeof (signer) !== 'object' || typeof (signer.sign) !== 'function'))
      throw new TypeError('signer ({ sign, reserve }) required');
    this._signer = signer;
  }

  // Adds a record to the authority section: the SOA record of the zone for a
  // name that does not exist or has no data of the type asked (RFC 2308), or
  // the NS records of a zone.
  addAuthority(name, record, ttl) {
    this._authority.push(resourceRecord(name, record, ttl));
  }

  // Adds a record to the additional section: for example the addresses (glue)
  // of the name servers of a referral (RFC 1034 4.3.2, RFC 9471). Not for OPT.
  // Not written by encodeMessages() (zone transfers).
  addAdditional(name, record, ttl) {
    this._additional.push(resourceRecord(name, record, ttl));
  }

  // Says that the answer is a DNSSEC one: the OPT record of the answer has the DO flag (RFC 3225). Only has an effect
  // when the question had an OPT record.
  setDnssecOk() {
    this._dnssecOk = true;
  }

  respond() {
    if (this._server === null)
      throw new Error('query was not received by a server');
    return this._server.send(this);
  }
}


function parseQuery(raw, src) {
  const decoded = protocol.decode(raw.buf, 'queryMessage').val;
  const header = decoded.header;

  return {
    id: header.id,
    flags: header.flags,
    qdCount: header.qdCount,
    anCount: header.anCount,
    nsCount: header.nsCount,
    srCount: header.srCount,
    question: decoded.question,
    edns: decoded.edns,
    src: src,
    raw: raw
  };
}

// The flags of the answer start from the question's: the opcode, RD (recursion desired) and CD (checking disabled) are
// kept, as RFC 1035 and RFC 4035 3.2.2 ask. What only a server may say starts clear: AA, TC, RA, Z and AD. A client
// that sets AD in its question asks whether the data is authentic (RFC 6840 5.7); that is no claim of the answer, so
// it is kept apart (adRequested()), and a handler sets _flags.ad only for data it validated (AES-92).
function createQuery(req) {
  const query = new Query(req);
  const flags = query._flags;
  query._adRequested = Boolean(flags.ad);
  flags.aa = false;
  flags.tc = false;
  flags.ra = false;
  flags.z = false;
  flags.ad = false;
  query._raw = req.raw;
  query._client = req.src;
  return query;
}


module.exports = {
  createQuery: createQuery,
  parse: parseQuery
};
