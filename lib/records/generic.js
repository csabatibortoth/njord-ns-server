'use strict';

const Record = require('./record');
const protocol = require('../protocol');
const { hexOf } = require('../rdata');

// A record of a type this package has no class for (RFC 3597): its type number and its data as hex, sent as they are.
// new GenericRecord(99, '0a0b') is answered for the type TYPE99. A type with a class of its own, a meta type (OPT,
// TSIG, AXFR, ...) or 0 is refused: use its class.
class Generic extends Record {
  constructor(type, rdata) {
    const code = typeof (type) === 'string' && /^TYPE\d+$/i.test(type) ? Number(type.slice(4)) : type;
    if (!Number.isInteger(code))
      throw new TypeError('type (number or TYPE<n>) is required');
    if (typeof (rdata) !== 'string')
      throw new TypeError('rdata (hex string) is required');

    super();

    this.typeCode = code;
    this.rdata = rdata.toLowerCase();
    // the name of the type when it has one (HINFO), TYPE<n> otherwise: what query.type() gives for it
    this._type = typeof (protocol.queryTypes[code]) === 'string' ? protocol.queryTypes[code] : `TYPE${code}`;
  }
}

Generic.MODEL = {
  typeCode: (v) => Generic.allowed(v),
  rdata: hexOf(0, 65535),
};

// the types with a class of their own: never sent as a generic record
const WITH_CLASS = new Set(['A', 'NS', 'CNAME', 'SOA', 'PTR', 'MX', 'TXT', 'AAAA', 'SRV', 'NAPTR', 'DNAME', 'SSHFP', 'TLSA', 'SVCB', 'HTTPS', 'CAA']);

// a type that may be sent as a generic record: a data type (1..65535 outside 128..255 and not OPT or TSIG) without a
// class here
Generic.allowed = (code) => Number.isInteger(code) && code > 0 && code <= 65535 && !(code >= 128 && code <= 255) && code !== 41 &&
  code !== 250 && !WITH_CLASS.has(protocol.queryTypes[code]);
Generic.WITH_CLASS = WITH_CLASS;

module.exports = Generic;
