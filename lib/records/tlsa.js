'use strict';

const Record = require('./record');
const { isUInt, hexOf } = require('../rdata');

const SIZES = { 1: 32, 2: 64 };  // SHA-256, SHA-512 (matching type 0: the whole certificate or key)

// TLSA (RFC 6698): the certificate or key a TLS service on the name must have. new TLSARecord('<hex>', { usage: 3,
// selector: 1, matchingType: 1 }) - the owner is _<port>._<protocol>.<host>, like _443._tcp.www.example.com
class TLSA extends Record {
  constructor(certificate, opts) {
    if (typeof (certificate) !== 'string')
      throw new TypeError('certificate (hex string) is required');

    super();

    opts = opts || {};

    this.certificate = certificate.toLowerCase();
    this.usage = 'usage' in opts ? opts.usage : 3;
    this.selector = 'selector' in opts ? opts.selector : 1;
    this.matchingType = 'matchingType' in opts ? opts.matchingType : 1;
    this._type = 'TLSA';
  }

  invalid() {
    const bad = super.invalid();
    if (!bad.includes('certificate') && !bad.includes('matchingType') && SIZES[this.matchingType] &&
      this.certificate.length !== SIZES[this.matchingType] * 2)
      bad.push('certificate');
    return bad;
  }

  valid() {
    return this.invalid().length === 0;
  }
}

TLSA.MODEL = {
  usage: (v) => isUInt(v, 3),
  selector: (v) => isUInt(v, 1),
  matchingType: (v) => isUInt(v, 2),
  certificate: hexOf(1, 65000),
};

module.exports = TLSA;
