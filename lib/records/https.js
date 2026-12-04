'use strict';

const SVCB = require('./svcb');

// HTTPS (RFC 9460): SVCB for https, the record browsers ask for. new HTTPSRecord('.', { priority: 1, params: { alpn:
// ['h2', 'h3'] } })
class HTTPS extends SVCB {
  constructor(target, opts) {
    super(target, opts);
    this._type = 'HTTPS';
  }
}

HTTPS.MODEL = SVCB.MODEL;

module.exports = HTTPS;
