'use strict';

const Record = require('./record');
const validators = require('../validators');
const { isUInt, charStringOk } = require('../rdata');

// NAPTR (RFC 3403): a rewrite rule (SIP, ENUM). new NAPTRRecord('_sip._udp.example.com', { order: 100, preference: 10,
// flags: 'S', service: 'SIP+D2U', regexp: '' }) - the replacement is '.' when a regexp is given
class NAPTR extends Record {
  constructor(replacement, opts) {
    if (typeof (replacement) !== 'string')
      throw new TypeError('replacement (string) is required');

    super();

    opts = opts || {};

    this.replacement = replacement;
    this.order = 'order' in opts ? opts.order : 100;
    this.preference = 'preference' in opts ? opts.preference : 10;
    this.flags = 'flags' in opts ? opts.flags : '';
    this.service = 'service' in opts ? opts.service : '';
    this.regexp = 'regexp' in opts ? opts.regexp : '';
    this._type = 'NAPTR';
  }
}

NAPTR.MODEL = {
  order: (v) => isUInt(v, 65535),
  preference: (v) => isUInt(v, 65535),
  flags: (v) => charStringOk(v) && /^[a-z0-9]*$/i.test(v),
  service: charStringOk,
  regexp: charStringOk,
  replacement: validators.nsDomain,
};

module.exports = NAPTR;
