'use strict';

const Record = require('./record');
const { isUInt } = require('../rdata');

// CAA (RFC 8659): which certificate authorities may issue for the name. new CAARecord('letsencrypt.org', { tag: 'issue' })
class CAA extends Record {
  constructor(value, opts) {
    if (typeof (value) !== 'string')
      throw new TypeError('value (string) is required');

    super();

    opts = opts || {};

    this.value = value;
    this.flags = 'flags' in opts ? opts.flags : 0;
    this.tag = 'tag' in opts ? opts.tag : 'issue';
    this._type = 'CAA';
  }
}

CAA.MODEL = {
  // 128: critical, an authority that does not know the tag must not issue
  flags: (v) => isUInt(v, 255),
  tag: (v) => typeof (v) === 'string' && /^[a-z0-9]{1,15}$/i.test(v),
  value: (v) => typeof (v) === 'string' && Buffer.byteLength(v) <= 65000,
};

module.exports = CAA;
