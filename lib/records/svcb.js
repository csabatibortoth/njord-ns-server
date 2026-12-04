'use strict';

const Record = require('./record');
const validators = require('../validators');
const { isUInt, svcProblem } = require('../rdata');

// SVCB (RFC 9460): where and how a service is reached. new SVCBRecord('svc.example.com', { priority: 1, params: { alpn:
// ['h2', 'h3'], port: 8443 } }). priority 0 is an alias to the target, without parameters. The target '.' is the
// owner name itself. HTTPS is the same record for https (type 65).
class SVCB extends Record {
  constructor(target, opts) {
    if (typeof (target) !== 'string')
      throw new TypeError('target (string) is required');

    super();

    opts = opts || {};

    this.target = target;
    this.priority = 'priority' in opts ? opts.priority : 1;
    this.params = 'params' in opts ? opts.params : {};
    this._type = 'SVCB';
  }

  invalid() {
    const bad = super.invalid();
    if (!bad.includes('params') && svcProblem(this.priority, this.params)) bad.push('params');
    return bad;
  }

  valid() {
    return this.invalid().length === 0;
  }

  // what is wrong with the parameters, in words, or null
  problem() {
    return svcProblem(this.priority, this.params);
  }
}

SVCB.MODEL = {
  priority: (v) => isUInt(v, 65535),
  target: (v) => v === '.' || validators.nsDomain(v),
  params: (v) => v !== null && typeof (v) === 'object' && !Array.isArray(v),
};

module.exports = SVCB;
