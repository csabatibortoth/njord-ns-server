'use strict';

const Record = require('./record');
const validators = require('../validators');

// DNAME (RFC 6672): a whole subtree is an alias of another. new DNAMERecord('example.net') on old.example.com: every
// name under old.example.com answers as under example.net (the record itself does not alias old.example.com)
class DNAME extends Record {
  constructor(target) {
    if (typeof (target) !== 'string')
      throw new TypeError('target (string) is required');

    super();

    this.target = target;
    this._type = 'DNAME';
  }
}

DNAME.MODEL = {
  target: validators.nsDomain
};

module.exports = DNAME;
