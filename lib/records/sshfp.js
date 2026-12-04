'use strict';

const Record = require('./record');
const { isUInt, hexOf } = require('../rdata');

const SIZES = { 1: 20, 2: 32 };  // SHA-1, SHA-256

// SSHFP (RFC 4255): the fingerprint of an SSH host key. new SSHFPRecord('<hex>', { algorithm: 4, fingerprintType: 2 })
// algorithm: 1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519, 6 Ed448
class SSHFP extends Record {
  constructor(fingerprint, opts) {
    if (typeof (fingerprint) !== 'string')
      throw new TypeError('fingerprint (hex string) is required');

    super();

    opts = opts || {};

    this.fingerprint = fingerprint.toLowerCase();
    this.algorithm = 'algorithm' in opts ? opts.algorithm : 4;
    this.fingerprintType = 'fingerprintType' in opts ? opts.fingerprintType : 2;
    this._type = 'SSHFP';
  }

  invalid() {
    const bad = super.invalid();
    if (!bad.includes('fingerprint') && !bad.includes('fingerprintType') && this.fingerprint.length !== SIZES[this.fingerprintType] * 2)
      bad.push('fingerprint');
    return bad;
  }

  valid() {
    return this.invalid().length === 0;
  }
}

SSHFP.MODEL = {
  algorithm: (v) => isUInt(v, 255) && v !== 0,
  fingerprintType: (v) => v === 1 || v === 2,
  fingerprint: hexOf(20, 32),
};

module.exports = SSHFP;
