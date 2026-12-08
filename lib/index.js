'use strict';

const logger = require('./logger');

const Server = require('./server');
const Query = require('./query');
const Protocol = require('./protocol');
const Recursor = require('./recursor');


///--- Globals

const SERIALIZERS = {
  err: logger.serializeError,
  query: function serializeQuery(q) {
    return {
      domain: q.name(),
      operation: q.operation(),
      type: q.type()
    };
  }
};


///--- Exports

module.exports = {

  createServer: function createServer(options) {
    options = options || {};
    if (typeof (options) !== 'object')
      throw new TypeError('options (object) required');

    return new Server({
      name: options.name || 'named',
      tcpTimeout: options.tcpTimeout,
      tcpMaxConnections: options.tcpMaxConnections,
      tcpMaxPerClient: options.tcpMaxPerClient,
      tcpIdleTimeout: options.tcpIdleTimeout,
      tcpMessageTimeout: options.tcpMessageTimeout,
      tcpLifetime: options.tcpLifetime,
      tcpMaxQueries: options.tcpMaxQueries,
      tcpMaxBuffered: options.tcpMaxBuffered,
      log: options.log || logger.createLogger({
        name: 'named',
        level: 'warn',
        serializers: SERIALIZERS
      })
    });
  },

  createRecursor: function createRecursor(options) {
    return new Recursor(options);
  },

  Query: Query,

  Protocol: Protocol,

  // the name is kept: for a bunyan logger of the caller's own
  bunyan: { serializers: SERIALIZERS },

  // All the record types are exported at the top-level
  ARecord: require('./records/a'),
  AAAARecord: require('./records/aaaa'),
  CNAMERecord: require('./records/cname'),
  MXRecord: require('./records/mx'),
  NSRecord: require('./records/ns'),
  PTRRecord: require('./records/ptr'),
  SOARecord: require('./records/soa'),
  SRVRecord: require('./records/srv'),
  TXTRecord: require('./records/txt'),
  // since 2.6.0
  CAARecord: require('./records/caa'),
  TLSARecord: require('./records/tlsa'),
  SSHFPRecord: require('./records/sshfp'),
  NAPTRRecord: require('./records/naptr'),
  SVCBRecord: require('./records/svcb'),
  HTTPSRecord: require('./records/https'),
  DNAMERecord: require('./records/dname'),
  // a record of a type without a class here, its data as hex (RFC 3597)
  GenericRecord: require('./records/generic'),

  // TSIG (RFC 8945): checking a signed request and signing its answer
  tsig: require('./tsig'),

  // The client side of a zone transfer (AXFR, IXFR), signed with TSIG when a key is given
  transfer: require('./transfer').transfer

};
