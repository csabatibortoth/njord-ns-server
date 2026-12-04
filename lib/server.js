'use strict';

const assert = require('assert');
const dgram = require('dgram');
const EventEmitter = require('events');
const net = require('net');

const ipaddr = require('ipaddr.js');

const Query = require('./query');
const errors = require('./errors');

const ExceptionError = errors.ExceptionError;
const ProtocolError = errors.ProtocolError;

const DEFAULT_ADDRESS = '0.0.0.0';
const MAX_TCP_MESSAGE = 0xFFFF;     // the length prefix is 16 bits
const LENGTH_PREFIX = 2;

// The limits of DNS over TCP (RFC 7766 6.2, AES-30): what one client, or many, may hold of the server. Every one is an
// option of createServer; 0 switches it off.
const TCP_DEFAULTS = {
  tcpMaxConnections: 256,        // open connections in all; a new one over it is closed at once, unread
  tcpMaxPerClient: 16,           // per IPv4 address or IPv6 /64; loopback is not limited
  tcpIdleTimeout: 10000,         // ms without a message under way and with every answer sent
  tcpMessageTimeout: 5000,       // ms from the first byte of a message (its length) until the whole of it is there
  tcpLifetime: 120000,           // ms a connection may live; then it is closed once its answers are sent
  tcpMaxQueries: 1000,           // queries on one connection; then the same
  tcpMaxBuffered: 256 * 1024     // bytes of answers waiting for a client that does not read; then it is closed
};
// The client (a key) of a connection: an IPv4 address as it is, an IPv6 address by its /64, null for loopback
function clientKey(address) {
  if (typeof (address) !== 'string')
    return 'unknown';
  if (address.startsWith('::ffff:') && net.isIPv4(address.slice(7)))
    address = address.slice(7);
  if (net.isIPv4(address))
    return address.startsWith('127.') ? null : address;
  if (address === '::1')
    return null;
  try {
    const parts = ipaddr.IPv6.parse(address).parts;
    return parts.slice(0, 4).map((part) => part.toString(16)).join(':') + '::/64';
  } catch (e) {
    return address;
  }
}


///--- API

class Server extends EventEmitter {
  constructor(options) {
    if (options === null || typeof (options) !== 'object')
      throw new TypeError('options (object) is required');

    super();

    this._log = options.log.child({component: 'agent'}, true);
    this._name = options.name || 'named';
    this._limits = {};
    for (const key of Object.keys(TCP_DEFAULTS)) {
      const value = options[key];
      if (value !== undefined && (!Number.isInteger(value) || value < 0))
        throw new TypeError(key + ' must be an integer, 0 or more');
      this._limits[key] = value === undefined ? TCP_DEFAULTS[key] : value;
    }
    // tcpTimeout, the idle timeout of 2.1, is still understood
    if (options.tcpIdleTimeout === undefined && options.tcpTimeout !== undefined)
      this._limits.tcpIdleTimeout = options.tcpTimeout;
    this._socket = null;             // UDP
    this._tcp = null;                // TCP
    this._connections = new Set();   // the open TCP connections
    this._perClient = new Map();     // client key -> open connections
    this._counters = {
      tcpRefused: 0,           // over the cap of all connections, or of the client
      tcpIdleClosed: 0,
      tcpMessageTimeouts: 0,   // a message that did not arrive whole in time (drip-feeding)
      tcpLifetimeClosed: 0,
      tcpQueryLimitClosed: 0,
      tcpBufferClosed: 0,      // a client that does not read its answers
      ednsFormerr: 0,          // a query with a wrong OPT record
      ednsBadvers: 0           // a query with an EDNS version above 0
    };
  }

  // The limits in force, and what they did since the start: { limits, tcp: { open, ... }, edns: { ... } }
  stats() {
    const c = this._counters;
    return {
      limits: Object.assign({}, this._limits),
      tcp: {
        open: this._connections.size,
        refused: c.tcpRefused,
        idleClosed: c.tcpIdleClosed,
        messageTimeouts: c.tcpMessageTimeouts,
        lifetimeClosed: c.tcpLifetimeClosed,
        queryLimitClosed: c.tcpQueryLimitClosed,
        bufferClosed: c.tcpBufferClosed
      },
      edns: { formerr: c.ednsFormerr, badvers: c.ednsBadvers }
    };
  }

  // Stops listening, on UDP as well as on TCP
  close(callback) {
    const socket = this._socket;
    const tcp = this._tcp;

    if (socket === null && tcp === null) {
      if (typeof (callback) === 'function')
        process.nextTick(callback);
      return;
    }

    if (typeof (callback) === 'function')
      this.once('close', callback);

    if (socket !== null)
      socket.close();

    if (tcp !== null) {
      tcp.close();
      for (const connection of this._connections)
        connection.destroy();
    }
  }

  // Starts listening for queries over UDP
  listen(port, address, callback) {
    if (!port)
      throw new TypeError('port (number) is required');

    if (typeof (address) === 'function' || !address) {
      callback = address;
      address = DEFAULT_ADDRESS;
    }

    const type = net.isIPv6(address) ? 'udp6' : 'udp4';
    const socket = dgram.createSocket({type: type});

    socket.once('listening', () => {
      this.emit('listening');
      if (typeof (callback) === 'function')
        process.nextTick(callback);
    });
    socket.on('close', () => {
      if (this._socket === socket)
        this._socket = null;
      this._onClosed();
    });
    socket.on('error', (err) => {
      this.emit('error', err);
    });
    socket.on('message', (buffer, rinfo) => {
      this._onMessage(buffer, {
        family: type,
        address: rinfo.address,
        port: rinfo.port
      }, null);
    });

    this._socket = socket;
    socket.bind(port, address);
  }

  // Starts listening for queries over TCP, which is what zone transfers
  // (AXFR) and clients that received a truncated response use
  listenTcp(port, address, callback) {
    if (!port)
      throw new TypeError('port (number) is required');

    if (typeof (address) === 'function' || !address) {
      callback = address;
      address = DEFAULT_ADDRESS;
    }

    const tcp = net.createServer((connection) => {
      this._onConnection(connection);
    });

    tcp.once('listening', () => {
      this.emit('listening');
      if (typeof (callback) === 'function')
        process.nextTick(callback);
    });
    tcp.on('close', () => {
      if (this._tcp === tcp)
        this._tcp = null;
      this._onClosed();
    });
    tcp.on('error', (err) => {
      // a server that failed to start listening never emits 'close'
      if (!tcp.listening && this._tcp === tcp)
        this._tcp = null;
      this.emit('error', err);
    });

    this._tcp = tcp;
    tcp.listen(port, address);
  }

  _onClosed() {
    if (this._socket === null && this._tcp === null)
      this.emit('close');
  }

  _onConnection(connection) {
    const limits = this._limits;
    const connections = this._connections;
    const key = clientKey(connection.remoteAddress);

    // over a cap: the new connection is closed before anything of it is read; the open ones are kept
    const ofClient = key === null ? 0 : (this._perClient.get(key) || 0);
    if ((limits.tcpMaxConnections > 0 && connections.size >= limits.tcpMaxConnections) ||
        (key !== null && limits.tcpMaxPerClient > 0 && ofClient >= limits.tcpMaxPerClient)) {
      this._counters.tcpRefused++;
      connection.on('error', () => {});
      connection.destroy();
      return;
    }

    const src = {
      family: net.isIPv6(connection.remoteAddress) ? 'tcp6' : 'tcp4',
      address: connection.remoteAddress,
      port: connection.remotePort
    };
    // the state of the connection, also used by send()
    const state = {
      pending: 0,          // queries read and not answered yet
      queries: 0,          // complete messages read
      draining: false,     // no more queries are read; closed once the pending ones are answered
      idleTimer: null,
      messageTimer: null,
      lifetimeTimer: null,
      drainTimer: null
    };
    connection._njord = state;
    let partial = null;  // the bytes of a message that is not complete yet
    let closed = false;

    connections.add(connection);
    if (key !== null)
      this._perClient.set(key, ofClient + 1);

    const clearTimer = (name) => {
      if (state[name] !== null) {
        clearTimeout(state[name]);
        state[name] = null;
      }
    };
    const close = (counter) => {
      if (closed)
        return;
      if (counter)
        this._counters[counter]++;
      connection.destroy();
    };
    // idle: only while no message is under way and every answer was sent
    state.armIdle = () => {
      clearTimer('idleTimer');
      if (limits.tcpIdleTimeout > 0 && partial === null && state.pending === 0 && !state.draining && !closed)
        state.idleTimer = setTimeout(() => close('tcpIdleClosed'), limits.tcpIdleTimeout);
    };
    // no more queries: the pending ones are answered and their answers written, then the connection ends. Neither a
    // handler that never answers nor a client that does not read can keep it: it is closed after the idle timeout (or
    // the message timeout) at the latest, also when the last answer is queued but not taken by the client.
    const drain = (counter) => {
      if (state.draining || closed)
        return;
      state.draining = true;
      this._counters[counter]++;
      clearTimer('idleTimer');
      clearTimer('messageTimer');
      partial = null;
      connection.pause();
      const grace = limits.tcpIdleTimeout || limits.tcpMessageTimeout || 10000;
      state.drainTimer = setTimeout(() => connection.destroy(), grace);
      if (state.pending === 0)
        connection.end();   // the grace still runs: end() waits for what is buffered, which a client may not take
    };
    state.answered = () => {
      state.pending--;
      if (state.draining && state.pending === 0)
        connection.end();
      else
        state.armIdle();
    };

    if (limits.tcpLifetime > 0)
      state.lifetimeTimer = setTimeout(() => drain('tcpLifetimeClosed'), limits.tcpLifetime);
    state.armIdle();

    connection.on('close', () => {
      closed = true;
      for (const name of ['idleTimer', 'messageTimer', 'lifetimeTimer', 'drainTimer'])
        clearTimer(name);
      connections.delete(connection);
      if (key !== null) {
        const left = (this._perClient.get(key) || 1) - 1;
        if (left > 0)
          this._perClient.set(key, left);
        else
          this._perClient.delete(key);
      }
    });
    connection.on('error', (err) => {
      this._log.trace({err: err}, 'tcp: connection error');
    });
    connection.on('data', (chunk) => {
      if (state.draining || closed)
        return;
      const buffer = partial === null ? chunk : Buffer.concat([partial, chunk]);
      let pos = 0;

      // each message is prefixed with its length (RFC1035 4.2.2)
      while (buffer.length - pos >= LENGTH_PREFIX) {
        const end = pos + LENGTH_PREFIX + buffer.readUInt16BE(pos);
        if (end > buffer.length)
          break;

        const message = buffer.subarray(pos + LENGTH_PREFIX, end);
        pos = end;
        clearTimer('messageTimer');   // that message is whole

        state.queries++;
        state.pending++;
        if (!this._onMessage(message, src, connection)) {
          connection.destroy();
          return;
        }
        if (closed)
          return;
        if (limits.tcpMaxQueries > 0 && state.queries >= limits.tcpMaxQueries) {
          drain('tcpQueryLimitClosed');
          return;
        }
      }

      partial = pos < buffer.length ? buffer.subarray(pos) : null;
      if (partial === null) {
        state.armIdle();
      } else {
        // a message is under way: its deadline runs from its first byte, and is not moved by the ones that follow
        clearTimer('idleTimer');
        if (state.messageTimer === null && limits.tcpMessageTimeout > 0)
          state.messageTimer = setTimeout(() => close('tcpMessageTimeouts'), limits.tcpMessageTimeout);
      }
    });
  }

  // Returns false for a message that is not a valid query
  _onMessage(buffer, src, connection) {
    let query;

    try {
      const decoded = Query.parse({
        buf: buffer,
        len: buffer.length
      }, src);
      query = Query.createQuery(decoded);
    } catch (e) {
      this.emit('clientError', new ProtocolError('invalid DNS datagram'));
      return false;
    }

    query._server = this;
    query._connection = connection;

    // a query with a wrong OPT record is answered here, never emitted (RFC 6891 6.1.1, 6.1.3)
    if (query._edns !== null && query._edns.error) {
      if (query._edns.error === 'badvers') {
        this._counters.ednsBadvers++;
        query.setError('ebadvers');   // with an OPT record of version 0
      } else {
        this._counters.ednsFormerr++;
        query._edns = null;           // the OPT record could not be understood: none in the answer
        query.setError('eformat');
      }
      this.send(query);
      return true;
    }

    try {
      this.emit('query', query);
    } catch (e) {
      this._log.warn({
        err: e
      }, 'query handler threw an uncaughtException');
      this.emit('uncaughtException', e);
    }

    return true;
  }

  send(res) {
    assert.ok(res);

    const connection = res._connection;
    let messages = null;
    // over TCP every query is answered once in the books of its connection (its idle and drain wait for it), also
    // when the answer can not be encoded or the client is gone
    const state = connection ? connection._njord : undefined;
    const answered = () => {
      if (state && !res._tcpAnswered) {
        res._tcpAnswered = true;
        state.answered();
      }
    };

    try {
      res._flags.qr = 1;  // replace with function
      const signer = res._signer;
      if (connection) {
        messages = res.encodeMessages(MAX_TCP_MESSAGE - (signer ? signer.reserve : 0));
        if (signer)
          messages = signer.sign(messages);
      } else {
        res.encode();
        if (signer) {
          const [signed] = signer.sign([res._raw.buf]);
          res._raw = { buf: signed, len: signed.length };
        }
      }
    } catch (e) {
      this._log.trace({err: e}, 'send: uncaughtException');
      this.emit('uncaughtException',
                new ExceptionError('unable to encode response'));
      answered();
      return false;
    }

    const addr = res._client.address;
    const port = res._client.port;
    const log = this._log;

    const done = (err, bytes) => {
      if (err) {
        // a TCP client that went away, or that the server closed (a limit), is not an error of the server
        log[messages === null ? 'warn' : 'trace']({
          adddress: addr,
          port: port,
          err: err
        }, 'send: unable to send response');
        if (messages === null)
          this.emit('error', new ExceptionError(err.message));
      } else {
        log.trace({
          adddress: addr,
          port: port
        }, 'send: DNS response sent');
        this.emit('after', res, bytes);
      }
    };

    if (messages === null) {
      log.trace({
        adddress: addr,
        port: port,
        len: res._raw.len
      }, 'send: writing DNS message to socket');

      this._socket.send(res._raw.buf, port, addr, done);
      return undefined;
    }

    // over TCP, the messages are written as one buffer, each one prefixed
    // with its length
    let size = 0;
    for (const message of messages)
      size += message.length;

    const framed = Buffer.allocUnsafe(size + messages.length * LENGTH_PREFIX);
    let pos = 0;
    for (const message of messages) {
      pos = framed.writeUInt16BE(message.length, pos);
      pos += message.copy(framed, pos);
    }

    log.trace({
      adddress: addr,
      port: port,
      len: size,
      messages: messages.length
    }, 'send: writing DNS messages to connection');

    if (connection.destroyed) {
      // the client did not wait for the answer
      log.trace({
        adddress: addr,
        port: port
      }, 'send: connection is closed');
      answered();
      return undefined;
    }

    // a client that does not read its answers: when what still waits for it from the answers before is past the limit,
    // it is closed. Only the earlier answers count, so one answer of any size (a zone transfer) is written whole (AES-27)
    if (state && this._limits.tcpMaxBuffered > 0 && connection.writableLength > this._limits.tcpMaxBuffered) {
      this._counters.tcpBufferClosed++;
      answered();
      connection.destroy();
      return undefined;
    }
    // the answer stays pending (no idle timeout, the drain waits for it) until it has left this process: the write
    // callback, which also comes, with an error, when the connection is closed first (AES-30 review)
    connection.write(framed, (err) => {
      answered();
      done(err, size);
    });
    return undefined;
  }

  toString() {
    const address = this._socket ? this._socket.address() : {};
    return '[object named.Server <name=' + this._name +
      ', socket=' + JSON.stringify(address) + '>]';
  }
}


///--- Exports

module.exports = Server;
module.exports.clientKey = clientKey;
module.exports.TCP_DEFAULTS = TCP_DEFAULTS;
