'use strict';

// The limits of DNS over TCP (AES-30, RFC 7766 6.2): the caps on connections, in all and per client; the idle
// timeout, that waits for the answers under way; the deadline of a message from its first byte (drip-feeding); the
// lifetime and the query limit, that close after the answers; a client that does not read. Each test has a server
// of its own with small limits.

const assert = require('node:assert/strict');
const net = require('node:net');
const os = require('node:os');
const { test } = require('node:test');

const named = require('../lib');
const Server = require('../lib/server');

const HOST = '127.0.0.1';
let nextPort = 15420;

// example.com A
function question(id) {
  const message = Buffer.from('000001000001000000000000076578616d706c6503636f6d0000010001', 'hex');
  message.writeUInt16BE(id, 0);
  return message;
}
function frame(message) {
  const prefix = Buffer.alloc(2);
  prefix.writeUInt16BE(message.length);
  return Buffer.concat([prefix, message]);
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// A server with the options; answers every query with an A record, after `delay` ms
async function start(options, { delay = 0, address = HOST, answer } = {}) {
  const port = nextPort++;
  const server = named.createServer(options);
  server.on('query', (query) => {
    const reply = () => {
      if (answer) answer(query);
      else query.addAnswer(query.name(), new named.ARecord('192.0.2.1'), 60);
      server.send(query);
    };
    if (delay) setTimeout(reply, delay);
    else reply();
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listenTcp(port, address, resolve);
  });
  return { server, port, stop: () => new Promise((resolve) => server.close(resolve)) };
}

// A client connection that collects what it receives: { socket, messages, closed (promise), count() }
function connect(port, { host = HOST, localAddress } = {}) {
  const socket = net.connect({ port, host, localAddress });
  let received = Buffer.alloc(0);
  const messages = [];
  socket.on('error', () => {});
  socket.on('data', (chunk) => {
    received = Buffer.concat([received, chunk]);
    while (received.length >= 2 && received.length >= 2 + received.readUInt16BE(0)) {
      messages.push(received.subarray(2, 2 + received.readUInt16BE(0)));
      received = received.subarray(2 + received.readUInt16BE(0));
    }
  });
  const opened = new Promise((resolve) => socket.once('connect', resolve));
  const closed = new Promise((resolve) => socket.once('close', () => resolve(Date.now())));
  return { socket, messages, opened, closed };
}
async function until(check, ms = 3000) {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await sleep(10);
  }
}

test('the defaults, and options that are not whole numbers are refused', () => {
  const server = named.createServer();
  assert.deepEqual(server.stats().limits, {
    tcpMaxConnections: 256, tcpMaxPerClient: 16, tcpIdleTimeout: 10000, tcpMessageTimeout: 5000,
    tcpLifetime: 120000, tcpMaxQueries: 1000, tcpMaxBuffered: 262144,
  });
  assert.equal(named.createServer({ tcpTimeout: 30000 }).stats().limits.tcpIdleTimeout, 30000, 'the option of 2.1');
  assert.throws(() => named.createServer({ tcpMaxConnections: -1 }), /tcpMaxConnections/);
  assert.throws(() => named.createServer({ tcpLifetime: 1.5 }), /tcpLifetime/);
});

test('a client is an IPv4 address or an IPv6 /64; loopback is none', () => {
  assert.equal(Server.clientKey('192.0.2.7'), '192.0.2.7');
  assert.equal(Server.clientKey('::ffff:192.0.2.7'), '192.0.2.7');
  assert.equal(Server.clientKey('2001:db8:1:2:aaaa::1'), Server.clientKey('2001:db8:1:2:bbbb::9'));
  assert.notEqual(Server.clientKey('2001:db8:1:2::1'), Server.clientKey('2001:db8:1:3::1'));
  assert.equal(Server.clientKey('127.0.0.1'), null);
  assert.equal(Server.clientKey('127.9.9.9'), null);
  assert.equal(Server.clientKey('::1'), null);
  assert.equal(Server.clientKey('::ffff:127.0.0.1'), null);
});

test('over the cap of all connections a new one is closed unread; the open ones keep working', async () => {
  const { server, port, stop } = await start({ tcpMaxConnections: 3 });
  try {
    const open = [connect(port), connect(port), connect(port)];
    await Promise.all(open.map((c) => c.opened));
    await until(() => server.stats().tcp.open === 3);
    const extra = connect(port);
    extra.socket.write(frame(question(9)));
    await extra.closed;
    assert.equal(extra.messages.length, 0, 'never answered');
    assert.equal(server.stats().tcp.refused, 1);
    for (const [i, c] of open.entries()) c.socket.write(frame(question(i)));
    await until(() => open.every((c) => c.messages.length === 1));
    for (const c of open) c.socket.destroy();
    await until(() => server.stats().tcp.open === 0);
  } finally {
    await stop();
  }
});

test('loopback is not held to the cap per client, but to the cap of all', async () => {
  const { server, port, stop } = await start({ tcpMaxPerClient: 1, tcpMaxConnections: 2 });
  try {
    const a = connect(port);
    const b = connect(port);
    await Promise.all([a.opened, b.opened]);
    await until(() => server.stats().tcp.open === 2);
    assert.equal(server.stats().tcp.refused, 0, 'two from loopback with a cap of 1 per client');
    const c = connect(port);
    await c.closed;
    assert.equal(server.stats().tcp.refused, 1);
    a.socket.destroy();
    b.socket.destroy();
  } finally {
    await stop();
  }
});

// a client that is not loopback: an address of this machine on a network, when it has one
const lan = Object.values(os.networkInterfaces()).flat().find((nic) => nic && nic.family === 'IPv4' && !nic.internal);
test('the cap per client: a third connection from the same address is refused, the count returns after a close', { skip: lan ? false : 'no network address to connect from' }, async () => {
  const { server, port, stop } = await start({ tcpMaxPerClient: 2 }, { address: '0.0.0.0' });
  try {
    const opts = { host: lan.address, localAddress: lan.address };
    const a = connect(port, opts);
    const b = connect(port, opts);
    await Promise.all([a.opened, b.opened]);
    await until(() => server.stats().tcp.open === 2);
    const c = connect(port, opts);
    await c.closed;
    assert.equal(server.stats().tcp.refused, 1);
    a.socket.destroy();
    await until(() => server.stats().tcp.open === 1);
    const d = connect(port, opts);
    d.socket.write(frame(question(4)));
    await until(() => d.messages.length === 1);
    b.socket.destroy();
    d.socket.destroy();
  } finally {
    await stop();
  }
});

test('drip-feeding: a message that is not whole within the deadline from its first byte closes the connection', async () => {
  const { server, port, stop } = await start({ tcpMessageTimeout: 300, tcpIdleTimeout: 5000 });
  try {
    const c = connect(port);
    await c.opened;
    const bytes = frame(question(1));
    const started = Date.now();
    let i = 0;
    const timer = setInterval(() => { if (i < bytes.length - 1) c.socket.write(bytes.subarray(i, ++i)); }, 50);
    const closedAt = await c.closed;
    clearInterval(timer);
    assert.ok(closedAt - started >= 280 && closedAt - started < 1500, `closed after ${closedAt - started} ms`);
    assert.equal(c.messages.length, 0);
    assert.equal(server.stats().tcp.messageTimeouts, 1);
  } finally {
    await stop();
  }
});

test('idle: closed when nothing is under way; not while an answer is still to come', async () => {
  const { server, port, stop } = await start({ tcpIdleTimeout: 200 }, { delay: 500 });
  try {
    const quiet = connect(port);
    await quiet.opened;
    const t0 = Date.now();
    const closedAt = await quiet.closed;
    assert.ok(closedAt - t0 >= 180, `${closedAt - t0} ms`);
    assert.equal(server.stats().tcp.idleClosed, 1);

    const waiting = connect(port);
    await waiting.opened;
    waiting.socket.write(frame(question(2)));
    await until(() => waiting.messages.length === 1, 2000); // answered after 500 ms, past the idle 200 ms
    await waiting.closed; // then idle again
    assert.equal(server.stats().tcp.idleClosed, 2);
  } finally {
    await stop();
  }
});

test('lifetime: the query under way is answered, later ones are not read, then the connection ends', async () => {
  const { server, port, stop } = await start({ tcpLifetime: 300, tcpIdleTimeout: 5000 }, { delay: 300 });
  try {
    const c = connect(port);
    await c.opened;
    await sleep(200);
    c.socket.write(frame(question(1))); // answered at ~500 ms, after the lifetime
    await sleep(200);
    c.socket.write(frame(question(2))); // after the lifetime: not read
    await c.closed;
    assert.equal(c.messages.length, 1);
    assert.equal(c.messages[0].readUInt16BE(0), 1);
    assert.equal(server.stats().tcp.lifetimeClosed, 1);
  } finally {
    await stop();
  }
});

test('the query limit: of pipelined queries the first n are answered, then the connection ends', async () => {
  const { server, port, stop } = await start({ tcpMaxQueries: 3 });
  try {
    const c = connect(port);
    await c.opened;
    c.socket.write(Buffer.concat([1, 2, 3, 4, 5].map((id) => frame(question(id)))));
    await c.closed;
    assert.deepEqual(c.messages.map((m) => m.readUInt16BE(0)), [1, 2, 3]);
    assert.equal(server.stats().tcp.queryLimitClosed, 1);
  } finally {
    await stop();
  }
});

test('a handler that never answers does not keep a draining connection', async () => {
  const port = nextPort++;
  const server = named.createServer({ tcpMaxQueries: 1, tcpIdleTimeout: 200 });
  server.on('query', () => {}); // never answers
  await new Promise((resolve) => server.listenTcp(port, HOST, resolve));
  try {
    const c = connect(port);
    await c.opened;
    c.socket.write(frame(question(1)));
    const t0 = Date.now();
    const closedAt = await c.closed;
    assert.ok(closedAt - t0 < 2000);
    await until(() => server.stats().tcp.open === 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('a client that does not read its answers is closed past the write buffer', async () => {
  const big = 'x'.repeat(60000);
  const { server, port, stop } = await start({ tcpMaxBuffered: 64 * 1024, tcpIdleTimeout: 10000 }, {
    answer: (query) => query.addAnswer(query.name(), new named.TXTRecord(big), 60),
  });
  try {
    const c = connect(port);
    await c.opened;
    c.socket.pause(); // reads nothing
    const queries = Buffer.concat(Array.from({ length: 400 }, (_, i) => frame(question(i))));
    c.socket.write(queries);
    await until(() => server.stats().tcp.bufferClosed === 1, 10000);
    await until(() => server.stats().tcp.open === 0);
    c.socket.destroy();
  } finally {
    await stop();
  }
});

test('every way a connection ends leaves nothing behind', async () => {
  const { server, port, stop } = await start({ tcpIdleTimeout: 100, tcpMaxPerClient: 5 });
  try {
    const all = Array.from({ length: 5 }, () => connect(port));
    await Promise.all(all.map((c) => c.opened));
    all[0].socket.destroy();          // the client goes
    all[1].socket.write(Buffer.from([0, 3, 1, 2, 3])); // garbage: closed by the server
    await Promise.all(all.slice(1).map((c) => c.closed)); // the rest: idle
    await until(() => server.stats().tcp.open === 0);
    assert.equal(server._perClient.size, 0);
  } finally {
    await stop();
  }
});

// AES-30 review: an answer is pending until it has left the process, not when it is queued
function hugeAnswer(megabytes) {
  const text = 'h'.repeat(250);
  const count = Math.ceil((megabytes * 1024 * 1024) / 270);
  return (query) => {
    for (let i = 0; i < count; i++) query.addAnswer(query.name(), new named.TXTRecord(text), 60);
  };
}

test('a draining connection whose client does not read its last answer is closed within the grace', async () => {
  const { server, port, stop } = await start({ tcpMaxQueries: 1, tcpIdleTimeout: 300, tcpMaxBuffered: 512 * 1024 * 1024 }, { answer: hugeAnswer(24) });
  try {
    const c = connect(port);
    await c.opened;
    c.socket.pause(); // never reads
    c.socket.write(frame(question(1)));
    await until(() => server.stats().tcp.queryLimitClosed === 1, 10000);
    const drainedAt = Date.now();
    await until(() => server.stats().tcp.open === 0, 5000);
    assert.ok(Date.now() - drainedAt < 3000, `closed ${Date.now() - drainedAt} ms after the drain`);
    c.socket.destroy();
  } finally {
    await stop();
  }
});

test('the idle timeout does not cut an answer a slow client is still reading', async () => {
  const { port, stop } = await start({ tcpIdleTimeout: 300, tcpMaxBuffered: 512 * 1024 * 1024 }, { answer: hugeAnswer(24) });
  try {
    const socket = net.connect(port, HOST);
    socket.on('error', () => {});
    await new Promise((resolve) => socket.once('connect', resolve));
    socket.pause();
    socket.write(frame(question(1)));
    await sleep(1000); // well past the idle timeout, the answer still queued
    let bytes = 0;
    let messages = 0;
    let records = 0;
    let buffered = Buffer.alloc(0);
    const whole = new Promise((resolve) => {
      socket.on('data', (chunk) => {
        bytes += chunk.length;
        buffered = buffered.length ? Buffer.concat([buffered, chunk]) : chunk;
        while (buffered.length >= 2 && buffered.length >= 2 + buffered.readUInt16BE(0)) {
          messages++;
          records += buffered.readUInt16BE(2 + 6);
          buffered = buffered.subarray(2 + buffered.readUInt16BE(0));
        }
      });
      socket.once('close', resolve);
    });
    socket.resume();
    await whole; // closed by the idle timeout once everything was read
    assert.equal(records, Math.ceil((24 * 1024 * 1024) / 270), `every record of the answer (${bytes} bytes in ${messages} messages)`);
    assert.equal(buffered.length, 0, 'the last message is whole');
  } finally {
    await stop();
  }
});
