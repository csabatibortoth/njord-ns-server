# Njord NS Server - DNS Server in Node.js

Njord is a DNS server library in pure JavaScript, based on node-named. It does
not keep records for you: it hands you each query as an object, you add the
answers from wherever your records live, and you send the query back. It
answers over UDP and TCP (including zone transfers), and has a recursor that
asks other DNS servers for you.

It implements the *common* part of DNS: the record types in use every day,
the INET class only, and no DNSSEC or EDNS0.

- [Requirements and testing](#requirements-and-testing)
- [A first server](#a-first-server)
- [The server](#the-server)
- [The query object](#the-query-object)
- [Records](#records)
- [TCP](#tcp)
- [Zone transfers (AXFR)](#zone-transfers-axfr)
- [Recursor](#recursor)
- [Logging](#logging)
- [Release notes](#release-notes)

## Requirements and testing

Node.js 20 or newer.

```
npm install
npm test
```

The tests use the test runner that is built into Node.js and query a running
server with the `dns` resolver of Node.js, so no other tools are needed. The
examples of this README marked `js runnable` are run by the tests too
(`test/readme.test.js`), so they stay correct.

## A first server

A server that answers every A query with one address, and refuses everything
else. It answers one query of its own and stops:

```js runnable
const { Resolver } = require('node:dns').promises;
const named = require('njord-ns-server');

const server = named.createServer();

server.on('query', (query) => {
  if (query.type() === 'A')
    query.addAnswer(query.name(), new named.ARecord('192.0.2.10'), 300);
  else
    query.setError('erefuse');
  server.send(query);
});

server.listen(15301, '127.0.0.1', async () => {
  const resolver = new Resolver();
  resolver.setServers(['127.0.0.1:15301']);
  console.log(await resolver.resolve4('www.example.com'));  // [ '192.0.2.10' ]
  server.close();
});
```

`examples/` has complete servers: `reflect.js` (a fixed record of each type),
`axfr.js` (zone transfers), `recursor.js` (a forwarding server) and
`cluster.js` (one server per CPU).

## The server

`named.createServer(options)` returns a server. The options are all optional:

| Option | Default | |
|---|---|---|
| `name` | `'named'` | Shown by `server.toString()` and in the log |
| `log` | a bunyan logger at level `warn` | See [Logging](#logging) |
| `tcpTimeout` | `30000` | Milliseconds a TCP connection may be idle; `0` keeps it open. See [TCP](#tcp) |

### Methods

| Method | |
|---|---|
| `listen(port, [address], [callback])` | Listens on UDP. `address` defaults to `0.0.0.0`; an IPv6 address listens on IPv6. A port is required (`0` is refused) |
| `listenTcp(port, [address], [callback])` | Listens on TCP, the same way. A server usually listens on both, on the same port |
| `send(query)` | Sends the answer to the query, over the transport it came in on. Returns at once; the `after` event follows |
| `close([callback])` | Stops listening on UDP and TCP and closes the open TCP connections. The callback runs on `close` |

### Events

| Event | Arguments | |
|---|---|---|
| `query` | `query` | A query arrived. Answer it and call `server.send(query)`, at once or later: nothing is sent until you do |
| `after` | `query, bytes` | An answer was sent |
| `listening` | | Once for UDP, once for TCP |
| `close` | | When neither UDP nor TCP listens any more |
| `clientError` | `ProtocolError` | A message that is not a valid query. Over UDP it is ignored; a TCP connection is closed |
| `uncaughtException` | `Error` | The `query` handler threw, or an answer could not be encoded (an invalid record) |
| `error` | `Error` | A socket error, such as an address in use |

The query handler should answer every query: a client waits for an answer
until its own timeout. When the handler throws, nothing is sent.

## The query object

The `query` event hands you a query, which becomes the answer: you add records
to it and set its response code, then send it.

| Member | |
|---|---|
| `name()` | The name asked for, without the trailing dot, as the client wrote it (`www.example.com`) |
| `type()` | The type asked for: `'A'`, `'AAAA'`, `'MX'`, `'AXFR'`, … |
| `operation()` | `'query'`, `'status'`, `'notify'` or `'update'` (throws for other opcodes) |
| `transport()` | `'udp'` or `'tcp'` |
| `addAnswer(name, record, [ttl])` | Adds a record to the answer section. `ttl` is in seconds, an integer from 0 to 2147483647, default 5 |
| `answers()` | The answers added so far: `[{name, type, record, ttl}]` |
| `setError(code)` | Sets the response code: `'enoerr'` (default), `'eformat'`, `'eserver'`, `'enoname'` (NXDOMAIN), `'enotimp'` or `'erefuse'`. A `dns_` prefix and upper case are accepted |
| `respond()` | The same as `server.send(query)`, by the server that received it |
| `id` | The id of the message |
| `_client` | `{family, address, port}` of the client (`udp4`, `udp6`, `tcp4` or `tcp6`) |

The answer has the question, the answer section, and no authority or
additional section. Whatever the client sent in those sections (such as an
EDNS0 OPT record) is not repeated, so a UDP answer is limited to what fits in
one datagram; a client that needs more asks again over TCP.

The response codes, and answering a name that does not exist:

```js runnable
const { Resolver } = require('node:dns').promises;
const named = require('njord-ns-server');

const zone = {
  'example.com': { MX: [new named.MXRecord('mail.example.com', { priority: 10 })] },
  'mail.example.com': { A: [new named.ARecord('192.0.2.25')] },
};
const server = named.createServer();

server.on('query', (query) => {
  const records = zone[query.name().toLowerCase()];
  if (query.operation() !== 'query')
    query.setError('enotimp');
  else if (!records)
    query.setError('enoname');  // NXDOMAIN; a name without the type is an empty answer
  else
    for (const record of records[query.type()] || [])
      query.addAnswer(query.name(), record, 3600);
  server.send(query);
});

server.listen(15302, '127.0.0.1', async () => {
  const resolver = new Resolver({ tries: 1 });
  resolver.setServers(['127.0.0.1:15302']);
  console.log(await resolver.resolveMx('example.com'));  // [ { exchange: 'mail.example.com', priority: 10, … } ]
  await resolver.resolve4('nowhere.example.com').catch((err) => console.log(err.code));  // ENOTFOUND
  await resolver.resolve4('example.com').catch((err) => console.log(err.code));          // ENODATA
  server.close();
});
```

## Records

Records are made with the constructors of the module. They exist only for the
answer they are added to: Njord keeps no records.

| Constructor | |
|---|---|
| `new named.ARecord(address)` | An IPv4 address |
| `new named.AAAARecord(address)` | An IPv6 address |
| `new named.CNAMERecord(target)` | An alias |
| `new named.NSRecord(target)` | A name server |
| `new named.PTRRecord(target)` | The answer to a reverse lookup (`10.2.0.192.in-addr.arpa`) |
| `new named.MXRecord(exchange, {priority = 0, ttl = 600})` | A mail server |
| `new named.SRVRecord(target, port, {priority = 0, weight = 10})` | A service |
| `new named.TXTRecord(text)` | Text; longer than 255 bytes, it is split into strings of 255 when sent |
| `new named.SOARecord(host, {admin, serial, refresh, retry, expire, ttl})` | The start of authority. `admin` defaults to `hostmaster.<host>`, the numbers to 0 and 10 |

Names are written without the trailing dot. The TTL of an answer is the one
given to `addAnswer`, not a property of the record.

`record.valid()` tells you whether a record can be sent, and `record.invalid()`
which of its properties can not. An invalid record added to an answer makes
`send` fail with an `uncaughtException` event, so check records that come from
users:

```js runnable
const named = require('njord-ns-server');

console.log(new named.SRVRecord('sip.example.com', 5060).valid());  // true
const srv = new named.SRVRecord('sip example', 70000);
console.log(srv.valid(), srv.invalid());  // false [ 'target', 'port' ]
console.log(new named.ARecord('192.0.2.300').invalid());  // [ 'target' ]
```

## TCP

`listenTcp` accepts queries over TCP (RFC 1035 4.2.2: each message has a
two-byte length in front). Clients use TCP for zone transfers, and after an
answer over UDP that was truncated. Queries that arrive over TCP are emitted
and answered like the ones over UDP, and `query.transport()` tells them
apart. A client may send several queries over one connection, one after the
other or without waiting for the answers.

What the server limits, and what it does not:

| | |
|---|---|
| Message size | At most 65535 bytes, the limit of the length field. An answer that does not fit is split over several messages (only useful for AXFR) |
| Idle connection | Closed after `tcpTimeout` milliseconds without data (default 30000; `0` turns it off) |
| A message that is not a valid query | The connection is closed and `clientError` emitted |
| Number of connections, connections per client, a whole-message deadline, the lifetime of a connection, the queries per connection, the size of the write buffer | **Not limited.** A slow client that sends a byte every few seconds keeps its connection, and many connections use memory. Listen on TCP where only trusted clients reach it, or limit connections in front of the server (a firewall, `connlimit`). The limits are planned (Aesir task AES-30) |

The connections are closed by `server.close()`.

## Zone transfers (AXFR)

A zone transfer is a query of the type `AXFR`, answered with all of the
records of the zone between two copies of its SOA record. A transfer too large
for one message is split over as many as it takes. Transfers are only allowed
over TCP; refuse them over UDP. Anyone who reaches the TCP port can ask for
one, so check the client before you answer:

```js runnable
const net = require('node:net');
const named = require('njord-ns-server');

const soa = new named.SOARecord('example.com', { serial: 2026120401 });
const records = [
  ['example.com', new named.NSRecord('ns1.example.com')],
  ['ns1.example.com', new named.ARecord('192.0.2.53')],
  ['www.example.com', new named.ARecord('192.0.2.80')],
];
const allowed = new Set(['127.0.0.1', '::ffff:127.0.0.1']);
const server = named.createServer();

server.on('query', (query) => {
  if (query.type() === 'AXFR') {
    if (query.transport() !== 'tcp' || query.name() !== 'example.com' || !allowed.has(query._client.address)) {
      query.setError('erefuse');
    } else {
      query.addAnswer('example.com', soa, 3600);
      for (const [name, record] of records) query.addAnswer(name, record, 3600);
      query.addAnswer('example.com', soa, 3600);
    }
  }
  server.send(query);
});

server.on('after', (query) => {
  console.log('%s %s over %s: %d records', query.type(), query.name(), query.transport(), query.answers().length);  // AXFR example.com over tcp: 5 records
  server.close();
});

server.listenTcp(15303, '127.0.0.1', () => {
  // a raw AXFR query for example.com: header, question, with the two-byte length in front
  const question = Buffer.concat([
    Buffer.from([7, ...Buffer.from('example'), 3, ...Buffer.from('com'), 0]),
    Buffer.from([0, 252, 0, 1]),  // type AXFR, class IN
  ]);
  const message = Buffer.concat([Buffer.from([0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), question]);
  const socket = net.connect(15303, '127.0.0.1', () => {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(message.length);
    socket.end(Buffer.concat([length, message]));
  });
  socket.on('error', () => {});
  socket.resume();
});
```

`examples/axfr.js` is a complete server, and `dig @127.0.0.1 -p 9999
example.com AXFR` asks it.

## Recursor

A recursor is a DNS client that answers a query by asking other DNS servers:
the ones of the system, unless you name them. It uses the resolver of Node.js
(c-ares).

`named.createRecursor(options)`, with all options optional:

| Option | Default | |
|---|---|---|
| `servers` | the servers of the system | `['192.0.2.1', '192.0.2.1:5353', '[2001:db8::1]:53']` |
| `timeout` | of Node.js | Milliseconds to wait for each attempt |
| `tries` | of Node.js | Attempts for each lookup |
| `ttl` | `60` | The TTL of the answers whose TTL the resolver does not report: everything but A and AAAA |

| Method | |
|---|---|
| `resolve(query, [callback])` | Looks up the name and type of the query and adds the answers to it, or sets its response code: `enoname` when the name does not exist, an empty answer when it has no records of the type, `erefuse` and `enotimp` as the server said, `eserver` for anything else (a timeout). Sets the RA flag. Without a callback it returns a promise for the query |
| `lookup(name, type)` | A promise for `[{record, ttl}]`, rejected with the error of the resolver (`err.code` is one of the codes of the `dns` module) |
| `types()` | The types that can be looked up: A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT. Another type is answered with `enotimp` |
| `servers()` | The servers it asks |
| `cancel()` | Cancels the lookups in progress, which then fail |

A forwarder: the first server answers its own name and asks the second one
for everything else (here the second one is a local server too, so the
example runs without the internet):

```js runnable
const { Resolver } = require('node:dns').promises;
const named = require('njord-ns-server');

const upstream = named.createServer();
upstream.on('query', (query) => {
  if (query.name() === 'www.example.com' && query.type() === 'A')
    query.addAnswer(query.name(), new named.ARecord('192.0.2.80'), 120);
  else
    query.setError('enoname');
  upstream.send(query);
});

const recursor = named.createRecursor({ servers: ['127.0.0.1:15305'], timeout: 1000, tries: 1 });
const server = named.createServer();
server.on('query', (query) => {
  if (query.name() === 'router.home' && query.type() === 'A') {
    query.addAnswer(query.name(), new named.ARecord('192.168.1.1'), 300);
    server.send(query);
  } else {
    recursor.resolve(query, () => server.send(query));  // the answers, or the response code
  }
});

upstream.listen(15305, '127.0.0.1', () => server.listen(15304, '127.0.0.1', async () => {
  const resolver = new Resolver({ tries: 1 });
  resolver.setServers(['127.0.0.1:15304']);
  console.log(await resolver.resolve4('router.home'));                    // [ '192.168.1.1' ]
  console.log(await resolver.resolve4('www.example.com', { ttl: true }));  // [ { address: '192.0.2.80', ttl: 120 } ]
  await resolver.resolve4('missing.example.com').catch((err) => console.log(err.code));  // ENOTFOUND
  console.log(await recursor.lookup('www.example.com', 'A'));  // [ { record: A { target: '192.0.2.80', … }, ttl: 120 } ]
  server.close();
  upstream.close();
}));
```

The recursor caches nothing: every query is a lookup (c-ares has no cache).
Put a cache in front of it when the same names are asked often.

## Logging

Njord logs with [bunyan](https://github.com/trentm/node-bunyan), at level
`warn` unless you pass your own logger as `log`. Any logger with `child`,
`trace`, `debug`, `info`, `warn` and `error` works; `named.bunyan.serializers`
has a serializer for queries (`query`) and errors (`err`):

```js
const bunyan = require('bunyan');
const named = require('njord-ns-server');

const log = bunyan.createLogger({ name: 'dns', level: 'info', serializers: named.bunyan.serializers });
const server = named.createServer({ log });
```

## Release notes

See [RELEASE.md](RELEASE.md) for what changed in each release.
