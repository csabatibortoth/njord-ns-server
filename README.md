# Njord NS Server - DNS Server in Node.js

Njord is a DNS server library in pure JavaScript, based on node-named. It does
not keep records for you: it hands you each query as an object, you add the
answers from wherever your records live, and you send the query back. It
answers over UDP and TCP (including zone transfers), and has a recursor that
asks other DNS servers for you.

It implements the *common* part of DNS: the record types in use every day,
the INET class only, EDNS0 (the OPT record), and no DNSSEC of its own: a handler that signs its answers adds the
DNSSEC records and sets the DO flag (`setDnssecOk()`, `Protocol.encodeRdata()`), as Odin NS Manager does.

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
| `tcpMaxConnections`, `tcpMaxPerClient`, `tcpIdleTimeout`, `tcpMessageTimeout`, `tcpLifetime`, `tcpMaxQueries`, `tcpMaxBuffered` | see [TCP](#tcp) | The limits of DNS over TCP. `tcpTimeout`, the idle timeout of 2.1, is still understood |

### Methods

| Method | |
|---|---|
| `listen(port, [address], [callback])` | Listens on UDP. `address` defaults to `0.0.0.0`; an IPv6 address listens on IPv6. A port is required (`0` is refused) |
| `listenTcp(port, [address], [callback])` | Listens on TCP, the same way. A server usually listens on both, on the same port |
| `send(query)` | Sends the answer to the query, over the transport it came in on. Returns at once; the `after` event follows |
| `close([callback])` | Stops listening on UDP and TCP and closes the open TCP connections. The callback runs on `close` |
| `stats()` | `{limits, tcp: {open, refused, idleClosed, messageTimeouts, lifetimeClosed, queryLimitClosed, bufferClosed}, edns: {formerr, badvers}}`: the limits in force and what they did since the start |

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
| `type()` | The type asked for: `'A'`, `'AAAA'`, `'MX'`, `'HTTPS'`, `'AXFR'`, …; `'TYPE<n>'` for a type without a name here (RFC 3597) |
| `operation()` | `'query'`, `'status'`, `'notify'` or `'update'` (throws for other opcodes) |
| `transport()` | `'udp'` or `'tcp'` |
| `adRequested()` | Whether the client asked for the AD bit: AD in its question or DO in its OPT record. Set `query._flags.ad = true` only for such a client, and only for data you validated |
| `edns()` | `null` when the query had no OPT record, or `{version, udpSize, do}` of the client's. The answer gets an OPT record of its own (see [EDNS0](#edns0)) |
| `addAnswer(name, record, [ttl])` | Adds a record to the answer section. `ttl` is in seconds, an integer from 0 to 2147483647, default 5 |
| `answers()` | The answers added so far: `[{name, type, record, ttl}]` |
| `addAuthority(name, record, [ttl])` | Adds a record to the authority section: the SOA record of the zone for a name that does not exist or has no data of the type (negative caching, RFC 2308), or NS records |
| `authority()` | The authority records added so far, like `answers()` |
| `addAdditional(name, record, [ttl])` | Adds a record to the additional section, for example the addresses (glue) of the name servers of a referral. Not written for zone transfers |
| `additional()` | The additional records added so far |
| `setDnssecOk()` | The OPT record of the answer gets the DO flag: for a handler that answers with DNSSEC records |
| `setError(code)` | Sets the response code: `'enoerr'` (default), `'eformat'`, `'eserver'`, `'enoname'` (NXDOMAIN), `'enotimp'`, `'erefuse'`, `'eyxdomain'` (a DNAME substitution that is too long, RFC 6672), or `'ebadvers'` (an extended code, only for a query with EDNS). A `dns_` prefix and upper case are accepted |
| `respond()` | The same as `server.send(query)`, by the server that received it |
| `id` | The id of the message |
| `_client` | `{family, address, port}` of the client (`udp4`, `udp6`, `tcp4` or `tcp6`) |

The flags of the answer keep the opcode, RD and CD of the question; AA, TC,
RA, Z and AD start clear, whatever the client set, and are set by your handler
(`query._flags.aa`, `.ra`, `.ad`). In particular the AD bit a client sends
(`dig` does by default) is never echoed: it would tell the client that data
nobody validated is authentic.

The answer has the question, the answer section, the authority section (empty
unless `addAuthority()` was called), and in the additional section what `addAdditional()` added and an OPT record of its own when the query had
one. Whatever else the client sent there is not repeated. Njord does not cut
answers to the UDP size: a server that may answer more than fits (512 bytes,
or the client's `edns().udpSize`) sets the TC flag itself, and the client asks
again over TCP. Over TCP, an answer that is split over several messages has
its authority records in the last one.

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
  console.log(await resolver.resolveMx('example.com'));  // [ { exchange: 'mail.example.com', priority: 10… } ]
  await resolver.resolve4('nowhere.example.com').catch((err) => console.log(err.code));  // ENOTFOUND
  await resolver.resolve4('example.com').catch((err) => console.log(err.code));          // ENODATA
  server.close();
});
```

## EDNS0

A query with an OPT record (RFC 6891) is answered with one, and the server
checks it before your handler sees the query:

| The query | The answer | Your `query` handler |
|---|---|---|
| No OPT record | No OPT record | Called; `edns()` is `null` |
| One OPT record of version 0, in the additional section | An OPT record: UDP size 1232, version 0, DO clear, no options | Called; `edns()` has the client's size and DO bit |
| An OPT record of a version above 0 | BADVERS (extended code 16) with an OPT record of version 0 | Not called |
| More than one OPT record, one in the answer or authority section, one not for the root name, or records after the question that can not be read | FORMERR without an OPT record | Not called |

The UDP size 1232 is the one of DNS Flag Day 2020: an answer of that size is
not fragmented. The DO bit is never set, as Njord signs nothing. Options the
client sent (such as a cookie) are not echoed. Over TCP, an answer split over
several messages has the OPT record in each. The answers to wrong OPT records
are counted in `server.stats().edns`.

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
| `new named.CAARecord(value, {flags = 0, tag = 'issue'})` | Which certificate authorities may issue for the name (RFC 8659): `'letsencrypt.org'`; tag `issue`, `issuewild` or `iodef`; flags 128 is critical |
| `new named.TLSARecord(certificate, {usage = 3, selector = 1, matchingType = 1})` | The certificate or key of a TLS service (RFC 6698), hex; on `_443._tcp.<host>` |
| `new named.SSHFPRecord(fingerprint, {algorithm = 4, fingerprintType = 2})` | The fingerprint of an SSH host key (RFC 4255), hex |
| `new named.NAPTRRecord(replacement, {order = 100, preference = 10, flags = '', service = '', regexp = ''})` | A rewrite rule (RFC 3403, SIP and ENUM); `replacement` is `'.'` when a regexp is given |
| `new named.SVCBRecord(target, {priority = 1, params = {}})` | Where and how a service is reached (RFC 9460); `target` `'.'` is the owner itself; priority 0 is an alias, without params |
| `new named.HTTPSRecord(target, {priority = 1, params = {}})` | SVCB for https, what browsers ask for: `params` like `{ alpn: ['h2', 'h3'], port: 8443, ipv4hint: ['192.0.2.1'] }` |
| `new named.DNAMERecord(target)` | Every name under the owner is answered as under `target` (RFC 6672) |
| `new named.GenericRecord(type, rdata)` | Any other data type (RFC 3597): its number (or `'TYPE<n>'`) and its data as hex, sent as they are; a type with a class of its own, OPT, TSIG and the meta types are refused |

The parameters of SVCB and HTTPS are named as in zone files (`mandatory`, `alpn`,
`no-default-alpn`, `port`, `ipv4hint`, `ech` in base64, `ipv6hint`, `dohpath`,
`key<n>` in hex) and sent in the order of their keys. `query.type()` names a type
without a name here `TYPE<n>`, and a generic record of it answers that question.

`require('njord-ns-server/lib/rdata').toText(type, data)` gives the data of these
types as the text of a zone file, as BIND prints it: `0 issue "letsencrypt.org"`,
`1 . alpn="h2,h3" port=8443`, `\# 2 0102` for a generic record (RFC 3597).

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

const https = new named.HTTPSRecord('.', { params: { alpn: ['h2', 'h3'], port: 8443 } });
console.log(https.valid());  // true
const alias = new named.HTTPSRecord('cdn.example.net', { priority: 0, params: { alpn: ['h2'] } });
console.log(alias.invalid(), alias.problem());  // [ 'params' ] an alias (priority 0) has no parameters
console.log(new named.GenericRecord(65280, '0102')._type);  // TYPE65280
// a SHA-256 hash is 64 hex digits
console.log(new named.TLSARecord('abcd').invalid());  // [ 'certificate' ]
```

## TCP

`listenTcp` accepts queries over TCP (RFC 1035 4.2.2: each message has a
two-byte length in front). Clients use TCP for zone transfers, and after an
answer over UDP that was truncated. Queries that arrive over TCP are emitted
and answered like the ones over UDP, and `query.transport()` tells them
apart. A client may send several queries over one connection, one after the
other or without waiting for the answers.

The limits (RFC 7766 6.2), all options of `createServer`; `0` switches one off:

| Option | Default | |
|---|---|---|
| `tcpMaxConnections` | `256` | Open connections in all. A new one over it is closed at once, before anything of it is read; the open ones are kept, so a flood of new connections can not push out the clients already served |
| `tcpMaxPerClient` | `16` | Open connections of one client: an IPv4 address, or an IPv6 /64. Loopback (`127.0.0.0/8`, `::1`) is not held to it, but to `tcpMaxConnections` |
| `tcpIdleTimeout` | `10000` | Milliseconds without a message under way and with every answer sent. It starts again after each complete message, not after each byte, and does not run while an answer is still to come |
| `tcpMessageTimeout` | `5000` | Milliseconds from the first byte of a message (its length) until the whole of it has arrived. More bytes do not move it, so a client that sends a byte now and then (slowloris) is closed |
| `tcpLifetime` | `120000` | Milliseconds a connection may live. Then nothing more is read; the queries already read are answered, and the connection ends |
| `tcpMaxQueries` | `1000` | Queries on one connection; then the same. Queries the client sent after the last one are not answered |
| `tcpMaxBuffered` | `262144` | Bytes of answers waiting for a client that does not read them; past it the connection is closed. Only the answers before count: one answer of any size, such as a zone transfer, is written whole |

A message is at most 65535 bytes, the limit of its length field; one that is
not a valid query closes the connection and emits `clientError`. A handler that
never answers can not keep a connection that should end: it is closed after
the idle (or message) timeout at the latest. Every limit is counted in
`server.stats().tcp`.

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

### TSIG

An address is easy to fake on a shared network; a shared key is not. With
TSIG (RFC 8945) the secondary signs its request and the server signs every
message of the answer with the same key (HMAC-SHA256, -384 or -512; no MD5 or
SHA-1; a truncated MAC is checked and refused with BADTRUNC). `named.tsig` checks and signs:

```js
const keys = named.tsig.keys([
  { name: 'transfer.example.com', algorithm: 'hmac-sha256', secret: process.env.TSIG_SECRET },  // base64, as tsig-keygen writes it
]);

server.on('query', (query) => {
  const check = named.tsig.verify(query._raw.buf, keys);  // null when the request is not signed
  if (query.type() === 'AXFR') {
    if (!check) {
      query.setError('erefuse');
    } else if (!check.ok) {
      // NOTAUTH; BADKEY and BADSIG with an unsigned TSIG, BADTIME and BADTRUNC signed (their MAC was right)
      query.setError(check.error === 'FORMERR' ? 'eformat' : 'enotauth');
      if (check.error !== 'FORMERR') query.setSigner(named.tsig.errorRecord(check));
    } else {
      // ... the records of the transfer, then:
      query.setSigner(named.tsig.signer(check));
    }
  }
  server.send(query);
});
```

`query.setSigner()` takes any `{ sign(messages), reserve }`: the server keeps
`reserve` bytes free in every message and passes the encoded messages to
`sign`. `dig -y hmac-sha256:transfer.example.com:<secret> example.com AXFR`
asks with a key; a BIND or Knot secondary does with a `key` statement.

### Asking a primary for a zone

`named.transfer()` is the other side: it asks a primary (BIND, Knot, another
njord server) for a zone over TCP, signs the request with a TSIG key when one is
given, checks the signature of every message of the answer, and parses the
records:

```js
const key = named.tsig.keys([{ name: 'transfer.example.com', algorithm: 'hmac-sha256', secret: process.env.TSIG_SECRET }])
  .get('transfer.example.com');

const result = await named.transfer({ host: '192.0.2.53', zone: 'example.com', type: 'IXFR', serial: 2026120401, key });
// { kind: 'axfr', soa, records }                        the whole zone
// { kind: 'ixfr', soa, steps: [{ from, to, deleted, added }] }   the changes since the serial, oldest first
// { kind: 'current', soa }                              the serial asked is the current one
```

A record is `{ name, type, ttl, data }`, with `data` as the record classes take
it (`A`: `{ target }`, `MX`: `{ exchange, priority }`, `SRV`: `{ target, port,
priority, weight }`, `TXT`: `{ target, strings }`, `SOA`: `{ host, admin, serial,
refresh, retry, expire, ttl }`); a type this package has no class for comes as
`{ rdata: '<hex>' }` with the type `TYPE<number>`. An answer with an error code
rejects with `err.rcode` (`REFUSED`, `NOTAUTH`...). Options: `port` (53),
`timeout` (30000 ms without progress), `maxBytes` (512 MiB), `localAddress`.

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
| `types()` | The types looked up with the resolver of Node.js: A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT. Any other data type (CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME, `TYPE<n>`) is asked of the same servers by the recursor itself, with the records' own TTL; `timeout` defaults to 5000 and `tries` to 2 for those. Meta types (AXFR, ANY, ...) are answered with `enotimp` |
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

Without a logger of yours, Njord writes warnings and errors to stdout, one JSON
object a line (the format of [bunyan](https://github.com/trentm/node-bunyan)).
Pass your own logger as `log` to change that. Any logger with `child`,
`trace`, `debug`, `info`, `warn` and `error` works; `named.bunyan.serializers`
has a serializer for queries (`query`) and errors (`err`):

With bunyan (install it yourself: it is no longer a dependency of Njord):

```js
const bunyan = require('bunyan');
const named = require('njord-ns-server');

const log = bunyan.createLogger({ name: 'dns', level: 'info', serializers: named.bunyan.serializers });
const server = named.createServer({ log });
```

## Release notes

See [RELEASE.md](RELEASE.md) for what changed in each release.
