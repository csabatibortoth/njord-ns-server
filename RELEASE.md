# Njord NS Server 2.9.0

- For DNSSEC signing: `named.Protocol.encodeRdata(typeCode, record)` (the data of a record, uncompressed) and `query.setDnssecOk()` (the DO flag of the answer).

# Njord NS Server 2.8.0

- `query.addAdditional(name, record, ttl)` and `query.additional()`: the additional section of an answer, for the glue of a referral.

# Njord NS Server 2.7.0

- No dependency on `bunyan` any more (it brought `mv`, `rimraf` and an old `glob`
  with known advisories). The default logger is built in and writes the same
  format. **If your program uses `bunyan` itself, add it to your own
  dependencies.** A bunyan logger passed as `log` works as before.

# Njord NS Server 2.6.1

No change of the code.

- The package holds only what is needed: no CI files or tests.
- Published to npm by GitHub from the version tag (trusted publishing, with provenance).

# Njord NS Server 2.6.0

## New features

- **More record types** (todo 4.1): `CAARecord`, `TLSARecord`, `SSHFPRecord`,
  `NAPTRRecord`, `SVCBRecord`, `HTTPSRecord` (RFC 9460, with every service
  parameter), `DNAMERecord`, and `GenericRecord` for any other data type (RFC
  3597: its data as hex). Each checks its data (`valid()`, `invalid()`, the
  SVCB rules with `problem()`); `named.transfer()` reads them back with the
  same properties. Checked against BIND 9.18: its zone with all of them read by
  AXFR, and served again by njord: `dig` prints the same answers for both.
  The SVCB/HTTPS parameters are named only by their own names (not
  `constructor` or `toString`), and a parameter that is malformed on the wire
  (a `no-default-alpn` with a value, an empty `alpn`, a bad `mandatory` list) is
  refused, not made to fit (Gordon's review of AES-33).
- `rdata.toText(type, data)`: the zone file text of the new types, the same as
  BIND 9.18 prints for each record of the test zone (an alpn with an escaped
  comma included).
- `setError('eyxdomain')`: YXDOMAIN (6), for a DNAME substitution that would
  make a name too long (RFC 6672 2.2).
- **The recursor answers the new types too**: the resolver of node can not ask
  for HTTPS, SVCB, CAA, TLSA and the rest, so the recursor asks the same
  servers itself (UDP with EDNS, TCP when truncated; the id, question and
  type of the answer checked) and gives the records with their own TTL.
  Before, these questions were answered NOTIMP.
- `query.type()` is `TYPE<n>` for a type without a name here, instead of
  `undefined`; more names are known (LOC, DS, DNSKEY, RRSIG, NSEC, URI, ...).

# Njord NS Server 2.5.0

## New features

- **`named.transfer()`** (AES-28): the client side of a zone transfer. Asks a
  primary for a zone over TCP (AXFR, or IXFR from a serial), signs the request
  with a TSIG key and checks every message of the answer (RFC 8945 5.3.1, also
  answers with unsigned messages in between), and returns the records parsed:
  the whole zone, the changes step by step, or "current". Checked against BIND
  9.18 as the primary: AXFR, a two-step IXFR from its journal, BADSIG for a
  wrong key.
  An IXFR answer must start from the serial asked for, every step must go
  forward (RFC 1982) and none past the current serial; otherwise it is refused.
- `named.tsig.signRequest()` and `named.tsig.responseVerifier()`: the client side
  of TSIG.

## Upgrading

- Nothing changes for code that does not call the new functions.

# Njord NS Server 2.4.0

## New features

- **TSIG** (AES-27, RFC 8945): `named.tsig` checks the signature of a request
  (`verify`: BADKEY, BADSIG, BADTIME, BADTRUNC) and signs every message of its
  answer (`signer`, `errorRecord`), with HMAC-SHA256, -384 or -512. A truncated
  MAC is checked and refused with BADTRUNC; only full MACs are accepted. `query.setSigner()`
  hands the encoded messages to a signer and keeps room for its record. New
  response code `enotauth` (NOTAUTH, 9). Checked with `dig -y` and a BIND 9.18
  secondary.
- `IXFR` is a known query type (RFC 1995), so a handler can answer it.

- **The authority section** (AES-26): `query.addAuthority(name, record, ttl)`
  and `query.authority()`. A server answers a name that does not exist
  (NXDOMAIN) or has no data of the type with the SOA record of its zone there,
  so resolvers cache the negative answer (RFC 2308). Until now an answer had
  no authority section at all. Over TCP an answer split over several messages
  has the authority records in the last one.

## Fixed

- **A large answer over TCP is no longer cut off by `tcpMaxBuffered`** (AES-27).
  The limit compared what waited for the client after the write, so one answer
  larger than 256 KiB (a zone transfer of a big zone) to a client that reads
  slowly closed the connection at once. Only the answers before it count now:
  a client that does not read is still closed at its next answer.

## Upgrading

- Nothing changes for a handler that does not call the new methods. Only
  `tcpMaxBuffered` behaves differently: it no longer closes the connection for
  one large answer, only when earlier answers are still waiting.

# Njord NS Server 2.3.0

## Fixed

- **The flags of the question are no longer echoed** (AES-92). An answer kept
  every flag of the question, so a client that set AD (`dig` does by default)
  got AD back: "this data is authentic", for data nobody validated. AA, TC, RA,
  Z and AD now start clear; the opcode, RD and CD are kept.

## New features

- `query.adRequested()`: whether the client asked for AD (by AD or DO), so a
  handler that validates can set it for that client.

## Upgrading

- A handler that relied on the echo of AA, RA or AD sets them itself now
  (`query._flags.aa`, `.ra`, `.ad`).

# Njord NS Server 2.2.0

## New features

### Limits of DNS over TCP (AES-30)

New options of `createServer`, each with a default and `0` to switch it off:
`tcpMaxConnections` (256), `tcpMaxPerClient` (16, per IPv4 address or IPv6
/64; loopback is not held to it), `tcpIdleTimeout` (10 s), `tcpMessageTimeout`
(5 s from the first byte of a message: a client that drip-feeds is closed),
`tcpLifetime` (120 s) and `tcpMaxQueries` (1000), after which the answers under
way are sent and the connection ends, and `tcpMaxBuffered` (256 KiB of
answers a client does not read). A connection over a cap is closed before it
is read; the open ones are kept. `server.stats()` reports the limits and how
often each one acted.

### EDNS0 (AES-30)

A query with an OPT record gets an answer with one of its own (UDP size 1232,
version 0, DO clear, no options), and `query.edns()` tells the handler the
client's size and DO bit. A version above 0 is answered BADVERS, and a wrong
OPT record (more than one, outside the additional section, not for the root,
or unreadable records) FORMERR, by the server itself. `setError('ebadvers')`
is new.

## Behaviour changes

- The idle timeout of a TCP connection is 10 s instead of 30 s, and it counts
  from the last complete message, not from the last byte. The option
  `tcpTimeout` of 2.1 still sets it.
- An answer to a query with an OPT record now has one (it had none), so it is
  11 bytes longer.
- A query whose records after the question can not be read is answered FORMERR
  (they used to be ignored).

## Documentation

- The README documents the whole API (AES-67): the server's options, methods
  and events, the query object, the record constructors and their defaults,
  what TCP limits and what it does not yet, zone transfers and the recursor.
  Its examples marked `js runnable` are run by `test/readme.test.js`, which
  compares their output with the README's comments.

# Njord NS Server 2.1.0

This release completes the TODO list of the project: PTR records, better
validation of records, queries over TCP including zone transfers (AXFR), and a
recursor that answers queries by asking other DNS servers.

Everything is an addition to 2.0.0. Existing servers keep working without
changes, with the exceptions listed under "Behaviour changes".

## New features

### PTR records

`named.PTRRecord(target)` is the answer to a reverse lookup, such as a query
for `1.2.0.192.in-addr.arpa`.

### Record validation

- `record.valid()` checks that names are valid host or domain names, that
  addresses are valid addresses, and that numbers are integers within the
  range of their field.
- `record.invalid()` returns the names of the properties that hold invalid
  data, for example `['target', 'port']`.
- `query.addAnswer` throws a `RangeError` for a TTL that is not an integer
  from 0 to 2147483647.

### TCP and zone transfers (AXFR)

- `server.listenTcp(port, [host], [onListen])` accepts queries over TCP, next
  to or instead of the UDP socket of `server.listen`. `server.close()` closes
  both.
- Queries that arrive over TCP are emitted with the same `query` event and
  answered with the same `server.send`. `query.transport()` returns `'udp'` or
  `'tcp'`.
- A zone transfer is a query of the type `AXFR`, answered with the SOA record
  of the zone, its records, and the SOA record again. A response of more than
  65535 bytes is split over several DNS messages.
- Idle connections are closed after 30 seconds, which the `tcpTimeout` option
  of `createServer` changes.

There is no access control for zone transfers: check `query._client.address`
before you answer one. See `examples/axfr.js`.

### Recursor

- `named.createRecursor({servers, timeout, tries, ttl})` creates a DNS client
  on top of the resolver of Node.js (c-ares). Without `servers` it asks the
  DNS servers of the system.
- `recursor.resolve(query, [callback])` adds the answers that are found to a
  query, or sets its response code when the lookup fails, so that the query
  can be sent either way.
- `recursor.lookup(name, type)` is the client by itself, and returns a promise
  for a list of records with their TTL.
- The A, AAAA, CNAME, MX, NS, PTR, SOA, SRV and TXT records can be looked up.

The resolver only reports the TTL of A and AAAA records. The other records get
the `ttl` of the recursor, which is 60 seconds by default. See
`examples/recursor.js`.

### Response codes

`query.setError(name)` sets the response code of a query, with `'enoerr'`,
`'eformat'`, `'eserver'`, `'enoname'`, `'enotimp'` or `'erefuse'`.

## Behaviour changes

- The target of a SRV record must be a domain name to be valid. It used to be
  any text of up to 255 characters.
- The port of a SRV record must be from 1 to 65535 to be valid.
- An IPv6 address with a zone (`fe80::1%eth0`) is not valid.
- The TTL of a MX record must be at most 2147483647 to be valid.
- A TXT record of more than 255 bytes is valid, as it is sent as several
  strings.
- Host names may end with a dot, and may be the root (`.`), which is what a
  null MX record and a SRV record of an unavailable service use.
- `query.addAnswer` rejects a TTL that is negative, fractional or too large
  when the answer is added. It used to fail when the response was sent.

## Known limitations

- A response that is too large for UDP is sent as it is. It is not truncated
  to make the client retry over TCP.
- `examples/cluster.js` does not run on Windows.

## Testing

```
npm install
npm test
```

The 105 tests cover the new features with a live server: queries over TCP, a
zone transfer of 6000 records, and a recursor that asks a second server.

---

# Njord NS Server 2.0.0

This release modernizes the codebase, updates every dependency, and makes
encoding a response several times faster. The exported API is unchanged, but
the minimum Node.js version is raised and a number of bugs are fixed in ways
that callers can observe, hence the new major version.

## Requirements

Node.js 20 or newer (was 0.6).

## Upgrading from 1.x

No code changes are needed for most users: the exports, method signatures and
events are the same, and `error.message()` is still a function. Check the list
of behaviour changes below if you relied on any of the old behaviour.

## Dependencies

| Package   | 1.0.1 | 2.0.0   |
|-----------|-------|---------|
| bunyan    | 0.7.0 | 1.8.15  |
| ipaddr.js | 0.1.1 | 2.5.0   |
| nodeunit  | 0.9.0 | removed |

The tests now use the test runner that is built into Node.js, so there are no
development dependencies, and `dig` is no longer needed to run them.

## Performance

A response is written in a single pass into one buffer, instead of one small
buffer per field. Names are compressed with DNS pointers (RFC 1035 4.1.4), so
responses are smaller as well.

Parsing a query and encoding its response, measured on one machine:

| Response | 1.0.1 (ops/s) | 2.0.0 (ops/s) | Size (bytes) |
|----------|---------------|---------------|--------------|
| A        | 53k           | 236k          | 62 → 48      |
| AAAA     | 41k           | 144k          | 74 → 60      |
| SOA      | 44k           | 234k          | 113 → 79     |
| 4 × MX   | 21k           | 118k          | 208 → 112    |

This is a micro-benchmark of the protocol code, not of network throughput.

## Behaviour changes

- `record.valid()` validates the record. It used to return `true` for
  everything.
- `query.addAnswer(name, record, 0)` sends a TTL of 0. It used to be replaced
  by the default of 5.
- `server.listen(port, '::1')` listens on IPv6. A UDP4 socket used to be
  opened whatever the address was.
- The address family of the client of a query is the real one. It used to be
  reported as `udp6` for every client.
- The counts in the header of a response describe what is sent. A query with
  EDNS options used to get a response that announced an additional record
  which was not there.
- The opcode of a query is decoded correctly, so `query.operation()` works for
  status, notify and update messages.
- Names with a trailing dot, and the root name, are encoded correctly.
- TXT records longer than 255 bytes are split into several strings.
- The constructors of the records leave the options that are passed to them
  alone.
- Invalid addresses and names are rejected when the response is encoded, which
  is reported with the `uncaughtException` event of the server.

## Other changes

- `lib/` is written with classes and in strict mode, and no longer leaks
  global variables.
- The examples listen on port 9999, as their output always claimed.
- `examples/cluster.js` documents that it does not run on Windows, where
  Node.js can not share a UDP socket between the workers of a cluster.

## Testing

```
npm install
npm test
```
