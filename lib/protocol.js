/*

  # Protocol

  Stores protocol definitions and their primitives as well as any other
  associated protocol constants

  ## References

  http://tools.ietf.org/html/rfc1035
  http://tools.ietf.org/html/rfc4408
  http://tools.ietf.org/html/rfc2782
  http://tools.ietf.org/html/rfc3596

  ## Notes

  * Even though RFC1035 says that questions should support multiple queries, the
  reality is *nobody* does this. MS DNS doesn't support it and apparently BIND
  doesn't support it as well. That implies no client side tools do either - so
  we will not worry about that complication.

  * DNS Extensions have been proposed, but another case of chicken-and-egg.
  These extensions make it _possible_ to have DNS queries over 512 bytes in
  length, but because it is not universally supported, nobody does it.

  * A message is encoded in a single pass into one buffer. Names in complete
  messages are compressed with RFC1035 4.1.4 pointers.

*/

'use strict';

const ipaddr = require('ipaddr.js');
const rdata = require('./rdata');


///--- Constants

const DNS_ENOERR  = 0x00; // No error
const DNS_EFORMAT = 0x01; // Formatting Error
const DNS_ESERVER = 0x02; // server it unable to process
const DNS_ENONAME = 0x03; // name does not exist
const DNS_ENOTIMP = 0x04; // feature not implemented on this server
const DNS_EREFUSE = 0x05; // refused for policy reasons
const DNS_EYXDOMAIN = 0x06; // a name that should not exist: a DNAME substitution too long (RFC 6672 2.2)
const DNS_ENOTAUTH = 0x09; // not authorized: a TSIG that fails (RFC 8945 5.2)
const DNS_EBADVERS = 16;   // an EDNS version the server does not support (RFC 6891 9), an extended code

const TYPE_OPT = 41;
// The UDP payload size we announce in the OPT record of an answer (DNS Flag Day 2020: no IP fragmentation)
const EDNS_UDP_SIZE = 1232;
const MAX_RECORDS = 64;   // records after the question that are read to find the OPT one
const OPT_SIZE = 11;      // the root name, type, class, ttl and rdlength

const TYPE_CODES = {
  A     : 0x01,   // ipv4 address
  NS    : 0x02,   // nameserver
  MD    : 0x03,   // obsolete
  MF    : 0x04,   // obsolete
  CNAME : 0x05,   // alias
  SOA   : 0x06,   // start of authority
  MB    : 0x07,   // experimental
  MG    : 0x08,   // experimental
  MR    : 0x09,   // experimental
  NULL  : 0x0A,   // experimental null RR
  WKS   : 0x0B,   // service description
  PTR   : 0x0C,   // reverse entry (inaddr.arpa)
  HINFO : 0x0D,   // host information
  MINFO : 0x0E,   // mailbox or mail list information
  MX    : 0x0F,   // mail exchange
  TXT   : 0x10,   // text strings
  AAAA  : 0x1C,   // ipv6 address
  SRV   : 0x21,   // srv records
  // since 2.6.0: the types with a class of their own (rdata.js), and the names of common ones that are sent as
  // generic records (RFC 3597) for now
  LOC   : 29,     // location (RFC 1876)
  NAPTR : 35,     // naming authority pointer (RFC 3403)
  DNAME : 39,     // subtree alias (RFC 6672)
  OPT   : 41,     // EDNS0 pseudo-record (RFC 6891)
  DS    : 43,     // delegation signer (RFC 4034)
  SSHFP : 44,     // SSH host key fingerprint (RFC 4255)
  RRSIG : 46,
  NSEC  : 47,
  DNSKEY: 48,
  NSEC3 : 50,
  NSEC3PARAM: 51,
  TLSA  : 52,     // TLS certificate association (RFC 6698)
  SMIMEA: 53,
  CDS   : 59,
  CDNSKEY: 60,
  OPENPGPKEY: 61,
  SVCB  : 64,     // service binding (RFC 9460)
  HTTPS : 65,     // service binding for https (RFC 9460)
  SPF   : 99,
  TSIG  : 250,    // transaction signature (RFC 8945)
  IXFR  : 0xFB,   // incremental zone transfer (RFC 1995); a server may answer it with the whole zone
  AXFR  : 0xFC,   // request to transfer entire zone
  MAILB : 0xFD,   // request for mail agent RRs
  MAILA : 0xFE,   // request for mailbox related records
  ANY   : 0xFF,   // any class
  URI   : 256,    // RFC 7553
  CAA   : 257     // certification authority authorization (RFC 8659)
};

// Two-way lookup table: name -> code and code -> name
const queryTypes = {};
for (const name of Object.keys(TYPE_CODES)) {
  queryTypes[name] = TYPE_CODES[name];
  queryTypes[TYPE_CODES[name]] = name;
}

const INITIAL_SIZE = 512;        // the classic maximum size of a UDP message
const MAX_NAME_LENGTH = 253;     // without the trailing dot
const MAX_LABEL_LENGTH = 63;
const MAX_STRING_LENGTH = 255;   // a single <character-string>
const MAX_POINTER_OFFSET = 0x3FFF;
const POINTER_MASK = 0xC0;
const DOT = 0x2E;


///--- Writer

// Appends to a single buffer that grows on demand, so that a message is
// encoded without allocating (and then copying) a buffer per field.
class Writer {
  constructor(compress) {
    this.buf = Buffer.allocUnsafe(INITIAL_SIZE);
    this.pos = 0;
    // suffix -> offset of the names already written; null when the output is
    // a fragment, where offsets would not be relative to a message start
    this.names = compress ? new Map() : null;
  }

  reserve(size) {
    const needed = this.pos + size;
    if (needed <= this.buf.length)
      return;

    const grown = Buffer.allocUnsafe(Math.max(this.buf.length * 2, needed));
    this.buf.copy(grown, 0, 0, this.pos);
    this.buf = grown;
  }

  uint16(value) {
    this.reserve(2);
    this.pos = this.buf.writeUInt16BE(value, this.pos);
  }

  uint32(value) {
    this.reserve(4);
    this.pos = this.buf.writeUInt32BE(value, this.pos);
  }

  // `compress` must be false for names that may not be compressed, such as
  // the target of a SRV record (RFC2782)
  name(name, compress) {
    if (typeof (name) !== 'string')
      throw new TypeError('name (string) is required');

    // a trailing dot only marks the name as fully qualified
    let end = name.length;
    if (end > 0 && name.charCodeAt(end - 1) === DOT)
      end--;

    const size = Buffer.byteLength(name) - (name.length - end);
    if (size > MAX_NAME_LENGTH)
      throw new RangeError('name is longer than 253 bytes: ' + name);

    this.reserve(size + 2);

    const names = compress === false ? null : this.names;
    const buf = this.buf;
    let start = 0;

    while (start < end) {
      if (names !== null) {
        const suffix = (start === 0 && end === name.length) ?
          name : name.slice(start, end);
        const offset = names.get(suffix);
        if (offset !== undefined) {
          this.pos = buf.writeUInt16BE(0xC000 | offset, this.pos);
          return;
        }
        if (this.pos <= MAX_POINTER_OFFSET)
          names.set(suffix, this.pos);
      }

      let dot = name.indexOf('.', start);
      if (dot === -1)
        dot = end;

      const length = buf.write(name.slice(start, dot), this.pos + 1, 'utf8');
      if (length === 0 || length > MAX_LABEL_LENGTH)
        throw new RangeError('invalid label in name: ' + name);

      buf[this.pos] = length;
      this.pos += length + 1;
      start = dot + 1;
    }

    buf[this.pos++] = 0x00;
  }

  // one or more <character-string>s, each prefixed by its length
  text(text) {
    if (typeof (text) !== 'string')
      throw new TypeError('text (string) is required');

    const size = Buffer.byteLength(text);
    this.reserve(size + Math.ceil(size / MAX_STRING_LENGTH) + 1);

    if (size <= MAX_STRING_LENGTH) {
      this.buf[this.pos] = size;
      this.pos += this.buf.write(text, this.pos + 1, 'utf8') + 1;
      return;
    }

    const bytes = Buffer.from(text, 'utf8');
    for (let offset = 0; offset < size; offset += MAX_STRING_LENGTH) {
      const length = Math.min(MAX_STRING_LENGTH, size - offset);
      this.buf[this.pos++] = length;
      this.pos += bytes.copy(this.buf, this.pos, offset, offset + length);
    }
  }

  // a dotted-decimal address as 4 bytes
  ipv4(addr) {
    if (typeof (addr) !== 'string')
      throw new TypeError('addr (string) is required');

    this.reserve(4);

    const buf = this.buf;
    const length = addr.length;
    let octets = 0, value = 0, digits = 0;

    for (let i = 0; i <= length; i++) {
      const c = i < length ? addr.charCodeAt(i) : DOT;
      if (c >= 0x30 && c <= 0x39) {
        value = value * 10 + (c - 0x30);
        digits++;
      } else if (c === DOT && digits > 0 && digits <= 3 && value <= 255 &&
                 octets < 4) {
        buf[this.pos + octets++] = value;
        value = 0;
        digits = 0;
      } else {
        throw new TypeError('valid IP address required');
      }
    }

    if (octets !== 4)
      throw new TypeError('valid IP address required');

    this.pos += 4;
  }

  ipv6(addr) {
    if (typeof (addr) !== 'string')
      throw new TypeError('addr (string) is required');

    let parts;
    try {
      parts = ipaddr.IPv6.parse(addr).parts;
    } catch (e) {
      throw new TypeError('valid IPv6 address required');
    }

    this.reserve(16);
    for (let i = 0; i < 8; i++)
      this.pos = this.buf.writeUInt16BE(parts[i], this.pos);
  }

  finish() {
    return this.buf.subarray(0, this.pos);
  }
}


///--- Encoders

function packFlags(flags) {
  if (flags === null || typeof (flags) !== 'object')
    throw new TypeError('flag must be an object');

  return (((flags.qr << 15) |
           ((flags.opcode & 0x0F) << 11) |
           (flags.aa << 10) |
           (flags.tc << 9) |
           (flags.rd << 8) |
           (flags.ra << 7) |
           (flags.z  << 6) |
           (flags.ad << 5) |
           (flags.cd << 4) |
           (flags.rcode & 0x0F)) & 0xFFFF);
}

function writeHeader(w, header) {
  w.uint16(header.id);
  w.uint16(packFlags(header.flags));
  w.uint16(header.qdCount);
  w.uint16(header.anCount);
  w.uint16(header.nsCount);
  w.uint16(header.srCount);
}

function writeQuestion(w, question) {
  w.name(question.name);
  w.uint16(question.type);
  w.uint16(question.qclass);
}

function writeSoa(w, soa) {
  w.name(soa.host);
  w.name(soa.admin);
  w.uint32(soa.serial);
  w.uint32(soa.refresh);
  w.uint32(soa.retry);
  w.uint32(soa.expire);
  w.uint32(soa.ttl);
}

function writeMx(w, mx) {
  w.uint16(mx.priority);
  w.name(mx.exchange);
}

function writeTxt(w, txt) {
  w.text(txt.text);
}

function writeSrv(w, srv) {
  w.uint16(srv.priority);
  w.uint16(srv.weight);
  w.uint16(srv.port);
  w.name(srv.target, false);
}

function writeData(w, type, data) {
  // rdlength is prepended to the data, and only known once it is written
  w.reserve(2);
  const start = w.pos += 2;

  switch (type) {
  case TYPE_CODES.A:
    w.ipv4(data.target);
    break;
  case TYPE_CODES.AAAA:
    w.ipv6(data.target);
    break;
  case TYPE_CODES.CNAME:
  case TYPE_CODES.NS:
  case TYPE_CODES.PTR:
    w.name(data.target);
    break;
  case TYPE_CODES.SOA:
    writeSoa(w, data);
    break;
  case TYPE_CODES.MX:
    writeMx(w, data);
    break;
  case TYPE_CODES.TXT:
    w.text(data.target);
    break;
  case TYPE_CODES.SRV:
    writeSrv(w, data);
    break;
  default: {
    // the types of rdata.js, and a generic record (RFC 3597): their data as bytes
    const generic = data.typeCode !== undefined;
    const bytes = rdata.encode(generic ? `TYPE${type}` : queryTypes[type], data);
    w.reserve(bytes.length);
    w.pos += bytes.copy(w.buf, w.pos);
  }
  }

  w.buf.writeUInt16BE(w.pos - start, start - 2);
}

function writeAnswer(w, answer) {
  w.name(answer.name);
  w.uint16(answer.rtype);
  w.uint16(answer.rclass);
  w.uint32(answer.rttl);
  writeData(w, answer.rtype, answer.rdata);
}

// The data of a record as bytes, with its names uncompressed: what DNSSEC signs (RFC 4034 6.2). The names keep their
// case, so a signer gives them in lower case.
function encodeRdata(type, data) {
  const w = new Writer(false);
  writeData(w, type, data);
  return Buffer.from(w.finish().subarray(2));   // without the length writeData puts in front
}

function writeQueryMessage(w, message) {
  writeHeader(w, message.header);
  writeQuestion(w, message.question);
}

// The OPT pseudo-record of EDNS0 (RFC 6891 6.1.2): the root name, our UDP payload size in the class, the upper 8 bits
// of the extended response code, version 0 and the DO flag (set when the handler says the answer is a DNSSEC one) in
// the TTL, and no options
function writeOpt(w, opt) {
  w.name('');
  w.uint16(TYPE_OPT);
  w.uint16(EDNS_UDP_SIZE);
  w.uint32((((opt.extendedRcode & 0xFF) << 24) | (opt.do ? 0x8000 : 0)) >>> 0);
  w.uint16(0);
}

function writeAnswerMessage(w, message) {
  writeHeader(w, message.header);
  writeQuestion(w, message.question);

  const answers = message.answers;
  for (let i = 0; i < answers.length; i++)
    writeAnswer(w, answers[i]);

  const authority = message.authority || [];
  for (let i = 0; i < authority.length; i++)
    writeAnswer(w, authority[i]);

  const additional = message.additional || [];
  for (let i = 0; i < additional.length; i++)
    writeAnswer(w, additional[i]);

  if (message.opt)
    writeOpt(w, message.opt);
}


///--- Decoders
//
// Each decoder accepts a buffer and the position to read from, and returns
// the decoded value along with the number of bytes it consumed.

function unpackFlags(flags) {
  return {
    qr:     (flags & 0x8000) !== 0,
    opcode: (flags >> 11) & 0x0F,
    aa:     (flags & 0x0400) !== 0,
    tc:     (flags & 0x0200) !== 0,
    rd:     (flags & 0x0100) !== 0,
    ra:     (flags & 0x0080) !== 0,
    z:      (flags & 0x0040) !== 0,
    ad:     (flags & 0x0020) !== 0,
    cd:     (flags & 0x0010) !== 0,
    rcode:  (flags & 0x000F)
  };
}

function readName(buf, start) {
  const labels = [];
  let pos = start;
  let len = 0;  // set once the first pointer has been followed

  for (;;) {
    const length = buf.readUInt8(pos);

    if (length === 0) {
      pos++;
      break;
    }

    if ((length & POINTER_MASK) === POINTER_MASK) {
      const target = buf.readUInt16BE(pos) & MAX_POINTER_OFFSET;
      // pointers may only refer to a prior occurance, which also keeps a
      // malicious message from sending us around in circles
      if (target >= pos)
        throw new RangeError('invalid name pointer');
      if (len === 0)
        len = pos + 2 - start;
      pos = target;
      continue;
    }

    if (length > MAX_LABEL_LENGTH || pos + 1 + length > buf.length)
      throw new RangeError('invalid label length');

    labels.push(buf.toString('utf8', pos + 1, pos + 1 + length));
    pos += length + 1;
  }

  return { val: labels.join('.'), len: len || pos - start };
}

function readHeader(buf, pos) {
  const header = {
    id: buf.readUInt16BE(pos),
    flags: unpackFlags(buf.readUInt16BE(pos + 2)),
    qdCount: buf.readUInt16BE(pos + 4),
    anCount: buf.readUInt16BE(pos + 6),
    nsCount: buf.readUInt16BE(pos + 8),
    srCount: buf.readUInt16BE(pos + 10)
  };
  return { val: header, len: 12 };
}

function readQuestion(buf, pos) {
  const name = readName(buf, pos);
  const question = {
    name: name.val,
    type: buf.readUInt16BE(pos + name.len),
    qclass: buf.readUInt16BE(pos + name.len + 2)
  };
  return { val: question, len: name.len + 4 };
}

// The EDNS0 of a query, from the records after its question (RFC 6891):
//   null                                  no OPT record
//   { version, udpSize, do }              one OPT record, in the additional section
//   { ..., error: 'badvers' }             a version above 0
//   { error: 'formerr' }                  more than one OPT record, an OPT record elsewhere or not for the root,
//                                         or records that can not be read
// Only the records are walked; their data is skipped, never interpreted. At most MAX_RECORDS are read.
function readEdns(buf, pos, header) {
  const before = header.anCount + header.nsCount;   // the records before the additional section
  const total = before + header.srCount;
  let opt = null;

  try {
    for (let i = 0; i < Math.min(total, MAX_RECORDS); i++) {
      const name = readName(buf, pos);
      pos += name.len;
      if (pos + 10 > buf.length)
        throw new RangeError('record is cut off');
      const type = buf.readUInt16BE(pos);
      const length = buf.readUInt16BE(pos + 8);
      if (pos + 10 + length > buf.length)
        throw new RangeError('record data is cut off');

      if (type === TYPE_OPT) {
        if (opt !== null || i < before || name.val !== '')
          return { error: 'formerr' };
        const ttl = buf.readUInt32BE(pos + 4);
        opt = {
          version: (ttl >>> 16) & 0xFF,
          udpSize: buf.readUInt16BE(pos + 2),
          do: (ttl & 0x8000) !== 0
        };
      }
      pos += 10 + length;
    }
  } catch (e) {
    return { error: 'formerr' };
  }

  if (opt !== null && opt.version > 0)
    opt.error = 'badvers';
  return opt;
}

function readQueryMessage(buf, pos) {
  const header = readHeader(buf, pos);
  const question = readQuestion(buf, pos + header.len);
  return {
    val: {
      header: header.val,
      question: question.val,
      edns: readEdns(buf, pos + header.len + question.len, header.val)
    },
    len: header.len + question.len
  };
}


///--- Formats

const FORMATS = {
  answer: { encode: writeAnswer },
  question: { encode: writeQuestion, decode: readQuestion },
  header: { encode: writeHeader, decode: readHeader },
  soa: { encode: writeSoa },
  mx: { encode: writeMx },
  txt: { encode: writeTxt },
  srv: { encode: writeSrv },
  queryMessage: {
    encode: writeQueryMessage,
    decode: readQueryMessage,
    message: true
  },
  answerMessage: { encode: writeAnswerMessage, message: true }
};

function getFormat(format, operation) {
  const fmt = Object.prototype.hasOwnProperty.call(FORMATS, format) ?
    FORMATS[format] : undefined;
  if (!fmt || !fmt[operation])
    throw new TypeError('unable to ' + operation + ' format: ' + format);
  return fmt;
}


///--- API

function encode(obj, format) {
  const fmt = getFormat(format, 'encode');
  const writer = new Writer(fmt.message === true);
  fmt.encode(writer, obj);
  return writer.finish();
}

function decode(raw, format, pos) {
  return getFormat(format, 'decode').decode(raw, pos || 0);
}


// Encodes an answer message as one or more messages of at most `maxSize`
// bytes, each with the header and the question followed by as many of the
// answers as fit. This is how a zone transfer that is too large for a single
// message is sent over TCP (RFC5936). The anCount and nsCount of the header are
// ignored. The authority records go in the last message, or in one of their own
// after it when they do not fit there.
function encodeAnswerMessages(message, maxSize) {
  const answers = message.answers;
  const authority = message.authority || [];
  const messages = [];
  let next = 0;

  do {
    const writer = new Writer(true);
    writeHeader(writer, message.header);
    writeQuestion(writer, message.question);

    // the OPT record of the answer goes at the end of every message, so its room is kept free
    const room = message.opt ? maxSize - OPT_SIZE : maxSize;
    let count = 0;
    while (next < answers.length) {
      const mark = writer.pos;
      writeAnswer(writer, answers[next]);

      if (writer.pos > room) {
        if (count === 0)
          throw new RangeError('record does not fit in a message');
        // this answer starts the next message
        writer.pos = mark;
        break;
      }

      count++;
      next++;
    }

    writer.buf.writeUInt16BE(count, 6);
    writer.buf.writeUInt16BE(0, 8);
    let rest = authority;
    if (next >= answers.length && authority.length) {
      // the last message: the authority records too, when they all fit
      const mark = writer.pos;
      for (let i = 0; i < authority.length; i++)
        writeAnswer(writer, authority[i]);
      if (writer.pos > room) {
        writer.pos = mark;
      } else {
        writer.buf.writeUInt16BE(authority.length, 8);
        rest = [];
      }
    }
    if (message.opt)
      writeOpt(writer, message.opt);
    messages.push(writer.finish());

    if (next >= answers.length && rest.length) {
      const own = new Writer(true);
      writeHeader(own, message.header);
      writeQuestion(own, message.question);
      for (let i = 0; i < rest.length; i++)
        writeAnswer(own, rest[i]);
      if (own.pos > room)
        throw new RangeError('the authority records do not fit in a message');
      own.buf.writeUInt16BE(0, 6);
      own.buf.writeUInt16BE(rest.length, 8);
      if (message.opt)
        writeOpt(own, message.opt);
      messages.push(own.finish());
    }
  } while (next < answers.length);

  return messages;
}


///--- Exports

module.exports = {
  DNS_ENOERR,
  DNS_EFORMAT,
  DNS_ESERVER,
  DNS_ENONAME,
  DNS_ENOTIMP,
  DNS_EREFUSE,
  DNS_EYXDOMAIN,
  DNS_ENOTAUTH,
  DNS_EBADVERS,
  EDNS_UDP_SIZE,
  encode,
  encodeAnswerMessages,
  encodeRdata,
  decode,
  queryTypes
};
