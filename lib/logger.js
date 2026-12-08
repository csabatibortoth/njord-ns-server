'use strict';

// The default logger of the server (AES-107; bunyan was used before, and brought packages that are no longer kept up).
// It writes what bunyan writes: one JSON object a line to stdout, so the same tools read it. A logger of the caller's
// own (bunyan or any other with child, trace, ..., error) is passed to createServer as `log`.
const os = require('os');
const util = require('util');

const LEVELS = { trace: 10, debug: 20, info: 30, warn: 40, error: 50, fatal: 60 };

// as bunyan.stdSerializers.err
function serializeError(err) {
  if (!err || !err.stack)
    return err;
  return { message: err.message, name: err.name, stack: err.stack, code: err.code, signal: err.signal };
}

function createLogger(options) {
  const { name, level = 'warn', serializers = {}, fields = {} } = options;
  const write = options.write || ((line) => process.stdout.write(line));

  const serialize = (given) => {
    const result = {};
    for (const [key, value] of Object.entries(given)) {
      try {
        result[key] = serializers[key] && value !== undefined ? serializers[key](value) : value;
      } catch (_) {
        result[key] = '(can not be serialized)';
      }
    }
    return result;
  };

  const log = {
    child: (more) => createLogger({ ...options, fields: { ...fields, ...more } })
  };

  for (const [method, number] of Object.entries(LEVELS)) {
    // method(message, ...values) or method(fields, message, ...values); an Error may stand for the fields
    log[method] = (first, ...rest) => {
      if (number < LEVELS[level])
        return;
      let given = {};
      let message = [first, ...rest];
      if (first instanceof Error) {
        given = { err: first };
        message = rest.length ? rest : [first.message];
      } else if (first !== null && typeof first === 'object') {
        given = first;
        message = rest;
      }
      const entry = {
        name, hostname: os.hostname(), pid: process.pid, level: number,
        ...fields, ...serialize(given),
        msg: util.format(...(message.length ? message : [''])), time: new Date().toISOString(), v: 0
      };
      // a log line never stops the server
      try {
        write(JSON.stringify(entry) + '\n');
      } catch (_) {
        write(JSON.stringify({ name, level: number, msg: entry.msg, time: entry.time, v: 0 }) + '\n');
      }
    };
  }

  return log;
}

module.exports = { createLogger, serializeError };
