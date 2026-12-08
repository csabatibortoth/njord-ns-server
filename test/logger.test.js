'use strict';

// The built-in logger (AES-107): the lines bunyan wrote, and the serializers.
const test = require('node:test');
const assert = require('node:assert/strict');
const named = require('../lib');
const { createLogger } = require('../lib/logger');

const lines = [];
const make = (level) => createLogger({ name: 'named', level, serializers: named.bunyan.serializers, write: (line) => lines.push(JSON.parse(line)) });

test('level, fields of a child, serializers and messages', () => {
  lines.length = 0;
  const log = make('warn').child({ component: 'agent' }, true);
  log.trace({ err: new Error('quiet') }, 'not written');
  log.warn({ err: new Error('broken'), n: 1 }, 'send: %s failed', 'udp');
  log.error(new Error('alone'));
  log.warn('just %d', 2);
  assert.deepEqual(lines.map((l) => [l.level, l.component, l.msg, l.v]), [[40, 'agent', 'send: udp failed', 0], [50, 'agent', 'alone', 0], [40, 'agent', 'just 2', 0]]);
  assert.equal(lines[0].err.message, 'broken');
  assert.match(lines[0].err.stack, /broken/);
  assert.equal(lines[0].n, 1);
});

test('a value that can not be written does not throw', () => {
  lines.length = 0;
  const loop = {};
  loop.self = loop;
  make('trace').trace({ loop, query: 'not a query' }, 'still here');
  assert.equal(lines[0].msg, 'still here');
});

test('the server starts with it', () => {
  assert.ok(named.createServer());
});
