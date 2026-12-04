'use strict';

// The examples of README.md marked `js runnable` are run as they are, each in a
// process of its own, and their output is compared with the `// …` comments of
// their console.log lines (AES-67): the README can not drift from the code.

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const ROOT = path.join(__dirname, '..');
const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
const examples = [...readme.matchAll(/```js runnable\n([\s\S]*?)```/g)].map((match) => match[1]);
const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'njord-readme-'));

// what the comment after a console.log line says it prints, with "…" as a wildcard
function expectations(code) {
  return code.split('\n')
    .filter((line) => /console\.log\(/.test(line) && /\/\/ \S/.test(line))
    .map((line) => line.slice(line.lastIndexOf('// ') + 3).trim());
}
const pattern = (text) => new RegExp('^' + text.split('…').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*') + '$');

test('the README has runnable examples', () => {
  assert.ok(examples.length >= 5, `found ${examples.length}`);
});

examples.forEach((code, i) => {
  test(`README example ${i + 1} runs and prints what it says`, async () => {
    const file = path.join(folder, `example-${i + 1}.js`);
    fs.writeFileSync(file, code.replaceAll("require('njord-ns-server')", `require(${JSON.stringify(ROOT)})`));
    const stdout = await new Promise((resolve, reject) => {
      execFile(process.execPath, [file], { timeout: 15000 }, (err, out, errOut) => (err ? reject(new Error(`${err.message}\n${errOut}`)) : resolve(out)));
    });
    // one line of output per console.log (util.inspect of an array may span lines: compare whitespace-insensitively)
    const printed = stdout.trim().split('\n').reduce((lines, line) => {
      if (/^\s/.test(line) || /^[\]}]/.test(line)) lines[lines.length - 1] += ' ' + line.trim();
      else lines.push(line);
      return lines;
    }, []).map((line) => line.replace(/\s+/g, ' '));
    const wanted = expectations(code);
    assert.equal(printed.length, wanted.length, `printed:\n${stdout}`);
    wanted.forEach((text, n) => assert.match(printed[n], pattern(text.replace(/\s+/g, ' ')), `line ${n + 1}`));
  });
});

test.after(() => fs.rmSync(folder, { recursive: true, force: true }));
