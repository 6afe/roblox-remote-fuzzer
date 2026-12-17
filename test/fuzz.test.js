'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { fuzzSpec, generatePayloads, validateSpec, templateSpec, luauHarness, renderMarkdown } = require('../src/index.js');

const vulnerable = {
  name: 'vuln-game',
  economy: { startingBalance: { Coins: 500 } },
  invariants: [{ type: 'no-negative-currency', currency: 'Coins' }, { type: 'rate-limit', maxCallsPerMinute: 60 }],
  remotes: [
    { name: 'ClaimReward', type: 'RemoteEvent', args: [{ name: 'amount', type: 'number', min: 1, max: 50, integer: true }],
      handler: { effect: 'grantCurrency', currency: 'Coins', amountArg: 'amount', validatesTypes: false, validatesRange: false, validatesFinite: false, rateLimitPerMinute: null, idempotent: false } },
    { name: 'BuyItem', type: 'RemoteEvent', args: [{ name: 'itemId', type: 'string', enum: ['sword'] }, { name: 'price', type: 'number' }],
      handler: { effect: 'purchase', currency: 'Coins', priceArg: 'price', grantsItem: 'itemId', validatesTypes: false, validatesRange: false, validatesFinite: false, checksBalance: false, rateLimitPerMinute: null, idempotent: false } },
  ],
};
const hardened = {
  name: 'safe-game', economy: { startingBalance: { Coins: 500 } },
  invariants: [{ type: 'no-negative-currency', currency: 'Coins' }, { type: 'rate-limit', maxCallsPerMinute: 60 }],
  remotes: [
    { name: 'BuyItem', type: 'RemoteEvent', args: [{ name: 'itemId', type: 'string', enum: ['sword', 'shield'], maxLength: 32 }],
      handler: { effect: 'purchase', currency: 'Coins', price: 100, grantsItem: 'itemId', validatesTypes: true, validatesRange: true, validatesFinite: true, checksBalance: true, checksOwnership: true, rateLimitPerMinute: 30, idempotent: true } },
  ],
};

test('payload generation covers adversarial categories', () => {
  const cats = new Set(generatePayloads(vulnerable.remotes[0]).map((p) => p.category));
  for (const c of ['baseline', 'nan', 'infinity', 'negative', 'huge', 'wrong-type', 'spam', 'replay', 'missing-args']) assert.ok(cats.has(c), c);
  const strCats = new Set(generatePayloads(vulnerable.remotes[1]).map((p) => p.category));
  assert.ok(strCats.has('string-injection') && strCats.has('enum-bypass'));
});

test('vulnerable spec: NaN, negative, client price, duplication, rate limit found', () => {
  const r = fuzzSpec(vulnerable);
  const ids = new Set(r.findings.map((f) => f.id));
  for (const id of ['nan-accepted', 'infinity-accepted', 'client-controlled-price', 'duplication', 'rate-limit']) assert.ok(ids.has(id), `${id} in ${[...ids]}`);
  assert.ok(r.findings.every((f) => f.repro && f.fix));
  assert.ok(r.summary.payloadsRun > 100);
});

test('negative purchase price mints currency / negative balance flagged', () => {
  const r = fuzzSpec(vulnerable);
  assert.ok(r.findings.some((f) => ['negative-amount', 'negative-balance', 'client-controlled-price'].includes(f.id)));
});

test('hardened spec produces no high/critical findings', () => {
  const r = fuzzSpec(hardened);
  assert.equal(r.findings.filter((f) => ['high', 'critical'].includes(f.severity)).length, 0, JSON.stringify(r.findings, null, 2));
});

test('spec validation catches broken specs; template is valid', () => {
  assert.ok(validateSpec({}).length > 0);
  assert.ok(validateSpec({ remotes: [{ name: 'X', handler: { effect: 'purchase' } }] }).some((e) => /price/.test(e)));
  assert.deepEqual(validateSpec(templateSpec()), []);
  assert.throws(() => fuzzSpec({}), /Invalid spec/);
});

test('markdown report and Luau harness', () => {
  const md = renderMarkdown(fuzzSpec(vulnerable));
  assert.match(md, /CRITICAL|HIGH/);
  assert.match(md, /Limitations/);
  const lua = luauHarness(vulnerable);
  assert.match(lua, /FireServer/);
  assert.match(lua, /0\/0/);
  assert.match(lua, /your own private test place/i);
});

test('CLI init + fuzz exit codes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rrf-'));
  const spec = path.join(dir, 'spec.json');
  execFileSync(process.execPath, [path.join(__dirname, '../bin/cli.js'), 'init', spec], { encoding: 'utf8' });
  assert.ok(fs.existsSync(spec));
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify(vulnerable));
  const res = spawnSync(process.execPath, [path.join(__dirname, '../bin/cli.js'), 'fuzz', bad, '--json'], { encoding: 'utf8' });
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).findings.length > 0);
  const ok = spawnSync(process.execPath, [path.join(__dirname, '../bin/cli.js'), 'fuzz', bad, '--fail-on', 'never'], { encoding: 'utf8' });
  assert.equal(ok.status, 0);
});

test('ESM wrapper exposes the API', async () => {
  const mod = await import('../src/index.mjs');
  assert.equal(typeof mod.fuzzSpec, 'function');
});
