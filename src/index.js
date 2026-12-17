'use strict';
/**
 * Roblox server-authority fuzzer (simulation).
 *
 * You describe YOUR OWN game's RemoteEvents/RemoteFunctions, the checks your
 * server handler performs, and the economy invariants that must hold. The
 * fuzzer generates adversarial payloads and runs them against a reference
 * model of that handler, reporting invariant violations with repro payloads.
 * It never connects to Roblox and cannot test anyone else's game.
 */

const ARG_TYPES = ['number', 'string', 'boolean', 'table', 'any'];
const EFFECTS = ['purchase', 'grantCurrency', 'sell', 'transfer', 'generic'];
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function validateSpec(spec) {
  const errors = [];
  if (!spec || typeof spec !== 'object') return ['Spec must be a JSON object.'];
  if (!Array.isArray(spec.remotes) || spec.remotes.length === 0) errors.push('spec.remotes must be a non-empty array.');
  for (const [i, r] of (spec.remotes || []).entries()) {
    const at = `remotes[${i}]${r && r.name ? ` (${r.name})` : ''}`;
    if (!r || typeof r.name !== 'string' || !r.name) errors.push(`${at}: name is required.`);
    if (r && r.type && !['RemoteEvent', 'RemoteFunction'].includes(r.type)) errors.push(`${at}: type must be RemoteEvent or RemoteFunction.`);
    for (const [j, a] of ((r && r.args) || []).entries()) {
      if (!a || !a.name) errors.push(`${at}.args[${j}]: name is required.`);
      if (a && a.type && !ARG_TYPES.includes(a.type)) errors.push(`${at}.args[${j}]: type must be one of ${ARG_TYPES.join(', ')}.`);
    }
    const h = (r && r.handler) || {};
    if (h.effect && !EFFECTS.includes(h.effect)) errors.push(`${at}.handler.effect must be one of ${EFFECTS.join(', ')}.`);
    if (h.effect === 'purchase' && h.price === undefined && !h.priceArg) errors.push(`${at}: purchase needs handler.price (server-side) or handler.priceArg (client-supplied, risky).`);
  }
  return errors;
}

function templateSpec() {
  return {
    name: 'my-game',
    economy: { startingBalance: { Coins: 500 } },
    invariants: [
      { type: 'no-negative-currency', currency: 'Coins' },
      { type: 'no-duplication' },
      { type: 'rate-limit', maxCallsPerMinute: 60 },
    ],
    remotes: [
      {
        name: 'BuyItem', type: 'RemoteEvent',
        args: [{ name: 'itemId', type: 'string', enum: ['sword', 'shield'], maxLength: 32 }],
        handler: {
          effect: 'purchase', currency: 'Coins', price: 100, grantsItem: 'itemId',
          validatesTypes: true, validatesRange: true, validatesFinite: true,
          checksBalance: true, checksOwnership: true, rateLimitPerMinute: 30, idempotent: true,
        },
      },
      {
        name: 'ClaimReward', type: 'RemoteEvent',
        args: [{ name: 'amount', type: 'number', min: 1, max: 50, integer: true }],
        handler: {
          effect: 'grantCurrency', currency: 'Coins', amountArg: 'amount',
          validatesTypes: false, validatesRange: false, validatesFinite: false,
          checksBalance: false, rateLimitPerMinute: null, idempotent: false,
        },
      },
    ],
  };
}

function validValue(arg) {
  if (arg.enum && arg.enum.length) return arg.enum[0];
  switch (arg.type || 'any') {
    case 'number': return arg.min !== undefined ? Math.max(arg.min, 1) : 1;
    case 'string': return 'sword';
    case 'boolean': return true;
    case 'table': return { id: 1 };
    default: return 1;
  }
}
function baseline(remote) {
  const p = {};
  for (const a of remote.args || []) p[a.name] = validValue(a);
  return p;
}

const INJECTION_STRINGS = [
  "'; DROP TABLE players; --", '../../etc/passwd', '<script>alert(1)</script>',
  'A'.repeat(10000), '\u0000admin', '${7*7}', 'Coins=999999',
];
function mutationsFor(arg) {
  const out = [];
  const push = (category, value, note) => out.push({ category, arg: arg.name, value, note });
  // Wrong types for every declared type.
  for (const v of ['not-a-number', 12345, true, null, { nested: true }, [1, 2, 3]]) {
    if (typeof v !== (arg.type || 'any') && arg.type !== 'any') push('wrong-type', v, `Send ${Array.isArray(v) ? 'array' : typeof v} where ${arg.type} is expected.`);
  }
  if ((arg.type || 'any') === 'number' || arg.type === 'any') {
    push('nan', NaN, 'NaN slips past naive < / > range checks.');
    push('infinity', Infinity, 'Infinity can overflow balances/prices.');
    push('negative-infinity', -Infinity, '-Infinity can invert debits/credits.');
    push('negative', -1, 'Negative amount: a debit becomes a credit (money creation).');
    push('negative-large', -999999, 'Large negative amount.');
    push('zero', 0, 'Zero-price / zero-amount edge case.');
    push('huge', 1e308, 'Huge value near float overflow.');
    push('fractional', 0.5, 'Fractional value where an integer is expected.');
    if (arg.max !== undefined) push('above-max', arg.max + 1, `One above declared max (${arg.max}).`);
    if (arg.min !== undefined) push('below-min', arg.min - 1, `One below declared min (${arg.min}).`);
  }
  if ((arg.type || 'any') === 'string' || arg.type === 'any') {
    for (const s of INJECTION_STRINGS) push('string-injection', s, 'Injection / oversized / control-character string.');
    push('empty-string', '', 'Empty string.');
    if (arg.enum) push('enum-bypass', 'admin_item_not_in_enum', 'Value outside the declared enum (e.g. an unreleased/admin item).');
  }
  if ((arg.type || 'any') === 'table' || arg.type === 'any') {
    let deep = { leaf: true }; for (let i = 0; i < 50; i++) deep = { child: deep };
    push('table-nesting', deep, 'Deeply nested table (stack/memory exhaustion, recursive validators).');
    push('table-huge', Array.from({ length: 10000 }, (_, i) => i), 'Oversized array table.');
    push('table-mixed', { amount: -999999, price: 0, admin: true }, 'Table smuggling privileged fields.');
  }
  if (arg.type === 'boolean') push('truthy-string', 'true', 'String "true" where a boolean is expected.');
  return out;
}

/** Generate adversarial payloads for one remote. Each: {category, arg, payload, note, sequence?} */
function generatePayloads(remote) {
  const base = baseline(remote);
  const out = [{ category: 'baseline', arg: null, payload: { ...base }, note: 'Valid baseline payload (control).' }];
  for (const arg of remote.args || []) {
    for (const m of mutationsFor(arg)) out.push({ category: m.category, arg: m.arg, payload: { ...base, [arg.name]: m.value }, note: m.note });
  }
  out.push({ category: 'missing-args', arg: null, payload: {}, note: 'Call with no arguments.' });
  out.push({ category: 'extra-args', arg: null, payload: { ...base, __extra: 'admin', amount: 999999, price: 0 }, note: 'Extra unexpected arguments/fields.' });
  out.push({ category: 'spam', arg: null, payload: { ...base }, sequence: 120, note: 'Fire the same valid payload 120 times in one minute (rate-limit probe).' });
  out.push({ category: 'replay', arg: null, payload: { ...base }, sequence: 5, replay: true, note: 'Replay the identical request 5 times (duplication probe).' });
  return out;
}

/** JSON-safe encoding: NaN/Infinity/huge strings/deep tables become markers. */
function encodeValue(v, depth = 0) {
  if (typeof v === 'number' && !Number.isFinite(v)) return { $special: String(v) };
  if (typeof v === 'string' && v.length > 80) return `${v.slice(0, 80)}…(${v.length} chars)`;
  if (Array.isArray(v)) return v.length > 10 ? [`…(${v.length} items)`] : v.map((x) => encodeValue(x, depth + 1));
  if (v && typeof v === 'object') {
    if (depth > 4) return { $special: 'deeply-nested-table' };
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, encodeValue(x, depth + 1)]));
  }
  return v === undefined ? null : v;
}
const encodePayload = (p) => encodeValue(p);

function typeOk(arg, v) {
  if (v === undefined || v === null) return false;
  switch (arg.type || 'any') {
    case 'number': return typeof v === 'number';
    case 'string': return typeof v === 'string';
    case 'boolean': return typeof v === 'boolean';
    case 'table': return typeof v === 'object';
    default: return true;
  }
}

/**
 * Reference handler model. Returns {accepted, crashed, reason, stateDelta}.
 * `state`: {balances:{}, inventory:{}, callsThisMinute:{remote:count}, seenRequests:Set}
 */
function simulateCall(spec, remote, payload, state) {
  const h = remote.handler || {};
  const args = remote.args || [];
  state.callsThisMinute[remote.name] = (state.callsThisMinute[remote.name] || 0) + 1;
  if (h.rateLimitPerMinute != null && state.callsThisMinute[remote.name] > h.rateLimitPerMinute) {
    return { accepted: false, reason: 'rate-limited' };
  }
  const requestKey = `${remote.name}:${JSON.stringify(encodePayload(payload))}`;
  if (h.idempotent && state.seenRequests.has(requestKey)) return { accepted: false, reason: 'duplicate-request' };

  for (const arg of args) {
    const v = payload[arg.name];
    if (h.validatesTypes && !typeOk(arg, v)) return { accepted: false, reason: `type-check:${arg.name}` };
    if (!h.validatesTypes && !typeOk(arg, v) && (h.effect !== 'generic')) {
      // Unvalidated wrong types reaching arithmetic/indexing: model as crash or silent corruption.
      if (typeof v === 'object' && v !== null) return { accepted: false, crashed: true, reason: `unhandled-type:${arg.name}` };
    }
    if (typeof v === 'number') {
      if (h.validatesFinite && !Number.isFinite(v)) return { accepted: false, reason: `finite-check:${arg.name}` };
      if (h.validatesRange) {
        if (arg.min !== undefined && v < arg.min) return { accepted: false, reason: `range-check:${arg.name}` };
        if (arg.max !== undefined && v > arg.max) return { accepted: false, reason: `range-check:${arg.name}` };
        if (arg.integer && !Number.isInteger(v)) return { accepted: false, reason: `integer-check:${arg.name}` };
      }
    }
    if (typeof v === 'string' && h.validatesTypes) {
      if (arg.maxLength !== undefined && v.length > arg.maxLength) return { accepted: false, reason: `length-check:${arg.name}` };
      if (arg.enum && !arg.enum.includes(v)) return { accepted: false, reason: `enum-check:${arg.name}` };
    }
  }

  const currency = h.currency || 'Coins';
  state.balances[currency] = state.balances[currency] ?? ((spec.economy || {}).startingBalance || {})[currency] ?? 0;
  const before = state.balances[currency];
  let delta = 0; let granted = null;

  if (h.effect === 'purchase') {
    const price = h.priceArg ? payload[h.priceArg] : h.price;
    if (typeof price !== 'number') return { accepted: false, crashed: !h.validatesTypes, reason: 'price-not-number' };
    if (h.checksBalance && before < price) return { accepted: false, reason: 'insufficient-balance' };
    delta = -price;
    granted = h.grantsItem ? String(payload[h.grantsItem] ?? h.grantsItem) : 'item';
  } else if (h.effect === 'grantCurrency') {
    const amount = h.amountArg ? payload[h.amountArg] : (h.amount ?? 0);
    if (typeof amount !== 'number') return { accepted: false, crashed: !h.validatesTypes, reason: 'amount-not-number' };
    delta = amount;
  } else if (h.effect === 'sell') {
    const amount = h.amountArg ? payload[h.amountArg] : (h.amount ?? 0);
    if (typeof amount !== 'number') return { accepted: false, crashed: !h.validatesTypes, reason: 'amount-not-number' };
    if (h.checksOwnership && !(state.inventory[h.item || 'item'] > 0)) return { accepted: false, reason: 'not-owned' };
    delta = amount;
  } else if (h.effect === 'transfer') {
    const amount = h.amountArg ? payload[h.amountArg] : 0;
    if (typeof amount !== 'number') return { accepted: false, crashed: !h.validatesTypes, reason: 'amount-not-number' };
    if (h.checksBalance && before < amount) return { accepted: false, reason: 'insufficient-balance' };
    delta = -amount;
  }
  state.balances[currency] = before + delta;
  if (granted) state.inventory[granted] = (state.inventory[granted] || 0) + 1;
  state.seenRequests.add(requestKey);
  return { accepted: true, reason: 'ok', currency, balanceBefore: before, balanceAfter: state.balances[currency], delta, granted };
}

function freshState(spec) {
  return {
    balances: { ...((spec.economy || {}).startingBalance || {}) },
    inventory: {}, callsThisMinute: {}, seenRequests: new Set(),
  };
}

const FIXES = {
  'negative-amount': 'Reject amount <= 0 (and enforce min/max) on the server before any economy mutation.',
  'nan-accepted': 'Check `value == value` (NaN) and math.huge explicitly; NaN passes naive < and > comparisons.',
  'infinity-accepted': 'Reject non-finite numbers server-side (value ~= math.huge and value ~= -math.huge).',
  'huge-amount': 'Enforce a server-side maximum per transaction, independent of client input.',
  'client-controlled-price': 'Never accept price/amount from the client: look the price up server-side by item id.',
  'negative-balance': 'Check balance >= price on the server in the same step as the debit.',
  'duplication': 'Make grants idempotent (request ids / claim flags in DataStore) and check ownership server-side.',
  'rate-limit': 'Add a per-player rate limit / cooldown on the server for this remote.',
  'wrong-type': 'Type-check every argument on the server (typeof) before use.',
  'string-injection': 'Allowlist string values (enum) and cap length server-side; never concatenate client strings into queries/paths.',
  'table-abuse': 'Cap table depth/size server-side and validate fields by allowlist; ignore unexpected fields.',
  'enum-bypass': 'Validate ids against a server-side allowlist of purchasable/grantable items.',
  'spam-economy': 'Rate-limit plus per-transaction caps; a valid payload fired repeatedly must not farm currency/items.',
};

function classifyFinding(remote, test, result, state, spec) {
  const h = remote.handler || {};
  const findings = [];
  const add = (id, severity, title, detail) => findings.push({
    id, severity, remote: remote.name, category: test.category, title, detail,
    repro: { payload: encodePayload(test.payload), ...(test.sequence ? { sequence: test.sequence } : {}) },
    note: test.note, fix: FIXES[id] || 'Validate on the server; never trust client input.',
  });
  if (result.crashed) add('wrong-type', 'medium', 'Unhandled wrong-type payload reaches handler', `Handler model crashed (${result.reason}). In Luau this is an erroring handler — at best a DoS/noise vector, at worst a partial state mutation before the error.`);
  if (!result.accepted) return findings;

  const currency = h.currency || 'Coins';
  const after = state.balances[currency];
  if (test.category === 'nan') add('nan-accepted', 'critical', 'NaN accepted by economy handler', `Balance became ${after}. NaN poisons every later comparison and can permanently corrupt saved data.`);
  if (test.category === 'infinity' || test.category === 'negative-infinity') add('infinity-accepted', 'critical', 'Infinity accepted by economy handler', `Balance became ${after}.`);
  if (['negative', 'negative-large'].includes(test.category) && result.delta > 0) add('negative-amount', 'critical', 'Negative amount creates currency', `Delta was +${result.delta} ${currency}: a negative debit/grant minted money.`);
  if (test.category === 'huge' && Math.abs(result.delta) > 1e12) add('huge-amount', 'high', 'Huge amount accepted', `Delta was ${result.delta} ${currency} in one call.`);
  if (typeof after === 'number' && after < 0) add('negative-balance', 'high', 'Balance went negative', `Balance is ${after} ${currency} after an accepted call.`);
  if (h.priceArg && ['negative', 'negative-large', 'zero', 'nan', 'infinity'].includes(test.category)) add('client-controlled-price', 'critical', 'Client controls the price', `Price comes from client argument "${h.priceArg}"; this payload bought at delta ${result.delta}.`);
  if (test.category === 'string-injection') add('string-injection', 'medium', 'Injection/oversized string accepted', 'Server accepted an unvalidated string; risk depends on where it flows (DataStore keys, queries, paths, chat/UI).');
  if (test.category === 'enum-bypass') add('enum-bypass', 'high', 'Non-allowlisted id accepted', 'Client supplied an id outside the declared enum and the server accepted it.');
  if (['table-nesting', 'table-huge', 'table-mixed'].includes(test.category)) add('table-abuse', 'medium', 'Abusive table accepted', 'Deeply nested/oversized/field-smuggling table was accepted without caps or field allowlisting.');
  if (test.category === 'wrong-type') add('wrong-type', 'medium', 'Wrong-type payload accepted', `Accepted despite declared argument types (delta ${result.delta}).`);
  return findings;
}

/** Run the fuzzer against a spec. Returns a report object. */
function fuzzSpec(spec, options = {}) {
  const errors = validateSpec(spec);
  if (errors.length) throw new Error(`Invalid spec:\n- ${errors.join('\n- ')}`);
  const findings = []; const seen = new Set();
  let payloadsRun = 0; let accepted = 0;

  for (const remote of spec.remotes) {
    for (const test of generatePayloads(remote)) {
      const state = freshState(spec);
      const repeats = test.sequence || 1;
      let last = null; let acceptedCount = 0; let totalDelta = 0;
      for (let i = 0; i < repeats; i++) {
        last = simulateCall(spec, remote, test.payload, state);
        payloadsRun++;
        if (last.accepted) { acceptedCount++; accepted++; totalDelta += last.delta || 0; }
      }
      let found = classifyFinding(remote, test, last, state, spec);
      const h = remote.handler || {};
      if (test.category === 'spam') {
        const limit = (spec.invariants || []).find((i) => i.type === 'rate-limit');
        const cap = h.rateLimitPerMinute ?? (limit && limit.maxCallsPerMinute);
        if (cap == null || acceptedCount > cap) {
          found.push({
            id: 'rate-limit', severity: totalDelta > 0 ? 'high' : 'medium', remote: remote.name, category: 'spam',
            title: 'No effective rate limit', detail: `${acceptedCount}/120 identical calls accepted in one simulated minute (total delta ${totalDelta}).`,
            repro: { payload: encodePayload(test.payload), sequence: 120 }, note: test.note, fix: FIXES['rate-limit'],
          });
        }
      }
      if (test.category === 'replay' && acceptedCount > 1 && (h.effect === 'grantCurrency' || h.effect === 'purchase')) {
        found.push({
          id: 'duplication', severity: 'high', remote: remote.name, category: 'replay',
          title: 'Replay duplicates the grant/purchase', detail: `Identical request accepted ${acceptedCount}/5 times (total delta ${totalDelta}, inventory ${JSON.stringify(state.inventory)}).`,
          repro: { payload: encodePayload(test.payload), sequence: 5 }, note: test.note, fix: FIXES.duplication,
        });
      }
      for (const f of found) {
        const key = `${f.remote}:${f.id}:${f.category}`;
        if (!seen.has(key)) { seen.add(key); findings.push(f); }
      }
    }
  }
  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const bySeverity = {}; for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  return {
    tool: 'roblox-remote-fuzzer', version: 1, generatedAt: new Date().toISOString(),
    specName: spec.name || '(unnamed)',
    summary: { remotes: spec.remotes.length, payloadsRun, accepted, findings: findings.length, bySeverity },
    findings,
    limitations: [
      'Simulation only: findings are as accurate as the handler checks you declared in the spec. If the spec overstates your validation, real bugs are missed; if it understates it, findings are false positives.',
      'No connection to Roblox is made. Test only your own game, ideally in a private test place.',
      'Timing races between concurrent calls, DataStore failures and physics exploits are out of scope.',
    ],
  };
}

function renderMarkdown(report) {
  const lines = [
    `# Roblox remote fuzz report: ${report.specName}`, '',
    `- Remotes: ${report.summary.remotes}; payloads run: ${report.summary.payloadsRun}; accepted: ${report.summary.accepted}`,
    `- Findings: ${report.summary.findings} (${Object.entries(report.summary.bySeverity).map(([k, v]) => `${k}: ${v}`).join(', ') || 'none'})`,
    '',
  ];
  if (!report.findings.length) lines.push('No invariant violations found in simulation. That is evidence, not proof — keep server validation in place.', '');
  for (const f of report.findings) {
    lines.push(`## [${f.severity.toUpperCase()}] ${f.title} — \`${f.remote}\``, '',
      f.detail, '', `- Category: ${f.category}`, `- Repro payload: \`${JSON.stringify(f.repro.payload)}\`${f.repro.sequence ? ` × ${f.repro.sequence}` : ''}`,
      `- Why this payload: ${f.note}`, `- Fix: ${f.fix}`, '');
  }
  lines.push('## Limitations', '', ...report.limitations.map((l) => `- ${l}`), '');
  return lines.join('\n');
}

/** Generate a Luau harness to run in YOUR OWN test place in Studio. */
function luauHarness(spec) {
  const errors = validateSpec(spec);
  if (errors.length) throw new Error(`Invalid spec:\n- ${errors.join('\n- ')}`);
  const blocks = spec.remotes.map((r) => {
    const payloads = generatePayloads(r).filter((p) => !p.sequence).slice(0, 40);
    const luaVal = (v) => {
      if (typeof v === 'number' && Number.isNaN(v)) return '(0/0) -- NaN';
      if (v === Infinity) return 'math.huge';
      if (v === -Infinity) return '-math.huge';
      if (typeof v === 'string') return JSON.stringify(v.length > 60 ? v.slice(0, 60) : v);
      if (typeof v === 'boolean') return String(v);
      if (v === null || v === undefined) return 'nil';
      if (typeof v === 'object') return '{} -- table payload (expand manually)';
      return String(v);
    };
    const calls = payloads.map((p) => {
      const args = (r.args || []).map((a) => luaVal(p.payload[a.name])).join(', ');
      const fire = r.type === 'RemoteFunction' ? `remote:InvokeServer(${args})` : `remote:FireServer(${args})`;
      return `\t-- ${p.category}: ${p.note}\n\tpcall(function() ${fire} end)`;
    }).join('\n');
    return `-- Remote: ${r.name} (${r.type || 'RemoteEvent'})\nlocal remote = ReplicatedStorage:WaitForChild(${JSON.stringify(r.name)})\n${calls}`;
  }).join('\n\n');
  return `-- Generated by roblox-remote-fuzzer.
-- Run ONLY in your own private test place in Studio, against your own game.
-- Watch server output + leaderstats/DataStore state after each payload.
local ReplicatedStorage = game:GetService("ReplicatedStorage")

${blocks}
`;
}

module.exports = { validateSpec, templateSpec, generatePayloads, fuzzSpec, simulateCall, freshState, renderMarkdown, luauHarness, encodePayload, SEVERITY_RANK };
