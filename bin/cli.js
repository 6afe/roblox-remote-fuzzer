#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { fuzzSpec, renderMarkdown, templateSpec, luauHarness, SEVERITY_RANK } = require('../src/index.js');

const HELP = `roblox-remote-fuzzer — fuzz your own Roblox game's remote/economy design in simulation.

Usage:
  roblox-remote-fuzzer init [path] [--force]     Write a starter spec (default: remote-spec.json)
  roblox-remote-fuzzer fuzz <spec.json> [--json] [--md] [--out <file>] [--fail-on low|medium|high|critical|never]
  roblox-remote-fuzzer harness <spec.json>       Print a Luau harness for your own Studio test place

Exit code: fuzz exits 1 when a finding is at/above --fail-on (default: high).
It never connects to Roblox; it simulates the handler checks declared in your spec.
`;

function loadSpec(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '-h' || cmd === '--help') { process.stdout.write(HELP); return 0; }
  try {
    if (cmd === 'init') {
      const force = rest.includes('--force');
      const file = rest.find((a) => !a.startsWith('-')) || 'remote-spec.json';
      if (fs.existsSync(file) && !force) { process.stderr.write(`${file} already exists (use --force to overwrite).\n`); return 1; }
      fs.writeFileSync(file, JSON.stringify(templateSpec(), null, 2) + '\n');
      process.stdout.write(`Wrote ${file}. Edit it to match your game's remotes and server checks, then run: roblox-remote-fuzzer fuzz ${file}\n`);
      return 0;
    }
    if (cmd === 'harness') {
      if (!rest[0]) { process.stderr.write('harness requires a spec file.\n'); return 2; }
      process.stdout.write(luauHarness(loadSpec(rest[0])));
      return 0;
    }
    if (cmd === 'fuzz') {
      const file = rest.find((a) => !a.startsWith('-'));
      if (!file) { process.stderr.write('fuzz requires a spec file.\n'); return 2; }
      const opts = { failOn: 'high' };
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === '--json') opts.json = true;
        else if (rest[i] === '--md') opts.md = true;
        else if (rest[i] === '--out') opts.out = rest[++i];
        else if (rest[i] === '--fail-on') opts.failOn = rest[++i];
      }
      if (opts.failOn !== 'never' && !SEVERITY_RANK[opts.failOn]) { process.stderr.write(`Invalid --fail-on "${opts.failOn}".\n`); return 2; }
      const report = fuzzSpec(loadSpec(file));
      const text = opts.json ? JSON.stringify(report, null, 2) + '\n' : renderMarkdown(report);
      if (opts.out) { fs.writeFileSync(opts.out, text); process.stdout.write(`Wrote ${opts.out}\n`); }
      else process.stdout.write(text);
      const threshold = opts.failOn === 'never' ? Infinity : SEVERITY_RANK[opts.failOn];
      return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
    }
    process.stderr.write(`Unknown command "${cmd}".\n\n${HELP}`);
    return 2;
  } catch (e) {
    process.stderr.write(`Error: ${e.message}\n`);
    return 1;
  }
}
if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { main };
