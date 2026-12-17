# roblox-remote-fuzzer

Most Roblox economy exploits are boring: a client fires a RemoteEvent with a negative amount, NaN, a price of 0, or the same claim 500 times — and the server believes it.

This tool lets you catch that **before players do**, by fuzzing a declarative model of *your own* game's server authority:

1. Describe your RemoteEvents/RemoteFunctions, their argument schemas, the checks your server handler actually performs, and your economy invariants in a JSON spec.
2. The fuzzer generates adversarial payloads — `NaN`, `Infinity`, negative/huge/fractional numbers, wrong types, string injection, oversized/deeply-nested tables, enum bypass, missing/extra args, spam (120 calls/min) and replay sequences.
3. Payloads run against a reference simulation of your handler. Invariant violations (negative currency, money creation, duplication, no rate limit, client-controlled price…) are reported with severity, a repro payload and a concrete fix.

## Usage

```bash
npx roblox-remote-fuzzer init                 # writes remote-spec.json starter template
# edit remote-spec.json to match your game, then:
npx roblox-remote-fuzzer fuzz remote-spec.json            # Markdown report; exit 1 on high+ findings
npx roblox-remote-fuzzer fuzz remote-spec.json --json
npx roblox-remote-fuzzer fuzz remote-spec.json --fail-on critical   # CI gate
npx roblox-remote-fuzzer harness remote-spec.json > harness.luau    # Studio test-place harness
```

## Spec format

```json
{
  "name": "my-game",
  "economy": { "startingBalance": { "Coins": 500 } },
  "invariants": [
    { "type": "no-negative-currency", "currency": "Coins" },
    { "type": "no-duplication" },
    { "type": "rate-limit", "maxCallsPerMinute": 60 }
  ],
  "remotes": [{
    "name": "BuyItem", "type": "RemoteEvent",
    "args": [{ "name": "itemId", "type": "string", "enum": ["sword", "shield"], "maxLength": 32 }],
    "handler": {
      "effect": "purchase", "currency": "Coins", "price": 100, "grantsItem": "itemId",
      "validatesTypes": true, "validatesRange": true, "validatesFinite": true,
      "checksBalance": true, "checksOwnership": true,
      "rateLimitPerMinute": 30, "idempotent": true
    }
  }]
}
```

Handler `effect` is one of `purchase`, `grantCurrency`, `sell`, `transfer`, `generic`. Deliberately dangerous shapes are expressible so the fuzzer can flag them: `priceArg`/`amountArg` (client-supplied price/amount), missing `validates*` flags, `rateLimitPerMinute: null`, `idempotent: false`.

## Library

```js
const { fuzzSpec, generatePayloads, luauHarness } = require('roblox-remote-fuzzer');
// or: import { fuzzSpec } from 'roblox-remote-fuzzer';
const report = fuzzSpec(spec);
```

## Luau harness

`harness` generates a Luau script that fires the same payload families (including `0/0` for NaN and `math.huge`) at your remotes. **Run it only in your own private test place in Studio**, and watch server output and economy state.

## Honest scope / limitations

- **Simulation only.** It never connects to Roblox and cannot test anyone else's game. Findings are exactly as accurate as the handler checks you declare: overstate your validation and real bugs are missed; understate it and findings are false positives. Keep the spec next to your server code and update both together.
- A clean report is evidence, not proof. Timing races between concurrent calls, DataStore failure modes, physics/movement exploits and client-side vulnerabilities are out of scope.
- Use it on your own game. Do not use the harness against games you don't own.

## License

MIT
