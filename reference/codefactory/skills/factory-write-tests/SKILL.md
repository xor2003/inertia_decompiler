---
name: factory-write-tests
description: Implement behavioral tests with independent oracles, real boundary checks and controls showing that plausible defects are detected.
---

# Write meaningful tests

Start from the expected outcome and a plausible wrong implementation. Use established project tools. Identify initial state, input, expected output AND effects, oracle, substitutions and limits. Resolve ambiguous expected behavior first.

- Assert public semantics; do not compute the expectation using the same helper under test.
- Choose boundaries and forbidden cases. Use sequences for stateful behavior; control time and scheduling rather than guessed sleeps.
- Test DB semantics on the relevant engine and durability after reconnect/restart when claimed. Exercise failure before and after effects and lost responses.
- Use property/metamorphic tests only for valid laws; pair round trips with independent examples. Preserve seeds/minimized failures.
- Inspect actual state. HTTP success, mock calls or a loaded page may not establish the promised effect.
- Verify a known-bad candidate fails for the intended reason and a valid candidate passes. Consider a different valid implementation to catch overconstraint. Use targeted mutation when useful.
- Check discovery, skips, timeouts, cleanup and retained logs. Correct faulty tests against requirements, never merely to turn CI green.

Deliver test changes, commands/results, evidence and uncertainty. Use the test card in [TEST-DESIGN](../../docs/TEST-DESIGN.md) and the relevant [recipe](../../docs/RECIPES.md). Do not claim a simulated boundary was exercised live.
