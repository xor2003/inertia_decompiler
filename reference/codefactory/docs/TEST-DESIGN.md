# Construct useful tests

## Start with a test card

For each significant risk, fill this in before implementing the test:

```text
Requirement / source:
Plausible wrong behavior:
Public entry point and boundary:
Initial state and input partitions:
Expected output AND resulting state/effects:
Oracle independent of implementation:
Real dependencies / explicit substitutions:
Failure injection / schedule / time control:
Command and expected discovered checks:
Timeout, cleanup, replay seed:
Known-bad control and valid alternative:
Evidence retained and limits:
```

For a small pure function this may be three lines. Do not force a large template onto trivial edits. For critical behavior, omitted fields often expose real uncertainty.

## Oracles, in preferred order of suitability

An oracle determines whether behavior is correct. Use an explicit requirement, independently computed small example, trusted external contract, reference interpreter/implementation, invariant, or legitimate metamorphic relation. No single order is universally best: a legacy executable is valuable for compatibility but can preserve bugs; a mathematical property can be exact yet omit an essential business rule.

Do not derive expected values by calling the same helper or copying its algorithm. Do not let code generation silently rewrite the expected output. Tests authored from the same misconception are correlated even when different models write them.

Useful metamorphic relations include parse/serialize semantic round trips, renaming identifiers without changing meaning, permutation invariance when order is irrelevant, idempotent retry, and split/merge aggregation when the statistic actually permits it. A round trip can pass when both sides share a bug; use independent fixtures too. Percentiles cannot generally be averaged like counts.

## Inputs and state

- Partition valid and invalid domains: empty, singleton, extremes, just inside/outside limits, Unicode/encoding, malformed/truncated data, duplicate and missing values, unknown enum variants, incompatible versions.
- Model sequences when behavior depends on history: create/update/delete, retry, cancel, timeout, restart, reconnect, expire, migrate. Include forbidden transitions and final state, not only the response.
- Test clocks through controllable time where possible: deadlines, boundary instants, clock skew, monotonic versus wall time, and late arrival. Retain a small real-clock integration check for the boundary the fake clock substitutes.
- Force relevant concurrent interleavings with barriers/hooks or recorded histories. Sleeping for a guessed interval is an unreliable scheduling oracle.
- Generate from a documented distribution. Preserve corpus, seeds, failing inputs and a minimized reproducer. More random iterations do not compensate for an irrelevant generator.

## Boundaries and side effects

Use the actual database engine for SQL, locking, constraints, migrations, and durability claims. Keep fakes for the behavior they can represent. Observe state through an independent connection or restarted process when persistence is promised. Use fault hooks at effect boundaries to make rare outcomes reproducible, then retain real crash/restart tests for crash claims.

For external calls, simulate refusals, malformed responses, slow responses, lost responses after success, and repeated delivery. Provider verification or real sandbox checks establish compatibility beyond the fake. A fake provider is still useful for failures the real provider cannot safely reproduce.

For UI tests, wait for meaningful state, use stable user-visible selectors, and inspect the visible result as well as backend state when necessary. Capture failure traces. Do not replace every API with canned success and call the result end-to-end production evidence.

## Test the tests

1. Show the target defect exists in the old or intentionally changed implementation.
2. Confirm the test fails because the promised behavior is wrong, not because imports, setup, or the runner broke.
3. Confirm the valid implementation passes. Where overconstraint is plausible, test a different valid implementation too.
4. Check discovery, skips, expected cases, and teardown. A command returning zero after finding zero tests is not acceptance.
5. Apply targeted mutations to critical decisions or effects when assertions seem weak. Inspect equivalent or invalid mutations before reporting a score.

Coverage helps decide where to investigate. Critical requirements should be mapped to checks, but even that mapping needs semantic review: a test named `test_authorization` may not test cross-tenant denial. Avoid imposing a universal coverage percentage.

## Flakiness and evidence

Distinguish nondeterministic product bugs from test synchronization and infrastructure failures. Preserve the first failure and subsequent attempts. Quarantine only with an owner, expiry, and alternate evidence for a required obligation; quarantine does not turn the obligation green.

Store exact command, source/build/config hashes, dependency/tool versions, environment, seed, discovered/executed/skipped counts, failure logs, and timing. Record what was substituted. A screenshot, AI review, or clean log complements a behavioral assertion but cannot silently replace it.

## Anti-patterns to reject

| Superficially reassuring check | What it misses | Better evidence |
|---|---|---|
| HTTP 200 on retry | Duplicate side effects | Stored effect count and state after lost-response retry |
| Generated C compiles | Wrong program semantics | Original/rebuilt execution on matching inputs and observations |
| Dashboard loads | Incorrect, stale, cross-tenant data | Known telemetry cohort through query and display |
| 100% line coverage | Assertions that accept wrong outputs | Meaningful property and targeted wrong candidate |
| All reviewer agents agree | Shared misconception | External contract or independent oracle |
| No error logs | Missing instrumentation or dropped telemetry | Known failure produces expected signal and notification |
| Backup command succeeded | Unusable recovery | Clean restore with data and workflow validation |
| New golden file matches | Baseline rewritten to the defect | Reviewed semantic change and retained old contract |

These procedures operationalize the local Stringconcat risk-based testing and independent-evaluation skills. Tool-specific guidance is indexed in [SOURCES](SOURCES.md).
