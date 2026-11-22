# Verification selection guide

## Rating system

**High (H):** broadly valuable foundations, or essential when the stated trigger applies. **Medium (M):** useful for a narrower problem or after prerequisites exist. Ratings are engineering judgments for this guide, not measured universal effect sizes. “High when applicable” does not mean “run for every edit.” Read the evidence grades in [SOURCES](SOURCES.md).

Select by failure mechanism, not by test-name coverage. Choose the least expensive check that actually observes the failure; combine checks when they cover different boundaries. Record the expected observation, environment, pass criterion, and blind spot. A schedule such as “daily” changes frequency, not what a test can detect.

## Retained practices

| ID / priority | Technique and trigger | How to apply; evidence required | Principal limitation |
|---|---|---|---|
| V01 H | Specification by examples and acceptance tests: any behavioral change | Write positive, negative, boundary, and preserved outcomes in the user's vocabulary before implementation; trace each to an executable check or explicit human decision | A mistaken requirement can be tested perfectly |
| V02 H | Static analysis, types, lint: enforceable source constraints | Enable relevant compiler/type/security checks; fail new violations; test custom rules with positive and negative fixtures; review suppressions | A clean analyzer report covers its configured rules only |
| V03 H | Unit/functional tests: localized deterministic rules | Exercise observable behavior with real collaborating objects where cheap; choose boundaries and forbidden cases; verify outputs and effects | Does not establish external-boundary correctness |
| V04 H | Component and integration tests: storage, processes, serialization, network adapters | Use the target engine/protocol and realistic config; observe persisted state, errors, versions, and cleanup; test at least one failure at each changed boundary | Containers alone do not reproduce production topology |
| V05 H | Contract/compatibility tests: independently evolving clients/providers | Verify both sides with actual provider verification or its supported sandbox; cover absent/unknown fields and values, versions and error contracts | A stub validates your assumptions; a schema alone misses semantics |
| V06 H | End-to-end and smoke tests: critical assembled workflows | Drive the public interface of the built artifact; assert user outcome and downstream effect; retain trace/screenshots/logs on failure | Usually sparse path coverage; smoke is intentionally narrow |
| V07 H | Property/metamorphic/stateful testing: input spaces or operation sequences exceed examples | Derive laws from requirements; generate valid and invalid partitions; record seeds and shrunk sequences; compare against an independent model where available | Invalid laws or shared model bugs mislead |
| V08 H | Differential testing and replay: replacements, transformations, optimizers, migrations | Run old/reference and candidate on the same inputs/environment; compare specified semantic observations; freeze normalization rules; investigate disagreements | Agreement does not prove both correct; baseline may have known bugs |
| V09 H | Fuzzing: parsers, protocols, untrusted input, complex state machines | Build a fast harness with size/time limits, seed valid cases, fuzz mutations/structured inputs, run with relevant detectors, minimize failures into regressions | “No crash” misses wrong answers unless invariants/oracles are attached |
| V10 H | Runtime sanitizers/race detectors: native memory/UB/concurrent code | Build instrumented binaries, run real workloads and fuzz corpus, preserve stack traces; use separate compatible configurations for memory and race analysis | Observes executed paths; overhead changes scheduling |
| V11 M | Targeted mutation testing: important tests might assert too little | Mutate the changed decision/side effect, run relevant tests, inspect surviving/invalid/equivalent mutants, add a behavioral assertion | A mutation score is not a correctness probability |
| V12 H | Concurrency and consistency histories: shared mutable state and retries | Synchronize competing operations, record invocation/completion/outcome, check the promised consistency/invariants; include timeout with unknown outcome | Stress alone can miss rare schedules; choose the right consistency model |
| V13 M | Model checking: risky protocol or workflow interleavings | Model transitions/failures, check safety/liveness under stated bounds/assumptions, break the model as a control, turn counterexamples into real tests | Model correctness and code correspondence remain obligations |
| V14 M | Deductive proof/translation validation: precise costly algorithmic errors | Specify semantics/preconditions, run proof/checker, inspect assumptions/axioms and bounds, bind the result to the implemented operation | Does not prove unstated requirements or unrelated runtime behavior |
| V15 H | Load/stress/performance tests: latency/throughput/capacity promises | Define arrival model and representative data; include saturation and recovery, errors and rejected/dropped work; measure tail latency and resource use versus baseline | Unrealistic workload or a saturated generator can hide failure |
| V16 M | Soak/endurance/resource tests: leaks, retention, gradual degradation | Hold realistic workload long enough for the suspected accumulation; track RSS/handles/queue depth/cardinality/disk slopes; check recovery | Short runs cannot establish long-term stability |
| V17 H | Fault injection/resilience: external failures, queues, retry logic | Inject at named effect boundaries; test timeouts before/after commit, lost responses, duplicate/reordered messages, unavailable dependencies; assert bounded recovery | An injected exception is not necessarily a real crash/network partition |
| V18 H | Backup/restore and recovery drills: state that matters | Restore into a clean environment; verify business invariants and usable behavior; measure recovery point/time against agreed targets | A successful backup job is not proof of restorable data |
| V19 H | Migration/upgrade tests: persisted data, schemas or mixed versions | Restore representative old data; rehearse expand/contract; run old/new clients concurrently where supported; test interrupted progress and roll-forward/rollback limits | Synthetic tiny databases miss locking/time/storage problems |
| V20 H | Security/privacy verification: trust boundaries, permissions, secrets | Threat-model changed entry points; test role/tenant/resource denial as well as permission; exercise malicious inputs, redaction, dependency/config controls | Scanners and penetration tests cannot certify absence of vulnerabilities |
| V21 H | UI correctness/accessibility: changed user interactions | Test keyboard/focus, assistive semantics, errors/loading/empty/stale states, browser/viewport variants, real API outcomes; inspect visuals for claimed UX | Screenshot equality does not establish usability or accessible interaction |
| V22 H | Observability/data quality tests: telemetry or operational decisions | Inject known events with expected dimensions and timestamps; verify collection, transformations, storage, queries and display; test missing/late/duplicate data | Seeing logs or dashboards does not establish that they are complete/correct |
| V23 H | Alert verification and monitoring of monitoring: alerts are relied on | Replay time-series scenarios; check exact firing/resolution/routing; exercise missing-data and delivery failures; use an independent heartbeat | A local rule test does not establish notification delivery |
| V24 H | Canary/controlled rollout and post-release checks: production changes | Compare representative candidate/control cohorts and user guardrails; set event/time thresholds and abort rules; test recovery first | Low exposure and weak metrics can yield false reassurance |
| V25 M | Shadowing/teeing/tap comparison: realistic traffic needed without serving candidate responses | Replay or mirror sanitized traffic; isolate writes/external effects; compare semantics, load, and divergence with approved normalization | Unsafe mirroring can duplicate effects; production traffic misses rare inputs |
| V26 H | Configuration/feature-flag tests: multiple modes or deployment settings | Inventory constraints and valid combinations; run critical combinations, pairwise where appropriate, startup validation, upgrade/default checks | Pairwise does not cover every higher-order interaction |
| V27 H | Build/package/install/reproducibility: shipped artifact differs from dev checkout | Clean build from locked inputs; install package in clean target; run public commands; verify dependencies, artifact identity and supported platforms | Repeatable build is not proof of semantic correctness |
| V28 H | Architecture conformance tests: dependency/ownership constraints | Encode allowed dependencies and forbidden cross-boundary access; make a known violation fail; review exemptions and transaction scope | Folder shape or import rules alone do not establish good design |
| V29 H | Regression and characterization: change to existing behavior | Preserve established valid cases and incident reproducers; label known defects; compare observable behavior before/after | A snapshot may lock in a bug; deliberate changes need a new contract |
| V30 M | Exploratory/usability review: unknown risks or subjective outcomes | Use a time-boxed charter, realistic users/data, and recorded observations; convert reproducible findings into stable checks | A model acting as user is not representative user research |
| V31 M | A/B/product experiments: uncertain user benefit | Predefine outcome, guardrails, assignment unit, analysis and stopping rules; check instrumentation and sample size | A/B tests measure a product hypothesis, not general correctness |
| V32 H | Evaluator/agent evaluation: automatic code acceptance | Freeze requirements and grader; include bad candidates and valid alternatives; check actual state and all required evidence; retain all trials | Small engineered datasets do not establish broad autonomous reliability |

Coverage reports, benchmarks, profiling, traces, logs, auditing, and on-call experience supply information to these activities. They are not independent proof categories. Code coverage finds unexecuted areas; profiling diagnoses cost; neither supplies a correctness oracle.

## Selection procedure for an agent

1. Read the actual diff/task, current contracts, architecture and existing checks. Trace changed boundaries. Use source evidence rather than a self-assigned risk label.
2. Enumerate plausible failures in output, state, timing, security, resource use, compatibility, and operation. Identify what the existing suite can and cannot observe.
3. Pick techniques from the table; add the exact oracle and environmental prerequisites. Reuse existing checks when they genuinely cover the failure. Record omitted techniques with concise reasons only where their applicability could reasonably be disputed.
4. Resolve missing expected behavior. Mark unavailable required environments as blocked; run independent useful checks while resolving them.
5. Order inexpensive, discriminating checks first. Run expensive checks when they provide distinct needed evidence. Configure every job with time/resource bounds and discovery assertions.
6. Challenge important checks with a realistic defective candidate and a valid alternative. Verify failures occur for the intended reason.
7. Evaluate the final built artifact and publish evidence with scope/limits. Re-select when the diff expands or a failure reveals another boundary.

## Common routing examples

| Change | Usually high-value selection | Conditional additions |
|---|---|---|
| CLI parser or binary reader | V01, V03, V06, V07, V09, V27, V29 | V10 for native code; V15 for adversarial complexity |
| Compiler/decompiler transformation | V01, V07, V08, V09, V29 | V10, V14 for supported semantics; independent execution traces |
| DB-backed CRUD | V01–V04, V20, V29 | V12 for conflicts; V19 for schema changes; V06 for critical path |
| Retry/idempotency/queue changes | V04, V07, V12, V17 | V13 if a protocol/state-space risk remains |
| High-load service | V04, V12, V15, V17, V22, V24 | V16 for accumulation; V25 for traffic realism |
| Frontend interaction | V03, V05, V06, V21, V29 | V07 for state machines; V15 for rendering budgets; V30 for usability |
| Monitoring/alert pipeline | V04, V07, V22, V23, V26 | V15/V16 for volume/cardinality, V17 for drops/retries |
| Documentation-only edit | Relevant links/examples/build checks | Treat executable examples/config as code when changed |

These examples calibrate the general framework; they are not its scope boundary. See [recipes](RECIPES.md) for operational steps and [architecture](ARCHITECTURE.md) for prevention at design time.

## Foundations and tool semantics

Testing boundaries: [Clemson](https://martinfowler.com/articles/microservice-testing/), [Pact](https://docs.pact.io/). Generative checks: [Hypothesis](https://hypothesis.readthedocs.io/en/latest/stateful.html), [libFuzzer](https://llvm.org/docs/LibFuzzer.html), [mutation outcomes](https://stryker-mutator.io/docs/mutation-testing-elements/mutant-states-and-metrics/). Runtime checks: [ASan](https://clang.llvm.org/docs/AddressSanitizer.html), [TSan](https://clang.llvm.org/docs/ThreadSanitizer.html). Formal approaches and their limits: [METHODS](METHODS.md). The routing and ratings above are this guide's synthesis.
