# Operational recipes

These are adaptable procedures, not assertions that the user's projects lack these checks. Set numeric thresholds from requirements, capacity measurements and production evidence. Do not copy invented SLOs. H/M ratings refer to [the catalogue](VERIFICATION.md).

## R1 — Establish a trustworthy acceptance oracle (H, V01/V29/V32)

Use before automating acceptance or replacing existing behavior.

1. Write observable input/output/state examples independently of the candidate implementation. Include forbidden behavior and valid alternatives.
2. Mark each expectation as requirement, external contract, reference observation or assumption. Resolve consequential assumptions.
3. Freeze the accepted contract and verifier version for the trial. Keep proposed changes separate.
4. Run the existing valid artifact and a plausible wrong candidate. Inspect why each passes/fails, including discovered test counts.
5. Retain exact commands, artifacts and logs. Block missing evidence; reject demonstrated violations.

**Pass:** the known defect is rejected for its intended behavior and valid behavior passes. **Limits:** engineered controls are a calibration exercise; use independent held-out tasks before broader claims.

## R2 — Semantic preservation for transformations (H, V07/V08/V29)

Use for compilers, decompilers, serializers, query optimizers and refactorings.

1. Define observable semantics: return values, memory effects, errors, output, ordering and relevant environmental interactions. Specify widths, signedness, overflow, rounding, ABI, alignment and unsupported features.
2. Build a corpus of small independent examples, historical failures and generated valid programs/inputs. Avoid undefined behavior when comparing C implementations unless UB behavior itself is the subject.
3. Execute original/reference and transformed/rebuilt artifacts with the same input and controlled environment. Compare semantic traces, not only assembly/text similarity or successful compilation.
4. Add valid metamorphic changes such as identifier renaming or independent operation reordering. Do not assume all reorderings are valid.
5. Minimize a mismatch while preserving its failure predicate; keep it as a regression. Reject unsupported inputs clearly instead of emitting guessed semantics.

**Pass:** equality under the documented observation relation on the tested corpus; report unsupported and untested cases separately. **Medium addition:** supported translation validation for critical transformations. [Csmith research](https://www.flux.utah.edu/paper/yang-pldi11) demonstrates differential generation on defined C behavior; [Alive2](https://web.ist.utl.pt/nuno.lopes/pubs/alive2-pldi21.pdf) addresses bounded LLVM IR validation, not arbitrary binary equivalence.

Example: a source machine's 32-bit addition wraps modulo 2^32. Emitting signed C `a + b` does not preserve that promise when overflow is possible. Use defined-width arithmetic and an explicit interpretation of the resulting bits; test values around the sign boundary against independent bit-pattern expectations. Excluding overflow inputs to make the comparison pass would weaken the source contract, not repair the translation.

## R3 — Robust command-line behavior (H, V06/V09/V27)

Use for tools consumed by scripts or processing untrusted files.

1. Test the installed executable from a clean working directory: arguments, stdin, stdout/stderr, exit code and output files.
2. Exercise missing/truncated/malformed/oversized input, paths with spaces/Unicode, unwritable destinations, existing files and broken pipes.
3. Test cancellation/timeouts and interrupted output. Preserve existing outputs on failure if that is the contract; use temporary output plus atomic publication where appropriate.
4. Run twice with controlled inputs to test determinism; vary locale/timezone and supported platforms where relevant.
5. Fuzz the actual parser with resource bounds and memory/UB detectors where applicable. Retain minimal crashes, hangs and wrong-result cases.

**Evidence:** subprocess receipts, file hashes before/after and exact failing inputs. A function-level parser test alone does not cover packaging or process semantics.

## R4 — Idempotency, concurrency and unknown outcomes (H, V04/V12/V17)

Use for writes, reservations, jobs, payments, notifications and retryable APIs.

1. Define identity, payload-conflict policy, retention, atomic effect boundary and expected repeated response.
2. Submit the same identity concurrently through independent connections/processes. Inspect effect count and stored state.
3. Replay with different payload; enforce the stated conflict rule. Test distinct identities competing for a limited resource.
4. Fail before commit, after commit but before response, and during recovery. Retry the unknown outcome. Restart and repeat.
5. Check history against the promised consistency model. “Eventually consistent” must have an observable convergence contract if a deadline is promised.

**Pass:** invariants and specified outcomes hold; no unaccounted duplicate/lost effect. [Jepsen's model definitions](https://jepsen.io/consistency/models) help select the right history property. A linearizability check is inappropriate for an intentionally weaker contract.

## R5 — Schema and deployment evolution (H, V05/V19/V24)

1. Enumerate supported old/new application and data versions, including mixed deployment.
2. Restore representative old data into the target engine. Rehearse migration with production-relevant size and constraints in an isolated environment.
3. Exercise reads/writes from every supported version; observe locking, duration and disk growth.
4. Interrupt/resume backfill or migration. Verify idempotent progress, rejected invalid records and data invariants.
5. Test the recovery path. State explicitly when application rollback cannot reverse data changes; prepare roll-forward or restore instead.

**Pass:** compatibility and recovery meet the predeclared contract. Record a version matrix and measured effects. Do not infer safety from migration syntax validation.

## R6 — Load, overload and recovery (H, V15; M, V16)

1. Define workload from arrival rate, request mix, payload/data distribution, hot keys, bursts and concurrency. Separate cold and warm caches.
2. Choose an open arrival model when demand arrives independently of response completion. A closed loop can reduce offered load as the system slows.
3. Verify generator capacity. Record offered, completed, errored, rejected and dropped work, queue depth, resource use and tail latency.
4. Increase through saturation, hold a bounded interval, then reduce load. Assert queue/memory bounds and recovery, not throughput alone.
5. Run a longer soak only for suspected accumulation: leaks, TTL/retention, cardinality, handles, disk, compaction or scheduled tasks.

**Pass:** predefined latency/error/resource/recovery guardrails hold at the intended load. Include requests that timed out or were never admitted in the account of demand. [k6 workload-model explanation](https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/open-vs-closed/) supports avoiding response-paced underload.

## R7 — Telemetry correctness and monitoring of monitoring (H, V22/V23)

Use for any software where operational decisions depend on telemetry; especially monitoring products.

1. Send a deterministic cohort with known tenant/resource IDs, values, units, timestamps and expected counts through ingestion → transform → storage → query → UI/alert.
2. Check missing, duplicated, late/out-of-order data, clock skew, counter resets, histogram boundaries, aggregation and downsampling. State intended sampling/dropping policies.
3. Inject exporter/storage failure and backlog. Verify retry, bounded buffers, dropped-data accounting and recovery. Test high-cardinality labels and tenant isolation.
4. Check trace-parent continuity and log correlation through async work; verify sensitive values are redacted and sampled traces do not masquerade as total traffic.
5. Exercise an independent heartbeat/black-box probe that can signal failure of the telemetry pipeline itself. Test notification delivery, not only local metrics.

**Pass:** expected data reconciles with accepted/lost/sampled/rejected accounting and operational guardrails; gaps are visible. Internal counters and scaling behavior are documented in [OpenTelemetry internal telemetry](https://opentelemetry.io/docs/collector/internal-telemetry/) and [scaling guidance](https://opentelemetry.io/docs/collector/scaling/). These docs do not establish that a particular deployment is correctly instrumented.

## R8 — Alert rules and delivery (H, V23)

1. Create time-series fixtures for healthy, sustained failure, transient spike, recovery, counter reset, missing/stale series, low traffic and label changes.
2. Check exact firing/resolution times and label routing. For Prometheus, use `promtool test rules <test-file>` with expected rule outputs.
3. Test inhibition/grouping/silences and notification delivery against a non-production sink; verify escalation and recovery notifications where promised.
4. Connect alerts to user impact/SLOs. Assess precision, detection time and reset time; don't alert on every internal fluctuation.
5. Test that a broken alert transport is itself observable through an independent path.

**Evidence:** rule fixtures, timestamps and received notifications. [Prometheus rule tests](https://prometheus.io/docs/prometheus/latest/configuration/unit_testing_rules/) cover rule behavior; [SRE alerting guidance](https://sre.google/workbook/alerting-on-slos/) addresses trade-offs in operational signals. They cover different boundaries.

## R9 — UI behavior, accessibility and state (H, V06/V21; M, V30)

1. Choose real user journeys and state transitions: loading, empty, success, validation error, partial failure, stale data, expired session and reconnect.
2. Drive the built app with browser automation and real APIs for a small set of critical journeys. Use isolated fixtures and user-visible selectors.
3. Test keyboard/focus, semantic roles, form labels, zoom/responsive layout and supported browsers. Run automated accessibility checks after relevant state changes.
4. Verify visible data and backend effects; keep screenshots/traces to explain failures. Inspect interactive/visual quality where assertions are insufficient.
5. Use representative people for consequential usability questions. Automated accessibility tools detect only part of the problem space. [Playwright's guidance](https://playwright.dev/docs/accessibility-testing) makes this limitation explicit.

## R10 — Configuration interactions and packaging (H, V26/V27)

1. List supported OS/architecture/runtime versions, flags, auth modes, protocols and feature combinations with constraints.
2. Explicitly test critical combinations; use pairwise/t-wise generation for remaining interactions where useful. Document omitted higher-order risks.
3. Build and install from locked inputs in a clean environment. Exercise public commands and startup validation.
4. Compare artifact identity and, where claimed, reproducibility under documented environmental inputs.
5. Record dependency provenance and shipped artifact identity; retain the same evaluated artifact for rollout.

[NIST combinatorial testing](https://csrc.nist.gov/Projects/automated-combinatorial-testing-for-software), [reproducible builds](https://reproducible-builds.org/docs/definition/), and [SLSA](https://slsa.dev/spec/v1.2/) address interaction coverage, repeatability, and supply-chain provenance respectively. None substitutes for functional acceptance.

## R11 — Security at actual trust boundaries (H, V20)

1. Identify entry points, actors, assets, trust transitions and abuse cases in the changed path.
2. Write an authorization matrix including denied operations, cross-tenant IDs, stale sessions, privilege changes and indirect object access.
3. Exercise dangerous input at its sink: SQL/command/template/path handling, uploads, redirects and outbound fetches. Prefer safe APIs and narrowly scoped authority.
4. Check sensitive data through responses, caches, logs, traces and backups. Inspect dependency and deployment configuration.
5. Run focused security tooling and, for high-consequence boundaries, specialist review or penetration testing with a defined scope.

**Pass:** named requirements have evidence, including denial controls. Use applicable [OWASP ASVS](https://asvs.owasp.org/) requirements as a source, not a blanket claim of certification.

## R12 — Recovery and controlled failure (H, V17/V18/V24)

1. Define user-visible invariants and recovery point/time objectives.
2. Start in an isolated environment with realistic state. Inject loss of dependency, process crash, storage pressure, delayed/reordered messages or expired credentials at specified boundaries.
3. Observe both degradation and recovery; inspect data reconciliation, duplicate effects and retry storms.
4. Restore a backup into a clean target and run real acceptance workflows. Test rollout abort/rollback or roll-forward.
5. Advance to production experiments only under an authorized plan with limited impact, abort conditions and reliable independent observation.

**Pass:** the defined invariants and recovery objectives hold. [Chaos principles](https://principlesofchaos.org/) and [canary guidance](https://sre.google/workbook/canarying-releases/) support controlled operational experiments; simply killing a process without a hypothesis is not enough.

## R13 — Architecture decision that survives generation (H, V28)

1. Choose a concrete constraint: pure calculation must not depend on the database; only one module may write a table; calls must carry a deadline.
2. State exceptions and scope. Encode the rule using the language's dependency/type/static tooling or a narrow custom rule.
3. Introduce a known forbidden example and verify it is rejected; keep a permitted example so the rule is not overly broad.
4. Check runtime behavior at the boundary too: dependency direction does not prove atomicity.
5. Remove obsolete examples/patterns after migration so agents have consistent code to imitate.

See [ARCHITECTURE](ARCHITECTURE.md) for selection and [ArchUnit](https://www.archunit.org/userguide/html/000_Index.html) for one implementation of dependency constraints.

## R14 — Improve an existing broad test suite (H, V32)

1. Inventory existing unit, integration, browser, daily and review checks by what they observe—not their names.
2. Sample recent defects and near misses. For each, ask whether the current verifier would fail on the unfixed artifact.
3. Classify gaps: missing requirement, weak oracle, missing input/state, fake boundary, environmental mismatch, ignored failure or release-only behavior.
4. Add the smallest intervention for the largest consequential gap; use the corresponding recipe above.
5. Compare defect detection, false rejection and total feedback cost on unchanged cases. Preserve the first failure and don't count retries as independent successes.

**Pass:** measured improvement on the evaluated cases with explicit limits. This is the recommended starting point for a system that already has many tests, reviews, metrics and traces.
