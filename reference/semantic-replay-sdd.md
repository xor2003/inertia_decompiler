# Semantic replay for Inertia — software design description

Proposed 2026-12-21 · [Delivery plan and Definition of Done](semantic-replay-plan.md) ·
[Compiler coverage contract](compiler-coverage-plan.md) · [Project rules](../AGENTS.md)

## Decision and boundaries

Use the existing typed Inertia IR. Compare the observable effects of selected
transformations symbolically. Obtain concrete inputs from counterexamples,
known boundary cases and recorded failures. Replay them through existing
execution paths. No new IR, general interpreter, default solver call per
rewrite, mandatory random campaign or production dependency on Zword.

This is a development and regression facility. It never grants permission
for DCE, widening, recovery, fallback acceptance or a matrix pass. Normal
decompilation must perform zero additional solver queries, snapshot copies
or artifact writes with diagnostics disabled. Preserve current tail validation,
source comparison, DOS execution and deliberate negative controls.

Prioritize finding the first broken contract on a real case. A cheaper
explanation from the existing typed refusal ends the investigation at that
boundary. A missing definition, unresolved alias or missing function is an
input to repair before attempting symbolic equivalence.

## B0 — Existing owners and integration seams

| Current owner | Reuse and boundary |
| --- | --- |
| [Expression comparison](../inertia/validation/canonicalize.py) | Audit callers of `equivalent_expr_8616`, its canonicalization, fingerprints and private SMT fallback. The fallback currently returns a Boolean, loses the model and conflates unavailable, unsupported, unknown and SAT. Some leaves use Z3 Int. Never infer a counterexample from DIFFERENT or use unbounded Int as machine arithmetic. |
| [Tail validation](../inertia/validation/tail_validation.py) | Keep its existing verdict and evidence authoritative. Inventory actual inputs, helper reuse, symbolic machinery and gaps before designing another encoder. |
| [Carry and borrow](../inertia/widening/carry_borrow_pipeline.py) | Example read-only seam for existing SSA, stack alias and carry evidence. No additional recovery inside the checker. |
| Frontend, IR, alias, lowering, structuring and cleanup owners | Supply immutable typed inputs and outputs, source IDs, liveness and provenance. Refuse unsupported mappings. |
| [CLI cache](../inertia/cli/function_cache_context.py) | Retain normal context and dependency checks. A proof cache cannot replace this cache. |
| [Compiler toolchain](../tools/compiler_toolchain/README.md) | Keep compilation, execution, comparator, inventory, evidence binding and final classification here. |
| Development tools and owner tests | Select boundaries, orchestrate queries, save minimal failures and replay fixtures. Keep the harness out of production imports. |

Prefer an existing exact-width expression builder or verified Claripy mapping.
If a required operation is missing, add only its typed encoding and tests to
the owning validation layer. Keep any existing public comparison API stable.
Use explicit versioned adapters across representations. Freeze inputs before
in-place mutations. Never parse printed assembly or C to recover semantics.

## P0.1 — Observation contract and symbolic model

Declare the comparison domain before looking at the candidate. Each obligation
pairs two existing typed views with a shared entry state, a path or region,
trusted premises and required observations. Track source node identities
through transformations. Scope can be an expression, event, region or function.
Never report a regional result as a function proof.

| Boundary | Cheapest reliable check | Escalation and limit |
| --- | --- | --- |
| Bytes to IR | Known instruction vectors, widths, flag definitions and explicit expected effects | Compare with an independent reference or original execution. Two consumers of one defective lift cannot validate it. |
| Alias and stack | Evidence for storage identity, frame origin, overlap, segment and lifetime | Refuse missing evidence. Arithmetic equality alone cannot establish storage identity. |
| Widening and lowering | Check SSA dependencies, widths, signedness, carry use, casts, alias and live flags | Check changed value and side effects with a reusable bit-vector rule or scoped query. |
| Calls and returns | Compare target, argument order and classes, clobbers, return layout, cleanup and memory contract | Use the same proven external contract on both sides. Missing summaries block proof. |
| Structuring | Map entries, guards, successor conditions, ordered events and exits | Prove path coverage and guard agreement on acyclic regions. A bounded loop check covers only its bound. |
| Cleanup and emission | Compare typed control and data effects before printing | Independently exercise the exact compiled translation unit. Printing errors may escape all earlier checks. |

Represent AL/AH/AX as overlapping extracts and updates of the same bits.
Use exact-width modular arithmetic, explicit sign and zero extension, signed
or unsigned comparisons and documented flag rules. Distinguish pre-instruction
reads from committed writes. Undefined results are tracked by definedness.
Unknowns outside the proven dependency slice may be ignored. A missing live
premise is inconclusive. A defined source becoming demonstrably undefined
on the candidate is a violation when the contract requires defined behavior.
Do not constrain away candidate errors.

Keep CS, DS, ES and SS as logical spaces with typed offsets, little-endian
access and explicit offset widths. Require proven shared backing or disjoint
ranges when overlap matters. Propagate shared writes through the proven alias
mapping. Refuse ambiguous overlap or unsupported wrap. Start with finite
known accesses. Introduce arrays only for a measured case requiring them.

Observe live registers, flags, SP, segments, exit kind and target, ordered
visible stores and calls including arguments, pointer spaces and effects.
Require explicit evidence for ignoring a dead value. Compare guarded events
including their presence. Include missing and extra paths, terminal outcomes
and calls even when final memory agrees. A trace cut short by a limit cannot
disprove its missing suffix. An extra observed event beyond the other side's
completed trace can disprove agreement. Internal block IDs are not observable.

## P0.2 — Query selection and proof reuse

1. Start at the earliest typed refusal or changed boundary. Stop on missing
   inputs. For analysis-only stages test typed invariants. A passing invariant
   is recorded separately from semantic equivalence.
2. Slice backwards from every changed observer through data, control, alias,
   flags, calls and memory versions. Account for removed effects by taking
   the union of both sides. Require evidence for the unchanged complement.
   If slicing is uncertain, expand to the enclosing supported region or refuse.
3. Use exact typed identity on the full contract for unchanged obligations.
   A digest locates a candidate. Check canonical content and dependencies
   before reuse. A text fingerprint or matching opcode shape is insufficient.
4. For frequent pure transformations, prove a parameterized lemma offline.
   Store the exact preconditions, conclusion, sorts, covered effects, model
   versions and reproducible query. A universal lemma query must exclude
   site-local assumptions, even when it shares a budget with local queries.
   At a use site verify typed substitution
   and every premise from existing evidence. Uncovered effects remain open.
   If premise checking itself needs expensive reasoning, measure the benefit
   before enabling the lemma. Test the actual implementation against its
   lemma with mutations. Never trust a rule name or compiler identity.
5. For residual obligations in focused mode check feasibility, then one
   disjunction of differences. Reuse a solver context within one worker and
   one immutable base. Isolate each query with push/pop, including error
   paths. Batch only obligations sharing a domain. Localize a SAT result
   by evaluating labeled differences and checking earlier boundaries.
6. Bound queries, total wall time and expression size per case. Prioritize a
   reproducible failure over broad exploration. Record unvisited obligations
   explicitly. No unbounded retries. Full audits can bypass all shortcuts
   on a small independent cohort to detect incorrect reuse.

For a region with entry domain D and observations O use the following checks.

```text
D = trusted entry assumptions AND source reachability for the selected scope
check(D)                         -> require SAT for a nonempty domain
delta = OR over O of (presence differs OR required definedness is lost
                      OR both present and defined and values differ)
check(D AND delta)               -> UNSAT proves only O under D
                                 -> SAT supplies a candidate witness
```

Use a shared entry domain for alternative branches. Never conjoin both
candidate and source branch guards in a way that hides a missing edge.
Prove coverage separately. Record conditional premises and bounded unrolling
in the result. Contradictory premises yield INFEASIBLE, never a green result.

**Example.** For ADD followed by ADC, prove the concatenated sum identity
once for four symbolic 16-bit operands. At each site check the low/high links,
exact CF producer and consumer, intervening clobbers and all live outputs.
The sum identity alone says nothing about final flags, memory order or alias
safety. Apply the same approach to extension and truncation, inverted guards
and other repeated pure rules. Use structural checks for missing arguments
or call order. They need no SMT query.

### Modes and performance

| Mode | Work and fallback |
| --- | --- |
| Normal | Existing pipeline only. No new queries. |
| Focused | One fixture and selected boundary. Start with cheap checks, then bounded residual queries. |
| Regression | Replay saved witnesses first. Recheck changed contracts, lemma applicability and representative negative cases. A replay match alone never closes a proof. |
| Audit | Compare shortcut decisions with fresh full queries on supported small regions. Run independently selected original-versus-rebuilt checks. |

Measure extraction, encoding, check, model decoding, replay and process setup
separately. Compare fresh Z3, incremental contexts and specialized QF_BV on
the same formulas where applicable. Report calls avoided and total wall time.
Use the simplest correct strategy that improves end-to-end cost. No persistent
solver daemon or cross-run result cache until repetition and savings are measured.

## P0.3 — Counterexamples, statuses and artifacts

Keep independent dimensions in the result. Proposed wire values map to
existing typed owners wherever possible.

| Field | Values or contents |
| --- | --- |
| method | invariant, typed identity, instantiated lemma, direct query, prior proof reuse, concrete replay |
| query | not run, SAT, UNSAT, UNKNOWN, timeout, error. Record feasibility and difference checks separately. |
| obligation | PROVED, COUNTEREXAMPLE, INFEASIBLE, INCONCLUSIVE, UNSUPPORTED, LIMIT, ERROR |
| replay | not requested, reproduced, mismatch with model, unavailable, resource stop, error |
| scope | stage, representation versions, region, required effects, premises, bounds, excluded obligations and evidence |
| cause | typed first cause, dependency chain, source coordinates, solver reason, budgets and retained diagnostic references |

PROVED requires complete coverage of the declared nonempty domain. SAT on
the difference query produces a symbolic COUNTEREXAMPLE. It does not by
itself confirm a production bug. UNKNOWN remains inconclusive. Distinguish
solver timeout from unavailable features, resource exhaustion and exceptions.
Preserve unexpected errors and their causes. Never upgrade a refusal on retry
without new evidence. Attribute the first checked divergence and list earlier
unchecked or inconclusive boundaries.

Decode the model into typed inputs, address bindings, memory bytes and
external responses. Keep don't-care bits explicit. Complete required free
inputs deterministically and recheck the pinned witness against D and delta.
Save the concrete state before reduction. Exercise the original fixture and
candidate using existing project execution or an independent hand-checked
oracle. If the witness cannot be realized, keep the gap visible. A disagreement
between replay and solver opens a model investigation. Do not fit assumptions
to make it disappear.

Reduce one instruction, premise-independent input or block at a time under
a budget. Keep the original domain valid, first typed cause, observer, stage
and causal origin. Preserve an adjacent passing case and an intentional
mutant. A later solver version may return a different valid witness. Test
replay of the stored state and the mismatch property, never exact model choice.

## P0.4 — Fixtures and progression

Use typed fixtures for single rules, raw bytes for the lift and minimal
relocatable MZ for loader integration. Expected effects come from hand-worked
vectors, source semantics or independent execution. Start with edge values,
then extract witnesses from failing formulas. Use targeted generated inputs
only for a documented uncovered boundary. Record seed and generator version
if used. Build tiny images deterministically and exclude large binaries,
sidecars, compilers and guests from the fast loop.


## P1.1 — Execute the final emitted C

Use the exact generated translation unit, its digest and the existing runtime
headers. Build a separate driver from typed ABI information. The driver sets
up the same initial memory, arguments and scripted external calls, invokes
the emitted function, then records observable outputs. If a private entry
requires a wrapper, include the unmodified generated unit from the driver
and bind the wrapper through the typed emission manifest. Record the driver
digest separately. No regex edits, replacement bodies, repaired signatures
or suppression of compiler diagnostics.

First support portable-flat gcc in the project's bounded test runner on
trusted synthetic fixtures. Check width, signedness, pointer representation,
initialization and representable observations before comparison. Only compare
a declared common observation set. A driver that can see final memory alone
cannot certify the order of stores. Mark that limitation explicitly. Reject
cases that require inaccessible observations or rely on undefined C behavior.
Keep build rejection, runtime failure, comparator mismatch, unavailable tools
and unsupported ABI distinct. Retain compiler identity, flags, diagnostics,
input and output artifacts. Reproduce a printer defect using a test-only
mutant at the emission boundary and prove the earlier typed view still agrees.

Then rerun the original compiler case via the existing DOS round trip. Neither
the host check nor an intentionally failing mutant can discharge matrix proof.

### Independent oracle and triage

Use identical inputs for original execution, the symbolic prediction and
the actual rebuilt output. Compare only observations exposed by each runner.
Keep reference expectations independent of the lowering or printer under test.

| Observation | Next check |
| --- | --- |
| Original and symbolic result differ | Verify fixture, lift, model and ABI assumptions before blaming emission. |
| Original and symbolic agree, rebuilt differs | Compare pre-emission view, driver, compiler diagnostics and runtime with a one-change control. |
| Host agrees, DOS differs | Check target widths, segments, ABI and runtime under the failing profile. |
| All agree on a concrete input | Record one successful execution. Keep outstanding symbolic obligations open. |

Compile once per exact driver, translation unit and toolchain identity. Reuse
the executable for multiple states with fresh isolated state per invocation.
A compiler error and a comparison failure have different owners.


## P1.2 — Durable sweeps

Extend [suite scheduling](../tools/compiler_toolchain/compiler_coverage_suite.py)
and [failed-case selection](../tools/compiler_toolchain/compiler_coverage_rerun.py).
Reuse [sweep inventory and binding](../tools/compiler_toolchain/compiler_coverage_sweep.py)
and [provenance](../tools/compiler_toolchain/compiler_coverage_provenance.py).
The suite owns cell progress. A CLI worker may publish a completed function
record for inspection before its cell finishes. A function record alone cannot
skip a cell or satisfy whole-program acceptance.

1. Freeze the requested inventory before launching work. Record run ID, schema,
   input and fixture digests, profile, compiler, memory model, runtime, options,
   budgets, tool and implementation fingerprints including dirty sources and
   loaded native artifacts. Include stage, entry, analysis context and
   dependency identities for function work. Reject an unverifiable identity.
2. One coordinator owns the run manifest. Workers write unique attempt paths
   on the same filesystem. Flush and sync immutable artifacts first, then
   publish a versioned completion record by atomic rename and sync its parent.
   Acknowledge progress only after publication. A second coordinator must
   refuse an active run. Recovery after process death requires exclusive
   ownership. Never trust a stale marker or the newest timestamp alone.
3. On resume, verify schema, identity, inventory, artifact digests, references
   and existing acceptance bindings. Ignore temporary files. Retain corrupt or
   superseded attempts for diagnosis. Rebuild the summary deterministically
   from verified records. Missing, interrupted and invalid entries are pending.
   Preserve completed failures unless explicit retry selects them. Report
   attempt history and the selected final attempt without double counting.
4. Reuse function output only through normal CLI cache checks. When dependency
   completeness is unknown invalidate the enclosing cell. Recompute final
   inventory, comparison and verdict after assembling outputs. Fresh acceptance
   rules still apply. A clean-run option bypasses progress reuse.
5. Expose the first durable result and a stable page of pending or completed
   items keyed by frozen inventory position and run ID. Report wall time to
   first durable result, total wall time, attempts, hits and invalidations.
   Limit concurrency by the shared project worker budget.

### Separate proof reuse from work recovery

Use different namespaces for run checkpoints, exact proof results and
counterexamples. Begin with process-local proof reuse. Persist only if B0
shows a net gain. Exact reuse requires the same canonical typed formulas,
domain, observed effects, definedness, alias and call evidence, versions of
all producers, solver, options and proof scope. Store the full dependency
manifest and check it on lookup. Revalidate the lemma substitution per site.
Unknown dependencies force a miss. Never reuse timeout, UNKNOWN, missing
evidence or a concrete match as a proof. A historical witness remains a
regression input after a fix, even when the original proof key is invalid.

For invalidation follow recorded producer-to-consumer dependencies from the
changed fact. An unrelated case may survive only with proven independence.
A change to ABI or shared runtime invalidates every dependent comparison.
If the graph is partial, fall back to the enclosing verified scope. Reconcile
a resumed run against a clean run before promoting any new reuse path.

## P1.3 — Reports, artifacts and operator interface

Derive acceptance exclusively from the existing
[roundtrip classifier](../tools/compiler_toolchain/compiler_coverage_result.py).
Give requested cells, required functions, obligations and replay attempts
distinct denominators. Use a stable function key including cell and segmented
entry. Unknown inventory stays unavailable. Partition each known inventory
into pending, running and terminal. Count only the selected final attempt.
Expose skipped obligations with reasons. Report inconclusive, infeasible,
bounded and conditional results separately from unconditional proofs.

Example: four required functions each have one obligation. One is proved, one
has a counterexample, one is inconclusive and one pending. Three are terminal,
one of four proved. A reproduced counterexample adds one replay observation.
It changes neither the denominator nor the accepted cell count.

Group failures by stage, typed cause, missing dependency and observation kind.
Show distinct affected functions and cells alongside occurrence counts. Pick a
small representative with a replay command. Keep individual case IDs and a
passing neighbor. Never merge verdicts across the group. Preserve changed,
uncollected, fallback use and all producer counters including raw, normalized,
classified, materialized and failed facts. Classified facts with zero
materialization remain a failure. Missing instrumentation is unavailable.
Compare successive reports on the same cohort and list added or removed
inventory separately. Highlight new failures even when aggregate counts tie.

### Versioned bundle

Store under `.cache/agent-tool-output/semantic-replay/<run>/<case>/<attempt>/`.
Require a schema version and stable IDs for every record. Serialize enums as
validated wire values. Store bit vectors with width and hexadecimal value,
memory as space, offset, width, bytes and known mask. Reject invalid widths,
escaping paths, unknown schema versions, missing required fields and mismatched
digests. Never deserialize executable objects. Preserve full logs separately.

| Artifact | Contents |
| --- | --- |
| manifest.json | Case and input digests, source revision and dirty dependencies, profiles, producer and native versions, selected inventory, bounds, artifact paths and digests |
| obligation.json | Typed source references, premises with provenance, observation set, alias and call bindings, method, lemma ID or query digest, dependency keys |
| query.smt2 | Reproducible solver input for a retained query. Keep solver version, options, named constraints and timeout alongside it. Omit with a reason when no solver ran. |
| witness.json | Concrete input and definedness, pinned assumptions, expected differing effect, original and reduced fixture IDs. Required for a decoded counterexample. |
| result.json | Separate proof, replay and acceptance fields, stage coverage, first cause, counts, process exit, timing, cache decisions and log references |
| progress.json | Run-level inventory positions and selected immutable attempt records. Regenerable after interruption. |

Keep stable content separate from timings, absolute host paths and attempt
IDs. Save full failing queries by default and compact passing summaries with
enough provenance to regenerate them. Promote minimal regression fixtures
only. Do not require ignored artifacts to run checked-in tests.

### Proposed operations

Extend existing commands where possible. The following describe proposed
interfaces, not installed commands.

```text
semantic-replay check --case adc16 --stage widening --mode focused --output DIR
semantic-replay replay --bundle DIR/CASE/ATTEMPT
semantic-replay reduce --bundle DIR/CASE/ATTEMPT --output NEW_DIR
semantic-replay check-c --bundle DIR/CASE/ATTEMPT
coverage suite options  --checkpoint-dir DIR  [--resume | --fresh]  [--retry-failed]
coverage report options --checkpoint-dir DIR  --offset 0  --limit 20
```

For new checks use 0 for all requested checks satisfied in their declared
scope, 1 for a demonstrated difference, 2 for invalid input or infrastructure
error, 3 for incomplete work. Precedence is 2, 1, 3, 0. Empty selection is
invalid. A reproduced mismatch remains exit 1. A negative test asserts the
expected nonzero exit and typed cause. Keep project suite exit semantics.

## Rollout and rollback

Introduce opt-in checks through the [delivery plan](semantic-replay-plan.md).
Disable observers, proof reuse and resume independently. Preserve existing
cache formats. Recompute on uncertainty. Keep the original path available
for comparison and document unresolved failures in [known issues](known-issues.md).

