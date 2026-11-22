# Known issues and acceptance blockers

<!-- r199-current -->
### Current structured failure visibility and SIMPLE identity

POINT's unsupported address tag was an `IRAddress`. The encoder now observes
its canonical typed payload, including the segment and accessed width. An
isolated frozen-input run with the same encoding crossed AST publication and
reached final emission. The rebuilt native module passes the 46 focused tests
on ordinary import. The full POINT acceptance gate remains open at final
emission on the segmented address expression. See
`.cache/devin-r199/ast-native/activation.json` and
`.cache/devin-r188/point-structuring/HANDOFF.md`.

The exact AST field path formerly disappeared from the generic readiness
error. A diagnostic-only private candidate retains the actual blocked
publication observation in the CLI worker JSON, with scoped controls for
known, missing and resolved causes.
See .cache/devin-r194/ast-failure-visibility/HANDOFF.md.

SIMPLE's earlier slot-width failure traces to a collision between raw
entry-SP and BP coordinate identities in angr. The evidence owner
must distinguish the domains or convert with a proven frame mapping.
The subsequent validator refusal remains enabled.
See .cache/devin-r189/simple-stack-slots/HANDOFF.md.

<!-- r192-current -->
### POINT AST boundary and SIMPLE width controls

The original POINT main observer reproduced field_unsupported with a full
67-field path ending in lhs.tags.value, agreeing with the parallel Devin
diagnostic. The typed refusal stays enabled until the runtime value and
its effect-preserving representation are identified.

The POINT original encodes 13 CALLs. All 12 recorded unknown calling
convention warnings belong to straight-line blocks containing valid direct
calls to declared functions. Preserve block/call/continuation coordinates
and proved ABI facts separately. See .cache/devin-r192/POINT-CALLS.md.

SIMPLE has a direct kvikdos high-byte comparison control: full-word
0x0103 mismatches original 0x0003 and returns 4, whereas low-byte matching
returns 255. See .cache/devin-r192/simple-width/HANDOFF.md.

<!-- r189-current -->
### POINT guard and the cost of losing clean-worker context

The shared diagnostic mode completes without the isolated worker's repeated
discovery loop. It changes the emitted interfaces of two leaf functions and
drops the live SS:BP-0xe comparison in the original POINT main, so it cannot
serve as an acceptance route. The actual kvikdos guard control returns 11
when only the stored value changes from 15 to 14, and 255 when the
comparison changes with it. See .cache/devin-r189/point-guard/HANDOFF.md.

The ordinary worker context handoff and the independent SIMPLE SS:BP slot
width mismatch now have separate ownership. Current coverage remains 0/118.

Storage dropped again after the first reclaimed duplicate. The verified
older signature cache payload is now preserved as a 29.2 MB XZ archive,
with both obsolete cache keys and the decompressed SHA-256 recorded. The
active catalog key was preserved. See
.cache/devin-r189/archived-signature-cache/receipt.json.

<!-- r188-current -->
### POINT actual semantic failure and disk pressure

The ordinary kvikdos-only POINT sweep reached all six bodies. The five
helpers are conditional and pass GCC syntax-only. The original main
0x120d took 345.748 s and failed with Structuring evidence
unknown_refuse / evidence_not_representable. Whole-program coverage
remains 0/118. See .cache/devin-r184/point-kvikdos-profile/HANDOFF.md.

The separate ordinary timing run located the 87.263 s child timeout
inside Clinic. Discovery consumed 39.935 s, including 33.738 s inclusive
in four CFGFast invocations. See .cache/devin-r188/analysis-audit/FINDINGS.md.

The home filesystem reached ENOSPC. One older, byte-identical stale
signature cache duplicate was removed after checking the current key
and visible handles. The identical restore source is retained. See
.cache/devin-r188/reclaim-duplicate-cache.json.


<!-- r185-current -->
### POINT timing and helper alias proof

The old full declared POINT sweep timed out after 900.43 seconds with five
conditional bodies, before the original main. The new six-entry kvikdos
manifest has been consumed by the ordinary runner and its early results
remain conditional. Source-bound state is available; unconditional
composition and the real rebuild are outstanding.

The helper V2 failure-tail proof still omits predecessor register-indirect
and string writes. A parent control changed the dispatch cell through BX.
Unicorn returned to the caller with DS changed while the proof returned
nonreturn_proven. Keep V2 isolated. Evidence:
`.cache/devin-r185/HELPER-V2-REVIEW.md`.


<!-- r182-current -->
### Compiler coverage and quality gate (2026-11-18)

- Whole-program coverage remains **0/118**. The scope-verdict regression suite
  passed 49 tests, including the helper-only POINT rejection. It did not run the
  original POINT application. POINT now has a separate binary-first run to
  recover its actual entry and required bodies.
- The helper proof must account for returning failure paths, the call-argument
  pass needs a complete incoming stack-read census, and the ordinary
  chained-entry route still reports `application_empty`. These are open
  semantic blockers. Prototype patches remain isolated.
- Ruff quality checks now run read-only by default. The direct gate still exits
  2 (Ruff exit 1) with 4,729 findings. The before/after hashes for 4,565 tracked
  files match. Full output and manifests are in
  `.cache/agent-tool-output/r181-ruff-readonly-gate.log` and
  `.cache/devin-r181/readonly-gate/`. Explicit fixer targets and scoped
  `lint-iteration` can still edit candidates.


<!-- r181-recovery -->
## Current verified state after gate recovery

- **Parent-caused gate incident recovered:** `quality-hard` invoked Ruff `--fix` and modified1260files. All1260 restored; the1032-module pre-gate source audit matches again. Exact recovery evidence and preserved originals: `.cache/devin-r180/recovery/completion-audit.json`. The earlier1434diagnostics came after auto-fixing and are not a current read-only baseline. Worker29691 is making the gate source-read-only.
- **Installed native test compatibility:** the unchanged153-node cohort passes in both native and source modes; reviewed4-file test patch is installed. Selected native cohort provenance is now verified60/60; stage.so rebuild matched installed bytes without deployment.
- **New reproduced semantic blocker:** prefix-only helper evidence incorrectly claims segment preservation when a returning failure tail changes DS256→12. Native counterexample `.cache/devin-r180/helper_failure_probe.py`, log `r180-helper-failure-counterexample.log`. This shares the unproved failure-path issue with the stack-delta counterexample. Both candidates remain isolated and rejected pending proof.
- **Active work:** helper semantic qualification46943; stack-effect consumption and early argument projection23617; canonical chained-premise revalidation9034. No new full-function acceptance; matrix0/118.


<!-- r168-parent-review -->
<!-- r171-helper-review -->
### Nested-helper candidate review (isolated)

Worker seal testing found the helper-evidence tuple used an object identity where the consumer also expects a trailing work-unit count. This can produce false budget exhaustion; the consumer sums `item[-1][-1]`. The candidate now includes live certificate facts and an explicit bounded cost. Parent independently ran14 focused tests successfully (7.76s), with all4 executed module hashes verified and no source-loader violations; evidence is in `.cache/devin-r172/helper-review/`. This is a candidate defect, not a confirmed explanation of production CMP16 timing. Parent real CMP16 probe completed in47.8s: `0x23f9` has helper proof, but `0x23fe` still reports `entry_domain_call_dependency_unproven` (r172-parent-real-cmp16-probe.log). No function acceptance or speedup established. Direct seal tests manually construct prepared records; normal-consumer admission and before/after real-function evidence remain required before acceptance. Worker25288 finished; worker76167 now traces target binding. Parent observational run (41.4s, clean exit) records target_mismatch at `0x2130/0x214a/0x2166` and `0x2960`, plus dependency_missing at `0x26db/0x26ed`. Full113 records: `.cache/devin-r172/helper-review/verdict-records.json`.

## Current review: native tests, disk pressure, and proof limits

- **Acceptance remains 0/118.** Cython 3.3.1 is installed and declared in dependencies; parent artifact audit verifies 59/60 native bindings. One canonical build artifact is missing; full provenance remains incomplete (`.cache/devin-r167/native-binding-audit.json`).
- **Native test compatibility repaired:** reviewed4-file patch is installed and parent verified all installed hashes against the reviewed overlay. The unchanged153-node cohort passes native (78.39s) and byte-exact source (90.10s); source audit1032modules/0violations. Scoped lint passes. Parent `quality-hard` still fails at Ruff (rc2):1434diagnostic lines outside the4changed test files; later gates did not run. Evidence: `r179-installed-test-verify.log`, `r179-quality-hard.log`.

- **Disk pressure:** observed root free space 85 MiB and home free space 1.1 GiB. An interface experiment hit ENOSPC; its retry still lacks the proof required to remove extra arguments. Infrastructure failure and semantic refusal are separate.
- **Reproduced certificate binding defect:** moving helper bytes from `0x232c` to `0x232d` leaves the candidate verifier accepting the old certificate. Its hash omits region addresses. Independent reproducer: `.cache/devin-r169/verify_layout_negative.py`; results: `.cache/agent-tool-output/r169-certificate-layout-negative.json`. V2 now rejects this relocation: parent reran the regression successfully (r174-parametric-parent-regression.log). Certificate remains conditional, promotableFalse, with4open obligations; normal pipeline integration is still absent.
- **Parametric proof candidate is not accepted:** environment endpoint checks plus a sampled threshold do not establish whole-domain equivalence. Require CFG/dataflow evidence or retain undischarged obligations. Full review: `.cache/devin-r166/parametric-proof/PARENT_REVIEW.md`. Fixed segments/registers, observable stack writes, and caller clobber contracts remain explicit obligations.
- **Reproduced unsound stack effect (isolated candidate):** the recognized stack-probe prefix followed by a returning failure tail produces native netSPdelta0, but the candidate reports complete=True/delta−12 with failure_exit_proven=False. Parent executed the16bit counterexample; log `.cache/agent-tool-output/r177-failure-return-probe.log`, reproducer `.cache/devin-r177/failure_return_probe.py`. Integration rejected until failure-path nonreturn or guard infeasibility is proved from authoritative evidence.
- **Current integration blockers:** SIMPLE V3 still needs the real call-stack effect at `0x2050` and moves semantic argument repair into postprocess, forbidden by the rewrite boundary; correction belongs in early lowering. Worker28231 owns the isolated IR-effect candidate. Caller-composition worker36614 finished with stubbed-DOS path observations; parent rejected them as semantic discharge. Worker17714 now traces canonical producer/consumer evidence only. Helper target-mismatch worker76167 and original153-test patch worker79114 are also live. No semantic candidate is integrated. References: each candidate's `PARENT_REVIEW.md` and `HANDOFF.md`.



**Current status (r166):** corrective28-module installation and11builder regression tests were parent-verified. Final60-module provenance and22native test failures remain under controlled source/native review; “pre-existing” and ENOSPC-corruption attributions are not established.

SIMPLE still fails full acceptance. Native main has emitted-C arity/declaration errors; source main timed out. Functions1f60/1fee are correctly conditional because their entry state came from a fixture, not binary-derived proof. A new isolated parametric-validation task must prove the whole admitted input domain before any promotion. Function1fa4's binary-evidence recovery path is distinct from ordinary tail proof; its ok status alone is no full-program acceptance.

Interface candidate v1 is REJECTED: prototype-only argument deletion and name-only ctermsub declaration lacked required semantic authority. Nothing from that candidate was integrated. V2 must repair typed input/ABI evidence. Helper v2 now reaches some scoped nested proofs, but complete before/after validation is still pending.

Active jobs: main28679(provenance/test attribution), hammerhead47857(helper), easy-summer93784(interfaceV2), polite67276(parametric proof). All implementation candidates remain isolated. Full16starters/118cells/Watcom scope unchanged; no new acceptance.

Updated: 2026-11-17. This is the current issue index, not an acceptance report.
A worker's report alone does not close an issue. Each closure needs retained
before/after evidence at the affected execution boundary.

See [failure diagnostics](failure-diagnostics.md) for per-run reports and
[execution rules](agent-execution.md#failure-visibility) for mandatory visibility.
Full command output remains in ignored `.cache/agent-tool-output/`; those local
links are unavailable in a fresh clone unless the evidence is transferred.

| ID | Status | Problem and user impact | Owner / closure evidence |
| --- | --- | --- | --- |
| CMP-01 | Open; fix in progress | CMP16 call proof can produce a helper-only segment-preservation certificate, while later prefix consumers require authenticated callee effects. First-call isolated success does not establish full function closure. | IR invocation/call-preservation owners. Prove first and dependent calls, then validate the original 565-byte main. |
| CMP-02 | Open; diagnosis in progress | Scoped callee closure leaves selector/continuation obligations unresolved. Offered invocation-scope forwarding is a suspected missing link, not an accepted root cause. | IR scope consumers. Show consumed scope, discharged obligations and a complete caller result. |
| PERF-01 | Open | Ordinary CMP16 runs still time out at 120 seconds in the latest retained work. Instrumented source microbenchmarks do not prove a normal CLI speedup. | Recovery/proof owners. Same binary, settings and coherent build; record stage timing, deadline cause and validation. |
| CACHE-01 | Confirmed defect; removal/fix in progress | Speculative request census-artifact reuse returns the same mutable artifact. Mutation of summary materialized_count survives the next import. | Native import cache. Remove unsafe sharing or demonstrate isolation and current evidence; rerun the mutation oracle. |
| CACHE-02 | Fix reported; acceptance pending | Verdict recall after deadline previously survived a live executable-byte mutation for a declared scope with no coverage object. | Invocation-domain owner. Keep the byte-mutation regression and verify the final deployed cohort. |
| BUILD-01 | Bindings verified; behavior checks open | Parent matched all 51 semantic binaries to current source/config cache identities, and all three CLI binaries to their deployment manifest. These checks establish file correspondence, not semantic equivalence. | Native/CLI owners. Run actual workflows and retain their loaded identities; see r157-binding-audit.log and r157-cli-binding-verify.log. |
| BUILD-02 | Native test crash under investigation | Earlier CLI call-inventory crashes remain unattributed. After deployment, a new helper-consumption test also SIGSEGVs in native mode while passing from source. Untouched crash-site lines do not establish that the failure predates this work. | IR/native owner. Compare real-byte controls and exact failing cases; do not equate a mocked-test crash with ordinary CLI failure. |
| BUILD-03 | Deployment preflight review open | Current batch deployment helper overwrites native artifacts sequentially without rechecking source hashes or retaining rollback backups; its atomic-deployment claim is unsupported. Builder defaults also differ from the previously pinned directive description, requiring effective-flag verification. | Native deployment owner. Validate source/artifact/build receipts, preserve prior cohort and rollback, then run controlled source/native regressions. See current parent review before deployment. |
| BUILD-04 | Semantic batch completed; disk still constrained | GCC exhausted disk while writing temporary assembly. Retried semantic artifacts now cover all 51 targets and passed source/config binding checks; low free space still affects further work. | Build owner. Use supported -pipe for subsequent jobs, retain receipts/backups, and reclaim only completed own intermediates. Evidence: r157-enospc-cause.log and r157-gcc-pipe-support.log. |
| DIAG-01 | CLI group deployed (Cython 3.3.1); end-to-end run pending | Three CLI binaries rebuilt with Cython 3.3.1 and their backups match pinned per-module receipts (`.cache/devin-r156/cli-native/manifest.json`); the diagnostics helper remains interpreted. Native parser/class/helper checks passed, and 22 focused tests passed on the deployed cohort, with source-loader boundary fixtures. Actual ordinary CLI reporting is being verified through the full SIMPLE run after the semantic 3.3.1 cohort deploys. | CLI/full-case verifier. Keep missing producer fields explicit; helper calls and source-loaded fixtures alone do not prove native end-to-end reporting. |
| ACCEPT-01 | Fixed in toolchain; parent probes green | `full_program_accepted` now requires PASSED + FULL_PROGRAM scope + `ProofDischarge.UNCONDITIONAL`. Conditional/missing discharge keeps true scope but rejects acceptance (`proof_discharge` recorded). | Compiler toolchain acceptance. `test_complete_inventory_does_not_discharge_conditional_proof`, `test_missing_discharge_state_rejects_acceptance`; parent `test_parent_conditional_acceptance.py` green. |
| ACCEPT-02 | Fixed in toolchain; parent probe green | `run_suite`, runner and csmith exit codes, and rerun selection now require `full_program_accepted`, not outcome PASSED alone. | Compiler toolchain suite. `test_program_suite_rejects_successful_function_fixture`, `test_rerun_reexecutes_passed_but_unaccepted_rows`; parent `test_parent_program_suite_gate.py` green. |
| VALID-01 | Review needed | Existing helper-model validation compares normalized generated C against a name-selected model. That is not by itself binary semantic equivalence. | Validation owner. Audit provenance and mark conditional/model evidence explicitly; do not inflate coverage. |
| COV-01 | Not accepted | Historical 2/16 starter claims were withdrawn; no newly established full-program accepted count. Matrix remains 0/118 in current handoff. Split CMP16 is a diagnostic, not replacement acceptance. | Coverage plan. Complete all 16 starters, 118 case/profile pairs and final Watcom with full-program semantic evidence. |
| CMP-03 | Historical blocker; current status unverified | Round 75 reported return constants lost at collapsed goto labels. Later call-proof work does not establish that return preservation is fixed. | Structuring/return-chain owner. Recheck original function, required returns/calls and validation after recovery succeeds. |

## Evidence entry points

- Current semantic review and unresolved obligations:
  [parent review](../.cache/devin-r92/recovery/PARENT_REVIEW.md),
  [active semantic work log](../.cache/agent-tool-output/r150-first-call-fix.log).
- Mutable cache reproduction:
  [retained failing result](../.cache/agent-tool-output/r150-cache-mutation-result.log).
- Deadline/byte mutation:
  [failing probe](../.cache/agent-tool-output/r141-declared-byte-probe.log),
  [old-native control](../.cache/agent-tool-output/r141-old-native-counterexample.log),
  permanent test `tests/ir/test_invocation_domain_verdict_recall.py`.
- Conditional and scope acceptance:
  [conditional oracle](../.cache/devin-r91/coverage-scope/test_parent_conditional_acceptance.py),
  [suite-scope oracle](../.cache/devin-r91/coverage-scope/test_parent_program_suite_gate.py).
- Diagnostics implementation, focused test claims and broader native failures:
  [implementation log](../.cache/agent-tool-output/r153-diagnostics.log),
  [follow-up log](../.cache/agent-tool-output/r154-diagnostics-followup.log),
  [parent source regression, 22 passed](../.cache/agent-tool-output/r155-diagnostics-parent-test.log),
  [retained exit status](../.cache/agent-tool-output/r155-diagnostics-parent-test.exit),
  [integration review](../.cache/devin-r153/diagnostics/PARENT_REVIEW.md).

## Maintenance rule

When a new blocker, recurring failure or invalid acceptance claim is discovered,
add or update its row with observed behavior, confidence, owner and closure
evidence. Keep suspected causes separate from observed failures. Do not silently
erase resolved issues: record the fixing change and passing evidence, then archive
them when this index becomes unwieldy. A missing diagnostic field is itself visible
as missing; it is never inferred from a log substring or reported as success.

Parent evidence: [51 semantic bindings](../.cache/devin-r157/native-binding-audit.json), [CLI bindings](../.cache/agent-tool-output/r157-cli-binding-verify.log), [CLI backups](../.cache/agent-tool-output/r157-cli-backup-verified.log), [32 cache tests from source](../.cache/agent-tool-output/r157-cache-source-control.log). These do not establish a completed program round trip.

### Cython 3.3.0 miscompilation — upgrade in progress

Actual generated C omitted required attribute loads in native import-surface cache and replay code, passing NULL to iteration helpers. The full SIMPLE roundtrip also crashed with SIGSEGV; this is not limited to synthetic tests. Regenerating the inspected module with Cython 3.3.1 restored the missing load. The installed environment and `uv.lock` now use 3.3.1; all three dependency declarations require `Cython>=3.3.1,<4`.

The known 51-module semantic cohort and three CLI modules are being rebuilt. Closure requires deployment receipts, native regressions and a fresh full SIMPLE run; the compiler update alone is not semantic acceptance. The previous SIMPLE result remains `decompile_failed`, scope `unproven`, proof discharge `missing`. Evidence: `.cache/agent-tool-output/cython-verify-version.log`, `.cache/devin-r91/coverage-scope/native/roundtrip-v2/coverage-result.json`. Owners: main Devin `unmarred-bathroom` (semantic cohort), `polite-coyote` (dependency pin and CLI cohort).

Cython upgrade checkpoint: CLI3 source hashes, deployed binary hashes and 3.3.1 receipts independently matched (`r158-cli-binding-check.log`). Semantic batch built 50/51 but refused deployment after `decompiler_postprocess_stage` exhausted disk writing GCC assembly scratch; `-pipe` was absent in that batch. Main worker is retrying only the failed target using a separate temporary build location. Prior native files remain until verified deployment. Full SIMPLE rerun is queued with `easy-summer`, supervisor 91413; no new acceptance yet.

Post-upgrade control: native real-byte probe still crashes after the new deployment (exact affected cohort review remains open). Parent ran `probe_23f9` through the byte-exact source runner: rc0, first-callsite analysis1.5s,263 owned modules, zero native-shadow violations. This establishes source execution of that probe, not full closure: callee absent and invocation scope absent. Evidence: `.cache/agent-tool-output/r159-source-probe.log`, `.cache/devin-r158/source-probe-audit.json`. A same-probe native comparison is required before attributing the remaining crash.

**Deployment regression, parent verified:** the reported 60-module Cython3.3.1 installation is mixed. Canonical source/config audit found29 verified,30 mismatches and1 artifact outside the standard cache;29 mismatched deployed hashes exactly match the previously audited3.3.0 cohort. Thus remaining crashes cannot yet be attributed to3.3.1. Evidence: `.cache/devin-r158/native-binding-audit-331.json`, `r159-binding-diagnosis.log`. Fix selection by exact cache identity, not glob/mtime, before new compiler debugging. Separately, source full collection completed in48.6s with267 source modules: helper accepted, next call dependency_unproven, seven later callees incomplete; still no full-function acceptance.

**CMP16 producer evidence (r161):** source instrumentation found nonempty nested callsite sets and successful coverage gates, but zero produced proofs. Seven effect-closure observations all returned empty proof tuples; the rejected callee0x211d has four nested sites both with and without invocation scope. This locates the next investigation inside `_nested_callsite_proof_8616`, not after tuple attachment. Evidence `.cache/devin-r161/SEMANTIC-FINDING.md`; full logs/typed records alongside. No refusal was weakened and no semantic fix claimed.

**CMP16 nested helper gap (r162):** real-byte windows bind unresolved nested calls0x2123 and0x1f66 to helper0x26fa, already handled at top-level0x23f9. Other nested proof attempts return typed `dependency_missing`;0x2960 independently returns `target_mismatch`. See `.cache/devin-r162/SEMANTIC-FINDING.md`. The next repair must bind authenticated helper effects into nested proof contracts, not weaken dependency checks.

**Builder receipt fix verified (r162):** parent independently ran all11focused receipt/flag tests in private fixture directories:11passed19.36s,rc0. Executed builder hash matches current source. Evidence `r162-builder-isolated-tests.log`, `.cache/devin-r162/builder-tests-source-audit.json`. This closes the tested receipt identity/path/active-manifest regressions, not production cohort deployment or whole-program acceptance.

**Workaround for build queue (r163):** isolated worker `hammerhead-cupboard` (23284) is implementing the nested-helper proof fix in `.cache/devin-r163/nested-helper/`; production sources remain under main ownership. FullSIMPLEv3 result file is still absent; latest faulthandler log does not establish lock acquisition. Main build log currently shows the618738-line generated postprocess_calls C file, so build time must not be reported as decompilation time.

**Whole-SIMPLE source control (r164):** parent runs the unchanged acceptance path using private output and process-local source imports to bypass the production build queue. Original artifact/source hashes verified. Completed serial-worker audits show1226/1227owned source modules with zero shadows; first function is conditional, so no whole-program acceptance. Source bootstrap initially treated a script file as an import directory; its private hook now rejects non-directories. Audit filenames gained unique boot IDs to avoid PID-namespace collisions; earlier audits were preserved by content hash. Evidence `.cache/devin-r164/source-simple/`, `r164-source-simple-retry.log`.

### CMP16 call-input gate chain (r98, 2026-11-21)

**Position refusal eliminated:** the MSC 5.1 stack-probe prologue (`mov ax,0; call aNchkstk`, helper byte-pattern matched at 0x259a) refused every CALL position proof because the probe-consumption owner only ran in postprocess — after call-input lowering had already demanded one structured call per source CALL site. Fixed in commit 72be8d279: the structuring lowering sequence now ensures the callsite summary inventory and runs the probe lowerer before the CSI gate; the probe summary map backfills from the authoritative addr-keyed inventory via `ins_addr` tags. Evidence: PSP probe `inventory=21 consumed=['0x2123']` on main attempt 2; `position_unproven` gone for all 7 CMP16 functions (tests/lowering -k stack_probe: one pre-existing traversal-contract failure fixed by the zero-fact short-circuit; 3 remaining failures confirmed pre-existing via stash baseline).

**Remaining gate — unowned-sp (next frontier):** after the position gate passes, CSI refuses at `_has_unowned_sp`: exactly ONE unowned esp-lane reference per function (`inertia_esp` @ 0x10018, region=fn, category inertia_gp_register_state) inside the prologue push write pattern `CStatements[CAssignment(CVariable = CBinaryOp) ×3-4]` (rendered: `inertia_esp = (inertia_esp & 0xffff0000) | ((inertia_ebp & 0xffff) - 2) & 0xffff` = `push bp`). The esp-lane exemption needs an entry-SP capture, which is use-driven (observe requires len(captures)==1 AND uses) and never publishes for functions without entry-SP-projection returns — a designed deadlock for raw prologue pushes. POINT main passes this gate, so its pre-CSI lowering of `push bp` is the answer key for the next repair. Do not weaken the exemption; the fix belongs in the pass that owns prologue-push esp-lane writes (GP/stack materialization order before CSI).

**r96-98 salvage skip guards are moot:** `_collect_discard_salvages_8616` returns early under the (now dead) call-position refusal ("architectural call positions remain unproven"), so the typed discard-family skip infrastructure never executed for main. Keep the recording; the guards become reachable only when a discard survives with positions proven.

**Measurement notes:** BIND internals probe live (main bind 15.2-17.9s: 19 memo-miss reaching calls ~7.9s + remainder in zero-extension storage path); recover exact-source memo landed (`_RECOVER_BEFORE_MEMO_8616`). Suite lane main still ~130s and killed at the 120s budget mid-fallback; with the unowned-sp gate open, the first-validation failure family (call_interfaces ×21) collapses and the discard/fallback cycle should disappear with it.

### R99: unowned-sp gate opened; callee-effect frontier mapped (2026-11-21)

The GP-lowering owner now publishes a pinned typed record of its materialized replacement nodes (unioned across regenerations, bounded at 512) and the call-input unowned-SP gate exempts exactly the esp-lane observations inside those nodes. Zero unowned-sp refusals across the CMP16 suite run; the capture still cannot self-authorize from CSI's own plans (reorder rejected by the contract test). Probe-only functions return the consumed census (MATERIALIZED) instead of failing ENTRY_CAPTURE — without this, opening the gate regressed DPOIN01's roundtrip acceptance (array_pointer_writes decompile_failed; restored to passed scope=declared_function).

Next typed refusal: main@CMP16 first real call 0x2130 → callee_stack_effect_unproven. Root: helper bodies fail `_external_effect_call_deltas` with EXTERNAL_EFFECT because their inner chkstk call (0x259a: pop cx; sp-=ax; jmp cx — no RET, dynamic return) needs a detached per-callsite effect, and `authenticated_call_evidence_delta_8616` requires `stack_coordinates` on it. Discharge point: the parked STACK_ALLOCATION_UNPROVEN in `resolve_call_stack_allocation_8616` (its docstring names the missing owner; the owner exists now: binary-pattern registry + measured `stack_probe_allocation_size`). Needed artifact: a complete `IRCallStackEffect8616` carrying `stack_coordinates` for the aNchkstk contract (near frame 2 bytes, net = -allocation, no memory writes → all BP ranges preserved). Reproducer: `.cache/cmp16-body-probe.py` — prints `external_effect` for all six local callees on a fresh project in ~40s.

Lesson recorded: never call proving machinery from diagnostics probes — `prove_direct_callee_stack_effect_8616` at refusal time publishes IR artifacts mid-pipeline and regressed DPOIN01 acceptance.

### R100: aNchkstk trampoline contract landed (2026-11-21)

The byte-pattern contract is now first-class: `stack_probe_trampoline_proof_8616` (re-verified masked pattern, pattern-window boundary, honest typed-refusal coverage) feeds closed coordinates (near frame 2, purge = measured allocation, net = -allocation) and the complete probe effect (net = -allocation, all BP ranges preserved). Boundary-surface summaries measure the allocation from the exact IR `mov ax, N` (`_measured_probe_allocation_8616`, pure in (instruction, block) so every re-proof reproduces it). The helper-body chain advanced: `external_effect` is GONE on all six local callees (`.cache/cmp16-body-probe.py`).

Remaining boundary (next repair): `StackPointerSnapshots8616.observe` clears `register_offsets` at every CALL ("no general-register preservation follows from an SP-only effect"), so the epilogue `mov sp, bp` (cmp_i16 0x1fa6) loses SP → `stack_pointer_unknown` → body refuses. The aNchkstk pattern provably never writes bp (17 masked bytes), so the honest fix is threading the call's bp-preservation evidence into the snapshot clear: extend the `_external_effect_call_deltas_8616` overlay to carry bp preservation (from the effect fact's `bp_preservation`, with the probe contract publishing pattern-proven bp preservation), and have `observe`/`_transfer_block` keep the bp offset when the admitted call effect proves it. Trace: `.cache/cmp16-sp-trace.py` prints the exact loss point; `.cache/cmp16-dis.py` shows the epilogue.

Tests: semantics callee/coordinates/effects 112 passed; CSI 32; GP 57; POINT control passed scope=declared_function. Commits: GP-record gate (R99), trampoline contract (R100).

### R101: BP preservation threaded; main materializes all 21 sites (2026-11-21)

The call-proven BP preservation now flows end to end: the aNchkstk contract publishes `bp_preserved` (pattern re-verified on live bytes), `_bp_preserving_call_addrs_8616` collects callsites whose authenticated effect proves BP survives, and `_call_exit_state_8616` keeps the caller BP coordinate across the admitted boundary. All six CMP16 helper bodies close (`.cache/cmp16-body-probe.py`: complete=True ×6) and **main@0x211d materializes all 21 CALL sites** (`CSI materialized sites=21 plans=21`) — the campaign's first materialization. DPOIN01 advances through the same gates.

Single remaining gate for BOTH samples (identical typed refusal, so one repair serves both): "GP stack-restore facts were classified but none materialized" (layer=stack_lowering) — e.g. CMP16 cmp_i16 obligations ((0x1fa4-pop-si, 'si', (-6,-5)), (0x1fa4-pop-di, 'di', (-4,-3))); DPOIN01 sub_1f60 ((0x1f8f, 'si', (-8,-7)), (0x1f90, 'di', (-6,-5))). The classification is correct and enabled by the now-solvable state; the materializer refuses at `_snapshot_insertion_point_8616`: no `_GP_STACK_SAVE_ANCHOR_TAG_8616` anchor, and `_snapshot_insertion_candidates_8616` (scores statements by addresses strictly inside (save_addr, restore_addr]) finds no candidate — probe `instruction_addrs_from_node_8616` on the tree at that stage to see which statements lost their address tags (arg-materialized wrappers/esp-lane lowered pushes are the suspects). POINT control note: DPOIN01's verdict moved from roundtrip-conditional-pass to decompile_failed through this gate — the same repair restores it; do not suppress the classification (classified>0 ∧ materialized==0 fails loud by contract).

Tests: semantics 112 passed; alias stack_restore/callee selection 109 passed, 8 failed all confirmed pre-existing via stash baseline on the R100 commit.

### R102: epilogue rewrite drops ins_addr linkage (2026-11-21)

The stage-tree dump (GPR-tree probe, committed) pinpoints the stack-restore refusal: for cmp_i16 the epilogue addresses 8100-8104 (pop si/di, mov sp,bp, pop bp) appear in NO statement's deep address set — only `CReturn addrs=(8094, 8105)` survives. The epilogue rewrite (stack-memory lowering converting pops to local reads plus esp-lane writes) drops the ins_addr tags, so `_GpRestoreReplacer8616` finds nothing at the restore address (count=0, observed=()). Repair options, in layer order: (a) the stack-memory lowering preserves ins_addr tags on rewritten statements (statement identity is metadata, not injected semantics — rewrite boundary rules allow carrying tags); (b) the snapshot replacer additionally matches by the snapshot's stack offsets through the lowered local shape. Option (a) is the principled fix; start by finding which lowering creates the pop-replacement statements without tags (probe candidates: lower_x86_16_stack_memory_ssa_alias_artifact and its local-read materialization).

### R103 (partial): restore offsets live as body byte-locals (2026-11-21)

The offset-hit query (committed with the probe) shows the fact's stack offsets (-6,-5) present as bp-relative BYTE SimStackVariables in body statements (0x1f69-0x1f6b), not at the epilogue: the pop reloads are folded into body expressions over bp-relative byte views, and no word-recomposition shape survives for `matches_gp_restore_stack_bytes_8616`. Next probe: dump the consuming expression shape (the assignment/return expressions referencing those byte locals) directly from the offset-hit statements; then extend the matcher for that lowered shape (read-position guard required — the save side writes the same offsets).

### R104: dead-restore satisfaction landed; six of seven CMP16 functions validate (2026-11-21)

Dead pop reloads (callee-saved si/di never read after the epilogue) now satisfy the stack-restore contract instead of failing it: `_restore_reload_is_dead_8616` proves no read consumes the fact's stack bytes anywhere (all references are save-side writes). Suite evidence: 0 restore refusals; sub_1f60/1faa/2026/20a2/20ca/2103 = **conditional** (validating); only main@0x211d remains, refused at the call-context replay: 'Cannot reopen unproved call contexts (unowned_sp_use, refusal_count=21)' — the regenerated tree's esp nodes are not covered by the GP owner's pinned record (stale generation ids). Next repair: after the regeneration that precedes the call-stack-input replay, re-run the GP-lowering owner (or re-bind its record) so the exemption covers the new tree; then main validates and the <120s budget measurement follows.

### R105: GP record rebound per generation; POINT restored; main at invalid_binding (2026-11-21)

The GP owner now records every canonical esp-lane node present after its pass (its materializations plus renderings of its persisted proven facts), and the call-context replay re-runs the idempotent owner before re-applying the gate. Evidence: main's replay refusal moved from unowned_sp_use x21 to invalid_binding (collect passes 21/21); POINT control restored to passed scope=declared_function; six of seven CMP16 functions still validate conditional.

Remaining frontier for main: the wrapper-binding branch refuses (`CSI binding-valid=False sites=21`; outcome invalid_binding, raised as 'Proved call inputs were not materialized'). Prime suspect per code order: `_existing_binding_is_current`'s entry-tmp identity (`layout.marker.entry_tmp_id == entry.variable.tmp_id`) after regeneration renumbers temporaries while copied wrapper markers keep the old ids — and/or the structural sp-write comparison (`_same_c_expression` of the wrapper's pre/post writes against freshly built `_sp_write(entry, offset)`). Next probe must guard capture=None (an unguarded dereference in a prior diagnostic attempt was swallowed by an outer handler and produced no output); lesson: strings(1) cannot see Cython constant strings in these binaries — verify builds by behavior, not strings.

### R106/R108: invalid_binding root pinned; stale-capture repaired (2026-11-21)

Chain closed so far: marker reconstruction (replay + CSI entry) lets revalidate republish; the stale-capture repair (owner removes its dead publication, publishes fresh) makes the republish succeed. The authority-diff probe pins the final invalid_binding cause: after regeneration the probe site's structured call RETURNS (tree rebuilt from lifted facts) while the fresh codegen lost `_inertia_probe_consumed_callsites_8616`, so collect builds a plan for the probe site (0x2123 -> registered aNchkstk target 0x259a, frame 2, before=-2) that has no wrapper by design. Repair for R109: in collect, a site whose target is a registered stack-probe helper with a measured allocation counts as owner-consumed (mirror of the probe lowerer's removal contract; no wrapper required), or the consumed record is reconstructed beside the capture marker. Then main validates and the <120s budget measurement follows (post-CORE solve memo already landed: positions share one fixed-point solve).

### R109: regeneration-coherence repairs; two sub-refusals left with dumps (2026-11-21)

Landed (committed): owner-consumed probe sites in collect (registered probe target + measured allocation = the probe lowerer's removal contract, no wrapper required) and capture republish reusing the wrappers' entry_tmp_id when free. Evidence state: `capture=True wrappers=21 plans=21` holds at replay. Two sub-refusals remain, both with full probe dumps: (1) entry-tmp-neq marker=0 current=66 — temp 0 is occupied in the regenerated tree, so the preferred id was not free; repair options: free the stale binding of temp 0 (its old variable is dead in the new tree) or validate bindings by the capture assignment's position rather than tmp identity; (2) authority-neq for the probe site — a fresh plan for 0x2123 is still built in that call despite the owner-consumed guard (the guard's registry/condition needs a probe in that codegen context: verify project/arch reachability from the failing call's codegen and the prior-IR shape at that index). After both, main validates and the <120s measurement follows.

### R110: two fixes landed; two refined sub-refusals (2026-11-21)

Landed: the probe-allocation window scan (same-address IR rows skipped, mov ax,N accepted at call_addr-3) and binding currency by structure (tmp-identity veto relaxed; the sp-write structural comparison over the current entry is the proof). Remaining, with dumps: (1) sp-write-neq offset=-4 lhs=True rhs=False — one wrapper's pre-write RHS differs structurally after regeneration; next dump both expression shapes; (2) authority-neq — the probe-site plan is still built: the guard reads instruction.args[0] as CONST, but that call's target is proven through the direct-target binding path (non-constant operand); next dump args[0] plus the prior-row addresses at the guard, then read the target from the position proof instead of the operand.

### R111: unwrap and tmp-relax reverted by guard contracts (2026-11-21)

Both drift normalizations (unwrap-and-rematerialize; tmp-veto relaxation) broke the documented guard: a stale/forged wrapper capture identity must refuse (test_corrupted_context_refuses_before_consumer). Reverted (commits + revert); window-scan stays. Path forward: make the republished capture actually reuse the wrappers' recorded tmp id — probe which node/variable occupies temp 0 at the fresh publication (free the dead stale binding, or find why the regenerated tree binds temp 0). Evidence chain preserved: sp-write rhs shapes matched exactly except SimTemporaryVariable#0 vs #66.

### R112: wrapper identity drift is architecturally irrecoverable at the binding layer (2026-11-21)

Final root, with evidence: the regenerated tree binds temp 0 to a different live variable (one holder, with writers — the writer check correctly refused adoption), while the wrappers reference the old entry variable that no longer exists; the recorded identity points at someone else's storage. Re-materialization would repair it but the guard contract (forged/stale identity must refuse) forbids normalizing drifted identities — and no local criterion separates legitimate drift from forgery. Durable repair: persist the materialized call contexts into the lifted facts so regeneration rebuilds the wrappers whole with their identities (one owner, one identity across generations), instead of re-deriving capture identity per generation. This is the R113+ design item; until then main stays refused at invalid_binding after full materialization (all gates before it are open: probe consumption, GP record, trampoline contract, BP preservation, dead-restore satisfaction, marker reconstruction, stale-capture repair, owner-consumed probe sites, window-scan measurement).

### R113/R114: persistence breakthrough; generation-cycle economics (2026-11-21)

The publication-authenticated persistence landed: the CSI owner records every published context marker; a wrapper whose marker equals a record is authentic (drift included) and is unwrapped+rematerialized over the current capture, while a forged/stale edit still refuses (guard tests green, 32). With it, main@0x211d's invalid_binding is GONE — runs end at the suite timeout during validation, every semantic gate open. Also landed: the content-identity recovery memo (BIND 24s -> 13.9s).

Remaining for the <120s budget: each postprocess re-restructure mint a fresh codegen, whose capture republish renumbers temporaries under the just-rematerialized wrappers — one unwrap+rematerialize cycle per regeneration (~5-30s each; two full cycles observed per run). The durable fix is the full lifted-fact persistence of materialized contexts (stable identities across generations, no re-derivation); the economic fix is stopping the second re-restructure when the first rematerialization already validates. Evidence: endgame sequence 'materialized(21) -> binding-valid=False -> materialized(21) -> binding-valid=False' with PT preferred=66 occupied (the argument temporaries collide with the renumbered space each generation).

### R115: probe guard restored; wrapper call rewritten by a late pass (2026-11-21)

The post-authority probe-site guard is restored (the R111 revert had swept it away with the unwrap commit; plans=20 again). The endgame now reaches a NEW precisely-dumped state after the second 21/20 materialization: the tree's wrappers contain NO call — three CAssignment statements each, argc=0, result temporaries 80-86 ('BV layout-none stmts=3 shapes=(CAssignment,CAssignment,CAssignment) argc=0 result=8x'). Some pass rewrote the CFunctionCall inside the published contexts; the layout parser correctly refuses and collect cannot rebind. Next repair: identify that pass (suspects: call-return materialization / wide-call-output lowering / terminal-ax fallback rewriting calls into result assignments) and either stop it inside published contexts or teach the layout parser its shape. Budget note: two unwrap+remat cycles still consume ~30-60s; both the pass identification and the <120s measurement follow from it.

### R116: layout refusal pinned to argument-identity mismatch (2026-11-21)

The parser-checklist probe (committed) shows every structural check passes on the refused wrappers and the failure is exactly `_layout_arguments`' len check: the marker records ZERO argument temporaries while the wrapped call carries TWO arguments. The binding tag has a single writer (_materialize_context), so the wrapper came from a plan with an EMPTY arguments tuple, and the call's args were later restored to two (the replay's original-arguments restoration is the known mechanism for that shape). Next: dump plan construction at the second materialization — which call shape collect saw (restored args vs empty) — then either materialize the identities it actually publishes or stop the unwrap path from re-deriving plans over already-restored calls. After that main validates and the <120s measurement follows.

### R117: divergence pinned at materialization (2026-11-21)

Plan dumps (committed): every main plan materializes with argc=0 and call-nargs=0 — the structured calls carry NO arguments at materialization time; the argument-replay consumer later fills call.args with source-backed arguments (2), so the published marker (zero identities) and the wrapped call disagree permanently and the layout parser refuses. Owner analysis: the argument-replay consumer owns call arguments. Repair options: (a) the replay updates the published marker identities when it replays source-backed arguments (its owned surface, record extended); (b) materialization defers publishing contexts whose calls have no arguments yet; (c) the layout parser accepts source-backed arguments that match the plan's proven positions without marker identities (weakest — weakens the identity contract). Option (a) is the principled fix; then main validates and the <120s measurement follows.

### R117/R118: wrapper re-collect; main semantic-clean, budget-only (2026-11-21)

The replay re-collects its wrapper list after a rematerializing status check (the pre-collected nodes were detached by the authenticated-drift unwrap; layouts parsed stale markers). With it main@0x211d has ZERO semantic refusals: the suite run ends at 'Timed out after 122s' — six 21/20 materializations and sixty unwrap cycles consume the budget (each postprocess regeneration renumbers capture temporaries under the just-published contexts). POINT control: passed scope=declared_function. Remaining for the verdicts: cut the unwrap cycles (stabilize contexts across regenerations — the fact-persistence design item — or memoize the unwrap+rematerialize result per generation) and shave the 13.9s BIND window; two seconds alone would clear the user's 120s bar this run, so any single cut lands the measurement.

### R119: main budget map (semantic-clean, 122.7s vs 120s bar) — 2026-11-21

Per-generation probe deltas for main@0x211d (r118 run, .cache/sg-probe-times.txt), ranked: CORE 30.2s; BIND first-of-generation 13.8s (reaching 6.96s cold, 19 calls x 0.37s — the addr-memo hits on later generations, so this cost is paid once); PFX prepare-stack -> CSI materialize 12.7s (opaque — needs a sub-probe: plan position proofs vs capture prepare vs 20 context builds); TV collect -> CORE begin transitions 7-12s x5 (~40s total across the six regeneration rounds; this is the re-structure loop cost); CSE post-build -> PS call-stack-effects 8.5s; STEP baseline first collect 5.96s (honest — changed tree). Cheapest >=2.7s cuts, in risk order: (1) sub-probe and cut the 12.7s PFX->CSI window; (2) the 8.5s CSE->PS window (CSE zone has prior optimization history, r87-r90); (3) reduce regeneration rounds (stop re-structuring when the first rematerialization validates — the fact-persistence design item). Any one lands main under the user's 120s bar; the verdicts (word_comparisons, POINT out of decompile_failed) follow the first sub-120s run.

### R120: CSI exonerated; the 12.7s window is the pre-gate block (2026-11-21)

Phase probes (committed): CSI entry 0.00s, sites scan 0.00s, materialization collect 0.33/capture 0.32/post 0.01 — the gate costs ~1s per generation. The 12.7s PFX->CSI window belongs to the R98 pre-gate block (ensure_callsite_summary_inventory ×21 summaries + the fixed stack-probe lowerer walk). R121: time the block directly; suspect the summary inventory rebuild per attempt (verify the codegen-published inventory is being hit) and the probe lowerer's AST surface walk when nothing remains to consume. Any >=2.7s cut here lands main under 120s; verdicts follow.

### R121: pre-gate exonerated; segment-restore pass chain carries the 13s (2026-11-21)

PG probe: ensure 0.00 (inventory hits the published record), probe lowerer 0.00 — the R98 block is not the cost. Clean gap ranking with the noisy probes removed pins the 13.2s window on the seven segment passes between 'PFX prepare-stack' and the CSI gate (segment_stack_restore artifact, stack_register_restore artifact, carrier prune, pipeline segment state, function contract, function summary, stable ds/es linear dereferences). R122: wrap each in _timed_owner (they already sit in one sequence in the stage), then memoize/skip the heaviest on unchanged trees; any single >=2.7s cut lands main under the user's 120s bar and the verdicts follow.

### R122: per-pass segment timings (2026-11-21)

SEG probe (committed): for main's heavy generation — restore-art 0.52, reg-restore 0.71, carrier-prune 0.00, seg-state 5.42, fn-contract 0.04, fn-summary 0.23. apply_pipeline_segment_state is the dominant single pass (5.4s, a whole-tree state projection), reg-restore artifact second (0.7s); the numeric-return pass (unprobed due to a scope slip in the probe — the LIN/NR lines did not emit) likely carries the remaining ~6s of the 13.2s window. R123: memoize/skip apply_pipeline_segment_state on unchanged trees (largest, lowest-risk single cut); then re-measure main against the 120s bar and take the verdicts.

### R123: scoped segment-state memo safe but not the cut (2026-11-21)

The explicitly-scoped segment-state memo landed (68 segment_state tests passed; the default retained refresh keeps its fresh-attach contract via an explicit-scope flag). It does not cut the 5.4s heavy pass: that generation solves unique inputs (fresh artifact per regeneration), so the first solve is irreducible through this memo and the suite timeout stays 122s. Remaining >=2.7s targets: the numeric-return pass inside the continuation (still unprobed — the earlier probe slipped scope) and the 8.7s CSE->PS window; also consider skipping redundant seg-state applies when the codegen's retained artifact already matches the current inputs.

### R124: numeric-return exonerated (2026-11-21)

Scope-safe NR probe (committed): 0.00-0.33s per generation on main — not the window's carrier. Priced in the PFX->CSI window so far: SEG chain 6.4s (heavy), numeric 0.33, pre-gate 0.00, CSI ~1s; ~5s remain unaccounted inside the continuation body between the SEG print and the numeric-return owner. Remaining >=2.7s targets: wrap the continuation body sections, or take the 8.7s CSE->PS window (that zone has optimization history, r87-r90). Either single cut lands main under 120s.

### R125: continuation priced; 5.8s in the widening-evidence block (2026-11-21)

CT2/CT3/CP probes (committed): continuation head 0.00, ssa-tail 0.19, match+prep 0.00 (no reprepare); lower totals 7.3s heavy. ~5.8s sits between the CT2 print and CT3 start — _completed_widening_outputs plus the function-stage evidence record/assert sequence, once per generation. R126: wrap those two calls and memoize/batch the stage-evidence writes; that cut alone lands main under 120s, then the verdicts and the 118-cell plan follow.

### R126: evidence writes are the 7.5s (2026-11-21)

WE probe (committed): _completed_widening_outputs 0.00s; the stage-evidence sequence (drop x3 + record + assert) costs 3.79s per heavy generation, twice per run (~7.5s on main). The assert path re-observes source revisions through _registered_bodies_source_revision -> reobserve_function_source_revision (reconstructing exact-range boundaries / native inventories per call). R127: share/cache the reobserved revision inside one admission observation (fingerprints are already shared there) or cache the exact-range boundary per (addr, end) on the project — a single cut clears the 2.7s deficit several times over, landing main under 120s and opening the verdicts.

### R127: both revision-cache variants rejected by guard contracts (2026-11-21)

The per-admission revision cache (sharing reobserve results inside _StageOutputObservation) breaks two documented contracts: (1) the rewrite-production tests mutate inputs between calls inside one production scope and require fresh reobservation (stale-borrowing guard); (2) the suite-wide effect is a widening-consumption violation ('stack subview projection does not consume the current complete Widening artifact') — the observation lifetime exceeds what the docstring's 'one synchronous admission' claim suggests. A project-level boundary cache was not attempted (same lifetime hazard class). Both reverted; suite restored to the semantic-clean 'Timed out 122s' state (10 pre-existing selection failures on HEAD verified by clean .so baseline). Remaining >=2.7s targets: the CSE->PS window (8.7s, zone with r87-r90 history) and a producer-level cut of the stage-evidence reobservation (make reobserve itself cheaper — e.g. cache the loader-bytes read per source scope on the project, which no contract pins) — or the context fact-persistence design item that removes whole regeneration rounds.

### R128: the 9.1s CSE->PS window is the IR-artifact pickle digest (2026-11-21)

Timeline on the clean r127b run: CSE post-build -> STORE stored -> PS call-stack-effects spans 9.1s, and the only work between the probes is `_store_projection_on_project_8616` -> `_ir_artifact_digest_8616` (pickle of main's 79-block IR artifact). The r90 id-memo already collapses store+gate to ONE pickle per artifact object, so the full 9.1s is the single digest of one regeneration's artifact. Safe cuts, ranked: (1) replace the pickle codec with a recursive structural hash over the frozen dataclass fields (same value-determinism contract — verify the SSA-cache codec tests that rely on the pickle property first); (2) digest only the boundary source bytes + block/edge census (weaker identity — needs an explicit contract review); (3) skip storing fresh-projection digests until a second consumer asks (lazy digest) — halves nothing here since the memo already dedupes, but avoids the digest entirely for functions never re-checked. Option (1) is the principled cut and lands main under 120s several times over.

### R128: pickle digest replaced; CSE->PS window gone (2026-11-21)

Landed (committed): structural digest codec (9.1s pickle window removed — no longer in the top gaps), pattern-verified probe discharge in both effect and coordinate paths, guarded-allocation test updated to the R100-R104 contract (22 passed, new unrecognized-helper refusal parameter). Suite: timeout stays 122s; the updated top gaps are PFX->CSI 24.2s (grew from 12.7 — the same generation now absorbs time previously billed elsewhere; SEG chain + evidence reobservation inside) and materialized->binding-valid 17.6s (the unwrap-rematerialize cycle cost). Next cuts: producer-level cheapening of the stage-evidence reobservation (loader-bytes cache per source scope, not pinned by contracts) or reducing regeneration rounds (fact persistence) — the two named carry the remaining deficit several times over.

### R129: census cache landed; assert=9.8s is SSA resolution (2026-11-21)

Landed (committed): content-keyed exact-range census cache (bytes-hash key; manager boundaries re-derive; revision results never cached). The WE split probe re-pins the evidence cost: drop 0.00, record 1.19, assert 9.79 — the native admission re-resolves the SSA artifact per prerequisite stage (five per assert). R130: profile registered_function_ssa_artifact_8616 (likely a full SSA digest/comparison per resolution) and memoize it on the SSA artifact object exactly like the r90 IR-digest memo — that ~10s cut lands main under 120s several times over; then the verdicts and the 118-cell plan.

### R130: body-digest memo landed; assert 9.8 -> 4.1s (2026-11-21)

Landed (committed): the pinned body-digest memo collapses the native admission's five per-stage SSA re-resolutions to one digest per registered object (WE assert block 9.79s -> 4.10s on heavy generations; drop 0.00, record 0.60). The suite run still reaches the 122s timeout: with the CSE window gone and assert halved, the remaining carriers are CORE ~30s, the PFX->CSI window (SEG chain + the residual 4s admission), the materialized->binding unwrap cycle (~17s), and the regeneration rounds themselves. Any further single cut (unwrap-cycle memoization per generation, or CSE internals) lands main under 120s; then the verdicts and the 118-cell plan.

### R131: final budget atlas; the round count is the carrier (2026-11-21)

The r130 run's top gaps: CORE 29.5s; **TV full-collect -> CORE begin 12.5+10.4+8.5+7.4 = ~38s across four restructure rounds** (the regeneration preamble between validation collects — each round re-runs the full angr core); BIND 13.7s (reaching 6.8 cold + ~7s condition updates); PFX->CSI 12.5s (SEG chain + the residual 4.1s admission); materialized->binding unwrap cycle 8.0s. The unwrap cycle cannot be shortened by identity rewrite: R112 proved the wrappers' recorded tmp id is occupied by a DIFFERENT live variable in the regenerated tree, so a tmp-keyed substitution would touch foreign nodes, and whole-marker renormalization is forbidden by the forged-identity guard. The round count itself is the only cut that removes ~38s — that is the fact-persistence design item (contexts rebuilt whole with stable identities across generations), plus the retry policy that schedules the rounds. With the arc's semantic work complete and every zone priced, the <120s bar and the verdicts are one design item away; the 118-cell matrix remains 0/118.

### R132: budget ownership corrected — heads vs main; main's opaque tail (2026-11-21)

Case chronology (r130): the six heads run 12:12:07-12:14:47 (~27s each, ~160s total) but they are OUTSIDE main's budget (the suite's timeout is per-function; the heads finish conditional without timing out). main runs 12:14:53 until killed at 122s. Within main's probes: intake ~6s, CORE 29.5, BIND 13.7, PFX->CSI 12.5, six CSI materializations with unwrap cycles (~8s each visible), and — the newly identified opaque tail — ~42s from the last materialization probe (wall 989010.6) to the kill (989052) with NO probes: the postprocess/validation stretch of main. R133: probe the postprocess loop iterations for fn=0x211d specifically (pass begin/end with function address) to price that 42s — it is the largest unmapped zone left inside main's own budget; fact-persistence remains the structural item for the unwrap cycles, and the heads' 160s is a separate (suite-throughput) concern, not the user's per-function bar.

### R133: main's tail mapped — postprocess re-structuring rounds to the kill (2026-11-21)

The 33s tail after the last materialization is NOT unmapped: it is postprocess re-structuring rounds iterating until the timeout — per round: TV baseline collect 4.1s, STEP baseline -> codegen grouping 4.8s, FP -> validation boundary 4.6s, CSE post-build -> indexed alias evidence 5.3s, segment_state -> fn_contract 3.2s. No DR (discard) fires, so the rounds are the normal pass->validate->re-baseline loop of the postprocess stage: something in each round reports changed (the materialization's own tree changes?) or the round-boundary validation refuses, restarting the baseline. R134: probe the round boundary for fn=0x211d — which pass reports changed after the materialization round, and which check between FP end and STEP baseline triggers the re-baseline (the TV full-collect there costs 4.1s per round). Stopping ONE unnecessary round (~15-25s) clears the user's 120s bar outright; the verdicts and the 118-cell plan follow.

### R134: the rounds are CLI decompile attempts; attempt 1's verdict is the unmapped gate (2026-11-21)

The postprocess stage has no internal round loop — the re-baseline rounds after the materialization are SEPARATE CLI decompile attempts (each begins with the structuring stage's STEP baseline): attempt 1 materializes 21/20, runs its passes, then its exit validation (the 4.1s TV collect at the attempt boundary) fails to accept, and the serial runner starts attempt 2, 3... until the 122s per-function budget kills the case. So the user's <120s bar has TWO remaining gates: (a) WHY attempt 1's whole-tail validation does not accept the materialized tree (no probe dumps that verdict — the final 'validation=failed' is only the timeout's); (b) the retry policy that keeps re-attempting instead of returning the conditional result. R135: dump the per-attempt validation verdict for fn=0x211d (probe at the attempt boundary — the same TV collect surface), compare its semantic_failures against the six validating heads; if it is the same call_interfaces family the position proof chain has one more consumer to satisfy; if it accepts, the retry policy is the sole barrier and one policy-aware stop lands main under 120s with the verdicts.

### R135: rounds identified as PRIME re-primes; the slice-recovery lane is separate (2026-11-21)

Two nested retry lanes are now distinguished: the CLI bounded slice recovery (lean/full-no-refs/full-with-refs, each preceded by its own CORE begin — those are the seven function starts, one per function) and the POSTPROCESS PRIME re-prime (structure stage re-runs WITHOUT a new CORE begin — main's six CSI materializations ride six PRIME restarts; the PRIME lowering-replay/end probes are already in the timeline). So attempt 1's exit verdict rides the PRIME boundary, not the slice boundary. R136: dump the PRIME trigger for fn=0x211d — the condition in the postprocess stage that decides to re-prime instead of finishing (pass changed-flags vs the whole-tail validation verdict at that boundary; the TV collect right before each STEP baseline is that validation, 4.1s per round). If the re-prime is driven by a pass reporting changed=True that is idempotent-when-clean (e.g. the materialization's own wrappers), making that pass stable-on-second-run stops the cycle outright — main lands under 120s with the verdicts, and the 118-cell plan starts.

### Speed reset (user directive, 2026-11-21): breadth-first over single-function perfecting

The days-long single-function (main@0x211d) <120s chase is timeboxed: the cap is hardcoded in the case builder (stage_timeout<=120 validates) — it IS the user's rule in the harness. Speed measures adopted: (1) full 16-starter sweep running detached (setsid; earlier attempt died under foreign host load — clang x4, load 20); (2) otel spans via INERTIA_OTEL_SPAN_FILE for one-shot profiling instead of probe->rebuild->rerun cycles (note: the jsonl is written only at process end, so killed per-function workers leave no file — use single-process direct runs); (3) micro-probes are suspended; main gets at most 1-2 decisive attempts (BIND 13.7s window and the remaining ~34s unaccounted are the last two candidates) while the sweep determines the real matrix state after the semantic arc.

### Breadth sweep restart (2026-11-21, supervised per-case)

The detached full sweep died silently twice after case-000 (process-group reaping between session turns; host under foreign load 20-30 from clang/rustc). Switched to supervised per-case invocations: case-001 (array_pointer_writes, standard lane) — outcome timed_out at 141s BUT its first function 0x10314 shows attempt=decompiled validation=passed (a passed validation on the standard lane — contrast with the declared lane), then two validation_failed helpers. Remaining cases run in a session background loop; tools/dev/matrix_state_from_sweep.py (committed) maps finished case receipts onto the 40-cell matrix (cells x profiles = the 118) for acceptance batching.

### Matrix state after the semantic arc — supervised 16-starter sweep (2026-11-21)

Receipts: 14/16 first-manifest cases (csmith lanes not admitted here). Case-level: 0 passed (9 timed_out, 5 decompile_failed) — but the per-function picture inverts the plan's standing assumption: NINE functions across 7 different constructs validate attempt=decompiled validation=passed on the STANDARD lane (bitfield_neighbors x2, compare16, function_pointers x2, multidim_alias, pointer_memory, simple_control, struct_value_abi) — the semantic arc generalizes beyond CMP16. The uniform remaining blocker: one-to-three functions per case end attempt=validation_failed validation=uncollected after consuming the per-function 120s cap (case totals 90-141s). Batch priority (highest leverage first): (1) the shared per-function time sink — same class as main@0x211d: PRIME/re-baseline rounds + angr CORE ~30s; ONE structural cut (fact-persistence or retry-stop) likely unblocks every case at once; (2) per-case declared inputs (only compare16 has one) to lift the declared-lane cases; (3) cell-level acceptance via tools/dev/matrix_state_from_sweep.py once any case passes whole.

### Blocker re-ranking + crash fix landed (2026-11-21)

The sweep-time classification was wrong about the dominant blocker: it is NOT the per-function time sink — failing functions die in 2-3s. The real ranking: (1) 'native entry scoped CFG is unproved' entry_ambiguous x~19 across CMP16/MDALIAS/SIMPLE/BITNBR — switch-carrying helpers with MULTIPLE callers; the raise is pinned by tests/ir/test_universal_entry_before_scope.py as the documented contract, so the fix is a design item (multi-premise scoped view: bind all proven caller premises, close the terminal if its targets fall within the union of their return words) OR per-case declared inputs (admission path bypasses pending-native-entry entirely). (2) A real crash bug — the stack-reference shim rejected angr's composite tuple offsets ('Decompiler did not produce code', sub_1009f-class helpers in 4 cases) — FIXED (committed twice: the gate first passed None through too, narrowing to tuples restored the 32 pinned tests). Verified on multidim_alias rerun: TypeError gone, validation-passed count 1 -> 2 (sub_102ce newly passes); remaining 3 blockers all entry_ambiguous. Next: capture declared inputs per case (capture_real16_entry via the gdb-dosbox build + kvikdos, recipes in memory) — the mechanical path to the first whole-passed case; or the multi-premise scoped-view design item for the standard lane.

### Selector-window root closed: evidence-bound, not a bug (2026-11-21)

The entry_ambiguous x19 blocker is now fully explained at the arithmetic level. The selector-invariant (invariant_relative_destination) enumerates every CS whose 64K window can fetch the head; min-cs gives base ~= head-65520, so head sits near the window top and next+displacement wraps past 0xFFFF for cs=min while not wrapping for cs=max -> endpoints differ -> SELECTOR_DEPENDENT. Worked example (sub_10037, jmp 0x1053 -> 0x1082, disp 0x2D): cs=6 -> linear 130; cs=4101 -> linear 65666. The hypothetical is faithful 8086 semantics: under CS=6 control genuinely goes to 130. For a statically-loaded relocatable image the actual CS is a RUNTIME fact the image alone cannot prove — hence the declared lane's discharge (declared_selector_invariant with the captured load segment) and the standard lane's honest refusal. The failing heads are all plain intra-function direct jumps (0x1053/0x107f/0x10ac/0x10b8 disassembled: EB xx) — every short jump with displacement large enough to wrap at the low endpoint misclassifies as a selector window WITHOUT runtime CS evidence. Sound unblocks, ranked: (1) per-case declared inputs (runtime CS from capture; the declared lane already discharges these pending terminals); (2) multi-premise scoped view — the caller premise carries the caller's return CS, which resolves the callee's selector windows through the R98 caller-relative closure machinery (design item). The standard lane cannot be fixed without one of these without weakening the evidence contract.

### MDALIAS declared-input regen: trace breakthrough, partial (2026-11-21)

The libdosbox build_gdb dosbox has a per-instruction tracer (DOSBOX_TRACE_INSN_EXEC/FILE/LIMIT env) that captures full register+segment state per instruction WITHOUT gdb — the Nov-20 gdb-Loader route is dead (the dosbox-staging build with the working symbols was replaced; build_gdb's custom_init_entrypoint breakpoint resolves at custom.cpp:1257 but never fires despite the hook executing). Extracted and saved (.cache/mdalias-native-regen/trace-entry-states.json + README.md): load_segment=0x1a3; exact entry states for initial(02ce), main(0088, SP=09c2 SS=0221 AX=090d CX=000f DX=0014), callee_10(0010), callee_37(0037); the startup push/call sequence (push [0xda]/[0xd8]/[0xd6]; call at 0x35b, return 0x35e). Remaining for the declared JSON: (1) memory-read of the four stack words (DOSBOX_MEMWATCH printed no init line — one look; values inferable but evidence must be read); (2) callee return words from the trace's call sites; (3) the program/environment manifest (initial 1MB memory + capture.json — the heavy part; candidates: one focused gdb-breakpoint debug, or kvikdos --hlt-dump/--call-near guest-memory harness); (4) adapt cmp16 authenticate.py (MAIN_OFFSET=0x88, NEXT=0x2ce, callee ranges 0x10..0x37..0x88).

### MDALIAS declared input BUILT and VALIDATED (2026-11-21 late)

The full declared JSON (.cache/declared-mdalias-msc51-main.json) is written and passes read_declared_real16_input_8616 — assembled from: trace-derived entry registers (initial/main/callee_10/callee_37), DOSBOX_ARGDUMP memory-read stack words (main: ret=035E argc=0001 argv=09CA envp=09DE; callee_10 ret=012A; callee_37 ret=0186), the loader-site 1MB gdb dump (breakpoint at dos_execute.cpp:730 — name arrives WITHOUT the .EXE extension — aligned to trace entry state), and convert_capture for the environment manifest. Builder: .cache/mdalias-native-regen/build_declared.py (capture ABI: lowercase segments incl fs/gs, dword register names, stamped identities+memory hash).

Case result with --real16-declared-input: the declared lane is now ACTIVE — callee_37 (0x1a67) lands attempt=fallback validation=conditional (same status as the six passing CMP16 heads), and main (0x1ab8) reaches the scoped CFG with a NEW typed refusal: 'declared entry scoped CFG is unproved: application_empty — the retained proof admitted no edge for the scope to carry; jump_refusals: reachable call at 0x1b57 (module 0x127, the callee_10 call site) lacks a bound preservation proof (entry_jump_domain_call_on_path)'. This is the same call-preservation family the CMP16 arc solved for its callees (R98-R128 machinery: trampoline contract + BP-preservation + body-proofs). Next: run the same consumption for MDALIAS's helper pair — the declared callee entries exist; the on-path call at 0x127 needs its bound preservation proof to close over callee_10's body (which itself starts with the aNchkstk trampoline call — the contract that already landed).

### MDALIAS declared lane: chkstk entry experiment + scan bug (2026-11-21 night)

Added the trampoline as a fourth declared entry (entry state captured: 0x1f46, ret=0x91, AX=0x3c allocation) and re-ran the case: main still refuses APPLICATION_EMPTY (the CALLEE_MISSING obligation is evaluated against the pipeline's premise-guarded surface, not the bare probe — the bare probe is unrepresentative, as the same probe against the WORKING cmp16 input refuses even earlier with DECLARED_AUTHORITY_STALE 'supplied root surface mismatch'). Side effect of declaring the trampoline: 0x1f46 becomes a SELECTED function and crashes the ranked-recovery interrupt scan — real typed-surface defect: inertia/lowering/analysis_helpers.py:1708 `_InterruptCallScan8616.scan` does `block_sizes.get(block_addr)` and the trampoline's block graph yields a non-int block_addr (TypeError: an integer is required). Next: (a) fix the scan to refuse (or key-skip) non-int block addresses; (b) do NOT declare the trampoline — instead find how the cmp16 REAL run discharges its nested trampoline call (cmp16 declared JSON has no trampoline entry yet main's scoped CFG carries: check the `universal` snapshots path / `_resolve_universal_callee_8616` / scoped_calls records for the registered-probe contract), and mirror that for MDALIAS.

**MDALIAS declared lane — trampoline discharge landed (r207–r218, 2026-11-22):** User directive "выкидывать вызов aNchkstk" executed: chkstk entry removed from `.cache/declared-mdalias-msc51-main.json` (3 entries: main/callee_10/callee_37). Typed refusal chain surfaced by carrying `selector_obligations` in the scoped-CFG raise (declared_entry_pipeline): main@0x1ab8 refused by exactly one `callee_missing@0x1abe→0x1f46` (probe trampoline call; bytes IDENTICAL to cmp16's 0x259a template — not a pattern issue). Debug loop (file-logging inside `_resolve_callsite`/`collect`, clean-worker stderr is deleted with its tempdir) pinned the mechanism: `ScopedSelectorCollection8616.collect()` DID select the trampoline callsite and `collect_entry_domain_call_preservations_8616` DID produce a complete helper record (`helper=True failure=None callee=False`), but the accept loop rejected it because `record.required_scope is None` — helper records are UNIVERSAL evidence with no invocation-scoped chain. Fix: accept-loop admits complete universal helper records (callee None + helper_evidence + selector_projection None + complete), and `_resolve_callsite` consumes them (preserved_registers_for(None) → SEGMENT_REGISTERS) instead of raising CALLEE_MISSING. After the fix, obligations moved past the trampoline: `fetch_out_of_window@0x1b5a cs_unbound` + `callee_missing(no closed boundary)` — next layer under investigation (per-callsite preserved-set logging r218). Build lesson: ad-hoc `cython -3 file.py` loses the package module name — always build via cythonize with the full dotted module name (see /tmp/proper_build.py; the project's own DIRECTIVES: language_level 3, annotation_typing False, binding True, infer_types False). cmp16 control: 0x211d main timed out at 116s (grind after same family refusal, obligations unknown — raise never reached); 6 callees all conditional.

**MDALIAS declared lane — Phase-A callee-record gate (r219–r229, 2026-11-22, commit 4da8800e0):** The trampoline discharge (commit b5ca632cd follow-up) is complete and evidenced: accept-loop takes complete universal helper records (all three callers' probe records show helper=True complete=True failure=None), `_resolve_callsite` consumes them, and the selector obligations moved past 0x1abe for the first time. Ordering contract preserved: non-declared targets keep surface-first exactly (attach failures verified pre-existing on fa9b4397a with identical sets — 6 attach + 17 selector files; the 6 deadline-test failures were a stale mock, now fixed to the collector contract: records, declares_target, idempotent collect). Remaining gate for main@0x1ab8, now precisely typed by the accept-loop evidence: declared callee records for targets that themselves contain probe calls come back `failure=entry_domain_call_callee_incomplete, callee=False, complete=False` — the callee-side segment-effect closure inside `collect_entry_domain_call_preservations_8616` must consume the callee's OWN internal probe call (declared_call_consumptions machinery) before a complete caller-side record can exist. Secondary: the trampoline head 0x1f46 still enqueues into `_walk_surfaces` discovered-callee induction (obligation callee_missing 'no closed boundary' @ head 0x1f46) — helper-discharged callsites should not induce the helper body. Next session: (1) callee-side probe consumption inside the entry-domain closure; (2) skip discovered-induction for helper-discharged targets; (3) then main should reach PROVEN_CONDITIONAL → first whole-case pass.

**MDALIAS declared lane — callee-side probe consumption landed (r230–r237, 2026-11-22, commit 77ee8c62a):** `_callee_effect_closure_8616` now classifies probe callsites by their byte-proven template (probe_call_retentions: SEGMENT_REGISTERS per instruction address, threaded through build_x86_16_segment_state_artifact → solve → block transfer; probe sites skip the nested-proof loop), and `_walk_surfaces` skips discovered induction for boundary-less byte-proven probe targets (the 0x1f46 'no closed boundary' obligation is gone). Evidence: main@0x1ab8 passes the ENTIRE declared lane for the first time — obligations cleared, scoped CFG carries, angr clinic/callsite_maker/structuring run. Remaining blocker is the 120s per-function budget split: invariant deadline 35s → proof refuses (deadline_exceeded ×3); 60s → proof completes but downstream reaches 'alias stage_not_produced' at ~115s; per-worker collection itself is only ~4.5s. Same wall as cmp16 main 0x211d (~116s). Build note: the classified-count genexpr with a captured mapping crashed (SIGSEGV in _Py_IsImmortal) — replaced with an explicit loop. Next levers: (a) cut the ~24s pre-angr hydration/census window; (b) profile the invariant's census/induction (62-block decode) for the real 40–55s consumer; (c) or a user decision on the per-function budget for declared-lane mains.

**Declared-lane alias stage gate — contract constraint found (r238–r239, 2026-11-22):** Publishing the declared entry's raw IR artifact (commit e6f60d9f1, reverted in e9a4ddfbc) clears the alias `stage_not_produced` refusal and main@0x1ab8 passes the alias consumer — but it violates two PINNED contracts (test_declared_entry_pipeline_attach: 'attaches declared leaf without startup or publication'; registry must stay NOT_REGISTERED) and the 'scoped evidence, never a published artifact' design. Correct next direction: extend `_unrecorded_stage_readiness_8616` (function_readiness.py) with a declared-lane IR-authority route that consults the RETAINED pipeline (the bundle lives on `codegen._inertia_declared_entry_pipeline_8616`, not the project — needs a project-level typed retention or a readiness hook passed the codegen), honoring 'orchestration evidence only' (declared_entry_pipeline_requested_8616's docstring). With the publication revert, main's failure state is: alias stage_not_produced at ~108s (45s invariant deadline) OR timeout ~127s when the (reverted) publication let it run deeper — i.e. the case now needs BOTH the alias-authority design item AND ~10-15s of budget recovery (levers: ~24s pre-angr hydration window; invariant census) to fit the strict 120s cap.

**Declared-lane record gate — scoped coverage completeness (r240–r248, 2026-11-22, commit f84c755d7):** IR-authority readiness landed without publication (project-typed intake slot + `_unrecorded_stage_readiness_8616` recognition; registry untouched per pinned contracts) and the !(shift) zero-test render is fixed (explicit CmpEQ 0, pinned test). Direct closure instrumentation pinned the REAL remaining gate for main@0x1ab8: callee closures now COMPLETE under probe consumption (`closure callee=0x1a40 cov_complete=True probes=1 nested=0 failure=None state_fail=0` — the 77ee8c62a machinery works), but the caller-side SCOPED records still refuse with `entry_domain_call_callee_incomplete`: the scoped record's `coverage.complete_for(callee_scope)` fails (later closure attempts log `failure=coverage_incomplete`) — the scoped coverage of a declared callee does not authenticate the caller-offered scope in the record collection route. Next: log `coverage.invocation_scope` vs the offered `callee_scope` identity inside `_resolved_raw_callee_scope_8616`/`_callee_route_8616` for the chain-bound declared route and fix the scope binding at its owner. Operational lesson (root-caused r208+r243 crashes): editing any production source or rebuilding .so during a live case run changes the cache-source digest and crashes every subsequent worker with 'stale scalar interface producer generation' — builds and runs must never overlap.

**Declared-lane record route — residual gate after census dedup (r249–r253, 2026-11-22, commit bae65be58):** The census-charge dedup (surface-keyed, once per traversal) eliminated the budget exhaustion: closure instrumentation now logs ZERO closure failures — every callee closure completes (probe consumption + scoped states prove). Yet main@0x1ab8's scoped records still come back `entry_domain_call_callee_incomplete` with `call_preservations=()`: the refusal happens in the RECORD ROUTE — `_resolved_raw_callee_scope_8616`/`_callee_route_8616` chain-bound deferred-declared branch refuses BEFORE closure construction (in the caller's worker the callees were never prepared as declared pipelines; the deferred declared binding must derive the callee's domain through the construction-target machinery). Next diagnostic: log the route outcome (`_RawCalleeRoute8616` verdict + `_pending_declared_binding_8616` state) per candidate in the record collection; the fix belongs in the deferred-declared scope derivation for callee entries inside a caller worker. All landed this round: IR-authority readiness without publication (f84c755d7), !(shift)→CmpEQ 0 render + pinned test (f84c755d7), idempotent census charge (bae65be58).

**Declared-lane record route — full causal chain closed (r254–r256, 2026-11-22):** Per-candidate route instrumentation on main@0x1ab8's collection: (1) declared callees' UNIVERSAL closures prove perfectly (16× callee_10, 3× callee_37: fresh=True cs=True — probe consumption + census dedup working); (2) the deferred route then RE-BINDS at COMPLETE phase and refuses EVERY time with `failure=selector_window_unproved` (16+3 occurrences) → route REFUSED → records `callee_incomplete`; (3) the trampoline candidate 0x1f46 refuses its scoped closure (jmp-cx tail — expected) and its helper rescue never logs (record path returns before the rescue wrapper). ROOT: the re-bind's selector-window discharge needs `_caller_invocation_premise_8616(project, MAIN, ...)` → `_declared_function_premise_8616` → `prove_fresh_real16_declared_function_entry_domain_8616` for MAIN — but MAIN is the ACTIVE pending construction (its records are what the collector is assembling) — the active domain-stack cycle guard refuses (by design; "pending declared constructions ... never create cached verdicts"). This is a genuine design junction: the root-declared caller cannot re-derive its own premise inside its record collection. Sound directions: (a) discharge the deferred re-bind's selector window from the caller's DECLARED SEED CS (admission spec's runtime cs — the same authority the invariant seed uses) instead of a full fresh domain — needs a typed seed-premise leg in the binding contract; (b) or let the RECORD_POOL second pass retry with the assembled pool once the root's domain exists. Both need the binding owner's contract read first (semantics/direct_near_call_target_binding). All instrumentation stripped; attach tests at the 6 pre-existing.

**Deferred re-bind — cycle closed to the pool (r257–r259, 2026-11-22):** Anchored premise instrumentation (the r257 un-anchored patch had landed on a non-unique twin block — always anchor by unique context): `_caller_invocation_premise_8616(MAIN)` runs 19× with source=True, enters the declared branch every time, and `_declared_function_premise_8616` returns None on EVERY call (2× per callsite: re-bind + pass-2 retry). Mechanism: the fresh domain proof for MAIN inside the collector receives the pass-2 pool = the FIRST-PASS records, which are themselves refused (callee_incomplete) — the domain's own call-effect consumption fails on refused records → domain None → binding selector_window_unproved → route REFUSED. The cycle is structural: complete records need the caller domain; the caller domain needs complete records. The DESIGNED escape is the binding owner's `selector_binding: DeclaredSelectorCallsite8616` leg ("may discharge only the selector-window obligation ... conflicts with any full-invocation authorization") — but `selector_callsite_8616` requires a PROVEN_CONDITIONAL scope, which MAIN's in-flight invariant cannot supply mid-collection. The sound completion is a SEED variant of that leg: a typed projection from the declared ADMISSION spec (runtime entry_segment CS — the same authority the invariant seed and the byte-verified declaration carry), authenticated by the binding producer against the exact project/block/instruction/coordinates triple, discharging ONLY the selector window. Implementation sketch: new typed carrier (e.g. DeclaredSeedSelectorWindow8616(admission, callsite, target)) accepted by prove_direct_near_call_target_binding_at_coordinates_8616 alongside selector_binding with identical authentication and conflict rules; fed from _bind_direct_call_target_8616's deferred COMPLETE-phase leg when the caller has a declared admission and the premise resolution is root-active. Pinned tests to update: semantics binding tests + the attach six. Tests at pre-existing baseline (6 attach; coordinates 52 pass).

**Seed selector-window leg LANDED — records complete (r260–r267, 2026-11-22, commit 937a39444):** The deferred re-bind's structural cycle is discharged: `DeclaredSeedSelectorWindow8616` (admission's byte-verified runtime entry CS) is a third authorization in the binding contract (conflicts with invocation/selector_binding exactly as they conflict; completeness + replay reconciliation extended; fed from `_bind_direct_call_target_8616`'s premise leg when the root declared caller cannot derive its own premise), and the callee dependency census accepts probe-retained callsites (SegmentStateArtifact now retains `probe_call_retentions`). Evidence: main@0x1ab8's scoped records build COMPLETE (callee=True failure=None for callee_10/callee_37; trampoline helper records complete); APPLICATION_EMPTY and both standing obligations are GONE. Main now only exceeds the 120s budget — pass profile (INERTIA_DEBUG_PASS_TIMES, r269): ~93s of accounted passes dominated by FIVE angr CORE rounds (~38.7s total: 24.9+3.9+3.9+3.8+2.1), BIND internals 10.3s, array_expression_matching 6.0s, structuring_codegen ~8s across rounds, canonical_for_loop_recovery 5.6s, call_stack_effect_semantics 5.5s. The regeneration rounds are the known context-fact-persistence design item; the budget campaign should start there. callee_37's remaining gcc line (171:151) persists in its fallback-lane payload — the !-render source there is a different site than wide_stack predicates (next: locate which producer renders that `!(...)`).

**Budget campaign — corrected measurements (r270, 2026-11-22):** Per-process CORE attribution (pid+func in the pass log) kills the 'five regeneration rounds' hypothesis: main@0x1ab8 runs ONE angr core (26.4s); the other four COREs were callee_37's three-attempt ladder (3.5s each) and callee_10 (2.1s). Main's remaining 7s gap against named targets: BIND internals 10.2s (reaching-calls=13, reaching-sec=5.1 — the ledger stub binding's reaching analysis), canonical_for_loop_recovery 5.4s changed=False, array_expression_matching 5.5s changed=False. Next levers, in order of expected yield: (1) skip-or-memoize the two no-change passes when their input tree digest is unchanged; (2) memoize per-callsite reaching results in BIND internals (13 identical-shape calls to two callees); (3) the tail-validation full-collect (1.09s) and codegen rounds are already small. Note callee_37's ladder: declared → fallback → retry — three full CORE+validation cycles within its own budget; collapsing its declared-refusal retry saves suite wall time but not its per-function budget.
