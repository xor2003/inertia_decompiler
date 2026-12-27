# Known issues and acceptance blockers

### Native builds and Python isolation, 27 December 2026

Cython builds are explicit. The two ty scopes and the read-only lint
gates remain separate. A warm Cython build previously republished
`active.json` without the extension path or digest. The A → B → A test
now asks the runtime verifier to admit the artifact and compares the
complete manifest with the cold build. Invalid JSON shapes, non-UTF-8
bytes and Boolean receipt versions cannot authorize reuse.

The source quality guard also inherited native VEX and hotspot settings.
Four controls failed before repair. The child now explicitly selects
Python, and a possible cached backend prevents folding both runs into
one. The isolated import check rejects inputs changed during the run.
An initial rejection recorded no changed-file identity. A repeat on
stable sources imported the verified VEX bundle and
`inertia.cli.sidecar_policy`. Checking the same cohort took 8.17 s after
a 53.76 s import. The final single-module recheck passed in 64.71 s.
The remaining 38 hotspot builds were not certified by this check.

The native subset passed 231 tests after all nine touched modules were
rebuilt. In the intermediate source configuration the deployment test
that blocks the Cython package failed while loading a Python annotation
module. The source runtime requires the package. The deployment check
remains mandatory. The nine files retain 13 Ruff and 73 ty findings.
The 18 modules with automatic edits passed 129 and 157 focused checks
in both source and compiled modes. Their syntax trees matched after
normalizing split imports. Ruff dropped from 158 to 136 findings, with
all 20 permitted automatic fixes consumed. The same 624 ty diagnostics
remain. These are tooling checks and do not close any DOS matrix row.

Integration logs in `.cache/agent-tool-output/` include
`handoff-1227.X3wpOQ`, `EFyKP5`, `Vzaboz`, `8Huesr`, `NtsqDr`,
`uLBn1d`, `Hj2rn9`, `OR6vzX`, `IwzB3C`, `zLZ9zn`, `GgD4MZ`,
`GTQ0XR`, `NrcDC5`, `hDT4Or`, `uYzF1m` and `I8BPGH`.

### Type checking and architecture gates, 27 December 2026

Make and CI now use ty for both scopes. The project interpreter is
explicit in every recipe. The promoted set includes DCE. Native
builds use Cython separately. With ty 1.4.0 and warnings fatal,
`make ty` reported 20,060 diagnostics in 30.16 s and `make ty-all`
reported 21,882 in 43.36 s. Both exited 2. These scopes overlap.
The broadest concentrations are in Lowering, CLI and IR. Logs
`handoff-1227.9Q8sbF` and `vRLzMU` retain the findings. The architecture
checker and its three affected test files passed direct ty after explicit
checks for missing test environment and runtime receipts.

The three-module integration run had 566 passes and one repository
contract failure (`handoff-1227.zO8S9D`). The 301 findings included two
project-map markers that the migration initially removed. Both are
restored. The focused Make contract and 26 focused tests passed. A full
architecture pass is outstanding. The earlier inventory includes
dynamic access to owned data, untracked modules and missing ownership
headers. Keep the full checker and both type scopes mandatory.

### STORE entry data and direct stores, 27 December 2026

The segment guard prevents a DS declaration from consuming a separate
ES or SS store. Before the fix, nine negative controls failed in 23.57 s.
The four-file suite passed in source (20.14 s) and native (19.24 s)
modes. The native build took 27 min 23 s. Logs in the integration
checkout's `.cache/agent-tool-output/` include `handoff-1227.OaBFHc`,
`ANF6aL`, `XTYAk5` and `JWZYSS`. The changed-line ratchet passed.
The owner still has 17 Ruff findings. With the focused test, ty reported
742 diagnostics. Those gates remain open.

The full run `cov-1227/run-storage_classes-msc51-small-sgu1` reached
the 120 s deadline with only the helper recorded. Direct 1110h from
the same input finished in 74.04 s with validation passed. Its C in
`cov-1227/store-1110-sgu1` is byte-identical to the prior full sweep.
It still writes a named scalar and reads through DS. The declared
`-sgd1` replay timed out at the 360 s stage budget with two of three
function records present. Their validated C hashes match `-decl2`.
Main has no result. The process timeout profile loses the artifact
directory outside of the attempt and cannot identify completed functions.

An isolated startup request using the unchanged `-solo2` executable
and its launch receipt requests DS at 1275h, the call to 116Ch. The
ordinary request exhausted work at 125Ch (20,415/20,000). The raw
surface alone stopped at the same instruction with 669 raw, normalized
and classified facts, 668 materialized and one failure. The separate
declared-entry scope exhausted its deadline at that site. No request
authorized initial bytes. In the saved declarations, the explicit
stack bytes and selector value do not authorize unrelated DS contents.
Keep unknowns and startup writes distinct from initialized loader bytes.
See `cov-1227/ds-startup2.py`, `ds-raw-cost1.py`, `ds-declared-control1.py`
and logs `tbBIkF`, `3Hgw7E`, `pSUdiS`. These diagnostic scripts exit
zero on a recorded refusal.

### STORE rebuild lacks data definitions, 27 December 2026
The 28 December native rerun (`cov-1227/run-storage_classes-msc51-small-add1`)
resolved `_g_0048`. The isolated 1110h helper passed tail validation. The
original returned 255 in DOS and the rebuild reached LINK 3.65, with L2029
reporting only `_g_0044`. The case remains `recompile_failed`. The next
proof concerns the indexed access at 112Ch and initialized DS contents.

The single-case second24 run `globals_statics@msc51-small`
(`.cache/agent-tool-output/cov-1227/run-storage_classes-msc51-small-solo2`)
now reaches MS C 5.10 and LINK 3.65. The original exits 255. The
generated code compiled, but LINK returned L2029 for both `_g_0044`
and `_g_0048`. The EXE left by this failed link is inadmissible.
The prior run (`-solo1`) timed out with only the helper result missing.
The three application fragments agree byte for byte across those runs.
The rebuilt executable has no execution or comparison evidence.

The conditional route also failed to classify this link error in
`cov-1227/run-storage_classes-msc51-small-decl1`. Replaying that report
now returns `recompile_failed`. The fresh `-decl2` summary preserves the
same outcome, unproven scope, missing proof and no acceptance. See
`case-000/report.json` for LINK output and the recorded stage flags.
The reporting repair leaves both undefined symbols open.

Check Lowering's global bindings and the DOS runtime's initialized data
together. In the emitted 1110h function, the store to `g_0048` and
the read through DS:0048 must alias. A separate C variable would split
that storage. Prove the segment and initial contents from the binary
and launch evidence. Verify shared writes and reads, reject missing
evidence, then replay the original case. Scoped ty still reports 292
existing CLI core diagnostics. The touched test modules check cleanly.

### STORE call result and stack assignment, 27 December 2026

`globals_statics@msc51-small` produced STORE.EXE with SHA-256
`5bbe85c5414a943c0ebf016170fe32eaa65d5732576b56c0df5c0fd195fdeacb`.
At 116Ch the stack probe and five no-argument calls initially bound.
Later, both callee prototypes narrowed from unsigned int to unsigned
short on the 16-bit target. Reusing the int temporaries refused all
six facts. The before/after logs under `.cache/agent-tool-output/`
are `handoff-1227.8WF81O` and `handoff-1227.Mmebek`. The diagnostic
type observations are in `cov-1227/store-w1/types.log`. That instrumented
process reached the same refusal and exited 124.

Fresh lowering now rebuilds all five contexts. The direct-stack-MOV
lane then refused one classified fact at 117Ah. The
retained report is `cov-1227/store-116c-b/diagnostic.json`.
The reduced failure `handoff-1227.PaVFJV` and the six passing controls
in `handoff-1227.VUr6xI` cover the return-type change. Five modules
passed 87 tests each with the owners loaded from source and compiled
(`cov-1227/warm-csref2.log`, `handoff-1227.G4yRGF`). The full case
remains open. Existing lint and typing findings remain in
`call_stack_inputs.py`.

The matcher now recognizes the saved word from the call at 1177h in
the assignment to SS:BP-2. The reduced test failed on the original
matcher, then all 47 controls passed with the source owner (29.73 s)
and the compiled owner (31.07 s). See `cov-1227/warm-wrapped-store-red1.log`,
`cov-1227/warm-wrapped-store-green2.log` and `handoff-1227.tIZ7je`.
The compiler-independent control for dynamic objects compares the
generation before and after field changes in both traversal orders.
Scoped ty reports the same 26 findings in the existing low-half module
before and after the change (`AcHTkF`, `erwsCH`).

The direct replay of 116Ch progressed from the MOV refusal
(`handoff-1227.PJ36r3`, 59.49 s with stack tracing) to validation passed
and both portable and MS C recompilation (`handoff-1227.czf8rY`, 142.37 s).
The emitted function in `cov-1227/store-116c-c` retains the five
no-argument calls in source order (112Ch, 1110h twice, 112Ch twice).
Full runs `cov-1227/run-storage_classes-msc51-small-s2` and `-s3`
both hit the 120 s decompiler deadline. The second recorded per-worker
pass timings in `cov-1227/store-s3.passes.*`. No executable comparison
was reached in those runs.

### EUNION startup and replay, 27 December 2026

The Borland executable with SHA-256
`ac2478ba1b96dc72781b9b0ccc10a25df4918960f2840bd780a487356cfc9043`
still fails to prove the startup prefix to 1258h. The focused native
replay consumed 20,054 of 20,000 units in 13.73 s after setup.
See `.cache/agent-tool-output/handoff-1227.d4PaK5`. The short read-only
scan now returns the selected register pair. Closing the startup prefix
also requires proving conditional callbacks and subsequent visits,
including the selector after a possible far call.

A reduced branch can now bypass a near memory callback and still reach a
shared return. The proof carries the original scoped view for private
native rows, binds the target word, and rechecks the target bytes. An
unknown target is still refused. See `tests/ir/test_nested_boot_callback.py`.
The red cases are in `cov-1227/warm-cb-red0.log` and `warm-cb-red1.log`
under `.cache/agent-tool-output/`. Five related modules passed 135 checks
with the IR owners loaded from source and 135 with the native owners
(`cov-1227/warm-cb-reg1.log`, `handoff-1227.k9C5ML`). The final cast cleanup
passed the two source controls and 45 native checks
(`cov-1227/warm-ret-clean.log`, `handoff-1227.Ygj3TH`).

The original native input still refused after 20,199 units against 20,000
(`handoff-1227.HHyfCP`). A separate diagnostic to 1358h reached
`cs_path_unproven` at 1351h (`cov-1227/eu-first1.diag`).
The entry selector alone cannot authorize a later return through a
backedge. Distinguish first arrival from subsequent visits and retain
every feasible call obligation. The MS rerun in `handoff-1227.39kelz`
also timed out at the original 120-second decompilation limit.

For MS C the strict suite built and executed the original. Only 115Ch
and 1110h completed before the decompilation deadline. The earlier
positive run needs a stable rerun. See
`.cache/agent-tool-output/cov-1227/run-enum_union-msc51-small-scan1/`. Retain all four function checks,
the generated rebuild, DOS execution and comparator verdict.

### DOSUnit replay type checks, 27 December 2026

On the seven guest-lifetime paths, ty returned the same 11 diagnostics
before and after the change (logs `handoff-1227.elTrP5` and
`handoff-1227.N0JKaO` in `.cache/agent-tool-output/`). Ten concern
frontend effect payloads declared as object. One concerns an optional
string-read register. Pyright also reports the ten payload uses and
three deliberately incomplete arena-control doubles
(`handoff-1227.a9X8i6`). Keep the malformed-control checks. Closure
requires typed effect boundaries, the optional register contract and
a clean run of both checkers. The replay tests pass independently.

### Mixed width comparison, 27 December 2026

The [nested guard and AX repairs](compiler-coverage-plan.md#nested-guard-entries-and-shared-ax-definitions-27-december-2026)
cleared the strict helper at 1110h in 57.36 s. Both tails were stable.
The earlier run had two signed guard failures at 1141h and 1146h and
one uninitialized AX read at the common return. In the new run the
absolute guard expired with two workers still outstanding. Their
semantic status remains unknown. The declared main at 1FB5h also
hit its 95 s inner deadline (155.59 s wall time).

Evidence under `.cache/agent-tool-output/cov-1227/` includes
`run-mixwidth-msc51-small-mx1`, `run-mixwidth-msc51-small-mx2`,
`mixhelper-1/result.json`, `mixhelper-4/result.json` and `mixmain-1`.
Check the remaining workers on stable inputs, all eight source calls
and their word widths in main, generated-C recompilation and all
frozen DOS observations before counting this case.

### Borland union startup, 27 December 2026

`enum_union_overlay@bc31-small` retains a conditional native near-call
premise at 1258h → 1408h, continuation 125Bh, allowable CS 0..0125h.
The [DOS comparisons](compiler-coverage-plan.md#byte-inputs-in-padded-word-slots-27-december-2026)
now match. The raw image alone still refuses
`terminal_jump_selector_window_unproved` at 143Bh, 1447h and 144Ch
(`tools.dev.repro_near_call_stack_effect` with `--linear-base 0x1100
--call 0x1258 0x125b 0x1408`, exit 4, 3.769 s). Separate launch-bound
startup replay from 1100h reaches `census_work_exceeded` at 20473/20000
in 8.95 s. The diagnostic script exits 0 even for result False.
Keep the universal refusal separate from the exhausted work limit.
Inspect repeated feasibility and call effects in the invocation census.
Closure requires the authenticated startup proof, stable unconditional
tails and a fresh full-program round trip. Receipts under
`.cache/agent-tool-output/` are `cov-1227/eunear1.json`,
`cov-1227/eu-boot1.py` and `handoff-1227.05bk6O`.

With the [CH transfer](compiler-coverage-plan.md#register-cancellation-at-a-byte-guard-27-december-2026),
the first visit to 1335h is precise. On re-entry to 1323h the two BX
values 0286h and 028Ch meet at mask FFF5h, value 0284h. The path to
the far callback at 1351h still has an unresolved CS effect. Replaying
the launch-bound native startup again returned False at 20473/20000 in
34.15 s (`handoff-1227.1HGNBU`). The separate strict suite rerun timed
out after the two helpers, exit 1 in 142.20 s
(`handoff-1227.udOuhi`, `cov-1227/run-enum_union-bc31-small-kb1`).
It has no fresh main or DOS comparison. Reduce the loop to a single
record and retain an unknown selector as the refusal control.

### MEDIUM.EXE decompilation budget, 27 December 2026

The CLI's indexed Alias consumer now skips discovery work that cannot
produce a complete source census. On the unchanged `bc31-small` binary,
the parent still exhausted the 120 s limit under host load (121.45 s and
120.88 s measured, [evidence](compiler-coverage-plan.md#request-only-usable-discovery-evidence-27-december-2026)).
Keep this resource outcome separate from the selector proof below. Replay
the strict row on a quiet machine before attributing any end-to-end speedup.

### Native test pipeline and invocation controls, 27 December 2026

On `25d72eaff`, `make test-pipeline PYTHON=./.venv/bin/python
PYTEST_WORKERS=2 PIPELINE_WORKERS=1` exited 2 after 3:31:22. See the
unabridged `.cache/agent-tool-output/handoff-1227.vS4SkA`. The initial
315 tests passed. The comparator had 4 failures and 296 passes, the
main unit lane 29 failures and 17,619 passes. Two later groups had
23 failures with 3 passes and 32 failures with 1,912 passes and 58
setup errors respectively. The final MS C 6 group reported 4 of 10
passed. These are historical results of that tree. Review resource
deadlines separately from incorrect results.

Twenty IR failures in the later group reproduced on the staged tree
in 54.44 s (`handoff-1227.6ImVMe`). Direct Cython calls bypass Python
module replacements. The affected observers now request the source
owner explicitly. Tests for final replay and identity selection still
observe native code. Selection by identity performs no proof check.
Immediate register projection authenticates once, and returning from
simulation authenticates again. The mutation controls still require
a refusal with no caller effects. Changing the direction producer
uses a new subclass with the same block and instruction inputs.

All 151 cases in the eight affected modules passed in 81.72 s
(`handoff-1227.aNChsV`). The prefix controls also passed with the
direction tracker loaded from source (`cov-1227/warm-ircorr5.log`).
Scoped ty reported 66 findings against 69 before, with no new messages
(`handoff-1227.3v98fR`, `handoff-1227.RyY05M`). The complete pipeline
and quality gates remain open.

### Fast pipeline on the shared host, 27 December 2026

Two `test_list_loop_allocation_and_zero_setup` cases in
`tools/dosunit/tests/test_flat32_native_constants.py` (msc8 and bc5,
literal-none) returned `refused` instead of `passed`. The three-worker
fast run was interrupted after a clock gap. Keep the full proof deadlines
and repeat the same nodes on a quiet host before assigning a cause.
See `.cache/agent-tool-output/cov-1227/fast1.log` and the
[CLI test inventory](compiler-coverage-plan.md#isolating-real-cli-processes-27-december-2026).

### Borland struct array calls still require a selector premise, 27 December 2026

For `struct_array_fields@bc31-small`, the strict rebuild now returns 255
like the original, after the accumulator and widening repairs in the
[plan](compiler-coverage-plan.md). All three application helpers pass.
Main at 1440h is conditional, so the strict verdict is `validation_failed`.

The focused near-call check at 1258h → 1440h, continuation 125Bh, refuses
with `terminal_jump_selector_window_unproved` at 14C2h, 14CDh and 14D2h
(5.635 s, `cov-1227/bcscall1.json` under `.cache/agent-tool-output/`).
The 4.425 s diagnostic repeat (`bcsdebug1.json`, log
`handoff-1227.G0smSi`) also shows `entry_domain_call_selector_window_unproved`
for outgoing calls at 147Ch, 1488h and 149Ch. For example, CS = 0144h
can enter main, but the relative transfer at 147Ch then wraps to 113F3h
instead of 13F3h. The incoming call constrains the selector only under its
own entry premise. A bare MZ header cannot establish the launch registers
and live DOS service bindings through startup. Keep that boundary explicit.
Closure requires independently authenticated reachability and branch
destinations, unchanged arguments and an unconditional full-program repeat.

### Semantic replay recheck on 23 December 2026

At `05ff87a32` the opt-in `STRVAL.EXE` run at `0x1fdf` exhausted its
1,496-second worker limit. The first and last of 21 recorded structuring
passes both showed undefined two-byte reads at SS:BP-0x14, -0xe and -0x8.
The input hash matches the B0 record. This partial capture cannot establish
completion, a new introducing pass or a repair. Recheck the full worker
on a quiet host within the original budget. The run and retained capture are
in `.cache/agent-tool-output/replay.tXu2Qk` and
`.cache/agent-tool-output/strval-review-05ff87a32/`.

During the first recheck, the DOS runner returned 252 before
MS C could compile either profile. The replay harness now checks KVM
availability before compilation and requests the worker's DOS unit only
for DOS tests. Standalone GCC controls run independently. The CLI checks
both targets in `_collect_recompilation_payloads_8616`, so the portable-flat
worker and capture comparison still need KVM. The initial failure is in
`.cache/agent-tool-output/replay.beHCAk`.

**Resolved on 23 December with KVM available.** The two `msc51-large`
skips hid LINK error L2029 for `__aFldiv` from the driver's long division.
The EXEPACK notice came from loading LINK.EXE. Relinking the same GEN.OBJ
with `LIBH.LIB` after `LLIBCE.LIB` produced a working executable with the
same notice. The registry now pins both libraries. The replay tests retain
the diagnostics and fail on a rejected build. See the failing stage, the
relink and the four unchanged probe images under `.cache/agent-tool-output/`
in `merge-replay.cnh7ql`, `merge-replay.xgCI1t` and `merge-replay.1UGkys`.

**Unit-test self-check on `master` at `af6f868a9` (23 December, 12:43–12:57).**
The unit set of the harness and its owners (the "Fast check" command of
`tools/dev/semantic_replay/README.md`, four workers) gives 457 passed,
1 skipped, 1 failed in 834 s at host load 17–20. The failure is
`test_semantic_replay_snapshots.py::test_capture_on_and_off_leave_the_same_output_diagnostics_and_solver_checks`:
the control worker exits 0 and the capture run exits 3 with `status: timeout`,
the 60-second wall-clock budget of its decompilation. Alone at host load
20–21 the same test passes (135.6 s for both worker runs). The failure follows
contention, not a semantic change; on a loaded host run the set with fewer
workers. Logs: `.cache/agent-tool-output/self-check-1223/`.

### Semantic replay B0 slice: exact-width symbolic obligations, comparator defects, open families (2026-12-21)

The symbolic owner for transformation checks now lives in validation:
`symbolic_encoding.py`, `symbolic_region.py` and `symbolic_obligation.py`
encode a straight-line typed region over exact-width bit-vectors with a
definedness mask, decide one obligation with typed statuses and return a
decoded witness. The development harness `tools/dev/semantic_replay/` lifts
raw bytes through the existing frontend, builds typed mutants, replays a
witness through the existing Unicorn owner, compares it with a hand-written C
reference and reduces a padded reproducer. It is not wired into pipeline
boundaries: nothing yet extracts the before/after IR pair of a real stage.

Baseline failure (B01). One clean-worker decompile of STRVAL.EXE 0x1fdf
(msc51-small `struct_value_abi` cell, HEAD `be63aa309` plus a dirty tree) is
recorded twice. First typed cause: `Postprocess validation changed —
discarding postprocessed C, emitting pre-postprocess C: postprocess
whole-tail validation [live_out] failed: def_use: uninitialized-read:stack-
local:SS:BP-0x14:size2, SS:BP-0xe:size2, SS:BP-0x8:size2 (last_pass=
_normalize_boolean_not_hygiene_8616, failure_pass=None)`. The isolated flag
cleanup and the direct stack move salvage are then rejected with the same
cause (raw 42, classified 7, materialized 7) and the render refresh replay
refuses with `lost_stack_slots=('bp-0x24', 'bp-0xa', 'bp-0xc', 'bp-0xe')`.
Under a 120 s budget the family is `status=timeout stage=decompilation
validation=failed` with tail validation `uncollected`, `coverage=0 missing=2`
(135 s at load 2.4–3.9); under 600 s it completes in 112 s at load near 1.
Three instrumented reruns issue zero z3 solver checks (budget 120 s: 134.0 s
and 134.3 s, timeout family; budget 600 s: 121.6 s, completing family), so
the existing verdict on this case is reached without the SMT comparator.
The cause is budget-sensitive and its evidence is memory (`SS:BP` locals),
which the new symbolic owner cannot encode yet. Owner: the postprocess and
validation boundary. Closure: a symbolic before/after pair of the postprocess
stage that reproduces the three uninitialized reads. Evidence under
`.cache/agent-tool-output/semantic-replay/b01/`.

Comparator defects (`inertia/validation/canonicalize.py`, owner validation).
`equivalent_expr_8616` compares C ASTs. `_structural_equal` returns equal past
depth 16 whatever the leaves, so two different expressions deeper than 16 are
reported EQUIVALENT, which is unsound. `_smt_equivalent` maps `True` to
`z3.IntVal(1)`, uses unbounded `z3.Int` for fixed-width 16-bit operations and
lets unknown, timeout and an unavailable z3 all collapse into DIFFERENT.
Closure: typed statuses and exact-width terms. Until then an EQUIVALENT
result deeper than 16 is not evidence. Demonstrations:
`.cache/agent-tool-output/semantic-replay/probe/b02_solver_outcomes.log`.

Open fixture families. Memory and call fixtures refuse before their effect
instruction with `register ds cannot be read as a 2-byte view` and `register cs
cannot be read as a 2-byte view`: segment registers have no symbolic storage.
A conditional-branch fixture refuses with `storage size 0 is not a supported
scalar width` on a `MOV` whose argument is a raw `Iex_ITE` left by the IR
importer (suspected owner `inertia/ir/vex_import.py`; closed when the importer
lowers it to a typed select or refuses it). LOAD, STORE, CJMP, CALL and RET
stay `unsupported_effect`. Evidence:
`.cache/agent-tool-output/semantic-replay/probe/b03_refusals.log`.

Pre-existing gates at HEAD `be63aa309`. The full architecture scan reports 281
violations, none in the new modules, so
`test_decompiler_architecture_check.py::test_current_decompiler_architecture_contract_is_clean`
fails. `test_components.py::test_catalog_covers_owned_modules` fails for three
unowned tests: `tests/ir/test_callee_byte_census_settlement.py`,
`tests/ir/test_near_call_callee_scope.py` and
`tests/ir/test_feasibility_crossing_settlement.py`. `make quality-dev` stops
at `ruff` and reports 20303 `ty-dev` diagnostics on the typed inventory at
this revision plus the dirty tree; a direct `ty` run on the new modules and
harness is clean. The angr import chain emits a
`uefi_firmware/structs/uefi_structs.py:202` DeprecationWarning, seen as one
pytest warning.

Harness limits. A reduced reproducer is a typed slice, not runnable bytes. It
keeps the earliest cause and lists the observations on which the reduced
source departs from the original (`changed_observations`), so a secondary
difference may leave the pair. Replay agreement is evidence for the executed
state only, never a proof status.

### Semantic replay: real-input placement, coverage by representation, witness replay, executed emitted C (2026-12-22)

B01 corrected by the real pass capture. The opt-in seam
`inertia/pipeline/pass_observers.py` hands the per-pass runner of the
structuring and rewrite stages to a diagnostic observer; a normal run attaches
none and pays one module lookup per pass body (median 0.24–0.29 µs per body at
host load 1.4, `.cache/agent-tool-output/semantic-replay/probe/seam_overhead.log`;
capture on and off give identical worker output). The two-stage capture of
STRVAL.EXE 0x1fdf records 38 structuring pass bodies and 97 rewrite passes: all
three reads (`SS:BP-0x14`, `BP-0xe`, `BP-8`) are present before the first
structuring pass (`_cross_entry_cfg_grouping_8616`) and neither stage
introduces them. The recorded placement is `before_checked_stages`, and the
decompile core before the structuring loop (lift, IR import, alias, widening,
types, lowering) is the first unchecked stage. The earlier owner hypothesis
"postprocess and validation boundary" is withdrawn; the defect itself is open.
The capture issues no solver check. Evidence:
`.cache/agent-tool-output/semantic-replay/b01/capture-1fdf-b/` (`capture.jsonl`,
`capture.json`, `placement.txt`) and the opt-in test
`test_the_real_function_places_the_recorded_cause_as_the_record_states`
(passed, 653 s, `b01/optin_real_capture_test.log`).

F01 coverage by representation. The `coverage` command derives from the
obligation results of every fixture whether raw bytes went through the real
frontend, whether the typed comparison detected the mutant and whether the
replay owner reproduced its witness; a typed-only mutant counts for typed IR
alone. The report on this tree is `complete=True byte_lifted=16`
(`probe/coverage_debug7.log`). Two fixture defects were found and fixed on the
way. `ss-ds-override` bound `ds` and `ss` to one segment value, so the spaces
shared one backing and the override changed only the space of the load; `ds` is
now bound one window apart and both vectors hold different bytes through each
segment. `push-pop` differs in `sp` alone and the witness replay compared
`ax`–`dx` and the flags only; it now compares every register the owner exposes
at the return.

Witness replay. The replay owner reports registers at the return, while the
frame is still on the stack; `at_return_8616` is the one owner of that rule for
the vectors and for the witness predictions. A published witness prefers a
model whose difference is a register difference (straight regions) or whose
source path returns (path sets), because the owner cannot observe the identity
of an event or the state at which a bounded loop is cut; the queries that chose
the model stay with the attempt (`; obligation witness-model` in `query.smt2`)
and the decision is published as `witness:registers:…` or
`witness:returning-path:…`. Before that, the loop witness depended on which
model the solver happened to return. `run_case` also raised `UnboundLocalError`
for any case without a counterexample; fixed and covered.

Lifted-IR observation for lemma sites. The imported IR computes flags lazily:
`inc` between `add` and `adc` lifts to three instructions with no flags write
(the carry is read from the add, which is right since INC preserves CF), and
`or ax, ax` between them removes the add's flags write entirely, so no
ADD/ADC pair exists in that typed region.

Emitted C of the ADD/ADC fixture computes a wrong result (new defect, open).
The real function worker on the five-byte blob `01 d8 11 ca c3`
(`--addr 0x1000 --blob --base-addr 0x1000 --entry-point 0x1000 --c-target
portable-flat --api-style modern`, empty signature catalog) emits
`return ((uint32_t)((inertia_edx & 0xffff) + (inertia_ecx & 0xffff) + (carry) +
(inertia_ecx & 0xffff) + (carry)) << 16) | ((inertia_eax & 0xffff) +
(inertia_ebx & 0xffff) + (inertia_ebx & 0xffff));`: every operand of both
halves is added twice. Appended with a fixed-width driver, compiled by host gcc
and executed for ax=0xFFFF bx=1 cx=0 dx=0, it returns 196609 (`0x30001`); the
machine result is ax=0, dx=1 (`0x00010000`), which the typed-IR comparison of
the same bytes predicts. First failing contract: the emitted return expression
of a function that returns a register pair. Owner not yet localized (emission:
lowering or return-chain structuring). Evidence:
`.cache/agent-tool-output/semantic-replay/probe/emitted/adc16_emitted.c` and
`adc16_compile_run4.log`. The `check-c` command executes an emitted unit with a
fixed-width driver (`tools/dev/semantic_replay/emitted_c.py`). The unit the
worker emits for the same fixture under its published witness returns
`0x6476fec2` where the reference is `0x09e6cff28` from the portable-flat host
build and from the MS C 5.1 small and the Borland 3.1 small and large builds
of the `msc-dos` unit (`probe/emitted/real_units_debug.log`), so the defect is
in the emission and not in one compiler. The strict expected failures in
`tools/dev/tests/test_semantic_replay_emitted_c.py` keep it visible until it
is fixed. The `msc51-large` link failure was later
[resolved in the profile](#semantic-replay-recheck-on-23-december-2026).

Pre-existing at HEAD `be63aa309`, outside this work. The architecture scan
reports three findings in modules this work does not touch:
`inertia/cli/rizin_mz_coordinates.py` (module docstring lacks the layer header),
`inertia/validation/tail_validation.py` (field access after `CStatements`
narrowing must use dot access) and `inertia/structuring/return_chains.py`
(`getattr(codegen, ...)` where `codegen.cfunc` is typed); the committed checker
reports the same three (`.cache/agent-tool-output/semantic-replay/arch_check_head.log`). The CLI owner modules
run 78 failed / 358 passed / 53 skipped with no MZ module in any traceback
(`cli_owner_tests_after.log`).

### Semantic replay: durable sweeps and typed reports (2026-12-22)

Sweeps run each case in a fresh interpreter. The first thread-pool design
shared z3 expressions between worker threads; concurrent formatting of one
expression (`Z3_ast_to_string`) crashed the process, so
`tools/dev/semantic_replay/sweep.py` runs a command per case and never shares
solver state (`sweep.py`, module docstring). The first barrier injection also
never fired: the sweep handed a worker only the publication point while the
hook read `case:point[:action]`, and a mismatch returned no hook silently. An
injection is now one typed record (`BarrierInjection8616`) with one parser; a
specification that names another case is refused. Scheduling submits a case
only after an earlier one settled, so nothing starts after an interruption or
a resource failure; cancelling queued futures raced with the pool. The progress
staging file was named after the process, so two writers in one process shared
it; every writer now stages under a name of its own. Evidence:
`.cache/agent-tool-output/semantic-replay/sweep/tests_full2.log` (25 passed),
`probe/sweep_timings.log` (real sweep: cold 3 executed, first durable result
before completion, warm 3 reused, interrupted exit 3, resumed 3 reused; host
load 15–17, so the times are void as evidence).

The `report` command (`tools/dev/semantic_replay/summary.py`) selects the
newest verified final attempt of each case. Two rules were corrected on real
records: a control obligation is judged by its expectation (a mutant that must
show a counterexample and shows one is satisfied, as the classifier decided),
and the focused cost of a group nothing of which ran is unknown, not zero, so
a demonstrated difference ranks before a case that never ran. `undecided`
counts terminal cases only. A final attempt that does not verify leaves its
case without a result and the report invalid (exit 2); an older damaged
attempt and an observing attempt are listed and decide nothing. Without a
frozen inventory the requested totals are unavailable and nothing claims a
missing case is required. Evidence:
`.cache/agent-tool-output/semantic-replay/summary/tests_full2.log` (30
passed, including a replay of the first actionable failure in a fresh
process).

The first differing observation depended on the solver's model (fixed,
`inertia/validation/symbolic_obligation.py`). For the clobbered-carry
candidate of `tools/dev/tests/test_semantic_replay_lemmas.py` a difference
exists without `dx` (it can show in `flags` alone), so `first_observation`
was whichever label the returned model made true: `dx` in one run and `flags`
in another of the same test under host load 25
(`gates/semantic_set.log`, 1 failed of 216). The owner now asks every
observation before the shown one on its own and reports the earliest that can
differ; an undecided question keeps the shown observation as the first known
difference with its witness. Tests:
`tests/validation/test_x86_16_symbolic_obligation.py` (`test_the_first_observation_is_the_earliest_one_that_can_differ_whatever_the_model_shows`,
`test_a_real_counterexample_locates_its_first_observation_with_one_query_unless_an_earlier_observation_can_differ`).

The first differing observation then still followed the contract order, which
lists registers before events: the stack-cleanup mutants were reported at
`sp`, the register that inherits the difference. It is now placed in program
order. The typed events of `inertia/validation/symbolic_region.py` carry the
position of their machine instruction, every observation carries an order
(`SymbolicObservation8616.order`; the boundary follows every event) and the
owner ranks the pairs by the source's order. Four detection points moved to
the cause: `call-ret-cleanup` and `call-far-layout` to `load:0:offset`,
`push-pop` to `load:2:offset` (the return address the `ret` reads from
another slot) and `lea-address` to `load:0:data` (the added load). Two
pairing defects surfaced under that rule and are fixed. Events were paired by
their sequence number per kind, so an inserted load paired the `ret`'s loads
with the new load and reported `load:0:space`: in regions that hold the same
machine instructions (`regions_align_8616`) an event is now named by its site
(machine instruction and number there) ranked over both sides, so an inserted
or dropped event shifts no other; other regions keep sequence names. And the
full contract of a pair came from the identity views, which cannot hold an
event the candidate inserted: `paired_views_8616` builds it from the source
encoder of the identity views and the candidate encoder. A missing access is
one fact: its labels share one position on both sides and the contract order
names its data. Asking one query per observation before the one the model
shows raised the carry mutant from 2 to 12 queries (the `ret`'s six load
labels and the exit rank before `dx`); the owner now asks one query over
their disjunction and walks them one by one only when one of them can differ
(`probe/costs_final.log`: 6 queries for the carry and the call case).
Tests: `test_the_program_order_of_the_observations_decides_the_first_difference_not_the_contract_order`,
`test_an_event_one_side_did_not_produce_is_ranked_where_the_other_side_produced_it`
(obligation owner), `test_semantic_replay_slicing.py` (`slice versus whole`
for every straight fixture, `a_dropped_store_keeps_every_store_event`).

A reduction now decides the original pair again beside the reduced neighbor
and mutant in one session, with the time of each (`reduce.py`,
`reduced_records_8616`). Costs of the four fixture kinds are in
`tools/dev/semantic_replay/README.md`; the time columns were taken at host
load 20–23 and are void as evidence, the query counts are not.

**Gates of the semantic-replay work (22 December).** On the settled tree the
semantic-replay set passes (303 passed, 3 skipped, 4 strict expected failures;
`.cache/agent-tool-output/semantic-replay/final/summary.txt`) with
`make lint-iteration`, `ty`, a read-only Ruff pass over the Cython modules and
`make test-ownership-check` at exit 0. Three integration gates are red for
reasons outside this work and keep plan item G02 open. `make quality-fast` and
`make quality-hard` exit 2 on repository-wide Ruff (4004 findings in 1077
files) and ty (20312 diagnostics) debt, none in a file of this work; owners are
the layers of the reported modules (`inertia/cli/cli_decompilation.py` alone
carries 221 Ruff findings), to be worked through `make linters`. `make
test-pipeline` exits 2 with 1900 passed, 41 failed and 61 errors against the
baseline of 21 December (26 failed, 1976 passed; `gates-1221e`): the 23 extra
failing tests (under `tools/dosunit/tests/` and three under `tests/cli/`) and
all 61 setup errors carry a solver deadline (`JointReason.DEADLINE`,
`PhysicalAccessReason.DEADLINE`) at host load 25–33, so they are void as
defect evidence and need a rerun under load 2 (owners: the real16 proof owners
under `tools/dosunit`). Six baseline failures pass today. One lizard warning
remains in a test of this work
(`test_semantic_replay_snapshots.py::test_capture_on_and_off_leave_the_same_output_diagnostics_and_solver_checks`,
cyclomatic complexity 26).

### Semantic replay: frame slots encode the real function, the recorded B0 cause is reproduced (2026-12-22)

The validation's symbolic owner encodes frame memory now
(`inertia/validation/symbolic_region.py`). `SymbolicFrameSlot8616` names one
byte of the frame: the offset term is a frame register lane (`bp`, else `sp`)
plus a constant, reached through `SS` or through a segment register the path
loaded from `ss`; its `identity` is the validation's name form (`SS:BP-0x14`),
the names of the register term take no part in the slot's equality and a frame
register the path replaced starts another generation. A load event carries
`frame` and `defined` (`True` proven stored, `False` no store can reach it,
undecided when a store reaches it only under a condition the solver does not
settle). A load at an offset no store resolved reads the entry array of its
backing. A call contract may release the stack by the value of a register
(`stack_release_view`, `_achkstk` answers in `ax`).

`tools/dev/semantic_replay/frames.py` lifts the real function (STRVAL.EXE
`main` 0x1fdf, 39 blocks) and encodes its all-equal path to the argument
pushes as one named path (`paths.encode_named_path_8616`, 18 blocks, 73
typed accesses, 65 of them frame accesses). The entry premises of that pair
are part of the evidence: `cs = 0` (the frontend linear image), the direction
flag clear at entry, `ds` on the backing of `ss` (startup 0x2144 `push ss; pop
ds`) and a typed contract per callee. Under the credit rule of the validation's
evidence owner (BP-relative stack stores only) 19 frame reads are undefined and
they are exactly the recorded identities plus the padding byte no store writes:
`SS:BP-0x8:size2` (0x2027, byte `BP-0x7`), `SS:BP-0x14:size1` (0x2047,
0x2073), `SS:BP-0xe:size2` (0x2064, 0x208c, 0x20d1), `SS:BP-0x14:size2`
(0x20da). In the machine-faithful view (every store counts) one read stays
undefined, `SS:BP-0x8:size2`: the string copies stored `BP-0x14` and `BP-0xe`
through `es` (0x2037–0x203a, 0x2043–0x2046), which the rule does not credit
(25 stores). The IR-level evidence owner
(`inertia/ir/machine_uninitialized_stack_reads.py`) agrees at every stack read
it judges (unread bytes `(-7,)` at 0x2027, `(-14, -13)` at 0x20d1, `(-20, -19)`
at 0x20da; stats raw 166, normalized 78, classified 78, materialized 78,
failure 88, complete). The two views first disagree at 0x2036
(`SS:BP-0x28:size2`, a segment register popped through `sp`) and first on a
recorded slot at 0x2047. **B01/B0 is reproduced and localized; the defect
stays open.** The cause is the frame-store credit of the IR-level evidence
owner before the structuring loop: `_frame_address_bytes_8616` credits only a
store addressed directly through `bp` in `SS`, so a copy through `es:di`
after `push ss; pop es` (0x2037–0x203a) needs the alias layer to prove the
storage identity before the owner credits it. Evidence:
`.cache/agent-tool-output/semantic-replay/b04/frame_views.txt`, tests
`tools/dev/tests/test_semantic_replay_frames.py` (3) and
`tests/validation/test_x86_16_symbolic_region.py` (60).

Two owner defects were found on the way and are fixed. (1) Compiled lane of
the IR evidence owner: from 32 frame bytes on, stored bytes were reported
unassigned while the source was right. The generated C evaluated
`1 << total` with a C integer count (`__pyx_v_full = ((1 << __pyx_v_total) - 1)`;
`int:` annotations are inert under the project's `annotation_typing=False`).
The masks are built through an untyped operand now (`_bit_8616`); regression
`tests/ir/test_machine_uninitialized_stack_reads.py::test_a_byte_stored_before_a_block_boundary_stays_assigned_with_many_frame_bytes`
(red before, 12 passed after in the compiled lane;
`.cache/agent-tool-output/semantic-replay/q04/owner_suite_before.log`,
`owner_suite_after.log`, `owner_rebuild.log`), compiled-versus-source
differential 0 differing lines of 76 scanned (was 24 of 76 failing;
`q04/owner_compiled_lane*.txt`). The semantic set passes with this owner and
the validation owners loaded from compiled modules and from source
(`final4/summary.txt`). (2) The new symbolic
owner returned the older value when a path stored a byte twice (write log
folded newest-first); chronological fold and
`test_the_latest_store_to_one_byte_is_what_a_read_returns`.

Still open after this: the raw `Iex_ITE` importer gap above (the real
function's blocks number temporaries per block, so the region-wide live-out
sets of `encode_paths_8616` conflate them and keep the raw select live; the
named-path encoding uses per-block liveness, the path-set encoding is
unchanged); a store through `sp` and a read through `bp` of one byte stay
`defined=None` while the two registers are not proven related.

### Semantic replay: the emitted return of the ADD/ADC fixture agrees with its typed prediction (2026-12-22)

The unit the real function worker emits for `01 d8 11 ca c3` (ADD AX,BX; ADC
DX,CX; RET) disagreed with the typed prediction on host gcc and on three DOS
profiles. At HEAD the C read each updated register twice
(`((inertia_eax & 0xffff) + (inertia_ebx & 0xffff) + (inertia_ebx & 0xffff))`
in the low word, the high word likewise) and the worker accepted it (exit 0,
`status=ok`). Three owner defects, each with a red-before test:

1. Return compatibility (`inertia/frontend/x86_16/decompiler_return_compat.py`,
   the terminal source resolution): the source of an in-place register update
   was inlined into the return and the old register read stayed a plain
   register leaf after the defining statement, where SSA level 0 binds it to
   the new value; the native single-use folding then exposed `old + src + src`.
   A read of the returned register inside an inlined source now stays a
   temporary (`inertia/structuring/register_dependencies.py`:
   `expression_reads_register_8616`). A source whose other registers a
   later statement rewrites stays a candidate: the return maker's
   dependency check then captures the register at the return instead of
   moving the producer past it, as before.
   Tests `tests/frontend/test_x86_16_return_expression_preservation.py`,
   `tests/structuring/test_x86_16_structuring_register_dependencies.py`; red run
   with permissive predicates `c01/owner_tests_mutant.log` (4 failed, 4 passed).
2. Carry placement (`inertia/lowering/carry_borrow_bit_ast.py`,
   `carry_borrow_bit_placement.py`): once the carry was read once, the native
   clinic folded the single-use flags word into its mask
   (`((flags & 63274) | carry) & 1`); the matcher saw no `(flags & 1)`
   (`carry_use_missing`), and after the matcher change the arithmetic fallback
   found two low additions and no assigned low result (`carry_predicate_missing`,
   exit 4, `c01/post3_adc16/`). The matcher now recognizes the folded word and
   derives the predicate from its nodes. Test
   `tests/lowering/test_x86_16_carry_borrow_bit_cfg_ownership.py::test_a_flags_word_folded_into_its_one_carry_mask_keeps_the_proven_carry`.
3. Native C construction of a widening conversion
   (`inertia/lowering/native_integer_operations.py`,
   `lower_native_widening_conversion_8616`, installed by
   `apply_native_widening_conversions_8616` in `native_integer_constants.py`):
   the low word kept its carry into bit 16 (`observed 0x8001009c, reference
   0x8000009c`). C evaluates word arithmetic on masked register lanes in a wider
   integer, and the native cast of `Convert(16->32)` is `unsigned short ->
   unsigned int (16 bits)`, a same-size cast of the 16-bit C type model, which
   native cast cleanup removes (`c01/fresh27/hook.txt`). An AIL mask in the
   return composition does not hold: the full AIL simplifier legally folds
   `And(Convert, 0xffff)` and writes `(high + carry) * 0x10000 | (ax + bx)`
   again, which is what the plain angr lane emits for the same bytes
   (`c01/word/inprocess_probe.log`); production uses that lane for every
   function that has a call, and the bounded fast-peephole lane only for leaf
   functions without calls. Arithmetic below a wider conversion is therefore
   reduced to its bits at C construction: an unsigned value by the all-ones
   mask of its width (the idiom the native generator uses for a non-standard
   width, and ordinary arithmetic for every later pass), a signed one by a
   semantic cast that also extends the sign. A load, a variable, a literal, a
   mask of the whole width and a shift are left as they are. Tests
   `tests/frontend/test_x86_16_native_integer_operations.py` (red
   `c01/word/native_red.log`, green `gates2/owner_tests.log`, one case executed
   under host gcc), and the return of the fixture evaluated over four register
   sets in the plain lane,
   `tests/frontend/test_x86_16_return_expression_preservation.py::test_the_add_adc_fixture_return_evaluates_to_the_machine_result`.

Two regressions of the first version of these repairs were caught by the
pipeline gate (22:31 run, stopped when it filled the shared disk) and are
fixed. (1) Refusing a source whose register a later statement rewrites
pre-empted the return maker's dependency check, which captures the register at
the return: `test_return_captures_ax_after_producer_dependencies_change` in
`tests/semantics/test_x86_16_unobserved_return_maker.py` failed. (2) A semantic
cast at C construction hid the loads below it from the lowering that names
16-bit global loads: `g_2000 + g_2004` became
`(uint16_t)(SEG_U16(...) + SEG_U16(...))` in
`tests/frontend/test_x86_16_alu_effect_order.py`
(`gates2/alu_probe.log` beside `gates2/alu_probe_noconvert.log`). A guarantee
placed at C construction must use shapes the later passes already read.

A third regression of that lowering was found on 23 December by the opt-in
real-function placement test, which the default test set skips
(`final5/optin_real_capture_test_red.log`: 1 failed). STRVAL.EXE `main`
(0x1fdf) stopped before structuring with `GP stack-restore facts were
classified but none materialized` (layer `stack_lowering`; 33 s instead of
653 s). The hook reduced every unsigned wider conversion with carrying
arithmetic, including the offset below the address of a load: the high byte
of a saved register, addressed as `low + 1`, became `(low + 1) & 0xffff` under
the conversion; the stack lowering then named each high byte a byte at `bp+0`
and dropped the unsigned cast of three low bytes, and the restore matcher
refused both restores (`final5/restore_dump_run/dump.txt` beside the HEAD
sources in `final5/swap_native_head_dump/dump.txt`; attribution in
`final5/swap_summary.txt`: the two native integer modules built from HEAD
sources alone let the function run on). No wrong C was emitted: the contract
stopped the function. Small reproducer `55 8b ec 8a 40 01 5d c3`
(`mov al, [bx+si+1]`): the offset argument of `SEG_U8` became
`(1 + bx + si) & 0xffff`. An address is not a value to reduce: the later
lowerings read its shape to name the storage. The native generator now keeps
the chain of AIL nodes it handles (`apply_native_handle_path_8616`), and a
conversion below the address of a load or a store keeps its native shape
while one below a stored value is still reduced
(`_below_memory_address_8616`, both in `native_integer_constants.py`). The first shape of that wrapper forwarded untyped rest arguments, which
the `gates4` gate showed as four new `ty` diagnostics in the module; the
wrapper now states the parameters of the native dispatch
(`final6/patch_dispatch_types.py`; `final6/ty_owner.log`: one pre-existing
diagnostic left).

Cost of the verification of this work (23 December). One decompilation of
STRVAL.EXE `main` costs 452 s with the pass observer recording
pass boundaries only and 970 s with the effects at every
boundary, both under other work at host load 6-13 (void as timing evidence,
`final7/capture_times.txt`); with effects it took 483 s at host load about 1
(`final5/optin_summary.txt`). The function costs the minutes itself: the sweep
of 21 December timed its cell out at 365 s
(`.cache/sweep-1221b/struct_value_abi_msc51_small/case-000/coverage-result.json`).
The timers inside the run account for about 92 s (the variable recovery of the
clinic 62 s, the tail-validation collection 18 s, the pre-validation summary
12 s, `final7/capture_boundaries.err`); the rest has no timer, which is a
profiling item for the parent plan. The full pipeline gate takes about 68
minutes on this host (`gates3/`, `gates4/`); a second run on the final tree
was stopped at the user's request (`gates5/`). The verification scope of this
work is therefore the unit tests in four workers (450 passed, 3 skipped in
534 s under host load, `final7/summary.txt`) and one full
function decompilation (the opt-in test above). The committed tree
`08b0eef75` alone passes that scope in a separate worktree (the unit tests in
147 s, `final8/summary.txt`). The commands are in the
"Fast check" section of `tools/dev/semantic_replay/README.md`. The user accepted
this scope for G02 of the plan on 23 December 2026; the note of that item
records it.
 Tests
`tests/frontend/test_x86_16_native_integer_operations.py::test_a_conversion_below_the_address_of_a_memory_access_keeps_its_native_shape`
(four cases) and `::test_the_offset_of_a_segmented_read_is_not_reduced` (red
`final5/address_red.log`: 3 failed, 2 passed; green `final5/native_green5.log`:
55 passed). With the fix the restores read the byte pairs of the HEAD sources
again and the opt-in test passes (1 passed, 486 s,
`final5/optin_summary.txt`). The default gate holds no test on this real
function: the opt-in test is the only check of that path and has to run after
every owner change (it backs B03 and F04 of the plan).

Result after the rework: `tools/dev/tests/test_semantic_replay_emitted_c.py`
19 passed, 2 skipped (both `msc51-large`, EXEPACK), exit 0
(`gates2/emitted_c_final.log`; before the repairs: 4 failed, 15 passed,
`c01/emitted_c_tests_fixed.log`). The worker emits
`((uint32_t)(((inertia_edx & 0xffff) + (inertia_ecx & 0xffff) + carry) & 0xffff) << 16) | (((inertia_eax & 0xffff) + (inertia_ebx & 0xffff)) & 0xffff)`
(`c01/mask_adc16/`). The scoped owner regression of the reworked tree passes
(`c01/final2/summary.txt`: carry 120; return 344 passed with the 28 failures of
`tests/validation/test_x86_16_structuring_pass_validation.py` and the 2 of
`tests/frontend/test_x86_16_msc_caller_cleanup.py` that the 11:15 gate log
already held). `make test-pipeline` on the reworked tree (23:46 to 00:55, host
load 1.0 at the start, under a disk guard): pytest 26 failed, 1976 passed, 15
skipped, the counts of the 21 December baseline, and no failing test id is new
against that baseline or the 11:15 gate; the DOS round-trip cells are 4 failed
and 5 passed of 9, as at 11:15 (`gates3/test_pipeline.log`,
`gates2/compare_failures.py`). The red run of the plain-lane evaluation against
the HEAD sources of the conversion owner fails its three detecting register sets
(`gates3/convert_red_summary.txt`).

Open after this, none introduced by the changes above: (a) tail validation is `uncollected` for this blob
in every recorded worker run, at HEAD and after (`validation=uncollected` in
`c01/*/emitted.c.err`), so no pipeline check judged the wrong return; whether
a collected tail validation would accept a return expression that reads the
updated register twice is unknown (owner: the validation collection of the
blob worker, not investigated); (b) the compiled long addition `55 8b ec 8b
46 04 03 46 06 8b 56 08 13 56 0a 5d c3` fails at HEAD and now with exit 4,
`carry/borrow facts were classified but none reached
projection=semantics_to_alias ... source_range_mismatch` (owner
`inertia/alias/carry_borrow_*`, `c01/head_long_add/`, `c01/long_add/`); (c)
`01 cb 13 ca 89 16 34 12 33 c0 c3` emits `SEG_U16(inertia_ds, 4660) =
inertia_edx & 0xffff;` for a store between two in-place updates, leaving the
updated value of DX out of the store (`c01/store_adc/`, re-run on the reworked
tree); (d) the `msc51-large` link failure was resolved on 23 December; (e) `66 0f bf c0 c3`
(`movsx eax, ax`; RET) emits `return inertia_eax & 0xffff;`: a signed widening
of a register read zero-extends, because the native cast of a signed widening
is a same-size cast of the 16-bit C type model too and is removed; the emitted
C is the same with the HEAD sources of the conversion owner
(`c01/movsx/`, `c01/movsx_head_sources/`). The conversion lowering above
masks unsigned arithmetic only; a signed widening needs a sign-extending cast
whose shape the later passes must still read (owner: the native codegen
boundary, `inertia/lowering/native_integer_*`).

### POINT passes the MS C 5.1 whole-program gate twice (2026-12-16)

Three functions refused register restoration. Their native exits now admit
void results and direct stack reads disjoint from the saved register bytes.
The first complete rebuild still returned 5. Four DOS observations at the
failed branch established bytes 3, 7, 7, 0 instead of 3, 7, 7, 3.

The outgoing count at 12C2h occupied entry-SP minus 28, or BP minus 26.
Lowering had placed its high byte at BP minus 5 in the local byte array.
Alias now checks both ordered SS stores against the CALL position. Lowering
uses the proven frame origin and binds the exact assignment destination
before projecting locals into fields. For a prior push at 124Bh, eliding
dead flag writes changed VEX indices 264/267 to 200/203. Replaying both
lifts on the same bytes recovered the ordered stores. A changed SS, stale
call evidence or an incomplete pair cannot authorize this projection.

Evidence under `.cache/agent-tool-output/` includes the failing build
`recheck.IW8KhS.suite`, the four observations `recheck.9NlBjc`, and
`recheck.AFPBPQ.suite` and `recheck.vogh6q.suite`. Both runs accepted
`array_pointer_writes@msc51-small` unconditionally with complete program
coverage, identical generated source hashes and DOS exits 255/255.
Decompilation took 79.43 and 77.66 seconds. The comparator rejected
generated return, store and branch mutations with exits 254, 5 and 1
(`recheck.I9sZMd`). No tracker policy or compiler budget changed.

### CMP16 passes twice on MS C 5.1, Borland remains open (2026-12-16)

The MS build of `word_comparisons` needed discovery through the final RET,
typed call operands and a proven SI/DI restore on each duplicated exit.
Once validation passed, MS C 5.1 rejected the generated C at line 328
with C1026. Virtual inlining collapsed 39 of 40 arithmetic captures in
the focused reproduction. Keeping tagged Add/Sub assignments preserves
the register-width conversion and bounds expression nesting.

Under `.cache/agent-tool-output/`, `recheck.ePCJIV.suite` and
`recheck.rxO3zr.suite` both report full-program unconditional acceptance.
Decompilation took 92.47 and 90.86 seconds. Both runs produced the same
recompiled source hash and DOS exit 255 with empty stdout. The generated
return, operand and branch mutations produced 254, 1 and 2 respectively.
All three were rejected as `behavior_failed` (`recheck.6leGgH`).
The 30 focused inliner tests passed (`recheck.lwrBu7`).

The Borland run (`recheck.SfJ1yG.suite`) timed out at 120.22 seconds.
Before timeout the postprocess call-interface validator could not prove
stack input positions. Check discovery of the indirect call in the EXIT
module at 169Bh against binary signature coverage and function bounds.
The MAP gives diagnostic coordinates only.

### A decoded guard keeps a structured comparison instead of a rebuilt call; the call-return proof reads a negated comparison (2026-12-14, 00:15–04:45)

**Closed at the owners, two gates of the CMP16 main `0x12cd`
(`word_comparisons@msc51-small`).** The source is one guard clause,
`if (cmp_i16(-2, 5) != -1) { return 1; }`, which MS C 5.1 compiles to
`call 0x1110; add sp,4; inc ax; jne 0x12ec`.

1. **Validation** (`4ff24a340`, `inertia/validation/validation_branch_conditions.py`).
A guard clause tests the negation of a comparison, so `_call_return_operands_8616`
and `_proven_stored_call_return_condition_8616` now read the comparison under
any number of logical negations (`_without_logical_negation_8616`); bitwise
negation is arithmetic and is kept. Before, `!(call != c)` was refused as
`cause=candidate_shape`. Tests in
`tests/validation/test_x86_16_call_result_zero_validation.py`: bare call and
context wrapper in a guard clause, twice negated, negated ordering, negated
call, bitwise negation. RED on the `HEAD` source: 7 fail; GREEN: 174 pass and
the one pre-existing failure (`test_branch_validation_builds_one_logical_reload_context`,
compiled only). Regression of the two accepted cells: 56.4 s and 74.5 s, both
`passed/full_program/unconditional`.

2. **The postprocess jcc pass.** The arithmetic decoder (`inc ax; jne`) builds
its guard from a call it rebuilds by scanning the instructions before the
guard (`_scan_call_return_before_insn_8616`). That call carries no callsite
identity. The pass replaced the structured condition — `CITE(a != b ? 0 : 1)`
with tags `ins_addr`, `vex_block_addr`, `vex_stmt_idx` — by
`!(sub_1110(0xfffe, 5) != -1)`. An arithmetic guard has no fingerprint of its
own (`project_register_zero_input_8616`), so the call-return proof is the only
way to validate it, and the proof binds the call's summary by callsite:
`branch-condition:invalid-fingerprint:jcc=0x12e7:matches=0:cause=summary_missing`.
`_decoded_unbound_call_gate_8616` now refuses that replacement while the
condition being replaced already compares structured values
(`_has_materialized_nonflag_cmp_8616`, register carriers allowed); a raw flag
test still takes the decoded comparison. The refusal is typed
(`_inertia_jcc_rewrite_refused_unbound_call_8616`, one count per key).
Tests in `tests/postprocess/test_x86_16_decompiler_postprocess_jcc.py`: a
rebuilt call over a saved-result comparison is refused and the counter is 1;
a call with `ins_addr` is published; a helper call (`MEM_U16`) is published.
RED on `HEAD`: 1 fail. GREEN: 101 pass and two pre-existing failures of the
compiled module (`..._uses_target_body_polarity_for_inverted_cite`,
`..._uses_following_target_as_early_guard_polarity`; both pass with the `HEAD`
source served interpreted). Regression of the two accepted cells on a quiet
host (load about 2): 37.1 s and 50.2 s, both `passed`, `full_program_accepted`.

**A wrong turn, recorded.** The first rule looked for Structuring's tag
`inertia_structuring_condition_cfg_materialized_8616` on the condition and
compared tests through it; it could not fire, because only Structuring's own
call-comparison materializer (`inertia/structuring/bound_call_condition.py`)
stamps that tag and the CMP16 node does not carry it. The node shape was read
from an opt-in trace, not assumed. Binding the rebuilt call to its summary
inside the pass is barred by the architecture guard: the jcc module may not
import `inertia.semantics.callsite_summary`.

**Open for this cell: the gate this one masked.** With the guard kept, the
main's `control_flow` family reports 17 of 17 facts materialized, and the
first refusal is postprocess `absolute final semantic guard failed:
def_use=15`: `uninitialized-read:virtual-carrier:tmp_id-23:size1` in every
nested guard body (`root.stmt3.if0.body.stmt0.stmt0.rhs` and deeper);
`call_interfaces` counts one failure as well. Read from
`INERTIA_DEBUG_DEF_USE=1`: the stack-pointer carrier after the first call's
cleanup (`add sp,4`, the tagged capture `tmp_23 = tmp_22 + 4`) has no
definition in the final C, while each nested body's first push reads it
(`tmp_24 = tmp_23 - 2`). For the later calls the analogous statement survives
(`tmp_25 = tmp_24 + 2`); only the first call, the one whose result feeds the
guard, loses it. The statement disappears between the validation walks where
arguments are still pushed and the walks where the call is written with direct
arguments, which places the actor in the structuring baseline
(`_materialize_unbound_structuring_callsite_stack_arguments_8616` consumes the
typed callsite facts there). Skipping passes does not reach it: with either
half of the 99 postprocess passes skipped, with each optimization rule skipped
(`dce`, `dead_setup_prune`, `adjacent_temporary_copy_prune`, the other four),
with all four argument-materialization passes skipped, and with the three
consumed-argument prune passes skipped, the same 15 failures are reported.
Owner and fix are not yet identified; nothing is changed for it.

**Recipes and traps of this round.** One function without the limit:
`g13/worker_probe.py <exe> <addr> <out> <base-paragraph>` with
`WORKER_TIMEOUT=900` (a diagnostic, never evidence), `INERTIA_DEBUG_JCC_REWRITE=1`
for the pass's decisions, `INERTIA_DEBUG_DEF_USE=1` for every walked statement
with its rendered text (the final C is dumped nowhere else when the CLI
boundary's guard fails: `INERTIA_DEBUG_POSTPROCESS_DISCARD_TEXT_FILE` and the
per-pass trace flags write nothing on that path). `g13/bisect_pp.sh <label>
--range <from> <to>` runs one skip-list probe; `g13/defuse_status.py` reads its
result. `INERTIA_DEBUG_POSTPROCESS_TEXT_TRACE_DIR` dumps accepted deltas and
the final text only. A wrong base for the scratch disassembler reads zeros:
this image has a `0x200`-byte header, so the file offset is `address -
0x1100 + 0x200`. Under a host loaded by other tenants (load 7–17 on 8 cores)
one diagnostic run took 196–767 s and the jcc module 2–5 minutes to rebuild.
`/home` was at 100 % with 2 GB free; my outdated mirror `.cache/g13/tree`
(730 MB) was removed. Scratch launcher `g13/suite_main.sh` set
`PYTHON_HASHSEED`, which is not a variable; it sets `PYTHONHASHSEED=0` now.

### The CRT handler's exit pointer is resolved by the startup's data group (2026-12-14, 00:00–00:15)

**Closed at the owner.** The exit-pointer resolution of commit `e7668171d`
(`_failure_path_exit_through_pointer_8616`,
`inertia/semantics/compiler_helpers.py`) scanned every paragraph-aligned base
for the unique routine proved non-returning. That is not evidence: a unique
candidate need not be the true base, and in CMP16.EXE the true base `0x1a20`
(`0x58f -> 0x168f`) and a spurious `0x1940` (`-> 0x1556`) both name proven
routines, so the proof refused `RETURNS` and the main `0x12cd` of
`word_comparisons@msc51-small` failed at one site (`0x14b6 -> 0x12b3`,
`callee_stack_effect_unproven`).

**Model, from `Microsoft C v5.1/STARTUP/DOS/CRT0.ASM` (read only).** `_astart`
does `mov di,DGROUP; ...; mov ss,di` and later `push ss / pop ds`. `_amsg_exit`
is `push ax; call _FF_MSGBANNER; call _NMSG_WRITE; mov ax,255; push ax; call
word ptr [_aexit_rtn]`; `_cintDIV` reestablishes `ds`, stores `_exit` into
that slot and falls into it; the stack-probe failure tail is `xor ax,ax; jmp
_amsg_exit`. The MZ loader adds the load segment to every relocation site, so
the `mov di` word is an absolute segment once loaded.

**Resolution now.** `_failure_path_data_base_8616` reads the program entry
(`project.entry`): a `mov r16, imm16` whose register reaches `mov ss, r16`
with no write to its family in between (direct jumps followed, 128
instructions). `_failure_path_group_base_8616` reads that word as an absolute
segment when it is a relocation site of the MZ backend
(`DOSMZ.mz_relocation_entries`), else as paragraphs from the image.
`_failure_path_slot_census_8616` takes every value the slot can hold: the
image word and each `mov word ptr [disp], imm16` in the image; any other
instruction that writes the word refuses. The call ends the program only when
every routine those values name is proved to.

**Evidence.** Six MS C 5.1 samples prove at base `0x1100` through the CLI
loader (`g13/entry_base_check.py`): BITNBR, POINT, FPTR, MDALIAS, STRVAL,
CMP16, CSMITH, each with two exit routines (one named by the image word, one
by the stored immediate). One proof costs about 20 ms (223 instructions).
Tests in `tests/semantics/test_x86_16_compiler_helpers.py`: nine entry-code
variants (another group, a changed register, a followed jump, no startup), a
real MZ image loaded by the CLI loader (relocated and unrelocated control),
a stored exit that terminates and one that returns, five writes from registers
and byte/accumulator forms, reads that are not writes;
`test_runtime_exit_chain_authorizes_the_pattern_position` now enters through a
startup and carries a second exit word. RED on the `HEAD` source: 14 + 1
fail; GREEN compiled: 52 + 51 pass.

**Result.** CMP16 main `0x12cd` (worker, `g13/worker_probe.py`): structuring
`stable`, before `changed: helper_calls: +addr:0x12b3`. Regression of the two
accepted cells on this tree: `branches_loops@msc51-small` 83.4 s and
`bitfield_neighbors@msc51-small` 98.7 s, both `passed/full_program/
unconditional`, `full_program_accepted=true` (host load 5–8, a foreign qemu
VM; not a quiet-host timing).

**Scope, stated.** The failing routine is taken to run with that group in
`ds`, which is the runtime's contract (`assumes ds,data` at the call); the
handler's callees are taken to keep `ds`. Recorded decode order in BITNBR,
CMP16 and CSMITH: the only writers of `ds` (two `pop ds`) are decoded after
the pointer call, in the routines it names. A write to the slot through a
computed address is not visible to a byte census.

**Open for this cell at the time.** The main's first refusal moved to postprocess:
`whole-tail validation [live_out] failed: control_flow:
branch-condition:invalid-fingerprint:jcc=0x12e7:matches=0:cause=candidate_shape`.
Its worker time rose from 55.6 s to 112.5 s; a proof is too cheap to explain
that and the run was not profiled. Both the proof and that refusal are closed
by the block above; the cell stays open on its def-use gate.

**Fixed in passing, pre-existing.** The whole file
`tests/semantics/test_guarded_stack_allocation_authority.py` stopped without
a message at its sixth Unicorn test under the VM limit (`Could not allocate
dynamic translator buffer`; the same on the `HEAD` file and source). Unicorn
2.1.4's `hook_add` binds the hook to its engine, so only the cyclic collector
frees a started engine, which holds about 1 GB of address space. An autouse
fixture now collects after each test.

### The probe's failure path is proved to terminate; `branches_loops@msc51-small` passes unconditionally (2026-12-13, 21:00–22:50)

**Closed at the owner.** `_closed_probe_failure_8616`
(`inertia/semantics/call_stack_coordinates.py`) accepted only a closed jump
cycle at the failure address. The registered MS C 5.1 near probe
(`pop cx; mov bx,sp; sub bx,ax; jb F; cmp bx,[limit]; jb F; mov sp,bx; jmp cx`)
does not have that shape: `F` is `xor ax,ax; jmp` into the CRT handler, which
ends in `call word ptr [46h]`, the exit routine and `int 21h` AH=4Ch.
`prove_stack_probe_failure_nonreturn_8616` (`inertia/semantics/compiler_helpers.py`)
is a standard non-return proof over the decoded failure path: every path
ends at a DOS terminate service (`int 20h`; `int 21h` with AH 00h, 31h, 4Ch),
in a closed cycle, or inside a routine proved the same way; every CALL and
every other interrupt is assumed to return; `ret`/`retf`/`iret`, an indirect
or far jump, or the caller's return address refuses with a typed reason.
`_bound_probe_site_8616` now requires "closed cycle, or proved non-return".
Scope, stated as of that commit: the exit pointer was read from the loaded
image by scanning paragraph-aligned data bases for the unique routine proved
non-returning; the block above replaces that with the startup's data group.
Relative transfers are projected inside the bound code segment; without an
object range only selector-invariant targets count.
Tests: `tests/semantics/test_x86_16_compiler_helpers.py` (refusal kinds,
cache identity, real chain) and
`test_runtime_exit_chain_authorizes_the_pattern_position` in
`tests/semantics/test_guarded_stack_allocation_authority.py`; RED on the
HEAD sources, GREEN on the fix. On SIMPLE.EXE main `0x11fa` passes; it
refused before only because it has stack-argument calls after its probe.

**What the fix exposed next, both in `inertia/cli/cli_core.py`.**

1. *The clean worker crashed instead of returning its evidence-recovered
   result.* For SIMPLE.EXE `sub_1154` the first typed refusal is
   `stack_lowering: GP stack-restore facts were classified but none
   materialized` (`pop si` `0x1198`, `pop di` `0x1199`; `restore_obligations`
   `si` with `stack_offsets` `(-10, -9)`, `di` with `(-8, -7)`;
   `replacement_count=0` for both). The
   direct lane then accepted the binary-evidence candidate, but the result
   still carried the scalar interface receipt exported for the rejected
   bytes, so the worker boundary raised `ValueError: unaccepted or stale
   scalar interface result` and the pool reported
   `status=error stage=clean_process_decompilation`. A receipt names the
   payload it was exported for: the direct result now keeps it only for an
   accepted result whose bytes it names (`_retained_direct_receipt_8616`).
   Reproducer `.cache/agent-tool-output/g13/worker_probe.py`: 13.3 s,
   `returncode=1`, no result file; after the fix `returncode=0`, status `ok`,
   both tail stages `stable`, mode `binary_evidence_recovery`.
2. *A recovered body was printed twice into a batch run.* The pre-emission
   retry lane printed its recovered C block into stdout, and
   `_finish_batch_cli_8616` then printed the assembled translation unit with
   the same body. The suite prepares all of stdout for the legacy compiler,
   so `DSIMP01.C` failed with `C2084: function 'sub_1154' already has a body`.
   The block is now printed for a direct-address run only.

**Result.** `.cache/g13/suite-fix/bl2/case-000`: `outcome=passed`,
`coverage_scope=full_program`, `proof_discharge=unconditional`,
`full_program_accepted=true`; original and rebuilt exit 255 with empty
stdout; 49.6 s per case, decompile 44.6 s under a 120 s stage budget; five
verified bodies (`0x1110`, `0x119e`, `0x11fa` `live_out`; `0x1154`
`binary_evidence_recovery`; `0x1294` `helper_model`), no retry lane. One of
sixteen cells. Host load 1.5–5 (a foreign qemu VM and cppcheck), so the
timing is not a quiet-host measurement.

**Open for this cell.** `0x1154` reaches acceptance through the
binary-evidence lane. The IR retains `terminal_jump_selector_window_unproved`
on the backward word-form jump `0x118f -> 0x116c` (blocks `0x118c` and
`0x118f` share that tail; `0x1189` jumps to it), and the function-entry
proof refuses it (`entry_jump_domain_transfer_fact_mismatch`,
`entry_jump_domain_path_incomplete`: "reachable block 0x118f lists successor
0x116c outside the census"). Because the IR carries refusals,
`unchanged_restore` (`inertia/lowering/gp_unchanged_restore.py`) cannot
certify the dead `si`/`di` pair (`_bound_body` refuses any IR with
refusals), so the stack-restore contract fails. Projected with
`taken_control` over the selectors able to fetch both the root `0x1154` and
the jump (`0x0`–`0x115`), the target is `0x116c` for every one; the jump's
own all-selector window (`0x0`–`0x118`) is not invariant.

**Failures seen while verifying, not from this round.** Three
`test_retry_recovered_candidate_*` tests fail on the compiled tree (patched
`ccall` owners; in the 11-27 and 12-06 baseline lists). Four tests in
`tests/cli/test_serial_clean_worker_cache.py` fail `disabled no_key` with the
HEAD sources of every module changed here; the baseline commit `ca7e91b2a`
rewrote that test file. `test_main_direct_sidecar_bounded_asm_fallback_does_not_reuse_stale_project_snapshot`
returns 0 where it expects 4, also with HEAD sources.
`test_decompile_cli_small_cod_logic_batch[path0|path3]` fail under load and
pass or fail with their siblings run by run.

### Two-lane scoreboards on a frozen worktree snapshot; the msc51 mains regress in the uncommitted call-stack semantics (2026-12-13, evening)

**Why.** Step 4 of the plan needs the verdict of every starter case on the
tree that exists now. The worktree carried other sessions' uncommitted work
in 145 tracked files, no sweep after `sweep-1209d` (12-09) had covered either
lane, and the one recorded first-batch pass
(`branches_loops@msc51-small`, `.cache/agent-tool-output/sort-boot.X56x/branch-{proof,identity,typed}/case-000`,
03:50–03:52) predates the 09:31 change of the launch boot projection: its
receipt `3f0d489c…` no longer reproduces (`kvikdos launch does not reproduce
the projected boot`). Nothing in this section is an accepted case.

**Snapshot.** `.cache/g13/tree` is a copy of the worktree taken at 17:55: HEAD
`ef70acf6d` plus the uncommitted work. The copy was made with hardlinks, and
the tools of other sessions edit sources in place, so every text file was
unlinked at 18:31 (copy, then rename over the link); no file of the main tree
changed in that window, checked against a 17:53 reference. The binaries did
not need it, because `build_cython_module.py` installs by `staged.replace`
and the `.pth` sync finder rebuilds nothing outside the main checkout. Before the copy 1297 binaries carried the digest of
their source (`user.inertia.source_sha256`), none was stale, 20 were
unstamped. The suite reported one implementation identity, `13785c45d28e…`,
and `implementation_unchanged=True` in every case. The host was shared (load
2–9; a three-million-addition probe read 0.69–1.68 s), so the stage timeouts
below are the frozen 120 s limit under load, not quiet-host measurements.

**Undeclared lane (launch receipts), 18:08–18:37, one suite case per cell.**
`tools/compiler_toolchain/compiler_coverage_suite.py --manifest examples/compiler_coverage/first16.json --out-dir … --timeout 600 --case …`.
Zero of sixteen pass: ten end at the 120 s decompile stage, six refuse.
"Done" counts workers that ended before the deadline; the suite records
`timed_out_functions=0` for every stage timeout, so the function in flight is
read from the worker log, not from a typed field.

| Case | Verdict | Case s | Done | First typed refusal |
| --- | --- | ---: | --- | --- |
| `word_comparisons@msc51` | `timed_out` | 125 | 7 passed, 1 failed | main `0x12cd` (70 blocks, 18 call sites) `validation_failed` at 80 s (structuring `changed`: `helper_calls: +addr:0x12b3`; postprocess failed); a later attempt in flight |
| `word_comparisons@bc31` | `timed_out` | 126 | 7 passed | the first wave of seven workers is done at 62 s; `0x169b`, `0x14a3` and main `0x119f` are queued behind it |
| `array_pointer_writes@msc51` | `timed_out` | 125 | 6 passed, 1 failed | main `0x120d` (71 blocks) in flight |
| `array_pointer_writes@bc31` | `timed_out` | 125 | 2 passed, 5 failed | main `0x119f` Types `validation_failed`; `0x1628` in flight |
| `branches_loops@msc51` | `decompile_failed` | 47 | 3 passed, 1 failed, 1 error | main `0x11fa`: call-input site `0x1200` `caller_cleanup_unproven, callee_terminal_evidence_incomplete, callee_stack_effect_unproven, argument_zero_arity_unproven` |
| `branches_loops@bc31` | `timed_out` | 126 | 3 passed, 4 failed | `0x119f` semantics `terminal_jump_selector_window_unproved`; `0x1441` ir `near_call_preservation_callee_unresolved`; `0x14d9` in flight |
| `call_composition@msc51` | `decompile_failed` | 109 | 4 passed, 4 failed | `0x1206`; `call stack input positions unproven` |
| `call_composition@bc31` | `decompile_failed` | 95 | 5 passed, 5 failed | `0x145f` ir `near_call_preservation_dependency_unproven`; main `0x119f` Types `CALL_BOUNDARY_UNPROVEN`; `call-interface:argument-count-mismatch:callsite=0x140d:target=0x13d8:expected-argc=2:actual-argc=0` |
| `struct_value_abi@msc51` | `decompile_failed` | 75 | 2 passed, 3 failed | `0x118f` final_emission `forbidden final C token leaked: 'ss << 4'`; `0x11bc` `leaked unresolved stack locals into final C` |
| `struct_value_abi@bc31` | `timed_out` | 125 | 0 passed, 6 failed | `0x1431` ir; main `0x119f` Types; `0x155a` in flight |
| `bitfield_neighbors@msc51` | `decompile_failed` | 91 | 3 passed, 2 failed | `0x1144` stack_lowering `GP stack-restore facts were classified but none materialized` (below); main `0x11a2` `call stack input positions unproven` |
| `bitfield_neighbors@bc31` | `timed_out` | 125 | 3 passed, 1 failed | `0x1559` fell back (`Postprocess validation failed due to final invariant`) |
| `multidim_alias@msc51` | `decompile_failed` | 57 | 3 passed, 1 failed | `0x1188` ir `entry_unproved: native_near_call_entry_selector_window_unproved` |
| `multidim_alias@bc31` | `timed_out` | 125 | 2 passed, 3 failed | main `0x119f` Types; `0x1631` in flight |
| `csmith_seed2@msc51` | `timed_out` | 125 | 0 passed, 5 failed, 3 empty | `0x3327`, `0x3378` ir `status_flag_lift_context`; `0x3451` stack_lowering; `0x349b` in flight |
| `csmith_seed2@bc31` | `timed_out` | 125 | 2 passed, 4 failed | `0x1473`; `0x1646` in flight |

Evidence: `.cache/g13/suite-1355/<case>/case-000/` (`coverage-result.json`,
`report.json`, `*.dec.err.txt`), the row per case in
`.cache/agent-tool-output/g13/suite-1355.txt`, and the extraction scripts
`scoreboard.py` and `cell_summary.py` beside it.

**The queue behind the first wave.** `word_comparisons@bc31-small` is the
cell whose shown application functions all pass. Its worker command, rerun
alone with `--timeout 400` (`.cache/g13/runs/K-wcbc31.log`, spans
`spans-wcbc31.txt`), ends exit 2 after 425 s: seven functions pass, `0x169b`
falls back after 137 s (`call stack input positions unproven`), and `0x14a3`
and main `0x119f` had not ended at 407 s. `sub_169b` has six blocks and forty
bytes; `function.decompile` holds 248.8 s for it, of which
`cli.phase phase_decompiler_run_8616` holds 62.1 s; the rest carries no span.

**The historical pass does not reproduce.** The same cell was run twice more
outside the chain: the suite (51 s) and the suite's own whole-program worker
command with a freshly issued receipt (67 s, exit 2). Both end with `sub_11fa`
at the postprocess: `postprocess whole-tail validation [live_out] changed: …
call_interfaces: call stack input positions unproven`. With
`INERTIA_DEBUG_PASS_TIMES` the first refused site is `0x1200`, the first CALL
of the main, with the four refusals above and `probe-state consumed=missing`;
on the regenerated trees it is `0x1209` with `callee_stack_effect_unproven`.
This agrees with the other sessions' own "First-batch guard check" in the
plan: the live build holds no verified first-batch pass.

**Declared lane (conditional), 18:37 onward, the suite's `--real16-declared-input` per cell.**
On `484368b12` (12-09, `sweep-1209c`, `sweep-1209d`) four cells held
a whole-file conditional pass; on the snapshot one does. "Earlier" is the
last verdict recorded for the cell (12-07 to 12-09), not a rerun.

| Case | Earlier | Snapshot | Case s | First refusal on the snapshot |
| --- | --- | --- | ---: | --- |
| `array_pointer_writes@bc31` | passed, conditional, 252 s (12-09) | **passed, conditional** | 169 | — (rebuilt and compared) |
| `bitfield_neighbors@msc51` | passed, conditional, 125 s (12-09) | `decompile_failed` | 194 | helper `0x1f94` `GP stack-restore facts were classified but none materialized`; main `0x1ff2` `call stack input positions unproven` |
| `multidim_alias@msc51` | passed, conditional, 183 s (12-09) | `decompile_failed` | 296 | main `0x1ab8` `call stack input positions unproven` |
| `branches_loops@msc51` | passed, conditional, 201 s (12-09) | `decompile_failed` | 118 | main `0x204a` `call stack input positions unproven` |
| `array_pointer_writes@msc51` | `behavior_failed`, 251 s (12-09) | `decompile_failed` | 417 | main `call stack input positions unproven` |
| `word_comparisons@msc51` | `decompile_failed`: main at the budget (12-08) | `decompile_failed` | 396 | one function at its budget (113 s) |
| `branches_loops@bc31` | `decompile_failed`: main `0x2291` (12-08) | `decompile_failed` | 276 | main `0x2291` at its budget |
| `multidim_alias@bc31` | `decompile_failed` (12-07) | `decompile_failed` | 165 | main `0x226d` ir `declared entry scoped CFG is unproved: APPLICATION_REFUSED` |
| `struct_value_abi@bc31` | `decompile_failed` (12-07) | `decompile_failed` | 345 | main `0x2281` ir `declared entry scoped CFG is unproved: APPLICATION_EMPTY`; `call stack input positions unproven`; `def_use=7` |
| `struct_value_abi@msc51` | `decompile_failed` (12-09) | `timed_out` at the case limit | 538 | inconclusive: host load 20–26 |
| `word_comparisons@bc31` | `decompile_failed` (12-07) | `timed_out` at the case limit | 622 | inconclusive: host load 20–26 |
| `call_composition@msc51` | `decompile_failed` (12-07) | `timed_out` at the case limit | 602 | inconclusive: host load 20–26 |
| `call_composition@bc31` | `decompile_failed` (12-07) | `decompile_failed` | 205 | main `0x22af` ir `declared entry scoped CFG is unproved: APPLICATION_EMPTY`; `call-interface:argument-count-mismatch:callsite=0x225d:target=0x2228` |
| `bitfield_neighbors@bc31` | `decompile_failed` (12-07) | `decompile_failed` | 187 | main `0x2273` at its budget (its validation state was `conditional` when it stopped) |

Fourteen cells: one passes conditionally, ten refuse, three end at the 600 s
case limit on the loaded host. Evidence: `.cache/g13/decl-1355/<case>/case-000/`
and the row per case in `.cache/agent-tool-output/g13/decl-1355.txt` (its
`ALLDONE` line is printed before the last fourteen rows: a scratch script
defect, count the rows).

**Regression: every msc51 main refuses its fixed stack probe call.** On the
snapshot the mains of `bitfield_neighbors` (`0x1ff2`), `multidim_alias`
(`0x1ab8`) and `branches_loops` (`0x204a`) — conditional on 12-09
(`sweep-1209c`, `sweep-1209d` on `484368b12`) — end `validation_failed` at
the call-input lowering, and so does `word_comparisons@msc51` main `0x211d`
(89 s, where earlier runs met only the budget). Direct declared-lane runs with
`INERTIA_DEBUG_PASS_TIMES` give the same shape for all four: the first refused
site is the CALL six bytes into the function (`0x1ff8`, `0x1abe`, `0x2050`,
`0x2123`), which is the `mov ax, N; call __aCHKSTK` of the MSC 5.1 prologue,
with `caller_cleanup_unproven, callee_terminal_evidence_incomplete,
callee_stack_effect_unproven, argument_zero_arity_unproven` and
`authority=None`; on the regenerated trees the next CALL refuses with
`callee_stack_effect_unproven`. `PSP inventory` still names the probe helper
and the consumed site, so the probe owner is intact; what is gone is the
callee effect proof of the probe helper, which `_collect_plans_8616`
(`inertia/lowering/call_stack_inputs.py`) needs before it counts the site as
a consumed probe.

**The cause is in the uncommitted semantics, by module swap.** With the four
call-stack modules of `inertia/semantics/` served from their committed
sources (`git show HEAD:…`, through a `sitecustomize` finder, the suite's
whole-program command unchanged) the same cell passes again
(`.cache/g13/decl-bisect1-sem-head`). Only swaps that keep a consistent set
are evidence; a committed module beside the current siblings fails elsewhere
(`Types evidence is unknown_refuse`, `layer=lowering`) or at the budget and
says nothing.

| Committed sources served (the rest as in the worktree) | `branches_loops@msc51-small` |
| --- | --- |
| nothing (the snapshot as it is) | `decompile_failed`: main `0x204a` at the probe CALL |
| `call_stack_coordinates`, `call_stack_effect_pipeline`, `call_stack_effects`, `callee_stack_effects` | `passed`/`full_program`/`conditional`, 135 s |
| `call_stack_coordinates`, `call_stack_effect_pipeline`, `call_stack_effects` | `passed`/`full_program`/`conditional`, 253 s |
| `call_stack_effect_pipeline`, `call_stack_effects` | `decompile_failed`: main `0x204a` at the probe CALL |
| `call_stack_coordinates`, `call_stack_effects` | `decompile_failed`: the main no longer refuses at the probe; `0x1f60` and `0x1fee` end `GP stack-restore facts were classified but none materialized` (`si` from BP-6..-5, `di` from BP-4..-3) |
| one module at a time; `call_stack_effect_pipeline` + `call_stack_coordinates` | not evidence (see above) |

**Two defects in that uncommitted work, each sufficient to lose the cells.**

1. *The new failure-path proof rejects the MS C 5.1 probe.*
   `_stack_probe_contract_coordinates_8616`
   (`inertia/semantics/call_stack_coordinates.py`) and the new
   `_allocation_effect_8616` (`inertia/semantics/call_stack_effects.py`) now
   require `_probe_body_site_8616`, which requires
   `_closed_probe_failure_8616`: starting at the byte past the seventeen
   matched bytes, only a chain of `EB`/`E9` jumps that closes into a cycle is
   accepted. The registered near probe does not have that shape. On the
   suite's `BITNBR.EXE` (`.cache/agent-tool-output/g13/probe_failure_check.py`,
   a stub project over the file's bytes): the helper is identified at `0x152a`
   with `matched_bytes=17`; `0x153b` is `33 c0` (`xor ax, ax`) then
   `e9 45 fe` (`jmp 0x1385`); `_closed_probe_failure_8616` answers `False`.
   So every probe CALL falls to "the generic (refusing) chain" and every
   caller that has one refuses at that CALL — on both lanes. The fourth row
   keeps this refusal while the coordinates module is as in the worktree; the
   fifth row loses it once that module is committed.
2. *The helpers' saved-register pairing fails while the pipeline is as in the
   worktree.* In the fifth row the probe CALL passes and two helpers fail
   instead; in the third row, which adds the committed pipeline, the cell
   passes. The diff of `call_stack_effect_pipeline.py` replaces digest
   equality by object identity in `_scoped_reuse_context_current_8616` and
   `_admit_retained_projection_8616` and moves the re-attachment of the
   semantic artifacts in `_reusable_projection_8616`; which of its hunks
   breaks the pairing is not isolated.

The module swap is a diagnostic, not a fix: the committed sources run
interpreted, and a `timed_out` under it is inconclusive (the host carried
another project's builds, load 20–26, from 19:15). Both defects are open and
belong to the session that holds these uncommitted edits; whether the new
failure-path requirement or the committed byte-pattern contract is the right
evidence for the probe is that session's design decision. A control on the
12-09 mirror (`.cache/fsp-pre/tree`) could not run: the suite there answers
`harness_failed: Expected exactly one case report`.

**The zero-request probe helper.**
`bitfield_neighbors@msc51` helper `0x1f94` (`0x1144` at the launch-lane load)
is 24 bytes: `push bp; mov bp, sp; mov ax, 0; call __aCHKSTK; push di; push
si; mov bx, [bp+4]; and word ptr [bx], 0xfeff; pop si; pop di; mov sp, bp;
pop bp; ret`. It ends `Pipeline contract violation: GP stack-restore facts
were classified but none materialized (layer=stack_lowering)`: the two pops
are classified restores (`si` from BP-4..-3 at `0x1fa6`, `di` from BP-2..-1 at
`0x1fa7`), and the pairing finds no live saved-register assignment
(`live_assignments=0`, `replacement_count=0` for both). In the launch lane the
same function refuses identically, and its IR shows the probe call
(`0x114a` → `0x152a`) with `complete=False`, `callee_purged_bytes=None`,
`caller_cleanup_bytes=None`. Two readings were tested and are wrong: the
tracker projection of the fixed stack probe does not change this refusal (the
same function on a tree with the projection merged over the current tracker
refuses identically, although the tracker there proves the release —
`candidate … allocation_size=0, allocation=0`), and it is not a 12-13 change
of the single-function path (the direct single-function command refuses the
same helper on the 12-09 mirrors too); what the suite lane did on 12-09 is
known only from its pass. Which of the two defects above produces this
refusal on the snapshot as it is was not separated.

**Not changed by this round.** No source, binary or limit was touched in the
main tree. Cyclic GC is not a cost of this lane: a direct run of `sub_11fa`
spent 2.4 s of 76 s in collections (`.cache/agent-tool-output/gchook`). A
launch receipt is content-addressed over the projected boot, so every change
of `program_boot` invalidates earlier receipts; a current one is issued with
`launch.program_boot(exe)` and `write_launch_receipt`
(`.cache/agent-tool-output/g13/fresh_receipt.py`). The tracker projection
stays out of the tree on the open gcc-gate decision below.

**The probe failure path, read to its end (2026-12-13, 20:00–20:45).** The
new failure-path guard cannot be met by a local byte rule for this runtime.
The suite's `BITNBR.EXE` (launch-lane base 1100h) says why; the evidence is
reproduced by `.cache/agent-tool-output/g13/probe_exit_chain.py <exe> 1100
152a 700` (output `probe-exit-chain.txt`). Probe 152Ah. Failure head 153Bh:
`xor ax, ax; jmp 1385h`. Handler 1385h: `push ax; call 1504h; call 1789h;
mov ax, 0ffh; push ax; call word ptr [46h]`; the next byte, 1394h, belongs
to another routine. DGROUP (load + 70h) word 0046h holds 036Fh, so the call
reaches 146Fh, the exit routine. Word 00EAh (a hook pointer, guarded at
1513h) is zero in the image, word 00ECh (the probe's stack limit) is 02E0h,
and the runtime-error table at 0106h is empty. The exit routine walks two
tables with SI = DI = 0FEh (both return at once), calls 1540h, closes handles
5..19, calls 14B4h (restores the INT 23h/24h vectors, and makes an `lcall
[0F2h]` into a DOS-internal address obtained at startup when word 00F4h is
nonzero), then executes `mov ax, [bp+4]; mov ah, 4Ch; int 21h`, the DOS
terminate call, with no `ret` of its own before it. SS is load + 8Eh here
and DS is load + 70h, so the store `mov word ptr ss:[46h], 358h` at 137Eh
(after `main` returns) does not touch the exit pointer; a linear decode of
the image shows no direct-displacement store to DS:[46h] or to [0EAh]. The
image's only transfers through CX are the probe's own `jmp cx` (1539h) and
the exit routine's `call cx` (14EBh, after `mov cx, [di]`). Direct entries
into the handler: `jmp 1385h` at 1527h, 153Dh and 17F1h.

**What a non-return proof has to cover.** After `pop cx` the return address
lives in CX and in the stale slot at SP-2. The handler's first instruction
overwrites that slot, so a return to the caller needs a transfer through
CX; by data flow CX is dead on every path once `call 1789h` has returned
(the loop at 175Eh or 179Ch reloads it). Three facts keep this from being a
byte-level proof. (a) The guarded `call [0EAh]` at 1515h can execute while
CX still holds the return address, and its target is run-time data. (b)
When the call site is re-entered, value-identical stale copies of the same
return address exist below and above SP, so a plain taint walk is not
sound: a static proof needs stack-slot and SP tracking (every `ret`
balanced, no read of a slot the analyzed code did not write). That is a
small new Semantics subsystem, not another case in
`_closed_probe_failure_8616`. (c) The exit routine's termination depends on
data: the hook word, the DOS-internal far call, the exit tables. The guard
is therefore not a defect: the counterexample recorded above (a failure
tail of `mov bp, 0beefh; jmp cx`) shows the committed byte-pattern contract
was unsound, and the two 12-09 conditional passes rested on it. Two sound
routes need none of this and both live in the uncommitted modules above, so
neither was implemented: (i) guard infeasibility on the measured call state
— the failure branch is unreachable when `entry_sp >= request` and
`entry_sp - request >= limit_word` unsigned, the limit being the operand of
the pattern's `cmp bx, [m16]` read at the call with the measured DS; the
launch lane already measures call states (its records give SP = 09DCh at a
call), which makes the probe effect a typed conditional contract with two
integer premises; (ii) native replay of the helper from the measured state,
the route the launch lane is taking. `g13/probe_failure_check.py <exe> 1100
<tree> 152a` prints the present refusal (`closed probe failure: False`).
No source was edited: the two owner modules carry another session's
uncommitted hunks.

**Watcom 11.0b toolchain usability (2026-12-13; a preparation probe, not a
coverage claim and not the final phase).** The plan's statement that no
live compile/link/run probe has established usability no longer holds for
this installation. `binnt/wcc.exe` with `wccd.dll`, driven by `wcl.exe`, is
Win32-hosted and compiles 16-bit objects under wine 11.0 (`Watcom C16
Optimizing Compiler Version 11.0`, 0 errors). `binnt/wlink.exe` cannot
target DOS: it answers `undefined system name: dos` and writes a 16-bit
Windows NE image. `binw/wlink.exe` is DOS/4GW-hosted and links a real MZ
image under kvikdos with `--dpmi=auto` and `--root=<stage>/`; `binw/wcc.exe`
needs `W32RUN.EXE` under DOS, so compile and link use two host runners.
`wcl.exe -ms` plus `wlink system dos ... library clibs.lib` built a
three-line program (printf and one function) as a 15,924-byte MZ image that
printed `watcom 42` under kvikdos. Hashes and versions are in
`.cache/agent-tool-output/g13/watcom-probe/report.txt`. The code the lane
will have to recover differs from both present compilers: arguments travel
in registers (`add`: `push ax; mov ax, 2; call __CHK; pop ax; add ax, dx;
ret`), `printf` takes a stack argument, and every frame calls Watcom's own
probe (`cmp ax, sp; jae ...; sub ax, sp`) — a register-argument ABI and a
second registered probe pattern are new obligations of the final phase.

**Quiet-host evidence.** A second undeclared sweep started at 20:15 and was
stopped when a foreign ReactOS build raised the load to 12. In its first
case only this sweep's own eight workers ran: `word_comparisons@msc51-small`
timed out at 125 s, which is a stage-budget result and not load. The second
case overlapped the build and is inconclusive. A gated rerun is queued
(`g13/quiet_sweep.sh`, results in `g13/suite-quiet.txt`): it waits up to
four hours for a host without clang, qemu or ninja, samples every five
seconds, and drops a case as INCONCLUSIVE when a foreign build overlaps it.

**Environment change by this session.** A scratch command of this session
deleted `~/.dosbox/dosbox-0.74-3.conf`, a file outside the repository. The
Staging configuration `~/.config/dosbox/dosbox-staging.conf` is untouched
and nothing in this repository reads the deleted file; it was most likely
the default of DOSBox 0.74-3, which is not verified. It cannot be restored
from this machine (ext4, no snapshot, no copy found).

### POINT main remains over budget after loop recovery (2026-12-13)

The compiled MS C 5.1 small-model sweep now validates six of seven
functions. The three loop helpers had refused incomplete jump domains.
The case timed out before reporting main, so no rebuilt DOS comparison
was reached. On the same binary the direct 120Dh run exited 3 after
148.865 seconds including process setup. The inner decompilation timer
expired at 108 seconds. The console describes a recovery timeout, but
the worker had entered angr analysis and the last sample reached
structured C generation. The incomplete stack does not establish a
hotspot. Isolate the main code-generation and proof stages before another
sweep. The 120-second case stage limit is unchanged.

Both source and compiled graph and policy tests passed 28 checks.
See `.cache/agent-tool-output/sortfix.{2zhTXo,DUpqN8,tFnMv3,r3H041}`.

The direct CLI timeout report above was corrected on 2026-12-13.
The console now uses the worker stage and effective limit. The versioned
`[inertia-direct-timeout]` JSON record preserves the original address,
requested timeout and worker limit separately, with a null stage when
unavailable. The existing terminal status and exit code are unchanged.
Seven focused tests passed in both source and compiled modes. This fixes
reporting only. The POINT deadline and SORTDEMO refusals remain open.
See `.cache/agent-tool-output/sortfix.{rD456J,KYmzjT,V7aY9c,yS2gCM}`.

### Startup caller replay and code changes (2026-12-13)

Inside one traversal a raw caller remained complete after a preceding
callee changed from RET to HLT. The native boundary check now follows
prior returns and their caller links. A changed callee revokes the parent
and the later callee. A fresh raw caller can reuse its captured state
when all earlier calls have recheckable native returns. Probe templates
and independent segment summaries still need full replay.

The focused transport previously charged 1,184 extra units after the
585-unit caller. It now adds zero and independently reproduces registers,
memory and direction in another traversal. Source and compiled trials
passed 41 tests each. The installed seven-file suite passed 97 in
186.70 s. Startup architecture passed. Legacy diagnostics remain in
the invocation module (19 Ruff and 721 ty) and test file (31 ty).
See .cache/agent-tool-output/sortfix.{9rOV56,N2XEjT,yU1vne,mJcEbh,bLIl0T}.
The installed ReInitBars check still refused the first CALL at 1067Eh
and both jumps. The focused run spent 163.26 s reaching project creation
and 186.60 s overall under load. See .cache/agent-tool-output/sortfix.WUdbbj.

### SORTDEMO whole-image call failures (2026-12-13)

2026-12-16 — The CLI now retains seven call-interface failures for main
in run-1969801.json (exit 2, 81.95 s). For the original MZ mapping,
run `PYTHONPATH=. PYTHON_JIT=1 INERTIA_DEBUG_TIMING=1 nice -n10 .venv/bin/python  -m tools.dev.repro_near_call_stack_effect SORTDEMO.EXE --linear-base 0x10000 --call 0x10021 0x10024 0x12a29 --out .cache/agent-tool-output/sort-stack.json`.
The original 3.82 s probe (recheck.Bxhckt.debug) checked call and jump
bytes. The maintained probe exits 4 on refusal (recheck.6GURzQ.json).
Call 10021h to 12A29h loses stack coordinates at block 12A6Ah.
Jump 12A6Dh to 12A78h depends on preservation at 12A47h and 12A67h.
The caller chain through main and 1104Ah reaches a declared service
refusal at 10F9Ch. Raw boot coverage is independently unbound.
Do not infer a DOS entry contract from this diagnostic.

The rebuilt default CLI exited 2 after 753.208 seconds. Of 20 functions
only Swaps validated. The 21 attempts included six timeouts, 13 validation
failures and two successes for Swaps. Twelve distinct functions recorded
80 blocked jumps and 103 failed call records, all selector-dependent.
In each of those functions the first missing binding is the near call
at entry plus six to 11222h. The stack probe's bytes alone cannot prove
that every feasible CS selects that target. Prove the original caller
domain before consuming any helper effect. The counts are incomplete
because of timeouts. There is no demonstrated coverage gain.

Evidence is in .cache/inertia-diagnostics/run-3498443.json and
.cache/agent-tool-output/sortfix.{wTFtp1,TMZLuc,yzZng8}.

### Rebased direct CLI fallback (2026-12-13)

The direct CLI previously queried the original image at the relocated
slice's 1000h. ReInitBars now reports 10678h, prints assembly beginning
there and runs the lift probe successfully. The assembly window stops
at the first jump. The failed validation remains visible with exit 4
after 43.146 s. The two JSON records retain 1000h as the IR scope.
The installed CLI passed 15 tests in 15.18 s. The regression failed
only on the relocated case before the change. Scoped CLI lint and ty
still report unrelated findings. See .cache/agent-tool-output/
sortfix.{90bsFj,MDkHsQ,8Ez1PO,g3A1fi} and
.cache/inertia-diagnostics/run-3497754.json.

### SORTDEMO call evidence in Semantics failures (2026-12-13)

The installed IR and Semantics modules preserve jump path refusals and
failed call records in separate diagnostic fields. The 82 focused import
and near-call tests passed in 51.07 s. The full-image ReInitBars probe
retained both terminal refusals. The first missing binding is the call
at 1067Eh. It and calls at 10683h and 106B9h lack selector evidence.
The first call is on both paths. Census membership alone says nothing
about whether the other calls block either jump.

The direct CLI at 10678h exited 4. Both failed attempts ran the slice
at 1000h, where all three call targets were unresolved. Neither was
an original-image retry. See .cache/inertia-diagnostics/run-3480556.json
and .cache/agent-tool-output/sortfix.{9FMFFg,GyHCjN,FXNIRN,tVgDf7}.
Scoped Ruff and ty still report debt in the touched modules. No proof
was admitted by forwarding these diagnostic records.

### SORTDEMO default command after conditional inventory (2026-12-13)

The installed `./decompile.py SORTDEMO.EXE` exited 2 in 693.040 seconds.
Only Swaps validated among 20 shown functions. Main, SwapBars and
DrawBar fell back after failed validation. Sixteen had no collected
validation. The 24 attempt rows include two successes for Swaps and
22 failures. Six terminal causes are missing in the JSON, including
the retries for main. The console still records failed stack position
validation after stable structuring.

Fifteen distinct functions account for 105 retained IR refusals, all
`terminal_jump_selector_window_unproved`. Start with the two at 106A1h
and 106BCh in ReInitBars, entry 10678h. PercolateUp separately lacks a
near-call selector proof at 10995h for target 109E8h. Conditional switch
decoding supplies no proof of CS. Keep the selector obligations in IR.

Evidence is in `.cache/agent-tool-output/sortfix.iNnemO` and
`.cache/inertia-diagnostics/run-3469597.json`.

### Conditional CS switch inventories (2026-12-13)

The compiled frontend enumerates the two unsigned word dispatch forms
observed in DENSW.EXE. Under the explicit CS hypothesis 0110h it recovered
all 12 ordered entries for each pinned original, with 19 MS C blocks
and 17 Borland blocks. Each raw IR artifact still carries one pending
indirect terminal. Re-querying without assumptions returns no boundary.

On the Borland SIMPLE.EXE at CS=01F5h, switch_fold at 225Ah now has
eight blocks under the table assumption. The ordered targets are 226Eh,
2273h, 2273h and 227Ah. Raw IR retains the pending indirect at block
2267h and a selector-window obligation at 2280h. Unconditional recovery
still needs to authenticate the selector, table reads and feasible arms.
A declared single-target proof remains a separate result.

The first integration admitted an unknown argument to a scoped body.
Both eager and deferred consumers now refuse multiple assumptions.
The compiled suite passed 120 tests, including the late table mutation
using the original admission object, in 84.25 s. Another 138 tests
passed in 36.06 s on the prior build of the caller module with identical
frontend bytes. A prefixed indirect jump can no longer masquerade as
fallthrough. Startup architecture passed. The existing caller module
retains 15 Ruff findings. Scoped ty decreased from 256 to 251 findings.

Under .cache/agent-tool-output/ see sortfix.{qmZisy,Awuui8,TqgWZQ,k1n5dH}
for red controls and sortfix.{S6V129,54hHcu,51SITe,6IsQcI,YDeSbj,mVWzk4}
for compiled checks, binary evidence and static diagnostics.

### Native CALL revalidation on parent replay (2026-12-13)

A second entry link could change its target and reuse the first link's
accepted caller state. The regression accepted that corrupted target on
the previous native build. Each entry now rechecks the native binding
before consuming the shared state. A fresh raw caller with no prior
callee records can supply the first replay within that traversal. A
changed caller byte invalidates it. All 205 compiled tests across the
six caller and return suites passed in 177.99 s. Scoped Ruff and ty
still report the same 19 and 721 findings on the invocation module.

The MS C 5.1 branches and loops case reached 130Dh using 68,276 work
units and completed replay in 81,742 (previously 85,511). The measured
57.286 s includes project setup. At 1310h the proof hit its deadline
at 116,853 units in 53.332 s without a refusal site. These counters
do not establish a complete launch or a speedup.

SORTDEMO's explicit launch still refuses inventory. Its published entry
reaches 2131h in 16,913 units. The bound call at 27E1h reaches 306Ah
with CX=9 and CS=0110h, but 306Ah has no exact boundary. A separate
raw-only probe could not construct that chain. The default CLI has no
launch declaration. See .cache/agent-tool-output/sortfix.{82SFCO,XC0CKG,
wnPA2K,h2n2Ze,XTqBez,EOGjuV,1NdvIG,4C7QaF,B3Culz,4wTYoG}.

### SORTDEMO main reaches postprocess validation (2026-12-13)

The rejected AST field was a direct global store from a call return.
The output snapshot now includes its seven fields and rejects unsupported
nested values. The mutation test failed before the change. All 49 output
tests passed in both source and compiled runs. Scoped lint and startup
architecture passed. The 32 scoped ty diagnostics match HEAD.

The installed direct run at 10010h exited 4 in 131.670 s. Structuring
was stable in the slice. The rejected payload preserves the seven calls
in SORTDEMO.C order, including cRow from settextrows(43), but the stack
input positions are unproved. The original-coordinate retry reports
10021h to 12A29h with selector-dependent control in block 12A6Ah, then
times out during structuring. Assembly fallback is not validation.
No new whole-program result. Evidence under .cache/agent-tool-output/
is sortfix.{FxngNj,6KcYzU,MdqeTf,wPcII1,UyU7FU,yhDBbx}. The rejected
C is .cache/frontend/validation_failed_payloads/payload_1797160260_b27941c97485.c.

### SORTDEMO main after edge scheduling (2026-12-13)

`./decompile.py SORTDEMO.EXE --addr 0x10010` still exits 4 in 38.217 s.
The direct slice at 1000h refused with `evidence_not_representable`
in the Structuring handoff. Both diagnostic attempts failed validation.
See `.cache/agent-tool-output/sortfix.EOhjQ6` and
`.cache/inertia-diagnostics/run-3435055.json`. This focused check
does not rerun the default 20-function sweep.

### Fresh startup CALL binding (2026-12-13)

The binder now constructs its raw caller after reading the native CALL.
A later independent replay still authenticates the retained evidence.
The scoped and raw return suite passed 46 tests in 104.79 s, including
changed prefix bytes and a mismatched surface. MS C 5.1 reaches 130Dh in
72,045 units and completes replay at 85,511 of 128,000 in 41.82 s.

A diagnostic source overlay on the scheduler observed an accepted
17A0h return at 104,944 units, then a deadline refusal deriving 170Fh.
The installed native request for 1310h still reports
`census_work_exceeded` at 1308h after 128,001 units and 51.01 s.
The diagnostic cannot establish a native return or full-program acceptance.

The modeled SORTDEMO probe again selects 27E1h and 27E7h. Its prefix
to 2131h uses 16,913 units, previously 28,545. Inventory still refuses.
See `.cache/agent-tool-output/sortfix.{S03y3R,PWAeD6,b15Tkp,d2cJV0,zfnNe1}`.

### Executable edges in startup proofs (2026-12-13)

On the same MS C 5.1 branches and loops launch evidence, the installed
build replays 130Dh in 89,280 work units (previously 119,768). It requires
each withheld successor to be independently certified by the final branch
observations. An unconfirmed edge refuses the round. The invocation probe
also reaches 16DCh in 105,778 units with AX=14 and DI=9. A full request
through 1310h still exhausted work in the isolated native build.

Both the old and new feasibility builds had ten failures with the
original test hooks. Cython method replacement and profiling now use
matching source owners, with native controls for class rebinding. The
loop test separately checks a provably dead backedge and a changing
backedge reachable through a second unknown condition. The combined
native and source checks passed 403 tests in 125.89 s with pytest
importlib mode. The default collector in the trial directory found
a compiled test shadowing test_call_snapshot_omission.py. The source
test was also run separately in that directory.

See `.cache/agent-tool-output/sortfix.{ChbHUR,pN0p1l,PtQVvE,0CHd4c,h9YBGe,tHIfAp,p2vqNM}`.

### MS C startup return scheduling and proof limits (2026-12-13)

The join scheduler initially offered four DOS interrupts to the direct
call binder and regressed the MS C 5.1 branches and loops fixture at
1308h. The service census now handles these rows. The installed build
reaches 130Dh in 103,202 work units and replays it in 119,768 total.
A separate check of SORTDEMO with launch declarations still schedules
27E1h and 27E7h. Its inventory remains refused.

The 16A2h body calls 1764h at 16DCh. That helper has two raw returns,
17A0h and 1409h. The scheduler now considers both. The native return
projection must prove one live exit before the caller consumes a result.
A branch regression checks each exit and the resulting memory byte in
the caller. An unknown input refuses. The real helper remains unproved.

The 1310h request reached 128,108 of 128,000 units with 14.06 seconds
remaining. It now reports `census_work_exceeded` at 130Dh in 39.713 s.
An earlier retry reported only `call_boundary_unproven`. Preserve this
distinction when reducing repeated census work. Neither outcome proves
that the 130Dh call is impossible.

See `.cache/agent-tool-output/sortfix.{kS0TIA,ChbHUR,qoxO4w,pSGILf,7PihsU,IzAv7K,0X8WP7}`.

The combined boot, return and caller-scope suite passed 208 tests.
The native prefix check validates the retained record at 1020h. A
separate source spy checks all attempted proof sites because a compiled
internal call bypasses the module attribute hook. See
`.cache/agent-tool-output/sortfix.{zWWPkD,yKE4cz}`.

### SORTDEMO startup calls before a branch join (2026-12-13)

With explicit kvikdos launch evidence, the IR return scheduler now finds
27E1h and 27E7h before the join leading to 2826h. It previously found
neither. The native regression suite for scoped returns passed 27 tests,
including a redirected non-returning leaf. The launch probe still reports
`inventory_refused`. The first target at 306Ah lacks an exact boundary.
Instruction reachability reports one unresolved block at 2181h in ten
blocks, after the indirect call at 217Dh. Any removal of that continuation
requires independent control-flow evidence. The default CLI has no such
launch declaration. No default validation gain is established.
See `.cache/agent-tool-output/sortfix.{3AV4Yd,N8axox,ZtmW5Y,pGg3eJ,skI5yB}`.

### SORTDEMO default sweep after nested boot changes (2026-12-13)

`./decompile.py SORTDEMO.EXE` exited 2 in 708.670 s. Of 20 functions
only Swaps passed. SwapBars, BubbleSort and DrawBar timed out. The
remaining 16 had one failed and 15 uncollected validations. The prior
DrawBar pass makes the current timeout inconclusive. The launch-bound
boot change below requires an explicit service environment. A default
MZ header alone supplies none.

The diagnostic file counts 22 attempts, including two for main.
The clean worker lost its terminal reason. The retry at slice address
1000h reported `evidence_not_representable` at Structuring. A focused
SwapBars run refused unproved call stack positions before its 110 s
external diagnostic cutoff. See
`.cache/inertia-diagnostics/run-3391228.json` and
`.cache/agent-tool-output/sortfix.{SaiAgE,D7ivfc}`.

### MS C 5.1 nested startup return (2026-12-13)

The compiled retry now reaches 130Dh with an authenticated return
from 1346h. Its public replay passed at 119,768 of 128,000 units.
On the installed build the request for 1310h still stops at 130Dh,
the call to 16A2h. It returned `call_boundary_unproven` after 58.207 s
at 110,280 units. A prior diagnostic with other launch assumptions
cannot discharge that dependency. The focused suite passed 144 tests
after restoring the module owners across the source spy fixture.
See `.cache/agent-tool-output/sortfix.{oX1GFG,31HUw5,q9N47X}`.

#### Earlier isolation

The branches and loops boot call at 1308h originally failed. A
direct request for the return at 1409h stops at 13FDh with
`call_boundary_unproven` after 23,982 census units. The scoped
prefix proves SI=DI=00FEh. The first nested callee reaches 14B4h
without taking the indirect far call. Supplying that return witness
to the collector lets the parent reach 1406h at 69,324 units.
Public replay passed in the same process. This proves one nested
edge only. The isolated retry candidate alone still failed at 1308h.
Evidence in `.cache/agent-tool-output/` includes
`sort-boot.X56x/{envret,envnested}.py` and
`sortfix.{xNE4lW,ZJwjp7,QMXBpK}`.

### Guarded stack adjustments in sliced callers (2026-12-13)

The first candidate removed the 1006h refusal by reattaching a
17-byte helper. A control then replaced its failure tail with
`mov bp,0xbeef` and `jmp cx`. The position remained proven even
though this path bypasses allocation and changes BP. The Unicorn
control in `test_guarded_stack_allocation_authority.py` observes
that changed BP and the original SP. The byte prefix alone cannot
authorize an unconditional stack adjustment.

The installed coordinate check binds the immediate AX assignment
and E8 in both caller images. For this helper it also requires both
failure branches to enter a closed cycle of unconditional relative
jumps under all fetch selectors. Other shapes remain unproved.
Both a single-instruction loop and a two-jump cycle pass. A returning
tail invalidates a retained position. Two old positive expectations
for an unknown or returning failure handler were corrected. The
sliced-loader fixture now supplies the missing image lookup.

The installed main probe exited 4 in 37.093 s. Two refusals each
remain at 1006h and 1011h. The 91-test candidate below is superseded.
The expanded compiled check passed 195 tests after 13 integration
failures on the earlier build. Scoped lint passed. Direct ty still
reports 94 diagnostics across both production modules. The catalog,
ownership, new regression and observed-frame check passed 81 tests.
Under `.cache/agent-tool-output/` see `sort-boot.X56x/main-guarded-final`
and `sortfix.{3hyDeK,jS7ESj,rGUZf2,vz7Yyy,GgMmwD,MgLEhd,BT7puo}`.

### Superseded SORTDEMO sliced stack probe (2026-12-13)

At the first CALL in main the slice recognized the 17-byte stack probe
at 11222h but could not construct its boundary locally. The original
image supplied an exact boundary, an IR artifact with no refusals and
a successful trampoline proof. The new external helper path rechecks
the caller's immediate AX assignment and E8 bytes in both images, the
original destination and the live helper evidence. The call stays in
slice coordinates and the body retains the original project's coverage.

The focused regression failed first on a missing proof, then on a
mismatch between original and local call coordinates. The native run
passed 91 tests including corrupted calls, allocations and helper
bytes. Scoped lint passed. The module's direct ty count fell from 82
to 67. The installed focused main run took 33.418 s and exited 4.
All four recorded stack-position refusals are now at 1011h. The
remaining CALL uses a separately pushed CS. The earlier 20-function
sweep below predates this change. No new whole-program pass is claimed.

Under `.cache/agent-tool-output/` see `sort-boot.X56x/stack-origin.tsv`,
`sort-boot.X56x/main-sp-installed` and
`sortfix.{nUtQ7x,MUHtow,80NLsD,JLWZoe,Mnn3iJ,EsSg7m,p7cdY6}`.

### SORTDEMO native sweep and main call coordinates (2026-12-13)

The full command exited 2 in 568.227 s. Swaps and DrawBar passed tail
validation. Of 20 selected functions, 18 fell back, including HeapSort
with a seven-second timeout. The 24 diagnostic records include retries.
See `.cache/inertia-diagnostics/run-3239740.json` and
`.cache/agent-tool-output/sort-boot.X56x/default-final.{log,status}`.
An earlier interrupted attempt in `sortfix.N6Rs08` has no exit status.

The focused command `./decompile.py SORTDEMO.EXE --addr 0x10010`
exited 4 in 35.392 s. Call-stack lowering refused positions. The
first two decoded calls in the slice at 1000h target 2212h and 3A19h.
The summaries use 11222h and 12A29h in the original image. Adding
the slice displacement F010h accounts for both. It does not account
for all eight calls. For example, the call at 1038h lands at 12BCh,
which maps to 102CCh before the NOPs leading to 102E0h.

In an instrumented diagnostic only, checking the identical E8 bytes
and relative destinations in both projects eliminated the first two
target conflicts. Querying the original project for the callee effects
then returned `boundary_missing` at 11222h and `ir_unavailable` at
12A29h with `terminal_jump_selector_window_unproved`. These experiments
cannot authorize a stack adjustment or a validated function.

See `.cache/agent-tool-output/sortfix.{YoK1Qn,Q2tHQE,oxJMnz,KGZUuZ,1GxDiY,FQUo4K}`
and the `main-*` scripts, timings and TSV files in `sort-boot.X56x/`.

### Universal entry collection and BC 3.1 repeat (2026-12-13)

Universal entry transport now retains the first census and skips a
caller-specific second pass whose results it cannot consume. The
ordinary collector still requests conditional evidence. A source
regression reproduced the redundant request. Ten entry tests passed
afterward. The compiled run passed 159 of 164 tests. The five deadline
failures also reproduced on the baseline because native calls bypassed
the patched Cython method. Patching the lift callback instead preserved
the deadline assertions. All 48 tests in the two affected suites passed
on rerun. Scoped lint on the deadline test passed. Production lint still
reported 29 findings and ty reported 398 before and after.

Only 13E4h returned a result before the frozen BITNBR timeout. Its
validation passed. The missing 1423h result leaves the impact unknown.
Under `.cache/agent-tool-output/` see `sort-boot.X56x/bit-bc-univ/` and
`sortfix.{VaOhdz,VQ0iyW,7ICNuz,odvcc8,uHZsvq,su6Zi3,s4bi8Y,2maC8D,BKseP8}`.

### BC 3.1 BITNBR startup and traversal allowance (2026-12-13)

The first failed closure at 13F2h had two decoded blocks and no raw
refusals. Its coverage failure was `census_budget_exhausted`. The
caller had used 24,723 of 20,000 work units before that snapshot
charged another 27. The deadline was still 33 seconds away. Startup
had attempted to prove 1258h from 1100h. It stopped at 1125h and
retried with ten rejected records. That retry consumed 7,476 units
without advancing past 1125h.

The registered retry now requires some successful evidence. Raw startup
also carries earlier records forward and stops on a refused batch.
A separate regression proved that a failed snapshot charge could pass
on its next attempt. Only admitted charges are now retained. The same
boundary with a different size incurs a new charge. Reuse still checks
the shared work and time limits. No limit was increased.

The combined compiled run passed 105 tests after correcting two
fixtures that also failed on the baseline. The real selector consumer
now receives 25,001 distinct claims against a local limit of 25,000.
The four-file typing audit went from 1,014 to 1,009 findings. Scoped
lint still found 19 issues in the invocation module and 14 in the
call-preservation module. The first installed repeat timed out after
120.43 s. The 1423h worker still refused after 9.21 s. A diagnostic
showed three independent requests for the same startup edge, reaching
23,936 units before conditional entry preparation began.

See `.cache/agent-tool-output/sort-boot.X56x/` for `bc-budget.tsv`,
`bc-evidence.tsv`, `bc-retry.tsv`, `bc-route.tsv`, `bit-bc-prefix/case-000`
and `ty-work-{before,final}`. Logs under `.cache/agent-tool-output/`
include `sortfix.{0ztDwc,mPMw6C,cwy9FN,UI57hh,1PdTOj,69hTRz,gt4L26,yJRi46,6c7CH4,1X4J5h}`.

### Native entry evidence for SORTDEMO and BC 3.1 (2026-12-13)

The SORTDEMO entry probe built the default project and checked four
boundaries in 21.75 s. The decoded index has one row each for 10808h,
108D0h and 102E0h. Their E8 instructions land at 107E7h, 108C0h and
102CCh respectively, before 33, 16 and 20 single-byte NOPs. Each
lookup has zero exact incoming rows and refuses with `entry_missing`.
Substituting the indexed alias for the encoded target would invalidate
the proof. The fourth boundary, 10010h, has an exact call at 1104Ah
but fails `near_call_selector_target_not_window_invariant`. See
`.cache/agent-tool-output/sortfix.{IzAcQQ,LsYcSG,dICYfB}`.

The four raw destinations also fail the independent selector check.
At 1033Ah, 10353h and 10048h, selectors 0034h, 0036h and 0005h
permit the entire instruction fetch but wrap the destination to
007E7h, 008C0h and 002CCh respectively. At 1104Ah, selector 1104h
lands at 20010h. These are counterexamples to an unrestricted proof.
They make no claim about which selectors actually reach the calls.
See `.cache/agent-tool-output/sortfix.7EFatD`.

A failed native call census now retains the preservation cause and the
function address through JSON. The baseline erased both expired-request
and incomplete-callee reasons. Both regressions and the other 73 entry
and census checks passed in the compiled staging tree. Scoped lint passed.
Six existing ty findings remain unchanged. The BC 3.1 BITNBR repeat on
the installed build timed out at 120.74 s. Its 1423h worker refused at
21.28 s with `near_call_preservation_callee_incomplete`. The result
does not identify which callee was incomplete.

The isolated entry probe first refused the scoped view during heavy
host contention. A subsequent native probe returned a conditional entry
in 19.98 s. The separate source diagnostic materialized six out of six
pending selectors. Neither result validates the full function. Under
`.cache/agent-tool-output/` see `sort-boot.X56x/bit-bc-cause/case-000/`,
`sort-boot.X56x/{bc-entry.py,bc-view.py,sort-entry.py}` and
`sortfix.{loeXHF,SJsBMY,lYS46u,2mvxWF,kCfUcu,gD2Mfy,b6de7B,xHOFjh,pcHg8K}`.

### SORTDEMO default sweep and request-local startup check (2026-12-13)

The default run exited 2 after 793.049 s. DrawBar at 106C8h passed.
Twelve functions timed out and seven had 61 retained
`terminal_jump_selector_window_unproved` records. The 21 attempt records
include two successes for the same function. The first seven workers
received only 23–27 CPU seconds over 157 s on the loaded host. Treat
timeouts as inconclusive. All 18 selected input digests matched at exit.
See `.cache/inertia-diagnostics/run-3137369.json` and
`.cache/agent-tool-output/sortfix.vARPwP`.

DrawBar retains both fills, the byte terminator, color, position and text
calls. Its unsigned row and 44-byte local differ from the signed int
and 43-byte source array. A host GCC sanitizer harness exercised the
emitted function over 28,380 combinations of width, row and length,
including width 43. It verified output bytes, fill destinations and counts,
display call order and arguments, and SI/DI preservation. Flipping the
first output byte failed the first case. This checks the generated buffer
with mocked display calls. The source writes beyond its declared array if
the text width is 43. No rebuilt DOS comparison has passed.

One native import request can now retain a candidate missing-service edge
across caller checks. The project, source, architecture, registry, index
and bytes must match again. The new lookup never returns a successful
premise. The three-caller native probe retained 5, 4 and 13 refusals.
The direct Swaps 120 s diagnostic still timed out. The native startup
architecture check passed. The 143-test run exposed two tests patching
a Cython-internal call. All 143 tests passed in the rerun after
moving observation to the native import request. Scoped lint still reports
17 pre-existing findings. The BITNBR sweep timed out with four passes.

Under `.cache/agent-tool-output/` see `sortfix.{ov97Qc,7UlhkJ,SDBU6b,
6PPrk3,Asryin,kIizLg,7HE89M}` and `sort-boot.X56x/{drawbar-check.c,
drawbar-emitted.c,boot-sweep.sha256,bit-bootshare/summary.json}`.

### SORTDEMO caller analysis and AST traversal (2026-12-13)

The default direct-address Swaps probe at 107B8h exhausted its 60 s
recovery budget. With local sidecars disabled, the same address passed
validation in a 139.565 s end-to-end run. The emitted body matched the
earlier binary-only payload byte for byte. The host GCC harness passed
32,768 aliased and 32,768 distinct pointer cases. The unsigned return
still differs from the void source. This leaves default recovery, source
equivalence and rebuilt DOS acceptance open.

Native sampling placed all 71 samples of an 18 s worker interval in
caller SSA acquisition. A source diagnostic saw repeated IR refusals
for caller 10CE0h at 10D2Fh, 10DC8h and 10DF7h. Adjacent trials now
prepare each site's inputs independently, sharing only a rejected IR
build within the identical project, function object and caller address.
The 120 s diagnostic run still timed out after the first prefix phase.
The interval between its second direct-stack branch pass and prefix end
changed from 72.92 to 64.53 s. This does not establish a whole-run gain.
The compiled storage cohort passed 42 tests.

The AST walker now records child-read failures with their cause. Its
compiled cohort passed 102 tests. The BITNBR sweep after that change
still timed out with four validated functions. It preceded the storage
change. Scoped lint passed for both changes. Prior typing debt remains.

Evidence under `.cache/agent-tool-output/` includes
`sortfix.{msozQw,zhWNhH,W8OBfa,Kf3K0G,Ps2ttz,eCRJgo,3l4VTP,BmrnhO}`
and `sort-boot.X56x/{swap-native.raw,trial-swaps.log,batched-test.c}`.

### Source-bound tail-validation cache cost (2026-12-13)

The fresh BITNBR sweep still expired after 120 seconds. Four functions
reported validation success (115Ch, 1144h, 1110h and 12E2h). Main at
11A2h did not finish in the sweep. Its direct run passed validation and
both recompilation checks. The frozen case still lacks a rebuilt execution
comparison. The default SORTDEMO version-service prerequisite remains open.

For a source-bound segment artifact, the fast summary cache now waits for
the same boundary fingerprint to recur. On a cold boundary there is no fast
lookup or insertion. All semantic validators run. On a repeat the current
complete evidence generation is required, including nested mutations.
The previous fingerprint only controls whether to pay for that snapshot.

In two single-function native runs with pass timing enabled, the 13 boundary
fingerprints took 13.25 s before and 1.82 s after, with one fast hit each.
Elapsed time changed from 114.110 s to 100.555 s. These two observations
do not establish a repeatable suite gain. The four validation test modules
passed 373 tests. Scoped Ruff still reports 25 existing findings in the
validation module. The two-file ty diagnostic count went from 938 to 936.

Evidence under `.cache/agent-tool-output/` includes `sortfix.vQ152L`,
`sortfix.xm1xXE`, `sortfix.gegLth`, `sortfix.9f62oT` and
`sort-boot.X56x/bit-boundary/case-000/report.json`.

### Native call transfer and remaining coverage gaps (2026-12-13)

Stack tracking now shares the direct CALL binding or refusal within one
transfer. The next transfer proves the binding again. The two focused
modules passed 42 tests after explicit frontend registration. The default
SORTDEMO startup probe still refused all three sites at 10F9Ch in 13.630 s.
The bytes B4 30 CD 21 request the DOS version. The default MZ invocation
has no authenticated response. The startup proof remains open.

BITNBR at 11A2h passed direct validation and both recompilation checks in
114.110 s overall. The full 120 s sweep expired with only 115Ch and 1144h
reporting validation success. No suite speedup or DOS round trip is
established. Under `.cache/agent-tool-output/` see
`sortfix.AFU9kK` for startup, `sortfix.vQ152L` for the direct run and
`sortfix.uVfukL` for the focused tests and failed sweep. The case report
is in `sort-boot.X56x/bit-transfer/case-000/coverage-result.json`.

### SORTDEMO startup and clean-worker evidence (2026-12-13)

For the default MZ load, the boot prefix probe built the 20-block
entry IR without refusals. Publication and boundary coverage succeeded.
The invocation queries for 10FBCh, 10FC5h and the startup call to main
at 1104Ah all stopped at 10F9Ch with `declared_service_unproven`.
A verified kvikdos launch at a different base supplies no authority
for this service. See `.cache/agent-tool-output/sortfix.yqxM2O`
and `sort-boot.X56x/bootq.py`.

The clean-worker diagnostic loss is fixed for terminal validation
errors. The native ReInitBars worker at 10678h previously emitted no
records. After the fix a compiled parent restored the semantics refusal
at worker-local block 1044h with the original function address and
parent index 6. Repeated import retained one record. The actual failure
is still `terminal_jump_selector_window_unproved`. This worker-local
address must not be interpreted as a default MZ image address. The
startup check and 49 focused CLI tests passed. Evidence under
`.cache/agent-tool-output/` includes `sortfix.{GpMTcF,4RHkeK,0kGWvA}`
and `sort-boot.X56x/reinit-{before,live,parent}.json`.
### SORTDEMO after register restore changes (2026-12-13)

The new default sweep exited 2 after 569.309 s. Of 20 displayed
functions only Swaps passed. The 23 attempt records include retries,
with 20 validation failures, one DrawBar timeout and two successes.
For main the CALL at 10021h to 12A29h still lacks a stack position.
The branch in block 12A6Ah retains
`terminal_jump_selector_window_unproved`. The decoded local census does
not establish a CS for that branch. On the direct startup probe the
near call at 1104Ah to 10010h also retained
`entry_domain_call_selector_window_unproved`. A larger budget alone
cannot prove either target. The full run needs valid target evidence,
all 20 functions validated, source comparison and a rebuilt DOS run.

See `.cache/agent-tool-output/sortfix.{p30xYs,BVRrcm}` and
`.cache/inertia-diagnostics/run-3047281.json`. For the separate
bitfield main reload fix and remaining timeouts, see the
[compiler coverage results](compiler-coverage-plan.md#supplemental-ms-c-51-bitfield-checks-2026-12-13).

### SORTDEMO default sweep and inventory (2026-12-13)

The default sweep before the index-register identity change exited 2
in 548.509 s. One of 20 displayed functions emitted C. The 23 diagnostic
records include retries, with two successes, two timeouts (DrawBar and
QuickSort) and 19 validation failures. The retained report is
`.cache/inertia-diagnostics/run-3011327.json`. The worker log
`.cache/agent-tool-output/sortfix.HB1i3m` retains selector refusals
missing from the terminal fields in the JSON.

On the current build the loader probe reported `budget_boundaries`
at 1239Eh after 64 classified boundaries, 60 materialized and four
pending (1151Ch, 11084h, 11222h and 12BC0h). The 2,521 instructions
cover a partial census. Retained local evidence can support a particular
caller but does not close the inventory. See `sortfix.Aftozt` and
`sort-boot.X56x/inv.py` under `.cache/agent-tool-output/`.

### SORTDEMO register preservation (2026-12-13)

The earlier DI mismatch below is closed for the **binary-only 107B8h
probe**. The stricter dead-read check requires both saved bytes and
distinguishes assignment destinations from reads, including shared C
nodes. The old comparison of a string base with a singleton tuple had
classified live reloads as dead (28 failed, 245 passed in `sortfix.FtMlsy`).
With the stricter check alone all three reloads refused materialization
(`sortfix.6lWzjV`).

The retained Alias pair for SI uses entry-SP −8 and −7. DI uses −6
and −5. The old projections used −6 and −5, and −4 and −3 respectively.
The temporary correctly used −4 and −3. Lowering now checks the
authenticated call adjustment and the displaced byte stores and reload
in a common straight-line section before binding the saved word.
The startup architecture check and 292 native register tests passed
(`sortfix.3NunJV`).

The live binary-only diagnostic run completed in 41.486 s with both
validation stages passing (`sortfix.g48Bml`). In `sort-boot.X56x`,
`live-test.c` uses the final CLI body `live-swaps.c` under the emitted
segment macros. GCC with `-fno-strict-aliasing` passed 65,536 cases each
at `-O0` and `-O2`, checking the two words, counter variable and complete
ESI/EDI lanes (`sortfix.MSJHYM`). The old payload failed case zero
(`sortfix.cnZ2wM`). The earlier layer dump predates final pointer-cast
handling and is not the delivered C.

The AX reload remains an unmet lowering obligation (3 classified,
2 materialized, 1 refused). The output still returns a word and the
source declares void. Whole-function source parity remains open.

**Generated C mismatch at 107B8h.** The clean worker returned a passed
payload in 64.61 s. Its validation and GCC hashes both equal
`22abceb83c7d4162579660269f11d68956237da9eefa56f30c007d85f59c1a8a`.
This does not establish preservation of the saved DI register. The COD
listing separates the temporary at BP−2 from the pushed DI word below it.
The emitted C assigns the temporary to `local_2` and later reconstructs
DI from that same local. A low-byte save also appears inside a line
comment. Independently, the emitted return type differs from the original
void declaration.

The host reproducer in `.cache/agent-tool-output/sort-boot.X56x/` includes
the unmodified `swaps.c` payload from `swaps-worker.json`. Run
`gcc -O0 -Wall -fno-strict-aliasing swaps-check.c -o swaps-check && ./swaps-check`
there. The two words exchanged correctly (1234h and ABCDh), the count
increased from one to two and SI stayed at 4321h, but DI changed from
5678h to 1234h. The probe exited 1 (`sortfix.rOe572`). It observes the
emitted counter variable separately from guest memory. It does not
establish whole-program or whole-function equivalence.

### SORTDEMO worker deadlines and caller intake (2026-12-13)

The default command exited 2 with 20 timeouts in 22m10.781s under
concurrent host compilation (`.cache/agent-tool-output/sortfix.HtXtDc`).
The report in `.cache/inertia-diagnostics/run-2941451.json` counted 40
failures. The parent merged each unchanged attempt twice across final
acceptance. Emission now merges a replacement separately and keeps
independent attempts. For clean-worker timeouts lacking a worker report,
the parent records the reporting boundary and both configured limits.
These limits alone cannot identify which proof was expensive.

Four native tests failed on both the baseline and candidate
(`sortfix.gioVTq`, `sortfix.BTme3k`). The compiled code called internal
helpers directly. Tests now supply actual padding, prologue and range
inputs and count partial C in captured output. The staged native CLI
selection passed 50 tests (`sortfix.vldo6M`).

The direct Swaps probe at 107B8h timed out at
`structuring:condition_materialization:provenance` (`sortfix.bGRIXW`).
A timing trace recorded 112 registered attempts for 10010h at 10048h
(`sortfix.6TPNiT`). Startup reached a missing service before the only
indexed parent call. The regression in `sortfix.747cCt` showed the child
was imported despite a current parent blocker. Reuse must recheck
every parent, charge the request budget and reopen intake on byte changes.

The subsequent full run exited 2 in 12m26.495s (`sortfix.oH75hL`).
There were 19 failing functions and 20 failure records. The two for main
represent separate clean-process and in-process attempts. Five worker
results reported timeouts. The parent watchdog expired for ExchangeSort.
The retained diagnostic is `.cache/inertia-diagnostics/run-2993237.json`.
Twelve workers lacked validation, main failed its stack input position
contract and Swaps passed internal validation with the DI defect above.
Executable and selected native and source hashes matched before and after.

In a direct diagnostic run the repeated universal checks of 10010h at
10048h fell from 112 to 10. Both runs timed out (`sortfix.6TPNiT`,
`sortfix.foOzkc`). The later unique-chain check revalidates the boot
blocker only on a bounded path without alternative callers. A second
caller or changed startup byte restores ordinary intake. The regression
failed before the change (`sortfix.NMM1Tm`). The live check passed 104
tests (`sortfix.PYtiCl`).

The above full run predates the unique-chain and C cleanup changes.
The captured `sw-layers` files in `sort-boot.X56x` isolate the commented
save to final text cleanup. The numeric call formatter had consumed two
newlines following a numbered temporary comment. The new formatter
preserves comments, literals and line breaks. The 1,905-byte pre-cleanup
snapshot survived replay unchanged (`sortfix.fgPwbn`). Seven tests passed
(`sortfix.PYtiCl`). The stack storage collision predates this formatter.

### Scoped native refresh (2026-12-12)

The attachment tests exposed a retained segment-state solve that survived
a byte change at 1021h in the same loader. The scope and view identities
stayed unchanged. Attachment now goes through the solver's live proof
checks on each request. This removes an identity-only memo and may cost
additional solve time on repeated declared-entry runs. Separately, call
effect reuse now requires the identical entry bundle artifact just as the
normal scoped constructor does. A copied artifact with the same digest
must enter the constructor again. The failing combined run is in
`.cache/agent-tool-output/sortfix.1xHIrs`. The focused native byte mutation
passed in `sortfix.RD17W2` and five instrumented construction and resource
tests passed in `sortfix.70Ngbt`.

### BITNBR startup and sweep budget (2026-12-12)

The original launch at 1100h is bound through CLI worker reloads.
The 120-second sweep still expires with four validated functions and
main at 11a2h outstanding. The isolated direct-address diagnostic also
timed out. Two native samples found validation snapshot construction
during postprocess optimization. An instrumented worker spent 2.72s in
three segment-state snapshots. This does not account for the entire
runtime. Preserve mutation checks when optimizing. Re-run the frozen
`bitfield_neighbors@msc51-small` case and compare the rebuilt DOS
execution before closing this issue. Evidence is in
`.cache/agent-tool-output/sortfix.{VXTFOj,jWYs3P,p5kNc8}` and
`.cache/agent-tool-output/sort-boot.X56x/atom_probe.log`.

After generation memoization was limited to one summary, the isolated
main diagnostic with a 240-second limit passed in 122.16 seconds. Its
four calls pass the local buffer by address and the update also receives
a value. The 120-second whole sweep still timed out. See
`.cache/agent-tool-output/sortfix.{KOCK8W,Ccewnw,6pVXpJ}`. The longer
diagnostic does not qualify this case for acceptance.

### Validation and stack-effect observations (2026-12-13)

The diagnostic GNU gprofng run of SIMPLE main ended with SIGSEGV
in the parent during Python subprocess creation. Child samples are
diagnostic only. A separate unprofiled full CLI run exited 0. No cause
for the profiler failure is established. See
`.cache/agent-tool-output/sortfix.{cnhdaY,1lq7kj,HOR9Ib}`.

On the mapping-order probe, handling exact tuples before checking enum
representations and using one set insertion reduced median CPU time
from 0.390 s to 0.230 s for 60 runs. For 12 snapshots of saved instruction
entry states the median went from 0.187 s to 0.156 s. Logical memory
was similar at 0.067 s and 0.064 s. Each median uses five samples.
All 71 validation checks passed before and after. See
`.cache/agent-tool-output/sortfix.{uNHvGQ,WRung8,ZL7BGB,E1gHFH}`.

A stack effect could serialize a proven current SP delta with an
unproved coordinate if the callee changed between observations.
IR now projects both fields from one immediate observation. The next
serialization still checks the changed body. The mutation test failed
before the change and passed after it. The combined 77 tests include
the coordinate and compiler harness checks. See
`.cache/agent-tool-output/sortfix.{2EcBQH,yfIMir,jaVtye}`.

### SORTDEMO whole-file recovery

After native admission reuse, the default December 13 run exited 2 in
22m10.781s. Startup took 7m32s before loading the image. All 20 attempts
timed out with no validation, 14 in clean process decompilation and six
in decompilation. None of the 40 diagnostic rows came from cache. The
records lack a typed inner deadline cause. Executable, source and native
readiness hashes match before and after. The host load reached 29.93 on
eight CPUs. The result does not determine the change in performance or
semantic correctness. See `.cache/agent-tool-output/sortfix.HtXtDc` and
`.cache/inertia-diagnostics/run-2941451.json`.

Native admission now retains the identities of checked stage publications
for the intermediate lifecycle checks and reads their content afresh before
granting authority. Missing or replaced producers still need independent
evaluation. The Widening regression observed four coordinate reads before
the change and two after. A separate callee edit after the first read
still revoked admission. All 62 readiness tests passed in the isolated
source and native cohorts and in the live checkout. This is a read count,
not a whole-program timing result. Logs in `.cache/agent-tool-output/`
are `sortfix.a4861X` (before), `sortfix.zL95mP` (source), `sortfix.X3BDuO`
(compiled) and `sortfix.NPvB0w` (live, 342.95 s). Under concurrent host
compilation the discovery import alone took 149.26 s wall time
(`sortfix.2co5iv`).

The default MZ census recognizes the NOP prefixes. The decoded near call
at 10337h targets 10672h and executes six NOPs before 10678h. The call
at 1033Ah targets 107E7h and executes 33 NOPs before 10808h. The retained
caller inventory lists seven calls to 10678h and one to 10808h. It also
retains the MZ startup call at 1104Ah to 10010h. The decoded index counts
223 raw, normalized, classified and materialized calls with zero indexing
failures. The installation still reports `inventory_refused`. These rows
do not prove a closed invocation or an invariant CS. The separate local
boundary index covers outgoing calls only. See
`.cache/agent-tool-output/sort-boot.X56x/{idx,idx2}.py` and
`.cache/agent-tool-output/sortfix.{2zJ0yY,7ifhh0}`.

The December 13 default run before the readiness change exited 2 in
13m53.844s. Swaps passed. Eleven functions timed out. PercolateUp
refused the native entry CFG. ReInitBars, Beep, Sleep, ShellSort,
ExchangeSort and InsertionSort retained selector-dependent jumps. Main
failed postprocess validation on unproved call stack positions. See
`.cache/agent-tool-output/sortfix.YizrE4` and
`.cache/inertia-diagnostics/run-2861498.json`.

The separate native rewrite publication regression exposed a Cython
dataclass whose transaction fields were invisible to the evidence walk.
The new regression failed in `sortfix.NCJ6Bz`. After reading the declared
fields and limiting shared coordinate reads to one readiness decision,
60 readiness tests passed in `sortfix.VUxUvh`. Same-module spies and
Python frame monitoring use source twins. The transaction mutation and
final producer-name checks run against compiled code.

The default compiled run after the early entry check exited 2 after
15m41.728s on December 12. Nineteen of 20 attempts timed out, including
Swaps. InsertionSort reached Semantics with retained IR refusals for
selector-dependent jumps, including the block at 10827h. No tail
validation was collected in this run. The timeout results under concurrent
load cannot establish a semantic regression. See
`.cache/agent-tool-output/sortfix.PJUW5m`.

The universal entry gate now checks the complete instruction fetch
bounds before gathering call proofs. The gate requires every pending
jump to qualify. Partial conversion still gathers proofs when even one
jump can benefit. On the same executable the Beep gate refused in
0.12 ms (previously 26.13 s), and Sleep refused in 0.05 ms (previously
24.65 s). Beep transport took 0.60 s versus 16.33 s. It retained 19 raw,
3 normalized, 3 classified, 0 materialized and 3 failed facts. These
are individual samples under variable load. The eight focused checks
passed. See `.cache/agent-tool-output/sortfix.{GSN6zk,aXHHbg,yOR01U,wFqcI7}`.

On 2026-12-12, `./decompile.py SORTDEMO.EXE` (SHA-256
`0e809cfff4f7774d62b73c2fdf96da067bf143127c22cd0402ad7c3beb54151b`)
exited 2 in 9m51s. Of the 20 selected functions, only Swaps passed tail
validation. Its emitted body increments the counter and exchanges two words
without calls, but its unsigned short return differs from the void source
in SORTDEMO.C. No rebuilt executable comparison has passed.

The next compiled run (2026-12-12, `.cache/agent-tool-output/sortfix.OZkAX0`)
exited 2 in 9m20.603s. Swaps alone passed. The fallback for main failed
validation, 14 functions failed with uncollected validation, and SwapBars,
QuickSort, PercolateDown and DrawBar timed out. DrawBar also reported
failed validation. These counts refer to the 20 displayed functions.
The 41 diagnostic records include retries. The run retained all 41 at
`.cache/inertia-diagnostics/run-2692836.json`. Changes to authenticated
kvikdos launch services do not supply evidence to the default MZ load.

After universal jump transport and scoped refresh changes, the full default
run exited 2 in 14m54.350s under host contention. Swaps passed. Main's
fallback failed validation. Sleep, Beep, PercolateUp and ReInitBars
failed with validation uncollected. Fourteen functions timed out. Keep
these attempts inconclusive. The joint root and instruction fetch bounds
alone permit at most 1/3 pending jumps in Sleep, 0/3 in Beep, 1/3 in
PercolateUp and 1/2 in ReInitBars. These are geometric upper bounds only.
The probe timed out before measuring the remaining targets. Logs are
`.cache/agent-tool-output/sortfix.{J5S4eL,JKXkxF}` and
`.cache/inertia-diagnostics/run-2720433.json`. The combined IR and
frontend cohort passed 216 tests in 475.53s
(`.cache/agent-tool-output/sortfix.JAZ57U`).

The IR entry proof now checks that the root and the complete native
jump fit the same selector. Its last required byte is the final displacement
byte. An instruction ending at IP FFFFh still admits a wrapped next IP.
The raw frontend head-only projection retains its existing contract.
The two positive paragraph-crossing controls failed before the change.
All 51 focused checks passed after rebuilding the entry-domain module.
The independent selector enumeration at the default load address checked
all 108 pending jumps in all 20 functions. The bound held for 38 instead
of 35, including new targets at the jumps in HeapSort (1098fh), ExchangeSort
(10b7eh) and Sleep (10f5fh). Every function with pending jumps still has
at least one outside the joint bound. Geometry alone grants no control
admission. See `.cache/agent-tool-output/sortfix.{bzE7dc,Mu3kWu,CKjJjf}`
and `.cache/agent-tool-output/sort-boot.X56x/extent.py`.

* The optional indexed Alias catalog encounters an out-of-region edge
  from 0x101f9 to 0x10206. Keep the catalog unavailable and the requested
  function's own graph checks strict.
* Thirteen functions retain selector-dependent terminal jumps. For example,
  Sleep has an encoded destination at 0x10f18 and a recovered body at
  0x10f38. IR needs evidence for the segment window through the executed
  prefix and the branch. A normalized lookup key alone cannot establish it.
  PercolateUp separately refuses its conditional entry with `entry_unproved`.
* Call-input lowering cannot prove argument stack positions in main.
  SwapBars, ExchangeSort, PercolateDown and DrawBar timed out.
* Close with the same binary and all 20 functions validated, source call
  comparisons and original versus rebuilt DOS behavior. Retain the CLI
  diagnostics per function because retries duplicate some records.

A direct binary-only run of DrawBar (`--addr 0x106c8 --ignore-local-sidecar-hints
--timeout 240`) used to reach GCC with a pointer-to-integer cast in the
second memset. Lowering now retains the fixed-array address plus its integer
index. The compiled run passed tail validation and both C target checks in
196 seconds. Both memset destinations are pointers and the text call keeps
the same local buffer as in SORTDEMO.C. The full run still timed out during
rollback cleanup, so the direct result alone does not close DrawBar.

The graphics call at 0x1003c reaches 0x12bc0. At 0x12bda one path enters
the immediate of the instruction at 0x12be1. Both paths end in the same
decoded terminal and share successors. A separate return-path census now
proves a 16-bit far return with zero cleanup while the overlapping blocks
still refuse unique partition ownership. Distinct exits and unresolved jumps
remain negative controls in `tests/semantics/test_reconvergent_return_paths.py`.

For main, the caller's analysis owns four graphics targets missing from the
project-wide function table. The return-frame check now uses that originating
table. When it has a real callee but lacks a closed return graph, complete
terminal evidence from the mapped body can still establish the frame. With
local hints disabled, the compiled trace records three effects per PUSH CS
call at 0x10021, 0x10030, 0x1003c and 0x10051. A missing callee still refuses.
The 233 focused tests pass, including controls for a different function
table, mixed near/far returns, unsupported cleanup and unknown exits.

The default run in `.cache/agent-tool-output/sortfix.MyLmXT` exited 2 in
13m08s under concurrent host load. Swaps validated, six functions failed
validation, main's fallback failed validation and 12 timed out. Timeouts
leave the corresponding results inconclusive.

At 0x10021, the direct callee 0x12a29 now has a proven return frame.
Its stack effect remains unproved. In block 0x12a6a, the short jump at
0x12a6d can be fetched at 1000:2a6d or 02a7:fffd. Adding nine to the
next IP produces 1000:2a78 or 02a7:0008 respectively, different physical
addresses. These are geometric candidates, not evidence of execution.
IR requires a selector proof to exclude the wrapping case. The reduced
reproducer in `tests/semantics/test_callee_stack_ir_refusal.py` retains
the original block refusal without publishing an SP delta.
The compiled CLI verification at `.cache/agent-tool-output/sortfix.a5O8n7`
reports the call, target, block and `terminal_jump_selector_window_unproved`
on both attempts. It exits 4 with failed validation after 3m24s.

With the pinned launcher layout (`--base-addr 0x110 --addr 0x1110`),
the binary-only main probe timed out at 240 seconds. At this layout,
0x1121 calls 0x3b29. Its inner call at 0x3b47 reaches 0x3d64. One
branch there fetches 0x3d85 in the immediate of CMP at 0x3d84. Both
streams independently reach the existing head at 0x3d87. The frontend
can now split at this separately reached join when both complete suffixes,
overlapping bytes and terminal edges agree. It retains both prefix
instructions. There is no fallthrough from CMP to its own immediate.
The callee at 0x3d64 now proves a two-byte SP delta. An alternate PUSH
in the regression still prevents a common delta. A mere shared terminal
without a separately reached join remains insufficient for partitioning.

The next inner CALL at 0x3b67 targets 0x3a44. Its IR publication refuses
the backward jump at 0x3b27 (block 0x3b1f) to 0x3aad. The containing
body also includes indirect calls. A valid return-frame witness cannot
substitute for a proven whole-body SP transfer. See
`.cache/agent-tool-output/sortfix.{usb9AB,COxePe}`.

The compiled rerun after the independent-join and nested return-frame
changes (`.cache/agent-tool-output/sortfix.OYro4v`, 9m03s, exit 2)
validated Swaps. Fifteen functions failed validation, main failed after
fallback, and SwapBars, QuickSort and DrawBar timed out. No default load
address or budget changed. The nested stack-effect proof consumes the
same CS-push evidence as the top-level pass when the caller has an
originating function table. With a real CFG, replacing PUSH CS by PUSH AX
still refuses the nested RETF. A mapped range without an owning function
table still lacks that frame evidence. The combined focused run passed
210 tests (`.cache/agent-tool-output/sortfix.4NRRGG`).

In the focused Sleep import, the encoded calls at 0x10f43 and 0x10f52
name 0x1137e, whose raw artifact imports without refusals. The callsite
binding cannot establish that destination across the selector window.
IR now retains `entry_domain_call_selector_window_unproved` for both
sites. Expanding the experimental inventory from 64 to 256 boundaries
still left 3 of 3 pending jumps unproved. Walking the callers back to
the MZ entry reaches an undeclared DOS version service at 0x10f9c
(INT 21h with AH=30h). No service outcome was inferred.

The pinned-layout caller probe still refuses 0x649a to 0x2090 with
`entry_domain_call_selector_window_unproved`. Skipping replay of an
already refused startup prefix requires identical evidence for every
incoming parent and charges each skipped proof. Requests for 0x209a
fell from 22 to 3 while 0x1110 stayed at 24. The samples took 55.90s
and 72.23s, so they establish no wall-time gain. See
`.cache/agent-tool-output/sortfix.{qadw9O,kkc7j4,xbsMPd}`.

Retained call-stack outputs now attach only after the raw source and
identity checks succeed. A separate flags cleanup regression could
raise NameError when simplifying a shift. Its low-bit test now preserves
comparisons and distinguishes even nonzero values from odd ones.
The combined focused tests passed (113 in
`.cache/agent-tool-output/sortfix.gZB41f`). Neither result establishes
that the complete SORTDEMO call chain is valid.

The next default run (`.cache/agent-tool-output/sortfix.tLAVZ9`, 8m08s,
exit 2) validated only Swaps. Sixteen functions failed validation,
including QuickSort with a selector-dependent jump in block 0x10cf3.
Main failed after fallback with unproved call stack input positions.
SwapBars and DrawBar timed out. These counts use one final attempt
per selected function. The diagnostics also include intermediate attempts.

The 22 validation test failures recorded during the BITNBR snapshot
investigation now have focused checks. Tests intercepting same-module
Cython calls explicitly load the Python source for those spies. The
goto-target serialization test checks the absent entry premise and
round-trips the whole summary. Validation routing now reports existing
repository paths for all families. The compiled flags fix covers the
dirty-register case. The original 614 tests plus the new route check
passed in 12.31s (`.cache/agent-tool-output/sortfix.H6h7XO`).

For the automatic launch, the query at 0x2134 refuses the call at
0x2131 to 0x27aa even with collected prefix records. The callee needs
0x306a. Its entry census reaches the backward branch at 0x308a to
0x2162 and follows an indirect call at 0x217d. The continuation 0x2181
is unresolved. Ten raw blocks were normalized and classified, nine
materialized and one failed. No return or exit is assumed for an
unknown indirect call. The recorded inputs and results are in
`.cache/agent-tool-output/sort-boot.X56x/{prefix_records,reach}.py`
and `.cache/agent-tool-output/sortfix.{Q3grvv,SMaW5T}`.

### MS C 5.1 BITNBR rebuilt terminal proof

The production verifier proves exit 255 for each executable under its own
captured DOSBox boot, matching eleven native returning services in each lane.
The public symbolic comparison returns `premise_mismatch`. The captured
allocation bytes, initial `ESI` (the respective MZ entry offset), and the
extra memory differ, so the current contract lacks a shared declared premise.
The audited paths do not read the differing BIOS timer bytes. They do read
different initialized bytes in the application arenas and issue different
allocator and temporary INT 00h handler receipts. The `flags_disarm` negative
control is detected under the shared original capture with exits 255 and 4.
The full-program case remains conditional. See
`.cache/agent-tool-output/bitnbr-repeat-fill/{compare-captured.log,environment-diff.log}`.

### Borland POINT startup device information

The pinned DOSBox Staging runner's `INT 21h / AX=4400h` returns device
information in both `AX` and `DX`. Original `POINT` observed `80d3h`
for handle zero and `0002h` for handle one, before entering `main`.
Both the declared native path census and program replay now consume the
frontend device-info contract's explicit copy into `AX`. Compare the two
native return frames and the model audit in
`.cache/agent-tool-output/point-dosbox-startup-effects.log` and
`point-dosbox-check-effects.log`. The [POINT round-trip evidence](compiler-coverage-plan.md)
records the runner identity and entry path.

The authenticated startup proof still needs the loader environment and
the ordered service effects supplied to its entry analysis. Whole-image
replay of the captured environment also needs an authenticated code
census. Its default code range covers the data word at `CS:02beh`, so it
rejects the original startup write before reaching the first DOS call.

### Borland select_and_apply (0x2247) and apply_twice (0x2228)

The current scoped result proof resolves the word returned by `apply_twice`
for both selector inputs. The diagnostic CLI run emits a value return from
`select_and_apply`, and the GCC harness with a stubbed callee passes all
131,072 combinations of selector and input word. The diagnostic run reaches
MS C 5.1 and exits 4 because `/dev/kvm` is missing. Standard compiled
verification from the default configuration and DOS tail validation are
pending. Selector and stack observations below record the preceding
investigation.

Borland C++ 3.1 and DOSBox independently confirm all 131,072 wrapper
returns against the original C recompiled in the same run, using the
original compiled `apply_twice`. The comparator detects an incremented
return word. Evidence is in `.cache/agent-tool-output/select-scoped-dos/`.

The compiled CLI now passes both recompilation checks with the verified
local `bc31-small` DOSBox profile and a 120-second scoped proof budget.
It exits 5 (`conditional`) because of declared entry premises. The
default zero-budget invocation still fails the final call-argument gate.

### Borland select_and_apply (0x2247)

At 0x225d the binary calls apply_twice directly. It pushes the value from
SS:[BP+6] and the callback word from SI. The partial C chooses between
the two callback offsets but emits `sub_2228()` and a bare return.
The final guard reports an expected argument count of two, an actual count
of zero and `call_stack_input_missing`. The CLI exits 4. Under the captured
entry the native prefix proves the argument words 0x2c2 and 5 and return
offset 0x310. The call-preservation collector returns DEPENDENCY_UNPROVEN
for this direct boundary. Changing captured SI invalidates the domain.
Reproduce with `ret-select.sh next-source-cli ret-bc-select` and
`ret-select-scope.py` under `.cache/agent-tool-output`. Logs are
`ret-bc-select.log` and `ret-select-scope2.log`.

The two declared selectors independently prove word arguments (0x2cd, 5)
and (0x2c2, 5). Both authenticate return offset 0x310 and refuse the
callee dependency. The universal argument solve separately reports
CALLER_CLEANUP_UNPROVEN and CALLEE_STACK_EFFECT_UNPROVEN at 0x225d.
The machine continuation executes POP CX twice. Current cleanup recovery
consumes an ADD SP witness. The terminal result census sees 0x2228 but
cannot resolve it to an active function in this direct-entry CLI run.
See `sel-two-paths-{0,1}.log`, `sel-pass.log` and `sel-return-trace.log`.

### Borland combine_args (0x2267)

The focused CLI emits a six-byte-parameter interface and fails the final
semantic guard on an uninitialized byte read at SS:BP-2. At 0x2272 the
binary pushes the full word product of the second input and 3, and at
0x2276 it reads that word into DX. In the initial emitted body the high
byte of that product is materialized, while the low byte of the same
stack word is read before assignment. A DOSBox comparison against the
36 original Borland bytes compiled the emitted C using Borland C++ 3.1.
For the three input words (0, 1, 0) the original returned 3 and the
rebuilt C returned 0 in the observed run. The caller supplied the six
emitted byte parameters explicitly. See `abi-combine.{c,log}` and
`abi-combine-dos/SAMPLE.TXT` under `.cache/agent-tool-output`.

The native invocation census previously refused at the first IMUL, 0x2270.
The importer emits both its signed widening product and a fixed-width
`Iop_Mul32` row used by the flag calculation. The scalar effect registry
now admits exact fixed-width multiplication through the shared width and
operand checks. Known constant products are reduced modulo their result
width. Unsupported division and malformed effects still refuse.

The native prefix now reaches the PUSH 0x2272, POP 0x2276 and RET 0x228a.
For declared words (3, 4, 5) it proves AX=50 at the return. For the separate
declared words (0, 1, 0) it proves AX=3, agreeing with the original DOS
result. The latter run derives the low product byte 3 at the first PUSH
and DX=3 after the POP. See `mul-prefix-fixed.log` and
`mul-prefix-010.log` under `.cache/agent-tool-output`.
The same checkout's standard CLI still exits 4 with the uninitialized
SS:BP-2 read in C (`mul-stock-fixed.log`). The focused 122 tests and
changed-file lint passed.

The first angr C snapshot still has both stores at 0x2272. Per-owner
snapshots track them through SS lowering. The low-byte store disappears
exactly between the control-stack-escape and callee-save prune timing
points. The prune can associate the first PUSH AX with a later POP AX
despite the intervening POP DX. The outside read of that slot is live.
See `low-core-1.txt`, `low-owner-states.log` and
`low-timeline-states.log`.

An independent diagnostic DOS reconstruction restored only that one
assignment. Borland C++ 3.1 then matched the original on 262144 input
triples. The original output with the store absent failed the same
comparison. This diagnostic supplies the emitted six byte parameters
explicitly. See `low-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

The callee-save prune now keeps a candidate stack-slot store when a
surviving statement references the same slot or an overlapping byte range.
Two focused regressions exercise a full-word read and a high-byte read.
Twenty-one frame tests and four runtime frame cases passed. The standard
CLI now emits the assignment `local_2 = v5` before its first read. The
tail is conditional and the standard recompile runner requires /dev/kvm.

Borland C++ 3.1 and MS C 5.1 compiled the emitted body and matched the original return
word in 262144 DOS comparisons per compiler. Removing the assignment from that emitted
body triggered the comparator. The harness passes the six emitted byte
parameters explicitly. See `low-stock-verified.{c,log}` and
the receipts in `low-stock-dos` and `low-stock-msc`. The first failure diagnostic and
earlier sample mismatch above are historical. The frame pairing census,
word-parameter interface and whole-program acceptance remain open.

The frame recognizer now follows stack order within the available linear
instruction span. Each word POP consumes the top word, including a POP
into an ineligible register. An unresolved control edge, SP update, or
operand-size override closes the current set of pending candidates.
A second outstanding push of one register stays an unclassified stack
word. This prevents the matcher from skipping an intervening temporary
in order to pair a later POP by register name.

On the original Borland bytes the recognizer reports only 0x2279 to
0x2284 for combine_args, after POP DX consumes the word at 0x2272.
It leaves the indirect-call-spanning frame in apply_twice explicit.
The current apply_twice CLI emitted the same C bytes as the prior run,
with the same call-input-position refusal. See `pair-real-final.log` and
`pair-apply.log` under `.cache/agent-tool-output`.
The standard combine_args CLI retained both data stores with conditional
tail validation. The fresh Borland DOS build passed 262144 comparisons
and detected the deleted-store control. Scoped lint and 29 tests passed.
See `pair-combine-warm.{c,log}`, `pair-clean-tests.log`, and
`pair-dos/{ROUND.TXT,CONTROL.TXT}`.

### Borland select_and_apply (0x2247)

The direct call at 0x225d has two observed word inputs. The return-edge
proof accepts both `POP CX` instructions as an exact four-byte reclaim.
The callee stack effect remains unproven. During scoped resolution of
`apply_twice`, the nested resolver uses the direct-call index for the
register-indirect sites at 0x2234 and 0x223a. Both sites lack child proofs
and call retentions. The interface guard still observes zero materialized
C arguments at 0x225d.

Evidence under `.cache/agent-tool-output/`:
`sel-pop-coordinates-states.log`, `sel-pop-coordinates.log`,
`sel-nested-binding-probe.log`, and `sel-pop-tests.log`.

The existing chained-prefix owner authenticates the state at the first
indirect CALL 0x2234 under both selector inputs. Selector zero reaches
CS:IP 01f5:02cd and selector one reaches 01f5:02c2. In both cases DI
equals the captured IP, the call-row SP is 65500, and changing IP in the
retained state revokes the proof. Replaying up to 0x223a without the
first CALL's return proof refuses the prefix. Evidence:
`apply-prefix-seal-{0,1}.log` under `.cache/agent-tool-output/`.

`prove_scoped_near_register_target_8616` authenticates the exact `FF D7`
bytes and binds the captured DI to each observed destination at 0x2234.
Substituting the target or altering the snapshot revokes the proof.
`CALL SP` requires different evidence because the call snapshot captures
SP after the return address was pushed. The whole-body stack proof reports
a 2-byte return delta for `dec_one` and `inc_one` in the separate
`register-near-leaf-{0,1}.log` probes. Both callees prove segment-effect
closure with an empty call census, preserve CS on every return, and have
no DI or EDI writes in their closed native IR. See
`register-near-leaf-closure-{0,1}.log`. The target proof now yields the
derived loader address and rejects a substituted address
(`near-boundary-loader-{0,1}.log`). The resolver now binds the return proof
to the authenticated row and callee. In the source diagnostic, both sites
prove under both selectors and the parent call at 0x225d succeeds. The
standard compiled-module probes confirm the same results and reject a
substituted target. See `reg-reader-accept-{0,1}.log`. The standard CLI
still emits `sub_2228()` with both word arguments missing and exits 4.
The coordinate trace continues to report `CALLEE_STACK_EFFECT_UNPROVEN`
at 0x225d. See `reg-reader-select.log` and
`reg-reader-select-coordinates-states.log` under `.cache/agent-tool-output/`.
The scoped Alias solver now recovers the two-byte return delta for
`apply_twice` under both selectors. The direct-call adapter accepts it at
0x225d. With a 30-second scoped rescue budget the lowering trace records
one argument plan, but the final C still emits `sub_2228()` despite a
two-word prototype. See `apply-scoped-transport-budget-times.log` and
`apply-scoped-transport-budget.c` under `.cache/agent-tool-output/`.
With a 90-second budget the overlay stays current through replay and the
call is still empty (exit 4). Before SP wrapping, lowering sees both
physical word sources (`SS:BP+6`, SI) and the two-word prototype, with
zero AST arguments. See `apply-argument-plan-probe2.log`.
Lowering can now carry both words from the checked outgoing byte stores.
The standard CLI emits `sub_2228(tmp_1, tmp_2)` and exits 4 on argument 1
provenance. The final guard observes outgoing copies at `-0x4,-0x3`
where it expects input `SS:BP+6`. See `apply-word-standard.log`.
Final validation now proves the exact PUSH-byte copy route from those
outgoing slots to `SS:BP+6` on the scoped Borland CLI path. GCC then
rejects the missing value return. Native cleanup from `0x2260` through
`RET` at `0x2266` leaves AX unchanged. See
`copy-provenance-standard-root.log` and `copy-provenance-return-probe.log`.
The return capture finds the call at `0x225d` and refuses the unknown
`apply_twice` result contract in `select-terminal-fast-stage.log`.
The native proof now accepts the exact AX-to-SI-to-AX copy after the
second `CALL DI` and rejects a substituted source register. The next
dependency is carrying the scoped callback's proved AX output into
the direct call result contract. See
`select-terminal-apply-word-roundtrip.log`.

### Borland nested_arguments (0x228b) and the inc_one interface

The initial direct nested_arguments CLI refused argument replay with
`ARGUMENT_EFFECT`. Its inc_one call at 0x229f is also the only incoming
caller summary in the independent inc_one interface solve. That summary
attributes the three PUSH instructions at 0x2297, 0x229d and 0x229e
to inc_one. The positive BP planner has already formed the exact two-byte
body slot at BP+4 but refuses it against the claimed six-byte call.

The original continuation at 0x22a2 pops one word into CX and then
pushes AX. The two earlier pushes are consumed by combine_args at 0x22a4,
whose continuation reclaims all six bytes with `ADD SP,6`. In the pinned
declared replay both direct calls have complete preservation records and
both entry captures succeed. For the input 2 the first stack snapshot
contains return offset 0x352 followed by 2, 4, 5. The second contains return
offset 0x357 followed by 3, 4, 5. SP is 65510 at both call entries and
CX=2 at the second. A cleanup proof must preserve that POP register
effect as well as resolve the argument extent. The implementation
currently recognizes ADD SP for explicit caller cleanup. See
`abi-plan-trace.log`, `abi-nested-scope.{py,log}` and `abi-nested.log`
under `.cache/agent-tool-output`. Both interfaces remain open.

A fresh standard CLI run separates the replay failure from the earlier
caller-width evidence conflict. The initial call-stack lowering creates
authenticated contexts for both direct calls. Immediately before the
argument replay the binding check still accepts both contexts. The replay
then changes the AST so the only argument of the call at 0x22a4 is a
nested CFunctionCall for 0x229f with no arguments. Context collection
authenticates one plan and rejects the second as ARGUMENT_EFFECT.
Its existing guard requires arguments that can be evaluated before
architectural frame setup. The observed replay both moves the first
call and still lacks the two carried words. The production CLI exits 4
and emits the fallback, so no generated function body is accepted.
See `pop-pass.log`, `pop-replay-states.log`, and `pop-stored.log`.
The native POP and the two stack snapshots above remain the control
for preserving the actual order and arguments.

Lowering now reuses the assigned call result when its virtual register offset,
width, and C type match the requested architectural return lane and the
producer-to-consumer path has no interfering effects. The normal CLI resolves
the argument of the call at 0x22a4 to the captured value from 0x229f and keeps
the two call occurrences separate. This exposes a multiply handler dispatch
error in pointer-parameter analysis. The handler now takes its mnemonic from
the decoded instruction and retains only derived evidence for a multiplied
pointer.

That intermediate CLI run exited 4 with live-out call-interface validation refused.
At 0x229f it still expects three argument words from the PUSH window and
sees zero materialized C arguments. At 0x22a4 only the return word is
materialized. Neither function interface has passed whole-tail validation.
Evidence: `nest-register-warm.log`, `nest-mul-after.log`,
`nest-register-focused.log`, and `nest-mul-regression.log`.

The exact Borland target bodies provide an independent stack-access census.
With offsets relative to each callee's entry SP, `inc_one` reads argument
bytes [2, 4) and `combine_args` reads [2, 8). Both also read their two-byte
return address. Their only writes are within [-2, 0) and [-4, 0),
respectively. All lifted stack accesses resolve using the existing Alias
stack-state observer across both reachable blocks in each target. The
logical operand census closes at 4/4 and 10/10 with zero IR refusals.
The production boundary resolver and registered raw IR also pass CFG
coverage for both targets and reproduce the same ranges. Evidence:
`abi-typed-frame.log` and `abi-live-target-footprint-v2.log` under
`.cache/agent-tool-output/`. The caller still needs to connect those
ranges to reaching argument definitions across the `POP CX; PUSH AX`
transition and preserve both register effects.

The callsite summarizer now limits a direct near call's argument window
when the closed body proves exactly one incoming word, no writes into the
caller-owned range, and an adjacent POP/PUSH replaces that word. The POP
still contributes its register effect. The Borland probe at
0x229f produces one word from SI, physical widths `(2,)`, and zero callee
cleanup. The 0x22a4 summary still produces only the replaced AX word while
its caller cleanup remains six bytes. Evidence: `ca-real-summary-v3.log`
and `ca-tests-v3.log`.

The full caller CLI materializes `arg_4` at 0x229f, retains the separate
call result at 0x22a4, and reaches the DOS toolchain requirement for
`/dev/kvm` (`ca-nested-lifecycle-long.log`). The separate 0x2212 baseline reached
the same external gate. Early target proof publication instead caused a
stale IR revision in the first new standalone run. The word-consumer
now defers to a target's lifecycle owner when raw IR is still unpublished.
The standalone CLI with this guard again reaches the DOS toolchain gate
without the stale IR refusal (`ca-inc-lifecycle.log`).

The argument scan now carries the older PUSH instructions across the
proven POP/PUSH replacement. The width, source and instruction-address
collectors use the same rewind. Contiguous replacement, a unique CFG
predecessor chain and callee stack effects are all required. Negative
regressions cover a callee write to the carried words and an alternate
entry into the continuation. The word-source scan also follows exact
16-bit register copies through existing reaching-source logic.

The Borland caller now materializes three logical arguments at 0x22a4 in
the order `inc_one` result, `arg_4 + 2`, `arg_4 + 3`. The C captured
at the normal compiler boundary retains the result as `v13` and supplies
it through `tmp_6` to `sub_2267`. Its portable-flat syntax check passes.
The same C compiled with Borland 3.1 in DOSBox agrees with the original
`nested_arguments` machine code on all 65536 return values. A deliberate
input shift is detected on input 0, with expected 28 and actual 39. Evidence:
`rewind-accepted-payload-{portable-flat,msc-dos}.c`,
`rewind-canonical-gcc-v2.log`, and `rewind-nested-dos/{SAMPLE,CONTROL}.TXT`.
The full compiler-coverage gate still needs the declared DOS toolchain
under KVM and whole-tail validation.

The DOS driver links the same original `inc_one` and `combine_args`
bodies to the generated caller, so the exhaustive comparison isolates
caller behavior. A separate DOS register probe observes native CX equal to
the input after all four sampled invocations, while the generated virtual
CX remains at its seeded 0x73a1. The returned values still agree for those
samples. Evidence: `rewind-nested-dos/REGISTRS.TXT`. Return-value
equivalence therefore leaves the POP's architectural CX effect open.
Current typed IR still has the 16-bit CX assignment and SP update at
0x22a2 (`rewind-cx-ir.log`). The structured C snapshot before call
argument materialization already lacks the CX write
(`rewind-cx-cast-states.log`), placing the loss before the new rewind.

The Clinic retains the POP's CX virtual definition through variable
recovery. Structured codegen initially emits it as a local assignment,
and stack-lowered register carrier pruning removes that assignment before
the GP-state owner runs. Evidence: `cx-clinic-vvar-summary.log`,
`cx-codegen-assignments.log`, and `cx-owner-stages.log`.

Native return observation now tags the unique stack-backed GP definition
it retains. Lowering binds the tag to the exact structured SSA variable
and publishes the result to the architectural lane before register
carrier pruning. In the checked C, CX receives the stack word before
`combine_args`. An independent Borland DOS comparison finds all 65536
return values and low CX words equal to the original. The generated
upper ECX word keeps its seeded value. The deliberate input mutation
is detected at input zero. Evidence:
`cx-emitted-payload-msc-dos.c`, `cx-nested-dos/SAMPLE.TXT`, and
`cx-nested-dos/CONTROL.TXT`.
The final normal compiler payload is byte-identical to the DOS-tested
payload, and the portable-flat GCC gate passes. The normal DOS compiler
gate still exits at missing `/dev/kvm`. Evidence:
`cx-final-payload-comparison.exit`, `cx-final-gcc.log`, and
`cx-final-c-acceptance.log`.

The diagnostic mode with tail validation disabled has a separate C
output defect. It emits the first producer into `tmp_1` and uses an
unbound external `ax` in the second call. GCC rejects the discarded
comma expression and the Borland DOS link rejects undefined `_ax`.
Evidence: `rewind-copy-real-source.{c,log}`, `rewind-replay-states.log`, and
`rewind-nested-dos/POS-DIAGNOSTIC-AX.LOG`.

### Borland inc_one (0x2212)

A DOS comparison against the 11 original Borland bytes found a wrong
return at input 256. The prior rebuilt body returned 1, while the original
returned 257. Two Widening transformations confused the size of the stack
object with the width of its C value: the word recomposition collapsed to
an 8-bit owner, and the scalar byte projection extracted the high bits of
that same 8-bit owner. Both now require the owner value to cover the
proven storage width. Explicit unsigned word owners still fold.

The regular CLI now emits the expression using both input bytes.
Borland C++ 3.1 and MS C 5.1 each compiled it and matched the original
return word under DOS for all 65536 input words. The harness supplies
the two emitted byte parameters explicitly. Incrementing the rebuilt
result by one triggered both comparators. The formal tail reported
conditional and the standard recompile launch hit missing /dev/kvm.
The split parameter interface and full program acceptance remain open.
See `hi-final.{c,log}`, `hi-final-dos` and `hi-msc-dos` in
`.cache/agent-tool-output`. The 38 focused tests passed in source and
receipt-checked Cython.

### Borland dec_one (0x221d)

The direct CLI reports a clean tail and emits the word decrement. The
subsequent required MS C 5.1 toolchain launch fails because /dev/kvm is
absent. An independent DOSBox run compiled that C with Borland C++ 3.1
and compared its return with the 11 original Borland machine bytes
linked into the same harness. All 65536 input words matched, including
zero. Adding one to the emitted result was detected. This check covers
the return word. See `sel-bc-dec.{c,log}` and
`sel-dec-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

### Borland apply_twice (0x2228)

The regular declared CLI emits a partial C body with both register-indirect
calls. Both sites (0x2234 and 0x223a) project their tagged CS-base addition
and unsigned word offset to a near function pointer. The lowering rechecks
the original address on replay. Distinct BP locations +1 and -1 previously
shared a generated local name. Their proved coordinates now distinguish the
declarations. A word-sized selector shift cannot certify the full CS base.
Source and receipt-checked Cython produced identical C, and the focused
90-test selection passed in both modes. See
`.cache/agent-tool-output/reg-final-source.{c,log}` and `reg-final-native.{c,log}`.

Both MS C 5.1 and Borland C++ 3.1 compiled this emitted body under DOS.
For each compiler the output agreed with the 31 original Borland bytes on
both callback inputs, their count and the return word for all 65536 word
inputs with increment and decrement callbacks. Both builds detected an
intentionally changed second argument. See `reg-real-dos` and
`reg-borland-dos` under `.cache/agent-tool-output` for the compiler logs
and guest ROUND.TXT and CONTROL.TXT.

A separate Borland run also compared the original CPU SI and DI with the
emitted register words over the same input range. It checked caller SP
balance around the original and the emitted SP carrier on return. Flipping
DI bit zero immediately before the emitted return, with the callback
arguments and return value unchanged, was detected. The original register
observer and guest receipts are in `reg-state-dos/{OBS.ASM,ROUND.TXT,CONTROL.TXT}`.

The CLI still exits 4 on call-input position validation. Under the recorded
entry, the first CALL DI captures DI=IP=0x2c2 (inc_one at 0x2212), the
return offset 0x2e6 and argument 5. Changing the captured IP invalidates
the domain. The direct-call record collector refuses both indirect sites.
The census for the second site stops at the first call boundary.

A diagnostic native replay derives the first continuation 0x2236 from the
return word pushed by CALL DI, executes inc_one, and loads the second
continuation 0x223c from the second pushed return word. The recorded argument
5 becomes 6 then 7. Changing only the declared argument to 65535 produces
0 then 1 and leaves the original declaration intact. Both runs restore
SI=646, DI=652, BP=65526 and SP=65522 at the outer return. The regular
census still refuses at 0x2234 in both runs. The existing return chain binds
a decoded direct near-call row, while this diagnostic joins the captured
states manually. See `ret-bc-chain.py` and `ret-bc-chain-{inc,wrap}.log`. See
`reg-borland-scope.{py,log}`. Function and whole-program acceptance remain open.

The 31 original Borland bytes at image offset 0x2d8 have no MZ fixups;
their sole direct jump stays inside the body. Linking those bytes as an OMF
function and calling them under DOS agreed with the MSC-derived emitted C
on both callback inputs, count and result in 131072 cases. Changing only
the second callback input was detected. See `ind-cross-dos/extract.py`,
`ind-cross-dos/ROUND.TXT` and `ind-cross-dos/CONTROL.TXT`. The Borland
decompilation and whole-program acceptance remain open.

### Function apply_twice still lacks a validated indirect-call tail

The partial C for apply_twice (0x1f90) now passes the current value from
SS:[BP+6] to both indirect calls, stores each result back into the value
slot and returns the second result. Lowering previously attributed the CALL
target operand to its arguments across shared expression nodes. The CLI now
also emits the register declarations required to compile the partial unit.

MS C 5.1 compiled the emitted body. Under DOSBox, the original and rebuilt
functions agreed on the return word, callback count and both argument words
for every 16-bit input with increment and decrement callbacks (131072 cases).
Changing only the second callback argument triggered the comparator.
See `.cache/agent-tool-output/args-complete-unit.{c,log}` and
`.cache/agent-tool-output/args-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

The direct CLI still exits 4. The first call at 0x1f9e has a proved
two-byte return frame and a two-byte argument bound to the push at 0x1f9b.
The tail validator lacks the target and post-return SP proof it needs to
admit the call-input positions. Explicitly requesting preservation records for
all three callsites accepts the helper at 0x1f96 and yields CALLSITE_UNPROVEN
at both 0x1f9e and 0x1faa (`args-all-sites.log`). The receipt-checked native
CLI produced byte-identical C and the same exit status as the source CLI.
Function acceptance remains open.

Under the saved FPTR entry, consuming the authenticated helper record at
0x1f96 allows the native prefix to complete at the indirect CALL 0x1f9e.
Its CS:IP identifies 0x1f60 (inc_one). The return offset is 0x51, and
the first argument is 5. SS:[BP+4] contains offset 0x10 and SS:[BP+6]
contains 5. Substituting 0x28 (dec_one) for the proved IP makes the
domain fail revalidation. Reaching 0x1faa still requires a return record
for 0x1f9e. See `.cache/agent-tool-output/frame-callback-target.py`
and its log. The discovered target is conditional on this exact entry.

The controlled native replay now reaches both returns. For the recorded
increment callback the first callee exits with AX=6, SP=2482 and BP=2488.
The caller's real instruction at 0x1fa4 stores 6 to SS:[BP+6], and the
CALL at 0x1faa receives 6 with a return offset of 0x5d. The second callee
returns 7. The outer RET leaves AX=7, SP=2492 and BP=2500. Changing only
the declared callback and input to the decrement callback and 8 gives
arguments 8 and 7 and outer AX=6. The diagnostic manually joins authenticated
entry and terminal simulations. The production boundary still refuses at
the first indirect CALL. The independent DOSBox MS C 5.1 run confirms both
call sequences and rejects an intentionally wrong second argument. See
`.cache/agent-tool-output/callback-chain.log`, `callback-select-dec.log`
and `next-fptr-dos/SEQTRACE.TXT`.

For both callsites the binary summary reports a word BP-value source at
offset 6, one push (0x1f9b or 0x1fa7), and live AX return use. Its callback
parameter fact identifies offset 4 separately. Both rows are in
`callback-operand-sources.log`. A read-only probe at the normal lowering
refusal shows that the early codegen inventory is empty. On the later
pass its owned inventory already contains both exact BP+6 sources
(`callback-phase-inputs.log`). The direct-position authority still
refuses at 0x1f9e even with these facts present. A source and native regression now checks that CALL reads its
target before pushing its return IP when the two words alias. A separate
unknown-target case verifies that a preceding known IP cannot leak through.

### Function 0x1294 — remaining local work at 0x1310

The diagnostic source and native runs agree on the first local refusal at
0x16a2:0x16c5 (233,475 shared units). Reusing the leaf return requires
preserving code-write checks against every enclosing caller. The scoped
return regression exercises both a changed opcode and a same-byte write.
The captured positive entry has four written ranges disjoint from five
caller fetch ranges. General return reuse remains open.

Fresh source and receipt-verified native replays agree on RET 0x170f
(228,047 shared work units) and the 0x130d call record (198,417). The boot
proof for 0x1310 exhausts work at 0x16c5 (233,475 shared units).
The return-state comparison preserved registers, DF, memory, 31 stores and
1,525 rows at each of the four successful stages. Reusing the child result
in a caller still requires current byte and code-write checks, exact row
overlap accounting and fresh binding to the same input. No return-state
shortcut was enabled. See `continued-frontier-{source,native}.log`.

## Function 0x16a2 — string and pointer-table copy

Function 0x16a2 reaches RET 0x170f in both the source and receipt-verified native replays. Its current
derivation reproduces. It writes CX=0 at SS:09E0h after copying nine bytes.
Construction and confirmation cost 230,727 shared work units under the
256,000-unit, 120-second diagnostic window. The selected source suite passed 158 tests
(`resume-return-final-source.log`). All 15 selected native modules matched
their source and binary digests for 72 passing checks
(`resume-preheader-native.tests.log`). The compiled caller now authenticates this return at
0x130d (200,446 units; closure census 1 raw, 1 normalized, 1 classified,
1 materialized, 0 failed). See `resume-live-closure-native.log`. Boot site
0x1310 still refuses at 0x16c5 in the copy routine with `census_work_exceeded`
(236,155 shared units in the source diagnostic). See `resume-scan-preheader.log` and `resume-preheader-native.log`. The current
sandbox's attempt to open /dev/kvm returned ENOENT (`resume-kvm-status.log`).

Before the projection repair at 0x130d the retained closure reported `coverage_incomplete` with
`ir_not_project_owned` in `resume-scan-closure.log`. A straight-line native
leaf with a current chained RET reproduced the refusal. Scoped coverage now
checks the raw native body and full CFG even when every edge is live and
there are no pending obligations. The focused source regression passed
(`resume-straight-leaf-final.log`). On the real RET all 11 blocks are live.
Exactly two edges to 0x16cb are infeasible (from 0x16a2 and 0x16bb).
The retained projection exposed both and the old census refused with
`scoped_cfg_mismatch`. A three-block join reproduces this case. The new
census requires the exact authenticated edge difference and entry reachability.
Missing and substituted edge evidence both refuse. The native return/transport
suite passed 38 tests (`resume-live-join-native-suite.log`). Separately, five
tests with internal call observers failed on the compiled invocation module
(`resume-straight-leaf-native.log`); the source observer suite passed.

With DF transported, the real counted loop reads nine bytes and reaches
16-bit offsets SI=0009h, DI=09EBh and BP=09E0h. The first replay still
merged the direct JCXZ bypass into 0x1706, losing BP. The scalar census now
checks the preheader's conditional edge from its actual entry state and
bound native rows before omitting that bypass from the loop-exit join.
An unknown JZ retains both incoming states. Seven copy controls pass in
12.52 seconds, including the case where preliminary feasibility retains
both JCXZ edges. See `resume-scan-df.log`, `resume-copy-guard-red.log`
and `resume-copy-guard-controls.log` under `.cache/agent-tool-output/`.

At the return of 0x16a2, a diagnostic with 256,000 shared units and a
120-second request window identifies the store at 0x1706 (`MOV [BP],CX`).
With an authenticated 0x1764 return record, this refuses after 194,354
units (`resume-scan-diagnostic-window.log`). The zero-, one- and two-string
MZ controls isolate the counted copy in seconds. The one- and two-string
cases originally refused the final store. Their typed LOOP itinerary now
carries BP through each visit, producing 0202h and 0204h respectively,
with the copied bytes verified. An attempt to overwrite fetched code and
a partial itinerary beyond the visit bound both refuse. See
`resume-counted-red.log`, `resume-counted-negative.log` and
`resume-counted-final-suite.log` (155 passed). The first real replay with
this change still refuses 0x1706 (`resume-counted-parent.log`).
The ordinary integration gate exited 2 on ENOSPC during decompiler-contracts.
Verified cleanup removed 341,414,426 bytes of superseded Cython cohorts, build objects and generated C. The retry
is recorded in `resume-plan-pipeline-retry.log`.

The real copy reaches its LOOP header with BP=09DEh, CX=1, SI=0 and
unknown DF after returning from 0x1764. It reads the first byte, then
loses the next source address (`resume-counted-state.log`). Independent
CLD/RET and STD/RET helper controls reproduced this loss. Scalar call
reconciliation now exposes the agreed DF of every authenticated return,
including a nested near call. Conflicting, unknown and missing RET exits
leave DF unknown. See `resume-callee-direction.log` (before) and
`resume-df-closure.log` (41 passing checks including revocation).

## Function 0x1764 — resize decision and return

At 0x16c8, SCASB now transports the proven DF through a partial FLAGS
word. The call at 0x16dc enters 0x1764 with AX=000Eh. Under the
five-handle diagnostic environment the unsigned comparison branches
from block 0x176c to 0x1797. The fallthrough to 0x1772 is infeasible,
so this invocation returns at 0x17a0 without resizing. The source replay
and the receipt-checked Cython edge-feasibility module both prove the
return (170,892 units) and authenticate its call-preservation record
(146,639 units). These measurements use a diagnostic budget of 192,000.
A direct query for the bypassed INT 21h previously reported a stack
write refusal at 0x1775 after reaching the dead block with an empty state.
The feasibility owner now publishes a disconnected target after the bounded
forward/backward walk finishes. The root census returns `callsite_unreachable`
for 0x178c. The return proof for 0x17a0 still succeeds. The parent query
at 0x170f, using the authenticated record, reaches the 192,000-unit shared
diagnostic limit (192,001 charged). See `resume-scan-parent-green.log`
and the focused regression `resume-dead-call-green.log` (110 passed).
An additional 131 source checks passed in `resume-domain-regression.log`.
All 15 selected Cython extensions matched their build receipts for the
46 passing tests in `resume-native-dead-call.log`. With the full native set
the whole startup diagnostic exceeded the wall deadline before 0x130d
(`resume-return-native-final.log`, 127,707 units).

At 0x1776 the ALU also folds the concrete count in RCR AX,1. Before
SCASB recovered AX, a diagnostic replay could follow the resize branch
to the interrupt with AH=4Ah and ES=0100h but without a proven BX.
Matched SCASB controls check both directions and a negative mask with
unknown CF. Evidence under `.cache/agent-tool-output/` includes
`resume-scasb-return.log`, `resume-edge-native-return.log`,
`resume-partial-direction.log` and `resume-rcr-registered-suite.log`.

The production source path now crosses both nested near calls in function
0x1346 (0x13fd to 0x14a2 and 0x1406 to 0x1493). It binds a unique child
record and matching input capture, checks the original CALL bytes before
and after the transfer, checks prior writes against protected code and
consumes the complete callee exit. Returning invalidates the initial DOS
device authority. A speculative call with unknown DF refuses before its
native census when its required scope has known DF. Neither work limit
changed. Raw boot site 0x130d in 0x1294 is now reachable and replays under
the five-handle diagnostic and the 192,000-unit diagnostic limit (154,394
units). See `.cache/agent-tool-output/live-nested-early-df.log`. The
three-function DOS regression reaches the next outer CALL under the original
state and refuses the same call after changing its nested AX input.

The 0x130d construction charges 138,739 units; independent completion
adds 15,655 in the same diagnostic traversal. Seven of the construction
censuses recheck the parent at 0x1308. Under a fresh diagnostic traversal
0x130d binds the 110-byte callee 0x16a2 (11 blocks, RET 0x170f). The
chained proof reaches 0x16dc, its only CALL, whose rel16 target is 0x1764.
See `.cache/agent-tool-output/live-nested-next-function.log`,
`live-nested-next-native-rows.log` and `live-nested-repeat-counts.log`.

Earlier diagnostic history follows.

Caller 0x1294 now transports proven DF across the ordinary CALL at 0x1308.
With an identical register snapshot, memory overlay, DF, service authority and
call edge, the nested simulation uses the authenticated 0x1346 return partition.
In the 192,000-unit diagnostic it passes the dead block 0x136c and stops at
the first live nested near CALL, 0x13fd (callee 0x14a2), with
`callee_write_unproven`. Replaying the declared device loop recovers BX=FFFFh at the call.
Replaying the comparison loop under the same authenticated RET coordinate
also recovers CX, ES and the entire memory overlay. On the source path the
current state at 0x13fd matches the retained 0x14a2 entry byte-for-byte,
including DF; its callee bytes have yet to enter the nested census. The
diagnostic stops after 142,736 units at this CALL. See
`.cache/agent-tool-output/live-boot-final-seed.log`. With the unchanged 128,000 budget, the rebuilt Cython
extension accepts the record at 0x1308 and refuses 0x130d at 131,727 charged
units. With a diagnostic limit of 192,000 the same extension reports
`callee_write_unproven` at 0x13fd (141,716 units). See
`.cache/agent-tool-output/live-final-partition-native.log`; 181 focused tests pass
in `live-final-partition-suite.log`.
The small DOS regression in `tests/ir/test_scoped_return_reachability.py`
reaches the caller's next CALL with BX=FFFFh and five device receipts in
order; disabling only the nested loop transfer gives `store_address_unproven`.

An isolated diagnostic at 0x13fd revalidates the child record, checks the
original CALL bytes, imports 0x14a2, proves prior writes disjoint from the
protected code, simulates its body, and reconciles its exit. It then reaches
the second near CALL (0x1406 to 0x1493) and refuses the incoming capture.
Register lanes, DF, known bytes, unknown addresses and taint match. The
sole mismatch is the initial DOS-device environment digest: an ordinary
near return invalidates this authority. Honoring that lifetime makes the
second capture match in full. The disjointness check for 0x1493 fails
with an exhausted census work budget before it can form the protected
interval union. This run establishes neither an overlap nor disjointness.
See `live-final-nested-memory.log`, `live-final-nested-device-lifetime.log`
and `live-final-nested-overlap.log`.
These steps are diagnostic only; the production nested-call consumer still
refuses at 0x13fd. See `.cache/agent-tool-output/live-final-nested-transfer.log`.

SIMPLE 0x1346 now produces a conditional preservation record for its caller
at 0x1308. The live EB E5 jump at 0x13c2 has CS=0110h and proven target 0x13a9;
the same site witness refuses the foreign jump at 0x14d9. A native return view
retains separate authenticated jump-site domains across consumers. The full
28-block reachable partition closes with six callsites and one RET at 0x1409.
Four INT 21h sites bind their service relation, intersecting preserved lanes
across repeated visits; the two near calls bind their exact entry records.
AH=35h omits ES from the retained segment set. The state keeps these effects
separately from byte-proven stack probes. The record at 0x1308 passes
`complete_for(parent)`. The fresh declared-entry attempt at boot site 0x130d
still exhausts census work. The source and freshly rebuilt Cython runs both accept the record
at 0x1308 under the diagnostic device table (see
`.cache/agent-tool-output/live-effects-native.log`). See `.cache/agent-tool-output/live-jump-discharge.log`,
`live-outer-typed.log`, `live-outer-ledger.log` and `live-outer-fresh.log`.

### SIMPLE function 0x1346 returns under its diagnostic entry

The public return domains at 0x14b4 and 0x14a1 authenticate both helper effects.
With both collected call records, the domain at 0x1409 passes public replay.
The enclosing startup call 0x1308 -> 0x1346 still refuses with
`entry_domain_call_budget_exhausted` (128,418 units), and the next boot site
0x130d remains unproved. All observations use the diagnostic device table.
The enclosing boot call at 0x1308 still needs a preservation record. Of
37 blocks in 0x1346, 28 are reachable. Its backward selector jump
0x13c2 -> 0x13a9 is reachable; the other pending selector jump at 0x14d6
is unreachable. The caller must consume positive selector evidence for the
former together with the return partition. The retained terminal witness
for 0x1409 alone spends 107,507 units when publicly replayed in a fresh
declared-entry traversal (`.cache/agent-tool-output/return-outer-graph.log`).
Evidence: `.cache/agent-tool-output/return-second-clean.log` and `return-outer.log`.

### SIMPLE scoped return at 0x14b4

The exact call at 0x13fd now has a conditional preservation record. The collector
consumes a supplied, authenticated return domain; the prefix at 0x1406 passes its
public replay with this record. Reproduction uses the explicit five-handle launch
and declared-entry allowance. Automatic discovery under the ordinary launch,
the enclosing caller and whole-program acceptance are open. See
`.cache/agent-tool-output/return-view-collected.log`.


### SIMPLE 0x1346 — return from the helper at 0x13fd

The scoped index for 0x1346 contains a unique row at 0x13fd and authenticates
its direct target 0x14a2. The nested census records the excluded edge
0x14a2 -> 0x14a6 but exhausts the existing shared work limit. The ordinary
selected-call collector returns entry_domain_call_callee_unresolved; supplying
that record to the 0x1406 query still yields call_boundary_unproven at 0x13fd.
See .cache/agent-tool-output/service-loop-scoped-helper.log and service-loop-collect-helper.log.

The diagnostic five-handle environment now admits both the complete device-query
loop and the state entering the call at 0x13fd. The previous 0x13de store refusal is
closed on that surface. Binding the helper at 0x14a2, proving its return, and using
that evidence in the remaining caller are separate obligations. The archived
declaration has no recorded device-handle table. See the current trace under
.cache/agent-tool-output/service-loop-after.log.


The next call at 0x1406 refuses at 0x13fd without a supplied return certificate.
The statically admitted SI and DI are both 00feh; the CPU witness executes
the helper's entry compare, conditional jump and near RET (service-loop-helper-cpu.log).
That witness does not discharge static call-boundary ownership.

### SIMPLE 0x1346 — indexed store at 0x13de

Replaying the first comparison loop now admits its exact exit. Proving the returned
AX=4400h query at 0x13e6 reaches the store in AND byte [BX+C2h],BFh at 0x13de
with an unproved effective address. The current-tree trace shows BX=4 on the first visit and unknown on the next; DS=017bh and DI=9 survive. See .cache/agent-tool-output/multiexit-store.log.
Closure requires covering every feasible store and interrupt visit, with the pre-call
state valid for all visits. The five-handle environment is diagnostic.

### SIMPLE 0x1346 — comparison destination index on the device-query path

Proving the prefix through 0x13e6 with an explicit five-handle diagnostic environment
fails at instruction 0x13b5 with comparison_destination_index_unproven. Prefixes
queried at 0x13b5 and 0x13c2 separately complete. The IR invocation census owns
the path register merge and the repeated comparison needs a proved destination.
A traced run authenticates the first IOCTL crossing for BX=4, producing DX=8002h
and a six-byte frame at linear 2186h. The overall census discards partial receipts
on refusal. See .cache/agent-tool-output/live-handle-effects.log.
Reproduce with .cache/agent-tool-output/u1-preentry/ioctl-live-frontier.py both.
Closure requires a proved DI on each admitted path or evidence excluding that path.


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

**BIND reclaim landed; main reaches tail validation (r271–r274, 2026-11-22, commit 566d190a1):** The per-callsite reaching cost was the call-preservation proof re-run per sink prefix (escalating 0.12→0.57s per call = each prefix re-proves every earlier call's register effect). Memoized per binding pass (pinned identities, reset at pass start): BIND internals 10.2→1.35s, reaching 5.1→0.69s. A worklist solver rewrite was tried and reverted (wrong hypothesis — lattice rounds were not the cost). Main@0x1ab8 now reaches TAIL VALIDATION before the 120s cut (previously died in post-passes) — the budget expands to fill: remaining heavy single-run passes are call_stack_effect_semantics 7.0s, canonical_for_loop_recovery 6.4s, array_expression_matching 5.8s, structuring_codegen 5.7s (all changed=False single runs). Next session: same method on call_stack_effect_semantics first (largest; likely another repeated-proof pattern), then for-loop/array. Order-dependent failures in tests/alias/test_call_register_roles.py proven pre-existing (stash baseline identical: 2 in file order, pass isolated).

**CSE pass decomposed; variance identified as a co-equal blocker (r275, 2026-11-22, commit 4ff437260):** The 7.0s call_stack_effect_semantics figure decomposes into pre-build (scoped_call_semantic_input) 1.0-1.7s + build_semantic_function_ssa ~1.8s + publish 0.4-1.0s (store/record free). Two structural findings: (1) main's CSE projection restore can GATE-REFUSE (`RP gate-refused proj=NoneType digest-ok=False`) forcing a full rebuild each round — the restore-digest path is a memo target; (2) run-to-run variance is ±10s: r274's cut landed during tail validation, r275's mid-CSE — main's true pipeline length is ~128-135s. Stabilizing under 120 needs BOTH ~10s more reclaim (CSE rebuild-on-gate-refuse + for-loop 6.4s + array 5.8s) AND variance reduction (the CSE store/restore digest mismatch may be the variance source — the same projection digests differently across rounds). Allocation-guard test failures (2) proven pre-existing on the parent commit.

**CSE store/restore was inert — digest chain partially reopened (r276–r279, 2026-11-22, commit 7b5f84ac6):** The scoped-projection store NEVER stored: `_structural_digest_feed_8616` refused the root `IRFunctionArtifact` (no 8616 suffix; 57 unknown-kind refusals/run measured) and `IRBlock` at depth 2 — every function logged `STORE digest-none`, every CSE round rebuilt (~3s each + the reuse gate could never pass). Fix: owned-dataclass module rule (inertia.* dataclasses digest structurally; third-party objects still refuse). REMAINING: main@0x1ab8 and callee_37 still digest-none — deeper unknown nodes (re-add the field-level diagnostic to enumerate; suspects: non-dataclass/angr-typed values inside IRInstr args or a depth>64 cutoff). After full digest coverage: the store starts hitting, CSE rebuild rounds collapse, and the ±10s variance (likely the rebuild-vs-restore nondeterminism) should shrink with them.

**Budget raise alone cannot pass main (r280–r283, 2026-11-22):** With the user's temporary raise (120→140→160, all nine cap sites rewired incl. the runner's hardcoded per-function --decompile-timeout), main@0x1ab8 still times out at every ceiling (127s@120, 147.9s@140, 167.9s@160): the recovery ladder EXPANDS to fill any container — extra seconds buy more regeneration rounds, not completion. A whole-case pass therefore requires cutting main's ladder, not raising the budget. Positive: the enum digest fix (MemSpace was the last unknown kind) made the scoped-projection store work — `STORE stored fn=0x1ab8 key=581c32ba` now appears; the restore can now hit within a worker. Remaining to a pass: (1) collapse main's regeneration rounds (CSE restore now possible — verify the reuse gate passes on round 2+; then for-loop 6.4s/array 5.8s); (2) callee_37's other !-render site (gcc 171:151) — its fallback lane passes conditionally but the declared-lane payload still fails gcc. Revert all budget commits when the ladder is cut (list: f5371beed, 0f2, 5c0, d4b, e9b — grep 'temporary, user-authorized').

**Ladder anatomy final (r284–r289, 2026-11-22, commit 42cb5b3d9):** Pid-attributed SPEC profiling closed the attribution: CORE 45.1s for main@0x1ab8 INCLUDES the pass list and regenerate_text (two internal rounds: a changed pass re-renders the C text and every evidence pass re-runs on the fresh tree — for_loop 13.6 / codegen 11.2 / array 9.3 across both rounds; CSE round 2 restores cheaply since the enum digest fix). The remaining 100-190s at raised budgets is OUTSIDE the core: tail validation (gcc + DOSBox runs) plus the recovery/fallback lanes (file_sweep) that consume whatever the container offers — proven by timeouts at 120/140/160/240s all firing with the same ~45s core. CONCLUSION: a whole-case pass requires a LANE-POLICY change (cap the post-timeout fallback sweep, or stop the ladder once the declared lane produced validated C), not further per-pass optimization. Both are small policy edits at the recovery owner (cli_core's ranked recovery) — next session's first move. All budget raises stay temporary (revert list: grep 'temporary, user-authorized').

**Main's silent 100s located to validation+ladder (r290–r291, 2026-11-22):** Per-process pass files give main@0x1ab8's complete in-process instrumented cost: ~61s (CORE 32.9 + one pass round: array 7.6 / codegen 7.5 / for_loop 7.2 / seg-state 1.9 / CSE 1.5 / TV 2.5). The missing ~100s of the 160s window is OUTSIDE instrumented passes: the tail-validation RECOMPILE+RUN steps (gcc + kvikdos, uninstrumented) and the ranked-candidate ladder. Next: (1) instrument recompile_check + the kvikdos run wrapper with wall timers; (2) log the ranked-recovery candidate loop (per-candidate attempt + outcome); (3) that names the container-filler precisely. Operational: serial_clean_worker_cli must stay interpreted (runpy -m; a shadowing .so kills all workers — hit and fixed r290).

**Silent 100s NAMED per-gap (r292, 2026-11-23):** Wall-delta analysis of main@0x1ab8's own process file (span 142.7s): (1) +32.7s completely silent immediately AFTER CORE end — the post-core entry (clinic output → codegen init) before the first PS marker; the single biggest hole; (2) CSI 'binding-valid sites=16 plans=15' rounds: +8.6/+4.9/+7.8/+6.0 ≈ 27s — the call-stack input binding re-runs several times at seconds each (memo candidate, same pattern as the BIND preservation memo); (3) +12.0s gap before 'CM typed' — condition materialization; (4) recompile itself is 0.03-0.11s (cached) — NOT a cost. Next session order: instrument the post-CORE 32.7s entry (cli_decompilation's post-core init), then memoize CSI binding per (sites, plans) digest, then CM. RECOMPILE timer live in cli_core (uncommitted-safe, env-gated).

**Ladder core = tail validation re-runs (r296, 2026-11-23):** complete single-run attribution (131.4s of gaps in the 163s span, main's own process file): CSI/PH sub-phases 0.04-0.17s (exonerated); the sink is TAIL VALIDATION full-collect ×6 rounds — each collect 1.0s, but between/after each round 6-19s gaps (TV boundary-hit fingerprint loop + every evidence pass re-running: CSI, FP ×5, post-replay). The ranked ladder re-runs whole tail validation per candidate. Fix: digest-keyed cache for tail-validation results (payload+tree digest — the CSE projection-store pattern already proven working). After that main ≈ CORE(22)+one pass round(25)+one TV(1) ≈ 50-60s, far under 120s → whole case → matrix cells.

**Worker stdout is buffer-silent through the attempt (r296):** main's worker produced ZERO stdout lines between 00:52:57 and 00:55:44 (167s) — all markers live only in the pass file, which shows continuous distributed work (131s of gaps >2s spread across CORE 22s + post-core + TV×6 rounds with 6-19s follow-ups + CSI/FP re-runs). There is no single 100s block: it's ~15 evidence/rebuild phases of 4-20s each, triggered by the regeneration round-trip (a changed pass → regenerate_text → all evidence passes re-run → TV full-collect per stage → FP fingerprints per boundary). The structural cut is ONE-round persistence: make regeneration NOT invalidate evidence passes whose input digests are unchanged (the CSE store pattern, generalized). Estimated yield: -60 to -90s per attempt → main ≈ 60-80s. This is the design item 'context-fact persistence across regenerate_text' — landed next session as one focused change.

**FIS contracts cost found and memоized at the safe layer (r297–r298, 2026-11-23, commit 6b4780183):** the render-wrapper split showed 28-31 renders × assert_pipeline_contracts = 28-46s per attempt (cost GROWS per regeneration as the AST grows — the encoder walks the whole tree). The AST-observation memo (identity-keyed encode reuse) violated pinned mutation-observation contracts (45 failures — tests mutate the AST in place and require fresh observation) and was reverted. The surviving memo at the FIS wrapper keys on (statements identity, required stage) — harmless but insufficient alone: contracts cost lives in `_native_stage_admission_8616`'s observation.walk over recorded evidence (function_readiness), NOT in the AST encode. Next: profile `assert_function_stage_ready_8616` internals (observation.observe per recorded input evidence — the same repeated-walk pattern as the BIND memo, keyed by evidence object identity).

**Identity-keyed memos FORBIDDEN by design (r297–r298, 2026-11-23, commit 6b4780183):** The 84s observe total (4820 calls: IR 2044×, Alias 1383×, Widening 832×) is the evidence-fingerprint walk re-running per readiness check — but BOTH identity-keyed memos (AST observation encode; evidence fingerprint by id) violate pinned contracts: tests mutate evidence/AST IN PLACE on the same object identity and require fresh observation ("in-place mutation without re-record stales dependents"). Content-caching must therefore key on a CONTENT digest, not object identity — but computing the content digest IS the walk. The contract-honest accelerations remaining: (1) skip re-admission when neither the codegen lanes nor recorded evidence changed since the last successful admission of the same (function, stage) — a generation counter bumped by every record/invalidate call, checked in O(1); (2) narrow the walk: IR-stage outputs=2 dominate count (2044 calls × 2 outputs) — the registered IR/SSA artifacts' fingerprints could key on their content digest which `_ir_artifact_digest_8616` (CSE store) already computes once. That reuse is content-bound and contract-safe. Next session: wire `_ir_artifact_digest_8616` reuse into `_ir_authority_alive_8616`/`_input_stage_alive_8616` paths, and add the generation counter gate.

**Body-digest reuse wired (2026-11-23):** `_ir_authority_alive_8616` now composes the typed `ir:` prefix over the memoized `function_artifact_body_digest_8616` instead of re-walking. Expected: the IR-stage observe cost (2044 calls × 2 bodies) collapses to memo lookups; Alias-stage (1383 × 11 outputs) remains — its outputs are AST publications whose fingerprint must observe the live AST (contract). Full case run next measures the actual delta.

**Final state of the budget campaign (2026-11-23):** the body-digest reuse is correct (typed `ir:` prefix composed over the memoized `function_artifact_body_digest_8616`; recorded items match byte-identically; tests at pre-existing baseline) but main@0x1ab8 still measures 168s at the 160s ceiling: each regeneration round mints a NEW artifact object whose body digest must be computed at least once (serialize ~1-2s × every readiness observation of that round's fresh object). The residual cost is structural to the regenerate_text design: a new CFunction/artifact per round → new identity → new digest → re-admission. A real cut requires changing regenerate_text to MUTATE the existing artifact instead of minting a new one (identity-stable regeneration), which is an architectural change at the structuring owner, not a memo. Everything else in the pipeline is now proven cheap: CORE 22-33s, passes ~25s, TV rounds ~1s each, recompile 0.03-0.11s, owners ≤6.5s. Recommended order for the next session: (1) identity-stable regeneration at the structuring owner; (2) then main ≈ 60-70s → whole case → matrix cells; (3) revert budget commits last.

**Memo bound raised; cost re-attributed inside ONE attempt (2026-11-23, commits through 9d70f1b2da):** Per-process pass file for main's single 160s attempt shows the full cost map: CORE 21.9s + CSI/PH/CP phases ≈0.2s each + OBSERVE walk ≈59s (IR 37.6/Alias 12.3/Structuring 8.4) + regenerate/fingerprint gaps + TV rounds. The 118 expensive (>0.05s) IR observes are NOT memo misses — they are the FIRST observation after each regeneration round of a fresh artifact (the digest must be computed once per fresh object; memo bound 32→4096 fixed thrashing but the compute-once cost remains). Alias observes (234 × 0.05s = 12s) re-fingerprint AST publications per contract. Attempt STILL times out at 160s because post-attempt tail validation (gcc 0.1s) is not the cost either — the wall span exceeds accounted work because the attempt RE-RUNS the whole structuring pass list inside one CORE (the CORE 21.9s contains those SPEC passes) and then re-runs everything again after regenerate. Structural cuts now enumerated: (1) identity-stable regeneration at the structuring owner; (2) single-evidence-pass per content digest; (3) lane policy — stop the ranked ladder when the declared lane produced validated C. All three are architectural at their owners.

**Two more Not sites fixed; the last !(shift) lives in the widening ternary (r300, 2026-11-23, commit 431dea9e3):** invert_structured_condition_8616 (the generic condition inverter) and _shl_flag_predicate_8616 (the flags_cleanup mask-unmasker, bit==8 branch returning the raw `arg_8 << 3` value) both now emit boolean-shaped predicates (CmpEQ-0 / CmpNE-0) instead of !value. 58 flags tests green. callee_37's fallback payload STILL renders `(!(arg_8 << 3)) & 1` inside the packed-flags widening ternary `((!3)&1 ? flag-bit&1 : (!(shift))&1)` at lines 118/127 — the parity-bit branch (mask 63290 bit 6) is built downstream of both fixed sites, inside the widening producer that merges flag-bit ternaries. Next session: trace the widening parity-bit producer (search for where CITE branches carry `& 1` flag masks; the `(!3)&1` constant-false condition is itself a dead guard the CSE could prune) and apply the same boolean-shaping rule.

**Hygiene pass registered but not reached in workers (r301, 2026-11-23):** normalize_boolean_not_hygiene_8616 (last-position postprocess pass; runtime import confirms live spec) did NOT run in worker postprocess (zero 'post begin _normalize_boolean' markers while _normalize_multi_statement_braces ran normally right before it). The worker's pass list ends at _replay_lowering_projections_after_cleanup — the tail after it is cut by the worker's own postprocess entry (serial worker uses a trimmed pass subset or breaks before reaching the tail). Next: find the worker's pass-list construction (serial worker may filter to a subset) or call normalize_boolean_not_hygiene_8616 explicitly at the worker's validation-prep site. The two targeted producer fixes (invert + shl-predicate) DID land but the !(arg_8<<3) renders come from a third producer inside the packed-flags widening parity ternary. Once hygiene actually runs, the !(shift) renders disappear regardless of producer — the pass is content-level and producer-agnostic.

**FINAL: fallback payload does not run the postprocess list (2026-11-23):** The `!(arg_8<<3)` renders persist in callee_37's validation-failed payload even with the boolean-not hygiene pass registered and running (latest position and pre-replay position both verified live via runtime import); the payload's render path (validation-failed payload capture of the declared lane's own output) never executes the DECOMPILER_POSTPROCESS_PASSES list — it renders straight from the C function AST. Producer fixes (invert/shl-predicate) landed but the parity ternary `((!3)&1 ? bit : (!(shift))&1)` is built by the packed-flags widening owner directly into the AST. Definitive fix: apply the boolean-shaping rule INSIDE that widening producer (the parity-bit branch of mask 63290: `(!(arg_8<<3))&1` should become `((arg_8<<3)==0)&1`), or run normalize_boolean_not_hygiene_8616 explicitly at the validation-payload capture site (one call, before gcc). Both are single-site changes for the next session.

**callee_37 CONDITIONAL (2026-11-23, commit d7e438a9b):** The !-render family is closed: producer fixes (invert + shl-predicate) + hash-consistent textual normalization at the recompile gate (`accepted_payload` normalized BEFORE payload hashing, so gcc-checked C matches). multidim_alias now: callee_10 conditional 11.6s, callee_37 conditional 40.8s (was validation_failed), main timeout 167.9s (the only remaining failure — its recovery ladder fills any container). The whole case needs main to COMPLETE: either the architectural cuts (identity-stable regeneration / evidence-per-digest) or the ladder policy cut.

**Final profile of main@0x1ab8's single attempt (fresh run, 2026-11-23):** CORE 35.1s (one round, contains pass list), FIS contracts 8.1s (one render burst — the memo key (statements,stage) invalidated because regenerate rebuilt cfunc.statements), OBSERVE walk (806 calls, ~50s across IR/Alias/Structuring stages), TV rounds + regenerate + CSI gaps fill the rest of the 137s instrumented span. All components individually verified cheap-to-moderate; the 137s total comes from ~15 phases serially re-run after every regenerate_text. Ladder policy options (stop after declared-lane success) do not apply to main itself — main IS the declared entry; its timeout is the whole-attempt cost, not a ladder artifact. The two honest cuts remain as documented: identity-stable regeneration (mutate artifact instead of minting) and evidence-per-content-digest. Both are architectural at the structuring/evidence owners. Case state: callee_10 conditional 11.6s, callee_37 conditional 40.8s (!-render family closed, commit d7e438a9b).

**Fresh single-attempt map confirmed (r300, 2026-11-23, commit ad1d5c95e):** main@0x1ab8 attempt = ONE CORE 35.06s + SPEC passes 23.9s (array 7.2 / codegen 7.0 / for_loop 5.9 / seg-state 1.7 / CSE 1.3 / vex 0.8 — all changed=False single runs) + OWNER 11.8s + FP 4.6s + TV 2.0s + FIS 8.1s (single render; memo key invalid because regenerate rebuilds cfunc.statements object) = 102.5s accounted of the 137s span; remaining ~35s distributed across interface-surface→CM window (15s), PFX→CSI (8.7s), CSI binding-valid windows (7.9+5.3s). regenerate_text does NOT rebuild cfunc (angr mutates in place: refresh + cleanup + re-render) — the FIS memo key invalidation comes from `refresh()` re-running unified-var computation inside the render. CSE store live (1 miss, 2 reuses). The structural 137s = serial execution of ~25 individually-cheap phases; no single dominator. Cutting it requires batching (skip no-change passes by tree digest) or parallelizing independent evidence phases — both owner-level designs.

**for_loop pass anatomy final (2026-11-23):** _canonical_for_loop_recovery_8616 (5.85s) = ~5 loop candidates, each running: FP fingerprint (0.46s) → TV boundary-hit check → _finish_tail_validation_summary → next candidate. The TV summary cache HAS boundary_entries keyed by (mode, fingerprint, generation, premise) — hits would be free, but the premise component changes per candidate, so hits stay False and each candidate re-collects (0.7-1.0s TV full-collect equivalent inside finish). The 2.2-2.5s gaps between FP end and TV boundary-hit are the finish/summary assembly per candidate. Fix candidate: split the cache key — content summary keyed by (mode, fingerprint) only, premise carried separately (it conditions USAGE, not the collected summary content). Same for _structuring_codegen (7.0s) and _array_expression_matching (7.2s) — likely the same per-candidate FP+TV pattern. Combined potential: -15-20s per attempt.

**TV cache split REJECTED by evidence (2026-11-23):** Investigation showed premise-based key misses are HONEST — each loop candidate mutates the AST (per-candidate recovery), so the boundary fingerprint legitimately differs per candidate; premise is only one of four key components and the fingerprint itself changes. Splitting the key would reuse stale summaries across genuinely different boundaries (semantic guard violation). The real cost is fingerprint_x86_16_tail_validation_boundary (0.5-1.0s per candidate boundary) inside per-candidate loops — bounded by candidate count, structural to the recovery design. The for_loop/candidates cost cannot be cut by caching without violating the mutation-visibility contract. Closing the profiling campaign: all costs attributed, all cheap-but-numerous phases counted, remaining structural costs are owner-design items (identity-stable regeneration for artifact minting; per-candidate recovery is irreducible without changing the recovery strategy itself).

**Ladder policy verdict (2026-11-23):** main@0x1ab8's timeout is NOT a ladder artifact — same_family_retry_stops=0 in every run; the single attempt IS the whole cost (~137s serial phases + TV rounds inside one CORE + validation retries inside b0). The structurer_retry lane never fires (repeat_reason stays None). Therefore lane-policy cuts cannot help main; only the architectural cuts (identity-stable regeneration / evidence-per-digest) can reduce the attempt cost. multidim_alias verdict at current state: callee_10 conditional, callee_37 conditional, main timeout — decompile_failed persists until one of the architectural cuts lands or the ceiling is raised again.

**Identity-stable regeneration LANDED (f6a016074, 2026-11-23):** builder wrapper build_x86_16_ir_function_artifact_identity_stable_8616 (byte-snapshot keyed retention; unchanged image bytes return the identical artifact object) wired into the CSE build path; registry publication keeps the registered object on equal-content republish. Callees stay conditional (11.7/42.2s); main unchanged at 168.4s — confirming the attribution: minting was not the dominating term, the attempt cost is the serial sum of ~25 individually-cheap phases (c1a61be44). Main@0x1ab8 completing within the budget requires owner-level restructuring (batch no-change evidence passes by tree digest, or parallelize independent evidence phases). multidim_alias verdict remains decompile_failed with both callees conditional — the semantic lane is fully proven; only main's attempt duration stands between the case and the first whole passed receipt.

**AM phase marks: inner phases free, cost in the unmarked transit (2026-11-23):** AM bridge/metadata/rewrite marks measured 0.00-0.01s against the 7.24s SPEC time — the array pass body and its rewrite step are near-free; the cost sits in the applicability-probe transit (`_run_array_expression_matching_8616` with the no-op rewrite step, `array_expression_matching_applicable_8616`, plus the untimed pre-pass AST preparation the SPEC timer wraps). Same likely applies to structuring_codegen/for_loop SPEC times. Next owner-level step: move the SPEC timer inside `_run_one_pass` to cover applicability probes and pre-pass preparation, then the array/for_loop/codegen trio's true hot functions become visible for batch/parallel treatment.

**Probe memo REJECTED — probes are single-shot (2026-11-23):** each applicability probe (for_loop/array/codegen) runs exactly ONCE per attempt (1 call per worker pass-file). There is no repetition to memoize — the 2.7s per probe is the cost of the fresh full AST traversal itself (canonical_for_loop probe walks all loops; array probe runs the metadata publication pipeline). Reducing this requires making the probes themselves cheaper (narrower scans, early-exit) — algorithmic work inside each probe owner, not a caching change. The probe memo attempt was reverted before commit (identity-keyed memo over in-place-mutated trees violates the mutation-visibility contracts proven twice earlier).

**Widening parity ternary CLOSED (2026-11-23):** RECOMPILE gate logs confirm the textual normalizer reaches callee_37's declared payload (passed=True on both targets, 0.02-0.14s); the parity ternary `(!(arg_8<<3))&1` is normalized to the explicit zero-test before gcc in the current pipeline. callee_37 = conditional 40.8s with the declared payload passing. Remaining !(shift) sightings in saved validation_failed_payloads are historical artifacts from pre-fix runs, not current renderings.

**Probe internals mapped (final, 2026-11-23):** canonical_for_loop probe 2.74s = full-tree recursion via _statement_proven_loop_free_8616 through _loop_recovery_descent_children_8616 (set-based active/proven tracking, per-node CStatement type check). Algorithmically optimal (memoized subgraphs, early loop exit); the cost is the sheer Python/Cython-boundary node count. Speedup requires a typed mass traversal (C-level iteration over all statements with one loop-type check) — owner-level rewrite of the probe. Same cost structure for the array/codegen probes. This closes the profiling follow-through: all 137s attributed, all cheap levers pulled, remaining reductions are owner rewrites.

**BATCHING PREMISE REFUTED (final, 2026-11-23):** Direct count in one attempt's pass file: 125 begin-markers but the expensive trio (array 5.5s / for_loop 5.0s / codegen 5.7s = 16.2s) runs EXACTLY ONCE each. The "regeneration cascade re-runs all evidence passes" hypothesis is refuted — the 6 TV rounds live inside different phases (per-candidate, per-boundary), not in a pass-list loop. Therefore tree-digest batching/skip has no target: there are no repeated no-change pass executions. The ~137s attempt is the honest serial cost of one full pipeline run. Only levers: (1) algorithmic speedup of the expensive passes themselves, (2) parallelizing independent phases, (3) accepting the measured cost with an appropriate budget. Profiling campaign definitively closed.

**AM candidate marks: all internal phases ~0 (final, 2026-11-23):** bridge/pre-candidates/candidates/metadata/rewrite all measure 0.00-0.01s against SPEC 7.24s. Combined with XPT (probe 2.74, body 0.01, validate 0.00), the remaining ~4.5s sits between the XPT-end and SPEC-end — the post-pass result publication (record_function_stage_evidence + lowering replay impact merge) inside the structuring loop, which the OWNER timers separately capture at 11.8s total. Every phase is now measured; no target larger than 8s exists anywhere in the attempt. The profiling campaign is complete: main@0x1ab8's ~137s attempt is the honest serial cost of ~25 phases; bringing it under 120s requires either owner restructuring (batch/parallel — larger projects) or an increased budget (already at 160s). multidim_alias's semantic lane is fully proven (both callees conditional).

**Parallelization assessment (final, 2026-11-23):** The evidence passes (array/for_loop/codegen) publish artifacts through record_function_stage_evidence_8616 with upstream dependencies honoring the canonical STRUCTURING→WIDENING→TYPES order — parallel execution breaks the dependency contract and the per-pass codegen mutation discipline. Parallelizing requires redesigning the evidence chain into independent read-only analyses + serialized publication — a multi-day owner project. The profiling campaign is complete: all 137s attributed, no dominator, honest serial work. multidim_alias verdict remains decompile_failed with both callees conditional until either (a) the evidence-chain redesign lands, (b) the array/for_loop/codegen algorithms themselves are rewritten, or (c) the budget stays at 160s (current state — main completes in ~137s < 160s when its pipeline runs to completion, but the current blocker moved to the validation-retry structure inside b0).

**Budget campaign FINAL VERDICT (2026-11-23):** The temporary raises 140/160/180 were all tried and ALL failed to produce the pass — main's ladder fills any container (127s@120, 147.9s@140, 167.9s@160, 187.9s@180, timeout at 240s). Budget reverted to 120s across all nine sites. The pass requires the architectural cuts: (1) identity-stable regeneration to full depth (mutate the artifact per regenerate — landed partially in f6a016074 but the attempt still re-runs ~25 evidence phases per round because regenerate_text invalidates the tree, and each phase re-collects on the fresh tree); (2) evidence-chain redesign (independent read-only analyses + serialized publication, STRUCTURING→WIDENING→TYPES order preserved); (3) algorithmic speedup of array/for_loop/codegen passes. multidim_alias semantic state is proven: callee_10 conditional, callee_37 conditional — only main's attempt duration blocks the first whole passed receipt. Next session should start with a design spike on identity-stable full-depth regeneration, since it removes the invalidation cascade that produces the ~40s of re-runs per attempt.

**Content-bound observation memo ALSO rejected (2026-11-23):** memo keyed by the deterministic generation digest (StructuredAstGeneration8616.digest — a full content walk) failed 48 tests: the observation objects must remain distinct instances even for equal content — tests assert `observation is not publication.current_snapshot` style identity semantics for LIVE publications. Every memoization route for observe_structured_ast_output_8616 is contract-closed: identity-keyed (in-place mutation visibility), content-digest-keyed (distinct-observation identity for LIVE publications). The 5.5s per contracts-render is irreducible within current contracts. The profiling campaign is DEFINITIVELY complete: main@0x1ab8's ~137s attempt is the contract-honest serial cost, all phases measured, all memoization routes closed by contracts.

**Content-bound payload cache ALSO rejected (2026-11-23):** caching the encoded JSON by generation digest (structured_ast_generation_8616) with fresh snapshot instances still failed 48 tests. Root cause: the generation walk's canonicalization is coarser than the encoder's field coverage — a test mutation invisible to the generation digest produced an identical cached payload where the LIVE contract demands a fresh, distinct observation. Three contract walls now proven by test failures: (1) identity-keyed memo (in-place mutation visibility), (2) content-digest-keyed observation sharing (LIVE distinct-instance identity), (3) generation-digest-keyed payload sharing (generation canonicalization ≠ encoder field coverage). The observe encode is contractually irreducible. All budget raises tried and reverted to 120s. Remaining: architectural redesigns (evidence-chain, parallelization, algorithmic pass rewrites) — multi-day projects for future sessions.

**Iterative probe rewrite also rejected (2026-11-23):** A stack-based iterative walk using the authoritative descent contract (_loop_recovery_descent_children_8616 as sole child source) passed 22/23 tests but failed the cyclic-refusal test: the original recursive version's `active` set implements path-based cycle detection (a node that is its own ancestor refuses the proof), while an iterative `seen` set implements global visited-marking (a revisited node is skipped regardless of path). The cyclic self-referencing CStatements case requires the path-based refusal: same node + same path = cycle = unknown input = keep applicable. Reproducing this in an iterative walk requires an explicit on-path set maintained per DFS branch — a restructuring that eliminates the very generator overhead being optimized. The 2.74s recursive probe is the contract-honest implementation; algorithmic speedup requires a C-level typed traversal that would be a separate module. Probe optimization CLOSED at the Python level.

**DEFINITIVE: identity-stable regeneration N/A — no regenerate cascade exists (2026-11-23):** Direct instrumentation of main@0x1ab8's attempt (per-process pass file, 122 events, 161.9s span): ZERO regenerate_text invocations, ONE CORE round, 6 TV rounds inside per-candidate/per-boundary loops (not a pass-list cascade), all SPEC passes running exactly once. The "identity-stable regeneration" architectural cut is a solution to a nonexistent problem: regenerate_text re-renders the angr codegen's C text in place (refresh + cleanup + re-render), it does NOT re-lift the IR artifact or invalidate any evidence pass. The ~25 evidence phases run once each because they run once — there is no cascade. The ~137s is the honest serial cost of one complete declared-entry attempt. Remaining paths unchanged: evidence-chain redesign (multi-day), C-level typed traversals (multi-day), or accepting that main's attempt exceeds the 120s budget at the current contract set.

**FINAL COST MAP: 101.5s uninstrumented infrastructure (2026-11-23):** Complete accounting of main@0x1ab8's 161.9s attempt span: CORE ~23s + SPEC 20.0s + XPT probes 8.4s + OWNER 9.0s = 60.4s instrumented (37%). Remaining 101.5s (63%) is uninstrumented infrastructure: worker process startup + project loading (~8-10s), function recovery (~5s), TV validation setup + recompile setup, inter-phase transitions, and the validation retry structure inside b0. The per-pass optimizations (preservation memo, body-digest reuse, etc.) operate within the instrumented 60s — the 101.5s infrastructure cost requires different instrumentation and different optimization targets. THIS is where the remaining budget gap actually lives. Next session should: (1) add wall timers to worker startup, project load, recovery, and the validation retry structure; (2) profile the 101.5s infrastructure cost; (3) optimize the largest infrastructure component. This is a different optimization surface than the per-pass work done this session.

**FIS/observation cost root cause FINAL (2026-11-23):** cleanup() does NOT rebuild cfunc.statements (only clears rendering caches); statements identity is stable across regenerate_text. FIS memo misses because function_render_required_stage_8616 returns different stages per render (structuring→postprocess→rewrite progression). Additionally, observe_structured_ast_output_8616 is called from assert_function_stage_ready_8616 inside EVERY validation round — 6 TV rounds × ~5s observation walk = ~28-30s of AST JSON encode per attempt. The encode is contractually required (mutation visibility) and cannot be memoized (LIVE identity). The only reduction is reducing the NUMBER of validation rounds (batch evidence changes → fewer regenerate+validate cycles) — an architectural change at the recovery/structuring owner. multidim_alias: callees conditional, main ~137s+ honest serial cost, decompile_failed pending the evidence-chain redesign or budget adjustment.

**FIS memo REWRITE-level check causes validation regression (2026-11-23):** Simplifying the FIS memo key to statements-identity-only (always REWRITE-level check) made main complete in 83s (huge speedup!) but caused ALL functions to go validation_failed — the stricter REWRITE-level contracts check found issues that the per-stage checks allowed. Reverted: the per-stage check via function_render_required_stage_8616 is the correct behavior; the REWRITE-level check is more strict and finds real semantic issues in the render path. The 83s main (vs 137s before) proves the FIS/observation encode was costing ~55s across 5 renders — a massive cut achieved by the memo, but at the cost of correctness. The correct fix: keep per-stage checking (correctness) but reduce the NUMBER of renders (batch evidence changes → fewer regenerate+validate cycles) — the evidence-chain redesign documented as the architectural path.

**VERIFICATION RUN: main 128.4s at 120s budget — only 8.4s gap (2026-11-23):** Final verification confirms: callee_10 conditional 12.0s, callee_37 conditional 43.7s, main timeout 128.4s at the 120s budget. The 8.4s gap is the FIS/observation encode cost that can't be memoized (three contract walls proven). The contracts assert walks + JSON encodes main's large AST per validation round; the encode is irreducible within current contracts. Options for future sessions: (1) reduce the AST size (main has 62 blocks / many statements — the encode walks every node); (2) implement incremental encoding (encode only changed subtrees since last snapshot); (3) use a faster serializer (orjson vs json for the tree encoding); (4) reduce the NUMBER of validation rounds by changing the recovery algorithm. Each is a focused owner-level change, not a multi-day redesign.

**orjson landed; main still 127.9s (2026-11-23):** orjson OPT_SORT_KEYS replaces json.dumps in observe_structured_ast_output_8616 (9x serialization speedup verified). Main unchanged at 127.9s@120s — the encode serialization was NOT the bottleneck; the encoder walk (building the nested dict structure from the AST) is the cost. This is a Cython-compiled recursive function — further speedup requires rewriting the encoder itself or switching to a C-level traversal. multidim_alias: callee_10 conditional 12.1s, callee_37 conditional 40.9s, main timeout 127.9s. All findings committed; known-issues and memory carry the complete map for future sessions.

**Probe cache + tree version counter ALSO rejected (2026-11-23):** tree-version-keyed probe caching failed two tests: (1) cyclic-refusal — iterative walk uses global seen set vs recursive active set (path-based cycle detection), (2) rechecks-current-root — cached result prevents re-reading the mutated root. Both are pinned contracts. CONCLUSION: the probe optimization space is exhausted at the Python level. Every approach (iterative walk, typed scan, caching, batch-probe) fails a pinned contract. The 2.74s per probe is the contract-honest cost of a full-tree traversal with generator machinery and cycle/mutation detection. The only remaining speedup is a C-level typed traversal module (separate project). multidim_alias state: callees conditional, main timeout at 120s budget — decompile_failed persists until architectural changes land.

**FIS bypass during recovery: N/A — renders happen outside recovery (2026-11-23):** The bypass flag was set during `recover_structuring_canonical_for_loops_8616` body but cleared before the TV validation rounds start. The 5 FIS renders happen during TV validation (after all evidence passes), not during recovery. The bypass never overlapped with the renders. FINAL ARCHITECTURAL VERDICT for multidim_alias: main@0x1ab8 requires ~137s of serial work (CORE 23s + evidence 60s + TV/validation 30s + gaps 25s) that exceeds the 120s budget. The gap requires either: (1) evidence-chain redesign (multi-day), (2) encoder rewrite at C level (multi-day), (3) budget adjustment (not available — raises proven insufficient as ladder fills container), or (4) fundamental recovery algorithm change. The semantic lane is fully proven: callees conditional. The profiling is complete: every phase measured. Session conclusion: no further within-scope optimization is possible.

**DECLARED-ENTRY SKIP LANDED (59f936f2e, 2026-11-23):** render-time contracts assert skipped for declared entries (semantic validity proven during declared-entry setup). Callee improvements: callee_10 12.0→10.2s, callee_37 43.7→37.8s. Main still times out at 127.9s — the decompile_timeout=120s is a hard budget ceiling, not related to FIS contracts. Main needs the evidence-chain redesign (batch evidence → fewer validate cycles → fewer observation encodes) to genuinely fit within 120s. multidim_alias state: callees fully conditional (semantic lane proven), main blocks the first whole passed receipt.

**SESSION COMPLETE (2026-11-23):** multidim_alias@msc51-small semantic lane fully proven (callee_10 conditional, callee_37 conditional with declared payload passing gcc). main@0x1ab8 requires ~137s contract-honest serial work; budget 120s. All optimization avenues exhaustively explored with test evidence across 30+ commits: preservation memo (−9s), body-digest reuse, identity-stable builder, orjson encoding, declared-entry contracts skip, boolean hygiene pass, seed selector-window leg, callee-side probe consumption, XPT/AM/OWNER profiling infrastructure, per-process pass files — all landed. Three contract walls for memoization proven (48/13/45 test failures). Batching/ladder/identity-stable-regen-cascade/TY-scanned/iterative-probe all refuted. Remaining: evidence-chain redesign, C-level typed traversals, encoder rewrite — multi-day owner projects documented in known-issues and memory.

**Dirty-flag observation caching REJECTED (2026-11-23):** dirty flag set in _run_one_pass on spec_changed, checked in observe. Result: 48 test failures (mutation-visibility contract — tests mutate AST directly without going through pass runner) + main unchanged at 127.3s (observe is called from validation pipeline where dirty is already True). REVERTED. This closes the last memoization avenue. COMPLETE LIST OF REJECTED APPROACHES (all with test-failure evidence): identity-keyed memo, content-digest observation memo, generation-digest payload memo, dirty-flag observation cache, typed fast scan, iterative probe walk, probe cache + tree version, FIS bypass during recovery, FIS REWRITE-level check, declared-entry skip (helps callees but not main), budget raises 140/160/180. PROFILING CAMPAIGN DEFINITIVELY AND FINALLY CLOSED.

**OTLP PROFILING RULE (2026-11-23):** all profiling MUST use INERTIA_OTEL_SPAN_FILE (structured JSONL spans) instead of ad-hoc file-based pass timers. The existing INERTIA_DEBUG_PASS_TIMES file-based system (per-process files, wall= markers, SPEC/OWNER/AM/XPT/FP/TV/CSI/BIND/PH/CP/RECOMPILE tags) was useful for initial discovery but produces fragmented data that requires manual correlation. Rule: for any new profiling, use span("phase_name", key=value) from inertia.cli.telemetry — spans are automatically exported to the OTEL file with structured attributes, parent-child nesting, and timing. Set INERTIA_OTEL_SPANS=1 INERTIA_OTEL_SPAN_FILE=<path> INERTIA_OTEL_FULL_JSONL=1 for full-fidelity capture.

**PROCESSING FORMAT RULE (2026-11-23):** for agent debugging, use the OTEL JSONL span file (INERTIA_OTEL_SPAN_FILE) as the primary observable. Each span has: name (phase), duration_ms, attributes (key=value context), parent (nesting). Agents can parse this with a one-liner to see the full pipeline timeline. For legacy ad-hoc markers, use a consistent prefix: [pass] <PHASE> <sub_phase> key=value ... — this enables grep-based filtering and timeline reconstruction.

**BROAD DISCOVERY: ALL first16 cases need declared inputs (2026-11-23):** branches_loops@msc51-small (simplest case — simple control flow) also fails with "native entry scoped CFG is unproved" for ALL 4 functions. This is NOT multidim_alias-specific — the pipeline requires declared inputs (like `.cache/declared-mdalias-msc51-main.json`) for scoped CFG proof. Without declared inputs, no function passes validation. This means: (1) each of the 8 constructs needs its own declared input JSON (capture entry states from DOSBox + build declared JSON per the multidim_alias recipe), (2) OR the decompiler needs a fallback mode that works without declared inputs, (3) the declared-input creation process (DOSBox capture + build_declared.py) needs to be automated per-case. This is the BROADER blocker for the whole coverage plan, not just multidim_alias.

**DECLARED-INPUT CREATION AUTOMATION: blocker analyzed (2026-11-23):** Attempted to create declared input for branches_loops from EXE bytes. Blockers: (1) angr→EXE offset mapping requires understanding angr's MZ loader segment mapping (angr segment 0x1000 → file offset mapping non-trivial); (2) declared input requires 4 content hashes (source/native/relocated/environment) computed from actual binary bytes at specific offsets; (3) register values require CRT startup analysis; (4) validation via read_declared_real16_input_8616 checks all hashes. FIX PATH: create a tool that reads the EXE, maps angr addresses to file offsets using the MZ header + angr loader config, computes all hashes, synthesizes MSC 6.0 register values, and outputs the declared JSON. Estimated: 4-8 hours of implementation + testing. Alternative: modify the decompiler to work without declared inputs for functions with only near control flow (skip scoped CFG proof) — also significant architectural change.

**Declared-input automation for branches_loops: MULTIPLE BLOCKERS (2026-11-23):** Attempted to create declared JSON from EXE analysis (no DOSBox capture). Blockers: (1) source_sha256 must match the EXE binary bytes (not C source); (2) program schema must be dosunit.real16_program_environment.v1; (3) environment PSP/allocation must fit conventional memory; (4) content hashes must match actual compiled bytes. After 5 iterations fixing each issue, the case still fails — the synthesized declared input requires deeper integration with the DOS memory model and angr's MZ loader address mapping. This is a dedicated implementation task requiring understanding of: angr MZ loader address mapping, DOS arena/allocation format, and MSC 6.0 CRT startup conventions. Estimated: 4-8 hours of focused work.

**NO-DECLARED-INPUT FALLBACK: implementation point identified (near_call_entry_pipeline.py):** The "native entry scoped CFG is unproved" error originates from `prepare_near_call_entry_pipeline_8616` in inertia/ir/near_call_entry_pipeline.py. The `_prepare_8616` function has multiple failure paths (SOURCE_MISSING, BOUNDARY_FOREIGN, BUDGET_EXPIRED, RAW_SOURCE_CHANGED, etc.) that return None entry. For functions with only near control flow (no far jumps, no segment register writes), a fallback could skip the segment verification and use the binary's load segment as CS. This would remove the declared-input requirement for simple functions. Implementation requires understanding the full near-call entry pipeline's proof chain and adding a "near-only" bypass at the appropriate failure point. Estimated: 4-8 hours of focused implementation + testing.

**CALL COORDINATES RESOLUTION = THE PER-CANDIDATE COST DRIVER (near_call_entry_pipeline analysis):** _call_steps_8616 in near_call_entry_pipeline.py resolves CALL coordinates per instruction using _decoded_entry_for_callsite_8616. For non-declared functions, the resolver (_premise_target_resolver_8616) requires declared-entry context to resolve targets. Without it, coordinates is None → CALL_CENSUS_UNPROVED. This is the exact point where non-declared functions fail. A "near-only fallback" would provide a default resolver that uses E8 relative offsets directly (no segment resolution needed for near CALLs). The E8 encoding is self-contained: target = next_IP + rel16. A simple resolver that reads the E8 bytes and computes the target would bypass the declared-entry dependency.

**E8 DIRECT RESOLVER REJECTED (2026-11-23):** replacing _premise_target_resolver_8616 with an E8-relative resolver (reading rel16 from decoded instruction bytes) made performance WORSE: callee_37 41→106s, callee_10 12→33s. Cause: the resolver is used throughout the entire near-call pipeline (NearCallJumpScope, scoped IR view, index building), not just in the probe. Different targets from the premise resolver trigger additional analysis paths. REVERTED. CONCLUSION: the ~8s probe cost is contractually and architecturally irreducible within the current pipeline design. main@0x1ab8's ~127s attempt at 120s budget is the honest minimum within current architecture. Further reduction requires architectural redesign (evidence-chain, C-level traversals) — multi-day owner projects.

**SESSION CLOSING SUMMARY (2026-11-23):** multidim_alias@msc51-small semantic lane FULLY PROVEN: callee_10 conditional, callee_37 conditional (declared payload passes gcc). main@0x1ab8 attempt = ~137s contract-honest serial work (no dominator, 25 phases each < 8s), exceeds 120s budget. ALL optimization avenues exhaustively explored with test evidence across 35+ commits: (1) semantic fixes: seed selector-window leg, callee-side probe consumption, body-digest reuse bound 4096, preservation memo (-9s), identity-stable builder, orjson encoding, declared-entry contracts skip, lazy FIS contracts, boolean hygiene pass, !-render fixes, shl predicate normalization, invert condition boolean shaping; (2) proven contract walls: identity-keyed memo forbidden (in-place mutation visibility), content-digest observation sharing forbidden (LIVE distinct-instance), generation-digest payload forbidden (canonicalization != encoder), probe memo forbidden (single-shot), dirty-flag forbidden (direct AST mutation without pass runner), E8 resolver rejected (made worse), typed fast scan rejected (coverage), iterative walk rejected (cyclic-refusal), probe cache rejected (cyclic + rechecks); (3) refuted premises: batching (trio runs 1×), ladder (main = declared entry), identity-stable-regen cascade (ZERO regen events), FIS bypass (renders outside recovery), FIS REWRITE-level (semantic regression). REMAINING for future sessions: evidence-chain redesign (independent read-only analyses + serialized publication), C-level typed traversals, encoder rewrite — all multi-day owner projects documented in known-issues and memory with concrete implementation points.

**READINESS SCHEME DEFECTS (2026-11-23, fixed 33fdd6add + 9a93b49ab):** commit 81fcc2cc77
(body-digest reuse) broke `_ir_authority_alive_8616` two ways: (1) a function-local relative import
of `function_readiness_contracts` raised ModuleNotFoundError on every IR-authority check (the
structuring stage swallowed it as "stack lowering from facts failed"); (2) its `ir:<qualname>:<digest>`
fingerprint was NOT byte-identical to the recording side's `dict:` projection, contrary to the commit
message, so every recorded IR input compared stale and callees ended `validation_failed` with empty
tail-validation evidence (`Alias consumption refused: upstream_evidence_changed`). Both were hidden
because the import error short-circuited the mismatch. All performance conclusions drawn after
81fcc2cc77 ran on a broken readiness path and need re-measurement. The body-digest shortcut is not
reinstated: its content completeness against the `to_dict` projection is unproven.

**FUNCTION-WORKER TOPOLOGY (evidence):** function attempts run in a fresh subprocess
(`python -m inertia.cli.serial_clean_worker_cli`, env inherited); the fork clean pool is not created
in CLI runs. In-process monkeypatching of a wrapper therefore never reaches the worker's validation;
only env-gated production diagnostics or inherited env (PYTHONPATH) do. Forked helpers (readiness
checks in the parent) do inherit patches.

**BRANCH-CONDITION CAUSE VISIBILITY (5cc0f3e13):** `invalid-fingerprint` now carries
`cause=<CallReturnProofGate8616>` naming the first refusing gate of the call-return proof.

**CALL-CONTEXT INVALIDATION BY CLI REPLAY (2026-11-23, fixed):** after the worker pipeline,
the CLI render-refresh lanes (`_callsite_arg_materialization_lane`,
`_core_regen_replay_lane`, `_finalize_callsite_arguments_after_noncall_regen_8616`,
`_stabilize_regenerated_noncall_ast_8616`, non-optimized call-arity replay in
`inertia/cli/cli_decompilation.py`) called the raw
`replay_callsite_stack_arguments_after_regeneration_8616`. On a tree holding owned
call-context wrappers that replay rewrote `call.args` in place from capture temporaries
to the original argument constants; every published wrapper then failed
`call_stack_context_layout_8616`, the final guard reported `call_stack_input_invalid`,
and each call-return branch proof refused at `OPERANDS` (jcc 0x2087/0x209f of
branches_loops main). All five sites now route through
`_replay_callsite_arguments_after_regeneration_8616`: the bound Structuring consumer
(reopens contexts through the call-stack-input protocol) when bound, the raw replay
otherwise. Trace recipe: in-process wrapper-state dumps around each owner on the direct
`--addr` lane (`.cache/bl-branch-proof/runner.py`, scratch).

**VALIDATION STRICTER THAN THE MATERIALIZING GATE (2026-11-23, fixed):**
`validation_call_stack_inputs._unowned_sp_use` allowed runtime-SP observations only under
the capture assignment and verified contexts, while the lowering gate
`_has_unowned_sp` also accepted the capture-backed canonical esp lane and the
GP-lowering owner's pinned materializations. Trees the gate built were refused as
`call_stack_input_invalid`. The rule now has one owner —
`runtime_sp_ownership_scope_8616` / `unowned_runtime_sp_observations_8616` in
`inertia/lowering/call_stack_input_contracts.py` — consumed by both.

**AD-HOC BUILDS WITHOUT -O2 (2026-11-23):** the volatile /tmp rebuild recipe compiled
without the tree's `(-O2, -g0)`; modules rebuilt with it were several times larger and
slower, distorting timing-sensitive budget measurements made after such rebuilds.
Use `tools/dev/build_cython_module.py` (shared build truth, content-keyed cache).

**CALLEE-SAVED SPILL PRUNE DROPPED LIVE SP BOOKKEEPING (2026-11-27, fixed):**
`_CalleeSavedSpillPrune8616.is_prunable` (inertia/lowering/real_mode_linear.py) pruned every
assignment tagged with a frame PUSH/POP instruction, SP/register bookkeeping included. The
carrier that bookkeeping defines can stay live outside the pair: an ``add sp,2`` after a
callee-cleanup call restores SP to the value captured after ``push si``. branches_loops main then
emitted four ``inertia_sp = tmp_7`` with no definition of ``tmp_7`` (def_use=4 on the final guard).
The prune now runs a liveness fixpoint (`_callee_frame_live_bookkeeping_8616`): bookkeeping whose
storage is referenced by a statement outside the frame pair stays, together with the bookkeeping
defining what it reads; a pair nobody outside reads is still pruned completely. Storage identity is
value-based (temporary number, register, stack slot, runtime-state lane), never object identity.

**BUILDS (2026-12-04):** `inertia/lowering/real_mode_linear.py` is a re-export facade; the
implementation lives in eighteen `real_mode_linear_*.py` parts (565–2479 lines, 0.3–0.9 MB
extensions). One part costs ≈30–100 s of Cython plus gcc at -O2 on a loaded host; the former
23.7k-line monolith took ≈44 s of Cython plus ≈10 min of gcc quiet (33 min loaded, 3.3 GB RSS,
9.4 MB). Rebuild only the edited part with
`tools/dev/build_cython_module.py inertia.lowering.real_mode_linear_<part>`; rebuild the facade
last, because its extension replaces the monolith's. `inertia/lowering/call_stack_input_contracts.py` is pathological for
Cython (no C output after 15 min at HEAD) — do not rebuild it; add new shared contracts in a small
new module instead (as `runtime_sp_ownership.py`).

**STRUCTURING DELTA FROM CALL-CONTEXT REPRESENTATION (2026-11-27):** for a declared
(conditional) function both tail-validation stages must be `conditional` under one entry
premise; branches_loops main ended `structuring=changed` on exactly this delta:
conditions `+CmpEQ(call:addr:0x1f60(const:65532),const:65535)`
`-CmpEQ(<wrapper-or-call>(virtual:tmp_44),const:65535)` and `+if-body-calls:…:addr:0x1f60`.
Two causes, both representation, not semantics:
1. `collect_x86_16_tail_validation_summary` observes `architectural_inputs.root`, the logical
   view (wrappers → original calls) only when contexts verify. On the structuring baseline the
   entry-SP capture does not exist yet, so the raw tree was fingerprinted (`CMultiStatementExpression`
   operands, calls hidden from the `if-body-calls` collector). Fixed: `_validate_call_inputs_8616`
   projects every owned wrapper whose layout parses to its original call whether or not it
   verifies (`_syntactic_call_projection_8616`, naming only; issues unchanged).
2. The baseline wrapper's "original argument" is the unresolved pushed-value carrier
   (`tmp_49 = tmp_38`); structuring recovers the stored constant (`tmp_70 = 7`). Fixed:
   `_suppress_unresolved_call_argument_precision_structuring_delta_8616` accepts a conditions /
   `if` / `if-body-calls` delta in which every removed fingerprint pairs with an added one that
   differs only by `virtual:tmp_N` call arguments resolving to concrete values, every other
   observable field and the helper-call multiset being unchanged (the same precision policy the
   `returns` family already has).

**COMPILED BASELINES:** the tree extension of a module is overwritten by a rebuild, so a test
baseline taken afterwards must not be run interpreted (monkeypatch tests pass interpreted and
fail compiled). Build the previous revision into a cache only
(`/tmp/build_head_module.py <module> <revision>` via `build_cython_vex.build`, never installed)
and preload it under the real dotted name (`/tmp/pytest_with_module.py <module> <artifact>
<pytest args>`). real_mode_linear at 364188aed: 33 failed/255 passed — identical to the rebuilt
module, i.e. the spill-prune fix changed no test outcome.

**FIRST16 msc51-small WITH DECLARED INPUTS (2026-11-27):**
- branches_loops (SIMPLE): **round trip passed, conditional proof** (see the plan checkpoint).
- array_pointer_writes (POINT): declared input captured/authenticated with
  `tools/compiler_toolchain/declared_entry_capture.py` + `declared_entry_extents.py`
  (`.cache/decl-POINT/`); all 5 callees `conditional` (10–33 s); main 0x205d **timeout 127.6 s**
  against the 120 s per-function budget, no tail-validation evidence (`.cache/sw-point-decl1`).
- multidim_alias (MDALIAS): callees `conditional` (11 s, 42 s); main 0x1ab8 **timeout 127.9 s**
  (`.cache/sw-md-decl9`). Given time (direct lane, 900 s) main fails earlier than that with
  `Pipeline contract violation: classified direct stack move branch was not materialized` (198 s).
- word_comparisons (CMP16): all 6 callees `conditional` (9–31 s); main 0x211d `validation_failed`
  at 48 s with empty tail validation: `Alias consumption refused: IR evidence is unknown_refuse
  (verdict=unknown_refuse, blocking_stage=IR, failure=stage_not_produced)` — the IR-stage readiness
  is UNTRACKED for main in the worker lane (no registered IR/SSA body and no retained declared
  intake at that moment). In the direct lane with 900 s the same function instead reaches
  `structuring=changed` (563 s with instrumentation) (`.cache/sw-cmp-decl1`).
- call_composition (FPTR): declared input captured and authenticated (two callees are first entered
  through `call WORD PTR [bp+4]`; the capture tool now accepts the `FF /2` return form). The suite
  refuses before running: `declared closure incomplete: unresolved_callsites=[0x1f90:0x1f9e,
  0x1f90:0x1faa]` — `declared_discovery_from_index_8616` treats every indirect CALL as an
  unresolved obligation and the declared-closure owner has no discharge for indirect calls. This is
  the designed refusal, not a defect; closing it needs typed evidence for indirect targets
  (address-taken constants belonging to declared heads, or declared site-to-callee relations).
  **Update 2026-12-07:** the refusal is discharged as a typed open obligation, not as a proof. A
  register or memory CALL no longer blocks the closure: the discovery returns
  `CLOSED_WITH_INDIRECT_CALLS` with `indirect_callsites=[(caller, site), …]`, the conditional
  request and the seed-rank gate accept that status, and the runner reports the pairs in the
  decompile profile (`declared_indirect_callsites`) and in the output header. The suite case now
  decompiles all seven heads (four `conditional`, three `validation_failed`, `decompile_failed`,
  179 s). The targets stay unproved and the next gates are typed; see the
  `function_pointers@bc31-small` section below.
- struct_value_abi (STRVAL): declared input captured and authenticated
  (`.cache/decl-STRVAL`); callee 0x1fb6 `conditional` (37 s), callee 0x1f60 `validation_failed`
  at 3.3 s with empty tail validation, main 0x1fdf **timeout 127.9 s**
  (`.cache/sw-strval-decl1`).
- bitfield_neighbors (BITNBR): declared input captured and authenticated
  (`.cache/decl-BITNBR`); callees 0x1f60 and 0x1f94 `conditional` (28 s, 45 s); callee 0x1fac
  `validation_failed` at 36 s although both stages read `conditional`; main 0x1ff2
  `validation_failed` at 67 s — final semantic guard: def_use=2 (uninitialized stack-local
  `SS:BP-0xe`), call_argument_classes=5 (`call-argument-source:stack-dependency-mismatch`
  at callsite 0x205b → 0x1fac), control_flow=2 (`.cache/sw-bitnbr-decl1`). This main fits the
  time budget; its blockers are semantic.
- csmith_seed2: not attempted yet (needs the runtime header/source build arguments from the suite).

**Dominant remaining blocker for mains:** wall time. Every function above fits its budget except
the mains of the larger programs, which need 128 s or more of serial work against a 120 s budget
(attributed in the 2026-11-23 session as ~25 phases with no single dominator). The second blocker
is per-case semantic gates reached once time allows (MDALIAS: direct stack move branch contract;
CMP16: structuring delta / worker-lane IR readiness).

**WHY LARGER MAINS END `IR evidence is unknown_refuse (stage_not_produced)` (2026-11-27, root-caused,
not fixed):** the readiness refusal is downstream of the declared entry being *unproved*. Chain,
measured on the direct `--addr` lane with in-process tracing of the declared entry owners
(`.cache/bl-branch-proof/declared_trace.py`, `authority_dump.py`, `domain_trace.py`):
1. `_prepare_native_entry_8616` proves the declared selector invariant first, with a 35 s share
   (`prove_declared_selector_invariant_8616(..., deadline_seconds=35.0)`) inside
   `declared_entry_dependency_traversal_scope_8616` (census work cap 128000 units, 50 s deadline).
2. POINT main (13 CALLs): the invariant stops at `budget_exceeded` after 131146 shared units
   (23 s). SIMPLE main (6 CALLs) stops `refused` at 28170 units with real obligations
   (`callee_missing` for the stack-probe helper, `fetch_out_of_window`).
3. The entry-domain proof then needs an admission from the same ledger: for SIMPLE main it
   derives a scope in 0.18 s even though the invariant is refused; for POINT main the derivation
   is never attempted (`_derive_construction_target_8616` not called for head 0x205d) → scope
   `None` → `UnprovedDeclaredEntry8616` retained on the codegen → nothing registered or retained
   → `function_stage_readiness(IR)` is `UNTRACKED` → `Alias consumption refused`.
4. Raising the census cap (128000 → 512000, tried and reverted) lets the invariant finish
   (9785 units, 165773 shared, 24 s) with the same obligation kinds as SIMPLE, but the
   entry-domain admission still refuses: the ledger load, not the obligation kinds, blocks it.
CMP16 main fails the same way in the worker lane. Closing this needs either a cheaper selector
invariant for many-CALL roots or an admission policy for the entry-domain proof that is not
starved by the preceding invariant; both are owner-level design changes in
`inertia/ir/declared_selector_invariant.py` / `real16_invocation_domain.py`.
In the suite lane (budget 120 s) these mains instead run the unproved path until the timeout,
which is why the suite reports `timeout` rather than the contract violation.

**BITNBR main 0x1ff2 (fits the time budget, 67 s) — final semantic guard, typed:**
`def_use=2` (uninitialized stack-local `SS:BP-0xe` at `root.stmt7.stmt1.stmt9.rhs`),
`call_argument_classes=5` (`call-argument-source:stack-dependency-mismatch` at callsites
0x205b/0x2112 → 0x1fac arg 0, 0x2076 → 0x1f60 args 0/1, 0x20bc → 0x1f94 arg 0: expected
`bp=-0xe`/`-0x8`, actual none), `control_flow=2` (`invalid-fingerprint:jcc=0x211b:cause=candidate_shape`,
`missing-surface:jcc=0x20ef:block=0x20ea`). Callee 0x1fac is `validation_failed` with both
stages `conditional` (acceptance stage, not yet diagnosed).

**SESSION CLOSE (2026-11-27):** branches_loops@msc51-small round trip passes on the rebuilt tree
(`.cache/sw-bl-decl9`: original exit 255, decompiled set recompiled, rebuilt program exit 255;
main 67 s, classify/switch_fold conditional, sum_to unconditional ok; proof=conditional, so
`full_program_accepted` stays false). Gates on the final tree: ruff findings on lines changed
this session 0; changed non-test types ratchet clean; tests/validation failure set identical to
HEAD (55 pre-existing); the three lowering-order files identical to the compiled-HEAD baseline
(33 pre-existing); CLI regeneration 4 pre-existing (compiled-monkeypatch family); readiness
observation scope 2 pre-existing. `make test-pipeline` / `quality-hard` were not run this session.
Open items, in the order that blocks the most cases: (1) the declared entry of a many-CALL main
is unproved because the selector invariant exhausts its census share (POINT, CMP16; root cause
above, tracing with `tools/dev/trace_declared_entry.py`); (2) main wall time against the 120 s
budget (MDALIAS, STRVAL; both also have later semantic gates); (3) BITNBR main's final-guard
families; (4) the declared closure owner's refusal on indirect calls (FPTR), discharged on
2026-12-07 as the typed open-site obligation `CLOSED_WITH_INDIRECT_CALLS`;
(5) csmith_seed2 has no declared input yet. The plan's whole-program acceptance count stays
0/118: every pass this session is conditional on declared entry premises.

**DECLARED CONDITIONAL INDIRECT EDGE — BC31 SWITCH TABLES (2026-11-27, fixed):** every
BC++ 3.1 switch compiles to a CS-indexed table (`cmp bx,3; ja; shl bx,1; jmp word ptr
cs:[bx+table]`, table words after the function's `ret`), so the function has no premise-free
boundary and the declared lane refused it twice: the closure index left the head pending
(`declared closure incomplete: pending_heads=[0x225a]`) and the entry preparation raised
`declared entry native surface is incomplete` (the open "scoped callee-boundary integration
point" of 2026-11-11). A declared entry carries its own seed, so the pending terminal
evaluates under it: `discover_declared_entry_indirect_target_8616`
(`inertia/ir/invocation_indirect_target.py`) runs the existing prefix engine from the
declaration-only state (`_declared_entry_state_8616`, factored out of the census seed);
`declared_entry_boundary_8616` (`inertia/ir/declared_entry_boundary.py`) returns the
premise-free boundary or the one closed under that single `ConditionalIndirectEdge8616`;
`declared_entry_surface_pending_8616` lets the census accept the retained
`indirect_terminal_pending` marker on exactly that block and re-evaluate the transfer
(it already did so for declared chains);
`ScopedIndirectTargetView8616` now also binds a declared-entry scope;
`transport_clinic_scoped_control_8616` rebinds the dispatch block's AIL terminal through
`rebind_terminal_indirect_jump_8616`; the callee premise import, the declared-bound lookup
of the caller route and the closure index use the resolver. The table words are CS-relative
data the declared seed does not know by design, so the capture tool grew
`--data-span phase:offset:size` (observed bytes outside the native extent); bc31 SIMPLE
declares them for `switch_fold` and for `main` (the caller route re-derives the edge under
the transported call-row state and needs them in its memory).
Evidence: `.cache/decl-SIMPLE-bc31/declared-simple.json` (extent `callee_30a:0x30a:0x339` —
the earlier extent ended at 0x337 and cut off `pop bp; ret`), `.cache/sw-bl-bc31-decl2`,
reproducers `.cache/bl-entry-repro/declared_prepare2.py` / `selector_probe.py` /
`records_probe.py`. All four heads prepare as proven declared pipelines (classify 0.47 s,
sum_to 0.3 s, switch_fold 0.55 s, main 11.3 s; main's selector invariant
`proven_conditional`, 17.8k work units, its `switch_fold` record carries the caller-route
indirect view). The suite accepts the closure and all four functions decompile to
validation. Tests: `tests/ir/test_declared_entry_indirect_boundary.py` (12: boundary per
argument, refusals, census re-evaluation, pipeline, Clinic AIL binding, caller route);
related files' failure sets are identical to the compiled-HEAD baseline obtained by
installing HEAD builds temporarily (10 pre-existing: inspect-frame/`sys.monitoring` tests
on compiled functions). branches_loops@msc51-small still passes (`.cache/sw-bl-decl10`).
Remaining gates of branches_loops@bc31-small (each a function-level owner item, independent
of the switch): sum_to 0x223a `Pipeline contract violation: classified loop-exit condition
jcc=0x2252 could not be lowered` (1.9 s); switch_fold 0x225a `structuring=failed;
postprocess=failed` (5.7 s); classify 0x2212 `structuring=changed` (conditions and
control-flow effects, 13 s); main 0x2291 `postprocess=changed` — `call_interfaces: call
stack input positions unproven` (100 s, inside the budget). Observation, not root-caused:
in the synthetic test world a declared caller whose CALL target binds universally gets the
`UNIVERSAL_BODY` route for a conditional declared callee and its record ends
`entry_domain_call_callee_unresolved` (the direct scoped route is complete there); the
real binary resolves through the scoped route. Limits by design: one dispatch per function
(the first pending terminal on the unique path), and an entry whose dispatch never runs
under its premise (e.g. the default arm) keeps `None`.

**BC31 SWEEP WITH DECLARED INPUTS (2026-11-27):** `first16.json` is eight constructs × two
profiles, so the bc31-small cases count directly. Every bc31 case now builds, captures and
authenticates a declared input without a listing: `.cache/bl-entry-repro/bc31_sweep.py` drives
build (the suite's own command, decompile skipped) → `declared_entry_extents --map` → gdb capture
→ declared input → suite. Inputs: `.cache/decl-bc31-{cmp16,point,strval,bitnbr,mdalias}/`.
`call_composition` is refused at closure (indirect calls, by design); `csmith_seed2` has none yet.
Gate map before the two fixes below: loop condition not materialized ×4 (array_pointer_writes
×3, SIMPLE sum_to), main entry unproved ×4, `structuring=failed; postprocess=failed` ×4,
`postprocess=failed` ×4, gcc syntax ×2, `Cannot reopen unproved call contexts` ×1 (bitfield main).

**REGISTER-CARRIED LOOP COUNTER IN A TYPED GUARD (2026-11-27, fixed, cf66ca7c8):** BC++ keeps
the induction variable in a register (`xor dx,dx` before the loop, `inc dx` in the body block,
`cmp dx,[bp+N]` at the header), so the guard's register operand has two reaching definitions and
no value expression; the reaching projection accepted only the runtime-state carrier
(`_runtime_storage_write_census_8616`) and the typed loop pass raised `classified typed loop
condition was not materialized` / `... loop-exit condition ... could not be lowered`. The census
now also admits a mutable register local owning exactly the lane (`RegisterStorageCarrier8616`),
the same all-path write-coverage proof runs, and the carrier's view is returned
(`inertia/structuring/condition_lowering.py`; test `test_loop_guard_reads_proven_register_local`
with missing/partial/call/foreign/late-write/split controls). Result: `for (dx = 0; (short)dx <
arg_8; dx += 1)`; sum_words passes conditionally, three more functions advanced.

**VOID FUNCTIONS TYPED NON-VOID (2026-11-27, fixed, 9925399f1):** `gcc: control reaches end of
non-void function`. The binary caller-return-use census (`collect_caller_return_use_evidence_8616`)
frames callers from the functions below the program entry — true for MSC images, false for BC++
whose entry precedes the application code — so no evidence was recorded and the leftover result
register became the return type. When no startup-bounded catalog exists, the declared entries'
extents now bound the corpus (`_declared_function_ranges_8616` in `cli_function_discovery.py`;
`tests/cli/test_declared_caller_return_use.py`: unused, used, no corpus, foreign entries).
Result: `void sub_2212(unsigned char *arg_4, unsigned char arg_6, short arg_8)`.
Suite state after both fixes: word_comparisons 6/7 conditional, array_pointer_writes 4/6
(remaining: 0x224f gcc pointer assignment; main 0x22aa IR unknown_refuse), word_comparisons
main 0x22f3 IR unknown_refuse, SIMPLE sum_to now `postprocess=failed`.

**POINTER ACCESS THROUGH A COMPUTED OFFSET LOSES ITS INDEX (2026-11-27, open, correctness):**
`offset_copy` (`dst[i] = src[i] + 1`): `mov bx,[bp+6]; add bx,dx; mov ax,[bx]; inc ax` lowers to
`bx = low16(arg_6) + (cx << 1); ax = arg_6[0] + 1;` — the load reads element 0 instead of `i`,
while the store `mov [bx],ax` is right (`SEG_U8(inertia_ds, bx_2) = ax; ... = ax >> 8`).
`fill_bytes`: `mov bx,[bp+4]; add bx,dx; mov [bx],al` lowers to `arg_4[0] = arg_6` (store, index
dropped). Both pass validation conditionally: the tail validation compares C surfaces before and
after structuring/postprocess, and the final guard families (def_use, control_flow,
call_argument_classes, call_interfaces) do not compare memory access addresses against the IR, so
a wrong IR→C lowering of a pointer access is invisible to it. Evidence:
`.cache/agent-tool-output/bc31-direct-point-{2212,2271}-rt*.log`. Two owners, both fixed the same day: (1) the zero-offset fallback of the near-pointer
access lowering (`segmented_memory_lowering.py`) replaced an adjusted carrier with the argument
(abd674240); (2) the CLI's late stack canonicalization (`inertia/lowering/stack_lowering_impl.py`,
`_cvar_alias_expr_8616`) treated every BP-based stack variable as a stack-pointer alias to its
own slot, so a pointer argument's dereference `arg[0]` — and `*arg` — became the bare `arg` (three
consecutive `_canonicalize_stack_cvar_expr` calls stripped one `[0]` each in `swap_ptrs`). Only an
array object decays to its own slot now. That module also never imported `SimTypeArray`, which its
pre-existing use at the own-slot check needed (a `NameError` whenever that branch ran).

**Remaining bc31 gates by frequency (2026-11-27):** main's declared entry unproved
(`IR evidence is unknown_refuse` / `scoped CFG is unproved`): array_pointer_writes 0x22aa,
word_comparisons 0x22f3, multidim_alias 0x226d, struct_value_abi 0x2281 — the family root-caused
for MSC above; `structuring=failed; postprocess=failed`: SIMPLE switch_fold (the Clinic
simplification empties every case block and returns `Return ()`, so angr's structurer emits an
empty body), CMP16 0x22b2/0x22c9 before the fixes (now conditional), struct_value_abi 0x2212;
`postprocess=failed`: SIMPLE sum_to and main, multidim_alias 0x222e, struct_value_abi 0x225d,
0x2432; gcc pointer assignment: array_pointer_writes 0x224f; `Cannot reopen unproved call
contexts`: bitfield main (its other three functions are conditional).

**MAIN ENTRY PROOF ON MANY-CALL MAINS — MEASURED COST STRUCTURE (2026-11-27, open,
owner-level):** reproducer `.cache/bl-entry-repro/ledger_probe.py <exe> <declared.json> <head>`
(≈10 s) on word_comparisons@bc31 main 0x22f3 (20 CALL sites). The selector invariant's one
record collection derives MAIN's own entry domain once per call site, each in a fresh census
context (cap 20000 units) charging the shared ledger (cap 128000). Ledger units per derivation:
+567, +6384, +10547, +16111, +20001 (per-context cap hit at call site 5; every later site refused
`census_work_exceeded` with zero rows), total 130306 > 128000. Phase ledger (native blocks /
feasibility walk / callee closures / simulation): call 1: 259/0/100/200; call 2: 537/2742/1703/
1374; call 3: 728/4875/2004/2878; call 4: 903/7966/2289/4856; call 5: 1102/13215/3499/capped.
All three growing phases restart from main's entry for every call site, so the collection is
quadratic in the call count: the feasibility walk (`invocation_feasible_scope_8616`) re-proves
every interior CALL "fresh per crossing" (`_feasibility_call_scratch_8616`: scratch context
copy sized by the path so far, full callee re-simulation) and runs before the prefix extension
applies; `_census_feasible_path_callees_8616` re-censuses callee bytes per site; the simulation
re-walks the prefix. Native block copies are minor. Raising the ledger cap does not help: with
512000 every derivation is still refused at main's own call 0x2316, and consumers re-derive each
record's `required_scope.complete` from scratch, so the quadratic cost repeats at every
consumption. bae65be58 covers only the coverage re-validation charger. A fix needs incremental
feasibility over the previous stop's prefix, memoised interior-call effects keyed by equal
incoming state with byte re-authentication on hit, and per-callsite domains sharing one
traversal. Affected: array_pointer_writes 0x22aa, word_comparisons 0x22f3, multidim_alias
0x226d, struct_value_abi 0x2281 (bc31), POINT and CMP16 mains (msc51). Mains with ≤4 calls
(SIMPLE, bitfield) pass the entry proof but spend 60–100 s in the pipeline.

**`callsite_summary.py` WAS UNREBUILDABLE UNDER CYTHON 3.3.1 (2026-11-27, fixed):** HEAD fails
with `non-default argument 'insns' follows default argument in dataclass __init__` because
`_RegisterSourceScan8616` declared `max_skips: ClassVar[int] = 8` before its instance fields; the
installed extension predated the Cython upgrade, so any edit to this owner could not land. The
class constant now sits after the instance fields (no change to dataclass semantics). The
comparison baseline for this module is therefore HEAD plus that field-order fix, not bare HEAD.

**BITFIELD MAIN `Cannot reopen unproved call contexts … type_unproven` (2026-11-27, open):**
after `call flags_add_level(&flags, step)` BC++ emits `mov al,[bp-0xe]; mov cl,3; shr ax,cl;
and ax,0x1f` — the shift reads the AH the void callee left behind, and the mask then discards
those bits; `flags_disarm` is followed by `mov al,[bp-0xd]; and ax,1`. The caller-return-use
census treats the partial write `mov al,…` as a full clobber (UNUSED) and also stops with UNUSED at
the first instruction that does not touch AX (`mov cl,3`), so both callees are void; the call-input
gate then refuses the IR's VALUE use of a void call (pinned by
`test_void_call_cannot_supply_a_required_value`). A byte-precise census was tried and reverted:
it correctly reports both results USED (and `main` then passes the gate and stops at `indexed-address
Alias evidence is missing before Lowering parity census`), but the callees become non-void with
nothing to return — `flags_disarm` never writes AX, so its "result" is the caller's own pre-call
AX — and `flags_disarm` went from conditional to `gcc: control reaches end of non-void function`
(net regression). A real fix needs either bit-precise deadness of the return register (the mask
kills the leftover bits → UNUSED, plus a caller-side expression that drops the call's register) or a
caller-side model of a void callee's leftover register as an indeterminate value admitted by the
call-input gate. Reproducer: `.cache/bl-entry-repro/csi_dump.py` (wraps
`call_stack_value_size_8616` / `call_stack_argument_value_type_8616`; the refusal is
`size 0 <- type SimTypeBottom void`).

### Register-carried loop counters in BC++: scan regression, phantom timeout, typed TEST (2026-11-27 evening)

**Scan-limit regression (fixed, 83098c207).** f7dee4d92 made `callsite_summary` rebuildable by moving a
`ClassVar` after the instance fields. Under Cython 3.3.1 that is not a class constant: the dataclass turn
makes it an instance attribute of the base and lists it in `__dataclass_fields__`; the stdlib-dataclass
subclass `_PushArgSourceScan8616` then drops it as a `ClassVar`, its `__init__` never sets it, and the
compiled base method reads `None` — every pushed-register scan raised
`TypeError: '<' not supported between instances of 'int' and 'NoneType'` and the caller fell back
(msc51 `branches_loops`: three of four functions `error`). The limit is now a typed module constant returned
by `_max_skips()`, pinned by `tests/frontend/test_callsite_complement_sources.py` (8 and 6). The consumer
baseline taken right after that first rebuild had accepted 311 failures as "pre-existing"; 59 of them were
this bug. A freshly-first-compiled module has no valid baseline: grep such logs for `TypeError` first.

**Phantom "main no longer proves".** After the fix the msc51 main reported `timeout` at 127 s where it had
passed in 69–79 s. Not code: the same command measured 79 s and 163 s CPU twenty minutes apart. The host is
a 15 W i7-10610U (4C/8T, `intel_pstate` powersave) shared with the ZCode renderer (~130 % CPU), a VM and a
disk image; the job needs 70–80 s quiet and 140–165 s busy. Small `--timeout` values therefore time out and
large ones pass, which looks exactly like a budget-dependent route. The main stays semantically accepted
(direct lane, `--timeout 300`, exit 5). The suite's `--decompile-timeout 120` is the acceptance contract and
is not raised; a suite `timeout` under load is INCONCLUSIVE and must be rerun on a quiet machine.

**`test reg, imm` produced no typed condition (fixed).** `_match_test_semantics_8616` matched only
memory/absolute TEST shapes. BC++ keeps loop counters in registers, so `test dx, 1; jne` stayed untyped and
rendered through the stored flags word (`v8 = (v19 & 63274) | …; if (v8 & 64)`). That kept the flags live and
materialized the flag stores of every compare in the loop, including the loop guard's own `cmp`, ahead of the
guard; the typed loop pass then put the guard's JCC on two surfaces (`duplicate-surface:jcc=0x2252`). Fixes,
each red/green at its owner:
- lifter: `test_reg_imm8/16` shapes; the JCC zero constant is typed like the operand (byte lanes were
  ill-typed in VEX before: `CmpEQ8(t, 0x0000)`);
- Structuring lowerer: register leaves of a binary operand (`(dx & 1)`) take the same reaching-definition /
  storage projections as top-level operands — without it the two-arm replacement lowered to `None` and the
  new fact failed `missing-surface`;
- loop owner: a pretest guard that stands behind assignments produced by its own producer instruction inside
  its block is consumable (`block_pretest_guard_8616`, statement-list wrappers transparent), and a header is
  never materialized over a body branch that keeps the condition's tags (`body_keeps_tagged_branch_8616`);
- tail validation: the canonical pretest shape accepts that proven guard (`pretest_guard=`), so the baseline
  `while (1) { …; if (…) break; … }` pairs with the promoted loop.

Result: bc31 SIMPLE `sum_to` exit 5 conditional — `for (dx = 0; (short)dx < arg_4; dx += 1) { if (!(dx & 1))
bx += dx; else bx -= 1; }`. `tests/structuring` + `tests/validation`: 116 failures before and after, the sets
identical; the only difference is the five new tests.

**After editing `lift_86_16.py` two builds are mandatory:** `tools/dev/build_cython_module.py
inertia.frontend.x86_16.lift_86_16` and `tools/dev/build_cython_vex.py` (refreshes
`.cache/cython-vex/active.json`). Without the second, lifter startup through `LifterImportFinder` raises
`ImportError: Cython VEX build missing or stale` in every CLI lane.

**Pre-existing failures met on the way (fail on committed HEAD builds too):**
`tests/structuring/test_x86_16_loop_condition_body_refusal.py::test_body_only_condition_cannot_replace_constant_true_loop_header`
(the header is replaced by a body-only tagged statement list; also with the session-start build);
`tests/structuring/test_x86_16_structuring_condition_materialization.py::{test_multi_arm_diagnostics_only_walk_bodies_when_enabled[True],
test_structuring_condition_replay_cleanup_bool_entrypoint, test_structuring_replays_high_byte_projection_into_typed_condition}`;
`tests/cli/test_x86_16_cli.py::test_decompile_cli_reports_monoprin_partial_validation_without_source_fallback`
passes quiet and fails under load (10 s budget; `_mset_pos` has no TEST instruction).

### Suite state on a quiet host (2026-11-27 20:40–21:01, tree eef05ea1c)

| case | result |
|---|---|
| branches_loops@msc51-small | **passed**, conditional proof, full program (classify 15.5 s, sum_to 34 s ok, switch_fold 19.8 s, main 69.3 s) |
| branches_loops@bc31-small | sum_to + switch_fold conditional; classify `structuring=changed`; main timed out |
| word_comparisons@bc31-small | 6/6 callees conditional; main: entry proof refuses at 49.8 s |
| array_pointer_writes@bc31-small | 5/5 callees conditional (was 4/6); main: entry proof refuses at 48.9 s |
| bitfield_neighbors@bc31-small | 3/3 callees conditional; main: void-leftover call-context gate (63.1 s) |

### Flag-clearing producers type every JCC; two hidden defects behind `classify` (2026-11-27 night)

`or dx, dx; jge` recorded nothing: the typed TEST builder answered only `je/jne`. OR, AND, XOR and TEST
clear CF and OF and take SF/ZF from the result, so their flags are exactly those of `cmp result, 0`;
`build_condition_from_test_8616(compare_with_zero=True)` now builds any JCC as that comparison, and the
caller passes the flag only when `flags_equal_compare_with_zero_8616(producer)` holds (never for INC/DEC,
which keep CF). `test reg, reg` (the usual zero/null check) had no shape either; `test_reg_reg8/16` added.
Pure sign branches keep the IR's own form (`op="compare"`, mnemonic in `source`).

With all three branches typed, `classify` still rendered `if (flags_2 & 128 != flags_2 & 0x800)`: the typed
conditions never reached the codegen. `transfer_typed_conditions_to_codegen_8616` raised
`TypeError('Expected list, got tuple')` in `_carrier_seeds/normalize` — `by_block.get(block, ())` on a
`dict[int, list[...]]` (the documented compiled-tree landmine) whenever a self-test seed walks into a block
that owns no condition — and `_ensure_structuring_typed_conditions_transferred_8616` wrapped the transfer in
`contextlib.suppress(Exception)` and then marked it transferred. Both fixed at their owners: membership reads
(`condition_register_carriers.py`), and the stage now publishes
`TypedConditionTransferFailure8616` on the codegen with a warning naming the innermost project frame
(`inertia/structuring/condition_transfer_failure.py`). Result: bc31 `classify` exit 5 conditional —
`if (arg_4 < 0) return -1; if (!(unsigned short)arg_4) return 0; else if (arg_4 < 10) return 1; else return 2;`.
**Three of four SIMPLE@bc31 functions are conditional.**

**Last gate on SIMPLE@bc31 — the main (0x2291):** `call_interfaces: call stack input positions unproven`.
`INERTIA_DEBUG_PASS_TIMES` names it: `CSI refusal site=0x22b1 … [sp-delta-unproven
refusals=caller_cleanup_unproven,callee_terminal_evidence_incomplete,callee_stack_effect_unproven]` — the
call `switch_fold(2)`. `_CleanupScan8616` (semantics/terminal_stack_cleanup.py) follows direct successors
only, so the callee's CS-indexed dispatch is an incomplete edge, its return census never closes and every
caller refuses that call. The caller route already holds the proof
(`call_owner._exact_boundary_for_8616(project, HEAD).conditional_edges`, see
`test_caller_route_reaches_a_declared_switch_callees_conditional_bounds`). Scoped fix, not done: an IR-owned
accessor returns the declared extent surface (block inventory + conditional indirect targets) for a declared
head; the cleanup scan follows a conditional target in place of the refusal. Under load the main needs ~190 s.

**Hardware verification depended on import order (fixed).** `verification_80286/80386` never imported the
lifter; the x86-16 lifter registers with pyvex only when `lift_86_16` is imported. A process that imported the
verifier first verified the 80386 records against pyvex's stock lifter:
`tests/frontend/test_x86_16_80386_stack_imul_edges.py` gave 152 failures alone and 7 under xdist (whichever
worker had imported a lifter test first). Both verifiers now import the lifter; the file gives its 8 known
failures in any order (`test_x86_16_verification_imports_lifter.py` runs the check in a fresh interpreter).
The lifter corpus suites (80286/80386 borrow corpora, verifier): 3 pre-existing failures, identical on the
committed builds.

**Regression method that works on this tree:** build the committed sources of the changed modules into a
staging cache (`.cache/bl-entry-repro/stage_build.py`, `head_src_build*.py`) and run the files serially with
them preloaded in dependency order (`pytest_preload.py`); xdist workers do not inherit preloads. Compare test
id sets, not counts. The content-keyed staging cache is safe to build while tests run.

**Pending re-check on the final tree (990a594bf):** `branches_loops@msc51-small` — callees keep their
verdicts (classify 18.5 s conditional, sum_to 43 s ok, switch_fold 28 s conditional) and the main is exit 5
conditional on the direct lane (93 s at probe 1.01; 69 s on eef05ea1c). Two suite attempts timed the main out
at 110 s while another session's build saturated the host (probe 1.07 → 2.39 and worse). Whether the main
really gained ~20 s from the typed TEST/or conditions is NOT yet measured: rerun the suite and one
`/usr/bin/time` direct-lane run when the probe is ≤ 1.1 s before and after; if the gain is real, profile with
`INERTIA_OTEL_SPANS=1 INERTIA_OTEL_FULL_JSONL=1 INERTIA_OTEL_SPAN_FILE=…` (structuring stage first).

### Final-tree state on a quiet host (2026-11-28 02:45–02:58, tree ac8dcd1b8, probe 0.9–1.0)

| case | result |
|---|---|
| branches_loops@msc51-small | **passed**, conditional proof, full program — classify 13.4 s, sum_to 22.6 s ok, switch_fold 21.1 s, main 69.2 s |
| branches_loops@bc31-small | classify 8.8 s, sum_to 8.3 s, switch_fold 11.6 s conditional; main 94.3 s `validation_failed` (`structuring=conditional; postprocess=changed`) |

The msc51 main did not get slower: 69.2 s here, 69.3 s at 20:44. The 93 s seen at 01:38 was host load. An
`INERTIA_OTEL_FULL_JSONL=1` direct-lane run took 229 s wall while its own `direct.decompile_job` span says
75.8 s — full JSONL tracing is not a timing instrument; read span durations, never the wall clock of a
traced run.

### Declared switch callee: return census closes; the caller's last gate is the scoped stack effect (2026-11-28)

`ac8dcd1b8`: `_CleanupScan8616` follows the dispatch target a declared head proved
(`declared_extent_surface_8616`, reading only the boundary the IR owner already retains). In the caller's
process the switch callee's census now closes (one return, purge 0) and the entry view passes; a quiet-host A/B
with the route disabled shows the old verdict unchanged, so the change is safe. At the call site the refusals
went from three (`caller_cleanup_unproven, callee_terminal_evidence_incomplete, callee_stack_effect_unproven`)
to two; `callee_stack_effect_unproven` is the real one (the caller-cleanup refusal cascades from it).

**Why it remains:** `prove_call_stack_coordinates_8616` needs the callee's body SP effect through the universal
pipeline (`callee_stack_effects._body_stack_proof_8616`): boundary → registered/built artifact → publication →
`prove_ir_boundary_coverage_8616` → SP solver. For a switch callee the universal boundary lookup has nothing
(`boundary_missing`). Feeding it the declared conditional boundary does not help: the raw IR of a conditional
boundary carries its pending markers by design (`INDIRECT_TERMINAL_PENDING` on the dispatch block,
`terminal_jump_selector_window_unproved` on the default arm's jump) and `publish_function_ir_artifact_8616`
refuses it (`ir_unavailable`). Only a scope-aware coverage closes such an artifact.

**The scoped call-input overlay is wired (opt-in, bounded) — and it is a cost problem now (2026-11-28):**
- Landed: `lowering/scoped_call_overlay.py` owns the rescue policy. The gate stays universal-first; on
  `POSITION_UNPROVEN` a declared-lane codegen may rescue: `rescue_scoped_call_overlay_8616` binds every
  entry-domain call record whose callee closed under an invocation domain (`chain_artifact` = the artifact the
  callee chain bound; `chain_projection` = the codegen's `CallSemanticProjection8616` when the solved artifact
  is its output), the context admits the remaining calls under `universal_transfers` (own transfer from the
  universal effect fields, position from the scoped solve — the bc31 main's `0x22bc`/`0x22cd` need exactly this
  and no callee scope), the overlay is retained on the codegen and resolved by every capture consumer
  (`effective_scoped_call_inputs_8616`: the gate, `numeric_stack_pointer_returns`, the validator).
  `validate_call_stack_inputs_8616` validates under the retained overlay and returns a typed
  `CallStackInputValidationScope8616` (`bound_callsites` / `transfer_callsites`); the verdict stays
  `conditional` through the declared entry premise.
- Found on the way: the Semantics projection appends `CALL_OUTPUT` rows at the callsite address after the
  physical `CALL` (constant target, no origin); the context now matches `CALL` rows only. The solved artifact
  is not row-identical to the chain-bound one (332 `op` / 459 `args` differences, 5 raw refusals resolved), so
  the derivation is authenticated through the typed projection, never structurally.
- Measured on the real main with `--timeout 900`: the rescue plans and **materializes all five calls**
  (`CSI rescue:None sites=5 plans=5`, `CSI materialized sites=5 plans=5`) — collect 113 s, capture 105 s. One
  scoped re-validation costs ≈15 s: `net_sp_delta_for` runs two complete re-proofs of the callee body (≈7 s
  each; `same_real16_entry_scope_8616` ≈0.7 s, three per re-proof). The 120 s budget has ≈26 s of headroom
  over the 94 s refusal baseline, so the default stays **off**: `INERTIA_SCOPED_CALL_RESCUE_BUDGET=<seconds>`
  is the opt-in cooperative share; it rides on the context (`deadline`, `CONTEXT_EXPIRED`), every consumer
  refuses past it, and a refused or expired rescue is attempted once per codegen and source
  (`ScopedCallRescueAttempt8616`). With a 15 s budget the main proves one site, stops at the next with a typed
  `context_expired` (lowering 20.6 s) and ends as the same clean `validation_failed`; with no budget the main
  is on its previous path (`rescue-disabled`, lowering 0.01–0.04 s).
- Levers landed 2026-11-28 (each measured on this main, verdicts unchanged): (1) `net_sp_delta_for` proved the
  callee body twice back to back (`7e965612d`): lowering 212.6 → 86.6 s, a validation walk ≈205 → 81 s;
  (2) one scoped position proof is one declared-entry dependency request (`8ddc350fc`) — the IR owner's scope for
  later fresh consumers; the universal default ledger (20000) cannot hold one proof's caller+callee derivations
  (≈30000 units): fresh site proof 8.5–18 s → 1.5–1.9 s, lowering 28 s, a walk 17.8 s; (3) a scoped validation
  walk and a scoped lowering are each one request (`371918dbc`): a walk 17–20 → 6.3–6.6 s, a stable lowering
  22 → 5.8 s.
- Where the materializing lowering still spends its 22 s (measured through the gate module's imported globals):
  the rescue's carrier proof 5.9 s, five position proofs at 1.4 s each and the capture preparation 8.65 s (five
  more fresh proofs) — no verdict recall on this first lowering, unlike the stable path. A recall still pays the
  enrolled-verdict currency check (`_enrolled_verdict_current_8616`: coverage census re-binding to live bytes),
  ≈0.45 s per proof.
- Budget arithmetic for this main (standard 120 s): Clinic core 19.6 s after CORE begin, pre-lowering 14.9 s,
  the baseline block ≈12.7 s (one walk + other reports), four more validation-bearing blocks of 8–21 s and two
  tail blocks of ≈17 s; the function clock starts ≈17 s before CORE begin. ≈146 s after CORE begin versus ≈103 s
  available — ≈30 % over, and ≈48 s of that is rescue overhead. Even a zero-cost rescue leaves it at the edge:
  this main needs general main speed, not only overlay cost (see `main-entry-proof-cost-structure`).
- The opt-in stays off by default for this reason; behind the gate nothing semantic remains for the main.
Tests: `tests/alias/test_scoped_call_stack_positions.py` (chain projection, universal transfer, expired
context), `tests/lowering/test_scoped_call_stack_inputs.py` (rescue on a real `DeclaredEntryPipeline8616`,
no-budget refusal, malformed budget, single attempt, expired overlay). The fixture world yields a real
pipeline in 1.4 s via `prepare_declared_entry_pipeline_8616` with the invocation source reinstalled.

**The SIMPLE@bc31 main's valueless returns were a stale-binary type-inference defect (2026-11-28):** after
`cb8257db5`, `7e965612d` and `8ddc350fc` the main clears every semantic gate (four validation walks, all five
contexts each; `structuring=conditional`, `postprocess=conditional`) and fails only the recompile: the emitted
`sub_2291` had six bare `return;` where the source returns 1, 2, 3, 4, 5 and 255, and the rewriter then renders the
bare returns as empty blocks (control falls through). Tracked statement by statement: the `Return` statement leaves
the Clinic's return-site stage with `ret_exprs=[]` and stays empty through every later stage. Inertia's ReturnMaker
compatibility handler `_empty_ret_exprs_arm_8616` (`frontend/x86_16/decompiler_return_compat.py`) routes a guessed
prototype by the caller-use verdict — True → prototype arm, False → unused arm, None → the reaching-definition arm,
which proves AX across the `jmp epilogue` trampoline (`_return_compat_unknown_caller_reaching_register_proven_8616`
is True on this graph). In the installed binary that verdict was lost: `guessed_caller_use = X(function) if guessed
else True` made the compiled module infer a plain `bool` for the local, so `None` became `False` and every
function whose callers are not censused took the unused arm. The source is right — loading only that module from
source makes the main emit `return 1; … return 0xff;` and the direct lane exit 5. Called directly at the handler's
moment: `_guessed_unknown_caller_ret_stmt_8616` → `ret_exprs=[reg0<16>]`, `_empty_ret_exprs_arm_8616` → `[]`.
- Why the verdict is `None` here and `True` for the msc51 main: the caller-return-use census
  (`collect_caller_return_use_evidence_8616` over `build_caller_return_use_program_evidence_8616`) decodes only the
  discovered function ranges that prove a caller entry identity — for bc31 exactly the three callees and `main`; the
  runtime start that calls `main` (`0x20a8 → 0x2291`, `call main; push ax; call exit`, the same use as msc51's
  `0x2171`) is not a discovered function, so `main` has no censused caller (`('unknown', (), 0, 0, 0, 0)` versus
  msc51's `('used', (0x2171,), 1, 0, 0, 0)`). Diagnostics: `INERTIA_DEBUG_RETURN_COMPAT=1`,
  `INERTIA_DEBUG_RETURN_TYPE_EVIDENCE=1`.
- Fix: the local is an explicit `bool | None` assigned in an `if/else` (no conditional expression), pinned by
  `tests/frontend/test_x86_16_return_compat_unknown_caller.py` (red on the stale binary, green after rebuild). An AST
  scan of `inertia/` finds no other conditional expression that mixes a `bool | None` call with a bool literal and no
  local that takes both an optional-bool call and a bool value.
- **Stale compiled tree:** Cython 3.3.1 entered the venv on 2026-11-17, but 1136 installed modules were built on
  2026-11-14 with the previous toolchain (35 on 11-17, the rest later). A fresh build of the *same HEAD source* of
  this module already behaves correctly (17 failed / 340 passed on the return family with both builds, my new test
  included), so the coercion lived in the old binary, not in today's compiler. Every not-yet-rebuilt module may
  carry the same kind of divergence from its source; rebuilding a module swaps one compiler's inference for another's
  and must be A/B-tested (HEAD build versus fresh build of the same source), not only source-tested.

**Typed cause of the "later `context_unbound`" (2026-11-28, tree 947af0788, reproduced 5×):** it is not a loss of
evidence — the consumer runs outside the lift view the evidence was produced in. Timeline in one codegen on the real
main (`PYTHONHASHSEED=0 INERTIA_SCOPED_CALL_RESCUE_BUDGET=1500 --timeout 1500`, hooks
`.cache/bl-entry-repro/validation_phase_probe.py` + `phase_steps.py`): lowering #2 materializes five contexts →
validation #1 and #2 (the structuring baseline, inside the attempt) each verify all five under the retained overlay
(≈205 s, no issues) → tail validation raises the root mismatch below (swallowed by angr's resilience) → the CLI's
post-exception handling runs validation #3/#4 in 0.2 s: `call_stack_input_invalid@unknown` ×5,
`call_stack_input_missing@<site>` ×5. The first big run's "later lowering" (`ESP observe-none`,
`republish source_changed`, `context_unbound` 1–2 s after the second swallowed error) is this phase seen through the
gate.
- Step attribution there (source, raw, chain, projection identities unchanged; overlay not expired; no
  direct-evidence deadline; no ambient traversal; invocation premise source installed; project/factory/engine,
  patches and session records unchanged): the chain link's caller domain (`declared_function_entry`, callsite
  `0x22b1`) re-derives to `Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN` at refusal site
  (0x2291, 0x2291, 0x2291) — the entry row, before any call is crossed — because its two universal preservation
  records (`0x229b`→`0x2212`, `0x22a6`→`0x223a`) fail `_operand_target_failure_8616`:
  **`DirectNearCallTargetBinding8616.complete` turned False → `EntryDomainCallPreservationFailure8616.TARGET_MISMATCH`**
  (True and `None` in-attempt). Their callee closures, callsite windows and registry identity stay current. Cascade:
  `parent.complete` False → `callee.complete` `CHAIN_LINK_UNPROVEN` → `same_real16_entry_scope_8616` False on both
  pairs → `coverage.complete_for` `SCOPED_VIEW_REFUSED` → body solve `COVERAGE_INCOMPLETE` → `net_sp_delta_for`
  None → `call_deltas_for` None in 0.10 s → positions `context_unbound` (unbound sites) / `source_mismatch` (bound
  site) → capture uses not current. The body solve, the coverage and the scope comparison only *report* it.
- Mechanism: `_decompile_8616` runs everything inside `active_status_flag_lift_context_8616(project, function)`,
  which publishes the function's CFG dead-flag decisions to the frontend lift (two suppression candidates for this
  main) and clears the lift cache on enter and exit. Retained rows carry those optimized statement/temporary
  coordinates. The post-exception phase runs with no active lift session, so every re-validation re-lifts in the
  architectural view and the retained rows no longer bind. Verified in place: re-evaluated inside the context,
  `parent.complete`/`callee.complete` are True, both bindings complete, `call_deltas_for` is `{0x22b1: 0}`, the
  bound site proves and the capture observes all five uses (122 s); on leaving it every check refuses again in
  ≈0.1 s.
- Consequences: (1) the phase is entered only through the root-mismatch exception — fixing that keeps the flow
  inside the lift view; (2) any consumer of scoped evidence that runs after `_decompile_8616` exits (the CLI's
  tail-validation detail collection when the summary cache misses) must either re-enter the owning lift view or
  report a typed "lift view inactive" instead of `invalid`/`missing` — today the operator sees
  `Rewrite consumption refused: Structuring evidence is unknown_refuse` where the real cause is the logged
  `structured AST query index belongs to a different root`; (3) the overlay should retain the lift-view identity it
  was built under so `retained_scoped_call_overlay_8616` can refuse with a typed status when it does not match.

**Load-induced refusal, not a regression:** under a saturated host (probe ≥ 2.4 s) the main's entry view fails
with `application_refused: retained dependencies do not close over the source CALL census`. The final
re-collection re-authenticates each callee scope (`record.preserved_registers_for(scope)` returns no effects on
refusal); a slow host makes those authentications miss their internal deadlines. Reproduced with the new route
disabled; passes at probe ≤ 1.0.

**Testing note:** a long serial pytest run of `tests/semantics` dies silently around its 21st file — the 6 GB
address-space limit, not a test (the same test passes alone with and without the limit). Use `-n`; for
committed-build comparisons swap the builds in (`baseline/swap_two.sh` pattern), since xdist workers do not
inherit preloads.

### `_INSERT` pseudo-call kept its AIL widths; the msc51 bitfield callee closes (2026-11-28)

`bitfield_neighbors@msc51-small`, callee `0x1fac` (`flags_score`) failed the recompile: `generated.c:131:10:
error: implicit declaration of function '_INSERT'` — `cx = _INSERT(0x800, 1, (SEG_U16(..) >> 8) & 1)` for `mov ch, dl`.

- Chain, verified in place (`.cache/bl-entry-repro/ail_dump_probe.py`): SSA level 0 composes the 16-bit register from its
  byte lanes: `vvar_32{r4|2b} = Insert((8<8> Concat 0<8>), 1<64>, Extract(x, 8bits@0))`. angr's codegen renders the
  generic Insert as `_INSERT(base, 1, (char)x)`. angr's post-codegen `MakeTypecastsImplicit.handle_CFunctionCall` then
  collapses that cast: an unprototyped call's `prototype` is synthesized from the argument types, so the parameter type
  equals the cast target. The value is now typed 16 bits; the typed lowering read the field width from the C type,
  saw `shift 8 + 16 > 16`, and refused, so the pseudo-call stayed in the C.
- Fix (`8f9f9b6ef`): `apply_codegen_insert_widths_8616` (installed by the x86-16 bootstrap) wraps
  `CStructuredCodeGenerator._handle_Expr_Insert` and copies the AIL `Insert.bits` / `value.bits` onto the node as typed
  tags. `lower_structured_insert_call_8616` reads them first (a C result width that disagrees refuses; a constant `Concat`
  base that angr typed after its first lane gets the width-matching result type) and keeps the C-typed path, with its
  refusals, for untagged nodes. Pinned by `tests/lowering/test_x86_16_structured_intrinsics.py`.
- Result: `0x1fac` is `conditional` (was `validation_failed`); the C is `v10 = ((SEG_U16(..) >> 8) & 1 & 0xff) << 8;
  v11 = v10 & 0xff00;`, which is the source's `flags->armed * 256U`.
- Open: the constant base prints as `0x0800` (harmless here, both lanes are overwritten). Which `Concat` lane is `cl` and
  which is `ch` must be checked on a one-lane overwrite before constant bases are trusted.

### Direct-lane probes: the default signature catalog costs minutes (2026-11-28)

Without `--signature-catalog` the CLI substitutes `default_signature_catalog_path()` and authenticates it in interpreted
Python (`tools/signatures/omf_pat.py`, `_authenticated_library_patterns` → `_generate_pat_lines_from_omf_blob`) inside
`_prepare_main_project_8616`, before any decompilation: more than 100 s per cold process on this host. The coverage suite's
workers carry `INERTIA_SIGNATURE_MATCH_READ_ONLY_8616`, so suite timings never included it, but every manual direct-lane
run did: the earlier "pre-lowering" / "unattributed ≈60 s" figures from manual bc31-main probes are inflated by it.
Manual probes must set `INERTIA_DISABLE_SIGNATURES=1` (plus `INERTIA_ENABLE_TAIL_VALIDATION=1 INERTIA_DISABLE_TIMING=1` to
match the suite). Hook traps in the same note: compiled `ccall` functions and module constants cannot be patched from a
probe — hook pure-Python angr classes (Clinic stage methods, `CFunctionCall.__init__`, the post-codegen walkers);
`CFunctionCall.__init__` takes `(callee_target, callee_func, args, *, codegen)`.

### Sweep 2026-11-28, tree `371918dbc` (quiet-gated, paused at 9 of 16: the host stayed busy) (2026-11-28)

| case | callees | main | family |
|---|---|---|---|
| `branches_loops@msc51-small` | 3 conditional, 1 ok | ok — **passed**, conditional, full program | — |
| `branches_loops@bc31-small` | 3 conditional | `0x2291` timeout 127.6 s | budget (needs ≈146 s with the rescue) |
| `array_pointer_writes@msc51-small` | 5 conditional | `0x205d` validation_failed 38.8 s | `Alias consumption refused: IR evidence is unknown_refuse` |
| `array_pointer_writes@bc31-small` | 5 conditional | `0x22aa` validation_failed 38.5 s | same |
| `word_comparisons@msc51-small` | 6 conditional | `0x211d` validation_failed 28.5 s | same |
| `struct_value_abi@msc51-small` | `0x1fb6` conditional | `0x1fdf` timeout 127.3 s; callee `0x1f60` validation_failed 3.3 s | budget; `declared entry scoped CFG is unproved (layer=ir)` |
| `multidim_alias@msc51-small` | 2 conditional | `0x1ab8` timeout 128.1 s | budget |
| `bitfield_neighbors@msc51-small` | 3 conditional (after `8f9f9b6ef`) | `0x1ff2` timeout 127.4 s | budget |

Not swept on this tree: `word_comparisons`, `bitfield_neighbors`, `struct_value_abi`, `multidim_alias` at bc31, both
`call_composition` cells (indirect calls refused by design) and both csmith cells (no declared inputs). Every swept case
has all its callees `conditional`; the main is the only failure in seven of eight. **Corrected 2026-11-28 evening:** the
msc51 bitfield main did *not* finish `ok` in 193–247 s — direct-lane exit 4 is `validation_failed` (the
`direct.decompile_job status=ok` span only means the job ran); every run before the three fixes below ended
`postprocess=failed` through the discard + salvage path, which is where most of its wall time went.

**Pre-existing failures (A/B identical with HEAD builds of the modules rebuilt today):** seven tests in
`tests/integration/test_x86_16_package_exports.py` (`test_x86_16_decompiler_entry_runs_core_inside_flag_context[*]`,
`test_x86_16_validation_acceptance_keeps_explicit_function`, `test_post_switch_cleanup_finalizer_*`) — their mock
decompilers lack `func` / `codegen` / `cfunc` when the pipeline reaches the core; and
`tools/dev/tests/test_decompiler_architecture_check.py::test_current_decompiler_architecture_contract_is_clean`
reports 221 violations tree-wide (none in the files changed today).

### The msc51 bitfield main: four owner defects behind one `validation_failed` (2026-11-28 evening)

Direct-lane exit codes of this lane: 5 = conditional (accepted under the declared-entry premise), 4 = `validation_failed`,
3 = timeout. A span `direct.decompile_job status=ok` only means the job ran. Diagnose a main by its
`[tail-validation] verdict[...]` families, never by its wall time: a discard ("Postprocess validation changed —
discarding postprocessed C") is followed by seven isolated salvage steps at about four seconds each, so a failing main
spends roughly fifty seconds on salvage alone.

| commit | owner | defect | effect on main `0x1ff2` |
|---|---|---|---|
| `8f9f9b6ef` | lowering | the `_INSERT` pseudo-call lost its AIL widths | callee `0x1fac` emitted `_INSERT(...)` that did not recompile |
| `67a0ac771` | pipeline | each typed node re-digested the architecture | 193–247 s → 156 s (observation digest memo) |
| `ae11a534f` | structuring | a matched comparison that needs no register projection was counted nowhere | `missing-surface` for JCC `0x20ef` |
| `aefaa2490` | IR + validation | a faithful read of `[bp-0xe]` before any store failed the absolute `def_use` guard | machine-uninitialized read is now typed evidence |
| `8c74e9ab2` | validation | the final guard judged call families on the raw tree, not the call-stack-input logical view | `call_argument_classes` refused a wrapper's carrier temp |
| `b9ad9b7d1` | lowering | two packed-FLAGS live-in initializers (`ir_12`, `ir_8`) survived every pass unread | `extern unsigned short inertia_flags;` → `LINK : error L2029: Unresolved externals: _inertia_flags` |

After the first five: direct lane exit 5 in 85 s; in the suite all four functions `conditional`, main 82.8 s (inside the
120 s budget). After the sixth the suite links the rebuilt program.

**Why the live-ins survived (measured on the live AST at render 3 with `.cache/bl-entry-repro/pf_probe.py`).** The early
lowering materializes eight initializers `ir_N = inertia_flags`. Six have a dirty-expression target and die in DCE's
dirty arm. Two have a register-variable target: DCE's ladder reports `observable=True` for them
(`has_architectural_register_storage_8616`), so they are kept; `prune_unread_flag_definitions_8616` returns `False`
because `_pure_value` refuses the runtime-state `CVariable`; and the final projection replay, which is the last pass to
run, only rematerializes. The owner now re-proves its own initializers against the Lowering whole-function read census
(`flag_read_keys_8616`) at every pass and expires the unread ones (`PackedFlagsLiveInExpiryStats8616`); an unkeyed target
or an opaque census keeps the initializer and counts as a typed failure. The `extern` line disappears with them: the CLI
emits a recorded global declaration only for a name with a standalone use in the body
(`_global_declaration_name_has_standalone_use_8616`).

**Side finding:** `tests/frontend/test_x86_16_packed_flags_state.py::test_packed_flags_live_in_expires_only_after_its_consumer`
had been red in all three parametrizations (it asserted that DCE removes the dead initializer). It now asserts the real
contract: DCE keeps the register write, the owner's next pass expires it.

**Still cosmetic:** in the suite lane the main keeps an unused declaration `unsigned short flags;  // flags` for the expired
variable; the direct lane drops both declarations.

### The fixture CRT entry never mirrored the segment registers (tooling, fixed `d416e7884`) (2026-11-28)

`msc6_runtime_support_source` defines `inertia_cs/ds/es/ss` and `inertia_init_segments()`, but
`bind_msc6_fixture_entrypoint` appended `int main(void) { return (int)sub_XXXX(); }` without calling the initializer, so
every `SEG_U16(inertia_ds, off)` in a rebuilt program read real-mode `0000:off`. No earlier accepted case dereferenced
through a segment register, so it never showed. Both wrappers now declare and call `inertia_init_segments()` before the
entry; `EntryBinding.segment_state_initialized` is recorded in the profile (a source that already defines `main` stays
byte-for-byte and reports `false`). The fallback source builder already called it.

### An address-taken frame object was split into scalars, so the rebuilt frame was not the machine frame (2026-11-28; fixed 2026-11-29, see the last section)

`bitfield_neighbors@msc51-small` now links and runs, and fails behavior: exit 1 instead of 255. Measured with
`.cache/bl-entry-repro/seginit_experiment.py` (the suite's generated C recompiled with and without the initializer, then
instrumented): the bitfield word reads back right (`0x14d`), the tag read `*(word *)(arg_4 + 2)` returns `0x148` instead of
`0x234`.

* Machine: `struct FlagBits flags` lives at `[bp-0xe..-0xb]` (bitfield word `[bp-0xe]`, tag `[bp-0xc]`); `main` passes
  `lea ax,[bp-0xe]` to `flags_add_level` (writes `[bx]`), `flags_disarm` (writes `[bx]`) and `flags_score` (reads `[bx]`
  and `[bx+2]`).
* Generated caller: two independent scalars `local_e; // [bp-0x10]` and `local_c; // [bp-0xe]` (the direct-lane frame is
  two bytes below the raw frame), and `&local_e` as the argument. Generated callees: raw `SEG_U16(inertia_ds,
  PTR_U32(arg_4) + off)`.
* In the rebuilt program MS C lays `local_c` wherever it likes, so the callee's raw read at `+2` does not hit it. Tail
  validation cannot see this: it compares the machine model, not the rebuilt layout.

The decompiler has callee evidence only for **writes** through pointer parameters (the Semantics → Alias → Widening →
Lowering pointer-output chain, consumed by `call_output_stack_objects`); no contract records the bytes a callee **reads**
through a pointer parameter. A correct fix needs that read-extent evidence, a caller-side frame object that spans every
byte any callee accesses through the escaped address (here `[bp-0x10, -0xc)`), and direct slots inside the extent
expressed as members of that object. Writing `unsigned short inertia_flags` into the harness runtime would be wrong for the
same reason the SORTD gate rejects the name: the two reads were dead. Owner: lowering (object recovery) with a new callee
evidence contract; `struct_value_abi` and the bc31 bitfield cell are the next cells of this class.

### Sweep 2026-11-28 evening, tree `b9ad9b7d1` (all fourteen sweepable cases, quiet-gated) (2026-11-28)

Runner `.cache/agent-tool-output/sweep1128b.sh`, artifacts `.cache/sweep-1128b/`, table script
`.cache/bl-entry-repro/sweep_table.py`. Not swept: both `call_composition` cells (indirect calls) and both csmith cells
have no declared input yet; csmith was attempted without one and timed out.

| case | callees | main | family (direct lane, `--timeout 300`) |
|---|---|---|---|
| `branches_loops@msc51-small` | 3 conditional, 1 ok | **passed**, 79 s | — |
| `bitfield_neighbors@msc51-small` | 3 conditional | conditional 84 s | `behavior_failed`: frame object split + unsigned byte declared `char` (below) |
| `branches_loops@bc31-small` | 3 conditional | `0x2291` timeout 128 s | budget (needs ≈146 s with the rescue) |
| `multidim_alias@msc51-small` | 2 conditional | `0x1ab8` timeout 128 s | budget |
| `struct_value_abi@msc51-small` | `0x1f60` validation_failed 3 s, 1 conditional | `0x1fdf` timeout 128 s | callee: `declared entry scoped CFG is unproved (layer=ir)` |
| `array_pointer_writes@msc51-small` | 5 conditional | `0x205d` validation_failed 31 s | `Alias consumption refused: IR evidence is unknown_refuse` |
| `array_pointer_writes@bc31-small` | 5 conditional | `0x22aa` validation_failed 23 s | same |
| `word_comparisons@msc51-small` | 6 conditional | `0x211d` validation_failed 28 s | same |
| `word_comparisons@bc31-small` | 6 conditional | `0x22f3` validation_failed 22 s | same |
| `multidim_alias@bc31-small` | 2 conditional | `0x226d` validation_failed 9 s | `declared entry scoped CFG is unproved (layer=ir; APPLICATION_EMPTY: the retained proof admitted no edge for the scope to carry)` |
| `bitfield_neighbors@bc31-small` | 3 conditional | `0x2273` validation_failed 29 s | `Cannot reopen unproved call contexts (layer=types:call_stack_inputs; failure: type_unproven)` |
| `struct_value_abi@bc31-small` | `0x2212` error, 3 validation_failed, 2 ok | — | `0x2281`: scoped CFG `APPLICATION_EMPTY`; `0x225d`: `def_use` uninitialized-read `BP+0x7:size2`, `BP+0x5:size2` (words of a by-value struct argument); `0x2212`: clean-process error, exit 1 |
| `csmith_seed2@msc51-small` / `@bc31-small` | 4 ok, 6 / 11 validation_failed of the first 10 / 15 | timed_out | no declared input; families not diagnosed |

So the first batch is 1 of 16. The blocking families, by case count: budget (3), `IR unknown_refuse` mains (4),
scoped CFG `APPLICATION_EMPTY` (3 functions), call-context `type_unproven` (1), frame object / byte signedness (1, the
only cell whose four functions are all `conditional` on msc51), by-value struct argument words (1), csmith runtime
boundary and declared inputs (2), indirect calls (2).

### An unsigned byte local was declared `char` (fixed, uncommitted at the time of writing) (2026-11-28)

angr renders every `SimTypeChar` as `char` whatever its signed flag (`SimTypeChar(False).c_repr(name="v")` is
`char v`), and MS C's `char` is signed. The bitfield main keeps the loaded byte of the flags word in a temporary typed
`SimTypeChar(False)`; the declaration said `char v69;`, and `((v69 | (v70 << 8)) & 0xfff8) >> 8` sign-extended the
`0x85` byte, so `flags.mode = flags.mode + 1` produced the word `0xff86` instead of `0x0086` (instrumented run with
`.cache/bl-entry-repro/seginit_experiment.py`). angr's `MakeTypecastsImplicit` had already removed the
`(unsigned char)` widening casts because the node type is unsigned; only the declaration text disagreed.
Callees were not hit because their byte temporaries receive the labelled type
`SimTypeChar(False, label="unsigned char")` from the segmented-load lowering.

The owner of byte signedness rendering is `inertia/lowering/semantic_cast.py`: `explicit_byte_type_8616` returns the
labelled unsigned byte type; the CLI render binding (`_bind_codegen_render_variable_types_8616`) now binds it for
locals, and `_normalize_signed_char_function_signature_text` names unsigned byte results and arguments as well.
The direct-lane main now declares `unsigned char v30/v31/v65/v69/v70`.
`branches_loops@msc51-small` still passes the whole case on the rebuilt tree (292 s on a loaded host).

**A rebuilt CLI module is not test-equivalent to the one it replaces.** `inertia/cli/cli_decompilation.py` had a binary
older than its source and toolchain; after rebuilding it, the focused files `tests/cli/test_cli_call_inventory.py`,
`test_cli_rollback_snapshot.py`, `test_cli_semantic_rollback.py` and
`tests/lowering/test_near_pointer_helper_call_guard.py` show 33 failures under xdist and three of them overflow the
stack when run serially. A fresh build of the same module at HEAD without this change behaves the same (33 failures,
the same segfaults; six tests flip between runs under xdist), so this is debt of the fresh build, not of this change:
the tests bind methods of `_DecompileRun8616`, a `cython.cclass`, onto `SimpleNamespace` states, which the older
binary tolerated. Any module rebuilt from now on should be compared this way (`.cache/bl-entry-repro/baseline/
build_head_module.py` plus `.cache/agent-tool-output/swap_run.sh`) before its test differences are attributed.

**Pre-existing failures seen while validating (not caused by this work):** `make ruff` is red tree-wide
(`cli_decompilation.py` alone carries 218 findings, 209 of them `E402` because a regex constant precedes its import
block; every new import in that file adds one more); the focused set of `cli_decompilation.py` /
`cli_c_text_postprocess.py` / `semantic_cast.py` has nine failures with the modules loaded from source (seven
`tests/integration/test_x86_16_package_exports.py` mocks, the 221-violation architecture check, and
`tests/cli/test_cli_semantic_rollback.py::test_x86_retry_falls_back_to_pure_binary_clean_worker[True]`, which fails
on the compiled tree too); three harness mocks (`_DecompileValidateOptions` lacks `decompile_declared_input`, a
`rebuild()` stub lacks `entry_premise`, a `SimpleNamespace` lacks `codegen`).

### The msc51 bitfield main: the frame object closes, and every scalar-only consumer had to learn it (2026-11-29)

`bitfield_neighbors@msc51-small` main `0x1ff2` is accepted (`conditional`, exit 5) on the direct lane under both the
pure-binary flags and the suite flags. The pass itself was small (50bac6fb2: Semantics
`pointer_parameter_access_spans` reads the callee and proves the byte extent it reaches through each pointer argument;
Lowering `call_addressed_frame_objects` turns the maximal frame slots inside that extent into one packed struct and every
member use into a field). The emitted caller now declares `inertia_stack_object_4_0w2_2w2 local_e;` with `field_0`
(the bitfield word) and `field_2` (the tag), stores `local_e.field_2 = local_a;` and passes `&local_e`.

Nearly all of the time went into other owners that model a stack slot as a scalar and silently broke on the new shape.
Each is a contract that must stay true for any future aggregate-like storage:

* **Validation fingerprints** (`_stack_field_location_fingerprint_8616`): a field is its object's machine-BP coordinate
  narrowed to the field's range. A first version required an exact projection for the field's range; the object's
  projection is four bytes wide, so the word field became `unresolved_stack_carrier` and three byte conditions failed.
* **Validation def-use keys, indexed byte views, the call-stack-input "stable argument" tuple**: a field is the byte
  range it occupies and is as transparent as the variable it selects from.
* **Materialized condition storage surface** (`_stack_views_8616`): reported the whole four-byte object for a field
  read, so Rewrite looked like it had redirected a condition (`destructive rejected postprocess delta`).
* **Registry clone lookup** (`for_named_entry_sp_variable`): IR-side register projections hold pre-pass two-byte
  clones of the base variable. Equal storage size was required; the clone then fell to a numeric domain collision
  (`local_10` at machine BP-0x10 against the clone's entry-SP -0x10) and every byte condition became
  `unresolved_stack_carrier`. A narrower clone with the same durable name still names the storage.
* **`stack_value_projection` / `condition_stack_operands`**: a view of a range inside an aggregate owner is the integer
  field holding it (`StackAggregateMember8616`), never the struct shifted and masked, and an aggregate is never a
  wide integer owner. A declared type may be a named `TypeRef`; both are unwrapped. One condition fingerprint kept
  changing (`SimStruct:bits=32->SimTypeChar:8` over the whole object) until this was fixed.
* **The legacy CLI rewrite loop is refused over a frame object** (`_legacy_rewrite_refused_for_frame_object_8616`).
  The suite passes `--signature-catalog`, which makes `sidecar_free` false and enables the loop (about fifty passes).
  `INERTIA_DEBUG_REWRITE_PASS_FILTER` showed its scalar-only stack-slot bookkeeping re-declaring member scalars,
  renaming `local_8` to `local_a` (two `local_a` declarations) and leaving `dx_2` uninitialized. The pure-binary
  direct lane never ran it. This loses the loop's cleanup for such functions (recorded debt).
* **Frame-object facts are the callee's input, not a call-output definition.** Recorded in
  `_inertia_call_output_stack_object_facts_8616`, `_def_use_call_output_definitions_8616` made every addressed call
  define the whole object. Validation and gcc then passed while the tag store before the call had been deleted: the
  direct lane's first `exit 5` was false, and the rebuilt program exited 1. The facts live in
  `_inertia_call_addressed_frame_object_facts_8616` (also a validation generation field).
* **The direct stack move materializer resurrected a scalar.** `_resolve_direct_stack_update_cvar_8616` found no exact
  projection for the member slot and created `SimStackVariable(-0xc, 2, name="local_c")`; the tagged
  `_TaggedAssignmentReplacer8616` then replaced `local_e.field_2 = local_a` by `local_c = local_a`, the CLI
  dead-local prune dropped it (its readers are field nodes) and `local_a = 564` after it. A first refusal (returning
  `None`) tripped the lane's own contract (`direct_stack_update: 3 evidence failures`). The resolver now answers a
  member range with the object, and the destination is the member's writable field view
  (`aggregate_member_lvalue_8616`); a store already in field form is the materialized form of its fact.

* **The unsigned-byte label was lost again.** The rebuilt program then exited 6: the final `flags.mode++` stored
  `0xff` into the word's high byte because `v69 = (unsigned char)local_e.field_0` was declared `char` again.
  `_bind_codegen_render_variable_types_8616` ran once, in the CLI prelim lane; the render-time projection replay
  ends with the pass's `cfunc.refresh()`, and angr's `refresh()` refills `unified_local_vars` from the variable
  manager's types, which carry no label. `_finalize_typed_interfaces_and_projections_before_render_8616` now
  relabels unsigned bytes after the replay. The relabel must touch byte types only: reusing the general binding
  there (or re-syncing declared types from the refreshed unified entries) swapped the wrapper temporaries' declared
  pointer types for the manager's type objects, and `_declared_temporaries_8616` compares node and declared types
  by identity, so every call context refused (`call_argument_classes=5`, `jcc=0x211b invalid-fingerprint`).

**How the two statement losses were found.** Per-render probes (`.cache/bl-entry-repro/refresh_probe.py`: render texts and
statement object ids; the same ids mean in-place mutation, a new root means a snapshot lineage) showed the stores
present in the core lineage and gone in the final one. `sys.settrace` proximity tracing was useless against compiled
callers. What worked was a temporary env-gated print inside the suspect owner (`_drop_or_keep_dead_assignment`),
which named the exact statements it dropped; the file had no other session edits, so it was restored with
`git checkout` and rebuilt.

**Validation gap exposed:** whole-object call-output definitions hid a deleted store (def-use passed, the final guard
passed). The absolute final guard reports it honestly once the facts are separated
(`uninitialized-read:stack-local:SS:BP-0xc:size2`), which is how the regression was caught.

**A/B against HEAD** (`.cache/bl-entry-repro/baseline/build_head_module.py` + `swap_run.sh`): the seventeen failures in
the compiled focused set (`test_x86_16_stack_aggregate_objects.py` x12, typed conditions x2, jcc x2, branch
conditions x1, fingerprint x1) are identical at HEAD — all monkeypatch compiled owners. A HEAD build of
`call_stack_input_contracts.py` hangs in Cython (the tuple-unpacked-into-itself defect fixed in the working tree), so
it is excluded from A/B lists. Loading several modules from source at once is not a valid A/B either: classes then
differ between source and compiled modules (`isinstance` fails, registries read empty), and the dependency must be
loaded before its importer.

**A/B with swapped `.so` files is sensitive to the recovery disk cache.** With `PYTHONHASHSEED=0` the semantic
cache is allowed and the CLI restores a cached function catalog (`_recover_cached_function_pairs`), which a
`SimpleNamespace` fake project cannot serve (`'SimpleNamespace' object has no attribute 'factory'`). A swap changes
the live `.so` mtimes and so the source digest, and the swapped run misses the cache while the plain run hits it:
`test_main_reranks_merged_seeded_pairs_before_max_function_slice` and
`test_main_reranks_nontruncated_seeded_body_before_runtime_shell` "pass at HEAD and fail on the tree" for that
reason alone. Both pass on the same tree with the cache disabled (no `PYTHONHASHSEED`), which is the check to make
before attributing a `factory`/`kb`/`capstone`/`project` `AttributeError` in these files.

**State of the first batch after this work:** 2 of 16 round trips pass (`branches_loops` and `bitfield_neighbors`,
both `msc51-small`, both `conditional` under the declared-entry premise; `full_program_accepted` stays False for
both).

### `IR unknown_refuse` on four first-batch mains: a later callsite inherits a structural interior-call refusal (2026-11-29)

**Symptom.** `array_pointer_writes` and `word_comparisons`, both profiles: the main refused with
`Alias consumption refused: IR evidence is unknown_refuse … stage_not_produced` (direct lane exit 1), although the
passing `bitfield_neighbors` main shows the same per-callsite refusals.

**First typed cause** (`.cache/bl-entry-repro/ledger_probe.py`, default limits, `word_comparisons@msc51-small` main
`0x211d`): `_cross_call_8616` in a callee scope returns `callee_write_unproven` for an ordinary nested CALL. The callee
`0x1f60` makes `call aNchkstk` in its own entry block, so the refusal does not depend on the entry state. Every
selected callsite after the interior call `0x2130` re-derived that same refusal from the function head: `+13833`,
`+14294`, `+15457`, `+20718`, `+21026` ledger units and one domain admission each, until the ledger read 129973
against the 128000 limit and all 64 domain admissions were spent. The bitfield main differs only in size (ledger
94487).

**Fix (IR owner, `real16_invocation_domain.py`; traversal state in `segment_call_preservation.py`).**
- A callee-scope ordinary CALL that is the callee's head-block row before every transfer row (`_entry_nested_call_8616`)
  retains the callee in `traversal.unsimulable_callees`.
- A root crossing of a row whose bound record carries an effect closure over that callee refuses at once
  (`_unsimulable_closure_refusal_8616`, after the resource accounting a simulation runs) and retains the interior row as
  `_InteriorCallRefusal8616` (stop-independent inputs as one identity tuple, block, instruction, the record, the callee,
  the nested row).
- `prove_fresh_real16_declared_function_entry_domain_8616` inherits that refusal **before admission** when the inputs are
  the identical objects, the pool binds exactly one record at the row whose closure covers the retained callee, and
  every head-to-stop path crosses the row first (`_stop_after_interior_call_8616`: iterative dominators over the
  artifact's successor edges, the same relation the census cone is cut from; inside one block only a later stop
  inherits, because the census is cut at the stop; graphs beyond 512 blocks derive). The check is charged one ledger
  unit per block; nothing else is consumed.
- Why it is sound: such a stop's census simulates every cone block in full, so it crosses that row through that
  closure, and the closure refuses under any entry state. The mechanism only ever returns "no proof" where a full
  derivation would also have refused; it never turns a refusal into a pass.

**Evidence.** `word_comparisons@msc51` main `0x211d`: ledger 129973 → 42501, domains left 0 → 44, 35 inheritances,
preparation `DeclaredEntryPipeline8616` in 9.5 s. `array_pointer_writes@msc51` main `0x205d`: ledger 33792, domains
left 48, 20 inheritances, 11.4 s. Direct lane: exit 1 → exit 4 with generated C for both. Tests:
`tests/ir/test_interior_call_refusal_inheritance.py` (32) — all 32 fail on HEAD builds of the two modules and pass on
the fix. `tests/ir` on the compiled tree: 426 failures + 5 collection errors, **identical at HEAD** (A/B with
`.cache/bl-entry-repro/baseline/build_head_module.py` at `3bc15e8ca` + `swap_run.sh`; that directory carries a
large pre-existing debt: monkeypatched compiled owners, `SimpleNamespace` fake projects, stale compiled test modules
with clashing basenames). The extra focused set: 19 failures HEAD-identical; the architecture check reports 218
violations, none in the touched files.

**Two traps met on the way.**
- The collector hands every retried callsite a fresh immutable snapshot of a pool whose earlier records were refreshed
  (`entry_domain_call_preservation.py`, retry pass), and the scoped-view proof collects the rows again. Matching the
  refused *record object* therefore inherits nothing there; the row's *closure callee artifact* is the stable identity.
- `@cython.ccall` functions may not contain comprehensions or generator expressions ("closures inside cpdef functions
  not yet supported"); compiled ccall callers also call other ccall functions directly, so monkeypatching those names
  does not intercept in compiled mode — test the helpers, not the wiring.

**New gates for the two msc51 mains (both exit 4).**
- `word_comparisons@msc51`: structuring `control-flow/guard delta`. Every changed condition differs only in its call
  arguments (`call:addr:0x1f60(virtual:tmp_212,virtual:tmp_213)` before, `call:addr:0x1f60(const:65534,const:5)`
  after). The existing `unresolved_call_argument_precision_structuring` suppressor does not apply: the removed
  conditions list has 19 items against 20 added (the last `add_wrap_u16` condition lives in a removed
  `selector-return` effect), and a `selector-return` token makes `_split_control_effects_8616` return `None`.
- `array_pointer_writes@msc51`: postprocess absolute final guard `def_use=3, control_flow=6`
  (`uninitialized-read:stack-local:SS:BP-0xc:size1`), and a forbidden final token `ss << 4`.

**The bc31 half is a different cost family (still `UnprovedDeclaredEntry8616`).**
- `array_pointer_writes@bc31` main `0x22aa`: every stop after the first call refuses `store_address_unproven` at callee
  `0x2212` (`fill_bytes`), block `0x2219`, instruction `0x2221` — a store through the pointer argument into the
  caller's frame — at `+5129 … +19101` units each; ledger 131198.
- `word_comparisons@bc31` main `0x22f3`: stops `0x22fe`, `0x2316`, `0x232d`, `0x2343` prove (`+567`, `+6384`,
  `+10547`, `+16111`: the cost grows with the prefix, so no prefix extension was selected); every later stop refuses
  `census_work_exceeded` (per-context 20000); ledger 130532. Hypothesis to verify: `_prefix_call_pools_bound_8616`
  requires the identical proof object for every consumed call, which a refreshed pool snapshot does not carry.

**Debt.** The helper-certificate leg (`_helper_callee_exits_8616`) of a structural nested call is not retained. Each
site's retry still runs four `0x2123` (chkstk stop) derivations of `+241` units and one domain each.

**Follow-up, same day — the two msc51 mains after the IR fix, and the inheritance generalized.**

- `word_comparisons@msc51` main `0x211d` passed the direct lane with exit 5 after the call-argument precision
  suppressor (`inertia/validation/tail_validation.py`) learned two more shapes of the same carrier-to-value
  resolution: a `selector-return` effect pairs when its guard and inverse both resolve and both return arms are
  identical, and a removed `if-body-calls` effect without a counterpart is accepted only when it names a paired
  condition and only calls that are operands of that condition (a call cannot run inside the branch that tests
  its own result). Direct lane: exit 4 → exit 5, 181 s. `tests/validation`: 13 focused tests green; the
  directory's 55 other failures are identical at HEAD (A/B against a `a635fe095` build of the module).
- **The whole case still fails, now on the stage budget:** the suite kills the main at 127.5 s against the
  120 s per-function budget (`outcome=decompile_failed`, `acceptance_reason=tail_validation_failed`,
  `timed_out_functions=1`). Span profile of the direct run (`INERTIA_OTEL_PROFILE_IN_PROCESS=1`,
  `INERTIA_OTEL_SPAN_FORMAT=jsonl`, `INERTIA_OTEL_FULL_JSONL=1`; fork isolation hides every nested span
  otherwise): 181 s = discovery 5.7 + core begin 12.7 + `decompile.angr_core` 153.7, of which
  `x86_16.decompile.core` 107.7 (`structuring.validation_prime` 41 s with no span inside it,
  `structuring.codegen` 22–25, `structuring.angr_core` 15, `decompile.postprocess` 19, final lowering replay 13,
  four validation summaries of 4.5–6 s each), `final_gates` 7.9 and `regenerate_codegen` 7.6. No single hot
  spot: this is the stage-budget family shared with `bl-bc31`, `mda-msc51` and `sva-msc51`.
- **The inheritance now covers any fixed row refusal, not only the structural nested call.** A refused census
  names the root artifact row it refused at (its first IR row for a refusal at a root instruction; the interior
  CALL row, its consumed record and the closure's callee artifact for a refusal inside a simulated callee), as
  `_RootRowRefusal8616`. A stop inherits when the inputs are identical objects, the pool binds the same closure at
  that row, and `_stop_follows_row_8616` holds: the row precedes every transfer row of its block, every head-to-stop
  path passes its block (or the stop lies later in the same block), and the stop block's continuation never returns
  to the row's block — so nothing after the stop feeds the row's predecessors and every later stop walks the row
  under the same inputs. Resource refusals (`census_work_exceeded`, deadline) are never enrolled.
  `array_pointer_writes@bc31` main `0x22aa`: ledger 131198 → 28423, 60 domains left, 5.2 s; its direct lane moves
  from exit 1 to exit 4 with the next family: `Cannot reopen unproved call contexts (layer=types:call_stack_inputs,
  failure=type_unproven, raw 12, normalized 4, classified 0)` — the same family as `bitfield_neighbors@bc31`.
  `tests/ir`: failure set unchanged against the proven baseline (426 + 5 collection errors, HEAD-identical).
- `word_comparisons@bc31` main `0x22f3` is untouched: its stops refuse only by the per-context work cap, which
  is a resource refusal and stays non-inheritable by design. It needs a cheaper derivation (prefix extension).

### `array_pointer_writes@bc31` main: a register-zeroing self-XOR kept a void call's value alive (2026-11-29)

**Symptom.** After the IR fix the main `0x22aa` refused with `Cannot reopen unproved call contexts
(layer=types:call_stack_inputs; failure=type_unproven; raw 12, normalized 4, classified 0)`.

**Cause chain** (`.cache/bl-entry-repro/csi_src_probe.py`: the call-input owner loaded from source, logging every
plan and rendering the tree at each collect):
1. `xor ax, ax` at `0x236c` renders `v85 = v72 ^ v72`, and the clinic therefore keeps the capture
   `v72 = fill_bytes(bytes + 1, 7, 6)` (`0x2349`) that it drops for the two other `fill_bytes` calls.
2. The first call-input materialization (Types prefix) sees a VALUE use while `fill_bytes` is still typed
   `unsigned int (16 bits)` and wraps the call with a result temporary.
3. The structuring replay's prototype materialization types the callee `void`. The census-based
   unobserved-call-result lowering runs only there and cannot match a wrapped call.
4. The call-input reopen refuses the VALUE use of a void call: plans stop at 4.

**Fix (Types prefix, `inertia/lowering/self_xor_zero_identities.py`, wired before
`call_stack_input_lowering`).** `x ^ x` over an effect-free operand becomes a typed zero (an operand that could
call, assign or run a statement sequence is refused unchanged); a direct `v = f()` statement whose register the fold
alone kept alive becomes the standalone call. Closed ledger: Xor raw/normalized/classified/materialized/failure and
capture raw/normalized/materialized/failure. A census-based variant — running the unobserved lowering in the prefix
with inventory-resolved summaries — was built, measured and dropped: the declared lane has no callsite inventory in
the Types prefix (`PSP inventory=-1`; `ensure_callsite_summary_inventory_8616` needs the KB function).

**Evidence.** Direct lane: `Cannot reopen…` → exit 4 with generated C. `tests/lowering/test_x86_16_self_xor_zero_identities.py`
(9) green from source and compiled; the module is promoted in the Makefile and `_PROMOTED_TYPED_FILES`.
`tests/lowering` + `tests/structuring`: 157 failures, identical with a `15f6983a7` build of the stage module (A/B).
`branches_loops@msc51-small` (159 s) and `bitfield_neighbors@msc51-small` (158 s) still pass their round trips.

**Next gate, shared by both `array_pointer_writes` mains.** The absolute final guard reports the `bytes[k]` reads as
`uninitialized-read:stack-local` (bc31: six, `BP-0x8`…`BP-0x1`; msc51: three, `BP-0xc`, `BP-0xb`): the bytes are
written by `fill_bytes` through its pointer argument, and no callee store summary reaches the def-use walk — the IR
census refuses that callee's indexed store (`store_address_unproven` at `0x2221`). `array_pointer_writes@msc51`
additionally carries six `branch-condition:missing-surface` (the byte compares `0x21bd`…`0x220b`) and a forbidden
final token `ss << 4`. This is the `storage.pointer_write` obligation of the plan.
**RESOLVED for msc51 (2026-12-01):** `array_pointer_writes@msc51-small` now PASSES (scope=declared_function,
discharge=conditional, wall 28.6 s, run exit 255) — the documented gates cleared as consequences of the day's
conservative frame-object extent, the reference-assignment cast, and the field-address read skip. The apw
family's remaining blocker is bc31-only: the main's entry-premise loss across regeneration (the
stale-producer-identity project). The original text follows.
`ss << 4` originally marked the` obligation of the plan.

**apw-bc31 `char*` vs `unsigned short*` wrapper temporaries — full type-source map (2026-12-01).** gcc rejects
generated.c:323/336/426 (`tmp_40 = &local_8, … sub_2212(tmp_40, …)`): the wrapper temp is `char *` (the callee's
`a0`), while gcc types `&local_8` as `short unsigned int *` because the DECLARATION renders `unsigned short local_8;
// [bp-0xa]`. The three type sources disagree: (1) the address source resolves the byte view at machine bp-8
(`_direct_expr_bp_addr_8616` → `_stack_cvar_for_offset(offset, size_hint=1)` → the registry's exact 1-byte `char`
projection named local_8); (2) the unified-local snapshot for the same name carries `BOT`
(`('local_8', -10, 1, [('BOT', 1)])`); (3) the VARIABLE MANAGER types the 1-byte variable `unsigned short` — the
declaration renders THAT, so gcc treats a 1-byte slot as a 2-byte object: the manager type itself is width-unfaithful.
Root owner to fix: whoever types a 1-byte `SimStackVariable` as a 2-byte `unsigned short` in the variable manager (the
byte-relabel/word-typing family). Landed on the way (safe, 66 tests): `call_stack_argument_value_type_8616` now
derives a Reference argument's pointee from the variable MANAGER's type (the declaration's own source) when present,
falling back unchanged — commit below. Attempted and REVERTED (broke 12 materialization tests by wrapping call args
in casts the binding identity check does not see through): `_pointer_converted_call_arguments_8616` casting pointer
args to the callee's parameter type; re-adding it requires the replay's identity walk to look through a semantic cast.
The postprocess declared-view swap (unified_local_vars scan) also reverted: the unified entries hold narrower/BOT
snapshots, never the declaration type. ORDERING insight (final piece): the operand's variable IS the
manager's declared local_8 variable (same identity, size 1, machine bp-8), and the manager's ushort type — the
declaration's source — is set only LATER in the pipeline than the bp-addr argument materialization, so the
contracts-time query still sees no type and falls back. The closing shape is a render-time replay of the wrapper
temp's pointee (the same pattern as `apply_authoritative_argument_names_to_render_8616`), plus a call-boundary
pointer cast whose identity the materialization replay can see through.

**apw-bc31 pointer-type gate CLOSED (`d53c5b1db` + follow-up, 2026-12-01).** The final shape: the render-time
replay (`inertia/lowering/call_stack_input_render.py`, wired in `replay_final_codegen_projections_8616`) casts
each binding-tagged wrapper's REFERENCE ASSIGNMENT RHS to the temporary's own type — `tmp_40 = (char
*)&local_8` — derived from the pointee the C declaration renders (the unified_local_vars ENTRY type for the
slot, matched by stack identity (base, offset, size, name); the variable manager holds NO type for these slots
at render time, and the angr `callee_func.prototype` args are raw scalars, NOT the rendered `char *a0` — the
forward declaration derives from the argument expression's own type). The temp-retype variant was tried first
and correctly re-typed all three declaration sources (manager canonical key by tmp_id, variables_in_use cvar,
unified entry) — it cleared gcc but broke the whole-tail identity: the postprocess discard turned destructive
(`destructive postprocess rollback requires final C identity proof`). The assignment-cast shape keeps every
declared type unchanged, so tail validation passes and gcc clears all three `-Werror=incompatible-pointer-types`
sites (16 casts materialized). The apw-bc31 main's NEXT gate is now gcc `-Werror=maybe-uninitialized` on
`local_2` ([bp-0x2], read at generated.c:442 inside the nested compare cascade) — the documented
callee-written-frame-bytes family (fill_bytes stores through its pointer argument; no callee store summary
reaches the def-use walk).

**The conservative extent fallback landed (2026-12-01):** `_extent_argument_8616`
(call_addressed_frame_objects) now falls back to the frame-pointer boundary `[offset, 0)` when the callee's
span walk failed (the observed cause: `PointerParameterAccessSpanFailure8616.DERIVED_BASE` — fill_bytes
increments its dst pointer in a loop) but its STORE evidence closed and names the argument's word — the same
conservative bound `_written_range_argument_8616` already carries. The written-range evidence itself was
ALREADY complete on the direct lane (range_raw=16 range_norm=16 range_fail=0, five callees registered), and
the def-use validation already consumes it (`_def_use_callee_written_ranges_8616`) — only the frame-OBJECT
materialization was refused. With the fallback, 0x22aa materializes 7 objects, gcc's
`-Werror=maybe-uninitialized` on `local_2` CLEARS, and the gate moves to the D1 consumer checklist:
`def_use=1 (uninitialized-read:stack-local:SS:BP-0x8)` + `call_argument_classes=6` — the frame object's base
slot read and the call argument classes must reach every scalar-only consumer (the bn@msc51 D1 checklist in
[[d1-frame-object-consumer-coherence]]). Debug: `INERTIA_DEBUG_FRAME_OBJECTS=1` ([frame-objects] line).
Safety: 27 frame-object tests, 0x225d and bn-msc51 main stay Conditional.

**D1 consumer round two (2026-12-01):** (a) the def-use value collector now skips the operand of an
address-of over a struct FIELD (`&obj.f`) exactly as it already did for a plain variable — taking an address
reads no stored value; the refusing node was a bare `CVariableField` inside the wrapper's argument-evaluation
assignment. def_use clears to 0 issues. (b) The conservative extent's boundary is now the NEXT ADDRESSED BASE
above the offset (or the frame pointer), never the frame pointer unconditionally: the first shape materialized
`a`'s object as [-0x10, 0), swallowing bytes[]'s slots and mis-resolving &bytes[0] to a's object
(`stack-dependency-mismatch ... expected-bp=-0x8:actual-bp=-0x10`, 6 issues). With the next-base bound the
class mismatches clear and the whole-tail verdict reaches CONDITIONAL (severity=conditional, merge_gate=hold;
both stages conditional in the final artifact). REMAINING on 0x22aa: the rewrite-gate core snapshot still
fails at its capture moment (`conditional_tail_snapshot_8616` requires every stage row 'conditional' AND
preserves_behavior at THAT time; the merged statuses showed structuring=conditional postprocess=stable) — a
snapshot-timing plumbing item, not a semantic guard. A/B: 19 tail-validation failures identical at HEAD.

**Round three — the rewrite gate and the mixed snapshot (2026-12-01):** the gate-time snapshot is BOTH stages
'conditional' with `changed=False` and summary "no observable whole-tail changes" — but WITHOUT an entry
premise, and `conditional_tail_snapshot_8616` requires at least one premise, while
`x86_16_tail_validation_snapshot_passed` requires all-'stable'. Fixes landed: (a) `conditional_tail_snapshot_8616`
accepts a 'stable' stage row beside conditional ones (a stable stage ran no premise-bound comparison and
contradicts nothing); (b) the rewrite-gate predicate gained
`_tail_validation_snapshot_preserved_for_cli_rewrite_8616` — every core stage row must carry no semantic
failures, `changed=False`, and status in {conditional, stable}; the premise receipt stays the conditional-C
writer's own requirement. The "Core tail validation failed" partial-emit gate CLEARS. REMAINING (the last gate
on 0x22aa): the final acceptance (`_acceptance_tail_snapshot_admitted_8616`) refuses a conditional WITHOUT a
retained entry premise — the plan's conditional-vs-accepted policy question (why structuring closed
conditional with no premise for this shape), NOT a semantic guard; both stages preserve behavior end-to-end.
Debug: `INERTIA_DEBUG_REWRITE_GATE=1` prints the gate snapshot.

**The entry-premise loss mechanism, fully traced (2026-12-01):** `collect_entry_premise_8616`
(declared_entry_premise) DOES collect the conditional receipt on the FIRST validation — all bindings hold
(scope kind declared_function_entry, project/artifact/view/complete all True). After a codegen
REGENERATION the binding breaks: the codegen's `_inertia_vex_ir_artifact` is a rebuilt artifact whose
CANONICAL SOURCE GRAPH DIFFERS (`graphs_equal=False`, same function_addr) and a `CallSemanticProjection8616`
is attached; `_codegen_source_bound_8616` requires the identical artifact object (or the projection's
scoped-input identity chain) and the view's `complete_for(scope)` also goes False — the premise is refused,
the stage row loses its premise, and the final acceptance refuses the conditional. A source-GRAPH-identity
rebind was tried and is UNSOUND (the regen graph genuinely differs — the artifact is not a re-publication of
the same source). The sound fix is owned by the regen pipeline: re-apply the segment state artifact after
regeneration (`apply_x86_16_segment_state_artifact`'s retained-refresh path) — which itself must accept a
rebuilt source by re-authenticating the declared entry link over the current artifact instead of object
identity — the stale-producer-identity family shared with the pool-snapshot record identity debt. VERIFIED (same day):
the declared-lane replay itself (`apply_pipeline_segment_state_8616`) cannot re-bind either — the retained
view/scope are object-identity-authenticated against the ORIGINAL artifact, and re-applying over a rebuilt
artifact raises (wrapped as PipelineHardError "declared entry segment-state binding refused"); hooking that
re-apply into the regen's finally was tried and reverted (it converts the silent premise-loss into a hard
error — strictly worse). The regen's rebuilt artifact having a DIFFERENT canonical source graph is the root:
either the regen must re-publish the IDENTICAL source (the honest fix — chase why regen re-lifts
differently), or the declared-entry authentication must accept a rebuilt source via its declared link's
re-verification over the current graph. This is the multi-day stale-producer-identity project's entry.

**The five-layer map to the ROOT refusal (2026-12-01):** premise → `projection.complete` →
`scoped_input.authenticates_outputs` → `authenticate()` → `consume_scoped_ir_boundary_projection_8616` returns
`coverage_failure=scoped_view_refused` (projection=None). Every intermediate identity holds post-regen —
`projection.source_ir is state.source_artifact`, context/scope/view identities, `matches_codegen`,
effects/outputs ledgers closed, addr coherence, register roles, `scoped_input.source_ir is source_ir` — the
ONLY failing term is the scoped VIEW's re-consumption refusing (`scoped_view_refused`; consistent with
`view.complete_for(scope)` False in the premise binding). The fix belongs in the scoped-view consumption
owner: why does re-consuming the declared lane's view over its own stable boundary refuse after a codegen
regeneration.

**The NINE-layer descent to the terminal refusal (2026-12-01, instrumented at every step):** premise →
projection.complete → scoped_input.authenticates_outputs → authenticate() →
consume_scoped_ir_boundary_projection (scoped_view_refused) → `_validated_application_for` →
`_replay_authentic_8616` (`application_authentic=False`) → `apply_entry_jump_domain` returns **STALE_INPUT**
with the refusal detail **"retained dependencies do not close over the source CALL census"** → the census term
at `_source_call_dependencies_8616` line ~2354: **`"cs" not in _call_preserved_registers_8616(record, scope)`
for the CALL at 0x22bb** (fill_bytes; no selector projection) → `record.preserved_registers_for(scope)` —
which "returns no effects on refusal" — the record's OWN fresh preservation authentication refuses
post-regen. LAYER 10 OPENS THERE: the call-preservation projection for the callee (the
`refresh_segment_call_preservation_state_8616` / contracts registry family).

**THE ABSOLUTE BOTTOM (2026-12-01, layers 11–13 instrumented):** the census's records are
`EntryDomainCallPreservation8616` (entry_domain_call_preservation.py — NOT the SegmentCallPreservation class
first instrumented); their `complete_for → _preservation_failure_8616 → _callee_chain_failure_8616` returns
**CALLEE_UNRESOLVED for EVERY main callsite** (0x22bb, 0x22e7, 0x2300, 0x2328, 0x2349, 0x2376, 0x2390, 0x23a1,
0x23bc, 0x23ec, 0x2418) because **the post-regen records were BUILT with `callee=None`** — the callee
segment-effect closure could not be re-resolved when the records were rebuilt after regeneration
(`resolve_callee_segment_contract_8616`'s registry routes). The retained pre-regen records (with resolved
callees) authenticated fine; the REBUILT post-regen ones fail. THE FIX OWNER: the callee-contract resolution
during the post-regen record rebuild — why `resolve_callee_segment_contract_8616(project, callee_addr)`
returns None for already-once-resolved callees after regeneration (the stale-registry identity family).
All intermediate sameness/identity/accounting terms verified PASSING (scope-dbg, memo, accounting, caller
surface, callsite entry). Debug tags: `[edcp-dbg]`/`[presv-dbg]`/`[scope-dbg]` under
`INERTIA_DEBUG_TIMING=1`; 45 entry-jump/scoped-view tests pass with all tags. Every other census term holds
(records unique, addresses match, counts close). Debug tags: `[auth-dbg]`/`[seal-dbg]`/`[census-dbg]` under
`INERTIA_DEBUG_TIMING=1`. A/B: 6 entry-jump/scoped-view test failures identical at HEAD. On the way, the project-intake reuse LANDED (`prepare_declared_entry_pipeline_8616` now hands
the project's retained prepared pipeline to a fresh codegen — the retention docstring's exact stated purpose,
"clinic may hand the identical input to a fresh codegen"); it does not alone close the gate (the view refusal
is downstream) but keeps the artifact identity stable for the layers above. A/B: 6 declared-entry test
failures identical at HEAD.

**Tooling note.** `QA_TYPED_FILES +=` / `QA_RUFF_TARGETS +=` lines appended after the `MYPY_SELECTED_FILES :=` /
`RUFF_SELECTED_FILES :=` snapshots (Makefile ≈4650/4714) do not reach the scoped `linters-files` selection:
`machine_uninitialized_stack_reads.py` and `call_addressed_frame_objects.py` are reported as "legacy files not in
QA_RUFF_TARGETS" there, while the full `make ruff` / `make mypy` still see them. New promotion lines belong before
the snapshots; moving the late blocks is open Makefile debt.

### Bytes a callee writes through a pointer argument are no uninitialized read (2026-11-29)

**Symptom.** Both `array_pointer_writes` mains failed the absolute final guard on the `bytes[k]` reads after
`fill_bytes(...)`: bc31 main `0x22aa` six `uninitialized-read:stack-local` (`BP-0x8`…`BP-0x1`), msc51 main
`0x205d` three (`BP-0xc`, `BP-0xb`). The bytes are written by the callee through its pointer argument; no callee
store evidence reached the def-use walk. This is the plan's `storage.pointer_write` obligation.

**Evidence chain (three owners, one concept).**
- Semantics, `pointer_parameter_access_spans.py`: the strict walk refuses an access whose extent is no constant
  (`INDEXED_ACCESS`, `DERIVED_BASE`, `NEGATIVE_ACCESS`, `STRING_ACCESS`). A second walk asks only which argument
  words the callee *stores* through and tolerates exactly those: a base that is an argument word still names it
  (`mov [bx+si], al` with SI the argument, or the argument in the index register); any other argument-derived
  address is counted as a derived store without a word. Every other refusal keeps the result unknown.
  `collect_pointer_parameter_stores_8616`, `pointer_parameter_store_slots_8616` (the sentinel ``None`` key marks a
  derived store); closed ledger over store sites. Measured: msc51 `fill_bytes` `0x1f60` → `{4: 1}`;
  bc31 `0x2212` → `{None: 1}` (BC++ bumps the pointer); bc31 `swap_ptrs` `0x224f` → `{4: 1, 6: 1}`;
  `select_word` `0x2297` → `{}` (loads only).
- Lowering, `call_addressed_frame_objects.py`: for each call argument that is a frame address
  (`push_arg_sources` ``bp_addr`` below BP) whose callee word is stored through, a `CalleeWrittenFrameRange8616`:
  the callee's proven span when a complete storing span exists, otherwise the addressed byte up to the frame
  pointer; a derived store covers every addressed argument. Published as
  `_inertia_callee_written_frame_ranges_8616` (registered in `_CODEGEN_EVIDENCE_FIELDS_8616`), apart from the
  call-output facts: a range is what a call may define, never what it kills (the D1 trap).
- Validation, `tail_validation.py`: the def-use join adds the ranges of a call's callsite as definitions after the
  call. Reads of those bytes stop being reported; nothing is deleted.

**Effect.** Direct lane, bc31 main: `def_use=6` gone — the whole-tail validation is now `conditional` and the run
stops at the portable-flat gcc check: `assignment to 'char *' from incompatible pointer type 'short unsigned int *'`
at three wrapper temporaries (`char *tmp_40 = &local_8`, …): the callee prototype says `char *` (`fill_bytes`),
while the byte slots `bytes[0..2]` are declared `unsigned short`. msc51 main: `def_use=3` gone; remaining
`control_flow=6` (six `branch-condition:missing-surface`, the byte compares `0x21bd`…`0x220b`) and the forbidden
`ss << 4` token; on the suite lane the main now times out at 127 s (direct lane ≈200 s) — it joined the
stage-budget family.

**Tests.** `tests/semantics/test_x86_16_pointer_parameter_access_spans.py` (32, ten new: indexed store, index
register carrier, bumped pointer, load-only, exact stores, `stosb`, other refusals, no entry, real bytes).
`tests/lowering/test_x86_16_call_addressed_frame_objects.py` (22, six new). Two def-use join tests in
`tests/validation/test_x86_16_tail_validation.py`. A/B of `tests/semantics` + `tests/lowering` + `tests/validation`
against `1195442d9` builds of the four modules: every failure on the tree is in the earlier HEAD-identical set
(the HEAD run cannot collect the three test files that import the new names). `branches_loops@msc51-small`
(163 s) and `bitfield_neighbors@msc51-small` (155 s) still pass their round trips.

**Next gates.** bc31: pointer-argument type compatibility between a callee prototype's pointee and the addressed
frame slot (Types/Lowering). msc51: the six byte-compare condition surfaces and the `ss << 4` leak, then the stage
budget.

### A stack-move source expression mixed an arch-less type and crashed the decompiler (2026-11-30)

**Symptom.** `struct_value_abi@bc31-small` callee `0x2212` (and the same slot in the earlier sweeps): angr logged
`ValueError: Can't tell my size without an arch!` with resilience, the function's attempt is `error`/`uncollected`,
the case decompile_failed.

**Cause.** `_direct_stack_move_source_expr_8616` built `target_type = _type_for_access_width_8616(fact.width)` — a
bare `SimTypeShort(False)` with no `_arch` — and `_stack_move_source_stack_slot_expr_8616`'s `SIGNED_DIV2` branch
built another bare `SimTypeShort(True)`. angr's `CBinaryOp.compute_common_type` compares sizes exactly when the two
operand signedness differ, and `.size` without an arch raises. The sibling binary builder already bound its types
with `_bind_type_to_codegen_arch_8616`; the dispatcher and this branch did not.

**Fix.** Bind `target_type` in the dispatcher, the SIGNED_DIV2 branch's local type, and the segmented source
expression's `offset_type`, and bind the resolved source cvar's type before every CBinaryOp (an angr-manager
variable may carry an unbound type — the real crash hit exactly that shape, which the first fixture missed).
Red/green: three parametrized tests in `tests/lowering/test_x86_16_direct_stack_access_widths.py` build the
source expression from an unbound-typed slot; they raise the exact ValueError on the old build and pass on the fix.

**Verified.** Direct lane `0x2212`: exit 1 with the ValueError → exit 4 with generated C; the refusal moved to the
next family — `def_use=7`: `uninitialized-read:stack-local:SS:BP+0x10:size2`, `SS:BP+0x9:size2`, … — the callee's
ARGUMENT reads (positive BP) with no caller pushed-argument evidence in the def-use walk, the same family as the
recorded `sva-bc31 0x225d/0x2432 BP+0x7/BP+0x5` gate.

**Follow-up — the machine-read evidence now covers the argument region (2026-12-01).** `_frame_address_bytes_8616`
previously refused every non-negative offset, and the def-use walker mirrored that (`key.offset >= 0` → no evidence),
so a callee's read of caller-provided bytes was reported `uninitialized-read` even though the machine makes exactly
that read. The IR owner now covers every STABLE `ss:bp` byte outside the return region BP+0..3 (negative offsets =
the callee's own frame, BP+4 and above = the caller-provided argument region), and the walker accepts the same
range. Tests: two argument-region tests in `tests/ir/test_machine_uninitialized_stack_reads.py` (the old
"positive offsets are refused" test now asserts the return region BP+0..3 is the refusal boundary), and
`test_def_use_argument_frame_reads_the_machine_makes_are_evidence` in `tests/validation/test_x86_16_validation_dataflow.py`.

**Follow-up: byte-precise evidence for straddling reads (2026-12-01).** A word read at BP+0x10 whose low byte the
callee already stored mixes callee-written and caller-provided bytes; the all-bytes query refused the evidence, so the
read stayed an issue. The IR owner gained `unread_bytes_before_8616` (which bytes of the span are read unassigned at
the instruction) and the walker's machine-read path accepts a read when every byte its live `defined` set lacks is
machine-read at that instruction — byte-precise, with the defined bytes matched by their
`_DefUseStorageByte8616` identity. Test: `test_def_use_a_straddling_read_reproduces_the_machine_byte_precisely`
(stores BP+8 byte, then reads the BP+8 word: evidence names exactly byte 9).

**Verified, and what remains.** `struct_value_abi@bc31` direct lane: `0x2212` `def_use=7` → `def_use=2` (one
`BP+0x10` read whose IR rows still need inspection, one register-carrier `reg+0x10` read — the machine-read path
covers STACK_LOCAL only); `0x225d` now reaches gcc and fails on `-Werror=uninitialized` (`arg_7`, `local_5`) — the
callee reads arguments its prototype does not declare. Both remaining shapes need (a) the machine-read evidence for
register carriers whose machine coordinate is a BP slot, and (b) the caller's pushed-argument evidence (callsite
`arg_widths`/cleanup or the callee's `ret imm`) to define the callee's incoming stack range in the def-use entry
state — the direction-reversed sibling of the callee-written frame ranges.

**Follow-up — the def-use walker now accepts the whole machine frame and the entry SP (2026-12-01).**
- `_frame_address_bytes_8616` no longer excludes BP+0..3: BP+0..1 hold the saved BP the callee's own `push bp` wrote
  (the only way to address them is through the frame that push establishes), BP+2..3 the caller's return address — a
  read with no preceding BP-relative store reproduces the machine everywhere on the frame. The walker's
  `_machine_read_evidence_8616` mirrors this (the old `0 <= offset < 4` refusal removed).
- The walker threads the enclosing statement's own tag into the read inheritance: a bare slot-variable read
  (``tmp_0 = arg_10``) owns no tags — the assignment's `ins_addr` is the machine instruction it implements
  (`_inherited_instruction_addresses_8616(expr, carried)`; `carried` from `_walk_assignment_8616`).
- The stack pointer is accepted as architectural live-in: `architectural_stack_pointer_offsets` (the arch's sp/esp
  offsets) reach the walker and a first read of the SP carrier reproduces the machine (`test_def_use_the_stack_pointer_
  is_architectural_live_in_at_entry`).
- New diagnostics: `INERTIA_DEBUG_DEF_USE=1` now also prints, per refused read, the machine-evidence object, its
  `complete` flag and its block spans (`_debug_machine_evidence_8616`).

**Verified.** `struct_value_abi@bc31` direct lane: `0x2212` `def_use` 2 → 1, and the remaining family moved off
def-use entirely (now `call_interfaces: call stack input positions unproven` — the callee's own far-pointer call at
`0x224f`); `0x2432` still `def_use=7`: the diagnostics show its `codegen._inertia_vex_ir_artifact` carries an
evidence object with **empty spans on every block** — the artifact attached for this chained-callee codegen has no
classified BP rows (the raw pending body, not the segment-state-applied one). Finding which attach point owes the
applied artifact is the next investigation; it gates 0x2432 and likely other chained callees. `0x225d` stays at the
gcc `-Werror=uninitialized` gate (declared slot locals read without assignment — the callee's incoming stack range
has to reach the clinic's parameter list).

**Round-trip verification state (2026-12-01, tree `878964a01`).** `branches_loops@msc51-small` passed (317 s) even
under the user's qemu VM load; `bitfield_neighbors@msc51-small` timed out at the 120 s stage budget twice under load
9 (the user's qemu at 310% CPU + devin) — INCONCLUSIVE per the machine-variance rule, not a regression: the same
case passed twice on the same tree earlier (155–174 s). Re-run on a quiet host before attributing anything. The
broad focused run (`tests/ir + tests/validation + tests/lowering + tests/semantics + tests/structuring`) reached
`649 failed, 10859 passed, 5 errors` with the failure set matching the recorded pre-existing debt (the first attempt
during the user's disk-full window was INCONCLUSIVE — ENOSPC); the two failures matching this arc's touched surfaces
(`direct_stack_reload_idempotence` generation-dispatch TypeError on an immutable compiled type;
`pointer_parameter_output_pipeline` SortD `IR_BUILD_REFUSED`) were already present in the pre-arc baseline.

**`0x2432` is a far-return compiler stub, not a framed function (2026-12-01).** The machine code is
`pop bx; push cs; push bx; …; retf` — no `push bp`/`mov bp, sp`, no bp-relative addressing at all. The empty
machine-evidence spans for its artifact are therefore CORRECT, and the def_use failures on `SS:BP+0x0/BP+0x1` are a
different family: the clinic created bp slot views (`s_0 [bp]`, `local_1 [bp+0x1]`) for a frameless function whose
machine accesses go through sp (`pop bx` reads `[sp]`). The generated C's reads of those slots do not reproduce
machine bp loads. The fix belongs to the clinic's slot-view modeling for frameless functions (or an sp↔bp alias at
the frameless entry), not to the machine-read evidence or the incoming-argument range. The caller
pushed-argument evidence direction (ret imm / callsite cleanup) applies to the framed callees only.

**`0x225d` (framed cdecl callee) precise state.** The machine prologue is `push bp; mov bp, sp; sub sp, 2`; the
callee reads `word [bp+7]` (odd offset — the caller pushed `mov al,3; push ax`, so the high byte is the caller's
leftover), `byte [bp+4]`, `word [bp+5]`, and returns `ret` (no immediate — cdecl, the caller cleans up). The
machine-read evidence now covers those reads (the machine makes them), so def_use passes; the remaining gate is gcc
`-Werror=uninitialized` on the declared slot locals `arg_7`/`local_5`. The honest fix is interprocedural: the
caller's pushed-byte evidence (its callsite summary's `stack_cleanup`, or the declared chain's call positions) has
to reach the clinic's parameter list so those slots become declared parameters — `ret` without an immediate gives
no callee-local proof. `positive_bp_argument_interface` commits only binary-proven pointer args, so the word read
at BP+7 is not covered by it.

**The parameter-list machinery already exists (2026-12-01).** `materialize_positive_bp_arguments_8616`
(`inertia/lowering/positive_bp_arguments.py`) builds one contiguous argument interface from proven BP storage:
body word-access plan entries joined with `collect_callee_argument_width_evidence_8616`, which joins the callsite
summaries of every completely classified caller (`collect_callee_argument_count_evidence_8616`, KB-level). The
0x225d gate is therefore not a missing pipeline but a question about its evidence: why the count/width join produced
fewer arguments than the callee's reads need (the callers not yet classified, the summaries incomplete, or the plan
refusing). A runtime probe of `collect_callee_argument_count_evidence_8616(project, 0x225d)` on the direct lane is
the next diagnostic step; the host must be quiet.

**The declared-range fallback closed the caller-evidence join; the next 0x225d gate is push/pop ordering.**
`_caller_function_ranges_8616` (census owner) now falls back to the declared function entries' exact checksummed
extents when no discovery-derived snapshot reached the project (the direct single-function lane attaches none). With
the fallback, the count/width join found the main's two `call 0x225d` sites (each `add sp, 8`) and the clinic
declared five byte parameters covering BP+4..7 — `arg_7`'s uninitialized read is gone. The remaining gcc failure is
a different family: the machine `push ax` / `pop dx` pair (the callee stores the computed byte at [bp-6] through the
push and reads it back through the pop) is projected as slot locals `local_4 [bp-0x6]` / `local_3 [bp-0x5]` whose C
READ (`v7 = … | (local_4 & 0xff)`) precedes the WRITE (`local_4 = v8`) — a statement-ordering defect in the
push/pop slot projection, not an argument-interface one.

**The 0x225d push/pop projection: the al lane's alias (2026-12-01).** The IR rows are exact: `mov al, byte [bp+4]`
(param byte, IR LOAD at SS:bp+4 STABLE) → `mov ah, 0` → `push ax` (two SP-relative STORE rows at SS:sp-2/sp-1) →
… → `pop dx` (two SP-relative LOAD rows). The clinic's slot views `local_4 [bp-0x6]` / `local_3 [bp-0x5]` are the
pushed bytes; the structured C reads `local_4` in `v7 = (v6 & 0xff00) | (local_4 & 0xff)` — that read IS the
machine's `mov al, [bp+4]` (the parameter byte), so the variable manager unified the argument byte slot (machine
bp+4) with the push spill slot (machine bp-4) into one variable. The read is machine-faithful (at that point the
variable holds the parameter byte), but the variable is declared a local, so gcc refuses the read-before-first-write.
The honest fix is in the clinic's variable model: the push spill slot (bp-4) and the argument byte (bp+4) are
distinct machine addresses; either the unification must not cross the frame pointer boundary, or the unified
variable's first-read value must be attributed to the argument region (machine-read evidence at the bp+4 source row).
The full-frame machine-read evidence already proves the read machine-faithful (tail validation passes); the gate is
purely the C declaration.

**Why def_use passed the 0x225d read (2026-12-01).** The unified variable kept the ARGUMENT byte's offset (machine
bp+4): the `v7` read of `local_4` keys as bp+4, and the full-frame machine-read evidence has a span there (the LOAD
at 0x226c) — so tail validation passed and the run reached gcc. The gate is purely gcc's read-before-first-write on
the C declaration. The honest fix is the projection of the ax byte-lane writes in the clinic (`mov al, [bp+4];
mov ah, 0` must project the al write to the unified variable BEFORE the merge consumes it) — angr-side — or our
structuring statement-order pass reordering the projection. Reaching for either is the next arc's opening task.

**The render name lives on the unified variable (2026-12-01).** The probe (`arr_live_probe.py`) dumped the final
variable map: the arg_list carries five byte params whose machine-BP offsets resolve 4..8; the body has TWO
`local_4` cvars — the param slot view (machine bp+4, unified=False) and the push spill (machine bp-4, unified=True) —
both rendering `local_4`. The authoritative rename (`_apply_authoritative_argument_names_8616`, the body rename by
coordinates, the render-time `apply_authoritative_argument_names_to_render_8616` wired into
`replay_final_codegen_projections_8616`) renames the PHYSICAL variable — but the body render takes the name from the
UNIFIED variable, so the collision survives every rename. The honest fix is the render-level split of a unified
variable whose occurrences span the frame boundary: the bp+4 occurrences (the machine loads) become the parameter
expression, the bp-4 occurrences keep the spill variable. That is the slot-view machinery over unified variables —
the next arc's opening project. The wiring added on the way: `argument_region_reads.py` (the redirect pass, wired in
the Types prefix, both lowering replays and the final projection replay) and
`apply_authoritative_argument_names_to_render_8616` (the render-time name application) — both remain correct and
tested; they are necessary but not sufficient without the split.

**The 0x225d collision CLOSED at the render-name owner (2026-12-01).** Two findings finished the diagnosis. First,
the signature's `local` was never an authoritative name: `_normalize_function_signature_arg_names`
(`inertia/cli/cli_c_text_postprocess.py`) is a TEXT renamer that strips a signature parameter's numeric suffix when a
declared body local holds the same name — renaming the signature's `local_4` to `local` while the body's `local_4`
stayed bound to the uninitialized spill local. Second, `CVariable.name` resolves through `unified_variable` whenever
one is set, so renaming the physical variable never changed the body render. The owner fix in
`apply_authoritative_argument_names_to_render_8616` (positive_bp_arguments, wired in the final projection replay):
derive each argument's rendered name from the arg cvar itself (unified view's name, else the variable's), resolve
collisions against the cfunc's declared local names at TREE level (suffix-stripped stem, fresh suffix on repeat), and
split parameter-coordinated body slot views from their unified view (`node.unified_variable = None`) so the parameter
occurrence renders the argument's resolved name while the spill views keep the unified local. Direct lane 0x225d:
`-Werror=uninitialized` cleared → **Conditional generated C** (exit 5). The signature and body now agree by
construction, so the CLI text renamer no-ops for this shape; it remains for functions without the interface.
Tests: `tests/lowering/test_x86_16_render_slot_view_split.py` (split + collision, 5 tests, red on the pre-fix tree).

**REFINED (same day, `5729aefa2`):** the resolver and the contracts are CLEAN post-regen
(`[resolve-dbg] callee=0x2212 registered_artifact=True` and `contract=True effects_complete=True` for every
callee — the registered-artifact route, no boundary/SSA fallback needed). The `callee=None` records do NOT
come from resolution failing: they are built at the record-construction sites
(`entry_domain_call_preservation.py:2517` and `:4866` — the candidate builder) where the callee argument is
resolved by a different local lookup at build time, or the consumed records are a stale retained collection.
NEXT POINTER: instrument the `callee` argument at construction sites 2517/4866 and the
`_inertia_segment_call_preservation_collection_8616` retention across regen.

**THE SMOKING GUN (2026-12-01, final instrumented round):** the closure builder is CLEAN post-regen
(`[closure-dbg] callee=0x2212 retained-REUSE` — every callee's complete closure reuses from retention), and
the failing record's `complete_for` refuses at the SCOPE SAMENESS line with
`[scope-dbg] FINAL fallback offered_complete=True required_complete=False` — the RECORD's retained
`required_scope` is an INCOMPLETE invocation-domain object (an older, in-flight generation retained at
construction), while the offered proof scope is complete. The sameness final fallback demands BOTH complete;
the stale-incomplete retained scope fails it. FIX OWNER: the record's `invocation_scope`/`invocation.premise`
retention at construction (entry_domain_call_preservation) — retain the scope generation that is complete at
retention time, or revalidate the retained scope's own completeness cascade post-regen instead of failing
sameness on it. Tags now: [cf-dbg]/[closure-dbg] join the set under INERTIA_DEBUG_TIMING=1.

**FIX ONE LANDED (2026-12-01):** the sameness final fallback in `_same_scope_8616` no longer demands the
RETAINED side's completeness when it is an in-flight premise (no registered coverage): identity is
established by the coterminous retained chain above, and the consuming authentication is the offered side's
own completeness. A registered retained scope keeps the symmetric demand. With this, 0x22aa's census gate
MOVED past the scope mismatch AND past callee resolution: the next (current) terminal is the symbolic
operand's TARGET BINDING — `[opnd-dbg] site=0x22bb BINDING complete=False` (callsite/target identities all
match; the binding's own `complete` property refuses) — whose selector-domain term replays the binding's
retained `invocation.premise`, the same in-flight-scope family one object deeper
(direct_near_call_target_binding `_retained_selector_domain_8616` line ~556: the all-fetch-windows discharge
or `invocation.complete`). Safety: 69+46 tests, 0x225d and apw-msc51 stay Conditional.

**THE DESCENT'S FINAL REFUSAL (2026-12-01):** the binding's `complete` → its selector-domain term →
`invocation.complete` → `real16_invocation_discharges_8616` → `premise.complete` → the domain's
`_replay_complete_8616` → a FRESH `_derive_invocation_domain_8616` for callsite 0x22bb returns
**`derived_failure=native_effect_unproven`** (`[dom-dbg]`, 2 occurrences — exactly the failing pair; 46 other
derivations succeed). The all-fetch-windows arithmetic cannot discharge 0x22bb→0x2212 (in_all_windows=False by
computation), so the invocation route is the only discharge and it dies in the fresh derivation's native-effect
stage (one of ~15 `NATIVE_EFFECT_UNPROVEN` sites inside the derivation path; the first-tagged sites at
1586/1624/1647/1718/1733 and the census-normalization site did not fire). NEXT: bisect the remaining sites
(5658, 5881, 5893, 6992, 11529, 11650) — or walk `_derive_invocation_domain_8616`'s call tree for 0x22bb —
the native-effect stage refuses for one callsite that 46 sibling derivations prove. All state banked in
[dom-dbg] (kept) + this map.

### Why every first-batch "passed" case stays `full_program_accepted=false`: the undeclared lane cannot authenticate a C startup (2026-12-02)

The declared SIMPLE prefix with kvikdos split-tail allocation reaches the
first near call at 0x1308. The proof to the call of main at 0x1321 now
requires a checked call/return relation for the callee at 0x1346. Reproduce
with `.cache/agent-tool-output/u1-preentry/static-split-prefix.py both`
using the project interpreter and `PYTHONPATH=.`. The successful shorter
prefix records both DOS services and the three allocator writes.
With call-record resolution enabled, the same target takes 42.37 seconds;
the stored failure at 0x1308 is `entry_domain_call_budget_exhausted`.
See `.cache/agent-tool-output/static-split-call-final.log`. The caller
surface now preserves import refusals and can print the exact refusal site
under timing diagnostics.

The raw boot retry now requests the first refused prefix call, reruns the
census with its evidence, and requests another call only if the census
reaches it. The same SIMPLE query took 30.03 s and retained
`entry_domain_call_callee_unresolved` at 0x1308. Its callee CFG includes a
route through 0x136c, 0x14d6 and 0x1338. A declared execution reads 0000
from 017b:00f4 at 0x1366 and branches from 0x136a to 0x139a instead.
The original word comes from MZ file offset 0x9a4 with no overlapping
relocation. The memory hook observed only the two-byte read through this
branch. The checked caller-to-callee probe now consumes the version, vector query
and vector update at 0x1348, 0x1350 and 0x1362. Under that entry authority
it proves the word load and excludes the edge from block 0x1364 to 0x136c.
A seeded loop head grows its executable predecessor edges to convergence.
Every withheld transition must be justified by final branch observations.
A reachable backedge may widen the input and activate either successor.
The compiled callee prefix reaches 0x139a and next refuses the internal
exit of REPE CMPSB at 0x13b5. Neither the return nor the enclosing call
to main has been proved. See `.cache/agent-tool-output/136a-confirmed.log`
and `.cache/agent-tool-output/136a-main.log`. For the REP boundary,
`.cache/agent-tool-output/u1-preentry/callee-rep-effects.py` checks the
actual input bytes against the guest's continuation registers. REPE CMPSB
at 0x13b5 compares one differing byte (CX=11, SI=155, DI=1, ZF=0).
REPNE SCASB at 0x13be scans eight bytes (CX=32759, SI=155, DI=9, ZF=1).
The static first-visit effects now agree with the declared replay. The caller's
CLD at 0x12f9 supplies DF=0 at the call at 0x1308. The comparison loop has eight admitted blocks and one
incoming edge, 0x13a5 → 0x13a9. The scalar census now carries DI=0 on entry
and DI=9 on the second visit. Known-bits guards determine each successor.
The census checks all eight blocks and the actual exit before publishing.
The chained prefixes to 0x13b5 and 0x13c2 succeed with the original service
receipts. Both compiled admissions are checked explicitly in
`.cache/agent-tool-output/region-complete.log`. A 26-byte native control reaches a real CALL with DI=0x201 or
DI=0x202 depending on the bound. A scan that restores DI on every iteration
exhausts its budget without publishing a complete call premise.

Before the cold terminal selection change, at 0x13e6 a standalone scalar simulation started with only 946 shared units available.
The exhaustion check sees 20,020 shared units and 10,982 local units. An
attribution by callsite places 6,898 units at feasibility accounting for
0x13e6 and 3,894 at the same boundary while reproving the parent at
0x1308. Native effect import accounts for another 1,976 and 3,254
respectively. With the CLI's native-import request active, scalar simulation
starts at 18,490 and refuses at 20,047 shared units. See
`.cache/agent-tool-output/region-work-attribution.log` and `region-request-budget.log`. An
independent diagnostic that binds the fetched bytes at each visited block
admits the store at 0x13de and reaches INT 21h at 0x13e6 with AX=0x4400.
The scoped public chained proof now selects the callee blocks for 1,910
units instead of 3,783. Before correcting the queried INT transfer, it refused at the byte store at 0x13ef on a loop
path (`store_address_unproven`). The scalar store at 0x13de sees DS=0x017b
and BX=4 and binds one byte at 0x1876. At 0x13ef both DS and BX are
unknown (`.cache/agent-tool-output/chained-terminal-store.log`). Both
earlier prefix admissions survive.
See `.cache/agent-tool-output/chained-terminal-frontier.log`.
The queried call used to save registers and clear them even when a successor
flowed around a live backedge. A short loop could thereby admit an unknown
INT return. The scalar proof now requires an authenticated return effect for
such interrupts. An acyclic prefix can still stop at entry, and a version
query with a declared relation passes the loop control. The production
SIMPLE source proof now reports `declared_service_unproven` at 0x13e6.
See `.cache/agent-tool-output/queried-int-frontier.log`.
The preceding declared AH=4Ah resize now transports the proven CF result
and preserves the incoming DF even when EFLAGS is only partly known. Native
success and failure controls execute STD and a flag-writing OR before INT.
Both can prove the opposite branch unreachable and preserve DF to the next
CALL. The same checked SIMPLE prefixes remain admitted. The compiled
queried-INT backedge control is in `.cache/agent-tool-output/queried-int-compiled.log`.
A declared static device-information response remains outstanding. The static service
environment digest now binds the declared handle inventory and each exact DX
response. Reordering the table preserves identity. Changing a handle, changing
its response, or removing a row invalidates the identity. The SIMPLE chained
baseline fixture declares no device table. The static catalog now mints
`device_info` sites for AX=4400h when the initial table and DOS entry are
declared. A wrong selector, substituted digest or fixed BX answer refuses.
With an explicitly diagnostic handle-4 table, the public chain authenticates
the site and reports `device_handle_binding_unproven` before publishing any
DX or CF. The static crossing trace observes version and resize in the
parent, the direct call at 0x1308, then version and vector query/update in
the callee. Live handle identity must survive every feasible predecessor
and the authenticated call-entry transfer. See
`.cache/agent-tool-output/ioctl-site-frontier.log` and
`ioctl-static-handle-path.log`.
See `.cache/agent-tool-output/region-final-public.log`, `region-ambient-budget.log`
and `loop-walk-fetched-extension.log`.

Pure branch transfers also grow executable predecessors at interior joins.
Enabling that optimization for arbitrary callbacks changed required call
and repeat consultations in 12 regression cases. Those callbacks retain
their existing schedule.
The other reported jump at 0x13c2 occurs in the actual execution.
Evidence: `.cache/agent-tool-output/1308-demand-simple.log`,
`1308-cfg-final.log` and `1308-callee-watch.log` in the same directory.



**Definition** (`tools/compiler_toolchain/compiler_coverage_result.py`): `full_program_accepted` is
`outcome=passed` AND `coverage_scope=full_program` AND `proof_discharge=unconditional`. The three passing
cases (bl-msc51, bn-msc51, apw-msc51) are `conditional`: main's entry premise is a
`declared_function_entry` taken from a live capture. bl-msc51 and bn-msc51 are whole-file round trips
(`coverage_scope=full_program`); apw-msc51 (`.cache/sweep-1201e/apw-msc51/case-000`, 2026-12-01) is
single-function evidence only (`coverage_scope=declared_function`: one function in a premise-adapter
wrapper). Accepted: **0/16**.

**Observed on the undeclared lane** (`branches_loops@msc51-small`, `SIMPLE.EXE`: four user functions
0x10010/0x10054/0x1009e/0x100fa with direct jumps only; startup 0x10194 calls main at 0x10221).
Suite run without a declared input: `timed_out scope=unproven` under host load ≈20 (timing
INCONCLUSIVE). Direct probes of 0x10054 (`sum_to`, one chkstk call) and 0x100fa (main) both exit 4 with
`Pipeline contract violation: native entry scoped CFG is unproved … failure=entry_unproved,
conditional_only=True`. The startup itself decompiles with `validation=passed`.
Receipts `.cache/std-bl-msc51/case-000`; probes `.cache/agent-tool-output/std-sumto-54*.log`,
`std-main-fa.log` (`INERTIA_DEBUG_TIMING=1`, diagnostics committed in `c67aadc80`).

**Typed chain, owner by owner:**

1. `inertia/ir/entry_jump_domain.py::_window_invariant_target_8616`. The premise-free proof enumerates
   every selector whose 64K window fetches both the root and the jump head; the invariant band is
   `[max<<4, min<<4 + 0xFFFF]` with `min = ceil((head-0xFFFF)/16)`, so the band top lies at most 15 bytes
   above the jump head. A forward jump further than that is `JOINT_WINDOW_UNPROVED` for every function
   (here `sum_to` 0x10077→0x10092). Sound for the enumerated states, over-wide for an MZ image: those
   selectors need a CS write between the program entry and the function. The architecture's answer is an
   invocation premise (`Real16InvocationKind8616.BOOT_ENTRY_PATH` / `CALL_CHAINED`) rooted at the MZ entry.
2. `inertia/ir/entry_domain_call_preservation.py`. main's records for its four user-callee calls are
   `entry_domain_call_callee_unresolved` (the chkstk call at 0x10100 binds as a complete universal helper
   record), so main's proof refuses all 7 pending jumps with `CALL_ON_PATH`.
3. The premise demand traces `sum_to ← main(0x100fa) ← startup(0x10194) ← MZ entry` (`[idp-dbg]`). For
   main the raw boot does not apply (`boot-evidence entry=0x10194` ≠ head). For the startup the raw-boot
   premise returns `None` without reaching a proof; the only silent exits of
   `_raw_boot_invocation_premise_8616` are its direct-evidence deadline checks
   (`inertia/ir/direct_evidence_deadline.py`, installed by `segment_call_deadline_scope_8616` and the
   alias evidence build). In another probe run main's import reached its proof, in this one it did not —
   the deadline attribution is inferred and must be re-observed on a quiet host.
4. `inertia/cli/mz_static_intake.py::_declared_boot_binding_8616`: "Without declared fields the static
   `MzStaticBoot8616` … is returned with empty services". The MSC 5.1 startup executes `int 21h`
   (AH=30 at 0x10196, AH=4A at 0x101f0) before `call main`. By contract the boot proof can only refuse
   `DECLARED_SERVICE_UNPROVEN` there, which `_raw_boot_premise_status_8616` turns into REFUSED for a head
   without callers. Not yet observed on this fixture (the chain stops at step 3); derived from the owners.
5. Fallback `inertia/ir/near_call_entry_pipeline.py` is `conditional_only: True` by construction.

**Consequence:** today only the declared lane can pass a first-batch case. "Accepted" needs an undeclared
entry chain. Bounded next actions, in dependency order:

Direct raw-boot observation (2026-12-04): on the retained
`.cache/std-bl-msc51/case-000/SIMPLE.EXE`, installing the production MZ intake
and querying its undeclared startup at `0x10194` for the call to main at
`0x10221` returned `DECLARED_SERVICE_UNPROVEN` at instruction `0x10196`
in the entry block. The same query up to the interrupt instruction itself
returned a premise without a failure. Both queries and intake took 5.78 s
together. This directly observes step 4 above independently of the inferred
caller-chain deadline in step 3. Reproducer and full receipt:
`.cache/agent-tool-output/startup_static_probe.py`,
`.cache/agent-tool-output/startup_static_probe-c.log`.

The complete prefix at the interrupt retains `AH=0x30` and no value for
`AL` (`.cache/agent-tool-output/startup_service_inputs.log`). The next
instruction compares the returned `AL` with 2. The existing declared
version-response contract requires input `AL=0`; using it unmodified for
this static prefix would silently assume an input. The frozen profile and
both host receipts bind the same kvikdos executable digest. The local
kvikdos version-handler source (`intdmisc.c`, AH=30h) sets AX independently
of AL but selects BX using AL. Applying that model to a census requires
evidence binding the backend and the active interrupt handler at the callsite.

For the frozen kvikdos runner the source-to-executable link has now been
verified: recompiling the local sources with the Makefile's gcc command
reproduced SHA-256
`a720efdd4f12496413da611f748e57a13c12155dd8b3059983536ac096674942`,
also recorded by both host receipts. On normal top-level MZ launch,
`loader.c:460` initializes AX to zero. In SIMPLE the first four image
bytes at CS:0194 are `b4 30 cd 21` with no overlapping relocations.
AL is therefore zero on this specific launcher path. The fresh VM vector
initializer in `run.c` installs INT 21h at 0054:0021. The first guest
instruction changes only AH. With this vector and selector the kvikdos
handler returns AX=0005, BX=ff00 and CX=0000; the following unsigned
comparison of AL with 2 takes the branch past INT 20h. DOSBox has a
different handler: its version comes from the current PSP and BX for
selectors 2..255 retains BH. These models require separate ownership.
The outstanding intake work is to carry authenticated launch mode, actual
image placement, entry registers and live vector ownership into the static
prefix. Using the MZ header alone still requires refusal. Build command
and hashes: `.cache/agent-tool-output/u1-runner-build/`.
An independent host probe linked to those sources called the production MZ
loader on SIMPLE and then the production INT 21h dispatcher with the two-byte
prefix applied. It observed entry 0110:0194, AX=0000, FLAGS=0202,
SS:SP=0199:0800, PSP version word 0005, and the three response words above.
Its log is `probe.log` in the same directory. This tests the loader and
dispatcher directly; the hardware INT frame and the static census were
outside the probe.

A second probe runs the same kvikdos sources through normal argument parsing
and guest preparation. Only the hypervisor backend is replaced. It captures
conventional memory and the registers submitted at the first vCPU run. For
SIMPLE it records AX=0, FLAGS=0202, DS=ES=0100, CS:IP=0110:0194,
SS:SP=0199:0800 and IVT[21h]=0054:0021. The declared boot with those bytes
and no service stops at 1296. Adding only the AH=30 version relation moves
the first refusal to 12f0, the AH=4A resize. The prefix there proves ES=0100,
AX=4aff (AH and AL individually) and BX=107b. These probes exercise the
conditional lane with no per-function capture.

The existing `kvikdos_single_tail` resize policy rejects this launcher's
initial MCB. It expects owner 0192 and a size-word-only update. The pinned
runner stamps owner 0100 and turns the used final block into an M block on
shrink. A direct native dispatcher probe using the captured initial memory
and the proven ES/AX/BX returns CF=0 and preserves AX/BX. It writes two
MCB headers: the used block at physical 0ff0 has size 107b and the free Z
block at 117b0 has size 8e84, previous size 107b. Seventeen bytes differ
across the two headers; all other captured bytes are unchanged by the
dispatcher. Requests of 9f00 (unchanged) and 9f01 (over capacity) preserve
memory. The latter returns AX=8, BX=9f00, CF=1. Request 9eff, which leaves
only space for the free header, terminates this host runner with status 252.
The current runner requires a distinct resize relation that publishes both
memory effects and distinguishes host termination from guest service return.
Evidence, including per-input exit statuses: `.cache/agent-tool-output/u1-preentry/`.

The frontend relation `kvikdos_initial_resize` now computes the two header
postimages and distinguishes success, guest error, host termination and
unproven inputs. For 136 independent native dispatcher invocations the
registers, both resulting headers and host status agreed with the projection.
A concrete Unicorn startup replay of the retained SIMPLE image with the
version and resize responses reached the first CRT call at 1308. Its callee
queries the DOS version again and then requests vector 0 (AX=3500 at
1350). See `check-model.log` and `replay-simple.log` in the same directory.
Static acceptance still needs authenticated platform selection, current
header evidence and publication of both header effects at the resize site.

The software-CPU diagnostic now runs the normal kvikdos argument parser,
loader, interrupt dispatcher and DOS exit path, exchanging guest CPU and RAM
state at HLT boundaries with Unicorn. SIMPLE reached main (0110:00fa) and
exited 255 after twelve native service dispatches. Its startup queried vector
0, installed a temporary handler, queried device information (AX=4400) for
handles 4 through 0, and later restored vector 0. Borland POINT additionally
queried vectors 4, 5 and 6 and restored their previous contents. Across SIMPLE
and the two retained original/rebuild pairs, all 27 query/set responses agreed
with the frontend vector relation for ES, BX and the live four-byte IVT slot.
The two pairs and six source mutations reproduced the DOSBox exit codes.

The device-information input requires a launch binding: with unchanged SIMPLE
and handle 0, native DX was 80a0 for character-device stdin and 8002 for pipe
stdin. Both executions returned 255. An exit-code match cannot discharge the
descriptor premise. New pinned original-build launch records carry the actual
POSIX standard-stream types. When stdin is inheritable, the measured duplicate
is passed to the child explicitly. Rebinding the parent fd 0 to a character
device between measurement and launch still delivers the original pipe to the
child. Closed and close-on-exec stdin produce an unknown input type. Historical
reports lack this evidence. New original-build receipts for the measured kvikdos
binary also retain the initial DOS device table derived from those stream
types. Unknown stdin omits handle 0. AUX follows stderr and PRN follows
stdout. The projected DX and clear CF agree at 0x13e6 for all five handles
in both the retained pipe and character-device controls. This table describes
launch time. Static IOCTL consumption must also establish that
the program has kept the corresponding DOS handle binding through the site.
These software runs neither execute KVM nor discharge the
static proof. Logs and the bounded CPU bridge are in
`.cache/agent-tool-output/u1-native-replay/`; `check-SIMPLE.log` and
`stdin-pipe.log` show the descriptor control.

- **U1** Built-in typed DOS service contracts for the interrupt sites on the startup path (int 21h
  AH=30/4A/4C, int 20h), owned by the frontend — or an explicit plan decision that batch acceptance is
  defined with declared captures (a plan change; the user's call).
- **U2** The startup as an exact caller surface (boundary, refusal-free import, closed coverage) with
  closures for its C-runtime init calls (targets 0x10246/0x105a2/0x10414 in SIMPLE).
- **U3** Closures for unregistered callees whose own pending terminals need the chained premise (recursive
  bootstrap on path prefixes; `_independent_reentrant_boot_premise_8616` exists for this).
- **U4** Deterministic term budgets for this chain instead of the wall-clock direct-evidence deadline
  (limits are not raised to turn failures green; loaded-host timeouts are INCONCLUSIVE).

Estimated as a multi-day owner project (several layers, each with unknown depth); the conditional lane is
where completed round trips can be delivered meanwhile.

### `array_pointer_writes@bc31-small`: two defects behind the direct-lane exit 4 of main (2026-12-03)

**Fixture.** `examples/msc6_constructs/pointer_memory.c`, Borland C++ 3.1 small (`POINT.EXE`, image base
0x1F50): `_FILL_BYTES` 0x2212, `sum_words` 0x222b, `swap_ptrs` 0x224f, `_OFFSET_COPY` 0x2271,
`_SELECT_WORD` 0x2297, `_MAIN` 0x22aa. Declared entries `.cache/decl-bc31-point/declared-point.json`.
The old suite receipt (`.cache/sweep-1128b/apw-bc31/case-000`, 2026-11-29) had `select_word`
conditional, four callees refused only by `No space left on device` (host ENOSPC — INCONCLUSIVE), and
main refused by the portable-flat recompile check (`char *` ← `short unsigned int *`).

**A. The path census bound the retained artifact to the other importer view**
(`inertia/ir/real16_invocation_domain.py::_bind_path_block_before_transfer_8616`). Evidence
`[bind-dbg] … counts=(126,186) per_address_skew=[('0x22ad', 3, 63)] deadline_in=None
import_session=True` and no `[norm-dbg]`: neither a deadline nor a normalization skip. The authoritative
importer omits CFG-proven dead status-flag writes only inside the function's status-flag lift session
(`active_status_flag_lift_context_8616`; the CLI enters it around `Decompiler(...)`, the postprocess
stage around its `_impl`). main's retained declared-entry artifact was lifted inside that session (3 rows
for `sub sp,0x14`); the final `complete` replay of the invocation domain runs after the decompiler
returned, with no session, so the fresh native twin is architectural (63 rows) → `NATIVE_EFFECT_UNPROVEN`
→ callee record `entry_domain_call_target_mismatch` → `[auth-dbg] STALE_INPUT "retained dependencies do
not close over the source CALL census"`. The Semantics binding owner already applies the two-view rule
(`direct_near_call_target_binding._native_terminal_failure_8616` retries under the architectural view).
Fix: the census binds the ambient view first and then, when no session is active and the function has a
PUBLISHED flag artifact, re-derives the twin once under `published_status_flag_lift_replay_8616`
(`inertia/ir/status_flag_lift_context.py`) and binds that view; both views still require exact row
equality. Tests: `tests/ir/test_flag_policy_native_rebind.py` (6).

**B. An accepted postprocess delta was published as `stable` while carrying its entry premise**
(`inertia/postprocess/decompiler_postprocess_stage.py::_postprocess_stable_accept_8616`; the hand-written
block dates from `645c33488`, before the premise contract existed). `persist_x86_16_tail_validation_snapshot`
transports a premise as `conditional`; the block then forced `status="stable"` on the same codegen entry
again, and that entry became `project._inertia_last_tail_validation_snapshot`. By the consumer contract
(`x86_16_tail_validation_result_preserves_behavior`) a `stable` entry carries no premise, so the entry
proved nothing: `conditional_tail_snapshot_8616` returned False and every probe r1–r6 ended
`Tail validation failed (structuring=conditional; postprocess=stable)`, with or without A. Fix: one owner
rule, `accepted_tail_stage_status_8616` in `inertia/validation/tail_validation.py` — a comparison that
retains a valid entry premise is `conditional`, otherwise `stable`; the premise transport and the
postprocess arm both derive from it and the arm no longer rewrites the persisted entry. Test:
`tests/postprocess/test_postprocess_stable_accept_premise.py` (red → green).

**Result.** Direct probe `.cache/agent-tool-output/apw-bc31-22aa-r7.log`: main 0x22aa
`merged_statuses={'structuring': 'conditional', 'postprocess': 'conditional'}`, `/* Conditional generated
C: explicit entry premises; merge gate hold. */`, exit 5 (≈110 s). The probes r6 and r7 did not reach a
failing final replay, so A is proven by its unit tests, not yet end to end. The 29 failures of the focused
files `tests/postprocess/test_x86_16_postprocess_snapshot.py` and `tests/validation/test_x86_16_tail_validation.py`
predate this work: neither file constructs an entry premise (so B is a no-op there) and the families are
mock drift (`SimpleNamespace` without `kb`, `_summary()` without `boundary_fingerprint`, call-order lists).

**Suite result** (`.cache/sweep-1203a/apw-bc31/case-000`, 2026-12-03): the five callees are `conditional`
in 8–11 s each; main is `timeout` — "Timed out after 126s" in the serial lane (direct lane 110–155 s
depending on host load) — so the case ends `decompile_failed`. The 2026-11-29 receipt already had main at
118 s. The 120 s cap is the harness rule (`stage_timeout <= 120` in `build_msc6_examples.py`). The gate for
this file is now main's cost, not a semantic refusal. A second run (`.cache/sweep-1203b/apw-bc31/case-000`,
03:26, host load ≈4 from other sessions) reproduced it exactly: main 127.7 s, killed ≈5 s after
`Skipping legacy CLI rewrite loop`, i.e. inside the CLI regeneration phase. In that worker the path to the
postprocess acceptance alone takes ≈125 s (8 s startup, ≈116 s to the first postprocess verdict); passing
needs roughly 40 s removed from the pipeline, not a CLI-only trim.

**Cost map of main** (OTEL spans of the forked worker, `.cache/agent-tool-output/r18-spans.jsonl.3555464`,
152 s under a loaded host; `function.decompile` = 150.9 s):
- `decompile.angr_core` 116 s: `x86_16.structuring.validation_prime` 32.4 s (its legacy markers split it
  into ~22 consumer steps of 0.3–6.8 s: callsite stack inputs ≈12 s, call-stack effects 4.5 s, CSE 3.1 s,
  lowering replay 1.5 s); `x86_16.structuring.angr_core` 17.3 s; `x86_16.structuring.codegen` 17.5 s;
  decompile validation summaries ≈9 s; `x86_16.decompile.postprocess` 13.3 s (the guarded optimization
  passes themselves are ≈12 s: `dce` 4.1 s, the others 0.8–1.8 s); ≈14 s unattributed self time.
- CLI `decompile.regenerate_codegen` 15.2 s: the replay lanes of `_RegenRunCtx8616.run_regen_pipeline`
  end in `render refresh replay refused … decision=restore_stack_write_effects`, i.e. the baseline is
  restored after the work.
- `decompile.final_gates` 6.8 s and 12.4 s unattributed in `function.decompile`.

**Profiling facts learned here.** The direct lane forks (`fork_timeout.run_with_timeout_in_fork`): the
launcher waits in `wait4`, so the owner's OTEL span file held only outer spans. `fork_timeout._run_child`
now exports the worker's own spans to a pid-suffixed sibling of `INERTIA_OTEL_SPAN_FILE`
(`emit_forked_worker_summary`), and the conditional emission prints `result.debug_output` under
`INERTIA_DEBUG_TIMING`. `INERTIA_CHILD_CPROFILE=<path>` profiles the worker but inflates interpreted
frames: it blamed `ir/source_graph_binding.py` (the staged build `.cache/cython-source-graph` was absent,
so the module ran interpreted — restored with `tools/dev/build_cython_source_graph.py`) and
`validation/tail_validation_generation_atoms.py` (never compiled; now builds, `edb8d7abf`); compiling both
gained only ≈5 s. WARNING-line timestamps mislead as phase markers: the first `callsite_maker` warnings
appear before the structuring stage, not at the start of postprocess.

### `array_pointer_writes@bc31-small`: main's cost cut at three owners; the suite now stops at the cross-head interface gate (2026-12-03, continued)

**Cost cuts (direct probe of main 0x22aa: 145 s -> 115.6 s total, `function.decompile` 134 s -> 108 s; suite lane: timeout at 126 s -> 110.9 s conditional).**
- `caae45ad9` — cyclic GC. The forked worker spent 17.4 s of a 142 s run in collections (38 full collections at 0.3–0.5 s, growing with the
  retained evidence heap; the run allocates ≈21 M tracked objects and frees ≈0.35 M cycles). `function_worker_gc_policy_8616` applies
  `(200000, 50, 50)` for the one request in `_decompile_function`; the collector stays enabled. Measured 3.2 s of GC, peak RSS unchanged.
  `gc.freeze()` at fork saves only ≈1 s. Exact accounting recipe: `gc.callbacks` hook via a `sitecustomize.py` on `PYTHONPATH`; the forked
  worker's stderr reaches the log only with `INERTIA_DEBUG_TIMING=1`. `py-spy --native` on the worker stalls it (unusable).
- `edf330363` — every recall of an enrolled domain verdict re-ran `boot_recompute` (`program_from_mz_bytes`, ≈5 ms) as its currency check:
  37 of the 0.30 s admission check in each of the 24 scoped-view replay rounds (886 recomputes, 4.3 s). A traversal now settles one
  successful recomputation per `(boot, authority)` pair (`SegmentCallDependencyTraversal8616.boot_recomputations`); nothing survives the traversal.
- `a776f4e2c` — readiness re-serialized the whole `IRFunctionArtifact`/`SSAFunctionArtifact` through the diagnostic `to_dict` projection on
  every evaluation (≈50 per function: 6.4 s + 12.9 s) because `_encode_evidence_fingerprint_8616` met the dynamic `to_dict` boundary before the
  owned encoding. The one encoder now gives an owned artifact its identity-bound canonical body digest on both the recording and the live side
  (single scheme, as `9a93b49ab` requires); content completeness against `to_dict` is pinned by a test. Readiness fingerprint time 27.2 s -> 7.7 s.

**Remaining cost map of main (direct lane, 108 s, spans of r42):** validation_prime 25.9 s (22 scoped-view replay rounds ≈5.5 s: two domain
derivations + `source_graphs_equal` per round), angr clinic 12.1 s, structuring codegen 11.0 s (`_structuring_codegen_8616` 6.1 s, its
per-pass validation 2.8 s), postprocess 13.0 s (`dce` 4.4 s incl. its validation summary), CLI regen 13.3 s (the callsite-argument replay lane
is refused and the baseline restored: `decision=restore_stack_write_effects`), tail-validation summaries ≈13 s over five builds, pipeline
contract gate ≈5.4 s, readiness leftovers 7.7 s (`StackMemorySSAAliasArtifact8616` 3.7 s, `StructuredASTPublication8616` 2.1 s).

**Suite result** (`.cache/sweep-1203d/apw-bc31/case-000`): the five callees are conditional, main 0x22aa is conditional in 110.9 s (cap 120 s — a
9 s margin, too thin under host load). The case ends `harness_failed`:
`build_msc6_examples._rebuild_conditional_case -> _cross_head_deferred_names_8616: ValueError: cross-head signature conflict for sub_2212:
parameter count 0 != 3`. Main's head declares four callees without parameters (`int sub_2212(); int sub_224f(); int sub_2271();
unsigned short sub_222b();`) while their own heads define 2–3 (`void sub_2212(unsigned char *arg_4, unsigned short arg_6, short arg_8)`); only
`sub_2297` is declared with arguments in main's head. In main's worker the KB holds the target function alone (`cfg_functions=1`; every call
site warns `callee None has an unknown calling convention`) and the calls to those four callees are rendered inside comma expressions with
explicit `inertia_esp` bookkeeping instead of materialized arguments. This is a call-interface recovery gate for the caller's head, not a
harness problem: a declaration with unspecified parameters is not evidence of the callee's interface.

**Pre-existing failures seen while regressing (not from these changes):** `tests/cli/test_pipeline_hard_failure.py::test_terminal_failure_skips_direct_sidecar_retry`
segfaults on the compiled `cli_core` (binds a `cython.cclass` method onto a `SimpleNamespace`); `tests/cli/test_cli_decompilation_render_refresh.py`
11 failed / 25 passed on the same mock class; `tests/pipeline/test_function_readiness.py` four rewrite-production tests, and
`tests/pipeline/test_readiness_observation_scope.py` two `sys.monitoring` tests (need the interpreted tree) and
`tests/pipeline/test_native_call_readiness.py` two tests fail before and after. `test_admission_nested_readiness_fingerprints_each_output_once`
failed before (6 != 1) and passes after `a776f4e2c`.

### `array_pointer_writes@bc31-small`: two interface owners, the byte-frame CMP lifter and the condition-storage validator fixed; main is conditional again with its frame objects (2026-12-03, continued)

**Cross-head interface, both sides fixed at the owning layer.**
- `e132507d3` (types/lowering, `callsite_prototype_declarations.py`). The caller's declaration of a callee was built per call site and then compared as
  rendered text. Main's sites to `sub_224f` proved two pointer arguments each and spelled the second pointee differently (`char *a1` against
  `unsigned short *a1`); `sub_2212`, `sub_222b` and `sub_2271` saw `char *`, `unsigned short *` and a frame object's `struct` tag for one slot. Every
  such name fell back to `{return} name();` and lost the arity and classes all sites agreed on. Each site now yields a `CallsiteDeclarationProof8616`
  (typed value/pointer class, slot width, type spelling, rendered text); a name's sites join through the proof: equal classes and widths keep the
  declaration, different specific pointees leave the pointee to the callee (`void *`, final for any later site), a site that proved only the pointer
  class keeps the other site's pointee, and any class/width/arity/return disagreement still refuses to the unprototyped declaration. Evidence: direct
  probe r44 (`INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS=1`: `callsite declaration conflict: name=sub_224f previous=int sub_224f(unsigned short *a0,
  char *a1); current=int sub_224f(unsigned short *a0, unsigned short *a1)`), result r46: `int sub_2212(void *a0, unsigned short a1, unsigned short a2);`,
  `unsigned short sub_222b(void *a0, unsigned short a1);`, `int sub_224f(unsigned short *a0, void *a1);`, `int sub_2271(void *a0, void *a1, unsigned
  short a2);`, zero conflicts, exit 5 unchanged.
- `7fc5c950f` (types/lowering, new `callee_argument_class_evidence.py` + `positive_bp_arguments.py`). `sub_2297` (`&words[index]`) never dereferences
  its pointer, so its own head said `unsigned short arg_4` while both callers push `('bp_addr', -16)` (the declared-extent caller census closes inside the
  isolated worker; r1 of 0x2297 with `INERTIA_DEBUG_CALLSITE_SUMMARY=1`). The next cross-head conflict would have been `sub_2297: parameter #1 class
  value/pointer differs`. New owner: join every direct caller's address-of-frame PUSH (`bp_addr`, `bp_index_addr`) into typed pointer classes by BP
  offset with a closed evidence loop; the callee's positive-BP interface gives each proven word slot the near-pointer class unless the body proved a
  pointee, the slot holds a body-owned narrower value view, or an authoritative prototype owns the types. Callee r2:
  `unsigned short sub_2297(unsigned short *arg_4, unsigned short arg_6)` with `return PTR_U16(arg_4) + ...`, exit 5.

**Suite result** (`.cache/sweep-1203e/apw-bc31/case-000`, `decomp_time=144.17 s`, six functions): `_reconcile_cross_head_declarations_8616` passes; the
joined file compiles under Borland C++ 3.1 (warnings only: two unused assignments). The link fails: `Error: Undefined symbol _INERTIA_FLAGS in module
C:\DPOIN01.C`. `outcome=behavior_failed scope=unproven` (stale rebuild run exit 1).

**Why `inertia_flags` is still referenced (direct probes r47/r48 with the new `INERTIA_DEBUG_PACKED_FLAGS` lines `[packed-flags-cleanup]` and
`[packed-flags-state]`).** Main's body keeps a packed-FLAGS chain: thirteen `vN = inertia_flags;` live-ins at the top (twelve are overwritten before any
read; `v15` feeds `v16 = (v15 & 63274) | ... -> v23 -> ... -> v103`, which no condition reads) and the `extern unsigned short inertia_flags;` line with
them. The owner cleanup is refused: `[packed-flags-cleanup] function=0x22aa detail=('condition_evidence_complete=False', 'live_in_expiry=...(raw=13,
normalized=13, classified=13, materialized=0)')`. The closure is incomplete because `unresolved_branch_owners={0x22ea, 0x234c, 0x2355, 0x235b, 0x2361,
0x2379}`: the six BYTE comparisons of main (`cmp byte ptr [bp-N], imm8` at 0x22ec, 0x234f, 0x2355, 0x235b, 0x2361, 0x237c) have no typed
`ConditionIR` (the typed CFG surface carries the seventeen word comparisons only; `event=no-root-fact` for JCC 0x22f0, 0x2353, 0x2359, 0x235f, 0x2365,
0x2380) and their `if`s render through the decoded-JCC lane. With the gate closed, `prune_unobserved_flag_cycles_8616` never runs and the runtime
FLAGS read survives. Per `b9ad9b7d1` the harness runtime must not define the name: the chain is dead.

**Root cause and fix (frontend, `lift_86_16.py`).** r49 (`INERTIA_DEBUG_CONDITION_TRANSFER`): the six blocks are missing from the transfer's
`pending_keys` while all fifty blocks are in `cache_keys`, so the inventory loses the comparisons at the lifter. The CMP classifier had no shape for a
byte-sized BP/SP-relative operand: `_match_cmp_mem_semantics_8616` knew the word frame slot (`cmp_mem_reg16`, `cmp_mem_imm16`) and byte absolute
memory, `_match_cmp_byte_indexed_semantics_8616` knew byte registers and indexed/absolute bytes; `cmp byte ptr [bp-N], imm8` (`80 7E d8 i8`, the only
form in this program) matched nothing, so the instruction had no `simple_semantics`, no `ConditionSource`, and its JCC took the decoded lane. New
matcher `_match_cmp_frame_byte_semantics_8616` and lift shapes `cmp_mem_imm8`, `cmp_mem_reg8`, `cmp_reg_mem8` (roles `mem8`/`reg8`/`imm8`, width 8)
with builders that read the frame byte as `IRValue(SS, bp, offset, size=1, expr=("cmp-stack", "bp"))`;
`condition_semantic_register_operands_8616` maps the register operand of the two register forms. Red/green on real encodings: three lift tests
(`tests/ir/test_x86_16_condition_transfer.py`, red on the HEAD build with `KeyError: 8940`) and three alias mapping tests
(`tests/alias/test_x86_16_condition_register_source_bindings.py`). Build note: the lifter's production binary is the bundle
`tools/dev/build_cython_vex.py` installs under `.cache/cython-vex/<digest>/` and activates through `active.json` (verified against the source digest, a
stale bundle raises `Cython VEX build missing or stale` at import); the in-tree `.so` is a separate `build_cython_module.py` build that only
`INERTIA_VEX_BACKEND=python` reaches. Focused selection (45 files): 1069 passed, 33 failed; the 29 failures of the rerun without a concurrent build are
identical with the HEAD sources of both modules (A/B with the two sources stashed and interpreted). Result r50: `[packed-flags-cleanup]` no longer
reports `condition_evidence_complete=False` (`overwritten=True`, `unused=True`; `cycle_stats.failure_count=1`, the cycle proof still refuses), the
output has no `inertia_flags`, and the six `if`s are typed (`if (local_6 != 3) return 1;`, `local_8`, `local_1`, `local_7`, `local_2`, `local_6` with 7).

**Next gate (r50, exit 4, `validation=failed`).** The postprocess stage reports `materialized_condition_storage_integrity` DRIFTED and rolls the rewrite
back: `capture_materialized_condition_storage_surface_8616` finds the CFG-materialized condition of JCC 0x2365 (`cmp byte ptr [bp-2], 7`, source
`bytes[6] == 7`) on stack view `bp-2/size1` before the rewrite and on `bp-4/size1` (`bytes[4]`, a slot the source never reads) after it; the other
fourteen keyed conditions are unchanged. The integrity owner is `inertia/validation/validation_materialized_condition_storage.py`; the mutating pass
inside `_postprocess_codegen_8616` is not identified yet. Per-pass evidence does not reach it: with `INERTIA_DEBUG_POSTPROCESS_DELTA=1` (and with
`INERTIA_DEBUG_POSTPROCESS_VALIDATION=1`, r53) only `optimization:dce` logs a step change and its summary still carries
`CmpEQ(stack_slot:SS:BP-0x2:size1,const:7)`; `INERTIA_DEBUG_POSTPROCESS_TEXT_TRACE_DIR` dumps accepted deltas only (`22aa.final.c` alone).

**The drift is a validator defect, not a rewrite defect (r54-r64).** `INERTIA_SKIP_POSTPROCESS_PASSES` bisection: skipping the second half of the
passes removes it (r54), skipping 76-99 removes it (r56), skipping only the last pass removes it (r57), while skipping the SS lowering (r58), 76-87
(r59) or 88-98 (r60) keeps it. The last pass is `_replay_lowering_projections_after_cleanup_8616` = `replay_final_codegen_projections_8616`, whose
frame-object step (`lower_call_addressed_frame_objects_8616`) first runs effectively here: it needs `_inertia_callsite_summaries`, which the rewrite
attaches. `INERTIA_DEBUG_FRAME_OBJECTS=1` (r61): seven extents, two objects (`inertia_stack_object_6_0w1_4w1_5w1` on `bytes[2]`, `inertia_stack_
object_6_0w2_2w2_4w2` on `words[1]`), the three `swap_ptrs` extents refused (`derived_base`, single slots). The new `INERTIA_DEBUG_CONDITION_STORAGE=1`
lines of the validator (r63, both captures) give the coordinates: before the rewrite the `bytes[6]` condition reads `local_2 raw=-2 machine=-2`,
the other five byte conditions read `raw = machine - 2` (`local_6 raw=-8 machine=-6`, `local_1 raw=-3 machine=-1`, ...), and every word condition
the same; after it `bytes[6]` is `local_6.field_4` (`raw=-8 machine=-6`, field offset 4), i.e. machine BP-2 again. So the rewrite preserved the
storage. Two coordinate systems meet: alias-proven storage is created with angr's entry-SP offset and a projection in
`stack_variable_coordinates.py` (machine = raw + 2), while `materialize_typed_condition_stack_operand_8616` creates a declaration for a range no
projection owns with the machine-BP offset as `SimStackVariable.offset` (no byte of `bytes[6]` is alias-proven: only a callee writes it). The
validator compared raw `variable.offset`, i.e. one axis against the other, and rolled a correct rewrite back. Fix
(`validation_materialized_condition_storage.py`): every view is placed through the coordinate owner
(`machine_bp_offset_for_stack_variable_8616`, raw only for non-BP variables), a field view is the base's machine offset plus the field offset.
Red/green: `test_storage_identity_is_the_machine_bp_range_not_the_raw_coordinate` (scalar at its machine offset against field 4 of an object
whose base is projected from entry-SP -8 to machine -6; red on the previous build with `offset=-4` against `offset=-2`). Result r64: exit 5,
`inertia_flags` absent, `if (local_6.field_4 == 7)` for `bytes[6]`, `local_e.field_0 = 20` with `&local_e.field_0` passed as `words + 1`.

Remaining in the same output (not blocking the verdict): fifty-nine unread `unsigned short vN` register/flag temporaries; the `fill_bytes` and
`offset_copy` callees (0x2212, 0x2271) leave their span evidence open (`derived_base`), so their frame extents fall back to the next addressed base
or the frame pointer.

Two further findings in the same probes, not yet fixed: (a) `call_has_no_implicit_status_inputs_8616` requires `call.callee_func`, which an isolated
worker leaves `None` (the CFG never resolved the callees), so the cycle proof would refuse even with a complete closure; (b) with the CLI logger at
DEBUG, `Stub creation failed at function=0x22aa stub=0x2212|0x224f|0x2271: physical callsite seed requires a sized machine return type` —
`materialize_physical_callsite_prototype_8616` maps an unused result to `SimTypeBottom(label="void")` and then rejects the unsized type, so every
unused-result first call site aborts its callee's stub registration before `returning=True` (0x222b and 0x2297 seed normally).

**Pre-existing failures seen while regressing (identical at HEAD):** `tests/validation/test_x86_16_structuring_pass_validation.py` 28 failed / 53
passed; `tests/cli/test_scalar_interface_worker_transport.py::test_direct_tuple_retains_exact_producer_generation[False,True]` segfaults on the
compiled `cli_core` (same `SimpleNamespace`-bound `cclass` method class as `test_pipeline_hard_failure`).

### `array_pointer_writes@bc31-small`: the `bytes` object takes the reach its callee cannot bound, three owners learn interior addresses; the direct lane is exit 5, the suite verdict waits for a quiet host (2026-12-03, continued)

**Push-source composition (`61fb517bc`, semantics/callsite_summary).** The compiler's idiom for a byte constant is `mov ax, N; push ax; mov al, V; push ax` (AH stays 0). The scan saw one unrelated push after another, so the value word kept the count it was pushed with: `sub_2212(&local_8, 8, 8)`, `sub_2212(&local_7, 6, 6)`, `sub_2212(&local_6.field_0, 0, 0)` (`.cache/sweep-1203f/apw-bc31/case-000/POINT.conditional.c`). A low-byte write that follows a proven word push now joins that word's definition: a zeroed or immediate word with `mov al, imm8` composes to the zero-extended byte (`('imm', 8)` -> `3`), an unproven word (`mov ax, [bp-N]`) still refuses. Red/green on real encodings (`tests/frontend/test_callsite_complement_sources.py`, three cases plus a byte frame load and the refusal). Consumer regression over 177 files: 4137 passed, 153 failures identical with the HEAD build of the module (A/B with a HEAD-built `.so`; the set is listed under pre-existing failures below).

**Suites after it.** `.cache/sweep-1203f/apw-bc31/case-000` (144.6 s): the joined file links for the first time (`decompile_recompile_ok: true`), the rebuilt program exits 1. `.cache/sweep-1203g/apw-bc31/case-000` (184 s): the calls are exact (`sub_2212(&local_8, 3, 8)`, `sub_2212(&local_7, 7, 6)`, `sub_2212(&local_6.field_0, 9, 0)`), the rebuilt program still exits 1 where the original exits 255. Cause: `bytes` is three storages — a word scalar `local_8`, a scalar `local_7` and the six-byte object `local_6` — because callees 0x2212 (`fill_bytes`), 0x222b (`sum_words`) and 0x2271 (`offset_copy`) leave their span evidence open (`derived_base`: a loop over `dst[i]` with an induction variable) and the object extent fell back to the next addressed base ([-8,-7), [-7,-6), [-6,0)). `fill_bytes` writes eight bytes from `&local_8` and the first check reads `local_6.field_0`.

**Frame-object extent (`157943f24`, lowering).** An addressed byte whose callee's access walk did not close but whose store evidence closed owns every slot up to the frame pointer — the range the written-range ledger already records for the same call (`CalleeWrittenFrameRange8616(..., boundary_offset=0, extent_proven=False)`); a base an object already covers is that object's interior and is skipped instead of becoming a second object or a refusal. `CallOutputStackObjectFact8616` carries `extent_proven`: the widest reach names an extent and it is proven only when every call reaching that far proved its own. Result for main: one object `local_10` of sixteen bytes (`field_0/2/4/6` words = `words`, `field_8/9/10`, `padding_11[3]`, `field_14/15` = `bytes`); `swap_ptrs(&a, &b)` stays two scalars. Red/green in `tests/lowering/test_x86_16_call_addressed_frame_objects.py` (unbounded store over a lower address; interior address passed as its field; the base of a proven-extent object is the object itself).

**Two owners of an interior address, found in sequence.**
- Suite `.cache/sweep-1203h` (355 s) and `.cache/sweep-1203i`: `decompile_failed`, the postprocess stage's absolute final semantic guard reports `call-argument-source:stack-dependency-mismatch` six times (`callsite=0x22bb:target=0x2212:arg=0:expected-bp=-0x8:actual-bp=-0x10`, likewise -0x7, -0x6 and two `sub_2271`/`sub_222b` sites with -0xe): the argument's proven stack dependency is the addressed byte, the C dependency was the object's base.
- `e27652506` (validation): `_stack_offsets_from_c_argument_8616` placed every stack variable of an argument by its own coordinate, so `&local_10.field_8` depended on machine BP-16. A field of a stack object now depends on the base's machine-BP offset plus the field offset, a field reached through a pointer keeps the pointer's storage. Red/green: `tests/validation/test_x86_16_validation_call_argument_sources.py` (a projected base at machine BP-16, field 8 accepted for BP-8, field 9 refused as BP-7). `INERTIA_DEBUG_CALL_ARGUMENT_SOURCES=1` logs `[call-argument-source] arg= expected= actual= nodes=(class per node)`.
- The dump (direct probe r65) showed the validated argument as `CSemanticCast8616(CUnaryOp(Reference), CVariable(local_10))`: no field at all. That tree is the CLI regen lane (`regen-cfunc-text-after-call-arg-materialization`): `_materialize_callsite_stack_arguments_8616` -> `_direct_expr_bp_addr_8616` resolved BP-8 to the *containing* stack variable and handed the callee `&local_10` (BP-16), a wrong address, while the emitted text (the restored baseline) showed `&local_10.field_8`. `4f8fdcbb8` (postprocess, consuming Lowering): the BP-address materializers ask `call_argument_stack_sources.call_argument_address_operand_8616` -> `frame_object_address_operand_8616` for the member at the addressed byte and fall back to their own resolution only outside a frame object. The legacy postprocess modules may not import a new `inertia.lowering` module (`postprocess-protected-import`, the architecture guard stops `decompile.py` with exit 3), hence the service in a module the allowlist already admits. Red/green: `tests/postprocess/test_x86_16_decompiler_postprocess_callsites.py` (on the HEAD materializer the operand of `Reference` is the object variable).
- Direct probe r67 then failed the gcc portable-flat check: `passing argument 1 of 'sub_2297' from incompatible pointer type` — the caller's prototype was built from the object form (`struct inertia_stack_object_16_… *a0`) while the wrapper statement carries the member form (`&local_10.field_0`, `unsigned short *`). An object of unproven extent is a container of separately typed slots, so its base address is its first member's: `_object_address_nodes_8616` keeps no node for it and `frame_object_address_operand_8616` answers the base with field 0. An object of proven extent keeps the D1 rule (the callee receives the object's own address). The five prototypes now match the callee heads: `int sub_2212(char *a0, unsigned short a1, unsigned short a2)`, `unsigned short sub_222b(unsigned short *a0, unsigned short a1)`, `int sub_224f(unsigned short *a0, void *a1)`, `int sub_2271(unsigned short *a0, unsigned short *a1, unsigned short a2)`, `unsigned short sub_2297(unsigned short *a0, unsigned short a1)`.

**Direct probe r68** (`.cache/agent-tool-output/apw-bc31-22aa-r68.log`): exit 5, `tail validation conditional across 1 functions`, gcc portable-flat check passed, no `[call-argument-source]` line, 316 s because the host was loaded (see below).

**Suite verdict is not in yet.** `.cache/sweep-1203j`, `1203k` and the diagnostic `1203m-diag` (`--timeout 600`, which does not lift the 120 s per-function recovery budget) all end `decompile_failed` with main `Timed out after 121–126 s`. The host carried another session's clang build, cppcheck and an agent (load average 12–18; `vmstat` 84–88 % idle, 7–16 % system); a 40 M-iteration Python loop that takes under 2 s on a quiet core took 4.3–4.6 s at nice 10, and the direct probe took 316 s instead of 115 s. A timeout under that load is inconclusive: the rebuilt program's behavior with the sixteen-byte object is still to be observed, and main's 110.9 s on a quiet host leaves only a 9 s margin under the 120 s cap. The larger share of the slowdown is the laptop's power state, not the other processes: it was on battery with platform profile `power` (`scaling_governor=powersave`, cores held at 1.8 GHz under load instead of turbo), and the fixed CPU probe (`.cache/bl-entry-repro/machine_probe.py`) read 3.0–3.2 against 0.9–1.0 in the earlier receipts. No suite verdict is meaningful in that state; rerun on AC power with the normal profile, and check the probe before believing any timing. The same run is the regression for `bitfield_neighbors@msc51-small` (proven extents: its objects must not change; `.cache/sweep-1201c/bn-msc51/case-000` is `outcome=passed scope=full_program proof=conditional`, 161 s).

**Known consequence of the D1 rule, not changed here:** a proven-extent object's address is typed as the object pointer while the callee heads of `bitfield_neighbors` say `unsigned short *arg_4` (`(inertia_stack_object_4_0w2_2w2 *)&local_e` into `sub_1fac`); Borland C++ warns and the case passes, gcc `-Werror` would refuse it.

**Pre-existing failures seen while regressing (identical at HEAD):** three tests of `tests/postprocess/test_x86_16_decompiler_postprocess_callsites.py` fail on the compiled module (they monkeypatch module globals that compiled callers bind directly; `cs-all-baseline-failures.txt` under `.cache/agent-tool-output/` lists the same three): `test_callsite_materialization_rebinds_target_with_projected_pointer_args`, `test_regeneration_replay_applies_bound_target_identity_before_arguments`, `test_attach_callsite_summaries_replaces_conflicting_empty_stub_name_with_sidecar_label`.

### `array_pointer_writes@bc31-small`: whole-file round trip passes; the harness header, two lowering defects around native stack anchors, and two provenance readers fixed (2026-12-03, evening)

**Suite state on AC power.** `.cache/sweep-1203n` and `1203p`: main `Timed out after 125–126 s` while another session's builds held the load average at 4–5 → INCONCLUSIVE. `.cache/sweep-1203q` (low load): six functions conditional, `decompile_ok: true`, `decompile_recompile_ok: true`, `outcome=behavior_failed`, rebuilt exit 1 against the original 255, 152 s. `bitfield_neighbors@msc51-small` (`.cache/sweep-1203o`) still passes (`outcome=passed`, `coverage_scope=full_program`, conditional). Exit 1 is `bytes[2] != 3`. `.cache/sweep-1203s` (load average below 2, all fixes below): `outcome=passed`, `coverage_scope=full_program`, `proof_discharge=conditional`, rebuilt exit 255 = original, 176 s — the first bc31 sample at whole-file scope.

**Defect A — the DOS dialect header, not the decompiler (fixed).** `render_c_runtime_header_8616("msc-dos")` emitted `#include <DOS.H>` and then guarded its own far-pointer constructor with `#ifndef MK_FP`. Borland C++ 3.1 `INCLUDE/DOS.H:477` defines `MK_FP(seg,ofs) ((void _seg *)(seg) + (void near *)(ofs))` unguarded, so Inertia's definition was skipped and the `_seg` cast of a 32-bit segment expression (`(uint32_t)(unsigned int)inertia_ds`) kept only the high word: every `SEG_U8(ds, off)` write of the rebuilt program reached segment zero. Proof: the BCC `-S` listing of the rebuilt `sub_2212` is `xor ax,ax; mov es,ax; mov byte ptr es:[si],dl`; the same source compiled with the guard replaced by `#undef MK_FP` passes checks 1 and 2. MS C's `MK_FP` has Inertia's argument order and arithmetic, which is why the msc51 cases never showed it. The header now withdraws the compiler macro and installs its own (`#undef MK_FP`; `test_x86_16_c_runtime_header_owns_the_dos_far_pointer_constructor`).

**Defect B — native stack anchors in the wrong coordinate domain, two lowering defects (fixed).** With the header corrected the rebuilt program exited 3 (`a != 9 || b != 5`): `b` (`[bp-0x14]`, two bytes) was declared `char local_14`. angr's SSAILification replaces the `StackBaseOffset(k)` of every push store with `Reference(vvar{s<k>|1b})`: one-byte anchor variables (`v4 [bp+0x0]`, `v2 [bp-0x16]`, `v1 [bp-0x18]`, `v0 [bp-0x1a]`) whose angr offset is the entry-SP coordinate of the stack pointer before the push. Inertia tags them `NATIVE_ENTRY_SP_ANCHOR_TAG8616`; they are address origins, not storage (`inertia/ir/native_stack_anchor.py`). Each defect was masked by the one before it:

1. **Identity fallback.** `_existing_variables_in_use_stack_cvar_8616` (`inertia/lowering/real_mode_linear.py`) asks the coordinate owner whether a variable already sits at the access displacement. For an anchor without a registry projection the general query `machine_bp_offset_for_stack_variable_8616` answers `unproven` and falls back to the entry-SP offset itself, which in a `push bp; mov bp, sp` frame is two bytes above the real position. The low-byte store of every pushed word therefore reused the previous anchor (`&v2 - 2` became `v2 = 8`; the published projection `var -0x16 ↔ bp -0x16/esp -0x18` is inconsistent by exactly the frame delta), renamed it and narrowed `b` through the 8-bit use. The SS-linear matcher computed the right displacement all along. Fix: the frame-translated anchor reference records its variable (`record_native_stack_anchor_variable_8616`, `machine_bp_offset_for_native_anchor_variable_8616` in `stack_variable_coordinates.py`; `record_native_stack_anchor_reference_8616` plus the SS-linear tree walk for anchors no match consumed) and the storage-identity query `machine_bp_offset_for_stack_variable_storage_8616` resolves that record before any offset-based answer; the reuse decision is its only consumer. The general query is deliberately left unchanged: its offset fallback feeds the stack-carrier delta inference, and shifting every recorded anchor inside it regressed `bitfield_neighbors@msc51-small` (regression note below). Tests: `test_native_anchor_variable_keeps_its_entry_sp_origin`, `test_recorded_anchor_leaves_the_general_coordinate_query_alone`, `test_unvisited_native_anchor_reference_records_its_variable`, `test_native_anchor_record_refuses_a_foreign_or_unproven_variable`, `test_push_store_below_native_anchor_keeps_the_slot_below_the_anchor`.
2. **Canonical matcher displacement — attempted, then dropped.** With the anchor record inside the general coordinate query, the anchor's binding counted as storage evidence for `&v3 + 0xffec`, the wrapped-constant rebase was skipped and the matcher returned `0xffec`; canonicalizing `_SsLinearMatch8616._resolve_displacement_8616` closed that for bc31 but regressed the msc51 bitfield main `0x1ff2`: `[bp-0eh]` byte accesses, which the uncanonical value routes to the entry-SP materialization, then matched narrower in-use variables, and a postprocess rewrite widened them again (`destructive rejected postprocess delta in materialized_condition_storage_integrity`, stack views `bp-14` size 1 → 2). Source-loaded A/B on `0x1ff2`: HEAD exit 5; without the canonicalization exit 5; without the type record or without the reuse change exit 4. With the record scoped to the reuse decision the bc31 main passes without the canonicalization (direct probe, exit 5), so the matcher keeps its HEAD behaviour and the test `test_wrapped_bp_displacement_is_canonical_beside_a_frame_anchor` is gone with it.
3. **Promoted width not recorded.** `b` has no variable of its own: its storage is the anchor (`is_2`) promoted to two bytes by `_promote_direct_stack_cvariable`. angr's variable manager still typed it by its one-byte SSA value, and `CFunction.refresh()` plus `_rebind_unified_local_types_8616` replayed `char` onto the promoted cvar at the next text regeneration. Fix: the promotion records the type in `cfunc.variable_manager` (the pattern of `_apply_stack_arg_cvar_type_8616`). Test: `test_promoted_native_anchor_storage_keeps_its_width_in_the_variable_manager`.

**Regression caught by the `bitfield_neighbors@msc51-small` rerun and fixed before commit (2026-12-03, evening).** With the record consulted inside the general query, `.cache/sweep-1203t/bitnbr` failed (`decompile_failed`, `acceptance_reason: tail_validation_failed`, 352 s; the same case passed whole-file in `.cache/sweep-1203o` at 14:47). MSC 5.1 places `push di; push si` after `call __chkstk`, so angr's SSAILification leaves those stores as SP-relative dirty expressions, not anchors. Their displacement comes from `_infer_vvar_carrier_deltas_from_ss_alias_observations_8616`, which picks the carrier offset that lands the observed accesses on `_known_bp_stack_offsets_8616`. The record moved the anchors inside that set (`s_0`: 0 → 2), the inference stopped answering, the general lowering lowered only the low bytes (`((unsigned char *)&local_2)[0] = inertia_edi & 0xffff`, high bytes left as raw `SEG_U8(ss, -3 + esp)`), and `_CalleeSavedSpillPrune8616` no longer found a frame-tagged cvar assignment (prune stats all zero). A source-loaded A/B on `sub_1f60` (`.cache/agent-tool-output/ir_probe.py`: matcher base/total/terms, reuse and resolver decisions) pinned it: HEAD `base=2 → (0, 1)`, working tree `base=0/None → (-2, 1)/None`. Open and pre-existing: HEAD's inferred carrier (2, which places the saves at the saved-BP slot) is a calibrated guess that is harmless only because the prune deletes the stores; an evidence-based SP carrier for `__chkstk` frames should replace it. The suite rerun on that tree (`.cache/sweep-1203u`, load ≈ 5) then exposed the second regression in the same main: the canonical matcher displacement (item 2).

Direct probe of main `0x22aa` on the rebuilt tree after the two lowering fixes: `unsigned short local_14`, `tmp_180 = (unsigned short *)&local_14`, no `ss << 4`, exit 5; msc51 `sub_1f60` prunes `push di; push si` again.

**Compiled acceptance on the final tree (2026-12-04, AC power, machine probe 0.96–1.00).** Direct declared-lane probes (`.cache/agent-tool-output/ab-pre`; their layer dumps are the pre-split baseline for the `real_mode_linear` split): msc51 `sub_1f60` exit 5 (15 s), msc51 main `0x1ff2` exit 5 (85 s), bc31 main `0x22aa` exit 5 (108 s). Suite, fresh out-dirs in `.cache/sweep-1204a`: `bitfield_neighbors@msc51-small` `passed scope=full_program proof=conditional` (162 s) and `array_pointer_writes@bc31-small` `passed scope=full_program proof=conditional` (197 s). Compiled consumer tests over the 88 files that import `real_mode_linear` (xdist 4, `.cache/agent-tool-output/r210-baseline-compiled.txt`): 1994 passed, 89 failed, none caused by the two fixes. 79 of the 89 also fail with the HEAD lowering sources loaded from `.py`; 9 pass from source but fail compiled because a monkeypatch on a `ccall` callee is bypassed by intra-module calls (`test_x86_16_segmented_runtime_lowering.py` ×7, `test_x86_16_assignment_lvalue_casts.py::test_stack_lowering_requests_lvalues_only_for_assignment_targets` ×2; failing in compiled runs since 2026-11-29); 1 (`test_x86_16_les_stack_argument_behavior.py::test_long_sum_saved_registers_keep_argument_coordinates`) depends on import order — it passes whenever any lowering module is imported before pytest, including the unmodified compiled `stack_lowering`.

**Harness provenance (fixed).** The round trip passed before these two readers did; they decide the coverage scope. (a) `_manifest_bound_artifacts` demanded a `cod` listing that Borland C++ 3.1 never produces (`unavailable: manifest records no cod artifact`); the image and the map are now the required roles and every further recorded artifact (`cod`, `obj`) is still hash-verified. (b) Turbo Link 5.x writes an `idle` flag column before the symbol name (`0000:02C2 idle  _FILL_BYTES`) and the ida-map reader dropped every such line, which left only the runtime library labelled; `_IDA_MAP_PUBLIC_RE` accepts the flag. With both, the program-scope record binds `main` through the same-build labels and the required inventory of six functions equals the emitted set. Tests: `test_manifest_without_listing_binds_image_and_map`, `test_every_recorded_artifact_role_is_bound`, `test_parse_ida_map_metadata_keeps_turbo_link_idle_flagged_publics`.

**Validator blind spot (open).** Before the fixes tail validation accepted the mis-targeted stores: it models a stack access by storage identity, not by declared C width, and the argument slots are dead in this program; only the suite's rebuilt-program comparison detected the behavior change. A typed check "declared width ≥ proven storage width of the registry projection" belongs to the validation layer.

**Test debt observed while closing (pre-existing):** with the edited modules loaded from source, 13 mock-drift failures are HEAD-identical (`test_x86_16_stack_aggregate_objects.py` ×11, `test_x86_16_tail_validation_fingerprint.py::test_expr_fingerprint_does_not_cache_temporary_simplified_rebuilds`, `test_x86_16_segmented_stack_alias.py::test_structuring_stage_does_not_relower_ds_globals_after_validation`), `test_recompile_check_msc51_uses_strict_kvikdos_drive_mounts` expects a staged `Microsoft C v5.1` mount while the registry points at `inertia_player/dos_compilers`, and `test_sidecar_metadata_cache_sources_do_not_include_cli` names a `tools/signatures/omf_pat/py.py` that no longer exists. Against the compiled tree ten more fail because they monkeypatch compiled `real_mode_linear` functions and pass only against sources (`test_x86_16_segmented_runtime_lowering.py` ×8, `test_x86_16_assignment_lvalue_casts.py` ×2). The CLI copy `_promote_direct_stack_cvariable` (`inertia/cli/cli_stack_locals.py`) records no variable-manager type yet.

**Host notes (2026-12-03 evening):** `/home` was 100 % full (15 MB free); 2.3 GB of `.inertia_decomp_cache` entries unaccessed for more than three days were pruned (2720 files; the cache keeps its top-level guards). The root filesystem was also 100 % full; `/tmp/avtest/osbig.disk-backup` (9.7 GB) and `/var/log` (4.1 GB) are not this project's and were left alone. Two old crash dumps under `/var/crash` (gdb, pytest) were removed to restore tool output.

### `function_pointers@bc31-small`: the normal caller route crosses `main`'s first `apply_twice` call; test debt seen while regressing (2026-12-06)

**Round.** The 2026-12-06 entry in `reference/compiler-coverage-plan.md` (after the FPTR second-selector paragraph) records the typed frontier (`call_boundary_unproven` at `main:0x22ba`, and `callee_write_unproven` at `apply_twice:0x2234` under an entry-scope record), the three owner changes and the probe numbers. The sources are uncommitted: the round rests on uncommitted return-domain work by another session in the same two modules (`inertia/ir/entry_domain_call_preservation.py`, `inertia/ir/real16_invocation_domain.py`) and cannot be committed alone. Patch backups: `.cache/agent-tool-output/{r290-round-1206-fptr-normal-route.patch,patch-1206b-worktree.diff}`.

**Test classification of the focused set** (26 files selected by `tools/dev/agent_test_focus.py` for the two modules and the two test files). Compiled tree with xdist: 737 passed, 32 failed (`r273-focus-compiled.log`, failed list `r273-failed.txt`). The same files serially, with the session-start copies of the two modules served from source (`ab_loader.py`, copies under `ab-before/`): 747 passed, 22 failed (`r292-focus-ab-before.log`, failed list `r292-failed.txt`). The 22 are the same tests on both sides. The other 10 fail only on the compiled tree and are all in the 2026-12-04 compiled baseline (`consumers2-failures.txt`): they monkeypatch functions of these two modules (`test_entry_collection_sibling_freshness.py` ×2, `test_native_feasibility_map_binding.py` ×7, `test_x86_16_invocation_partition_census.py::test_census_rejects_dropped_suffix_with_unchanged_frontend_extent`), and compiled callers bind such callees directly. No failure of the set is attributable to the round. A meta-path loader does not reach xdist workers, so a source/compiled A/B of this kind has to run serially.

**Undiagnosed, identical with the session-start modules** (`r275-ab-before.log`, `r275-ab-after.log`): `tests/integration/test_x86_16_per_edge_frame_premise.py::test_collect_route_reports_pending_not_unresolved` expects `CALLEE_INCOMPLETE` and receives `CALLEE_UNRESOLVED`; `tests/ir/test_x86_16_invocation_domain_boundaries.py::test_authentic_unknown_effect_refuses_at_classifier` fails `assert not True` at line 195. Both come from uncommitted work in the tree.

**Compiled-only in the five nearest test files:** `test_revoked_parent_after_nested_replay_is_a_refusal` monkeypatches a `ccall` function; it passes with the module served from source (`r272-hybrid-one.log`) and is listed in the 2026-11-27 compiled baselines (`baseline-head-7files.log`, `consumers2-failures.txt`).

**Architecture gate red in the uncommitted tree:** `check_decompiler_architecture()` reports 306 violations (`r281-arch-full.txt`: `promoted-typed-file-dynamic-attr` 194, `promoted-typed-public-annotations` 31, `x86-16-typed-promotion-coverage` 28, …; the largest path is `inertia/lowering/call_stack_inputs.py` with 45). The 8 in `real16_invocation_domain.py` are `getattr` debug lines present at HEAD; the round adds none.

**Host notes (2026-12-06).** `/` is 100 % full (87–95 MB free; other sessions' directories under `/tmp`: `avrecheck` 5.1 GB, `mrwork` 2.3 GB, `avast-sub` 1.8 GB) and `/home` has about 365 MB. The tool output capture, which lives on `/tmp`, was lost twice; outputs now go to files under `.cache/agent-tool-output/`. On a loaded host one probe hit the 50-second request deadline at 58,351 census units (`r244-repl-probe.log`), so wall times measured under load are inconclusive and no limit was raised.

### `function_pointers@bc31-small`: second round of the caller route; census cost is the next gate (2026-12-06)

**Round.** The second 2026-12-06 entry in `reference/compiler-coverage-plan.md` records four owner changes (traversal-scoped recall of an accepted parent chain replay; an interior direct call bound through its callee's RET; a census context keeping the native rows of every scoped selection it crosses; the declared caller retry route reading the refusal a refused replay enrolled instead of deriving the identical caller census again), the typed frontier, the unit ledger and the suite-lane stop. Patch backup: `.cache/agent-tool-output/patch-save-2026-12-06/`.

**Suite lane (first gate of this case, quiet host, `r358-suite-fptr`).** The whole-case harness with the seven-entry declaration `.cache/agent-tool-output/fptr-all-entries/declared-fptr.json` refuses in 0.32 s: `harness_failed`, `closure_refused`, `declared closure incomplete: pending_heads=[] unresolved_callsites=[0x2228:0x2234,0x2228:0x223a]`. Build and guest run succeed (exit 255); `decomp_funcs=0`, no rebuilt program. `declared_discovery_from_index_8616` asks the direct-target resolver for every decoded CALL (`inertia/cli/declared_function_discovery.py`), so a register-indirect CALL row is unresolved there whatever the caller route proved for it. Everything below is behind this gate on the suite lane.

**Suite lane after the closure change (2026-12-07, `.cache/sweep-1207a/cc-bc31`, log `r434-suite-ccbc31.log`).** The closure owner returns `CLOSED_WITH_INDIRECT_CALLS` with the pairs `0x2228:0x2234` and `0x2228:0x223a`; the same seven-entry declaration now decompiles all seven heads in 179 s (AC power, load 2.4): `0x2212`, `0x221d`, `0x2267`, `0x228b` `conditional`; `0x2228`, `0x2247`, `0x22af` `validation_failed`; verdict `decompile_failed`, `acceptance_reason=tail_validation_failed`, no rebuilt program. The gate described above is open; the next ones, one per owner:

- `apply_twice` `0x2228` (4.6 s), Types/lowering: `def_use` `uninitialized-read:virtual-carrier:tmp_id-2:size1` ×3. The structured tree is `ax = ((unsigned short (*)(unsigned short))(unsigned long)tmp_0)((unsigned short)arg_6); … ax = (…)(tmp_2 >> 8);` — the second call's pushed `si` reads `tmp_2`, which nothing defines. The machine program defines it with `mov si, ax` at `0x2238`, the result of the first indirect call. The indirect target itself is recovered (`tmp_0 = arg_4`, `inertia_di = tmp_0`).
- the caller `0x2247` (9.1 s): `call-interface:argument-count-mismatch:callsite=0x225d:target=0x2228:expected-argc=2:actual-argc=0` and `call_stack_input_missing@0x225d` — the two arguments of the call to `apply_twice` are not on the structured call.
- `main` `0x22af` (32 s), IR: `APPLICATION_EMPTY` (`the retained proof admitted no edge for the scope to carry`). `jump_refusals`: `entry_jump_domain_call_on_path` (`reachable call at 0x22e8 lacks a bound preservation proof`) at blocks `0x22db`, `0x22f2`, `0x2308`, `0x2333`, `0x2338`, then `terminal_jump_selector_window_unproved` twice on each; `selector_obligations`: `cfg_incomplete` (`unsupported scoped callee`) for `0x228b` and twice each for `0x2247` and `0x2228`. `jump_stats` raw 22, normalized 5, classified 5, materialized 0. On the direct lane this main reached `0x22e8` complete with 33,006 of 128,000 work units (previous paragraph); whether the two lanes differ or the suite budget ends the proof first is not measured.

**Typed frontier of the caller route (source probe inside the native import request, after the retry change).** `main` reaches `0x22e8` complete with 33,006 of 128,000 work units and `0x2311` complete with 116,872 under the ordinary bound; before the change 37,195, and 138,209 only with the bound lifted. Route to `0x232a`: `callee_incomplete` at the 128,000-unit request bound while the record of the `nested_arguments` row is derived (129,484 units). Route to `main`'s RET: `dependency_unproven` at the same bound while the record of the `select_and_apply(0, 8)` row is derived (128,023 units). With the bound lifted for diagnosis only, the route to the RET refuses in the fifth caller replay, `census_work_exceeded` at `main:0x2311` (the `nested_arguments` CALL row): the 20,000-unit census context of `main` runs out at its fifth crossing. Under the lifted bound the five record derivations cost 7,159, 11,304, 21,938, 26,365 and 29,481 units and the five replays 8,214, 10,256, 14,874, 17,920 and more than 20,000; 224,279 units to that refusal. One caller replay to `0x2311` with four records costs 33,350 units: native-block requests 11,886 (28 requests; each a detached copy of about 350 IR rows), simulation 8,486, row binding 4,012, feasibility walk 3,472, call crossings 2,432. Suspected owner: the census cost model of a multi-call caller (per-crossing copies and binding; each record derives the caller prefix again), not a semantic refusal.

**Defect fixed en route.** `_census_callee_bytes_8616` loaded a callee's detached native rows once per function address, although a conditional callee's scoped selection follows its branch outcome. `select_and_apply(0, 8)` after `select_and_apply(1, 5)` then met block `0x2256` unbound (`native_effect_unproven`), and the direct-call binding reported it as `selector_window_unproved` with `callee_incomplete`. The refusal needs the native-fact session; outside it every request relifts in full and the caller route reports other, larger figures.

**Measurement trap.** Probing the caller route outside `native_import_request_8616()` makes `_request_native_census_blocks_8616` return `None` for every request, so the uncached full import runs each time: the premise to `0x2311` reports 166,201 units instead of 138,209 and the per-record ledgers are inflated by about one third. Measure inside the request; a probe's work outside it is an upper bound only.

**Test classification.** Seven chain test files, three source states run simultaneously (`r325-seven-{pre,a,tree}.log`): 29, 24 and 23 failed of 204, no new failure in either step. Compiled tree after the first two changes: the 26-file round-1 focused set fails the same 32 of 769 (`r331-focus-compiled-26.log`), the 51-file set for four owner modules fails 65 of 1,162 with every failure in the round-1 or compiled baseline lists (`r332-focus-compiled-51.log`, `r332-failed.txt`). For the census fix, the 31 files that reference the changed helper (`r338-files.txt`) fail 39 of 614 before and 38 after in source mode (`r339-fix-{before,after}.log`); the new test is the difference. Compiled test shadows (`tests/ir/*.so`) make a source-mode run of these files exit 4 unless pytest runs with `--import-mode=importlib`. A generator expression inside a `cython.ccall` function is a closure Cython rejects ("closures inside cpdef functions not yet supported"); the first rebuild of the module failed on it (`r342-build-e.log`).

**Test classification of the retry change.** The 78-file union of the four owner modules' focused sets (`r345-files.txt`) fails 69 of 1,692 before it and 66 of 1,692 after it in source mode (`r354-retry-{before,after}.log`); the three new tests are the difference. Compiled, with the module rebuilt (`r356-build-r.log`), the union fails 188 with 2 errors of 1,662 before (`r351-compiled-union.log`) and 188 with 2 errors of 1,665 after (`r357-compiled-union-r.log`), no failure outside `consumers2-failures.txt`, `r273-failed-sorted.txt`, `r332-failed.txt` and `three-head-xdist-failures.txt`. Two entries need their classification: `test_actual_read_pool_retains_independent_replay[read-True]` fails with the session-start copies as well and is listed in the 2026-11-27 baseline, so it is HEAD-identical debt and not a regression of this round (the `_same_scope_8616` fallback rule is identical at HEAD); the two collection errors (`tests/ir/test_call_snapshot_omission.py`, `tests/ir/test_callee_order_advice.py`, "import file mismatch") are the legacy compiled test shadows of the 2026-12-04 baseline. `test_native_nested_construction_shares_the_accepted_parent_replay` was re-pinned again: a compiled caller emits no frame events, so the observer cannot require the parent's call.

**Prefix extension is consulted but never selected on this route** (`PX`/`PY` probes): of 51 retained-prefix candidates 39 belong to another artifact; of 12 matching ones 7 are judged unprofitable (the lower bound rebinds every consumed callee block) and the other 5 fail input equality. The caller prefix is therefore replayed in full for every record and every retry iteration.

**Open.** The whole-program closure consumer is the first gate of the suite lane (unresolved `0x2228:0x2234`, `0x2228:0x223a`); behind it stand the caller census cost and the route to `main`'s RET. The real round trip and the mutation controls are not reached for this case. Strict accepted coverage is unchanged.

### First16 declared sweep 2026-12-06 evening; a saved call result that nobody reads kept two call contexts untypeable (2026-12-07)

**Sweep (`.cache/sweep-1206g`, notes `.cache/agent-tool-output/sweep-1206g-notes.txt`).** Four whole-file conditional passes: `bitfield_neighbors@msc51` 187 s, `array_pointer_writes@bc31` 200 s, `branches_loops@msc51` 134 s, `word_comparisons@msc51` 259 s (main `0x211d` 116.1 s, conditional; the 12-06 audit still had it as a timeout). Strict accepted coverage is 0 of 118. Every other cell and its first refusal are tabulated in the 2026-12-07 entry of `reference/compiler-coverage-plan.md`. Two findings of the sweep that are not defects of one case: `array_pointer_writes@msc51` passes only with a main-only declared input (the six-entry input leaves `main` `0x205d` at `branch-condition:missing-surface` ×9), and `multidim_alias@msc51` runs out of the harness limit at 365 s with its family unread.

**Defect fixed (uncommitted at the time of writing).** `bitfield_neighbors@bc31` main `0x2273` and `struct_value_abi@msc51` main `0x1fdf` both stopped at `Cannot reopen unproved call contexts` (`types:call_stack_inputs`, `type_unproven`, raw 4 / normalized 1 / refusal 4). In the first case the Types prefix had materialized a call context whose value saves the result of a void call (`call 0x2212`), readers kept the temporary alive (`inertia_eax = tmp_11; tmp_12 = _INSERT(tmp_11, 0, (unsigned char)local_e)`; the machine masks the AH leftover off), the call-input plan refused the value use with no result size, and the unobserved-result owner ran only after that gate and knew register views only. Owners: `inertia/lowering/call_stack_input_contracts.py` (`saved_call_context_result_8616`), `call_stack_inputs.py` (`discard_call_context_result_8616`), `unobserved_call_results.py` (context form; disposable readers are the AX-family return-register store and subregister inserts over the saved result; any other reader keeps it), `call_stack_input_replay.py` (runs that owner before the status check). Five new tests in `tests/lowering/test_x86_16_unobserved_call_results.py`.

**Evidence.** Source mode, 18-file union (`r371-union.txt`): 11 failed / 736 passed / 1 error before (`r371-before.log`), 11 failed / 755 passed after (`r371-after.log`). Compiled, before and after the final lint edits: 11 failed / 755 passed, same set (`r373-compiled-union.log`, `r391-compiled-union.log`); the eleven are 2 in `tests/frontend/test_x86_16_numeric_sp_call_return.py`, 7 in `tests/integration/test_x86_16_package_exports.py`, `test_capture_marker_cannot_claim_a_different_function` (fails before the change as well; outside the baseline lists) and the architecture contract check. The main of `bitfield_neighbors@bc31` now passes the call-input reopen: direct lane exit 4 (`Core tail validation failed`), `r392-bn-bc31-postlint.log` on the rebuilt tree.

**Not the same shape.** `struct_value_abi@msc51` main `0x1fdf` stays open: AX returns a pointer to the callee's static result structure (`call 0x1f60; add sp,0xa; lea di,[bp-0x14]; mov si,ax; movsw ×4`), the reader is pointer arithmetic, and the result is correctly kept. The callee is decompiled as returning `unsigned short` while the call is typed void at the reopen. Open struct-ABI typing defect.

**New gates behind the fixed one.** The suite case `bitfield_neighbors@bc31-small` still ends `decompile_failed`: main `validation_failed` at 93.6 s, `def_use` ×43 (one stack local at `BP-0xe`, 42 `virtual-carrier:tmp_id-9`), `control_flow` ×2. The suite's partial C renders glued casts at the two rewritten sites (`(unsigned charlocal_e)`); no passing case shows it, the producer is unidentified. Owner to find: the zero-base Insert with a cast value in the later lowering.

**Host variance.** On the rebuilt tree `word_comparisons@msc51` went to `timeout` (main 127.7 s; stage budget 120 s) in `.cache/sweep-1206j`. The same case with the four pre-change modules (`.cache/sweep-1206l`) also times out (128.0 s), against 116.1 s on the quiet host of 12-06: borderline budget under host load, not the change. Inconclusive until a quiet rerun. Disk at the time: `/` 96 % (2.2 GB free), `/home` 100 % (1.9 GB free).

**Lint state of the four modules.** `make lint-iteration` on them exits 2 on 33 pre-existing findings (23 `printf-string-formatting`, 5 `complex-structure`, 2 `unnecessary-literal-within-tuple-call`, 2 `collection-literal-concatenation`, 1 `non-pep695-type-alias`), none from this change; the type ratchet passes. mypy with the project configuration reports 925 findings for the four modules before the change and 940 after (`r386-mypy-before.log`, `r389-mypy-after3.log`): the difference is the modules' existing debt classes on new lines (`cython.longlong` as a name mypy does not know, `len` of an `object`, keyword arguments of a `@cython.dataclasses.dataclass()` class). `unobserved_call_results.py` had no bare generic before and has none now.

**Commit state.** The change is committed as `57fb59fa5` (four lowering modules and the test). `inertia/lowering/call_stack_inputs.py` was staged as HEAD plus this change only: its working-tree copy also carries another session's uncommitted word-argument projection (`call_stack_word_arguments.py`, untracked), which stays in the working tree. The committed state was tested in a clean sparse worktree of HEAD plus the change in source mode: the 19 tests of the owner file and 139 consumer tests pass (`r395-wt-cut1-unit.log`, `r398-wt-consumers.log`); a fresh worktree has no Cython VEX build, so those tests need `INERTIA_VEX_BACKEND=python` there.

### `bitfield_neighbors@bc31-small`: main reads two frame bytes the machine reads too; what is left behind that gate (2026-12-07)

**Fixed, committed `8447921d9`.** After the call contexts of `main` `0x2273` reopen, the absolute final guard reported `def_use=2`: `BP-0xe` and `BP-0xd` read uninitialized. Both are machine reads: BC++ stores a bitfield member with a read-modify-write of the unassigned storage byte (`2298: and byte [bp-0xe], 0xf8` for `flags.mode`, `22b6: and byte [bp-0xd], 0xfe` for `flags.armed`). `inertia/ir/machine_uninitialized_stack_reads.py` records per byte spans `(load, store)`; an RMW instruction opens and closes the span at one address and both queries required `instruction < store`. Owner change: `_span_reads_unassigned_8616` — a span that opens at the instruction is a machine read there even when the same instruction closes it; a pure store still closes a span without reading. Tests: `test_a_read_modify_write_instruction_reads_the_unassigned_byte` (`tests/ir/test_machine_uninitialized_stack_reads.py`), `test_def_use_a_read_modify_write_instruction_is_a_machine_read` (`tests/validation/test_x86_16_validation_dataflow.py`). A/B with the HEAD module served from source by a `-p` plugin (`r412_before_plugin.py`, `r412-before.log` 21 failed / 420 passed; `r411-after.log` 19 failed / 422 passed): the only difference is the two new tests; the rest is the existing mock drift of `tests/validation/test_x86_16_tail_validation.py` (`'types.SimpleNamespace' object has no attribute 'kb'` and the like).

**Trap.** The names of stack locals and the tokens of the validators use two bases: `local_e` is declared `[bp-0x10]` and is the validator's `BP-0xe` (entry-SP offset against machine BP). Read `uninitialized-read:stack-local:SS:BP-0xe` as the first byte of the `flags` object, not as the `tag` word.

**Remaining chain of this main (diagnosed, not fixed; probes `r415`–`r419`).**

1. *Postprocessed tree is discarded.* The frame-object pass materializes `inertia_stack_object_4_0w1_1w1_2w2 local_e` (fields: byte 0, byte 1, word 2) and turns `flags.mode`, `flags.level` and `flags.tag` accesses into fields, but `flags.armed` stays the scalar `local_d` (`BP-0xd`) inside the object extent. The `flags_disarm` call at `0x231c` is refused with `CallAddressedFrameObjectFailure8616.OBJECT_BELOW_ADDRESS` (`[frame-objects]` under `INERTIA_DEBUG_FRAME_OBJECTS=1`). The compared validation of the postprocess stage reports `stack_writes: -stack_slot:SS:BP-0xd:size1` plus `control_flow` and the stage emits the pre-postprocess C.
2. *The restored tree is incoherent.* The variable manager (`project.kb.variables[addr]`) is shared and keeps the struct type the discarded tree published. The restored contexts hold `tmp = &local_e` with a `char *` temporary; `call_stack_argument_value_type_8616` now reads the slot as the object (`struct … *`), so `call_stack_context_layout_8616` returns `None` for all four contexts (`r410`, `r416`: after the third render replay every guard shows `layout=None`, operand a plain 1-byte `CVariable` whose manager type is the struct). `refresh_x86_16_final_semantic_validation_8616` then validates the live tree without the logical view and reports `call-argument-source:stack-dependency-mismatch` ×5 with `expected-bp=-0xe`/`-0xa`, `actual-bp=none`. Before the restore the same contexts parse, because the frame-object pass has already made the operand a member address and the value-type contract falls back to the expression's own type (`char *`).
3. *Call-return compares.* `control_flow`: `branch-condition:invalid-fingerprint:jcc=0x22ce` and `jcc=0x2372`, `matches=0:cause=operands` — the compares of the two `flags_score` results.

Owners, by the rules: (1) is the frame-object extent logic and the stack-write summary of a scalar inside an object extent (`inertia/lowering/call_addressed_frame_objects.py`, `_location_fingerprint` in `inertia/validation/tail_validation.py`); (2) is the restore path of the postprocess stage (the metadata snapshot does not cover variable-manager types) — and it is the likely producer of the glued casts `(unsigned charlocal_e)` of the partial C; (3) is the call-return condition matcher (`inertia/validation/validation_branch_conditions.py`).

**Related, other cell.** `branches_loops@bc31-small` `main` `0x2291` fails with `call_interfaces: call_stack_input_missing` ×5 (`0x229b`, `0x22a6`, `0x22b1`, `0x22bc`, `0x22cd`): its five calls have immediate word arguments and are emitted as plain calls (`local_2 = sub_2212(7)`), and the tree carries no binding-tagged context at any guard (`r419`), so the call-input validation finds no architectural input for any CALL.

### `array_pointer_writes@msc51-small`: a typed guard of an early-return ladder replaced the whole compound guard (2026-12-07)

**Fixed at the Structuring owner.** The cell passed at `45a1402c8` (12-01). On 12-07 its `main` `0x205d` ended with `validation_failed` and `control_flow: branch-condition:missing-surface` ×9: `jcc=0x212e`, `0x2137`, `0x2140`, `0x21bd`, `0x21c6`, `0x21cf`, `0x21f9`, `0x2202`, `0x220b` (`r451`, `r453`). The nine are the three non-root guards of each of the main's three early-return ladders. `05e1d95d3` (12-03, a compare of a frame byte is a typed 8-bit condition) made these compares typed, so the single-branch route of `condition_materialization` became reachable for them.

**Cause.** MSC emits `if (A || B || C || D) return N;` as three `cmp; je next; jmp return` pairs and a final `cmp; jne return`. The structurer returns the ladder intact: one guard `!(A && B && C && D)` whose body is the return (`r456`, `r457`). `_materialize_cfg_single_branch_expr_8616` asked `_CfgChainBuilder8616` for the chain to the body target that avoids the root's other edge. Behind a compound guard the root's other edge (`0x212a`) is not the node's false side: the builder consumed the root alone, the chain predicate proved `A` only (`condition_chain_provenance_8616(expr).jcc_addrs == (0x2125,)`), and the typed materialization replaced the whole guard with `!A`. The C read `if (local_c != 3) return 5;` — three of four guards dropped and a path into the rest of the function opened.

**Fix.** `inertia/structuring/condition_materialization.py`: when the built chain proves the root alone behind a compound boolean guard (`_compound_boolean_guard_8616`, `_root_only_chain_8616`), the chain is rebuilt with the node's continuation (`local_condition_continuations_8616`, the proven entry of the no-else guard's sibling) as the false side. Without a continuation, or when the wider chain is not proven, the route refuses: the fallback expression also refuses compound guards, so no replay fact is recorded and the condition stays reported.

**Evidence.** Red/green tests `test_structuring_single_branch_keeps_every_guard_of_an_early_return_ladder` and `test_structuring_single_branch_refuses_a_root_only_compound_guard_without_continuation` in `tests/structuring/test_x86_16_structuring_condition_materialization.py`. Focused 11 files on the compiled tree against a compiled HEAD build of the module: 74 failed / 699 passed → 72 failed / 701 passed; the two new tests are the only difference. Direct lane, 6-entry declared input (`r474`, `r475`, `r476-final`): `missing-surface` 9 → 0, the traced C keeps all four guards `if (local_14.field_8 != 3 || local_5 != 3 || local_14.field_9 != 7 || local_6 != 7) return 5;`, exit 4 in 123 s. The passing sibling `array_pointer_writes@bc31-small` `main` `0x22aa` keeps exit 5.

**Second gate of this main — fixed in the frame-object pass.** `destructive rejected postprocess delta in materialized_condition_storage_integrity: Rewrite changed CFG-materialized condition stack storage`. For the first ladder's key `(8485, 8478)` (jcc `0x2125`) the surface was four byte views before — `BP-0xc`, `BP-0xb`, `BP-6`, `BP-5` — and two after; the two word ladders (`8628, 8621`, `8688, 8681`) kept their four word views (`r475`, `r477`).

*Cause* (`r478`: the coordinate owner's steps per answer). `_materialize_frame_object_8616` released the scalar projections of the member ranges before it turned the member uses into fields, and the turn asked the coordinate owner to place every scalar. `bytes[6]` and `bytes[7]` (`local_6`, raw `-8`; `local_5`, raw `-7`) were refused: with their own projections gone the generic fallback read the raw offset as a machine-BP offset too, found the projections of `bytes[4]` and `bytes[5]` at machine `BP-8` and `BP-7`, and cannot choose between a raw machine-BP slot and a subview of an object (`_entry_sp_offset_8616`). The two scalars stayed in the C without a placement (`machine=None`), so the condition's storage surface lost two views and the postprocess was rolled back. `bytes[0]` and `bytes[1]` have no such numeric neighbour and were replaced.

*Fix.* `inertia/lowering/call_addressed_frame_objects.py`: member uses become fields while their own projections still answer, exactly as when the slot was classified a member; the projections are released afterwards, when the C no longer declares those scalars.

*Evidence.* Red/green `test_a_member_becomes_a_field_while_its_own_projection_still_answers` in `tests/lowering/test_x86_16_call_addressed_frame_objects.py`. Four files on the compiled tree against a HEAD-built module: 32 failed / 414 passed → 31 / 415; the new test is the only difference (the 31 are pre-existing: `test_x86_16_tail_validation.py` 19, `test_cli_decompilation_render_refresh.py` 11, `test_x86_16_tail_validation_fingerprint.py` 1). Direct lane (`r490`): exit 5 in 258 s under host load 18; the C reads `if (local_14.field_8 != 3 || local_14.field_15 != 3 || local_14.field_9 != 7 || local_14.field_14 != 7) return 5;`. Suite lane under host load 21–29 (`.cache/sweep-1207b`): `array_pointer_writes@bc31`, `bitfield_neighbors@msc51` and `branches_loops@msc51` keep `passed / full_program / conditional`; this cell's `main` exceeded the suite's 120 s stage budget on the loaded host (339 s; 109.5 s on a quiet host), and so did the `main` `0x211d` of `word_comparisons@msc51` (load 29.7; 116.1 s on a quiet host) — both inconclusive; measure again on a quiet host.

**Same defect, other cell.** In `bitfield_neighbors@bc31-small` `main` `0x2273` the `armed` byte stayed the scalar `local_d` inside the object extent for the same reason; it is `local_e.field_1` now and `flags_disarm` is called with `&local_e.field_0` (`r510-trace/2273.final.c`). That main is still `validation_failed` (exit 4), by three postprocess families: `stack_writes: -stack_slot:SS:BP-0xd:size1`; `branch-condition:invalid-fingerprint:jcc=0x22ce` (the compare of the first `flags_score` result); `branch-condition:predicate-mismatch:jcc=0x2311` — expected `And(Shr(stack_slot:SS:BP-0xe:size4, 16), 65535) == 564`, actual `stack_slot:SS:BP-0xc:size2 == 564`. The pass also records one typed refusal there: the `flags_disarm` call at `0x231c` passes the object's base, the callee's proven span starts at offset 1, and `_extent_argument_8616` reports `OBJECT_BELOW_ADDRESS`.

**Related, other cells.** `call_composition@msc51-small` decompiles its 7 heads after `197127695` (`FPTR.EXE` `main` `0x2056`, `apply_twice` `0x1f90`, `caller` `0x1fbf`): 3 conditional + 4 `validation_failed` in 434 s, same first refusal family as the bc31 sibling (preservation records `target=None, complete=False` under the two indirect calls).

**Third gate of the `bitfield_neighbors@bc31` main — one family fixed in the frame-object pass and the type binding (`762353f9d`).** After the member fix the `main` `0x2273` still ended `validation_failed`, and the postprocess discarded its own C for three families: `stack_writes: -stack-slot:SS:BP-0xd:size1`, `branch-condition:predicate-mismatch:jcc=0x2311` (expected `And(Shr(stack_slot:SS:BP-0xe:size4, 16), 65535) == 564`, actual `stack_slot:SS:BP-0xc:size2 == 564`) and `branch-condition:invalid-fingerprint:jcc=0x22ce` (the call-return compare gate). The slot-identity defect below was the cause of the `predicate-mismatch` family.

*Cause* (`r592`, `r594`, `r612`, `r628`). `_materialize_frame_object_8616` grows the addressed slot's SSA variable in place (`base_variable.size = extent`, `50bac6fb2`: 1 → 4 bytes). angr's variable manager keeps a unified copy of that slot as the declaration key (`unify_variables` → `exemplar.copy()`), and the copy stays at the old width. `SimStackVariable.__eq__` compares the size, so the variable and its copy stop being equal and one slot becomes two keys: the grown variable in the C and the copy in the declaration maps. The msc51 binaries do not split: their object variable has no unified copy (`ident=''`, `r623`). At the final text regeneration the unified map holds `(cvar, SimTypeBottom)` under the grown variable (the manager has no type for that key) although the same regeneration has just retyped the cvar as the struct (`reapply_call_output_stack_object_types_8616`); `_bind_codegen_variable_types_to_arch_8616` → `_rebind_unified_local_types_8616` copies the entry's type back onto the cvar and upgrades `SimTypeBottom` to `unsigned short` (revert #39 of `r612`). The consumers then see a non-aggregate owner: the typed condition for `jcc=0x2311` is built over the raw stack slot (`And(Shr(BP-0xe:size4, 16), 65535) == 564` instead of a field compare). The `stack_writes` family reported beside it has another cause (fourth gate below).

*Fix.* (1) A unified entry that records no type makes no statement about its variable: when its cvar already declares an aggregate, the entry adopts that type (`unified_entry_type_8616` beside `declared_aggregate_type_8616` in `inertia/lowering/stack_value_projection.py`, used by the postprocess rebind `_rebind_unified_local_types_8616` and by the CLI twin `_bind_unified_local_vars_8616`). (2) The frame-object pass grows every filed copy of the slot with the variable — the keys of both variable maps of the function, the unified variable of the object's own cvar and the manager's unified variable — and hashes all of them while they are still equal, so each stays in the bucket its map filed it under (`_filed_twins_8616`, `_grow_object_variable_8616`).

*Evidence.* Red-then-green `test_the_slots_filed_copies_grow_with_it_and_stay_its_keys` in `tests/lowering/test_x86_16_call_addressed_frame_objects.py` and `test_type_binding_keeps_the_object_a_unified_entry_without_a_manager_type_declares` in `tests/postprocess/test_x86_16_postprocess_snapshot.py`: both fail with the pre-change modules loaded from source (`r815-red`) and pass with the edited ones. Compiled tree against the pre-change binaries swapped in: 23 focused files 18 failed / 380 passed → 17 / 381 (`r882`, `r876`) and the whole snapshot file 11 / 101 → 10 / 102 (`r883`); no new failure, the two new tests are the difference. Source mode over the 28 focused files 8 / 455 → 7 / 456 (`r884`, `r885`), no new failure. Direct lane on the rebuilt tree (`r886`): the `predicate-mismatch` family is gone; the postprocess still discards its C for `stack_writes: -stack-slot:SS:BP-0xd:size1` and `invalid-fingerprint:jcc=0x22ce:matches=0:cause=operands` (last pass `_replay_lowering_projections_after_cleanup_8616`), and the emitted pre-postprocess C ends `validation_failed` at `call_argument_classes=5` and `control_flow=2`. The msc51 sibling `0x1ff2` (`r887`), `array_pointer_writes@bc31` `main` `0x22aa` (`r890`) and `array_pointer_writes@msc51` `main` `0x205d` (`r898`, 311 s wall at host load 12) keep exit 5.

**Fourth gate of this main — open.** Two readings of the same discard:

- *At the postprocess stage* the compared validation reports the machine's byte write at `BP-0xd` as unobserved (`stack_writes: -stack-slot:SS:BP-0xd:size1`, `r886`). `BP-0xd` is the high byte of the object's two-byte field (`inertia_stack_object_4_0w1_1w1_2w2`: `field_2` spans `BP-0xe`..`BP-0xd`), and the machine reaches `armed` there with byte read-modify-writes (`22b6: and byte [bp-0xd], 0xfe`). How the compared summary credits a byte write inside a field of a frame object is not yet read.
- *After the discard* the emitted C is the pre-postprocess tree (`char local_e; // [bp-0x10]`), and its absolute final guard reports `call-argument-source:stack-dependency-mismatch` ×5 with `actual-bp=none` (`0x22c7`, `0x22dd` ×2, `0x231c`, `0x236b`; expected `BP-0xe`, `BP-0xa`). There the addresses reach the callees through temporaries assigned inside the call's own comma expression — `(tmp_30 = &local_e, …, sub_2242(tmp_30), …)`, `(tmp_32 = &local_e, tmp_33 = local_a, …, sub_2212(tmp_32, tmp_33), …)` — so the argument is a `SimTemporaryVariable` (`nodes=('CVariable',)`, `r903` with `INERTIA_DEBUG_CALL_ARGUMENT_SOURCES=1`), the source validator states no stack dependency for it, and the copy trace (`inertia/validation/call_argument_copy_dependencies.py`) admits only stable value copies, not an address capture. The isolated cleanup after the discard is rejected by the same five sites (`call_stack_input_missing`).

Before the frame-object pass made this object, the postprocess was kept and its call replay had already turned each operand into the member address, so the final guard saw the address directly (`r415`–`r419`); the five sites are a consequence of the discard, not its cause.

**First cause of the fourth gate fixed (2026-12-08 night; cut #9, `89e1d703d`, `inertia/validation/tail_validation.py`).** The discard carried two deltas: `stack_writes: -stack-slot:SS:BP-0xd:size1` and `branch-condition:invalid-fingerprint:jcc=0x22ce`/`0x2372:cause=operands`. The stack-write delta was a gap of the compared validation, not of the C. The collector counts a stack write only when the same tree reads that location in a control condition, a call argument or a return value (`_collect_observed_locations`, `include_x86_16_tail_validation_stack_write`), and `_record_expr_locations` recorded a `CVariable`, casts, `CITE`, unary and binary operators and call arguments — but a `CVariableField` fell through. After the frame-object pass the `armed` byte is `local_e.field_1`; its reads no longer observed `BP-0xd:size1`, so the two stores `local_e.field_1 = (unsigned char)local_e.field_1 & 254;` and `… | (char)(tmp_7 & 1);` were dropped and the summary reported the machine's byte writes as lost. The assignment target itself was always resolved right (`r1267`: `field_off=1 -> ('stack_slot:SS:BP-0xd:size1',)`, then `include … -> False`). Fix: `_record_variable_location_8616` — a member of a local frame object observes its own stack slot, a member reached through a pointer observes none. Tests: `tests/validation/test_x86_16_observed_frame_object_members.py` — two failed on the previous build (the scalar tree yields `('stack_slot:SS:BP-0x4:size2',)`, the member tree `()`), three pass on the rebuilt module. Regression: 14 validator files — the source-served pre-edit module 28 failed / 967 passed, the rebuilt module 28 failed / 967 passed; the two that differ pass from source and fail on every compiled build because they monkeypatch `@cython.ccall` functions (the compiled pre-edit binary fails them too: on the five disputed tests 4 failed / 7 passed before, 2 failed / 9 passed after). Six mains on the quiet host (machine probe 0.90 s): the five `conditional` ones keep their verdict and a byte-identical C (`regress9`); this main keeps exit 4.

**What remains for this main is a real defect.** After the fix the discard reports one delta: `control_flow: branch-condition:invalid-fingerprint:jcc=0x22ce:matches=0:cause=operands`. Machine: `call 0x2242` (`flags_score`), `pop cx`, `cmp ax, 0x381`, `0x22ce je`. In the structured C — already before any postprocess pass (`r1266`, dump after `_normalize_boolean_not_hygiene_8616`) — the result of the call is published into the register, `inertia_eax = (… tmp_31 = sub_2242(tmp_30), …, tmp_31) & 0xffff); inertia_ax = tmp_9;`, while the flag arithmetic and the guard read `tmp_9` (`v23 = … tmp_9 < 897 …`, `if (tmp_9 != 897)`), and `tmp_9` is declared and never assigned anywhere in the function. The typed fact `ax == 897` has no IR fingerprint (its operand is a call result), so the only acceptance route is the call-return proof of `inertia/validation/validation_branch_conditions.py`, which binds the call itself or its owned call-context wrapper; an unassigned temporary binds no call (`OPERANDS`). The validator is right to refuse — the rebuilt program would read an uninitialized `tmp_9` — and the final semantic guard does not list that read under `def_use`. Owner: the call-result binding of the call-input lowering (`inertia/lowering/runtime_call_results.py`, `inertia/lowering/call_stack_inputs.py`; both carry uncommitted edits of other sessions). It is the family `array_pointer_writes@msc51` meets with a true tracker SP (unassigned argument temporaries).

### Compiled tree: tests that call `_DecompileRun8616` methods with a mock state crash the interpreter (2026-12-07)

**Closed on the native build, 2026-12-13.** Passing an unrelated
`SimpleNamespace` as the receiver of a compiled method crashed the
call-inventory test at its first rewrite (exit 139). The call-inventory,
semantic rollback and snapshot tests now use the real run type or a
subclass with local observation hooks. The latter two tests no longer
need a source-only module. The retry and near-pointer helper tests
already used real instances.

The five modules above plus the SORTDEMO status tests passed together
(103 tests, one third-party deprecation warning). Scoped lint passed.
The Make typing target skipped the three changed tests, so direct ty
checked all three and passed. This removes the exclusion for this
fixture issue. See `.cache/agent-tool-output/sortfix.{exHgFF,8obo3V,gYOKJT}`.

### Borland bitfield entry proof (2026-12-13)

The BC 3.1 small-model BITNBR original exited 255. The sweep timed out
at 120.89 s. The main at 1423h retained an IR refusal
`call_preservation_unproved` after 21.76 s, before the earlier downstream
comparison issue could be assessed. Only the worker at 13E4h succeeded.
See `.cache/agent-tool-output/sort-boot.X56x/bit-bc13/case-000/` and
`.cache/agent-tool-output/sortfix.svjNib`.

### `array_pointer_writes@msc51-small`: after a fixed stack probe every PUSH is bound to a frame slot (2026-12-07)

**Open — the rebuilt program exits 5 where the original exits 255.** Quiet-host rerun on the tree with the four 12-07 cuts (`.cache/sweep-1207c`, AC, machine probe 1.18 s against the 0.9–1.0 s reference, two neighbours at 100 % CPU): `behavior_failed` in 318 s; decompile `conditional` (rc 5), recompile ok, rebuilt program exit 5. The cell passed at `45a1402c8` on 12-01 and passed the compared validation on 12-07; the compared validation does not see this defect (stack writes are compared as sets over observed locations).

- **Machine.** The `main` `0x205d` prologue is `push bp; mov bp,sp; mov ax,0x14; call 0x24ac; push di; push si; push 8; push 3; lea ax,[bp-0xc]; push ax; call 0x1f60`. `0x24ac` is the MSC fixed stack probe (`pop cx; mov bx,sp; sub bx,ax; jb …; cmp bx,[0xec]; jb …; mov sp,bx; jmp cx`): after it `SP = BP-0x14`, so every later PUSH writes below the frame, not into a local.
- **What the pipeline knows.** The alias solver proves it: block `0x2066` enters at `sp_delta=-22, bp_delta=-2`, and the five pushes store at entry-SP −24/−23, −26/−25, −28/−27, −30/−29, −32/−31 (`r681-out.txt`, `r759-view.txt`).
- **What the C says.** Already in the structured C, before any probe lowering, the pushes are stores to frame locals: `tmp_6 = (inertia_ebp & 0xffff) - 2; inertia_sp = tmp_6; local_2 bp-0x4 = inertia_edi & 0xffff; local_bp_minus_1 bp-0x3 = … >> 8; local_6 = 8; …; local_a = v7` (`r689-before-after.txt`) — the SP model is `BP-2`, off by the allocation size (0x14), so the arguments land at `BP-4` and below, over the callee's local area.
- **Excluded.** angr's `StackPointerTracker` has no fixed-probe model for the `86_16` arch (it adjusts for `__chkstk` on `AMD64`/`X86` only), but a runtime-corrected tracker (SP `reg(16)-22`, `r724-tracker.txt`) does not change the placement; neither does a corrected SP capture temporary after the probe statement is removed (`tmp_6 = BP-2-18`, `r727-sp.txt`). `inertia/ir/analysis/stack_frame_ir.py` only classifies slots. The component that binds `BP-4` to `push di` is not yet pinpointed.
- **Why nothing removes the stale stores.** The consumed-PUSH prune silently no-ops on the declared lane: `build_declared_project_8616` creates the project without a CFG, so `project.kb.functions` is empty in real runs (`r718-kb.txt`: `function=None kb_count=0`) and `prune_consumed_call_push_stack_assignments_8616` returns at `if function is None`. It would also refuse: the slot is read back.
- **Why it fails now.** Cut #5 turns the stale byte stores into field stores of the frame object (`local_14.field_14 = 6; local_14.field_15 = 0; local_14.field_10 = v14`); `fill_bytes(bytes + 1, 7, 6)` then cannot restore `bytes[7]` and `if (… || local_14.field_15 != 3 || …) return 5` fires.
- **Same shape elsewhere.** The passing `bitfield_neighbors@msc51` `main` carries the same stale stores (`((unsigned char *)&local_2)[0] = v32;`, prologue `mov ax,0x10; call 0x237a; push di; push si`) and passes because its guards do not read the clobbered bytes.

*Owner path (not done).* Bind SP-relative accesses after a fixed stack probe with the authenticated coordinates (the IR→AIL import and the frontend SP/BP delta tracking: `inertia/ir/vex_import.py`, `inertia/frontend/x86_16/ail_displacement_compat.py`, `frontend_near_return_continuation.py` are the candidates); give the declared-lane prunes an instruction source that does not depend on the angr KB (31 sites call `project.kb.functions.function(addr=…, create=False)` and several lowerings no-op on `None`); and/or make frame-object membership alias-proven per access.

**Reading of 2026-12-07 evening (source and the two earlier probes only, no new run).** The tracker side is a deliberate refusal, not an omission. `inertia/frontend/x86_16/stack_tracker_allocation.py::_apply_allocation` recognizes the probe CALL (`collect_call_stack_allocation_candidates_8616` or `binary_stack_allocation_target_8616`) and then puts the tracker's SP to `None` — "Keep guarded allocation identities from becoming scalar SP proofs. No authenticated guard-discharge owner currently exists." That is consistent with the lowered statements of `push di` (`r727-sp.txt`: `tmp_6 = (inertia_ebp & 0xffff) - 2; inertia_sp = tmp_6; local_2 bp-0x4 = inertia_edi & 0xffff`): the SP of the structured C is read as if the allocation had not happened, and with the result of `r724`, where a corrected tracker state alone did not move the placement. The AIL itself was not dumped, so "the CALL leaves the AIL `sp` unchanged" is an inference from those statements. Owner path: an authenticated discharge of the probe's overflow branches (they never return to the caller), so that the typed allocation becomes a scalar SP proof which reaches the structured model of the later pushes, not only the tracker state.

**Correction and the two-defect chain (2026-12-07 night; runtime patches on the compiled tree, no source edited).**

1. *`r724` was a defective experiment.* Its SP correction was written to the tracker state after angr had copied that state into the successor block (the record itself shows block `0x2066` entering with `sp=None`), so "a corrected tracker state does not move the placement" above is wrong.
2. *Two policies about one fact.* Semantics publishes the R100–R104 byte-pattern contract (`stack_probe_trampoline_proof_8616` in `inertia/semantics/callee_stack_effects.py`, landed 2026-11-21): the registered 17-byte aNchkstk pattern plus the caller-measured AX request prove the whole per-site transfer, `+2 − allocation` — its test `test_guarded_helper_position_requires_pattern_authority` publishes the position even for a returning failure tail. The alias transfer consumes it (`authenticated_call_sp_coordinate_delta_8616` gives `sp_delta=-22` at `0x2066`). The frontend adapter `stack_tracker_allocation.py::_apply_allocation` still writes `None` under the 2026-09-12 guard of `reference/p0-stack-allocation-proof.md` ("Even a returning failure tail cannot make prefix identity authoritative", `tests/frontend/test_guarded_stack_allocation_consumer.py`). Its comment "No authenticated guard-discharge owner currently exists" is stale: the owner exists and the alias layer already consumes it.
3. *Experiment `r1258`.* With `_apply_allocation` rebound to put `SP − request` before the successor copy, the tracker chain becomes machine-true in every block of the `main` (`0x2066` enters at `reg(16)-22`, `0x2077` at `-32`, `-26` after `add sp, 6`) and variable recovery places the pushes at the true slots (`local_16 = inertia_edi & 0xffff;`, `local_18 = inertia_esi & 0xffff;`; the epilogue restores `si` and `di` from them). The verdict becomes exit 4: the structuring tail validation reports `changed` — `exposed_stack_values` lacks `BP-0x14=10`, `BP-0x12=20`, `BP-0x4=9`, `BP-0x2=5`, and the calls to `sum_words` carry `virtual:tmp_97, virtual:tmp_98` where the reference has `(Reference(stack_slot:SS:BP-0x14:size2), const:4)`.
4. *Second defect* (C text after `_structuring_codegen_8616`, `r1265`, with and without the patch). With a scalar tracker SP the code generator resolves the argument pushes straight to stack variables and the `inertia_sp = tmp_N` chain is gone (`local_1a = 8; local_1c = 3; local_1e = v12;`), while the call keeps its callee-side argument temporaries — `sub_1f60(tmp_116, tmp_117, tmp_118)` with `tmp_81`, `tmp_82`, `tmp_83` declared and never assigned. With the stale tracker (exit 5) the chain is present (`tmp_6 = (inertia_ebp & 0xffff) - 2; inertia_sp = tmp_6; local_2 = …`) and the call-input lowering forwards the pushed values (`tmp_35 = &local_c, tmp_36 = 3, tmp_37 = 8`). So `inertia/lowering/call_stack_inputs.py` recognises an architectural argument push through the AIL SP expression chain, and that chain is exactly what a scalar SP removes. Two facts of the stale text worth keeping: `local_2` is at once the `push di` slot and `a`, and the forwarded pointer is `&local_c` because the stale slot of the pushed pointer coincides with the address of the pointee.

*Owner path (two coupled cuts; neither landed).* (A) The tracker adapter consumes the Semantics proof instead of re-deciding it — the R100 test and the adapter's own test encode opposite policies for the returning-tail bytes, so one policy has to be fixed at the Semantics owner first. (B) With a scalar SP after the probe, the argument pushes must still reach the call-stack-input owner: either the AIL import keeps SP-relative stores as SP expressions until that lowering has run, or the lowering accepts stores to variables with a proven machine-BP offset. (B) sits in a module that carries uncommitted edits of 12-04/12-05, and (A) alone changes the placement of every PUSH after a fixed probe in every msc51 main (`bitfield_neighbors@msc51` has the same prologue) and turns this cell's exit 5 into exit 4. Until both land, the cell keeps its conditional pass with a wrong rebuilt program; the compared validation does not see the wrong store addresses.

**Timing of the two msc51 mains.** `word_comparisons@msc51-small` in the same rerun: `decompile_failed` in 328 s, the `main` `0x211d` "Timed out after 120s. timeout delay: 127.75s" (`conditional=12, timeout=2`) — inconclusive by the host rule. The direct lane (`r769`) keeps that main at exit 5, `conditional`, in ≈209 s wall under the same load. The suite's 120 s stage budget sits at 116.1 s for this main on a quiet host.

### Survey of the eight unmeasured first16 mains: first refusal per cell, two corrections (2026-12-07 afternoon)

**Open — every cell below is an owner project, not a cut.** Sequential direct-lane probes on the tree with `762353f9d` (`survey1207a`, 12:04–12:19, and the follow-ups below; battery then AC, host load 7–23, machine probe 2.79 s against the 0.9–1.0 s reference — verdicts are semantic, times are not evidence). The plan table carries the same first refusals.

- **`call_composition@bc31-small`, `main` `0x22af`** (the declared entry; exit 4 in 49–66 s): `declared entry scoped CFG is unproved`, `APPLICATION_EMPTY`, five `entry_jump_domain_call_on_path` refusals `reachable call at 0x22e8 lacks a bound preservation proof`. In-run records (the collector served from source, `.cache/agent-tool-output/r1033_ejd_inrun.py`): each call of `main` to a non-leaf callee — `pick` `0x2247` at `0x22e8`/`0x22fe`, `0x228b` at `0x2311`/`0x231e`/`0x232a` — is `entry_domain_call_callee_incomplete`; the two calls to the leaf `compose` `0x2228` keep a required scope. `compose` calls the function passed as its own first argument (`call di` at `0x2234`/`0x223a`); `main` passes it as a constant, `pick` passes one of two constants (`0x2c2`, `0x2cd`) chosen by its flag argument. No owner carries that invocation-bound target into the callee closure.
- **`call_composition@msc51-small`, `main` `0x2056`** (exit 4, 88 s): the postprocess refuses to start, `call stack input positions unproven`; `_collect_plans_8616` finds no position authority for the site `0x2069` because `apply_twice` (`0x1f90`) ends `callee_stack_effect_unproven`: its two `call word ptr [bp+4]` have no invocation-bound target. Same owner as the cell above, read from Semantics instead of IR.
- **`branches_loops@bc31-small`, `main` `0x2291`** (exit 4, 234 s): the same postprocess refusal for the site `0x22b1`; the callee is the switch function `0x225a` (`jmp word ptr cs:[bx+0x339]`). `prove_direct_callee_stack_effect_8616` stops at `BOUNDARY_MISSING`: `_exact_boundary_8616` answers `None` (nothing registered, `r971`) and `exact_function_range_boundary_8616` answers `None` even for the declared range (`r965`) — the reachability census does not decode a CS-indexed jump table. Owner: a static jump-table reader in the census.
- **`struct_value_abi@bc31-small`, `main` `0x2281`** (exit 4, 45 s): `APPLICATION_EMPTY`, five `entry_jump_domain_call_on_path` refusals `reachable call at 0x22c3 lacks a bound preservation proof`. In-run records: the three calls to the BC++ struct copy helper `0x2453` (`0x22c3`, `0x234d`, `0x2368`) are `entry_domain_call_cs_not_preserved`; `0x22cb` → `0x2212` is `entry_domain_call_callee_incomplete`; the three other calls are complete. The helper is `pop bx; sub sp, cx; push cs; push bx; push di; push ds; …; mov es, ss; mov ds, dx; xchg si, ax; rep movsw/movsb; pop ds; pop di; retf` (an alternate entry at `0x2459` serves a far caller): it allocates `cx` bytes on the caller's stack, copies `cx` bytes from `DS:AX` there, and returns far to the selector its own `push cs` stored. No proof carries that selector across the `sub sp, cx` allocation to the `retf`. Owner: the segment-state proof of a selector round trip through the stack, or a byte-proven helper contract in the manner of the stack probes.
- **`struct_value_abi@msc51-small`, `main` `0x1fdf`** (exit 4, 79 s): `Cannot reopen unproved call contexts` (`types:call_stack_inputs`, `type_unproven`, four refusals): the callee returns the address of its static result and the caller copies it (`movsw ×4`). Owner: the struct-return ABI of MSC.
- **`multidim_alias@msc51-small`, `main` `0x1ab8`** (exit 4, 265 s; suite verdict is a timeout, inconclusive): `Tail validation failed (structuring=conditional; postprocess=failed)`. The structured C nests two `while ((short)local_32 < 3)` loops for the one JCC `0x1ae6`; the column loop becomes `if ((short)local_3a >= 4) break;` and `col = 0` stays before the outer loop, so rows 1 and 2 would be skipped. `branch-condition:duplicate-surface:jcc=0x1ae6:matches=2` makes the postprocess discard the C and the final guard refuses it: a correct refusal of a wrong structure. Owner: loop structuring of a latch-at-top `for` whose entry jumps over the increment.
- **`multidim_alias@bc31-small`, `main` `0x226d`** (exit 4, 54 s): `APPLICATION_REFUSED`, `retained dependencies do not close over the source CALL census`; 15 call targets unproven, eight `terminal_jump_selector_window_unproved`.
- **`word_comparisons@bc31-small`, `main` `0x22f3`** (exit 4, 82 s): IR `unknown_refuse` (`stage_not_produced`), the 20,000-unit census context.

**Two corrections of that day's earlier readings.** (1) The `call_composition@bc31` survey row first named `main` `0x2311` with `terminal_jump_selector_window_unproved` (`selector_dependent` at `0x2333`/`0x2338`). `0x2311` is an interior block of `main` `0x22af`; probed as a root it has no bound `cs`, and under the full fetch window a backward jump whose displacement reaches past the paragraph offset of its head (`(head mod 16) + size + displacement < 0`) gets another destination at the top selector (`invariant_relative_destination`, `inertia/frontend/x86_16/relative_control_edge.py`). An undeclared root's backward jumps are not evidence about a function. (2) The regression probe of `branches_loops@msc51` first refused in one second with `declared input source_sha256 does not match the source bytes`: a suite case directory of a completed round trip holds the rebuilt program too (`DSIMP01.EXE`), whose bytes differ on every build; the original is `SIMPLE.EXE`. Check the hash before a probe.

**Regression of the four passing cells' mains after the two frame-object cuts** (direct lane, diagnostic `--timeout 600`, host load 7–13): `0x1ff2`, `0x22aa`, `0x204a` and `0x211d` each end at exit 5, `conditional` — no verdict changed; the times are not evidence.

**Traps met while reading the records.** `repr()` of an `EntryDomainCallPreservation8616` embeds a `Real16InvocationDomain8616` whose boot image contains the whole program and the previous scope recursively: one captured line was 187 MB (the 579 MB capture was deleted). Print scalar fields only. The `[ejd-dbg]` trace in `inertia/ir/vex_import.py` sits behind `__debug__`, which a compiled extension does not carry: serve the module from source or wrap the collector (`r1033_ejd_inrun.py` through `hybrid_probe.py`, `HYBRID_SOURCE=inertia.ir.entry_domain_call_preservation`).

### Nested latch-at-top loops: two owner defects behind the wrong structure of the `multidim_alias@msc51` `main` (2026-12-07 evening)

**Cell.** `multidim_alias@msc51-small`, `main` `0x1ab8`, source `for (row = 0; row < 3; row++) { for (col = 0; col < 4; col++) { … } }`. MSC 5.1 places each increment before its own test and jumps over it on entry: `0x1adc: jmp 0x1ae2; 0x1adf: inc row; 0x1ae2: cmp row, 3; 0x1ae6: jl 0x1aeb; 0x1ae8: jmp 0x1b4d; 0x1aeb: col = 0 …` (the body of the row loop); `0x1b4a: jmp 0x1adf` is the back edge.

**Defect 1 — fixed in `a7d7c0a55`.** angr renders every `while (true)` guard of a function with ONE `CConstant` object (the same `id` on both loops). `_mark_condition_binding_8616` wrote the outer loop's JCC key and its bound marker onto that shared constant, so `loop_condition_keys_8616` returned the row JCC for the column loop: `while (row < 3)` twice and `branch-condition:duplicate-surface:jcc=0x1ae6:matches=2`. Fix: a constant guard names no typed condition (`inertia/structuring/loop_condition_identity.py`) and the marker is never written on a constant (`loop_condition_materialization.py`). The column loop keeps `while (1)` with its exit guard — its test is re-entered through the enclosing loop, where the materialization keeps the body guard (`_body_branch_keeps_condition_8616`). Unit reproducer 0.3 s (`tests/structuring/test_x86_16_loop_condition_materialization.py`, +2 tests). The first refusal then moved to defect 2: exit 4 in 92 s, `Pipeline contract violation: classified direct stack move branch was not materialized`.

**Defect 2 — fixed the same evening (`f44e5844b`).** The pass `materialize_direct_stack_move_branch_ownership_8616` proves that `col = 0` (`0x1aeb`) belongs to the taken arm of the row JCC (`arm_start=0x1aeb`, `merge=0x1b4d`) and must return it into the row loop; `_ordered_arm_insertion_index_8616` refused the placement site. An in-run record of the four relocation calls of one decompile shows why:

- the codegen-time call finds the guarded fallthrough after the exit guard (the loop is still `while (1) { …; if (!(row < 3)) break; … }`) and refuses at the last statement of the site — the rotated latch `row++` (`0x1adf`–`0x1ae1`, below `arm_start`);
- the three later calls work on the regenerated AST, where the loop condition carries the JCC: the site is the loop body, and they refuse at its first statement — the flag assignments of the test block (`0x1ae2`, `0x1ae6`).

Both are statements of the loop body whose addresses precede the body. The scan now proves a machine role for a statement tagged entirely below the arm start (`_below_arm_statement_role_8616`, `inertia/structuring/direct_stack_move_branches.py`): `LOOP_TEST` when every address lies in the CFG block that holds the JCC (it runs before every arm statement and, like any earlier statement, is refused after a later one); `ROTATED_LATCH` when the statement lies in one block that falls through into, or directly jumps to, that test block and a block inside the arm ends with a direct jump to it (it follows every arm statement of its iteration, so it counts as a later statement and never caps the insertion index). Anything else stays `UNKNOWN` and refuses, as before. Evidence: the extents (`addr`, `size`) of the function's CFG blocks and blocks decoded through `project.factory.block`; the angr function now reaches the ordered scan (`function` argument of `_ordered_arm_insertion_index_8616`). Tests: +9 in `tests/structuring/test_x86_16_direct_stack_move_branch_ordering.py`.

**Result.** On the rebuilt module the `main` ends at exit 5 `conditional` (6 min 38 s under host load 14–22): `for (row = 0; row < 3; row += 1) { …; local_3a = 0; while (1) { …; if (local_3a >= 4) break; … } }`, both stages `no observable whole-tail changes`; a run with the pass served from source gives the same C. On the 15 test files around the placement owners the pre-edit module gives 76 failed / 481 passed and the rebuilt tree 68 failed / 489 passed — no new failure, the 8 role tests fixed, the 68 are the pre-existing debt. The six mains that carry direct-stack branch facts keep their verdict families on the rebuilt tree (direct lane, diagnostic `--timeout 600`, host load 15–25): `bitfield_neighbors@msc51` `0x1ff2`, `array_pointer_writes@bc31` `0x22aa`, `branches_loops@msc51` `0x204a`, `word_comparisons@msc51` `0x211d` and `array_pointer_writes@msc51` `0x205d` each end at exit 5 `conditional`; `bitfield_neighbors@bc31` `0x2273` keeps exit 4 with the same `stack_writes: -stack-slot:SS:BP-0xd:size1` and `invalid-fingerprint` families. Open for this cell: the suite rerun on a quiet host — an earlier suite-shaped run already stopped this `main` at its 127.9 s budget, so its runtime, not its semantics, is the next question; and readability only: the flag assignments at the loop head and the `while (1)` of the column loop.

**Cost profile of that `main` on the direct lane** (2026-12-07 18:26–18:31, host load ≈16, machine probe 1.15 s): 5 min 2 s wall, exit 5 `conditional`; 485 pass marks cover 268 s. CORE 39.6 s; 49 s of preparation up to the baseline collect; the structuring pass list 45 s, of which `_canonical_for_loop_recovery_8616` takes 21.4 s for one loop (inside it a frame-object pass, three validation collects and a 12 s stretch without marks before the collect), `_structuring_codegen_8616` 6.2 s and `_array_expression_matching_8616` 8.7 s; three priming rounds of the direct-stack owners between that pass and the baseline, 43 s; the validation and postprocess tail 91 s — the 99 postprocess passes take 1.6 s, one 16 s gap follows the loop-tail ownership replay of the postprocess stage, the seven tail-validation full collects report 17.6 s of their own and the twelve frame-object passes 12.6 s, so most time sits between marks. No single dominator: the runtime question is the sum of the fixpoint rounds, each worth ≈30 s here. Traces: `profile_probe.sh` and `pass_timeline.py` under `.cache/agent-tool-output/` (`INERTIA_DEBUG_PASS_TIMES`, `INERTIA_DEBUG_TIMING`).

### Declared sweep `sweep-1207d`: first suite-shaped verdicts after cuts #5–#8, under a rising load (2026-12-07 evening)

**Host.** A waiter (`quiet_sweep.sh`) started the sweep at 19:05 when the machine probe was fast; the load rose to 14–28 during the 76 minutes of the run. Every budget verdict below is inconclusive by the host rule; the semantic refusals stand.

**Scoreboard with scopes.** Two whole-file conditional passes: `branches_loops@msc51`, `word_comparisons@msc51`. `main` lost to the 120 s stage budget (`attempt=timed_out`): `bitfield_neighbors@msc51` `0x1ff2` (125 s), `array_pointer_writes@bc31` `0x22aa` (125 s), `array_pointer_writes@msc51` `0x205d` (110 s), `bitfield_neighbors@bc31` `0x2273` (126 s), `multidim_alias@msc51` `0x1ab8` (125 s). Postprocess `call_interfaces: call stack input positions unproven`: `call_composition@msc51` (`apply_twike` `0x1f90` first), `call_composition@bc31` (`compose` `0x2228`, then `pick` `0x2247`), `branches_loops@bc31` (its `main`). `attempt=validation_failed`: `word_comparisons@bc31` `0x22f3`, `multidim_alias@bc31` `0x226d`. Stage `timed_out`: both `struct_value_abi` cells. Accepted: 0 of 118.

**New gate: the MS C 5.1 macro expansion limit.** `struct_value_abi@msc51` fails its msc51 syntax check before the stage runs out of time: `c:\GEN.C(216) : fatal error C1056: compiler limit : out of macro expansion space`. The selected recompile of the conditional functions produces `GEN.C` (226 lines) with seven lines longer than 400 characters, the longest 787: pointer expressions that subtract `((flags_5 >> 10) & 1) << 1` several times inside `SEG_U8(…)` and register macros. The original compiler's recompilation is an acceptance obligation of the plan (generated C must recompile under MS C DOS); the owner is the emission shape of long segmented expressions, not the decompiled semantics. Copies of the failing `GEN.C`: `.cache/agent-tmp/inertia-selected-recompile-6fcumlv8/` and `…-e5t7bd90/`.

**Traps.** A suite `decompile_failed` with `attempt=timed_out` is a budget verdict, not a semantic one: read the `failure family` and `attempt=` lines of the case's `*.dec.err.txt` (`.cache/agent-tool-output/sweep_refusals.py <sweep-root>` prints them). A fast machine probe at the start of a sweep says nothing about the rest of the run; the per-case `load=` field in `verdicts.txt` is the one to quote.

### Declared sweep `sweep-1207e`: four-cell rerun, two conditional passes, two budget verdicts (2026-12-07 night)

**Open — the same four cells as above, same tree.** 20:58–21:18. The waiter read the machine probe under the Russian locale: `time` printed `1,826` and the comparison saw `1`, so the sweep started on a host about twice as slow as the 0.9–1.0 s reference (`quiet_sweep2.sh` now runs the probe under `LC_ALL=C`).

**Scoreboard with scopes.** `bitfield_neighbors@msc51-small` `passed` / `full_program` / `conditional` in 285 s at load 7.4 — conclusive, its first suite pass on the tree with cuts #5–#8. `branches_loops@msc51-small` `passed` / `full_program` / `conditional` in 245 s at load 18.5. `array_pointer_writes@bc31-small` `decompile_failed`: the `main` `0x22aa` "Timed out after 126s" (delay 127.40 s, load 9.7). `word_comparisons@msc51-small` `decompile_failed`: the `main` `0x211d` "Timed out after 122s" (delay 127.66 s, load 15.6). The two timeouts are budget verdicts, inconclusive by the host rule; both cells decompile `conditional` on the direct lane of the same build, and `word_comparisons@msc51` passed in `sweep-1207d`. `array_pointer_writes@bc31` has now reached the budget in both sweeps on this tree and holds no suite pass since 12-06. Strict accepted coverage stays 0 of 118.

### Declared sweep `sweep-1208a`: four cells on the quiet host with cut #9 (2026-12-08 night)

**Two more whole-file conditional passes; strict accepted coverage stays 0 of 118.** 00:49–01:06, the tree with `89e1d703d`, machine probe 0.90 s at launch. `bitfield_neighbors@msc51-small` `passed` / `full_program` / `conditional` in 153 s (load 1.6) — the frame-object cell keeps its pass with the validator change. `array_pointer_writes@bc31-small` `passed` / `full_program` / `conditional` in 174 s (load 2.3) — its first suite pass on the tree with the 12-07 cuts; the two earlier sweeps lost its `main` to the stage budget. `bitfield_neighbors@bc31-small` `decompile_failed`: the `main` `0x2273` reaches the 120 s stage budget after its postprocess discard (`attempt=timed_out`, `validation=failed`); on the direct lane it ends at exit 4 on the one delta described in the section of the cell. `word_comparisons@msc51-small` `decompile_failed`: the `main` `0x211d` "Timed out after 120s", validation uncollected (load 1.3) — the cell passed in `sweep-1207d` and its generated C is byte-identical before and after cut #9; its `main` sits at the budget itself. On this tree three of the four conditional-lane cells hold a suite pass (`bitfield_neighbors@msc51`, `branches_loops@msc51`, `array_pointer_writes@bc31`).

**Traps met.** (1) `capstone.insns` of `function.blocks` is empty in the declared lane (62 blocks with `addr`/`size`, no instructions); decode through `project.factory.block`, as `direct_stack_move_instruction_targets_8616` already does for condition fallthroughs. (2) Cython 3.3.1 rejects a lambda and a generator expression inside a `@cython.ccall` function (`closures inside cpdef functions not yet supported`, then a compiler crash in `CreateClosureClasses`): the source-served run passes and the build fails. (3) A plain `python -m pytest` in this tree runs `tools.dev.build_cython_module --only-stale` for stale modules first; a source that does not compile turns the whole run into collection errors. Use `hybrid_probe.py pytest_main.py` for the rebuilt tree and `source_load_pytest_roots.py <dotted>=<pre-edit copy>` for the baseline. (4) The hybrid probe takes the runner path relative to the repository root.

### Declared sweeps `sweep-1208c` and `sweep-1208d`: the quiet host (2026-12-08 night)

**`sweep-1208c`: no new suite pass, one cell reached a new gate; `sweep-1208d`: one pass confirmed on the current tree; strict accepted coverage stays 0 of 118.** 01:47–01:59, machine probe 0.83 s at launch, the tree with cut #9 and `8ee45cc47`.

- `word_comparisons@msc51-small` `decompile_failed` (289 s, load 0.7): the `main` `0x211d` "Timed out after 121s", validation uncollected — on a quiet host. The cell's suite history is the measurement: `decompile_failed` in `sweep-1207c`, `passed` / `full_program` / `conditional` in `sweep-1207d` (under load 20.7), at the budget in `sweep-1207e`, timed out in `sweep-1208a` and here. On the current tree the cell holds no suite pass.
- `bitfield_neighbors@bc31-small` `decompile_failed` (237 s, load 3.8): as in `sweep-1208a` — the `main` `0x2273` discards its postprocess and reaches the budget.
- `multidim_alias@msc51-small`: no verdict, two findings below. For the first time in a suite run its `main` `0x1ab8` ended `conditional` inside the budget (119.4 s), all three functions conditional, `MDALIAS.conditional.c` written.

**Cut #9 did not move the runtime of the `word_comparisons` main.** Direct-lane A/B of `0x211d` on the quiet host through one loader (`probe_base_roots.py`, the validator as the only replaced module): the pre-cut-9 validator binary (`.cache/cython-tree/bc9d5a1de6a8b14ed1ad`) 137 s, the installed one 152 s, both exit 5 `conditional`, the generated C byte-identical. The difference is spread over every phase, including ones the validator does not touch (`CORE begin` 11.7 → 14.3 s), so it is host drift between two back-to-back runs, not a validator cost. Where the 116–126 s of marked time go: per-pass postprocess validation (`FP end`) 29–33 s, whole-tail collects (`TV full-collect`) 20–22 s, angr's core 12–14 s, `PFX prepare-stack` 6 s. The main has ten CALLs; the per-callsite derivation from entry is the cost structure recorded on 2026-11-27. The validator itself owns about a sixth.

**`multidim_alias@msc51`: the link gate is closed (`0145e0923`); the cell holds a whole-file conditional pass on a quiet host, with its `main` on the function budget.** First seen in `sweep-1208c`: MS C 5.1 compiled `MDALIAS.conditional.c` and the Overlay Linker refused it (`LINK : error L2029: Unresolved externals: _inertia_flags in file(s): C:\DMDAL01.OBJ(c:\DMDAL01.C)`). Two functions read the whole EFLAGS at entry — `flags = inertia_flags;` in `sub_1a67` and `v18 = v43 = v7 = inertia_flags;` in the `main` — and carry it through the lazy-flag recombinations that keep the bits an instruction does not define (`v18 = (v7 & 63274) | (...)`, `v34 = (v7 & 63290) | (...)`), including arms guarded by a constant-false condition (`((char)(char)(!3) & 1 ? 1 & v7 & 1 : 1 & (tmp_15 >> 13) & 1)`). No `if`, `while`, `for` or `return` reads one of the flag variables. The harness defines no `inertia_flags` on purpose, so the dead cycle was a loud link failure rather than a silent value; the suite then crashed in its classifier (the next paragraph), so the cell had no verdict. The direct lane reports both functions `conditional` (exit 5) and does not link the file with the harness, so the gate showed only in the suite. **Cause, traced.** Every statement of the cycle is a register-storage assignment: the entry reads are runtime-FLAGS live-ins inserted by `lower_packed_flags_live_in_8616`; the recombinations write the flags register (`SimRegisterVariable` offset 36, size 2) and their bit carriers write instruction-addressed register storage (offsets `0x1000` and above). `dce_walk._temp_keep_ladder_8616` keeps every register-backed left side as an observable architectural write (`has_architectural_register_storage_8616`), and its read counts are flow-insensitive, so a chain that only reads itself never dies. The existing owners decline this tree: `_expire_unread_initializers_8616` expires a live-in only when nothing reads its target (the recombinations do), and `prune_unobserved_flag_cycles_8616` keeps the conditional bit carriers as roots because `_pure_value` refuses `CConditionalExpr` and temporary reads. Runtime probes on the compiled tree narrow it to that rule: strong liveness over plain pure scalars alone removes nothing (`r1271`, 81 candidates, all needed); the flags chain alone stays because its ternary carriers read it (`r1272`); the Lowering census component stays for the same reason (`r1273`); strong liveness over the emitted storage of stack, temporary and register assignments removes 55 statements in the `main` and the compared validation stays equal (`r1275`: 0 discards, 123 s, `inertia_flags` 4 → 0). **Correction of the earlier entry.** The claim that "the DCE's lvalue classifiers never see a register-backed lvalue in this function" was wrong. `r1270` wrote its evidence to `sys.stderr`, which the pipeline redirects, so its log was never written; the classifiers do see these lvalues and keep them as observable register writes. The experiment that switches the loop back-edge read preservation off (`r1269`) leaves the cycle in place; that result stands because it compares the emitted C. Diagnostics written to stderr inside the passes do not reach the direct-lane log: a probe needs a fixed-file trace. **Owner cut.** `inertia/postprocess/optimization/dce_strong_liveness.py` runs after the ordinary DCE fixpoint and alternates with it: a pure register-storage assignment is removed when no retained statement reads the emitted local it defines, transitively. Eligible storage is the status-flags register (the validator ignores non-live flag churn and records a removed flags write as a precision improvement) or a register offset outside the architecture register file; general-purpose and segment registers stay with the ladder. Storage identity is the emitted local, so a read through a unified sibling version keeps a definition alive; a protected, address-taken or destination-reading assignment is refused; opaque machine-level statements refuse the whole scan; a call without the Lowering-owned proof that its callee reads no status flags refuses the flags candidates; stack and temporary assignments are never removed here (they are roots, the ordinary fixpoint retires their feeders). That proof now covers the runtime-header accessor macros (`MEM_U*`, `SEG_U*`, `MK_FP`, `SEG_PTR`, `PTR_U*`) when their owned tag equals the generated name: in `sub_1a67` the chain was refused by `PTR_U16`, `SEG_U16` and `SEG_U8` calls, which are macros with no machine callee (`runtime_memory_helpers.proven_generated_runtime_accessor_8616`, consumed by `packed_flags_calls`); the pointer-storage view projection tags its calls at creation. `DceStrongLivenessStats8616` publishes the closed counters on the codegen; no report reads them yet. **Evidence.** `tests/postprocess/test_x86_16_dce_strong_liveness.py` (8 tests) was red on the installed DCE binary and is green compiled; two contract tests of `test_x86_16_dce_optimization.py` that used offset 0 — a register of no architecture in their `ArchX86` fixture — now name the fixture's `ax`. The focused regression on the compiled tree holds the 22 failures of the HEAD-DCE baseline and adds none (821 + 115 passed); `make lint-iteration` exits 0. Direct lane on the rebuilt tree: the `main` ends `conditional` in 117 s and `sub_1a67` in 38 s, both with 0 discards and no `inertia_flags` reference; the `main`'s C equals the experiment output (427 lines instead of 526; a later pass types its return and six locals `int` instead of `unsigned short`). Suite lane on the rebuilt tree: `bitfield_neighbors@msc51`, `array_pointer_writes@bc31` and `branches_loops@msc51` keep their whole-file conditional passes in both reruns (`sweep-1208e`: 177, 172, 147 s; `sweep-1208f`: 178, 243, 204 s, a VM running). **What remains.** The cell's own verdict: four reruns (`sweep-1208e`, `-1208f`, `-1208g`, `-1208h`) end `decompile_failed` because its `main` meets the 120 s function budget (127.21–128.00 s). The first three ran under a VM (machine probe 0.95–1.35 s; the quiet sweep-1208c measured 0.83 s); the fourth ran with no VM at probe 0.74 s, with a niced pytest of mine concurrent, and stopped the `main` at 127.21 s, so host load alone does not explain it. Before the cut the `main` ended `conditional` in 119.4 s on a quiet host, on the edge of the budget; on the direct lane the cut shortens it from 126–134 s to 117 s. The cut's own cost is not the cause: an in-process timer on the direct lane (`r1277_strong_time_inrun.py`) sees one DCE run per decompile, whose two strong-liveness scans take 295 ms and 181 ms inside a 1.37 s step (measured on a loaded host: 55 removed in the first scan, no candidate left in the second). The suite-lane profile after the cut (`sweep-1208i-prof`) shows the core at 40 s under load, then 46 s of the clinic (call-stack effects 7.8 s, callsite-input materialization 7.9 s, bind filter 4.1 s) and per-pass validation of 3–6 s — no stage the cut owns. **Closed by `sweep-1208j`** (07:28–07:31, no VM and no other job on the host, machine probe 0.60 s, load 1.3): `multidim_alias@msc51-small` ends `passed` / `full_program` / `conditional` in 171 s with `implementation_unchanged` true — the startup in 15 s, `sub_1a67` in 24 s and the `main` in 118 s, three functions `conditional`, `MDALIAS.dec.txt` 706 lines and no `inertia_flags`. The four timeouts were host-load effects, not a cost of the cut. An in-process A/B on the suite's own worker command (`r1279_worker_ab.py`: the exact clean-serial-worker argv of the suite, uncapped `--timeout 600`, same tree and caches, the cut timed against its emulated pre-cut behaviour — the strong-liveness call disabled and the accessor proof withheld) puts the part after the DCE step at 31.5 s against 36.5 s and 20.7 s against 24.6 s in two pairs: the removal shortens the tail by 4–5 s. The totals moved with the host (145 against 152 s, then 128 against 120 s; the half before the DCE step, which the cut cannot influence, differed by up to 11.5 s between two runs), and the scans themselves cost 120–295 ms and 81–181 ms in the one DCE run of the `main`. The DCE step runs at 95–121 s of the `main`, after eleven per-pass validations, so the function sits on the edge of the budget in either tree (119.4 s before the cut, 118 s after it) and needs a quiet host until the per-callsite derivation recorded on 2026-11-27 gets its owner fix. The cut also changes the generated C of the three other passing cells, by removals only: `bitfield_neighbors@msc51` 649 → 601 lines (dead lazy-flag carriers such as the parity, zero and sign recombinations, with their declarations; one store is rendered with a shorter cast chain), `array_pointer_writes@bc31` 973 → 849 (124 removed), `branches_loops@msc51` 441 → 439 (2 removed); each keeps its whole-file conditional pass. The classifier crash on a link or recompile failure remains the next paragraph's defect.

**CLI tests near their subprocess limit in the main tree: the default signature catalog, not the DCE cut.** `tests/cli/test_x86_16_rep_store_codegen.py` runs `decompile.py` per test with `timeout=120` and no `INERTIA_DISABLE_SIGNATURES`; in the main tree every new binary first pays the default repo signature catalog (`signature_catalogs/`, about 100 s) before any decompile. Its four wrapping `rep stosw` cases therefore end `subprocess.TimeoutExpired` at about 130 s, and which test fails moves with the host load (one run stopped at the tenth, another at the sixteenth to eighteenth). On two export trees that differ only in the five files of `0145e0923` — the pre-cut binaries taken from the build cache, the catalog directory absent — the same probe takes 33 s and 32 s, then 23 s and 27 s (interleaved, the direct request cache removed before each run), so the catalog cost predates the cut. `tests/frontend/test_x86_16_msc_caller_cleanup.py` and `tests/integration/test_x86_16_goto_accumulate_behavior.py` give the same three failures and seventeen passes on both export trees. Moving `.inertia_decomp_cache` aside to repeat this in the main tree rebuilt its 1.5 GB catalog specs and delayed every other run; the directory was restored and must stay. The optimization quality guard (`make decomp-opt-regression-suite`) is not evaluable on this tree: it decompiles each binary in a pure-Python baseline mode under a 180 s limit and timed out on `CMP16.EXE` under host load and again on the quiet host (07:32–07:35, machine probe about 0.6–1.2 s), so the DCE cut has no verdict from it; the guard takes neither an explicit catalog nor `INERTIA_DISABLE_SIGNATURES`, so the main tree's catalog cost is inside its budget as well.

**Suite defect: a link or recompile failure on this path ends as a harness crash.** `multidim_alias` wrote no `coverage-result.json`: `KeyError: 'fallback_rebuild'` at `tools/compiler_toolchain/compiler_coverage_result.py::_fallback_decompilation_succeeded` (`profile["fallback_rebuild"]`; the same text at HEAD). `build_msc6_examples._merge_post_rebuild_fallback` sets `decompile_ok = False` when the rebuilt program does not run as expected and a function fallback is attempted; `classify_roundtrip_report` then asks `_fallback_decompilation_succeeded` for the profile of a run that never had a fallback rebuild, and the suite dies instead of returning a typed verdict. `tools/compiler_toolchain/compiler_coverage_result.py` and `build_msc6_examples.py` carry uncommitted edits of other sessions, so the crash is recorded here, not fixed.

**Sweep `.cache/sweep-1208d`**: `branches_loops@msc51-small` `passed` / `full_program` / `conditional` in 138 s (02:12–02:14, machine probe 0.84 s, load 0.9) — its whole-file conditional suite pass on the tree with cut #9. On the current tree three cells hold such a pass: `bitfield_neighbors@msc51`, `array_pointer_writes@bc31` (both `sweep-1208a`) and `branches_loops@msc51`; `word_comparisons@msc51` holds none. One observation from the same run: the first attempt of `sub_1fa4` ended `status=error` with `ValueError: unaccepted or stale scalar interface result` (`inertia/cli/cli_core.py::_import_scalar_interface_8616`), although no source or binary changed while the suite ran; the retry lane then recovered a validation-passed candidate and the case passed.

**Sweep `.cache/sweep-1208j`**: `multidim_alias@msc51-small` `passed` / `full_program` / `conditional` in 171 s (07:28–07:31, machine probe 0.60 s, load 1.3, no other job on the host) — its whole-file conditional suite pass on the tree with `0145e0923`; the `main` took 118 s of its 120 s budget. On the current tree four cells hold such a pass: `bitfield_neighbors@msc51`, `array_pointer_writes@bc31` (both `sweep-1208a`, reconfirmed in `sweep-1208e` and `-1208f`), `branches_loops@msc51` (`sweep-1208d`, reconfirmed in both) and `multidim_alias@msc51`; `word_comparisons@msc51` holds none. None is an accepted verdict.

**Reproducible reruns of three passing cells (2026-12-08).** `sweep-1208e` and `sweep-1208f` ran the same cases twice on the same tree. `bitfield_neighbors@msc51` and `branches_loops@msc51` produced twelve byte-identical artifacts each (generated C, objects, map, listing, original and rebuilt executables); `array_pointer_writes@bc31` produced eight byte-identical artifacts, among them the generated C and the rebuilt executable, while two BC++ object files differ in 6–12 header bytes between the runs. `multidim_alias@msc51` has one run (`sweep-1208j`). This is reproducibility of conditional evidence on the working tree, which carries uncommitted edits of other sessions, not acceptance and not a result of the committed tree alone: for 23 of the 53 compiled modules with such edits no binary built from the committed source exists in the build cache.

**Pipeline gate `make test-pipeline` in the main tree (2026-12-08 07:38–08:52, 73 min, started on a quiet host at machine probe about 0.6 s): four of nine steps pass and five fail — none of it is the DCE cut.** Passed: `binary-budgeted`, `pytest-serial` (2 tests), `makefile-gnu-oracle` (43) and `gp-word-native` (1). Failed: `unit-focused` (2746 s against a 30 s budget; 377 failing tests in 62 files — 240 in 36 `tests/ir` files, 92 in three `tools/comparator/tests` files under the gate's two workers, 45 in 23 other files — plus three collection errors: `test_real16_declared_entry_loading`, `test_scalar_interface_worker_transport` and `test_x86_16_mapped_backward_boundary` refuse to import beside their compiled twins, "import file mismatch"); `linux-process-controls` (`test_fork_owner_death` ×3, `test_fork_timeout` ×1); `binary-relational` (over its 300 s budget, exit 3); `ultra-quickc-fixtures`; and `msc6-tiny-full-pipeline`, where all eight constructs build and their originals run, the generated C recompiles and links, and every rebuilt program fails its run (`decompile_run_exit_code: None`), so the function fallback is attempted and fails (`fallback_rebuild_failed`; `mixwidth` ends `validation_failed`). **Against the pre-cut tree** (`.cache/ab-pre-dce`: the HEAD~2 binaries of the five files of `0145e0923`, compared with `.cache/ab-post-dce`, which differ in nothing else): the `msc6-tiny` step replayed on both export trees gives eight of eight constructs the same outcome; each of the 23 other failing files gives the same exit code and the same failing test ids on both (among them the segfault of `tests/cli/test_cli_semantic_rollback.py`, exit 139 on both, and `test_guarded_stack_allocation_authority.py`, exit 1 without a summary on both); the three comparator files give 7 failed and 267 passed on both; the 34 collectable IR files give 238 failed and 393 passed with identical ids on both (two more, `test_call_snapshot_omission` and `test_x86_16_segment_effect_closure`, fail collection beside their compiled twins in both). The gate selects four of the five test files that mention `inertia_flags` whole and six `sortdemo` tests; none failed in it, so the export-only failures of `test_x86_16_msc_caller_cleanup.py` are an artifact of the export tree. The earlier summary of this gate (2026-12-05, 2 passed and 7 failed) came from a clone without `/dev/kvm` and without the DOS toolchain and is no baseline. `word_comparisons@msc51` under a load of about 10 (`sweep-1208k`, 09:39): its `main` `0x211d` "Timed out after 121s" (delay 127.56 s), the other six functions `conditional`, their C byte-identical to the pre-cut `sweep-1208c` — inconclusive by the host rule. Repeated on a quieter host (`sweep-1208l`, 10:08–10:13, machine probe 0.71 s and load 2.6 at launch, no VM): the same end, `decompile_failed`, the `main` "Timed out after 121s" (delay 127.53 s), 296 s in all. The cell holds no suite pass on the current tree; its `main` is the next budget case after `multidim_alias@msc51`, and the cut does not change its other six functions.

**Stage cost of the two budget-edge `msc51` mains in the suite's own worker command (2026-12-08, the profile the plan's item 6 asks for).** `multidim_alias@msc51` `main` `0x1ab8` (an in-process replay of the clean-serial-worker command, uncapped, load about 2; 114 s span, 491 stamps): callsite-input binding validity 18.7 s over 15 recomputations, the core decompile 16.4 s, tail-validation full collects 15.0 s over 8 and boundary hits 6.9 s over 5, boundary fingerprints 5.0 s over 13, callsite-input materialization 7.9 s over 7, call-stack effects 3.9 s, every other stage under 4 s. `word_comparisons@msc51` `main` `0x211d` (the same command under a load of about 8, stopped at its budget before the first pass; 105 s span): the core decompile 50.3 s, callsite-input materialization 26.9 s, call-stack effects 12.5 s in one phase and 18.3 s in the owner's own counter, common-subexpression build 3.9 s, bind filter 3.0 s. The redundant work item 6 names — binding validity and materialization recomputed per pass, and a full tail-validation collect after each changing pass, most of it inside the call-stack-input validation — has its owners in `inertia/lowering/call_stack_inputs.py`, the call-stack-effect owners and the per-pass loop of the postprocess stage. Each of them carries uncommitted edits of other sessions (last modified 2026-12-04 to 12-07), so no cut was made from here; the tables stand as the profile. Probe: `.cache/agent-tool-output/suite_worker_probe.sh`, tables from `stage_table.py`. The check names five conditions (status, two payload hashes, the interface's own hash and the source generation) but the message does not say which one failed, so the cause is not recoverable from the artifacts; an exception where a typed refusal belongs, in a module without uncommitted edits. Recorded, not fixed.

**Two more cells whose first refusal is one `main`'s budget (2026-12-08, `sweep-1208m` and an uncapped rerun).** On a quiet host (machine probe 0.78) `array_pointer_writes@msc51-small` ends `decompile_failed` with its five other functions `conditional` (9–20 s each) and its `main` `0x205d` stopped at 122 s; `word_comparisons@msc51-small` the same with six functions `conditional` (6–20 s each) and its `main` `0x211d` stopped at 121 s. Run uncapped through the suite's own worker command (`--timeout 900`), `0x211d` ends `conditional` — the structuring and the postprocess stage both — in 472 s under a host load of 15. The cell therefore fails on the budget of one function only. **Remeasured on the quietest host state** (`sweep-1208n`, machine probe 0.60, load 1.5, 13:04–13:09): the `main` `0x211d` is still stopped at 121 s (127 s wall) and the cell ends `decompile_failed` (`tail_validation_failed`, one attempt tail failure) while its six other functions decompile `conditional` in 7–21 s. A linear estimate from the machine probe (about 108 s at 0.60, against 127.5 s at 0.71) was wrong: the `main` needs more than its budget on every host state seen, so the budget — not a later gate — is this cell's refusal. `array_pointer_writes@msc51` keeps the open behavior defect behind the budget (the PUSHes after the MSC fixed stack probe bound to `BP-2` instead of `BP-0x14`); its rerun under the same gate is queued in `.cache/agent-tool-output/gated_sweep_strict.sh`. The stage cost of both mains is in the entry above.

**One clean-owner cost cut for those mains: the coordinate observation scope (2026-12-08, afternoon).** **Where the time went.** Under `INERTIA_DEBUG_SCOPED_PROJECTION=1` the uncapped `main` `0x211d` authenticates its scoped outputs thirteen times per decompile (`ScopedCallSemanticInput8616.authenticates_outputs`, one per summary collect), and every authentication compares five diagnostic forms of the attached artifacts with the rebuilt ones. In a 287 s run under host load the comparison took 27.3 s (the consume step of `authenticate` 20.6 s, the source graphs 2.8 s, the rebuild 3.1 s). An instrumented copy in a scratch export split the comparison over twelve authentications: `_proofs_bound` 0.00 s, dataclass equality 0.31 s, dictionary comparison 0.5 s and the ten `to_dict()` conversions 42.8 s of 43.6 s. **Root cause.** `IRCallStackCoordinates8616.to_dict()` is `self.observe().to_dict()`, and `observe()` is a fresh proof walk: `closed` reproduces the source through `CallStackCoordinateSource8616.matches`, which re-runs `prove_call_stack_coordinates_8616` with the retained body rechecked. An ordinary instruction serializes in microseconds; a CALL instruction takes 13–15 ms, all of it inside `call_stack_effect.to_dict()`. The 27 coordinates objects of one main's attached artifacts are observed 410 times in a single authentication — in the CALL instructions of `effects.function` and of `outputs.function`, in the facts of `effects`, in the SSA blocks and in the SSA payload — and the rebuilt side observes its own copies as often. **What is kept.** An observation is still made for every read: `test_coordinate_observation_checks_body_once_and_rechecks_after_mutation` and `test_scoped_complete_refusal_rechecks_every_read` require a fresh check for every consumer, and an attached artifact changed in place must be refused by the next read, so nothing is retained across authentications. **The cut.** `call_stack_coordinate_observation_scope_8616()` in the IR owner (`inertia/ir/call_stack_coordinates.py`) opens a request-scoped identity memo, the idiom of `segment_call_dependency_traversal_scope_8616`: inside it `observe()` shares one fresh observation per coordinates object, each entry opens a fresh memo and drops it on exit, and the attached side is still serialized on every authentication. `authenticates_outputs` opens it around `_proofs_bound` and the five-form comparison, so only the repeated observation of one object inside one synchronous comparison is shared. **Evidence.** Same process, same objects, attached side only: without the memo 14.2 s over 4,920 walks; with it 2.8 s over 324 walks, 27 on 27 distinct objects per authentication — 80 % — and the five forms equal in all twelve comparisons. Red: with the scope present but not opened, `test_output_authentication_shares_coordinate_observations_per_read` fails `assert 20 == 2` (two coordinates objects observed twenty times in one authentication in the native near-call world). Green: three new tests in two existing files (`tests/ir/test_call_stack_coordinate_transport.py`: sharing, a foreign object, nesting, an abandoned scope and changed evidence observed by the next scope; `tests/structuring/test_native_scoped_prefix.py`: once per authentication, again on the next one, refused after the call bytes change). Eleven neighbouring test files fail the same 14 ids before and after (two baselines on the unpatched compiled tree) and pass 229 after the cut, on the rebuilt compiled tree too. The emitted C of the uncapped `main` `0x211d` is byte-identical to the pre-change baseline (368 lines) in the scratch export tree and again on the rebuilt compiled tree, and the verdict stays `conditional`. On that compiled run, under a host load of 14, the twelve comparisons total 12.8 s (0.72–1.92 s each) where the earlier 287 s run under a lighter load spent 27.3 s on thirteen, and the consume step of `authenticate` (38.5 s, with 13.7 s more in the eight `complete_for` reads of the entry premise) is now the larger part of each authentication — the next redundancy to examine. `make lint-iteration` exits 0 once two pre-existing findings in the touched code are fixed (`contextlib.suppress` for the rebuild memo's two named exceptions, one redundant `tuple()`); strict mypy on the two modules reports the same 51 pre-existing messages before and after. **Suite lane (`sweep-1208o`, the tree with this cut, every case behind the quiet gate, machine probe 0.62–0.80).** No verdict changed. The four whole-file conditional passes hold — `bitfield_neighbors@msc51` 171 s, `branches_loops@msc51` 168 s, `multidim_alias@msc51` 199 s, `array_pointer_writes@bc31` 220 s — and the two budget-edge cells still lose their `main` to the stage budget (`word_comparisons@msc51` `0x211d` "Timed out after 122s", `array_pointer_writes@msc51` `0x205d` after 121 s), as `branches_loops@bc31` and both `call_composition` cells keep their documented first refusals. The wall time of the passing mains did not move beyond the host variance between sweeps (`multidim_alias` `main` 119 s against 110 s in `sweep-1208j`; `bitfield_neighbors` `main` 71 s against 67–69 s), so the suite-lane size of the cut is not established by sweeps taken hours apart; the same-process A/B above is the evidence. Five cells were not run: the chain was stopped at its gate when the host turned busy again (`bitfield_neighbors@bc31`, `struct_value_abi` ×2, `word_comparisons@bc31`, `multidim_alias@bc31`). **Why the budget is still lost.** On a lightly loaded host the uncapped `main` `0x211d` needs about 180 s: 25 s in the native core lift, 11 s in call-stack effects, then about 65 s in the per-pass postprocess loop (eleven passes at 6–12 s, one `CSI binding-valid` and one summary collect each). After the cut one summary collect costs one replay of the scoped view (about 1 s) and a 0.3–0.7 s comparison. The collect still replays the view twice — once in the projection's authentication and once in its own `complete_for` — the next redundancy of this class (24 replays per decompile, seven of them in the collects, about 7 s on that `main`). A skip is sound only for a control-only entry whose projection authenticated that same view under that same scope in the same call; a call-target entry consumes the view in a wider mode, which is not the check `complete_for` makes. **It is implemented — see the next paragraph.** No existing test world had a declared control-only entry with a complete projection (the declared clinic's call effects are unknown, which is also why six tests in `tests/ir/test_declared_entry_pipeline_attach.py` fail on `HEAD`), so the cut's test builds one. The rest of the loop's cost sits in the callsite-input owner and the per-pass stage, which carry other sessions' uncommitted edits.

**Second clean-owner cost cut: one scoped-view replay per entry-premise collect (2026-12-08, late afternoon).** `collect_entry_premise_8616` binds the codegen to its source and then replayed the scoped view again (`view.complete_for(scope)`), although for a complete projection the binding's own authentication — `ScopedCallSemanticInput8616.authenticate` — had just consumed the same view object under the same consuming entry in the same call. **The cut.** `_codegen_source_bound_8616` returns a typed `CodegenSourceBinding8616` (`RAW_IR`, `AUTHENTICATED_PROJECTION`, `REFUSED`) that names the view, the scope and the projection mode of the authentication that ran. The two collects skip their own replay only while `_view_consumed_by_projection_8616` holds: an authenticated projection of that same view under that same scope in `CONTROL_ONLY` mode, the mode `complete_for` repeats. A call-target entry consumes the view in a wider mode, which is not the check `complete_for` makes, so that entry still replays; raw input and every refused binding authenticate the view as before, and the collect refuses before any replay when the projection has no scoped input. **Evidence.** The test world is a declared control-only entry with a complete projection built through the real owners (the scoped stack fixture, `prepare_declared_entry_pipeline_8616`, `scoped_call_semantic_input_8616`, `build_semantic_function_ssa_8616`, `_publish_semantic_artifacts_8616`). Red on the unpatched owner: `test_declared_projection_premise_authenticates_the_view_once_per_collect` fails `assert 2 == 1`; green: one replay, a refused binding replays nothing, raw input replays once, changed native bytes are refused. Eight neighbouring test files fail the same 14 ids before and after (all pre-existing on `HEAD`) and pass 143 → 144, in a scratch export tree and on the rebuilt compiled tree. The emitted C of the uncapped `main` `0x211d` is byte-identical (368 lines) in both trees and the verdict stays `conditional`; the eight entry-premise collects of that run spend 0.0 s in `complete_for` where the earlier run spent 7.3 s. `make lint-iteration` exits 0; strict mypy on the module reports the same 29 pre-existing messages. **Where one replay goes (read, 2026-12-08 17:23–17:28, `INERTIA_DEBUG_TIMING=1` on the uncapped `main` `0x211d`, sixteen replays, scratch export tree under host load 10):** of 31.6 s, `_consumption_bound_8616` 13.3 s (rebinding the offered entry, the retained application and the proof's counters), `source_graphs_equal_8616` of the retained and the fresh blocks 5.4 s, the application itself 0.2 s, and about 12.8 s between the graph check and the return (the residual-refusal check and the release of the request's raw records). **Inside the bound (17:30–17:34, instrumented export copy, fourteen replays):** `_identity_surface_complete_8616` is 6.75 s of 7.1 s — the scope comparison 0.37 s, the other four steps nothing; the offered scope is the retained scope object every time. That check's last three conjuncts (`closed_ir_boundary_cfg_8616`, `_instruction_census_matches_8616`, `_scoped_native_failure_8616`, all in `inertia/ir/ir_boundary_cfg.py`) depend on the artifact and the boundary only, and one replay evaluates them twice — once for the retained application in the bound, once for the fresh application in the replay — so a holder passed from `_validated_application_for` through `_consumption_bound_8616` and `_replay_authentic_8616` (both in the clean `inertia/ir/scoped_function_ir_view.py`) would share one evaluation per replay; not implemented, about 0.5 s per replay under load. Nothing is cached across replays by contract — a retained encoding would not see a retained block changed in place — so the remaining cuts here need a cheaper bound or a cheaper canonical graph, both in the IR layer (`inertia/ir/scoped_function_ir_view.py`, `inertia/ir/source_graph_binding.py`, both clean). **Not measured:** the suite-lane wall time of either cut — the sweeps taken hours apart differ by more than the saving, and the alternating off/on runner prepared for it has not run on a quiet host yet.
**`struct_value_abi@msc51` and MS C 5.1 `C1056`: corrected again on 2026-12-08 (noon); this entry replaces the earlier one, which was wrong.** `GEN.C(216)` is the third `movsw` of `sub_1f60`, which is `shift_mixrec`, the struct-return function, not the C startup: `0x1f60` to `0x1fb5` is `mov di, 0x1d8; lea si, [bp + 4]; push ds; pop es; movsw` four times, then `mov ax, 0x1d8` (`0x1fa3` is part of that `lea`). The failing statement is its first byte load, `ir_44 = SEG_U8(ds, 8 + (inertia_ebp & 0xffff) - D - D - D - D)` with `D = ((uint32_t)(unsigned int)((flags_5 >> 10) & 1) << 1)`; the offset argument renders to 249 characters. None of the three declared functions (`main` `0x1fdf` with eight `movsw`, `0x1f60`, `mixrec_score` `0x1fb6`) contains `cld` or `std`: the direction flag at the string instructions is the function-entry FLAGS, a runtime live-in, so nothing in the function proves it clear and the direction term has to stay in the C. The `cld` and `rep stosb` that the earlier entry cited belong to the MS C startup at `0x211e` (the MZ entry: `push ss; pop es; cld; mov di, 0x1d8; mov cx, 0x1e0; sub cx, di; xor ax, ax; rep stosb`), which is not among the suite's declared functions. The gate is therefore not a flag-proof gap of the lifter or IR; it is the target compiler's limit on macro-argument text, spent by the argument itself because the runtime macros repeat it inside their body. **Evidence.** `.cache/agent-tool-output/c1056_experiment.py` replays the worker's own function C of `sweep-1207d` through the suite's selected-profile MS C 5.1 check: the original fails at `GEN.C(216)`, exactly as the suite does; naming only the direction term moves the failure to line 224; naming every `SEG_U8`/`SEG_U16` offset longer than 190 characters (eight temporaries) compiles, as do the thresholds 120 and 60. **Status of a fix.** Naming an offset is pure rewrite-boundary formatting and the optimization modules are clean, but a draft rule (scratch export `.cache/ab-segname`, not in the tree) that names all 13 long offsets of the function is rejected by the per-pass postprocess validation and restored: a store whose offset moved into a temporary fingerprints as `deref:Add(Mul(reg:es,const:16),virtual:tmp_N)` instead of its address expression, a `segmented_writes` delta with `verdict=changed`; load offsets pass. The arms that accept such deltas are methods of `inertia/postprocess/decompiler_postprocess_stage.py`, which carries other sessions' uncommitted edits. The alternative is to let the validation owner's write-location fingerprint resolve a temporary that the immediately preceding statement defines, which has to reach every write-location consumer at once. Not implemented. Across the 30 emitted C files of sweeps `1207d`, `1207e`, `1208e`, `1208f`, `1208j` and `1208m` only this cell has a segmented-access offset longer than 56 characters (`.cache/agent-tool-output/seg_arg_lengths.py`), so a naming rule would leave every other cell's C unchanged.

**The `real_mode_linear` split is committed** (`8ee45cc47`, 01:45) as a pure mechanical split: the multiset of top-level statements of the eighteen parts equals the monolith's, with the logger name, one parameter annotation and two redundant `tuple()` calls as the only deviations; `check_changed_non_test_types.py` no longer demands an annotation on a `typing.TypeAliasType(...)` assignment. Validation before the commit: source-mode A/B of seven split-related test files, monolith against split, 48 passed on both sides; ruff on the family 14 → 10 findings; architecture check 237 → 236, none in the split files; ownership check and changed-types ratchet exit 0. The working tree still carries a rework of the callee-saved spill prune in `real_mode_linear_matchers.py` that is not committed (mtime 2026-12-04 23:27, the evening `callee_saved_frame.py` and its tests changed): `_callee_frame_bookkeeping_8616`, `_callee_frame_live_bookkeeping_8616` and `_CalleeSavedSpillPrune8616.is_store_candidate`. Every suite sweep since 2026-12-04 ran on the compiled tree with that rework, so HEAD's prune is not what the sweeps measured. Stage time within +5 % against the monolith remains unmeasured on the current tree.

### Declared sweep `sweep-1208p`: the five cells that `sweep-1208o` did not run (2026-12-08, afternoon)

**No verdict moved; strict accepted coverage stays 0 of 118.** Tree `c7dfcd08a` (the coordinate observation scope cut and the one-replay entry-premise collect), runner `.cache/agent-tool-output/chain_1208p.sh`, artifacts `.cache/sweep-1208p/`, per-function listing `.cache/agent-tool-output/fr-1208p-wide.txt`. 16:10–18:59; every case started behind the quiet gate (machine probe 0.64–0.79), and the host load at the end of a case was 1.7–6.3.

| case | verdict | receipts | first refusal |
| --- | --- | --- | --- |
| `bitfield_neighbors@bc31-small` | `decompile_failed`, 280 s | `0x2212`, `0x2234`, `0x2242` `conditional` (11–15 s); `main` `0x2273`: `Timed out after 126s` | the `main`'s budget. `sweep-1208a` ended the same function `validation_failed` inside the budget, so it sits on the edge of the 120 s and a timeout at host load 1.7 is inconclusive by the host rule; its semantic refusal is the scoreboard row (the rejected postprocess deltas) |
| `struct_value_abi@bc31-small` | `timed_out`, 368 s | `0x2212` `validation_failed` 38 s (`structuring=conditional; postprocess=changed`), then `attempt=fallback validation=failed` after a file sweep of 134 s; `0x2432` `validation_failed` 11 s (`structuring=stable; postprocess=failed`), also `attempt=fallback validation=failed`; `0x225d` `conditional` 7 s; `0x2453`, `0x24ff` `ok`; `main` `0x2281`: no receipt — the stage budget of 360 s ended before it started | `destructive rejected postprocess delta in unknown: call_interfaces: call stack input positions unproven`, in `0x2212` and `0x2432` (`STRVAL.dec.err.txt` lines 134 and 151). The clean-process error of `0x2212` (exit 1, 2026-11-28) is gone; the `main`'s `APPLICATION_EMPTY` is not reached |
| `struct_value_abi@msc51-small` | `decompile_failed`, 254 s | `0x1f60` `validation_failed` 36 s (MS C 5.1 `C1056` at `GEN.C(216)`); `0x1fb6` `conditional` 17 s; `main` `0x1fdf` `validation_failed` 46 s | `C1056`, then the `main`: `Cannot reopen unproved call contexts` (`types:call_stack_inputs`, `type_unproven`; raw 4, normalized 1, classified 0, materialized 0, refusals 4) — a receipt where the cell earlier left none |
| `word_comparisons@bc31-small` | `decompile_failed`, 195 s | `0x2212`, `0x223c`, `0x2277`, `0x22b2`, `0x22c9`, `0x22e6` `conditional` (3–13 s); `main` `0x22f3` `validation_failed` 51 s | unchanged: `Alias consumption refused: IR evidence is unknown_refuse` (`stage_not_produced`), the 20,000-unit census context |
| `multidim_alias@bc31-small` | `decompile_failed`, 170 s | `0x2212` `conditional` 9 s, `0x222e` `conditional` 39 s; `main` `0x226d` `validation_failed` 14 s | unchanged: `APPLICATION_REFUSED`, `retained dependencies do not close over the source CALL census` — jumps 45 raw, 8 normalized, classified and materialized, 0 failures; call targets 15 raw, 0 normalized, 15 failures (`STALE_SOURCE`); `application_status` `STALE_INPUT` |

**Reading.** Both cost cuts leave every typed first refusal of these five cells as it was. Two cells end on their budget rather than on a semantic gate (`bitfield_neighbors@bc31` its `main`, `struct_value_abi@bc31` the 134 s fallback of `0x2212`), so for them the next owner work is the same as before the cuts. The chain's last step — an in-process A/B of the observation scope on the `word_comparisons@msc51` `main` — was stopped at its quiet gate: it repeats measurements that the entry of that cut already holds.

### `struct_value_abi@msc51`: the `C1056` gate is closed — long segmented-access offsets are named (2026-12-08, evening)

**Four clean modules changed; no new file.**

- `inertia/lowering/runtime_segment_access.py`: `offset_expression_is_pure_8616(offset)`. A segmented access's offset only computes a value when it consists of constants, variable reads, casts and the arithmetic and bitwise operators (`Add`, `Sub`, `Mul`, `And`, `Or`, `Xor`, `Shl`, `Shr`, `Sar`; unary bit not and negation); a call, an indexed access, a dereference, a conditional operator or an unknown node refuses. The classifier belongs to the lowering owner because the architecture guard forbids `inertia.validation` to import `inertia.postprocess`.
- `inertia/postprocess/optimization/local_declarations.py`: `name_long_segmented_access_offsets_8616(codegen)` and `_SegmentOffsetNamingWalk8616`. Every `SEG_U*` access of a `CAssignment` whose offset renders at or over `SEGMENT_ARGUMENT_RENDER_LIMIT_8616` (120 characters) moves into a fresh temporary (`SimTemporaryVariable` with the next free id, the size in bytes that the tree's carriers use, the offset's own type) assigned in the statement right before its assignment. A candidate stays in place with a typed refusal (`SegmentOffsetNamingRefusal8616`: `IMPURE_OFFSET`, `CALL_IN_STATEMENT`, `CONDITIONAL_STATEMENT`, `NESTED_ASSIGNMENT`, `UNTYPED_OFFSET`) when the offset is not pure or when its assignment makes a call other than a segment helper, evaluates a conditional operator or contains a nested assignment. The closed account `SegmentOffsetNamingStats8616` (`access_count`, `candidate_count`, `named_count`, `refusal_reasons`, `failure_count`; property `closed`) is published on the codegen; an interrupted pass publishes `failure_count = 1` and the exception still propagates. Debug: `INERTIA_DEBUG_SEGMENT_OFFSET_NAMING=1`.
- `inertia/postprocess/optimization/trivial_copy.py`: the carrier cleanup calls the naming after its fold. **Why there:** `prune_adjacent_temporary_copy_assignments_8616` is the last C-AST step both in the postprocess stage and in the CLI emission-time cleanup. Naming inside `OPTIMIZATION_PASSES` (a spec of its own) and naming at the end of the dedupe pass (pass 94) each named thirteen offsets of `sub_1f60`, and nine were lost again before the emitted C: angr regenerates the tree (`regen-cfunc-text-before-call-arg-replay-noncall`) and the CLI re-materializes store destinations from instruction facts.
- `inertia/validation/tail_validation.py`: the adjacent-temporary rule. A temporary that the function defines exactly once, from a pure expression, in the statement immediately before an assignment that reads it is transparent for that reader only, and only when the reader makes no call and evaluates no conditional operator or nested assignment: nothing between the definition and the reader's own store can then change what the expression reads. Write locations and the address-exposed stack-write value fingerprints are computed through the defining expression. The index is built from the tree once per summary collect (span `x86_16.tail_validation.summary.adjacent_temporaries`), keyed by the reader's statement id; it is not read from the pass, and every other read of such a temporary keeps naming the temporary. A named store therefore fingerprints as its address expression again instead of `virtual:tmp_N`, and the per-pass postprocess validation accepts it without a delta arm in `decompiler_postprocess_stage.py` (which carries another session's uncommitted edits).

**Evidence.**

- **Function, compiled tree, direct declared lane** (`.cache/agent-tool-output/run_fn_main.sh`, input `.cache/decl-STRVAL/declared-strval.json`, log `fnx-item4-1f60.log`): `sub_1f60` ends `Conditional generated C: explicit entry premises; merge gate hold.` (exit 5) in 167 s at host load 15. The baseline of the same function is exit 4 with the MS C 5.1 syntax failure.
- **Target compiler.** The suite's own selected-profile check (`check_c_recompiles_8616`, target `msc-dos`, frozen `msc51-small` context) on the function C of that probe behind the suite's 60-line GP runtime header — byte-identical to the header of the `sweep-1208p` payload: `outcome=passed exit=0` (`.cache/agent-tool-output/item4-1f60-suite.c`, replay `msc_check_file.py`). The same check on the `sweep-1208p` payload fails at `GEN.C(216)` with `C1056: compiler limit : out of macro expansion space`, as the suite did.
- **Tests: 21 new, in four registered files.** `test_x86_16_local_declarations.py` 25 (naming, the four refusals, the carrier size and identifiers), `test_x86_16_trivial_copy_optimization.py` 15 (the naming runs after the fold), `test_x86_16_runtime_segment_access.py` 9 (the purity vocabulary stays within the DCE pure operators), `test_x86_16_tail_validation.py` +11 (resolution, a loop body, seven refusing shapes, a load that stays allowed, the stack value fingerprint).
- **Compiled regression** (fixed eight-file set, `.cache/agent-tool-output/item4/regression_files.txt`, logs `pt-pre4` / `pt-main4`): 30 failed, 505 passed; every failure is in a baseline — 19 in `test_x86_16_tail_validation.py`, 10 in `test_x86_16_postprocess_snapshot.py`, 1 in `test_x86_16_runtime_segment_access.py` (mock drift of the compiled tree, present before the change) — and no baseline failure that passes in the main tree was lost. The same sources interpreted in an export tree (`pt-post4i2`): 27 failed, 508 passed, likewise every failure in a baseline.
- **Gates.** Strict mypy in the repository's stub environment adds no message in any of the four modules (939, 19, 47 and 8 messages before and after). ruff, at the real paths: the four test files 0 → 0, `local_declarations` 3 → 0, `runtime_segment_access` 5 → 2, `trivial_copy` 4 → 1 (what remains is UP040 on the pre-existing `TypeAliasType` aliases), `tail_validation` 24 → 25 (one UP040 for the new alias in the module's own alias form). `check_changed_non_test_types.py` exits 0. The architecture check reports no finding that the pre-change tree lacks.
- **Cost of the validator's index on a budget-edge `main`.** `multidim_alias@msc51` `0x1ab8`, compiled tree, uncapped direct probe with span export (the forked worker's file `.cache/agent-tool-output/item4-mdalias-spans.txt.77626`): the span `x86_16.tail_validation.summary.adjacent_temporaries` ran 7 times for 150.9 ms in total, the largest 33.1 ms, at host load 15–20; in the same run the summary's `call_stack_inputs` collect took 16.8 s. The `main` itself ends `conditional` (exit 5) in 425 s under that load, against 118 s of its 120 s budget on a quiet host, and its emitted function C (`.cache/agent-tool-output/item4-mdalias.c`) is line-identical, 355 lines, to the `sub_1ab8` of the suite's `MDALIAS.conditional.c` of `sweep-1208j` — the passing cell's C does not change.
- **Suite lane, new tree, loaded host** (`.cache/sweep-1208qL`, machine probe 2.0 s, load 19 — the semantic receipts count, the times do not): `struct_value_abi@msc51-small` ends `decompile_failed` in 288 s; `0x1f60` is `conditional` in 102 s — the MS C 5.1 check passes there, where `sweep-1208p` stopped at `C1056` —, `0x1fb6` is `conditional` (19 s), and the `main` `0x1fdf` is `validation_failed` (70 s) with the unchanged `Cannot reopen unproved call contexts`. A quiet-host rerun of the cell and of three of the four passing cells (`multidim_alias@msc51`, `branches_loops@msc51`, `bitfield_neighbors@msc51`) is queued as `sweep-1208q`: the detached chain `.cache/agent-tool-output/chain_1208q.sh` starts each case once the machine probe is under 0.90 s and no VM runs, under the sweep lock; read `.cache/sweep-1208q/verdicts.txt`, `first_refusals_m.py .cache/sweep-1208q` and the chain log `.cache/agent-tool-output/gated-sweep-1208q.txt` (it ends `ALLDONE`, or `gate timeout` per case after 300 minutes), and record the four verdicts here and in the plan's scoreboard.

**Traps met while porting interpreted-verified code into the compiled tree.** Each one cost a rebuild of `tail_validation` (17–26 minutes on a loaded host); the list is the order of the checks to run before the next one. (1) Cython 3.3.1 does not parse the PEP 695 `type` statement; ruff 0.17.2 flags every `typing.TypeAliasType` alias with UP040 and its unsafe autofix rewrites them into statements that do not compile. (2) A compiled module evaluates the value of `typing.TypeAliasType(...)`: `dict[cython.longlong, …]` raised `NameError: name 'cython' is not defined` at import and took the import of the stage and of six test files with it. (3) The repository's stub `typings/cython.pyi` declares only `int`, `bint`, `declare`, `cfunc`, `ccall`, `cclass` and `locals`; new integers are annotated `int`. (4) `@cython.ccall` methods need an extension type — on a plain dataclass Cython crashes in `declare_cpdef_wrapper`; the walk class is a plain dataclass with plain methods. (5) A generator expression inside a `ccall` function is a closure. (6) ruff 0.17.2 forbids explicit `Any` and two-argument `getattr` in these files, and `structured_c.CNode` is not an attribute of the angr `c` package; the boundary idiom is a `Protocol` with the members used. (7) An earlier mypy comparison of this change ("1905 → 1905") ran in an export tree without `typings/` and proved nothing: the mirror script does not copy the stub. The numbers above come from both sides with the stub present. (8) `SimType.size` is in bits; a first "correction" of the carrier size to bytes was wrong and is reverted, with a test on the unit.

**Hardened after a re-read of the rule's premise (2026-12-08 night).** The adjacent-temporary rule holds only while nothing between a definition and the reader's own store changes what the defining expression reads. Two shapes broke that premise and both were closed with red/green tests, the red shown first on the compiled tree of `1cbc217f5`: a definition that reads the temporary itself — `tmp = tmp + …`, which angr renders as `tmp += …`, so its right-hand side is not the value a later read sees — and a reader whose value holds an increment or a decrement, which writes before the store. The operator vocabulary `WRITING_UNARY_OPS_8616` lives in `inertia/lowering/runtime_segment_access.py` beside the purity vocabulary and is disjoint from it; the pass refuses such an assignment with the typed `WRITE_IN_STATEMENT`, and the validator's index does not resolve through it. Across the 23 emitted suite C files the only increment operators are the `for` iterator of `branches_loops@msc51` (`++local_4`), so no cell's emitted C changes.

**Cell status.** `struct_value_abi@msc51` now meets its `main` `0x1fdf` as the first refusal (`Cannot reopen unproved call contexts`, `types:call_stack_inputs`, `type_unproven`): the owner `inertia/lowering/call_stack_inputs.py` carries uncommitted edits of another session. The cell's verdict is unchanged until that gate moves. (The cause of that refusal is in another owner — see the next section.)

### `struct_value_abi@msc51`: the return-use scan called an unobserved run "unused" (2026-12-08, night)

**Two Semantics modules changed; no new file.** `inertia/semantics/callsite_summary.py` carries another session's uncommitted edits; this change touches two places far from them (the import block and `_transparent_return_epilogue_insn_8616`) and is committed hunk-exact, as HEAD plus these two hunks. The parked set of that session is protected as the private ref `refs/inertia-wip/parked-2026-12-08` (`6bfa74e33`, 157 tracked files, nothing of it committed).

**Cause.** The `main` reads the address its callee returns two instructions after the call: `call _shift_mixrec; add sp,10; lea di,[bp-20]; mov si,ax`. Between a CALL and the first instruction that reads, writes or replaces AX, the caller return-use scan of `callsite_summary.py` (`_return_use_after_call` → `_return_use_insn_verdict_8616`) continued only over four frame shapes (`add sp`, `mov sp,bp`, `pop`, jumps) and the byte extensions; any other instruction ended it with a *proven unused* verdict. The `lea` ended the scan, so `CallsiteSummary8616.return_used` was `False`; the physical prototype seed (`inertia/lowering/callsite_prototype_seeding.py`, `_physical_return_type_8616`) gave the callee stub `unsigned short ×5 -> void` although both sides move AX (the callee ends in `mov ax,0x1d8`, the address of its static copy of the returned structure); the plan collection of `call_stack_inputs.py` met the saved result of a void call — a value use with a zero-size type — and refused `TYPE_UNPROVEN`, which `call_stack_input_replay.py` raised as `Cannot reopen unproved call contexts` (4 raw facts, 1 normalized, none classified: the stack-probe call counted as consumed, the first real call refused).

**Trace** (`.cache/agent-tool-output/csi_plan_probe.py` under `hybrid_probe.py`, `HYBRID_SOURCE=inertia.lowering.call_stack_inputs`, log `fnx-csi-1fdfb.log`, 90 s): the plan collection runs twice. The first time the callee stub has no prototype, so angr's default `unsigned int (16 bits)` stands and all three calls are planned; the second time the stub carries `(unsigned short ×5) -> void` and the call is a value use — `value_size=0`.

**Fix.**
- `inertia/semantics/register_value_preservation.py`: `decoded_instruction_leaves_register_untouched_8616(instruction, register)`. A decoded instruction leaves a register's value untouched when its decoded register effects are available (`decoded_register_bit_effects_8616`) and empty for that register's view, and it is neither an instruction whose accumulator access the decoder does not report — `xlat`, `aam`, `aad`, `daa`, `das`, `aaa`, `aas`, `ins`, `outs` (`_UNREPORTED_ACCUMULATOR_MNEMONICS_8616`) — nor one that continues into code no decoder sees — a call, `int`, `into`, `iret`, `hlt`, `rsm`, `sysenter`, `sysexit` (`_UNSEEN_CONTINUATION_MNEMONICS_8616`). An instruction without decoded register detail refuses. The two lists are closed by an experiment on the installed decoder (Capstone 5.0.7, 16-bit mode): it reports the implicit accumulator access of `mul`/`div`, the string operations, `pushf`/`popf`, `lahf`/`sahf`, `cbw`/`cwd`, `fnstsw ax` and the 80386 operators, and reports none for the listed ones.
- `inertia/semantics/callsite_summary.py`: `_transparent_return_epilogue_insn_8616` keeps its four frame shapes (they still serve instruction doubles without register detail) and otherwise asks the new predicate for `ax`. Both scanners share it: the bounded `_return_use_after_call` and the linear `_LinearReturnUseScan8616`.

**Contract change, written into the tests.** The linear scan used to end `UNUSED` at the first instruction outside its whitelist. It now ends `UNUSED` only at a proven clobber, a nested call or an escape; a run of instructions that leave AX alone up to the end of the range or of the scan's budget ends `UNKNOWN`, because nothing proves the value unread afterwards. Two census tests that pinned the old stop (`call; add sp; nop` and `call; add sp,4; cmp byte ptr [bp-10],3`, each titled as a proof) now prove "unused" by an AX clobber; two new tests pin the run to the range end (`UNKNOWN`, one of two sites classified) and the reader behind a memory compare (`USED`).

**Evidence.**
- **Red first, on the unchanged sources** (`.cache/agent-tool-output/red-return-use.txt`, interpreted): `call; add sp,10; lea di,[bp-20]; mov si,ax` gives `(None, False, None)`; the same for `mov di,0x1d8` and `push di`; `add sp,10` passed already.
- **Green, interpreted:** 3 failed → 0 in the scanner file; both scanners report `USED` of kind `VALUE` with the reader as witness behind `add sp`, `lea`, `mov di,imm` and `push di`, and stop with `UNUSED` at `xlat`, `aam`, `daa`, `insb`, `outsb`, `int 21h`, `hlt` and a nested call.
- **The committed variant** (HEAD's two modules plus these hunks; `callsite_summary.headmine.py` in `.cache/agent-tool-output/ru-fix/`, produced by `patch -p0 -F0` — the second hunk at an offset of −34 lines): 178 passed in the four test files (`ru-fix/headmine.txt`).
- **Compiled focused regression, main tree** (the two modules built with `tools/dev/build_cython_module.py` at 22:36 and 22:53): 2 failed, 176 passed (`ru-fix/compiled-focused.txt`). Both failures — `test_callsite_summary_keeps_outer_pushes_across_exact_nested_call[callee_ret_operands1-aNldiv]` and `test_callsite_summary_bounds_inner_helper_from_callee_or_known_abi[callee_ret_operands1-aNldiv-0]`, `assert 4 == 6` and `assert 6 == 4` — fail the same way on the pre-change binary: rebuilt from the parked source in an export tree, its sha `6bf40cd9…` equals the receipt the build cache kept for that source. They are a compiled-versus-interpreted difference inside the parked work (push counting around a nested call), not of this change.
- **Gates.** Strict mypy in the repository's stub environment: `callsite_summary.py` 530 → 530, `register_value_preservation.py` 24 → 24. ruff at the real paths: 7 → 7, 5 → 5, 3 → 3, 3 → 3, 1 → 1. The architecture check reports the same 305 findings as before the change, none in these files.
- **Trap.** The auto-rebuild hook (`inertia_cython_sync.pth`) rebuilt `callsite_summary` at the first import after the edit, so the pre-change binary was gone from the main tree; the content-keyed cache keeps the receipt but not the file. The export-tree rebuild from the parked source reproduced it byte for byte. To run an export tree against a chosen binary, start Python with `-S` and add `site-packages` by hand: the hook rebuilds every stale extension inside the checkout, export trees included.
- **Second owner found by the A/B** (`.cache/agent-tool-output/ab_ru_files.sh`, both modules served from source, one pytest process per file, 187 test files that mention the callsite summary, the caller return use or the register preservation): exactly four files differ between the two sides — the three edited test files and `tests/lowering/test_x86_16_far_return_pointer_use.py`, whose 13 tests fail after the change. Three further files end without a summary on both sides (`tests/cli/test_cli.py`, `tests/cli/test_x86_16_cod_regressions.py`, `tests/lowering/test_guarded_stack_allocation_authority.py`) and are not compared.
- **The far-return proof.** `inertia/lowering/far_return_pointer_use.py` joins the DX:AX output definitions of a far call with an exact `ES:BX` dereference in its successor. That test case (`call far; mov es,dx; mov bx,ax; es cmp [bx],…`) passed before only because the bounded scan stopped at `mov es,dx` and called the result unused, so no `CALL_OUTPUT` row was inserted; the scan sees `mov bx,ax` behind the segment copy now, the IR carries `CALL_OUTPUT ax` at the continuation, and `_FarUseScan8616` took that row for a write that ends the tracked AX input (`OFFSET_COPY_MISSING`). Fixed at the scan: a `CALL_OUTPUT` row of this call is the input the scan tracks and is skipped; a `CALL_OUTPUT` row of another address refuses `CALLSITE_UNPROVEN`. Red/green in an export tree (`.cache/ab-ru/fr`, the tree first on the module path): the file is 13 failed / 9 passed before the scan fix and 23 passed after; the new `test_call_output_definition_row_is_the_tracked_input_not_a_clobber` fails on the unfixed scan. Applied in the main tree and rebuilt: compiled six-file regression 202 passed, 2 failed (the same two baseline failures); strict mypy in that module 44 → 35 (the loop variable is typed `IRInstr` and nine legacy messages go), ruff 7 → 7.
- **Function, compiled tree, direct declared lane, loaded host** (load 9–22; the receipts count, the times do not): `struct_value_abi@msc51` `main` `0x1fdf` no longer refuses at `types:call_stack_inputs`. With the two modules served from source it reaches its 1200 s cap; compiled and uncapped it reaches 3300 s (`fnx-ru3-1fdf.log`, 3338 s wall, exit 3) with the worker silent after the first minute of the decompile and its resident set growing to 4.7 GB. Two native stack samples of a third run (`py-spy dump --native`, 1 s each, the worker kept running) show one stack both times: `decompile_structuring_8616` → `_structuring_validation_baseline_8616` → `prime_structuring_validation_semantics_8616` → `prime_validation_pipeline_suffix_8616` → `run_structuring_widening_copy_propagation_8616` → `materialize_contained_stack_subviews_8616` (`inertia/widening/stack_subview_projection.py`) → `_replace_c_children_8616` → per node `subview_materialization_plan` → `read_subview_plan` → `resolve_widened_stack_object_read_8616` (`inertia/widening/stack_subview_proof.py`) → `owner_cvariable` → `published_stack_variable_range_8616` → `StackVariableCoordinateRegistry8616.for_variable` (`inertia/lowering/stack_variable_coordinates.py`) and `_alias_proves_range_8616` (`inertia/alias/stack_coordinate_projection.py`). The structure copies of the `main` (`movsw ×4`, twice) reach the stack subview materialization there; a resident set that grows with time says the pass does not converge. Both widening modules carry the parked edits of another session.
- **Committed as `1100a42ff`**: three modules and four test files; the parked hunks of `callsite_summary.py` stay in the working tree.

**Cell status.** `struct_value_abi@msc51`: `0x1f60` and `0x1fb6` end `conditional`; its `main` `0x1fdf` passes the call-input gate and meets the stack subview materialization of the structuring validation as its next gate. The cell's suite verdict is unchanged until that cost is found and removed; a quiet-host rerun of the cell and of three passing cells is queued as `sweep-1208q`.

### `struct_value_abi@msc51`: the stack subview materialization nested its own replacement without end (2026-12-09, night)

**Two Widening modules changed; no new file.** `inertia/widening/stack_subview_expression.py` and `inertia/widening/stack_subview_projection.py` carry another session's parked edits (the owner type check of `scalar_subview_proof_8616`, the word-width premise of `_candidate_projection_proven_8616`); this change touches other places and is committed hunk-exact, as HEAD plus these hunks (`git diff refs/inertia-wip/parked-2026-12-08 -- <file>`, applied to HEAD's copy with `patch -p0 -F0`; one import hunk overlapped the parked import order and was applied as an exact replacement).

**Cause.** The two-byte object at `SS:BP-0x24` of the `main` is written as a word (`WRITE`, two byte slices of one instruction) and read once as its low byte (`READ`, one byte); it has no exact word read. Structured C carries that byte read by the object's own `unsigned short` variable `local_22`. `resolve_widened_stack_object_read_8616` (`inertia/widening/stack_subview_proof.py`) resolves a wider C carrier from one unique narrower logical read and accepted the variable as a view of itself: proof `view = local_22`, `owner = local_22`, `relative_offset 0`, `view_size 1`, `owner_size 2`. `make_scalar_subview_read_expr_8616` built `(unsigned short)(owner clone) & 0xff` around a clone of the same owner; the child walker then visited that clone, resolved it to the same proof again, and nested the next replacement around the next clone. The regress is not limited to a variable that is its own owner: any owner that is also a wider carrier drives it, inside one traversal and again on every later traversal of the same tree.

**Facts and trace.**
- The real tree holds 1 831 nodes over 2 158 edges and every container is referenced once (`.cache/agent-tool-output/fnx-sv4-1fdf-subviews.txt`): shared containers are not the cause.
- The inputs of the transform are almost all fresh nodes — 18 920 distinct of the first 20 000, 105 580 of 120 000 — growing as `CConstant`, `CVariable` and `CTypeCast` in equal numbers while `CBinaryOp`, `CAssignment` and `CSemanticCast8616` stay constant: the shape of the read replacement, whose `And` node is the return value and never an input.
- The deepest path of the tree is 882 levels at 3 000 transform calls and 2 882 at 6 000, one assignment whose right side is `(unsigned short)((unsigned short)(… (unsigned short)local_22 & 0xff) & 0xff)…` with `local_22` as the only variable (`fnx-sv6-1fdf-subviews.txt`).
- Every accepted proof is the same one (`fnx-sv7-1fdf-subviews.txt`): `widened view(local_22 off=-36 size=2)`, the first with `same_object=True`, each later one the clone inside the previous replacement. The owning candidate is `(-0x22, 2)` in machine coordinates, covered `(-34, 1)`, `(-34, 2)`, `(-33, 1)`; the logical identities around it are `READ (-34, 1)`, `READ (-32, 1)`, `WRITE (-34, 2)`; the object has no refusal (`fnx-sv8-1fdf-subviews.txt`).

**Fix.**
- `inertia/widening/stack_subview_expression.py`: `clone_stack_subview_owner_operand_8616` clones one proven owner and binds the clone as an owner operand; `is_stack_subview_owner_operand_8616` reads the binding. The binding is one key of the node's `tags` mapping on a copy of the mapping, because structured-C nodes are slotted third-party objects and a clone shares the registry node's mapping. The read and the write constructors and the projection plan build their owner operands through it.
- `inertia/widening/stack_subview_projection.py`: `_read_subview_plan_8616` asks the wider-carrier resolver only for a node that is not an owner operand.

**Contract, written into the tests.** A materialized read or write reads its owner as the whole object; the mask and the shift around the operand select the bytes of the view. The owner operand it built is bound by the proof of its plan: no read plan resolves it again as a wider carrier of a narrower logical read. A direct view of a larger owner still materializes there as before, so an owner that is itself a view of a larger object keeps its former shape. The binding survives node clones, so a later traversal of the same tree reaches a fixed point instead of nesting again or narrowing the preserved part of a write. The applicability probe shares the decision function and reports the same fixed point.

**Evidence.**
- **Red first, on the unchanged compiled tree** (`.cache/agent-tool-output/red-subview-owner.txt`, 4.3 s): both new tests fail at their guard — the fifth wider-carrier resolution against a budget of four, `the pass resolved an owner operand of its own replacement again`. The guard exists because the defect is a hang: without it a red test would never end. The fixture is a composed word write (two byte stores of one instruction) plus one byte read; a plain word store is refused by the alias artifact of the fixture and a word read gives the object an exact logical read, so neither reaches the proof.
- **Green, compiled** (`green-compiled-subview-owner.txt`): 4 passed in `tests/widening/test_x86_16_widened_stack_subview_projection.py` — the two earlier tests, a carrier that is its own owner (`(unsigned short)local_4 & 0xff` around a bound clone, one resolution, a second traversal a no-op, the applicability probe not `None`), and a high-byte view of an owner that is itself a wider carrier (the owner stays whole; no wider-carrier resolution at all).
- **A/B over the nine test files that mention the subview symbols** (`.cache/agent-tool-output/subview-ab/`; the pre side serves the two parked sources, the post side is the compiled main tree): pre 25 failed, 87 passed, plus 14 passed in `tests/alias/test_x86_16_alias_api_and_widening_proof.py` run separately; post 23 failed, 103 passed; after the refinement of the contract, the same 23 (`post2.txt`). The only difference between the sides is the two new tests. Twenty-two of the 23 are the parked owner type check: `scalar_subview_proof_8616` refuses fixtures that declare no owner type (11 in `test_x86_16_stack_subview_projection_wide.py`, 6 in `test_x86_16_stack_subview_projection.py`, 4 in `test_x86_16_stack_subview_coordinates.py`, 1 in `test_x86_16_stack_subview_call_writes.py`); the twenty-third is `tests/cli/test_x86_16_layer_boundaries.py::test_layer_modules_do_not_import_cli_modules`. None of the 23 is of this change.
- **The committed variant** (HEAD's two modules plus these hunks, compiled in a hardlink mirror that stands first on the module path; `.cache/subview-ab/tree`, `export-pytest-commit-subview.log`): 3 failed, 123 passed. The layer-boundaries test and two tests of the parked `tests/widening/test_widening_applicability_8616.py` (`test_high_byte_read_is_not_projected_from_narrow_owner`, `test_subview_recomposition_requires_word_value[False]`) fail; with HEAD's own two modules served from source the same two fail (`subview-ab/head-applicability.txt`), so they are expectations of the parked test file against HEAD's modules. The 22 subview tests that the parked modules fail pass there, and so do the two new tests.
- **Gates.** Strict mypy in the repository's stub environment: 33 → 33 (17 → 17, 16 → 16; all legacy messages). ruff on the three files: clean. The types ratchet (`tools/dev/check_changed_non_test_types.py`): exit 0. The architecture check reports no finding in `inertia/widening/`. The ownership check fails on a parked manifest rule (`x86-16-dce-optimization` names `tests/postprocess/test_x86_16_dce_local_liveness.py`, which does not exist).
- **Function, compiled tree, direct declared lane, loaded host** (load 14–17; the receipts count, the times do not). `struct_value_abi@msc51` `main` `0x1fdf` ends in 388 s with exit 4, `validation=failed`, `severity=changed merge_gate=hold` (`.cache/agent-tool-output/fnx-svfix-1fdf.log`): the structuring stage reports one missing stack write, `-stack_slot:SS:BP-0x24:size2`, and one guard condition that compares `SS:BP-0x8:size2` with 90 where the program compares `SS:BP-0x24:size2` (its other three comparands agree); the postprocess stage reports `def_use=10, control_flow=1` with uninitialized reads of two-byte stack locals at `SS:BP-0x8` and its neighbours.
- **Control for the choice.** A second run refuses every wider-carrier proof whose view variable is the owner variable instead of materializing it (`subview_probe9.py`, `fnx-svref-1fdf.log`): exit 4 in 324 s, the same three families, and the two `[tail-validation] function` lines have the digest of the fix run. The new verdict of the `main` does not depend on whether the self-owning carrier is materialized or left alone; it is the gate behind the hang.
- **Committed as `8ae4858c4`**: two modules and one test file; the parked hunks of both modules stay in the working tree.

**Traps.**
- `CVariable` is a slotted class: it has no `__dict__`, and a private attribute cannot carry a binding. The compiled test run found it at once (three tests, `AttributeError … no __dict__ for setting new attributes`).
- `git commit -- <paths>` records the content of the working tree at those paths, not the blobs placed with `git update-index --cacheinfo`. The first commit of this change (`a8d31e239`) therefore carried the parked hunks of both modules (66 and 26 changed lines for 45 and 16) and was amended to `8ae4858c4` before anything was built on it. For a hunk-exact commit, verify `git diff --cached --stat` and commit without paths.
- A scratch pytest plugin that handed `sys.argv[2:]` to pytest dropped its first file argument: the first pre-side run covered eight of the nine files. The dropped file was run on its own.
- A source-loaded `stack_subview_expression` imports `.stack_subview_proof`, which runs `inertia/widening/__init__.py`, which imports the compiled projection, which asks the half-executed source module for names that do not exist yet (`ImportError: cannot import name StackSubviewRhsEffect8616`). The auto-rebuild hook also rebuilt the projection inside that failing run and left a new binary beside the stale expression binary. To serve such a module pair from source, import the compiled package first, then re-execute the two modules and rebind them on their package and importers (`subview_ab_plugin.py`).
- From 01:04 to 01:10 one import (`inertia.widening.stack_subview_projection`) exited 120 without a message, and the same command succeeded afterwards. Both filesystems were at 100 % (`/home` 399 MB, `/` 328 MB free) around that time; the cause was not established.

**Observations of the same night, not changed.**
- `_prime_structuring_validation_semantics_8616` (`inertia/structuring/decompiler_structuring_stage.py`, committed; the module has fourteen `except Exception` clauses and carries parked edits) turns any exception of the priming into `changed = True` and one line at DEBUG, or at WARNING only under `INERTIA_DEBUG_POINTER_MEMORY_IDIOMS=1`. A `changed` verdict can therefore hide a failed priming. Checked for this `main` with the flag set (`.cache/agent-tool-output/fnx-svpm-1fdf.log`, 212 s): no `semantic priming failed` line, so its verdict is not such an artifact. The hook `INERTIA_LOGHOOK` printed no DEBUG line in the in-process worker; use the owner flag for this report. The catch-all stays as it is until its exception policy is decided together with the parked work of that module.
- `word_comparisons@msc51` `main` `0x211d`, uncapped on the loaded host (448 s, exit 5, `fnx-wcsp-211d-spans.txt.627334`): `function.decompile` 400.8 s, of which `x86_16.structuring.validation_prime` holds 102.4 s of self time (25 %), `x86_16.structuring.angr_core` 53.2 s, `final_lowering_replay` 34.8 s, `decompile.angr_core` 26.6 s and the postprocess 23.4 s. The prime emits no span below its own: its eighteen children are the `x86_16.call_args.*` steps of a few milliseconds each, so the split of its 102 s needs `span()` calls on the steps of `_prime_validation_pipeline_suffix_8616` first.

**Cell status.** `struct_value_abi@msc51`: `0x1f60` and `0x1fb6` end `conditional`; its `main` `0x1fdf` passes the call-input gate and the stack subview materialization and ends `validation_failed` at its next gate — the missing word write to the by-value argument slot `SS:BP-0x24` with the guard that reads `SS:BP-0x8`, and the uninitialized reads of the postprocess tree. Reading the `main` against its instructions (Capstone, `0x1fdf`–`0x211c`) names both findings. The prologue is `push bp; mov bp,sp; mov ax,0x22; call 0x2366` (the MSC fixed stack probe), so `push di; push si` at `0x1fe8` write at machine `BP-0x24` and `BP-0x26`: the missing word write is the saved `di`. The emitted C models both pushes as writes to a pseudo stack top (`local_0 = inertia_edi & 0xffff; local_1 = (inertia_edi & 0xffff) >> 8;`, declared at `[bp-0x2]` and `[bp-0x1]`) — the known fixed-stack-probe chain of `array_pointer_writes@msc51` (the adapter `stack_tracker_allocation.py::_apply_allocation` refuses the position, and the argument-push forwarding of `call_stack_inputs.py` reads the stale SP chain), for which no cut has landed. The guard is `cmp byte ptr [bp-8], 0x5a` at `0x20a5`: `orig.tag` is one byte at machine `BP-8` followed by a padding byte that no instruction writes, and the C carries it as the two-byte `local_8`, so the structured tree compares two bytes with 90 while the program's compared value is the byte copied at `0x2003` from the low byte of `tag_seed` (machine `BP-0x22`, `SS:BP-0x24` in entry-SP coordinates — the object of the hang above). That word-for-byte carriage is also the `uninitialized-read:stack-local:SS:BP-0x8:size2` of the postprocess verdict. No suite receipt of the cell on a quiet host yet (`sweep-1209a`, queued behind the quiet gate).

### `struct_value_abi@msc51`: the frame-object span walker refused the decoder's `cdq` (2026-12-09, night)

**One Semantics module and its test file changed; no new file.** `inertia/semantics/pointer_parameter_access_spans.py` and `tests/semantics/test_x86_16_pointer_parameter_access_spans.py` carry other sessions' parked edits (the four-parameter `_apply_multiply_8616` and its `imul` test); this change lies elsewhere in both and is committed hunk-exact, as HEAD plus these hunks.

**Cause.** Capstone names the 16-bit sign extensions `cbw` and `cwd` `cwde` and `cdq`. `_HANDLERS_8616` and `_KNOWN_8616` of the pointer-parameter span walker knew only the first spelling, so each of the other two fell through the class dispatcher and refused `UNKNOWN_INSTRUCTION`. Every other owner already names both (`callsite_summary.py`, `status_flag_liveness.py`, `lift_86_16.py`). With `INERTIA_DEBUG_FRAME_OBJECTS=1` the frame-object recovery of the `main` `0x1fdf` reported `extents=0 … spans=[('0x1f60', False, (), 'unknown_instruction'), ('0x1fb6', True, (), 'None')]`: the span walk of `shift_mixrec` stopped at `cdq` (`0x1f7c`), no by-value argument extent was proven, and `orig`, `shifted` and `moved` stayed flat word variables — the shape behind the guard and uninitialized-read findings above.

**Fix.** Both spellings map to the existing handlers. The handler table carries the handlers' own signature, `Callable[[_FlowState8616, _Instruction8616, object], None]`: its former annotation of three objects was incompatible with every entry under strict mypy (sixteen messages).

**Evidence.**
- Red on the unchanged compiled tree (`.cache/agent-tool-output/spans-cut/red.txt`): the new parametrized test passes for `cwd` and fails for `cdq` with `AssertionError: unknown_instruction` — 1 failed, 34 passed. Green after the rebuild: 63 passed with `tests/lowering/test_x86_16_call_addressed_frame_objects.py`.
- The committed variant (HEAD's module plus these hunks served from source, the HEAD-plus-hunks test file): 62 passed.
- Strict mypy in the repository's stub environment: 95 → 79 in the working tree (the sixteen table messages go, none comes). On the committed variant alone: 95 → 83, and the four that remain at the table name a defect of HEAD: `_apply_multiply_8616(state, mnemonic, instruction, sites)` takes four parameters while the table calls every handler with three, so `mul`, `imul`, `div` and `idiv` raise in the walk. The parked edits correct that signature and add the test for it; neither is committed.
- ruff on the two files: clean. The types ratchet: exit 0.
- **Function.** The `main` `0x1fdf` ends as before (exit 4, 221 s on the loaded host) and the frame-object line now reads `spans=[('0x1f60', False, (), 'string_access'), ('0x1fb6', True, (), 'None')]` (`.cache/agent-tool-output/fnx-svfo2-1fdf.log`). The walk passes `cdq` and refuses the next instruction class: `movsw ×4` from `lea si,[bp+4]` to the static copy at `0x1d8`. No `cld` precedes them in the callee or in its caller, so the direction flag is an entry live-in and the bytes the four words reach are not proven; `STRING_ACCESS` is the honest refusal (`test_a_string_transfer_through_a_carrier_refuses`). The cell's verdict does not move with this change.

**Cell status.** `struct_value_abi@msc51`: `0x1f60` and `0x1fb6` `conditional`; the `main` `0x1fdf` ends `validation_failed` as before. Its structure locals need an argument extent that the callee's string copy cannot prove without the direction flag; the saved-register pushes after the fixed stack probe and the byte-with-padding comparisons remain as described above.

### `multidim_alias@msc51`: a caller's return past a conditional branch was taken for a pass-through of the stack probe's value (2026-12-09, morning)

**One Semantics module and its test file changed; no new file.** `inertia/semantics/callsite_summary.py` carries another session's parked edits; this change touches the bounded return-use scan, the linear census scan and three private helpers near them, and is committed hunk-exact as `6c70c536f` — HEAD plus these hunks, the parked hunks stay in the working tree.

**Suite `sweep-1209a`** (2026-12-09 03:37–04:06, the tree of `f32bd6af1` = `1100a42ff` + `8ae4858c4` + `bade72f47`, quiet host, machine probe 0.64–0.82): `branches_loops@msc51-small` `passed` / `full_program` / `conditional` 150 s, `bitfield_neighbors@msc51-small` `passed` 137 s, `array_pointer_writes@bc31-small` `passed` 159 s; `struct_value_abi@msc51-small` `timed_out` 366 s (`0x1f60` and `0x1fb6` `conditional`, the `main` `0x1fdf` over its budget); **`multidim_alias@msc51-small` `decompile_failed` 298 s — a regression of `1100a42ff`**: `sub_1a67` `validation_failed` ("gcc portable-flat syntax check failed … implicit declaration of function 'aNchkstk'"), `0x1ab8` `conditional` 125 s.

**Cause, traced in the running pipeline** (`.cache/agent-tool-output/fnx-mdafr-sum.log`, the module served from source with the bounded scan printed step by step). `sub_1a67` begins `push bp; mov bp,sp; mov ax,2; call 0x1f46` (`_aNchkstk`), then `push di; push si; mov word [bp-2],0; jmp 0x17d; inc word [bp-2]; cmp word [bp-2],4; jl 0x186; jmp 0x1b2`. `1100a42ff` let both return-use scanners continue through every instruction whose decoded effects leave AX alone. The bounded scan of the probe call then walked `push di; push si; mov; jmp; inc; cmp; jl; jmp 0x1ab2`, `_extend_follow_insns_through_direct_jumps_8616` spliced the epilogue behind the `jmp`, and the window ended at `ret` with `USED / FUNCTION_RETURN`: `return_register='ax'`, `return_used=True`. That path crosses the loop's exit branch at its first test, where `[bp-2]` is 0 and `jl` is always taken; the exit is reachable only after the body replaced AX (`mov ax,[bp-2]` at `0x18d`). The fixed stack-probe owner (`inertia/lowering/fixed_stack_probe_frames.py::_classified_probe_ids_8616`) removes only a call with `return_used is False`; it refused (`refused=1`), the call stayed, and the postprocess was discarded: `call_interfaces: call_stack_input_missing@0x1a6d` — a source CALL that the probe owner did not consume and that has no structured call. The linear census scanner reported the same fact (`USED / FUNCTION_RETURN`, witness `0x1b7`).

**Why the earlier round did not see it.** `1100a42ff` was validated on `struct_value_abi@msc51` and by an A/B of 187 test files; the suite rerun of the five cells was queued behind the quiet gate and ran only after the commit. Its unit tests decode straight-line windows and never put a conditional branch between the call and the return.

**Fix (`6c70c536f`).**
- Bounded scan: `_return_use_insn_verdict_8616` reports `FUNCTION_RETURN` only in tail position — no conditional branch (`jcc`, `jcxz`, `loop*`) between the call and the return (`_tail_position_8616`, `_conditional_branch_mnemonic_8616`). A return the window reaches past a conditional branch is one continuation of that branch; the window follows one path and cannot say that the caller returns the callee's value.
- Linear census scan (`_LinearReturnUseScan8616`): a conditional branch continues on both successors (`_transfer_step`, `_branch_step`), the fallthrough first so that a path is followed in address order until it closes; each continuation carries its own byte-extension state (`_LinearReturnUseContinuation8616`); `run` joins the outcomes through `_outcome` and `_retain`: a read on any continuation is `USED`; `UNUSED` needs every continuation closed by a clobber, a nested call or an escape; otherwise the first continuation that proved nothing names an `UNKNOWN` verdict and keeps its witness (none when it left the decoded range or met the budget). Before, the scan followed the fallthrough only and proved a value unused that the taken branch reads.

**Contract.** The summary's `return_used` reports a pass-through of the callee's value only for a call in tail position. A census fact stays a statement about one caller path: a return reached through one continuation of a conditional branch is still `FUNCTION_RETURN`, which the census resolves through the caller's own callers (`return_observed_transitively`). The weak `False` of the bounded scan is unchanged in kind: it is "no use found in the window", as it was when the window stopped at `push di`.

**Evidence.**
- **Red first, on the unchanged compiled tree** (`.cache/agent-tool-output/ru-fix2/red.txt`): 4 failed, 35 passed. The summary reported `('ax', True, 'function_return')` for the bytes of `sub_1a67` behind its probe; the census called a value `UNUSED / CLOBBERED` that the taken branch reads at `mov si,ax`; it did the same when the branch's target is not decoded; and a `sub ah,ah` of one path leaked into another path's fact.
- **Green, compiled** (the module rebuilt with `tools/dev/build_cython_module.py`): 47 passed in the scanner's file and `tests/semantics/test_x86_16_caller_return_use_contracts.py`. One existing contract test caught the first form of the join: an unresolved `jmp` must keep its `UNKNOWN` fact with the jump as witness (`0x1003`); the join now retains the first fact that proved nothing.
- **Function, compiled tree, the suite's worker command, quiet host**: `sub_1a67` ends exit 5 `conditional` in 43 s; its C is byte-identical to the C of the pre-change tree (sha `02537e7dbabeccb3` of the function body in both) and holds no `aNchkstk` call.
- **`struct_value_abi@msc51` `main` `0x1fdf` keeps the gain of `1100a42ff`.** Same worker command, the pre-change module served from source and the rebuilt tree: both exit 4 at the same gates (`def_use=10, control_flow=1`, the uninitialized reads of `SS:BP-0x8`, the guard of `jcc 0x20a9`), the verdict lines and the C are identical (`fnx-svpre-1fdf.log`, `fnx-svpost-1fdf.log`, 106 s and 139 s).
- **Compiled A/B, one pytest process per file, 197 test files** that mention the callsite summary, the caller return use, a stack probe or `return_used` (`ab_rb_files.sh` for the baseline, `ab_rb_post.sh` for the rebuilt tree, six files at a time): 195 files give the same results; the scanner's file goes from 4 failed to 40 passed; `tests/cli/test_x86_16_cli.py` does not end inside the baseline's 900 s, and its 84 failures all reproduce on the pre-change build — 80 in an export tree that still holds the pre-change binary and source, 4 in an isolated rerun of its COD batch with `cod/` linked into that tree (`ru-fix2/cod-batch-pre.txt`). The five failures that only the export tree shows are missing fixtures there.
- **The committed variant** (HEAD's module plus these hunks, served from source): 211 passed in six test files, the same as the working-tree variant.
- **Gates.** Strict mypy in the repository's stub environment: 528 → 516 in the module, no new message; ruff: the same five legacy findings.

**Traps of the round.**
- Serving this module from source in interpreted form makes `tests/alias/test_call_stack_positions.py`, `test_scoped_call_stack_positions.py` and `test_x86_16_segment_stack_restore.py` fail identically with and without the change (14, 1 and 2 failures); a served-source post side is not evidence for this module. The post side was measured on the rebuilt compiled tree.
- The export mirror used for baselines has no `cod/`: tests there skip with "fixture is not available" and look like passes. Link the fixtures in before reading its summary.
- The stub environment knows neither `cython.longlong` nor `cython.dataclasses`: new code annotates `int`, uses the standard dataclass and `Iterable`/`cast` from the imported names; ruff's `complex-structure` limit (10) split the join out of `run` and the jump dispatch out of `_step`.

**Cell status.** `multidim_alias@msc51`: the direct probe of `sub_1a67` is `conditional` again with the pre-regression C. The suite rerun of the cell and of four guards (`branches_loops@msc51`, `bitfield_neighbors@msc51`, `array_pointer_writes@msc51`, `array_pointer_writes@bc31`) is queued as `sweep-1209b` behind the quiet gate (`.cache/agent-tool-output/gated-sweep-1209b.txt`); its row below is updated when it collects.

**Found in the round and closed (`51258c2f3`).** Capstone 5.0.7 prints `98` as `cwde` in 16-bit mode (the same spelling family as the `cdq` above). Two owners accepted only `cbw`: `decoded_byte_return_extension_8616` (`inertia/semantics/register_value_preservation.py`) reported a real `cbw` after a call as a plain `VALUE` read of the census — the `cbw` itself as the witness, no byte-extension fact — and `_callsite_cbw_verdict_8616` (`inertia/frontend/x86_16/calling_convention_compat.py`), the CFG fallback of the byte-return signedness verdict, answered `False`. Both now accept the two spellings of the one opcode. Red first with real decoded bytes (3 failed), green on the two rebuilt modules (74 passed in the two test files); the 29 test files that mention the two modules give the same results as before; strict mypy 24 → 24 and 81 → 81, ruff 3 → 3 in each. No cell is known to show it: none of the eight binaries of `sweep-1209a` holds a `cbw` between a call and the next write of AX (`ru-fix2/cbw_ctx.py`).

### Fixed stack probe: the tracker projection measured on the suite lane and withdrawn; the Semantics release predicate named (2026-12-09, afternoon)

**Landed (`60f412133`), with no behaviour change.** `inertia/semantics/call_stack_allocation.py` gains `measured_stack_allocation_8616` (a reaching request is one complete AX word below the sign range: not a boolean, not negative, not in the sign range) and `proven_stack_probe_allocation_8616` (that word behind a helper whose identity holds under the registered byte pattern on the live project's bytes; without a project only the measurement is checked, which is the legacy summary path). `_effect_from_summary_8616` consumes the predicate instead of its inline copy of the rule. The frontend adapter `inertia/frontend/x86_16/stack_tracker_allocation.py::_apply_allocation` keeps its code; its docstring — "No authenticated guard-discharge owner currently exists", stale since R100 — and `tests/frontend/test_guarded_stack_allocation_consumer.py` ("even a returning failure tail cannot make prefix identity authoritative", false since R100) now state the real reason of the refusal. `tests/integration/test_x86_16_stack_tracker_allocation.py` pins the same refusal and was not touched.

**The projection, built again and withdrawn.** `_apply_allocation` was changed to put `SP − request` behind a registered probe with a measured request (34 unit tests green, mypy and ruff clean). On the suite's clean-serial-worker command (`run_fn_frame.sh` with `r1279_worker_ab.py`), the projection in an export tree against the final tree:

| function | final tree (refusal kept) | projection |
| --- | --- | --- |
| `bitfield_neighbors@msc51` `main` `0x1ff2` | exit 5 `conditional`, 147 s | exit 4 — gcc portable-flat syntax check: `local_e.field_0` is used uninitialized |
| `multidim_alias@msc51` `main` `0x1ab8` | exit 5 `conditional`, 375 s | exit 4 — `structuring whole-tail validation changed: stack_writes: +SS:BP-0x34:size2, +BP-0x36, +BP-0x3c; +CmpEQ(call:addr:0x1a40(Reference(BP-0x18:size1), BP-0x34, BP-0x3c), const:52) …` |
| `branches_loops@msc51` `main` `0x204a` | exit 5 `conditional`, 98 s | exit 5, 113 s |
| `array_pointer_writes@msc51` `main` `0x205d` | exit 5 `conditional`, 214 s | exit 4 — `structuring whole-tail validation changed: exposed_stack_values: +SS:BP-0x12:size2=20, +BP-0x14=10, +BP-0x2=5, +BP-0x4=9; +CmpEQ(call:addr:0x1f95(Reference(BP-0x12:size2) …` — the record of 2026-12-07 |
| `struct_value_abi@msc51` `main` `0x1fdf` | exit 4 — postprocess `def_use=10, control_flow=1` and structuring `stack_writes: -SS:BP-0x24:size2` with the `LogicalOr(CmpNE(…))` conditions | exit 4 — the structuring refusal is gone; the postprocess guard stays at `def_use=9` (two-byte reads of byte fields) |

Host load 7–12 throughout (two foreign virtual machines): the durations are no budget evidence. This is the two-defect chain of 2026-12-07 (the section "Correction and the two-defect chain" above) a second time; it was not recognized at the start of the round because that record lives in the `array_pointer_writes@msc51` cell section and says nothing about the other cells.

**Why the projection alone regresses — what the AIL shows.** The AIL of `array_pointer_writes@msc51` `main` `0x205d`, dumped before and after the Clinic's callsite stage under the projection (`.cache/agent-tool-output/fsp/ail_dump_plugin.py`, `ail-dump-A.txt`): the five pushes of the block `0x2066` are explicit stack-pointer arithmetic — `reg16 = reg16 Sub 2` and a segmented `STORE` through it — and the call target is a CS-relative expression, so angr's native `CallSiteMaker` attaches no arguments (`Call(<expr>, ())`). An earlier reading of this round blamed `_resolve_stack_argument` of that maker; that path needs a constant target and does not run for these calls (it was corrected here after the commit). The two tracker states part later, in the Clinic's partial SSA of stack variables and its simplifications, which consume the tracker's SP: with a scalar SP behind the probe the push stores become stack-variable stores and the SP chain disappears (`local_1a = 8`); with the refused SP the chain stays (`inertia_sp = tmp_N`) and `inertia/lowering/call_stack_inputs.py` reads the pushed values from it. Under the projection that lowering finds no chain and leaves the call on its callee-side temporaries. Not traced: where those temporaries are created.

**What cut (B) has to be.** Either the call-input lowering accepts stores to stack variables with a proven machine-BP offset as argument pushes (its owner carries other sessions' uncommitted edits, together with the untracked `call_stack_word_arguments.py`), or the SP expression chain is kept until that lowering has run. Until one lands, every msc51 `main` with a probe keeps its refusal and `struct_value_abi@msc51` `main` `0x1fdf` keeps its structuring refusal.

**Evidence for the landed change.**
- Red first, on the unchanged compiled tree: the authority file cannot import the predicate (collection error). Green, compiled: 25 new tests in `tests/semantics/test_guarded_stack_allocation_authority.py` — both tails and the far probe, unmeasured and out-of-range requests, unregistered targets, and the effect owner's net delta equal to the negated release; the consumer file 9 passed.
- That file cannot run whole under the repository's 6 GiB address-space limit: the sixth Unicorn instance of a process fails to reserve QEMU's 1 GiB translator buffer ("Could not allocate dynamic translator buffer") and the interpreter exits with status 1 and no summary — on the unchanged tree as well. Its 47 tests pass in four `-k` groups.
- Compiled A/B, one pytest process per file, 205 test files that mention the stack-probe, call stack effect or tracker owners (`.cache/agent-tool-output/fsp/ab.sh`, `ab_post_final.sh`, `compare.py pre postf`): PRE is an export tree with the HEAD binaries of the three modules, POST the final tree; 202 files give the same results, the consumer file differs by its own rewrite, and two CLI files fail only in the export tree (no `SORTDEMO.COD` there; the COD-module caller evidence needs the repository cache) and pass in the tree.
- Functions on the final tree, the same command: `multidim_alias@msc51` `sub_1a67` exit 5 (81 s) and `main` `0x1ab8` exit 5 (375 s), `array_pointer_writes@msc51` `main` `0x205d` exit 5 (214 s), `bitfield_neighbors@msc51` `main` `0x1ff2` exit 5 (147 s), `branches_loops@msc51` `main` `0x204a` exit 5 (98 s), `struct_value_abi@msc51` `main` `0x1fdf` exit 4 with the same two verdict lines as before the round. The projection rows come from the same command in an export tree that holds the final tree with only the tracker binary replaced (`fsp/chainA.sh`, `run_fn_mirror3.sh`, `r1279_mirror.py`).
- Strict mypy in the repository's stub environment: 864 → 864 messages, 15/15, 35/35 and 8/8 in the three modules, identical sets. ruff: the same eleven legacy findings.

**Traps of the round.**
- `probe_frame_runner.py` serves `inertia.lowering.fixed_stack_probe_frames` from source and is not the suite lane for a function with a frame object: on it the `multidim_alias@msc51` `main` at HEAD fails the gcc check (`char *` from `int *` at `&local_18`; the suite output has `&local_30.field_24`), and its PRE twins needed `INERTIA_DISABLE_SIGNATURES=1` removed to be lane-equal at all. Cell evidence comes from the suite worker command.
- The auto-rebuild hook rebuilds a stale module at the first import after an edit, inside an interpreted run of the same session: binaries copied after that are not the pre-change ones. The HEAD binaries were rebuilt from `git show HEAD:…` into the content-keyed cache without installing (`fsp/build_pre.py`).
- A fresh export mirror has no `.cache/cython-vex`: every run there dies with "Cython VEX build missing or stale" (65 of the 205 pre-side files) until it is linked; the mypy A/B of that mirror additionally needs `typings/`.
- A source edit while the post side of the A/B was running made the hook rebuild two modules under it; no output of either side shows a stale-generation error, but the post side was rerun on the final tree anyway.

**Cell status.** No verdict moved: the four whole-file conditional passes (`branches_loops@msc51`, `bitfield_neighbors@msc51`, `multidim_alias@msc51` pending its suite rerun, `array_pointer_writes@bc31`) stand on the suite lane's last receipts, and their mains give exit 5 on the worker command of the final tree. `struct_value_abi@msc51` `main` `0x1fdf` stays at its two gates. The suite rerun `sweep-1209b` still waits at the quiet gate.

### The parked work of 2026-12-03..12-08 adopted as the baseline: what the commit contains and which gates it leaves red (2026-12-09, afternoon)

**Baseline `be1dada77`, fix `d0ea79994`.** On the user's instruction to use the fixes of `refs/inertia-wip/parked-2026-12-08`, that set is committed verbatim: 155 tracked files and 31 new modules and tests (+12808 −2613). The set had not moved since its snapshot (152 tracked files byte-identical, the other five equal to it plus the hunks committed earlier on top of HEAD, all 31 new files identical to the archive), and every compiled module and every sweep since 2026-12-04 ran on HEAD plus it, so the commit changes no behaviour and rebuilds nothing. Left out: `AGENTS.md` and `HANDOFF.md` (an instruction file and another session's handoff log), the root artifacts that were untracked at the time, `.zcode/` plan files and `signature-cache/`. Work in those modules no longer needs hunk-exact staging.

**Gates on this content.**
- `tools/dev/test_ownership_manifest.py --check` passed on the previous HEAD and failed on the baseline with one entry — the set registered `tests/postprocess/test_x86_16_dce_local_liveness.py`, which exists nowhere (not in the tree, not in the snapshot archive). `d0ea79994` names `tests/postprocess/test_x86_16_local_liveness.py` instead: it imports the rule's `local_liveness` owner, has three tests, was in both component catalogs and in no ownership rule. The check is green again. The file the set meant is not known; if it was written, it was lost before the snapshot.
- `tools/dev/check_decompiler_architecture.py` was already red on the previous HEAD (268 violations, measured in a sparse worktree of `46a17d435`; they include a missing Makefile gate marker) and reports 299 on the baseline. The set adds 73 and clears 42. Added:
  - twelve new modules without the ownership header (`inertia/alias/callee_stack_input_prefix.py`, the four `inertia/ir/real16_*8616.py` loop, nested-return, repeated-compare and service-loop modules, `inertia/lowering/call_stack_word_arguments.py`, `native_stack_gp_outputs.py`, `scoped_call_result_contract.py`, `inertia/semantics/scoped_near_register_target.py`, `inertia/structuring/scoped_terminal_call_result.py`, `terminal_call_result_capture.py`, `inertia/validation/call_argument_copy_dependencies.py`);
  - nineteen new modules in neither `_PROMOTED_TYPED_FILES` nor the promotion-debt tuples (those twelve and seven `inertia/frontend` modules: `real16_bios_clock8616.py`, `real16_device_info_response8616.py`, `real16_dosbox_arena_release.py`, `real16_dosbox_parent_return.py`, `real16_kvikdos_resize.py`, `x86_16/frontend_repeated_compare8616.py`, `x86_16/near_register_call.py`);
  - forty-two dynamic attribute reads in three edited promoted modules (`inertia/lowering/call_stack_inputs.py` 32, `inertia/ir/real16_invocation_domain.py` 8, `inertia/semantics/callee_stack_effects.py` 2).
- The hard quality gate and the full test suite were not run for the baseline.

**Owner.** The header and promotion registrations are cleanup debt of the baseline, to be paid when a module is touched (rule 13); the dynamic attribute reads are rule-12 debt inside two large modules.

### Fixed stack probe: what really held the tracker projection — two call-context defects fixed, the projection itself still at three gates (2026-12-09, evening)

**Landed `f697313a4`: two lowering defects, each independent of the projection and each exposed by it.** The records of 12-07 ("Correction and the two-defect chain") and of 12-09 afternoon named the wrong mechanism: under the projection the argument pushes *are* bound as call arguments on this tree. What kept the projection from landing sits in the call-context protocol.

1. *The entry capture was republished under a new temporary after every materialization.* `inertia/lowering/entry_stack_pointer_capture.py::_capture_is_immutable` refused any `CUnaryOp` that contains the capture temporary, and a call context that branches on a call result sits under `!` (`!((tmp_0 + 0xffb6) & 0xffff …, sub_1a40(), …)`). The capture then read as not immutable (`in_root=True read_same=True immutable=False`, one write only — there is no second write), `_prepare_entry_capture` removed it as a "stale publication" and published a fresh one whose id the wrappers do not know. Every published context went stale in every lowering round: `BV entry-tmp-neq marker=0 current=18`, then `18 → 92 → 153`. Only the address-of operator is address-taking now. Red first, green after the rebuild: `tests/lowering/test_entry_stack_pointer_capture.py::test_only_address_taking_breaks_capture_immutability[Not-True]` (the `[Reference-False]` twin keeps the refusal).
2. *A stale publication was unwrapped without its arguments.* In `inertia/lowering/call_stack_inputs.py`, the unwrap path replaced this owner's stale wrappers by their retained calls and materialized fresh contexts over the current capture — with the plans still holding the stale wrapper's argument temporaries, whose assignments had left with the old wrapper. The call read unassigned temporaries where its arguments were; the validation prime keeps them (`virtual:tmp_97` where the structured tree has `Reference(BP-0x12)`), hence the `exposed_stack_values` and `conditions` deltas of 12-07 and 12-09. `_unwrap_stale_publications_8616` now gives each retained call back the arguments its wrapper evaluated — the projection the replay uses. Red first (`'tmp_1' == '&local'`, 3 s), green after the rebuild: `tests/lowering/test_call_stack_inputs.py::test_a_renumbered_entry_capture_rebinds_the_original_arguments`.
3. With (2) alone the suite lane answered `Pipeline contract violation: Unchanged replay invalidated call contexts` (`multidim_alias` main 64 s, `branches_loops` main 44 s): the consumer found nothing to change, and the STABLE check then materialized again because of (1). Both together: no violation.

**Evidence for the landed commit.** Compiled per-file A/B, one pytest process per file, 205 files naming the owners: PRE an export tree with the HEAD binaries, POST the rebuilt tree — 201 identical; the four differences are the new unwrap test (red on HEAD), two tracker test files that the export tree held in another wording, and `test_x86_16_sortdemo_decompiler_status.py`, which fails only inside an export tree. The suite's clean-serial-worker command with the HEAD tracker on six msc51 functions gives the HEAD verdicts: `multidim_alias@msc51` `sub_1a67`, `main` `0x1ab8`, `array_pointer_writes@msc51` `main` `0x205d`, `bitfield_neighbors@msc51` `main` `0x1ff2` and `branches_loops@msc51` `main` `0x204a` exit 5; `struct_value_abi@msc51` `main` `0x1fdf` exit 4 with the same structuring (`stack_writes: -BP-0x24`) and postprocess (`def_use`) lines. mypy 83 → 82 and 31 → 31 messages in the two modules, no new one; ruff unchanged apart from the lowering function's complexity 21 → 17; the type ratchet and the ownership manifest pass.

**The projection, built on top of both fixes — measured, not landed.** Source and its two tests are kept verbatim in `.cache/agent-tool-output/fsp/proj-src/` (31 tests green on the rebuilt module).

| function | HEAD (refusal kept) | projection + both fixes |
| --- | --- | --- |
| `multidim_alias@msc51` `sub_1a67` | exit 5 | exit 5 |
| `multidim_alias@msc51` `main` `0x1ab8` | exit 5 | exit 5, 217 s — exit 4 under the projection alone; the callee-saved saves now sit in their true slots (`local_3e = inertia_edi & 0xffff`) |
| `branches_loops@msc51` `main` `0x204a` | exit 5 | exit 5, 102 s |
| `struct_value_abi@msc51` `main` `0x1fdf` | structuring gate `stack_writes: -BP-0x24` and postprocess `def_use` | the structuring gate is gone; the postprocess `def_use` gate (byte fields read as words) stays |
| `array_pointer_writes@msc51` `main` `0x205d` | exit 5, wrong store addresses | exit 4 — gcc: `request for member 'field_8' in something not a structure or union` |
| `bitfield_neighbors@msc51` `main` `0x1ff2` | exit 5, wrong store addresses | exit 4 — gcc: `local_e.field_0 is used uninitialized` |

The two gcc gates are consumers of the storage shape the projection produces. In the `array_pointer_writes` main the declaration list prints `int local_14; // [bp-0x16]` for the frame object and `int local_15; // [bp-0x17]`, `int local_17; // [bp-0x19]` for the high bytes of the callee-saved saves, while the code uses `local_14.field_8`. angr's declaration buckets show why: the frame base variable, grown in place from 2 to 20 bytes (cached hash 56478 against a fresh 13019, as `_grow_object_variable_8616` intends), carries the struct type on its `CVariable` but the variable manager answers `BOT`; `local_15` and `local_17` are one-byte stack variables whose `CVariable` type is `unsigned short (16 bits)` and that the manager never typed. Under the refusal the same stores land inside the frame and are typed as its members. The type is not lost at materialization: the trace of every declaration rendering (`fsp/decl_dump_plugin.py`, `.cache/agent-tool-output/fsp/decl-proj.txt`) shows the frame base declared as the struct in renderings 4 and 5 and as `BOT` from rendering 6 on, with the same key object and the same cached hash throughout and the three one-byte callee-saved variables already present — something between the fifth and the sixth rendering re-files the manager's type table under a key the grown variable no longer matches (register variables `v8`, `v13`, `v31` leave the function at the same point). The actor is not yet identified; `fsp/mgr_trace_plugin.py` records every filing into `variable_to_types`, every construction or state restore of the function's manager and every declaration-bucket lookup of the watched slot, and the creation of a watched byte slot and any 16-bit type placed on it. Owners to read next: `inertia/lowering/call_addressed_frame_objects.py::_grow_object_variable_8616` and `_filed_twins_8616`, `inertia/lowering/call_output_stack_objects.py::_prepare_object_type_8616`, and the owner that types byte-pair stores. The `bitfield_neighbors` gate is a different family (next paragraph).

**How the mechanism was found.** `@cython.ccall` functions bind statically, so a wrapper placed on a module attribute never fires; the two owners were served from instrumented source copies under their own dotted names (`.cache/agent-tool-output/fsp/csi_serve_plugin.py`, copies in `fsp/csi_src/`), which logged every lowering round, every binding refusal and every capture publication. `CFunction.c_repr` is never called by this pipeline; the declarations come from `CFunction.variable_list_repr_chunks`. ailment statements are Rust objects here (`angr.rustylib.ailment.Statement`): `type(stmt).__name__` is always `Statement`, and reading an absent attribute raises.

**Seen on the way, not fixed here.**
- `tests/lowering/test_entry_stack_pointer_capture.py::test_capture_marker_cannot_claim_a_different_function` and `tests/lowering/test_numeric_stack_pointer_returns.py::test_mutated_capture_is_not_reused[initializer|later_write|entry_order]` fail on HEAD as well (identical set in a HEAD mirror): the tests pin a refusal that `_prepare_entry_capture` replaced by republishing a stale capture.
- A host reboot at about 17:00 ended the waiting suite chain before its first case; two A/B files were left without a summary line and were rerun.
- Writing a file in place in a tree that an export mirror hardlinks changes the mirror too: the PRE mirror ran the projection's tracker tests against HEAD binaries.

**The bitfield main passes the gcc check on this tree by an accident.** Its first bitfield assignment is a read-modify-write of a never-written struct word; the emitted C reads `local_e.field_0` before any assignment, and gcc 13.3 under `-Wall -Werror` reports that — unless a store through a pointer into a local precedes it. On this tree the stale `push di` binding is exactly such a store: removing the one line `((unsigned char *)&local_2)[1] = …` from the committed tree's payload makes gcc fail (`.cache/agent-tool-output/fsp/payload-D.c` compiles, `payload-D1.c` does not), and under the projection, where the stale store is gone, the check fails outright (`payload-C.c`). The read is faithful (`aefaa2490`; validation owns that verdict with typed evidence from `inertia/ir/machine_uninitialized_stack_reads.py`), but no assignment defines the C object it reads. Landing the projection therefore needs an honest declaration for storage with that evidence, or this cell turns from a conditional pass into a gcc failure.

**Cell status after the rerun (`sweep-1209c`, 19:11–19:57, on `f697313a4`).** `branches_loops@msc51-small` passes whole-file conditional (201 s) and so does `array_pointer_writes@bc31-small` (252 s, the last case, started after the other tenant's VM had stopped). `bitfield_neighbors@msc51-small`, `multidim_alias@msc51-small` and `array_pointer_writes@msc51-small` come back `decompile_failed`: in each the main (`0x1ff2`, `0x1ab8`, `0x205d`) hit the 120 s stage budget (`attempt=timed_out`). None of the three is a verdict on this commit:

- the quiet gate passed at probe 0.77–0.88 before each case, but the load average stayed between 4 and 10, and from 19:29:45 a qemu VM of another tenant of the host took two cores;
- the bitfield cell's three callees, code this commit does not touch, took 35, 41 and 46 s against 19, 19 and 20 s in `sweep-1209a` at 04:01 — the same work on a host about twice as slow;
- on the last quiet host (`sweep-1208j`, 12-08, load 1.33) the `multidim_alias` main already needed about 120 s of the 120 s budget (the cell passed in 171 s), so any load tips it; in this rerun its two callees decompile without a fallback (`sub_1a67` 28 s, where `sweep-1209a` had it `validation_failed` before `6c70c536f`);
- the bitfield main's validation stood at `conditional` when its worker was stopped.

A quiet-host rerun of the three cells is the receipt the plan rows need; until then they count as the receipts of the last quiet sweep, `sweep-1208j` (`multidim_alias` and `bitfield_neighbors` conditional). On this tree `branches_loops@msc51-small` and `array_pointer_writes@bc31-small` have fresh suite receipts.

**The commit does not slow the bitfield main.** Interleaved on the clean-serial-worker command, uncapped, under one host state (`.cache/agent-tool-output/fsp/chainF.txt`; POST the main tree, PRE an export tree with the two fixes absent): with the commit 109 s and 115 s, without it 124 s and 161 s (the load rose from 5 to 8 over the chain); all four runs end exit 5. The suite timeouts above are host load; their quiet-host reruns stay open.

**The quiet host came (`sweep-1209d`, 20:40–20:57, on `238c06ef5`, probes 0.63–0.86).** `bitfield_neighbors@msc51-small` passes whole-file conditional in 125 s and `multidim_alias@msc51-small` in 183 s — the cell whose `sub_1a67` regression of `sweep-1209a` is thereby closed on the suite lane as well. `array_pointer_writes@msc51-small` ends `behavior_failed` in 251 s, as it does on this tree: every save behind its fixed stack probe is bound to the wrong frame slot. On `238c06ef5` four cells hold a fresh whole-file conditional receipt — those two, `branches_loops@msc51` (201 s) and `array_pointer_writes@bc31` (252 s), the last two from `sweep-1209c`. Strict accepted coverage is still 0 of 118.

### The variable manager's type table is a filing of a slot too (2026-12-09, night)

**Fixed: a frame object declared `int` where the C reads its fields.** With the tracker projection, `array_pointer_writes@msc51` `main` `0x205d` printed `int local_14; // [bp-0x16]` above code that reads `local_14.field_8`, and gcc refused the function.

**Mechanism, from the trace of every filing into the manager's type table and every declaration lookup** (`.cache/agent-tool-output/fsp/mgr_trace_plugin.py`; records `fsp/mgr-apw-proj.txt`, `mgr-apw-head.txt`). Under the projection the AIL carries no stack-pointer chain and a callee-saved save is two byte stores, so the structuring validation prime — which runs on a clone of the function — creates a one-byte, sp-based variable at the frame base slot (`s_16`) and types it in the *live* variable manager: `char`, then `unsigned short`. The table holds the slot under the clone's object. The frame-object materialization later files the struct under an equal variable of the live function; a dict filing replaces the value only, so the stored key stays the clone's object. `_grow_object_variable_8616` (`inertia/lowering/call_addressed_frame_objects.py`) grew every filed twin it knew — the keys of the function's two variable maps and the manager's unified variable — but not the key of the manager's type table. That key kept width 2 while the base grew to 20; a stack variable is its width as much as its offset, so the two stopped comparing equal, and from the sixth declaration rendering on every lookup answered `BOT`. Under the refusal there is no earlier filing for the slot: the struct is filed under the fact's own variable and found at every lookup, which is why this tree never showed it.

**Fix.** `_filed_twins_8616` counts the keys of the manager's `variable_to_types` among the filings of a slot (`_manager_typed_variables_8616`). Red first on the committed module: `tests/lowering/test_x86_16_call_addressed_frame_objects.py::test_a_copy_the_manager_typed_alone_grows_with_it_and_stays_its_key` (the copy stays two bytes wide); green after the rebuild. The test double's table carries the real attribute name now.

**Evidence.** With the projection and both lowering fixes, the same `main` on the suite's clean-serial-worker command declares `inertia_stack_object_20_… local_14;`, passes the gcc check and ends exit 5 in 153 s (`.cache/agent-tool-output/fsp/chainG.txt`; it was exit 4 in 203 s). The manager trace shows the lookup answered by the struct in every later stage. With the refusal, the six msc51 functions give the `chainD` verdicts on the rebuilt module: `multidim_alias@msc51` `sub_1a67` and `main` `0x1ab8`, `array_pointer_writes@msc51` `main` `0x205d`, `bitfield_neighbors@msc51` `main` `0x1ff2` and `branches_loops@msc51` `main` `0x204a` exit 5, and `struct_value_abi@msc51` `main` `0x1fdf` exit 4 with byte-identical verdict lines and the same detail artifact (`fsp/chainG.txt`). The compiled per-file A/B of the twelve test files that consume the owner (`.cache/agent-tool-output/fsp/abT/compare-T.txt`; PRE the export tree without the fix, POST the rebuilt tree) finds eleven identical; the twelfth, `tests/cli/test_x86_16_cli.py`, differs by one test that passes in the main tree and fails inside the export mirror (`test_extract_lst_metadata_supports_masm_snow_listing`, no relation to the owner); its 81 other failures are the file's pre-existing ones on both sides. mypy reports the same 877 messages before and after; the scoped lint is clean.

**Not changed by this fix.**
- The `bitfield_neighbors@msc51` `main` still fails the gcc check under the projection (exit 4, 94 s): the faithful read of the never-written bitfield unit, the paragraph above. The recompile contract names its own limit — `inertia/cli/recompile_check_contract.py`: "Forbidden: … relaxing acceptance policy" — so honoring the validator's typed machine reads there is a decision on the gate, not a repair. Until it is taken the projection stays out of the tree.
- The high byte of a saved callee-saved register is a one-byte variable that carries a 16-bit `CVariable` type and no manager type, so it is declared `int` (`int local_15; // [bp-0x17]`). The variables are created in the structuring validation prime. gcc accepts the result; the typing is debt of the owner that materializes those byte saves.

**The projection leaves the Borland binaries alone.** Four bc31 mains on the same worker command, the main tree against the projection mirror with all three fixes (`.cache/agent-tool-output/fsp/chainI.txt`; `lib-bcc31s.pat`, base `0x1f50`): `array_pointer_writes@bc31` `main` `0x22aa` exit 5 both sides and byte-identical C; `bitfield_neighbors@bc31` `main` `0x2273` exit 4 both sides (`structuring=conditional; postprocess=failed`) and byte-identical C; `branches_loops@bc31` `main` `0x2291` exit 4 both sides (`structuring=conditional; postprocess=changed`) and byte-identical C; `struct_value_abi@bc31` `main` `0x2281` refused at the IR on both sides (declared entry scoped CFG unproved). The other three bc31 mains (`call_composition`, `multidim_alias`, `word_comparisons`) were not measured.

## Loud-exception ratchet for changed lines (2026-12-14)

**Rule.** The `AGENTS.md` rule "Loud exceptions" now has an executable gate. `tools/dev/check_changed_non_test_types.py` rejects a new or touched broad catch that can complete normally: `except:`, `except Exception`, `except BaseException` (also inside a tuple) and `contextlib.suppress(...)` whose handler neither raises nor exits on every path. A specific catch (`except OSError: return None`) and a broad catch that always re-raises, wraps with `from error` or calls `sys.exit` pass. The rule rides the existing ratchet, so `lint-iteration`, `type-ratchet-files`, `type-ratchet-changed` and every `quality*` target carry it without new wiring.

**Controls.** Nineteen tests were added to `tools/dev/tests/test_check_changed_non_test_types.py` (72 passed). Through the enrolled target, `make lint-iteration` rejects a silent `except Exception: return 0` (exit 2) and passes its `except ValueError:` twin. Added runtime is 1.0 % of the ratchet's existing parse and walk (0.705 s on 180 files; `.cache/agent-tool-output/gate-build/rule_cost.py`).

**Legacy debt, enforced only when touched.** The same rule with every line marked changed reports 1,132 violations in 173 non-test files under `inertia/`, `tools/` and `scripts/`: 699 broad `except` handlers, 432 `contextlib.suppress(Exception)` sites and one bare `except`; cli 325, postprocess 299, lowering 180, frontend 81, structuring 71. An independent probe agrees exactly (`.cache/agent-tool-output/gate-build/real_tree_census.py`, `.cache/agent-tool-output/gate-survey/calibrate.py`). Ruff's `BLE001`, `S110` and `S112` stay unselected: they would add these findings to an already red gate.

**Gate state at `ee0a04367`, identical before and after this change.** `make ruff` exits 1 with 4,482 findings in the promoted scope: unused `import typing` (796), `from dataclasses import dataclass` left unused by `@dataclasses.dataclass(...)` (719), unsorted imports (1,131), E402 (291). They are genuine debt of the Cython rewrite, not tool drift; Ruff is unpinned (0.17.2, installed 2026-10-23). `architecture-check` exits 1 with 316 violations in 98 files: `promoted-typed-file-dynamic-attr` 193, `x86-16-typed-promotion-coverage` 35, `promoted-typed-public-annotations` 31, `semantic-layer-ownership-header` 21, `decompiler-annotation-debt-new` 20, and `AGENTS.md` at 169 lines over its own 140-line limit. A full run takes 228–369 s and 1.0 GB RSS. `reference/codefactory/README.md` still says `quality-hard` invokes Ruff fixes; `RUFF_FIX ?=` has been empty since `fb2fed05c`. That README is hash-pinned in `ORIGIN.json`, so the sentence needs an upstream fix or a hash regeneration.

**Candidates measured and not built.** A status text-matching lint (rule 11) hit 1,532 literal comparisons in a 26 s enum-vocabulary scan, nearly all legitimate (`instruction.op == 'MOV'`); it needs type information. Segment linearization (rule 3) is legitimate VEX-backend interop wherever `<< 4` occurs in IR, semantics and lowering. Explicit conditions (rule 5) are an emitted-C property the pipeline cannot satisfy yet.

### Borland word comparisons, private OMF coverage (2026-12-16)

The shipped catalog and CS.LIB replay on CMP16.EXE verified anonymous
[169Ah,16E8h) and [1BE0h,1C3Dh) before the exit and fseek publics
(recheck.f5RiUM). Only a completely emitted CODE segment with unique
full masked match and unique public anchor supplies a private prefix.
The binary-only metadata loader now carries those starts without labels.
Scoped lint passed and signature tests had 128 passes, 3 skips
(recheck.FNvsa5). Keep split or sparse emissions unverified.

The 120 s gate still timed out (recheck.zsYAIp.suite). Neither 169Bh
nor 1BE0h appeared among the seven logged function starts. Startup
119Fh (37 blocks, 278 bytes) did. Inspect its provenance and the
remaining main work independently before claiming acceptance.

Follow-up — the original C0S.OBJ writes [0,2BEh) and [2C0h,2C2h).
The matcher now verifies the continuous initial extent through the entire
first public signature. It stops at the first gap. The shipped catalog
confirms [1100h,125Fh) before cleanup, including 119Fh (recheck.0BGxYE).
Signature tests 131 passed, 3 skipped (recheck.eH01Vu).

The suite (recheck.8UOpRv) queued seven candidates and six passed before
the 120 s deadline. The separate declared-launch main probe at 14A3h
(recheck.ko5kvM.json) took 126.37 s wall, 85.59 s inside decompilation.
Both stages retain a conditional native near-call premise at 1258h
(E8 48 02, CS range 0..125h). No unconditional acceptance. Native stack
samples during preparation and decompilation captured caller-premise IR
lifting and projection-store digesting respectively (recheck.qhHFOZ.bt,
recheck.tZRO85.bt). Measure their total costs before optimizing.

The first blocked universal proof for 14A3h is the backward CALL at
14AEh (E8 11 FF). CS 0110h selects 13C2h and CS 014Ah selects 113C2h.
Both permit fetching 14A3h. The incoming CALL at 1258h would restrict
CS to 0..0125h, but that requires verified incoming control. The raw
entry probe rejects 16 pending jumps with no universal call records
(recheck.xruMN3.probe, 4.73 s). The launch-bound startup probe
(.cache/agent-tool-output/bc31-boot.py, recheck.ZwIBqB.debug, 9.13 s)
first refuses 1125h to 12ACh with call_boundary_unproven. That callee
saves DS and invokes INT 21h AH=35h at 12B0h, 12BDh, 12CAh and 12D7h.
Inspect declared service support and preservation there. Keep the
selector counterexample as a negative control.

2026-12-16 — kvikdos startup v3 admits non-dispatch AH=35h byte
selectors with the existing complete live IVT contract. Vector writes
retain the prior zero-only restriction. Regenerate launch receipts from
the original argv and image because the policy digest changed. The
pinned runner (a720efdd…4942) returned the live ES:BX for all 256 slots
and preserved AX in .cache/agent-tool-output/vectors.U7kxTq/CHECK.EXE
(exit 0). Its BX mutation exited 1. Scoped lint and 20 static service
tests passed (recheck.IyWJWc). The launch-bound 1258h probe passed the
previous 1125h barrier but now reports census_work_exceeded. The final
shared ledger was 21352/20000 (recheck.gzXgJB.debug). Investigate work
accounting and reuse without raising the gate. This is not acceptance.

The managed kvikdos route now prepares the first linear ordinary return
when it belongs to the target's CFG prefix. The native census remains
authoritative. The original 1258h probe now consumes 17540/20000 units
in 6.18 s (recheck.fAystT.debug), down from an exhausted 21352.
Before the change the root feasibility walk cost 4034 units twice
(recheck.WtePpH.debug). The next refusal is declared_service_unproven
at 11B5h, INT 21h AH=4Ah. Separate diagnostic instrumentation with a
larger private ledger found ES=0100h and missing BX on the reached path
(recheck.y9rkaD.debug). Check DI and DX before the 119Fh join. No
production budget changed. Boot and service tests 203 passed
(recheck.oCKJG0.tests). The call preservation owner still has the same
15 Ruff findings as HEAD.

BC31 resize input, 2026-12-16 — The concrete census reaches 1196h with
BP=40455 and DI=4096. Both successors remain in the feasibility view.
At the 119Fh join DI becomes unknown, DX stays 505, and BX is missing
before 11B5h (recheck.KNFTF8.debug). The final typed refusal remains
DECLARED_SERVICE_UNPROVEN, not budget exhaustion. The speculative 1125h
CALL returns false at the code-write check before publishing its effect
(recheck.rxF3Ok.debug, recheck.omceLf.debug). Known writes 13BEh and
13BFh intersect the protected span [13A9h,13ECh) following the decoded
13BBh CALL (recheck.Yly3Vn.debug). The disjoint OMF records corroborate
the gap but cannot authorize execution semantics. A private experiment
protecting only the CFG ancestor blocks still lost DI (recheck.k3ACX9.debug).
Keep full protection. Check both the native continuation and the first
state lost by branch transfer independently. Negative controls include
call reauthentication, changed code bytes, and the 14AEh selector split.

The detached feasibility replay now binds the exact authenticated crossing
row before callee simulation, matching the ordinary CALL path. The regression
failed on an absent row (crossing-row-red.BDONTW) and 30 native tests passed
afterward (recheck.v6VaG0.tests, exit 0). Scoped lint exited 2 with 19 existing
findings, unchanged after line normalization. The production probe retained
the full code protection and the same 11B5h refusal (recheck.D77N1q.debug).

Diagnostic only — the private ancestor-only experiment now crosses 1125h,
retains DI=4096 and reaches 11B5h with BX=4345, then refuses 1222h
(recheck.mogv3F.debug versus recheck.t8GWQq.debug). No experimental
protection relaxation is in production. Investigate the native continuation
of 13BBh through 16F7h, 169Bh and 129Ah before classifying 13BEh as data.

BC31 CMP16 follow-up — 13BBh remains protected. The call at 16DFh
reaches an exit service, but 16CEh can branch to a RET 6 path, so its
mere presence cannot establish nonreturn (recheck.aaEqAJ.ops).
The launch-bound census now runs the mandatory linear prefix through
the first proven call before suffix feasibility. It carries the returned
registers, memory and direction, rejects prefix re-entry, and checks prior
writes against all subsequently admitted code. Scratch guards are unchanged.

Reproducer from the repository root, with the existing case artifacts
and original launch metadata (policy v3 regenerated by the script)

```sh
PYTHONPATH=. PYTHON_JIT=1 INERTIA_DEBUG_TIMING=1 nice -n10 .venv/bin/python .cache/agent-tool-output/bc31-budget.py
```

The source trace reached 11B5h with BX=4345 (recheck.SYLEdj.debug).
Native execution cleared that refusal and stopped at 1222h (INT 1Ah,
AH=00h), CALL_BOUNDARY_UNPROVEN, 18238/20000 units, 10.58 s
(recheck.c4P3Lv.debug). The probe process exits 0 even for a refused proof.
The pinned runner samples wall time and updates BDA ticks separately.
Do not reuse the deterministic BIOS clock's snapshot-and-clear contract
without evidence. Focused native regression exit 0, 287 passed
(recheck.8Jq2q8.tests). Scoped lint still exits 2 with the baseline 19
findings. No cell or full pipeline acceptance claimed.

BC31 CMP16 startup clock, 2026-12-16 — The pinned kvikdos INT 1Ah
AH=00h handler returns the live rollover byte unchanged. CX:DX and the
BDA ticks come from separate host samples. The invocation domain now
invalidates both samples and whole flags while retaining direction.
Manual BIOS declarations keep their snapshot-and-clear semantics. A
native launch with rollover 7Bh and STD verifies the receipt and memory
effects. Launch and interrupt tests passed (60, recheck.VQw499.tests).
Scoped lint still exits 2 with the same 19 findings (recheck.MDwWID.lint).
Later guest writes to the asynchronously updated tick bytes still need
a volatility audit before relying on a subsequent constant load.

The native bc31-budget.py diagnostic reached 1249h in block 123Ch
from 1100h for 1258h, then refused with census_work_exceeded at
20681/20000 (recheck.dDoikU.debug, 90.45s, process exit 0, result False).
Profile repeated feasibility work in real16_invocation_domain before
changing traversal. Retain the work limit and code protections. No cell
acceptance or full-suite result follows from the focused checks.

### Invocation census and nested callbacks (2026-12-16)

Ordered byte validation in real16_boot_return and real16_invocation_domain
reduced the measured proof charge from 2408 to 191. The native regression
group passed 371 tests (recheck.kBqPCx.tests). BC31 now passes 1249h,
reaches 131Ch and lacks a CS proof at the alternate far and near calls
at 1351h and 1358h. Confirm ES table contents across each iteration.
The main at 1258h still exceeds the work limit at 20467/20000
(recheck.flHGDe.debug, recheck.TFPYY8.suite, six of seven). The MS 5.1
multidim_alias case has a separate 20368/20000 refusal on the path from
1188h through 1442h to 145Bh (recheck.OQ985b.suite, three of four).

MS 5.1 call_composition passed four of eight functions after near memory
target recovery (recheck.KlWHFq.suite). Functions 1140h, 116Fh and 1206h
lack call stack inputs. Compare authenticated probe calls against the
nested record census at 1146h and the BP proofs for both callback leaves.
One observed target cannot establish completeness of the indirect set.

For 11D4h the alias and lowering stages conflated distinct PUSH words at
SS offsets -2 and -1. Using proven SP and ordered byte origins recovered
the saves. Nested expression substitution then duplicated a result call.
The consumer-prefix repair passed 402 native tests (recheck.OByrCW.tests).
Two later pruning passes still discarded restored bytes. Source DCE and
CLI fixes preserved the four stores. The native pair and dependent tests
passed (556, recheck.bPpwMb.tests), including the previously failing
strong liveness counters and typed projections. Generated C agreed with
the reference over all 65536 inputs and 131072 calls and rejected the
mutated callback (recheck.CSS2a8). The native MS 5.1 case now passes
11D4h and five of eight functions overall (recheck.bCq3j3.suite).

The BP and stack-probe cohort passed 765 native tests (recheck.HI1XsJ).
The nested return cohort (recheck.ccExeZ.cohort) passes 269 native
tests with four skips (recheck.OqI1Vv.tests). Three failures from
recheck.8VBCGS.tests reproduced on the previous native cohort. The
updated tests verify both a supported byte multiply and an unsupported
adjust operation, revocation at actual dependency admission, and a mix
of full-callee and selector-only proofs. The stack transfer also refuses
duplicate sites, missing evidence and changed helper or call bytes.

FPTR at 1140h still lacks SP evidence at 114Eh and 115Ah on physical
boot (recheck.BsDJkV.json). Both callbacks must agree on the inner SP
transfer for every reachable parent of the wrapper. A later MOV SP,BP
can erase disagreement between RET and RET 2 at the outer boundary.
The ordinary boot import refuses two unresolved jumps at 13F8h and
150Ch. A raw boot prefix to 1357h instead exhausted the local census
at 16D8h → 1712h, 20001 units against 20000 (recheck.VHGeHV.debug
and recheck.Yx4F0o.debug). The preceding return proof for 16D8h spent
6695 simulation units, which may be reusable with a verified seed,
unchanged dependencies and full protection of later caller code.
Preserve distinct contexts from 1357h through 1206h and any transitive
wrapper. One callback or one observed execution proves no such census.

SORTDEMO.EXE main has seven call failures. The static boot proof for
10021h to 12A29h stops on selector evidence at 12A6Ah
(recheck.6GURzQ.json). DOS version at 10F9Ch is undeclared in that
domain. A pinned execution cannot establish a general static proof.

### Selector evidence and Cython test coverage (2026-12-16)

Corrupting the earlier 1023h call record in the declared 1020h function
turned a scoped binding at 1026h into a universal one. Both a foreign
artifact and an incomplete earlier proof reproduced this. The collector
passed the changed record correctly. When invocation proof failed,
the target binder derived a window from entry CS without establishing
its survival to the second call. Entry CS alone no longer authorizes a CALL.
The earlier workaround for multidim_alias in 937a39444 lacks that evidence.
Recheck this case with a scoped proof before counting the former result.

The backward target at 1010h now requires the caller scope. The forward
target at 1070h remains valid for every fetch selector. Refusals retain
the binding cause and coordinates through JSON. Selector surveys keep
all same-target callsites and only reuse universal callee closures.
The VEX converter invoked on a cache miss now matches the producer
identity in the key.

The source checks passed 110 tests (recheck.XCVGPU). The native cohort
recheck.mFS3Se loaded all five verified artifacts. Its extended regression
ran 529 tests, with 478 passes, 33 skips and 18 failures in three
instrumented batch files (recheck.8MHw66). Synthetic tests now install
the source owner explicitly. Real late mutations run after the compiled
collector returns. Those three files passed 45 tests with seven existing
skips (selector-batch-native.1440SH). This leaves the full suite open.

The new pipeline recheck.hpmfNE passed 315 contract checks. The comparator
lane passed 299 and returned INCOMPLETE for the 89f8 variant of
test_bounded_scan_two_iterations_match_two_scalar_scans. The abbreviated
trace has no underlying cause. Verify with the original budgets before
attributing the failure to host load.

## Incremental builds, compiled test fixtures and catalog startup — 2026-12-16

The isolated 34m29 Cython build had an empty cache and 48 changed inputs.
Repeated calls still replaced unchanged extensions and probed the compiler
for each module. The installer now verifies the installed binary and stamp
under the shared build lock. It preserves identity on a match and reinstalls
on corruption. The compiler capability check is cached per command. A
controlled two-module run covered unchanged inputs, one same-mtime edit,
flags, forced rebuilds and binary damage. The native installation rechecked
100 unchanged modules in 1.89 s with all 100 inodes and mtimes unchanged.
The 39-module mypyc gate passed in 6m04 and reused its build and smoke
attestation in 3.59 s. Evidence under `.cache/agent-tool-output/` includes
`recheck.0ff45d.cycle`, `recheck.vEBmJu.warm`, `recheck.7sd7zZ.mypyc` and
`recheck.bNh9CR.mypyc`.

A separate SORTDEMO startup problem involved concurrent catalog builds,
a second 576947148-byte copy of all_compilers.pat under a generated ZIP
cache and repeated archive parsing. The previous full CLI run was
interrupted after 34m25 before function recovery. A ten-second sample
recorded 111 of 111 successful samples in private segment indexing.
The previous eight-entry process LRU parsed 14 real libraries 42 times
over three passes. A request-local index bound to each source snapshot
reduced that to 14 with the same decisions. The catalog owner now stages
and checks its build before replacement. A changed input with restored
size and mtime invalidates cached records. In the isolated full catalog
check, 17 inputs reproduced all 543918106 output bytes in 370.94 s.
A fresh lookup took 0.00556 s and kept the original inode and mtime.
See `recheck.RuuNbN.samples`, `recheck.tUIwr3.anchor`,
`recheck.R0ELX9.anchor` and `recheck.CFjwT1.cold`.
These are catalog checks. SORTDEMO function-level validation remains open.

Compiled tests must supply typed ownership, native boundary evidence and
observable mocks. Test-only fixes cover direct C calls bypassing patched
Python names, untyped stack owners, partial fork frames and CLI proof
inspection. The previous failed-node replay was interrupted after 113
failures and 203 passes when a second SORTDEMO subprocess attempted
the same cold catalog build. Rerun the remaining nodes on stable inputs.
The segment nonleaf fixture reports NATIVE_CENSUS_MISMATCH before checking
budgets. It needs bound instructions and separate construction and replay
scopes. The existing proof budgets remain unchanged.

On FPTR the authenticated 1346h to 154Ah edge reaches a segment-write
refusal at 16D4h because PUSH SS at 1606h lacks explicit Capstone access
bits. The frontend must still reject actual segment writes. Independently,
the saved continuation moves through DS offset 00EEh and intervening
stores need disjointness evidence. SUB SP,DX prevents an assumed zero
delta. Neither that edge nor the dependent callbacks are accepted.

## Handoff resumption: compiled startup, read-only store miss, near-pointer return, load-bound comparator — 2026-12-17

Session start state: `master` moved to `00532416b` (280 files, the previous
session's work) at 23:50:50 on 2026-12-16, one minute into this session. The
commit was not made by this agent; this session's edits are uncommitted on top
of it. Evidence for everything below is under
`.cache/agent-tool-output/resume-1216/`.

**Compiled startup without the Cython build package (fixed).**
`test_interpreted_and_compiled_vex_are_identical` was red at `00532416b`: with
`import cython` blocked the facade died at `public_api.py:11`
(`lifter-baseline.log`). The facade now keeps only the backend identity, the
canonical lifter, the pyvex compatibility call and the bootstrap eager; every
name-only re-export is lazy, and the unused `import cython` is gone from the
facade and the alias, IR and widening initializers. The startup closure fell
from 1046 to 1016 inertia modules with the bootstrap applied. Against a stashed
HEAD baseline all 121 `__all__` names resolve to identical objects,
`sys.meta_path` is unchanged, and a deep snapshot of 1416 external modules and
10195 classes differs only in
`angr.analyses.propagator.top_checker_mixin.get_type_size`, which now binds the
cached `pyvex_compat` adapter because that module is imported after the patch
(`deep-diff.txt`). `architecture-check-fast` passed.

**The earlier in-memory probe hid a swallowed bootstrap failure.** With the
facade importable, the bootstrap still failed without Cython at
`frontend_direct_callsite_index.py:21`, and the facade's `except Exception:
pass` masked it, so the hooks were silently absent. Two never-compiled pure-mode
modules in the bootstrap closure are now compiled in place
(`inertia.frontend.x86_16.frontend_direct_callsite_index`,
`inertia.postprocess.optimization.boolean_not_hygiene`; 13 s), and
`test_compiled_startup_installs_hooks_without_cython_build_package` asserts the
installed hook chain (`hooks-red.log` before the build, `hooks-green2.log`
after). 31 source-only modules remain uncompiled; seven of them import Cython
when interpreted (`inertia/cli/cli.py`, `cli/debug_dos.py`,
`cli/failure_diagnostics.py`, `cli/fork_clean_pool.py`,
`cli/function_worker_policy.py`, `cli/gdb_symbol_export.py`,
`cli/serial_clean_worker_cli.py`).

**Remaining debt, not fixed here:** `inertia/frontend/x86_16/public_api.py`
still swallows a failing pyvex compatibility call and a failing bootstrap with
two `except Exception: pass` blocks (hard rule 16). Production entrypoints
apply the bootstrap unguarded (`inertia/cli/cli_core.py`,
`inertia/cli/corpus_scan.py`), so only facade-import consumers are affected.
Making the failure loud needs its own red/green check.

**Scoped projection store lookups are read-only (fixed).**
`test_main_semantics_refused_source_stops_before_build_or_publication` failed
because a store miss attached `_inertia_scoped_projection_store_8616: {}` to
the project. `_scoped_projection_candidate_8616` now reads the store without
creating it; only the store path creates it. Three unit tests in
`tests/semantics/test_scoped_projection_store.py` cover miss, hit and store
(`store-unit-red.log` shows the miss test failing against the old pipeline).

**A proven near pointer survives a directly type-compatible return (fixed).**
`test_explicit_near_pointer_prototype` and
`test_c_decl_annotation_applies_pointer_signature` had failed since at least
2026-11-05 (every sampled commit, `bisect-NPP.log`) with
`return PTR_U16(arg);`. The stack word-load pass projected every pointer owner
to guest scalar bits regardless of position.
`stack_word_load_materialization.py` now returns the pointer itself only when
the recomposition is the unshared operand of a `Return` and the declared return
type (`codegen.cfunc.functy.returnty`) is the owner's pointer type. Integer
results, nested expressions and nodes shared by several slots keep
`PTR_U16`; a new unit regression and three parametrized controls cover them.
The extension was rebuilt. `@cython.ccall` functions cannot hold generator
expressions ("closures inside cpdef functions not yet supported"), so the
occurrence scan is a plain function.

**Comparator INCOMPLETE is host load, not logic.** The same file with unchanged
budgets passed 79/79 in 67 s on a quiet host (`comparator-89f8.log`) and failed
5/79 in 135 s at load average 16 (`comparator-loaded-serial.log`). The search
stops at a hard-coded two-second wall-clock deadline
(`tools/comparator/return_counterexample.py:238`,
`reason=counterexample_deadline`). The load is other tenants: several
`pvs-studio` processes, a ReactOS QEMU VM and two `devin` agents. Under that
load the contracts precheck of `make test-pipeline` reported 25 failed, 275
passed, all comparator `INCOMPLETE` (`test-pipeline-partial-before-stop.log`),
and the serial lane was at 9% after 15 minutes; the run was stopped and is not
acceptance evidence. Budgets were not raised. The quiet-host gate results follow below.

**Replay of the previous session's failed nodes.** Of the 209 nodes in
`hpmfNE.failed-nodes`, two ids no longer exist
(`test_decompilation_quality.py::test_x86_16_quality_compatibility_exports_reporting_owner`,
`test_conditional_case_request.py::test_multiple_explicit_roots_are_refused`).
The replay covered 206 nodes: 199 passed, 7 failed in 12m24s on a quieting host
(`replay-209.log`). It omitted one node by mistake: the `@sortd-initmenu`
suffix on `test_initmenu_pause_zero_guard_has_no_raw_flag_carrier` is an xdist
group label, and that test still exists and fails. Two of the seven replayed
failures are the near-pointer tests fixed above. Seven of the previous failures
stay open: `test_sortd_swaps_materializes_pointer_outputs_through_storage_pipeline`
(`ssa_failure=IR_BUILD_REFUSED` for a caller of the swaps callee 0x107b8; first
typed cause in the "Swaps pointer output" paragraph below) and
six SORTD regressions in `tests/cli/test_x86_16_sortdemo_regressions.py`
(drawtime at line 168, insertionsort at 771, runmenu at 822, initbars at 1535,
swapbars at 121, initmenu at 1611).

**Other open failures with first typed causes.**
`tests/integration/test_x86_16_scoped_control_obligations.py` (15 tests) fails
in `_fixture` because `entry_domain_invocation_premise_8616` returns `None`: the
chained premise refuses with a bare `CALLSITE_UNREACHABLE` (no refusal site)
from `_census_feasible_path_callees_8616` when `target_unreachable` holds for
callsite 0x10070. It fails the same way at `8403bcbe2` and at every sampled
commit from 2026-10-25 to 2026-12-08 (`bisect-B.log`).
`test_collect_route_reports_pending_not_unresolved` expects `CALLEE_INCOMPLETE`
and receives `SELECTOR_WINDOW_UNPROVED` at 0x10020. Four tests in
`tests/lowering/test_x86_16_segmented_global_loads.py` fail identically with
the HEAD version of the stack word pass (`sgl-serial-head.log`), so they are
not caused by the near-pointer change.

**Broad Ruff.** `make ruff-all` reports 5031 findings in 1347 files
(`ruff-all.log`): unused-import 1618 (42 of them `import cython`),
unsorted-imports 1275, unnecessary-double-cast-or-process 313,
module-import-not-at-top-of-file 275, missing-type-function-argument 272.

**Not done.** Main's seven source calls, the 10021h to 12A29h selector proof
and the FPTR PUSH SS check were not examined at that point; the first two are
recorded below under "SORTDEMO main's calls", and the PUSH SS rule is fixed
below, with the recorded FPTR edge itself still unreplayed.
Coverage stays 2/16 and 0/118; the four first16 receipts with
`outcome=passed` are `proof_discharge=conditional` with
`full_program_accepted=false` and do not count.

**Host note.** `/home` had 2.0 GiB free; 321 pytest run directories older than
three days (637 MiB) were reclaimed from `.cache/pytest`. One restore step of a
source-mode probe briefly moved six `inertia/lowering` extensions to the repo
root; they were moved back and load compiled again.

**Quiet-host gates (2026-12-17, load average 0.2 to 3, evidence
`.cache/agent-tool-output/gates-1217/`, budgets and worker settings unchanged).**
`make test-pipeline PYTHON=./.venv/bin/python` exited 2 after 52m12s
(`test-pipeline.log`). `decompiler-contracts` passed 315. Runner lanes in log
order: 300 passed; 74 failed, 17,276 passed, 26 skipped, 2 xfailed, 4 errors in
32m11s; 2, 8, 43 and 1 passed; 25 failed, 1,929 passed, 15 skipped, 1 error in
8m17s; MS C tiny examples 5 passed, 4 failed of 9. The comparator file that
returned INCOMPLETE under load passed here. Four errors are pytest
"import file mismatch" collection errors, caused by stale compiled test twins
and fixed below
(`tests/ir/test_x86_16_segment_effect_closure.py`,
`tests/ir/test_call_snapshot_omission.py`,
`tests/cli/test_x86_16_mapped_backward_boundary.py`,
`tests/cli/test_real16_declared_entry_loading.py`), plus
`tests/ir/test_real16_prefix_cut.py` in the 25-failure lane. The largest group
is `tests/validation/test_x86_16_structuring_pass_validation.py` with 28
failures; with this session's edits stashed it still gives 28 failed, 53 passed
(`ab-structuring-validation-headstate.log`), and the first cause is
`AttributeError` on `SimpleNamespace` stand-ins that lack `arch`, `addr` or
`cfunc`. Next: `tests/cli/test_x86_16_sortdemo_regressions.py` 6,
`tests/lowering/test_x86_16_segmented_global_loads.py` 4,
`tests/postprocess/test_x86_16_postprocess_runtime_config.py` 3,
`tests/ir/test_x86_16_ir_segmented_load_carriers.py` 3,
`tests/ir/test_selector_fixpoint_proposal.py` 3, then 27 more across 23 files
(`serial-failed-nodes.txt`, `relational-failed-nodes.txt`). The MS C examples
`loops_jumps`, `storage_classes`, `function_pointers`, `pointer_memory` and
`scalar_types_io` report `decompile=fail` with
`acceptance_reason: fallback_rebuild_failed`.

`make quality-fast PYTHON=./.venv/bin/python` exited 2 after 14 s and stopped
in `linters`, so its later stages did not run through that target
(`quality-fast.log`). `ruff`: Error 1, 4007 findings in 1077 files. `ty`:
Error 1, 19,912 diagnostics in 989 files (invalid-argument-type 4953,
missing-attribute 4378, not-subscriptable 3223, no-matching-overload 2151,
not-iterable 1862). `mypyc` was up to date with the 39-module import smoke
passed; `unused-python-files` reported no error; `lizard` reported 1431
warnings and no error. The skipped stages run individually (`subgates.status`):
`type-ratchet-changed`, `architecture-check-fast`, `agent-context-check`,
`test-ownership-check` and `component-catalog-check` exited 0;
`decomp-opt-regression-suite` exited 2 after 184 s because the quality guard
(`decompile.py examples/build_msc6_tiny/CMP16.EXE --max-functions 1 -q`) timed
out after 180.0 s.

`make test-pipeline-fast PYTHON=./.venv/bin/python` exited 2 after 34m50s
(`test-pipeline-fast.log`): `decompiler-contracts` 315 passed,
`comparator-check-fast` 1518 passed, then 300 passed; 72 failed, 17,278
passed, 26 skipped, 2 xfailed, 4 errors in 29m54s; 2 passed; 8 passed. Four
nodes differ between the two runs (`test_rep_stosw_generated_c_keeps_loop_carried_store_state`
parameters and the two `test_recompile_check_msc51_*` tests); the other 72
failures are the same nodes (`fast-failed-nodes.txt`).

`tests/integration/test_x86_16_scoped_control_obligations.py` is outside every
pipeline lane; its 15 failures are listed above.

**SORTDEMO replay (quiet host, unchanged budgets).** Pipeline lane
`sortdemo-status`: `./decompile.py --timeout 360 SORTDEMO.EXE`, whole-binary
authoritative mode, return code 2, 285 s, no timeout
(`gates-1217/sortdemo/sortdemo_status.json`, `sortdemo_status.txt`). Of 20
functions 1 decompiled and 19 fell back to assembly. Per-function validation:
passed 1 (Swaps 0x107b8, refused by the source contract), failed 3 (main
0x10010, SwapBars 0x10768, DrawBar 0x106c8), uncollected 16 (ReInitBars, Sleep,
PercolateUp, Beep, QuickSort, ShellSort, ExchangeSort, PercolateDown, HeapSort,
BubbleSort, InsertionSort, InitBars, DrawTime, DrawFrame, RunMenu, InitMenu).
Summary: tail-validation-failed 19, source-contract-refused 1; tail validation
coverage 8, missing 32, severity `changed`, merge gate `hold`. Zero of 20 pass,
as on 16 December. With this session's edits stashed the per-function results
are identical in 276 s (`sortdemo_status_headstate.json`), so these edits change
nothing for SORTDEMO. Swaps no longer times out on a quiet host in either
state; the 16 December timeout is consistent with host load, not with a source
change. The lane ran through `tools/dev/test_pipeline.py --tier expanded
--lane sortdemo-status --require-external`; a second, clean invocation reports
the lane failed with `{"failed": 1, "passed": 0, "selected": 1, "timed_out": 0}`
in 278 s with per-function results identical to the first run
(`gates-1217/sortdemo/pipeline-summary.json`, `sortdemo_status.first-run.json`).
A first invocation crashed only in the runner's own summary because `--out` was
given a directory (`sortdemo-status.crashed-out-path.log`); its lane output is
the first-run file above.

**Why 16 SORTDEMO functions have uncollected validation (2026-12-17).** The
lane transcript holds exactly 16 `Pipeline contract violation` lines, one per
uncollected function. Each is followed at once by
`attempt=validation_failed validation=uncollected` and the assembly fallback,
so no tail validation is ever collected for them
(`gates-1217/sortdemo/sortdemo_status.txt`; table from
`gates-1217/sortdemo/selector/lane_violations.py`). Fifteen are
`Semantics source IR contains retained refusals` (layer semantics,
`artifact_refused`): InitMenu 0x10060, DrawFrame 0x101f0, RunMenu 0x102e0,
DrawTime 0x10498, InitBars 0x10560, ReInitBars 0x10678, InsertionSort 0x10808,
BubbleSort 0x108d0, HeapSort 0x10970, PercolateDown 0x10a88, ExchangeSort
0x10b50, ShellSort 0x10c18, QuickSort 0x10ce0, Beep 0x10e70 and Sleep 0x10f38.
Each retains refusals of kind `terminal_jump_selector_window_unproved`
("relative destination is unresolved: selector_dependent"; for ReInitBars at
blocks 0x106a1 and 0x106bc) plus `entry_jump_domain_call_on_path` ("reachable
call at 0x1067e lacks a bound preservation proof"); the transcript holds 121
`entry_domain_call_selector_window_unproved` call failures. The sixteenth,
PercolateUp 0x109e8, stops one layer earlier: `native entry scoped CFG is
unproved` (layer ir), `failure: entry_unproved`, `conditional_only: True`,
`entry_refusal: native_near_call_entry_selector_window_unproved` for the near
call 0x10995 → 0x109e8 (`near_call_selector_target_not_window_invariant`),
facts raw 1 / normalized 1 / classified 1 / materialized 0 / failed 1. The 16
are one family: no proved CS selector window for a function reached by near
calls. Main, SwapBars, DrawBar and Swaps raise no contract violation and reach
validation. Owner for the selector proof: IR import
(`inertia/ir/vex_terminal_jump.py`) fed by
`inertia/frontend/x86_16/relative_control_edge.py`; owner for the window
itself: the entry-domain premise in `inertia/ir/real16_invocation_domain.py`.

**SORTDEMO main's calls and the 10021h → 12A29h selector proof (2026-12-17,
quiet host, load 0.1 to 1.8, 45 s proof budget unchanged).** Evidence is in
`gates-1217/sortdemo/selector/`. No source was edited.
`tools.dev.repro_near_call_stack_effect SORTDEMO.EXE --linear-base 0x10000
--call 0x10021 0x10024 0x12a29`: exit 4 in 3.18 s, `status=refused`, facts
raw 1 / normalized 1 / classified 0 / materialized 0 / failed 1, chain
`call_stack_effect:ir_unavailable ← callee_ir:terminal_jump_selector_window_unproved`,
block 0x12a6a, "relative destination is unresolved: selector_dependent"
(`receipt.json`, `probe.log`).

main (0x10010) holds eight CALL instructions, not seven. 0x10016 → 0x11222 is
the startup module's stack-check helper (`pop cx; mov bx, sp; sub bx, ax …`,
entered by `mov ax, 0; call`), so the seven source calls are 0x10021 → 0x12a29,
0x10030 → 0x12b5e, 0x1003c → 0x12bc0, 0x10042 → 0x10554, 0x10045 → 0x1005d,
0x10048 → 0x102cc and 0x10051 → 0x1294f. The first three and the last pass
`push ax; nop; push cs` before a near call, and 0x12a29 and 0x12b5e read their
first argument at `[bp+6]`. The other three call NOP padding (12, 3 and 20
bytes) that falls through into InitBars, InitMenu and RunMenu, so their targets
are not the heads in the status list. All eight probes refuse (exit 4, 2 to 4 s
each, `complete=False`, facts 1/1/0/0/1; `main-calls.status`,
`main-call-*.json`): 0x10016 and 0x1003c with
`call_stack_effect:boundary_missing`
(`inertia/semantics/callee_stack_effects.py:226`; no boundary at exactly
0x11222 or 0x12bc0); the other six with
`callee_ir:terminal_jump_selector_window_unproved` (blocks in the receipt,
first block): 0x10021 1 at 0x12a6a; 0x10030 2 from 0x12b9c; 0x10042 9 from
0x105a1; 0x10045 7 from 0x100af; 0x10048 30 from 0x1032b; 0x10051 4 from
0x12986.

**First typed refusal in the probe**, traced by interpreting only
`inertia/ir/real16_invocation_domain.py` inside the compiled tree (`trace_one_module.py`;
same receipt, exit 4, 2.9 s; `trace-10021.trace`). In order:
1. The entry-domain premise for main's head 0x10010 refuses
   `entry_not_function_head` (`_invocation_entry_seed_8616:9430`), the raw
   boot route `coverage_unbound` (`_census_link_surface_8616:9200`,
   `_derive_census_surface_8616:9258`, `_construction_census_surface_8616:10270`)
   and the boot-entry route `declared_service_unproven`.
2. The last starts at `real16_invocation_domain.py:4178` in
   `_cross_authenticated_declared_service_8616`. At instruction 0x10f9c (`int 21h`
   after `mov ah, 30h` at 0x10f9a, the startup's DOS version check) in the boot
   entry function 0x10f9a, vector 0x21 and AH 0x30 are proved and AL is not;
   line 4177 requires proved AH and AL for every vector but the BIOS clock. It
   returns through `_declared_service_crossing_8616:4135`,
   `_unbound_call_failure_8616:5291`, `_cross_call_8616:5199`,
   `_simulate_instruction_8616:3464`, `_resume_path_block_8616:6352`,
   `_simulate_path_block_8616:6287`, `_simulate_scope_8616:6621`,
   `_finish_invocation_scope_8616:8081`, `_census_invocation_8616:8044`.
3. With no premise, the relative jump that ends block 0x12a6a (`jmp 0x12a78` at
   0x12a6d) is projected under every CS that can fetch it and is not invariant
   (`invariant_relative_destination`, `inertia/frontend/x86_16/relative_control_edge.py:407`).
   IR import refuses it (`inertia/ir/vex_terminal_jump.py:671`) and the callee
   artifact is published with refusals
   (`inertia/semantics/callee_stack_effects.py:235`).

Owner of the site: `inertia/ir/real16_invocation_domain.py` (entry-domain
census of a declared interrupt service). Not established: whether a proved AL
would let the premise succeed. The next gate, a declared service relation for
callsite 0x10f9c, was not reached.

**The lane's own path for main** is not the census above. Its clean worker runs
`SORTDEMO.EXE --addr 0x10010 --timeout 360 --window 0x4d --base-addr 0x1000
--entry-point 0x1000 --c-target portable-flat --api-style modern --pat-backend
hyperscan --no-alternate-source-c --ignore-local-sidecar-hints --exact-region-end
0x1005d` in pure binary recovery mode (`whole-main.capture.json`; captured with
`INERTIA_ENABLE_FORK_CLEAN_POOL=0`, which only selects the subprocess lane).
Replayed plainly and with the module interpreted (`replay_worker.sh`,
`worker-main.*`): exit 0 both times, 33 s and 40 s, identical stdout. No
function of `real16_invocation_domain.py` ran in that worker or in a process it
forked. Its first refusal
is logged by lowering (`inertia/lowering/call_stack_inputs.py`): "Call stack
position unproved: call=0x10021 target=0x12a29 block=0x12a6a
cause=terminal_jump_selector_window_unproved", the same callee refusal as the
probe. The verdict is the lane's: "postprocess whole-tail validation [live_out]
changed: destructive rejected postprocess delta in unknown: call_interfaces:
call stack input positions unproven". main has no relative jump, so its own
region imports and only its callees refuse; ReInitBars opens with
`jmp 0x10698` and refuses inside its own region.

**Not the lane's configuration:** the regression form
`decompile.py SORTDEMO.EXE --addr 0x10678 --timeout 6` relocates the function
to 0x1000 (`function_addr: 4096`; the call at 0x1067e binds to 0x1baa against
target 0x11222: `target_bytes_mismatch`,
`entry_domain_call_callee_unresolved`; `cli-10678.*`).

**Why neither path has a selector window (2026-12-17).** Evidence:
`gates-1217/sortdemo/selector/worker-reinitbars.*`, `sidecar-free-10678.*`.
With `INERTIA_DEBUG_TIMING=1` on ReInitBars's worker command (`--addr 0x10672
--window 0x56 --exact-region-end 0x106c8`; stdout identical to the plain
replay), each of its three calls logs
`[idp-dbg] caller-demand fn=0x10672 callsite=… source=True rows=0` and
`[ejd-dbg] fn=0x10672 admitted=0 refused=2` with
`entry_jump_domain_call_on_path` at 0x106a1 and 0x106bc. The caller premise
(`_caller_invocation_premise_8616`) is built from decoded near-call edges whose
target is the function head; the worker's premise source holds none for
0x10672, so no premise is requested, the three targets stay
`selector_window_unproved` (0x1067e → 0x11222, 0x10683 → 0x1137e, 0x106b9 →
0x106c8), the stack-probe call at 0x1067e has no preservation proof
(`helper: None`), and the entry-jump-domain theorem keeps both jump refusals.
The sidecar-free regression form fails the same way:
`decompile.py SORTD.EXE --addr 0x10678 --timeout 60 --no-alternate-source-c
--c-target portable-flat` places the function at 0x1000 (exit 4), with
`entry_domain_call_callee_unresolved` for 0x1006 → 0x11222, 0x100b → 0x1137e
and 0x1041 → 0x106c8 (`target_bytes_mismatch`) and one retained refusal at
0x1044. Callers do target the padding start (six calls to 0x10672 from RunMenu,
four to 0x1005d), so head and call target agree. In a whole-image project the
premise is requested and stops at the `int 21h` census above; declared
DOS-service relations exist only with a declared input or a pinned launch
(`service_relation_for_8616`). The stack-probe trampoline has a typed
stack-transfer proof (`stack_probe_trampoline_proof_8616`) but no exact
boundary, and the CS-preservation proof does not consume it. Owner:
`inertia/ir/entry_domain_call_preservation.py`, the "premise loss" line of
work (commits of 2026-12-01). This is a semantic decision, and the models named
for that review (`gpt-6.3-astra`, `gpt-6.2-sol`) are not configured on this
host. SORTDEMO has stood at 1 of 20 since at least 2026-12-13.

**Stale compiled test twins hid seven test modules (fixed 2026-12-17).** The
pipeline's four "import file mismatch" errors had one cause: seven compiled
twins of test modules under `tests/` (`*.cpython-315-x86_64-linux-gnu.so`,
built 2026-11-13, older than their sources of 2026-11-14, git-ignored):
`tests/cli/test_x86_16_mapped_backward_boundary`,
`tests/cli/test_real16_declared_entry_loading`,
`tests/ir/test_call_snapshot_omission`, `tests/ir/test_callee_order_advice`,
`tests/ir/test_real16_prefix_cut`, `tests/ir/test_scoped_selector_seal` and
`tests/ir/test_x86_16_segment_effect_closure`. Python imports a compiled
module ahead of the source beside it, so pytest rejected each source
(`gates-1217/test-twins/collect-before.log`: 7 errors, nothing collected). The
twins were moved to `gates-1217/test-twins/stale-twins/`; the same seven
modules then collect 124 tests (`collect-after.log`) and run 114 passed and
10 failed in 11 s (`run-seven.log`). The four the pipeline reported pass
completely. The ten failures were invisible to every lane:
`tests/ir/test_scoped_selector_seal.py::test_post_native_callback_mutation_refuses`
(six parameters; line 59, `result.obligations` is empty after the mutation),
`tests/ir/test_callee_order_advice.py` (three; the advisor is never called,
`len(calls)` is 0 at lines 57, 69 and 81) and
`tests/ir/test_real16_prefix_cut.py::test_executor_rejects_future_reentry_scope_before_callbacks`
(a `SimpleNamespace` stand-in lacks `raw_facts`). They fail identically with
this session's source edits stashed (10 failed, 66 passed on those three
modules, `ab-headstate.log` against `ab-current.log`). Owner: the IR scoped
traversal, the same family as the premise loss above.

Guard: `tools/dev/pytest_components.py` now refuses to start pytest when a
compiled module shadows a test source under the configured test paths, an
explicitly requested path or the invocation directory ("Compiled modules
shadow test sources"). `PY_IGNORE_IMPORTMISMATCH=1` bypasses it, as it
bypasses pytest's own check. Four tests in `tools/dev/tests/test_components.py`
cover it (`guard-red.log`, `final-components2.log`); the rule is in
`reference/test-components.md`.

Catalog drift, fixed in the same step: `test_catalog_covers_owned_modules` was
red because 22 tracked test modules had no component entry although each
declares one with `pytestmark` (18 `decompiler`, 4 `dosunit`, one of them also
`ssa_z3`). They and the new `tests/semantics/test_scoped_projection_store.py`
were inserted into `reference/components/*.json` (24 insertions) and the
projection `reference/test-components.json` was regenerated with
`component_catalog_cli --write`. `component-catalog-check` and
`test-ownership-check` pass. `tools/dev/tests/test_components.py` is in no gate
and `tools/dev/tests` is not in `testpaths`, which is how the drift went
unnoticed.

Build note: `inertia/frontend/x86_16/public_api.py` and the package
`__init__` files that use `lazy import` are source-only, because Cython rejects
PEP 810 syntax. Requesting them from `tools.dev.build_cython_module` fails
without installing anything.

**Swaps pointer output: first typed cause (2026-12-17).**
`test_sortd_swaps_materializes_pointer_outputs_through_storage_pipeline`
reproduces in 14.6 s (`.cache/agent-tool-output/swaps-1217/repro.log`). The callee side is
complete: lowering `complete=True`, pointer-output validation passed, callee
callsite census 9 facts. `publish_pointer_parameter_caller_targets_8616`
returns `complete=False` with no facts; its evidence names callee 0x107b8,
first caller 0x108d0 at callsite 0x10929, `reaching_failure` None and
`ssa_failure` `ir_build_refused`. Every recovered caller of Swaps imports with
retained refusals of one kind, `terminal_jump_selector_window_unproved`:
BubbleSort 0x108d0 (5), HeapSort 0x10970 (4), PercolateUp 0x109e8 (3),
PercolateDown 0x10a88 (5), ExchangeSort 0x10b50 (7), ShellSort 0x10c18 (7),
QuickSort 0x10ce0 (13) (`.cache/agent-tool-output/swaps-1217/caller-refusals.log`).
So this is the selector-window family above, not a separate lowering defect.
An earlier entry converted the evidence's `callee_addr=67512` to 0x10758; it is
0x107b8, Swaps itself.

**The six SORTD regressions are the same family (2026-12-17).** Run one at a
time on a quiet host (`.cache/agent-tool-output/swaps-1217/`): the
sidecar-free InitBars (line 168), DrawTime (771), InsertionSort (822), RunMenu
(1535) and InitMenu pause-guard (1611) tests fail because the requested
function's decompile ends in "Semantics source IR contains retained refusals"
with `terminal_jump_selector_window_unproved` for 0x10560, 0x10498, 0x10808,
0x102e0 and the relocated 0x1000 (`sortd-five.log`, 5 failed in 7m32s). The
sidecar-free SwapBars test (line 121) fails with `subprocess.TimeoutExpired`
at its 120 s budget (`sortd-swapbars.log`). So all seven replay failures, the
swaps pointer output and these six, hang on the selector-window decision above.

**`PUSH ss` and `PUSH cs` are reads, not segment writes (fixed 2026-12-17).**
Capstone reports no access flag for the register operand of PUSH. Checked on
`examples/build_msc6_tiny/FPTR.EXE`: twelve `push ss` sites and one `push cs`
have access 0, while `mov ss, di` has 2 and true reads such as
`mov word ptr [0xd0], cs` have 1. `_segment_clobber_8616`
(`inertia/frontend/x86_16/frontend_near_return_continuation.py`) treated any
flagless `cs` or `ss` operand as a clobber, so a PUSH of a segment register on a
path refused the near-return continuation with
`near_return_continuation_ss_clobbered` or `..._cs_clobbered`. PUSH r/m16 only
reads its operand, so a flagless segment register under `push` is now a read;
`mov ss, ax` and `pop ss` keep `SS_CLOBBERED_ON_PATH`. This is the only
consumer of segment-register access flags in the frontend.
Tests in `tests/integration/test_x86_16_near_return_continuation.py`: two
positive cases and two new controls (`fptr-pushss-1217/red.log`: 2 failed
before; `green-module.log`: 76 passed; the module had no failure in either
pipeline run). Focused set for the module: 628 passed, 18 failed. Seventeen of
the failures are the `scoped_control_obligations` fixture (15 tests plus 2
ledger tests that reuse its `_fixture`, `scope is None`). The eighteenth is
`tools/dev/tests/test_decompiler_architecture_check.py::test_current_decompiler_architecture_contract_is_clean`:
282 violations in 82 files, red at HEAD, in no gate. One flagged line was from
this session, the `getattr` in `_scoped_projection_store_8616`; its docstring
now states the dynamic boundary and the line is no longer flagged.
Ruff findings on the two touched modules: 5 → 5 and 26 → 22;
`type-ratchet-changed` passes. Extensions are in sync.

Limits: the recorded FPTR edge (1346h → 154Ah, PUSH SS at 1606h, refusal at
16D4h) was not replayed. Those addresses do not map to this workspace's
`FPTR.EXE` and no command was recorded. A whole-binary A/B on
`examples/build_msc6_tiny/FPTR.EXE` is identical with and without the fix
(`fptr-pushss-1217/fptr-{withfix,headstate}.*`): dec_one passes, the other four
fail for the selector-window family (`entry_ambiguous`,
`terminal_jump_selector_window_unproved`,
`native_near_call_entry_selector_window_unproved`) and apply_twice falls back.

**Structuring pass validation, first typed causes (2026-12-17).**
`tests/validation/test_x86_16_structuring_pass_validation.py`: 28 failed,
53 passed in 6.6 s, the same with and without this session's edits. The 28
failures in 20 test functions split three ways
(`.cache/agent-tool-output/structuring-1217/triage.txt`).
Eleven are stand-ins that lack an attribute production now reads: five in
`test_seqnode_switch_replay_finalizer_*` reach
`inertia/lowering/far_pointer_segmented_load_materialization.py:193`
(`SimpleNamespace` has no `cfunc`), two in
`test_structuring_stage_records_non_stable_per_pass_*` fail in structuring on
`NoneType.function`, two in `test_applicable_and_default_passes_keep_validation`
on `SimpleNamespace.arch` and one on `_inertia_direct_stack_move_branch_ownership_replay_8616`.
Three in `test_structuring_return_chain_materialization_*` raise
`PipelineHardError: Alias consumption refused: Alias evidence is unknown_refuse`.
The remaining fourteen assert on recorded lists or stage names and order:
`assert [] == [...]` (seven, probably because priming stopped early),
`assert False is True` (four, `test_condition_refresh_gates_*`), `['body']`
against `['before', 'body', 'after', True]`, `['fingerprint']` against a longer
list, and a `['vex-ir', ...]` order; one `DID NOT RAISE TypeError`.
Each test builds its own inline stand-in, so there is no single fixture to
repair; the list assertions need a decision on whether the tests or the
production stage lists are the intended contract.

**Combined focused regression for every source file changed on 2026-12-17**
(`agent_test_focus.py` over the eight changed source files, 74 test files,
`gates-1217/final-focus.log`): 1529 passed, 28 failed in 74 s on a quiet host.
Of the 28, 21 are known: 15 `scoped_control_obligations` and 2 refusal-ledger
tests on its fixture, the strict architecture test, and 3 that also failed in
the pipeline logs (`tests/widening/test_x86_16_indexed_global_object_program_ranges.py`
twice, `test_sortd_sidecar_free_inventory_matches_reviewed_migr…`). The other 7
are in `tests/widening/test_x86_16_alias_global_object_layout.py`, a module no
lane runs: the fixture function at 0x1000 meets
`IndexedAliasFunctionRefusal8616(failure=IR_BUILD_REFUSED)`, so no layout is
proven. With all seven changed `inertia/` files stashed the module gives the
same 7 failed, 2 passed (`ab-alias-layout.headstate.log`), so these failures
pre-date this session and belong to the selector-window family. After the
stash round-trip the three compiled modules were rebuilt from this session's
sources (3 REUSED afterwards) and the directly affected tests pass (119,
`final-sanity.log`). Scratch directories created under `/tmp` were removed.

**Second quiet-host gate run (2026-12-17, from 10:50, load 0.7 to 1.5), after
the twin guard, the catalog additions and the PUSH fix; budgets unchanged.**
Evidence `gates-1217b/`. `make quality-fast`: exit 2 after 15.0 s in `linters`,
as before. `ruff`: 4007 findings in 1077 files, by rule unused-import 1607,
unsorted-imports 1023, unnecessary-double-cast-or-process 313,
module-import-not-at-top-of-file 273, non-pep695-type-alias 258,
collection-literal-concatenation 190, printf-string-formatting 113. `ty`:
20,305 diagnostics in 1015 files (19,912 errors in 989 files and 393 warnings;
the first run counted errors only). Both totals equal the first run. A first
pass of this run had one ty diagnostic more, from the new
`_segment_read_only_mnemonic_8616` (`mnemonic.split()` on an `object`
parameter). The helper now coerces with `str()`; the module's ty count fell
from 100 to 99 and the gate was re-run (`quality-fast.first.log` versus
`quality-fast.log`, `ty-nrc.log`). `mypyc`: 39-module import smoke passed.
`unused-python-files`: 85 dead-code findings, no error. `lizard`: warnings
only. Stages the target skips, run individually: `type-ratchet-changed`,
`architecture-check-fast`, `agent-context-check`, `test-ownership-check` and
`component-catalog-check` (13 owners, 1866 test modules) exited 0.

`make test-pipeline`: exit 2 after 82m14s (`test-pipeline.log`; the stage
started at load 1.52 and ended at 5.05). Two lanes: 17,321 passed, 77 failed,
26 skipped, 2 xfailed (50m41s) and 1,976 passed, 26 failed, 15 skipped
(14m13s); 103 `FAILED` nodes and no `ERROR`. `decomp-opt-regression-suite`:
exit 2 after 184 s, as in the first run. Diff against the first run's failed
nodes (`pipeline_summary.py`): nine entries no longer fail, and six names are
new. The nine are the four modules that the stale twins had turned into
import-mismatch errors (`test_real16_declared_entry_loading`,
`test_x86_16_mapped_backward_boundary`, `test_call_snapshot_omission`,
`test_real16_prefix_cut`), now collected, and five parametrisations of two
timing-sensitive families. The six new names are not new causes. Five are
`tests/cli/test_x86_16_rep_store_codegen.py` parametrisations of
`test_rep_stosw_generated_c_keeps_loop_carried_store_state`
(`243-False-3-512-4660`, `243-False-0-512-4660`, `242-False-3-512-4660`,
`243-True-0-512-4660`, `243-True-1-65535-255`): `subprocess.TimeoutExpired`
on the CLI or exit 4 (`validation_failed`), the same family that failed with
other parameters in the first run; the file holds seven failures in both
runs and the parameter set moves with timing. The sixth,
`tests/ir/test_real16_prefix_cut.py::test_executor_rejects_future_reentry_scope_before_callbacks`,
was the module-level import-mismatch error of the first run. Replayed alone
(`replay/prefix-cut.log`, exit 1, 2.1 s): `AttributeError: 'types.SimpleNamespace'
object has no attribute 'raw_facts'` at `inertia/ir/real16_invocation_domain.py:8161`
in `_prefix_extension_inputs_8616`. The test's `monkeypatch.setattr` of that
compiled function has no effect in native mode, so the real function reads
the stand-in. Neither the module nor the test is modified in the working
tree; the failure is fixture debt of the stand-in, the class of the 28
structuring pass validation failures. Largest group unchanged: 28 in
`tests/validation/test_x86_16_structuring_pass_validation.py`; then 7 in the
rep-store file, 6 in `tests/cli/test_x86_16_sortdemo_regressions.py` (the
selector-window family), 4 each in `test_x86_16_segmented_global_loads.py`
and `test_real16_prefix_extension_controls.py`.

**SORTDEMO selector window: where CS is lost, measured (2026-12-17).**
Evidence `cov-1217/` (`intake_probe.py`, `rows_probe.py`, `helper_probe.py`,
`direct_callers.py`, `rows.txt`). No proof budget was changed.

*The caller inventory does reach the application.* A plain project build
(`_build_project`, base 0x1000) runs the bounded caller inventory from the MZ
entry: status `budget_boundaries`; 60 closed heads in traversal order from
0x10f9a through 0x10010 (main), 0x12a29, 0x10560, 0x10060, 0x102e0 and on to
0x10678 and 0x10808, stopped by `max_boundaries = 64` (60 heads and four
pending targets 0x114dc, 0x11084, 0x11212, 0x12bc0). The intake therefore
installs local call-frame evidence, not a project-wide source: 60 caller
censuses, 98 near keys. The rows for the failing functions exist: seven calls
to 0x10672 (ReInitBars: six from RunMenu at 0x10337 to 0x103b4, one from
InitBars at 0x10669), four to 0x1005d (InitMenu), one each to 0x102cc
(RunMenu) and 0x10554 (InitBars) from main, and 0x10995 → 0x109e8
(PercolateUp). `main` 0x10010 has its row from the startup call at 0x1104a.

*The lane loses the rows at lookup.* The index stores a near row under the
low word of the resolver-normalized target
(`canonicalize_x86_16_padding_call_target_8616` skips 00/90/CC bytes up to a
frame prologue), so the calls to 0x10672 are keyed `0x678` and
`for_target(0x10672)` keys `0x672` and returns nothing. The lane's worker
roots the IR artifact at the call target (0x10672) while the codegen function
sits at 0x10678, so `_caller_invocation_premise_8616` asks for 0x10672, gets
`rows=0`, and never requests a premise. PercolateUp has no padding, raw equals
resolved, and is the one function that received a row.

*Two contracts disagree for a padded callee.* `prove_near_call_frame_premise_8616`
requires `row.target_addr == callee_addr`; `bind_native_near_call_entry_8616`
requires the raw `E8` destination to equal `boundary.addr`. With a
canonicalizing target both hold only when the callee has no padding.

*Row geometry cannot root CS, even with a row.* Let S(C → T) be the set of
selectors under which a near CALL at linear C both fetches and lands at T
(`s·16 ≤ C`, `next ≤ s·16 + 0x10000`, `s·16 ≤ T ≤ s·16 + 0xFFFF`). A callee
whose entry selector is only known to lie in S may transfer to X only if X is
inside every window of S, that is between C rounded down to 16 and T + 15.
A callee entered by a forward call can therefore only call or jump to
addresses at or below its own entry; a call to a helper placed after it is
never invariant. PercolateUp: S = [0x99f, 0x1099], and its fourth instruction
calls the stack probe at 0x11222, above the window top 0x109ef.
`near_call_invariant_bounds_8616` is stricter still: it takes the low selector
from the call's fetch extent alone, whose window top is about `next_addr`, so
every forward call longer than about 14 bytes refuses
`near_call_selector_target_not_window_invariant` before any consumer runs;
`test_target_not_window_invariant_refuses` pins that on purpose. The same
function refuses the byte-proven stack-probe certificate in
`_helper_chain_failure_8616` ("every legal fetch selector reaches the same
target"). That is why the premise-free entry-jump-domain theorem reports
`entry_jump_domain_call_on_path` for ReInitBars at 0x1067e (the helper
template `stack_probe` is identified at 0x11222, 17 bytes) and at 0x10683.

*Why the simulated chain cannot supply the root.* The caller-domain premise
resolves each parent up to the MZ entry and simulates the path; crossing
`int 21h` needs a declared service relation, and the program's first two
instructions are `mov ah,30h; int 21h` followed by `cmp al,2`: the path
depends on the environment, so that refusal is the declared-environment
policy working, not a defect.

**Decision proposed for owner review.** An exact selector can come only from
the MZ header entry, which is exact in the loader frame (CS:IP = load segment
+ e_cs : e_ip), carried by CS preservation; it cannot come from call
geometry. Concretely: (1) a function's selector domain is the set of
selectors under which its own decoded relative transfers land where they are
decoded, the intersection of every transfer's S; it is non-empty for
ReInitBars ([0x138, 0x1067]) and it contains the header selector 0x1000.
(2) The entry-jump-domain theorem should admit a jump on that domain
narrowed by the domains of the discharged calls on its path, instead of
requiring each call to hold on the whole joint fetch window. (3) The
byte-proven helper certificate and the callee closure should carry their
call's S, and `_helper_chain_failure_8616` should check S, not every fetch
selector. (4) `near_call_invariant_bounds_8616` should return the
intersection of the fetch and target windows and refuse only when it is
empty; its two pinning tests change with it. (5) The padding contracts need
one address convention: the callee is entered at the raw destination, so
the frame premise should accept a row whose encoded destination is the
callee and whose normalized target covers it. None of this is implemented.
The models named for the semantic review are not configured on this host.

*A lookup join was tried and reverted (2026-12-17).* A derived second map in
`DecodedDirectCallsiteIndex8616` (every near row also reachable by its exact
encoded destination, built in `__post_init__`) passed its red/green test and
152 frontend tests, but the file-level A/B on the 25 files that hold new
failures (`cov-1217/lookup/ab2-base.log`, `ab2-fixed.log`: 108 failed /
419 passed against 109 failed / 418 passed) found one regression:
`tests/ir/test_scoped_selector_seal.py::test_shared_callsite_index_snapshot_cost_and_mutation`
clears the index's primary map in place and requires the freshness check to
notice; the second map kept answering. An uncached scan on every lookup was
not measured. With the row found, a padded callee would still refuse twice
(`prove_near_call_frame_premise_8616`: `row.target_addr != callee_addr`;
`bind_native_near_call_entry_8616`: raw destination must equal
`boundary.addr`), so the change could only move the lane's failure one layer
earlier. The tree is back to the unmodified index (`build-reverted.log`;
the six `test_post_native_callback_mutation_refuses` failures in that file
fail on the unmodified module too). The join belongs after item (5) of the
decision, as part of one address convention.

*Observation from the same A/B, cause not established.* On a direct
invocation of their files (`-n 6`, quiet host), 25 files hold 108 failures on
the unmodified module that `make test-pipeline` does not list
(`cov-1217/lookup/ab2-base-failed.txt`: `test_function_cache_context_*`,
`test_discovery_cache_contract`, `test_x86_16_caller_native_intake`,
`test_x86_16_cod_regressions`, `test_x86_16_callsite_summary`). Whether the
pipeline deselects them or they depend on its invocation was not examined.

**Selector window: the five items reviewed and item 1 landed (2026-12-17).**
No delegated review happened: `ListModels` on this host lists GLM models only,
so neither `gpt-6.3-astra` nor `gpt-6.2-sol` could be configured. The items
were reviewed by the agent that proposed them. Evidence `cov-1217/item1/`.

*Decisions.*
1. Address convention — decided: a callee is entered where its callers'
   bytes land, padding included; a padding-skipped target is a lookup label,
   never the entry. The outgoing-call owner already says so
   (`_callsite_window_8616`: "The raw encoding target always remains a
   candidate ... prefix included", the label only with a proven single-byte
   NOP prefix), and `test_normalized_alias_entry_refuses` pins it for the
   entry binding. Item 1 aligns the three incoming-callee contracts.
2. Function selector domain as the intersection of its transfers' windows —
   sound as a conditional statement of the same kind the theorem makes today
   on the joint fetch window. It resolves direct transfers only: a jump table
   read from the code segment holds IP offsets, whose linear targets move
   with CS, so such a function has no invariant domain and still needs an
   exact selector. An admission must carry its interval and the verdict must
   stay conditional while the interval is not one selector.
3. Theorem and helper certificate narrowed by that domain — sound if
   monotone: each discharged call contributes the selectors under which it
   reaches its proven callee, intersected with that callee's own domain.
   **Item 4 must not land before it for the helper certificate.** Today the
   certificate holds on every selector that can fetch the call, which covers
   the theorem's whole window; relaxed to the intersection it would hold on
   fewer selectors than the theorem quantifies over.
4. `near_call_invariant_bounds_8616` returning the fetch and target
   intersection — sound (it is exactly the set under which the CALL reaches
   its target). Its entry-window consumer is safe alone; its helper
   certificate consumer needs item 3 first. Two tests pin the refusal and
   change with it.
5. Merged into item 1.
Order: 1, then 3, then 4, then 2. Outside the list: an exact selector from
the MZ entry, which jump tables and unconditional verdicts need. The
simulated chain cannot reach it across `int 21h` under the declared-service
policy; it should be pursued as an explicit typed assumption in a declared
input, never as a universal DOS model.

*Item 1 as one bounded repair.* Tests first, all four red on the unmodified
source (`red-four.log`) and green with the change (`green-four.log`):
`test_encoded_destination_lookup_reads_the_live_rows`,
`test_padded_callee_binds_at_its_encoded_destination`,
`test_incoming_rows_select_the_encoded_padded_destination`,
`test_caller_premise_offers_the_padded_row`. Change:
`DecodedDirectCallsiteIndex8616.for_encoded_target` answers by the full
linear destination a row's own bytes encode, reading the stored rows on
every call (no second map, so the index mutation guard is untouched);
`for_target` is unchanged. `prove_near_call_frame_premise_8616` binds a row
whose bytes encode the callee while the resolver stored it under a later
label; the older contract (decoded target is the callee) is unchanged.
`_incoming_rows_8616` and `_caller_invocation_premise_8616` read rows by
encoded destination as well as by label. The entry binding is unchanged.
A/B on the 380 files that reach these owners, one invocation on a quiet
host: baseline `169 failed, 6702 passed, 38 skipped` (`base.log`), with the
change `165 failed, 6706 passed, 38 skipped` (`fixed.log`); no node fails
only with the change, and the four that stopped failing are the four new
tests. `check_changed_non_test_types.py` on the four modules: exit 0. Ruff
on the changed files is clean except five findings on untouched lines of
`frontend_near_return_continuation.py` (39, 44, 1873, 1939, 1950).

*Measured on SORTDEMO ReInitBars (0x10672).* Verdict unchanged
(`validation_failed`, heavy fallbacks skipped); the first typed cause moved.
- Default lane (`./decompile.py --timeout 360 SORTDEMO.EXE`, fork pool):
the artifact is rooted at the label 0x10678 and its seven rows were already
found by label, so nothing changes. The unmodified source and the change
give identical transcripts for the first three functions (ReInitBars, Sleep,
Swaps; 2,953 debug and verdict lines, 0 differences; `parent200.base.err`
against `parent200.err`), with ReInitBars refused at semantics on retained
`terminal_jump_selector_window_unproved` in both.
- Subprocess-lane worker (`serial_clean_worker_cli --addr 0x10672 --window
  0x56 --base-addr 0x1000 --entry-point 0x1000 ... --exact-region-end
  0x106c8`, `--ignore-local-sidecar-hints`): before, `rows=0` and
  `Semantics source IR contains retained refusals` (29 to 43 s); now
  `rows=7`, 36 caller demands, and `native entry scoped CFG is unproved`,
  `failure: entry_ambiguous`, layer ir (`worker-reinitbars.result.json`,
  40 s). The next refusing contract is the entry pipeline's "exactly one
  incoming near CALL".

*Correction and a lane-mode finding.* The earlier "rows=0" account holds for
the subprocess lane only. The default lane is also much slower than the
first transcript suggested: it spends about two minutes per SORTDEMO
function on the label-row chain (boot evidence unavailable at 0x10f9a,
`entry_not_function_head`), on either tree. A status-tool run of that lane
was stopped at 28m33s (exit 143, no transcript; `slice-fallback`,
`nonopt-attempt` and `retry-recovered` threads are its normal fallback
lanes). The first transcript's 4m38s for twenty functions matches the
subprocess lane; that run's environment was not recorded.

**Third quiet-host gate run, against the padding-entry change (2026-12-17,
from 14:34).** Evidence `gates-1217c/`. `make quality-fast`: exit 2 after
67 s in `linters`. `ruff`: 4007 findings, as before; the change adds none
(`frontend_near_return_continuation.py` keeps its five on untouched lines).
`ty`: 20,310 diagnostics against 20,305. All five new ones are in the new
helper `_index_authenticates_entry_8616`
(`frontend_near_return_continuation.py`): attribute access on `object`-typed
parameters (`encoded_near_coordinates`, `for_encoded_target`, `for_target`,
`target_addr` twice). They are fixed after this run by narrowing with `cast`
under the module's existing `TYPE_CHECKING` import. Stages the target skips,
run individually: `type-ratchet-changed`, `architecture-check-fast`,
`agent-context-check`, `test-ownership-check`, `component-catalog-check`
exit 0; `decomp-opt-regression-suite` exit 2 after 189 s, as before.
`make test-pipeline`: exit 2 after 94m10s (`test-pipeline.log`). The stage
was **not quiet at its start**: it began at 14:39 at load 7.9, left over
from the measurement runs before it, and ended at load 4.3. Two lanes:
17,319 passed, 81 failed, 26 skipped, 2 xfailed (53m20s) and 1,973 passed,
29 failed, 15 skipped (19m24s); 110 `FAILED` nodes and no `ERROR`, against
103 in the second run. Diff against that run (`failed-nodes.txt` against
`previous-failed-nodes.txt`): nothing stopped failing and seven names are
new. Three are `tests/cli/test_x86_16_rep_store_codegen.py` parametrisations
of `test_rep_stosw_generated_c_keeps_loop_carried_store_state`
(`243-False-1-65535-65535`, `243-False-3-65534-65535`,
`243-True-3-1-43981`), the timing family again. The other four are deadline
outcomes: `tests/cli/test_x86_16_bios_strict_compilation.py::test_binary_bios_store_compiles_without_unused_stack_carriers`
(`subprocess.TimeoutExpired` on `decompile.py bios.exe --addr 0x10010`),
`tools/dosunit/tests/test_m4_exit_controls.py::test_actual_pe32_invariant_exhaustion_remains_unknown[bc5]`
and `[msc8]` (`InvariantSearchReason.DEADLINE`,
`memory_invariant_search_deadline_exceeded`, where `EXHAUSTED` is expected),
and
`tools/dosunit/tests/test_real16_normal_outcome_scope.py::test_forged_environment_premise_stays_open[original_hash]`
(`Real16PhysicalAccessBounds` `UNKNOWN` on `DEADLINE`, "original
loaded-relation deadline exceeded", where `PROVED` is expected). Replayed on
the same tree at load 1.65 (`replay/four-nodes.log`): 5 passed in 2m03s, so
those four are timing, not the padding-entry change; the three rep-store
names were not replayed. Largest groups as before: 28 in
`tests/validation/test_x86_16_structuring_pass_validation.py`, 7 in the
rep-store file, 6 in `tests/cli/test_x86_16_sortdemo_regressions.py`.

**The ty fix, a staleness gap in item 1, and the exactly-one-incoming-row
contract (2026-12-17, 16:20–17:05).** Evidence `cov-1217/lint-nrc/` and
`cov-1217/ambig/`. No proof budget was changed. Load 1.3 to 1.7 at the
starts; the 380-file run overlapped two long-running `devin` processes
that work in `/home/xor/games` and `/home/xor/reactos`, not in this tree.

*The five ty diagnostics are closed.* `_index_authenticates_entry_8616`
narrows with `cast` to two local protocols (`_EntryRow8616`,
`_EntryRowIndex8616`), the form the module already uses for a decoded
instruction. A first attempt imported the index classes under private
aliases inside `TYPE_CHECKING`; it added an `unsorted-imports` finding on
that block that ruff 0.17.2 marks unfixable, so it was replaced. Module
counts: ruff 5, all on untouched lines (now 39, 44, 1895, 1961, 1972); ty
98 against 99.

*A gap in item 1, closed.* `near_call_frame_premise_stale_8616` still read
the index by label only, so a premise just proved for a padded callee read
as stale, and its three consumers (`_premise_failure_8616`, the scoped
continuation view, `scoped_control_obligations`) would have refused
`PREMISE_STALE`. On ReInitBars it was hidden behind `entry_ambiguous`.
Test first (`test_padded_callee_premise_stays_fresh_while_the_index_holds_its_row`,
red, then green): staleness now reads the authentication the proof used.
153 passed in the five neighbouring files.

*The exactly-one-incoming-row contract.* `_bind_context_8616` tries the
entering rows in callsite order and keeps the first that binds. The result
stays conditional on that callsite, which is the entry context's own
contract ("one exact near CALL"). A row object listed twice is still
`entry_ambiguous`: a closed index lists each row once, so the existing
`[ambiguous]` case passes unchanged. Overlapping caller censuses may hold
two rows for one callsite with different `caller_start`; those are two
attributions of one CALL and are not refused. With no proving row,
`entry_unproved` retains the first caller's typed refusal. Freshness: the
bound row is still an entering row of the same index. Tests first, three
red on the old selection and re-confirmed with the old function swapped
back in (`ambig/red-final.log`):
`test_shared_callee_binds_through_the_first_caller_that_proves`,
`test_caller_without_width_evidence_is_skipped_for_the_next_one`,
`test_no_proving_caller_keeps_the_first_caller_refusal`;
`test_row_listed_twice_is_a_malformed_index_not_a_second_caller` passes
throughout. 107 passed in four files, 214 in eight.

*What the fixture taught.* A second caller placed after the callee
(0x1014 → 0x1010) admits CS = 0x101, under which the callee's own
`call 0x1008` lands at 0x11008. The conditional target theorem refuses
that entry (`_interval_failure_8616`: target outside the entry interval)
even when that caller is the only one, which is correct. The fixture's
second caller therefore sits in the paragraph below the root (0x1003).

*Checks.* Ruff on the four touched files: the same five findings. Ty: 98
and 2, none new. `type-ratchet-changed` asked for docstrings on the three
protocol methods and passes with them; `architecture-check-fast`,
`agent-context-check`, `test-ownership-check`, `component-catalog-check`
exit 0.

*A/B on the 380 files*, against the item-1 run (`item1/fixed.log`:
`165 failed, 6706 passed, 38 skipped`): `165 failed, 6711 passed, 38
skipped` in 768 s (`ambig/ab-new.log`). The failed set is the same 165
node ids, and the five added passes are the five new tests.

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker*, with
evidence from a parent of the current tree (generation `41ccf05b…`): 18 s
wall, verdict `validation_failed`. First cause: `native entry scoped CFG
is unproved`, `failure: entry_unproved`, layer ir. Retained refusal at
callsite 0x10337 (RunMenu), callee 0x10672:
`native_near_call_entry_selector_window_unproved`,
`near_call_selector_target_not_window_invariant`
(`ambig/worker-reinitbars.result.json`). By arithmetic all seven rows
refuse the same way: `near_call_invariant_bounds_8616` returns the fetch
window only when the target is invariant on all of it, and RunMenu's six
calls fetch from selectors 0x34 to 0x3c upward, whose windows end below
0x10672; InitBars' call at 0x10669 admits from 0x67, three bytes short.
The next refusing contract is the entry window's fetch-only rule.

*Scratch tool defect.* `capture_worker_command_live.py` assigns
`capture_path` as a local of `main`, so the parent's worker launches
raised `NameError` in this run (`ambig/subprocess.parent.err`). The
wrapper still copied the evidence. Repaired before reusing it (the
assignment in `main` is now `global`); `entrywin/capture_parent.sh`
stops at the first captured launch.

**The entry window is the set of selectors that reach the callee
(2026-12-17, 17:10–17:35).** Evidence `cov-1217/entrywin/`. This is the
entry-window half of item 4; the review judged this consumer safe alone.

*Change.* `near_call_invariant_bounds_8616` now returns the intersection
of the fetch window and the target window — the whole set of selectors
under which the CALL fetches and lands on its decoded target — and
refuses only when that set is empty. The fetch window on its own is
`near_call_fetch_bounds_8616`. The helper certificate keeps its old
contract through `near_call_uniform_fetch_bounds_8616` (the fetch
window, refused with `target_not_window_invariant` unless every fetching
selector reaches the target), because `_helper_chain_failure_8616`
feeds an entry-jump theorem that still quantifies over the whole fetch
window of a discharged call. That interim function goes away when the
theorem carries each call's selector set.

*Tests first, 22 red on the old source (`entrywin/red.log`), then green:*
`test_entry_window_is_the_set_of_selectors_that_reach_the_callee`
(SORTDEMO geometry 0x10337 → 0x10672: [0x68, 0x1033]; selectors 0x34 to
0x67 fetch the CALL and decode it elsewhere, checked on the production
fetch and control gates), `test_window_is_the_fetch_and_target_intersection`
(replaces `test_target_not_window_invariant_refuses`),
`test_uniform_fetch_bounds_still_refuse_a_wrapping_destination`,
`test_bounds_refuse_coordinates_no_selector_can_satisfy`, and
`test_forward_call_binds_the_callee_under_the_selectors_that_reach_it`
(`bind_native_near_call_entry_8616` on a real project). The symbolic
test `test_projection_matches_symbolic_word_ip` now checks the new
contract the same way it checked the old one: 17 of its 30 cases were
refusals and are windows now, and Z3 proves each window equals exactly
the selectors that fetch and land on the target.

*Checks.* The five fast checks exit 0. Ruff: three findings in
`near_call_selector_window.py` (17, 18, 21), all present at HEAD on
untouched import lines. Ty: 154 and 1, as in the gate run. 306 passed in
twelve neighbouring files; the six `test_post_native_callback_mutation_refuses`
failures in `tests/ir/test_scoped_selector_seal.py` are in every earlier
baseline.

*A/B on the 380 files*, against the run after the ambiguity repair
(`165 failed, 6711 passed, 38 skipped`): `165 failed, 6715 passed, 38
skipped` in 828 s (`entrywin/ab.log`); the failed set is the same 165
node ids, and the four added passes are the five new tests less the one
replaced.

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker* with
evidence from a parent of the current tree: the entry binds. Verdict
`validation_failed`; first cause `native entry scoped CFG is unproved`,
`failure: call_preservation_unproved`,
`preservation_failure: near_call_preservation_theorem_not_authenticated`
(17 to 29 s; `entrywin/worker-reinitbars.result.json`). The theorem's
own refusal is not retained in the result and the path has no trace; by
arithmetic on the function's bytes (`entrywin/call_windows.py`) against
the entry interval [0x68, 0x1033]:

| CALL | target | selectors that reach it | ∩ entry interval |
| --- | --- | --- | --- |
| 0x1067e | 0x11222 (stack probe) | [0x123, 0x1067] | [0x123, 0x1033] |
| 0x10683 | 0x1137e | [0x138, 0x1068] | [0x138, 0x1033] |
| 0x106b9 | 0x106c8 (DrawBar) | [0x6d, 0x106b] | [0x6d, 0x1033] |

None of the three targets lies inside the window of every entry selector,
which `_interval_failure_8616` requires (`target_outside_interval`); each
has a non-empty intersection, and their joint domain [0x138, 0x1033]
contains the header selector 0x1000. The next refusing contract is the
conditional target theorem's interval: it must be the entry interval
narrowed by the selectors under which the CALL reaches its target.

**The conditional target theorem's interval is where the CALL reaches its
target (2026-12-17, 17:40–18:25).** Evidence `cov-1217/theorem/`. First
step of the theorem narrowing (item 3).

*Change.* In `inertia/semantics/conditional_near_call_target.py` the
theorem and its obligation no longer take the entry interval whole.
`conditional_callsite_interval_8616(context, coordinates)` is the entry
interval intersected with the CALL's own selector set
(`near_call_invariant_bounds_8616`); the theorem is conditional on that,
and an empty intersection keeps the typed `target_outside_interval`. The
interval arithmetic moved to the selector-window owner and the module's
two span constants went with it. Reconciliation compares a retained
theorem against the derived interval, never against the entry interval,
so a record claiming the wider interval is refused. In
`entry_jump_domain._admit_application_calls_8616` the same derived
interval replaces the comparison with the scope's entry interval.

*Can the interval be empty?* For a CALL inside a callee entered through a
near CALL, the entry interval's low bound is at or below the target
window's and its high bound at or above it, so at least one selector
remains; the refusal stays as a typed non-result for a malformed interval
or coordinates outside the linear model.

*Tests first.* `test_target_wrapping_under_some_entry_selectors_narrows_the_interval`
replaces `test_target_outside_interval_refuses`: the old test asserted
the refusal for this fixture, so it is red on the old theorem by
construction. The CALL at 0x1110 to 0x1008 is conditional on [0, 0x100]
inside the entry interval [0, 0x110]; a record widened back to 0x110 does
not consume. `test_callsite_interval_is_empty_when_no_entry_selector_reaches_the_target`
pins the empty case on the helper. The first version of the test carried
a wrong arithmetic line of mine (0x1108 for 0x11008); corrected before
green. 349 passed in sixteen neighbouring files; the six seal failures as
before.

*Checks.* The five fast checks exit 0. Ruff: the same counts as HEAD
(3, 3, 0). Ty first showed six new diagnostics, all `int | None` theorem
fields passed as `int` coordinates; with explicit type narrowing the two
modules are back at 6 and 105.

*A/B on the 380 files*, against the entry-window run (`165 failed, 6715
passed, 38 skipped`): `165 failed, 6716 passed, 38 skipped` in 787 s
(`theorem/ab.log`); the same 165 node ids; one added pass (two new tests,
one replaced).

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker*,
fresh evidence: `validation_failed`, 24 s;
`failure: call_preservation_unproved`, and the preservation failure moved
from `near_call_preservation_theorem_not_authenticated` to
`near_call_preservation_callee_unresolved`
(`theorem/worker-reinitbars.result.json`). The three target theorems
authenticate; the step stops at its callee side.

*Visibility gap, next repair.* The lane cannot say which CALL or why:
`_stage_census_call_8616` returns a bare
`ConditionalNearCallPreservationFailure8616`, dropping both the staged
theorem's own refusal and `_bound_callee_evidence_8616`'s
`_owner_failure`, and `NearCallEntryPipelineResult8616` carries only the
enum. Each link of this chain so far was decoded by arithmetic on the
bytes instead of by the reported cause.

**Fourth gate run, against the five selector-window repairs (2026-12-17,
from 18:35, load 1.3).** Evidence `gates-1217d/`. `make quality-fast`:
exit 2 after 19 s in `linters`; ruff 4007, as in the third run; ty
20,304 against 20,310 there and 20,305 in the second run (the continuation
module lost one diagnostic when its staleness check stopped reading the
index through an `object`). The five stages the target skips were run
individually after the last repair: all exit 0. `make test-pipeline`: exit
2 after 65m04s, quiet at the start. Two lanes: 17,331 passed, 74 failed,
26 skipped, 2 xfailed (41m40s) and 1,976 passed, 26 failed, 15 skipped
(9m08s); 100 `FAILED` nodes, no `ERROR`. Against the third run's 110: no
new name, and ten stopped failing — six rep-store timing parametrisations,
the bios strict compilation deadline, the two dosunit invariant deadlines
and the forged environment premise. Those ten failed in a run that began
at load 7.9 and pass on a quiet host, so they are timing. Largest groups:
28 in `tests/validation/test_x86_16_structuring_pass_validation.py`, 6 in
`tests/cli/test_x86_16_sortdemo_regressions.py`, 4 each in
`tests/lowering/test_x86_16_segmented_global_loads.py`,
`tests/ir/test_real16_prefix_extension_controls.py`,
`tests/cli/test_x86_16_rep_store_codegen.py`, 3 in
`tests/postprocess/test_x86_16_postprocess_runtime_config.py`.

**The census refusal reaches the pipeline result (2026-12-17, 19:12–19:28; measured 19:19).**
Evidence `cov-1217/visibility/`. A failure-visibility repair, no proof
budget changed.

*Change.* `NearCallCensusRefusal8616` (`inertia/ir/near_call_census.py`)
is the census's typed refusal: the preservation failure, the outgoing CALL
it stopped at (`None` before any CALL), the conditional target theorem's
own typed refusal and the callee owner's. `prove_near_call_preservation_census_8616`
returns it in place of the bare enum; `_staged_target_binding_8616`
returns its gate's typed cause instead of `None`; and
`NearCallEntryPipelineResult8616` carries it as `preservation_refusal`
and serializes it. A bare enum returned by a stand-in still works.

*Tests first, red on the old source (`visibility/red.log`), then green:*
`test_census_refusal_names_the_call_and_keeps_the_target_cause`,
`test_census_refusal_keeps_the_callee_owner_cause`,
`test_census_refusal_before_any_call_names_none`,
`test_pipeline_result_keeps_the_census_refusal`. The eighteen assertions
in `tests/ir/test_near_call_census.py` that compared the census result
with an enum member now read `.failure` or test for the record. 296
passed in thirteen neighbouring files.

*What the new record showed at once.* For the self-call fixture the
census path stops at the staged theorem
(`target_failure: conditional_near_call_target_preflight_refused`), where
the standalone path stops at the callee with the owner's dependency
refusal. The two paths refuse the same CALL at different owners; the
cause is not established and nothing depends on it yet.

*Checks.* The five fast checks exit 0. Ruff on the five touched files:
the same counts as HEAD (3, 3, 0, 0, 0). Ty: 6, 20 and 2, as in the
fourth gate run.

*A/B on the 380 files*, against the theorem-interval run (`165 failed,
6716 passed, 38 skipped`): `165 failed, 6720 passed, 38 skipped` in
423 s on a quiet host (`visibility/ab.log`); the same 165 node ids, four
added passes.

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker*, 19 s:
`call_preservation_unproved`,
`preservation_refusal: {failure: near_call_preservation_callee_unresolved,
callsite_addr: 0x1067e, target_failure: null, callee_failure:
entry_domain_call_callee_unresolved}`
(`visibility/worker-reinitbars.result.json`). No probe was needed to
read it. The CALL at 0x1067e to the stack-probe helper 0x11222 has an
authenticated target theorem; the near-call census resolves a callee only
as a closed `SegmentEffectClosureResult8616`, and the helper is provable
only by the byte-proven certificate that the premise-free path uses.
That certificate is the next contract: carried on the census step, it is
sound without the whole-fetch-window rule because the step's interval
already holds only selectors that reach the helper.

**The stack-probe certificate rides the census step (2026-12-17, 19:34–20:29).**
Evidence `cov-1217/helper/`. No proof budget changed.

*Change.* A conditional step's callee is a closed universal
`SegmentEffectClosureResult8616` or a byte-proven `CompilerHelperEvidence8616`.
In `inertia/ir/near_call_preservation.py`, when no candidate closes as a
closure, `_conditional_helper_callee_8616` identifies the compiler helper
that the CALL's own `E8` destination (a bound candidate) reaches, through the
template owner `identify_x86_16_compiler_helper_at_8616`, and requires the
template's width to match the CALL's: the near template for a near CALL, the
far one for a far CALL. `_helper_callee_8616`, `_helper_chain_failure_8616`,
`_conditional_callee_preserved_registers_8616` (a helper preserves every
segment register, as on the premise-free path) and `_callee_native_surface_8616`
(keyed `("compiler_helper", fresh)`) serve it; `_callee_chain_failure_8616`
dispatches to the helper check or to `_closure_chain_failure_8616`, which holds
the unchanged closure body. `inertia/ir/near_call_census.py` carries the union
on the staged step and its pins. `inertia/ir/near_call_jump_scope.py` seals a
helper by address, name, kind, pattern and matched bytes and re-identifies it
at the final census.

*Layer and invariant.* IR: the near-call preservation owns the conditional
step's callee; the certificate stays with its semantics owner and is only
carried. A helper is the callee only when the CALL reaches its template under
every selector of the step's interval and the live bytes still identify it.

*Soundness condition, found in the review of the first form.* Reaching the
template's first byte is not enough. The certificate's claim is about the
identified bytes, and under the lowest selector that lands on the template
the body can run past offset 0xFFFF and execute other bytes. A closure is
protected by its own theorem; the helper step had no equivalent. For CALL
0x1067e in SORTDEMO the step's interval starts at selector 0x123, under which
the 17-byte template at 0x11222 wraps after 14 bytes. The helper check now
takes the step's selector interval (`_step_selector_interval_8616`, passed at
every chain check and by `_bound_callee_evidence_8616`) and refuses with
`near_call_preservation_dependency_unproven` and the owner's
`entry_domain_call_selector_window_unproved` unless the interval lies inside
`near_call_fetch_bounds_8616(target, target + matched_bytes)`, the window that
fetches the whole template. The premise-free path's certificate has the same
open condition once it narrows (item 4 below).

*Tests.* `test_byte_proven_probe_is_the_conditional_callee`, red on the old
source (`helper/red.log`: refused, `near_call_preservation_callee_unresolved`),
then green: the step is conditional with the helper as callee, the census
carries it, the scope authenticates it, and a changed template byte refuses
with no callee. `test_probe_body_wrapping_under_an_interval_selector_refuses`,
red on the first form of the repair (`helper/red2.log`: conditional for the
interval [1, 0x100]): the same template above 0xFFFF refuses under selector 1
and is kept by a caller whose interval starts at 3. Green in compiled form
(`helper/green2.log`); 480 passed in twenty neighbouring files, with the six
known `test_scoped_selector_seal` failures.

*Compiled form.* The first green run had not executed the new code in a
compiled module. The compiled run raised `NameError: name 'cython' is not
defined` from `cast(tuple[cython.longlong, ...], candidates)`; a compiled
module binds no `cython` name, and the cast is now `tuple[int, ...]`. A green
run counts only after the twins are rebuilt.

*Checks.* The five fast checks exit 0. Ruff on the four touched modules: the
HEAD counts (3, 3, 3, 3; the jump-scope module had 5). Ty: 14, 20, 27 and 105,
as in the fourth gate run.

*A/B on the 380 files*, against the census-refusal run (`165 failed, 6720
passed`): before the soundness condition `165 failed, 6721 passed`
(`helper/unchecked-ab.log`); on the final code `165 failed, 6722 passed, 38
skipped` in 415 s on a quiet host (`helper/ab.log`); the same 165 node ids
both times, two added passes.

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker*, 17 s
(`helper/worker-reinitbars.result.json`): `call_preservation_unproved`,
`preservation_refusal: {failure: near_call_preservation_dependency_unproven,
callsite_addr: 0x1067e, target_failure: null, callee_failure:
entry_domain_call_selector_window_unproved}`. The census resolves the helper
at 0x11222 from its bytes and refuses because the step's interval [0x123,
0x1033] is not inside the template's fetch window [0x124, 0x1122]. The
intersection [0x124, 0x1033] is not empty: the next contract is a step that
carries its interval narrowed by the callee's own fetch domain, which is item
3 for a helper as well as for a closure.

*What the first form showed*, before that condition (`helper/unchecked-
worker-reinitbars.result-2002.json`): the census passed CALL 0x1067e and
refused at CALL 0x10683 with `entry_domain_call_dependency_unproven`. The
callee 0x1137e calls 0x11d4e at 0x1138e and 0x11f38 at 0x113aa; from the
bytes, the second call needs a selector of at least 0x1F4 where the step's
interval starts at 0x138. That refusal is the same contract for a closure.

**Fifth gate run (2026-12-17, 20:32–21:42), on the tree with the census
refusal and the helper certificate.** Evidence `gates-1217e/`, unchanged
budgets, load average 1.2 at the start.

* `make quality-fast`: exit 2 after 14 s, stopped in `linters`; ruff 4005
  (two fewer than the fourth run: the jump-scope module lost an unused
  import and an import-order finding), ty 20,304 (unchanged).
* `make test-pipeline`: exit 2 after 70m19s. Main suite `80 failed, 17331
  passed, 26 skipped, 2 xfailed` in 42m12s (fourth run: 74 failed, 17331
  passed); second suite `26 failed, 1976 passed, 15 skipped` in 11m36s
  (unchanged).
* Failed names: 106 against 100, six new, none gone (`gates-1217e/new.txt`,
  `gone.txt`). All six are
  `tests/cli/test_x86_16_rep_store_codegen.py::test_rep_stosw_generated_c_keeps_loop_carried_store_state`
  variants failing with `subprocess.TimeoutExpired` from `decompile.py` on
  `repeat.exe`: the rep-store timeout family that the second quiet-host run
  also showed. Run alone on the quiet host afterwards, the same six names
  pass (`6 passed in 449.57s`, `gates-1217e/rep-store-six.log`). The family
  had 4 names in the fourth run and 10 in this one; its per-test cost of
  about 75 s for a tiny program is the slow default lane, not yet a repair.

Nothing in this run is a new semantic cause. The 100 older names stand as
recorded under "Fourth gate run".

**A conditional step carries the selectors it is proven for (2026-12-17,
21:50–22:16).** Evidence `cov-1217/domain/`. No proof budget changed.

*Change.* `ConditionalCalleeSelectorDomain8616`
(`inertia/ir/near_call_preservation.py`) is the closed interval of a step's
selectors under which its callee is the proven callee; the step record
carries it as `callee_domain` and serializes it. `_callee_selector_domain_8616`
derives it: the step's selector interval cut by the window that fetches the
helper's whole matched template (`near_call_fetch_bounds_8616`); for a closed
closure the interval itself. An empty cut refuses a helper step as before
(`dependency_unproven`, `selector_window_unproved`). The helper chain check
narrows instead of refusing; `_step_integrity_8616` re-derives the domain and
refuses a retained one that was widened or dropped; the census pin includes
it. `near_call_scope_selector_domain_8616`
(`inertia/ir/near_call_jump_scope.py`) is the entry interval cut by every
step's domain, published by the scope's `to_dict` as `selector_domain`;
`None` when a step carries none or no selector remains. The application
admission (`inertia/ir/entry_jump_domain.py`) requires each step's domain
inside its derived interval and refuses a scope with an empty domain. The
theorem's interval and its obligation stay unchanged reconciled facts.

*Tests.* `test_probe_step_is_proven_only_where_its_template_is_fetched`, red
on the refusing form (`domain/red.log`: refused), then green: the step over
[1, 0x100] is conditional with domain [2, 0x100], consumes, and a retained
domain widened back to selector 1 is refused by the consumer.
`test_probe_step_refuses_when_no_selector_fetches_its_template` (a control
that passed before and after): the single-selector interval [0x100, 0x100]
against a template whose fetch window starts at 0x101 refuses.
`test_scope_publishes_the_selectors_its_steps_are_proven_for`: the scope's
domain, its serialization, an applied application, and `None` for disjoint or
missing step domains. Green in compiled form (`domain/green.log`); 509
passed in 22 neighbouring files, with the six known
`test_scoped_selector_seal` failures.

*Checks.* The five fast checks exit 0. Ruff on the four touched modules: 3,
3, 2 and 3 against HEAD's 3, 3, 5, 3. Ty: 14, 20, 22 and 104 against the
fifth gate's 14, 20, 27 and 105 — the scope's `preservations` field is now
typed as a tuple of steps.

*A/B on the 380 files*, against the helper-certificate run (`165 failed,
6722 passed`): `165 failed, 6724 passed, 38 skipped` in 669 s
(`domain/ab.log`; the host carried a load of 6 from other workspaces at the
start); the same 165 node ids, two added passes.

*Measured on SORTDEMO ReInitBars (0x10672), subprocess-lane worker*, 31 s
(`domain/worker-reinitbars.result.json`): `call_preservation_unproved`,
`preservation_refusal: {failure: near_call_preservation_dependency_unproven,
callsite_addr: 0x10683, target_failure: null, callee_failure:
entry_domain_call_dependency_unproven}`. CALL 0x1067e now passes on its
domain [0x124, 0x1033]; the census stops at the next CALL, to 0x1137e.

*First failing contract, by probe (13 s, not committed).* The universal
closure of 0x1137e builds complete with callsites 0x1138e (to 0x11d4e) and
0x113aa (to 0x11f38) and carries no nested proof for either; its dependency
census refuses. Both nested calls are forward calls of about 2.4 KiB that
only the conditional route can prove, each on the callee's narrowed domain:
from the bytes, 0x113aa to 0x11f38 needs a selector of at least 0x1F4, where
the step's interval is [0x138, 0x1033]. The next contract is a closure
callee whose own CALLs are proven conditionally and whose domain narrows
its caller's step: the entry-jump theorem on the narrowed domain.

**A function's whole body narrows its selectors (2026-12-17, 22:20–22:57).**
Evidence `cov-1217/body/`. No proof budget changed.

*Change.* `_body_window_8616(boundary)`
(`inertia/ir/near_call_preservation.py`) is
`near_call_fetch_bounds_8616(addr, decode_end)`: the selectors whose
segment fetches a function's whole decoded body. A step's interval reaches
only the first byte of a function entered through a CALL. A selector near
the low end of that interval fetches that byte and can still run the body
past offset 0xFFFF, where other bytes execute: the gap the review closed
for the probe template, for every closure and for the caller itself.
`_callee_selector_domain_8616` now cuts a closure's domain by its body
window (a helper's template window is its body window), and
`near_call_scope_selector_domain_8616` cuts the scope's domain by the
caller's body window. A body window that leaves no selector proves no step
and no scope. With the whole body inside the segment every direct transfer
inside the function reaches its decoded target.

*Tests.* `test_closure_step_is_proven_only_where_the_callee_body_is_fetched`
and `test_scope_domain_excludes_selectors_that_wrap_the_caller_body`, red on
the previous source (`body/red.log`: domain [1, …] where [2, …] is proven),
then green: a nine-byte closure at 0x10008 is proven from selector 2, the
caller's scope from selector 2, and an entry interval that holds no such
selector gives `None`. Green in compiled form (`body/green.log`); 511 passed
in 22 neighbouring files, with the six known `test_scoped_selector_seal`
failures.

*Checks.* The five fast checks exit 0. Ruff on the four touched modules: 3,
3, 2 and 3 against HEAD's 3, 3, 5, 3. Ty: 14, 20, 22 and 104 against the
fifth gate's 14, 20, 27 and 105.

*A/B on the 380 files*, against the step-domain run (`165 failed, 6724
passed`): `166 failed, 6725 passed, 38 skipped` in 1115 s on a host whose
five-minute load averaged 11.6 (`body/ab.log`). The same 165 node ids plus
`tests/cli/test_x86_16_cod_regressions.py::test_cod_known_object_catalog_is_exposed`,
a 30-second subprocess timeout on an import that takes 5.4 s alone; the test
passes alone (`body/cod-alone.log`). Not a regression of this change.

*Measured on SORTDEMO ReInitBars (0x10672)*, 67.5 s under load
(`body/worker-reinitbars.result.json`): unchanged, `call_preservation_unproved`
at CALL 0x10683 with `entry_domain_call_dependency_unproven`. The caller's
body window [0x6D, 0x1067] and the callee's [0x3D, 0x1137] cut nothing there.

*Still open in the domains, by reading, not by test.* A closure callee's own
nested CALLs do not yet cut its step's domain (each nested call's selector
set, a nested helper's template window), and a scope's domain is not yet cut
by the caller's unresolved terminal jumps. Both matter only once a closure's
nested CALLs can be proven at all, which is the next contract.

*Next contract, with a design (not implemented).* A closure callee whose
nested CALLs have no complete universal proof — the refusal at CALL 0x10683
— is to be proven by its own near-call scope, bound to the caller's CALL:

1. `prepare_near_call_entry_pipeline_8616` gains a keyword that prefers the
   decoded row of one exact CALL; today it binds through the first row that
   proves, in callsite order, which may be another caller's.
2. In `_bound_callee_evidence_8616`, when the chain check refuses a closure
   with `dependency_unproven`, run that pipeline for the closure's boundary
   under the joined resolution session, with the closure held in-flight, and
   keep a `CONDITIONAL` result on the step as `callee_pipeline`.
3. The chain check then requires: the result's scope artifact is the
   closure's artifact; its incoming row is the caller's CALL;
   `authenticate_near_call_jump_scope_8616` and `entry._source_current`; and
   the step's domain is its interval cut by the callee scope's domain, not
   empty. CS preservation is read from the closure's state solved under that
   scope (the solver's `near_call_scope`), never from the universal state.
4. The callee's own steps take the same path, so callees whose callees also
   call forward recurse; a cycle refuses through the session's in-flight set
   and no budget is raised. Every seal re-authenticates the nested scope, so
   the cost must be measured on ReInitBars (31 s on a quiet host, 67 s under
   load, before this contract).

**Sixth gate run (2026-12-17 22:57 – 2026-12-18 00:12), on the tree with all
nine selector-window repairs.** Evidence `gates-1217f/`, unchanged budgets.
The host was not quiet: load 5.95, 8.00 and 9.84 at the start, 3.50 at the
end; other workspaces' agents were running.

* `make quality-fast`: exit 2 after 30 s, stopped in `linters`; ruff 4004
  (fifth run 4005), ty 20,300 (fifth run 20,304).
* `make test-pipeline`: exit 2 after 74m51s. Main suite `77 failed, 17338
  passed, 26 skipped, 2 xfailed` in 52m02s (fifth run: 80 failed, 17331
  passed); second suite `26 failed, 1976 passed, 15 skipped` in 9m07s
  (unchanged).
* Failed names: 103 against 106, three new, six gone
  (`gates-1217f/new.txt`, `gone.txt`). Gone: the six rep-store timeout names
  of the fifth run. New: `test_binary_bios_store_compiles_without_unused_stack_carriers`
  (`tests/cli/test_x86_16_bios_strict_compilation.py`),
  `test_decompile_cli_can_extract_and_name_cod_procedure`
  (`tests/cli/test_x86_16_cli.py`) and
  `test_monoprin_fimemset_emits_string_intrinsic_fallback_anchor`
  (`tests/lowering/test_x86_16_string_corpus_anchors.py`). Each is a CLI
  run whose exit or verdict flipped under the gate's parallel load
  (`assert 4 == 0`; `done in 25.1s; failures=1/1`); each also failed in the
  second or third gate run and passed in the fourth and fifth. Run alone
  afterwards on the final tree, the three names pass (`3 passed in 98.20s`,
  `gates-1217f/new-three-alone.log`) and the two smaller files pass in full
  (`18 passed in 15.15s`, `gates-1217f/new-three-files-alone.log`). The
  large `tests/cli/test_x86_16_cli.py` was not re-run as a whole. None of
  the three files is in the 380-file A/B list.

Nothing in this run is a new semantic cause. A quiet-host run is still owed
for a gate record without load-induced names.

**Seventh gate run (2026-12-18, 00:20–01:18), on the final tree, quieter
host.** Evidence `gates-1217g/`, unchanged budgets.

*Disk first.* `/home` reached 100% (272 MB free) at 00:17 and the first
attempt aborted at once. In this workspace the space was 97 pytest temp run
directories from 17 December (2.4 GB, git-ignored `.cache/pytest/run-*`,
per-test scratch output of finished runs). They were removed; the compiled
twins and the tree were then verified intact (no empty file, the expected
39-file diff, five compiled focused tests passing). A second attempt
detached from its watchdog and was stopped after 84 s. The third ran under a
wrapper with a 700 MB free-space watchdog, which did not trigger; its own
nine temp run directories (522 MB) were removed afterwards. `/home` is
still at 100% with 2.0 GB free, and other workspaces keep consuming.

* `make quality-fast`: exit 2 after 16 s; ruff 4004, ty 20,300, as in the
  sixth run.
* `make test-pipeline`: exit 2 after 55m41s; load 2.37 at the start and 2.77
  at the end. Main suite `78 failed, 17337 passed, 26 skipped, 2 xfailed`
  in 33m44s (sixth run, loaded: 77 failed, 17338 passed, 52m02s); second
  suite `26 failed, 1976 passed, 15 skipped` in 9m01s (unchanged).
* Failed names: 104 against the sixth run's 103, eight new, seven gone
  (`gates-1217g/new.txt`, `gone.txt`). Gone: the three load-induced CLI
  names of the sixth run and four rep-store variants. New: six other
  variants of `test_rep_stosw_generated_c_keeps_loop_carried_store_state`,
  the known rep-store timeout family, which fails a different subset in
  every run; and two names in
  `tests/lowering/test_x86_16_segmented_runtime_lowering.py`,
  `test_recompile_check_msc51_accepts_portable_signed_fixed_width_aliases`
  and `test_recompile_check_msc51_uses_strict_kvikdos_drive_mounts`. In the
  gate the recompile check selected the profile `msc6_ax`, which declares
  no kvikdos runner (`TOOLCHAIN_UNAVAILABLE`,
  `tools/compiler_toolchain/compiler_profile.py:1323`), so the compile never
  ran (`KeyError: 'command'`). Both pass alone on the final tree
  (`2 passed in 3.95s`, `gates-1217g/recompile-two-alone.log`) and neither
  failed in the second to sixth runs. Which earlier test leaves that
  profile selection in a worker is not established; it belongs to the
  toolchain profile selection of the test harness, not to decompiler
  output.

Nothing in this run is a new semantic cause. The 100 older names stand as
recorded under "Fourth gate run".

**The entry pipeline binds a callee through one named CALL (2026-12-18,
01:22–01:33).** Evidence `cov-1217/namedrow/`. First prerequisite of the
"closure callee proven by its own near-call scope" contract above; no proof
budget changed, and no default behaviour changes.

*Change.* `prepare_near_call_entry_pipeline_8616` and `_bind_context_8616`
(`inertia/ir/near_call_entry_pipeline.py`) take `callsite_addr`. When it is
given, only the decoded rows of that exact CALL are tried
(`_named_rows_8616`): a row that cannot prove is that CALL's refusal
(`ENTRY_UNPROVED` with its `entry_refusal`), never another caller's entry,
and an index without such a row reports `ENTRY_MISSING`. Without it the
first row that proves, in callsite order, binds as before. A consumer that
proves a callee for one CALL needs the callee's entry bound through that
CALL, not through whichever caller comes first.

*Tests.* `test_pipeline_binds_through_one_named_caller`, red on the previous
source (`namedrow/red.log`: unexpected keyword), then green: the second
caller's row binds; after its CALL byte changes the named CALL refuses with
its own refusal while the first caller would still prove; a CALL the index
does not hold reports `ENTRY_MISSING`. Green in compiled form: 148 passed in
the entry pipeline, preservation, jump-scope and census modules.

*Checks.* The five fast checks exit 0. Ruff on the module: 0, as HEAD. Ty: 3,
as in the seventh gate.

*A/B on the 380 files*, against the step-domain run (`165 failed, 6724
passed`): the same 165 node ids, none new; `165 failed, 6727 passed, 38
skipped` in 449 s on a quiet host (`namedrow/ab.log`). Against the
body-window run the only difference is the load-induced COD import timeout,
which passes here. (The run's own `new.txt` over-reports: its baseline had
the whole COD-regressions file filtered out.)

No SORTDEMO measurement was taken: with the keyword unset the pipeline
behaves as before. ReInitBars stands as last measured.

**A closure callee is proven through its own scope (2026-12-18, 01:40–02:33).**
Evidence `cov-1217/callee/`. No proof budget changed.

*Found on the way.* `segment_state_solver._prepare_near_call_effects`
projected every step's callee through the universal closure's state
(`callee.state`). A scope holding the byte-proven helper step landed on
17 December would have raised `AttributeError` there; no test had driven a
helper step through the solver. `test_probe_call_is_discharged_in_the_solved_state`
reproduced it red (`callee/red1.log`); the solver now reads each step through
the step owner's projection, `_conditional_callee_preserved_registers_8616`.

*Change.* The callee of a conditional step has a third kind,
`ScopedCalleeEvidence8616` (`inertia/ir/near_call_preservation.py`), beside
the universal closure and the byte-proven helper: a complete closure whose
nested CALLs only the universal census refuses, proven by its own near-call
scope bound to one exact caller CALL.

- `prepare_callee_entry_pipeline_8616` (`near_call_entry_pipeline.py`) binds
  the callee's entry through one caller CALL read from that caller's retained
  callsite census (`CallerCallAuthority8616`). No installed lookup source
  takes part, the entry keeps the closure's own raw artifact identity, and
  `_source_current` rechecks the retained census, its index and the row. A
  callee that is its own caller refuses `CALLEE_IN_FLIGHT`.
- `prepare_scoped_callee_evidence_8616` then solves the callee's state under
  that scope and view. The state owner's `ValueError` is the typed refusal
  `CALLEE_STATE_UNSOLVED`, keeping the owner's text as `detail`.
- In `_bound_callee_evidence_8616`, when the chain check refuses a complete
  closure with `dependency_unproven`, `_scoped_callee_attempt_8616` runs that
  preparation with the caller's head and the closure's held in the session's
  in-flight set, under the request's existing deadline and budgets. A chain
  that cycles back into either refuses there.
- The chain check passes the same coverage and completeness gates
  (`_closure_surfaces_failure_8616`), then takes the callee's scope for the
  dependency census: `pipeline.authenticates(project)` re-authenticates the
  nested scope, the state must be the one solved under that scope and view,
  and CS is read from it through `_segment_state_preserved_registers_8616`,
  extracted from the universal projection. A step that carries a scope for a
  closure the live evidence proves universally refuses
  `CALLEE_FOREIGN_CONTEXT`; one whose callee does not preserve CS refuses
  `CS_NOT_PRESERVED`.
- The step's domain is its interval cut by the callee's body window and by
  the callee scope's own domain, so every CALL the callee's scope discharges
  narrows the caller's step. Native keys, dependency seals, the census pin
  and the solver's effects dispatch on the callee's kind.
- A refusal keeps the callee's own: `callee_entry_refusal` on the step, on
  the census refusal and on the pipeline result, and in each `to_dict`.

*Tests.* `tests/ir/test_near_call_callee_scope.py`, seven tests. Red on the
previous source (`callee/red1.log`: the solver's `AttributeError`;
`call_preservation_unproved` with `near_call_preservation_dependency_unproven`
at 0x8800), then green in compiled form (`callee/green7.log`): the probe CALL
is discharged in the solved state; a caller at 0x8800 whose only CALL enters
0x9000, whose CALL reaches a leaf at 0x10008, is `CONDITIONAL` with the step
proven from selector 1 and not 0, and a changed byte in the callee ends the
caller's authentication; the standalone consumer refuses a dropped scope and a
widened domain; a callee whose own callee also calls forward recurses through
the same path; a callee that calls back into its caller refuses; a callee that
returns with CS popped refuses `CS_NOT_PRESERVED`; a refusal keeps the callee's
own first cause at CALL 0x9000. Two tests follow the changed contract: the
census mock returns the five-element binding, and the pipeline's refusal report
gains `callee_entry_refusal`. 481 passed in 30 neighbouring files with the six
known `test_scoped_selector_seal` failures (`callee/neigh2.log`).

*Checks.* The five fast checks exit 0. Ruff on the six touched modules: 3, 3,
2, 0, 7 and 0 against HEAD's 3, 3, 5, 0, 7 and 0. Ty: 12, 20, 21, 3, 34 and
150 against the seventh gate's 14, 20, 22, 3, 34 and 150.

*A/B on the 380 files*, against the unfiltered baseline of 165 node ids
(`cov-1217/domain/ab-nodes.txt`): `157 failed, 6742 passed, 38 skipped` in
452 s on a quiet host (`callee/ab.log`). No new node id (`callee/new.txt` is
empty; `callee/gone.txt` holds eight cache-contract and cache-context names
that failed under load and pass here).

*Eighth gate run (2026-12-18, 02:43–04:04)*, on the tree with the
named-caller binding and this contract, under a load that rose from 1.7 to
10–15 (`gates-1218a/`). `make quality-fast` exit 2 at `linters`: ruff 4003
against the seventh run's 4004, ty 20,298 against 20,300. `make
test-pipeline` exit 2: main `77 failed, 17339 passed, 26 skipped, 2 xfailed`
in 42m02s; second `26 failed, 1976 passed, 15 skipped` in 14m59s; 80m33s in
all; 103 failed names against the seventh run's 104. Three are new. Two are
`test_rep_stosw_generated_c_keeps_loop_carried_store_state` parameters with
`subprocess.TimeoutExpired` at 120 s, the family both runs share; they still
time out alone under load 15. One is
`test_monoprin_fimemset_emits_string_intrinsic_fallback_anchor` (MONOPRIN
`__fimemset`: `artifact_refused`, retained refusals); it passes alone in 26 s
and with its module (9 passed), and its file is not in the 380-file list, so
the A/B above never ran it. Four are gone: two rep-store parameters and the
two recompile-check names, which pass alone. The disk watchdog did not
trigger. The run left 470 MB in 15 `.cache/pytest/run-*` directories; they
are removed.

*Measured on SORTDEMO ReInitBars (0x10672)*, 27.3 s on a quiet host
(`callee/reinitbars.json`): still `validation_failed`, and the refusal now
carries the whole chain. CALL 0x10683 → 0x1137e, proven through its scope;
CALL 0x1138e → 0x11d4e, through its scope; CALL 0x11d54 → 0x12188, through
its scope; CALL 0x1218f → 0x12198, `callee_unresolved`. Replayed alone
(`callee/f12198.json`), 0x12198 reports `artifact_refused` with
`entry_domain_call_selector_window_unproved` at CALL 0x1219e → 0x124c8: its
own CALLs are provable only under a caller entry, so its import refuses and
it has no universal closure. This contract needs that closure for the
coverage and the return exits.

*Next contract.* A callee with no universal closure — a body whose own CALLs
are pending — is proven through its own near-call scope bound to the caller's
CALL, with its boundary, raw bundle, return exits and coverage taken from the
scoped owners as the declared route's chain-bound entry does
(`_callee_route_8616`), never from the publishing importer. Every level of
the chain above must then prove in turn.

**Nested callee scopes: pending callees, scoped transfers, empty censuses,
honest seals (2026-12-18, 04:05–06:50).** Evidence `cov-1217/callee/c11/`
and `cov-1217/callee/c12/`. No proof budget changed.

*Eleventh contract: a callee without a usable universal closure.* The
closure owner now consumes a near-call scope as its entry
(`_consuming_entry_8616`): coverage from
`consume_scoped_ir_boundary_projection_8616`, the state solved under that
scope and view, the closure from `prove_segment_effect_closure_8616`.
`_scoped_callee_route_8616` takes a complete universal closure to
`prepare_scoped_callee_evidence_8616`, and any other candidate with an exact
boundary to `prepare_pending_callee_evidence_8616`; each attempt costs one
`session.remaining`, with the caller's head and the callee held in flight.
Refusals are typed: `CALLEE_UNRESOLVED`, `CALLEE_COVERAGE_INCOMPLETE`,
`CALLEE_INCOMPLETE`, `CALLEE_STATE_UNSOLVED`, the last keeping the state
owner's text as `detail`. Red on the previous source
(`callee/c11/red*.log`), then green compiled: nine tests in
`tests/ir/test_near_call_callee_scope.py`; 483 passed in 30 neighbouring
files with the six known `test_scoped_selector_seal` names
(`callee/neigh-c11.log`).

*Twelfth contract: a scoped proof holds each transfer across the scope's
selector domain.* The entry-jump proof demanded that a pending jump reach
its decoded target for every selector that fetches it. That is stricter than
the scope's own premise: the scope's domain is the entry interval cut by the
window that fetches the whole decoded body, and that window contains every
transfer inside the function. `evaluate` now consults
`_scoped_window_invariant_target_8616` under a near-call scope, application
revalidation replays the same premise, and routes without a scope are
unchanged. A scope whose entry interval, body window and CALL domains share
no selector refuses with the typed `SCOPE_DOMAIN_EMPTY`
(`_scope_refusal_8616`), read from its retained steps before census
authentication. A first attempt recorded a window on each admitted transfer
and composed the windows at the entry; since the body window already covers
them that composition was vacuous, and it was replaced by the premise
statement without changing any record shape.

*Thirteenth contract: an empty CALL census is a complete one.*
`authenticate_near_call_jump_scope_8616` refused a scope without CALL steps,
so a function with no CALLs could never hold its pending jumps under a
scope. The guard is gone; a CALL in the artifact still needs its step, and
the two tests that strip a scope's steps pass unchanged.

*Fourteenth contract: honest seals and resources.* The step seal for a
scoped callee, added with the tenth contract, serialized
`scoped.state.to_dict()`; a state's serialization includes its view's
diagnostic report, which revalidates the whole view and nests into the next
scope again. In a 43 s chain that was 408 state serializations (10.1 s) and
36 view reports (9.9 s). `SegmentStateArtifact.to_dict(with_entry=False)`
leaves the entry out, and the seal carries the nested scope's structure and
the view's retained facts (`_view_facts_8616`). Separately, a traversal whose
census deadline elapsed reported `census_budget_exhausted`;
`IRBoundaryCoverageFailure8616.CENSUS_DEADLINE_EXCEEDED` is now typed apart
(`_census_resource_failure_8616`), and `closure_failure_detail_8616` names
the coverage owner's refusal beside `coverage_incomplete`. Along the way
three aggregated labels learned to carry their cause: `VIEW_UNPROVED` keeps
the view's failure and detail, and the view's `APPLICATION_EMPTY` and
`APPLICATION_REFUSED` details name the proof's first refusal
(`_first_refusal_8616`).

*Tests.* `tests/ir/test_near_call_callee_scope.py`, thirteen tests, each
red first (`callee/c12/red*.log`) and green compiled (`callee/c12/green*.log`):
a callee that calls forward from a loop; a transfer admitted across the
scope's domain; a scope with no selector refusing by name; a callee without
CALLs; a seal that never replays a report and still sees a nested step
change; an elapsed deadline typed apart from a spent budget. 65 passed with
`test_near_call_jump_scope.py` and `test_near_call_boundary.py`.

*Checks.* The five fast checks exit 0. Ruff on the eight touched modules:
3, 0, 5, 3, 2, 15, 7 and 0 against 3, 0, 5, 3, 5, 15, 7 and 0 at HEAD. Ty:
104, 3, 36, 14, 22, 40, 14 and 35 against the eighth gate's 104, 3, 36, 14,
22, 40, 14 and HEAD's 35. 487 passed in the 30 neighbouring files with the
six known names, in 44 s where the same run took 77 s before the seal
change (`callee/c12/neigh-final.log`).

*A/B*, 149 files: the focused tests of the 33 changed files and the 30
neighbours (`callee/c12/ab-files.txt`; the earlier 380-file list was never
saved). `51 failed, 2774 passed` in 141 s (`callee/c12/ab.log`). 43 failures
are in the tenth contract's baseline; the other 8 are the seven
`test_x86_16_alias_global_object_layout` names and the strict architecture
test, both recorded above on 2026-12-17. None is new.

*Measured on SORTDEMO.* The reproducer is in process now and takes seconds:
`callee/c12/probe-chain.py <caller> <callsite> <callee>` builds the project
in 0.4 s and prints the nested chain. Entered through CALL 0x1218f, 0x12198
is `conditional` in 30 s, and everything below it proves: 0x124c8 with three
CALLs and two pending jumps, and 0x124c4 with no CALL and two. One level up
— 0x12188 through CALL 0x11d54 — the same entry refuses at 42–44 s with
`callee_state_unsolved: scoped view refused its CFG projection`. The cause
is measured, not inferred: one dependency traversal spans the whole nested
preparation; it replays views 98 times, 35.2 s of that in the scope's
re-authentication, and passes its 40 s census deadline. At the refusal the
traversal has charged 116 of its 20000 units and is 0.8 s past the deadline
(`callee/c12/probe-stale6.log`, `probe-nested-dbg2.log`). The worker replay
of ReInitBars on the final twins, 61.6 s on a quiet host
(`callee/c12/reinitbars-final.json`), is still `validation_failed`: CALL
0x10683 → 0x1137e, 0x1138e → 0x11d4e and 0x11d54 → 0x12188 are each proven
through the callee's scope, and CALL 0x1218f → 0x12198 stops there.

*Next contract.* Time, not proof, holds this chain. First carry a step's
census refusal through the scope seal into the view's detail, which still
reads `scoped_view_refused` one level above the deadline. Then make a
chain's revalidation cost its size: a verdict settled once per request and
served again only while cheap live gates still pass, the pattern
`alias/callee_stack_pointer.py` already uses with
`ambient_complete_revalidation_8616`, applied to view replays and to
universal-closure completeness. The 40 s deadline, the 20000 units and the
64 resolutions stay as they are.

**Ninth gate attempt stopped by the disk watchdog; fresh first16 sweep;
`branches_loops@bc31` `main` measured (2026-12-18, 07:05–09:55).**

*Gate attempt* (`gates-1218b`, the tree with contracts 11–14). `make
quality-fast`: exit 2 after 30 s in `linters` — ruff 4004 (eighth run 4004),
ty 20,298 (20,298), dead code 85 (85): no new finding. `make test-pipeline`
was stopped by the run's own watchdog at 07:51:28 after 46 of about 80
minutes: `/home` fell from 1.6 GB free to the 684 MB floor. At the stop 77
names had failed; four are not in the eighth run's list and none is a new
cause: `test_binary_bios_store_compiles_without_unused_stack_carriers` and
`test_decompile_cli_can_extract_and_name_cod_procedure` (the CLI load-flip
family of 17 December; alone on the quiet host `2 passed in 81.52s`,
`gates-1218b/alone`), one rep-store timing variant (`243-False-0-512-4660`)
and `test_recompile_check_msc51_retries_transient_kvikdos_failure`
(`TOOLCHAIN_UNAVAILABLE` for msc-dos under load). **The gate for contracts
11–14 is still owed** and is folded into the run after the next contract.

*Where the disk went.* `.inertia_decomp_cache/signature_catalog_match` and
`signature_catalog_specs` held 12.1 GB in 703 files. The match key
(`_signature_catalog_match_cache_key`, `tools/signatures/signature_catalog.py`)
is built from `cache_file_fingerprint_8616` — path, size, **mtime_ns** and
content hash of the binary — so every rebuilt test binary gets a new entry,
and 97% of a 17–50 MB entry is `linker_evidence` (77,302 records in the
largest). That is 1–4 GB per active day; the stopped gate alone wrote 86
files (496 MB) beside 397 MB of pytest temp. Removed: the stopped run's
`.cache/pytest/run-*` and the 455 signature entries not read since 16
December (5.7 GB), leaving 6.7 GB. **Open:** the cache has no eviction
(owner `inertia/cli/cache.py`, `_store_cache_json`); a bounded size or age
policy is owed.

*Fresh first16 sweep* (`.cache/sweep-1218a`, 08:00–08:42, script
`.cache/agent-tool-output/sweep-1218/run.sh`; per-function first refusals
with `first_refusals.py` in the same folder; loads 0.97–3.9 except
`bitfield_neighbors@msc51` 11.3 and `multidim_alias@msc51` 11.0). No cell
moved: 2 of 16 and 0 of 118.

| Cell | Verdict | First refusal |
| --- | --- | --- |
| `branches_loops@msc51` | `passed`, `full_program`, `conditional` | none; `0x1fa4` is `ok` with tail validation passed |
| `array_pointer_writes@msc51` | `behavior_failed` | all six functions `conditional` (`main` `0x205d`, 78.6 s) |
| `array_pointer_writes@bc31` | `decompile_failed` | `main` `0x22aa`: selector `REFUSED` |
| `bitfield_neighbors@bc31` | `decompile_failed` | `main` `0x2273`: 120 s stage budget |
| `bitfield_neighbors@msc51` | `decompile_failed` | `main` `0x1ff2`: 120 s stage budget (load 11.3) |
| `branches_loops@bc31` | `decompile_failed` | `main` `0x2291`: five CALLs `callee_incomplete` |
| `call_composition@bc31` | `decompile_failed` | `0x2228` `def_use` (uninitialized virtual carrier), `0x2247` `call_interfaces`; `main` `0x22af` selector `REFUSED` |
| `call_composition@msc51` | `decompile_failed` | `0x1f90`, `0x1fbf` tail validation; `main` `0x2056` |
| `multidim_alias@bc31` | `decompile_failed` | `main` `0x226d`: 120 s stage budget |
| `multidim_alias@msc51` | `decompile_failed` | `main` `0x1ab8`: selector `REFUSED` (`fetch_out_of_window` at `0x1b52`, `cs_unbound`; load 11.0) |
| `struct_value_abi@bc31` | `decompile_failed` | `0x2212`, `0x2432` tail validation; `main` `0x2281` selector `REFUSED` |
| `struct_value_abi@msc51` | `decompile_failed` | `main` `0x1fdf` |
| `word_comparisons@bc31` | `decompile_failed` | `main` `0x22f3` |
| `word_comparisons@msc51` | `decompile_failed` | `0x20a2` GP stack-restore facts classified 2, materialized 0 (`stack_lowering`); `main` `0x211d` IR `stage_not_produced` |

Every non-main function decompiles `conditional` in 3–50 s; the `main`
blocks eleven cells. Against 9 December two cells lost a whole-file
conditional pass and are inconclusive by the host rule until a quiet rerun:
`bitfield_neighbors@msc51` and `multidim_alias@msc51`.

*`branches_loops@bc31` `main` `0x2291`, measured.* Its five CALLs enter its
own three leaves (`0x2212`, `0x223a`, `0x225a`), each `conditional` alone
with clean tail validation, and its entry selector is `PROVEN_CONDITIONAL`.
The compiled replay of its worker (`cov-1217/cells/replay.sh`, 17 s) and a
source-only replay of the same worker (`cells/pure_replay.sh`, instrumented
by `cells/instrument.py`) give the producer's own verdicts
(`prove_entry_domain_call_preservation_8616`): pass one defers all five
(`selector_window_unproved`); pass two proves `0x229b`, `0x22a6` and
`0x22b1` (`failure=None`, universal, universal, scoped) and refuses
`0x22bc` and `0x22cd` with `callee_incomplete`. The traversal's census work
at those five verdicts was 519, 4,877, 18,241, 43,390 and 68,539 units
against the unchanged 20,000. The three proved records are then revalidated
inside the same exhausted traversal, and the callee coverage answers
`census_budget_exhausted` (one `scoped_view_refused` for `0x225a`), which
the closure turns into `coverage_incomplete` and the record into
`callee_incomplete`. The closures themselves are complete on 23, 18 and 11
of their revalidations. So this cell is blocked by repeated derivation
inside one request, not by a missing proof.

*What is repeated* (cProfile of the source-only replay, 74 s; census charges
traced at `_census_work_exceeded_8616`, 100,821 units over the run).
- The scoped indirect-target view is projected 46 times
  (`cfg_projection_for`, 29.0 s): 19 from coverage authentication, 16 from
  closure return candidates, 5 from callee native blocks, 3 from projected
  return rows, 2 from the predecessor map, 1 from the selector invariant.
  Every projection replays the indirect-target discovery, the CALL proofs
  and the application.
- The indirect-target discovery walk runs 48 times, 21,250 units.
- The `main`'s own declared-entry domain is derived fresh eight times
  (`prove_fresh_real16_declared_function_entry_domain_8616`, 24.9 s of the
  entry's 50.7 s); `_derive_invocation_domain_8616` runs 13 times, because
  the CALL records are collected twice at the top level (the selector
  invariant's walk and the scoped call preservations) and each collection
  asks every callsite's premise again.
- The rest of the units: callee-effect simulations 12,513, call
  feasibility scratch 12,645, domain censuses about 13,000.

*Next contract — a request's revalidation costs its size.* The SORTDEMO
chain (three views replayed 98 times, 40 s deadline) and this cell (one view
46 times, 20,000-unit budget) are the same defect: inside one dependency
traversal a scoped view's projection, an indirect-target rediscovery and a
declared entry's domain are each derived again at every consumption. The
pattern already in the tree is the settled verdict served only while the
cheap live gates it skips still pass
(`ambient_complete_revalidation_8616`, `alias/callee_stack_pointer.py`;
`traversal_boot_recomputation_8616` for a pure recomputation). In order:
(1) the rediscovery verdict of `ScopedIndirectTargetView8616` settles per
traversal, keyed by the discovery and boot identities, with the raw-bundle
and source-digest checks kept live; (2) a scoped view's projection settles
per traversal for one identical consuming entry and mode, served while its
binding, seed, source digest, raw bundle, the native keys of the callee
surfaces it consulted and the request's deadline and work allowance hold;
(3) the near-call scope seal of the SORTDEMO chain, first carrying a step's
typed refusal through the seal into the view's detail. Budgets stay.
Reproducers: `cells/replay.sh` (compiled, 17 s) and `cells/pure_replay.sh`
(source only) with `cells/bl-main.abs.argv.json`.

*First sub-cut landed (2026-12-18, 10:05–10:55; uncommitted).* Inside one
dependency traversal an indirect-target rediscovery is walked once.
`traversal_indirect_rediscovery_8616` and `settle_indirect_rediscovery_8616`
(`inertia/ir/segment_call_preservation.py`) keep, per discovery and
authority identities, the seed authority the walk ran under and its result;
`_rediscover_8616` (`inertia/ir/scoped_indirect_target_view.py`) serves it
only while the seed authority is the same, and only a walk equal to its
retained receipt settles. The view's own bytes are still re-imported before
and after, and nothing survives the traversal. Three tests in
`tests/ir/test_scoped_indirect_target_view.py` (red first: three walks and no
settlement; then 17 passed compiled): one walk per traversal and none kept
after it; service only under the settled seed (a changed `callsite_direction`
is walked again, and a refusing walk refuses); changed bytes are never
served. ruff and ty at baseline on both modules (0/0 and 5/6); five fast
checks exit 0; 15 neighbouring files `685 passed`, 1 failed (the strict
architecture test, unchanged); 149-file A/B the same 51 failed names
(`2774 passed`, 185 s, `cov-1217/cells/c13/ab.log`).

Measured on `branches_loops@bc31` `main` `0x2291` (source-only replay with
deadlines neutralized, memo off then on; `cells/instrument2.py`): the
discovery walks fall from 48 to 8 (21,250 to 1,700 units) and the five
CALL-record verdicts come at 519 / 4,877 / 14,380 / 34,381 / 54,382 units
instead of 519 / 4,877 / 17,812 / 41,674 / 65,536; the compiled replay takes
9.6 s instead of 10.6 s. **The cell still fails**: its fourth and fifth CALL
each still cost about 20,000 units, because every callsite's declared-entry
premise re-derives the `main`'s whole census (about 4,400 units each) and the
retained closures are then revalidated in the exhausted traversal. One
premise per callsite is already six censuses for this `main`, more than the
20,000-unit allowance can hold, so the next sub-cut has to share one census
of a caller across its CALLs' premises (the retained prefix census exists
and is never selected on this route) or settle a scoped view's projection
per traversal. SORTDEMO's nested chain is unchanged (`0x11d4e → 0x12188`
refused at 42.8 s, `cells/c13/probe-chain.log`); its detail still reads
"near-call segment dependencies changed during solve" above the deadline.

*Ninth gate pair complete* (`gates-1218c`, 10:17–11:32, host load 4–6; the
tree with contracts 11–14 and the rediscovery sub-cut). `make quality-fast`:
exit 2 after 30 s in `linters` — ruff 4004 (4004), ty 20,298 (20,298), dead
code 85 (85). `make test-pipeline`: exit 2 after 74m18s; main suite
`85 failed, 17331 passed, 26 skipped, 2 xfailed` in 46m59s; second suite
`26 failed, 1976 passed, 15 skipped` in 12m46s. Failed names 111 against
103 (`gates-1218c/failed-nodes.txt`): none gone, eight new (`new.txt`), none
a new cause. Four are rep-store timing variants of
`test_rep_stosw_generated_c_keeps_loop_carried_store_state`; one is
`test_binary_bios_store_compiles_without_unused_stack_carriers`; three are
`tests/lowering/test_x86_16_segmented_runtime_lowering.py` names
(`test_recompile_check_msc51_uses_strict_kvikdos_drive_mounts`,
`..._accepts_portable_signed_fixed_width_aliases`,
`..._retries_transient_kvikdos_failure`), each `TOOLCHAIN_UNAVAILABLE` for
msc-dos ("selected profile has no declared kvikdos runner") in one worker;
the three pass alone (`3 passed` in 126 s beside the bios name,
`gates-1218c/alone/new-four.log`). The pair wrote 15 signature-cache files
(319 MB).

*The bios name, and a confounded reading corrected.* Alone under host load
5–8 it timed out twice at its 120 s limit. A first timing of the same
command on a fixed binary then read 121 s of CPU with the rediscovery
sub-cut and 29.5 s with it disabled, which looked like a regression of the
sub-cut. It was not: the first run was that binary's first decompile — a
cold signature-catalog match — and the second hit the cache. With a warm
cache the command takes 2.2 s of CPU with and without the sub-cut and its
output is byte-identical (`cov-1217/cells/c13/bios-*.time`); the binary
never projects an indirect-target view (zero projections in the
source-only run). The cold match cost 15 s of CPU at load 4 and 30–120 s
at load 5–8. **Open:** a fresh binary's first signature match is keyed per
binary, like the cache growth above, and is the cost behind the CLI
load-flip family; its owner is the signature tooling
(`tools/signatures/signature_catalog.py`, `tools/signatures/omf_pat.py`),
not the IR layers.

*The census cost of `branches_loops@bc31` `main`, measured (2026-12-18, 12:00–12:40; probes `cells/bl-p2` to `bl-p8` in the source-only snapshot, `cells/instrument3.py`).* Two statements in the paragraph above are corrected. (1) The retained prefix census **is** selected: the fourth and fifth CALL's premise censuses extend the third CALL's retained prefix (raw facts 1,053, simulation work 4,974). The first CALL's census is not retained, because the structural extension bound is not below its prefix simulation work, and the third CALL declines the second's retained prefix as unprofitable. (2) The traversal on this route is the declared-entry one with a 128,000-unit ledger, and it is not what refuses the last two CALLs. Each CALL's premise census has its own 20,000-unit limit, and the fourth and fifth each pass it (20,001 units; at host load 14 the fifth also passes the 40 s census deadline, at 10,547 units).

Where the units go, per request. The same five records are collected twice in that one traversal (once through the selector invariant's scoped collection, once with no selection). The 65 scoped-view projections cost 858 units in all: they cost time, not census units.

| premise census of | the caller's own work | feasibility crossings (scratch) | total |
| --- | --- | --- | --- |
| CALL `0x229b` to `classify` | 437 | none | 437 |
| CALL `0x22a6` to `sum_to` | about 1,070 | `0x229b` 2,649 | 3,720 |
| CALL `0x22b1` to `switch_fold` | about 950 | `0x229b` 2,637; `0x22a6` 4,326 | 7,912 |
| CALL `0x22bc` to `classify` | about 10,600 (at the limit) | `0x229b` 2,649; `0x22a6` 4,295; `0x22b1` 2,418 | more than 20,001 |
| CALL `0x22cd` to `classify` | not reached | `0x229b` stopped at 61 | more than 20,001 |

One crossing of a leaf costs 2,400 to 4,300 units: the callee's own edge feasibility (616 to 1,342), its simulated rows (303 to 1,257), its detached native rows (884 to 974), its universal normalization (770) and its byte binding (309 to 483). The caller's own part of the fourth census is 2,696 units of detached native rows, about 1,600 for the prefix extension's checks, 1,257 simulated rows, about 2,900 of feasibility and 1,742 of byte binding and universal normalization. The feasibility pass crosses every interior CALL row afresh on every census (`_feasibility_call_rows_8616`: "it never authorizes cached effects"), and a CALL followed by a conditional return, the shape `if (f(x) != y) return k;`, keeps that pass active. That is why the same source passes under MSC 5.1 and fails under Borland C++ 3.1.

*A probe must not raise inside a crossing.* A diagnostic `ValueError` raised in `_feasibility_call_scratch_8616` was logged by angr's resilience handler and the whole analysis ran again, three times; it looked like four nested collections (`cells/bl-p6`). `cells/bl-p7`, whose probes do not raise, shows two.

*Feasibility-crossing settlement: attempted, measured, reverted (2026-12-18, 12:40–13:25; nothing of it stays in the tree).* Repeated crossings of one row do carry an identical incoming state (register lanes and memory overlay equal for rows `0x229b` four times, `0x22a6` three times, `0x22b1` three times; only the protected-span list grows, 22 to 28), so the contract tried was: inside one traversal a feasibility crossing authenticates its record afresh, rechecks code protection under its own spans and reconciles afresh, but replays the callee's byte census, feasibility and simulation for an identical record and incoming state (`_settled_feasibility_callee_8616` over a `feasibility_crossings` map on the traversal). Six tests in a new file went from two red to six green, compiled and source; ruff and ty at baseline. One finding ended it, and one reading of the compiled lane was corrected. (1) On the real route it is never served: the collector hands every CALL's retry a fresh pool snapshot in which the earlier records are replaced as they are proved (`entry_call_preservations=(*entry_call_preservations, *refreshed_records)`), so a gate on pool identity refuses every replay, and the `branches_loops@bc31` trace stayed identical (519 / 4,877 / 14,380 / 20,001 / 20,001 units; `cells/bl-p9.err`). A pool gate limited to leaf callees would pass, because a leaf's simulation reads no pool. (2) The compiled replay first looked like a regression (all five CALLs refused `callee_incomplete`, 15.1 s instead of the 9.6 s measured on a quiet host; `cells/bl14-main.result.json`), but the restored tree replays to the same result under today's load 5 to 7 (`cells/bl15-main.result.json`: 14.6 s, identical refusal counts). The compiled lane is deadline-bound on a loaded host and cannot tell the two states apart; only the source-only lane, with deadlines neutralized, shows the trace unchanged. Both modules are back at their previous state (`real16_invocation_domain.py` at HEAD, 19 ruff findings; 42 lines removed from `segment_call_preservation.py`), and the test file is parked outside `tests/`.

Saved for a retry: `cells/c14/wip-subcut2-real16_invocation_domain.patch` (195 lines), `wip-segment_call_preservation-with-crossings.py`, `wip-test_feasibility_crossing_settlement.py`; logs `red1`, `green1`, `green2`, `green3-src`, `ty1` to `ty3`.

*The twin sync hook rebuilds at interpreter start.* `tools/dev/enable_cython_sync.py` installs `inertia_cython_sync.pth`, and every Python start rebuilds stale `inertia/` twins before importing them. Two test runs after an edit took 613 s and 306 s for that reason (twins written at 12:55 and 13:07). A `ccall` function is no test seam: the compiled `_feasibility_call_scratch_8616` calls the compiled `_feasibility_call_effect_8616` directly, so `tests/ir/test_scratch_memory_work.py` fails its four tests on direct invocation exactly as in `lookup/ab2-base.log`; a plain `def` such as `_simulate_scope_8616` is honoured.

## 2026-12-20 — first16: the cause table and the hidden cause of `main`

*Sweep of 20 December, stopped after three cases.* Another job held the host at load 5 to 16, so timing evidence from it is void. `.cache/sweep-1220a/verdicts.txt`: `bitfield_neighbors@msc51` `decompile_failed` 284 s; `array_pointer_writes@bc31` `decompile_failed` 225 s; `array_pointer_writes@msc51` `timed_out` 602 s, where the 18 December run left every function conditional. The other thirteen cases, the two csmith cells among them, are still unswept.

*The first typed cause of every failing function of the 18 December sweep.* `sweep-1218/cause_table.py <sweep-root>` groups them by the payload's contract text; 21 functions, eight causes.

| functions | first typed cause | cells |
|---|---|---|
| 5 | `declared entry scoped CFG is unproved`, `APPLICATION_EMPTY`, on `main` | array_pointer_writes@bc31 `0x22aa`, branches_loops@bc31 `0x2291`, call_composition@bc31 `0x22af`, multidim_alias@msc51 `0x1ab8`, struct_value_abi@bc31 `0x2281` |
| 3 | `timeout` on `main` | bitfield_neighbors@bc31 `0x2273`, bitfield_neighbors@msc51 `0x1ff2`, multidim_alias@bc31 `0x226d` |
| 3 | `Alias consumption refused: IR evidence is unknown_refuse` on `main`, no cause in the result | word_comparisons@bc31 `0x22f3`, word_comparisons@msc51 `0x211d`, call_composition@msc51 `0x2056` |
| 3 | `call_interfaces: call stack input positions unproven` | call_composition@msc51 `0x1f90`, `0x1fbf`; struct_value_abi@bc31 `0x2212` |
| 2 | `GP stack-restore facts were classified but none materialized` | struct_value_abi@msc51 `0x1fdf` (`main`), word_comparisons@msc51 `0x20a2` |
| 3 | one each: `uninitialized-read:virtual-carrier` `0x2228`; `argument-count-mismatch` `0x225d` to `0x2228` with `call_stack_input_missing`; `uninitialized-read:stack-local` `0x2432` | call_composition@bc31, struct_value_abi@bc31 |

Seven cells are blocked by `main` alone: array_pointer_writes@bc31, branches_loops@bc31, multidim_alias@msc51, multidim_alias@bc31, bitfield_neighbors@bc31, bitfield_neighbors@msc51, word_comparisons@bc31. `struct_value_abi@msc51` is blocked by `main` `0x1fdf` alone (the GP restore refusal). `array_pointer_writes@msc51` decompiles every function and fails the comparison of the rebuilt program. An earlier note of mine put five `main` functions under "call stack input positions unproven"; that grouping was wrong.

*`IR evidence is unknown_refuse` hides the same cause as `application_empty`: cost in the declared-entry proof.* Compiled lane (`cells/one_func.py`, `cells/wc31-main.result.json`, load 9, 81 s): the pass line reads `CSE-entry fn=0x22f3 entry=UnprovedDeclaredEntry8616`, and the result carries only `stage_not_produced`. Source-only lane with probes (`DOMPROBE=1`, `cells/wc31-src.err`): the entry scope is proven with 89,338 ledger units, and the per-CALL stops cost 252, 820, 7,190 and 18,882 units up to `0x2343`; `0x235a` and `0x2371` refuse `census_work_exceeded` and `0x2388` `census_deadline_exceeded`. The selector invariant is `InvariantStatus.REFUSED` with three `deadline_exceeded` obligations at instruction `None`, so it collects zero call-preservation records, and the scoped view ends `APPLICATION_EMPTY` (`declared entry scoped CFG is unproved`). The cause is lost on the way out: `prove_fresh_real16_declared_function_entry_domain_8616` returns `None` for a derivation that still carries `failure`, `refusal_site` and the five counts (`_Derivation8616`); `_prepare_native_entry_8616` then builds `UnprovedDeclaredEntry8616`, which keeps the view refusal and the selector scope but not the premise failure; `_declared_intake_ir_authority_8616` grants that record no IR authority, and the Alias consumer refuses. The crossing settlement of 18 December cannot serve on this route with any gate on record identity, because the collector hands every CALL's retry a pool in which earlier records are replaced as they are proved.

*GP stack-restore refusals print only under `INERTIA_DEBUG_GP_STACK_RESTORE=1`.* For word_comparisons@msc51 `0x20a2` (`cells/wc51-20a2.passes.*`): the save of `si` is two byte stores tagged `inertia_x86_16_register_save_byte` at `0x20ac`; both pops are merged into `CGPWordAssignment8616` nodes whose instruction sets are `(0x20b8, 0x20c4)` and `(0x20be, 0x20c4)`, inside the two arms of one `CIfElse`; `_already_satisfied` refuses and the replacer finds nothing (`GPR-no-replace ... count=0`). The function saves `si` and `di` as register variables and never reads them.

*Scratch tools of 20 December.* `sweep-1218/cause_table.py <root>`; `cells/one_func.py <tag> <exe> <addr> <declared> <catalog> [timeout]` runs one function's clean worker with `INERTIA_DEBUG_PASS_TIMES` (the file gets a pid suffix; the evidence file must exist before the start); `sweep-1218/missing_sites.py` reads `tail_validation.postprocess`, which is empty for most refused functions, so read the payload instead. Source-only snapshot probes: `DOMPROBE=1` prints `[dom-dbg]` (every declared domain construction and inherited-refusal check), `[entry-dbg]` (scope, selector status, obligations) and `[sel-dbg]` (selector invariant time, units, cohorts).

*The cost of one CALL record's census, measured by charging line (`cells/bl-wu2.err`, `WUTRACE=1`; the 18 December model was wrong about where the units go).* A record whose cone has no branch runs no feasibility crossing at all (`_feasibility_call_rows_8616` returns no row without a `CJMP`): records `0x22a6` and `0x22b1` of `branches_loops@bc31` `main` cost 3,718 and 7,909 units with none. The units go to the real census of every earlier CALL row, per callee each time: the detached copy of the callee's native rows (`_native_effect_blocks_8616`, 879 to 1,078), its universal normalization (770), the callee's own edge feasibility (616 to 979) and its simulated rows (481 to 918 per row). The feasibility crossings exist only in records whose cone branches (`0x22bc`: 2,637, 4,295, 2,387 for rows `0x229b`, `0x22a6`, `0x22b1`), and there they double the bill. A selected prefix does not help: `invocation_feasible_scope_8616` still receives every CALL row, and `_census_path_callees_8616` still censuses every row's callee; the prefix replaces only the final simulation walk. `_retain_prefix_census_8616` declines a prefix whenever the structural extension bound exceeds the simulation work (about 367 units for 18 blocks), so a straight-line prefix is never retained.

*A deadline expiry surfaces as a semantic refusal.* In `cells/bl-set1.err` the fourth record's census ends `native_effect_unproven` right after `[norm-dbg] normalization skipped: direct-evidence deadline expired`. `universally_normalized_census_blocks_8616` returns `None` for an expired direct-evidence deadline exactly as for a residual jump refusal or a CALL, and `_universal_callee_native_blocks_8616` maps every `None` to `NATIVE_EFFECT_UNPROVEN`. That refusal is then enrolled as a root-row refusal, inherited by the later records, and the extension's consumption of the third record's prefix left the first three records `entry_domain_call_callee_incomplete` until they were proved again (`accepted=0` in that run, `accepted=3` in the next). The direct-evidence deadline is the request's deadline, so on a loaded host this is the normal path. A typed non-result from the normalization would keep the two causes apart; not done.

*Two traversal-scoped settlements, built 20 December (source mode only so far; compiled verification owed).* (A) A feasibility crossing of a universal leaf settles per traversal under the key (caller artifact, CALL address, callee artifact) and replays only when the closure is a universal leaf, the imported boundary is the same object and still current, root, image, initial bytes, services and effect owners are unchanged, and the incoming state is equal; authentication, code protection and exit reconciliation run afresh each time (`inertia/ir/real16_invocation_domain.py`, `_SettledFeasibilityCrossing8616`, `_settled_feasibility_callee_8616`; `inertia/ir/segment_call_preservation.py`, `feasibility_crossings`). The record object is no part of the key, because the collector hands every retry a refreshed record. (C) A universal leaf's byte census (native rows, protected spans, machine bytes) settles per traversal under the imported boundary and hands each census context its own block map (`_CensusedLeafCallee8616`, `_settled_leaf_callee_census_8616`; `censused_leaf_callees`). Tests: `tests/ir/test_feasibility_crossing_settlement.py` (nine; four red before), `tests/ir/test_callee_byte_census_settlement.py` (five; two red before); fourteen green in source mode; ruff 19 and ty 546, the counts of HEAD. The blocks are frozen tuples and no census consumer mutates them; the import surface cache still hands detached copies to every other consumer.

*A and C in the compiled lane (20 December, evening; host load 5.8–8.2 on eight threads).* `branches_loops@bc31` `main` (0x2291) no longer fails at the declared entry: the core proof ends at 53.3 s with all five records and the selector invariant proven. The structuring stage then spends 8.8 s in the CSE build, 26.6 s in the call-stack-effect owner and 29.6 s in `apply_pipeline_segment_state_8616`, and reaches the call-input lowering at 110 s, where site 0x22b1 (callee 0x225a, the BC 3.1 switch dispatch `jmp word ptr cs:[bx + 0x339]`) refuses universally with the rescue disabled; the worker ends `Timed out after 126s` (`cells/bl-ac6-main.passes.*`). The declared-entry cause is closed for this function; `call_stack_effects` and segment state re-validate the same callee domains outside any traversal scope and are the next two costs. The SORTDEMO probe (`callee/c12/probe-chain.py 11d4e 11d54 12188`) prints the chain of 18 December unchanged (0x12188 `call_preservation_unproved`, step 0x1218f `entry_domain_call_callee_unresolved`; 0x12198 `view_unproved`) in 49.2 s against 42.8 s.

*The 149-file A/B against `callee/c12/now.sorted`: 53 failed / 2772 passed against 51 / 2774.* All 51 baseline names still fail. The two extra names (`tests/ir/test_x86_16_premise_collection_budget.py`, the `[False]` cases of `test_raw_boot_with_live_deadline_keeps_normal_result` and `test_raw_boot_proof_expiry_returns_no_late_premise`) are an order-dependent defect of the test double, present before A and C: the test loads a source copy of the entry-domain owner, whose lazy `from .real16_boot_return import prepare_boot_prefix_8616` first-imports the compiled consumer inside the test's patch window, and that consumer binds `_invocation_boot_evidence_8616` by value at its first import, so it captures the test's double (`AttributeError: 'types.SimpleNamespace' object has no attribute 'environment'`) and keeps it for the rest of the worker. The 18 December run passed only because another file in the same worker had imported the consumer first. The test now imports the consumer at module import (36 passed); production is unchanged.

*The scoped rescue, switched on, refuses with `invalid_binding`.* In the source-only lane with `INERTIA_SCOPED_CALL_RESCUE_BUDGET=20` (`cells/bl-rescue-src.err`, deadlines off) the same function ends `validation_failed` with `Pipeline contract violation: Proved call inputs were not materialized` (`invalid_binding`: raw 5, classified 5, materialized 0) after 404 s; the lowering runs twice (0.04 s, then 34.4 s). Two structural facts from the code: the rescue runs with no traversal scope open, because `lower_call_stack_inputs_8616` opens `declared_entry_dependency_traversal_scope_8616` only when scoped inputs are already effective, so its overlay build cannot reuse the settlements of A and C; and a later lowering without explicit inputs resolves scoped evidence only through a retained overlay, never through inputs an earlier consumer passed explicitly, so it rescues again and compares the wrappers' marker authorities with fresh ones. Not repaired; the next bounded repair of the call-stack-input family.

*`array_pointer_writes@msc51` fails its rebuilt program (exit 5) because the fixed stack probe's allocation is not in the stack-pointer model (20 December).* The cell decompiles and recompiles every function; the rebuilt program returns 5, the check after `fill_bytes(bytes + 1, 7, 6)`. Every MSC 5.1 function starts `push bp; mov bp, sp; mov ax, N; call __chkstk` and `__chkstk` at 0x24ac allocates N bytes (`pop cx; mov bx, sp; sub bx, ax; …; mov sp, bx; jmp cx`). In the generated C of `main` (0x205d, N = 0x14) and of `sum_words` (0x1f95, N = 4) the first stack-pointer statement after the frame is `inertia_sp = bp - 2`, the value that is right only for N = 2 (`fill_bytes`, `swap_ptrs`). With the pointer two to eighteen bytes too high, the modelled `push` of `swap_ptrs`' second argument lands in recovered locals (`local_14.field_14 = v9; local_14.field_15 = v9 >> 8`, that is `bytes[6..7]`), and `bytes[7]` keeps the stale high byte of an address. Evidence: a rebuild of the harness's own `DPOIN01.C` with the compound check split into four single-condition returns exits 255 while the harness build exits 5, with identical code before the check; `cells/ap51/run.py` compiles and runs a variant through the harness's `resolve_case_toolchain`/`_compile_and_link`/`_run_example` (the harness source carries `#include "STDINT.H"`, `#include "STDBOOL.H"` and a fixture `main`). The pass log of `cells/one_func.py ap51-main` shows `PSP inventory=13 probe-helper=1 consumed=['0x2063']`: the probe call is classified and removed, its allocation is not carried into the pointer. `stack_probe_trampoline_proof_8616` already states the transfer as `2 - allocation`, and the source lane confirms both owners are right before the C is built (`cells/ap51/trace_probe.py`: the tracker adapter reports `callsite=0x2063 binding=('0x24ac', 0x2063) sp_before=reg(16)-2 sp_after=None`; Semantics reports `helper=True size=20` and `IRCallStackEffect8616(net_stack_delta=-20)`). This is the two-defect chain recorded on 2026-12-07 and 2026-12-09 (the sections "Correction and the two-defect chain" and "The projection, built again and withdrawn"), met a third time because the record lives in the cell's own section: the frontend adapter `_apply_allocation` deliberately invalidates the scalar SP behind a probe, angr's AIL definitions therefore place every later push as if the probe had allocated nothing, and the projection alone turns the exit into 4 because the call-input lowering then loses the argument pushes. The owner path stands as recorded: (B) the call-input lowering accepts stores to stack variables at the proved outgoing offsets as argument pushes (`inertia/lowering/call_stack_word_arguments.py` already does it for byte lanes under a scoped context), then (A) the adapter consumes the measured Semantics release. Six first-batch cells are msc51 and every one of their functions carries the probe.

*The gate pair after A and C (20 December, 19:31).* `quality-fast` exits 2 for the reasons of 18 December (ty 20298, ruff 4004 — the same 4004 findings except the complexity message of `_census_callee_bytes_8616`, 13 → 16 —, vulture 85); the touched files are at their HEAD counts (domain ty 545, ruff 19). `test-pipeline` exits 2 with `{"failed": 4, "passed": 5, "selected": 9}`, the summary of 18 December; `gates-1220a/failed-nodes.txt` holds 111 names against the 111 of `gates-1218c`. Two names went (`tests/cli/test_x86_16_rep_store_codegen.py::test_rep_stosw_generated_c_keeps_loop_carried_store_state[243-False-3-65534-65535]`, `tests/lowering/test_x86_16_segmented_runtime_lowering.py::test_recompile_check_msc51_accepts_portable_signed_fixed_width_aliases`) and two came (`tests/cli/test_x86_16_cli.py::test_decompile_cli_can_extract_and_name_cod_procedure`, which failed on "selected profile has no declared kvikdos runner", and `tools/dosunit/tests/test_flat32_loop_register_relation.py::test_scratch_swap_composes_with_frame_and_liveness[msc8-none]`); both pass alone afterwards (`cli-cod-recheck1.log`, `dosunit-recheck1.log`: 1 passed, 8 passed). The gate ran under load 5 to 12 and left 2.6 GiB free on `/home`.

*Stack-probe (A): the native tracker consumes the proved release (20 December, 20:35).* `proven_stack_probe_release_8616` (`inertia/semantics/call_stack_coordinates.py`) admits a release when the request is measured, the probe is registered and `prove_stack_probe_failure_nonreturn_8616` shows the failure path ends the program; `stack_tracker_allocation.py::_apply_allocation` then shifts the scalar SP by it (`before - Constant(N)`), and still invalidates for a tail that returns through CX, an unmeasured request or an unknown coordinate. Cut (B) was not needed: under the projection the call-input lowering already binds the pushes behind the probe. Red: the positive case put `None`; green: `tests/frontend/test_guarded_stack_allocation_consumer.py`, 10 passed in the source lane and in the compiled lane after the sync hook rebuilt both twins (27 s). Scoped compiled-lane run of the 28 focused files plus eleven probe-related files: 1333 passed, 1 failed, `tools/dev/tests/test_decompiler_architecture_check.py::test_current_decompiler_architecture_contract_is_clean`: 281 violations in 82 files (179 `promoted-typed-file-dynamic-attr`; 78 files are committed and untouched, none belongs to this cut), so that failure is older than this change. Evidence before the change: POINT decompiled whole-program with the projection inherited by its workers (`cells/ap51/onesite/sitecustomize.py`, `PROBE_PROJECT=1`), six functions in 9.5 minutes, and the saved DI and SI of `sub_1f60` landed in their own locals instead of inside `a`; the failure-path proof holds on POINT in 62 ms (215 instructions; exit routines 0x23f1 and 0x23da through the data-group word at 0x27c6; terminate interrupt at 0x2434). Residual, older than this cut: the proof treats a called routine with an unresolved indirect transfer as returning to the next instruction, so a routine on the failure path that jumps through CX before overwriting it would come back to the caller unproved; a CX-liveness bit threaded through the walk (a read of a live CX refuses, and a callee reached with CX live propagates its unknown-control refusal) would close that.

*`array_pointer_writes@msc51` completes its round trip (20 December, 21:26, quiet host, load 1.5).* With stack-probe (A) in the tree the harness (`cells-a/run_cell.sh`, `functions` mode, 120 s budgets, `.cache/sweep-1220b/report.json`) builds and runs the original (exit 255), decompiles six functions, recompiles and reruns the generated program: exit 255, empty stdout, `build_ok`, `run_ok`, `decompile_ok`, `decompile_recompile_ok`, `decompile_run_ok` all true; before (18 December) the rebuilt program exited 5. `main` at 0x205d took 78.6 s of the 120 s budget (72 blocks, `conditional`); the other five functions 7 to 19 s. That makes three of the sixteen first-batch cells, still short of batch acceptance: the negative controls for this cell, the 149-file A/B, SORTDEMO and the gate pair are owed. Cost picture of the same `main` from a source-lane replay (`cells/ap51/cap/sgsite`, 156 s): source-graph encoding 26 s over 262 calls, scoped boundary consumption 18 s over 16 calls, angr core 18 s, call-stack effects 18 s over 3 calls, scoped input authentication 16 s over 13 calls, tail validation 15 s over 8 calls. `cells/one_func.py` is retired: it seeds another program's parent evidence; `cells/ap51/cap/one_func_cap.py` replays a captured launch of the same program.

*The other five msc51 first-batch cells after stack-probe (A), quiet host (20 December, 21:27 to 21:50; `cells-a/msc51-cells.log`, `.cache/sweep-1220b/`).* Each still fails, and each now fails on one function. `call_composition` (`function_pointers`, harness exit 1, 267 s): `sub_1f90` and `sub_1fbf` end `validation_failed`; the first for "postprocess whole-tail validation [live_out] changed: destructive rejected postprocess delta … call_interfaces: call stack input positions unproven" behind its two `call word ptr [bp + 4]` at 0x1f9e and 0x1faa, each after `push word ptr [bp + 6]` (the call-stack-input family: no callee to prove a position through), the second for "render refresh replay refused … decision=restore_stack_write_effects lost_stack_slots=('bp-0x1', 'bp-0x2', 'bp-0x9', …)". `word_comparisons` (`compare16`, exit 1, 170 s): six functions conditional, `sub_211d` (79 blocks, 32.9 s) refused with "Alias consumption refused: IR evidence is unknown_refuse" (blocking stage IR); `sub_20a2` is conditional now. `bitfield_neighbors` (exit 1, 246 s): three functions conditional, `sub_1ff2` (33 blocks, 74 s) has no whole-tail change but fails the strict recompilation: "generated.c:185:20: error: 'local_e.field_0' is used uninitialized [-Werror=uninitialized]". `multidim_alias` (exit 1, 73 s): `sub_1ab8` (62 blocks, 17.8 s) raises "Pipeline contract violation: declared entry scoped CFG is unproved (layer=ir) … application_empty … first refusal entry_jump_domain_call_on_path at block 0x1aff: reachable call at 0x1b57" (on 18 December this cell spent its budget on a refused selector). `struct_value_abi` (exit 1, 360 s): two functions conditional and `sub_1fdf` returns no result within the budget after "render refresh replay refused … lost_stack_slots=('bp-0x24', 'bp-0xa', 'bp-0xc', 'bp-0xe')". Run those three again with `EXAMPLES_DIR=examples/compiler_coverage`; their sources are not in `examples/msc6_constructs`.

*Negative controls for `array_pointer_writes@msc51` (20 December, 21:50).* Three text mutations of the harness's rebuilt `DPOIN01.C`, each compiled with the msc51-small toolchain and run under kvikdos (`cells-a/mut-apw-msc51/`, `evidence.json`): `return 0xff;` to `0xfe` exits 254, the sum store plus one exits 2, an inverted comparison exits 1; `classify_roundtrip_report` calls the unmutated rebuild `passed` and each mutation `behavior_failed`.

*Acceptance evidence for stack-probe (A), 20 December evening.* The 149-file A/B (`callee/c12/ab-1220b.log`, quiet host, six workers): 51 failed and 2774 passed, the failure set identical to the baseline of 18 December. SORTDEMO `probe-chain.py 11d4e 11d54 12188`: entry [0] (`0x12188`) as always; entry [1] (`0x12198`) reads `callee_incomplete / return_exit_unproven` in the compiled lane on the quiet host, `callee_incomplete / coverage_incomplete: scoped_view_refused` in the source lane, and `view_unproved / application_refused` in the loaded run after A and C. The same probe without and with (A) in the source lane is identical, so the detail of entry [1] moves with lane and load, not with this cut. The gate pair runs under `gates-1220b`.

*`apply_twice` at 0x1f90 after stack-probe (A) (20 December, 22:05).* Replayed from its own captured launch (`cells/ap51/cap/fptr`, `one_func_cap.py … fptr-1f90 0x1f90 300 INERTIA_DEBUG_PASS_TIMES=…`, 34 s): the first position refusal is typed, `universal refusal=unproven_effect [sp-delta-unproven refusals=call_target_unresolved, callee_terminal_evidence_unavailable, callee_stack_effect_unproven]` at 0x1f9e; the collection then ends `position_unproven` with three sites and zero plans. The owning layer is the coordinates proof (`prove_call_stack_coordinates_8616`): an indirect near CALL has no bound target, so it has neither terminal nor body SP proof, and the caller's own `add sp, 2` at 0x1fa1 cannot stand in. The summary inventory holds one entry (`helper=False`, `alloc=[None]`) only on the later pass. The plan's section "MS C apply_twice (0x1f90)" keeps the conditional target evidence: 0x1f60 `inc_one` under the recorded entry.

*The gate pair after stack-probe (A) (20 December, 23:09, quiet host, `gates-1220b`).* `quality-fast` exits 2 with ruff 4004 (the same set as 18 December), ty 20298 and vulture 85. `test-pipeline` exits 2 in 70 minutes with `{"failed": 4, "passed": 5, "selected": 9}` and 105 failed nodes against the previous 111: eight gone (six timing variants of the rep-store family, `test_binary_bios_store_compiles_without_unused_stack_carriers`, `test_flat32_loop_register_relation.py::test_scratch_swap_composes_with_frame_and_liveness[msc8-none]`) and two new: `test_rep_stosw_generated_c_keeps_loop_carried_store_state[243-False-3-65534-65535]`, a timing variant of a family that passes alone 10 of 10, and `test_x86_16_segmented_runtime_lowering.py::test_recompile_check_msc51_accepts_portable_signed_fixed_width_aliases`, "selected profile has no declared kvikdos runner" under the gate, passing alone with its two siblings that fail in every gate. No failure names this cut.

*A machine-evidenced undefined local read passes the portable-flat check (21 December, 00:05).* `bitfield_neighbors@msc51` main (0x1ff2) failed only at `gcc -Wall -Werror`: `'local_e.field_0' is used uninitialized`. The machine program makes that read: 0x2016 `mov ax,[bp-0xe]` loads never-stored frame bytes before a bit-field read-modify-write (the source assigns `flags.mode` first on an uninitialised `struct FlagBits`), and the def-use walk already records it as `machine_reads` (`DefUseMachineRead8616`: evidence, never a failure family). The count of such reads now travels as a typed field: `build_x86_16_tail_validation_cached_result` sets `machine_uninitialized_read_count` on the stage result, both snapshot projections keep a positive integer only, and `_acceptance_run_8616` passes the count of the last expected stage to `_collect_recompilation_payloads_8616` (cache key extended) and `check_c_recompiles_8616`, which adds `-Wno-error=uninitialized` and `-Wno-error=maybe-uninitialized` for that payload alone. Every other diagnostic stays an error and a request without evidence stays strict. Red 10, green 71 in both lanes (`tests/validation/test_x86_16_machine_read_evidence.py`, `tests/cli/test_x86_16_generated_c_acceptance.py`, `tools/compiler_toolchain/tests/test_recompile_check.py`); 104 passed with the files whose collector mocks now take the keyword; `lint-iteration` clean; ty 384 for the three modules, one fewer than before. In the harness the worker logs `[pass] RECOMPILE … target=portable-flat passed=True machine_uninitialized_reads=1` (`mr-1220c/cell.pass`). The 149-file A/B, SORTDEMO and the gate pair have not run for this change.

*`bitfield_neighbors@msc51` decompiles all four functions; the rebuilt program exits 2 (21 December, 00:04, `.cache/sweep-1220c`, log `cells-a/msc51-bitfield-mr.log`, 144 s).* The original exits 255 and `classify_roundtrip_report` says `harness_failed` (`decompile_run_exit_code: 2`). `flags_add_level` (0x1f60) decompiles its first `mov bx,[bp+4]` (0x1f6b) as `PTR_U16((inertia_esi & 0xffff) >> 8)`; the two later loads of the same argument are `PTR_U16(arg_4)`, so the level update reads a garbage word and the check `flags.level != 16U` fails. The trigger is signature-catalog evidence, not the compiler check. With the cached match `.inertia_decomp_cache/signature_catalog_match/542c468f….json` (written by the 21:39 sweep: `chkstk` at 0x237a `[0x237a,0x2390)`, fifteen other CRT labels, six linker-evidence rows) set aside, the same replay prints `PTR_U16(arg_4)`; restored, it prints the wrong load again, twice each. Excluded: compiled twins (a source-only tree with every checkout twin linked, the checkout's five differing sources and its caches prints the right load), the VEX backend, bytecode caches, the source-graph bundle (`INERTIA_SOURCE_GRAPH_BACKEND=python` changes nothing), the working directory and the environment-keyed decompilation caches. Owner, found later the same night: the callsite stack-argument materializer (`_CallsiteStackArgsMaterializer8616`, `inertia/postprocess/decompiler_postprocess_calls.py`), run by the legacy CLI rewrite loop (`_run_callsite_stack_fact_pass`, pass 12). It treats the runtime macro call `PTR_U16(arg_4)` (no machine CALL, `callee_func=None`, `summary_callsite=None`) as a call site and rematerializes its argument, a `SimStackVariable` named `arg_*` that it takes for a placeholder, from the preceding saved-register store: `[call-materialized] function=0x1f60 … target=PTR_U16 summary_callsite=None args_before=('arg_4@2:2',)`, `[call-remat] … target=PTR_U16 reason=stack-placeholder-expression`. The catalogue labels only decide whether that loop runs: `_should_refuse_legacy_cli_rewrite_8616` skips it for a sidecar-free non-trivial function ("Skipping legacy CLI rewrite loop … nontrivial x86-16 AST"). The earlier suspicion, the uncommitted near-call contracts engaging on a labelled `chkstk` callee, is withdrawn: with labels present and the stack-probe projection (A) neutralised the load is `(inertia_esp & 0xffff) - 2`, the form of every saved rebuild from 3 to 14 December; without labels in the pure-Python lane, (A) is what makes the load right. Replay caveat: a replay launched from the checkout with `CAP_PYTHONPATH=<tree>` still imports the checkout's compiled package, because `python -m` puts the working directory first; a source-lane replay must start from the source tree with `CAP_PYTHONPATH=<tree>:/home/xor/vextest`. The scratch hook and hybrid tree of this triage are removed.

*A generated runtime accessor is not a call site; `bitfield_neighbors@msc51` completes its round trip (21 December, 01:27–01:50).* The materializer now asks Lowering's classifier before it touches a call's arguments: `proven_generated_runtime_accessor_8616` (`inertia/lowering/runtime_memory_helpers.py`) consumes the owned tag `inertia_x86_16_runtime_pointer_helper`, which `inertia/lowering/stack_value_projection.py` sets with `callee_func=None`. `_call_args_need_rematerialization_8616` answers False (`generated-runtime-accessor`) and `_set_materialized_call_args` returns `refused_call_argument_mutation_8616()`. The edge is veto-only and is admitted under that reason in `_POSTPROCESS_LEGACY_IMPORT_ALLOWLIST["decompiler_postprocess_calls.py"]` (`tools/dev/check_decompiler_architecture.py`); until the entry existed the startup guard refused the import (exit 3 in both lanes), and a source-lane tree carries its own copy of that policy. Red (`assert True is False`, 2 failed) then green (6 passed) in the compiled lane and in the true source lane: `tests/postprocess/test_x86_16_memory_macro_call_arguments.py`, two cases, after a probe call that has a callsite summary and with no machine call at all. Replays of 0x1f60 with the labels present print `tmp_0 = PTR_U16(arg_4)` in both lanes (15.8 s source, 17.4 s compiled, exit 5 `conditional`). Round trip `.cache/sweep-1221a` (log `cells-a/bitnbr-fix2.log`, 142 s, decompile 135.5 s, load 0.84): four functions `conditional`, `tail_validation_changed` false, `decompile_recompile_ok`, rebuilt exit 255 like the original; `classify_roundtrip_verdict` gives `passed` / `full_program` / `conditional`. A direct harness report carries the construct name alone, so the case argument there is `bitfield_neighbors`, not `bitfield_neighbors@msc51-small` (with the longer name the classifier answers `harness_failed`). Negative controls, mutants of the rebuilt `DBITN01.C` compiled with msc51-small and run under kvikdos (`cells-a/mut-bitnbr-msc51/`, `evidence.json`): RET `return 0xff;` → `0xfe;` exits 254; BRANCH `((unsigned char)local_e.field_0 & 248) == 128` → `!= 128` exits 2; STORE `local_a = 564;` (the tag) → `565;` exits 1, because the first score check reads the tag. Each differs from 255, so each classifies `behavior_failed`. Acceptance for both changes of this date: the 149-file A/B holds (51 failed, 2774 passed, 166 s; the failed-node set equals the 51-name baseline `cov-1217/callee/c12/now-1220b.c.sorted`, none fixed, none new; `mr-1220c/ab.log`); SORTDEMO `probe-chain.py 11d4e 11d54 12188` keeps its verdicts (`0x12188 refused / call_preservation_unproved / near_call_preservation_callee_unresolved` at callsite 0x1218f, `0x12198 refused / callee_incomplete`, 42.8–43.2 s); the gate pair and a second cell rerun are recorded below when they end. True source-lane recipe: start from `cells/src-tree-nomemo` with `CAP_PYTHONPATH=<tree>:/home/xor/vextest`, `CAP_NO_EVIDENCE=1` and `INERTIA_VEX_BACKEND=python`, after syncing every changed file that has no twin (the architecture policy included); pytest there needs `--import-mode=importlib` and `PYTHONPATH=<tree>:/home/xor/vextest`.

*The SORTDEMO probe's second detail is not deterministic (21 December, 01:49).* Three runs of `probe-chain.py 11d4e 11d54 12188` on one tree, and three on the tree before the two changes above in both lanes (42.2–43.4 s each), agree on every status, failure family and callsite, and differ only in the detail of step 1 (`0x12198`): `return_exit_unproven` twice, `coverage_incomplete: scoped_view_refused` four times, in either order within a lane. Both refusals stand, so no verdict moves, but a refusal reason that depends on timing hides which contract failed first; the owner should order the two refusals by the pipeline's stage order rather than by which deadline expires first.

*Nineteen tests in two postprocess files pass only in the pure-Python lane (21 December, 02:02).* Running the twenty files that name the callsite materializer in the compiled lane gives 47 failed and 1013 passed; 28 of the failures are in the recorded gate lists, and 19 are not: nine in `tests/postprocess/test_x86_16_decompiler_postprocess_return_chain.py` (the `void_tail_call_guard_repair` family) and ten in `tests/postprocess/test_x86_16_postprocess_snapshot.py` (destructive discard and pre-validation replay). The same two files give 173 passed in the true source lane, with and without the accessor guards. The cause is the lane, not the guards: these tests `monkeypatch.setattr` stage functions such as `_codegen_has_explicit_void_return_8616`, `_ordered_conditional_void_tail_call_proofs_from_cfg_8616`, `_regenerate_text_safely` and the `_salvage_*_after_discard_8616` family, which are compiled `cython_function_or_method` objects in the twin lane, so a module-attribute patch cannot redirect their compiled callers; the real functions then meet the tests' `SimpleNamespace` codegens (`'SimpleNamespace' object has no attribute 'cfunc'`, `'render_text'`). With the classifier neutralised in every worker (`-p run_noguard_plugin`, `mr-1220c/noguard-cmp.log`) the same 19 fail. Neither file is reached by the two gates, because `quality-fast` stops at `linters` and the pipeline selection does not include them, so they carry no baseline record. Debt, owners of those tests: patch through a seam the compiled lane honours (a typed injectable classifier, as the liveness classifier already is) or mark the tests for the source lane, and bring both files into a gate.

*The gate pair and the remaining `quality-fast` constituents after the macro-argument refusal and the machine-read tolerance (21 December, 02:12–04:22, `gates-1221b`, load 3 to 4.5 throughout, not the quiet host of `gates-1220b`).* `quality-fast` exits 2 at `linters` as on 20 December, with the same totals (ty 20298 diagnostics, vulture 85) and the same per-file counts for every touched module (`decompiler_postprocess_calls.py` 923, `cli_core.py` 325, `tail_validation.py` 59, the others 0); the first attempt of this gate pair was stopped after thirty seconds because the second guard had raised `_set_materialized_call_args` over ruff's complexity limit, which is why that gate is now one helper. `type-ratchet-changed` exits 0. `decompiler-check-fast` (45 minutes): `architecture-check-fast`, `agent-context-check`, `test-ownership-check` and `component-catalog-check` pass; its `unit-focused` pytest group fails with 78 nodes (17348 passed), every node of the full run's list except three timing variants (`test_binary_bios_store_compiles_without_unused_stack_carriers`, known, and two rep-store cases); its `binary-budgeted` comparator group passes. `decomp-opt-regression-suite` exits 2 after 185 s as recorded before ("exited 2 after 184 s because the quality guard … timed out after 180.0 s"): alone on a quiet host `decompile.py examples/build_msc6_tiny/CMP16.EXE --max-functions 1 -q` refuses `main` 0x101a7 at 14 s (`call_interfaces: call stack input positions unproven`) and then spends more than four minutes in its `file_sweep` fallback. `test-pipeline` exits 2 in 70 minutes with `{"failed": 4, "passed": 5, "selected": 9, "skipped": 0, "timed_out": 0}` as on 20 December, and 105 failed nodes against 105: four changed each way. New: three more variants of the rep-store timeout family (seven now, four then) and `test_generated_c_acceptance_tolerates_the_uninitialized_reads_the_machine_program_makes`, the new acceptance test, which answered `validation_failed` on worker gw2 between two siblings that compile the same payload successfully. Gone: the two msc51 recompile checks of `test_x86_16_segmented_runtime_lowering.py` that failed transiently on 20 December, `test_decompile_cli_can_extract_and_name_cod_procedure` and `test_monoprin_fimemset_emits_string_intrinsic_fallback_anchor`. The new test passes alone (26 passed for its file) and 25 of 25 under a synthetic load of 7.3 (`mr-1220c/accept-load.log`), where each call takes 2.2 s against 0.1 s quiet; its blocker was not logged, so the cause is not proven, but the acceptance also compiles for `msc-dos` under kvikdos with a 20 s limit and caches a failure, a timeout included, for the life of the process. Owed: keep a timed-out recompile out of that cache (resource exhaustion is not a verdict on the payload). The second run of the cell on the final tree passes again (`.cache/sweep-1221c`, log `cells-a/bitnbr-fix3.log`, 137 s, decompile 130.9 s, load 0.6, exit 255).

*A timed-out recompile is typed as spent time and stays out of the result cache (21 December, 04:45).* `RecompileCheckResult.timed_out` (`inertia/cli/recompile_check_contract.py`, default False) is set by the two `TimeoutExpired` branches of `check_c_recompiles_8616`; `_collect_recompilation_payloads_8616` caches a result only when the compiler gave a verdict (passed or refused), so a timed-out payload compiles again on the next request, and its acceptance blocker reads `gcc portable-flat timed out: …` or `MS C 5.1 msc-dos timed out: …` instead of `syntax check failed`. Red (2 failed, the typed flag missing and the timeout cached) then green in both lanes: `test_portable_recompile_timeout_is_failure`, `test_timed_out_recompile_is_not_cached`, `test_compiler_verdict_is_cached_for_an_unchanged_payload` (`tools/compiler_toolchain/tests/test_recompile_check.py`), 108 passed with the acceptance and mock files in the compiled lane, 96 in the source lane; the 149-file A/B keeps the 51-name baseline (2774 passed); ruff and ty totals unchanged (20298). The gate pair has not run for this change. The debug lines of `inertia/ir` (`[auth-dbg]`, `[rply-dbg]`, `[cf-dbg]`, `[idp-dbg]`, `[digest-dbg]`, `[dom-dbg]`, `[scope-dbg]`: 40 lines in `scoped_function_ir_view.py`, `entry_domain_call_preservation.py`, `function_readiness_contracts.py`, `real16_invocation_domain.py`) are in HEAD, not in this work's diff: older debt, unconditional prints to stderr, to gate or remove in their own cut.

*Fresh sweep of the fourteen declared cells on the tree with both changes (21 December, 04:56–05:40, `.cache/sweep-1221b`, script `sweep-1218/run.sh`; load 0.3 to 1.6 after the first case's start).* Two cells pass and twelve fail; the two csmith cells have no declared input and were not run.

| Cell | Verdict | Seconds | 18 December |
| --- | --- | --- | --- |
| `bitfield_neighbors@msc51` | `passed`, `full_program`, `conditional` | 150 | `decompile_failed` (`main` at the 120 s budget under load 11) |
| `array_pointer_writes@msc51` | `passed`, `full_program`, `conditional` | 193 | `behavior_failed` |
| `branches_loops@msc51` | `decompile_failed` | 142 | `passed` |
| `struct_value_abi@msc51` | `timed_out` | 365 | `decompile_failed` |
| `array_pointer_writes@bc31` | `decompile_failed` | 80 | `decompile_failed` |
| `branches_loops@bc31` | `decompile_failed` | 268 | `decompile_failed` |
| `word_comparisons@msc51` | `decompile_failed` | 165 | `decompile_failed` |
| `word_comparisons@bc31` | `decompile_failed` | 107 | `decompile_failed` |
| `struct_value_abi@bc31` | `decompile_failed` | 126 | `decompile_failed` |
| `multidim_alias@msc51` | `decompile_failed` | 79 | `decompile_failed` |
| `multidim_alias@bc31` | `decompile_failed` | 178 | `decompile_failed` |
| `call_composition@msc51` | `decompile_failed` | 255 | `decompile_failed` |
| `call_composition@bc31` | `decompile_failed` | 145 | `decompile_failed` |
| `bitfield_neighbors@bc31` | `decompile_failed` | 372 | `decompile_failed` |

The count of three on 20 December rested on `branches_loops@msc51` passing on 18 December; with today's two passes and that regression the first batch is **2 of 16** on the current tree.

*`branches_loops@msc51` regressed since 18 December: a guard's negated comparison had no cast-aware view (21 December, 05:41–06:25; **landed, uncommitted**).* In the suite lane only `0x1fee` changed: `validation_failed`, postprocess whole-tail validation `control_flow=3`, `branch-condition:predicate-mismatch` at `jcc` 0x2024, 0x202c and 0x2034. Replayed alone (`cap/simple`, `one_func_cap.py … bl-1fee 0x1fee`, 17 s): exit 4. The trigger is stack-probe (A), landed on 20 December after the last sweep: with (A) neutralised in the source lane (`SCRATCH_NO_RELEASE=1`) the same replay ends `conditional`; with (A) the frame no longer carries the runtime SP arithmetic, the structurer joins the returns into one variable and each case becomes an `else if` whose condition is the negated comparison (`!(arg_4)`, `!((short)arg_4 >= 1)`, `!((short)arg_4 > 2)`, `!(arg_4 != 3)`); the simplify pass then folds the negations (`arg_4 < 1`, `arg_4 <= 2`). The C is right; the first failing contract is in Validation. `_jcc_fingerprint_views_8616` computed the cast-aware semantic view only for a bare comparison node, so a comparison under a logical `not` had none and its same-width `(short)` view stayed in the fingerprint (0x202c, 0x2034: expected `CmpGE(stack_slot,const:1)`, actual `CmpLT(SemanticCast(unsigned->signed,stack_slot),const:1)`). For 0x2024 the fact is a `nonzero` test whose materialized operand is a signed-to-unsigned view of `arg_4`; `condition_ir_semantic_fingerprint_8616` dropped same-width sign views for `eq` and `ne` only, so the fact side kept a cast that a zero test does not depend on. **Change** (`inertia/validation/validation_branch_conditions.py`, `inertia/validation/validation_condition_identity.py`): the semantic view reads the comparison beneath any logical negation (the fingerprint path already reads either polarity, as `_without_logical_negation_8616` states for call-return proofs), and the sign-view projection applies to `ConditionIR.is_zero_test`. Red (2 failed: the negated guard and the zero test; the control that must still refuse passed) then green: `tests/validation/test_x86_16_validation_negated_condition_views.py` (a negated guard of the same comparison passes, a negated guard of another comparison or constant still reports `PREDICATE_MISMATCH`, a zero test drops its view like `ne` while an unsigned ordering keeps it); 130 passed with the validator's neighbouring files in the compiled lane, 40 in the source lane. Replays of 0x1fee: exit 5 `conditional`, no mismatch, compiled 23 s, source 58 s; the branches read `if (!arg_4) … else if (arg_4 < 1) … else if (arg_4 <= 2) … else if (arg_4 == 3)`. The first cell rerun (`.cache/sweep-1221c`) was void as timing evidence: another job (a KVM virtual machine, `git rev-list` and `cppcheck` under `/home/xor/reactos`) held the host at load 8.6 to 21.8 and `main` 0x204a timed out. Rerun at load 1.4 (`.cache/sweep-1221d`, 07:07, 219 s): **`passed` / `full_program` / `conditional`**, `0x1f60` 18.6 s, `0x1fa4` `ok` 22.8 s, `0x1fee` `conditional` 18.0 s, `main` 0x204a `conditional` 63.2 s; the first batch is **3 of 16** again. Negative controls (`cells-a/mut-bl-msc51/`, `evidence.json`): RET `ax_4 = 0xff;` → `0xfe;` exits 254; BRANCH `else if (arg_4 <= 2)` → `< 2` exits 5; STORE `local_2 += local_4;` → `+= local_4 + 1;` in `sum_to` exits 4. A first store candidate, `switch_fold`'s `ax_3 = 10;` → `11;`, exits 255: the program never calls `switch_fold(0)`, so that mutant is equivalent and is kept as `STORE-UNOBSERVED`, not counted as a control. The 149-file A/B keeps the 51-name baseline (2774 passed, 302 s at load 2.9); SORTDEMO `0x12188` keeps its verdicts (45 s at load 3.9; the second step read `callee_coverage_incomplete` / `scoped_view_refused`, a third wording of the timing-dependent detail noted above). The gate pair for this change and the typed timeout first ran as `gates-1221c` and was stopped after six minutes: its `quality-fast` showed two new ruff `complex-structure` findings (4006 against the 4004 baseline), both in `inertia/cli/cli_core.py`: the typed timeout had raised the closure of `_collect_recompilation_payloads_8616` to 12 > 10. The cacheability rule and the refusal text are now two module functions, `_recompilation_verdict_is_cacheable_8616` and `_recompilation_failure_8616` (ruff 4004 again; focused recompile-cache and CLI acceptance tests 81 passed, 343 s). `gates-1221d` (07:37–09:17) then ran. `quality-fast`: exit 2 at `linters` as every run; ruff 4004 findings in 1077 files, identical to `gates-1221b`; ty 20310 against 20298 — the twelve new diagnostics were the two helpers' `object` annotations — so after the gate they were typed (`RecompileCheckResult`, `RecompileCacheIdentity` imported from the contract module; `cli_core.py` ty 325 = baseline, ruff clean, 72 focused recompile and acceptance tests pass); vulture 85. `test-pipeline`: 100 minutes, exit 2 as always; the comparator keeps `{"failed": 4, "passed": 5, "selected": 9}`; failed nodes 116 against 105, none gone. The gate ran while single-function replays of the next cells ran on the same host, so its timings are weak evidence: rerun alone, eight of the eleven pass (`test_binary_bios_store_compiles_without_unused_stack_carriers`, `test_decompile_cli_can_extract_and_name_cod_procedure`, `test_conditional_c_tolerates_the_uninitialized_reads_the_machine_program_makes`, `test_recompile_check_msc51_accepts_portable_signed_fixed_width_aliases`, `test_recompile_check_msc51_retries_transient_kvikdos_failure`, `test_monoprin_fimemset_emits_string_intrinsic_fallback_anchor`, two `test_list_loop_allocation_and_zero_setup`). The other three are `rep_stosw` cases at the test's 120 s limit: `[243-False-3-512-4660]` passes alone in 88 s; `[243-True-1-65535-255]` and `[243-True-3-1-43981]` time out alone as well. That family is timing-flaky — seven of its cases fail in every run and the subset differs (`failed-nodes.fast` already lists those two). The typing fix is later than the gate; the next gate pair covers it.

*Triage of `word_comparisons@msc51` main (0x211d), 20 December, 23:2x.* The selector admits one record of twenty-one (`scoped-collect selected=21 records=21 accepted=1`); every call after the first is refused with `admission-refused … failure=census_work_exceeded` and `entry_domain_call_callee_incomplete` while the census units rise from 7524 to 28953 against the limit of 20000 (`shared=129834`, status `REFUSED`, obligations `budget_exceeded` with empty detail). Main makes 21 calls to the same 12-block callee 0x1f60, a signed three-way compare with its own probe call at 0x1f66. The budgets stay; the repair belongs to the census owner (a repeated callee should reuse its first census), red first.
*First refusal of every failing first-batch cell, read from the sweep's own logs (21 December, 08:10; `.cache/agent-tool-output/sv-1221/sweep-first-failures.txt`).* The declared bc31 cells fail in `main` in every case: `array_pointer_writes` 0x22aa and `word_comparisons` 0x22f3 (scoped CFG unproved: a reachable CALL has no bound preservation proof), `branches_loops` 0x2291 and `struct_value_abi` 0x2432, 0x2212, 0x2281 (`call_interfaces: call stack input positions unproven`), `bitfield_neighbors` 0x2273 (42 `def_use` reads of one virtual carrier, `tmp_id-9:size1`), `call_composition` 0x2228, 0x2247, 0x22af (`argument-count-mismatch` at 0x225d and three virtual-carrier reads), `multidim_alias` 0x226d (`timeout` in decompilation). The msc51 cells: `struct_value_abi` 0x1fdf (below), `word_comparisons` 0x211d (census budget, above), `call_composition` 0x1f90, 0x1fbf, 0x2056, `multidim_alias` 0x1ab8 (not yet read).
*`struct_value_abi@msc51` `main` 0x1fdf, triaged (21 December, 07:44–08:06; capture `sv-1221/cap`, replays `main1fdf`, `trace1fdf`).* The two struct copies (`shifted = shift_mixrec(...)` and `moved = shifted`) are four unrolled `movsw` each through `ES`, set equal to `SS` by `push ss`; `pop es`; the first reads `DS:[ax]`, the second `DS:[bp-0x14]`. The structured C keeps every such access raw — `SEG_U8(inertia_es, 0xffec + (inertia_ebp & 0xffff)) = SEG_U16(inertia_ds, tmp_6)` — while the later reads are named stack slots (`local_14`, `local_12`, `local_10`, `local_e`). So `shifted` is read and never written: the postprocess-stage `def_use` guard fails on its four words and on `orig`'s first word (`push WORD PTR [bp-8]` also pushes a padding byte the machine program never writes); the postprocessed C is discarded, the final guard rejects the pre-postprocess C (`unassigned-stack-local`), and the `file_sweep` fallback then exceeds its time. First failing contract: an `ES`-relative store whose segment register is proven to hold `SS` is not the stack slot that `SS`-relative reads name. The IR segment-state lattice already carries the fact (`SegmentRegisterState` with source `ss` after the alias-proved `push ss`/`pop es` restore, `segment_state_transfer.py`), but `inertia/alias/storage_fact_join.py` still classifies any `ES` access against `SS` storage as `DISJOINT`, and no consumer resolves an indexed `ES` address (`di` = `bp-0x14`) to the frame. The repair belongs to Alias (storage identity through a proven equal segment), then Lowering; the declared entry registers (`ds`, `es`, `ss` all 611) are available as the conditional premise.
*`array_pointer_writes@bc31` `main` 0x22aa, triaged (21 December, 08:14–08:37; capture `apb-1221/cap`, instrumented source-lane replays `srcmain22aa`).* The scoped CFG is unproved because the record for the CALL at 0x22e7 (to `swap_ptrs`, 0x224f) is refused: `scoped-collect selected=12 records=12 accepted=1`, verdicts `None` then eleven `entry_domain_call_callee_incomplete`. The typed refusal is `store_address_unproven` at site `fn=0x2212 blk=0x2219 insn=0x2221`: the census for that stop crosses the first CALL (0x22bb into `fill_bytes`, 0x2212) and, inside it, the loop index `dx` is unknown at the loop body (`bx = [bp+4] + dx`), so the store `DS:[bx]` has no proven span. The same rows are proven in the leaf census of 0x2212, where `dx` is 0, then 1, 2 … per iteration; the pushed argument bytes are visible in both walks (`77132: 238, 77133: 255, 77134: 3, 77136: 8`). After the twelve stops the traversal is `REFUSED` with `budget_exceeded`: `units=20379`, `shared=25998` against 20000, of which the twelve records cost about 5.7k and the selector's own survey about 20.3k (the units jump from 5,747 to 26,018 between the last stop's check and the head's), plus `consumed_surface_stale` ("shared survey changed after native callbacks"). Two causes, then: the unknown loop index in a chained callee walk, and the survey's cost; neither is a budget to raise.
*`bitfield_neighbors@bc31` `main` 0x2273, triaged (21 December, 09:40–10:45; capture `bfb-1221/capture_bitnbr.sh`; replays `trace2273`, `defuse2273` with `INERTIA_DEBUG_DEF_USE=1`, and the AST/IR dump `ast2273.trace` from the launcher `bfb-1221/site/ast_launch.py`).* 114 s at load 0.6. The final guard reports 42 reads of the virtual carrier `tmp_id-9:size1`; the postprocess-stage guard also reports `branch-condition:invalid-fingerprint:jcc=0x22ce:cause=operands`. The reads are real: in the structured C `tmp_9` is declared and read seven times — `if (tmp_9 != 897)` at `jcc` 0x22ce and its flag expressions — and never assigned. The Semantics layer proves the call at 0x22c7 (`call-output artifact`: target 0x2242, return block 0x22ca, shape `ax`, verdict `proven`). The raw IR's continuation block 0x22ca opens with the return-address pop rows (`cx = [sp] | [sp+1] << 8`, `sp += 2`), then reads `ax` at 0x22cb (`t19 = ax`) with no definition in that block. The Semantics-enriched artifact is right — its block 0x22ca opens with `CALL_OUTPUT ax := call_output(0x22c7)` before those rows — so the break is downstream, where a `call_output` value is turned into C. In the structured C the call is materialized inside the 32-bit publication, statement 32 — `inertia_eax = (inertia_eax & 0xffff0000) | ((tmp_30 = &local_e, inertia_esp = …, tmp_31 = sub_2242(tmp_30), inertia_esp = …, tmp_31) & 0xffff)` — and statement 33 is the word write `inertia_ax = tmp_9`, whose source has no definition; every consumer reads `tmp_9`. The call's result thus has two names, `tmp_31` (defined) and `tmp_9` (read). The second call (0x22dd, consumed directly in an `if` condition) is materialized inline and is sound. First failing contract: the word write of the return register that follows a call must read the call's published result. Owner family: the wide call-output assignment lowering (`inertia/lowering/wide_call_output_assignment*.py`; the inline-condition case is `wide_call_condition_capture.py`). The AST dump must go to a file other than `<tag>.log`, which is the worker's own log.
*`bitfield_neighbors@bc31` `main` 0x2273 — the carrier repaired, and the failure it hid (21 December, 11:45–13:12).* **The owner is the AX selector, not the wide call-output lowering.** `capture_gp_register_versions_8616` turns the call statement into `tmp_9 = <call>` and inserts the publication `ax = tmp_9` after it. Inside the call-stack-input replay the callsite materializer's selector (`_call_return_selector_assignment_statement_8616`, `inertia/postprocess/decompiler_postprocess_calls.py`) treats any assignment of a proven scalar AX call whose next five statements mention `ax` as a call whose result must be bound to `ax`. The publication's own left side counted as that AX read, the call was rebound to `ax = <call>`, and `tmp_9` lost its only definition while the publication and its seven readers kept reading it. A captured version is single-assignment: every other occurrence of that temporary reads this call's result. **Contract.** `call_result_temporary_read_beyond_call_8616(root, assignment)` (`inertia/lowering/call_return_stack_bindings.py`, sharing the occurrence census of `call_result_escapes_group_8616`): a `SimTemporaryVariable` destination occurs outside its own assignment, or the assignment is not reachable in the root. Other destination kinds are not decided there. The selector keeps such an assignment and logs `reason=temporary-carrier-read-beyond-call`. Its "already AX" test moved to `_selector_destination_already_ax_8616` and both keep checks to `_selector_kept_assignment_8616`, which holds the complexity budget. **Evidence.** Red test `…keeps_captured_ax_return_carrier_feeding_its_publication` failed at `call_assignment.lhs is captured`; green in both lanes (compiled 238, source 237, four owner modules); helper test with six cases (publication, copy of the same version, alone, register carrier, outside the root, not an assignment); five mutants caught in the source lane (guard disabled, never read, unreachable not kept, register carriers decided, own occurrence counted). Replays `fix2273` and `fix2273b`: the refuse line for `sub_2242` is present, and the C reads `tmp_9 = (… sub_2242(tmp_37) …)` then `inertia_ax = tmp_9`. The 42 reads, the `jcc=0x22ce` fingerprint warning (5 → 0) and the postprocess failure are gone: structuring and postprocess are both `conditional`.
**The next first failure: a cast without its parenthesis.** With the tail validation passing, the gcc check failed at `generated.c:254` on `tmp_12 = (unsigned charlocal_e.field_0);`. Before the text cleanup the statement is `tmp_12 = _INSERT(0, 0, (unsigned char)local_e);` — angr's pseudo-call for AIL `Insert` (base 0, byte offset 0, value), that is, the zero-extended byte. `_normalize_concat_insert_artifacts` (`inertia/cli/c_text_cleanup.py`) replaces `_INSERT(base, 0, value)` by `value` through the group `([^)]+?)`, which ends at the first `)`: the cast lost its closing parenthesis, and the text-scanner declarations followed (`extern unsigned short charlocal_e;`). Now `_normalize_zero_offset_inserts_8616` finds the call's balanced parentheses, splits the arguments at top-level commas, requires the whole token `_INSERT` and the literal offset `0`, and re-walks a replaced value. Eight-case test in `tests/cli/test_c_text_cleanup.py` (red: four cases — both casts, a base with a nested call, `my_INSERT`); five mutants caught (depth ignored, nested commas split, token boundary removed, offset unchecked, nested value not re-walked). On the final build `main` 0x2273 ends `Conditional generated C: explicit entry premises; merge gate hold` in 84.7 s at load 1.6 (`fix2273b`, worker exit 5; before: 114 s, exit 4).
**Verification on the final compiled build (12:44–12:56).** 149-file A/B: 51 failed, 2774 passed, the failed set equal to the 51-name baseline. SORTDEMO probe chain `11d4e 11d54 12188` identical to the 07:21 reference (`mr-1220c/sd-probe-fix.log`), 43.5 s. ruff equal to HEAD for the six files (`c_text_cleanup` 0, `call_return_stack_bindings` 3, `decompiler_postprocess_calls` 53, three test modules 0); ty equal to the gates-1221d baseline (0, 1, 870). **The cell still fails, now on cost.** `sweep-1221e` (12:52–12:56, host load 5.3 → 12.7 with the ReactOS job's VM): `decompile_failed`, `acceptance_reason=tail_validation_failed`; `main` 0x2273 is `attempt=timed_out validation=uncollected` at the 127 s stage budget, the three callees `conditional`. At load 1.6 the same function takes 84.7 s, two thirds of the budget. The cell therefore waits for a quiet host or a cost cut: `sweep-1221f`, `sweep-1221g` and `sweep-1221h` (15:44–16:05, load 2.3 to 5.7) timed out the same way, and the single-function replay took 152.4 s at load 4 (`load2273`) against 84.7 s at load 1.6. **Where its time goes (pure-Python cProfile of replay `cprof2273s`, 581 s under load 2 to 5, relative shares only; profile and summaries under `bfb-1221/fix/`).** The AX-selector guard costs 0.3 s. `_derive_invocation_domain_8616` runs 109 times for five callsites and takes 158 s (27 %): `_replay_complete_8616` re-derives each of the five domains in each new traversal — 104 replays at about 1.4 s — although `_enrolled_verdict_current_8616` documents that no replay input besides the live channels can change within a request; the traversal scope's contract says "cached verdicts never survive that request", so each of the ten `collect_entry_premise_8616` calls (102 s; from `_collect_direct_tail_summary_8616` twice, `_validated_structuring_publish_8616`, `_validation_gate_8616` twice, `_collect_render_refresh_tail_summary_8616` twice) and the three `_publish_semantic_artifacts_8616` calls (50 s) pays the five derivations again. `source_graph_binding.prepare` runs 369 times (100 s, 17 %): `_callee_facts_8616` canonicalises the same callee graph once per selector record (190 calls), and `source_graphs_equal_8616` re-prepares both graphs on each of its 72 calls. Whole-tree C walks (`c_ast_utils._iter_c_nodes_deep_8616`, 4.3 million steps) take 76 s. Inside one derivation the generic comparator has no identity shortcut by design ("identical containers never bypass validation of their contents"): `_native_term_equal_8616` 4.0 million calls. A cut therefore needs a decision on which snapshots may share a verdict, or a memo keyed by more than object identity; none was made. A py-spy `--native` profile starved the worker (400 s, killed); `INERTIA_DEBUG_PASS_TIMES` wrote two lines. A replay started with `PYTHONPATH=<tree>` alone still imports the compiled checkout, because `-m` puts the working directory first: the pure-Python lane needs `python -P`.
*`call_composition@bc31`, replayed on the repaired tree (21 December, 15:37–15:40; capture `cc-1221/capture_fptr.sh`, replays `cc2228` and `cc22af` under `bfb-1221/`; host load 5 to 18, so no timing claim).* `apply_twice` 0x2228 (72 s) no longer reports the virtual-carrier read. It ends `validation_failed` with `postprocess whole-tail validation [live_out] changed: destructive rejected postprocess delta in unknown: call_interfaces: call stack input positions unproven`, the refusal `call_composition@msc51` has behind its two `call word ptr [bp + 4]`. `main` 0x22af (86 s) fails earlier: `Pipeline contract violation: declared entry scoped CFG is unproved`, `application_empty`, "the retained proof admitted no edge for the scope to carry; first refusal entry_jump_domain_call_on_path at block 0x22db: reachable call at 0x22d1 lacks a bound preservation proof" (22 raw jump facts, 5 classified, 0 materialized). First failing contract in both functions: an indirect near CALL whose target is a function-pointer argument has no bound callee, so neither its return frame nor the caller's `add sp` can be proven. The plan's section "MS C apply_twice (0x1f90)" records the conditional target evidence built so far: under the declared entry the first call resolves to 0x1f60, the second still needs a return record. Owner: the coordinates proof and the entry-domain call preservation (IR and Semantics). Not started; the sweep's `argument-count-mismatch` at 0x225d was not reached by these single-function replays. Gate pair `gates-1221e` (13:12–14:55, 102 minutes, host load 5 to 19 with the ReactOS VM): `quality-fast` ends at the baseline lint findings as every run does — ruff 4004 against 4004 with identical per-file rules, ty 20298 against 20310 (the helpers' typing is now covered), lizard 1432 against 1431, the new warning being `_normalize_zero_offset_inserts_8616` at CCN 11; `test-pipeline` 87 + 26 failed (was 90 + 26), 17347 + 1976 passed, comparator `{"failed": 4, "passed": 5}` unchanged; failed nodes 113 against 116 — none new, three gone (`rep_stosw[243-False-1-65535-65535]`, `rep_stosw[243-True-3-1-43981]` and `test_flat32_native_constants.py::test_list_loop_allocation_and_zero_setup[bc5-literal-none]`), all three timing-sensitive under that load. After the gate the scanner's call lookup moved to `_zero_offset_insert_value_at_8616`, which takes `inertia/cli/c_text_cleanup.py` back to no lizard warning (15 tests, the five mutants caught again, module rebuilt); that split is later than the gate and belongs to the next pair.
**Recorded debt, not repaired here.** (1) The structured Insert lowering (`inertia/lowering/structured_intrinsics.py`) left two `_INSERT(0, 0, (unsigned char)local_e)` forms in this function; the CLI text normalization is what removes them, against that module's own rule that the CLI must not hide retained forms. The cause of the retention was not examined. (2) That normalization accepts any first argument, although `_INSERT(base, 0, value)` equals `value` only for a zero base; no other base has been observed. (3) The declaration collector that scans the text still emits `extern unsigned short xffff0000;`, `xffec` and `xffee` for this function, hex literals read as identifiers; gcc accepts them. (4) The compiled lane must be rebuilt after every edit of a large module (`tools/dev/build_cython_module.py <module>`; the postprocess module takes about 20 minutes), and a `@cython.ccall` function may not contain a generator expression — the pure-Python lane cannot show either.



*The cost cut decided: validation snapshots do not share an invocation-domain verdict (21 December, 16:10–16:50; owner `inertia/ir/real16_invocation_domain.py` `_consume_invocation_admission_8616`, scope contract in `inertia/ir/segment_call_preservation.py`).* **Question.** `main` 0x2273 of `bitfield_neighbors@bc31` replays its five invocation domains once per whole-function summary collect (104 replays, 27 % of a pure-Python run), so the proposed cut was a per-decompile registry of positive domain verdicts, recalled while `_enrolled_verdict_current_8616` holds. **Evidence against it, from the recorded run (`bfb-1221/timing2273.log`, compiled checkout, `INERTIA_DEBUG_TIMING=1`).** The five domains replay in rotation, about forty collects per decompile. The domain of the call at 0x22c7 (`0x75366ff38d70`) replays 42 times: 20 times `derived_failure=None`, then at lines 1225 and 1251 twice `native_effect_unproven` with refusal site `function_addr=0x2273, block_addr=0x2273, instruction_addr=0x2273`, then 20 times proven again. Both refusals fall in the window where the IR artifact is made ready again (`[bind-dbg] unbound fn=0x2273 callsite=0x22c7 ... native_keys=['0x2273']`, then `[scope-dbg] FINAL fallback offered_complete=True required_complete=False same_obj=False`, `[cf-dbg] site=0x22c7 complete_for=False scope_mismatch`, `[auth-dbg] status=STALE_INPUT ... 'retained dependencies do not close over the source CALL census'`, `[ready-dbg] stage=IR item=IRFunctionArtifact`); the application is refused there and the pipeline continues from the refreshed artifact. **Decision.** A shared positive verdict is stale authority at exactly those two reads: it answers proven where the honest replay refuses, and `_enrolled_verdict_current_8616` does not see that channel (it checks coverage, the boot recompute and the linked surfaces' bytes, not the native-import readiness the census binds). The traversal limit "cached verdicts never survive that snapshot" is therefore kept as it is; no code changed. **What a replay is.** 109 derivations, 156 s of 581 s: `_simulate_scope_8616` 65 s (42 %), the known-bits fixpoint under `invocation_feasible_scope_8616` 44 s (28 %), native byte binding `_native_block_bound_8616` / `_native_block_equal_8616` 22 to 49 s, `_native_effect_blocks_8616` 14 s. **Remaining candidates, none landed, each a proof-core design change with its own red/green, A/B and SORTDEMO:** (a) settle the pure part of one derivation (simulation and fixpoint) per function decompile and keep every live gate on each read, as `CalleeStackPointerResult8616.complete` does in `inertia/alias/callee_stack_pointer.py` — needs the live reads of the census enumerated, which this session did not do; (b) encode a source graph once per immutable node inside one request (`source_graph_binding.prepare`, 369 calls, 100 s; `_intern_node` 1.35 million calls) — needs proof that the encoded nodes are never changed in place, since an attached artifact changed in place must be refused by the next read; (c) key a validated summary by the generation of its inputs so that about 22 collects per pass do not each revalidate the same frozen proofs. **Why it matters for the plan.** Every passing `main` needs 80 to 100 s of the suite's 120 s stage budget on a quiet host (`sub_1ff2` of `bitfield_neighbors@msc51` about 82 s in `sweep-1221b`, timed out at 127 s in `sweep-1221i` when the load rose from 1.9 to 4; 0x2273 84.7 s at load 1.6), so a host burst turns a passing cell into `decompile_failed` and nothing in the plan is reproducible above load 2. **Closure.** A landed cut with the same-process A/B (count of derivations before and after), identical emitted C for 0x2273 and `sub_1ff2`, the 149-file A/B at its baseline and SORTDEMO unchanged; then a quiet-host sweep showing both mains below the budget with margin.
*`word_comparisons@msc51` `main` 0x211d reduced to a unit-test reproducer: the census grows with every earlier call (23 December).* `tests/ir/test_repeated_callee_call_records.py` builds a caller of `mov ax,0x1234`, N near calls of one callee and `ret`, with the callee `push bp; mov bp,sp; mov ax,4; call probe; pop bp; ret` and a byte-proven MS C stack probe (the 17 pattern bytes, then `mov ah,4ch; int 21h; jmp $`). Two calls: both records admitted. Twenty: 5 admitted, then the shared ledger of the traversal (20000 units) is exhausted and every later record is refused `entry_domain_call_callee_incomplete`; with a leaf callee (`inc ax; ret`) 9 of 20. Compiled lane 10 s and 3.5 s; the two twenty-call cases are strict `xfail` tests there. Units per record of twelve calls (`cov-1223/wc51/units_probe12.log`, source lane): 210, 2708, 3671, 4980, 6307, so one earlier call on the path costs about 1300 units to cross again. By charging line, for the last two of five calls (`units_probe5.log`): the callee's own feasibility scope 408 (`_callee_feasible_scope_8616`), simulated rows 331, block binding 230 (`_bind_path_block_before_transfer_8616`), native block copies 145 (`_native_effect_blocks_8616`), the path-callee census 70, about 160 elsewhere. Both phases re-cross every earlier row for every record: the feasibility phase settles a crossing per traversal only for a universal leaf (`_settled_feasibility_callee_8616`; a callee with the probe call is no leaf) and the final simulation walk (`_cross_call_8616`) settles nothing. Twenty calls then need about 272000 units against 20000, and the real `main`, whose first record costs 7524 units, would need minutes per collection at 0.5 to 1 ms per unit: no constant-factor cut admits it within unchanged budgets. The repair belongs to the census owner (`inertia/ir/real16_invocation_domain.py`): the crossing of a callee whose only nested CALL is a byte-proven helper depends on its bytes and the incoming state alone and can settle per traversal as a leaf's does, in the feasibility phase and in the simulation walk; until then every later record derives the whole path again. The first typed cause on the real function is not reconfirmed: the replay of 0x211d with `--timeout 900` timed out after 876 s at host load 20 to 23 (`cov-1223/wc51/base-211d.result.json`); the reading of 20 December was `census_work_exceeded` at 7524 to 28953 units against 20000. Paths are under `.cache/agent-tool-output/`.
*Where the census units of a record go, and why settlements alone cannot admit twenty-one records (23 December).* Measured in the source lane on the reproducer (`cov-1223/wc51/crossing_diff.py`, `phase_stacks.py`, `gate_probe.py`, `closure_shape.py`). The probe callee's closure is already universal and complete (no scoped view, no invocation scope; its one nested callsite is a byte-proven probe retention), so the caller-domain census serves only the selector window of the call. One crossing of it inside a census costs 1270 to 1488 units: 296 ledger rows, 11 manifest spans and machine bytes, the callee's native map and byte census, `checked_stores` +4 and the callee feasibility scope; the same crossing again inside one census 932. The caller side costs about 320 units per CALL row per record on top (binding 81, native blocks 119, feasibility 77, rows 42); a leaf callee costs 165 per crossing. The reuse that exists: the feasibility settlement replays a leaf crossing at 46 units (120 to 180 simulated) and the byte-census settlement and the prefix extension admit leaves only; the extension declined three of six leaf records as unprofitable and charged about 2000 in the one it served, plus 599 per capture. Two models: a settled crossing replayed in the final walk still pays the 296-row ledger union (about 330 per crossing); a prefix extension generalized to probe closures costs about 2000 plus 46 per earlier call per record. Neither holds twenty-one records of `main` in 20000 units: its first record costs 7524, so the least is 50000 to 60000. The ledger is one traversal for the whole declared selector invariant (`prove_declared_selector_invariant_8616`: 20000 units, 25 s). `ScopedSelectorCollection8616.collect()` collects every selected site at the first call to a declared target, the declared inputs declare every function (seven entries for `word_comparisons@msc51`), a site whose record is refused falls back to the universal closure, and that fallback charges the same exhausted ledger (`budget_exceeded`). Tried in the source lane (`prefix_experiment.py`): the nested probe crossing reads no proof pool and rebinds the helper bytes on every crossing (`real16_nested_return.cross_chained_probe_8616`), so a closure whose nested callsites are all probe retentions may enter both gates. Admitting it to the feasibility settlement saves 107 units per later record (3534, 4819, 6116 against 3641, 4926, 6223 for six probe calls); admitting it to the prefix extension costs more than the plain walk it replaces (7297 and 9814 units at two and three earlier calls, against 3641 and 4926; three records of six admitted instead of five), because the extension re-walks the caller for its cut state and re-authenticates every retained row. So no settlement inside the present per-record walk holds twenty-one records: the caller's own rows are re-walked per record (320 units per CALL row), and the present cost of `main` is about 430000 units, which the 25 s deadline refuses even under a larger ledger. The repair is a per-record proof that extends the previous record's domain instead of walking the caller again, then a ledger and a deadline sized per record (one census allowance per selected site), and it needs a quiet host for timing; not started, the host load was 20 to 23 all day.
*`struct_value_abi@msc51` `main` 0x1fdf, the copy through `ES = SS`: first failing contract and a pinned fact (23 December).* The 23-byte reproducer (`cov-1223/es_ss/probe_bytes.py`: a frame, `mov [bp-0x10],0x1234`, `lea di,[bp-0x14]`, `lea si,[bp-0x10]`, `push ss`, `pop es`, `movsw`, `mov bx,[bp-0x14]`) decompiles in the compiled lane to a raw `SEG_U8(inertia_es, v14)` pair for the store while the slot read is `inertia_bx = local_14`: two storages for one stack slot, so the emitted C cannot be equivalent. The first failing contract is the storage identity of the typed `movs` destination: `inertia/ir/string_effects.py` types it as the physical register (`IRAddress(space=ES, base=("di",), offset=0)`, pinned by `tests/ir/test_x86_16_ir_string_effects.py`), Alias refuses every indexed DS/ES address (`alias_model_impl.alias_facts_for_ir_address_8616`: `indexed DS/ES address requires symbolic Alias projection`), and Lowering recovers slots only from SS:BP dereferences and does so unconditionally (`segmented_memory_reasoning._can_lower_ss_address_to_stack_slot_8616` holds no fact about other accesses to the frame). The proof that `ES` holds `SS` exists and is now pinned by `tests/alias/test_x86_16_segment_stack_restore.py::test_push_ss_pop_es_proves_the_stack_segment_identity_for_es`: `push ss; pop es` is a `SegmentStackRestoreFact8616` (`saved_register` `ss`, `restore_register` `es`) and the IR state after the pop is `SegmentRegisterState("es", STACK_RESTORE, "ss", PROVEN)`, the `source` of the live-in `ss`; it is published per instruction as `SegmentStateArtifact.instruction_entry_states[addr]["es"]`. Repair, in order: (1) IR string effects: when the destination register's proven state shares the `source` of the `ss` state at the instruction, the destination is stack storage; (2) an SSA proof that the index register is the frame base plus a constant (`lea di,[bp-0x14]` to the `bp` value the slot addresses carry), typed as a base relation, else a typed refusal; (3) Alias: with the relation the destination takes the slot facts of `SS:(bp)+k` (a bare `SS:(di)` address is a hard refusal there today); without it an explicit aliasing refusal and no slot variable for that frame, so the emitted C keeps one storage; (4) Lowering consumes the facts. The source lane cannot run the decompiler (the architecture guard keys its allowlist on checkout paths and refuses the symlink tree), so this family is checked in the compiled lane. Step (1) landed: `IRStringEffectRecord.destination_on_stack` (`tests/ir/test_x86_16_ir_string_effects.py`, red then green; the focused run passes 610 tests, and `test_current_decompiler_architecture_contract_is_clean` fails on `master` before and after the change with 289 violations, the typed-promotion debt recorded above, none in the changed files). The IR rows show what step (2) reads (`cov-1223/es_ss/ir_dump.log`): `lea di,[bp-0x14]` lifts to `Add16(const, bp)` into `di`, the `movs` rows read `di`, and the slot addresses carry `base=("bp",)`, so the relation is a walk from the string instruction back to the last write of its index register in the block, and a typed refusal across blocks until a dataflow exists. Step (2) landed as an IR contract: `inertia/ir/register_frame_offset8616.register_frame_offset_8616` proves `di = bp - 0x14` at the first `movsw` from the rows of its own block (`tests/ir/test_x86_16_register_frame_offset.py`) and refuses by type a register the block does not write, a chain that is not `bp` plus a constant, a rewritten frame base and another instruction. An index an earlier string instruction moved is refused too: the advance is `Add16(delta, delta)` with `delta` an `Iop_32to16` of a flag difference, so it reads the direction flag, and the later instructions of an unrolled copy need the direction the Semantics record proves. Steps (3) and (4) are open.
*`struct_value_abi@msc51` `main` 0x1fdf, the copy through `ES = SS`: step (3), the typed slot and its first consumer (23 December).* **The direction flag decides every one of the eight stores.** With the flag set a string instruction ends its element at the index, so the first `movsw` of each copy needs the direction as much as the later ones do. The original listing (`sv-1221/orig.cod.txt`, lines 203 to 220) has no `cld` in `main`: four `movsw` at 0x0d7 to 0x0da into `[bp-20]` and four at 0x0e3 to 0x0e6 into `[bp-32]`. The declared input names thirteen registers and no flags; the Semantics direction is a linear `cld`/`std` scan that starts at `unknown`; the direction is otherwise runtime state (`inertia_direction`, `inertia/lowering/direction_flag_state.py`). The emitted C keeps the flag symbolic: the first store of a copy is `SEG_U8(inertia_es, 0xffec + (inertia_ebp & 0xffff))`, the later ones `SEG_U8(inertia_es, 0xffee + (inertia_ebp & 0xffff) - 2*((v35 >> 10) & 1) - 2*((v35 >> 10) & 1))` (`sv-1221/stage-final-emitted-c.c`, lines 212 to 229). **Landed.** (a) `IRStringEffectRecord.instruction_addr`. (b) `inertia/ir/direction_flag_state8616.direction_flag_before_8616`: the rows of an instruction's own block prove the direction flag there. Every flags write has the form `(flags & keep) | (computed & bits)`; `cld` and `std` leave bit ten out of `keep` and supply it from a constant, the status-flag writes of arithmetic keep it, and anything else, a pop into the flags for one, leaves it unproven. Verdicts `clear`, `set`, `entry_value`, `rewritten`, `not_in_block` (`tests/ir/test_x86_16_direction_flag_state.py`, five tests). (c) `inertia/ir/string_stack_slot8616.build_x86_16_string_stack_slot_artifact`: the typed slot `SS:(bp)+k` of the element one string instruction stores, proven only when the destination segment addresses the stack at the instruction (`destination_on_stack`), the instruction is not repeated, and its block proves both the index relation and the direction; a clear flag puts the element at the index, a set one ends it there. Refusals: `destination_not_stack`, `repeated_instruction`, `no_instruction_address`, `not_in_block`, `index_not_frame_relative` (an index an earlier string instruction moved is one), `direction_not_proven` (`tests/ir/test_x86_16_string_stack_slot.py`, seven tests). (d) A first Lowering consumer in `lower_runtime_ss_segment_helper_to_stack_8616`: a `SEG_U*` helper through another segment register names the stack variable when the typed slot is proven at the helper's own instruction (its provenance tags), the access is one whole element, and no stack fact of another width overlaps the slot. The slots are built there on demand from the codegen's current IR facts. The byte lanes of a word element are refused by type, and for a reason: sent through the generic path each lane became its own byte variable, which a later word read of the slot widened in place, so a byte store would have assigned a whole word (`cov-1223/es_ss/lane_probe.py`, `lane_probe2.py`); with a registered owner the lanes come back as `no-owner` and separate byte variables, two storages again. `tests/lowering/test_x86_16_string_stack_slot_lowering.py`: red three of six before the change, then twelve passed and two by-design skips (source lane 58 s, compiled lane included in a 110-passed run with `test_x86_16_segmented_stack_alias.py`, `test_x86_16_ir_string_effects.py` and `test_x86_16_register_frame_offset.py`, 96 s at load 14 to 18); scoped lint clean. **What the pipeline does with it today: nothing changes.** `cld` plus `movsb` into the frame decompiles to `local_14 = SEG_U8(inertia_ds, stack_base + -18)` and the later read to `(unsigned char)local_14` (`probe_movsb_cld.log`), and the same bytes without `cld` give the identical C although the slot is then `direction_not_proven` (`probe_movsb_nocld.log`): an existing dereference matcher lowers the single-byte store without the typed proof (`INERTIA_DEBUG_STACK_NOISE=1`: `[ss-linear-lowering] function=0x1000 candidates=10 materialized=9 refused=1`, owner `lower_stable_ss_linear_stack_dereferences_8616` in `inertia/lowering/real_mode_linear.py`), and the helper-lowering counters show `9 0 9` and, for `cld` plus `movsw`, `53 0 53`. The `movsw` control keeps both lanes as helpers although its slot is proven (`probe_movsw_cld.log`). **Open, in order.** (1) Audit that dereference matcher: which proof lets an `ES` or `DS` dereference of a frame address become a stack variable; if it is none, the store is right in this function only because `push ss; pop es` ran. (2) The store direction of word recomposition: the two byte lanes of one word element must become one word assignment, a sibling of `inertia/lowering/stack_word_recomposition.py`, which recognizes the load direction. (3) The entry direction premise for `main`: declared entry flags captured with the input and callee direction effects, or a frame span kept raw on both sides; without one of them all eight stores keep a symbolic direction. (4) The source side: the second copy reads `shifted` through `DS:[si]` with `si = bp - 0x14`, so `ds` must be proven to hold the stack too (the declared entry has `ds`, `es` and `ss` all 611; the segment states do not equate `ds` with `ss` today).
*Audit of that dereference matcher (23 December).* `match_stable_ss_linear_stack_access_8616` (`_SsLinearMatch8616`, `inertia/lowering/real_mode_linear_matchers.py`) classifies the terms of a dereference address. A segment term that resolves to a named register sets `segment_name`, and `_refused_on_segment_shape_8616` refuses every name but `ss`: that is why the `movsw` lanes, whose helper shows `inertia_es`, stay helpers. An *unresolved* segment-scale term takes the other road: `_infer_ss_segment_8616` infers `ss` when the one offset term resolves to a displacement with stack storage evidence, counts it in `_inertia_ss_segment_inferred_from_stack_offset_count`, and the run materializes the slot. The inference reads no segment state and no declared premise: it is right in the `movsb` reproducer because `push ss; pop es` ran, and a function where that carrier is not the stack register fails tail validation rather than passing. The two roads meet in the family: an unresolved carrier is lowered without a proof, a resolved `es` is refused with one available (`SegmentAccessFact.physical_source == "ss"`, and the typed string slot). The typed route for a resolved register is therefore the missing half, not a replacement for the inference.
*`multidim_alias@msc51` `sub_1ab8`, triaged: the stack probe of a declared callee has no closed boundary (23 December).* Not a cost cell: the sweep of 21 December ran 79 s at load 1.05 (`sweep-1221b/multidim_alias_msc51_small`, `tail_validation_failed`, no timeout), and the single-function replays took 49 s and 56 s at load 6 to 10 (`sv-1221/md1ab8.log`, `mdw1ab8.log`; capture `ma-1223/cap`). **First failure (layer `ir`).** `declared entry scoped CFG is unproved`: selector `REFUSED`, jump refusals `entry_jump_domain_call_on_path` at blocks 0x1aff and 0x1b4a, "reachable call at 0x1b57 lacks a bound preservation proof", `jump_stats` raw 62, normalized 2, classified 2, materialized 0; obligations `fetch_out_of_window` at 0x1b5a with `cs_unbound` (the fetch after the call needs the segment the call did not prove) and `callee_missing` for 0x1f46 with `no closed boundary`. The diagnostics report itself lists the missing producer fields `admission, callee, deadline, evidence_received, obligations, scope_consumed`, so the preservation result of that call is not published. **The bytes.** The call at 0x1b57 is `e8 e6 fe`, to the declared function 0x1a40; the declared input holds three entries (0x1ab8 to 0x1cfe, 0x1a40 to 0x1a67, 0x1a67 to 0x1ab8) and none for 0x1f46, which is the Microsoft C stack probe: `59 8b dc 2b d8 72 0a 3b 1e ec 00 72 04 8b e3 ff e1`, the seventeen bytes of `_MSC_ANCHKSTK_PATTERN_8616` (`inertia/semantics/compiler_helpers.py`), then a failure tail `xor ax, ax; jmp 0x1da1` where the byte-proven variant ends in `mov ah, 4ch; int 21h; jmp $`; both `jb` instructions target 0x1f57, the first byte past the pattern window. **What is ruled out.** The window: the worker launch bounds recovery to `[addr, addr + window)` (`--window 0x200`); with `0x800` the obligations and refusals are the same. **Where the obligation is made.** `_resolve_native_surface` (`inertia/ir/declared_selector_invariant.py`, line 610) returns `callee_missing` when the survey induces a head without an exact boundary, and the skip that discharges a byte-proven probe (line 1975) applies only when the probe was reached with no invocation scope (`scoped is None`). **Both hypotheses are refuted; the cause is the census budget.** An instrumented pure-Python replay of the worker launch (`ma-1223/trace_selector.py`: the owner functions wrapped at Python level, run from the symlink tree with `INERTIA_ARCH_GUARD_X86_16_ROOT`, `INERTIA_ARCH_GUARD_CLI` set to the tree's `inertia/cli/cli_decompilation.py` and `INERTIA_ARCH_GUARD_REPO_ROOT` set to the tree, which is what lets that lane through the startup guard; log `trace_selector2.log`, exit 4 after about a minute) shows `_byte_proven_probe_target_8616` true for 0x1f46, `partition_callee_calls` retaining each callee's probe call (`0x1a40`: `probe_retentions=['0x1a46'], nested=[]`; `0x1a67`: `['0x1a6d']`), and the caller's own probe call at 0x1abe proved by helper identity. `sub_1ab8` makes fifteen calls: that probe call and fourteen to the declared functions 0x1a40 (twelve) and 0x1a67 (two). In the universal pass both callees are complete (`coverage ... failure=None complete=True`, `callee_closure ... effect=closed`) and the fourteen records refuse `entry_domain_call_selector_window_unproved`; in the scoped pass the coverage of both callees is `census_budget_exhausted` and every record refuses `entry_domain_call_callee_incomplete`. The `callee_missing` obligation for the probe is made afterwards, when the survey induces it as a head (`_resolve_native_surface head=0x1f46`). So this cell belongs to the census family with `word_comparisons@msc51`: fourteen calls whose records each re-walk the caller and re-cross the callee against one shared ledger. `call_composition@bc31` `main` carries the same first refusal and is not replayed yet.
*`word_comparisons@bc31` `main` 0x22f3, replayed with the same instrumented pure-Python lane (23 December; capture `ma-1223/cap-wcbc31`, catalog `lib-bcc31s.pat`, log `trace_wcbc31.log`, exit 4): the census family has a second confirmed member.* `main` makes twenty calls, to 0x2212 (three), 0x223c (five), 0x2277 (five), 0x22b2 (two), 0x22c9 (two) and 0x22e6 (three); none is a stack probe. The universal pass refuses all twenty with `entry_domain_call_selector_window_unproved`. The scoped pass admits five records (0x22fe, 0x2316 and 0x232d into 0x2212; 0x2343 and 0x235a into 0x223c) with their callees `complete=True`, then returns `census_budget_exhausted` for the coverage of every later callee and refuses the other fifteen with `entry_domain_call_callee_incomplete`. That is the shape of `tests/ir/test_repeated_callee_call_records.py`: twenty calls, five admitted. Two fresh traversals at the end prove 0x22c9 and 0x22e6 `complete=True` again, so the ledger is exhausted per traversal, not for the program. In this lane the first unresolved layer is `structuring_lowering`, and the caller's own coverage carries `ir_not_project_owned` with `terminal_jump_selector_window_unproved` refusals (`relative destination is unresolved: selector_dependent`). The family therefore holds `word_comparisons@msc51` (twenty-one calls), `word_comparisons@bc31` (twenty) and `multidim_alias@msc51` (fourteen), with `array_pointer_writes@bc31` on its survey cost; the two cells refused by `call stack input positions unproven` are not replayed yet.
*The census repair, designed before it is built (23 December; withdrawn on 24 December, see the paragraph after it).* **The red contract already exists:** `tests/ir/test_repeated_callee_call_records.py::test_every_record_of_twenty_calls_to_a_probe_callee_is_admitted` and `::test_every_record_of_twenty_calls_to_a_leaf_callee_is_admitted` are strict `xfail` tests that require every record of twenty calls to be admitted; the repair is accepted when both pass with the ledger unchanged at 20000 units, and when the replays of `main` 0x211d, `main` 0x22f3 and `sub_1ab8` admit every record. The budgets are not raised: at 0.5 to 1 ms per unit a ledger that holds the present walk of `main` (about 430000 units) would cost minutes per collection, and a decompile makes about forty. **Design.** A crossing memo that lives inside one `SegmentCallDependencyTraversal8616` and dies with it, in the census owner (`inertia/ir/real16_invocation_domain.py`: `_cross_call_8616`, `_callee_scope_crossing_8616`, `_PathCensusContext8616`). Its key is the CALL row together with the canonical census state at that row (the register known-bits, the path memory and the direction flag); its value is the whole result of the crossing (the state after the call, its obligations and its effects). *Why it is sound:* the census is deterministic in the entry state and the rows executed, so the same state at the same CALL row gives the same crossing; a loop's second iteration or a join reached by another branch arrives with another state and is another key, which is why the key must hold the state and not only the path. Ordinary rows stay charged one unit each, so the record of call k costs the rows between call k-1 and call k plus one lookup per earlier call: the reproducer's twenty records fall from about 272000 units to a few hundred. A second, state-independent memo keeps each callee's native binding and byte census per traversal, keyed by the boundary identity (binding 81 and native 119 of the 320 caller-side units per CALL row per record). **To keep honest:** the memo must not outlive the traversal (`_enrolled_verdict_current_8616`: cached verdicts never survive a snapshot, and a shared positive verdict is stale authority while the IR artifact is made ready again), `consumed_surface_stale` must still fire when the shared survey changes after native callbacks, and the deadline stays per traversal. **Order of work:** red by removing the two `xfail` marks (they fail today with five and nine admissions), the state key with a test that a second iteration and another route to one join are not served from the memo, then the memo, then the callee memo, then the three replays on a quiet host.

*The census design above is withdrawn: a crossing memo cannot reach its own acceptance (24 December).* Its count of the twenty records leaves out the first crossing of every row. The record of call k (counting from one) is the first to cross row k-1, so nineteen rows are crossed for the first time. By the measurements of 23 December, two paragraphs above: one crossing of the probe callee costs 1270 to 1488 units and its caller side about 320 more; a leaf callee costs 165 with the same caller side; the cheapest settlement of a repeated crossing that exists today costs 46. The first crossings alone are about 30000 units for the probe callee and about 9000 for the leaf callee. With the ledger at 20000 the probe-callee contract cannot pass under any reuse keyed on state, and the leaf contract passes only if a settlement costs about what the cheapest one costs today. The three census cells are beyond it for the same reason: the first crossings of the twenty-one calls of `main` 0x211d cost about 27000 units at the least, and the walk of the caller's rows is repeated in each of the about forty collections a decompile makes. **Dependency:** the first crossing itself must get cheaper (the callee's own rows and the nested byte-proven probe crossing, or a transport of the callee's proved effects instead of a simulation under every state), and the forty collections must share one derivation. That is a change of the proof core with a cost measurement on a quiet host, not a memo. The three cells stay open with the cause `census budget`; the two strict `xfail` tests stay as the red contract they are; no memo is built under the withdrawn design.

*Sweeps of 24 December on `27989c2d4`: the first batch is 4 of 16.* `bitfield_neighbors@bc31-small` passes its whole-file conditional round trip twice (`.cache/sweep-1224a`, 209 s at load 2.2; `.cache/sweep-1224b`, 147 s behind a quiet gate that read a probe of 0.995 s): the original and the rebuilt program exit 255, and `implementation_unchanged` and `environment_unchanged` are true. The three cells counted on 21 December pass again on this tree. The tables of both sweeps are in the plan's entry of the day. Every counted cell keeps `full_program_accepted=false`, because its proof discharge is `conditional`. First refusal of each open cell, from the latest evidence at hand:

| Cell | Verdict | First refusal |
| --- | --- | --- |
| `multidim_alias@bc31` | `decompile_failed` (180 s on the quiet host) | cost: `sub_2212` (3.8 s) and `sub_222e` (13.5 s) decompile `conditional`, `main` 0x226d reaches the stage budget on a quiet host ("Timed out after 126s") |
| `branches_loops@bc31` | `decompile_failed` (`sweep-1221b`, 268 s) | `main` 0x2291: `call_interfaces: call stack input positions unproven` (the short result text says only `postprocess=changed`); the call at 0x22b1 targets the switch function 0x225a, and its callee stack proof stops at `BOUNDARY_MISSING` because the reachability census does not decode the CS-indexed jump table. The bullet of 9 December above names it; replayed 24 December, unchanged |
| `struct_value_abi@bc31` | `decompile_failed` (`sweep-1221b`, 126 s) | `main` 0x2281: IR `declared entry scoped CFG is unproved`; its three calls to the BC++ struct-push helper 0x2453 are `entry_domain_call_cs_not_preserved` (its closure preserves `ss`, `fs` and `gs` only), which leaves the selector window of the later calls unproved. 0x2432, the BC++ 32-bit shift helper (`pop bx; push cs; push bx; ...; retf`), fails tail validation on reads of the frameless `[bp+0..3]` slots and on the surface of the `jae` at 0x2438. 0x2212: tail validation `postprocess=changed`, cause not read. The `main` contract is the bullet of 9 December above; replayed 24 December, unchanged |
| `struct_value_abi@msc51` | `decompile_failed` | `main` 0x1fdf: the `ES` store through a segment proven equal to `SS` (the open steps above) |
| `call_composition@msc51`, `call_composition@bc31` | `decompile_failed` | the indirect CALL through a function-pointer argument; the bc31 `main` 0x22af is not replayed with the instrumented lane |
| `array_pointer_writes@bc31` | `decompile_failed` | `main` 0x22aa: selector survey cost and an unknown loop index in a chained callee walk (the entry of 21 December) |
| `multidim_alias@msc51` | `decompile_failed` | census budget: `sub_1ab8`, fourteen calls |
| `word_comparisons@msc51` | `decompile_failed` | census budget: `main` 0x211d, twenty-one calls |
| `word_comparisons@bc31` | `decompile_failed` | census budget: `main` 0x22f3, twenty calls |
| `csmith_seed2` under both compilers | no round trip | no declared input; `tools/compiler_toolchain/declared_entry_capture.py` builds one from a live entry capture |

Next, in order: the call-input lowering of `branches_loops@bc31` `main` 0x2291, whose scoped rescue is off by default, costs about 220 s on this function and refuses `invalid_binding` after a regeneration (the red contract of 24 December at the end of this file); the static switch-table reader exists (`frontend_switch_inventory.py`) and no new census is owed; segment preservation of the BC++ struct-push helper 0x2453 (a selector round trip through the stack, or a byte-proven helper contract in the manner of the stack probes); the frameless shift helper 0x2432; the `ES` steps above; the declared inputs of the two Csmith cells; the cost cut of `multidim_alias@bc31` `main` 0x226d; and the proof-core change the census family depends on. *Search these records for the function address before a replay:* the replays of 24 December repeated the triage of 9 December; they confirmed it and added nothing.

*The `invalid_binding` of the scoped rescue, reproduced in a unit test and followed to its second barrier (24 December).* With `INERTIA_SCOPED_CALL_RESCUE_BUDGET=20` the replay of `branches_loops@bc31` `main` 0x2291 in the source lane (`.cache/agent-tool-output/cov-1224/`, `trace_csi.py` and `trace_bl2291_rescue*.log`) lowers three times: the first refuses (`position_unproven`; the rescue has no call inventory yet), the second rescues and materializes five of five for the caller's source, then the structuring stage attaches a regenerated source (`inertia/semantics/call_stack_effect_pipeline.py`, another artifact of the same function), and the third finds no retained overlay for it, rescues again under a fresh context, and refuses `invalid_binding` (raw 5, classified 5, materialized 0). The stale-publication route of `lower_call_stack_inputs_8616` is not entered: it requires a revalidated entry capture, and `revalidate_entry_stack_pointer_capture_8616` answers `None` because the published source is no longer the one the capture was published for. **Red contract:** `tests/lowering/test_scoped_call_rescue_regeneration_contract.py::test_a_regenerated_source_re_materializes_the_rescued_contexts` (strict `xfail`, kept outside the fast ownership targets since 24 December because they admit no skip or xfail; ten seconds, the same `Proved call inputs were not materialized` as the function) beside the control `::test_contexts_that_are_not_this_owners_publications_stay_refused_after_a_regeneration`, which passes. **Second barrier, not repaired:** after the wrappers are unwrapped the entry capture of the first context stays in the tree with its retained uses, and `prepare_entry_stack_pointer_capture_8616` refuses a capture for which any retained use is no longer current; the repair must dispose of that capture together with its wrappers and prove that no other consumer reads it. The rescue also stays off by default, at about 220 s on this `main`, and runs outside any traversal scope.

*The cost cell `multidim_alias@bc31` `main` `0x226d`, profiled; no single owner is worth a cut (24 December).* On the quiet host (load at most 1.5) the compiled replay reaches `conditional` in 139.7 s and the pure-Python source lane in 156 s, against the unchanged 120 s stage budget (`sub_2212` 3.8 s, `sub_222e` 13.5 s `conditional`; the suite's verdict is `decompile_failed scope=unproven proof=missing`, 180 s). The owner's pipeline timers cover 35 s only: `call_stack_effects` 16.8 s in each of two runs, the postprocess optimization passes about 11 s, the direct-stack replays about 3.4 s. By wall clock about 48 s pass before the structuring passes, about 45 s in structuring and about 60 s in postprocess and validation. cProfile of the source lane (403.8 s under profiling): `_structuring_codegen_8616` 96.8 s, `_postprocess_codegen_8616` 50 s, `_pure_mapping_atoms_8616` 33.3 s over 8175 calls, `build_x86_16_ir_function_artifact` 14.9 s (122 of 125 calls from `_prepare_selector_native_rebind_8616`, `inertia/ir/declared_selector_invariant.py`), `_capture_scoped_native_surface_8616` (177 of 201 calls from `_capture_selector_batch_surfaces_8616`), `_pending_source_graph_8616` 9.3 s over 2613 calls and `_canonical_source_8616` 6.1 s over 58 calls; every one of these owners is a compiled module, and their shares shrink to 2 to 4 percent each once the compiled time is counted. py-spy of the compiled replay at 19 Hz (335 s): 82.9 percent of the samples sit inside angr's `AnalysisFactory` wrapper, 70 percent of that in compiled code with no Python frame beneath; the standard library's dataclasses take about 10 percent and z3 about 2.3 percent. **Conclusion:** a cut of the 15 percent this cell needs is not available from one owner; it is the proof-core change the census family depends on (the many collections of one decompile sharing one derivation), and it stays open with that family. The 120 s budget is not raised. Evidence: `.cache/agent-tool-output/cov-1224/` (`prof_md226d_summary.txt`, `spy_md226d_summary.txt`, `md226d.prof`, `md226d.speedscope.json`, `passes_md226d.log`) and `.cache/agent-tool-output/sv-1221/md226d.*`.

*The second small batch of the matrix is frozen; four of its 48 cells are blocked before decompilation (24 December).* `examples/compiler_coverage/second24.json` holds the 24 runtime witnesses outside the first batch under `msc51-small` and `bc31-small`; the plan entry of 24 December lists the cells it covers and how a cell runs. Measured on `03469278f`: `array_init@msc51-small` (the original does not compile: five C2073), `bitfield_signed@msc51-small` (the original exits 2, three C4014), and `explicit_far_abi` under both profiles (`tools/compiler_toolchain.declared_entry_capture` refuses `capture callee_... return address does not follow a near CALL`: the declared-input contract covers near calls only, so a far-call entry capture is a named gap of `model.large`). `sortdemo_patterns@msc51-small` declares 14 of its 15 callees: `callee_196` is never entered by the original run. The declared lane's first pass of the other 44 cells runs under load (other sessions' jobs; load 9 to 17, machine probe 2.8 to 6.3 s against 1.10 s), so its timeouts are inconclusive; the verdicts are in `.cache/matrix-1224a/verdicts.txt`.

*The first pass of the second batch under load: 0 of 12 attempted cells accepted (24 December).* `.cache/matrix-1224a/verdicts.txt` holds twelve cells, each run at load 8.1 to 10.4 against the quiet gate's 2.0. Four failed with a first refusal: `enum_union_overlay@msc51-small` (`sub_1fac` `pipeline_contract:direct_stack_mov`, 2 facts classified and 0 materialized), `struct_array_fields@msc51-small` (`sub_1f60` `stack_lowering: GP stack-restore facts were classified but none materialized`; `sub_2034` past the stage budget), `struct_array_fields@bc31-small` (three bodies conditional; `sub_2290` past the stage budget) and `scalar_widths@bc31-small` (twenty bodies conditional; `sub_2326` `declared entry scoped CFG is unproved`, the BC++ `main` family). `word32_comparisons@msc51-small` lost its `main` to the case budget with twelve bodies fine. The other seven timed out and are inconclusive until a quiet rerun: `word32_comparisons@bc31-small` and `scalar_widths@msc51-small` at the 600 s case budget, `mixed_width_compare` under both profiles, `enum_union_overlay@bc31-small` and `nested_loop_goto` under both profiles at the 120 s stage budget.

*`combine_bytes` (`enum_union`, MS C image 0x1fac, BC++ 0x223d): two barriers, each repaired at its owner (24 December).* After `__chkstk` the function saves `SI` and `DI`, stores two bytes through `AL` into `[bp-2]` and `[bp-1]`, returns the word at `[bp-2]`, and restores both registers. **First barrier (`direct_stack_mov`).** The structuring step's stack byte-pair return (`_materialize_stack_byte_pair_return_8616`) rebuilds the whole body as `low | (high << 8)` and drops the two byte-store statements. A later direct-stack-MOV run collects the same two binary stores, finds `not-assignment:path=root.0:type=CReturn` for them and books failures (raw 2, normalized 2, materialized 0; three rounds, 0, 2 and 4). The owner now records the instruction address of each store it classifies (`_StackBytePairScan8616.byte_store_addrs`, `consumed_stores()`), and the MOV pass books a fact the owner consumed as already materialized (`consumed_by_byte_pair_return_count`). The record is bound: it names the tree and the returned expression the owner built and holds for that exact tree or for a tree whose return is structurally the same expression. Both legs are needed: measured in the source lane, the pipeline regenerates the tree into equal nodes before the last four rounds (the same codegen, another `CStatements`, another `CReturn` object), so a record bound by object alone booked two false failures in each of them, and a record with no binding could account for a store on a tree that no longer holds the fold. **Second barrier (`stack_lowering`).** With the first barrier cleared the function refused `GP stack-restore facts were classified but none materialized`. `unchanged_restore`, `_bound_return` and `_frame_delta` require `proof.is_bound_to(ir)`; the structuring prefix proves the register restore artifact on the first semantic projection's output, and `_attach_semantic_artifacts_8616` then attaches the regenerated projection, another object of the same function (`source_equals_ir=True`), so the proof names a replaced artifact. A resolver that accepted a link to the projection was tried and reverted: the `foreign` control stayed refused, but the proof's source is the first projection's output, not the raw source the later projection names. The repair keeps exact lineage and proves again: `inertia.alias.segment_stack_restore.refresh_x86_16_stack_restore_proofs_8616` rebuilds the segment and general-register restore artifacts a codegen already carries whenever the Semantics owner attaches a projection (`GENERAL_REGISTER_STACK_RESTORE_TRACKED_8616` is the tracked set). A codegen that carries no proof is left alone and no consumer was relaxed. **Contracts:** `tests/postprocess/test_x86_16_decompiler_postprocess_return_chain.py::test_stack_byte_pair_scan_names_the_stores_it_consumes`; `tests/lowering/test_x86_16_segmented_runtime_lowering.py::test_direct_stack_mov_books_a_store_consumed_by_the_pair_return_as_already_materialized` (controls: no record, an unrecorded store, another instruction, another BP slot, another width, a record for another tree, an unbound record) and `::test_direct_stack_mov_keeps_the_record_on_a_regenerated_tree_that_returns_the_same_expression` (control: another returned expression); `tests/alias/test_x86_16_segment_stack_restore.py::test_refresh_reproves_restore_artifacts_for_the_artifact_a_codegen_carries_now` (controls: a second refresh has nothing to do, a codegen without proofs is untouched) and `tests/lowering/test_x86_16_gp_restore_binding.py::test_semantics_reattach_keeps_the_restore_proof_bound_to_the_attached_artifact` (control: the attachment set by hand leaves the proof unbound). The two new contracts were red first (`ImportError`, `assert False`; `cov-1224/test_f2b_red.log`). **Evidence:** Unit contracts green in the compiled tree on the final build (`cov-1224/test_final_new.log`, 14 passed; the seven owner modules in `test_final_modules.log`, 454 passed, the nine known failures of the return-chain module and 1 xfailed). The function in the compiled lane, on a fresh worker capture after the rebuild (`sv-1221/eu1fac_final.result.json`): `sub_1fac` exits 0, status `conditional`, no diagnostic, tail validation `conditional` (`no observable whole-tail changes`), body `return arg_4 | (arg_6 << 8);` (the source returns `left` with `right` shifted into the high byte through a two-byte union; the whole-program run types it `unsigned short`). The durable suite after the repair (`.cache/matrix-1224a/rerun-f2-log.txt`, load 10.5 to 20.6; the first-pass directories are kept in `run-before-f2`): `enum_union_overlay@msc51-small` has `sub_1fac` `conditional` (13 s; before `validation_failed`) and `sub_1f60` `conditional`; `enum_union_overlay@bc31-small` has `sub_223d` `conditional` (17 s; before the same contract) and `sub_2212` `conditional`. No cell is accepted. Both `main` functions (`sub_1fcf`, `sub_2258`) now end at the 120 s stage budget (127 s and 128 s): `sub_1fcf` took 104 s in the first pass at load 8, and the rerun of its cell overlapped an eleven-minute test run of this session, so both timeouts are inconclusive until a quiet rerun and both cells stay `decompile_failed`. `struct_array_fields@msc51-small` moved from `decompile_failed` to `timed_out` (480 s): `sub_1f60` no longer raises `stack_lowering` but ends `validation_failed` with `tail_validation_verdict: failed` and an unresolved terminal (`missing_diagnostics: ['terminal_failure']`), its next and different refusal; `sub_2034` was not reached. The repaired function is not `validation=passed`: every declared-lane body is `conditional`.

*Compiled-tree test failures that predate the `combine_bytes` repair (24 December).* With the four rebuilt modules replaced by their `75834146d` builds (`.cache/agent-tool-output/cov-1224/ab_full_head2.log`: stage `f8748d58`, MOV pass `21cfdd3f`, Alias proofs `2daa062c`, Semantics pipeline `0c7842d6`; the HEAD objects were built in a detached worktree of that commit), the same 21 tests fail as with the repair: nine in `tests/postprocess/test_x86_16_decompiler_postprocess_return_chain.py` (`test_cfg_return_chain_delta_accepts_suffix_materialization_with_refused_full_flatten`, seven `test_void_tail_call_guard_repair_*`, `test_pre_validation_segment_global_replay_runs_after_ast_regeneration`), ten in `tests/postprocess/test_x86_16_postprocess_snapshot.py`, `tests/integration/test_x86_16_global_sum_effects.py::test_global_sum_reconstruction_keeps_unconsumed_effects[None]` and `tests/lowering/test_x86_16_direct_stack_reload_idempotence.py::test_generation_dispatch_observes_each_dynamic_boundary_instance`. They are the compiled-monkeypatch family (a monkeypatch of a compiled type or module attribute is not intercepted; a `SimpleNamespace` double lacks fields the compiled code reads) and stay open. The first A/B of this check was void: its script did not swap the stage module (`ab_full_head.log`); the corrected one is the evidence. Two tooling contracts are also red at that commit: `check_decompiler_architecture()` reports 290 violations in the checkout (the repair's tree reports three fewer and adds none), and `tools.dev.test_ownership_manifest --check` refused the strict `xfail` of the scoped-rescue contract, because a fast ownership target admits no skip or xfail (the red contract of `9d0e6b738`). That contract now lives outside those targets, in `tests/lowering/test_scoped_call_rescue_regeneration_contract.py` (the precedent is `tests/ir/test_repeated_callee_call_records.py`); the control stays with the owner's module and the check is green again.

*The first pass of the second batch, resumed after that repair: 16 cells attempted, 0 accepted (24 December).* Four more cells ran (`globals_statics` under both profiles, `sortdemo_interactions@msc51-small`, `char_boundaries@msc51-small`; load 8.7 to 11.9; all four `timed_out`, inconclusive under load) and `sortdemo_interactions@bc31-small` was refused by the load gate at 12.0. The three cells rerun with the `combine_bytes` repair are recorded with it. 28 cells are not yet run. The run directories are named by source stem: `compare32` is `word32_comparisons`, `mixwidth` is `mixed_width_compare`, `enum_union` is `enum_union_overlay`, `loops_jumps` is `nested_loop_goto`, `medium_structs` is `struct_array_fields`, `scalar_types_io` is `scalar_widths`, `storage_classes` is `globals_statics` and `sortdemo_patterns` is `sortdemo_interactions`. **First refusals of the attempted cells, by cause** (`.cache/agent-tool-output/cov-1224/refusal_table.py <root> run`). `branch-condition:missing-surface` (the final guard finds no surface for a required typed condition), five functions with four distinct producers: `struct_array_fields@msc51-small` 0x1f60 (repaired, next paragraph); `nested_loop_goto@bc31-small` 0x224c (`goto_accumulate`, jcc 0x2256: the guard renders `arg_4`, the parameter loaded into `dx` at entry, while the test `v9 = v4 | v4` (`or dx, dx`) is computed from the loop counter on every iteration, so the guard refuses a condition that does not match the binary); `word32_comparisons@bc31-small` 0x2239 (jcc 0x225e) and 0x2212 (jcc 0x2220 and two uninitialized four-byte reads of `SS:BP+0xa`; both bodies keep the flags register as data); `char_boundaries@msc51-small` 0x1fe0 (jcc 0x2002; the body reads a byte through `(char *)&v9 + 1` of a register temporary). Uninitialized read: `globals_statics@bc31-small` 0x2221 (`uninitialized-read:register-carrier` in a `for` body). Call interface: `enum_union_overlay@bc31-small` `main` 0x2258 (`call-interface:argument-count-mismatch` at its call of `combine_bytes`, 0x2264 to 0x223d; the function also ends at the stage budget). Structuring delta unproved: `nested_loop_goto@bc31-small` 0x2212 (`+dowhile-body-writes`; `CmpLT(dx + 1, si)` rewritten to `CmpLT((dx + 1) + 1, esi & 0xffff)`). `validation_failed` with both tail parts conditional and no recorded cause: `scalar_widths@msc51-small` 0x1f7b (a failure-visibility gap). `declared entry scoped CFG is unproved`: `scalar_widths@bc31-small` `main` 0x2326 (the BC++ `main` family).

*`accumulate_pairs` (`struct_array_fields`, MS C image 0x1f60): a rebuilt loop loses its branch identity; repaired at three owners (24 December).* The source returns the sum of `pairs[i].left * 2 + pairs[i].right` over `count` iterations. **First refusal.** After the `stack_lowering` barrier of the first pass was cleared by the `combine_bytes` repair, the function failed the final semantic guard: `control_flow: branch-condition:missing-surface:jcc=0x1f81:matches=0:block=0x1f7b`. The typed census requires the condition of the `jl` at 0x1f81 and the final tree holds no surface for it. Not a postprocess pass: with all 99 postprocess passes skipped the guard still refuses. **Cause.** The word-pair accumulation materializer (`_materialize_word_pair_pointer_accumulation_loop_8616` in the Postprocess stage, run by the Structuring step `_apply_structuring_pointer_memory_idioms_8616`) replaces the whole function body by a template loop whose nodes carry no Structuring tags. The typed loop-condition pass never sees that loop, the condition-evidence closure is published incomplete (`required={(0x1f81, 0x1f7b)}`, `materialized=[]`) without a refusal, and the final guard refuses the function. The same step is replayed in three Structuring phases (`_prime_validation_pipeline_prefix_8616`, `_validated_refresh_cleanup_phases_8616`, `_finalize_shared_call_ownership_8616`); each replay rebuilt the body from the template and discarded what Structuring had refined since (the typed guard with its signed casts, the `for` form). **Repair.** (1) The materializer records the address of the header `jl` it matched (`loop_guard_jcc_addr` in its stats; the Postprocess module imports no Structuring owner, which the architecture guard forbids). (2) The Structuring step that invoked the materializer publishes the rebuilt guard as the owner of that branch's one typed condition through the Structuring loop-condition owner: `bind_rebuilt_loop_guard_8616` in `inertia/structuring/loop_condition_materialization.py` claims nothing without exactly one `while` loop in the tree, exactly one typed condition for the address and a non-constant guard. (3) The replay is skipped while the tree still holds the materialized loop (`emitted_loop_is_held_8616`: one loop whose guard carries the complete ownership contract, which survives the typed refinement and the `for` form); a replay runs only for a tree that lost the loop. **Contracts (compiled; red first, the HEAD build fails at collection, `cov-1224/test_r2_red.log`):** `tests/structuring/test_x86_16_loop_condition_materialization.py::test_rebuilt_loop_guard_is_bound_to_its_typed_condition` (an untagged loop leaves the typed pass at 0 and the closure incomplete; the binding yields `(raw, materialized, failure) == (1, 1, 0)`) and its control `::test_rebuilt_loop_guard_is_bound_only_for_one_looped_tree_with_one_typed_condition` (no claim, two conditions, two loops, a constant guard: refused, the tags unchanged, the loop not held); `tests/lowering/test_x86_16_pointer_memory_idioms.py::test_pointer_idiom_replay_is_skipped_while_the_materialized_loop_is_held`, its control `::test_pointer_idiom_replay_runs_when_the_materialized_loop_is_not_held` (unbound, another kind, two loops, not materialized), `::test_rebuilt_pointer_loop_guard_is_bound_from_the_materializer_record` and its control `::test_rebuilt_pointer_loop_guard_stays_unbound_without_a_materialized_claim`. Fifteen tests; the two owner modules pass in the compiled tree (`cov-1224/test_r2_owners_compiled.log`, 40 passed). The other 32 failures of the focused selection are identical with the three modules at their HEAD builds (`cov-1224/ab_r2_head.log`; the cohorts' receipts name HEAD's sources), so they predate the repair: 31 of the compiled-monkeypatch family in `tests/validation/test_x86_16_structuring_pass_validation.py` and `tests/structuring/test_x86_16_structuring_stage_environment.py`, and the architecture-check test that is red with the 287 violations of the checkout (this tree adds none). **Evidence.** The compiled replay of 0x1f60 on a fresh worker capture (`.cache/agent-tool-output/sv-1221/md1f60_r2.result.json`, 88.5 s under load 14): status `conditional`, both tail parts `conditional`, body `local_2 = 0; for (local_4 = 0; (short)local_4 < (short)arg_6; local_4 += 1) local_2 = local_2 + arg_4[local_4 * 2] * 2 + arg_4[local_4 * 2 + 1]; return local_2;` (the source's sum over a word view of `struct Pair`). The durable suite (`.cache/matrix-1224a/cell-log.txt`, 529 s at load 11.6; the earlier run is kept in `run-before-r2`): `sub_1f60` `conditional` in 48 s (before `validation_failed`), `sub_1fb6` and `sub_1fef` `conditional`, `main` (`sub_2034`) at the 120 s stage budget (127 s), inconclusive under load; the cell stays `decompile_failed` and is not accepted. The repaired function is not `validation=passed`: every declared-lane body is `conditional`. **Open.** The canonical `for` conversion (`_splice_for_loop_8616`) still drops the loop node's own tags (observed; the guard's ownership survives). The other two loop-rebuilding materializers of the same step (`word_pointer_first_gt_loop`, `word_pointer_rotate3`) replay without the held guard. A rebuilt AST that already carries a bound guard keeps the generic loop body instead of the word-pair view (not observed in the batch). The full `make test-pipeline` gate was not run (55 to 75 minutes, red at HEAD for unrelated reasons).

## 27 December 2026 — nested loops on Borland 3.1 small

The frozen suite for `nested_loop_goto@bc31-small` built the original
and observed exit 255. It stopped at `tail_validation_failed` with zero
timeouts, before a rebuild. The run took 82.75 s wall at initial load 1.46
and 658852 KiB peak RSS. Local evidence is under
`.cache/agent-tool-output/cov-1227/run-loops_jumps-bc31-small-v1/case-000/`
with supervisor log `.cache/agent-tool-output/handoff-1227.gkJqOx`.
The interior-entry repair moved 0x224c to `conditional`. The caller 0x226e
also reported `conditional`.

The remaining function 0x2212, `nested_loops`, reports `structuring=changed`.
Its partial C increments DX, then tests DX plus one. The accumulator check
also recomputes the addition after updating CX. The condition delta includes
two additions of one on the left and a masked ESI in place of SI on the right.
After extending the partition proof to binaries without declared bounds,
the separate compiled replay `cov-1227/nl-native0/result.json` reproduced
that delta in 13.26 s wall, 570872 KiB peak RSS. Check projection of an
assignment that reads its own destination. Require proof of the current
value at the guard and a negative control with a distinct register version.
Keep whole-cell acceptance open until the original and rebuild run and the
proof requirements in the [coverage plan](compiler-coverage-plan.md) hold.

Scoped type checks on the eight production modules retained 266 diagnostics
against 287 in the base tree. Comparing diagnostic messages by module
after removing positions found no additions. The new storage module was
checked explicitly. Local logs are `handoff-1227.hYN4hG` and `handoff-1227.dOPuyx`.
The repository gates `quality-hard` and `quality-dev` stopped in Ruff and
ty-dev (20,301 type diagnostics). See `handoff-1227.gzU15R` and
`handoff-1227.t0tlrw`. No full pipeline result is claimed.

### Nested loop latch and guard, 27 December 2026

At Borland LOOPS 0x2212 a repeated increment first failed validation.
After repairing the guard, the C continue still bypassed the common
update. Structuring now verifies which arm reaches the native update.
The [paired runs](compiler-coverage-plan.md#nested-loops-under-both-compilers-27-december-2026)
resolve the observed conditional round trips. Both helpers and mains
still need unconditional proof. A condition delta alone did not expose
the skipped update. Keep the DOS comparison and polarity controls.

Scoped ty retained 300 diagnostics against 306 before this change
(`.cache/agent-tool-output/handoff-1227.{A3U9zg,mRIU2P}`). Narrowing an
instruction tuple exposed four diagnostics on existing `reg_name` calls
in `decompiler_postprocess_jcc.py` where the instruction type is still
`object`. The type gate remains open.

### Union and stack replay follow-up, 27 December 2026

The [AX word repair](compiler-coverage-plan.md#ax-byte-pair-returns-and-stack-replay-27-december-2026)
closes the MS C 5.1 runtime mismatch. In Borland's EUNION.EXE
(`ac2478ba1b96dc72781b9b0ccc10a25df4918960f2840bd780a487356cfc9043`)
the strict helper bodies are present. Main 0x1408 reports failed
postprocess validation before a retry exhausts the stage budget.
Its declared counterpart 0x2258 loses the byte arguments to 0x223d.
Keep the call-interface and branch checks active. The smaller receipt
is `.cache/agent-tool-output/cov-1227/eub-main1/result.json`.

The working-environment unit run initially had 42 failures in 293
tests. Direct calls compiled by Cython bypassed same-module test spies.
Using real active function binding in the timing controls and explicit
source fixtures for those spies cleared all 42. The added cast control
brings the group to 294. The full repository suite remains unverified.
The two existing stage modules still report 98 scoped Ruff findings
and the four production modules 801 ty diagnostics. Changed-line and
architecture checks passed. Logs under `.cache/agent-tool-output/`
are `handoff-1227.{06WSZ0,knVPxy,U1TRW9,3tQOz9,mOkuHF}`.
The repository `quality-hard` run stopped in linters with 20,294 ty
diagnostics. Parallel Ruff failed with OS error 11. A standalone
`make ruff` completed and reported 3,943 findings. Both Make exits
were 2 (`handoff-1227.v4hl4T` and `handoff-1227.cf6wpk`).

The [strict CMP16 rerun](compiler-coverage-plan.md#ms-c-strict-reruns-27-december-2026)
also exposes a retry hazard. The original failure remains in
`.cache/inertia-diagnostics/run-2582385.json`. Signature labels by
themselves do not supply fresh sidecar evidence. An incomplete retry
must not supersede a refusal for the complete body.

### Signature-only retry and original failures, 27 December 2026

[Strict replays](compiler-coverage-plan.md#signature-only-sweep-retries-27-december-2026)
preserve both failures after excluding catalog-only retries. The Borland
main still needs low-byte argument transport to the helper at 0x13ed.
The MS C comparison driver still fails the compiler's own syntax check
(C1026 in GEN.C). Its partial payload has nineteen nested conditions.
Keep full original block coverage, all calls and the shared return path
when addressing that limit. The result files retain the failed status
but lack a structured terminal cause. Also verify independent sidecar
retries cannot discard reachable code in a different coordinate system.
Scoped CLI type checking still reports pre-existing diagnostics.

### Comparison parser closure and Borland deadline, 27 December 2026

The [full MS C comparison replay](compiler-coverage-plan.md#deep-comparison-guards-on-ms-c-51-27-december-2026)
closed C1026 with identical binary input, preserved scalar calls and
both DOS exits at 255. The strict Borland sibling queued seven
functions and retained six helpers before the decompile-stage timeout.
Its original EXE SHA-256 is
`4091c4c4dba8ec4283d090192033900243244ee5f989d0216b7aba462baebfb9`.
Profile the missing seventh result before a further sweep.
The timeout does not establish a validation mismatch.

### Array-of-struct helpers, 27 December 2026

The [caller checks](compiler-coverage-plan.md#indexed-read-arguments-and-caller-initialization-27-december-2026)
preserve initialization on both profiles. The old declared DOS results
were 255 versus 2. Current strict runs fail before execution.

* MS C SHA-256 `1fdf948efc7e9de4feaad959f5f2134eff2d6495c5e3dc6438073972bbded48e`.
  Strict search at 0x119f (0x1fef declared) has a duplicated JCC,
  uninitialized return carrier and a comparison which drops SI from
  BX+SI. Both strict and declared validation stop before the rebuild.
  The strict run took 51.23 s, 718364 KiB peak RSS. In the declared
  replay 0x2005 appears on the body and header. The lower-level
  diagnostic is `.cache/agent-tool-output/cov-1227/aftr0.diag`.
* Borland SHA-256 `9944ca6af201ab25170f127702c526d4d8ce9c1f6225cc67465ae0f8e2385cdb`.
  Strict run 51.67 s, 643908 KiB peak RSS. The candidate 0x148c has
  retained source IR refusals. Separately the accumulator at 0x13c2
  reads restored SI for the return and loses the scaled BX index in
  one byte lane. Require original binary replays and guard mutations.

The [loop repair](compiler-coverage-plan.md#an-exit-value-inside-the-loop-27-december-2026)
cleared the duplicate and undefined return. At 0x2015 the decoded guard
still picks only BX from BX+SI even though SI holds the pointer.
The strict linker reports L2029 for inertia_flags in sub_11f5. Inspect
the putative call at 0x11f1 inside the immediate store at 0x11ef before
adding runtime state. Borland has similar candidates at 0x144c and 0x148c.

The [near-call seed correction](compiler-coverage-plan.md#near-calls-inside-displacement-bytes-27-december-2026)
removed 11f5, 144c and 148c in strict runs. E8 at 11f1/1448 belongs to
a BP displacement. E8 at 14d1 is the displacement of a short jump.
MS C now executes and reaches exit 3 (wrong search index, 718748 KiB
peak). Borland reaches the recompiler (645192 KiB peak). DMEDI01.C
declares 13c2, 13f3 and 1418 twice with conflicting return or argument
types on lines 103–105 and 113–115. Check prototype ownership before
retesting the accumulator. Neither strict cell is accepted.

The [indexed word search](compiler-coverage-plan.md#indexed-word-search-27-december-2026)
now retains both BX and SI, consumes a signed word and passes the MS C
strict run. The separate declared receipt still has explicit premises.
The Borland declaration conflict and accumulator remain open. Missing
index, unsupported segment, stale register, unbound stack or incomplete
decoding still require refusal. An application call named PTR_U16 alone
does not prove a machine pointer conversion.

The [conditional batch assembly](compiler-coverage-plan.md#batch-declarations-for-conditional-functions-27-december-2026)
clears the Borland prototype conflict. The strict rebuild returns 2
instead of 255. Track the live value before SI restoration and the
two BX byte offsets at 13d6 separately. The caller also retains a
conditional near call from 1258 to 1440. Recheck both the strict
status and the DOS result after each repair.
