# Small DOS C Programs: Decompiler Round Trips

## Working order for short repair cycles (2026-12-21)

Keep the existing MS/Borland matrix, Watcom 11.0b lane and acceptance
criteria. Use small, diverse compiler inputs to make each repair cheap to
repeat. The dated entries below retain the evidence for individual cases.

1. **Stabilize the test environment.** Reproduce outstanding suite and linter
   failures by owner, checking the same inputs in source and compiled modes.
   Separate order dependence, stale native artifacts and exhausted budgets
   from missing semantic evidence. Fix the first broken contract in each
   group. An unchanged failure count still leaves the gate open.
2. **Minimize before iterating.** For each real failure keep the original
   executable identity, compiler and memory model, function, first typed
   refusal and elapsed time. Reduce it to the smallest fixture that reaches
   that same refusal. Keep one passing neighbor and one deliberate mismatch
   that must still fail. Preserve segment, flag, stack and call effects during
   reduction. A different earlier refusal invalidates the reproducer.
3. **Vary one fact at a time.** Start from an existing construct. Cover
   carry chains and signed division, SS versus DS overrides, near versus far
   returns, caller versus callee cleanup, adjacent fields, loop exits and
   register reuse. Pair compiler versions and memory models when they expose
   different behavior. Add combinations only after their isolated controls
   pass. Enroll cheap regressions in the routine pipeline.
4. **Replay on stable inputs.** After scoped lint and focused red/green tests,
   rebuild affected native modules and freeze sources. Replay the original
   function, affected cells, then the full gates. Check required calls and
   their argument classes. Count a cell only under its existing proof,
   recompile, execution and negative-control requirements. Preserve failures
   and partial results in [known issues](known-issues.md).

### How to run one repair from this plan

Start with [the handoff](../HANDOFF.md) and the newest evidence below.
Check the commit, input hashes and native build against the checkout.
Use the [execution rules](agent-execution.md) for log capture, ownership,
resource limits and gate cadence. Keep one writer and freeze the inputs
while measuring. The dated probes are examples of how to isolate a fault.
The [acceptance obligations](#scope-and-open-acceptance-obligations)
still govern every cell.

| Observation | Next action | Evidence to keep |
|---|---|---|
| Several programs stop at the same boundary | Group by owning layer, first typed cause and missing fact. Pick the cheapest representative and a different instruction or compiler from that group. | Original case IDs and one counterexample where the fact is absent |
| The probe disagrees with the worker | Match the binary, receipt, request lifetime, native modules, dependency scope and limits before editing semantics. | First divergent observation in both runs |
| Shared work runs out | Locate the first exhausted census, follow its parent and child calls, and measure repeated operations. A child can fit locally while its caller exhausts shared work. | Local and shared counts, limit, elapsed time and the first refusal site |
| A fact is missing or changed | Fix the earliest producer. Test the affected instruction family across widths, operands and segment or flag variants that share that contract. | Red test, green test, and a mutation that must still refuse |
| A probe passes or moves forward | Replay the original function, then its neighbors and affected DOS cells. Record the next refusal even if total failures stay constant. | Separate probe, function, cell and matrix verdicts |

**Fast iteration.** Aim for a reproducer under one minute. Above two
minutes isolate a smaller stage. Above five minutes move the run out of
the edit loop. Use scoped `lint-iteration`, ty and focused pytest with
the owning tests. Rebuild changed Cython modules and repeat on the
installed build. Measure the same inputs before and after. Report work
units separately from wall time. Keep full gates at their documented
checkpoints.

**Example using GP148.** From the repository root, this Bash probe uses
the retained GP141f strict input. If it is missing, regenerate the strict
cell and use its matching executable and launch receipt together. Record
the new identity before comparing results.

```bash
case_dir=.cache/gp141f-dos/dense_switch-msc51-small/case-000
mkdir -p .cache/agent-tool-output
log_dir=$(mktemp -d .cache/agent-tool-output/boot-return.XXXXXX)
rc=0
PYTHONPATH=$PWD PYTHON_JIT=1 PYTHONHASHSEED=0 nice -n 10 timeout 55 ./.venv/bin/python -BP \
  -m tools.dev.repro_entry_projection "$case_dir/DENSW.EXE" \
  "$case_dir"/*.kvikdos-launch.json 0x12d8 --boot-call 0x129a --boot-return \
  >"$log_dir/result.json" 2>"$log_dir/stderr.log" || rc=$?
printf '%s\n' "$rc" >"$log_dir/exit-status"
printf 'Probe exit %s in %s\n' "$rc" "$log_dir"
```

At GP148 the probe exits 0 with `boot_call.status` `return_proved`. Its
`boot_call.return.censuses` rows carry the shared request ledger: the
sibling construction at 0x1398 and the whole-return derivation at 0x139b
are the two largest. Exit 124 means the external timer expired. A timeout
provides no semantic verdict. Use `--boot-child 0x138f` in place of
`--boot-return` to isolate the first child. Its success leaves sibling and
enclosing proofs open.

**Close the loop.** Record the commit, exact commands, logs, exit codes,
five evidence counts, required calls and argument classes, DOS outputs
and mutation results. Distinguish declared conditional runs from strict
acceptance. Update the dated entry, [known issues](known-issues.md) and
handoff with the next reproducible failure. Push verified increments to
`master` and confirm the remote commit.

### GP223 Restore guarded projections before validation, 2 January 2027

GP222 reported missing captures at the array comparison before the
pass even ran. The repeatable boundary is the validation immediately
after a second raw-IR prefix, before any more call lowering.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/lowering/test_scoped_call_stack_inputs.py \
  -k 'guarded_replay or guarded_restore'
```

The test reproduced three invalid and three missing call markers in
10.30s. A retained guarded entry can now restore a projection after
the identical raw bundle is reattached. Check its installed invocation
source, scope, view and bundle, authenticate the projection and then
recheck the entry and every sealed attachment before restoring. No
new proof is published. When the projection is absent the GP221
fresh-source reproof remains necessary.

The three tests passed in 12.40s, including source and attachment
swaps during authentication. The first test checks all three materialized
positions before another lowering, then forces a real rebuild and verifies
the unbound-copy refusal. Scoped lint-iteration exited 2 (existing
findings), ty exited 1 with 12 diagnostics, down from 13. No new
normalized diagnostics. Broad gates were not run.

d35a4bfdb. The focused suites passed 150 on source (129.45s)
and 150 compiled (127.52s). Strict gp223f-dos timed out at 126.45s
wall (exit 1). The GP222 isolated diagnostic used fresh worker evidence
and the same no-catalog setup. It logged three successful restorations,
each reauthenticated. All four comparisons are now conditional including
array matching, all four retained three 0x1110 calls, and both sides
reported no interface issues. This closes the intermediate GP222 failure.
It does not close the function: the isolated run hit the 120s limit
during postprocess, before publication of a final worker result.

```sh
G=.cache/agent-tool-output/cov-1224/gp223
x="$G/after.times.3574856"
jq -c '[.stage,.result.status,.before.call_interface_issues,
        .after.call_interface_issues,.after.helper_calls]' "$x.jsonl"
rg 'CSE reused|XPT .*probe=[1-9]' "$x"
```

Next profile charged work before the guarded entry proof and in
repeated validation observations. Loop recovery and array matching
had probes of 4.08s and 3.25s, with bodies under 0.01s. Keep source
and table checks, the 120s budget and the separate selector refusal.

The declared GP137 lane passed full_program conditional 255/255
(89.54s, suite exit 1), byte-identical bodies compared to GP222
with three scalar calls. Dispatch matched 16/16. The mutated return,
store and branch were detected with 254, 2 and 1. No matrix promotion.

09:31:42 to 09:45:39 CET, 13m57s wall including build and replay waits.

### GP222 Carry the guarded boot premise through validation, 2 January 2027

The GP221 isolated diagnostic was repeated with the measured
DISCOVERY_INCOMPLETE setup and the summary collector observed at each
structuring comparison. The first two requests hit guarded parent
and return deadlines (106604 and 120865 units of 128000). A quieter
run completed in 108.62s. In .cache/agent-tool-output/cov-1224/gp222/
quiet.times.3556067.jsonl the first two pass comparisons had **empty**
effect deltas. Their refusals came from entry_scope_unbound on both
sides. The array pass separately reported three capture_unavailable
issues. Old GP217 stack deltas no longer describe this input.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/validation/test_near_call_semantic_premise.py -k guarded_boot
G=.cache/agent-tool-output/cov-1224/gp222
jq -c '[.stage,.result.status,.result.premise_failure,.result.semantic_failures]' \
  "$G/quiet.times.3556067.jsonl"
```

The prefix first refused a live guarded call (8.36s). A second control
showed that dropping segment state lost the premise (6.17s). Both
contracts now pass (6.57s) along with changed IR, source, jump table,
lost attachment and tampered receipt checks. A conditional receipt
requires the installed boot source, exact incoming edge, parent path,
current scoped view and authenticated codegen source. Matching
receipts never authorize an unconditional pass.

5ef52b1d2. Scoped lint-iteration and ty exited 0. Focused tests passed
201 on source (71.00s) and 201 compiled (68.91s). Broad gates not run.
Strict gp222f-dos timed out at 126.13s wall (exit 1). In the isolated
GP221 body replay, after.times.3564874.jsonl recorded conditional
codegen, conditional loop recovery and conditional overall structuring.
All three 0x1110 calls were present on both sides, with no stack write
delta. The isolated run timed out at 120.08s (exit 124) in postprocess,
so there is no new final payload or acceptance.

The array comparison failed separately. Its before summary already
lacks all three call captures. after.times.3564874 lines 252–255 show
the second CSE prefix rebuilt the projection. At lines 316–341 the
array pass changed nothing and validation reported missing captures
before and after. ESP republish succeeded later at line 376. Isolate
the earlier regeneration boundary before changing the array pass.

GP137 declared input gp222-dos passed full_program conditional
255/255 (106.98s, suite exit 1). Both generated bodies matched
GP221 exactly, including three scalar calls. Dispatch matched 16/16.
The three mutations failed behavior with 254/2/1 as intended.
No matrix promotion. Standalone selector coverage at 0x1110 is open.

09:12:07 to 09:31:22 CET, 19m15s wall including build and replay waits.

### GP221 Re-prove guarded stack uses after semantic regeneration, 2 January 2027

The full prefix rebuilt the semantic IR on the same guarded entry.
A caller with three physical calls lost its original entry SP uses
at _reproject_capture_use. The existing routes paired explicit carrier
sets and declared paths. Guarded entries have neither. Pair only the
identical guarded entry, caller scope and raw chain artifact. Recheck
the old position against its own source, then prove an identical
position with the current source and context. Stale authority and
unbound copies continue to refuse.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/lowering/test_scoped_call_stack_inputs.py -k guarded_replay
```

The focused regression failed with unowned_sp_use in 8.62s. It passed
in 8.43s with all three wrappers present, three materialized and
a stable subsequent pass. A source-only clone still refused. Scoped
lint-iteration and ty both exited 0. See the logs in
.cache/agent-tool-output/cov-1224/gp221. Broad gates were not run.

737d29536. The same focused suite passed 179 on source (181.90s)
and 179 compiled (183.31s). The full strict gp221f-dos run timed
out (127.21s wall, exit 1). The separate 0x1110 selector remains
unproved. No strict result was published for 0x11a0.

The GP220 focused body diagnostic, repeated with fresh discovery
evidence and the measured no-catalog context, reached postprocess.
It is not a strict replay. Before: ESP source_changed, capture=False,
invalid_binding. After: ESP republish failure=None, value=True. The
three wrappers were rematerialized and revalidated at four physical
sites including the consumed probe. See isolated.times.3551336.
The outer command timed out (exit 124, 120.08s). A restored terminal
validation rejection was saved just before timeout.

```sh
G=.cache/agent-tool-output/cov-1224/gp221
rg 'republish failure|binding-valid|CSI materialized' "$G/isolated.times.3551336"
jq -c 'select(.continue_pipeline==false)' "$G/isolated.times.3551336.decisions.jsonl"
```

The first structuring delta was _structuring_codegen_8616 followed by
_canonical_for_loop_recovery_8616 and _array_expression_matching_8616.
The first rejected postprocess change was optimization:dce. The final
_normalize_multi_statement_braces_final_8616 was rejected and restored.
Isolate the earliest differing live-out observation before editing
cleanup. Preserve rejection, call arguments and all live stores.

GP137 declared input passed full_program conditional 255/255 in
100.11s (suite exit 1). Both generated bodies matched GP220 byte for
byte with the three scalar calls. Dispatcher matched 16/16. Mutated
return, store and branch cases failed behavior with 254, 2 and 1.
Coverage unchanged.

08:57:47 to 09:11:48 CET, 14m01s wall including build and replay waits.

### GP220 Trace guarded SSA restoration without changing the result, 2 January 2027

A reduced DENSW caller reached three live stack input wrappers.
Lowering the same source again was stable. Replacing only the source
without its projection correctly failed to establish SP ownership.
Regenerating the entire prefix exposed a separate failure: with
INERTIA_DEBUG_PASS_TIMES set, pickling the scoped SSA for diagnostics
raised ValueError on a ctypes pointer. Without tracing the same
prefix completed. This does not explain the GP219 invalid_binding.

The trace now computes each digest once per observation. A pointer
leaves the SSA digest unavailable. Absent digests do not count as a
match. Scope admission, publication authority and budgets are unchanged.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/semantics/test_scoped_projection_store.py \
  -k 'ssa_trace_digest or guarded_prefix_trace'
```

The two tests failed on the installed baseline (10.35s) and passed on
source (7.94s). A repeat before moving the old extension still loaded
the old binary. Verify the imported module path on lane changes.
Scoped lint-iteration exited 2 and ty exited 1 (13 diagnostics),
with no new normalized findings. No broad gates run.

ed7b1d734. The focused suites passed 213 on source in 79.45s and
213 compiled in 78.73s. Strict gp220f-dos exited 1 at 126.41s,
timed out during loop recovery. The pass log shows three wrappers
with valid bindings at all four checks before that loop pass.

The isolated diagnostic used the measured DISCOVERY_INCOMPLETE
local context in place of the optional Alias preparation. This is
not acceptance. It reproduced GP219 invalid_binding in 83.63s.
See .cache/agent-tool-output/cov-1224/gp220/isolated.times.3542885.
After another guarded prefix, RP recorded both old digests unavailable
and CSE rebuilt the projection. The three prior wrappers no longer
matched the source: ESP republish source_changed, capture=False,
wrappers=3, plans=3. The small test_repeat.py reproducer in the same
directory kept the same entry and regenerated the semantic source.
It refused unowned_sp_use (s3.log, 12.84s) before the binding check.
Check _reproject_capture_use in entry_stack_pointer_capture.py and
require both old and fresh proofs. Do not accept a copied source alone.

The GP137 declared DOS replay passed full_program conditional
255/255 in 89.24s (suite exit 1). Both generated bodies were
byte-identical to GP219, three scalar calls. The dispatcher matched
16/16 and return/store/branch controls failed behavior as expected
with 254/2/1. Strict 0x1110 selector coverage remains open.

08:36:42 to 08:57:32 CET, 20m50s wall including build and replay waits.

### GP219 Copy intermediate IR blocks once, 2 January 2027

e2ec07de7. Direct DENSW worker preparation returned discovery_incomplete.
Of 33.84s in the Alias context, 33.79s went into building one local
program and 0.03s into catalog hydration. Nested IR import timings
overlap. A separate run counted 183 native surface requests and 9.45s
of cloning within 30.65s of preparation. There was no evidence that
the earlier phase completed a reusable guarded boot proof.

The normalization reports retain earlier versions of the same blocks.
The profiled surface reconstructed 639 instructions through generic
deepcopy just for those reports. Seed both sets of intermediate roots
in the same native memo as the final blocks. Preserve distinct equal
versions, cross-report sharing and isolation from the cached graph.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/ir/test_native_surface_copy.py -k normalization_copy
```

The regression failed on generic reconstruction (3.92s) and passed
in 3.67s. The first generator form failed Cython compilation. Explicit
loops passed the build. Focused source and compiled runs passed 179
each (14.56s and 15.14s). Scoped lint-iteration passed. Scoped ty
exited 1 with the same 71 normalized diagnostics. Broad gates not run.
Evidence in .cache/agent-tool-output/cov-1224/gp219. After a source
change the GP218 worker evidence failed the generation check. Always
obtain fresh worker data from the same revision and launch.

For the compiled comparison, run from the checkout at this revision.
The saved harness stops at the first large surface and therefore
does not issue a function verdict. It alternates the old reconstruction
and installed implementation twice on the same 41-block input.
Eight clones took 0.591/0.604 CPU seconds before and 0.471/0.500
after (18.7% less CPU in this operation). See actual.times.

```sh
R=$PWD
G=$R/.cache/agent-tool-output/cov-1224/gp219
P=$R/.venv/bin/python
export PYTHON_JIT=1 PYTHONHASHSEED=0 PYTHONPATH=$R
. "$G/bench.sh"
```

The original gp219f-dos run exited 1 after 127.85s with timeout
during a concurrent host build. Original DOS exit 255. No speed
claim for the entire worker or suite.

Strict gp219r-dos retry exited 1 after 108.51s. Main reached lowering
in the 63.83s worker. Positions now classify all four calls but
types:call_stack_inputs refused invalid_binding (4 raw, 4 normalized,
4 classified, 0 materialized, 4 failures, 1 probe consumed).
No generated main was accepted. The separate 0x1110 selector is open.

```sh
case_dir=.cache/gp219r-dos/dense_switch-msc51-small/case-000
jq '.failure_diagnostics[]|select(.function_addr==4512)|.details' \
   "$case_dir"/DENSW.attempt*/000011a0.result.json
```

Next check the second lowering's entry capture, wrapper count,
authentication and plan replay. Use INERTIA_DEBUG_PASS_TIMES with
a fresh output file to distinguish the branches before editing.

GP137 declared input in gp219-dos returned full_program conditional
255/255 (104.86s wall, suite exit 1). Both generated bodies matched
GP218 byte for byte, including three scalar calls. Dispatch matched
16/16. Return, store and branch mutations produced behavior_failed
with 254, 2 and 1. No matrix promotion.

08:20:05 to 08:36:31 CET, 16m26s wall including build and replay waits.

### GP218 Guarded return stack positions, 2 January 2027

2889ce980. A verified near return proves zero net SP change only
when SS and the post-RET SP match the live frame. Consume that fact
only for the current guarded source and the complete matching set of
physical call sites. Keep the missing unconditional callee evidence.
The caller owns cleanup. A changed source, missing return, different
scope or stale jump table must revoke the projected positions.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/ir/test_raw_boot_call_prefix.py -k guarded_stack_positions
case_dir=.cache/gp218r-dos/dense_switch-msc51-small/case-000
jq '.status, (.failure_diagnostics[] | select(.function_addr==4512) | .details.guarded_view),
    .tail_validation.postprocess.summary_text' \
    "$case_dir"/DENSW.attempt*/000011a0.result.json
```

The structuring fixture first lacked the guarded premise and then the
call stack context. A separate negative test exposed stale source reuse.
Both fixture variants passed in 10.46s on source. Focused suites passed
421 on source (285.71s) and 421 compiled (253.40s). Startup architecture
passed. Scoped lint-iteration exited 2 and ty exited 1 with 515 existing
diagnostics. No new normalized diagnostics. Broad gates were not run.

The compiled worker prefix on the retained DENSW EXE without a declaration
prepared positions for all four sites in 59.60s. At 0x11c8, 0x11ee and
0x1208 the projected delta was zero, argument extent and cleanup both
two bytes. See .cache/agent-tool-output/cov-1224/gp218/real.json.

The strict gp218r-dos suite exited 1 (155.80s wall). Original DOS
returned 255, then decompilation exhausted its 120s limit before
0x11a0 published a result. The saved 0x1110 still reports
terminal_jump_selector_window_unproved. No strict acceptance.

In gp218-dos with GP137 declared input, full_program conditional
passed 255/255 (113.39s wall, suite exit 1). Both generated bodies
were byte-identical to GP217. Three scalar calls remained. The
dispatch comparison matched 16/16. Return, store and branch mutations
failed behavior with 254, 2 and 1 respectively.

The unchanged-budget gp218r-dos retry exited 1 (112.92s wall).
Main stopped at the guarded return deadline after 52.60s, using
115497/128000 units, with raw/normalized/classified/materialized/failure
1/1/1/0/1. This is a resource refusal before structuring.
The standalone CLI without the launch receipt has no proof of the
boot entry. With the receipt but without worker transport it starts
a second process and hit the 120s outer limit. A direct worker also
needs its discovery evidence file. All three files captured from
gp218r-dos were identical. For an isolated replay on this checkout use
the saved command with a fresh output name and the original receipt.

```sh
R=$PWD
G=$R/.cache/agent-tool-output/cov-1224/gp218
P=$R/.venv/bin/python
export PYTHON_JIT=1 PYTHONHASHSEED=0 PYTHONPATH=$R
sed "s@/replay\\.@/retry-$$.@g" "$G/replay.sh" | bash
```

The transported replay took 115.60s wall and exited 0 with a
validation_failed worker record (53.51s, parent deadline at
106206/128000). Check replay.result.json, not the process exit code.
The strict effect on postprocess remains unknown. Isolate repeated
boot traversal during discovery and decompilation before another sweep.

07:46:36 to 08:19:46 CET, 33m10s wall including build and replay waits.

### GP217 Carry a guarded return through the worker, 2 January 2027

e04a4c02a. Start here for the integrated path. The GP216 probe checks
only the projection. For the next failure read the saved strict result
before running another cell. Keep the original input and proof budgets.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tests/ir/test_raw_boot_call_prefix.py \
  tests/frontend/test_x86_16_clinic_scoped_control.py \
  tests/cli/test_function_native_request.py \
  -k 'pending_worker_consumes or guarded_boot or guarded_traversal'
case_dir=.cache/gp217f-dos/dense_switch-msc51-small/case-000
jq '{status, payload, tail_validation, partial_payload}' \
  "$case_dir"/DENSW.attempt*/000011a0.result.json
```

The small caller previously failed native entry preparation. Only an
unresolved callee in the ordinary near CALL preservation proof can now
try a guarded boot input. GuardedBootEntry8616 retains the exact incoming
edge, source and raw body with an invocation-specific view. Clinic checks
them before partition and transport. A foreign source cannot modify its
graph. Reuse and call semantics reject changed table bytes. No declaration,
registry publication or unrestricted register theorem is created.

The real worker needed one bounded proof across input and consumption.
Separate traversals reproduced scoped_view_refused (1/1/0/0/1) after a
successful preparation. Sharing consumed 125158/128000 units and reached
ScopedCallSemanticInput8616. The worker now starts the launch traversal
lazily for that project and releases it even on exceptions. Nested
consumers inherit deadlines. A scoped coverage refusal now carries its
typed cause and all five counts. See .cache/agent-tool-output/cov-1224/gp217/
(red, cred, cov.log, shared.log, details_red, finalshort, cy).

407 tests passed with six rebuilt Cython modules. Startup architecture
passed. Scoped lint remains red on prior diagnostics. The ty run across
the changed production files retained 385 diagnostics. No new diagnostics
in the normalized comparison against the prior files (the narrower
non-CLI ty selection fell from 105 to 72). No repository-wide gates run.

Strict gp217f-dos, 108.65s, decompile_failed, exit 1. The original
call_preservation_unproved refusal is gone. 0x11a0 reached partial C
and validation_failed in 57.42s. Three scalar calls to sub_1110 survive
with local_2 set to the loop index, 12 and 0xfffd as in DENSW.C.
Structuring still changes SS:BP-2, -4 and -6, conditions and control
flow. Postprocess refuses unproved call stack input positions. The
dispatcher at 0x1110 still has terminal_jump_selector_window_unproved.
No function or matrix promotion.

GP137 supplemental gp217-dos, 89.16s, full_program conditional 255/255,
suite exit 1. Both generated bodies identical to GP216. Dispatch 16/16.
RET 254, STORE 2, BRANCH 1 were all behavior_failed against 255.

07:17:58 to 07:46:17 CET, 28m19s wall including build and replay waits.

### GP216 Guarded CALL admission and residual checks, 2 January 2027

864512c7b. Run GP215's --guarded-entry command first. In the small
fixture the explicit target request worked while automatic selection
returned control_only. The shared projection policy now requests fresh
targets for a guarded whole-return owner. An entry without that evidence
keeps its prior mode. Selection conveys no proof. A partial jump
application, unrequested or incomplete targets and inconsistent counts
cannot pass the guarded projection. The three exact destinations and
continuations are covered, including revocation after a table change.

.cache/agent-tool-output/cov-1224/gp216/{source,installed}.json
both prove the conditional DENSW projection from boot site 0x12b3
to 0x11a0. 125148/128000 shared work. Raw/normalized/classified/
materialized/failed jump 20/1/1/1/0, CALL 4/4/4/4/0, no pending
blocks. This authenticates the invocation's control and outgoing
targets. It does not establish generic register effects or supply
the independent boundary witness for 0x1110. Timing is not a
benchmark on this loaded host. The installed command took 47.30s.

227 scoped tests passed on source and again after Cython compilation.
Scoped lint and startup architecture passed. The scoped ty selection
retains 67 CLI diagnostics, down from 68 including the mode owner.
The full quality and pipeline gates remain open.

.cache/gp216-dos with the GP137 declaration passed conditionally,
full_program 255/255. Both generated functions match GP214 byte for
byte, including three scalar calls. Dispatch matched on 16 inputs.
RET 254, STORE 2 and BRANCH 1 all produced behavior_failed.
.cache/gp216f-dos strict decompilation failed with
call_preservation_unproved and terminal_jump_selector_window_unproved.
Both suite exits 1. No new accepted cell.

07:03:34 to 07:17:38 CET, 14m04s wall including build and replay waits.

### GP215 Check the worker bundle under the sole boot edge, 2 January 2027

4a97e8bca. Use the short fixture first. Run --guarded-entry for a
native worker input without supplying a caller, CALL site, selector,
or prior records. This tests a conditional jump application, not
admission by the near-call worker. --native-entry remains the separate
worker preparation check. The new proof is not installed in that path.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tools/dev/tests/test_repro_entry_projection.py tests/ir/test_raw_boot_call_prefix.py \
  -k 'guarded_entry or worker_guarded_view'
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
  "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x11a0 --guarded-entry
```

The projection requires one encoded incoming near CALL at the boot
root, a live source and an exact non-provisional boundary. Recompute
the raw evidence around the retained artifact. The fixture authenticates
three guarded siblings, applies one jump and refuses a changed source,
a missing block, a pre-expired ledger or two incoming sites. No caller
choice, unconditional CS preservation or closed CFG follows.

In .cache/agent-tool-output/cov-1224/gp215/staged.json DENSW selects
caller 0x1226 and linear site 0x12b3. The prefix expired after
42119/128000 shared units on a busy host. This precedes the parent
proof. Retry only on a quiet host. Preserve all work and time limits.
172 tests passed across both files. Scoped lint and architecture
startup passed. Scoped ty retained the same 67 CLI diagnostics.

Repeated the DOS controls on GP214's retained C. REBUILD 255/255,
RET 254, STORE 2 and BRANCH 1 detected, dispatch 16/16 matched.
This checks the controls and preserved code only. There was no new
full decompilation or strict acceptance in GP215.

06:43:38 to 07:03:13 CET, 19m35s wall including build and replay waits.

### GP214 Guarded return projection at scoped import, 2 January 2027

dc46cdb41 and c1768718c. Start with the small positive and negative
controls. The CLI route through three guarded calls took 1.30s in cli6.
The real probe needs a quiet host. Read work_checkpoints and
census_deadline_expired before investigating an earlier parent refusal.

```sh
PYTHON_JIT=1 nice -n10 .venv/bin/python -m pytest -q \
  tools/dev/tests/test_repro_entry_projection.py tests/ir/test_raw_boot_call_prefix.py \
  -k 'boot_view or guarded_return_group'
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
  "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x11a0 \
  --boot-call 0x12b3 --boot-return --boot-with-prefix --boot-view
```

Evidence in .cache/agent-tool-output/cov-1224/gp214/. The scoped view
consumes the return's original records plus the verified near returns,
only for the exact artifact, boundary, RET and live invocation. Each
guarded record proves CS alone. A changed instruction, target, scope,
table or inconsistent counters revokes the proof. No unconditional
callee closure follows. The default route reproduced application_empty
in g3 before the fix. The focused real diagnostic with explicit original
records advanced from application_empty to applied at 0x11e3 (baseline.err
and live.err). Raw/normalized/classified/materialized/failed 20/1/1/1/0.
Four call targets remain not_requested. The new CLI probe on the busy
host expired during the parent proof (demo through demo3). This leaves
real default-path application unverified. Preserve both budgets.

Both source and Cython selections passed 452 tests before the final
fixture extraction. The four focused tests then passed on the compiled
modules. Scoped lint and architecture checks passed. The scoped ty
runs retain 221 IR and 67 CLI diagnostics. No full quality or pipeline
gate is claimed. The host exceeded the timing load threshold.

The GP137 conditional DENSW full_program replay in .cache/gp214-dos
returned 255/255. The generated dispatch and main bodies match GP213
byte for byte, including the three scalar calls. The 16 dispatch inputs
match. RET 254, STORE 2, BRANCH 1 were all behavior_failed against 255.
The suite exited 1 because proof remains conditional. Without the extra
declaration .cache/gp214f-dos timed out, exit 1, retaining
terminal_jump_selector_window_unproved. No new accepted cell.

The 27-file additional native selection passed in three parts on
master (na 155 with four skips, nb2 141, nc 211). These are 507
passes with some overlap with the first selection. Earlier combined
runs and the first middle group ended with status 143.

02:10:13 to 06:43:13 CET, 273m00s wall including build and replay waits.

### GP213 Three guarded returns in one traversal, 2 January 2027

205df18cd. Run this before requesting GP212's three separate
pre-call states when the question is whether the siblings return.
Evidence in .cache/agent-tool-output/cov-1224/gp213/.

```sh
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
    "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x11a0 \
    --boot-call 0x12b3 --boot-return --boot-with-prefix
```

Sequentially requesting the three premises in one traversal expired
at 0x11ee (log.SoaiHt). Instead record each successful guarded
transfer during the enclosing return census, including on verified
reuse. installed.json exit 0, return_proved in 36.55s, 125138/128000.
The single 0x1225 census has raw/normalized/classified/materialized/
failed 1992/1992/1992/1992/0. Its guarded_returns records identify
0x11c8, 0x11ee, 0x1208 to 0x1110 under CS 0x110, IPs 0xcb, 0xf1,
0x10b, and the table of 12 words at 0x1182. These are scoped control
facts. They do not provide three independent callsite memory states.

Use guarded_call_returns_8616 on the live domain, never a diagnostic
row as authority. Missing, duplicate or wrong-target sites refuse.
Scope replay, construction identity and withdrawal cover the group.
An early version charged empty groups four extra units (422 versus
422). The strict work comparison now passes without changing its
threshold, also checking late mutation of group presence.

Final native sets passed 409 and 507 (four frozen input skips).
The latter also passed on the final source module and on installed
master, exit 0. One earlier diagnostic with alternate extension
loading printed 506 passed then exited 139. See native2.rc. Cause
unconfirmed. Standard final runs exited normally. Architecture fast
passed. Scoped lint and ty still have the previous 19 and 470
diagnostics. No broad pipeline acceptance.

DOS .cache/gp213-dos conditional full_program 255/255 in 110.03s,
both bodies identical to GP212, three scalar calls retained, dispatch
16/16 matched (6.02s). RET 254, STORE 2 and BRANCH 1 each reported
behavior_failed. GP208 native-entry refusals unchanged. Strict
.cache/gp213f-dos decompile_failed in 63.05s with
call_preservation_unproved and terminal_jump_selector_window_unproved.
Both suite exits 1. No new accepted cell.

01:43:32 to 02:09:56 CET, 26m24s wall including build and replay waits.

### GP212 Managed DENSW siblings and guarded source withdrawal, 2 January 2027

91dd9bac3. Evidence .cache/agent-tool-output/cov-1224/gp212/.
Reproduce on the GP207f strict binary and its receipt. Run serially
with separate requests. The three workloads do not share one budget.

```sh
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
for site in 0x11c8 0x11ee 0x1208
do
    PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
        "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x1110 \
        --boot-managed --boot-caller 0x11a0 --boot-call "$site"
done
```

The baseline second.json expired at 0x11ee after 51.79s. Unpublished
prefixes now collect independent records, so the live chained census
can validate earlier calls without recursively deriving the same
caller. Preserve selector refusals for that census. In the installed
call-*.json reports each request exits 0 with CS 0x110.

| Site | Seconds | Units of 128000 | Raw / normalized / classified / materialized / failed | Guarded source count |
| --- | ---: | ---: | --- | ---: |
| 0x11c8 | 38.90 | 119248 | 1306 / 1306 / 1306 / 1306 / 0 | 179 |
| 0x11ee | 38.74 | 119945 | 1411 / 1411 / 1411 / 1411 / 0 | 183 |
| 0x1208 | 41.55 | 122394 | 1642 / 1642 / 1642 / 1642 / 0 | 190 |

The regression first caught redundant re-entry and then stale
in-traversal admission after a table mutation. Guarded traversals
retain their native instructions and checked table words. Replay
and enrolled verdicts require unchanged sources throughout linked
scopes. Test a pre-dispatch table write, then separately mutate a
guard instruction or a table byte after admission.

355 main tests passed on source and Cython. Secondary source run
500 passed, four skipped, six failures reproduced on the previous
master. 5b26e1d4b corrected the scoped deadline double (8 passed).
Final native secondary run 506 passed, four frozen CMP16S inputs
skipped because the EXE and declaration are absent. Architecture
fast passed. Scoped lint still reports the same 19 findings, ty the
same 618 diagnostics. No broad pipeline acceptance.

Independent --native-entry still refuses 0x11a0 at 0x11c8 and the
0x1110 provisional inventory has no native entry witness. DOS in
.cache/gp212-dos (113.91s) conditional full_program 255/255, three
scalar calls, both generated bodies identical to GP211. dispatch
16/16 matched (5.86s). RET 254, STORE 2 and BRANCH 1 each
behavior_failed. Strict .cache/gp212f-dos (63.00s) decompile_failed,
call_preservation_unproved and terminal_jump_selector_window_unproved.
Both suite exits 1. No additional accepted cell.

01:23:58 to 01:43:14 CET, 19m16s wall including build and replay waits.

### GP211 Complete a managed nested call before publication, 2 January 2027

15aca67fb. GP209's managed demand now passes on installed master.
Reproduce from the repository root with the GP207f strict input.

```sh
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
    "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x1110 \
    --boot-managed --boot-caller 0x11a0 --boot-call 0x11c8
```

.cache/agent-tool-output/cov-1224/gp211/installed.json exit 0,
38.28s, proved, 119224/128000 units. Raw/normalized/classified/
materialized/failed at 0x11c8 are 1306/1306/1306/1306/0.
The live call row has CS 0x110. The independent --native-entry
probes on that input still reject 0x11a0 at call_preservation_unproved
(1.31s) and 0x1110 at the boundary witness (0.18s). The latter
admits a selector range of 0 through 0x111 across three calls.

When the raw boot route has no premise and a multi-call caller
is absent from the registry with a unique incoming edge, try its
chained proof inside one native import request. Retain the full
native CFG and use the existing ancestry calculation for prior
records. A successful prefix grants no registration. An unproved
preceding callee still refuses. Preserve the prior fallback on
missing evidence and the original deadline.

Red regression observed a published body on the parent. Initial
selection exposed four failures. Restricted the new route to absent
boot premises and supplied the missing registry failure field in a
test double. Source 184 passed, final Cython 352 passed plus 280
related tests passing separately. Scoped lint and architecture fast
passed. ty still has the same 148 diagnostics. GP210's hard gate
remains open. No broad pipeline acceptance.

DOS .cache/gp211-dos (92.49s) conditional full_program 255/255.
Both bodies match GP210 byte for byte, three scalar calls retained,
dispatch 16/16 matched (56.04s under contention). RET 254, STORE 2
and BRANCH 1 each behavior_failed. Strict .cache/gp211f-dos
(86.01s) decompile_failed, call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suite exits 1.
No new accepted cell.

01:07:51 to 01:23:40 CET, 15m49s wall including build and replay waits.

### GP210 Reuse the boot parent across sibling calls, 2 January 2027

bf7eb4952. Repeat GP209's --boot-managed --boot-caller command.
Evidence in .cache/agent-tool-output/cov-1224/gp210/. The imported
0x11a0 artifact requests 0x11c8, 0x11ee and 0x1208 in one resolution.
post.trace shows the same source, IR artifact and boundary at the
second 0x12b3 demand. Share only after the normal native import
and traversal admission recheck. A changed registry can replace a
native import, so the regression first publishes the prefix callees.
It observed two successful parent censuses before the repair, one
after, and checks fresh traversal and executable-byte withdrawal.

Installed managed replay (installed.json, 42.50s, exit 1) completes
0x11c8 with raw/normalized/classified/materialized/failed
1306/1306/1306/1306/0 at 119229 units. It now reaches 0x11ee
and stops at 128001/128000 (922/921/921/920/1). The stop reports
work already spent. It does not estimate remaining work.

Source and native selections each passed 350 tests (103.72s and
106.05s). Scoped lint and architecture-check-fast passed. The 148
scoped ty diagnostics match the parent. quality-hard exit 2 at Ruff
and ty-dev (19726 diagnostics). No broad pipeline acceptance.

DOS .cache/gp210-dos (92.44s), conditional full_program 255/255,
both generated bodies identical to GP209, three scalar dispatch
calls preserved. dispatch 16/16 matched (5.12s), RET 254, STORE 2
and BRANCH 1 each behavior_failed. Strict .cache/gp210f-dos
(49.58s) still reports call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suite exits 1.
No additional accepted cell.

00:56:22 to 01:07:40 CET, 11m18s wall including build and replay waits.

### GP209 Managed parent and child derivations, 2 January 2027

Evidence in .cache/agent-tool-output/cov-1224/gp209/. Within one
traversal a managed raw boot premise may supply a parent replay after
fresh admission with no services and recheckable returns. Direct child
edges consume the fresh chained factory. Subsequent consumers still
need live evidence. The small regression saw two successful parent
passes before the first change and two child passes before the second.
It now requires one each and withdraws a prior callee byte.

Reproduce the nested worker demand independently of the GP208
native entry probe. This measures managed intake including the cost
of publishing a missing caller. Only the decoded caller can match.

```sh
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
    "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json 0x1110 \
    --boot-managed --boot-caller 0x11a0 --boot-call 0x11c8
```

On GP141f baseline log.fMuTbX the second 0x12b3 pass left too
little work for 0x11c8. After both changes log.9Xby0L reaches
0x11c8 at 119229 units with raw/normalized/classified/materialized/failed
1306/1306/1306/1306/0. Another parent demand in the importer's
collection then hits the shared limit at 128014/128000. The GP207f
native worktree replay hit the deadline instead at the same parent
(worktree.json, 51.54s). Neither result accepts the whole domain.

12632bce3. Source selection 467 passed (242.31s), final CLI 53
passed, rebuilt native selection 468 passed (203.45s), architecture
fast passed. CLI lint passed. IR lint still fails with 19 existing
findings. Scoped ty reports 618 IR and 67 tool diagnostics as on
the parent tree, including the object versus Sequence argument
at the updated factory. No broad acceptance gate claimed.

Installed managed intake timed out at 0x11c8 (installed.json,
51.12s, 107262 units). The first GP141f enclosing return also
expired at 0x1225 (with-prefix.json, 50.26s, 1991/1992).
DOS .cache/gp209-dos conditional full_program 255/255 (133.36s),
both bodies identical to GP207, three scalar calls retained, dispatch
16/16 matched (5.39s). RET 254, STORE 2 and BRANCH 1 all reported
behavior_failed. Strict .cache/gp209f-dos (57.99s) still reports
call_preservation_unproved and terminal_jump_selector_window_unproved.
Both suite exits 1. No new accepted cell.
A separate unchanged-budget GP141f return replay passed in 36.21s
(quiet.json, 1992/1992 at 0x1225, 125114 units).

00:30:23 to 00:55:58 CET, 25m35s wall including build and replay waits.

### GP208 Reproduce independent entry refusals without worker replay, 2 January 2027

be68f3d40. Evidence .cache/agent-tool-output/cov-1224/gp208/.
From the repository root use the last strict DOS input and receipt.

```sh
case_dir=.cache/gp207f-dos/dense_switch-msc51-small/case-000
for addr in 0x11a0 0x1110
do
    PYTHON_JIT=1 nice -n10 .venv/bin/python -m tools.dev.repro_entry_projection \
        "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json "$addr" --native-entry
done
```

Expect exit 1 on both. Installed 3.59s and 2.42s wall. For 0x11a0 the
preparation dictionary equals the strict worker's failure details.
For 0x1110 exact lookup returns no boundary. Decoding with the boot
CS hypothesis 0x110 gives 12 pending edges. Native near entry refuses
boundary_witness_unavailable. Both preparations have raw/normalized/
classified/materialized/failed 1/1/1/0/1. Encoded calls 0x11c8, 0x11ee
and 0x1208 admit selector interval [0,0x111]. A single selector cannot
justify all those entries. Do not promote provisional edges to exact
witnesses. Trace the authenticated startup restriction separately.

52 tests passed in 6.66s, one warning. Scoped lint passed. ty still
fails on tests (69 to 67 diagnostics, no additions). Diagnostic only.
GP207 DOS artifacts reused. No new acceptance or semantic change.

00:22:23 to 00:30:05 CET, 7m42s wall including build and replay waits.

### GP207 Reuse guarded return effects across near calls, 2 January 2027

e03e93ebf. Evidence .cache/agent-tool-output/cov-1224/gp207/.
The baseline return hit local work at the fourth visit to 0x1110.
Three distinct sites bound 572 rows each. An eleven-site unit loop
reproduced census_work_exceeded in 6.14s. Replaying without the
probe's direct DS word refused its guard. Keeping only that word and
the table lost BP on a push/pop (store_address_unproven at 0x1200).
Retain read authority for proven writes over the original initialized
ranges, without exposing the original argument values.

The guarded replay starts with an empty write overlay. Each CALL must
still authenticate the actual saved IP. Each near RET must restore SP
and leave both saved bytes untouched on every path. Reuse only within
the current census after matching code, partition, entry register facts,
direction, helper inputs and live table. Overlay only the returned writes.
Controls cover early and late table changes, a forged return and a changed
probe limit. Baseline lint-iteration and ty failures remain identical
after location normalization. Architecture passed. Focused 18 passed.
Eleven files passed on source and Cython (464 each, 280.94s and 184.99s,
one warning). No broader gate claim.

Installed GP141f DENSW --boot-call 0x12b3 --boot-return --boot-with-prefix
at 0x11a0 returned return_proved, exit 0 in 35.92s. See with-prefix.json
row 20. The 0x1225 exit has raw/normalized/classified/materialized/failed
1992/1992/1992/1992/0, local work 18035/20000 and shared 125114/128000.

Managed intake separately proved the call prefix (32.26s, 105757 shared
units). DOS dense_switch@msc51-small in .cache/gp207-dos remains
conditional full_program 255/255 (118.22s). Both bodies match GP206
byte for byte. Three scalar calls remain, dispatch 16/16 matched, RET,
STORE and BRANCH failed as expected (254, 2, 1). Strict .cache/gp207f-dos
failed in 63.82s. Both suite exits 1. The live return proof does not
publish universal entry or independent function evidence.

23:52:55 to 00:22:05 CET, 29m10s wall including build and replay waits.

### GP206 Check guarded dispatch under the current boot frame, 1 January 2027

3b1459196. Evidence .cache/agent-tool-output/cov-1224/gp206/. Decode provisional
switch edges only after binding the near call. Require one guard
predecessor, matching native graph and pending terminal, and validate
all indices against the joined guard memory before exporting any exit.
Keep the outer CALL pending during index replay. Merge all child facts,
including partial failures. Reuse the last result only within a census
after checking the selector, table address, guard, IR block, words and
every live table byte. Both an earlier overwrite and a write on an arm
invalidate the proof. No raw refusal removed.

The valid two-arm case failed first. On GP141f DENSW unoptimized
replay checked two visits then hit 20027/20000 units. The memory check
now scans exact canonical ledgers smaller than the manifest even when
an immutable root arrived without cached bounds. Tests previously spent
473 and 464 units on the tracked and prebuilt maps. Both now stay
within their test limits, including controls for interior writes.
Three visits then fit, but a fourth hit 20001. The census-local
dispatch check saved repeated index transfer while retaining byte checks.
No budget change.

Architecture passed. Scoped lint-iteration and ty still fail, respectively
24 to 22 and 629 to 618 diagnostics versus e345c64b9 with no added
diagnostics after location normalization. The 11-file development run
passed 459 tests (227.36s). The first native build rejected an import
order edit during compilation. Rebuild required before activation.
Rebuilt and verified the native receipts. Native 459 passed (175.98s),
one warning in each run. GP141f installed child prefix exit 0 in
41.46s. At 0x11c8 raw/normalized/classified/materialized/failed
1306/1306/1306/1306/0, local 19574/20000, shared 126653/128000.
The enclosing --boot-return --boot-with-prefix replay remains refused
(50.86s, exit 1). Its first resource failure is local work 20001 at
0x1110 block 0x1172 row 17 during 0x11a0 -> 0x1225, then shared
work 128945 and deadline. See installed.json and with-prefix.json.

Independent child still refuses selector_window_unproved (1/1/0/0/1).
DOS dense_switch@msc51-small conditional full_program passed 255/255
in .cache/gp206-dos (113.46s). Both C bodies identical to GP205, three
scalar dispatch calls, 16/16 inputs matched. RET, STORE and BRANCH
correctly failed at 254, 2 and 1. Strict .cache/gp206f-dos (63.97s)
still reports call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suite exits 1. No strict
cell acceptance or wider pipeline claim.

23:17:38 to 23:52:38 CET, 35m00s wall including build and replay waits.

### GP205 Replay probes inside a live near frame, 1 January 2027

5ecabe799. Evidence .cache/agent-tool-output/cov-1224/gp205/.
Only verified probe edges of the current body may cross a nested CALL.
Rebind each saved IP, execute the helper and check the outer SP and word
before transport. The valid probe failed first. Ten cases then passed,
including adjusted SP, wrong target, missing stack restoration and
withdrawal after helper byte changes. Architecture passed. Eight files
passed 377 tests with source (206.15s) and Cython (170.23s), one warning
each. lint-iteration and ty still exit 1 on real16_invocation_domain.py.
Compared to 7aebc0c95 both diagnostic lists match after stripping line
and column numbers (g3lint.diff, g3.ty.diff). No full gate claim.

GP141f DENSW 37.69s remains coverage_unbound at 0x11c8 with
523/523/523/522/1 and no deadline. .cache/gp205-dos conditional
full_program 255/255 (123.20s), dispatch 16/16 matched. Both generated
bodies byte-identical to GP204 with three scalar calls. RET, STORE
and BRANCH controls all detected (254, 2, 1). .cache/gp205f-dos
strict failed (67.84s) on call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suite exits 1.

23:06:57 to 23:21:31 CET, 14m34s wall including build and replay waits.

### GP204 Bind relative jumps on live leaf paths, 1 January 2027

52beb1d55. Evidence .cache/agent-tool-output/cov-1224/gp204/.
Pending relative jumps in a closed leaf require CS preservation over
every block, fresh native jump evidence, a destination inside the live
window and a unique matching successor. Keep refusals on the raw IR.
The small 0x1014 -> 0x100f regression failed before the change, then
passed with C3 while HLT remained refused. Scoped lint, ty, architecture
and six focused cases passed. Eight files with source passed 373 tests
(170.72s), native boot prefix file passed 92 (46.70s), one warning each.

GP141f DENSW with hypothetical CS 0x110 and loader table 0x1182 only
(fast.py, corrupt.py and helper.py). The default maps 0x1177 -> 0x1169,
the probe maps 0x1116 -> 0x146e with return IP 0x19, and the 12 guarded
indices yield raw/normalized/classified/materialized/failed 12/12/12/12/0.
Zeroing word zero yields dispatch_target_mismatch at index 0. These are
isolated checks, without proof of the live table or probe return.
Installed child prefix remains coverage_unbound at 0x11c8, 33.54s,
523/523/523/522/1 with 111915 shared units, exit 1 without deadline.

Real DOS dense_switch@msc51-small remains conditional full_program
255/255 in .cache/gp204-dos (122.69s). Both C bodies identical to
GP203, three scalar dispatch calls, dispatch matched 16/16. RET,
STORE and BRANCH correctly failed at 254, 2 and 1. Strict
.cache/gp204f-dos (65.79s) still reports call_preservation_unproved
and terminal_jump_selector_window_unproved. Both suite exits 1.

22:55:35 to 23:06:42 CET, 11m07s wall including build and replay waits.

### GP203 Verify backward near calls in a live boot frame, 1 January 2027

9ffc44001. Evidence .cache/agent-tool-output/cov-1224/gp203/. When the
independent binding lacks only a selector window, check the current E8,
CS, decoded destination and saved IP at SS:SP for this visit. Replay only
a closed native leaf and meet its verified C3 exits. Keep independent
binding unchanged. The small loop now crosses a backward call. Nested
calls, a forged return word and stale code stay refused. A changed BP
loses its constant across visits.

Scoped lint, ty and architecture check passed. Four focused cases passed
after the initial red reproducer. Eight files passed with both source
and native module (371 each, one warning, 160.25s and 153.70s).
Installed GP141f DENSW child prefix (37.83s, exit 1) moves from
call_boundary_unproven to coverage_unbound at 0x11c8, target 0x1110.
Raw/normalized/classified/materialized/failed 523/523/523/522/1,
111915 shared units, no deadline. Independent child still refuses
selector_window_unproved (1/1/0/0/1). See installed.json and independent.json.

Real DOS dense_switch@msc51-small in .cache/gp203-dos (102.34s)
remains conditional full_program 255/255. Both generated bodies match
GP201 byte for byte with three scalar dispatch calls. Dispatch 16/16
matched. RET, STORE and BRANCH controls returned 254, 2 and 1 and all
failed comparison. Strict .cache/gp203f-dos (58.03s) still fails with
call_preservation_unproved and terminal_jump_selector_window_unproved.
Both suite exits 1. No unconditional acceptance. Next verify the indirect
edges at 0x1110 and the nested call at 0x1116 before widening traversal.

22:39:23 to 22:55:10 CET, 15m47s wall including build and replay waits.

### GP202 Isolate independent call evidence before loop replay, 1 January 2027

5fe54a6a2. Evidence .cache/agent-tool-output/cov-1224/gp202/. Use
the GP200 case directory, log capture and declaration. Replace the
arguments after the receipt with
`0x11a0 --boot-call 0x12b3 --boot-independent-child 0x11c8`.
The new mode checks the requested parent edge, imports the scoped
native caller and uses the same universal-only collector as GP201.
It supplies no pending invocation or assumed selector. A positive
result is independent_record_proved only. Keep GP200 for the real
loop prefix and GP199 for the enclosing return.

Installed exit 1 in 2.83s wall (0.51s internal). source.json and
installed.json agree except elapsed time. At 0x11c8 the decoded
target is 0x1110. Counts 1/1/0/0/1. The entry record reports
entry_domain_call_selector_window_unproved. Its binding reports
selector_window_unproved. The target is below the highest possible
CS base for an isolated fetch at the CALL. This independent proof
cannot assume that the launch CS survives to the loop. Check
_selector_window_outcome_8616 and the existing selector induction
routes before considering a new contract.

Three initial unit cases failed before implementation. Backward
and forward calls, missing row, CLI mode and authenticated EXE
covered. 50 source and 136 native tests passed, scoped lint and
ty exit 0. No new semantic acceptance or DOS round trip claimed.
The GP201 gates still apply.

22:34:03 to 22:39:03 CET, 5m00s wall including build and replay waits.

### GP201 Authenticate a queried call on loop backedges, 1 January 2027

185f3d09a. Evidence .cache/agent-tool-output/cov-1224/gp201/.
A small BP-framed counter reproduces GP200. short.out and short.err
show the 0x104d increment has authenticated bytes but empty input
registers, store_address_unproven in 0.048s of census. The caller
kept only the query snapshot and propagated a cleared state to the
next iteration. A live continuation reaching the same CALL needs its
own return effects. Include its callee bytes in the manifest and
apply the ordinary authenticated crossing after taking the pre-call
snapshot. Preserve interrupt replay and one-shot call prefixes.
A syntactic backedge requests independent evidence in the nested
prefix probe. Only live edges require it. No current query may serve
as its own premise.

Focused pytest tests/ir/test_raw_boot_call_prefix.py -k queried_loop_call
failed twice before and passed twice after. Missing proof now refuses
at the call, an independently bound RET retains BP. The CLI test
-k independent_loop_return also failed before and passed after.
Seven order-dependent failures reproduced on master (baseline) and
source (source). The temporary spy domain escaped into the scoped
view via lazy import. Preload that consumer against the canonical
owner. The single temporary_domain test went red to green.
Expanded source 232 passed, projection tests 46 passed. Native 278
passed in 51.08s, installed six in 7.46s. architecture-check-fast
passed. Scoped boot and tool lint and ty passed. Invocation domain
lint exit 2 on existing findings and ty exit 1 with 470 versus 475
baseline diagnostics, no new normalized findings. No broad gate.

GP200 command on installed master, installed.json exit 1 in 39.49s
with no deadline expiry. Parent 5260/5260/5260/5260/0 at 105757.
Row 20 call_boundary_unproven at 0x11c8 in 0x11bf, before alias
loss on the backedge, 523/523/523/522/1 at 111912/128000. The
enclosing return and the child prefix now point to the same CALL.

.cache/gp201-dos conditional full_program 255/255 in 110.51s.
Both 1f60 and 1ff0 C outputs match GP199 byte for byte with three
scalar dispatch calls. dispatch 16/16 in 6.67s. Negative return
254, store 2 and branch 1 all behavior_failed. .cache/gp201f-dos
strict decompile_failed in 62.37s, call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suites exit 1, no
new strict acceptance.

Installed GP199 enclosing return with-prefix.json exit 1 in 47.30s.
Same row 20 site 0x11c8, counts 534/534/534/533/1 at 113829 units.
Fallback row 25 exhausts shared work at 129176, no deadline expiry.

22:19:00 to 22:33:45 CET, 14m45s wall including build and replay waits.

### GP200 Isolate a nested CALL prefix, 1 January 2027

291226999. Evidence .cache/agent-tool-output/cov-1224/gp200/. GP199
trace.log shows the conditional fallback constructing a scoped jump
view for 0x11a0 (surf.log, 0x11e3). It collects all call records
and re-enters the registered boot surface for a selector premise.
Stop before that fallback with this diagnostic command.

```sh
case_dir=.cache/gp141f-dos/dense_switch-msc51-small/case-000
log_dir=$(mktemp -d .cache/agent-tool-output/child-prefix.XXXXXX)
rc=0
PYTHONPATH=$PWD PYTHON_JIT=1 PYTHONHASHSEED=0 nice -n 10 timeout 115 ./.venv/bin/python -BP \
  -m tools.dev.repro_entry_projection "$case_dir/DENSW.EXE" "$case_dir"/*.kvikdos-launch.json \
  0x11a0 --boot-call 0x12b3 --boot-with-prefix --boot-child 0x11c8 --boot-child-prefix \
  >"$log_dir/result.json" 2>"$log_dir/stderr.log" || rc=$?
printf '%s\n' "$rc" >"$log_dir/exit-status"
```

This mode authenticates the dominating siblings in order, stops at
the requested CALL and distinguishes child_prefix_proved from a
child return. The previous child-only probe remains unchanged.
Two new mode tests red before implementation. Scoped lint and ty
passed. All 45 projection tests passed in 9.07s. No decompiler or
gate change. GP199 DOS outcomes still apply. Native worktree probe
exit 1 in 40.15s before the JSON mode flag was added. Row 20 refuses
store_address_unproven at 0x11b3 on the path to 0x11c8, counts
752/752/752/751/1, 112153 shared with no deadline expiry.

Installed master confirmed child_prefix_only but the worker deadline
expired in both runs. installed.json exit 1 in 51.68s after the
parent. repeat.json exit 1 in 51.09s on CPUs 2,3,6,7 during the
parent. Neither proves the final store result on installed master.
Keep the original limits and use a short synthetic regression.

22:08:09 to 22:18:40 CET, 10m31s wall including build and replay waits.

### GP199 Guard nested register returns on the launch path, 1 January 2027

1c198542f. Evidence .cache/agent-tool-output/cov-1224/gp199/. GP198
targeted RET 0x139b even though the scoped native boundary already
proved a register continuation at 0x147d. seed.log gives AX 4,
SS:SP 0174:09d0 and the saved 00a9 offset (CS 0110). The template
proves segment preservation only. Rebuild its authenticated entry
from the raw caller, require a unique live route through the guards
and consume native row effects. Keep resource failure precedence.
An unreachable helper exit no longer falls back to the full scope.
A missing guard proof leaves the boot path unproven.

Focused pytest tests/ir/test_raw_boot_call_prefix.py -k guarded_register
on the old installation failed the valid case. Intermediate controls
exposed false positives on subtraction underflow and an unauthenticated
limit. The final five cases also check a high limit, a different jump
register and live byte mutation. 225 source tests plus 14 helper tests
passed. Native 239 passed in 39.73s. Installed five passed in 10.61s.
architecture-check-fast passed. lint-iteration exit 2 on existing
findings, scoped ty exit 1, 475 unchanged diagnostics. No broad gate.

GP196 prefixed command on verified native build (pre.json) exit 1,
54.00s. Rows 14 to 19 prove three visits to 0x11a6 and the helper
head. Counts 58/58/58/58/0 and 21/21/21/21/0 respectively. At row
20 the 0x1225 return census refuses call_boundary_unproven at
0x11c8 in block 0x11bf, 534/534/534/533/1 at 113817 shared. The
conditional fallback revisits 0x129a and runs out of shared work at
0x1398, 129161/128000, with deadline expired at probe exit.

.cache/gp199-dos conditional full_program 255/255 in 157.85s. Both
generated functions byte-identical to GP198 with three scalar calls.
dispatch 16/16 matched in 8.52s. Return 254, store 2 and branch 1
all behavior_failed. .cache/gp199f-dos strict decompile_failed in
72.43s with call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suite commands exit 1.
No new accepted case or claim of faster elapsed time.

Installed master with-prefix.json exit 1 in 51.10s confirms identical
counts through row 20. The fallback reached 0x129a with the deadline
expired at probe exit. Use the first refusal for reproduction.

21:46:14 to 22:07:51 CET, 21m37s wall including build and replay waits.

### GP198 Transfer single-use terminal selections, 1 January 2027

9f4311e65. Evidence .cache/agent-tool-output/cov-1224/gp198/. The
GP197 prefixed probe paid a second row-graph copy after a detached
canonical cache hit. check.log and trial.log show selection work for
0x146e falling from 2252 to 81. Request provenance on one-shot
terminal fetches. Transfer the selected subset or sliced prefix only
from an authenticated fresh clone after source revalidation. Keep
the ordinary copy for borrowed rows and retained inventory. No
consumer memo or sibling projection can see the transferred graph.

test_one_shot_terminal_clone_avoids_second_graph_copy failed on
the owned case before, with its borrowed control passing. 34 passed
after. Expanded source 179 passed in 27.80s, Cython 179 in 29.24s.
lint-iteration exit 2 on two existing PEP 695 findings. ty exit 1,
67 unchanged diagnostics. No broad quality gate.

Installed GP196 commands with the GP141f EXE and receipt. edge.json
proved in 45.50s (exit 0), 18603 local, 105748 shared versus 124940,
5260 raw, normalized, classified and materialized, zero failures.
with-prefix.json exit 1 in 46.28s. First 15 rows preserve facts and
outcomes. Index 15 now refuses callsite_unreachable at 107648/128000
without a deadline or work refusal. No budget changed. These runs
overlapped DOS verification and establish lower work, not wall speed.

Repeat GP138 near-call probe. near.json exit 4 in 3.82s. 0x11a6 to
0x146e matches 17 STACK_PROBE bytes. Boundary missing and no proved
SP delta. Distinguish the guarded indirect continuation from the RET
at 0x139b. Segment preservation alone cannot certify a return.

.cache/gp198-dos conditional full_program 255/255 in 130.82s. Both
generated functions byte-identical to GP196 with all three scalar
calls. dispatch 16/16 in 5.05s. Return 254, store 2 and branch 1
each behavior_failed. .cache/gp198f-dos strict decompile_failed in
61.40s with call_preservation_unproved and
terminal_jump_selector_window_unproved. Both suites exit 1. No
new unconditional acceptance.

21:38:55 to 21:45:56 CET, 7m01s wall including build and replay waits.

### GP197 Distinguish incoming calls from shared return coordinates, 1 January 2027

41ee22b54. Evidence .cache/agent-tool-output/cov-1224/gp197/. Repeat
GP196 with --boot-return --boot-with-prefix. The two 0x139b targets
belong to different entries. sizes.log records _child_return_sites
selecting the sole reachable RET for 0x146e. The new caller_edge from
the seeded chain is (0x11a0, 0x11a6) at index 15, while index 5 has
(0x1226, 0x129a) for 0x12d8. Do not reuse a proof by return address.
Installed with-prefix.json exit 1 in 35.89s. All 16 rows match GP196
after removing elapsed time and the added coordinates. No deadline
expiry. First exhaustion still feasibility_accounting at 129011/128000.

Two nested cases red before the change. 189 passed on source in 36.57s
and 189 on Cython in 27.99s, including deadline and work diagnostics.
Scoped lint-iteration exit 2 on existing issues. ty exit 1 with 475
diagnostics identical after normalizing locations. No new DOS round
trip or acceptance claim for this diagnostic change. GP196 gates stand.

Diagnostic-only source counter cost.log attributes 25912 units to
native block selection and 24121 to path feasibility. Next measure
per-request selection, retention and consumer copies for sibling
prefixes before choosing an optimization. Preserve independent native
binding and all work limits.

21:27:20 to 21:38:26 CET, 11m06s wall including build and replay waits.

### GP196 Prove GP149 managed intake at 0x12b3, 1 January 2027

439371927. Evidence .cache/agent-tool-output/cov-1224/gp196/. Baseline
probe.log showed unordered optional feasibility spent 2926 units and
excluded nothing. The complete chained return at 0x1630 already excluded
eight edges under the identical transported seed (scope.log). In edges.log
both raw and projected control give 19 live blocks, 1580 rows and one
return. Authenticate the projection at the original crossing, checking
parent, services, register state, direction and memory. Only use cuts
on an identical closed graph with every remaining block able to reach
the sole return. Otherwise keep the ordinary indirect analysis. Charge
the graph walks and simulate the remaining effects. No budget changes.

trial.json first closed all 5260 facts but repeated the same domain
during completeness replay (twice2.log). Managed raw boot intake now
requests immediate checked admission of the fresh derivation within
the same traversal. Completeness still checks live channels and a
new traversal replays. Standalone raw construction keeps its default.

Run nice -n10 .venv/bin/python -BP -m tools.dev.repro_entry_projection
with the GP141f DENSW.EXE and kvikdos-launch.json receipt, followed by
0x11a0 --boot-call 0x12b3 --boot-managed. Source admit.json proved
in 32.76s. Installed edge.json proved in 37.08s, exit 0, local
19778/20000 and shared 124940/128000. 5260 raw, normalized, classified
and materialized, zero failures. No deadline expiry. This closes the
GP149 managed probe only.

Replace --boot-managed with --boot-return --boot-with-prefix for the
next failing check. with-prefix.json exit 1 in 33.25s. 0x11a6 succeeds
at 125231 shared. Index 15 reports function 0x146e, callsite 0x139b,
feasibility_accounting at 129011/128000. Check the retained dependency
coordinates before interpreting that pair. Without --boot-with-prefix,
return.json is parent_unbound at 0x129a by construction.

Focused tests include test_indirect_return_cone_requires_closed_matching_control
and test_managed_boot_admission_checks_the_fresh_census_once (612 versus
305 units before). 172 passed on source in 82.19s, 172 native in 127.77s,
341 expanded native in 125.02s, 82 installed in 25.78s. Selections overlap.
Scoped lint-iteration exit 2 and ty exit 1 (623 diagnostics) unchanged
after normalization. No broad gate claim.

GP191 suite commands with gp196-dos and gp196f-dos. Conditional
full_program 255/255 in 106.57s, both bodies identical to GP195,
three scalar dispatch calls retained. Dispatch 16/16 in 5.26s. Return
254, store 2 and branch 1 each behavior_failed. Strict decompile_failed
in 55.31s. Both suite exits 1. No new accepted cell.

20:58:36 to 21:25:55 CET, 27m19s wall including build and replay waits.

### GP195 Transfer a complete fresh native inventory, 1 January 2027

d95870876. In gp195/keys.log the terminal 0x1630 and scoped 0x12b3
requests each selected 86 blocks of 0x14a6, 5262 rows and no truncated
prefixes. The second request cost 5520 units. A canonical warm fetch
already yields a detached clone. When an exact whole scoped selection
needs no retained projection, index that clone, verify source currency
and membership, then transfer it once. Never publish the same graph
as a private projection or a memo. Keep the normal copy for borrowed
rows, terminal prefixes, partial inventories and retained projections.
No sharing with the terminal caller. All fetched bytes stay protected.

Evidence .cache/agent-tool-output/cov-1224/gp195/. The new two-block
test in tests/ir/test_native_prefix_copy.py failed at 46 units against
a ceiling of 4. It now passes including mutation isolation. A borrowed
complete inventory still detaches. 133 source passed in 36.57s, 133
native in 28.07s, 340 adjacent in 97.57s and 53 installed in 9.69s.
Scoped lint-iteration exit 2 and ty exit 1 (542 diagnostics) unchanged
after normalization. No broad gates.

Repeat GP192 managed probe. Installed edge.json exit 1 in 40.38s
without deadline expiry. Simulation at 0x12b3 starts at 4744 versus
10092 local. First excess 20068/20000, shared 125230/128000. 5214 raw,
normalized and classified, 5213 materialized, one failure. The installed
budget_site is null. Source stop.log timed out early. stop2.log reproduces
the same first excess and shows 0x14a6 simulation starting at 17184
with all 86 blocks, returning at block 0x1525 (118 rows). It does not
identify a specific triggering instruction. Both source runs crossed
the request deadline. Installed 0x1254 unreachable, then 0x12cd shared
work exhaustion. Final shared 128925.

GP191 DOS commands using gp195-dos and gp195f-dos. Conditional
full_program 255/255 in 106.04s, dispatch 16/16 in 5.22s. Both bodies
identical to GP194, all three scalar calls retained. Return 254, store 2
and branch 1 detected as behavior_failed. Strict decompile_failed in
69.93s. Both suite exits 1. No new accepted cell.

20:37:13 to 20:57:14 CET, 20m01s wall including build and replay waits.

### GP194 Carry immutable whole-block comparisons, 1 January 2027

374734949. The GP193 source run in gp194/dups.log encountered 32
repeated identity pairs covering 2040 rows at 0x12b3. After GP193
authenticates a scoped byte selection again, consult the exact native
and artifact block identities pinned by its context. Carry only owned
successful whole comparisons over stable terms. Lists, unsupported
leaves, changed comparison owners, cutoffs and nonmatching pairs
grant no handoff. Keep path state, every effect and the row census
local. The ownership and block scan costs are charged.

Evidence .cache/agent-tool-output/cov-1224/gp194/. The test now gives
each context a private verdict dictionary. It failed on the missing
whole pair before the repair. Check tests/ir/test_callee_local_feasibility.py
and test_native_binding_comparison_cost.py for controls. 99 source
passed in 35.33s, 99 native in 27.57s, 340 adjacent in 103.62s,
44 installed in 6.45s. lint-iteration and ty still report baseline
debt, no normalized additions. No broad gates.

Repeat GP192 managed probe. Source trial timed out at 0x12a2. Installed
edge.json exited 1 in 34.13s without deadline expiry. 0x12a2 census
now needs 15449 local and 79344 shared with all 3482 facts closed.
At 0x12b3 the first excess is local 20001, shared 126362, inside
0x14a6 block 0x14b3 instruction 0x14c6 row 71. Raw 3665, normalized
3664, classified 3664, materialized 3663, failures 1. Then 0x1254
callsite_unreachable and 0x12cd shared exhaustion in native_import.
Final shared 130057. Separate source diagnostic live.log found all
86 blocks live under the scoped indirect CFG projection. Its extra
projection check is diagnostic only and that run timed out.

Repeat GP191 DOS commands with gp194-dos and gp194f-dos. Conditional
full_program 255/255 in 111.16s. Both bodies identical to GP193,
all three scalar dispatch calls present. Dispatch 16/16 in 5.22s,
return 254, store 2 and branch 1 each behavior_failed. Strict
decompile_failed in 56.38s. Both exits 1. No new accepted cell.

20:19:43 to 20:36:54 CET, 17m11s wall including build and replay waits.

### GP193 Recheck exact scoped callee byte selections, 1 January 2027

83937a707. GP192 reached 0x166e. In GP193 auth.log, the 0x129f and
0x12a2 censuses both import the same 28 blocks of 0x12d8 under the
same raw boot, image, artifact and boundary. Extend the traversal's
existing callee byte record to a fresh scoped selection only when
the raw source key is available. Charge and recheck that key against
current bytes, producers and configuration. Require exact membership,
artifact identity and the same root. Copy the map of frozen rows and
restore all fetched spans and bytes. No cross-census scratch cache,
prefix extension, branch verdict, callee simulation or call proof is
transferred. Every call still obtains its current scope first.

Evidence .cache/agent-tool-output/cov-1224/gp193/. The new scoped
callee test in tests/ir/test_callee_local_feasibility.py failed on
repeated row identity before this change. Controls cover a changed
root, source refusal, map mutation and selection shrink/growth. 75
source passed in 26.21s, 75 native in 38.11s, 340 adjacent native in
131.68s, 50 installed in 12.15s. Existing lint-iteration exit 2 and
ty exit 1 (475 diagnostics), normalized differences zero. No full gates.

Repeat GP192 managed 0x11a0 --boot-call 0x12b3 --boot-managed.
trial.json and installed edge.json agree on the first work stop.
Simulation starts at 9998 local units versus 11847. In 0x1634 block
0x1690, instruction 0x1692 row 76, local 20001/20000, shared
127268/128000, 3049 raw, normalized and classified, 3048 materialized,
one failure. Later 0x1254 exceeds shared during feasibility accounting,
final shared 129929. Both exit 1. Source 44.17s, installed 51.38s
also sets the request deadline flag, no individual census deadline row.

Repeat GP191 suite commands using gp193-dos and gp193f-dos. Conditional
full_program 255/255 in 151.96s. Both bodies identical to GP192 and three
scalar dispatch calls retained. Dispatch matched 16/16 in 5.97s.
Return, store and branch mutations yield 254, 2 and 1, all behavior_failed.
Strict decompile_failed in 85.35s. Both suite exits 1. No new accepted cell.

19:57:02 to 20:19:21 CET, 22m19s wall including build and replay waits.

### GP192 Defer service-loop bits across a scalar write, 1 January 2027

77b761a24. A service loop may carry a proven branch and one
straight-line successor to the next gate. The scalar walk still
executes every access. An observed exit or service reset consumes
no bit state. Otherwise replay both in order, checking each edge
and resource stop before using the result. Unknown or mismatched
predecessors still refuse. No budget change. Preserve separate
census native copies and the leaf-only prefix proof. In the 0x129f
diagnostic, merely requesting service-free capture did not save work.

Evidence .cache/agent-tool-output/cov-1224/gp192/. The five-handle
indexed write failed the new ceiling at 2992 and passed at 2870 local
units with 297 raw, normalized, classified and materialized, zero
failures. Scoped lint-iteration and ty clean, 62 source in 9.26s,
340 native in 169.14s, 12 installed in 10.21s. No full gate claim.
With GP141f DENSW.EXE and its launch receipt, run python -m
tools.dev.repro_entry_projection EXE RECEIPT 0x1634 --boot-call
0x129f --boot-managed. Native isolated.json proved in 16.73s,
62615 to 62005 shared, 1927 facts at each stage, zero failures.
For GP149 use 0x11a0 --boot-call 0x12b3 --boot-managed. Installed
edge.json expired after 52.72s at callee_bytes 0x12a2. postdos.json
reached shared work exhaustion in 50.58s without deadline expiry.
First excess at 128007/128000 shared, 19913/20000 local, simulation
refusal site 0x1634 block 0x165d instruction 0x166e, budget_site null.
2517 raw, normalized and classified, 2515 materialized, two failures.
Final 128218 includes later accounting. Both managed runs exited 1.

Repeat GP191 suite commands with gp192-dos for conditional and
gp192f-dos for strict. Conditional full_program passed 255/255 in
173.14s. Both bodies identical to GP191, all three scalar calls
retained. Dispatch 16/16 in 6.67s. Return 254, store 2 and branch 1
each behavior_failed. Strict decompile_failed in 125.54s. Both suite
exits 1. No new accepted cell.

19:36:21 to 19:56:43 CET, 20m22s wall including build and replay waits.

### GP191 Trace guarded pass decisions, 1 January 2027

e55b661cd. Enable INERTIA_DEBUG_PASS_TIMES to collect a sibling
<worker-timing-path>.decisions.jsonl. Each returning guarded invocation
records its last gate, preflight action, timeout, restore, continuation
and accepted mutation delta as a boolean. Filtering before dispatch
produces no row. No semantic rules or fact counts changed.

Evidence under .cache/agent-tool-output/cov-1224/gp191/. Reuse worker
(one argv element per line, from the repository root) with the debug
variable set to an absolute timing path. GP190 partial and complete
0x1f60 receipts agree on validation. Explicitly disabling the three
structured simplification passes reproduced the one-line difference
(skip.diff). This does not establish what happened under load. The
installed conditional worker exited 5 with 97 decisions in normal/
(3 accepted, 94 returned at validation, no restores or timeouts).
Only the first of those three simplifiers accepted a change. The final
body matched the earlier instrumented run byte for byte.

pytest -q tests/postprocess/{test_postprocess_pass_run_dispatch,test_x86_16_postprocess_pass_transaction,test_x86_16_postprocess_runtime_config}.py
failed on the missing decision file before the repair. 25 passed on
source (9.69s), native (8.09s) and installed (10.77s). Scoped lint-iteration
exited 2 and ty reported 732 diagnostics. Normalized findings unchanged
from baseline. No broad gate claim.

Run python -m tools.compiler_toolchain.compiler_coverage_suite with
--manifest examples/compiler_coverage/second24.json --case dense_switch@msc51-small
and --out-dir .cache/gp191vf-dos/dense_switch-msc51-small for strict,
or substitute gp191v-dos and add --real16-declared-input
.cache/agent-tool-output/cov-1224/gp137/final/declared-densw.json.
Both exited 1. Conditional full_program 255/255 in 241.07s, both
bodies identical to GP190q, three scalar dispatch calls as in DENSW.C.
Dispatch matched 16/16 in 8.26s (check1/comparison.json). controls/run.py
detected return 254, store 2 and branch 1 as behavior_failed.
Strict decompile_failed in 93.52s with call_preservation_unproved
and terminal_jump_selector_window_unproved. No new accepted cell.

19:06:30 to 19:35:52 CET, 29m22s wall including build and replay waits.

### GP190 Defer one intermediate service-loop transfer, 1 January 2027

60da224a6. GP189 trace2.log contains repeated 54-row register-only
branches before a reset or a store. Record eligible blocks in the
existing service-body scan. After scalar execution proves an edge,
retain at most one pending bit transfer. Discard it only on a proved
reset or exit. Before propagating bits require a replay selecting the
same successor. Unknown and conflicting predecessors fail closed.
No deferred LOAD, STORE or CALL. Keep the actual scalar writes.

The five-handle control with a conditional indexed write dropped from
3191 to 2992 local units, 297 raw, normalized, classified and materialized
facts, no failures. Scoped lint and ty clean. 59 focused in 10.91s, 337
native in 363.58s and nine installed in 17.98s. No broad gate claim.
Single installed worker 0x129f proved in 32.14s, retaining 1927 facts
and reducing 63610 shared to 62615. Managed GP149 0x12b3 attempts hit
the deadline before that row at 89347 and 108704 shared. No speed claim.

DENSW msc51-small initial conditional, strict and second conditional
runs timed out. Both partial dispatch bodies matched each other and
differed from GP189 in one equivalent negated comparison. Partial
dispatch matched 16/16 under DOS. Under lower load with unchanged
budgets the conditional full_program matched 255/255 and both bodies
matched GP189 including three scalar calls. Dispatch 16/16. Return,
store and branch mutations produced 254, 2 and 1, all behavior_failed.
Strict retry decompile_failed. All suite exits 1. No new accepted cell.
Evidence .cache/agent-tool-output/cov-1224/gp190/ including body.diff,
partial/ and check1/, plus .cache/gp190{,f,r,q,rf}-dos/.

18:30:42 to 19:06:10 CET, 35m28s wall including build and replay waits.

### GP189 Consume terminal service-loop branch observations, 1 January 2027

b2821dabf. The isolated GP149 control repeated a 61-row known-bits
transfer five times per service loop after scalar execution. Use
the existing call-free terminal guard only when both successors
either exit or enter the service block. The next service projects
bits from its authenticated receipt. Require the identical block,
entry and output. Unknown decisions and interior transfers retain
the independent replay. Missing handles still refuse.

The five-handle test used 2052 units before and now fits 2000.
55 focused passed in 10.71s, 333 native in 158.76s and five installed
in 5.29s. Scoped lint and ty passed. No full gate claim. On one
installed worker 0x1634 --boot-call 0x129f --boot-managed proved in
17.01s. Five affected censuses each saved 305 units, reducing 65135
to 63610. Both 0x129f receipts retained 1927 raw, normalized,
classified and materialized facts with no failures.

Three GP149 managed 0x12b3 runs expired at callee_bytes for 0x12a2,
starting at 6069, 3326 and 6069 local units. No proof or end-to-end
speed claim. DENSW msc51-small conditional full_program DOS matched
255/255 and dispatch 16/16. Both generated bodies match GP188 including
three scalar calls. Return 254, store 2 and branch 1 each failed behavior
comparison. Strict decompile_failed. Both suite exits 1. No new cell.
Evidence .cache/agent-tool-output/cov-1224/gp189/ and .cache/gp189{,f}-dos/.

18:12:11 to 18:30:22 CET, 18m11s wall including build and replay waits.

### GP188 Reuse independent REP shape and native block evidence, 1 January 2027

bfb59a36d. Isolate GP149 with 0x1634 --boot-call 0x129f --boot-managed.
Source monitoring found 6024 simulation units for 1180 unique rows
inside 0x12d8. Both 0x1347 and 0x1350 already had whole native bindings
but repeated a 110 and 95 row shape walk. The read-only loop check now
retains the shape by pinned block and encoding within the census. A hit
also needs the current complete native pair. Keep decoding live bytes.
A prefix, cold shape or replacement still needs a row walk. Changed
bytes and changed native rows must refuse.

One red, four controls green before repair, then added the bytes control.
48 source in 24.04s, 299 native in 202.22s, ten installed in 14.89s.
Scoped lint and ty retain baseline findings. No broad gate claim.
Installed single-worker 0x129f proved in 12.00s. Work fell from 65545
to 65135, two visits each retaining 1927 raw, normalized, classified
and materialized facts with zero failures. No timing comparison to
instrumented runs. GP149 at 0x12b3 timed out twice before that row.
After DOS replay the same limits gave census_work_exceeded in simulation
at 128018 shared, 16794 local, no scalar budget site, 1495/1495/1495/1494/1.
The deadline also expired by final reporting. No new acceptance.

First conditional and strict attempts timed out. Conditional dispatch
alone matched 16/16. Retried with unchanged limits. DENSW msc51-small
conditional full_program 255/255, both bodies identical to GP187,
three scalar calls, dispatch 16/16. Return 254, store 2 and branch 1
mutations each behavior_failed. Strict decompile_failed. All suite exits 1.
Evidence .cache/agent-tool-output/cov-1224/gp188/ and .cache/gp188{,f,r,rf}-dos/.

17:38:26 to 18:11:49 CET, 33m23s wall including build and replay waits.

### GP187 Restrict optional CALL refinement by branch demand, 1 January 2027

d32b4413a. The GP185 profile showed 599 of the last 643 samples in
feasibility scratch. The old map selected ordinary calls anywhere in
a cone containing a CJMP. For owned control-only analysis, walk the
solver's predecessor map backwards from every conditional block.
Charge the visit and predecessor work. Outside that closure use the
existing conservative unknown CALL transfer. Keep whole blocks, loop
ancestors, exact cuts, observable hooks and unknown targets. Live CALL
authentication, fetched bytes and actual execution remain mandatory.

Five red controls before implementation. Added transitive reachability.
73 source passed in 12.73s, 301 native in 116.27s and six installed in
6.50s. Scoped lint and ty retained the existing findings. No full gates.
GP149 managed single-worker replay using installed modules now reached
simulation at 11847 local units before expiring at 13784 in 50.48s.
GP186 expired during callee_bytes. The repeated GP187 run reached a
work refusal before the deadline in 42.85s. For root 0x1226 at 0x12b3,
first excess was shared 128001/128000, local 16367/20000, crossing
0x129a into 0x12d8 at block and instruction 0x1370, row 28. Ledger
1495 raw, 1495 normalized, 1495 classified, 1494 materialized, one
failure. Final shared 128212 includes later accounting. Neither excess
predicts the cost to finish.

DENSW msc51-small conditional full_program DOS passed 255/255, both
generated bodies unchanged from GP186, three scalar calls. Dispatch
16/16, return 254, store 2 and branch 1 each behavior_failed. Both
suite exits 1. Strict still decompile_failed with no new acceptance.
Evidence .cache/agent-tool-output/cov-1224/gp187/{edge,again}.json
and .cache/gp187{,f}-dos/.

17:24:06 to 17:38:07 CET, 14m01s wall including build and replay waits.

### GP186 Reduce source graph interning work, 1 January 2027

b06046f8a. GP185's final 643 samples included 249 immutable captures
during register preservation. Retain each independent traversal. Use
one dictionary lookup per visited identity and a private postorder
marker instead of allocating tuples per edge. A shared leaf and its
equal clone cost seven probes before and four after, preserving IDs.
Scoped lint and ty passed. 108 source tests, 322 native and 108
installed passed. Discarded a mixed-backend attempt. With both verified
extensions loaded, one worker, warm 1537-record view, GC off, 22
alternating batches of 16, median paired CPU ratios were 0.976 for
capture and 0.980 for serialization. Each won 15/22 pairs.

No end-to-end win established. Managed GP149 expired at 0x12b3 in
callee_bytes for 0x129f at 12622 local, 124653 shared units in 50.64s.
DENSW conditional full_program matched 255/255 in DOS, dispatch 16/16.
Both generated bodies unchanged from GP185 including three scalar calls.
Return 254, store 2 and branch 1 mutations failed behavior comparison.
Strict decompile_failed. Both suite exits 1. No new acceptance.
See .cache/agent-tool-output/cov-1224/gp186/ and .cache/gp186{,f}-dos/.

17:10:04 to 17:23:53 CET, 13m49s wall including build and replay waits.

### GP185 Locate native census resource stops, 1 January 2027

3afe9695a. Invocation observations now retain the last phase entered,
local work at its start and the interior call address where applicable.
Only work or deadline refusals publish this evidence. Both first-stop
summaries consume the same record. No changes to budgets or proofs.

Five red tests, seven focused green in 3.93s, 240 native in 132.97s
and seven installed in 5.72s. Scoped lint and ty still fail with
unchanged diagnostics after normalizing line numbers (475 for ty).
No broad gate claim. GP149 managed replay expired before 0x12b3
at 112031 shared units. A second run reached 0x1226 → 0x12b3,
then expired with 124717/128000 shared and 12686/20000 local.
The last phase was callee_bytes for 0x12a2, starting at 12686.
This locates the check but cannot by itself assign the elapsed time.

DENSW msc51-small real DOS with declared input passed full_program
conditionally, 255/255. Both generated bodies match GP184 with three
scalar calls retained. Dispatch matched 16/16. Return, store and
branch mutations failed behavior comparison (254, 2, 1). Strict
decompilation still lacks call preservation and a terminal jump
selector window. Both suite exits 1. No new unconditional cell.
Evidence in .cache/agent-tool-output/cov-1224/gp185/ and
.cache/gp185{,f}-dos/.

Separate native sample stopped earlier, at feasibility_accounting
(7931 before charging, 9566 after). Among the final 643 stacks,
493 contained EntryDomainCallPreservation8616.preserved_registers_for.
469 of those traversed validated_projection_for and 288 contained
the scoped indirect projection. Do not attribute these counts to
the unprofiled 12686 stop.

16:50:03 to 17:09:43 CET, 19m40s wall including build and replay waits.

### GP184 Bind indirect views to exact raw facts, 1 January 2027

Two source GP149 traces expired before 0x12b3. A native sample
reached that site but expired after 3116 local units. In its last
2200 stacks the first retained frame came from source_graph_binding
1494 times. Of these, 868 included canonical source serialization
for entry-jump digest checks. These observations do not determine
the operation at the GP183 12686-unit stop.

abe5cc514. A fresh indirect view accepted an effective source after
a mirrored function refusal changed while its block copy stayed put.
Bind source_facts in place of the internal source_digest field.
Compare all canonical graph keys and separately compare the ordered
function refusals before and after projection callbacks. Keep native
bundle rebinding, selector proof replay and external entry-jump
digest contracts. The changed-refusal regression failed first.
Scoped lint and ty passed. Six source and six installed checks passed.
A disk-full interruption left the first native log empty. Rerunning
the native selection passed 155 tests. GP176, GP179 and GP184 frames
and pc logs are now gzip archives in their original directories.

On a six-block native indirect fixture with 1537 nodes, 20 alternating
pairs of 80 comparisons each gave a median paired CPU ratio of 0.5974
for the direct graph and refusal check versus the canonical digest
check. It was faster in 20/20 pairs. No worker speedup inferred.
Installed GP149 expired at 112031 shared units before 0x12b3, exit 1.
Last row 0x1630, 1580 facts at all four stages with zero failures.
DENSW msc51-small conditional full_program passed 255/255 with
three scalar calls and byte-identical C to GP183. All 16 dispatch
inputs matched. RET 254, STORE 2 and BRANCH 1 gave behavior_failed.
Strict decompile_failed with terminal_jump_selector_window_unproved
and call_preservation_unproved. Both CLI exits 1. No full gates or
new credit. See .cache/agent-tool-output/cov-1224/gp184/ (red, green,
native2, installed, measure.log, frames.gz, edge.json) and
.cache/gp184{,f}-dos/.

16:30:45 to 16:49:44 CET, 18m59s wall including build and replay waits.

### GP183 Bind materialized operands in the native key, 1 January 2027

The GP149 binary at 0x12d8 --boot-call 0x129a --boot-return made
46848 instruction key queries over 174 addresses in a source probe.
Capstone copies operands when first accessed. Editing a copied immediate
preserved the raw detail bytes and incorrectly reused a warm import.
The regression observed one import where two were required.

a66e31519. Snapshot both operand representations. Take the raw
header through the end of op_str in one copy using the installed
ctypes layout. Exclude the detail pointer, retain the full current
detail bytes and each exact x86 operand payload in order. Reject
foreign operands. Loader bytes, wrapper fields, graph, registry
and producer checks remain live. Do not cache mutable row identity.
Tests cover a changed immediate, raw opcode bytes, mnemonic, operand
text, raw detail, a foreign operand and the existing authority cases.

Scoped lint and ty passed on the changed module. Compiled selection
133 passed, then 138 passed installed with all extra controls.
On 90 real 0x12d8 rows, 20 alternating pairs of 80 passes over
each set measured a median CPU cost per instruction of 3201 ns
before and 2041 ns after. Median paired ratio 0.631, faster in 20/20
pairs. No whole-worker timing claim. Isolated 0x12d8 return_proved
in 9.53 s (exit 0). Final 0x139b row 1180 facts at all four stages
and zero failures. Managed GP149 expired at 0x12b3 after 12686
local units, 124717/128000 shared and no work exhaustion (exit 1).

DENSW msc51-small conditional full_program passed 255/255 with the
three scalar calls intact and both C files identical to GP182. All
16 dispatch inputs agreed. RET 254, STORE 2 and BRANCH 1 each gave
behavior_failed. Strict decompile_failed with call_preservation_unproved
and terminal_jump_selector_window_unproved. Both CLI exits 1.
No full gates or new acceptance credit. Evidence under
.cache/agent-tool-output/cov-1224/gp183/ (red2, trace.log, bench.py,
bench.log, installed, first.json, edge.json) and .cache/gp183{,f}-dos/.

16:18:00 to 16:30:25 CET, 12m25s wall including build and replay waits.

### GP182 Recheck actual reads at terminal conditional branches, 1 January 2027

The GP181 0x12d8 target spends 10271, 10865 and 11428 local units
at 0x138f, 0x1398 and 0x139b. In the final pass the independent
branch snapshots cost 810 units. Even after convergence a terminal
branch with one LOAD repeated the entire arithmetic block, including
77 instructions at 0x1362. A small stable branch charged 144 units
both ways before this change.

Keep actual instruction identities, spans and answers with the
current transfer only. Eligible blocks have a single terminal branch,
an inert repeat consult, no store or call, and a current owned pure
reader. Recheck each read against a private copy of entry memory,
charge each check and compare the ordered answers before sharing the
verdict. A changed value, missing read, observable hook or changed
ownership keeps ordinary replay. Withheld edges still require
independent replay. No memo crosses requests or fixed-point rounds.
Rebinding the new helpers initially left the optimization enabled.
Both source and native binding controls now require refusal.

2be620d13. Six targeted tests passed on source and installed Cython.
Expanded native selection 225 passed. Scoped lint has the same 19
findings as before the production changes. The ty counts remain 108
for feasibility and 475 for invocation. No full gates. Isolated 0x12d8
return_proved both times, 7.10 s before and 8.78 s after. Last
0x139b row 1180 raw, normalized, classified and materialized facts
each and zero failures. No time gain claimed.

Compare edge.json and installededge.json on GP149. Local work saved
148 each at 0x138f, 0x1398 and 0x139b, 111 at 0x1354, 92 at 0x1732
and 85 at 0x16a1. Shared cost before 0x12b3 fell 112763 to 112031.
Both managed runs expired at index 13. The installed run spent 3116
local units of the 15969 remaining, with zero facts at this incomplete
stage. No work exhaustion or semantic verdict at the pending CALL.

DENSW msc51-small conditional full_program returned 255/255. Both
generated C files matched GP181 exactly, including three scalar calls.
All 16 dispatch inputs matched and RET 254, STORE 2, BRANCH 1 each
gave behavior_failed. Strict decompile_failed with call_preservation_unproved
and terminal_jump_selector_window_unproved. Both suite exits 1.
No new credit. Evidence .cache/agent-tool-output/cov-1224/gp182/
and .cache/gp182{,f}-dos/.

15:56:10 to 16:17:42 CET, 21m32s wall including build and replay waits.

### GP181 Consume one sealed native return projection per leaf check, 1 January 2027

GP179 stacks showed both the coverage and exit-selection routes
through ScopedNativeReturnView8616.cfg_projection_for. A live selector
fixture and guarded alternatives reproduced two visits per leaf
closure. Reuse only within the check and only without nested call
preservations. Coverage captures the pre-callback surface, completes
native producers, authenticates the projection, checks reachable
edges and seals against detached facts. The first version accepted a
RET byte revoked during projection. Recheck every decoded block's
current bytes with the existing charged native census before sealing.
The same negative test now refuses both during and after mutation.

55d92366d. Five targeted source and installed checks passed. Native
selection 186 passed. Scoped lint passed, ty had the same 44 diagnostics
after line normalization. No full gates. The 0x1634 target at 0x129f
returned return_proved before and after (26.41 and 13.36 s, single
observations, no speed ratio inferred). Work grew 67108 to 67426.
For 0x14a6 at 0x12a2 return_proved in 40.47 s with 112763 shared
units used. The first GP149 run expired with 15237 remaining.

On installed master the GP149 run did enter 0x12b3. The deadline
expired at index 13, 12686 local units in 10.23 s and 125449/128000
shared, with all five fact counters zero at this unfinished stage.
Neither run exhausted work. The extra live-byte checks charged 388
units through 0x1630 and its subsequent settlement. There is no
evidence yet that 15237 suffices for the pending crossing.

DENSW msc51-small conditional full_program passed 255/255 with both
generated files identical to GP179 and three scalar calls. All 16
dispatch inputs agreed. RET 254, STORE 2 and BRANCH 1 gave
behavior_failed. Strict decompile_failed with call_preservation_unproved
and terminal_jump_selector_window_unproved. Both suite exits 1.
No new credit. See .cache/agent-tool-output/cov-1224/gp181/ including
red2, during, final, native, installed, first.json, after.json,
second.json, edge.json, installededge.json and .cache/gp181{,f}-dos/.

15:38:05 to 15:55:51 CET, 17m46s wall including build and replay waits.

### GP180 Observe the cost before a startup CALL, 1 January 2027

e644fca44. Run the GP149 input with 0x11a0 --boot-call 0x12b3
--boot-return --boot-with-prefix. Previously parent_unbound after
53.92 s listed 0x129a, 0x129f and 0x12a2 but the last row at 0x1630
only showed 104715 shared units. No row named the expired phase.
A split-scope experiment rechecked dependencies and reached 0x129f
without its required record after only 0x129a completed. Do not
count that as the cost of a prepared 0x12b3 crossing.

Read return.work_checkpoints in boot_call. Each attempted stage
reports cumulative elapsed seconds, shared units, limit, signed
remaining units and deadline state on the same traversal. Start
includes inherited charges. Prefix includes the native caller import
and preparation of previous calls. Parent includes descent and
authentication of this CALL. Finish includes any return or child
proof. An unattempted intermediate stage has no checkpoint.
The verdict is independent of these observations. Two tests failed
before the change. Scoped lint and ty passed, all 40 tool tests passed.

The new probe returned parent_unbound after 77.02 s, exit 1. Prefix
already expired at 76.08 s with 112375 of 128000 consumed. Parent and
finish both retained 15625. The 7660 units after the final census
are visible. No evidence yet of the work needed at 0x12b3.
On master 40 passed, same input returned parent_unbound in 61.51 s
with identical totals, prefix already expired at 61.02 s. Last
0x1630 row has 1580 facts at each stage and zero fact failures.
A separate source timing run stopped earlier while binding 0x12a2.
It spent 7.12 s descending at 0x129f and 9.46 s at 0x12a2.
These timings are diagnostic and host-dependent. Tool-only change,
no new DOS result, full gate or acceptance credit. The GP179 DOS
comparisons remain the most recent. Evidence under
.cache/agent-tool-output/cov-1224/gp180/ (isol.json, after.json,
master.json, timed.log, red2, green, installed).

15:28:00 to 15:37:45 CET, 9m45s wall including test and replay waits.

### GP179 Compare the canonical node table without rebuilding wrappers, 1 January 2027

The 0x129a automatic capture experiment declined on structural cost:
962 simulation units versus a lower bound of 973, before any ownership
or native rebinding costs. Source-only watch.py requested optional
capture for the isolated 0x1634 managed target at 0x129f. The instrumented
run did not prove the target. Leave automatic capture disabled.
In a separate native GP149 diagnostic, 420 of 5207 sampled stacks
had the frozen record generator as the first retained frame. That run
expired at 59097 shared units and cannot establish end-to-end speed.

762f09eea. The exported frozen node wrappers were the very objects
used by graph equality. Forcing a write to one wrapper changed a seal
comparison (red in 8.20 s). Keep the encoder's detached immutable keys
in canonical order, materialize named records on read and compare and
hash the complete ordered keys directly. A forced edit to a reader's
wrapper no longer changes equality, hash or subsequent exports.
The records property keeps its shape. The internal dataclass field
changed from records to _record_keys, affecting generic asdict output.
No canonical wire format, refusal comparison or numeric budget changed.

Scoped lint and ty passed. Source 125 passed, verified Cython 234
passed, backend loader 10 passed. No full gates.
Twenty alternating pairs of twelve native captures each on the GP176
80-block fixture (only 22 unique nodes) took 1.8% less median paired
CPU time, 0.7% less with two comparisons. For the actual DENSW 0x1226
artifact, 55 blocks and 9847 records, verify every exported field
against the previous build, then time capture and two comparisons
against separately captured snapshots. Faster in 17/20 pairs with
median paired ratio 0.8144. This 18.6% reduction applies only to this
operation. No whole-program speedup inferred.

Installed 125 passed. Managed GP149 expired before a row for 0x12b3
at 112375/128000 shared units. Last row 0x1630 had 1580 facts at
each stage and zero fact failures. DENSW msc51-small conditional
full_program passed 255/255. Both C files matched GP178 exactly,
including three scalar calls. All 16 dispatch inputs agreed and
RET 254, STORE 2 and BRANCH 1 each gave behavior_failed. Strict
decompile_failed with terminal_jump_selector_window_unproved and
call_preservation_unproved. Both suite exits 1. No new credit.
See .cache/agent-tool-output/cov-1224/gp179/ (b.log, profile.json,
frames, direct.py, direct.log, edge.json) and .cache/gp179{,f}-dos/.

15:07:33 to 15:27:42 CET, 20m09s wall including build and test waits.

### GP178 Recheck a tail resize with an earlier version query, 1 January 2027

The joined MZ now has a native KvikDOS variant with its required
PSP at 0x100 and a loader grant covering the arena. At 0x1107 it
queries the DOS version. At 0x111a it shrinks the block to 0x40
paragraphs. The first census proved both services and still failed
the enrollment assertion in 6.20 s. The second mandatory call
must see the same state under extension as on a fresh traversal.

Allow explicit version and tail-resize pools. Bind the resize effect,
current metadata, response and write owners. Match full typed receipts
on every replay, including the architectural frame, register inputs,
carry and complete MCB images. Reject DOSBox split-chain evidence.
The fixture checks the initial and final MCB images and mutates
each independently, then covers changed AX, carry, frame and foreign
staged writes. Each mutation disables reuse. The ordinary traversal
remains available. Compare call state, memory, edges and ordered
receipts, with the same forced high savings advice as GP177.
This does not enable automatic startup pools or measure a speedup.

dadc7c51d. Source 15 passed (41.61 s), installed 15 passed
(20.33 s). The combined build/test job terminated with exit 143.
The complete compiled selection reran separately, 366 passed with
one warning (279.69 s). The scoped lint and ty outputs match GP177
after line normalization, 19 findings and 475 diagnostics respectively.
No full gates. The GP149 automatic request still expired after the
0x1630 census, 104715/128000 shared units (exit 1, census_missing).
The last row has 1580 raw, normalized, classified and materialized
facts each with zero fact failures. No work exhaustion recorded.

DENSW on msc51-small passed conditional full_program, 255/255.
Generated helper and caller were byte-identical to GP177 with all
three scalar calls. All 16 dispatch inputs matched. RET 254,
STORE 2 and BRANCH 1 gave behavior_failed. Strict decompile_failed,
terminal_jump_selector_window_unproved and call_preservation_unproved.
Both CLI exits were 1. No new acceptance. Evidence under
.cache/agent-tool-output/cov-1224/gp178/ and .cache/gp178{,f}-dos/.

14:43:04 to 15:07:11 CET, 24m07s wall including build and test waits.

### GP177 Recheck version-service receipts at a raw boot cut, 1 January 2027

A joined MZ with two INT 21h version queries before a direct CALL
proved both crossings but had no retained prefix. After enabling
capture it still did not extend. The fixture needs the same native
source key through both requests. An unresolved relative jump in the
suffix independently refused with incomplete_cfg. Keep this as a
negative control and exercise consecutive calls for the positive.

Only explicit raw version-service requests opt in here. Retain the
native projection for the next exact source check. Require each
feasibility pass to reproduce the entire ordered sequence, unique sites,
frames and relation evidence under current service owners. Check
the native CALL rows, original cut state, code footprint and ledgers.
Move only one freshly validated sequence on success. Changed receipts,
frame, write count or memory overlay disable reuse. Changed code or
service answers also refuse the ordinary proof. The eight cases compare
against fresh traversal outcomes, including register state, memory,
infeasible edges and service evidence. High savings advice exercises
the positive path on a tiny fixture. This is not a speed measurement.

Code c687cb3f6. Eight regressions passed on source (8.40 s) and
after installation (11.30 s). The compiled selection passed 312
tests in 186.05 s. The first Cython build rejected a generator inside
a cpdef. A typed helper with a plain loop compiled. Scoped lint still
reports 19 baseline findings and ty reports 475 diagnostics. No full gates.

The GP149 managed path uses automatic startup declarations. Its first
call consumes version and resize. The later ones also consume vector
and device information. They remain outside this optimization.
First replay expired at 0x12a2 after 80116 shared units. Its last row
recorded 1849 raw, normalized, classified and materialized facts each
and zero fact failures. The census itself exceeded its deadline.
The unchanged rerun completed through 0x1630, then expired before
recording 0x12b3. It spent 112375/128000 shared units. Both probes
returned census_missing (exit 1), with no recorded work exhaustion.

DENSW dense_switch@msc51-small conditional full_program returned
255/255. All 16 dispatch comparisons matched, RET 254, STORE 2 and
BRANCH 1 each gave behavior_failed. Both generated C files matched
GP176r byte for byte. All three scalar dispatch calls survived.
Strict decompile_failed with terminal_jump_selector_window_unproved
and call_preservation_unproved. Both suite invocations exited 1.
No unconditional credit or DENSW performance claim.
Evidence .cache/agent-tool-output/cov-1224/gp177/ and .cache/gp177{,f}-dos/.

14:11:03 to 14:42:43 CET, 31m40s wall including compilation and test waits.

### GP176 Native graph capture and malformed enum evidence, 1 January 2027

The GP149 source observation expired before 0x12a2. Earlier 0x129a
and 0x129f captures were disabled and already contained 2 and 10
service consumptions. Raw boot construction does not opt into optional
capture. Enabling capture alone cannot satisfy the service-free contract.
Keep the service receipts and existing eligibility rules.

Native CPU sampling of the managed command (5060 stacks in frames)
attributed 562 first IR frames to the source graph enum reader.
A same-type undeclared MemSpace object with the same name and wire
value passed canonicalization. Bind the public string atom to the
actual declared member and verify the live payload on every read.
Neither graph nor caller identity is cached. Both canonical serialization
and immutable native evidence now refuse the lookalike.

The regression failed before the change and passed after it. Scoped
lint and ty passed. Final source and verified Cython each passed the
same 144 tests. An earlier broad 371-test run used interpreted source.
Use tools/dev/build_cython_source_graph.py and explicitly select
INERTIA_SOURCE_GRAPH_BACKEND=cython to verify the active extension.
The ordinary in-tree extension alone did not select that backend.

Final paired CPU measurement used 20 alternating pairs of 12 captures
of 80 rich blocks, baseline e3ec4cf8e4d6c2b5ceec vs 745e32ea121d40de51b7
with equal detached content. Median paired ratio 0.9565 (finalpair).
This is a microbenchmark only. Installed native 144 passed in 9.65 s.
The installed GP149 managed run still expired after 0x12a2 (50.55 s,
88056 shared units, census_missing). No end-to-end speed claim.
First conditional DOS run timed out. The unchanged retry matched
255/255, helper 16/16, RET 254, STORE 2 and BRANCH 1 all detected.
Both generated functions were byte identical to GP175 with three scalar
calls. Suite rc=1 even for the conditional pass. Strict rc=1 remains
decompile_failed with terminal_jump_selector_window_unproved and
call_preservation_unproved. No strict function, cell or full gate claimed.
Evidence .cache/agent-tool-output/cov-1224/gp176 and .cache/gp176{,f,r}-dos.
Observed 13:46:43 to 14:10:34 CET (23m51s including waits and overlapping tests).

### GP175 Early spill demand and independent receipt validation, 1 January 2027

GP174 reached the unindexed 0x12a2 by failing a downstream census
then repeating the same prefix. The GP149 managed worker can ask for
a return earlier if a mandatory direct call lacks an exact boundary
and the first decoded instruction saves a word in a fixed DS slot.
The predicate shares the discovery operand check. It supplies neither
a return nor a callee boundary. POP followed by HLT still lacks a
record, and register, indirect and operand-size controls stay refused.

Before retaining the first spill receipt, earlier scheduling alone
reached the 0x12a2 census at 85358 shared units instead of 104035.
The 0x1630 census succeeded at 104715 but the subsequent 0x12b3
attempt exhausted shared work. Retain the first candidate by exact
invocation and decoded call identity inside the traversal. Its scoped
consumer still requires a separately charged rediscovery, validated
seed, native bundle and projection. Mutated terminal bytes refuse.

2ca149d24 passed 216 native tests in 122.81 s and 19 focused tests
before and after installation. Scoped lint-iteration clean. Standalone
ty reports 148 findings across the four modules, all in the existing
preservation collector. No full quality or pipeline gate claimed.
The combined source replay lost its output when /home filled. Verified
and compressed two closed profiling logs (gp121/frames.gz and
gp123/frames.gz). Only the installed runs below count for this replay.

GP173 direct probe on GP141f DENSW.EXE returned the 0x1630 record in
50.38 s at 112375/128000. The first managed attempt reached 0x12b3
without a duplicate caller census but hit its deadline there (9566
local, 121941 shared). Conditional full_program DOS matched 255/255.
RET 254, STORE 2, BRANCH 1 all failed comparison as expected. All 16
helper inputs matched. Helper and caller unchanged from GP174.
The isolated retry reached 112375 shared and expired before the
0x12b3 census (67.64 s elapsed). No managed success. Both suites
exited 1, strict decompile_failed, terminal_jump_selector_window_unproved
and call_preservation_unproved. No new function or strict acceptance.
Evidence .cache/agent-tool-output/cov-1224/gp175 and .cache/gp175{,f}-dos.
Observed 13:27:53 to 13:46:13 CET (18m20s including waits).

### GP174 Sparse write checks across the fetched code range, 1 January 2027

GP149 managed DENSW stopped prefix selection after 0x129a and 0x129f.
The exact boundary lookup at 0x12a2 missed at shared work 67978. The
subsequent caller census exhausted 20154/20000 inside 0x1634 before
reaching the next CALL. Three write checks used 218, 227 and 256 fetched
spans against only 54, 54 and 56 written bytes. The combined written
envelope covered the code despite separate writes on either side.

For small canonical ledgers with a validated envelope and no extra caller
range, charge each known and unknown byte against the tracked fetch
bounds. Any interior key still goes through exact interval membership.
The 200-span regression previously spent 638 units. Controls exercise a
protected byte in each ledger, an interior hole and exhaustion during the
second walk. No limits or speculative call selection changed.

Installed 9323f73d5, 251 native tests in 95.32 s and 42 focused
tests after installation. Scoped lint-iteration exited 2 with the same
19 findings, standalone ty reports 475 diagnostics in the domain module.
No full pipeline or quality gate claimed. GP149 now reaches 0x12a2 in
31.77 s, call_boundary_unproven, 18688/20000 local and 85796 shared,
3482/3482/3482/3481/1. The demand retry proves 0x12a2 (18239 local)
then 0x1630 (11697 local, 123392 shared, 1580/1580/1580/1580/0).
A separate final observation read 128369/128000 after the last census.
The shared_work report in b8af48b35 covers those later charges. Both
empty-history controls failed before the change. All 40 probe tests
passed after it, including live managed cases. Scoped probe lint and
standalone probe ty passed.

Conditional full_program DOS matched 255/255 and detected RET 254,
STORE 2 and BRANCH 1. Helper 16/16, generated caller and helper identical
to GP173 including three scalar calls.
Both suites exited 1. Strict decompile_failed remains blocked by
terminal_jump_selector_window_unproved and call_preservation_unproved.
No function or strict cell acceptance. Evidence in
.cache/agent-tool-output/cov-1224/gp174 and .cache/gp174{,f}-dos.
Two live b8af48b35 probe runs under the same limits expired earlier
at 111695 and 120224 units. Both reported zero work excess and a true
census_deadline_expired. The latter attempt expired inside 0x1630.
The 128369 result comes from observed.log on 9323f73d5.
Observed 13:08:04 to 13:27:27 CET (19m23s including overlapping build,
test and replay waits).

### GP173 Consume a caller-bound spill return, 1 January 2027

GP172 proved a return but the call preservation collector reported
entry_domain_call_callee_unresolved. The retained route required a raw
RET. Demanding fresh discovery again at this point also exhausted shared
work (122645 to 128001/128000). Use the same GP148 input as GP172,
then check real16_boot_return._record(project, link, domain, resolver)
in that traversal. The ordinary --boot-return status alone stops early.

Bind the exact parent and decoded CALL to the retained spill candidate.
Revalidate the projected return, underlying bytes, seed and scope through
the existing scoped view before asking for closure. The raw JMP and the
universal route stay unchanged. The two small fixtures went from missing
records to complete records. Repeated work dropped from 1276 and 3396
units respectively to zero. Mutated terminal bytes must still refuse in
the same traversal.

Installed ce7fe8e8b returned a complete record in 51.89 s with
boot_return_record_8616(project, source, body, boundary, site, prior)
in place of the GP148 manual descent. Its closure retains the 0x1630
domain with shared work still 122645/128000. GP149 remains census_missing
(20154/20000, 88132 shared at 0x12b3, 3049/3049/3049/3048/1).
Conditional full_program matched 255/255. RET 254, STORE 2 and BRANCH 1
all failed comparison. The helper matched 16/16 and both functions
remained byte identical to GP172, including the three scalar calls.
9f4136022 narrows the discovery type and declares the closure result.
The same record probe passed in 46.85 s with unchanged work. Scoped
lint-iteration was clean. Standalone ty still reports 148 findings in
entry_domain_call_preservation.py. Both native cohorts passed 207 selected
tests plus 10 installed spill tests (one dependency warning).
No full quality or pipeline gate is claimed. Evidence in
.cache/agent-tool-output/cov-1224/gp173/{,typed/} and .cache/gp173*-dos.
The final DOS rerun reproduced both conditional results and controls.
Both suite modes exited 1. Strict decompile_failed still reports
terminal_jump_selector_window_unproved and call_preservation_unproved.
No strict function or cell acceptance. Observed 12:38:59 to 13:07:39
CET (28m40s including build, test and replay waits, some overlapping).

### GP172 Scoped replay of a saved return address, 1 January 2027

Use the GP148 probe on GP141f DENSW.EXE and its launch receipt with
`0x14a6 --boot-call 0x12a2 --boot-return --boot-with-prefix`.
The GP171 baseline exhausted the local budget at 0x1630 (20120/20000,
115748/128000 shared). The feasibility pass alone charged 13077 units
before the path replay. The loop regression also failed its work bound.

After complete native binding, only a matching conditional return in the
authenticated callee can use single-path replay. Charge the initial block
scan and every transition, rebind rows on revisits and require a proven
successor. Refuse unknown conditions, calls and off-graph transfers.
Publish exclusions only after reaching the terminal within budget, removing
every edge ever taken, including both outcomes of a terminating loop.
Other sites retain the joined analysis. Limits are unchanged.

Installed master 756be281e proved the return in 47.21 s on the original
input. At 0x1630 the census used 11697/20000 local and 107325/128000 shared,
with raw/normalized/classified/materialized/failure 1580/1580/1580/1580/0.
Ten focused tests passed in source and on installed Cython. The broader
native selection passed 487 tests in 209.83 s with one dependency warning.
Scoped lint-iteration exited 2 with the same 19 pre-existing findings.
No full quality or pipeline gate is claimed.

GP149 still returns census_missing at 0x12b3 (20154 local, 88132
shared, 3049/3049/3049/3048/1, later 128003 shared). Check the
preservation record for 0x12a2 before expanding automatic demand.
The conditional full_program DOS round trip matched 255/255.
All three mutations failed comparison as expected (RET 254, STORE 2,
BRANCH 1). The helper matched all 16 inputs. Generated helper and
caller bytes match GP171, retaining all three scalar calls.
Strict rc=1 decompile_failed, terminal_jump_selector_window_unproved
and call_preservation_unproved. No new function or cell acceptance.
Evidence in .cache/agent-tool-output/cov-1224/gp172 and .cache/gp172{,f}-dos.
Observed 12:14:55 to 12:38:28 CET (23m33s including builds and waits).

### GP171 Separate saved near returns from internal dispatch, 1 January 2027

Use GP163 with the GP141f DENSW image and launch receipt. GP170
identified the successor of the CALL. Recheck the transported IP
at SS:SP, the first direct POP, both store lanes in the census
write ledger, subsequent aliases and the final direct JMP after DS
restoration. Preserve exit SP. Same-value writes invalidate word
provenance even if discovery still recovers the same destination.

The frontend now retains a conditional exit assumption. It needs
the matching frame, direct word operand and terminal coordinates.
A raw block at 0x1627 also reaches the 0x1630 JMP. Follow only
proven partition suffixes to the canonical 0x162a block, then
recheck the tight inventory. The conditional edge supplies no
callee successor into the caller. The binary-only probe without
the invocation must continue to refuse.

The raw IR keeps the JMP and the pending marker. Only the existing
scoped indirect view after fresh discovery can consume a control-only
RET. The nested boot route requests its terminal census and requires
that projection before accepting it. All prior rows, including any
stack adjustment, remain intact. No insertions of SP arithmetic.

Fast checks in tests/ir/test_invocation_indirect_target.py and
tests/ir/test_scoped_indirect_target_view.py use -k
'spill_exit or image_spill or return_word or native_table_singleton'.
The initial tests failed independently on missing word provenance,
missing exit classification, a shared tail, scoped projection and
nested return selection. Negative cases include byte aliases via ES,
identical-value overwrites, missing frames, tampered targets,
different exit SP, raw operands and extra refusals.

c2093ce90. Source and installed focused runs passed 30 each in
27.77 and 24.14 s. Compiled regression coverage passed 444 in
220.64 s. Scoped lint passed. The explicit ty check covered the
boundary, discovery, scoped view and boot-return modules. Full
project gates were not run.

In .cache/agent-tool-output/cov-1224/gp171, suffix.log shows the
source observer reaching a bound caller, 86 callee blocks, DS
0x174 offset 0x106, exit SP 0x9dc and the 0x1630 -> 0x12a5 exit.
The installed GP167 frontend-only run still refuses in 3.27 s.
GP163 (proof.json) now reaches refused after binding the parent.
The 0x12a2 census closed at 19990 local, 87968 shared and
3482/3482/3482/3482/0. This run hit its deadline at 51.15 s.
GP149 (edge.json) took 50.13 s without a deadline and still hit
20154/20000 local at 0x12b3 and 128003/128000 shared at 0x12b7.

The concurrent retry (proof2.json) hit its deadline earlier at
0x12a2 after 14562 local units. The conditional DOS rebuild in
.cache/gp171-dos returned 255/255. The caller and dispatch helper
were byte-identical to GP169, including three scalar calls. All
16 helper inputs matched. RET, STORE and BRANCH controls produced
behavior_failed at 254, 2 and 1. Both suite commands exited 1.
Strict .cache/gp171f-dos still reported decompile_failed with
terminal_jump_selector_window_unproved and call_preservation_unproved.
No strict acceptance gain.

Use isolated.json as the current GP163 reproducer. After the suites
finished, the same installed command reached census index 12 in
41.41 s without a deadline. Function 0x14a6 at terminal 0x1630
reports census_work_exceeded at 20120/20000 local and 115748/128000
shared, with 0/0/0/0/0. This is the first refusal, not an estimate
of all remaining work. Trace charges before row classification,
starting with native selection and edge feasibility. Preserve both
limits and require fresh exit projection before acceptance.

### GP170 Discover the scoped DENSW return destination, 1 January 2027

The GP163 invocation at 0x12a2 now discovers the jump from block
0x162a at 0x1630 to 0x12a5. This is the actual near CALL successor.
Compiled replay retained 69 fetched instruction spans. It grants
no universal return, coverage or preservation. The independently
authenticated call binding exists but the scoped callee boundary
is still absent. Keep the native JMP pending until the invocation
can consume a return proof without following it into the caller.

Use tests/ir/test_invocation_indirect_target.py with -k
'image_spill or native_table_singleton'. In order, the failing
contracts and repairs were

1. The discovery manifest labelled the entire load image as code.
   POP wrote the saved IP bytes a5 01 at DS:0x106. Protect the
   root caller and each fetched block before transfer. Before
   sealing, check the accumulated write overlay against all fetched
   bytes and the decoded destination, including later instructions.
   Other chains retain the full image guard.
2. A synthesized opaque JMP before REPNE SCASB supplied 0x14c8
   as a false discovery. Follow a literal native split only with
   the same original unrefused successor and no control row.
3. Bind a single decoded repeat instruction and consume its entire
   typed comparison effect before leaving the internal self-edge.
   The first scan took nine iterations. Unknown operands refuse.
4. The copy loop at 0x1588 needed more than one visit. Allow
   invocation replay under the existing 64-step and census limits.
   The walk passed 0x1572 with DX = 18. BX reached 0x9de and DI
   reached 0x9ed before the last block. A zero-initialized wrapping
   counter control still exceeds the bounded walk and refuses.

9a94b09ab. Scoped lint and ty passed. 15 focused cases passed
in source and installed modes. The compiled run passed 347 tests
including declared-entry boundary and negative projection controls.
Full project gates were not run. In .cache/agent-tool-output/cov-1224/gp170
see before.log, first.log, compare.log, advance.log, loop.log and
direct.log. Reproduce the compiled discovery with GP163's image
and arguments, replacing -m tools.dev.repro_entry_projection with
gp170/direct.py under the same PYTHONPATH. This observer rechecks
the typed discovery from the parent at _descend exit. GP167's
frontend-only probe must still refuse without the invocation.

The compiled observer reached the full 0x12a2 caller census at
19990 local and 87968 shared, 3482/3482/3482/3482/0 in direct.json
(34.75 s including setup, no deadline). The installed standalone
GP163 runs under load hit the deadline at 11 and 12 censuses in
51.71 and 50.32 s respectively. Neither establishes acceptance.
GP149 also hit the deadline at 0x12b3. Keep the original budgets.

GP170 conditional full-program DOS comparison returned 255/255.
The caller retained its three scalar dispatch calls byte for byte.
The same original EXE produced one output difference from GP169
in the helper, !(arg_4 <= 11) in place of arg_4 > 11 (1f60.diff).
The cause of this rendering difference is unverified. The helper
matched all 16 inputs in 23.07 s. RET, STORE and BRANCH changes
returned 254, 2 and 1, all behavior_failed. Conditional suite exit
1. See .cache/gp170-dos, controls.log and check1/comparison.json.

Strict .cache/gp170f-dos exited 1, decompile_failed with
terminal_jump_selector_window_unproved and call_preservation_unproved.
No strict promotion. The next proof belongs at the scoped callee
boundary and near-return continuation view. A destination equal to
the caller's next PC is insufficient by itself. Recheck transport
of the saved return word and preserve the actual SP on exit.

### GP169 Keep the return word across read-only scans, 1 January 2027

a22623f85. A DS return spill survives decoded comparisons and
read-only string operations, register arithmetic, ES loads and
disjoint DS stores. Five added cases failed before the repair.
The extended fixture follows DENSW's scan and setup up to the
first DS replacement. Controls still reject arithmetic on memory,
ES writes, REP STOS and replacing DS. Focused tests passed 47
in source and installed modes, compiled coverage passed 230.
Scoped lint and ty passed. Full gates were not run.

Use GP167 with GP141f. The installed run still refuses 0x1630
(3.62 s including startup). GP163 took 25.60 s. The caller
0x12a2 reached 3482/3482/3482/3482/0 at 19990 local and 87968
shared. The scoped boundary remains absent. The observed call row
before the near call had DS = SS = ES = 0x174 and SP = 0x9ec.
That equality belongs to this invocation only. It cannot authorize
frontend-wide alias assumptions. Prove the caller-bound segment
restoration and constrain DX before SUB SP,DX at 0x1572, then
bound BX and DI stores including the last word at 0x162c.
Use .cache/agent-tool-output/cov-1224/gp169/direct.log,
quick.log (decoded path), installedquick.json and proof.json.

GP149 took 37.20 s and still exceeded work at 0x12b3 with
3049/3049/3049/3048/1, 20154 local and 88132 shared (edge.json).
The excess 154 measures the first refusal only. The two available
prior records cover 0x129a and 0x129f. The caller has branches
before the first record (split.log). Keep the linear shortcut
closed there and retain both limits.

The conditional GP169 DOS rebuild matched 255/255, with both
generated bodies identical to GP168 and all three scalar calls
intact. All 16 helper inputs matched. RET, STORE and BRANCH
mutations produced behavior_failed at 254, 2 and 1. Both suites
exited 1. Strict GP169f still reports decompile_failed with
terminal_jump_selector_window_unproved and call_preservation_unproved.
See .cache/gp169-dos, .cache/gp169f-dos and gp169/controls.log.

### GP168 Prove intact near return words in direct DS slots, 1 January 2027

The frontend now tracks a 16-bit POP from the intact entry return
slot to a fixed non-wrapping DS offset. A scoped indirect JMP through
the same slot can consume that proof only when all incoming paths
preserve the same word. A partial overwrite, possible alias, segment
change or unsupported operation invalidates the proof. The original
JMP remains visible. The MZ regression checks closure under a bound
caller and keeps the universal boundary pending.

Six positive cases failed before the repair. The compiled run passed
219 tests and the installed focused rerun passed 36. The former also
includes a GP167 baseline test correction. Check selector refusal
before callee analysis and exercise pending resolution separately
through the retained edge. No production selector check changed.

On GP141f DENSW the GP167 probe still refuses 0x1630 in 2.56 s.
The path from 0x14a6 has DS changes and indexed writes. The matching
offset 0x106 alone cannot establish identity. GP163 still reports
parent_unbound in 18.63 s with the 0x12a2 census complete at
19990/20000 local, 87968 shared and 3482/3482/3482/3482/0.
GP149 still reports census_missing in 32.01 s at 0x12b3 with
20154/20000 local, 88132 shared and 3049/3049/3049/3048/1.
Neither hit a deadline. See .cache/agent-tool-output/cov-1224/gp168/
for installedquick.json, writes.log, proof.json and edge.json.

In .cache/gp168-dos the conditional full-program run matched
255/255 (suite exit 1). Both generated bodies matched GP166r
byte for byte, including three scalar dispatch calls. All 16
helper inputs matched. RET, STORE and BRANCH mutations returned
254, 2 and 1 and each produced behavior_failed. See controls.log
and check1/comparison.json under gp168.

The strict .cache/gp168f-dos run exited 1 with decompile_failed,
terminal_jump_selector_window_unproved and call_preservation_unproved.
No strict acceptance gain. Full project gates were not run.

### GP167 Isolate native indirect return candidates, 1 January 2027

Use GP148's authenticated DENSW image and receipt with the remaining
arguments `0x14a6 --boot-call 0x12a2 --boot-continuation`.
This mode requires a unique indexed edge from the boot entry. It
uses the mapped instruction inventory and the actual near CALL
frame premise. Inspect `boot_call.continuation.records` and the
five counts. It does not execute the caller, close the callee or
authorize a transfer. No indirect candidate is a non-success.
Use GP163's full probe to test consumption separately.

In `.cache/agent-tool-output/cov-1224/gp167/quick.json` the
isolated run took 2.45 s including Python startup (0.19 s in the
probe). Block 0x162a, terminal 0x1630, 86 blocks and 128 edges,
1/1/1/0/1, near_return_continuation_memory_form_unproved.
The same refusal occurred after GP166's full caller binding.

The focused fixture uses a native CALL with a register POP and
indirect JMP as the positive neighbor. A matched DS memory spill
and indirect reload still refuse. The empty RET inventory, wrong
target, mixed modes and missing callsite cannot claim a proof.
Scoped lint and ty passed. 170 diagnostic, startup and continuation
tests passed. No changes to decompiler semantics or limits.

GP163 caller check in proof.json (28.16 s) still reports parent_unbound
after the 19990-unit successful census. GP149 in edge.json (39.75 s)
reports the same first exhaustion at index 11, 20154/20000 local,
88132 shared, 3049/3049/3049/3048/1. Neither hit a deadline. Fresh
DOS comparisons using retained gp166r-dos generated C matched
255/255 and 16/16 inputs. RET 254, STORE 2 and BRANCH 1 were all
detected. No fresh whole-cell run, full gates or strict promotion.

### GP166 Close the 0x12a2 caller census, 1 January 2027

142afd6d3. Repeat GP163 with the strict GP141f image and receipt.
In gp166/trace.log GP165 paid 200 rows to check the 0x1671
preheader for control and then repeated its known-bits transfer.
Keep the terminal choice only after a complete call-free scalar
transfer and consume it only for the identical block, entry and
exit. On missing evidence retain the existing independent walk.
Defer the writable self-edge scan until native LOOP discovery
misses. During component discovery, no vertex outside the forward
closure can lie on a return path. Stop the reverse walk there and
charge all inspected incoming edges. The full forward pass and
adjacency construction keep their original charges.

Compare source.json, second.json and third.json in
`.cache/agent-tool-output/cov-1224/gp166`. Guard reuse moves
the 0x12a2 failure to row 35 of 0x1698. Deferring the fallback
scan reaches row 129. Restricting the reverse walk closes the
census. Installed proof.json (27.24 s) agrees with third.json,
0x16a1 local 8011 with 1520/1520/1520/1520/0 and 0x12a2 local
19990/20000, shared 87968/128000, 3482/3482/3482/3482/0. No
deadline or exhaustion. The return probe still exits 1 parent_unbound.

The diagnostic direct.log shows a successful invocation and missing
scoped bounds at 0x14a6. The frame premise exists, with 86 blocks
and 128 edges. At block 0x162a the terminal 0x1630 refuses with
near_return_continuation_memory_form_unproved, 1/1/1/0/1. Keep the
indirect edge until the transported return word, all intervening
effects and the matching memory read are proven. GP149 edge.json
(33.18 s) separately fails at 0x12b3, local 20154, shared 88132,
3049/3049/3049/3048/1, no scalar budget site or deadline.

The small JCXZ case replayed twice before and never after. Keep
the unknown-bypass and changed-input controls. The self-edge test
failed on two redundant store-search rows. The graph tests retain
construction and both walk charges, including incoming edges from
outside the forward closure. The join test double now checks that an
ordinary non-loop block has no observation. Source and installed
tests 74 passed, native selection 294 passed. Scoped lint and ty
still fail in the invocation owner with 19 and 482 diagnostics,
unchanged after normalizing line numbers. No full gates.

Declared gp166-dos timed out at main after 165 s under load.
Identical image, unchanged limits in gp166r-dos, full program
conditional (suite exit 1). 1f60 and 1ff0 identical to GP165
including all three word dispatch calls. DOS matched 255/255 and
16/16 dispatch inputs. RET 254, STORE 2 and BRANCH 1 all failed
as expected.
Strict gp166f-dos (same GP141f executable) exited 1 with
terminal_jump_selector_window_unproved and call_preservation_unproved.

### GP165 Use scalar guard evidence in counted copying loops, 1 January 2027

a7b54b85b. Repeat GP163 with the same GP141f input. In the ordinary
preflight, the copying block at 0x1690 evaluates 94 rows per visit
and the exact walk then evaluates them again. A counted component
with a copying self-edge now stages ordinary bound scalar transfers
and evaluates terminal guards from their own known bits. Publish
only after visiting all members and proving the admitted outgoing
edge. Keep branch exclusions, the store and code guards, native
binding, ledger publication work and the original limits. Discard
incomplete evidence, retain work charges and preserve the ordinary
two-pass path when a scalar itinerary cannot be established.

The small copy fixture previously evaluated six extra transfers.
Tests cover an abandoned itinerary, unchanged parent ledger, equivalent
fallback registers and memory, divergent reads, unknown bypass,
code writes and visit limits. Scoped lint and ty passed. 15 focused
tests passed in source and installed modes, 238 native tests passed.

Installed gp165/proof.json (19.08 s) and edge.json (36.69 s) both
reduce successful 0x16a1 work from 9319 to 8532, shared 69534 to
68747 with 1520/1520/1520/1520/0 unchanged. No wall-time claim.
The 0x12a2 parent still exceeds local work at 20030, shared 88777,
3314/3314/3314/3313/1. GP149 at 0x12b3 stops during the staged
walk at 0x1692 row 47, local 20001, shared 88748 and counts
3049/3049/3049/3048/1. Both exit 1, no deadline. Keep the two
failures distinct. Do not treat an overrun as the remaining cost.

Fresh gp165-dos full program conditional, suite exit 1. The emitted
1f60 and 1ff0 bodies are byte-identical to GP163 and retain all
three word dispatch calls. DOS matched 255/255 and 16/16 inputs.
RET, STORE and BRANCH mutations failed at 254, 2 and 1 as required.
Strict gp165f-dos matched the GP141f executable and still exited 1
with terminal_jump_selector_window_unproved and call_preservation_unproved.
No new strict cell or full gates.

### GP164 Locate work exhaustion inside nested scalar replay, 1 January 2027

Repeat GP163. Read `boot_call.return.census_summary.first_exhaustion`.
When the scalar row charge itself exceeds the limit, `budget_site`
identifies the function, block, machine instruction and zero-based IR
row. The row has not yet been classified. Keep the separate
`refusal_site` for classified failures. A missing machine coordinate,
a deadline or an unrelated structural charge supplies no scalar site.

The GP163 outer refusal at 0x129f had obscured the actual stop.
In gp164/trace.log, counted visits to 0x1690 and 0x1696 complete at
19552 local. The exact walk then runs out of work in 0x1690. Use
the source probe in gp164/scalar.json to distinguish scalar replay
from preflight before budgeting another run.

6dadc4e34. The focused regressions failed before the change and
passed after it. 199 native tests passed and all three new cases
passed again after installation. Scoped lint and ty passed for the
diagnostic tool. The invocation owner still has 19 lint findings and
482 ty diagnostics, unchanged after normalizing line numbers.
No full gates. Fresh DOS comparisons on the retained GP163 generated
C matched 255/255 and 16/16 inputs. RET, STORE and BRANCH mutations
were detected at 254, 2 and 1. No new whole-cell acceptance.

Installed gp164/proof.json (24.70 s) records 0x1634 block 0x1690,
instruction 0x1692, row 82. GP163 counts and work remain unchanged.
In gp164/rows.log the instruction owns 51 of 94 rows, including
flag computations. Preserve every live effect when reducing replay.
GP149 gp164/edge.json (38.29 s) reaches 0x12b3 at index 11 without
a deadline. First exhaustion 20003/20000, shared 89537, counts
3049/3049/3049/3048/1, outer 0x129f. No scalar site was observed
there. Both probes exit 1. Do not infer the same inner row for both.

### GP163 Prepare subsequent mandatory calls after a startup join, 1 January 2027

Use GP148 with `0x14a6 --boot-call 0x12a2 --boot-return --boot-with-prefix`
and repeat GP149 on the same strict DENSW image and launch receipt.
After the first mandatory call on a branched entry, schedule another
only when the indexed target has exact bounds and one native near RET.
This filter orders work. Every record still needs the full return proof.
A missing site or a body without a return stops speculation. Ordinary
demand remains available. The negative fixture loops after HLT so an
interrupt cannot resume into an unrelated RET through padding.

With 2d8de8b61, the 0x12a2 probe prepares both 0x129a and 0x129f
(previously only 0x129a). The parent remains unbound while crossing
0x129f. Census 11 exceeds local work at 20001/20000, shared 89535,
counts 3307/3307/3307/3306/1, no deadline. The installed GP149 run
goes directly from 69534 shared into its only 0x12b3 census, hitting
the deadline at 14425 local, 83959 shared, 1823/1823/1823/1822/1.
Do not compare incomplete work totals as speed measurements.
See `.cache/agent-tool-output/cov-1224/gp163/{proof,edge}.json`.

Scoped lint and ty passed, 13 focused and 184 native tests passed.
Fresh gp163-dos declared full program remains conditional (suite exit 1).
Generated 1f60 and 1ff0 match GP161 byte for byte, including all three
scalar dispatch calls. DOS original/rebuild 255/255, helper 16/16.
RET, STORE and BRANCH mutations failed as expected at 254, 2 and 1.
Fresh gp163f-dos strict exited 1 with terminal_jump_selector_window_unproved
and call_preservation_unproved. No new strict acceptance.

### GP162 Isolate the second startup return with authenticated preceding calls, 1 January 2027

For GP149 at 0x12b3, first isolate 0x129f with its actual 0x129a
dependency. Use the GP148 shell example with the same strict binary,
matching launch receipt and limits. Replace the target and options
after the receipt with the following arguments.

```text
0x1634 --boot-call 0x129f --boot-return --boot-with-prefix
```

The optional flag requires a nonempty caller prefix prepared by the
worker in the same bounded traversal. No site list, register value or
prior verdict comes from the user. The output records prepared sites,
ordered censuses and deadline state. The flag applies to --boot-return
and --boot-child only. It does not prepare child siblings. Unavailable
initial evidence gives prefix_unbound. Check the deadline and census
summary before interpreting any refusal.

.cache/agent-tool-output/cov-1224/gp162/final.json exited 0 in
24.97 s, return_proved, 11 censuses, 69534 shared, no deadline or
work refusal. At 0x129a the counts were 669/669/669/669/0, at
0x129f 1927/1927/1927/1927/0 and at 0x16a1 1520/1520/1520/1520/0.
Omit the flag to reproduce raw.json, exit 1 parent_unbound at 0x129a
in block 0x1298, 669/669/669/668/1. The difference isolates a missing
caller record. Neither proof authorizes skipping a later replay.

Replace --boot-return with --boot-child 0x166e to isolate the child
(child.json, exit 0 child_bound, 60215 shared). Host load precludes
timing comparisons. Full GP149 baseline.json hit a deadline at
0x16a1 on this host. 1bfbb3588 changes the diagnostic only. Scoped
lint and ty clean, all 30 probe tests passed including a nonreturning
prefix and inherited deadline. The minimal MZ fixture mocks startup
scheduling eligibility only. Fresh DOS runs on retained GP161 C
matched 255/255 and 16/16 inputs. RET, STORE and BRANCH failed as
expected with 254, 2 and 1. No fresh cell or full gates.

### GP161 Leave unobserved terminal exits unevaluated, 1 January 2027

ab78e0ee8. The preliminary DENSW fixpoint walked 198 rows at 0x12a5
for an exit that no predecessor meet could consume. Keep the actual
block entry and omit an exit only at a final inert call with no
successor in scope, no cut, a paired inert repeat verdict and no
observable row. A backedge, additional call, unknown operation,
branch or observable LOAD retains the transfer. The snapshot pass
still independently checks withheld edges. Exact simulation remains
mandatory. A recorded entry can now legitimately lack an exit.

The 128-row sink fixture consulted the repeat hook before the fix.
It now converges within 100 units. Backedge, LOAD reader, cut and
declined no-op controls still require their consultations. Scoped
lint passed. The same 108 ty diagnostics remain. 20 source, 237
compiled and 20 installed tests passed. No full gates. Logs under
.cache/agent-tool-output/cov-1224/gp161.

GP149 source.json exit 1 without deadline. Through 0x16a1 shared work
fell from GP160 83364 to 82763. At 0x12b3 index 12, 102766 shared,
20003 local, 3049/3049/3049/3048/1. At 0x12b7 the proof reached
call_boundary_unproven (669/669/669/668/1), and the shared limit
was hit at the next 0x124e visit. Installed edge.json matched the
first 12 rows except elapsed time, then expired at index 12 with
15235 local, 97517 shared and 1927/1927/1927/1926/1. Exit 1. Do not
claim the later source results for this installed run.

Installed GP148 child.json exit 0 child_bound, 14872 to 14761 shared.
Fresh declared gp161-dos passed full_program conditional (suite exit
1). Both C bodies match GP160 byte for byte. The three dispatch calls
still pass a word by value. DOS 255/255 and 16/16 dispatch inputs
matched. RET 254, STORE 2 and BRANCH 1 all behavior_failed.
No new strict run or promotion. Preserve independent verification
of withheld edges in earlier branch blocks.

### GP160 Project the scalar REP comparison into known bits, 1 January 2027

At the 0x12d8 scan, all.log shows known-bits repeat work following
an authenticated scalar comparison in the same visit. The former
callback built a full register seed before returning the supplied
effect, charging the entire block again. Transfer this effect through
the same known-bits register writer. Require comparison encoding and
one exact fallthrough. Account the successor check, register and
memory copies and writes. Keep scalar fetch, row binding, iterations,
memory authority, services and nested calls intact. Independent
known-bits visits still invoke and budget their own repeat evaluator.

Four 128-row controls consumed 130 units against 24 before the repair.
Compare CMPS and SCAS against independent known-bits evaluation at
zero and nonzero count. Preserve unrelated lanes and flags. Refuse
wrong encoding, missing or ambiguous fallthrough and insufficient
budget. Scoped lint passed, ty reports 108 diagnostics versus 112
before in the same two modules with no added messages. Full gates
unrun. Evidence in .cache/agent-tool-output/cov-1224/gp160.

738ae6a2d. Source selection 83 passed, Cython 181 passed, installed
41 passed. GP148 child.json returned child_bound, exit 0, shared work
14990 to 14872 with all three census rows unchanged apart from cost
and elapsed time. GP149 edge.json exited 1. Through the 0x12b3 refusal
at index 12 shared work dropped from 104075 to 103367. Local work
still exceeded 20000 at 20003 crossing 0x129f (3049/3049/3049/3048/1).
The deadline flag was set after 17 rows. All 17 match GP159 apart
from cost and elapsed time. No conclusion about row 18 from this run.

Fresh declared gp160-dos passed full_program conditional (suite exit
1). Both C bodies matched GP159 byte for byte. All three dispatch
calls still pass one word by value. DOS 255/255, 16/16 dispatch inputs
equal. RET 254, STORE 2 and BRANCH 1 all behavior_failed. No new
strict run or cell promotion. Next isolate the preliminary caller
feasibility walk charged before crossing 0x129a. Check which suffix
blocks supply control or call-cut evidence before eliding any work.

### GP159 Prepare a mandatory boot call after branches, 1 January 2027

The GP149 DENSW entry branches before 0x129a. A linear search cannot
see that both paths reaching 0x12b3 must pass this call. Reuse the
existing dominance ordering and caller ancestry. When no linear first
call exists, require unambiguous mandatory sites and request only the
first. Never schedule optional calls on this basis. The ordinary
invocation proof must still discharge them. A successful record is
required before any consumer sees it. Preserve linear scheduling.

In .cache/agent-tool-output/cov-1224/gp159, the red diamond test made
zero requests. Preparing the entire mandatory sequence (branched.json)
spent 20001 on a speculative 0x12a2 census, so the second control now
requires a single demand. Include bypass, ambiguous address, optional
arm, service, failed prior and linear controls.

GP158 repeat.json versus single.json. The first 4760-unit refusal at
0x12b3 disappears. The next 16 rows match exactly apart from elapsed
time and cumulative cost. Visits to 0x12b3 drop from three to two.
The same 0x129f crossing exhausts local work at index 12, 20003 local,
104075 shared and 3049/3049/3049/3048/1. At 0x12ca the boundary is
unproven, with shared exhaustion delayed to 0x12b7. Exit 1, no deadline.

57c336c33. Installed edge.json matches all 18 single.json census rows
apart from elapsed time. Scoped lint and ty clean, 10 focused tests,
181 compiled boot tests and 10 installed tests passed. No full gates.
Fresh declared gp159-dos passed full_program conditional, suite exit
1. Both bodies match GP158 byte for byte. All three dispatch calls
still pass one word by value. DOS 255/255, 16/16 dispatch results
equal. RET 254, STORE 2 and BRANCH 1 all behavior_failed.

Next investigate the earlier 0x12d8 transfer. The pre-change source
leaf.log shows equal incoming registers, direction and memory, but no
universal leaf. The 0x129f census in prefix.log has ten service
consumptions. The service-free prefix continuation cannot certify it.
The first 0x1634 full transfer is where the budget runs out, not the
earlier repeated computation. Require current native binding, service
and nested call evidence before any reuse.

Strict gp159f-dos exited 1 decompile_failed. The retained refusal
at 0x1110 is terminal_jump_selector_window_unproved. At 0x11a0
call_preservation_unproved remains conditional_only. Both uncollected,
whole-tail hold. No cell promotion.

### GP158 Allocate detached tuple slots only on change, 1 January 2027

48bca5fbf. Evidence in .cache/agent-tool-output/cov-1224/gp158.
Diagnostic source trace pairs2.log stopped after 0x129f. Across
successful fresh bindings, 3215 rows had a previously seen artifact
block and a different native object. No complete pair recurred.
This instrumented run cannot authorize reuse across censuses.

The GP148 child probe under cProfile in the mixed worktree recorded
20709 tuple detachment calls (child.prof). The prior algorithm built a
list even when the whole tuple was reusable, then scanned identities a
second time. Defer allocation until the first changed child. Keep the
memo lookup after visiting children for recursive graphs. With a tuple
of 65536 identical scalar values, copybench.py measured peak traced
allocations of 562736 bytes before and 112 after in Cython (red, new).
The focused allocation test failed before and passed after. Shared
suffix, cyclic payload and source isolation controls passed. Scoped
lint and ty clean, 52 tests passed in source, compiled and installed
runs each. No full gates or elapsed-time claim.

Installed GP149 edge.json exited 1. At index 13 the 0x12b3 census
crossing 0x129f still refused with census_work_exceeded at 20003
local and 108835 shared (3049/3049/3049/3048/1). Through 0x16a1
shared work was 88832 after GP157. The final row at 0x12ca also
exceeded shared work (128068). The managed deadline flag was set
at report time with no individual deadline refusal.

GP148 --boot-child 0x138f on the installed build exited 0 child_bound,
14990 shared with all GP157 counts unchanged. Fresh declared gp158-dos
completed the previously timed out full program. Both C bodies match
GP155 byte for byte. The three dispatch(sel) calls still pass a word
by value. DOS 255/255, 16/16 dispatch inputs matched, RET 254, STORE 2
and BRANCH 1 all behavior_failed. The cell passed conditionally and the
suite exited 1. Whole-tail severity conditional, merge gate hold.
No strict promotion and no inference about the cause of the earlier
timeout from differently loaded runs.

A second GP149 run (repeat.json) exited 1 without a deadline, same
first exhaustion, same work through 0x12ca. Investigate the bounded
callee replay at 0x1634 and its exact entry premises before proposing
any reuse across calls.

### GP157 Share admitted loop edges within one discovery, 1 January 2027

The comparison candidate, counted candidate and guarded scan each
filtered all five edges in the regression. Build adjacency lazily for
the first component, reuse incoming edges for guarded discovery, and
discard the graph on return. Each candidate still pays for both walks.
Guard-only scopes retain their original budgeted predecessor scan.
Both variants (backedge admitted and excluded) went from three probes
per edge to one. The separate cost control checks both walk charges.

Use the GP148 command with --boot-child 0x138f. Compare base.json
and candidate.json in .cache/agent-tool-output/cov-1224/gp157. Both
exit 0 child_bound. All boot_call fields match after removing elapsed
time and local/shared cost. Shared work 15078 to 14990. Counts in
raw, normalized, classified, materialized, failure order are
0x129a 669/669/669/669/0, 0x138f 929/929/929/929/0, and
0x1446 94/94/94/94/0. High host load rules out timing claims.

af6d44552. Scoped lint and ty clean. 20 focused, 151 native and
20 installed tests passed. Full gates unrun. GP149 edge.json exited
1 with a deadline after 0x129f. Through this point all ten census
rows match gp156/native-retry.json apart from work and elapsed time.
Shared work 75392 to 74920. The last row has 1927/1927/1927/1927/0.
The run did not reach the GP156 source failure at 0x12b3.

Fresh declared gp157-dos exited 1. At 0x1ff0 decompilation timed
out, tail uncollected, merge gate hold. No conclusion about main's
calls. The fresh 0x1f60 conditional C still takes one word by value
and matches GP155 byte for byte. The GP148 input is for the startup
probe only. Recompile the new dispatch body via repro_word_function_dos
with the gp157-dos source and msc51-small, inputs 0 through 12,
65533, 32768 and 65535. All 16 matched (check1/comparison.json).
Only the retained GP155 full program ran controls (controls.log),
255/255 with RET 254, STORE 2 and BRANCH 1 all behavior_failed.
No promotion. Repeat the declared cell when load subsides.

### GP156 Reuse counted scalar branch proofs, 1 January 2027

4e9a21e1b. The preflight and the exact walk seed the same register
bits. Carry the proven successor and exit bits while each observed
load still agrees with exact incoming memory. Counted members admit
loads only before stores. Replay every scalar effect and bind every
block. Recompute the remaining branches on a changed load or repeat,
even when the first edge still agrees. Check the itinerary throughout.

Two strings previously produced 18 duplicate branch evaluations.
The positive and divergent-read controls passed with the existing
code-write and resource refusals. Scoped lint and ty clean, 13 focused
tests, 148 native tests and 13 installed tests passed. No full gates.
Evidence in .cache/agent-tool-output/cov-1224/gp156. Fresh DOS runs
using GP155 conditional C matched 255/255 and 16/16 dispatch inputs.
RET, STORE and BRANCH failed behavior with 254, 2 and 1. This reran
the retained C only. No new cell acceptance.

GP149 managed DENSW source.json reached index 13 without a deadline.
Through 0x16a1 shared work was 89343 versus GP155 installed 90372.
0x12b3 still exhausted 20003/20000 crossing 0x129f with 3048 of
3049 materialized, shared 109346. Both installed attempts under load
(installed.json and native-retry.json) expired earlier. All exited 1.
Compare the installed probe on a quiet host. The pre-change trace.log
places the local failure inside preflight at 0x1690 in 0x1634.
Inspect duplicated graph discovery in 0x12d8 before that crossing.

### GP155 Avoid rediscovering owned loop bodies, 1 January 2027

bfc65b232. The ordinary loop independence check already rejects
overlapping bodies and entry predecessors inside a different loop.
Keep all incoming and outgoing edges but apply these exclusions
before reading candidate bodies. The final independence check stays.
A wider reserved header increased discovery work from 18 to 81 units
before and costs the same as the short header after. Neighbors with
shared exterior inputs or destinations still qualify. Native selection
146 passed, installed 17 passed. Scoped lint and ty clean. No full gates.

GP149 managed DENSW, gp155/edge.json versus gp155/installed.json.
Through 0x16a1 shared work fell from 93476 to 90372. First exhaustion
remains index 13, 0x12b3 at 0x129f. Local work stopped at 20003
and shared at 110375. This is the observed stopping point, not a
measurement of total required work. Both runs materialized 3048 facts
there. Exit 1, no deadline expiry. The earlier gp155/cost.log trace
places the refusal in loop replay during the 0x1634 callee simulation.
Profile its individual visits before changing replay or proof limits.

Declared gp155-dos passed full_program conditional. Identical C to
GP150, DOS 255/255 and 16/16 dispatch inputs equal. RET, STORE and
BRANCH returned 254, 2 and 1 with behavior_failed. Strict gp155f-dos
failed decompilation with terminal_jump_selector_window_unproved at
0x1110 and call_preservation_unproved at 0x11a0. Both suites exited 1.
No new matrix credit.

### GP154 Prove single-block store loops after outer-edge pruning, 1 January 2027

f14ea3ac1. When CX is one, feasibility excludes the outer LOOP
back edge but a copying CJMP still visits its own block repeatedly.
If the preferred counted loop yields no region, admit an isolated
writable self-loop only under the existing single-entry, single-exit,
native binding and complete visit preflight. Unknown exits still
refuse. Store addresses and code protection remain checked per visit.

The GP153 count-one copy and a separate STOSB/DEC/JNZ case failed
with store_address_unproven before this change. Both now pass. Counts
zero, one and two each complete with raw, normalized, classified and
materialized counts respectively equal to 114, 379 and 379 per case,
zero failures. Unknown CX, unknown bypass, visit exhaustion and
writes into fetched code still refuse. Scoped lint and ty passed.
Native selection 141 passed, including the previously failing control.
Installed rerun 11 passed. No full gates.

Strict bitfield_neighbors@msc51-small timed out in .cache/gp154-dos
with four generated functions byte-identical to GP83. Repeat under
the same limits at initial load 1.89 in .cache/gp154b-dos passed
full_program unconditional, exit 0. Fresh DOS 255/255. Return,
store and branch changes yielded 254, 2 and 2, all behavior_failed.
Evidence under .cache/agent-tool-output/cov-1224/gp154. Existing
strict control only. No new matrix credit or timing claim.

### GP153 Skip loop discovery on proved forward scopes, 1 January 2027

9806309fe. Collect non-increasing edges during predecessor construction.
Every cycle needs such an edge inside the current scope. Only explicitly
excluded edges and out-of-scope endpoints can be ignored. Self edges
remain candidates. The diamond tests failed before and pass after.
The isolated meet spy loads its source owner to avoid bypass by direct
Cython calls. All six focused tests pass installed.

Logs in .cache/agent-tool-output/cov-1224/gp153. Of 139 installed
tests 138 passed. The count-one string copy still refuses with
store_address_unproven, reproduced on 46153ed2c before installation.
Scoped lint and ty retain the baseline findings (482 ty diagnostics).
No full gates. The warm projection tradeoff from GP120 remains relevant.
In long.log successive 0x223e publications grow from 840 to 1154
to 1468 units. GP120 retains a private full inventory instead of
publishing the warm clone directly. Preserve mutation isolation and
measure raw fetches as well as charged work before changing this.

GP152 projection repeated in installed.json. At 0x2371 local work fell
from 19542 to 19492 and shared work from 95190 to 94956. At 0x2395
the first refusal moved from 0x2237 to 0x2371. Work stopped at 20001
local and 114957 shared. Counts 4141 raw, normalized and classified,
4140 materialized, one failure. The remaining cost is unknown. Next
0x23b9 exceeded shared work. Exit 1 without a deadline refusal.

Fresh gp153-dos declared long_shift@bc31-small built identical EXE
bytes. All five functions failed validation. Main reports
call_stack_input_missing and budget_exceeded. Suite exit 1 before
rebuilt DOS comparison. Retained GP150 DENSW DOS control matched
255/255 and 16/16 inputs. Return, store and branch mutations failed
at 254, 2 and 1. No new matrix credit or timing claim.

### GP152 Separate deadline and work failures in census reports, 1 January 2027

Repeat the handoff LONGSHFT.EXE 0x223e projection. Inspect
`census_summary.first_deadline` for the earliest typed census deadline
in exit order, independently of `first_exhaustion` for charged work.
The regression failed on a missing field before the change. Scoped
lint and ty clean, 26 tool tests passed.

Evidence under .cache/agent-tool-output/cov-1224/gp152. The initial
long.json reached a deadline at 0x2329 and another at 0x2277. The
old work summary alone reported no exhaustion. With the saved pre-GP151
cache extension and current probe, prior.json first exceeded local work
at 0x2371 (20057) and then reported a deadline at 0x2395. With the
installed GP151 extension, after.json reached 0x2371 in 19542 units.
First local exhaustion moved to index 9 at 0x2395, instruction 0x2237
in 0x222b, 20028/20000 local, 115218/128000 shared. Counts 4141 raw,
4141 normalized, 4141 classified, 4139 materialized, 2 failures.
The next census exceeded shared work. No deadline in this last run.
Both probes exited 1. No timing comparison under load.

Binary and declaration hashes match GP83. GP83 reached 0x23dd.
Through 0x2305 shared work grew from 41748 to 45598 since GP83,
despite savings from GP151. Compare repeated helper transfers before
changing any proof. Tool-only change, no new cell or acceptance credit.

### GP151 Avoid a second private copy of warm callee blocks, 1 January 2027

599a878e8. Use the existing clone provenance check for nonterminal
callee selections with a census memo. An authenticated whole clone
can stay private under the existing source and capacity checks.
Publish a detached selection. Cold and observable imports still need
a private copy. The warm first-use regression counted two selected
copies before and one after. Mutation of the publication did not
change a later whole selection. Four focused tests passed in source
and installed modes. Native selection 110 passed. lint-iteration still
flags the same two generic functions and ty reports 69 diagnostics.
Both outputs match baseline byte for byte. No full gates.

Repeat GP149. In .cache/agent-tool-output/cov-1224/gp151/edge.json,
0x1398 and 0x139b each save 96 local units versus GP150. At 0x1354
shared work is 51002 instead of 51194. Under load around 20 the
request deadline expired before the next 0x12b3 census. Exit 1,
census_missing. Recheck GP150 index 13 on a quiet host. No claim
that local exhaustion is resolved. Retained GP150 declared DOS
replay matched 255/255 and 16/16 inputs. Return, store and branch
mutations produced 254, 2 and 1 with behavior_failed. No fresh full
cell or new acceptance credit.

### GP150 Defer branch-local call proofs until needed, 1 January 2027

471743a89. After binding mandatory nested returns, try the complete
return census with those records alone. If that cannot prove the
return, seek branch-local call proofs and retry only with additional
evidence under the same limits. Skipping a branch to a non-returning
callee needs no closure. Taking it still refuses. A live RET control
still proves. Before the change the skipped-call test observed an
unnecessary closure. All three passed after, including on the installed
extension. The native selection passed 121 tests. Scoped lint passed
and ty retained eight baseline diagnostics. No full gates.

Repeat the GP148 and GP149 probes with the same GP141f receipt. Logs
are under .cache/agent-tool-output/cov-1224/gp150. In installed.json
the return proved at 40697 shared units, down from 92560. In edge.json
the managed caller passes 0x129f. The first exhaustion is index 13,
callsite 0x12b3 with refusal instruction 0x166e. Local work is 20054
of 20000, shared work 115691 of 128000. Later shared work also exceeds
the limit and the deadline expires. Exit 1, census_missing. Inspect
the local call crossing first. No timing conclusions under load.

Fresh GP150 declared DENSW passed full_program conditional, suite
exit 1. DDENS01.C matched GP147 byte for byte. DOS matched 255/255,
dispatch 16/16, and RET, STORE and BRANCH produced 254, 2 and 1
with behavior_failed. Strict gp150f-dos exited 1, decompile_failed.
0x1110 still lacks selector-window evidence and 0x11a0 now reports
call_preservation_unproved. No new matrix credit. Quiet timing pending.

### GP149 Trace managed startup intake through the next call, 1 January 2027

Use the GP148 probe input and replace the address and options with
`0x11a0 --boot-call 0x12b3 --boot-managed`. Allow setup time outside
the worker's 50 s deadline (external timeout 115 s). Raw mode still
shows the first unrecorded boundary. Managed mode runs registered
premise intake with the original request ledger and records the
deadline state alongside individual censuses.

In .cache/agent-tool-output/cov-1224/gp149/deadline.json, inspect
boot_call.managed.censuses for callsite 0x12b3. The first refusal site
is 0x129a. The next is 0x129f. The 0x129f census reports
census_deadline_exceeded at 121393 of 128000 shared units. Exit 1,
census_missing, census_deadline_expired true. Load near 8 precludes
timing conclusions. Repeat on a quiet host before attributing a
semantic failure. Keep the GP148 strict and declared reruns open.

Tool-only change. Both prior-return controls were red without managed
mode and the inherited deadline control was red without the field.
25 passed, scoped lint and ty clean. Retained GP147 declared DOS replay
matched 255/255 and dispatch matched 16/16. Return, store and branch
mutations yielded 254, 2 and 1, all behavior_failed. No fresh cell,
full gate or acceptance credit.

### GP148 Prove the nested startup return inside the worker's request, 1 January 2026

44d11f637. The 3750 feasibility charge was never the blocker. Measured in
the source lane with both 20000 limits raised in a throwaway worktree and
reverted (gp148/measure1.json, diagnostic only): the standalone sessions of
`--boot-return` need 27439 units for the sibling construction, 27887 and
27882 for the record verifications, 30704 to authenticate both records and
40454 for the whole-return derivation. No local saving fits 20000. Those
sessions existed only because the probe opened one default ledger per
top-level derivation; the declared-entry pipeline proves the same records
inside one `declared_entry_dependency_traversal_scope_8616` request
(128000 units, 50 s). Inside that request the sibling costs 11829 local
units because the parent replay and the first record's verdict are
recalled.

Two defects were found in that request shape (gp148/records1-3.out):
`boot_return_record_8616` for 0x129a is requested again for every later
call site of the caller, each request proving the whole nested return
(41995 units), and a request made from inside the callee's own effect
closure is refused by the closure owner's cyclic guard only after the full
proof (`dependency_unproven`); four such requests took one ledger to
203170.

Repairs, budgets unchanged. `boot_return_record_8616` asks the closure
owner's cyclic guard before any proof and refuses at once when the callee
is in flight. Inside one traversal an identical request (same project,
source, caller artifact and boundary, call site and prior records, as a
typed key) recalls its complete record while the return domain still
authenticates under `_enrolled_verdict_current_8616`; a changed prior
pool, a changed linked byte or a new traversal derives again. Consumers
still authenticate a recalled record at their own row. The probe proves
inside the production request scope, inherited unchanged when ambient.
Tests: in-flight callee refuses without descent (idle control proves end to
end), settles once per traversal (red with the recall disabled), new
traversal and other prior derive, changed callee or caller byte withdraws;
the probe ledger test is red without the scope.

Installed probe: `return_proved`, exit 0, 32.0 s at load 2.9, 17 rows, no
exhaustion, 92560 of 128000 shared units (gp148/installed_return.json).
`--boot-child 0x138f`: `child_bound`, 15696. Source-lane focused selection
643 passed plus the architecture contract red that master already carries
(320 violations, none added). Installed selection 234 passed. Ruff and
lint-iteration clean, scoped ty equal to master. No full gates.

Strict DOS cell under load 5 to 8 with the partition full: `timed_out`
at 120 s before the third function reported; 0x1110 still refuses
`terminal_jump_selector_window_unproved` and 0x1226 still passes
validation with output identical to GP147 (gp148f-dos). The declared cell
was not rerun. Repeat both on a quiet host with free disk before claiming
anything for the cell.

### GP147 Bound repeated startup service searches, 31 December 2026

e2d1afd3b. A valid service component cannot contain the entry. Each
member needs an admitted internal predecessor. Propagate exclusions
only for proven nonmembers and retain full checks for unknown edges.
The 32-call chain before a real loop took 3896 units before and 92
after. Two valid loops still refuse. Scoped Ruff and ty were clean.
The native selection passed 349 tests and all three new tests passed
again on the installed extension.

Repeat GP146 with the GP141f receipt. In
.cache/agent-tool-output/cov-1224/gp147/enclosing.json, replay through
0x1446 now costs 18156. The 3750 feasibility charge at 0x1398 brings
shared work to 21906 of 20000 (previously 22513). Exit 1 at index 13.
No budget change or new matrix credit.

Fresh .cache/gp147-dos DENSW declared full_program was conditional,
suite exit 1. Generated DDENS01.C matched GP145 byte for byte. DOS
returned 255/255 with 16/16 dispatch inputs equal. Return, store and
branch controls all failed as expected at 254, 2 and 1. Strict
.cache/gp147f-dos exited 1 with terminal_jump_selector_window_unproved.
No full gates or timing claims.

### GP146 Match boot probe import lifetime to the function worker, 31 December 2026

8c5e323f9. GP145 measured the raw probe outside a native import
request. Production function workers already open this scope. Replay
the same GP145 --boot-return command for the worker context. The
request owns detached native facts and ends even on a refused source.
The new lifetime test failed before. All 21 tool tests passed after.

The GP141f DENSW probe exited 1 in 7.49 s under load. See
.cache/agent-tool-output/cov-1224/gp146/enclosing.json. The 0x129a
local cost is 3740 instead of 6044. Prior return replay finishes at
18763 shared units. Charging the 3750 units from edge feasibility
brings 0x1398 to 22513 of 20000 (first exhaustion at index 13).
Focus on overlap between feasibility and prior return authentication.
GP145 declared DOS replay matched 255/255 and 16/16 dispatch inputs.
Return, store and branch mutations failed at 254, 2 and 1. This
diagnostic change grants no new decompiler or matrix credit.

### GP145 Reuse parent authentication within one consumption, 31 December 2026

36f9ed857. For the identical requested scope, replay the child before
checking the live caller channels. The child already forces the current
parent. Changing either CALL operand still invalidates the record.
Both nested tests failed before and passed after. The native selection
passed 313 tests. Standalone consumption used 18458 of 20000 units.

Repeat GP144 with --boot-return in place of --boot-child 0x138f.
The installed probe refused in 15.21 s. Census 11 at 0x138f first
exceeded shared work (20001 of 20000) during the 0x1398 traversal.
See .cache/agent-tool-output/cov-1224/gp145/installed-return.json.
No budget changes. Fresh .cache/gp145-dos declared DENSW passed
conditionally, with identical generated C to GP141e, DOS 255/255
and 16/16 function inputs equal. Return, store and branch changes
produced 254, 2 and 1, all behavior_failed. Strict .cache/gp145f-dos
still failed decompilation with terminal_jump_selector_window_unproved.
No matrix credit.

### GP144 Consume the nested startup return within budget, 31 December 2026

1e7911269. Repeat GP143's GP141f probe with 0x12d8 --boot-call 0x129a
--boot-child 0x138f. The scoped return consumer now authenticates the
child before comparing its unregistered caller. Child replay forces
current parent evidence. The remaining identity, call-edge and closure
checks can reuse the traversal verdict only with live channels intact.
The shortened fixture previously replayed the caller four times for
three child checks. Counts now match. Mutating either displacement
still invalidates construction.

Installed exit 0, child_bound in 24.54 s. The first derivation took
18630 units and both subsequent passes 18458 each within their original
20000-unit budgets. The next enclosing return remains unproved. The
source probe of the suffix reached 0x1398 but exceeded shared work
replaying 0x138f with the preceding return in scope. Do not claim that
the independent first child proves the sibling, main or dispatch.

Native selection 313 passed, installed focused 2 passed, one warning per
run. Scoped lint passed. Scoped ty diagnostics fell from 157 to 155.
Retained GP141e DOS comparison 255/255, RET 254, STORE 2, BRANCH 1
each behavior_failed. Rebuilt function 16/16. No full gate or additional
strict acceptance. Evidence in .cache/agent-tool-output/cov-1224/gp144.

### GP143 Eliminate the redundant nested startup head replay, 31 December 2026

e1b431ae6 and e71d29415. For GP141f DENSW.EXE and its launch JSON run
tools.dev.repro_entry_projection with 0x12d8 --boot-call 0x129a
--boot-child 0x138f. This checks a child with no earlier sibling records.
It does not establish the enclosing return. The prefix to 0x138f consumes
eight modeled services. Its nested CALL enters 0x1434 and returns at 0x1446.

Originally, constructing the child independently demanded 0x12d8 as
an intermediate endpoint and then replayed its prefix. That hit 20001
shared work units before the child. Raw boot construction now binds the
identical outer domain and uses the chain's forced live parent replay.
It still checks the native caller, prior records, exact CALL and child
after callbacks. Changed outer and inner displacements both refuse.
Other caller scopes retain their existing required-entry authentication.

Installed 27.15 s, exit 1. The first 0x1446 derivation now fits at
18630/20000. The later verification reaches census_work_exceeded at
0x138f with 23479/20000 (observation 9, local excess zero). No budget
change. No completed child record, strict acceptance or broad gate.

296 native tests passed. Installed 2 focused tests and 18 diagnostic
tests passed, one warning per run. Diagnostic lint and ty passed. IR
lint and ty still fail with the same normalized findings (490 ty).
Retained GP141e replay matched 255/255 in DOS, RET 254, STORE 2,
BRANCH 1 all behavior_failed. Function rebuild matched 16/16.
Evidence under .cache/agent-tool-output/cov-1224/gp143.

### GP142 Isolate the strict startup dependency, 31 December 2026

cd8d8c6e5. Run tools.dev.repro_entry_projection with GP141f case-000
DENSW.EXE and its content-addressed kvikdos launch JSON. Use exact
linear destinations and sites. No function-entry declaration is added.
The input reader verifies the runner projection and the near call must
match exactly one boot caller row by encoded destination.

- 0x12d8 --boot-call 0x129a proves the prefix in 7.88 s installed.
  CS 0x110, SS and DS 0x174. Counts 669/669/669/669/0, exit 0.
- 0x11a0 --boot-call 0x12b3 refuses call_boundary_unproven at 0x129a
  in block 0x1298, head 0x1226. Counts 669/669/669/668/1, exit 1
  in 4.47 s installed. A proved input to the earlier CALL does not
  authorize carrying its state through the callee to main or dispatch.

The probe tries the raw startup prefix before registered intake when
coverage is unbound or missing. Tests cover a real small MZ launch,
an adjacent wrong target, altered receipt and the optional GP138 CS
argument. Scoped lint and ty passed. 20 tests passed in both trees
with one warning. GP141e retained DOS replay 255/255, RET 254, STORE 2,
BRANCH 1 each behavior_failed. Function rebuild 16/16. No new cell
acceptance or broad gate. Evidence in .cache/agent-tool-output/cov-1224/gp142.

### GP141 Retain unresolved native FF /4 control, 31 December 2026

4fb9855c1 and 7f2859f99 belong together. Plain VEX block import now
retains register and memory word JMP expressions with a typed pending
obligation even without an inventory. The frontend checks the exact
terminal extent with at most one segment override. No destination is
inferred. Invocation discovery consumes the same marker without relift.
Five regressions failed before. All 27 focused cases pass, including
a Capstone comparison over all 256 ModR/M values and four lengths.
The discovery consumer change resolved 84 wider test failures.

The first version also exposed the guarded stack probe's JMP CX. GP141b
timed out under contention. GP141c and d rejected all three main call
inputs after transfer_unproven at 0x1ff6. The probe contract now binds
the sole pending return at the end of the matched template while generic
coverage stays incomplete. A changed tail, displaced extent and extra
refusal still fail. The focused test went from one failure to 3 passes.

GP141e with GP137 declared input passed full_program conditional in
150.36 s. DDENS01.C matches GP140d exactly with all three scalar calls.
Fresh DOS 255/255 and function 16/16. RET 254, STORE 2 and BRANCH 1
each behavior_failed. GP141f strict decompile_failed in 83.90 s.
0x117a now reports indirect_terminal_pending and the 0x1177 selector
proof retains entry_jump_domain_path_refusal_present. Both exits 1.

Native selections 319 before the helper adjustment and 126 after,
installed 41 and 3 respectively, one warning each. Scoped lint passed.
Scoped ty still reports the baseline 90, 15 and 20 findings across the
three checks. No broad gate or new acceptance. Evidence in
.cache/agent-tool-output/cov-1224/gp141 and .cache/gp141*-dos.

### GP140 Keep provisional switch inventories local, 31 December 2026

62122f795 corrects GP139. Its universal helper check inadvertently retained
the 12-edge provisional boundary in the project callsite registry. The
later near-entry consumer correctly refused that unsupported witness.
The collector now decodes privately for a universal conditional inventory
without a registered owner. An existing record still requires the normal
same-census checks. Tests check registry absence before and after both
helper acceptance and refusal. Two failed before, 13 passed after.

The GP139 strict DENSW probe now retains the proved CALL and refuses
terminal_jump_selector_window_unproved at 0x1177 with
entry_jump_domain_opaque_terminal_on_path at 0x117a. Installed exit 4
in 9.50 s. The strict suite reproduces both, decompile_failed in 62.83 s.
Do not weaken boundary transport to accept the old leaked witness.

GP137 declared reruns timed out in 257.42 and 250.40 s under concurrent
load. No rebuilt executable existed for those attempts. The same budget
after CPU pressure fell produced full_program conditional in 203.28 s.
All suite exits 1. DDENS01.C matches GP139 byte for byte. Fresh DOS
255/255, RET 254, STORE 2 and BRANCH 1 each behavior_failed. The rebuilt
function matched 16/16. No new acceptance. Native tests 182 passed,
installed 13 passed, one warning each. Scoped lint passed, scoped ty
still has 157 baseline diagnostics with no new normalized findings.
No broad gate. Evidence in .cache/agent-tool-output/cov-1224/gp140,
.cache/gp140-dos and .cache/gp140{b,c,d}-dos.

### GP139 Verify the entry helper before switch closure, 31 December 2026

236366d68. For an unresolved caller the boot CS can propose a local
conditional inventory. Only a single CALL in the entry block with a
fresh universal byte-proved helper record can contribute. No candidate
edge or boot selector becomes a proven destination. Exact conflicting
bounds, registered or declared ownership and expired budgets still stop
the fallback. Altered POP and wrong selector controls produce no record.

GP138 strict DENSW.EXE --addr 0x1110 on the same kvikdos launch moved
from entry_jump_domain_call_on_path at 0x1116 to
entry_jump_domain_opaque_terminal_on_path (0x117a ends in MOV).
Installed probe exit 4 in 8.38 s. The full strict suite still reports
native_near_call_entry_boundary_witness_unavailable from 0x11c8 to
0x1110. Both 0x1110 and 0x11a0 validation_failed. Exit 1 in 51.85 s.
The GP137 declared run retained byte-identical DDENS01.C and three
scalar calls, full_program conditional, exit 1 in 121.87 s. DOS 255/255
and function 16/16. RET 254, STORE 2, BRANCH 1 all behavior_failed.

Source 3 failed before, 13 passed after. Native 160 and installed 13
passed, one warning each. Scoped lint passed. Scoped ty still reports
73 preexisting diagnostics with no new normalized findings. No broad
gate or new acceptance. Evidence under .cache/agent-tool-output/cov-1224/gp139,
.cache/gp139-dos and .cache/gp139b-dos.

### GP138 Separate missing near-call boundaries, 31 December 2026

5bfc36b08. Strict dense_switch@msc51-small still fails decompilation.
Reproduce with tools.dev.repro_near_call_stack_effect DENSW.EXE
--linear-base 0x1100 --cs-hypothesis 0x110 --call 0x1116 0x1119 0x146e
--call 0x11a6 0x11a9 0x146e --call 0x11c8 0x11cb 0x1110 --out near.json.
Exit 4 in 2.01 s. Both calls to 0x146e match 17 stack-probe bytes.
The last target has 12 conditional edges under that CS hypothesis.
All original call records and first refusal match after removing the
observations. No stack delta or selector preservation follows from them.

Scoped lint and ty passed. Installed tests 3 passed with one warning.
DOS replay of retained GP137 conditional output matched 255/255 and
16/16 function vectors. RET 254, STORE 2, BRANCH 1 all failed behavior.
No new strict acceptance or broad gate. Evidence under
.cache/agent-tool-output/cov-1224/gp138 and .cache/gp138-dos.

### GP137 Capture DS observations by checked replay, 31 December 2026

50a8f1694. Rebuild the GP93 captures using declared_entry_capture build
with --main main:0xa0:0x126 --callee callee_10:0x10:0xa0 --callee-visits 14
--observe-switch-tables --observe-ds-reads and no --data-span options.
Only main supplies the live state. A private first replay observes
successful native DS loads within the captured module's DS window,
excluding entry extents and existing spans. The narrowed replay must
match the full ordered call and return evidence and the DS read set.
No provisional declaration becomes an output. SS is distinct even
when its selector equals DS. Successful reads can include written
bytes, so the selection does not claim minimal initial dependencies.
Without the CS table replay refused callee_return_unproved in 5.52 s
and published no file.

Installed conversion took 13.33 s. All 14 files match GP93 plus one
observed word at DS:0x104, verified against the authenticated main
snapshot. The GP135 suite invocation with gp137/final/declared-densw.json
passed full_program conditional in 137.37 s overall. DDENS01.C matches
GP135c byte for byte, including three scalar calls. DOS 255/255.
Return 254, store 2 and branch 1 each produced behavior_failed. The
16-input function probe matched 16/16. Exit 1, full_program_accepted
false. Automatic selection still requires captures and entry bounds.
The frozen input and strict acceptance are unchanged.

Evidence under .cache/agent-tool-output/cov-1224/gp137 and .cache/gp137-dos.
Scoped lint and ty passed. Cython selection 178 passed, installed 38
passed with one third-party warning. No broad gate run.

### GP136 Observe guarded tables from existing captures, 31 December 2026

7ec199b30. The declared_entry_capture build option --observe-switch-tables
uses the frontend inventory to locate a complete in-extent CS word
table. Main and the owning entry each obtain their own bytes from
authenticated snapshots. The executable supplies coordinates only.
The option leaves unsupported forms alone and avoids exact duplicate
windows. The default remains off. Reject noninteger and out-of-width
register fields before projecting 16-bit values.

Reproduce GP93 from a copy of its capture phases with --main
main:0xa0:0x126 --callee callee_10:0x10:0xa0 --callee-visits 14
--data-span main:1666:24 --observe-switch-tables. Only the expected
array still needs an explicit window. All 14 files matched GP93
byte for byte in 2.44 s. No new observation was added to frozen DENSW.
The switch-entry guard reported 12 slots and 19 blocks with this
selection, dispatch_target_unknown with no data windows. The latter
probe used the same GP93 captures, not the original frozen file.

Evidence in .cache/agent-tool-output/cov-1224/gp136. 19 installed
tests passed in 1.92 s with one third-party warning. Scoped Ruff and
ty passed. Replayed the GP135c executables under DOS with 255/255
and detected 254, 2 and 1 in the three controls. This reused the
identical declaration's rebuild and adds no new acceptance.

### GP135 MS C dense switch full DOS round trip, 31 December 2026

21de49c6a. The GP96 first call now reads sel at SS:BP-2. Before this
change main at 0x1ff0 failed GCC with an undeclared ax_3. The cloned
register use and its unified object were renamed together, but angr
refresh rebuilt the declaration with a distinct manager key named v27.
The CLI now synchronizes names only for matching unified register
identities with a single agreed identifier. The focused regression
uses CFunction.get_unified_local_vars and keeps another identity
at the same hardware register untouched.

Run tools.compiler_toolchain.compiler_coverage_suite with the second24
manifest, dense_switch@msc51-small and GP93 capture/declared-densw.json.
The first two runs under contention timed out (.cache/gp135-dos and
.cache/gp135b-dos). The same budgets on a quieter host produced
.cache/gp135c-dos, passed full_program conditional in 121.65 s overall.
DOS returned 255/255. All three scalar calls survive. Return, store
and branch mutations produced 254, 2 and 1, each behavior_failed.
Suite exit 1, full_program_accepted=false. This uses supplemental
observations. Frozen DENSW still lacks the table. No matrix promotion.

Receipts in .cache/agent-tool-output/cov-1224/gp135. check1 and check4
matched the twelve arms and defaults 12, 65533, 32768, 65535 under
DOS. check4 includes stdint.h before the exact suite function payload.
The paired diagnostic and 420 s main diagnostic are separate from
the suite. 18 scoped Cython tests and two installed tests passed with
one third-party warning. The CLI module retains its baseline four
Ruff and 37 ty diagnostics. No broad gate was run.

### GP134 Guarded switch branches reach generated C, 31 December 2026

ea7bcec13. The private Clinic partition can consume the declared
guarded graph when the singleton is its restriction, all relative
obligations are covered, the guard dominates dispatch with no re-entry,
and the terminal register keys are complete. Check the proof again at
transport and handoff. Keep the original Function graph and invocation
projection intact. The pre-SSA branch chain uses AIL-only labels above
real-mode memory. No instruction is lifted there. The emitted function
now has the zero, shared middle, double and default arms from SIMPLE.C.
The test checks each key, the original singleton and stale arm refusal.

Borland SIMPLE at 0x225a remains conditional (exit 5, 12.96 s).
GP128 DOS vectors improved from 4/6 to 6/6 both for this isolated C
and the fresh full-program C. Inputs 0,1,2,3,4,65535 returned
10,21,22,6,65535,65530. The retained MS C control matched 6/6.
The declared branches_loops@bc31-small run took 98.46 s. It retained
all five value calls from main and passed full_program with exit
255/255. The comparator rejected RET 254, STORE 4 and BRANCH 3.
Suite exit 1, conditional. No strict acceptance change.

Evidence in .cache/gp134-dos and .cache/agent-tool-output/cov-1224/gp134.
158 scoped Cython tests passed in 32.58 s and two installed tests
passed in 7.46 s with one third-party warning. The scoped lint and
ty commands still fail on clinic_scoped_control.py with the same six
Ruff and 45 ty diagnostics as before, none on the new module.

### GP133 Terminal register values for guarded dispatch, 31 December 2026

d883759fd and 4a464c171. The guard distinguishes the compared word
from the register addressing the table after scaling and exchange.
Each native transfer contributes its actual terminal table index.
Only a complete sequence of distinct word values supplies dispatch_keys.
A missing, duplicate or oversized value withholds the keys even when
the targets are known. No key is inferred from a slot number.

Installed --switch-entry-guard recorded BX values 0,2,4,6 for SIMPLE
(2.77 s), and 0 through 22 in steps of two for GP85 DENSW (7.22 s)
whose guard uses AX. Frozen DENSW still refuses dispatch_target_unknown
without keys (5.26 s). Scoped lint and ty passed, 150 Cython tests and
10 installed tests passed with one third-party deprecation warning.
Receipts under .cache/agent-tool-output/cov-1224/gp133/ax-*.json.
The GP128 probes rebuilt retained C under DOS. MS C matched 6/6 and
Borland matched 4/6. Clinic still consumes the observed target alone.
No acceptance change.

### GP131–132 Native graph for conditional switch dispatch, 31 December 2026

f2d33a265 and 3c0ac4dd8. The GP129 --switch-entry-guard projection
now binds ordered table slots to a full native block partition. The
graph stores each distinct edge once. Both native imports, the decoded
edges, the pending terminal and all loaded arm bytes must agree. One
unobserved immediate changing after the import invalidates the graph
even if the partition remains identical. A relative jump in a unique
default successor can bind under the incoming CS when preceding
effects preserve it and its native near target matches. Unresolved
relative obligations remain in pending_relative. Raw IR stays intact.

Installed SIMPLE at 0x225a (6.85 s) has 8 blocks, 4 table slots,
3 distinct dispatch successors and a bound 0x2280 to 0x2271 default
jump. GP85 DENSW at 0x1f60 (9.25 s) has 19 blocks, 12 slots and
a bound 0x1fc7 to 0x1fb9 jump. Neither graph retains a pending relative
jump. Frozen DENSW (5.46 s) refuses dispatch_target_unknown without
publishing any graph. The scoped Cython tests passed 151/151 with
one warning, installed checks 8/8. Scoped lint and ty passed.

Receipts under .cache/agent-tool-output/cov-1224/gp131 and gp132.
The GP128 DOS probes recompiled retained sources. MS C still matches
6/6 and Borland still fails on 0 and 3. These conditional graphs are
separate from Clinic's observed invocation. No acceptance change.

### GP129–130 Guarded dispatch independent of the observed word, 31 December 2026

99b888484 and 5889b0943. Use the existing entry projection diagnostic
with --switch-entry-guard. The prefix starts with CS, SS, SP, the
authenticated table bytes and the original write permissions. All
other incoming data is unknown. Walk to the guard, crossing only
checked transfers and verified probe returns. Use the guard's post-state
for the per-index native replay. Recheck the two decoded blocks, prefix,
external helper bytes and original authority. A resource failure or
unknown word withholds the entire set. The result states no observed
index. It proves a conditional transfer on first arrival, without
asserting any index is reachable or certifying the effects of the arms.

Installed Cython measurements under .cache/agent-tool-output/cov-1224/gp130:
Borland SIMPLE 0x225a with the GP127 declaration 4/4 (8.35 s),
MS C DENSW 0x1f60 with GP85 supplemental observations 12/12 (13.41 s).
Frozen DENSW still rejects the unknown table (0/12, 6.20 s). The native
selection passed 143 tests with one warning. Installed subset 12 passed.
Scoped lint passed. The 15 existing ty diagnostics in invocation_indirect_target
are unchanged. Recompiled GP128 DOS vectors from the retained C sources:
Borland SIMPLE still differs on 0 and 3, MS C SIMPLE matches 6/6.
No change to C generation or unconditional acceptance.

### GP128 DOS function vectors, 31 December 2026

The original SIMPLE main calls switch_fold only with 2. Run both C
translation units with explicit word inputs to exercise other arms.
The diagnostic uses the existing compiler profile and DOS runner,
includes each translation unit unchanged under a renamed main and
initializes the generated runtime. Inputs share one process per vector.
Use this for scalar functions with one word argument and a word result.
Each output must echo its input in order. The saved comparison includes
both source hashes. Exit 1 means a difference when comparison.json is
present. A missing receipt is a harness error. No full-program credit.

```sh
case_dir=.cache/gp127-dos/branches_loops-bc31-small/case-000
PYTHON_JIT=1 nice -n10 .venv/bin/python -BP -m tools.dev.repro_word_function_dos \
  "$case_dir/SIMPLE.C" switch_fold "$case_dir/DSIMP01.C" sub_225a \
  --profile bc31-small --out .cache/simple-switch-vector 0 1 2 3 4 65535
```

Choose a fresh output directory for each comparison. GP127 Borland
SIMPLE failed 2/6 in 5.03 s. At input 0, 10 became 20. At input 3,
6 became 23. The other four inputs matched. Borland classify/sub_2212
matched all of 0, 1, 9, 10, 32767, 32768, 65532 and 65535 in 5.08 s.
The 27 December MS C SIMPLE switch_fold/sub_119e matched all six inputs
in 5.33 s using .cache/agent-tool-output/cov-1227/run-simple_control-msc51-small-s1/case-000.
Receipts under .cache/agent-tool-output/cov-1224/gp128/check{1,2,3}.
Scoped lint and ty passed. Twelve unit checks passed in 0.09 s.

### GP127 Both exits of a guarded switch, 31 December 2026

c58acd27e. The frontend retains the out-of-range successor of the
unsigned guard alongside its dispatch block. Both must survive final
partitioning. The default successor may itself be a branch. Strict and
inclusive unsigned comparisons, full-word immediates and both register
directions of ADD for doubling are covered. Native replay checks all
four slots for both BX ADD encodings. Signed guards, wrong operands,
unreadable tables and guard bypasses still refuse. This is conditional
inventory evidence only.

Scoped lint and ty passed. Native selection 123 passed, one warning
in 25.74 s. Installed selection 22 passed in 5.57 s. On Borland SIMPLE,
0x225a replays 4/4 slots, including a shared arm, default successor
0x2280. On MS C DENSW 0x1f60 the GP85 supplemental input replays
12/12 slots, default successor 0x1fc7. The frozen input still refuses
dispatch_target_unknown at index zero and publishes no targets.

Borland SIMPLE full_program with declared input returned 255/255 in
144.86 s under the original budgets. The comparator rejected RET 254,
STORE 4 and BRANCH 3. Suite exit 1, conditional. The generated function
still handles all in-range inputs as the selected middle arm, so this
does not prove the original switch over other inputs. No strict credit.
Evidence in .cache/agent-tool-output/cov-1224/gp127 and .cache/gp127-dos.

### GP126 Preserve completed worker failures, 31 December 2026

A failed harness decompilation now reports up to eight final unresolved
workers under diagnostics.decompile_recovery.worker_failures. Each
record links to the attempt-relative JSON and keeps the address, elapsed
time and bounded causes. Omitted and unreadable records have separate
counts. Only the current report's immediate attempt directories are
considered. The acceptance classifier never consumes these diagnostics.

Borland branches_loops without a declaration timed out in 127.48 s
(.cache/gp126-dos) after 0x140a had already refused in 1.50 s.
A fresh strict run (.cache/gp126b-dos) failed decompilation in 93.43 s.
Both ran the original under DOS (255), neither reached a rebuild.
The second report identifies 0x140a and 0x1441. Replaying the final
diagnostic projection on that report takes 0.08 s including startup
and also identifies 0x1461 as the caller dependency. Scoped lint and
ty passed. Result, runner and suite tests passed 116/116 in 28.41 s.
Evidence under .cache/agent-tool-output/cov-1224/gp126.

### GP125 Keep the CFG flag policy through final validation, 31 December 2026

60ed3df1d. SIMPLE 0x2291 recovered the same five call arguments,
but the late census rebuilt 1087 IR operations against 980. The
initial lift used proven dead flag writes and the ambient replay
retained those writes. The mismatch rejected the native caller and
all five CS checks. The CLI now shares one function policy from
the initial lift through the final snapshot. It restores the ambient
view on return. No relaxation of native graph equality or SP evidence.

The real blob test checks a SUB, a call and a later flag overwrite.
Both exits failed before and passed after, including installed Cython.
The installed selection passed 151 tests in 11.01 s with one dependency
warning. Eleven existing spy tests use source twins for internal calls
that bypass Python monkeypatches under Cython. CLI lint still exits
nonzero, with unchanged normalized diagnostics (ty reports 313).

At unchanged budgets the installed SIMPLE probe took 37.08 s
(GP124 28.53 s, GP123 81.28 s). Final binding valid at 5/5 sites,
no late capture failures. Borland DOS full_program took 97.52 s,
returned 255/255 and caught RET 254, STORE 4 and BRANCH 3.
Suite exit 1, conditional, no unconditional credit.
MS C BITNBR passed unconditionally at 255/255. RET 254, STORE 2
and BRANCH 2 all failed behavior comparison. See .cache/gp125-dos/
and .cache/agent-tool-output/cov-1224/gp125/ for retained results.

### GP124 Declared root paths and mixed stack transfers, 31 December 2026

aa368e728 and 2f7da3259. Prefer a completed declared root execution
for exact callsite CS preservation. Check universal leaf SP transfers
against live call coordinates alongside the declared transfers. Keep
the existing fallback, frame, physical return and freshness checks.
33a5d0fdc isolates source mocks and checks missing boundary evidence.

For branches_loops@bc31-small, path-backed records rose from 0/5 to
5/5 and setup fell from 8.671 to 1.637 s. SIMPLE 0x2291 went from
partial exit 4 in 81.28 s to conditional exit 5 in 28.53 s (120 s
timeout, 20 s rescue budget). All five scalar arguments survive in
source order (7, 6, 2, -4, 0). Native checks passed (239 with 30
skips and one warning, then 24, plus one installed test per change).
Scoped lint passed with unchanged ty diagnostics.

Real DOS full_program comparison passed in the 78.83 s suite run
without a rescue override. Original and rebuilt returned 255 with
matching output. RET (254), STORE (4) and BRANCH (3) each produced
behavior_failed. The suite exited 1 with proof_discharge=conditional
and full_program_accepted=false. No unconditional coverage credit.
See GP124 in known issues for the late CLI validation refusal.
Evidence in .cache/gp124b-dos/branches_loops-bc31-small/case-000
and .cache/agent-tool-output/cov-1224/gp124{,b}/.

### GP123 Single coverage check per stack transfer, 31 December 2026

1c4136581. The scoped SP accessor now uses the fresh solver's own
validated projection. The closed body route checks universal coverage.
A second access replays again and corrupted coverage counts refuse.
Logs in .cache/agent-tool-output/cov-1224/gp123. One access made two
projection calls before and one after. Scoped lint and ty passed.
107 Cython tests passed in 129.54 s, installed focused test in 6.33 s.
GP99 SIMPLE retained five scalar calls but expired at 0x229b (-1.466 s)
and exited 4 in 81.28 s. Structuring conditional, postprocess failed.
BITNBR full_program unconditional passed 255/255 in .cache/gp123-dos.
Return 254, store 2 and branch 2 all failed behavior. No new acceptance.

The same input with tools.dev.repro_entry_projection --call-path
completed in 0.816 s (direct.json). All five calls and the root
materialized with six raw, normalized and classified facts, zero
failures. Compare the selector's choice of evidence for this input.

### GP122 One declared traversal per scoped summary, 31 December 2026

edfcc00dd. GP121 diagnostic replay in a separate checkout placed a
declared traversal around each of premise and argument collection.
In all six nonempty pairs the five input verdicts matched a subset
of the seven premise verdicts (gp122/overlap). The scoped summary
now shares one traversal across these checks. Its lifetime ends before
the remaining reports. Both owners still check their live authority.
The universal path opens no new traversal.

Logs under .cache/agent-tool-output/cov-1224/gp122. The focused caller
regression went from two replays to one per collection. A warm collection
replays again. A changed callee byte after the premise causes refusal.
366 Cython tests passed, four frozen CMP16S tests skipped. Four installed
tests passed. Scoped lint passed with 57 unchanged ty findings.

GP99 SIMPLE input checks took 0.50–0.55 s before expiry versus GP121's
0.98–0.99 s. Overall 79.87 s, exit 4. Five scalar calls survived. No
overall speedup established. Structuring conditional, postprocess failed.
BITNBR passed full_program unconditional in .cache/gp122-dos, 255/255.
Return, store and branch controls failed behavior at 254, 2 and 2.
No new accepted cell.

### GP121 Scoped call diagnostics within one AST observation, 31 December 2026

7cda0d9d9. A sampled GP99 worker showed structured AST call diagnostics
in 382 of 400 samples during the first four seconds after the third
summary. Each scope's to_dict revalidates its invocation verdict. Start
the existing declared dependency traversal on the first scoped marker
and release it when the encoder finishes, including failed observations.
All markers still serialize their live verdicts. The ordinary declared
owner supplies the shared work bounds and inherits outer limits. The
20 s scoped rescue budget is unchanged.

Evidence under .cache/agent-tool-output/cov-1224/gp121. Two wrappers
replayed the same caller twice before and once after. The snapshot
matched independent JSON and a fresh observation detected changed code
bytes. Scoped lint passed, 32 existing ty findings. Installed subset
61 passed, four frozen CMP16S tests skipped (inputs absent). GP99
took 76.68 s, exit 4. The gap from third summary to first valid
binding was 2.65 s versus GP120's 4.74 s in single uninstrumented
runs. All five scalar calls survived. Structuring conditional,
postprocess failed. BITNBR full_program unconditional passed 255/255
in .cache/gp121-dos. Return, store and branch mutations all failed
behavior at 254, 2 and 2. No new acceptance.

### GP120 Native inventory growth across calls, 31 December 2026

e64d3ee6c. A canonical warm terminal fetch already owns a detached
whole-function clone. Keep it private under the existing source,
producer, deadline and capacity guards. Publish a detached selection
even when the consumer requests only a prefix. A selected block may
share descendants with an unselected block. Cold lifts and replacement
callbacks still require the original selective private copy.

Logs in .cache/agent-tool-output/cov-1224/gp120. The terminal growth
regression observed two full hits before and one after, including
deliberate mutation of an earlier publication. All three growth tests
passed on source. 123 native tests passed in both checkouts. Scoped
lint removed one complexity finding. Two existing generic syntax
findings and 69 existing ty diagnostics remain.

GP100 --tail-premise with INERTIA_DEBUG_SCOPED_PROJECTION=1 on GP99
matched the GP118 receipt and all five counts in each of eight rows.
Compare candidate.json with gp118/after.json. Work charges changed
with actual copies (largest local charge 15403 to 15712 of 20000).
No exhaustion. Premise 3.24 to 2.99 s in single runs. GP99 SIMPLE
took 80.73 s and exited 4. Five scalar calls survived but validation
still failed. No end-to-end speedup or new acceptance claimed.

BITNBR full_program unconditional passed 255/255 in .cache/gp120-dos.
Return, store and branch controls failed behavior at 254, 2 and 2.

### GP119 Expiry during a wrapper walk, 31 December 2026

dde904714. GP118 first expired 6.5 ms into overtime at the third
wrapper, 0x22b1. The generic authority refusal did not enter GP116's
absolute capture checks. Return CAPTURE_UNAVAILABLE for the observed
identical authority when its deadline expires during the walk.
Keep distinct authority checks and their mismatch reason.

Under .cache/agent-tool-output/cov-1224/gp119, red2 and green show
the deterministic expires_between_capture_and_wrapper regression.
Scoped lint and ty passed. 400 tests passed on Cython in 102.36 s.
Installed subset two passed in 7.46 s. GP99 SIMPLE expired before
the first wrapper this time (0x229b, -2.725 s). Exit 4 in 81.21 s,
structuring conditional, postprocess failed. All five scalar calls
survived. See verified-times, verified-out and verified-err.
BITNBR full_program unconditional passed 255/255 in .cache/gp119-dos.
Return 254, store 2 and branch 2 all yielded behavior_failed.
No new acceptance.

### GP118 Shared IR record encoding, 31 December 2026

c9dbc116f extends prepared value encoding to instruction, evidence,
block and expression nodes. Both traversals now share record builders.
The mixed graph test failed on repeated lazy IRBinaryValue traversal
before the change. Scoped lint and ty passed. 279 source graph and
import tests passed with the dedicated Cython backend in both checkouts.

Logs under .cache/agent-tool-output/cov-1224/gp118. GP100 with
INERTIA_DEBUG_SCOPED_PROJECTION=1 produced identical conditional
receipts and census summaries (probe.json and after.json). Prefix
22.30 to 21.62 s and premise 3.27 to 3.24 s in single runs.
Repeated 0x22b1 visits each materialized all 1113 facts with different
work charges. No evidence that the second visit can be discarded.

GP99 SIMPLE took 86.05 s (exit 4). No end-to-end speedup established.
All five scalar calls survived. Structuring conditional, postprocess
failed. The first expiry appeared during wrapper validation at 0x22b1.
BITNBR full_program unconditional in .cache/gp118-dos passed 255/255.
Return, store and branch mutations all failed behavior at 254, 2 and 2.
No new accepted cell.

### GP117 Shared validation comparison, 31 December 2026

80596d8d9 peels one identical field prefix and one matching tagged
payload prefix per tuple edge. Only identity and exact string equality
qualify. Remaining pairs still use ordered comparison with DAG memoization
and native fallback. No mutable evidence is cached between snapshots.

Evidence under .cache/agent-tool-output/cov-1224/gp117. Replay bench.py
with the GP100 projection arguments and --tail-premise. This diagnostic
wraps premise collection. Both snapshots had 173593 unique codegen tuples.
Six equal comparisons per build took 60.50–65.89 ms before and 24.44–29.89
ms after (before.err and candidate.err). Snapshot construction still took
99–294 ms. No end-to-end speedup established.

The queue regression failed before and passed on source and installed
Cython. 392 validation tests passed. Scoped lint passed with the same
25 existing ty findings on the atom module. The HANDOFF cross-opcode smoke
passed 1349 tests with two opt-in cases deselected in 41.97 s.
GP99 SIMPLE exited 4 in 82.61 s with all five scalar calls intact.
BITNBR passed full_program unconditional in .cache/gp117-dos, 255/255.
Return, store and branch mutations failed behavior at 254, 2 and 2.
No new accepted cell.

### GP116 Missing capture cannot prove equality, 31 December 2026

6f0d717be and 8192f38ab. With the GP99 input, slower diagnostic
runs could expire before both baseline and restoration. Comparing
only newly introduced failures then let identical unverified call
wrappers report stable and the terminal status become conditional.
DCE took about 75 ms in gp116/spans.jsonl.1190733. Its validation
summary took 3748 ms. These instrumented spans are diagnostic only.

A call capture refusal now survives direct comparison, both cache
scopes and rollback. Tail summaries and their cache descriptors carry
unavailable_call_captures derived from typed call issues. Marker sites
label rejected wrappers only. Existing GP103 invalid and missing tokens
remain unchanged. Other issues keep their existing comparison policy.

Red tests reproduced stable instead of failed (7.81 s) and a cached
result losing refusal details (2.77 s). Nineteen focused tests passed
in 25.27 s. The native selection plus one source-level rollback spy
passed 374 in 32.04 s. Compiled intra-module calls bypassed that test's
salvage mock. Scoped lint passed. The semantic collector is clean under
ty, tail_validation.py retains 57 diagnostics. See gp116 and gp116b
under .cache/agent-tool-output/cov-1224.

Installed subset five passed in 11.80 s. GP99 SIMPLE with the unchanged
budget returned partial C in 82.68 s (exit 4). Structuring conditional,
postprocess failed. The summary names all five rejected markers. First
expired capture 0x229b at 104267.10, 0.124 s late. All five scalar call
arguments still match simple_control.c. No new acceptance.

BITNBR full_program unconditional passed in .cache/gp116b-dos (255/255).
Return 254, store 2 and branch 2 all produced behavior_failed.

### GP115 Chain measured prefix work, 31 December 2026

61b9f6cbf. An extension moved single-use evidence but returned before
recording simulation work. A later CALL could never select the new
prefix. After both post-callback checks, retain the predecessor's
measured simulation cost plus the resumed CALL and fresh suffix.
Selection estimates exclude rechecks and synthetic advice. No work
is credited back, no budget changes and the old facts stay consumed.

The three-call differential failed with 626 followed by zero (2.92 s)
and passed after the fix (3.21 s). Native prefix and indirect controls
179 passed in 52.94 s. Scoped lint and ty retain their existing failures.
See .cache/agent-tool-output/cov-1224/gp115. The GP100 source probe
(prefix.err, after.err) shows the new 0x22bc capture with 6213 units
after the 4702-unit 0x22b1 prefix. The final 0x22cd call selects
0x22bc instead of restarting. Its receipt is identical. Time for the
last site fell from 0.98 to 0.74 s but local work rose from 10365 to
13084 units. Check charged work separately from wall time.

Installed subset 30 passed in 7.32 s. GP100 native probe retained the
GP114 receipt and census summary. Prefix 22.22 s, premise 3.34 s,
shared work 47122/128000 (previously 43739). GP99 Borland SIMPLE
0x2291 returned partial C in 83.26 s, exit 4. Both reopening checks
succeeded. The postprocess baseline was live, but validation of
optimization:dce saw five expired captures 0.21 s past the deadline.
The five scalar calls still match simple_control.c. No new acceptance.

BITNBR passed full_program unconditional in .cache/gp115-dos, 255/255.
Return 254, store 2 and branch 2 all produced behavior_failed.

### GP114 Indirect callee byte selection, 31 December 2026

The GP100 SIMPLE tail-premise trace separated 19 indirect projections
into eleven segment closure checks, four native copy selections and
four return-row checks. In the same synchronous authenticated call
consumption, an indirect view on the exact callee, scope, source and
boundary can copy all raw blocks instead of deriving a reachability
subset for copying. That selection cannot establish control flow.
Standalone calls still require their projection. The simulator must
independently validate reachable blocks, return rows and exit effects.

The focused test was red in 6.71 s and green in 6.76 s. The instrumented
source replay retained the same receipt and census summary. The four
copy projections disappeared and all fifteen other checks remained.
See trace.err and after.err in .cache/agent-tool-output/cov-1224/gp114.
Scope lint and ty remain red with unchanged diagnostics.

8a168aa1e. Native selection 160 passed in 105.53 s, installed subset
seven passed in 15.50 s. The GP100 installed premise probe retained
the GP113 receipt and census summary. Prefix 23.57 s, premise 3.42 s
(previously 25.90 and 3.78 s). The same GP99 Borland SIMPLE replay
took 88.38 s (previously 93.17 s). Structuring conditional, postprocess
failed, exit 4. Five scalar calls and arguments match simple_control.c.
First expired capture at 0x229b, wall 102401.77, 0.64 s late. Render
refresh still rejects lost BP-9 and BP-10 writes. No new acceptance.

BITNBR full_program unconditional passed in .cache/gp114-dos, 255/255.
Return 254, store 2 and branch 2 all produced behavior_failed.

### GP113 Direct interning of prepared IR values, 31 December 2026

897e29159 uses the graph traversal's existing dependency and cycle
checks for IRValue nodes. Prepared and lazy encoding share field
validation, canonical record keys, identity retention and publication.
No cross-capture state. A source-lane test observed the redundant
lazy calls before the change (1.75 s). Seven focused checks passed
in 1.91 s. Scoped lint and ty passed. Native selection in the build
checkout passed 291 tests in 32.59 s.

GP100 premise profiling in gp113/graph.err recorded 79 canonical entry
graph encodings in 921 ms, including 45 ms in JSON. The source twin
recorded 1091 values among 2046 nodes for the 0x225a graph. The isolated
native bench.py uses 1091 values, either leaves or sharing indices.
In the same checkout the seven-repeat median per traversal fell from
2.300 to 1.904 ms for leaves and 4.523 to 4.072 ms for indexed values.
This measurement is local to encoding. See the retained reports under
.cache/agent-tool-output/cov-1224/gp113.

Installed selection 291 passed in 31.80 s. GP100 live premise receipt
identical to GP112 (eight census visits, 3.779 s versus 3.914 s).
GP99 Borland SIMPLE 0x2291 with unchanged limits returned partial C
(exit 4, 93.17 s). Structuring conditional, postprocess failed.
First capture unavailable at 101571.62, 0.95 s beyond expiration.
All five scalar calls still match simple_control.c. No new acceptance.
BITNBR passed unconditional full_program under .cache/gp113-dos.
DOS 255/255. Return 254, store 2 and branch 2 all behavior_failed.

### GP112 One delta projection per scoped capture, 31 December 2026

563276223 groups positions only for an all-scoped multi-site capture
with the same source and context. Alias projects the whole-function
delta map once for that observation. Each retained result still has
to pass its own carrier, domain, physical instruction and fresh body
proof. Expiration refuses the group. No map survives the call. Other
captures keep independent checks.

The focused regression counted two maps instead of one (7.88 s).
Four focused checks passed in source (16.17 s) and installed (16.82 s),
including byte drift with two calls. Native alias and lowering selection
103 passed in 142.65 s. Validation now observes the identities of both
retained results once per walk, including on the second walk. Scoped
lint passed. ty retains 13 diagnostics. Using GP111 pair.py in the main
checkout, three-run median stable replay fell from 400.31 to 269.51 ms.
Evidence under .cache/agent-tool-output/cov-1224/gp112.

GP99 Borland SIMPLE with unchanged limits took 94.41 s. The stable
reopening interval fell from 1.74 to 0.87 s. Baseline collection now
finishes before expiration at wall 100757.43. The next collection
reports CAPTURE_UNAVAILABLE on all five sites at 100761.95 (1.42 s
late). The verdict regressed from conditional (exit 5) to partial
validation failure (exit 4). Structuring remains conditional. The
postprocess comparison cannot certify a tree whose inputs lost proof.
All five scalar calls and argument values still match simple_control.c.
This is diagnostic progress only. Do not count SIMPLE.

BITNBR passed full_program unconditional in .cache/gp112-dos.
DOS 255/255. Return 254, store 2 and branch 2 all behavior_failed.

### GP111 Match wrappers by physical site, 31 December 2026

512961bfe indexes plans once by physical callsite, consumes each
candidate once and still checks the entire authority, value use,
layout and SP writes. A duplicate marker cannot cover a missing site.
Two-site replay failed before the fix (7.97 s). Three focused tests
passed in source (16.62 s) and installed (17.67 s). Native 80 passed
in 98.41 s. Scoped lint and ty unchanged at 30 and 18 diagnostics.

The GP99 Borland SIMPLE run with the same 20 s scoped budget reduced
authority mismatch probes from 25 to one. Both stable checks matched
all five sites without probing unrelated calls. Their interval changed
from 1.75 to 1.74 s. No end-to-end speedup (103.49 s, exit 5). Both
verdicts remain conditional. All five calls and scalar arguments match
simple_control.c. First expired capture 0x229b, 1.33 s late. The BP-9
and BP-10 render refusal remains. No new acceptance.

BITNBR passed unconditional full_program under .cache/gp111-dos.
DOS 255/255, return 254, store 2 and branch 2 all behavior_failed.
Evidence under .cache/agent-tool-output/cov-1224/gp111.

### GP110 Reuse positions from this lowering's capture, 31 December 2026

3aefcf58d indexes scoped positions verified during the current entry
capture for existing wrappers. The source, caller, context, physical
instruction, binding carrier and callee must match by identity. Expired
or different evidence cannot supply a position. No index crosses a
walk. Fresh calls and the universal path keep their usual checks.

The two-site regression failed with four delta maps in 8.12 s before
the repair. Each walk now requests two maps. Four focused tests passed
in source (12.74 s) and installed (13.44 s), including byte drift and
expiry between observation and consumption. Native selection 78 passed
in 90.11 s. Scoped lint retains 30 diagnostics. ty reports 18 instead
of 21. Three-run stable lowering median on the declared fixture fell
from 169.110 to 119.303 ms, one body solve instead of two. Evidence
under .cache/agent-tool-output/cov-1224/gp110.


The first native SIMPLE replay reopened all five call bindings twice
but lost its scoped evidence before the postprocess baseline. Repeated
discard recovery then consumed the worker timeout (exit 3, 133.62 s).
The discard stage now checks the same source-specific expiration rule
as lowering before retrying cleanup. A replacement IR has its own
proof obligation. Baseline restoration and validation remain mandatory.
The test reached direct stack salvage before the repair (5.43 s) and
skipped it afterwards (5.40 s). Scoped lint and ty remain red with
the same 37 and 738 diagnostics respectively for this second change.

The 80286, 80386 and opcode table smoke selection passed 1349 tests
in 43.30 s with two opt-in cases deselected. Replaying the GP49
candidate masks found no changes across 9874 instructions and 2044
encodings. Exit 1 retains seven incomplete cells. This check covers
register masks only and does not establish instruction equivalence.

9732a6751 introduced a direct lowering import that stopped CLI startup.
0afe67505 moved the retry decision to validation. Runtime architecture
guard passed. Full architecture-check remains red (arch, archbaseline).
The revised validation and postprocess scope retains 37 lint and 732 ty
diagnostics. The native selection passed 36 tests in 26.31 s and the
installed partial-output selection passed five in 5.86 s.

Borland branches_loops SIMPLE 0x2291, GP99 declared input with the same
20 s scoped budget and 120 s timeout, returned conditional C (exit 5,
103.14 s). Both binding checks passed 5/5. The first unavailable
capture was at 0x229b at wall 99553.23, 1.13 s beyond expiration.
Postprocess rejected a changed candidate, skipped retries and restored
the previous output. Both retained verdicts are conditional. The CLI
rejected a render refresh that lost writes to BP-9 and BP-10. The
retained calls match simple_control.c in order and scalar class
(classify(7), sum_to(6), switch_fold(2), classify(-4), classify(0)).
See verified-{out,err,times} and verified.rc. No new acceptance.

BITNBR bitfield_neighbors@msc51-small passed full_program unconditional
in .cache/gp110c-dos. DOS returned 255 for both binaries. Return (254),
store (2) and branch (2) controls all produced behavior_failed.

### GP109 Build one scoped overlay per proof request, 31 December 2026

5c4a07472 bounds the coordinate, caller and complete-set checks of one
rescue in the existing dependency and native import scopes. Nothing
extends the rescue deadline. Refuse a context that expires on the final
check and retain EXPIRED to prevent another attempt on the same source.

Both controls failed before (6.83 s) and passed in source (6.54 s)
and installed (7.38 s). Native selection 26 passed in 54.18 s. Scoped
lint passed. ty still reports six diagnostics in scoped_call_overlay.py
(previously seven). The declared fixture's two direct overlay builds
took 116.1 and 115.2 ms before, 55.4 and 55.7 ms after. See
.cache/agent-tool-output/cov-1224/gp109 for the probes and logs.

SIMPLE now reaches the third summary with live proof, but remains
conditional at structuring. Later replay expired at the fifth CALL
(exit 4 in 86.20 s). See GP109 in known issues. BITNBR passed
full_program unconditional in .cache/gp109-dos with 255 for both DOS
executables. Return (254), store (2) and branch (2) each produced
behavior_failed.

### GP108 Source-only structuring replay, 31 December 2026

3a8dcf295 asks Lowering to check a replaced scoped source on the
narrow post-regeneration path even when no syntax changed. A retained
publication detects replacement but never authorizes the new source.
An expired overlay for the same artifact gets no new budget. The new
fixture failed before with the control passing (7.45 s), both passed
in source in 8.49 s. The installed selection passed 36 in 11.52 s.

6a06f5200 runs internal call spies and inspect-based assertions against
the matching source module. The same 26 failures reproduced on the old
and new native builds before this test change. All 34 order tests passed
in 5.83 s. The combined selection passed 52 in 28.58 s with native
regeneration checks. An unintended root collection from an empty path
was interrupted (92 collection errors in 56.09 s). Only explicit file
selections count here. Scoped lint and ty still report the same 61 and
66 diagnostics. Logs under .cache/agent-tool-output/cov-1224/gp108.

9c7474aec preserves the pre-Rewrite C snapshot for diagnostics and
rethrows the original PipelineHardError. Success and failures naming a
different function do not publish partial text. Four new tests failed
before (2.98 s), passed in source (3.10 s) and installed (3.73 s).
24 native postprocess tests passed in 4.11 s. The separate postprocess
selection retains 37 lint and 732 ty diagnostics, unchanged.

SIMPLE final structuring moved from failed to conditional. Rewrite
cannot reopen the call contexts. Exit 4 with partial C in 90.40 s
is an earlier stop, not a speedup. See GP108 in known issues. BITNBR
bitfield_neighbors@msc51-small passed full_program unconditional on
both builds. The final run in .cache/gp108b-dos returned 255 for both
executables. After isolating the second guest directory, return (254),
store (2) and branch (2) each produced behavior_failed (final-dos/control).

### GP107 Independent callers with one callee, 31 December 2026

65de94107 keeps both caller provenance and physical CALL checks when
the selected site belongs to a unique binding with the exact same
callee. Only the complete map's body proof supplies the delta. A
distinct offered callee still gets its own body solve. A binding
check alone grants no stack position. The controls reject either
caller independently and recheck changed source bytes on the next walk.

Before the repair the common-body control saw two solves and failed
while both refusal controls passed (7.20 s). All three passed in source
(6.97 s) and installed (7.73 s). Native Alias, Semantics and lowering
selection 47 passed in 89.34 s. Scoped lint passed. The same 14 ty
diagnostics remain across the two production files.

Three-walk medians on the GP106 fixtures in this run:
one site 221.303 to 154.049 ms (two body checks to one), two sites
563.642 to 446.783 ms (five net projections to four). Each site still
requests its own full map. Logs and probes under
.cache/agent-tool-output/cov-1224/gp107.

SIMPLE still fails both stages (exit 4, 110.22 s). See GP107 in known
issues for the changed source after the third collection. BITNBR
bitfield_neighbors@msc51-small passed full_program unconditional in
.cache/gp107-dos. DOS returned 255 for both builds and behavior_failed
for the return (254), store (2) and branch (2) controls.

### GP106 Selected stack delta and map lifetime, 31 December 2026

20c26cbad uses the verified whole-map delta for a unique selected
binding whose offered caller and callee are the retained objects.
Other offers still require their own proof. No map survives a solve.
Both the position proof and the direct stack solver now reject a map
that finished after the deadline. The typed refusal is CONTEXT_EXPIRED
at the position boundary.

One duplicate-proof control failed before, with the distinct offer
passing (6.55 s). Both late-map controls failed before (6.26 s).
All four passed in source (9.53 s) and installed (10.22 s).
25 native tests passed in 57.72 s. Scoped lint passed. ty still reports
13 diagnostics in scoped_call_stack_positions.py, down from 17.

The two-call fixture went from six to five delta proofs per walk.
Median over three walks fell from 619.766 to 495.935 ms. The declared
one-site fixture still checks two offers because its caller differs.
See .cache/agent-tool-output/cov-1224/gp106 for logs and probes.

SIMPLE still fails both stages (exit 4, 113.10 s). See GP106 in
known issues. BITNBR bitfield_neighbors@msc51-small passed full_program
unconditional in .cache/gp106-dos with 255 for both DOS builds. The
return (254), store (2) and branch (2) mutations all gave behavior_failed.

### GP105 Native facts for standalone scoped calls, 31 December 2026

1e1554e8c opens a native import request inside each scoped lowering
and scoped validation walk. Existing outer owners such as the CLI keep
their session. Standalone walks release facts on exit. The dependency
traversal, source rebinding, validation checks and deadlines stay intact.

The lifetime control failed before (6.05 s), then passed in source
(6.30 s) and installed (6.96 s). On the declared CALL fixture the median
of five separate validation walks fell from 402.335 to 209.600 ms.
25 native call tests passed in 57.88 s and 28 native fact controls in
3.35 s including callback mutation. The same scoped lint and ty debt
remains (30 and 21 diagnostics after location normalization). Logs and
probes under .cache/agent-tool-output/cov-1224/gp105.

SIMPLE 0x2291 still exits 4 (113.31 s), losing the third observation.
See GP105 in known issues for timing and repeated body checks. BITNBR
bitfield_neighbors@msc51-small passed full_program unconditional in
.cache/gp105-dos. DOS returned 255 for both builds and behavior_failed
for all three controls (return 254, store 2, branch 2).

### GP104 One dependency request for recovered calls, 31 December 2026

f3d28d5c9 opens the existing declared dependency traversal after a
universal refusal obtains a scoped overlay. The plan and entry capture
share that traversal, which closes on return or error. Explicit scopes
still start before revalidation. No overlay, proof or deadline is
extended into a later lowering. Universal success needs no traversal.

The two-call GP103 probe suggested delta authentication. A separate
62 s diagnostic run of SIMPLE (timeout, not acceptance) showed one
binding and five delta projections each during planning and capture.
Four capture projections took about 0.8 s each. The same dependencies
inside the validation traversal took about 0.24 s after the first.

The new dependency identity control failed before in 6.33 s and passed
in source (6.58 s) and installed (7.46 s). Native selection 24 passed
in 71.01 s. Scoped lint and ty remain red with the same 30 and 21
diagnostics respectively after location normalization. Evidence under
.cache/agent-tool-output/cov-1224/gp104.

Full SIMPLE 0x2291 still exits 4 in 108.95 s versus GP103 114.14 s.
Capture after rescue took 1.44 s versus 4.31 s. The third collection
loses the five inputs. See GP104 in known issues for both stage failures.
BITNBR bitfield_neighbors@msc51-small passed full_program unconditional
in .cache/gp104-dos with 255 for both builds. Return (254), store (2)
and branch (2) each failed the behavioral comparison as required.

### GP103 First rejected call contract, 31 December 2026

c966f48fb retains the first failing validation check and the untrusted
marker site separately. The original invalid and missing tokens remain
unchanged. INERTIA_DEBUG_PASS_TIMES records source identity, expiry
and monotonic time left for rejected scoped markers. The expiry control
failed before (6.67 s), passed in source (6.56 s) and installed (7.36 s).
140 native call tests passed in 126.55 s. Scoped lint and ty on the
validation owner passed. See .cache/agent-tool-output/cov-1224/gp103.

SIMPLE 0x2291 still fails both stages (exit 4, 114.14 s). All observed
rejections had matching source and expired authority. See GP103 in
known issues. BITNBR bitfield_neighbors@msc51-small passed full_program
unconditional in .cache/gp103-dos. DOS returned 255 for both builds and
behavior_failed for return (254), store (2) and branch (2) mutations.

### GP102 Scoped call proof lifetime in tail summaries, 31 December 2026

6b481f101 separates scoped and universal boundary entries. A live
publication requires validation before cache reuse. Only the counts,
typed issues and bound and transfer sites extend the key. A miss reuses
the observation from this collection. No instruction or compiler filter.

On the declared CALL fixture, both expiry and withdrawal used to return
a cached success while a cold lookup reported invalid input and a missing
argument at 0x1023. Both controls failed in 9.63 s before the repair.
They pass with restored authority too (source 11.40 s, installed 12.02 s).
The native cache and regeneration selection passed 16 in 34.31 s.
Scoped lint passed. The 58 existing ty diagnostics in tail_validation.py
were unchanged after normalizing locations. The HANDOFF 286/386 smoke
selection passed 1349 in 42.15 s with two opt-in cases deselected.
This checks lifting only. Evidence in .cache/agent-tool-output/cov-1224/gp102.

BITNBR bitfield_neighbors@msc51-small passed full_program unconditional
under DOS, original and rebuilt 255. Return (254), store and branch
(both 2) mutations each produced behavior_failed. See .cache/gp102-dos.
SIMPLE 0x2291 still exits 4 in 120.65 s. Structuring fails for five
calls and postprocess now fails for two. See GP102 in known issues.

### GP101 Indirect leaf exit projections, 31 December 2026

a02634d53 uses one freshly authenticated indirect projection to check
both coverage and returning exits when there are no nested call proofs.
Native producers run before indirect table authentication. A final
comparison with detached facts checks that the code graph stayed
current. Later observations and post-simulation checks remain separate.

The installed GP100 SIMPLE probe dropped from 41.89 to 35.66 s.
Excluding timings the JSON reports are identical. The same function
replay that timed out in GP99 returned partial C in 118.23 s, still
failing structuring. Five scalar call inputs match the source.
See [GP101 evidence](known-issues.md). No additional accepted cell.

The GP101 BITNBR control under `.cache/gp101-dos/` passed unconditional
full-program proof and DOS comparison at 255/255. Return, store and
branch mutations failed comparison at 254, 2 and 2.

### GP100 Isolated entry authentication timing, 31 December 2026

4d8fde526 adds `--tail-premise` to the declared projection probe.
It runs the IR prefix through segment state, fingerprints a codegen
with no structured body and then consumes the live entry premise.
The report separates those times and includes the premise census
rows in exit order. Only a conditional receipt yields exit zero.
This diagnostic cannot establish tail equivalence or cell acceptance.

Borland SIMPLE 0x2291 took 41.89 s on the installed build, including
32.48 s for the prefix and 4.79 s for the premise. Two later callsites
dominate the eight recorded visits. See [GP100 in known issues](known-issues.md)
for the command and controls. The GP99 timeout remains open.

### GP99 Same-walk call authority checks, 31 December 2026

22390fd8c removes duplicate scoped proof checks within one validator
walk. The two-call regression counts two checks instead of four.
A subsequent walk checks both again. Expiry between the capture and
wrapper still refuses. GP99 BITNBR passed unconditional full-program
DOS comparison (255/255) and all three mutations failed as expected
(254, 2, 2) under `.cache/gp99-dos/`.

The first measured SIMPLE tail collection took 2.23 s versus 3.65 s
previously. The complete function replay timed out, with the earlier
structuring problem still visible. No new cell or overall speedup
is claimed. See [GP99 evidence](known-issues.md).

### GP98 Renewing call evidence on a new projection, 31 December 2026

20b147b7b independently rebuilds expired call bindings for a new
SSA projection of the same declared caller. The old positions constrain
the wrapper layout. Only the new solve supplies evidence. The same
artifact, a disabled rescue or a changed projection outside the chain
cannot renew an expired proof. The focused test advances the clock
instead of sleeping. Installed Cython ran 23 selected tests in 27.63 s.

Borland SIMPLE main 0x2291 now rematerializes 5/5 calls after regeneration
and revalidates their bindings. Partial C matches the five source calls
and their scalar inputs. Structuring validation still fails and
postprocess remains conditional. No cell promotion. See GP98 in
[known issues](known-issues.md) for the timing and next reproducer.

The GP98 MS C 5.1 small BITNBR round trip under `.cache/gp98-dos/`
passed unconditional full-program proof and returned 255/255. Return,
store and branch controls all failed comparison (254, 2 and 2).

### GP96–97 Conditional stack inputs across regeneration, 31 December 2026

c750aaf41 records the incoming and returned SP of each completed
direct near call. A zero net transfer before caller cleanup requires a
balanced two-byte frame and unchanged SS and CS on every visit, the
same E8 target and continuation, a current declared selector proof
and a matching physical CALL. The only missing coordinate may be
the callee stack effect. The universal solver remains unchanged.

The loop regression projects the same native caller twice. A different
invocation or changed native byte invalidates reuse. 0ef4aed20 also
rechecks ordinary retained scoped bindings against a regenerated SSA
projection without restarting their deadline. Both old and new solves
must authorize the same position. An unrecorded publication still refuses.
The former strict xfail now passes. The installed Cython selection passed
22 tests in 22.37 s. Scoped lint passed. Scoped ty debt is unchanged.
No full gates or additional accepted cells.

GP96 MS C 5.1 small DOS evidence under `.cache/gp96-dos/`:

- DENSW used the same GP93 declared input and extra windows. The three
  physical dispatch sites in main have 14 completed visits. All three
  scalar calls survive in the partial payload. Main fails the argument
  source guard at 0x2018. See [known issues](known-issues.md).
  Dispatch still lacks eleven case results. No rebuilt DOS comparison.
- BITNBR passed full-program unconditional proof and DOS 255/255.
  Return, store and branch mutations failed comparison at 254, 2 and 2.

The Borland 3.1 small SIMPLE main replay still fails after the
original scoped budget expires. No expired proof was reused. See
[known issues](known-issues.md) for the before/after evidence.

### GP94–95 Selector consumption of a caller path, 31 December 2026

14626579f reuses a stack probe's paired native rows within one
caller replay. The current project, fresh helper boundary, return
coordinates, fetched bytes and each incoming frame must still bind.
Effects execute anew. The GP93 DENSW probe took 7.36 s in the source
checkout, down from 24.56 s, with the same declared inputs.

0bf6e76fb lets conditional selector induction discharge a missing
declared callee through a complete caller path. Each site uses the
intersection of preserved segments across its actual visits. The
bound instruction bytes join the fetch set for store separation and
are checked again when consuming the selector. The proof belongs to
the exact caller entry. No target-wide summary is published.

The original MS C DENSW 0x1ff0 projection refused at 0x2018 with
callee_missing. After resolving the switch calls, the existing stack
probe at 0x1ff6 was still required to have a RET closure. Collection,
sealing and callsite matching now agree on the original byte-proven
helper evidence. Controls cover a changed callee arm, a mismatched
callsite, a missing table, stale helper evidence and wrong scope.

Installed results under the two supplemental GP93 main read windows.
The call path took 7.72 s (previously 24.83 s). Both control-only
projections now succeed in 12.49 s combined. The DOS run (70.99 s)
reached partial main C covering 20 blocks and 134 bytes. All three
source dispatch call sites survived with one scalar argument each.
Structuring was conditional and unchanged. Postprocess reported
changed with call_interfaces: call stack input positions unproven.
The callee still emits only 37 and -1 conditionally. Neither function
is accepted. MS C BITNBR passed unconditionally at 255/255 and caught
all three mutations (254, 2, 2). No new accepted cell.

### GP93 Caller-driven near returns, 31 December 2026

69a7ca3a7 adds `--call-path` to tools.dev.repro_entry_projection. It
walks one declared caller with direct near callees and checked helper
probes. The root supplies all input state. A callee receives the actual
pushed frame and returns its live state, including memory, to the next
caller block. Each function uses the ordinary local census limit under
one shared declared-entry traversal and deadline. A missing read,
changed embedded observation or exhausted budget withholds the path.

MS C DENSW.EXE, main at 0x1ff0. Rebuild the GP91 declarations with
additional --data-span main:130:24 and --data-span main:1666:24 for
the CS switch table and the expected words at 0x25d2. Both are explicit
observations from main's snapshot. The original GP91 declaration
without these two root observations refused at 0x2018 in 6.26 s even
though the callee still declared the table.

The installed probe took 24.83 s. It computed the 12 consecutive calls
at 0x2018 and the two default calls, then returned 255 from main.
The callsites, continuations, RET sites and full published register
sets matched all 14 GP92 individual replays byte for byte. Focused
tests cover a reused loop site, feeding a result into the next call,
and negative controls. This is conditional execution under explicit
inputs. The generated CFG still needs preservation records bound to
the caller proof and a representation of all switch successors.

DENSW still failed after 56.20 s at main's 0x2018 preservation
obligation. Dispatch tails remained conditional and unchanged. MS C
BITNBR passed unconditionally (255/255) and rejected all three
corruptions (254, 2, 2). No additional matrix acceptance.

### GP92 Checked near returns, 31 December 2026

6672a5636 adds `--near-return` to tools.dev.repro_entry_projection.
A single declared path checks an unprefixed E8 at the declared
continuation minus three, its CS-relative destination, the incoming
SS:SP word, the actual C3 read after stores and the resulting CS and
SP. Only a matching frame publishes post-return registers. Internal
IP temporaries do not supply the continuation. A selector-dependent
backward JMP needs the original operand, decoded bytes, a nonwrapping
target in the live CS and agreement with the transferred value.

MS C DENSW.EXE at 0x1f60 using the GP91 declarations. All 14 replays
passed (38.73 s source, 38.29 s installed). The first 12 bind E8 at
0x2018 to 0x201b. The two default paths bind 0x203e to 0x2041 and
0x2058 to 0x205b. All returned at 0x1fef with eight checked stores,
SP advanced by two, unchanged SS/BP/SI/DI/DS/ES and the GP91 expected
AX results. Both ordinary control projections still passed in 6.95 s.

This establishes individual returns under observed inputs. It does
not show the caller reaches those states in order or that every
memory change is safe to carry across loop iterations. No scoped
preservation record is minted from these diagnostics.

DENSW still failed at main's 0x2018 call after 55.68 s. Both dispatch
tails stayed conditional and unchanged. MS C BITNBR passed the full
cycle unconditionally at 255/255 and rejected all three mutations
(return 254, store 2, branch 2). No new accepted cell.

### GP91 Repeated declared entries, 31 December 2026

The capture adapter accepts --callee-visits N for one callee. It
takes N ordered snapshots during one DOS run and emits independent
declarations. A swapped or mixed-session sequence refuses. Declarations
retain each visit's stack arguments and near return site. No entry is
merged with another or treated as a universal premise.

MS C DENSW.EXE with --main main:160:294 --callee callee_10:16:160
--data-span callee_10:130:24 --callee-visits 14. All 14 declarations
were read back and regenerated byte-identically. In 38.91 s the GP90
probe at 0x1f60 reached indices 0 through 11 in order from call 0x2018.
Stack arguments 12 and -3 bypassed the table from two other call sites.
An exploratory native IR walk to RET at the end of block 0x1fea
reported AX values 37, 102, 219, 301, 457, 523, 619, 734, 811,
937, 1054, 1199, 65535 and 65535, matching the source. This local
probe has no independent unit test and does not prove return linkage,
memory effects, the caller loop or generated C equivalence.

The program run using the first declaration still failed at main,
0x2018. The dispatch tails remained conditional and unchanged. The
full-program consumer still requires bound preservation evidence.
MS C BITNBR again passed unconditionally, 255/255, with all three
DOS mutations rejected (254, 2, 2). No new accepted cell.

### GP90 Reached switch memory, 31 December 2026

daac0ec6e splits native indirect discovery just before the pending
block. The ordinary single-target proof and the all-index diagnostic
share the walk. The latter now requires the decoded guard as the actual
predecessor, a proved CS and an in-range register. A default-only
path or an unknown argument no longer produces a target map. A frame
push aliasing the table through another SS selector fails earlier
with code_write_violation, now retained as transfer_failure.

MS C DENSW.EXE, 0x1f60, GP85 declaration. The installed diagnostic
replayed the stack probe and reached the AX guard with observed_index
zero. All twelve transfers checked under the reached memory in 5.02 s.
The frozen declaration refused at index zero in 4.85 s. These times
include project startup. The two ordinary projections took 7.12 s.
Other indices remain hypothetical under that memory. Prove the
distinct caller states, arm effects and default before widening the
single-edge projection or consuming it for the call at 0x2018.

DENSW still failed after 56.13 s. Both dispatch tails stayed conditional
and unchanged. The MS C BITNBR full cycle passed unconditionally at
255/255 and caught the return (254), store (2) and branch (2) changes.
Matrix acceptance counts are unchanged.

### GP88–89 Guarded CS table diagnostics, 31 December 2026

134e2e262 rechecks the unsigned guard against the final instruction
partition. A recovered arm can bypass the guard or enter its branch
without the comparison. Both now refuse. Repeated words remain legal.

92992b66e adds an opt-in diagnostic shared by declared functions. Run
`python -m tools.dev.repro_entry_projection EXE DECLARATION HEAD --switch-dispatch`.
Each index starts with CS, the guarded register and declared memory.
The native IR must reproduce the corresponding word's destination.
A single unknown or conflicting target withholds the entire map.

MS C DENSW.EXE at 0x1f60, under the GP85 supplemental observation,
reproduced 12/12 destinations (0x1f71 through 0x1fb3 in steps of six)
at 0x1fcd in 3.73 s including startup. The frozen declaration refused
at index zero in 3.66 s with dispatch_target_unknown. Both ordinary
control-only projections still succeeded in 6.83 s combined.
This does not establish the incoming state at dispatch. Prove the
prefix preserves the table and reaches the guard with the right CS,
then carry distinct successors and the default through validation.

The 57.72 s DOS run still failed at main (0x1ff0). Call 0x2018
lacks a preservation proof. Both dispatch tail checks were conditional
and unchanged, with only 37 and -1 emitted. MS C BITNBR passed the
unconditional full cycle again (255/255) and rejected all three DOS
mutations (return 254, store 2, branch 2). No new accepted cell.

### GP87 Relative jumps after a probe in a declared switch, 31 December 2026

56628ffd4 replays independently complete CALL preservation records from
the unchanged native rows before applying the relative-jump proof to the
conditional dispatch. A backward call which can wrap IP in a different
selector window still refuses, as does a changed helper after discovery.

MS C DENSW.EXE with the GP85 supplemental table observation. The original
0x1f60 refusal was a missing CS-preservation record at 0x1f66 on the
path to the pending relative jump at 0x1fc7. Both control projections now
succeed (6.95 s total compiled probe). The worker produced C for 7 blocks
and 45 bytes in 14.56 s. Structuring and postprocess both reported
conditional, changed=false. The C has the observed arm (37) and the
out-of-range result (-1). It does not implement the other eleven source
results. The source loops over all twelve and checks 12 and -3 as well.
Do not promote a single observed edge to a general switch or reuse it
for all callers.

The declared cell remains decompile_failed (55.97 s). At 0x1ff0 the
0x2018 CALL to 0x1f60 still has callee_missing, so no scoped edge was
admitted for 0x2033. No rebuilt DENSW or new matrix credit.
MS C BITNBR passed unconditionally (255/255). DOS rejected all three
mutations (return 254, store 2, branch 2).

### GP86 Reproduce declared IR failures with CLI setup, 31 December 2026

92268d2b2 routes the entry projection, condition register and near-call
diagnostics through the normal declared CLI loader. The previous direct
builder missed final lifter and helper setup. On GP85's supplemental MS C
DENSW input it failed before the worker's actual IR refusal.

With the same executable and declaration, tools.dev.repro_entry_projection
now reproduces the 0x1f60 scoped CFG refusal in 4.95 s and reports the
missing 0x1f60 callee at 0x2018 in 11.45 s for 0x1ff0 (exit 1 each).
This isolates errors from the 41.20 s full case. No change to acceptance.

### GP85 Captured inline tables and private decoding, 31 December 2026

The capture converter and invocation seed now distinguish matching data
observed wholly inside a native extent from a guest write. Admission
already verifies the bytes against the relocated module. The initial
memory owner supplies only explicitly observed bytes with the baseline
disabled. Changed native bytes and windows crossing an extent boundary
still refuse. Provisional switch inventories no longer register a caller
index before the entry has evaluated the actual edge.

Rebuild the supplemental DENSW input in a copy of the original capture
directory with tools.compiler_toolchain.declared_entry_capture build,
--main main:0xa0:0x126 --callee callee_10:0x10:0xa0
--data-span callee_10:0x82:24. The only change from the frozen
declaration was the observed 24-byte window at 0x1fd2. The source probe
closed the two declared heads in 6.68 s. The selected target was 0x1f71.
The unmodified declaration still lacks the table premise.

c0ece1fc2. Compiled suite, frozen input harness_failed as expected
(7.12 s). Supplemental input reached both functions (41.20 s,
decompile_failed). Dispatch 0x1f60 refused at IR reauthentication
with foreign_refusal, terminal_jump_selector_window_unproved at 0x1fc7
and a pending indirect at 0x1fca. Main 0x1ff0 refused at the unproved
0x2018 call. BITNBR passed unconditionally, 255/255. DOS rejected the
return, store and branch mutations (254, 2, 2). No new matrix credit.

### GP84 Probes before declared switches, 31 December 2026

7303e7713 admits a declared dispatch prefix through an authenticated
near stack probe. The complete conditional switch inventory supplies
decoding context only. The decoded call, frame, helper body and return
are checked again under the actual state. The probe may not store. The
table read still needs explicit input evidence and only the evaluated
edge can be published. Transported caller discovery remains unchanged.

The real MS C DENSW.EXE preflight stopped at the CALL at 0x1f66 before
the change. The source probe now returns to 0x1f69 and reaches 0x1fca
through 0x1fc2. The frozen declaration supplies the return frame and
arguments but no table memory. Twelve words occupy 0x1fd2..0x1fe9
inside the declared 0x1f60..0x1fef extent. The original suite remains
harness_failed, closure_refused, pending head 0x1f60 (5.88 s before,
7.12 s after). No new matrix credit.
MS C BITNBR remained unconditional, 255/255, with all three controls
detected (return 254, store 2, branch 2).

### GP83 Fetched code and guest writes, 31 December 2026

c0fe542d0 checks the current fetched-code bounds before scanning individual
instruction spans. Ordinary and repeated stores, service writes, resize
metadata and replayed leaf stores use the same half-open overlap check.
Gaps, overlapping bounds and foreign inputs still require exact checks.
No change to admission, work limits, materialization or return checks.

On the first eleven LONGSHFT.EXE 0x223e calls, 1382 writes skipped 141804
span comparisons. A separate exhaustive comparison found no overlap.
The diagnostic counts measure work avoided, not overall speed. Single
serial compiled probes with existing caches took 9.40 s before and 9.53 s
after. Adding the producer to the identity check costs 24 more units
through 0x23dd (131901/128000 shared). The same 11/13 intermediate records
completed. At 0x23b9 all four counts remained 4765 with zero failures.
The next census still refused and no scoped calls survived.

The declared Borland cell failed in 81.92 s. The worker reported shared
work 128004, scope_absent and Alias unknown_refuse at 0x223e. Postprocess
first failed at 0x2212. No new matrix credit.
MS C BITNBR passed with unconditional full-program proof (255/255).
The return, store and branch controls failed as expected (254, 2, 2).

### GP82 Scheduled branch observations, 31 December 2026

05d2c4300 reuses the latest callback-free terminal branch observation
only when both repeat checks permit it. A changed entry invalidates the
candidate. Every block that withheld a meet input still runs independent
replay. No opcode, function or compiler exceptions and no budget change.

Borland LONGSHFT.EXE 0x223e completed 11/13 intermediate records, up
from 10. At 0x23b9 all four counts reached 4765 with zero failures
and 19568/20000 local work. At 0x23dd the shared census exhausted
131877/128000, local 8079. No scoped calls survived. On the first ten
common sites, charged work fell from 109704 to 103969. Single serial
compiled runs with existing caches took 5.36 vs 5.50 s for those sites
and 8.67 vs 9.40 s for setup. No wall-time improvement established.

The declared cell failed in 81.39 s with shared work 128004, scope_absent
and Alias unknown_refuse at 0x223e. Postprocess first failed at 0x2212.
No new matrix credit.
MS C BITNBR passed unconditionally (255/255). Return, store and branch
mutations all failed behavior comparison (254, 2, 2 respectively).

### GP81 Native terminal projection growth, 31 December 2026

835ddd55b hands a freshly cloned warm native surface to a growing terminal
census once. The retained projection gets an independent copy of the new
rows. Cold lifts, replaced producers and ordinary hits keep the previous
detachment rules. The projection cannot supply a wider prefix on the
strength of a shorter selection. No budget change.

Borland LONGSHFT.EXE 0x223e, 8.67 s compiled probe. The collector now
completes 10/13 records (previously 8). At 0x2371 all four counts reached
4141 with zero failures, 18974 local work. At 0x2395 the counts reached
4453 with zero failures, 19290 local work. At 0x23b9 local work was
18036/20000 but shared work reached 128001/128000. The selector refused
and retained no scoped calls (128004 shared after setup). These ten
intermediate records do not establish the selector invariant.

The declared long_shift cell failed in 80.31 s. The worker reported
selector budget exhaustion (132669 shared), scope_absent and Alias
unknown_refuse at 0x223e. First unresolved postprocess was 0x2212.
No new matrix credit.
MS C BITNBR passed unconditionally (255/255) and all three behavior
mismatches were detected (return 254, store 2, branch 2).

### GP79–80 Selector refusal evidence, 31 December 2026

959aaf83a and bf213cddf separate the selector's intermediate callsites
from admitted preservation evidence and report visited predecessor CS
values on a failed block-head fetch. No proof or budget rule changed.

Borland LONGSHFT.EXE 0x223e, standalone projection 8.67 s. Both the
projection and the clean worker retained the first eight callsites
through 0x234d. Both refused CS at 0x2265. Eight incoming exits carried
501 and six were unknown. The first unknown by address was 0x2380 after
0x2371. The standalone run also reported selector budget exhaustion
(6384 local, 128118 shared). The full worker did not (6603 local,
120059 shared). The earlier missing proof at 0x2253 was downstream of
the selector refusal. The scoped view received no admitted records.
The declared cell still failed decompilation. No matrix credit.
BITNBR passed unconditionally under DOS (255/255). Return, store and
branch mutations failed behavior comparison (254, 2, 2).

### GP78 Nested universal leaf exits, 31 December 2026

8659ad2aa allows a nested leaf to reuse scratch exits only after the
ordinary census has materialized all its rows. Require the same outer CALL
object, live SS/SP/IP frame, universal closure, input state, source and
effect owners. Recheck the inner store slice against the current manifest,
including overwritten bytes. The ordinary path still authenticates the
nested call, checks fetched bytes and reconciles the returns. A changed
entry runs the callee again. No limits changed.

Borland LONGSHFT.EXE main 0x223e, compiled projection 8.36 s. Local work
at 0x234d fell from 19917 to 17226 with all 3136 rows materialized and
zero failures. Shared work fell from 91293 to 81885. First local exhaustion
remains 0x2371 (20041/20000, shared 101926/128000, 2894 raw, normalized,
classified and materialized, zero row failures). The selector still
reports cs_unbound at 0x2265. No new matrix credit.

The standalone collector confirmed 8/13 calls. The declared DOS suite
used identical LONGSHFT.EXE bytes but failed decompilation in 69.82 s.
At 0x223e the scoped CFG reported APPLICATION_EMPTY. Its first jump refusal
at 0x2286 lacked a bound proof for 0x2253. Jump counts were 55/13/13/0/13.
Four tail failures remain, first unresolved 0x2212 (postprocess).
BITNBR passed unconditionally (255/255), with all three negative controls
detected (return 254, store 2, branch 2).

### GP76–77 Helper topology and native caller comparisons, 31 December 2026

bab420f4f shares a single helper copy hint across sibling scratch contexts
only for an identical head, continuation and full ordered successor graph.
The helper bytes, native effects and live predecessor closure remain checked.
f9b5fea16 retains the complete frozen pairs compared for caller LOAD/CALL
maps under the owned solver. A partial cutoff never supplies a whole-block
verdict. Changed native objects still require fresh comparisons.

Borland LONGSHFT.EXE (0x223e) on the same binary and declaration gained
one successful record, 8/13. At 0x2329 work fell from 18411 to 17498.
At 0x234d all four fact counts reached 3136, zero failures, work 19917
local and 91293 shared. First exhaustion moved to 0x2371 (20001 local,
111294 shared, 2203 classified, 2202 materialized, one refusal).
The MS C CHARBND projection at 0x20b6 fell from 18655 through 18270 to
17843. Its next stop 0x20ce still exceeds the local bound. Limits unchanged.
BITNBR passed unconditionally in DOS (255/255). Return, store and branch
mutations failed behavior comparison (254, 2, 2).
Declared long_shift@bc31-small still failed decompilation in 78.35 s.
The first unresolved function was 0x2212 in postprocess. Four functions
failed tail validation and 0x223e refused Alias consumption (unknown_refuse).
No new matrix credit.

### GP75 One helper import per feasibility crossing, 31 December 2026

714ffe3e1 shares the authenticated helper body between the fetched-byte
census and simulation of one scratch CALL. Every subsequent visit imports
again. Code protection, caller bytes and exit reconciliation remain live.
This applies to helper certificates across programs. It changes no opcode
semantics, proof limits or acceptance criteria.

MS C CHARBND.EXE 0x2019, compiled projection in 31.85 s, first exhaustion
at 0x20ce. The previous helper domain refusal gave way to
census_work_exceeded (20041/20000 local, 102327/128000 shared, 1688 raw,
normalized, classified and materialized, zero row failures). This is the
first observed overrun, not the cost of a completed proof.
BITNBR passed unconditionally under DOS (255/255). Return, store and
branch mutations all failed behavior comparison (254, 2, 2).
The declared CHARBND cell still failed decompilation in 147.32 s.
Alias consumption refused unknown_refuse at 0x2019. No matrix credit.

### GP74 Native binding during callee LOAD analysis, 31 December 2026

3b07c20d6 retains full native comparisons already made by the owned
callee LOAD map. The same frozen pair in the same census can reuse
the verdict. LOAD callbacks still recheck the current instruction.
A replaced solver cannot publish the verdict and a new native block
must bind again. The proof limits are unchanged.

The GP71 CHARBND entry probe now completes the 0x20b6 census in 18655
local units (82945 shared), all four fact counts 1744 and no failures.
The installed probe took 26.58 s and exited 1. The next stop, 0x20ce,
reports call_boundary_unproven after 13034 local units. The installed
selector reports cs_unbound at 0x20d1. An instrumented source replay
found zero remaining domains in the helper surface rejection. The entry
and full cell remain unproved. No new matrix credit.

Strict word_comparisons@msc51-small passed in 100.33 s with 8/8
functions and unconditional full-program proof. DOS returned 255
for both binaries. Return, store and branch mutations returned 254,
4 and 1 respectively, all behavior_failed.

### GP73 Return-path feasibility in MS C helpers, 31 December 2026

The GP72 native selection is a hint for the helper feasibility walk.
Before restricting the walk, check the full current predecessor map.
Require the head, the single proven return and every incoming route,
including cycles. Missing predecessors, duplicate blocks or a missing
terminal keep the full scope. Only the ordinary solver can prove dead
edges. A restricted walk without such evidence cannot narrow the live
scope. The complete byte census and the budgets remain unchanged.

Raising the cache capacity alone to eight did not clear 0x209e on the
GP72 probe. The restricted walk alone brought 0x2086 to 14959 units
but still exhausted the next census. Together, six raw variants and
the restricted walk cleared 0x209e. The request retains at most 256
native blocks and the separate per-census detached index now also
enforces a total of 256 blocks. An oversized selection is still returned
but cannot evict a resident selection or enter that index.

Under a1407bfac the original GP71 entry probe took 26.79 s in the
installed build. The 0x209e census used 18877/20000 local units and
70503/128000 shared. All four fact counts reached 1608 with zero
failures. The first exhaustion is now 0x20b6 at instruction 0x209e,
20001 local, 91630 shared, 1607 materialized of 1608 classified.
0x20ce still reports call_boundary_unproven. The entry probe exited 1.
The whole CHARBND cell was not rerun after GP72. No acceptance credit.

The strict MS C bitfield_neighbors full program passed unconditionally
again. Original and rebuild returned 255. DOSBox detected all three
mutations at 254, 2 and 2. The matrix count is unchanged.

### GP72 Return-path native copies, 31 December 2026

ae00d728c limits detached native IR for authenticated helper calls to
the predecessors of a single proven continuation. This changes copying
only. Every block still participates in the byte census. Simulation
still checks feasibility, effects and binding to native rows. The
selection includes cycles and all predecessor alternatives. Broken
graphs and missing or multiple returns retain full copies. Repeated
selections of complete blocks can share detached rows only inside a
census for the same projection identity and exact block keys. Indexes
are separate. Truncated prefixes still get independent copies.

On the GP71 MS C char_boundaries probe the 41-block helper has three
return-path blocks. Shared work through 0x206e fell from 57263 to 39765
with identical materialization counts. The stop at 0x2086 now succeeds
with 17659/20000 local work and 58569 shared. Raw, normalized, classified
and materialized counts are each 1179 with zero failures. The first
local exhaustion moved to 0x209e (20001/20000, shared 79696/128000)
at 0x1f66 in 0x1f60. Inspect repeated feasibility and helper crossings
there. The final observed 0x20ce now reports call_boundary_unproven.
Setup took 27.08 s vs 24.39 s before. No wall-time improvement claimed.

The declared second24 replay rebuilt the identical input and returned
255 under DOS. Five helper functions were conditional. Main 0x2019
still refused at IR with five budget obligations. The suite exited 1,
decompile_failed in 141.78 s. No rebuilt behavior or cell credit.

The strict MS C bitfield_neighbors control passed full_program with
unconditional proof. Original and rebuilt returned 255. DOSBox caught
all three mutations (254, 2, 2). The matrix denominator is unchanged.

### GP70 Isolated 386EX addressing and DOS replay, 31 December 2026

b10adf309 gives the 80386 hardware verifier a dedicated 386EX project.
The corpus documents invalid SIB forms with a suppressed index and
non-unit scale in borrow/80386/README.md lines 231–240. Only that
profile scales the base for these forms, including segment-limit
checks. Normal DOS projects retain architectural addressing. The
opcode list excluding SIB traces as oracle defects has been removed.

The two-worker audit with --cpu all --limit-per-file 4 covered 5068
records in 1267 files. All 4315 required comparisons passed, including
the five GP69 differences. Of the former 16 oracle exclusions, eight
became required and eight follow the existing fault exclusion. All
eight vector-13 cases passed separate direct checks. Counts outside
the required lane were 150 pyvex-proven, 264 undefined and 339 outside
scope. There were 47 modeled port inputs. This sample leaves full
vector coverage open.

The strict bitfield_neighbors@msc51-small full program passed again
with unconditional proof. Original and rebuilt returned 255. DOSBox
rejected the changed return (254), missing store (2) and inverted
branch (2). This rechecks an existing cell. Matrix totals are unchanged.

### GP66 Cross-CPU input-width checks, 31 December 2026

The unregistered DX input helper returned a symbolic 32-bit value even
for byte and word reads, clobbering AH or failing a 16-bit shift. In
ce1be3038 both CPU verifiers use the existing all-ones no-device input
at the requested width for concrete unhandled reads. Keep explicit
handlers and symbolic ports untouched. Audit schema 3 reports model use.
This checks CPU effects under that assumption, without proving device
behavior or compiler-cell equivalence.

### GP65 Strict MS C BITNBR replay, 31 December 2026

On 6499c08fa the unchanged first16 bitfield_neighbors@msc51-small
case recovered the unconditional full-program pass lost in GP58.
No entry declaration was supplied. Suite exit 0, full_program_accepted
true, 79.15 s elapsed with 72.32 s in decompilation. The four application
functions and the modeled startup helper have stable tail stages.
The helper does not establish CRT equivalence. One machine uninitialized
read remains visible on main. This restores an individual prior result.
The strict Borland case and the broader matrix remain open.

The source and emitted main ASTs have four calls in the same order.
Score, add, disarm and score each take an object pointer, and add
also takes a scalar. The emitted C uses packed words rather than named
bitfields. The proof concerns observable effects, not recovery of field names.
Original and rebuilt DOS results were both 255 with empty stdout.
A second DOSBox run compared those executables and rejected three source
mutations. Return 254, omitted level update and inverted first level
check returned 254, 2 and 2 respectively, each behavior_failed.

See .cache/gp65-dos/bitfield_neighbors-msc51-small and GP65 in
[known issues](known-issues.md) for evidence paths and hashes.

### GP64 Strict MS C CMP16 replay, 31 December 2026

On 2e9f604da, word_comparisons@msc51-small passed the unchanged first16
suite with full_program_accepted=true and unconditional proof. The run
took 116.07 s, including 109.41 s decompilation under the 120 s budget.
This rechecks a historical pass and adds no new cell. The GP63 timeout
remains evidence of timing variability. No whole-suite claim.

- Original SHA256 be15d9c8d6bcd5d3b148efab0de1b404bf51839af6bfd3db53a9d0d4e6a381f0.
  Rebuilt SHA256 ed2debe7012937b4e7febc81d78ab2d4376bd7c74d022d22f4e14ab55fab88e6.
- All eight results were ok. The 12CDh C payload hash is
  6de1e2dac8e606365e913c8c2879b62854ba50aff8f5b0a0ce759b24a06e249c.
  Clang AST checks on source and emitted C counted the same 20 helper
  calls, all scalar arguments, with counts 3/5/5/2/2/3 in source
  definition order. This checks argument classes, not signedness.
- DOS executions returned 255 with empty output. An independent DOSBox
  replay matched. Changing the return to 254, omitting the signed
  comparison mask update and inverting the first check yielded 254, 4
  and 1 respectively. The comparator reported behavior_failed for all.
- Local evidence in .cache/gp64-dos/word_comparisons-msc51-small and
  .cache/agent-tool-output/cov-1224 includes gp36/resume.XxhY8D,
  gp36/resume.uv1Ldy, gp36/resume.H5iz9I and gp64/cmp16-msc51/controls.json.

### Instruction screen and DOS rechecks, 30 December 2026 (GP62–63)

On 4242bba6d the first-case 80286/80386 screen improved from 14 to
nine failures with unchanged comparison and exclusion counts. E8 and
indexed immediate CMP improved. See [GP62–63 evidence](known-issues.md).
The MS C word_comparisons log reports 8/8 validation passes but exceeded
the 120 s decompilation deadline. The declared BC31 bitfield_neighbors
DOS replay matched with conditional proof. Keep both strict cells open.

### BITNBR recheck, 30 December 2026 (GP58)

The December 27 unconditional MS C result is historical. On 9657acfcc
the identical executable fails strict validation at main (0x11a2).
Borland strict main (0x1423) remains conditional. Both original programs
returned 255 and neither strict run reached rebuild. At the separately
declared Borland load all four functions were conditional, both DOS
executions returned 255 and all three mutations were detected. Keep the
strict cells open. See GP58 in [known issues](known-issues.md).

### Feedback time and enforcement

| Measurement | Development target |
| --- | ---: |
| One IR operation | < 10 ms |
| Isolated analysis | < 100 ms |
| Small function on an initialized worker | < 1 s |
| Small program | < 10 s |
| Focused regression including setup | < 30 s |

Record wall time, cache state, worker count and host load. Separate startup,
catalog matching, lifting, repeated analyses and validation. A missed target
triggers profiling. Keep acceptance deadlines unchanged. Follow the
[troubleshooting thresholds](../AGENTS.md#fast-troubleshooting-mandatory)
before repeating an expensive probe.

Use automatic gates for observable violations. Run `make ruff-policy-check`
before Make autofixes. Keep the changed-line type, documentation, owned
access and loud-exception checks in `lint-iteration`. Run `quality-hard`
and `test-pipeline` with the project interpreter at integration. Require
negative controls for proof changes, including a classified fact without
materialization and a case where unknown evidence must preserve live code.
Review semantic ownership and source fidelity against the original input.

### When to consider Rust

Keep Cython as the default. First remove repeated work and measure cold and
warm runs separately. Consider a Rust experiment only for an isolated,
typed component with little Python object traffic and a reproducible cost
of at least 15% of representative end-to-end wall time after optimization.
This is a prioritization threshold. It grants no acceptance credit.

Keep both implementations selectable under the
[backend migration policy](frontend-backend-migration-policy.md). Compare
identical input bytes, typed effects, refusals, counters, emitted C and
validation outcomes, including corrupted controls. Record repeated
end-to-end timings and peak memory on the same host. Switch defaults only
with parity and a meaningful improvement beyond run-to-run variation.

### The Borland data-group image restores the seventh record, 30 December 2026

`struct_array_fields@bc31-small` passes again with conditional proof, and so do
the two MS C cells that bind the image. The four records that bind no image were
not re-run; their link line is unchanged. The repair stays in the
toolchain layer; the decompiler is unchanged (known issues, "The Borland data
group starts at its first data segment, and the image object leads the link").

- `tools/compiler_toolchain/msc6_data_group_image.py` proves the default group
  of a Turbo Link map from its detailed rows: the paragraph of the lowest
  `G=DGROUP` row, with every such row ending within one 64 KiB window above it.
  An origin table, when a map prints one, decides alone as before.
- `CompilerToolchain.link_argv` takes leading objects. The four registry
  profiles and the built-in MS C 6 profile bind `{leading_objs}` first in
  `link_argument` and render it with `leading_object_format`. With an image
  bound the runner links `INERTIA.OBJ` first; without one every link line is
  byte for byte the previous one.
- Reruns under the frozen budgets on a quiet host: `struct_array_fields@bc31-small`
  97 s, `struct_array_fields@msc51-small` 116 s and `globals_statics@msc51-small`
  83 s, each `passed`, scope `full_program`, proof `conditional`. The other four
  records bind no image, so their link line did not change.
- Controls: `tests/integration/test_msc6_data_group_image_dos.py` runs MS C 6
  and Borland C++ 3.1, each placed at 23 and at 24 after one image byte
  changes; the static tests keep their refusals (a foreign group name, a row
  outside the window, an origin table above detailed rows, a link template
  without the leading slot).

The December records stay at **7/48 distinct round trips**; no cell is
promoted because `main` stays conditional. Evidence: `.cache/matrix-1224a/run/`
and `run-dec30-stale/*-before-leading`, `*-before-image`; verdicts in
`.cache/matrix-1224a/verdicts.txt`; logs under
`.cache/agent-tool-output/cov-1224/dgi/`.

### The declared pass of the second batch on the fourteenth-change tree, 30 December 2026

The declared lane ran the 44 cells that have a declared input on `50ff57d0f` under
the frozen budgets on a quiet host: restarted at 06:36:11 after the reboot, 43 cells in
1 h 44 min at load 1.2 to 2.5, and `word32_comparisons@msc51-small` by hand at 08:30
after its 29 December directory moved to `run-dec29-stale/`. **6 pass with conditional
proof** (`enum_union_overlay` and `nested_loop_goto` under both compilers,
`struct_array_fields@msc51-small`, `globals_statics@msc51-small`), 36 end
`decompile_failed`, one `recompile_failed` and one `harness_failed`. The December
records stay at **7/48 distinct round trips**; six of the seven reproduce on this tree.

- `struct_array_fields@bc31-small` does not: since 28 December the rebuild links the
  original data group when the generated code reads DS storage by offset, and the tool
  reads MS C linker maps only. For the Borland map it reports "generated code reads DS
  storage by offset but the original data group is unavailable" and the rebuilt program
  is not run, although its four functions are `conditional` as before (known issues,
  "The declared pass of 30 December").
- 19 cells hold a first refusal "Alias consumption refused: IR evidence is unknown_refuse".
  In 18 of them the typed cause is four `budget_exceeded` obligations with
  `call_budget_exhausted: 0` and `view_failure: scope_absent`: the request ledger spent
  on the call-site derivations of one function (known issues, "A many-call `main` spends
  the request ledger on the same callee"). Sixteen of the eighteen functions are `main`
  by the cell's extent line; the two MS C cells `scalar_types_io` and
  `sortdemo_patterns` name no main there.
- 13 cells stop at "declared entry scoped CFG is unproved", three at
  `call_stack_input_missing`, three at "GP stack-restore facts were classified but none
  materialized", two each at the carry-bit Lowering materialization, a destructive
  rejected postprocess delta, a function-parameter class mismatch and missing call
  contexts; the rest are single cells (gcc syntax in `library_call_boundary` and
  `long_arith@bc31-small`, a duplicate branch surface in `sortdemo_interactions@bc31-small`).
- `dense_switch@msc51-small` fails its declared preflight: "declared closure incomplete:
  pending_heads=[0x1f60]".

Evidence: `.cache/matrix-1224a/run/` (per cell `report.json` and
`coverage-result.json`), `verdicts.txt`, `cell-log.txt`, `quiet-run-log.txt`;
`.cache/agent-tool-output/cov-1224/pass1230/` (`refusal_families.txt`, `cell_table.txt`).

### A JCC's flag test takes its typed fact, 29 December 2026

Borland's 32-bit signed compare (`cmp hi; jl; jne; cmp lo; jb`) left the
`jne` arm of a composite goto condition as a read of the entry flags, and
the validator refused the output as `branch-condition:missing-surface`. The
same-block register projection pass of Structuring had found the `jne`'s
comparison node by its exact key and skipped it because its operator is not
its fact's kind; such a node is now retyped in taken sense when it is the
only comparison that resolves to its fact, and the negated operand
comparison and an ambiguous key stay. The tests are red from source and
green from source and compiled (50; the compiled focused selection passes
375). Before the repair, eight of the ten
replayed functions of the December family still failed; three were already
`conditional`. `compare32@bc31-small` 0x2212 now passes the semantic guard
and stops at the gcc check: the 32-bit argument and return through DX:AX is
the next contract, at Types/Widening. 0x2397 of the same cell moved to
`conditional`; the signed two-test predicates (`jg`, `jl`) of 0x2239 and of
`mixwidth@bc31` 0x2212 keep two comparisons under one key and stay open
(known issues, "A JCC's flag test takes
its typed fact"). No round trip changed; the second batch stays at **7/48**
on the December records.

### A JCC's two flag tests take their typed fact, 29 December 2026

The signed two-test predicates left open above are closed for a predicate
under a structured condition: the `jg` at 0x225E of `compare32@bc31-small`
0x2239 is `ZF == 0 && SF == OF`, in the tree four comparison nodes of one
key, two of them nested in the equality `SF == OF`, under one `And` inside a
composite condition of two JCCs. Structuring now takes the lowest node that
holds each of the fact's in-condition comparisons exactly once as the
predicate: one comparison for a one-test family, a logical combination that
holds no other comparison for a two-test family, and only when the predicate
reads exactly the status-flag bits of its family through masks of one
packed-flags word. Two tightenings came with it, both red before: a lone
`ZF == 0` of a `jg` and a flag test outside every condition were retyped
before and stay now. Tests red on master's compiled module, green from
source (63) and compiled; the compiled focused selection passes 388.
Compiled replays: `compare32@bc31-small` 0x2239 and `mixwidth@bc31-small`
0x2212 moved from `validation_failed` with `missing-surface` to
`conditional`; 0x2212 and 0x2397 unchanged. Cython rejects comprehensions
inside `ccall` functions, which cost one failed build. The two
`char_boundaries` functions keep `missing-surface` and are traced: their only
node under the `jge` key already compares the fact's operands with the
inverse operator and carries no typed tag (known issues, "A JCC's two flag
tests take their typed fact"). No round trip changed; the second batch
stays at **7/48** on the December records.

### The wide stack proof reads the high word first, and callers project through the retained callee, 30 December 2026

`compare32@bc31` 0x2212 (`select_max`) kept four scalar formals for two `long` arguments
after its return was proven: the Widening width proof read only `mov low; mov high; cmp
high` and `mov ax; mov dx`, where Borland compares, returns and seeds its carry chains
high word first, and the caller-width projection could not see the callee the decompiler
retained, so four word pushes stayed four arguments and the positive-BP plan refused the
two wide body entries. Widening now orients the mov pair by its offsets and lets a proven
compare or carry chain own its movs; Lowering projects the callers through the retained
callee and joins a census cached without it again from its own facts. The proven wide
arguments exposed two more defects, both closed here: the final semantic guard compared
the source signedness of a truncating cast built before its declaration was refined, and a
merged 32-bit equality published only the first of the two JCCs it consumed, on the chain
path and on the single-return path of `compare_signed`. Seven decoded width tests, five
evidence tests, five truncating-cast view tests and six chain provenance tests pin the
contracts (sixteen red before beside the controls). Replayed on both lanes (16
functions): `compare32@bc31` 0x2212, 0x2239, 0x22d1 and 0x2397 take 32-bit arguments
(`long sub_2212(long arg_4, unsigned long arg_8)`, `unsigned short sub_2239(long arg_4,
unsigned long arg_8)`, `long sub_22d1(long arg_4, unsigned long arg_8, unsigned long
arg_c)`, `unsigned short sub_2397(unsigned long arg_4, unsigned long arg_8)`) and keep
`conditional`; with the width proof alone 0x2239, 0x22d1 and 0x2397 had ended
`validation_failed`. The other twelve keep their statuses and payloads. No
cell was re-run on this tree; the second batch stays at **7/48** on the December records
(known issues, "The wide stack proof reads the high word first, and callers project
through the retained callee").

### A DX:AX pair written DX first, and a jump into a block, prove the wide return, 29 December 2026

`compare32@bc31` 0x2212 (`select_max`) ended at the gcc check with a
never-assigned 32-bit view of its first argument: the terminal return census
proved a DX:AX pair only in AX-then-DX order and refused the `jmp` that
enters the epilogue inside a later block, so one path returned AX only.
Semantics now pairs a DX written by a plain `mov` with a later `mov` into AX
and continues the scan at an instruction inside a known block; every other
address stays a recorded failure. Three decoded tests are red before beside
four controls that still refuse; green from source and compiled. Over the 156
declared functions of the 30 captured cells the census goes from 47
incomplete to 6. 0x2212 and 0x22d1 (`clamp_window`) end `conditional` on both
lanes as `long` functions; the replayed family keeps its statuses and
payloads, except that the completed census lets the existing AX-word header
contract type 0x2239 and `mixwidth@bc31` 0x2212 `unsigned short` where the
source returns `int`. No cell was re-run on this tree; the second batch
stays at **7/48** on the December records (known issues, "A DX:AX pair
written DX first, and a jump into a block, prove the wide return").

### A copied frame slot is read through its proven copy, 29 December 2026

The two `char_boundaries` functions stopped at postprocess with
`predicate-mismatch`: the Widening copy propagation replaces the read of a
copied frame slot with its alias-proven source (the earlier entry named the
direct stack move cleanup), while the typed predicate names the frame slots.
Lowering now reads its materialized stack moves into typed slot copies and
publishes the instruction classes of its decoded-instruction inventory (proven
reads, execution barriers, branch targets, unresolved branches, and whether
every instruction could be classified); Validation projects a typed frame slot
to its copied source only when a same-width whole-slot copy, the typed read
and the branch lie in one straight-line decoded run with no inventoried write
on either slot, and names the cause of every refusal. Three contracts, each
red before; green from source and compiled; the compiled focused selection
passes except the known architecture contract. Both functions end
`postprocess conditional` on source and compiled lanes (`(short)(signed
char)arg_4 < (short)((signed char)arg_6 & 0xff)`); 0x2272 still returns
`unsigned short` where the source returns `int`, so no round trip changed and
the second batch stays at **7/48** on the December records (known issues, "A
copied frame slot is read through its proven copy").

### A frame byte load keeps its value for `cbw`, 29 December 2026

The two `char_boundaries` functions were traced to the lifter: `mov al,[bp+n]`
recorded no register value, so `cbw` had no byte to extend and the typed
`sge(ax, dx)` fact lost its left operand; the untyped `if` compared the
argument as `unsigned char`, which is wrong for a negative `char`. The lifter
now records the frame byte with its access, `cbw` drops the index provenance
of the word it replaces, a high-byte write ends the parent's word provenance,
and IR publishes a register binding only at the producer's width (the byte
value of `dl` had collided with the alias binding of `dx`). Four contracts,
each red before; green from source and compiled; the 41 focused files pass
except the known architecture contract. On the source lane the family keeps
its payloads and statuses. Structuring now types both functions
(`(short)(signed char)arg_4 < (short)((signed char)arg_6 & 0xff)`), and they
stop one stage later: every postprocess variant fails with
`predicate-mismatch` because the direct stack move cleanup forwards the
predicate's frame slots to the argument slots and the validator compares
storage fingerprints (known issues, "A frame byte load keeps its value for
`cbw`"). The lifter is part of the Cython VEX extension and needs
`tools/dev/build_cython_vex.py` at the lowest priority. No round trip
changed; the second batch stays at **7/48** on the December records.

### The December refusal families on the current tree, 29 December 2026

The December records of the second batch group into 30 families over 25
cells with a refusal. The largest, thirteen cells under "Alias consumption
refused: IR evidence is unknown_refuse", is the declared-entry non-proof
whose typed cause shows four selector obligations `deadline_exceeded`
(`compare32@msc51-small` main, replayed under load 15–17). The recorded
measurement attributes it to one scoped call site that spends the whole
wall-time deadline of the shared record collection (known issues, "MAIN
ENTRY PROOF ON MANY-CALL MAINS"); it needs a cheaper derivation, which is
owner-level work, and budgets are not raised. Of the deterministic families,
`branch-condition:missing-surface` (six cells) is now located: Borland's
32-bit compare leaves the `jne` arm of a composite goto condition as a read
of the entry flags, Structuring lowers the typed fact and skipped its
placement, and the validator refuses the output (known issues, "A JCC's flag
test takes its typed fact"); the skip is closed one entry above, and the
functions stop at the 32-bit argument and return contract. One of its members, `loops_jumps@bc31` main,
is already right on the current tree. No round trip changed; the second
batch stays at **7/48** on the December records.

### An argument read keeps its own argument at another argument's load, 29 December 2026

The final projection replay of Types/Lowering redirects a stack-variable read
to the parameter its located instruction machine-loads, and a read without
its own instruction tag inherits its parent expression's address. The
`arg_4` leaf of `mix_uc` (`scalar_types_io@msc51-small`), carried at
`xor al,[bp+6]`, therefore became `arg_6`. A read whose variable is itself a
caller-pushed argument byte now keeps its argument, and the refusal has its
own typed counter. The tests are red from source and green from source and
compiled; the compiled focused selection passed 598 tests, its only failure
the known-red architecture contract. The 1F7Bh worker now reads `arg_4`
where the machine loads `[bp+4]`; the returned value is
`(arg_4 << 1) ^ arg_6` with a zero high byte. The status stays
`conditional` (a declared premise), and the comparator did not see the wrong
operand although the premise holds concrete argument bytes: an open
comparator gap, recorded with the replay (known issues, "An argument read
keeps its own argument at another argument's load"). No round trip changed;
the second batch stays at **7/48** on the December records.

### The render binding lowers operators without a C spelling, 28 December 2026

angr prints its `Concat` operation as a literal `CONCAT` token. The typed
concat fold of the Rewrite/Postprocess cleanup owner ran only in the
structuring-stage pass and in the regenerated non-call finalization, so a
tree rendered by the forced live-AST lane carried the token into the text
and `scalar_types_io@msc51-small` failed the gcc syntax check on one line of
`mix_uc` (HEAD reproduces it; the only occurrence in the December records).
The owner now exposes a normalization that applies only the concat fold, and
the render binding calls it before every regenerated render. A low part
without a proven width keeps its node, so an unproven case stays visible.
The tests are red from source and green from source and compiled; the
focused selection passed 873 tests with the compiled owner, and its 12
failures are the red architecture contract and eleven monkeypatch-based
tests of the compiled CLI module that pass from source. The 1F7Bh worker
now passes the gcc check with status `conditional` instead of
`validation_failed`. The function is not recovered: both byte loads read
`arg_6`, the return is `unsigned short` and AH is rendered as `*(&ax + 1)`
(known issues, "The render binding lowers operators without a C spelling").
No round trip changed; the second batch stays at **7/48** on the December
records.

### A wide return survives identity masks, 28 December 2026

MS C 5.1 emits `and ax,0xffff; and dx,0xffff` for a 32-bit result masked
with `0xFFFFFFFF`. The terminal return census read them as new definitions
and lost the DX:AX carrier pair, so `add_u32` of `ulong_carry@msc51-small`
was decompiled as a 16-bit function of eight byte views that failed the gcc
check. The operand-effect owner now classifies masks that keep a return
carrier's value, and the census leaves the lanes and a proven pair unchanged
through them. A mask that changes the register still ends the pair. The
tests are red with the compiled owner and green from source and compiled;
the focused selection of both owners passed 790 tests with the compiled
owner, and all four callees of `ulong_carry` prove the pair. The 1F60h
worker now reports a `long` return in `dx_ax`, two 32-bit argument
coordinates and passes the gcc check with status `conditional`. The function
is not recovered: the 32-bit add with carry is not modeled and the body stays
at machine level (known issues, "A wide return survives identity masks").
No round trip changed; the second batch stays at **7/48** on the December
records.

### Refusals name the declared-entry non-proof, 28 December 2026

A declared entry whose premise proof produced no scope keeps an
`UnprovedDeclaredEntry8616` on its codegen and publishes no IR. Every
consumer of that function then refused with `IR evidence is unknown_refuse`
and no cause, although the selector invariant and the call-preservation
records had already typed the reason. The IR owner now retains a typed
diagnostic non-proof on the project (`DeclaredEntryNonProof8616` in
`inertia/ir/declared_entry_pipeline.py`): the selector status with its open
obligations, the failed call preservations with their callees and the budgets
they name, and the scoped-view failure. A proven pipeline retained for the
same address drops it, and it grants nothing.
`assert_function_stage_ready_8616` merges the projection into the details of
a refusal whose blocking stage is IR; a refusal with another blocking stage
keeps it out. The tests are red without the change and green from source and
compiled; the focused selection of both owners and every test file importing
them passed 967 tests. The `compare32@msc51-small` `main` worker now reports
the selector status, its obligations, the call preservations, their callees
and the budgets in its refusal, and the diagnostics report names three
missing producer fields instead of six (a replay with only the decompiler
budget raised under host load; not acceptance evidence). The `main` still
refuses. Diagnostics only: no round trip changed; the second batch stays at
**7/48** on the December records.

### Stage refusals name the refused AST publication, 28 December 2026

A consumer refused by an unobservable AST learned only
`evidence_not_representable`; the typed observation failure and field path
stayed on the publication, and the leaf was found by instrumentation. The
readiness contract now carries an optional typed cause with the failed
record's producer and the diagnostic projections of its AST publications,
and the refusal details include it. A refusal produced by no AST observer
keeps an empty cause. The tests are red with the compiled owner and green
from source and compiled; the focused selection of both owners passed 757
tests with the compiled owner. Diagnostics only: no round trip changed.

### Structuring evidence of an unpublished output, 28 December 2026

Both callees of `long_shift@msc51-small` refused at the Structuring handoff
with `evidence_not_representable`. The observer of the final C AST met an
owned fact that Lowering leaves on a statement whose register assignment it
cannot prove, `NativeStackGpOutput8616`, and had no encoding for it, so one
unsupported tag made the Structuring evidence of the whole function
unrepresentable. The observer now encodes the fact; its failure count stays
with Lowering. The new test is red with the compiled owner and green from
source and compiled; the focused selection of the owner passed 547 tests. The
callee now reaches tail validation and fails the gcc check on the undeclared
`local_bp_plus_4` described in [known issues](known-issues.md), so no round
trip changed. The second batch stays at **7/48** on the December records. A
full rerun of the batch on the current tree is queued behind the host gate:
the 24 December run directories no longer describe the current refusals
(their receipts moved to `run-dec24-stale`).

### Nested call-site analysis knowledge base, 28 December 2026

In the declared clean worker the Clinic owns a knowledge base separate from
`project.kb`, which holds no function. angr's callsite calling-convention
analysis built its nested reaching-definitions analysis without that KB, so
the analysis raised `KeyError` on the decompiled function's own address and
the callee ended `empty` in 0.3 s, before any owned stage ran. Eight callees
were lost this way in `ulong_carry`, `scalar_types_io` and `char_boundaries`
at `msc51-small`; in `ulong_carry` the `main` decompile then reported every
call site with an unknown callee. The Lowering compatibility boundary now
hands the Clinic's KB to that nested analysis under the same guard as the
CCA and CallSiteMaker bindings.

The new test builds a one-block function that exists only in a Clinic-owned
KB: red with the compiled owner, green from source and compiled. The focused
selection of the owner passed 605 tests with the compiled owner. The direct
worker run of the 1F60h callee of `ulong_carry` no longer raises and reaches
tail validation. No round trip changed. That callee now fails the gcc check
on an undeclared `local_bp_plus_4`, and `main` in these cells still ends at
`Alias consumption refused: IR evidence is unknown_refuse`. That receipt has
several causes and the largest is the recorded many-call main entry proof,
which needs a cheaper derivation rather than a limit change. The second batch
stays at **7/48**. See [known issues](known-issues.md).

### Indexed DS access and the original data-group image, 28 December 2026

`sum_globals` at 112Ch in `globals_statics@msc51-small` read the DS
table at 1154h through a named object while the same function read its
other DS storage through the live segment. The raw load-site arm in
Lowering joined the dereference to its load site by instruction address
without the segment access policy, whose answer here is a refusal. The
arm now asks the policy; an unproven or missing fact keeps the explicit
access. The replay passes tail validation and emits
`SEG_U8((uint32_t)inertia_ds, 0x44 + local_4)`. Twenty-one owner tests
passed from source and with the compiled owner, with controls that must
still name a proven entry-DS object.

The rebuilt program reads its own default data group at those offsets.
The toolchain now links the original data group into it, copied from the
executable's load image between the first `DATA` segment and the stack of
its linker map, and verifies the placement twice: the rebuilt map must
show its data segment at the image offset, and the entry wrapper returns
a reserved exit code when the copy is not at its original DS offsets. A
generated `main`, a missing map or a non-MZ image refuse the run. A
program that never reads `inertia_ds` links no image.

Under MS C 6 a program reading the linked image returns 23 and returns 24
after one original byte changes. The whole STORE case, run through the
harness with only the decompiler deadline raised, links without the
former L2029, returns 255 like the original and classifies `passed` at
`full_program` scope with conditional proof. Changing the image byte at
DS 0042h makes the same program exit 1. The durable run with the frozen
budgets then passed on a quiet host (machine probe 0.885 s, load 1.36;
decompile 112.68 s of its 120 s deadline; original 255, rebuilt 255). A
run under host load had reached the 360 s process budget and was
inconclusive. This adds **7/48 distinct round trips** in the second
batch, two unconditional and five conditional; main remains conditional,
so no matrix cell is promoted. See [known issues](known-issues.md).

### Preserve cross-segment stores during DS projection, 27 December 2026

A word at DS:00FEh and its projected high byte written to ES:00FFh
or SS:00FFh are distinct writes. Lowering previously discarded the
selector while matching helper expressions. That let a write disappear
as a duplicate. The matcher now checks the register and its size, or
the owned runtime segment state. It uses the local segment contract
with the access kind before returning a direct offset and width. A
read cannot justify a write. A display name is insufficient.

Nine of twelve targeted checks failed on the old native code, including
both lost stores. All 215 focused tests passed in source and compiled
modes. The independent STORE 1110h replay passed tail validation and
kept its C byte for byte. The case still needs coherent storage and
authenticated initial contents. See [known issues](known-issues.md).
This change adds no accepted case.

### Distinguish generation from a failed rebuild, 27 December 2026

A conditional composition may have a complete function inventory and
premises even when the DOS link fails. The legacy producer records false
in both generation and rebuild fields in that case. The result reader
now reports the failed rebuild when the composition is ready and a real
attempt is recorded. Only a separately validated fallback can recover
a failed generation flag to continue toward a pass. Refusal, missing
stage data and mixed evidence stay ineligible.

The saved STORE report reproduced a missing `fallback_rebuild` key in
0.51 s and classified in 0.37 s after repair. The focused suites passed
209 tests in 16.82 s. A fresh MS C 5.10 run took 222.94 s and preserved
the real LINK failure in the matrix. See [known issues](known-issues.md).
No program gained acceptance.

### Avoiding a redundant Alias census in direct workers, 27 December 2026

For `globals_statics@msc51-small`, the STORE entry at 11E8h completed
as a runtime helper after preparing indexed Alias evidence it never
consumed. The CLI now snapshots caller evidence first and prepares this
census only for a request continuing to body recovery. The original
deadline and the graph ownership check still apply. A requester cannot
supply its own proof of the graph being restored.

* One direct process, same STORE.EXE and signature bytes, local hints off,
  fresh output directories, normal caches retained. The helper took
  101.25 s before and 15.54 s after, both with validation passed
  (`handoff-1227.T8Kr3a`, `D3RkQt`). This is a single pair on a shared
  host. It does not prove independent startup equivalence.
* The unchanged 120 s sweep went from timeout at 120.18 s to completion
  in 117.77 s. The three application fragments were byte-identical
  between attempts. The second run reported clean validation for all
  four functions including the helper. The build then exposed unresolved
  global storage at link time. See [known issues](known-issues.md).
  This adds no accepted round trip.
* Focused native checks passed 28 tests in 24.20 s, including the
  snapshot, deadline, body and cache refusal controls. After tightening
  the refusal count assertion the cache file passed all nine again.
  Full gates remain open.

### Selecting a record on a loop exit, 27 December 2026

A six-byte table scan lost the index selected on its final iteration.
The instruction at the subsequent indirect call could then see a different
record. The reduced native fixture in
`tests/ir/test_x86_16_invocation_edge_feasibility.py` first refused the
direct discriminator and its looped version with `call_boundary_unproven`.
Both now prove BX and DX equal to 0180h. An unknown discriminator still
refuses the call. An odd end point with an even stride reports an
unreachable site. A 256-record unknown scan must retain the unproved
boundary instead of exhausting the budget on optional precision.

The IR owner recognizes an inner read-only loop with one external entry
and one exit from its header. It transfers the exterior state along
proved edges and projects only the observed exit state onto the
appropriate predecessor. It keeps ordinary snapshots and all other
predecessors. Both scalar and known-bit walks reserve convergence work
before each visit. Rebound producers invalidate the snapshot shortcut.

The raw logs are under `.cache/agent-tool-output/handoff-1227.*`.
The red inputs are `P6ocrr`, `zICaT4`, `hG2Xrr` and `EGUiPm`. Source tests
passed 142 checks in 47.33 s (`TlfoCT`). Four native artifacts were
rebuilt, verified and installed together (`1vTQ0G`). The same eight
modules passed 142 checks in 50.32 s (`8uZqLZ`). Pyright reported zero
errors or warnings for both loop owners (`JnLxI0`). Scope-wide ty
still reports 112 edge and 535 invocation diagnostics, previously 165
and 540 (`xq7hxj`, `UEcVfD`). Ruff reports 19 existing invocation
diagnostics (`YJx6n4`).

The native Borland replay in `d4PaK5` still exhausted the census at
20,054 of 20,000. The separate MS C run `Dtkmxn` timed out. Neither
result earns acceptance. The [remaining blockers](known-issues.md)
distinguish the two compilers.

### Reclaiming the guest after a replay, 27 December 2026

The DOSUnit runners held cycles through Unicorn callbacks. A full heap
collection for every guest also scanned long-lived analysis data. Each
real16, flat32 and PE replay now keeps a weak reference to its own guest,
drops the strong reference and stops collecting once that guest is gone.
The full collection remains available for hooks promoted during execution.
Neither the translation arena bound nor any replay observation changed.

For a warm, serial source test on Python 3.15, keep 180,000 single-item
lists live across 14 alternating success and failure DOS resize replays.
After one warm-up replay and a collection, the measured loop went from
6.494 s and 14 full collections to 1.341 s and 14 generation-zero
collections. These times exclude pytest setup. This measures guest
lifetime cost only. It gives no credit for DOS round trips.

Under `.cache/agent-tool-output/cov-1227/`, the five new lifetime controls
failed in `warm-ucred.log` and passed in `warm-ucgreen.log`.
`warm-ucbefore.log` and `warm-ucafter.log` retain the timing counters.
The wider source selection passed 190 tests in 57.73 s. With CLI coverage,
the working build passed 224 tests in 97.66 s, including the two child
address-space pressure controls. One upstream ctypes deprecation warning
remains. The latter log is `.cache/agent-tool-output/handoff-1227.4wUWcp`.
Scoped iteration lint exited 0. The type checks remain open as recorded
in [known issues](known-issues.md).

### Collecting the architecture checks without starting the CLI, 27 December 2026

Seven static promotion checks loaded the complete decompiler for two
unselected entrypoint tests. With an isolated source checkout at
`25d72eaff`, one worker and bytecode writes disabled, collection and
execution took 229.73 s wall, 154.33 s user and 998076 KiB peak RSS.
The stack sample caught source compilation in Lowering during import.
After moving the two imports inside their entrypoint tests the same
selection took 18.04 s wall, 16.60 s user and 83880 KiB peak RSS.
Host load varied. This measures one focused test selection only.

The collection control disables both CLI modules and imports the test
file. It failed before the change and passed afterward. The two new
modules from the [nested guard repair](#nested-guard-entries-and-shared-ax-definitions-27-december-2026)
are now in the architecture checker's promoted file list as well as
the component quality sources. The checks for those paths went from
two violations to zero. The full architecture scan before the list
change returned 302 diagnostics. Its other findings remain open.

Logs use the prefix `.cache/agent-tool-output/handoff-1227.`
The pair of timed checks is `mt31Sa` and `w4n6XU`, with stack sample
`jhOtyA`. Collection is `dJImOJ` and `uN9sNd`, promotion coverage is
`nEEXL1` and `G7Ojoc`. Scoped ty passed (`NIN5O1` and `AAGFlA`).
With the checked extension files available the two CLI tests still
passed, 88.46 s wall (`sMbwNb`). The expensive imports remain in the
tests that exercise CLI startup.

### Nested guard entries and shared AX definitions, 27 December 2026

For `mixed_width_compare@msc51-small`, the outer ladder can enter
a nested comparison even before that comparison's own bodies are
resolved. Structuring now checks the directly typed predicate, branch
source, unique block, comparison producer and both CFG successors. That
proof establishes only the entry. The child's polarity still requires
its own evidence.

The def-use check follows exact acyclic label edges and intersects
incoming definitions at each statement occurrence. Jumping to an
assignment in an earlier sibling is valid. Skipping a definition
or writing a different register version still fails. A stale label
registry, duplicate occurrence, unknown target or cycle cannot use
this proof. Existing structured analysis remains available in these
cases. Copying and rolling back C trees now transports the exact
label registrations through the copy memo.

The declared helper at 1F60h moved from two control failures and one
undefined AX read (`mixhelper-1`) to one undefined read (`mixhelper-2b`).
The first implementation of the jump transfer still refused after
copying the AST (`mixhelper-3`). The observer recorded four registered
labels which were different objects from their copied statements.
Rebinding the registry through the clone memo gave two conditional
tails in `mixhelper-4` (62.77 s). The source has no calls in this helper.
The output retains signed high words, unsigned low words, AX values
FFFFh, 0001h and 0000h, both saved register restores and one return.

The strict rerun `run-mixwidth-msc51-small-mx2` produced `ok` at 1110h,
both tails stable, in 57.36 s on the same EXE as the previous run. The
original exited 255. The stage deadline expired before the other workers
returned. No generated rebuild or acceptance credit follows from this
run. Evidence is under `.cache/agent-tool-output/cov-1227/`, including
`mxdef1.diag` and the per-function JSON beside the generated C.

The gate logs use the prefix `.cache/agent-tool-output/handoff-1227.`
The new tests went red for a missing guard entry (`zYcz6a`), both wrong
jump decisions (`vQUH6O`) and two stale label bindings (`wO07nm`).
Source checks passed for 83 structuring tests (`7Ew3w4`) and 101
rollback, stack and def-use tests (`8D9W29`). The first compiled run
had three failing controls whose same-module spies were bypassed by
Cython (`otaENh`). Those spies now use the source module. Active-module
clone, restore and def-use checks stay in the group. Rerunning the
same selection passed 309 tests in 32.00 s including startup (`NT5INX`).
The existing postprocess stage has the same 37 Ruff findings before
and after the change. Both new modules passed scoped ty and Pyright
(`KRMjLw`). The broader type and architecture gates remain open.

### Shared return setup and sign masks, 27 December 2026

The strict `mixed_width_compare@msc51-small` attempt on
`782ce26465f4131303ab1ebc40dcd24c28046e98c329715a5f275bfb9a8f9b18`
reached the helper at 1110h. The initial AST had three AX assignments
and a shared return behind the SI and DI restores. Treating the end of a
nested statement list as the end of a path inserted six earlier returns.
Structuring now checks for an existing target body through adjacent
statement lists before materializing a label, goto or missing arm. This
retains the original assignments and common epilogue. A real terminal
label and an empty return remain eligible for recovery.

The first two signed comparisons now agree with the typed branches.
Validation positions a single literal mask on the right of bitwise AND.
It does not commute two nonliteral expressions or drop signed views.
A changed mask, shift or required cast still fails. The focused label test
failed alongside nine passing controls before repair. The mask check
failed separately. The final native selection passed 210 checks in 20.75 s
and used 343220 KiB peak RSS. Startup architecture and the changed-source
ratchet passed. The scoped lint, ty and Pyright checks remain red on
existing diagnostics. Neither type checker reported an added-line issue.

The [remaining helper failures](known-issues.md#mixed-width-comparison-27-december-2026)
prevent acceptance. The full suite command timed out after 135.87 s,
exit 1. The separate declared helper at 1F60h reproduced both failures.
No acceptance count changes. Under `.cache/agent-tool-output/`, see
`handoff-1227.ZiMLAy`, `handoff-1227.UgW2OQ`,
`handoff-1227.0ixEiY`, `handoff-1227.OE3qX3`,
`handoff-1227.2uDLL1`, `cov-1227/native-mx3` and
`cov-1227/mx-lint1.log`.

### Register cancellation at a byte guard, 27 December 2026

In the strict Borland union startup, the lift at 1331h reads CH twice
into distinct temporaries. At 1335h the known mask and value for CX were
00FFh and 0002h. The transfer now proves FFFFh and 0002h, selecting 1337h.
Only adjacent, same-instruction plain reads of the same scalar view with
matching capture identities prove this cancellation. XOR and subtraction
use the same evidence. A different register, a stale capture or a changed
source leaves the value unknown. The direction tracker and both fused
transfers consume the same block and row coordinates. This proof belongs
to IR, before any jump can be ruled out in the invocation census.

The byte guard failed before the change. Its two controls passed. The
focused IR suites subsequently passed in source and native modes (61 in
each). The four-module native build was verified before activation. The
scoped ratchet passed. Existing Ruff and typing diagnostics remain open.
The [startup issue](known-issues.md#borland-union-startup-27-december-2026)
remains open too. This improves the branch proof only, with no new
accepted case. Keep the pure transfer observation and full census separate.

Evidence under `.cache/agent-tool-output/` includes
`handoff-1227.nu52wp`, `handoff-1227.vtX7F6`,
`handoff-1227.lMu23N`, `handoff-1227.BEzG48`,
`cov-1227/eurid3.diag` and `cov-1227/eurid5.diag`.
The last two are instrumented source runs, excluded from timing claims.

### Byte inputs in padded word slots, 27 December 2026

The two Borland `enum_union_overlay` runs both compile the generated C
and return 255 under DOS. The input SHA-256 is
`ac2478ba1b96dc72781b9b0ccc10a25df4918960f2840bd780a487356cfc9043`.
Both rebuilt executables have SHA-256
`33d487b58ffbcb082e0fb91949f3772db6cac255a094ca987291d8e092305441`.
All three application bodies survive. Main passes the scalar bytes
52 and 18 to the combining function and 2 and 3 to the enum function.
The previously recorded selector and byte-order corruptions remain
negative controls.

| Original intake | Main | Elapsed wall | Outcome |
| --- | --- | ---: | --- |
| Declared | 2258h | 94.35 s | Full-program conditional, all three functions conditional |
| Strict | 1408h | 93.97 s | Two helpers stable, main conditional, suite `validation_failed` |

Both suite commands exit 1. The conditional result adds one observed
round trip, giving **6/48** in the second batch, two unconditional and
four conditional. Neither run earns an unconditional pass or matrix
credit. Both stages of main report no observable changes under their
respective premises. The strict [startup refusal](known-issues.md#borland-union-startup-27-december-2026)
remains open.

The first caller had no arguments at binding. The second already had
word reads of the uninitialized outgoing slots. The semantics owner
retains the nearest byte definition and rejects unaccounted register
writes. Alias proves the low-byte stores and the complete callee input
set at entry SP +2 and +4. Lowering checks the exact outgoing variables
or empty input, then binds the bytes before saving any arguments. The
physical pushes remain two words with unknown upper halves. Declaration
recovery can refine an open word census only after checking every known
site, its cleanup, and the independent callee proof. A missing site,
mismatched storage or a word read leaves the original refusal intact.

Reproduce the small cases in
`tests/lowering/test_call_stack_byte_arguments.py` with
`-k 'byte_projection or byte_census or byte_declaration'`.
The strict carrier and declaration regressions failed before the repairs
(logs `lZg1v3`, `vzdZlI`). Scoped lints for the new owners, declaration
and range tests passed, with the earlier findings in
`call_stack_inputs.py` still open. The type/access ratchet and startup
architecture passed. The declaration and range tests passed in the
source mirror (99 checks, `sAT7Yg`). The combined native selection
passed 296 checks in 47.98 s (`nwBi9h`). These selections overlap.
A separate control replaces three ineffective Cython decoder mocks with
immediate operand records. They first failed in `zJ0jHD`.
Log names use the prefix `.cache/agent-tool-output/handoff-1227.`.
Case receipts are under `.cache/agent-tool-output/cov-1227/` at
`run-enum_union-bc31-small-{byte-d2,byte3}/case-000`. Commands
`hrq43C` and `ofNdht` preserve the launch and compiler inputs.

### Request only usable discovery evidence, 27 December 2026

The indexed Alias consumer needs a complete binary source-region census.
Entry and generic scans cannot certify that census. If the ranked pre-entry
set is empty, stop before either scan for this consumer alone. A program
whose entry is at the image base cannot have a framed pre-entry seed.
Retain generic discovery for ordinary display and preserve the independent
catalog timeout. This follows the idea of selecting work for a consumer
in [Ghidra's action groups](https://github.com/NationalSecurityAgency/ghidra/blob/c5dfd33d93f7368e8a8b569c18a5d33af834e4f8/Ghidra/Features/Decompiler/src/decompile/cpp/coreaction.cc#L5827-L5869).

For `struct_array_fields@bc31-small`, the earlier `s5` trace spent 34.66 s
in discovery before the incomplete census refusal. On the same MEDIUM.EXE
(SHA-256 `9944ca6af201ab25170f127702c526d4d8ce9c1f6225cc67465ae0f8e2385cdb`),
a single native catalog request now returns the same refusal in 0.8 ms.
Fresh interpreter plus load and probe took 24.61 s. This is a boundary
measurement. Both full reruns exceeded the unchanged 120 s decompilation
budget on a busy host. The second reached passing validation at 1418h
and 13F3h. Neither produced a new DOS comparison.

Evidence under `.cache/agent-tool-output/` includes `cov-1227/catalog_med.py`,
`handoff-1227.8dcgTA`, `cov-1227/native-demand1/activation.json` and
`cov-1227/run-medium_structs-bc31-small-{s5,demand1,demand2}/case-000/`.
Tests cover an empty set, an incomplete seeded census, display timeout
propagation and a round trip through an independent project cache.

### Isolating real CLI processes, 27 December 2026

The unit inventory launched full compiler samples through individual
pytest nodes, including six SORTD / SORTDEMO commands. At six workers
the interrupted run saturated swap. The earlier uninterrupted 23 December
report in `semantic-replay/gates4/test_pipeline.log` measured 180–291 s
per SORTD node. Run these CLI subprocess tests in the `binary-decompiler`
lane with at most two workers in the default and expanded pipelines.
The mixed files retain their in-process tests in the fast tier, including
the independent BIOS and REP corruption oracles. Per-case deadlines and
the 30 s reporting threshold are unchanged.

The pipeline and architecture checks first reproduced ten missing
partition obligations and a native-only test failure. The latter patched
a Python name bypassed by a compiled internal call. Its isolated tree
now actually imports Rewrite from IR and must report precisely that
violation. Scoped lint, startup architecture, ty and Pyright passed.
150 focused tests passed in 2.61 s and the isolated source test passed
in 0.22 s. For the nine affected files, sorted pytest collection before
and after is identical, including repeats and parameter IDs (61 items,
SHA-256 `caf96d61771bc0131ff3fd290bc81e0ed4def1882a52ca06f593d60eb10412c3`).
The 1,007 other unit selectors are unchanged. Receipts are in
`.cache/agent-tool-output/cov-1227/pipeline-{before,after}.collected`.

The three-worker fast run passed the initial 315, 1,518 and 300 tests.
The unit phase recorded two flat32 allocation refusals and a large
clock gap interrupted the timing interval. The run was stopped to
prioritize the frozen DOS examples (`cov-1227/fast1.log`, Make exit 2).
There is no whole-suite pass or end-to-end speed measurement yet.

### Preserving a loop accumulator and its register versions, 27 December 2026

Three failures in Borland `struct_array_fields` had different owners.
The captured `MEDIUM.EXE` has SHA-256
`9944ca6af201ab25170f127702c526d4d8ce9c1f6225cc67465ae0f8e2385cdb`.
The loop function starts at 13C2h under strict intake and 2212h under
declared intake.

* Lowering now captures the initialized value and updates before a
  distinct register version replaces the lane. Each write updates one
  typed temporary exactly once. The initializer must dominate all uses,
  including a zero-trip exit. Ambiguous owners, incompatible storage
  and bypasses cannot prove initialization.
* The virtual inliner counted only the preheader assignment. It replaced
  the return with zero, pruned the initializer and triggered the absolute
  def-use check. The traversal now vetoes keys referenced in control
  subtrees the transformer cannot visit. A GCC regression runs zero and
  three iterations.
* Widening copied the most recent BX definition into the high lane of
  the first field load. Alias identity still governs clobbers. Reuse
  additionally needs the same register value, including definition
  identity and function region across separate variable objects.
  The read-only applicability probe and normal execution publish the
  same guard and refusals.

The three focused suites reproduced three, two and two failures before
repair. The combined run passed 260 checks in 9.40 s from source and
5.15 s with compiled modules (one pytest worker). Scoped lint and startup
architecture passed. Scoped ty and Pyright passed for register capture.
For the other two modules ty went from 108 to 60 diagnostics and Pyright
from 146 to 95, with no new diagnostic text. The test runner passed 106
checks including routine enrollment of these regressions.

Retained receipts under `.cache/agent-tool-output/cov-1227/` use prefix
`run-medium_structs-` for these rows. Implementation and environment
were stable in each run.

| Receipt suffix | Seconds | Original / rebuilt DOS exits | Result |
| --- | ---: | ---: | --- |
| bc31-small-s4 | 60.24 | 255 / 2 | `behavior_failed` before widening repair |
| bc31-small-s5 | 56.47 | 255 / 255 | `validation_failed`, conditional main |
| bc31-small-v4 | 95.31 | 255 / 255 | declared full program, conditional |
| msc51-small-s6 | 50.05 | 255 / 255 | full program, unconditional |

The separate `controls-med3` observations for each compiler report
`behavior_failed` for all five corruptions. MEDOMIT returned 1,
MEDCLIP, MEDIDX and MEDZERO returned 2, and MEDSTOP returned 3.
The original control and a wider input (258 with expected total 541)
both returned 255 in both builds. Only the MS case has unconditional
evidence here. Emitted matrix coverage still needs independent review.

Integration remains open. The six-worker `test-pipeline` started at
03:17 UTC and was interrupted at 07:08 UTC under severe memory pressure.
Elapsed wall time includes a long host clock gap. It is unsuitable as a
speed measurement. The first two groups passed 315 and 300 checks. The
unit group logged 37 live failures before interruption, including large
CLI timeouts. No final count or downstream lane result is inferred. After
interrupting only this job, no members remained in its process group.
`quality-hard LINT_JOBS=1` exited 2 in 21.44 s with 3,926 Python Ruff
findings and 20,152 ty diagnostics. Compiled import smoke passed for
39 mypyc modules. Logs under `.cache/agent-tool-output/` are
`handoff-1227.rotLQ3` and `handoff-1227.p3aOva` respectively.

### Batch declarations for conditional functions, 27 December 2026

The CLI now rechecks the worker source, retained conditional artifact
and entry premises against the final result, including a replaced
snapshot. An eligible conditional function joins the same definition-led
declaration pass as other generated functions. It remains in the partial
translation unit with its premises and exit 5. Missing evidence, changed
artifacts and incompatible definitions must still fail closed.

Focused source and native runs passed 46 checks each (12.85 and 8.28 s).
The strict Borland `struct_array_fields` replay advanced from conflicting
prototypes for 13c2, 13f3 and 1418 to a DOS mismatch, 255 original and 2
rebuilt (91.02 s, peak 643588 KiB, with a concurrent focused replay).
The declared MS C run still matches 255 on both sides (113.01 s, peak
766796 KiB, conditional). Retained evidence under
`.cache/agent-tool-output/cov-1227/run-medium_structs-` has suffixes
`bc31-small-s3` and `msc51-small-v3`. Neither run adds acceptance credit.

### Indexed word search, 27 December 2026

`struct_array_fields@msc51-small` passed its strict full-program run in
49.69 s (728316 KiB peak RSS, initial one-minute load 1.16). The original
and rebuilt programs both returned 255. The previous rebuild returned 3.
The frozen source and original hashes match the old failing case. Original
SHA-256 `1fdf948efc7e9de4feaad959f5f2134eff2d6495c5e3dc6438073972bbded48e`,
rebuilt `085add5cb83deb389327418a45506574c750d45adee4ec0e931f3c923dcdb926`.
Receipt `.cache/agent-tool-output/cov-1227/run-medium_structs-msc51-small-s4/case-000/coverage-result.json`
has unconditional proof, stable inputs and no alternate recovery.

The search at 0x119f passed validation. At CMP 0x11c5, BX holds twice
the index, SI the near pointer and AX the threshold. The old guard read
only BX. The frontend now binds all three word values to their reaching
definitions within a contiguous suffix and builds a signed or unsigned
ConditionIR. Structuring requires proven BP projections. It takes the
pointer's guest bits, wraps the sum to a word and keeps DS explicit.
A gap, partial write, unknown operation, unsupported segment or unbound
slot refuses this projection. Cleanup alone cannot enable it.
The main kept the pointer to values for rotation, the pointer to pairs
and count 3 for accumulation, and the pointer to values, count 4 and
threshold 10 for the search. The search contains no application calls.

Ten checks initially failed. All 162 selected tests now pass in isolated
source (9.30 s) and compiled mode (5.09 s). The scoped iteration and startup
architecture passed, as did ty and Pyright on new files. The two older
owners have the same 373 ty diagnostics as the previous revision.
Under `controls-med2` each original returned 255. Both compilers produced
1 for broken rotation, 2 for swapped fields and 3 for each of two search
changes (fixed index and inverted predicate). The comparator rejected
all eight mismatches. The wider storage cell still needs its other
witnesses and its emitted-layout audit.

The separately declared rerun `run-medium_structs-msc51-small-v2` took
112.51 s (766996 KiB peak). All four functions retained conditional
premises at both stages. DOS returned 255 twice, the suite exited 1
and full-program acceptance stayed false on that receipt. Only the
strict run above discharged the unconditional requirement.

### Near calls inside displacement bytes, 27 December 2026

The strict `struct_array_fields` scans treated the same E8 operand byte
as evidence from both the tracer and the opcode scan. The frontend now
walks direct paths from the executable entry, including callee entries
and continuations. All three seed consumers share the operand exclusions.
A separately reached CALL survives, as do undecoded regions, relocation
evidence and independent calls to the same target. This is a candidate
filter. It does not prove an instruction unreachable or authorize DCE.

Three false entry regressions failed before the change. Discovery and
region checks passed 92 in native mode (9.20 s), including a real call
and MZ window in place of a source-only monkeypatch. The revised ranking
fixture and eight boundary checks also passed in source mode (22.91 s).
Startup architecture and Pyright on the new files passed. On the existing
discovery module Ruff still reports 19 findings, ty 389 diagnostics
(417 on the previous file). Fresh strict runs retained the original
EXE hashes and stable inputs. Under `.cache/agent-tool-output/cov-1227/`:

| Run | Resolved | Remaining |
| --- | --- | --- |
| `run-medium_structs-msc51-small-s3` | No 11f5 entry or unresolved inertia_flags. DOS rebuild ran. | 255 vs 3, indexed comparison, 48.94 s |
| `run-medium_structs-bc31-small-s2` | No 144c/148c entries. All four application functions emitted. | Three conflicting declarations, 67.51 s |

These cells remain outside the accepted count.

### An exit value inside the loop, 27 December 2026

In `medium_structs` the search loop assigns the failure result before
breaking. The condition collector compared the JCC with instruction
tags from the whole branch, including assignments and the backedge.
It consequently duplicated the pretest in the header, making the
failure assignment unreachable. Structuring now checks the predicates
independently. A tag on an assignment alone cannot claim a condition.

Two opposing tests failed before the correction. Scoped lint and ty
passed. The 79 focused tests passed in source (5.45 s) and native
(3.36 s). The declared 0x1fef replay went from duplicate 0x2005 and
an uninitialized AX carrier to conditional validation in 13.32 s.
Strict 0x119f retained 9 blocks and 69 bytes and now passes both tail
stages. The strict program still fails linking in 48.92 s at 715780 KiB
peak RSS. The address of the indexed comparison is independently wrong
and the function is not accepted. See `.cache/agent-tool-output/`
logs `handoff-1227.{HrPm86,Nycb8D,Peobnf,cGnCgb,wjx2Wb,uEh7zm}`,
`cov-1227/af-find3` and `cov-1227/run-medium_structs-msc51-small-s2`.

### Indexed read arguments and caller initialization, 27 December 2026

The `struct_array_fields` callers used to retain one of six Pair
initializers and three of four values. The tolerant binary walk already
observed indexed reads through a named argument but only published
stores. A separate read ledger now names the indexed slots. An exact
slot with a closed walk preserves contiguous caller backing from the
address up to BP. Each pointer still addresses its own member. This
establishes neither a write range nor an exact aggregate size.

The MS main at 0x2034 took 33.70 s before and 32.95 s after the change
inside a native worker. Both results were conditional. It now retains
all ten word stores. Strict replays on the frozen executables retained
those stores in both callers. Each still passes a pointer to the triplet
rotation, a pointer and 3 to the pair accumulator, then a pointer, 4 and
10 to the search. The MS main at 0x11e4 reports ok and the Borland main
at 0x1440 remains conditional. Neither program qualified for acceptance.

Five new assertions first failed. Scoped lint, 67 isolated source tests
and 98 native and consumer tests passed (1.96 and 5.69 s pytest).
Scoped production ty still reports 77 diagnostics against 84 before.
See `.cache/agent-tool-output/handoff-1227.{aGounQ,mrXXZv,zKUWGt,b9UqJs,KkI6Bt}`
and `cov-1227/{af-main0,af-main2}/result.json`. The first replay
correctly rejected stale interface evidence. The second used a fresh
capture. Strict receipts are in `cov-1227/run-medium_structs-<profile>-s1`.

### Deep comparison guards on MS C 5.1, 27 December 2026

The strict `word_comparisons@msc51-small` case passed at 01:38:37 UTC
on the same input as the 01:26:28 rejection. The original executable
SHA-256 is `be15d9c8d6bcd5d3b148efab0de1b404bf51839af6bfd3db53a9d0d4e6a381f0`.
Both DOS observations were 255. The suite took 99.54 s with peak RSS
895672 KiB and reported full-program unconditional proof. This gives
four distinct first-batch MS cases with strict passes in this series.
These are individual replays across increments.

The compiler rejected the old result with C1026. Empty statement lists
before nested conditionals made the C printer allocate a compound scope
for each guard. A transparent group now retains each empty block and
its address while exposing a single matched guard to the printer.
An unmatched inner guard still requires explicit braces. No condition
or branch body moved. The main kept 79 blocks and 565 bytes and both
validation stages reported no observable changes.

An independent Clang AST check retained 20 scalar calls to the six
application helpers in counts 3, 5, 5, 2, 2 and 3 by increasing address.
The window predicate took three values and the others took two each.
Decoded bytes checked against the recorded interface hashes show JL,
JLE, JG and JGE at 0x115a versus JB, JBE, JA and JAE at 0x11d6.
Each has six OR instructions and one common prologue call to 0x174a.
On both compiler lanes, inverting the first comparison returned 1,
changing the unsigned mask inputs to signed returned 15 and changing
the last wrap boundary returned 16. The observation comparator rejected
all six mismatches against 255.

Borland's strict sibling still timed out (125.10 s overall, six of
seven results saved, log `qgLYdz`). No new matrix acceptance.

The compiler test reduces the failure to 24 simple guards and checks
both results in the actual MS C parser. Two static controls protect
statement identity and dangling else behavior. Ten pre-existing snapshot
test failures reproduced with the saved previous extension. Their
same-module call spies now explicitly use the source owner. All 125
selected tests passed in 7.68 s with isolated sources and 4.61 s in
the working build. Scoped lint and architecture passed. The brace
owner and its tests passed ty. The snapshot test file still reports
44 diagnostics against 45 before.

Local evidence under `.cache/agent-tool-output/` uses `handoff-1227.`
logs `Vj8LBO`, `nnATT1`, `hnxIpa`, `Rhd5mn`, `xcIvNn`, `y7zUIF`,
`Ef0vxl`, `EPfpPr`, `CnctmK` and `4CdlLC`. See
`cov-1227/run-compare16-msc51-small-s3/case-000/` and
`cov-1227/controls-cmp1/<profile>/observed-comparisons.json`.

### Signature-only sweep retries, 27 December 2026

A clean sweep already used its binary signature catalog. Counting that same
catalog as independent listing evidence let a fresh retry replace a rejected
79-block, 565-byte function with 2 blocks and 22 bytes. Both retry gates
and the fresh-project builder now distinguish this input from a listing with
local evidence. A real listing or COD input still admits the corresponding
gate. The native test uses the existing thread selector so its recovery spy
observes the child work in the same process.

| Strict input | Before | After | First remaining cause |
| --- | --- | --- | --- |
| `enum_union_overlay@bc31-small` | 125.16 s timeout | 68.32 s, 596364 KiB peak RSS | 0x1408 reads uninitialized SS:BP-8 and SS:BP-6 words |
| `word_comparisons@msc51-small` | 110.28 s recompile failure after shorter retry | 102.39 s, 895588 KiB peak RSS | 0x12cd retains all 79 blocks, MS C 5.1 rejects deep nesting with C1026 |

Both replays return `decompile_failed` with unchanged implementation and
environment, identical original EXE hashes across attempts and no timeout.
They give no additional acceptance credit. See
`.cache/agent-tool-output/cov-1227/run-{enum_union-bc31-small,compare16-msc51-small}-s{1,2}/case-000/`.
These are single-run diagnostics with native workers and ordinary caches.
The saved failure results retain the C payload and the compiler log. The
structured terminal cause remains missing for those results.

The focused regression first failed in both signature-only paths.
All 59 selected tests then passed in isolated source (23.33 s) and the
working native build (7.49 s). Scoped iteration lint passed. Logs in
`.cache/agent-tool-output/` are `handoff-1227.{2dGObd,rtQYu1,xKGpT0,toj5e5,7ywK36}`.

### AX byte-pair returns and stack replay, 27 December 2026

For `enum_union_overlay@msc51-small` the original exited 255 and the
earlier rebuild exited 3. At 0x1fac the binary stores AL twice through
SS:BP and reloads the adjacent bytes into AX. The old expression had
type char despite consuming a word. Lowering now joins the proved lanes
in the same place for stack arguments and returns. Both operands are
converted to unsigned words and masked before the high byte shifts.
Required casts survive contextual C cleanup. Ordinary casts disappeared
after regeneration, which correctly stopped direct MOV accounting at
two classified and zero materialized facts. The repair preserves the
expression that consumed the two stores. No store-matching rule changed.

The red byte-width test finished at 00:50:01 UTC. The first green
declared DOS comparison finished at 01:06:36 UTC. The MS executable
SHA-256 is `f8679b71bfebd6d5666cad7f2ec1b2f462fefac560237a1ae80a5fb433db5717`.
Its original and rebuild now exit 255. The declared run took 77.61 s
and reported conditional proof. Without the optional declaration the
same program passed full-program unconditional validation in 40.40 s
(suite exit 0). Both mains pass 52 and 18 as values to the word helper
and 2 and 3 to the selector. The word helper has no source calls.
The native replay took 4.49 s and remained conditional in the declared
lane. Borland's strict replay emitted the word helper at 0x13ed but
timed out after 120.17 s during decompilation. The first 0x1408 result
reported a postprocess failure before retry.

Independent corruption controls use the frozen source hash. Private
copies replace `token_cost(TOK_TWO)` with `token_cost(TOK_ONE)` at the
caller, or swap the stored byte values. Under the pinned MS and Borland
profiles all six builds ran. Each original exited 255, each selector
mutation exited 1 and each swapped union exited 3. Both harness exits
were 1 as expected. These controls cover the original oracle. Neither
secondary witnesses nor matrix mechanisms earn credit from this check.

A focused regression also showed that timing output changed the stack
ownership pass. With timing off the branch change was dropped and
loop entry skipped. With timing on a callback could be replayed twice.
Both modes now use the same owner guard. The regression binds the
active function through the standard context in both source and native
modes. Tests that spy on direct Cython calls explicitly load the source
owner once per test module. They retain all call-count and order checks.

Evidence under `.cache/agent-tool-output/cov-1227/` includes
`eu-native{0,1,2}/result.json`, `eupat1.diag`,
`run-enum_union-msc51-small-{v1,s1}/case-000`,
`run-enum_union-bc31-small-s1/case-000` and `controls-eu1`.
Log suffixes under `.cache/agent-tool-output/handoff-1227.` are
`JDsRUR`, `lHkCLf`, `IoSS6H` and `BvsohM` for the red checks,
`YYWHKF` and `FEcVJs` for native builds, `U1TRW9` for architecture,
`X3o4Vf` and `wMhaQG` for 148 source and native checks,
`3tQOz9` and `mOkuHF` for 294 tests in the working and source
environments (12.14 and 16.80 s pytest). Those selections overlap.
The suite and mutation logs are `LEl5u1`, `N0z72e`, `QYcHKv`
and `M9WMQZ`. Scope remains limited by the recorded failures.

The Borland paired check also fails in the declared lane. A focused
0x2258 native run took 25.18 s in the worker. At 0x2264 the call to
0x223d has zero arguments instead of two stack words. Branch operands
at 0x2277 and 0x2289 also fail validation. Keep these failures separate
from the word-return repair. See `eub-main1/result.json` and log
`rMphN7`. The second batch has three observed positive round trips
including the paired loop runs. Only the MS enum case has unconditional
proof in this set. No matrix cell gains credit.

### MS C strict reruns, 27 December 2026

The unmodified first batch manifest, without the optional declared
input, gives two more unconditional full-program passes. Both were
already counted as conditional round trips. The new checks do not
verify feature coverage. All four strict runs including the bitfield
case below retain the original stage budgets and signature catalog.

| Case | Source stem | Original / rebuilt exit | Seconds | Log |
| --- | --- | --- | ---: | --- |
| branches_loops | simple_control | 255 / 255 | 48.14 | `UUvgPU` |
| array_pointer_writes | pointer_memory | 255 / 255 | 96.84 | `Pi9Lsm` |
| word_comparisons | compare16 | 255 / link failure | 110.28 | `ucWhpf` |

SIMPLE main 0x11fa passes the values 7, 6, 2, 0xfffc and 0 to the five
calls in source order. POINT main 0x120d keeps twelve calls. Both swap
arguments name the same word for the self-alias check. The two copy
calls use opposing offset and base pointers. The checks retain zero
counts and both pointer-return calls. Original SHA-256 values are
`2e64f356c059aab8448b1d11387e8afbf90918b6aa4aa7c313334d41d43b056b`
and `d6d874a20a9ccd084f65ccb67271a6b2bb4e23ce7572604e351e7f859464fb05`.

The first CMP16 attempt saw 79 blocks and 565 bytes in main 0x12cd.
After 70.48 s the worker returned `validation_failed` without the cause.
A retry reported stable deltas on 2 blocks and 22 bytes. It retained
only the first call and emitted a void fragment. The entry binder
refused it, and LINK reported unresolved `_main`. The same EXE has a
complete historical result in `recheck.rxO3zr.suite`. Keep the current
failure open. See diagnostic IDs `2582385:1:15` and `2582385:1:16`.

Local evidence is under `.cache/agent-tool-output/` in
`cov-1227/run-<stem>-msc51-small-s1/case-000/` and `handoff-1227.<log>`.

### MS C bitfield neighbors without declared input, 27 December 2026

The frozen `first16.json` run of `bitfield_neighbors@msc51-small`
finished at 00:42:26 UTC in 67.42 s. On the same implementation as the
paired loop runs, omitting the optional entry declaration produced
`passed`, `full_program`, `unconditional`, exit 0. Both DOS runs returned
255. The four application addresses 0x1110, 0x1144, 0x115c and 0x11a2
have stable structuring and postprocess results. The generated main
calls score, add, disarm and score with the same object address. The add
also takes the seed value. The modeled startup helper 0x12e2 does not
prove CRT equivalence.

Local evidence is in `.cache/agent-tool-output/cov-1227/run-bitfield_neighbors-msc51-small-s1`
and `handoff-1227.hUM0Gq` under the same log root. The original SHA-256
is `2fc60b2e1801714ee0f3b3ea79ee2f34105fe24d468d1f9cbfb60149a38b2e43`.
The conditional run already counted this case. This is stronger proof for
one round trip. The summary still has `feature_coverage_verified=false`.

### Nested loops under both compilers, 27 December 2026

The first red check finished at 00:11:56 UTC and the second DOS comparison
at 00:40:58 UTC, 29 min 02 s apart. Two `nested_loop_goto` cases pass their
declared-input round trips. Both are `full_program` with conditional proof.
They bring the second batch to **2 of 48 conditional**, with **0 of 118**
matrix cells accepted.

At Borland 0x2212 the old guard compared DX plus two against masked ESI.
It lost the comparison of DX plus one against SI. A self-update in a
condition now reads the current register value once. The structuring
owner binds a statement's branch address only when both CFG edges and
one typed condition agree. An operand location alone is insufficient.
A second defect survived that repair. A C continue skipped the common
increment. The new check requires a matching register comparison, branch
polarity, a single direct native jump into the update and a typed loop
back edge. The output now increments DX on the equal path too. Corrupt
edges, operands, guard identity and polarity retain the original transfer.
Neither loop helper calls another function.

| Profile | Helper addresses | Main | Original and rebuild | Suite seconds | Log |
| --- | --- | --- | --- | ---: | --- |
| bc31-small | 0x2212, 0x224c | 0x226e | 255, 255 | 61.63 | `XhHagk` |
| msc51-small | 0x1f60, 0x1fd7 | 0x2018 | 255, 255 | 95.97 | `9jnthK` |

Both generated mains pass the values 5 and 4 to the two helpers in
order and check results 42 and 14. The receipts retain unchanged
environment and implementation. Both suites exit 1 because
`full_program_accepted` is false. The MS executable SHA-256 is
`1300126a6648bb5953b8cfa17ff1623f9ff4e05d879b9af25d784b2e80eb962e`.
The Borland executable is the same one as in the next entry.

Local evidence under `.cache/agent-tool-output/` uses `handoff-1227.` for
the log prefix. Red checks include `ccrYNF`, `Ahgmtt`, `VdOEjw` and
`cIe337`. The final scoped lint and 416 source tests passed (`uhvCef`,
12.55 s pytest). Startup architecture checks passed (`G5rVuB`). Seven
rebuilt modules passed 416 tests (`BeCB9z`, `Ec1QDu`, 7.88 s pytest).
In `cov-1227`, compare `nl-native0` against `nl-native1` and `lj-native3`
(`result.json`). The latter two report conditional proof with empty
condition deltas after 6.89 s and 4.73 s. DOS evidence is in
`run-loops_jumps-<profile>-v2/case-000/{coverage-result.json,DLOOP01.C}`.

### Borland interior loop entry, 27 December 2026

The first red check finished at 23:36:11 UTC on 26 December. The final
two-function replay finished at 00:09:06 UTC on 27 December. The 32 min 55 s
interval includes investigation, tests, native builds and the suite attempt.

The 11-byte fixture in `test_x86_16_condition_transfer_function_owner.py`
reproduces an interior branch target. Changing the displacement to jump to
the return restores the single-entry control. The binary census splits the
prefix from the header, and both register proof consumers use that same
partition. The tests cover recovered bytes without an entry declaration,
an incomplete range, an unrelated owner and an extra retained block.
`test_x86_16_condition_lowering.py` exercises a stack-sourced mutable counter
and a distinct temporary from OR or AND. A different native operand, byte
write, wrong C operand or operator, missing update or clobber still refuses.
The guard reads the counter before the temporary is assigned.

For `nested_loop_goto@bc31-small` the LOOPS.EXE SHA-256 is
`8fe58a502e972d27aaba12d271f5c52780f72f6872112c2ce9f2fa4a2645bc4e`.
The old 0x224c result under `.cache/agent-tool-output/sv-1221/`
(`lj224c_base.result.json`) reported a missing branch surface at 0x2256.
The new C loads the argument once, tests the signed, updated DX counter,
accumulates it, decrements and tests parity as in `goto_accumulate`.
There are no source calls. Structuring and postprocess both report
`conditional`. No function or cell acceptance follows.

Local evidence under `.cache/agent-tool-output/` uses the prefix
`handoff-1227.` for logs. The red checks include `LI8mY1`, `5zNdun`,
`qvjLkP`, `2Kp2d9`, `iP3nbz` and `lgUn9v`. The last source check
(`F2bJln`) passed scoped lint and 211 tests in 10.56 s. The native check
(`yAmPIl`) passed 272 tests across twelve modules in 7.66 s, one worker,
479428 KiB peak RSS. Both recorded one dependency warning. Startup
architecture passed. Eight private native builds with two workers took
69.13 s. Rechecking all eight and replacing the changed frontend took 5.40 s.
`cov-1227/native-lj2/activation.json` records the artifacts. The fresh
compiled replay (`kleOKk`, `cov-1227/lj-native2/result.json`) took 11.39 s
wall, 4.84 s in the worker, 595000 KiB peak RSS. The distinct nested-loop
failure and gate limitations remain in [known issues](known-issues.md).

### The second small batch of the matrix is frozen; four cells are blocked before decompilation (2026-12-24)

Step 5's first batch from the matrix. `examples/compiler_coverage/second24.json` (schema 2,
`second24-frozen-20261224`) freezes the 24 runtime witnesses outside the first batch, each under
`msc51-small` and `bc31-small`: 48 rows with pinned source and catalogue hashes, the exit-255
observation and the first batch's budgets (600 s per case, 120 s per stage). Seven sources are only
secondary witnesses (`bitfield_signed`, `enum_variants`, `long_shift`, `nested_struct`,
`sortdemo_interactions`, `ulong_carry`, `union_widths`); a row's obligations are the covers of the
matrix cells naming its source. The batch covers 20 matrix cells under both profiles
(`values.byte_ops`, `values.short_ops`, `values.long_compare`, `values.conversions`, `values.shifts`,
`values.long_arith`, `values.enums`, `storage.initializers`, `storage.pointer_ops`,
`storage.struct_access`, `storage.unions`, `storage.globals`, `flow.loops`, `flow.goto`,
`emitted.jump_table`, `flow.short_circuit`, `calls.recursion`, `calls.variadic`,
`calls.compiler_helpers`, `calls.library_boundary`) and `model.large` under its small profiles. The
large, optimization and probe profiles, `model.small` and the fifteen cells whose witnesses are in
the first batch stay outside it. Contract:
`tools/compiler_toolchain/tests/test_compiler_coverage_manifest.py::test_second24_frozen_manifest_pins_every_matrix_witness_row`
(the rows against the matrix and the pinned files; the control removes an obligation from the scope
and the loader refuses the row that still names it). No row is evidence of a passing round trip.

**How a cell runs.** (1) Build: the suite with `--only-constructs X --skip-constructs X` compiles,
links and runs the original. (2) `tools.compiler_toolchain.declared_entry_extents <exe> <cod>` (the
MS C listing) or `--map <map>` (the Borland linker map) prints the capture arguments. (3)
`tools.compiler_toolchain.declared_entry_capture script`, one GDB run of the debug DOSBox, then
`build`. (4) `python -m tools.compiler_toolchain.compiler_coverage_suite --manifest
examples/compiler_coverage/second24.json --out-dir <dir> --case <id> --real16-declared-input
<json>`. Driver scripts and artifacts: `.cache/agent-tool-output/cov-1224/` (`matrix_cell.sh`,
`matrix_batch.sh`, `matrix_quiet_run.sh`, `capture_reduced.sh`) and `.cache/matrix-1224a/`
(`cell-log.txt`, `verdicts.txt`, one build, capture and run directory per cell).

**Blocked before decompilation (4 of 48).** `array_init@msc51-small`: the original does not compile
(five C2073). `bitfield_signed@msc51-small`: the original exits 2. `explicit_far_abi@msc51-small` and
`explicit_far_abi@bc31-small`: the capture refuses (`capture callee_... return address does not
follow a near CALL`); the declared-input contract covers near calls only, so a far-call capture
contract is a named gap. `sortdemo_patterns@msc51-small` declares 14 of its 15 callees: `callee_196`
is never entered by the original run and stays undeclared.

**The first pass of the declared lane** runs under load (other sessions' jobs; load 9 to 17 on
eight cores, machine probe 2.8 to 6.3 s against the 1.10 s quiet threshold). Under load only a
semantic refusal is evidence; a timeout is inconclusive until a quiet rerun. **First pass (24
December): 0 of 16 attempted cells accepted; 28 cells are not yet run.** Of the first twelve,
four carried a first refusal (`enum_union_overlay@msc51-small`, `struct_array_fields` under both
profiles, `scalar_widths@bc31-small`), `word32_comparisons@msc51-small` lost its `main` to the
case budget, and seven timed out (inconclusive under load); the four cells of the resumed pass
(`globals_statics` under both profiles, `sortdemo_interactions@msc51-small`,
`char_boundaries@msc51-small`) timed out at load 8.7 to 11.9. The first refusal of
`enum_union_overlay` is repaired at its owners and recorded in `known-issues.md`: `combine_bytes`
fails the direct-stack-MOV lane because the stack byte-pair return fold consumes its two byte
stores, then `stack_lowering` because the register restore proof is bound to an artifact the
Semantics owner replaced. In the durable suite the function is now `conditional` under both
profiles. The next refusal of `struct_array_fields@msc51-small` (`sub_1f60`, `accumulate_pairs`)
is repaired too and recorded there: the word-pair accumulation materializer rebuilds the loop
without the branch identity of its guard, so the final guard reports
`branch-condition:missing-surface`; the materializer now reports the matched branch, Structuring
binds the rebuilt guard to its typed condition, and the replay leaves alone a tree that still
holds the loop. The function is `conditional` in the compiled replay and in the durable suite.
No cell is accepted: the `main` functions of `enum_union_overlay` under both profiles and of
`struct_array_fields@msc51-small` reach the stage budget under load (inconclusive until a quiet
rerun). The remaining first refusals of the attempted cells are grouped by cause in
`known-issues.md`.

### `bitfield_neighbors@bc31` completes its round trip; the first batch is 4 of 16 (2026-12-24)

Two sweeps on the tree of `27989c2d4` move the first batch from 3 of 16 to **4 of 16**:
`bitfield_neighbors@bc31-small` passes its whole-file conditional round trip twice,
once behind a quiet gate. The matrix stays 0 of 118 and strict acceptance 0 of 118.

**`.cache/sweep-1224a`** (08:05–08:24, five cells). The waiter started it when the
machine probe read 1.19 s under a load of 2.2: it parsed `1,194` as `1` under the
Russian locale, the flaw recorded for `sweep-1207e`, so this sweep did not pass the
quiet gate. A pass does not depend on it; a stage-budget failure in it is
inconclusive. `.cache/agent-tool-output/quiet_sweep_1224.sh` reads the probe in the
C locale and normalises its separator.

| Cell | Verdict | Load at start | Time |
| --- | --- | --- | ---: |
| `bitfield_neighbors@bc31-small` | `passed` / `full_program` / `conditional` | 2.2 | 209 s |
| `multidim_alias@bc31-small` | `decompile_failed`: `main` 0x226d at the stage budget (127.9 s) | 7.6 | 285 s |
| `bitfield_neighbors@msc51-small` | `passed` / `full_program` / `conditional` | 13.5 | 309 s |
| `array_pointer_writes@msc51-small` | `passed` / `full_program` / `conditional` | 3.7 | 225 s |
| `branches_loops@msc51-small` | `passed` / `full_program` / `conditional` | 1.4 | 134 s |

**`.cache/sweep-1224b`** (08:28–08:33, two cells). The quiet gate passed on a true
reading: probe 0.995 s, load 1.46, AC power.

| Cell | Verdict | Time |
| --- | --- | ---: |
| `bitfield_neighbors@bc31-small` | `passed` / `full_program` / `conditional` | 147 s |
| `multidim_alias@bc31-small` | `decompile_failed`: `sub_2212` and `sub_222e` `conditional` (3.8 s, 13.5 s), `main` 0x226d `timeout` ("Timed out after 126s") | 180 s |

In both passes of `bitfield_neighbors@bc31-small` the original and the rebuilt
program exit 255, and `implementation_unchanged` and `environment_unchanged` are
true. In the four sweeps of 21 December recorded in the entry below its `main`
0x2273 hit the stage budget under a host load of 2.3 to 12. The three cells counted
on 21 December pass again on this tree. `multidim_alias@bc31-small` is a cost cell:
its `main` 0x226d reaches the stage budget on a quiet host as well.

Every counted cell keeps `full_program_accepted=false`: its proof discharge is
`conditional`, which the batch's acceptance step still has to discharge. Twelve
cells are open; their first refusals are in known-issues. The census budget family
is not a memo repair: the design of 23 December is withdrawn there, because the
first crossings alone exceed the shared ledger.

### A captured call result keeps its name and a cast keeps its parenthesis; the first batch stays 3 of 16 (2026-12-21)

Two defects are repaired on the current tree, uncommitted, each red then
green in both lanes with its mutants caught. The gate pair that covers
them and the helpers' typing, `gates-1221e` (13:12–14:55, host load 5 to
19), is clean against the previous run: ruff 4004 against 4004, ty 20298
against 20310, comparator unchanged, failed nodes 113 against 116 with
none new (three timing-sensitive ones gone). The one new lizard warning
(CCN 11) from the text-cleanup scanner was removed after the gate by a
split of its call lookup (15 tests, five mutants, module rebuilt); that
split is later than the gate and belongs to the next pair.

**The AX selector orphaned a captured call result.** After the GP
register-version capture a call reads `tmp_9 = <call>`, followed by the
publication `ax = tmp_9`. The callsite materializer's selector counted
that publication's left side as "a following statement reads AX" and
rebound the call to `ax = <call>`, leaving `tmp_9` undefined for the
publication and its readers: the failed tail validation of
`bitfield_neighbors@bc31` `main` 0x2273 (42 reads). The selector now
keeps an assignment whose temporary destination occurs anywhere outside
its own assignment, or that is not reachable in the function root
(`call_result_temporary_read_beyond_call_8616`,
`inertia/lowering/call_return_stack_bindings.py`); register destinations
are not decided there. Tests:
`test_materialize_callsite_stack_arguments_keeps_captured_ax_return_carrier_feeding_its_publication`
and a six-case helper test; five mutants caught.

**The text cleanup cut a cast's parenthesis.** With that function's tail
validation passing, gcc failed on `tmp_12 = (unsigned charlocal_e.field_0);`.
`inertia/cli/c_text_cleanup.py` replaces the printer fragment
`_INSERT(base, 0, value)` by `value` with a group that ends at the first
`)`, so a cast in `value` lost its parenthesis. A balanced-parenthesis
scan now splits the call's arguments at top-level commas and requires
the whole token `_INSERT` and the literal offset `0`. Eight-case test in
`tests/cli/test_c_text_cleanup.py`; five mutants caught.

**Evidence on the final compiled build.** 149-file A/B 51 failed / 2774
passed, the failed set equal to the 51-name baseline; SORTDEMO probe
chain unchanged; ruff and ty equal to their baselines for the changed
files. `main` 0x2273 ends `Conditional generated C` in 84.7 s at load
1.6. **The cell still fails, now on cost:** in four sweeps (`sweep-1221e` to `sweep-1221h`,
host load 2.3 to 12) the same function hit the 125 s stage budget
(`attempt=timed_out`), so `bitfield_neighbors@bc31` waits for a quiet host
or a cost cut. Its profile is in known-issues: the invocation-domain
derivation is replayed 104 times for five callsites (27 % of a pure-Python
run), the source-graph binding is prepared 369 times (17 %), whole-tree C
walks take 13 %.

**Decision (21 December): validation snapshots may not share a verdict.**
In the recorded run of that `main` (`bfb-1221/timing2273.log`, lines 1225
and 1251) the same frozen domain of the call at 0x22c7 replays 42 times: 20
proven, twice `native_effect_unproven` in the window where the IR artifact is
made ready again, then 20 proven. A shared positive verdict would have
answered proven where the honest replay refused, so the per-snapshot limit
stays. The replay is the proof itself — scope simulation 42 %, known-bits
feasibility 28 %, native byte binding 14 to 30 % of its time — run again at
each of the 22 to 40 whole-function summary collects of one decompile. The
cuts that remain are design changes in the proof core, each needing its own
red/green, A/B and SORTDEMO: settle only the pure derivation per function
decompile while every live gate keeps running on each read (the
`CalleeStackPointerResult8616` precedent); encode a source graph once per
immutable node inside one request; or key a validated summary by the
generation of its inputs. None is landed. Every passing `main` needs 80 to
100 s of the 120 s stage budget, so one host burst fails a passing cell:
in `sweep-1221i` (started at load 1.9, load 4 soon after)
`bitfield_neighbors@msc51` lost `sub_1ff2` to a 127 s timeout, where
`sweep-1221b` had it at about 82 s. `sweep-1221i` was stopped after six
cells (load 4 to 7 throughout): `branches_loops@msc51` and
`array_pointer_writes@msc51` pass, `bitfield_neighbors@msc51`,
`array_pointer_writes@bc31`, `branches_loops@bc31` and
`word_comparisons@msc51` fail, and `bitfield_neighbors@bc31` was not
reached, so the first batch stays 3 of 16 and that cell still needs a
quiet-host run.

**`call_composition@bc31`** on the repaired tree loses its virtual-carrier
read and stops at the unbound indirect CALL through a function-pointer
argument (`call_interfaces: call stack input positions unproven` in 0x2228;
`main` 0x22af: "reachable call at 0x22d1 lacks a bound preservation proof"),
the blocker `call_composition@msc51` has.

Next, in order: (1) a quiet-host sweep of the fourteen declared cells, to
see what the carrier repair moved; (2) the cost cut for large `main`s,
which is a proof-core design change (candidates above; sharing a verdict
is refused with evidence); (3) the unbound indirect CALL of
`call_composition` under both compilers; (4) `struct_value_abi@msc51`
`main` 0x1fdf (the `ES` store through a segment proven equal to `SS`);
(5) the census causes of `array_pointer_writes@bc31` 0x22aa and
`word_comparisons@msc51` 0x211d; (6) `multidim_alias@msc51` 0x1ab8 and the
remaining bc31 cells; (7) the matrix.

### A negated guard keeps its typed view; the first batch is 3 of 16 (2026-12-21)

A fresh sweep of the fourteen declared cells on the tree with the two
changes of the section below (`.cache/sweep-1221b`, quiet host) gives
**2 of 16** passing there, `bitfield_neighbors@msc51` (150 s) and
`array_pointer_writes@msc51` (193 s), both `passed` / `full_program` /
`conditional`, and **3 of 16** with the regression fixed in this section;
the matrix stays 0 of 118. The earlier count of three
rested on `branches_loops@msc51` passing on 18 December, and that cell
now fails. The table is in known-issues, "Fresh sweep of the fourteen
declared cells".

The regression came from stack-probe (A), landed after the last sweep.
With the probe's release in the SP model, `0x1fee` no longer carries the
runtime SP arithmetic, the structurer joins its returns into one
variable, and each case becomes an `else if` whose condition is the
negated comparison. The C is right; final validation refused it: the
cast-aware view of a branch predicate was computed for a bare comparison
only, so a comparison under a logical `not` kept its same-width view in
the fingerprint, and a `nonzero` fact kept a signedness view that a zero
test does not depend on. **Landed 2026-12-21, uncommitted** (Validation):
the semantic view reads the comparison beneath any logical negation, and
the sign-view projection applies to zero tests. Red then green in
`tests/validation/test_x86_16_validation_negated_condition_views.py`,
with controls that another negated comparison and an unsigned ordering
still refuse; `0x1fee` ends `conditional` in both lanes.

The cell passes again at load 1.4 (`.cache/sweep-1221d`, 219 s,
`passed` / `full_program` / `conditional`; `main` 0x204a 63 s), so the
first batch is **3 of 16**: `branches_loops@msc51`,
`bitfield_neighbors@msc51`, `array_pointer_writes@msc51`. Three mutations
of the rebuilt program exit 254, 5 and 4 under kvikdos
(`cells-a/mut-bl-msc51/evidence.json`); a fourth, the `case 0` value of
`switch_fold`, changes nothing because the program never calls it. The
149-file A/B keeps its 51-name baseline and SORTDEMO `0x12188` its
verdicts. The gate pair for this change and the typed recompile timeout
is `gates-1221d` (100 minutes; ruff equal to the previous run; ty
20310 against 20298, the twelve being the helpers' `object` annotations,
typed after the gate; comparator unchanged; failed nodes 116 against
105, eight of the eleven new ones pass alone and three are `rep_stosw`
cases at their 120 s limit, a timing-flaky family). `gates-1221c` was
stopped after six minutes because the typed timeout had made
`_collect_recompilation_payloads_8616` too complex for ruff (12 > 10).
Two helpers now hold the cacheability rule and the refusal text. The
typing fix is later than the gate; the next gate pair covers it.

Next, in order: (1) a repair for the first refusal of each failing cell, as triaged in
known-issues ("First refusal of every failing first-batch cell"): the `ES` store through a
segment proven equal to `SS` (`struct_value_abi@msc51` `main` 0x1fdf), the unknown loop
index in a chained callee walk and the selector survey's cost (`array_pointer_writes@bc31`
`main` 0x22aa, `word_comparisons@msc51` 0x211d), the undefined `tmp_9` after a call
(`bitfield_neighbors@bc31` 0x2273: the result is published into 32-bit
`inertia_eax`, the next word write and its readers use another name), `apply_twice` at 0x1f90; (2) a gate pair that also covers
the helpers' typing; (3) the remaining bc31 cells'
selector window; (6) the matrix.

### The native tracker consumes the probe release; a third first-batch cell (2026-12-20)

The first batch is 3 of 16 and the matrix 0 of 118.
`array_pointer_writes@msc51-small` completes its round trip on a quiet
host with unchanged budgets (`.cache/sweep-1220b/`, log
`cells-a/ap51-cell.log` under `.cache/agent-tool-output/`): the original
exits 255, six functions decompile (the `main` at 0x205d in 78.6 s of
120), the rebuilt program exits 255 with empty stdout, and
`classify_roundtrip_report` says `passed`. On 18 December the same cell's
rebuilt program exited 5. Three mutations of the rebuilt source (return
254, a sum store plus one, an inverted comparison) exit 254, 2 and 1 under
kvikdos and are `behavior_failed` (`cells-a/mut-apw-msc51/evidence.json`).

The cause was the fixed stack probe of MS C 5.1. Semantics already proved
the release and that the failure path cannot return; the native stack
tracker still dropped the scalar SP at every probe CALL, so later pushes
were placed as if nothing had been allocated. **Landed 2026-12-20,
uncommitted**: `proven_stack_probe_release_8616`
(`inertia/semantics/call_stack_coordinates.py`) composes the measured
request, the registered helper and the non-returning failure path, and
`stack_tracker_allocation.py::_apply_allocation` shifts the scalar SP by
that release; a returning tail, an unmeasured request or an unknown
coordinate keeps the invalidation. Red then green in
`tests/frontend/test_guarded_stack_allocation_consumer.py` in both
lanes; the scoped run of 39 files is 1333 passed, with the architecture
contract test failing for older reasons (281 violations in 82 files,
none of this cut).

Gates on a quiet host with unchanged budgets: `make test-pipeline` exit 2
(`{"failed": 4, "passed": 5, "selected": 9}`; 105 failed nodes against
111 on the previous run: eight gone, two new, one a timing variant of the
rep-store family, which passes alone 10 of 10, and one msc51 recompile
check without a declared kvikdos runner, which passes alone with its two
siblings). `make quality-fast` exits 2 as on 18 December (ruff 4004, the
same set; ty 20298; vulture 85). The 149-file A/B keeps the baseline's 51
failed names. SORTDEMO `0x12188` is unchanged.

The other five msc51 cells each fail on one function (known-issues,
"2026-12-20"): `call_composition` refuses the positions of its two
`call [bp + 4]` at 0x1f9e and 0x1faa (no bound target, so no callee SP
proof) and its 0x1fbf; `word_comparisons` refuses the IR of its `main`
0x211d; `bitfield_neighbors` failed the strict recompilation on an
uninitialized `local_e.field_0` (see the next section);
`multidim_alias` refuses at
`entry_jump_domain_call_on_path`; `struct_value_abi` returns no result
for its `main` 0x1fdf.

Next, in order: (1) `apply_twice` at 0x1f90, a position proof for an
indirect near CALL that has no target; (2) the other four msc51 causes
above; (3) the bc31 cells' selector window.

### A machine-evidenced undefined read passes the compiler check; `bitfield_neighbors` completes its round trip (2026-12-21)

The first batch was counted as 3 of 16 here on an older record; the section above gives the current count. The matrix is 0 of 118.

`bitfield_neighbors@msc51-small` decompiles its four functions now
(`.cache/sweep-1221a`, 142 s): its `main` (0x1ff2) no longer fails the
portable-flat check. The read that failed it is faithful: the machine
program loads never-stored frame bytes at 0x2016 before a bit-field
read-modify-write, and the def-use walk records it as a machine read.
Validation now carries the count of such reads on the stage snapshot
(`machine_uninitialized_read_count`, a positive integer, absent when
none), and acceptance asks the portable-flat check to keep GCC's
uninitialized-use diagnostics as warnings for that payload only. Every
other diagnostic stays an error, and a function without that evidence
still fails the check. Focused tests are red then green in both lanes
and the harness worker logs
`[pass] RECOMPILE … passed=True machine_uninitialized_reads=1`.

The rebuilt program still exited 2, where the original exits 255. The
cause was the callsite stack-argument materializer (the legacy bridge in
`inertia/postprocess/decompiler_postprocess_calls.py`): it treated the
runtime macro call `PTR_U16(arg_4)`, which has no machine CALL, as a call
site and rematerialized its argument from the preceding saved-register
store, so `flags_add_level` (0x1f60) read a garbage word. The
signature-catalog labels only decide whether that legacy rewrite loop
runs at all, which is why the defect appeared with the labelled run.
**Landed 2026-12-21, uncommitted**: the materializer asks Lowering's
classifier (`proven_generated_runtime_accessor_8616`, the owned tag
`inertia_x86_16_runtime_pointer_helper`) and refuses to touch a
generated accessor's argument; the veto-only import is admitted in the
postprocess allowlist with that reason. Red then green in
`tests/postprocess/test_x86_16_memory_macro_call_arguments.py` in both
lanes; the load is `PTR_U16(arg_4)` again with the labels present.

Round trip on a quiet host with unchanged budgets
(`.cache/sweep-1221a`, log `cells-a/bitnbr-fix2.log`): the original exits
255, four functions decompile `conditional`, the rebuilt program exits
255 with empty stdout, and `classify_roundtrip_verdict` says
`passed` / `full_program` / `conditional`. Three mutations of the
rebuilt source (return 254, the tag plus one, an inverted comparison)
exit 254, 1 and 2 under kvikdos and are `behavior_failed`
(`cells-a/mut-bitnbr-msc51/evidence.json`).

Acceptance for both changes on the final tree: the 149-file A/B keeps
the baseline's 51 failed names (2774 passed); SORTDEMO `0x12188` is
unchanged; ruff and ty add no diagnostic (the second guard had raised
one function's complexity over the limit, so the early gate of that
function is one helper now). `test-pipeline` exits 2 as before
(`{"failed": 4, "passed": 5, "selected": 9}`) with 105 failed nodes
against 105: three new rep-store timeout variants under a load of 3 to
4.5, and the new acceptance test answered `validation_failed` once
between two passing siblings (passes alone; the acceptance compiles for
`msc-dos` under kvikdos with a 20 s limit and caches a failure, so a
timed-out recompile must leave that cache). `quality-fast` exits 2 at
`linters` with unchanged totals; `type-ratchet-changed` and the four
static checks of `decompiler-check-fast` pass; `decomp-opt-regression-suite`
exits 2 as recorded before. The cell passes a second time on the final
tree (`.cache/sweep-1221c`, 137 s). Both changes count as accepted at
the level the earlier cells were. **Landed after that gate, uncommitted**:
a timed-out recompile is typed (`RecompileCheckResult.timed_out`) and no
longer cached as a failure; red then green in both lanes, A/B at the
baseline; its gate pair is owed.

Next, in order: (1) a fresh sweep of the fourteen declared cells on this
tree, for a current verdict table; (2) one caller census shared across
its CALLs, the cost family of `word_comparisons@msc51` `main` 0x211d and
`branches_loops@bc31` `main` 0x2291; (3) `apply_twice` at 0x1f90, a
position proof for an indirect near CALL that has no target; (4) the
other msc51 causes (`call_composition` 0x1fbf, `multidim_alias` 0x1ab8,
`struct_value_abi` 0x1fdf); (5) the bc31 cells' selector window; (6)
the matrix.


### Coverage state and the common selector blocker (2026-12-17)

No cell moved: the first batch stays 2 of 16 and the matrix 0 of 118; the
four whole-file conditional suite passes stand as recorded below and do not
count as acceptance. Gates on a quiet host with unchanged budgets:
`make test-pipeline` exit 2 (103 failed, 0 errors, 82m14s) and
`make quality-fast` exit 2 (ruff 4007, ty 20,305); known-issues, "Second
quiet-host gate run". Six names are new against the first run and none is a
new cause: five timing variants of one rep-store timeout family and one test
that a stale compiled twin had masked.

Measured on SORTDEMO, the selector window is what this plan's bc31 cells and
the SORTDEMO family share (`struct_value_abi@bc31`:
`entry_domain_call_cs_not_preserved`; `multidim_alias@bc31`: eight
`terminal_jump_selector_window_unproved`; `call_composition@bc31` and
`branches_loops@bc31`: `entry_jump_domain_call_on_path`). The caller
inventory reaches the application (60 closed heads from the MZ entry, stopped
by the 64-boundary budget) and holds the caller rows, but a selector window
derived from one call's geometry cannot prove CS for a callee that calls a
helper placed after itself: a callee entered by a forward call may only
transfer to addresses at or below its own entry. The same fetch-only rule
refuses the byte-proven stack-probe certificate for any forward call longer
than about 14 bytes. An exact selector can come only from the MZ header
entry carried by CS preservation. The evidence, the proposed owner-level
changes and a reverted lookup attempt are in known-issues, "SORTDEMO
selector window: where CS is lost, measured".

Next, in order: (1) one address convention for a callee entered through NOP
padding — **landed 2026-12-17, uncommitted**: a callee is entered where its
callers' bytes land; the index answers by encoded destination, the frame
premise binds at the padding entry, and the row selections and the
staleness check read it. Five red/green tests, 380-file A/B with no new
failure; (2) the entry pipeline's "exactly one incoming near CALL"
contract — **landed 2026-12-17, uncommitted**: a callee with several
callers binds through the first row that proves, in callsite order, and
stays conditional on that callsite. Four tests, 380-file A/B with the same
165 failed names; SORTDEMO ReInitBars keeps `validation_failed` and now
refuses at `entry_unproved` with
`near_call_selector_target_not_window_invariant`: every one of its seven
incoming calls is a forward call of hundreds of bytes, which the fetch-only
entry window cannot bind; (2a) the entry window as the set of selectors
under which the incoming call reaches the callee — **landed 2026-12-17,
uncommitted**; the helper certificate keeps its whole-fetch-window contract
through an interim function. ReInitBars now refuses at
`call_preservation_unproved`: none of its three CALLs has its target inside
every entry selector's window, and each has a non-empty intersection with
its own; (3) the function's selector domain as the intersection of its
transfers' windows — **first step landed 2026-12-17, uncommitted**: the
conditional target theorem and its obligation are conditional on the entry
interval narrowed by the selectors under which the CALL reaches its target.
ReInitBars refused at `callee_unresolved` inside
`call_preservation_unproved` while the census dropped the owner's typed
refusal; that refusal now reaches the pipeline result (landed
2026-12-17, uncommitted), and the lane reports the CALL at 0x1067e with
`entry_domain_call_callee_unresolved`: the near-call census cannot carry
the byte-proven stack-probe certificate. Carrying it on the census step —
**landed 2026-12-17, uncommitted**, with a condition the review added: the
step's interval must fetch the whole template, because the lowest selector
that lands on its first byte can wrap its body. ReInitBars now refuses at
CALL 0x1067e with `entry_domain_call_selector_window_unproved`: its step
interval [0x123, 0x1033] and the template's fetch window [0x124, 0x1122]
overlap but neither holds the other. A step that carries its interval
narrowed by the callee's own fetch domain — **landed 2026-12-17,
uncommitted**: a helper step is conditional on the selectors that fetch its
whole template, the scope publishes their intersection with the entry
interval, and an empty one refuses. ReInitBars passes CALL 0x1067e and now
refuses at CALL 0x10683 with `entry_domain_call_dependency_unproven`: the
callee 0x1137e's two forward CALLs have no nested proof. The body window
of the caller and of every closure callee then joined the domains —
**landed 2026-12-17, uncommitted** (known-issues, "A function's whole body
narrows its selectors"). The entry pipeline binding a callee through one
named CALL — **landed 2026-12-18, uncommitted**. A closure callee proven by
its own near-call scope bound to the caller's CALL — **landed 2026-12-18,
uncommitted** (known-issues, "A closure callee is proven through its own
scope"): a step's callee has a third kind beside the universal closure and
the byte-proven helper; the callee's entry is bound through the caller's
CALL in the caller's retained census; CS is read from the state solved
under the callee's own scope; and the step's domain is cut by that scope's
domain. The segment-state solver was found to crash on a helper step and
fixed. ReInitBars still reports `validation_failed`, and its refusal now
names the whole chain: CALL 0x10683 → 0x1137e, CALL 0x1138e → 0x11d4e and
CALL 0x11d54 → 0x12188 are each proven through the callee's own scope, and
CALL 0x1218f → 0x12198 refuses `callee_unresolved`: that callee's own CALL
0x1219e → 0x124c8 is provable only under a caller entry, so its import
refuses and it has no universal closure. That callee proven through its
own near-call scope too, with its coverage and return exits taken from
the scoped owners — **landed 2026-12-18, uncommitted**, together with a
scoped proof holding each transfer across the scope's selector domain,
an empty CALL census authenticating, the scoped seal no longer replaying
the callee's view, and a census deadline typed apart from a spent budget
(known-issues, "Nested callee scopes"). Entered through its caller's
CALL, 0x12198 and everything below it now prove. ReInitBars still reports
`validation_failed`: nested, one traversal spans the chain, replays views
98 times and passes its 40 s census deadline at 116 of 20000 units, so
CALL 0x1218f → 0x12198 stops at `callee_state_unsolved`. Next is that
cost — a verdict settled once per request and served again only while
cheap live gates pass; then (4) the helper
certificate's use of
`near_call_invariant_bounds_8616` returning the fetch and target
intersection, after (3); (5) then the per-cell items below, each on a quiet
host with the DOS round trip. Nothing in this entry changes the plan's
acceptance.

**Fresh first16 sweep and a measured cost blocker (2026-12-18, 08:00–09:55;
this entry changes the order of work only).** On the tree with contracts
11–14 the declared-lane sweep of the fourteen cells that have a declared
input (`.cache/sweep-1218a`, quiet host) moved no verdict:
`branches_loops@msc51` keeps its whole-file conditional pass,
`array_pointer_writes@msc51` is `behavior_failed`, twelve cells are
`decompile_failed`; every non-main function decompiles `conditional` in
3–50 s and the `main` blocks eleven cells. The table of first refusals is
in known-issues, "Ninth gate attempt". Two cells lost a 9 December
whole-file conditional pass under host load 11 (`bitfield_neighbors@msc51`
at the 120 s budget, `multidim_alias@msc51` with a refused selector) and
need a quiet rerun. The ninth gate pair for contracts 11–14 was stopped by
the disk watchdog after 46 minutes — the signature-catalog cache grows
1–4 GB a day because its key carries each rebuilt binary's mtime — so its
quality gate is unchanged and its pipeline gate is still owed.

`branches_loops@bc31` `main` `0x2291` was traced to a measured cause. Its
callees' closures are complete; but inside one request its scoped view is
projected 46 times, the indirect-target discovery runs 48 times and its own
declared-entry domain is derived eight times, so the traversal has spent
43,390 and 68,539 census units against the unchanged 20,000 by its fourth
and fifth CALL. Those two then refuse `callee_incomplete`, and the three
proved CALLs are revalidated inside the exhausted traversal. The SORTDEMO
chain (98 replays, 40 s deadline) is the same defect. Next, in order:
(1) a request's revalidation costs its size — the rediscovery verdict, then
a scoped view's projection, then the near-call scope seal settle once per
traversal and are served again only while cheap live gates pass; (2) the
gate pair; (3) a quiet rerun of the two load-affected cells; then the
helper certificate's fetch and target intersection and the per-cell items
below. The rediscovery verdict **landed 2026-12-18, uncommitted** (48 walks
to 8 on that `main`, 17 tests, A/B unchanged); the `main` still refuses at
its fourth CALL, because each CALL's premise re-derives the caller's whole
census, so the next sub-cut shares one caller census across its CALLs or
settles the view's projection per traversal. Nothing in this entry changes
the plan's acceptance: 2 of 16 and 0 of 118.

### MS C 5.1 pointer loops and returning function graphs (2026-12-13)

On `array_pointer_writes@msc51-small`, the CLI omitted the increment
blocks in `fill_bytes`, `sum_words` and `offset_copy`. At 1110h the six
original blocks covered 50 bytes. The direct jump at 113Ch targets
1123h, where the three missing bytes lead into the existing test at
1126h. A known return elsewhere in the graph had disabled repair.

The returning graph path now admits a direct backedge only at the
start of a gap with an uninterrupted instruction sequence up to the
next leader. It leaves call and return evidence in place. Refusal
controls include an instruction interior, an out-of-range edge, a
return and a truncated instruction. In source-mode direct CLI checks,
1110h, 1145h and 11B2h changed from `entry_jump_domain_path_incomplete`
to `validation=passed`. Their byte store, word sum and incremented word
copy match the three loops in `examples/msc6_constructs/pointer_memory.c`.

With the compiled discovery module, 28 focused graph and recovery-policy
checks passed. The policy test now supplies a bounded NOP/RET image and
observes CFGFast requests and convention seeding directly. A monkeypatch
on the internal Cython call had bypassed the intended test in native mode.

The official case replay produced a byte-identical POINT.EXE. Six of seven
shown functions validated, up from three. The 120-second stage expired
before main at 120Dh returned a result. No rebuilt DOS comparison or
coverage credit follows. See the two `case-000/POINT.dec.err.txt` logs
under `.cache/agent-tool-output/sort-boot.X56x/point-integration.xcOJ3U/`
in `standard` and `gap`. Total elapsed for the latter was 133.103 seconds.

### MS C 5.1 replay through interrupt services (2026-12-13)

For `branches_loops@msc51-small`, replay now accounts for authenticated
service receipts at decoded interrupt sites alongside nested native
calls. The callee reached at 1308h has four such sites and two native
calls. Reusing it at 130Dh added zero census units to the first transport
(81,741 total). A missing receipt still prevents reuse. The compiled
focused suite passed 71 tests.

Normal admission at 1310h still stops at 16A2h → 16DCh with
`census_work_exceeded`. The child limit is 20,000 units and aggregate
usage was 118,909 of 128,000. A diagnostic run varying the child limit
reached the 16DCh return at 86,979 and derived 170Fh at 98,369 in
34.66 seconds. This diagnostic does not count toward coverage.

### MS C 5.1 raw caller replay after prior returns (2026-12-13)

A changed earlier return invalidates the cached caller and any later
callee reached through that caller. On the focused MZ fixture, a fresh
caller now supplies its state without a second census when all earlier
return surfaces can be rechecked. A new traversal reproduces the same
registers, memory and direction independently. The installed startup
suite passed 97 tests. See [the regression record](known-issues.md#startup-caller-replay-and-code-changes-2026-12-13).

For branches_loops@msc51-small, the installed 1308h query completed
in 4,701 units and replayed at 8,470 with CS=0110h. It has no prior
return records. Requests for 130Dh and 1310h both stopped at 1308h
with census_deadline_exceeded after 53,441 and 34,534 units respectively.
This run did not reproduce the earlier 130Dh acceptance. The change has
no demonstrated end-to-end speedup or additional accepted matrix cells.
A separate sampler fell behind and was interrupted. Recheck 130Dh and
1310h under lower load without changing the proof budgets.

Evidence is in .cache/agent-tool-output/sortfix.{BY2Iz9,Zi1bFD,frieLc,bLIl0T}.

### MS C 5.1 nested startup return (2026-12-13)

The native trial for `branches_loops@msc51-small` reached 130Dh
from the authenticated boot entry at 1294h. The return suffix at
1346h contains two near calls. The first crosses 13FDh to 14A2h,
the second crosses 1406h to 1493h. The return census reaches
1409h with both records and a live selector proof at 13C2h.

Constructing each caller after the native binding checks removed
duplicate prefix work. The earlier native retry exceeded 128,000
units. The new run used 103,202 units at 130Dh and 119,768 after
public replay. Total elapsed time was 71.087 seconds including setup
and teardown. The proof stops before the next call. It establishes
neither the state at 1321h nor validation of main. See
`.cache/agent-tool-output/sortfix.{QsN3sR,oX1GFG}` and
`.cache/agent-tool-output/sort-boot.X56x/envone.py`.

### MS C 5.1 startup prefix (2026-12-13)

For the branches and loops fixture below, the first 26 bytes of the
launch environment matched the captured guest memory. The static
prefix now traverses the comparison at 13B5h and the device loop,
with five service receipts at 13E6h. At 13FDh SI and DI are both
00FEh. The native return analysis recovered segment effects at all
four interrupt sites and rejected stale and foreign receipts.

The trial retry to 1321h still refused the call at 1308h after
53.046 seconds and 111966 of 128000 census units. The probe exited
zero because it printed the refusal. The guarded first-batch case
remains open. See `.cache/agent-tool-output/sortfix.{IhjYnh,wazT1L,tXdIt4}`
for the prefix, retry and 66 passing native tests.

### First-batch guard check (2026-12-13)

The historical MS C 5.1 branches and loops pass below needs a new
proof. On the guarded build the suite exited 1 in 67.981 s. Functions
1110h, 1154h and 119Eh passed. Main at 11FAh failed call-stack
position validation. All four begin with a measured call to 14DCh.
Neither of the two failure edges is a closed jump cycle. They lead
to 14EDh and then 1337h, which reaches an indirect CALL through
DS:46h. A measured AX request does not rule out that path. The live
build has no verified unconditional first-batch pass from this run.

The preceding MS C 5.1 array case timed out before comparison.
1187h, 11F1h and 1414h passed validation. The blocks at 1131h,
116Bh and 11D3h retained selector-dependent jumps in 1110h,
1145h and 11B2h respectively. At 113Ch the near jump to 1123h
follows a call to the guarded helper at 165Ch.

Evidence under `.cache/agent-tool-output/` includes
`sort-boot.X56x/{branch-guard-msc,array-probe-msc}/case-000/`
and `sortfix.{g2boKr,pMISes}`.

The launch-bound startup probe installed the real receipt. A generic
55-block import at 1294h refused selector jumps at 13C2h and 14D6h.
The raw boot query for 1321h instead reached 1308h and refused
`call_boundary_unproven`. A fresh retry with preservation records
still failed there after 20.819 s. Its 1346h callee could not close
the call at 13FDh to 14A2h. The earlier conditional return partition
below used a separate declaration. Its validity for this launch has
not been established. See `sort-boot.X56x/retry-branch.py` and
`sortfix.{8m2EJM,cKRvaz,1k36py}` under the same log directory.
Isolating the first nested edge with the same launch receipt proved
the prefix to 1308h in 14.011 s including startup and the failed
child query. The state at the call has SP=09DCh, CS=0110h and
SS=DS=017Bh. The call binding succeeds. The chained query from
1346h to 13FDh fails with `path_effect_unproven` at 13B5h, the
REPE CMPSB instruction. No state at 1321h follows from this prefix.
See `sort-boot.X56x/branch-chain.py` and `sortfix.UmVYpI`.


### Fresh first-batch evidence (2026-12-13)

The frozen `branches_loops@msc51-small` case has a full-program,
unconditional round-trip result. This establishes one observed pass
among the 16 starter cases. The older inventory below predates this run.
The matrix's separate emitted-feature obligations remain open.

The DOS harness now requests the C89-compatible DOS runtime. The first
recompile had failed with C2054 on a portable inline helper. A separate
entry mismatch used the main offset FAh at base 10000h, whereas the
verified launch places the image at 1100h. Translation now binds the
same-build main at 11FAh. A conflicting label pair admits no binding.

The first corrected run matched both DOS observations but lacked
coverage evidence for the direct sweep. The verifier now checks both
tail stages and both payload pins for each accepted function and
reassembles the complete translation unit in worker order. It verifies
byte equality with the delivered unit and binds the prepared and
recompiled source hashes to the same image and scope. Startup's
`helper_model` is separate from the four required application functions.
A missing stage, conditional premise, stale payload, or omitted application
body still fails. No previous report was promoted.

The new sweep exited 0. The runner measured 117.78 s for decompilation
against 120 s allowed. Required and emitted application addresses agree
at 1110h, 1154h, 119Eh and 11FAh. The original and rebuild each returned
255 with empty stdout. Independent corruptions of the **generated**
return, store and branch produced exits 254, 5 and 4. The observation
comparator returned `behavior_failed` for each. The combined coverage
tests passed 127 checks. Evidence under `.cache/agent-tool-output/`:

* `sort-boot.X56x/branch-proof/case-000/{report.json,coverage-result.json}`
* `sort-boot.X56x/{negative_check.py,branches-corruption-eiohik41}`
* `sortfix.{J4uQcS,TdfNo0,w3QySG,w0JDfq,CTZu8E,aUFiGC}`

The immediate repeat reached validation for 1110h, 1154h and 119Eh,
then timed out at 121.48 s. The negative controls ran concurrently
during part of that repeat. Neither environment nor implementation
identity changed according to the suite. The first result remains a
single pass. Reproducibility is open. See
`.cache/agent-tool-output/sort-boot.X56x/branch-proof-repeat/case-000`
and `.cache/agent-tool-output/sortfix.CX5RdW`.

The December 13 repeat after the native readiness repair timed out at
120.31 s with the same three worker results. The subsequent
`bitfield_neighbors@msc51-small` run reached 120.56 s without any worker
receipts. Concurrent host compilation makes these runs unsuitable for
speed comparisons. Neither adds coverage. Reports are under
`.cache/agent-tool-output/sort-boot.X56x/{branch-readiness,bit-readiness}/case-000`.

The follow-up with native admission reuse also overlapped compilation.
The bitfield case returned one of five worker results (`1144`) and the
branch case returned three (`1110`, `1154`, `119e`). Both ran out of time.
The receipts in `.cache/agent-tool-output/sort-boot.X56x/{bit-admission,branch-admission}/case-000`
leave full-program equivalence unresolved for these runs.

The bounded caller-chain repeat (`branch-chain`) timed out. Four
receipts survived, including the startup model. After the stricter GP
restore check, `branch-adjusted` returned all five workers in 80.80 s
but failed decompilation. The receipts for 1110h and 119Eh rejected
two unmaterialized index-register restores each. The startup model,
1154h and 11FAh completed. This is a regression from the one historical
pass. The earlier check could miss a live read by comparing a string
base to a tuple. See `.cache/agent-tool-output/sort-boot.X56x/` and
`sortfix.{Imwqpk,7XApgC}`. These results leave the first batch open.

The index-register regression above is closed for this case. The native
IR and the generated tree must independently support an unchanged register.
The binding requires the current Alias proof, no other write to that
register and no competing exit. A surviving read of the saved local,
a partial register overlap, or an incorrect high-byte save still refuses.
All 308 focused tests passed on the live build. Scoped ty and the startup
architecture check passed (`sortfix.{w092ia,sfOeNT}`).

Two fresh runs passed with full-program scope and unconditional proof.
Decompilation took 117.17 s before the type cleanup and 112.91 s after it.
In both runs the original and rebuilt DOS programs returned 255 with
empty stdout. See `.cache/agent-tool-output/sort-boot.X56x/{branch-identity,branch-typed}/case-000`
and `sortfix.{Jn9V2a,hPYwcH}`. Both runs cover the same starter case.
Feature verification and the other 15 starter cases remain separate.

### Supplemental MS C 5.1 bitfield checks (2026-12-13)

The [bitfield harness](../examples/compiler_coverage/probes/bitfield_paths.c)
ran 33,792 transitions in each of two small-model DOS programs. It used
the original struct declaration for both, with a static object in the data
segment. It exercised each of the eight modes and both armed states for
the 528 pairs of starting level and nonnegative delta that fit five bits.
The tag values were 0, 1, 32767 and 65535. The oracle checks each named
field after adding the delta and after disarming, plus the unsigned
16-bit score at both points.

The reference used the frozen source. The rebuild used the three
validated workers from `services/case-000/BITNBR.attempt1-cpqykgli`.
Each payload matched both the validation and GCC hashes. The harness
called `inertia_init_segments` before exercising `sub_1110`, `sub_1144`
and `sub_115c` through their generated near-pointer interfaces.
Both programs exited 255 with empty stdout and stderr under kvikdos.
Flipping mode after the update, flipping a score bit, or forcing the
armed bit on after disarming gave exits 1, 2 and 3 respectively.

The worker evidence excludes the original main and cannot establish
a full-program round trip. See `.cache/agent-tool-output/sortfix.pIvOBK`
and `.cache/agent-tool-output/sort-boot.X56x/` for `bit_paths.py` and
`bit-paths-ozguxhgx/checks.json`.

The later `bit-typed` sweep returned four application failures at
register restoration. Generated accesses to memory are expression nodes
carrying owned tags. Their arguments still require inspection for effects.
The unchanged-register check now distinguishes those projections from
calls and checks reads against both the original and projected stack
ranges. In `bit-slots` the three application helpers passed. A new build
of the same 33,792-transition DOS harness with those three verified
payloads passed, and mode, score and armed mutations again failed with
codes 1, 2 and 3. See `sortfix.{56H1k0,M9lxs8}` and
`sort-boot.X56x/bit-paths-5hkjp73s/checks.json` under
`.cache/agent-tool-output/`. Main still refused the two embedded AX
reloads. The subsequent `bit-fields` run timed out with those same three
application workers validated. Neither result adds a full-program pass.

Binding both the owner and member layouts to the target architecture
preserved the two AX reloads at 11D7h and 11ECh through structure
projection. The isolated native main completed in 85.546 s with both
facts materialized and tail validation passed. Its four calls preserve
the pointer argument and the update's value argument. The startup
architecture check, scoped ty and 336 register tests passed
(`sortfix.HB9ryO`). Both full sweeps (`bit-layout` and `bit-layout-repeat`)
exhausted 120 s without a main receipt. The case remains unaccepted.

A diagnostic build combined the three verified workers from the repeat
with the structure declaration and main body from the direct run.
Both inputs used the same executable SHA-256. The harness supplied a
runtime header and entry wrapper, omitting the standalone forward
declarations. MS C warned about mismatched pointer types at all four
calls. The original and rebuild returned 255 with empty stdout and
stderr. Flipping the low result bit in the wrapper returned 254.
This check cannot establish a single verified translation unit. Evidence
under `.cache/agent-tool-output/` includes `sortfix.{owZC0N,Q44vzm,b7d1K7}`
and `sort-boot.X56x/{components.py,bit-paths-emjxn6qt/checks.json}`.

### Supplemental MS C 5.1 control-flow checks (2026-12-13)

The frozen main calls `switch_fold(2)`. The independent
[control-path harness](../examples/compiler_coverage/probes/control_paths.c)
checked all five switch values or groups (0, 1, 2, 3 and default), both signs,
the class boundaries, the zero-trip loop and both parities. Each executable
checked 164,200 function results against integer formulas.

| Function | Inclusive input range | Results checked per executable |
| --- | --- | ---: |
| `classify` | −32768 through 32767 | 65,536 |
| `switch_fold` | −32763 through 32767 | 65,531 |
| `sum_to` | −32768 through 364 | 33,133 |

The default switch arm would overflow below −32763. The first overflowing
loop iteration would add 364 to 32760. For a positive limit of 2k the sum
is k(k−2). For 2k+1 it is k². The harness compares 16-bit return words
and stops on the first mismatch.

Both small-model DOS executables returned 255 with empty stdout and
stderr under kvikdos. Flipping the low bit of just one result for
`classify(10)`, `switch_fold(3)` or `sum_to(0)` produced exits 1, 2
and 3 respectively. The rebuild retained compiler warnings including
identifier truncation, data conversion and an unused variable.

The probe compiled separate translation units with the existing main
renamed to `frozen_main` by the preprocessor. The reference used the
unchanged `simple_control.c`. The other used the compiler input bound to
the passing receipt, SHA-256
`52aee674a798f8a5ba7c5ee74311e43d4c4caf0937051ea818ccba6050bc8621`.
Its same-build listing offsets 0, 44h and 8Eh relative to the first
function at 1110h bind the probe macros as follows.

```c
#define CONTROL_CLASSIFY sub_1110
#define CONTROL_SUM sub_1154
#define CONTROL_SWITCH sub_119e
#define CONTROL_INIT inertia_init_segments
```

The harness runs after these bindings and the renamed translation unit.
It checks the three functions independently of the frozen whole-program
main and provides no additional accepted matrix cells. Reproduction files
are under `.cache/agent-tool-output/sort-boot.X56x/` in `control_paths.py`,
`branch-proof/case-000/` and `control-paths-7t3t0jml/`. The five results
and source and executable digests are in the latter's `checks.json`.
See also `.cache/agent-tool-output/sortfix.700EDn`.

### MS C 5.1 switch dispatch and swapped targets (2026-12-13)

For `branches_loops@msc51-small`, the original SIMPLE.EXE uses a
comparison chain for `switch_fold`. Decoding the 16-bit image at 119Eh
shows the zero test at 11D2h and comparisons against 1, 2 and 3 at
11D9h, 11E1h and 11E9h. The zero arm starts at 11AFh, the shared 1/2
arm at 11B5h, the 3 arm at 11BEh and the default at 11C6h. All four
arms jump to 11F4h. Addresses use the verified load base 1100h.

The control-path reference executable has identical image bytes from
offset A7h through F9h, after the stack probe. In a copy, swapping the
near jump targets at image offsets D6h and EEh exchanged cases 0 and 3.
A second decode verified every other direct jump in the function.
The unchanged reference returned 255 under kvikdos. The copy returned
2, the switch mismatch. Both output streams were empty in both runs.
The frozen main only calls this function with 2, so this control needs
the supplemental harness. Dense and enum dispatch and BC 3.1 remain
separate obligations for `flow.switch`.

Evidence under `.cache/agent-tool-output/` includes
`sortfix.{LIqg8b,o5hGFL,45ejr9}` and
`sort-boot.X56x/{swap_arms.py,swap-arms-_ro93fxl/}`.

### First batch by source function

The saved inventory covers 36 source functions in two compiler profiles.
Each cell below describes the corresponding function proof. A missing
proof includes runs that stopped before producing a function inventory.

| Source function or group | MS C 5.1 small | Borland C++ 3.1 small |
| --- | --- | --- |
| `sum_to` | Unconditional | Missing |
| `classify`, `switch_fold`, branch/loop `main` | Conditional | Missing |
| `fill_bytes` | Conditional | Conditional |
| `sum_words`, `swap_ptrs`, `offset_copy`, `select_word`, pointer-write `main` | Missing | Conditional |
| `flags_add_level`, `flags_disarm`, `flags_score`, bitfield `main` | Conditional | Missing |
| Other 22 functions | Missing | Missing |

Across 72 slots this gives one unconditional proof, 14 conditional proofs
and 57 missing proofs. Counts use the saved first-batch function inventory
in `.cache/agent-tool-output/first16-function-status.json`. Whole-program
acceptance also requires the rebuilt DOS comparison and its controls.

#### MS C 5.1 `bitfield_neighbors` direct-entry probe (2026-12-05)

The retained whole-program run relies on `declared_function_entry` for all
four application functions. A fresh CLI probe supplied only the MZ image,
library signatures, and the four requested entry addresses at the ordinary
load base `0x10000`. The address locator uses image-relative offsets from the
archived declaration without passing that declaration into recovery. Local
source and listing evidence were disabled.

| Function | Linear address | Direct-entry probe |
| --- | --- | --- |
| `flags_add_level` | `0x10010` | Probe timeout at 55 s (exit 124) |
| `flags_disarm` | `0x10044` | Decompilation produced a candidate and the tail comparison was clean. The MS C validation subprocess reported that it could not open `/dev/kvm` (exit 4). |
| `flags_score` | `0x1005c` | Probe timeout at 55 s (exit 124) |
| `main` | `0x100a2` | Native entry-scoped CFG refused with `entry_unproved`; tail evidence uncollected (exit 4, 33.40 s) |

These bounded probes were run in parallel. The timeouts are resource outcomes
for this diagnostic invocation. For `flags_disarm`, a targeted syscall trace
reproduced `ENOENT` opening `/dev/kvm` during the validation subprocess's
`kvikdos --kvm-check`. A separately launched check using the same runner, also
as a Python subprocess, succeeded. In the instrumented run's own shell, the
device was absent both before and after the decompiler and both standalone
runner checks exited 252. With `--c-target portable-flat`, each of the three
helpers completed the tail comparison with a clean result in 42–47 s. The
required MS C validation still stopped at the runner capability check. See
`.cache/agent-tool-output/bitnbr-source-free-current/repro.sh`, with per-address
logs, elapsed times and statuses in the same directory.

An ordinary DOSBox Staging run of the original MZ reached all four entries
with `CS=01a3`. The trace recorded return IPs `0272` from `main`, `0129`
from `flags_add_level`, `016f` from `flags_disarm`, and `010e` and `01c5`
from the two calls to `flags_score`. Each return IP matches the next
instruction after a native near call in the MZ image. The program exited 255.
This establishes invocation on that boot. Source-free admission of the
entry-scoped CFG for `main` remains open. See
`.cache/agent-tool-output/bitnbr-source-free-current/dosbox-entries/trace.log`.

Symbolic terminal replay from the original DOSBox arena and first guest
instruction state (`01a3:01e2`, `SS:SP=0231:0800`, `FLAGS=0x7202`) refuses
at linear `0x1c2e` with `instruction_scope_refused` and cause
`external_or_privileged_instruction`. The byte at image offset `0x01fe`
is `CLI`, at the beginning of the CRT stack switch. A second DOSBox trace
observed `IF=1 → 0`, `SS:SP=0231:0800 → 0213:09de` while `IF=0`, and
`IF=0 → 1` at `STI`. This identifies the first symbolic blocker on this
boot path to `main`. Admitting the path requires evidence for interrupt
state across the stack switch. See the `symbolic-first-fetch.log` and
`dosbox-stack-switch/trace.log` receipts under
`.cache/agent-tool-output/bitnbr-source-free-current/`, with the symbolic
receipt in its `dosbox-entry-state/` subdirectory.

The real-mode VEX lift of `fa 8e d7 81 c4 de 01 fb` records writes to
`FLAGS`, `SS`, and `SP`. A process-local admission probe reached `MOV SS`
after admitting the exact `CLI`/`STI` encodings. Admitting the observed
`MOV SS,DI` encoding as well reached the next typed refusal,
`undeclared_service` for `INT 21h/AH=4Ah`. These probes used the original
captured boot and left production admission untouched.

The native resize request used `ES=0x0193`, `BX=0x1080`. DOSBox returned
`AX=0x0193`, `BX=0x1080`, and cleared carry. It changed the owned MCB's
size from `0x9e6c` to `0x1080` paragraphs and created a free final block
of `0x8deb` paragraphs. The existing concrete owned-tail model reproduced
the return registers and all observed header bytes using the captured
owned block and prospective header as premises. Full symbolic execution
still requires admission of the stack switch and the resize service. See
`lift-stack-switch.log`, `dosbox-entry-state/symbolic-stack-switch-probe.log`,
and `dosbox-resize/owned-tail.log` under
`.cache/agent-tool-output/bitnbr-source-free-current/`.

The production synchronous symbolic lane now admits the real-mode
`CLI`/`STI` encodings and `MOV SS` through the lifted register file. The
regression compares interrupt frames with different `IF` values and stack
segments and retains refusal when the switched stack puts the frame outside
the declared arena. The original captured `BITNBR` boot now reaches the
typed `undeclared_service` refusal for `INT 21h/AH=4Ah` through the regular
symbolic entry point. See `.cache/agent-tool-output/bitnbr-stack-switch-fix/`.

Returning symbolic DOS version queries now apply the declared DOSBox entry
prologue to SSA memory. The regression reads the PSP saved-stack pointer
after the query and compares it with the derived value. The implementation
uses the shared entry-write plan, retains the saved register expressions and
checks declaration, code, IVT, frame and allocator metadata boundaries. The
captured low-memory `POINT` control still proves exit code 3. See
`.cache/agent-tool-output/bitnbr-resize-symbolic/`.

For the `BITNBR` resize input, DOSBox's live List of Lists identified the
first MCB at `0x016f`. Following the native sizes reached the owned final
MCB at `0x0192` through five complete records. The concrete model reproduced
the captured resize registers and memory writes with this full chain. See
`dosbox-resize/{chain.log,full-chain-model.log}` under
`.cache/agent-tool-output/bitnbr-source-free-current/`.

The symbolic lane now consumes the declared DOSBox resize chain and applies
the shared allocator relation. The original `BITNBR` run matched the five
headers captured both after loading and at the resize call. Constant folding
of the lifted widening product used by `NEG BX` proved the actual
`AX=4affh`, `ES=0193h`, `BX=1080h` inputs. The replay emitted the resize
receipt at `0x1c6e` with `AX=0193h`, `BX=1080h`, and cleared carry, matching
the native DOSBox trace. The next typed refusal is `conditional_control`
at the block beginning with `REP STOSB` at `0x1c82` on the path to `main`.
Regression cases compare shrink, same-size, and failed-growth receipts
against concrete replay, and reject live-header corruption and forged
receipts. See `.cache/agent-tool-output/bitnbr-symbolic-ah4a/`.

The regular symbolic lane now expands bounded `REP STOSB` and `REP STOSW`
into ordered stores using the decoded real-mode contract. DOSBox observed
the original `BITNBR` fill using `AL=0`, `CX=8`, `ES=0213h`, and
`DI=01d8h → 01e0h`. The symbolic replay reached native fallthrough `0x1c84`.
The standard budget then stopped the walk. A separate diagnostic run at
512 blocks and 900 instructions reached the later `INT 21h/AH=35h` boundary
at `0x1cce`, where the live DOS vector could not be proved. See
`.cache/agent-tool-output/bitnbr-rep-stos/` and
`.cache/agent-tool-output/bitnbr-source-free-current/dosbox-rep-stos/`.

The DOS vector check now uses the audited SSA evaluator for preceding
stores. In the captured `BITNBR` path it proves two memory-derived writes
at `0x21eb` and `0x21ec` are disjoint from the IVT; the live DOS vector
remains `f000:13e0`. The same check refuses a real redirection through an
audited pointer. The symbolic lane now also applies declared `AH=44h`
device responses. The captured five handle responses allow the walk to
pass the startup IOCTL calls. It then repeats `REPNE SCASB` at `0x2043`
past the proved NUL at `0188:0016`. The native trace exits that repeat
at `DI=0017h`. Both 512- and 1,024-block symbolic diagnostic runs exhaust
their budget before `main`. See `.cache/agent-tool-output/bitnbr-live-ivt/`.

Repeated comparison liveness now retains the `ZF` write used by the
instruction's own continuation, even if decoded lookahead or CFG evidence
proves the flag dead afterward. With the rebuilt lifter, the original
`BITNBR` follows the captured environment scan and enters `main` at
`0x1ad2`, then `flags_score` at `0x1a8c`. The stack-check helper returns
through an indirect jump to `0x1a95`. Its call remains pending in the
symbolic census, so the later `RET` at `0x1ad1` refuses even though the
computed return to `0x1b3e` agrees with DOSBox. See
`.cache/agent-tool-output/bitnbr-scas/{original-native.log,near-return.log}`.

A diagnostic near-return prototype tracks the current CALL's native stack
slot. It proves that a POP into a general-purpose register consumes that
slot, retains the loaded value through subsequent blocks, and matches the
value at the indirect jump. The controls accept `POP CX; JMP CX` and refuse
a fabricated equal destination after dropping the slot or replacing the
loaded register. The full original `BITNBR` replay under the captured
DOSBox boot now reaches terminal exit in this prototype. It re-derives
543 blocks and 11 returning service sites and selectors, reaches `main`,
`flags_add_level`, and `flags_disarm` once and `flags_score` twice. Z3 proves
exit 255 under the recorded initial bytes. See
`.cache/agent-tool-output/bitnbr-near-return/{controls.log,payload-final.log}`.

The saved rebuilt `DBITN01.EXE` at SHA-256
`cbce7a056241d7e2e9431022902d3bae75bc8d4e9d265f441ac31b4de190b72a`
also exited 255 with empty stdout in a fresh DOSBox capture. The independent
symbolic replay of that captured boot encountered a 24-byte `REP STOSB`,
above the production exact-repeat bound. A diagnostic run admitted up to
32 exact stores and used the normal 4,096-byte lift window. It passed the
fill and six indirect continuations, then refused an unproved branch guard
at linear `0x2172`. The original's terminal proof therefore does not close
the rebuilt comparison. See
`.cache/agent-tool-output/bitnbr-near-return/rebuilt-full-window.log` and
`.cache/agent-tool-output/bitnbr-source-free-current/dosbox-rebuilt-entry-state/`.

The production symbolic verifier now tracks the real near-call stack slot
and the exact SSA register version loaded by the checked POP. It only
retires that frame when the register-indirect jump reaches its proved
continuation. The production replay of the captured original reproduces
the diagnostic result: 543 blocks, all four source functions, all 11 native
service sites and selectors, and exit 255. The three continuation controls
and the rewritten-return regression ran through the regular entry point.
See `.cache/agent-tool-output/bitnbr-near-return/production-original.log`.

Exact contiguous constant `REP STOS` writes can now share an SSA store of up
to eight bytes. The rebuilt `BITNBR` initializer's 24 stores fit the existing
term budget. Audited constant evaluation traverses its SSA dependency graph
without a depth cutoff, proving the rebuilt branch at `0x2172` takes `0x2177`
as in the native DOSBox capture. Solver translation also walks assignment
dependencies iteratively. The rebuilt terminal replay then verifies 557
blocks and all 11 native service sites and selectors. Z3 proves exit 255
under that executable's captured initial bytes. See
`.cache/agent-tool-output/bitnbr-repeat-fill/rebuilt-translated.log`.

The public joint comparison of the two independently captured boots returns
`premise_mismatch` even though both terminal payload proofs establish 255.
The equal-size PSP arenas contain different bytes, initial `ESI` holds a
different MZ entry offset, and the two differing extra-memory bytes start
at the BIOS timer count `0x046c`. The separate
terminal proofs therefore leave the full-program case conditional. See
`.cache/agent-tool-output/bitnbr-repeat-fill/{compare-captured.log,environment-diff.log}`.

The verified traces record no reads of the differing BIOS timer bytes. The
cross-image check still finds different initialized bytes at 91 of 190
original read sites and 65 of 199 rebuilt read sites. The native service
transcripts also differ. `AH=4Ah` requests `1080h` paragraphs in the
original and `10f2h` in the rebuild. The temporary INT 00h handler is set to
`01a3:0276` and `01a3:0988` respectively, then both runs restore
`f000:1060`. That yields three distinct returning-service receipts. See
`.cache/agent-tool-output/bitnbr-joint-premise/{audit.log,native-service-diff.log}`.

Replaying both images with the original captured DOS environment passes the
environment identity check. The production comparator then returns
`premise_mismatch` for the one-byte initial read at `0x2130`. Independent
verification of both traces on that shared snapshot attributes all 156
differing initial byte reads to the executable images. The original's 91
read addresses lie inside both images. The rebuild's 65 read addresses lie
only inside the rebuild's larger image. Every initially read byte outside both
images agrees. The current joint solver uses one initial memory array for
both traces. Comparing the differing program bytes requires binding each
image's initialized bytes to its own lane and retaining the shared DOS
inputs. The returning-service receipts remain a separate proof obligation.
See `.cache/agent-tool-output/bitnbr-joint-premise/{compare-common-boot.log,initial-read-provenance-common.log}`.

An independent Z3 probe retained a common initial-memory array and overlaid
each lane's verified initial bytes at the recorded read addresses. The DOS
exit payload was 255 in both lanes, and the query for a difference returned
`unsat`. The same probe returned `sat` for the disarm mutation with payloads
255 and 4. At entry to INT 21h AH=4Ch, the original and rebuild still differ
in BP, DI, DS, ES, SI, SP and SS, and in the three service receipts described
above. See `.cache/agent-tool-output/bitnbr-joint-premise/{common-boot-register-proof.log,common-boot-overlay-negative.log}`.

The production comparator now grounds each DOS exit payload using that
verified trace's initial read bytes when the boots share the declared DOS
environment but differ in initialized program bytes. A pair of distinct
grounded payloads proves a counterexample. Equal grounded payloads are
retained as evidence alongside the unresolved full-memory premise. The
output register, memory and service requirements of an equivalent verdict
remain in force. See
`.cache/agent-tool-output/bitnbr-joint-premise/paired-image-final-{nominal,negative}.log`.

Native DOSBox Staging probes bracketed `DOS_Terminate` for the child PSP at
`0193h`. The original and rebuild had different allocation chains before
termination. On return, both had the same four MCB entries, no block owned
by the child, the same restored INT 00h vector (`f000:1060`), and empty
stdout. The mutation had the same measured post-termination state and exit 4.
See `.cache/agent-tool-output/bitnbr-joint-premise/post-termination-check.log`.
An unconditional result still needs a checked DOS termination model that
connects the pre-termination registers, memory and service effects to the
state returned to the parent. The native observations cover one environment.

The conventional MCB release model in
`inertia/frontend/real16_dosbox_arena_release.py` clears blocks owned by the
terminating PSP and merges adjacent free blocks, preserving the metadata
of surviving headers. It reproduces the four live headers from six input
headers in the original, rebuilt and mutated captures. The tests also
cover separate free runs around another live owner and refusal of
incomplete chain evidence. See
`.cache/agent-tool-output/bitnbr-joint-premise/arena-release-native-check.log`.
The symbolic terminal trace derives the live MCB chain from audited
reads of guest memory at the exit boundary, within the extent of the
declared DOSBox arena. It rederives the released headers when verifying
the trace against its EXE and environment. On the shared snapshot, both
authenticated traces independently reproduced all four surviving header
locations, markers, owners and sizes observed in DOSBox. See
`.cache/agent-tool-output/bitnbr-joint-premise/terminal-arena-authenticated.log`.
The joint terminal verdict retains its full register, memory and service
checks. Accounting for the other effects of DOS exit remains necessary for
an unconditional result.

The native parent-return model in
`inertia/frontend/real16_dosbox_parent_return.py` restores the DOS PSP,
the saved low registers and SS:SP, vectors INT 22h through INT 24h, the
return frame, and the DOS exit status. It reproduced the traced parent
`0118h`, stack `c88e:05f8` and frame `c82000f00272` for both authentic
EXEs and the disarm mutation. The two authentic status words were `00ffh`;
the mutation produced `0004h`. See
`.cache/agent-tool-output/bitnbr-joint-premise/parent-model-authenticated.log`.

Both load captures found the same saved-parent pointer at `0x11ae` and the
same nine saved words at `0xc8ec6`. The existing program-input memory
contract admits conventional RAM below `0xa0000`. The launch contract now
binds the captured parent stack separately in both the boot and environment
identities. The symbolic trace verifies the parent named by the child's
live PSP, then rederives the parent state from that bound snapshot during
verification. The parent stack is outside the guest's writable memory.
Both authenticated traces restored PSP `0118h`, frame `c82000f00272` and
status `00ffh` on the common launch snapshot. The disarm mutation restored
the same frame with status `0004h`. The strict joint memory and service
obligations still apply. See
`.cache/agent-tool-output/bitnbr-joint-premise/terminal-parent-authenticated{,-negative}.log`.

Verified real-mode terminal traces now retain the addresses and widths of
all admitted prefix stores. The original `BITNBR` touched 193 distinct
bytes and the rebuild touched 305. Four bytes in each trace were the
INT 00h vector. All other store destinations were in MCB payloads marked
free after termination in the corresponding DOSBox trace. Full native
snapshots of the 640 KiB conventional address space after
`DOS_Terminate` differed at 4068 bytes, all in free MCB payloads. The
surviving MCB headers, allocated blocks and memory below the arena
matched byte for byte in this run. The strict comparator still compares
the full modeled memory transition. See
`.cache/agent-tool-output/bitnbr-joint-premise/{terminal-write-sites-final.log,post-exit-resident-memory.log}`.

The verified trace now also materializes the final bytes of each IVT
slot written by the program prefix. The original and rebuilt
`BITNBR` independently proved INT 00h bytes `601000f0`, matching both
native post-exit captures. The comparator can prove an IVT
counterexample when initialized EXE bytes differ and exit codes agree.
Regression cases cover a different vector and an omitted vector write
under the same DOS environment. See
`.cache/agent-tool-output/bitnbr-joint-premise/terminal-ivt-authenticated.log`.

The negative control changes the `flags_disarm` word mask from `feffh` to
`ffffh` in a copy of the original executable. The armed bit survives and
the program exits 4 in DOSBox. With both images loaded over the original
captured initial memory, Z3 establishes the original exit 255 and control
exit 4. The terminal comparator can now report this payload counterexample
before comparing larger memory outputs, within the solver budget that starts
after lane verification. See
`.cache/agent-tool-output/bitnbr-joint-premise/{negative-terminal-proof.log,negative-final.log}`.
The earlier full `test-pipeline` run was stopped with exit 143 at 42 percent
after 305 live failures and less than 9 MiB free on the workspace volume.
Its raw log remains at `.cache/agent-tool-output/bitnbr-scas/pipeline.log`.

Native DOSBox Staging traces compared each helper in the authenticated
`BITNBR.EXE` and the MS C rebuild from generated C. The probes verified the
near call and return offsets against both executable images, then read the
four-byte object through the native argument at entry and return.

| Function | Calls observed per image | Matching native effects |
| --- | ---: | --- |
| `flags_add_level` | 1 | With delta 7, bytes `4d013402` became `85013402`. Level rose from 9 to 16 and the other fields stayed the same. |
| `flags_disarm` | 1 | Bytes `85013402` became `85003402`. The negative control preserved `85013402` for the same input, leaving the armed bit set. |
| `flags_score` | 2 | Inputs `4d013402` and `86003402` were unchanged and returned AX 897 and 698, respectively. |

The trace check also verified the executable SHA-256 values. See
`.cache/agent-tool-output/bitnbr-joint-premise/static-pair-check.log` and
`static-*/trace.log` in the same directory. These observations cover the
executed calls. The whole-program comparison still has conditional discharge
and `full_program_accepted=false`.

### Function comparisons for inc_one and dec_one

The direct MS C 5.1 declared-entry check for each leaf reaches a conditional
tail. An independent DOSBox Staging run compiled the emitted payloads
with MS C 5.1 and compared both returned words against the compiled original
functions at all 65,536 inputs. Both matched. Changing the generated
increment to +2 tripped the comparison. The full-program inventory above
still lacks these functions. The comparison did not cover register, stack
or memory equivalence. Artifacts are in
`.cache/agent-tool-output/next-fptr-dos/`.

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
callee dependency. The earlier universal argument solve reported
CALLER_CLEANUP_UNPROVEN and CALLEE_STACK_EFFECT_UNPROVEN at 0x225d.
The machine continuation executes POP CX twice. Current cleanup recovery
consumes an ADD SP witness. The terminal result census sees 0x2228 but
cannot resolve it to an active function in this direct-entry CLI run.
See `sel-two-paths-{0,1}.log`, `sel-pass.log` and `sel-return-trace.log`.

The return-edge coordinate proof now recognizes the two adjacent word
pops at 0x2260 and 0x2261 as an exact four-byte reclaim. Their CX writes
remain in the IR, and the callsite summary still distinguishes this from
ADD SP cleanup. A POP followed by a PUSH remains an unproven reclaim.
Current CLI evidence retains only `CALLEE_STACK_EFFECT_UNPROVEN` for
the call coordinates at 0x225d. The actual C call still has zero
materialized arguments at the final interface guard. Evidence:
`sel-pop-coordinates-states.log`, `sel-pop-coordinates.log`, and
`sel-pop-tests.log` under `.cache/agent-tool-output/`.

In the scoped call into Borland `apply_twice`, the callee census contains
0x2234 and 0x223a, both decoded as `CALL DI`. The nested resolver asks
the direct-call index for both sites and receives no entry, even with an
invocation scope. The closure carries zero child proofs and zero call
retentions for those sites. Evidence: `sel-nested-binding-probe.log`.
The POP coordinate change leaves the normal `nested_arguments`
compiler payload byte-identical to the DOS-tested payload.
Evidence: `sel-pop-nested-payload-cmp.exit`.

The existing chained-prefix owner authenticates the state at the first
indirect CALL 0x2234 under both selector inputs. Selector zero reaches
CS:IP 01f5:02cd and selector one reaches 01f5:02c2. In both cases DI
equals the captured IP, the call-row SP is 65500, and changing IP in the
retained state revokes the proof. Replaying up to 0x223a without the
first CALL's return proof refuses the prefix. Evidence:
`apply-prefix-seal-{0,1}.log` under `.cache/agent-tool-output/`.

`prove_scoped_near_register_target_8616` authenticates the exact `FF D7`
bytes and binds the live DI value to the captured destination for both
selectors. Substituting the target or altering the snapshot revokes the
proof. Focused semantics tests passed (54). Evidence is in
`register-near-borland-{0,1}.log` and `register-near-tests.log` under
`.cache/agent-tool-output/`. `CALL SP` requires different evidence because
the call snapshot captures SP after the return address was pushed.
The existing whole-body stack proof reports a 2-byte return delta for
each bound target, `dec_one` and `inc_one`, in separate probes retained
as `register-near-leaf-{0,1}.log` in the same directory.
Both bodies also prove segment-effect closure with an empty call census
and preserve CS at every return. Their closed native IR has no writes to
DI or EDI. See `register-near-leaf-closure-{0,1}.log`. Native replay can
derive the full callee register and memory effects once the call boundary
authenticates the register operand as its target.
The scoped register evidence now includes the derived loader address via
the frontend control-coordinate owner. The Borland probes looked up both
body closures with that address and rejected a substituted address
(`near-boundary-loader-{0,1}.log`). For selector zero, the first prefix
and the consuming callee scope also satisfy the existing authenticated
entry-provenance relation (`near-boundary-scope.log`).
The nested resolver now consumes the binding in its exact call preservation
result. Replay checks the current CS, IP and operand before entering the
authenticated callee. The original Borland inputs produce complete scoped
proofs at both sites for both selectors in the source diagnostic, including
the parent call at 0x225d. Substituting the bound address invalidates the
proof and a proof without its scope refuses. The two source-lane runs and
two standard compiled-module runs exit 0. See
`reg-reader-source-accept-{0,1}.log` and `reg-reader-accept-{0,1}.log`.
The focused preservation and register-target suite passes (28 tests).
The standard `select_and_apply` CLI still exits 4. It emits `sub_2228()`
where the final semantic guard requires two word arguments. The coordinate
trace after nested proofs still reports `CALLEE_STACK_EFFECT_UNPROVEN`
at `0x225d`. See `reg-reader-select.log` and
`reg-reader-select-coordinates-states.log`. A focused `apply_twice` stack
probe rejects the body with `BODY_REFUSED` / `EXTERNAL_EFFECT` while the
scoped return proofs are complete (`reg-reader-apply-stack.log`). DOS
acceptance remains open.

The scoped Alias solver can now consume the nested register-call proofs
against the exact closed `apply_twice` body. It composes the leaf caller SP
effects and separately proves BP preservation before carrying BP over a call.
Both Borland selector probes recover a 2-byte returning SP delta. Removing
one call proof, substituting its target, or omitting the invocation scope
prevents this result from authenticating. See
`apply-scoped-stack-green-{0,1}.log` under `.cache/agent-tool-output/`.
The direct-call adapter now accepts the scoped body at `0x225d` and
the lowering overlay receives the same retained call proofs. The adapter
probe exits 0 (`apply-scoped-transport-probe.log`). With the default
rescue budget the standard CLI still exits 4 and omits the arguments
(`apply-scoped-transport-select.log`).
With `INERTIA_SCOPED_CALL_RESCUE_BUDGET=30`, the CLI logs one successful
scoped argument plan at `0x225d`. Its final C gains a two-word prototype
but still emits a zero-argument call, now surrounded by explicit SP
updates. Structuring is conditional and postprocess validation fails
(exit 4). See `apply-scoped-transport-budget.c`, the corresponding `.log`,
and `apply-scoped-transport-budget-times.log`.

The missing arguments originate before materialization. The argument-plan
trace sees zero AST arguments together with a two-word prototype and a
proved stack position. The native and lowering inventories both retain
two word-width pushes in machine order, `SS:BP+6` at `0x2259` and SI at
`0x225c`; the separate logical-width tuple is empty. A 90-second budget
keeps the same-source overlay current through replay and still emits a
zero-argument call (exit 4). The open step is projecting the proven stack
inputs as typed arguments before SP wrapping. Evidence is in
`apply-argument-machine-probe.log`, `apply-argument-plan-probe2.log`,
and `apply-scope-budget90-times.log`.

Lowering now projects both 16-bit arguments from the current stack byte
stores before wrapping SP. It binds the stores to the native push origins
and the exact outgoing offsets, and masks each byte before reconstruction.
The first standard Borland replay with word projection emits
`sub_2228(tmp_1, tmp_2)`. The final source guard still refuses argument 1:
it observes outgoing offsets `-0x4,-0x3` and expects input `SS:BP+6`.
The CLI exits 4. The current masked C compiles with GCC. A stubbed callee
observes one call and both correct argument values for every word input
under both selectors (131,072 calls, compiled with `-fsigned-char`). This
checks the generated call inputs independently of the still-open return
and provenance checks. See `apply-word-mask-standard.{c,log}` and
`apply-word-mask-native-run.log` under `.cache/agent-tool-output/`.

Final argument validation now follows the outgoing bytes through their
current, straight-line definitions at the native PUSH origin. It uses
the same structured root as the callsite matcher. The focused tests
confirm that replacing either byte's source, changing its PUSH address,
or clobbering the slot retains a refusal. The Borland scoped CLI passes
the argument-source guard and reaches GCC, which rejects the end of
`select_and_apply` without a required value return. The original source
returns `apply_twice(fn, value)` and the instructions from `0x2260`
through `RET` at `0x2266` leave AX unchanged after that call. See
`copy-provenance-final.log` (exit 4) and `copy-provenance-return-probe.log`.
The two focused call-validation modules pass (68 tests).
Whole-tail validation remains conditional and DOS acceptance remains open.

The Borland structuring probe records a used caller result, a scalar call
at `0x225d`, and an empty C return tagged `0x2266`. The call and return
are separated by observable cleanup assignments. The adjacent-result
owner reports `NO_CALL_RETURN_CANDIDATE`. Structuring now has a typed
linear capture route which keeps the call and intervening cleanup in
their original places and reads the captured result at the exact native
RET. It refuses a mismatched target, return site, or an incoming CFG
edge that bypasses the call. A focused source diagnostic passes all 13
terminal-result tests, including the cleanup and bypass regression.
See `select-return-ast-trace.log` and
`select-terminal-tests-source-v4.log`. The last instrumented Borland
run timed out before this gate. The compiled CLI gate is pending.

An independent check decoded the original MZ body and ran the same
terminal-path verifier over the decoded graph. The blocks `0x2259`,
`0x2260`, and `0x2264` lead from the call to `0x2228` to the exact RET
at `0x2266`. Adding an edge from the function head directly to `0x2264`
revokes the no-bypass result. See `select-terminal-native-mz.log` (exit 0).
The standard CLI and terminal-result test attempts both hit their
outer timeout with empty logs and exit 124. Compiled verification
remains pending.

Isolating structuring from Cython rebuilds reaches `CALLEE_RESULT_CONTRACT_UNKNOWN`
at the plain `select_and_apply` call at `0x225d` in the baseline
(`select-terminal-fast-stage.log`, exit 4).
Both scoped register bindings select a leaf with proven AX return storage.
After the second `CALL DI`, the original binary copies AX to SI at
`0x223d` and back to AX at `0x223f`. The terminal-path verifier now
accepts this adjacent, exact 16-bit copy pair. On the original MZ input,
it proves the second call's path to `RET 0x2246`, refuses the first
call's path, and refuses an in-memory substitution of DI for SI in
the restore instruction. See `select-terminal-apply-word-roundtrip.log`
and `select-terminal-scoped-ax-{0,1}.log`.
The focused source-lane suite passes (32 tests). The explicit standard
rebuild of `return_chains` hit its 210-second outer limit (exit 124).
The same normal module builder completed with `CC=clang`, published its
receipt and installed `return_chains` (`return-chains-clang.log`, exit 0).
Standalone Clang compilation also installed `decompiler_structuring_stage`
(`decompiler-stage-clang.log`, exit 0), after two CLI attempts exhausted
their 90-second limits at that module's build step.

The scoped lowering now proves a word result for `apply_twice` at both
selector inputs. It refuses an absent invocation scope, a mismatched
caller snapshot and a missing nested call proof. Structuring replays the
observed call at `0x225d` with that result contract and emits a value
return from `select_and_apply`. A strict GCC check exercises the emitted
wrapper with a stubbed callee across all 131,072 selector and word pairs.
Every case makes one call with the expected callback and word and returns
the stub's word unchanged (`select-scoped-terminal-native-harness.log`,
exit 0). The diagnostic CLI run loaded the changed structuring owners
from source and reached MS C 5.1, which could not open `/dev/kvm`
(`select-scoped-terminal-source.log`, exit 4). The standard compiled run
and DOS tail validation remain pending.

An independent Borland C++ 3.1 build in DOSBox compares the emitted
`select_and_apply` against the function recompiled from the original C.
The generated wrapper's numeric callback words are bound to the original
compiled `inc_one` and `dec_one` through the original compiled `apply_twice`.
All 131,072 selector and word pairs agree. Incrementing the generated
wrapper's return word is detected by the same comparator. The harness uses
a local compatibility definition for `inline`; `GEN.C` is the emitted C.
See `.cache/agent-tool-output/select-scoped-dos/{ROUND.TXT,SAMPLE.TXT,CONTROL.TXT}`
and `select-scoped-dos-v3.exit` (0). This is function-level return evidence.

A fresh execution of the repository's ABI probe under the pinned DOSBox
binary verifies Borland's small model and guest exit 255. The profile
resolver accepts a local `bc31-small` registry with both stages using
DOSBox, and the resulting frozen compiler context resolves back to the
same profile. See `.cache/agent-tool-output/bc31-dosbox-admission-probe/`
and `bc31-dosbox-registry.exit` (0). The default registry still selects
KVM-backed kvikdos.

The normal compiled CLI with this frozen profile and a 120-second scoped
proof budget materializes the `select_and_apply` arguments and return.
Both `portable-flat` and `msc-dos` recompilation checks pass. The CLI
exits 5 with `conditional` because the result depends on the declared
entry premises, and its merge gate remains on hold. See
`select-dosbox-profile-budget.{log,trace,exit}`. At the default zero
scoped rescue budget, this invocation still exits 4 on argument count.
The DOS comparator rerun on the exact output of the compiled CLI passes
all 131,072 pairs and detects the altered return at selector 0, word 0
(expected 65534, observed 65535). It still uses the original compiled
callee. See `.cache/agent-tool-output/select-dosbox-profile-current/`.

The whole-program harness with the local DOSBox profile builds a fresh
`FPTR.EXE` byte-identical to the function-level input and observes the
expected guest exit 255. With the binary-bound function-entry declaration,
the whole-program run refuses at closure preflight, before it can compare
rebuilt behavior. There are no pending function heads, and the two
unresolved callsites are `apply_twice` at `0x2234` and `0x223a`. The scoped
proof for `select_and_apply` does not close the standalone or whole-program
call graph. See `.cache/agent-tool-output/fptr-bc31-dosbox-declared-full/`
(`coverage-result.json` and `runner.log`).
A focused call to the same preflight reproduces the refusal against the
fresh DOSBox binary. The declaration has six function entry records,
including `inc_one` at `0x2212`. An entry for `dec_one` at `0x221d` is
absent. Closure currently queries the direct-target resolver for each
decoded CALL, so this path cannot consume the scope-bound register-call
evidence. See `fptr-closure-scope-gap.log` (exit 0 for the expected refusal).
A fresh debug-DOSBox run captured all seven entries from the same guest
execution, including `dec_one` at `0x221d`. The normal declaration builder
authenticated them against the identical `FPTR.EXE`. With this new
declaration the preflight still reports the same two unresolved sites and
no pending heads. Capturing the missing entry supplies its premises;
closure still needs to derive the indirect edges for each calling context.
See `.cache/agent-tool-output/fptr-all-entries/declared-fptr.json` and
`fptr-all-entries-check.log` (exit 0 for the expected refusal).

The case report now retains this preflight refusal as structured evidence.
The normal harness reports `harness_failed` and `closure_refused` with
both indirect callsites, the successful original build and guest exit 255.
It emits no rebuilt program. See
`.cache/agent-tool-output/fptr-bc31-dosbox-closure-report/coverage-result.json`.

A fresh preflight on the authenticated Borland EXE accepted all seven entry
captures and left two unresolved sites in `apply_twice` at `0x2234` and
`0x223a`. A native DOSBox trace confirmed that both decoded `call di`
instructions call `inc_one` at `0x2212` on the increment route and
`dec_one` at `0x221d` on the decrement route. The first return becomes
the second argument, producing `5 → 6 → 7` and `8 → 7 → 6` respectively.
Each sequence occurred twice. These are witnessed caller contexts, so
closure needs to prove the target for each context before consuming it.
See `.cache/agent-tool-output/{fptr-first16-current-recheck.log,fptr-first16-native-edge-check.log}`.

Replaying the declared `apply_twice` entry on the same Borland EXE now
produces a complete scoped register-target proof for the first call at
`0x2234`. The original capture binds DI to `inc_one` at `0x2212` with
argument 5. A separate authenticated decrement capture binds DI to
`dec_one` at `0x221d` with argument 8. Both prove return offset `02e6h`;
an altered target invalidates the scoped record. The preservation verifier
now accepts a declared-entry register target for the identical registered
caller artifact and native boundary. Declared prefix replay consumes that
verified preservation record to cross the first CALL. It proves the second
CALL at `0x223a` targets `inc_one` with argument 6 or `dec_one` with
argument 7 under the respective captured entries. Removing the scope or
changing the target rejects the preservation proof. The whole function
also replays through its outer RET at `0x2246` once both verified
preservation records are supplied in each context. Whole-program use
still requires a closed caller inventory and an authenticated scope at
each call into `apply_twice`. See
`.cache/agent-tool-output/fptr-declared-outer-return-{original,decrement}.log`.

The native callsite index lists three direct incoming edges to
`apply_twice`: `select_and_apply` at `0x225d` and `main` at
`0x22ba` and `0x22d1`. For `0x225d`, two separately authenticated
`select_and_apply` entries cover `which=1, value=5` and
`which=0, value=8`. The direct CALL transports each caller's stack into
`apply_twice`; scoped replay independently proves both callbacks and
reaches its RET in both contexts. The same proof reaches that RET from
`main` at `0x22ba`. Nested return replay now consumes retained
register-CALL preservation records in the scoped return partition. It
checks the live registers and stack against the proved callsite state
before simulating the child. With the first `apply_twice` return supplied
as a checked receipt, `main` reaches `0x22d1` with a pointer to
`dec_one` and argument 8. The chained proof from `0x22d1` reaches both
indirect calls and proves their arguments are 8 and 7. The standalone
second-return probe reached the aggregate 20,000-unit verification limit
while each local census was below its own limit. Under the existing
declared-entry traversal used in production, the same conditional proof
completed through RET and revalidated inside that request, using 29,366
of 128,000 work units. Authentication outside that request again
encountered the universal limit. With both `apply_twice` exit receipts
retained, a fresh declared-entry request replays `main` to
`select_and_apply` at `0x22e8` and proves arguments `1` and `5`.
This caller proof consumes 40,529 work units. See
`.cache/agent-tool-output/{fptr-inbound-inventory.log,fptr-main-census-budget.log,fptr-main-after-second.log}`.

Transport from `main:0x22e8` now reaches `select_and_apply:0x225d` with
the bound DOS call frame. The next chained prefix reaches the first
callback in `apply_twice` and proves its target is `inc_one`. This
run uses the caller state transported from `main`; the independent
`select_and_apply` entry capture is a separate proof premise. The
first callback's segment-preservation proof reported
`callsite_unproven` on the two-edge caller chain. Isolating its checks
showed that the same entry and target each revalidated using 37,189
units in the existing declared-entry request. The proof constructor
was opening a separate 20,000-unit traversal and left the enclosing
request's counters untouched. Construction now shares the active
traversal, retaining the identity of each memoized proof. The
exhausted-request regression verifies that construction cannot renew
the remaining proof count. The authenticated Borland replay now proves
preservation for the first nested `inc_one` call using 37,189 work
units in the enclosing request. It then verifies the first
`select_and_apply` through RET and transports that return to `main`.
The caller prefix reaches the second `select_and_apply` at `0x22fe`
with proved arguments `0` and `8`, using 108,343 of the existing
128,000 work units. Under the independently authenticated decrement
entry, `select_and_apply(0, 8)` now also verifies through its RET at
`0x2266`, consuming 22,927 work units in the declared-entry request.
The source-mode integration run from `main` reached the second selector
callsite, then hit its 260-second wall timeout before transporting its
return back to `main`. This is a wall-time observation, separate from
the static proof verdict for the declared decrement entry. See
`.cache/agent-tool-output/{fptr-main-select-first-guard.log,fptr-ambient-call-budget-green.log,fptr-main-select-budget-green.log}`.
The separate decrement proof and integration run are recorded in
`.cache/agent-tool-output/{fptr-select-decrement-return.log,fptr-main-second-select.log}`.
An extended diagnostic with the same 128,000-unit proof bound reached the
chained replay for the second selector's nested call at `0x225d`. Replay
returned an incomplete domain, and the scratch probe then referenced a
nonexistent work counter on that result before emitting the typed cause.
The counter belongs to the active traversal. With that diagnostic corrected,
the same run recovered the second selector prefix through `0x225d` at
122,450 units. The subsequent replay of its `apply_twice` call reached
`CHAIN_LINK_UNPROVEN` at the requested nested boundary `0x2234`, with no
refusal site and 125,061 units consumed. This leaves the underlying reason
for the chain refusal open. The runs are retained in
`.cache/agent-tool-output/{fptr-main-second-select-extended.log,fptr-main-second-select-typed.log}`.
On 2026-12-06 the checkout reran the source probe with a scoped return
monitor that logs the exact proof return site without replacing a producer.
The 480-second run reached the two decrement callback arguments, 8 and 7,
in the earlier `apply_twice` call from `main` and expired before activating
the second-selector monitor. The underlying chain refusal remains open.
The Clang build of `real16_invocation_domain` and the selected source
regressions also expired at their 420- and 110-second limits. See
`.cache/agent-tool-output/{fptr-main-second-select-monitor-once,fptr-domain-cython-clang,fptr-resume-source-regression}.log`.

On 2026-12-06 the normal caller route crossed `main`'s first
`apply_twice` call. Before the fix the prefix to `0x22d1` refused
`call_boundary_unproven` at `0x22ba` for two reasons. The ordinary
collector's record for that call bound `apply_twice` with an
entry-scope closure, so the caller's census simulated the callee as a
leaf and met its interior CALL row (`callee_write_unproven`). In the
declared caller route a record-free attempt refused at that row, the
refusal was enrolled, and every later pool of the same request
inherited it, including a pool that offered a complete prefix record;
the premise came back empty. Three owner changes close this
(`inertia/ir/entry_domain_call_preservation.py`,
`inertia/ir/real16_invocation_domain.py`):

- `_verified_return_closure_8616` rebinds a chain-bound register-call
  callee to the census through its own single RET. The rebound record
  is kept only when it is complete for that return domain, and only
  for interior register calls: an unrestricted rebind broke four
  near-call tests.
- `_retry_declared_call_prefix_8616` retries a
  `call_boundary_unproven` refusal with the refused site's prefix
  record before the next derivation.
- A refused CALL row keeps the one record the pool bound
  (`_RootRowRefusal8616.offered`), and a later stop inherits the
  refusal only when its pool binds exactly that record. Chain and
  enclosed link refusals keep the census cause (`cause` on the nested
  refusal, the derivation and the domain), so an exhausted work budget
  or deadline is reported as itself instead of `chain_link_unproven`.

Evidence from source mode on a loaded host, ordinary 128,000-unit and
50-second request. It is conditional and caller-transported, not
accepted coverage.

| Probe | Result | Units | Seconds |
| --- | --- | --- | --- |
| Ordinary record for `main:0x22ba` | `ScopedNativeReturnView8616` at `0x2246`, no failure | 17,835 | 5.5 |
| `main` replayed to `0x22d1` | complete; pointer `dec_one` (`0x2cd`), argument 8 | 27,552 | 8.7 |
| Shared premise entry alone, empty pool | no premise | 2,132 | 0.3 |
| Row-transported premise `apply_twice@0x2234` from `main:0x22d1` | complete, `CALL_CHAINED`, register target `dec_one` through `di`, argument 8 | 40,106 | 12.9 |

The probes are retained in
`.cache/agent-tool-output/{r258-normal-route-repl,r263-normal-route-repl}.log`.
Focused regressions are red before and green after
(`{r250-red,r259-red-inherit,r252-green-src,r260-green-inherit}.log`):
`test_nested_register_calls_close_through_the_verified_return`,
`test_declared_caller_premise_retries_call_boundary_with_prefix_records`,
`test_declared_caller_premise_keeps_refusal_when_a_prefix_return_is_unproven`
in `tests/ir/test_forward_declared_call_scope.py`, and the two
offered-record cases in
`tests/ir/test_interior_call_refusal_inheritance.py`.

Open after this round: the whole-program closure still refuses
(`closure_refused`, unresolved `0x2228:0x2234` and `0x2228:0x223a`);
from `main:0x22d1` the second register call and the `apply_twice`
return are not yet closed through the normal route, nor are the two
`select_and_apply` call contexts; each nested parent replay re-charges
the request budget (the second-selector prefix alone costs 122,450
units), and under host load the 50-second deadline fired at 58,351
units, so wall times under load are inconclusive and no limit was
raised. The round rests on uncommitted work in the same two modules
and is not committed on its own.

On 2026-12-06 a second round moved the same route further and fixed a
defect it exposed (`inertia/ir/real16_invocation_domain.py`,
`inertia/ir/entry_domain_call_preservation.py`,
`inertia/ir/real16_nested_return.py`,
`inertia/ir/segment_call_preservation.py`):

- Inside one traversal a chain seed recalls the parent replay that an
  earlier seed of the same caller domain already accepted
  (`chain_parent_replays`). The recall follows the currency rule of
  enrolled verdicts, withdraws on a refused verdict or an expired
  census deadline, and ends with its traversal.
- A callee's interior direct call is bound through the callee's own
  RET: the chained and the ordinary nested proof rebind their closure,
  and the return replay binds a direct child proof under its own
  required scope. Before, only register calls were rebound.
- A census context that crosses one conditional callee under two
  branch outcomes keeps the native rows of both scoped selections. The
  rows were loaded once per function address, so `select_and_apply`
  called with `which=0` after a call with `which=1` met its
  `mov si,0x2cd` block unbound (`native_effect_unproven` at
  `0x2247:0x2256`). The refusal appeared only inside the native import
  request, where cached native-block selections exist.
- The declared caller retry route reads the refusal that a refused
  replay enrolled at one of its own CALL rows
  (`_refused_caller_stop_8616` in
  `inertia/ir/entry_domain_call_preservation.py`). Before, every
  iteration derived the identical caller census twice more: once to
  name the refusal site and once at entry. A resource bound enrolls no
  row, so a stop caused by one is still derived once to learn its typed
  cause.

Measured inside the native import request, which is the production
shape (source-mode probe, so the unit counts are the route's own): with
the retry change `main` reaches `0x22e8` complete with 33,006 of
128,000 work units and `0x2311` complete with 116,872 under the
ordinary bound (before the change: 37,195, and 138,209 only with the
bound lifted for diagnosis). The retry route to `0x232a` refuses with
`callee_incomplete` at the 128,000-unit request bound while it derives
the record of the `nested_arguments` row. The route to `main`'s RET
refuses with `dependency_unproven` at the same bound while it derives
the record of the `select_and_apply(0, 8)` row. With the bound lifted
for diagnosis only, the route to the RET refuses in the fifth caller
replay: `census_work_exceeded` at `main:0x2311`, the
`nested_arguments` CALL row, where the 20,000-unit census context of
`main` runs out at its fifth crossing. No limit was raised. Under the
lifted bound the five record derivations cost 7,159, 11,304, 21,938,
26,365 and 29,481 units and the five replays 8,214, 10,256, 14,874,
17,920 and more than 20,000; the route spends 224,279 units up to that
refusal. One caller replay to `0x2311` with
four records costs 33,350 units: 11,886 for 28 native-block requests
(detached copies of about 350 IR rows each), 8,486 for simulation,
4,012 for row binding, 3,472 for the feasibility walk and 2,432 for the
call crossings.

Probing outside the import request overstated every earlier figure of
this round: without the native-fact session each native-block request
falls back to a full relift (the premise to `0x2311` reported 166,201
units and its fourth replay refused with the unbound block above).
Measure this route inside `native_import_request_8616()`.

Regressions: the seven chain test files, run simultaneously from three
source states (round 1; plus the recall; plus the direct-call binding),
fail 29, 24 and 23 of 204 with no new failure in either step. The
51-file focused set on the rebuilt compiled tree fails 65 of 1,162, all
already in the round-1 or compiled baseline lists. For the census fix
the 31 files that touch the helper fail 39 of 614 before it and 38
after it; the new test is the difference. For the retry change the
78-file union of the four owner modules' focused sets, run from source
before and after it, fails 69 of 1,692 and 66 of 1,692; the three new
tests are the difference. On the rebuilt compiled tree the union fails
188 with 2 errors both before the retry change (1,472 passed) and after
it (1,475 passed), and every failure is in the round-1, compiled or
2026-11-27 baseline lists.

Open after this round: the cost of the caller census is the next gate
of this route (under the lifted bound the record derivations cost 7,159
to 29,481 units and each replay 8,214 to more than 20,000; 224,279
units to the fifth replay). The existing prefix extension is consulted
on this route but never selected: it is judged unprofitable for these
short prefixes, or the retained inputs differ.

The suite lane stops before this route. On a quiet host the whole-case
harness with the seven-entry declaration refuses in 0.32 s with
`harness_failed`, `closure_refused`: `declared closure incomplete:
pending_heads=[] unresolved_callsites=[0x2228:0x2234,0x2228:0x223a]`.
The build and the guest run succeed (exit 255); no function is
decompiled and no rebuilt program is emitted. The declared closure
discovery (`inertia/cli/declared_function_discovery.py`) asks the
direct-target resolver for every decoded CALL, so the two `call di`
rows of `apply_twice` stay unresolved there; the scope-bound register
targets proved by the caller route are not consumed. See
`.cache/agent-tool-output/r358-suite-fptr/` (`runner.log`,
`FPTR.declared-preflight.err`).

On 2026-12-07 the tree with the four cuts above was rerun on a quieter host
(`.cache/sweep-1207c`, AC, machine probe 1.18 s). The scopes are unchanged:
four whole-file conditional passes stand (`bitfield_neighbors@msc51`,
`array_pointer_writes@bc31`, `branches_loops@msc51`, `word_comparisons@msc51`
on 12-06); strict accepted coverage is 0 of 118 cells.

- `array_pointer_writes@msc51-small` ends `behavior_failed` (318 s): the
  decompile is conditional, and the rebuilt program exits 5 where the
  original exits 255. Cause: after the MSC fixed stack probe (`call 0x24ac`,
  0x14 bytes) every later PUSH of the `main` `0x205d` is bound to a
  frame-local slot with the SP model `BP-2` instead of `BP-0x14`; the alias
  solver proves the true coordinates (`r759`). The stale stores became field
  stores with the member fix and clobber `bytes[7]`. Open; details and the
  owner path in known-issues, section of this cell.
- `word_comparisons@msc51-small` ends `decompile_failed` (328 s): the
  `main` `0x211d` exceeds the suite's 120 s stage budget at 127.75 s under
  load — inconclusive by the host rule; on the direct lane the main is still
  `conditional` (exit 5, ≈209 s wall under the same load).
- `bitfield_neighbors@bc31` `main` `0x2273`: the slot-identity defect of
  its third gate is fixed (`762353f9d`). The frame-object pass grew the
  slot's SSA variable in place; angr files one slot under several equal
  copies of its variable, the grown variable stopped comparing equal to
  them, and the final regeneration rebound the object to the default
  integer from a typeless unified entry. Every filed copy now grows with
  the variable and a typeless entry keeps the declared aggregate. Compiled
  tree against the pre-change binaries: 23 focused files 18 failed / 380
  passed → 17 / 381, the postprocess snapshot file 11 / 101 → 10 / 102, no
  new failure; source mode over the 28 files 8 / 455 → 7 / 456. On the
  direct lane the main loses its `predicate-mismatch` family; its
  postprocess still discards the C for `stack_writes:
  -stack-slot:SS:BP-0xd:size1` and `invalid-fingerprint` of `jcc 0x22ce`,
  and the emitted pre-postprocess C then fails at
  `call_argument_classes=5` (addresses passed through temporaries inside
  the call's own expression) and `control_flow=2`. The msc51 sibling and
  both `array_pointer_writes` mains keep exit 5.
- Declared-lane gap found on the way: the declared project has no angr
  functions (`project.kb.functions` is empty in real runs), and every
  lowering that asks it for the current function silently no-ops — the
  consumed-PUSH prune among them.
- Test-suite note: five focused files that call `_DecompileRun8616`
  methods with a mock state crash the interpreter on the compiled tree (the
  class is a `@cython.cclass` since 11-14); they are excluded from compiled
  unions and covered from source (known-issues).

On 2026-12-07 the closure owner stopped reading an indirect CALL as an
unresolved direct target (`inertia/cli/declared_function_discovery.py`,
`inertia/cli/cli_core.py`, `tools/compiler_toolchain/conditional_case_request.py`,
`build_msc6_examples.py`, `compiler_coverage_result.py`). A register or
memory CALL has no static target to add to the closure, and the direct
closure around it can still be closed. `DeclaredDiscoveryStatus8616` gained
`CLOSED_WITH_INDIRECT_CALLS`; the discovery records `(caller, site)` pairs
in `indirect_callsites`; the conditional request, the seed-rank gate and the
runner carry them as the open obligation of the function lane that owns
them. The CLI prints the pairs in the output header, the decompile profile
keeps `declared_indirect_callsites`, and the coverage diagnostics keep that
field with a failed decompile. An immediate CALL is never an indirect site:
its unresolved head still makes the discovery `INCOMPLETE`. The typed
evidence that would resolve the target itself (address-taken constants of
declared heads, declared site-to-callee relations) is not produced yet; the
sites are reported, not proved.

The suite lane now reaches the caller route. `call_composition@bc31-small`
with the same seven-entry declaration ran 179 s (AC power, load 2.4,
`.cache/sweep-1207a/cc-bc31`, log `r434-suite-ccbc31.log`) and decompiled
the seven declared heads, four `conditional` and three `validation_failed`,
where the same case refused with zero functions in 0.32 s. The verdict is
`decompile_failed` (`acceptance_reason=tail_validation_failed`), no
rebuilt program; the profile carries
`declared_indirect_callsites=[[0x2228:0x2234],[0x2228:0x223a]]`. The three
first refusals belong to three owners:

- `apply_twice` at `0x2228` (4.6 s), which makes both `call di` rows:
  `def_use` `uninitialized-read:virtual-carrier:tmp_id-2:size1` three
  times. The structured tree calls the argument's target once with
  `arg_6`, then a second time with `tmp_2 >> 8` where `tmp_2` has no
  definition; the machine program defines the second pushed `si` with
  `mov si, ax` at `0x2238`, the first call's result.
- its caller at `0x2247` (9.1 s): `call-interface:argument-count-mismatch`
  at `0x225d` (`target=0x2228`, `expected-argc=2:actual-argc=0`) and
  `call_stack_input_missing@0x225d`.
- `main` at `0x22af` (32 s): the declared entry scoped CFG is unproved,
  IR `APPLICATION_EMPTY`; five `entry_jump_domain_call_on_path` refusals
  (`reachable call at 0x22e8 lacks a bound preservation proof`).

The msc51 twin, `call_composition@msc51-small` with
`.cache/decl-FPTR/declared-fptr.json`, ran 434 s (`r439`) and also decompiled
its seven heads: `0x1f60`, `0x1f78`, `0x1ff5` `conditional`; `0x1f90`,
`0x1fbf`, `0x2024`, `0x2056` `validation_failed`; the profile carries
`declared_indirect_callsites=[[0x1f90:0x1f9e],[0x1f90:0x1faa]]`. Its first
refusal is the cause of the whole family: a probe inside the call-stack-input
owner (`r443`) shows that the proven declared entry of `apply_twice` at
`0x1f90` carries a preservation record for each indirect call with
`target=None` and `complete=False`, the scoped rescue is unavailable and the
universal proof refuses `call_target_unresolved, callee_terminal_evidence_
unavailable, callee_stack_effect_unproven`. The invocation-bound discovery
(`inertia/ir/invocation_indirect_target.py`) evaluates a `CJMP` or `JMP`
terminal only; an indirect `CALL` has no conditional target yet, so neither
the call's own stack position nor its callers' can be proved.

On 2026-12-07 the nine `missing-surface` verdicts of the
`array_pointer_writes@msc51` main turned out to hide a dropped-guard
regression, the same with the six-entry and with a main-only declared input
(`.cache/agent-tool-output/r450`). The source guards with
`if (bytes[0] != 3 || bytes[7] != 3 || bytes[1] != 7 || bytes[6] != 7)
return 5;`; MSC emits each term as `cmp byte [bp-N], imm; je next; jmp
return`, the last as `jne return`. The structurer hands the ladder back intact
(`r457-struct.log`: the four nested `ConditionNode`s `0x2125`, `0x212e`,
`0x2137`, `0x2140`) and the flattened guard is `!(A && B && C && D)`. The typed
materialization then asked the CFG chain builder for "reach the return block
avoiding `0x212a`". `0x212a` is the root's other edge, not the node's
continuation: the builder stopped there, consumed the root alone, and
`_materialize_cfg_single_branch_expr_8616` replaced the composite guard with
`!A`. The C read `if (local_c != 3) return 5;` and fell through to the next
call; the two `words[0..3]` ladders lost six guards the same way. The route
became reachable for these compares with `05e1d95d3` (a frame-byte `cmp` is a
typed 8-bit condition); until then they took the decoded lane, which is why
the cell passed on 12-01.

Fixed in the Structuring owner
(`inertia/structuring/condition_materialization.py`): behind a compound guard a
chain that consumed the root alone is asked again with the node's continuation
as the false side, and is refused when no continuation proves a wider chain.
Evidence: two red-then-green tests in
`tests/structuring/test_x86_16_structuring_condition_materialization.py`; the
eleven focused files keep their 72 pre-existing failures against a HEAD-built
module (74 failed / 699 passed before, 72 / 701 after; the difference is the
two new tests). The bc31 sibling's main `0x22aa` still exits 5.

The msc51 main then stopped at the postprocess stage's compared validation
(`materialized_condition_storage_integrity`: condition `0x2125` lost the views
of `bytes[6]` and `bytes[7]`). Cause, found with a coordinate-owner probe
(`r478`): the frame-object pass released the scalar projections of its member
ranges before turning the member uses into fields, and the turn could no
longer place `bytes[6]`/`bytes[7]` — their raw offsets number the machine-BP
slots of `bytes[4]`/`bytes[5]`, so the coordinate owner refused to choose a
domain. Fixed in `inertia/lowering/call_addressed_frame_objects.py`: member
uses become fields while their own projections still answer; the projections
are released afterwards. Evidence: red/green
`test_a_member_becomes_a_field_while_its_own_projection_still_answers`; four
files on the compiled tree against a HEAD-built module 32 failed / 414 passed
→ 31 / 415 (the new test is the only difference). Direct lane `r490`: exit 5
in 258 s under host load 18, the C reads
`if (local_14.field_8 != 3 || local_14.field_15 != 3 || local_14.field_9 != 7 || local_14.field_14 != 7) return 5;`.
Suite lane on a loaded host (`.cache/sweep-1207b`, load 21–29):
`array_pointer_writes@bc31` 254 s, `bitfield_neighbors@msc51` 199 s and
`branches_loops@msc51` 230 s keep `passed / full_program / conditional`; this
cell's `main` and the `main` of `word_comparisons@msc51` (`0x211d`, 116.1 s on
a quiet host) exceeded the suite's 120 s stage budget there (339 s and 384 s;
109.5 s and 116.1 s on a quiet host), which is inconclusive until a quiet-host
rerun. The same defect
kept `flags.armed` a scalar in `bitfield_neighbors@bc31` `main` `0x2273`; that
main is now refused by three postprocess families (known-issues, section of
`array_pointer_writes@msc51-small`).

A fresh declared sweep of the first16 matrix on the same tree
(`.cache/sweep-1206g`, script `first16_declared_sweep_1206.sh`, 21:46–22:24)
keeps four whole-file conditional passes: `bitfield_neighbors@msc51` (187 s),
`array_pointer_writes@bc31` (200 s), `branches_loops@msc51` (134 s) and
`word_comparisons@msc51` (259 s; `main` at `0x211d` in 116.1 s, which the
12-06 audit still reported as a stage timeout). Strict accepted coverage is
unchanged at 0 of 118 cells. The ten other cells, by first refusal (all ten are
still refused; `multidim_alias@msc51` passed in `sweep-1208j` and keeps its row
for history; the three `msc51` rows are refreshed from `sweep-1208m`, which waited
for a quiet host, and the `word_comparisons@msc51` row was missing until 2026-12-08).
**`sweep-1208o` (2026-12-08, afternoon: the tree with the coordinate observation
scope cut, every case behind the quiet gate) reconfirms nine cells without moving
a verdict** — the four passes (`bitfield_neighbors@msc51` 171 s,
`branches_loops@msc51` 168 s, `multidim_alias@msc51` 199 s,
`array_pointer_writes@bc31` 220 s) and the first refusals of
`array_pointer_writes@msc51`, `branches_loops@bc31`, `word_comparisons@msc51`
and both `call_composition` cells; its five other cells were not run (the chain
was stopped at its gate on a busy host). **`sweep-1208p` (2026-12-08, 16:10–18:59,
the same tree, every case behind the quiet gate) ran those five: no verdict moved,
and the rows below carry its receipts.** The chain's closing step — an in-process
A/B of the observation scope on the `word_comparisons@msc51` `main` — was stopped
at its gate (it repeats the measurements that entry already holds).
| Cell | Verdict | First refusal |
| --- | --- | --- |
| `bitfield_neighbors@bc31` | `decompile_failed` | `main` `0x2273`: `validation_failed` — the postprocess discards its C for `stack_writes: -stack-slot:SS:BP-0xd:size1` and `invalid-fingerprint` of `jcc 0x22ce`; the emitted pre-postprocess C fails at `call_argument_classes=5` (addresses passed through temporaries) and `control_flow=2`; the earlier `type_unproven`, `def_use`, member-placement and slot-identity gates are fixed (12-07); `sweep-1208p`: the `main` stopped at 126 s and the cell ended `decompile_failed` in 280 s with its three callees `conditional` (11–15 s) — a timeout under host load, inconclusive by the host rule; the function sits on the edge of the budget |
| `struct_value_abi@msc51` | `decompile_failed` (last suite receipt, `sweep-1209a`: `timed_out`, 366 s) | `main` `0x1fdf`: the call-input refusal `Cannot reopen unproved call contexts` is **closed on 2026-12-08 night (`1100a42ff`)**. Its cause was the caller return-use scan: it stopped at `lea di,[bp-20]` between the call and `mov si,ax` and declared the returned address unused, so the callee stub was seeded `-> void` and the saved result of a void call refused the plan. The `main` passes that gate. The next one — the stack subview materialization of the structuring validation, which nested its own replacement without end (`materialize_contained_stack_subviews_8616`: a two-byte object written as a word and read as its low byte is carried by its own variable, which the pass proved a view of itself) — is **closed on 2026-12-09 night (`8ae4858c4`)**: an owner operand built by a materialized plan is never resolved again as a wider carrier. Uncapped on the loaded host the `main` now ends in 388 s with `validation_failed` (`severity=changed`): the structuring stage reports the word write to `SS:BP-0x24` missing — the saved `di` that `push di` writes below the frame after the MSC fixed stack probe, the known two-defect chain of `array_pointer_writes@msc51` — and one guard that compares the two bytes of `orig.tag` (`SS:BP-0x8`, its padding byte included) where the program compares the byte copied from `tag_seed` (`SS:BP-0x24`); the postprocess stage reads ten two-byte stack locals uninitialized. A control run that refuses the self-owning read instead of materializing it prints byte-identical verdict lines, so that gate is independent of the fix. The frame-object recovery of its structure locals has its own first refusal: the pointer-parameter span walker refused `cdq` (`0x1f7c` of `shift_mixrec`) — **closed on 2026-12-09 night (`bade72f47`)**; the walk now stops at the callee's `movsw ×4` with the honest `string_access` (no `cld`: the direction flag is an entry live-in), so the locals stay flat word variables and the verdict does not move. Suite `sweep-1209a` (the tree of `f32bd6af1`, quiet host): `timed_out`, 366 s — `0x1f60` and `0x1fb6` `conditional`, the `main` `0x1fdf` over its budget. The return-use fix `6c70c536f` leaves this `main` as it is: with the pre-change module served from source and with the rebuilt tree the worker command ends at the same gates with identical verdict lines and C. History: `0x1f60` (`shift_mixrec`) failed the MS C 5.1 check with `C1056: compiler limit : out of macro expansion space` at `GEN.C(216)` — the byte load of its third `movsw`, whose `SEG_U8` offset renders to 249 characters (the direction term there is an entry live-in, not a missed `cld`); **closed on 2026-12-08 evening by the long-offset naming** (item 4: on the compiled tree `0x1f60` ends `conditional`, exit 5, and the suite's MS C 5.1 check passes on its function C); `mixrec_score` `0x1fb6` decompiles `conditional` (17 s). **Suite lane on the new tree under host load** (`sweep-1208qL`, 2026-12-08 evening, 288 s): `0x1f60` `conditional` in 102 s, `0x1fb6` `conditional` (19 s), the `main` `validation_failed` in 70 s with the refusal closed above; the quiet-host rerun of the cell and of three of the four passing cells is `sweep-1208q`. **2026-12-09 afternoon (`60f412133`):** the structuring gate of this `main` is owned by the native tracker's refusal behind the fixed stack probe — with the tracker's SP projected behind a registered probe the gate goes (measured: the structuring verdict disappears, `def_use=9` stays) — but the projection turns the `bitfield_neighbors@msc51`, `multidim_alias@msc51` and `array_pointer_writes@msc51` mains from exit 5 to exit 4 on the suite's worker command, so it is withdrawn until the call-input lowering cut lands; the Semantics release predicate is named and tested, and on the final tree the six probed msc51 functions give their previous verdicts (`reference/known-issues.md`, "Fixed stack probe: the tracker projection measured on the suite lane and withdrawn") |
| `array_pointer_writes@msc51` | `decompile_failed` | `main` `0x205d`: the function budget — its five other functions decompile `conditional` (9–20 s each) and the `main` is stopped at 122 s (`sweep-1208m`, machine probe 0.78), and at 121 s on the tree with the coordinate observation scope cut (`sweep-1208o`, probe 0.62). History: regression fixed on 12-07 (dropped ladder guards, then member placement in the frame-object pass — see the dated paragraphs above); direct lane exit 5; quiet-host rerun on 12-07: `behavior_failed` — the rebuilt program exits 5 (every PUSH after the fixed stack probe is bound to a frame slot; see the dated entry above) |
| `branches_loops@bc31` | `decompile_failed` | `main` `0x2291`: the postprocess refuses to run — `call stack input positions unproven`: the call at `0x22b1` targets the switch function `0x225a`, whose body SP proof has no premise-free boundary (BC++ jump table `jmp word ptr cs:[bx+0x339]`) |
| `word_comparisons@msc51` | `decompile_failed` | `main` `0x211d`: the function budget — its six other functions decompile `conditional` (6–20 s each) and the `main` is stopped at 121 s — at machine probe 0.78 (`sweep-1208m`) and again at 0.60, the quietest host state seen (`sweep-1208n`, 127 s wall), and at 122 s on the tree with the coordinate observation scope cut (`sweep-1208o`, probe 0.63); run uncapped the `main` ends `conditional` (item 6); the row was missing from this table until 2026-12-08 |
| `word_comparisons@bc31` | `decompile_failed` | `main` `0x22f3`: IR `unknown_refuse` (`stage_not_produced`), the 20,000-unit context; reconfirmed in `sweep-1208p` (195 s): six callees `conditional` in 3–13 s, the `main` `validation_failed` in 51 s |
| `struct_value_abi@bc31` | `decompile_failed` | `main` `0x2281`: `APPLICATION_EMPTY` — five `entry_jump_domain_call_on_path` refusals, `reachable call at 0x22c3 lacks a bound preservation proof`: the in-run records refuse each of the three calls to the BC++ struct copy helper `0x2453` (`pop bx; sub sp, cx; push cs; push bx; …; rep movsw; pop ds; pop di; retf`) with `entry_domain_call_cs_not_preserved` — the helper allocates `cx` bytes on the caller's stack and returns far to the selector its own `push cs` stored, and no proof carries that selector across the allocation; the call to `0x2212` is `entry_domain_call_callee_incomplete` (45 s); `sweep-1208p` (2026-12-08 afternoon): `timed_out` (368 s) — `0x2212` and `0x2432` end `attempt=fallback validation=failed` on `call_interfaces: call stack input positions unproven`, `0x225d` is `conditional`, `0x2453` and `0x24ff` are `ok`, and the `main` `0x2281` gets none of the 360 s stage budget |
| `multidim_alias@bc31` | `decompile_failed` | `main` `0x226d`: `APPLICATION_REFUSED` — `retained dependencies do not close over the source CALL census`; 15 call targets unproven, 8 `terminal_jump_selector_window_unproved`; reconfirmed in `sweep-1208p` (170 s): `0x2212` and `0x222e` `conditional`, the `main` `validation_failed` in 14 s — 15 call targets raw, none normalized (`STALE_SOURCE`), 45 jump facts all materialized |
| `multidim_alias@msc51` | `decompile_failed` (last suite receipts, `sweep-1209a` and `sweep-1209c`; the first cause is fixed, the second is a timeout under host load) | **Suite `sweep-1209c` (the tree of `f697313a4`, loaded host): `decompile_failed`, 210 s — the `main` `0x1ab8` stopped at its budget, `sub_1a40` and `sub_1a67` decompiled without a fallback (28 s each), which confirms `6c70c536f` on the suite lane; inconclusive by the host rule, quiet-host rerun open.** **Suite `sweep-1209a` (the tree of `f32bd6af1`, quiet host): `decompile_failed`, 298 s — a regression of `1100a42ff`.** `sub_1a67` ended `validation_failed` with `aNchkstk();` left in its C: the bounded return-use scan, free to cross every instruction that leaves AX alone, walked `push di; push si; mov; jmp; inc; cmp; jl; jmp` into the spliced epilogue and reported `USED / FUNCTION_RETURN` for the fixed stack-probe call, so the stack-probe owner kept the call it removes only for an unused result. That path crosses the loop's exit branch at its first test and is reachable only after the body replaced AX. **Fixed on 2026-12-09 morning (`6c70c536f`)**: the summary reports a pass-through only from tail position (no conditional branch between the call and the return); the census scan continues on both continuations of a conditional branch and joins them, so it no longer proves a value unused that the taken branch reads. On the compiled tree `sub_1a67` ends `conditional` in 43 s with the pre-regression C, byte for byte; the compiled A/B of 197 test files shows no other change. The suite rerun of the cell and of four guards is queued as `sweep-1209b` behind the quiet gate. Previous receipt: `passed` / `full_program` / `conditional` on a quiet host (`sweep-1208j`, 171 s; the `main` `0x1ab8` in 118 s of its 120 s budget, `sub_1a67` in 24 s). History: the structured C once nested two `while ((short)local_32 < 3)` loops for one JCC (`0x1ae6`), fixed on 12-07 by two owner cuts (the shared `while (true)` constant, then the CFG-proven roles of loop-body statements below the arm); then the DOS link refused the file's `inertia_flags` reference (a dead packed-FLAGS cycle), closed by `0145e0923` (strong liveness after the DCE fixpoint, the runtime accessor proof; direct lane 117 s and 38 s); four reruns under host load stopped the `main` at the budget before the quiet-host pass |
| `call_composition` ×2 | `decompile_failed` | msc51 `main` `0x2056`: the postprocess refuses to run — `call stack input positions unproven`: the call at `0x2069` targets `apply_twice` (`0x1f90`), whose two indirect CALLs (`call word ptr [bp+4]`) leave its own stack effect unproven; bc31 `main` `0x22af` (the declared entry): the scoped CFG is unproved — `APPLICATION_EMPTY`, five `entry_jump_domain_call_on_path` refusals, `reachable call at 0x22e8 lacks a bound preservation proof`; in the run every call of `main` to a non-leaf callee (to `pick` `0x2247` and to `0x228b`) ends `entry_domain_call_callee_incomplete`, while its two calls to the leaf `compose` (`0x2228`) keep a required scope (49–66 s) |

**Suite `sweep-1209a` on the tree of `f32bd6af1` (2026-12-09 03:37–04:06, quiet host, machine probe 0.64–0.82).** Three whole-file conditional passes hold — `branches_loops@msc51` 150 s, `bitfield_neighbors@msc51` 137 s, `array_pointer_writes@bc31` 159 s. `struct_value_abi@msc51` ends `timed_out` at 366 s (its `main` over the budget), and `multidim_alias@msc51` ends `decompile_failed` at 298 s: a regression of its `sub_1a67` by `1100a42ff`, traced the same morning to a return reached past a conditional branch and fixed hunk-exact in `6c70c536f` (the known-issues entry "a caller's return past a conditional branch was taken for a pass-through of the stack probe's value"). The direct-lane receipts of the fix are on the compiled tree; its suite rerun (`sweep-1209b`) waits for the quiet gate. Strict accepted coverage is still 0 of 118. On this tree three cells hold a whole-file conditional suite receipt from this sweep; `word_comparisons@msc51` keeps its earlier receipt and was not rerun in this sweep; the fixed cell's suite receipt is pending.

**Suite `sweep-1209c` on the tree of `f697313a4` (2026-12-09 19:11–19:57, every case behind the quiet gate; the host carried another tenant's VM, load 4–10).** Two whole-file conditional passes: `branches_loops@msc51`, 201 s, and `array_pointer_writes@bc31`, 252 s. `multidim_alias@msc51` (210 s), `bitfield_neighbors@msc51` (300 s) and `array_pointer_writes@msc51` (393 s) end `decompile_failed` with their `main` (`0x1ab8`, `0x1ff2`, `0x205d`) stopped at the 120 s stage budget. These are timeouts under host load and no verdict on the tree: the bitfield cell's three callees, which the commit does not touch, took 35, 41 and 46 s against 19, 19 and 20 s in `sweep-1209a`; the bitfield `main`'s validation stood at `conditional` when its worker stopped; and on the last quiet host (`sweep-1208j`) the `multidim_alias` `main` already needed about 120 s of its 120 s. In the same run `multidim_alias`'s `sub_1a67` decompiles without a fallback (28 s), so `6c70c536f` holds on the suite lane. An interleaved uncapped A/B of the bitfield `main` on the clean-serial-worker command shows no slowdown from the commit (109 s and 115 s with it, 124 s and 161 s without; all four exit 5). Strict accepted coverage is still 0 of 118. The commit itself — two call-context defects that the fixed-stack-probe projection exposed, each fixed at its lowering owner with a red/green test — and the projection's state are recorded in `reference/known-issues.md`, "Fixed stack probe: what really held the tracker projection". The projection is still not landed. One of its two gcc failures is closed (2026-12-09 night: the frame object's type was filed in the variable manager under a copy that the twin growth did not reach; with the projection the `array_pointer_writes@msc51` `main` now declares its struct, passes gcc and ends exit 5). The other stands: the `bitfield_neighbors@msc51` `main`'s first bitfield assignment is a faithful read-modify-write of a never-written struct word, which gcc reports under `-Wall -Werror` and which this tree passes only through a stale pointer store. How the recompile gate is to treat reads that validation typed as machine evidence is an open decision; until it is taken the projection stays out of the tree. The quiet-host reruns of the three timed-out cells are the open suite receipts.

**Sweep `.cache/sweep-1207d`** (2026-12-07 19:05–20:21, the tree with cuts #5–#8, `f44e5844b`;
script `quiet_sweep.sh` started it when the machine probe was fast, but the host
load rose to 14–28 during the run, so every budget verdict of this sweep is
inconclusive by the host rule). Two whole-file conditional passes:
`branches_loops@msc51` (369 s) and `word_comparisons@msc51` (266 s). Five cells
lose their `main` to the 120 s stage budget — `bitfield_neighbors@msc51`
`0x1ff2` (125 s), `array_pointer_writes@bc31` `0x22aa` (125 s),
`array_pointer_writes@msc51` `0x205d` (110 s), `bitfield_neighbors@bc31`
`0x2273` (126 s) and `multidim_alias@msc51` `0x1ab8` (125 s, validation
uncollected); for the first two the direct lane on the same build still ends at
exit 5 `conditional`, and for the last it is the first suite-shaped run that
reaches the budget instead of a contract violation. Three cells refuse at the
postprocess with `call_interfaces: call stack input positions unproven`:
`call_composition@msc51` (first in `apply_twike` `0x1f90`),
`call_composition@bc31` (first in `compose` `0x2228`, then `pick` `0x2247`) —
the first suite-shaped verdicts of these two cells since `197127695` replaced
their five-second `harness_failed` — and `branches_loops@bc31` (its `main`).
`struct_value_abi@msc51` ends `timed_out` behind a recompile gate that is new
to this table: the MS C 5.1 syntax check of the generated `GEN.C` stops at
line 216 with `C1056: compiler limit : out of macro expansion space` (`GEN.C`
carries lines up to 787 characters of nested `SEG_U8` and register macros). `struct_value_abi@bc31` ends `timed_out` after `0x2432` and `0x2212`
fail with the same `call_interfaces` delta. `word_comparisons@bc31` `0x22f3`
and `multidim_alias@bc31` `0x226d` keep `attempt=validation_failed`. Strict
accepted coverage is 0 of 118 cells; the conditional lane keeps four cells whose
mains decompile on the direct lane and sit within 10–20 s of the stage budget.

**Sweep `.cache/sweep-1207e`** (2026-12-07 20:58–21:18, the same tree, a four-cell
rerun of the cells above). The waiter script read the machine probe under the
Russian locale (`1,826` parsed as `1`), so the sweep started on a host about
twice as slow as the reference; quote the per-case load below. Two whole-file
conditional passes: `bitfield_neighbors@msc51` (285 s, load 7.4) and
`branches_loops@msc51` (245 s, load 18.5 — its first pass under a load this
high). Two mains lost to the 120 s stage budget again, inconclusive by the
host rule: `array_pointer_writes@bc31` `0x22aa` ("Timed out after 126s", delay
127.40 s, load 9.7) and `word_comparisons@msc51` `0x211d` ("Timed out after
122s", delay 127.66 s, load 15.6). Three of the four cells (`bitfield_neighbors@msc51`,
`branches_loops@msc51`, `word_comparisons@msc51`) hold one whole-file conditional
pass from one of the two sweeps on this tree; `array_pointer_writes@bc31` has
reached the budget in both and keeps the direct-lane exit 5 `conditional` of
the same build. None of these verdicts is an accepted one.

**Sweep `.cache/sweep-1208a`** (2026-12-08 00:49–01:06, machine probe 0.90 s at
launch, the tree with cut #9 `89e1d703d` — the compared validation keeps a
write to a frame-object member). Two whole-file conditional passes:
`bitfield_neighbors@msc51` (153 s) and `array_pointer_writes@bc31` (174 s) —
the latter is the cell that had lost its `main` to the stage budget in both
earlier sweeps. Two `decompile_failed`: `bitfield_neighbors@bc31` (its `main`
`0x2273` reaches the budget after the postprocess discard described under
item 5 below) and `word_comparisons@msc51` (its `main` `0x211d` "Timed out
after 120s", validation uncollected — the cell passed in `sweep-1207d` and its
C is unchanged by cut #9). On this tree three of the four conditional-lane
cells hold a suite pass; strict accepted coverage is 0 of 118.

**Sweep `.cache/sweep-1208c`** (2026-12-08 01:47–01:59, machine probe 0.83 s
at launch, the same tree). No new suite pass. `word_comparisons@msc51`
`decompile_failed`: its `main` `0x211d` "Timed out after 121s" on a quiet
host — on the tree with cut #9 the cell holds no pass (it passed once, in
`sweep-1207d`); from `sweep-1208a` the tree with cut #9 holds the passes of
`bitfield_neighbors@msc51` and `array_pointer_writes@bc31`.
`bitfield_neighbors@bc31` `decompile_failed` as before. `multidim_alias@msc51`
ended without a verdict: its `main` `0x1ab8` ended `conditional` inside the
budget for the first time (119.4 s), the whole-file C compiled, the DOS link
refused the file's `inertia_flags` reference (a dead cycle of flag
recombinations keeps the EFLAGS read at entry alive), and the suite then
crashed in its classifier (`KeyError: 'fallback_rebuild'`). The cycle is
closed by `0145e0923` (item 6a). `sweep-1208d`
(02:12–02:14, probe 0.84 s) gave `branches_loops@msc51` its pass on this tree
(138 s), and `sweep-1208j` (next paragraph) gave `multidim_alias@msc51` its
own — four whole-file conditional suite passes on the current tree.
Details, the A/B
that clears cut #9 of the runtime question, the corrected reading of the
MS C `C1056` gate and the `real_mode_linear` split commit are in known-issues.

**Sweep `.cache/sweep-1208j`** (2026-12-08 07:28–07:31, machine probe 0.60 s at
launch, load 1.3, no other job on the host, the tree with `0145e0923`).
`multidim_alias@msc51` `passed` / `full_program` / `conditional` in 171 s: the
startup in 15 s, `sub_1a67` in 24 s and the `main` `0x1ab8` in 118 s of its 120 s
budget, three functions `conditional`, 706 lines of C and no `inertia_flags`.
Four whole-file conditional suite passes on the current tree:
`bitfield_neighbors@msc51`, `array_pointer_writes@bc31`, `branches_loops@msc51`
and `multidim_alias@msc51`; strict accepted coverage is 0 of 118. Four earlier
reruns of the cell (`sweep-1208e`, `-1208f`, `-1208g`, `-1208h`) had stopped its
`main` at the budget (127.21–128.00 s); an in-process A/B on the suite's worker
command shows the cut shortening the part after the DCE step by 4–5 s, so those
timeouts were host-load effects. The cut also removes dead lazy-flag carriers
from the C of the three other passing cells (649 → 601, 973 → 849 and 441 → 439
lines) without changing their verdicts. None of these verdicts is an accepted
one.

A sequential direct-lane survey of the eight unmeasured mains on the tree
with `762353f9d` (`survey1207a`, 12:04–12:19, battery, host load 7–12:
the verdicts are semantic, the times are not evidence) gave the first
refusal of every remaining cell above.

The mains of the four passing cells were probed again on the tree with
`762353f9d` (direct lane, diagnostic `--timeout 600`, host load 7–13: the
times are not evidence): `bitfield_neighbors@msc51` `0x1ff2`,
`array_pointer_writes@bc31` `0x22aa`, `branches_loops@msc51` `0x204a` and
`word_comparisons@msc51` `0x211d` each end in exit 5 with a conditional
status — the two frame-object cuts changed no verdict there. One trap for
whoever repeats this: a suite case directory of a completed round trip holds
two programs, the original (`SIMPLE.EXE`) and the rebuilt one
(`DSIMP01.EXE`), and a declared input authenticates only the original
(the rebuilt bytes differ on every build; the CLI refuses them with
`declared input source_sha256 does not match the source bytes`).

Two cells share one reading. The postprocess refuses to start when
call-input lowering ends in `POSITION_UNPROVEN`
(`_call_stack_input_position_refusal_8616`): `_collect_plans_8616` finds
no position authority for one CALL site because its coordinates carry
`callee_stack_effect_unproven`. In `branches_loops@bc31` the site `0x22b1`
calls a switch function and in `call_composition@msc51` the site `0x2069`
calls a function that itself performs two indirect CALLs. Both callees
have no premise-free closed boundary, so the Semantics body SP proof
(`_body_stack_proof_8616` in `inertia/semantics/callee_stack_effects.py`)
stops at `BOUNDARY_MISSING`: inside the run `_exact_boundary_8616` answers
`None` for `0x225a` with nothing registered (`r971`), and
`exact_function_range_boundary_8616` answers `None` even for the declared
range (`r965`), because the census does not decode a CS-indexed jump
table; the indirect CALL has no invocation-proven target. Neither owner
consults the declared conditional boundary or a static table decode. These
are owner projects — a static jump-table reader in the reachability census
and an invocation-proven indirect CALL effect — not cuts. The
`struct_value_abi` cells wait on the struct-return ABI of both compilers
(an inline pointer copy for MSC, the `0x2453` helper for BC++).

Both `call_composition` cells wait on one owner: an invocation-bound
target for a register-indirect CALL. In the bc31 program `compose`
(`0x2228`) calls the function passed as its own first argument; `main`
passes it as a constant, and `pick` (`0x2247`) passes one of two constants
chosen by its flag argument, so each `call di` has exactly one target per
calling context. No owner carries that target into the callee's stack-effect
proof (msc51) or into the callee closure of the entry-domain preservation
proof (bc31). The in-run records of the bc31 `main` (served from source,
diagnostic `--timeout 600`) show every call to a non-leaf callee refused
`entry_domain_call_callee_incomplete` while its two calls to the leaf
`compose` keep a required scope. One earlier probe of the interior block
`0x2311` as a root function is not evidence: an undeclared root has no
bound `cs`, so its backward jumps are selector-dependent
(`terminal_jump_selector_window_unproved`); the entry of that program is
`0x22af`.

The `multidim_alias@msc51` `main` showed two owner defects behind one wrong
structure. Both are fixed on 2026-12-07 and the `main` now ends at exit 5
`conditional` — the class of the four whole-file passes; its suite verdict waits
for a quiet host. Its source has two nested `for` loops; MSC 5.1 places each
increment before its own test (`inc; cmp; jl body; jmp exit`) and jumps over the
increment on entry. (1) angr renders every `while (true)` guard of a function
with one shared `CConstant`; the binding marker written for the outer loop named
the row JCC for the inner loop too, so the column loop got the row condition and
one JCC had two materialized surfaces (`duplicate-surface`; `a7d7c0a55`).
(2) The structured C AST renders two kinds of statement inside a loop body
although their addresses precede the body — the flag assignments of the test
block and the rotated increment — and the ordered insertion scan of the
direct-stack-move branch pass refused both. The pass that returns `col = 0`
into the row loop therefore failed its closed-evidence contract (`Pipeline
contract violation: classified direct stack move branch was not materialized`,
exit 4). The scan now proves a role for such a statement from the CFG
(`LOOP_TEST` or `ROTATED_LATCH`, `inertia/structuring/direct_stack_move_branches.py`)
and keeps refusing anything else. The emitted C is `for (row = 0; row < 3;
row += 1) { …; col = 0; while (1) { …; if (col >= 4) break; … } }` and the
whole-tail validation reports no observable change. The column loop keeps its
`while (1)` and exit guard: its test is re-entered through the enclosing loop,
where the loop-condition materialization keeps the body guard.

On 2026-12-07 the two `type_unproven` cells turned out to share one
defect, fixed in the Types owner
(`inertia/lowering/unobserved_call_results.py`, `call_stack_inputs.py`,
`call_stack_input_contracts.py`, `call_stack_input_replay.py`). The Types
prefix materializes a call context whose value saves the call's result.
At the structuring-stage reopen the callee is void and its callsite summary
says the result is unobserved (`return_used=False`, `CLOBBERED`), but the
saved temporary still has readers (`inertia_eax = tmp_11`, a subregister
insert over it), so the call-input plan refuses (`TYPE_UNPROVEN`: a value
use with no result size). The unobserved-result owner knew register views
only, and ran after that gate. Machine shape (`bitfield_neighbors@bc31`,
`main`): `call 0x2212; pop cx; mov al,[bp-0xe]; shr ax,cl; and ax,0x1f`,
where the AH leftover is masked off.

- `saved_call_context_result_8616` reads the saved-result shape of one
  published context: its marker names a result temporary that both the
  capture assignment and the context value are.
- `discard_call_context_result_8616` turns it in place into the form of a
  context materialized without a result: the capture becomes the standalone
  call, the value becomes `(void)0`, the marker names no result and the
  record is republished.
- The unobserved-result owner classifies such a context by the same
  evidence as every other unobserved result (typed void, void interrupt, C
  result contract `VOID`, summary unobserved) and requires every reader to
  be disposable: the store into the AX-family return register and
  subregister inserts over it. Any other reader keeps the result. The
  inserts are rebuilt over a zero base, the stores go, and the evidence
  counts stay closed.
- The replay runs that owner before the status check that reopens the
  contexts.

Evidence: five new tests in
`tests/lowering/test_x86_16_unobserved_call_results.py` (discard on an
unobserved and on a typed-void result; keep on an observed result; keep
with an ordinary reader; shape refusal). The 18-file focused union from
source, before the change, fails 11, passes 736 and errors once (the new
tests cannot import the new names); after it it fails the same 11 and
passes 755 (`r371-before.log`, `r371-after.log`). On the rebuilt compiled
tree it fails 11 and passes 755, the same set, before and after the final
lint edits (`r373-compiled-union.log`, `r391-compiled-union.log`). One of
the eleven is outside the baseline lists
(`test_capture_marker_cannot_claim_a_different_function`), and it fails
before the change as well.

`bitfield_neighbors@bc31` `main` at `0x2273` now passes the call-input
reopen: exit 4 on the direct lane (`Core tail validation failed`). The
suite case still ends `decompile_failed`, `main` `validation_failed` at
93.6 s with `def_use` ×43 (one stack local at `BP-0xe` and 42
`virtual-carrier:tmp_id-9`) and `control_flow` ×2. The suite's partial C
shows glued casts at the two rewritten sites (`(unsigned charlocal_e)`);
no passing case renders a cast that way, and the producer is not yet
identified. `struct_value_abi@msc51` `main` at `0x1fdf` is a different
shape and stays open: `call 0x1f60; add sp,0xa; lea di,[bp-0x14]; mov
si,ax; movsw ×4`, where AX returns a pointer to the callee's static result
structure (MSC struct-return ABI) and the reader is pointer arithmetic, so
the result is correctly kept. The callee is decompiled as returning
`unsigned short` while the call is typed void at the reopen: an open
struct-ABI typing defect.

Regression sweep on the rebuilt tree (`.cache/sweep-1206j`):
`bitfield_neighbors@msc51`, `array_pointer_writes@bc31` and
`branches_loops@msc51` pass unchanged. `word_comparisons@msc51` flipped to
`timeout` (`main` 127.7 s against the 120 s stage budget); the same case
with the four pre-change modules (`.cache/sweep-1206l`) also times out
(128.0 s) where the quiet host of 12-06 gave 116.1 s. The flip is host
variance at a borderline budget, not this change, and the case is
inconclusive until a quiet rerun.

Open after this round, by width: the `def_use` families of the
`bitfield_neighbors@bc31` main and its glued casts; the unproved call stack
input positions of the `branches_loops@bc31` main; the struct-return typing
of `struct_value_abi@msc51`; `array_pointer_writes@msc51` main's nine
missing branch surfaces; the scoped CFG refusals of `struct_value_abi@bc31`
and `multidim_alias@bc31`; the 20,000-unit context of the
`word_comparisons@bc31` main; and the closure preflight of both
`call_composition` cells.

On 2026-12-07 the next gate of the `bitfield_neighbors@bc31` main was
fixed in the IR owner (`inertia/ir/machine_uninitialized_stack_reads.py`,
`8447921d9`). Once its call contexts reopen, the absolute final guard
reported two `def_use` issues: frame bytes `BP-0xe` and `BP-0xd` read
uninitialized. The machine program makes both reads itself: BC++ stores a
bitfield member with a read-modify-write of the storage byte before any
whole-byte store (`2298: and byte [bp-0xe], 0xf8`,
`22b6: and byte [bp-0xd], 0xfe`). The machine-uninitialized evidence records
per byte a span from the load that first reads it unassigned to the first
BP-relative store, and the validation query demanded the structured read to
precede the closing store strictly; a read-modify-write instruction opens and
closes the span at one address. A span that opens at the instruction is now a
machine read there even when the same instruction closes it, and a pure store
still closes a span without reading.

Evidence: a red-then-green test in
`tests/ir/test_machine_uninitialized_stack_reads.py` and one in
`tests/validation/test_x86_16_validation_dataflow.py`. The ten files that
touch the def-use walk fail 21 of 441 with the HEAD module served from source
and 19 of 441 after the change; the two new tests are the difference, and the
other nineteen are the existing mock drift of
`tests/validation/test_x86_16_tail_validation.py`. The main loses its
`def_use` family and stops at `call_argument_classes=5` and
`control_flow=2`.

What is left of this main is one chain, measured with the context and
frame-object probes (`.cache/agent-tool-output/r415`–`r419`):

- In the postprocessed tree the frame-object pass makes the `flags` object
  (`inertia_stack_object_4_0w1_1w1_2w2 local_e`), but the `armed` byte at
  `BP-0xd` stays a scalar inside its extent: the `flags_disarm` call at
  `0x231c` is refused with `OBJECT_BELOW_ADDRESS`. The compared validation of
  the postprocess stage then reports `stack_writes:
  -stack_slot:SS:BP-0xd:size1` and the postprocessed C is discarded for the
  pre-postprocess C.
- The discarded tree leaves the struct type of the slot in the shared
  variable manager. In the restored tree every call context still holds
  `&local_e` with a `char *` capture temporary, the value-type contract now
  reads the slot as the object, and no context parses its layout any more.
  The call families lose the original-argument view and report
  `call-argument-source:stack-dependency-mismatch` five times with
  `actual-bp=none`. Before the restore the same contexts parse: the replay
  has already turned the operand into the member address.
- `control_flow` holds two call-return compares (`jcc 0x22ce`, `jcc 0x2372`,
  `cause=operands`).

On the same local profile, the whole-program `word_comparisons` fixture
(`compare16.c`) builds and the original guest exits 255. The runner reaches
its 150-second limit before a case report exists. `timed_out` remains
unproven with an explicit missing-report diagnostic. See
`.cache/agent-tool-output/cmp16-bc31-dosbox-full-current/coverage-result.json`.

The declared-entry preflight returns `ready` for the byte-identical
`CMP16.EXE`. The whole-program DOSBox run with that declaration still
exceeds its 225-second limit after the original guest exits 255.
The ordinary traced run also exceeds 160 seconds. A 65-second direct
probe isolates the first stalled region to `main` at `0x22f3`, after
`CORE begin` and before any subsequent pass receipt. See
`cmp16-current-preflight.log`, `cmp16-main-early.{trace,log,exit}`, and
`cmp16-bc31-dosbox-declared-current/coverage-result.json` under
`.cache/agent-tool-output/`.

A subsequent focused run with the built-in fork-child stack sampler
completes the core in 29.11 seconds and exits 4. Alias refuses to consume
IR with verdict `unknown_refuse` and failure `stage_not_produced`.
The trace records an `UnprovedDeclaredEntry8616` at `0x22f3`, with no
project-attached entry at that boundary, despite the separate case
preflight's `ready` verdict. This isolates an observable failure beyond
the earlier timeout. See `cmp16-fork-child-owner.{trace,log,exit}`.

Calling the entry-proof owner directly reproduces the failure without
running the decompiler core. The authenticated raw `main` comprises 59
blocks with 16 `terminal_jump_selector_window_unproved` refusals.
The invariant reports four `budget_exceeded` obligations. Its local
work count is 226; the shared census reaches 130,559 units against its
128,000-unit limit. A control with an 80,000-unit shared limit refuses
at 83,097 units. A separate diagnostic doubles the normal shared limit
to 256,000 units and refuses at 258,459, with the same 226 local units
and four obligations. Both controls preserve all 16 raw refusals. The
production budget stays unchanged. See `cmp16-ir-entry-causes.log`,
`cmp16-selector-budget-diagnostic.log` and `cmp16-selector-wide-budget.log`.

Instrumenting the scoped callee collector identifies the first expense.
Six representative callees expand to 18 callsite requests after prefix
dependencies. Collection spends 130,333 shared units in one batch.
Seventeen records report no failure. The record for `0x2404` reports
`ENTRY_DOMAIN_CALL_CALLEE_INCOMPLETE`. Independent decoding of the
original MZ identifies its target as `in_window_i16` at `0x22c9`.
See `cmp16-census-record-probe.log` and
`cmp16-census-first-refusal-target.log`.

The refused record has a decoded callsite and a target binding with
`selector_window_unproved`, no attached callee proof, and counts of
one raw, one normalized, zero classified, zero materialized and one
failed fact. Requesting only `0x2404` and its native prefix still needs
12 CALL records, spends 130,324 shared units and produces the same
binding refusal. The binary- and memory-hash-checked guest capture of
`0x22c9` independently shows return address `0x2407` and stack argument
words `(4, 1, 7)`. The capture identifies the observed entry and supplies
no static selector proof. See `cmp16-census-caller-scope.log`,
`cmp16-first-window-prefix.log` and `cmp16-window-native-first-call.log`.
Stopping the request at the preceding CALL (`0x23e8`) leaves 11 records
with no reported record failure, yet still spends 130,292 shared units
and triggers the selector's budget refusal. This reproduces the shared
budget problem without requesting the failing window call. See
`cmp16-before-window-prefix.log`.

Per-phase counters show that the initial record pool adds zero shared
units for these 11 calls. Finalizing the deferred records costs almost
the entire batch. In the instrumented runs, finalization through `0x2388`
reaches approximately 95,800 shared units with the current heuristics.
The first four prefix captures are refused by the structural profitability
estimate. A source-only diagnostic bypassing both profitability gates
selects earlier prefixes and reaches 107,915 shared units at the same
callsite. All 16 raw IR refusals persist. The production retention and
proof rules stay unchanged. See `cmp16-phase-work.log`,
`cmp16-prefix-capture-probe.log` and `cmp16-prefix-eligibility-diagnostic.log`.

Finer work counters show feasibility consumes 2,622 units for the
`0x2316` prefix and 7,844 units for `0x2343`, before the final path
simulation consumes 1,377 and 4,415 units respectively. A source-only
experiment removes scratch protection spans entirely contained in the
existing caller range, retaining that range and charging each inspected
span. Through `0x2388` it recovers only 478 of about 95,800 shared
units, and the full 11-record batch still exhausts the same budget.
The production code is unchanged. See `cmp16-invocation-operations.log`
and `cmp16-scratch-union.log`.

Within feasibility for `0x2343`, the three prior CALLs each spend 1,300
units authenticating their exact call-boundary evidence. Scratch callee
replay then totals 3,544 units, while protected-byte checks total 202.
This directs performance work at repeated boundary authentication and
callee replay. See `cmp16-scratch-stages.log`.

Registry-bound CALL consumption now checks a proof once while projecting
preserved registers. A typed absent result means refusal and an empty
tuple still means a valid proof with no projected registers. The separate
in-flight entry pool retains its existing authentication. The `0x2343`
trace reaches that pool for all three prior CALLs, so this registry repair
does not improve the measured CMP16 hotspot. Nine source-owner checks
cover authenticated, empty, stale and foreign-scope outcomes, and the
focused interior CALL consumption test passes. See
`registry-auth-final-check.log`, `registry-auth-focused-source.log` and
`cmp16-registry-auth-current.log`.

A short repeat through `0x2343` records identical work counters on entry
to and exit from the consuming-scope guard for `0x22fe`, `0x2316` and
`0x232d`. The measured authentication cost occurs after that guard, in
proof consumption. See `cmp16-short-entry-guard.log`.

### Borland `pointer_memory` whole-program check

The local DOSBox profile launches the canonical `pointer_memory` case.
The run exceeds its 180-second budget during the automatic Cython build
of `segment_call_preservation`, before a fresh DOS case report or original
EXE is written. This timeout cannot diagnose the decompiler's result for
POINT. Independently, the existing Borland `POINT.EXE` matching the
hash in its declared input runs in the same DOSBox and exits 255. See
`.cache/agent-tool-output/point-bc31-dosbox-full-current/coverage-result.json`
and `point-dosbox-original-recheck/EXIT.TXT`.

The focused declared-entry preflight returns `ready` on that exact
`POINT.EXE` and the pinned local DOSBox profile. This probe imports the
two pending Cython owners from their Python source. Startup samples show
time inside module reads and the automatic source-digest check before the
preflight completes. See `point-preflight-sample.log` (exit 0).

A fresh compile and link of `pointer_memory.c` with the registered Borland
flags under pinned DOSBox reproduces byte-identical `POINT.EXE`. This guest
also exits 255. See `.cache/agent-tool-output/point-bc31-fresh-original/`
and `point-bc31-fresh-original.exit` (0). The standalone normal builder
with Clang installs the updated `segment_call_preservation` extension.
See `coverage-point-native-segment_call_preservation.log` (exit 0).
The next standalone build also installs `real16_invocation_domain`.
A normal import confirms both updated modules load as extensions. The
declared whole-case retry passes the original build and guest run, with
`POINT.EXE` still matching the declaration hash. See
`coverage-point-native-import.log` and
`point-bc31-dosbox-declared-current/POINT.original.json`.

A normal compiled CLI probe of `POINT` main at `0x22aa` on the fresh
binary finishes the decompiler core in 28.98 seconds and reaches
`DeclaredEntryPipeline8616`. The 78-second outer probe expires after
the `PFX cond-cleanup` receipt, before final validation or recompilation.
See `point-main-bc31-current.{trace,log,exit}` (124).
The declared whole-case retry also exceeds its 235-second budget after
the original guest run, before producing a case report. Its scope remains
`unproven`. See `point-bc31-dosbox-declared-current/coverage-result.json`.

The 130-second traced main probe also times out, after codegen and a
function fingerprint pass. Source review found that prefix cleanup used
the timing flag to choose between the full condition-cleanup pass and a
fallback. Selection now depends on whether the function address is
available. A regression reproduces the unwanted fallback without tracing
and passes with tracing enabled and disabled after the fix. See
`point-main-bc31-standard.{trace,log,exit}` and
`point-pfx-{red,final-tests}.log` under `.cache/agent-tool-output/`.

The normal Clang builder installs the updated structuring owner. With
tracing disabled the compiled CLI emits `fill_bytes` (`0x2212`) and
returns `conditional` (exit 5). The emitted payload is byte-identical
to the DOS harness input. Borland DOSBox compares the full destination
and guard region for all 256 byte values, 11 counts spanning negative,
zero and positive lengths, and four offsets. All 11,264 comparisons
pass. Flipping one bit in every written byte is detected on the first
nonempty case. See `point-fill-pfx-native.{log,exit}` and
`.cache/agent-tool-output/point-fill-pfx-dos/`.
The rebuilt compiled CLI still reaches its own 120-second deadline on
`POINT` main with tracing disabled. It returns typed `timeout` (exit 3)
before DOS verification. See `point-main-pfx-native.{log,exit}`.

The remaining Borland `POINT` helpers all emit `conditional` from the
normal compiled CLI with `--c-target msc-dos`. The DOS harness gives the
emitted functions real near pointers and the guest DS, so direct pointer
reads and segment-qualified writes share one memory region. A preliminary
portable-flat harness had routed those accesses to different regions.
The corrected harness compares against the original C compiled with
Borland and records these independent results.

| Function | Cases | Compared effect | Detected control |
| --- | ---: | --- | --- |
| `sum_words` (`0x222b`) | 8,192 | Returned word and unchanged memory | Flip a result bit |
| `swap_ptrs` (`0x224f`) | 6,144 | Full word-buffer contents, including equal pointers | Flip a stored bit |
| `offset_copy` (`0x2271`) | 49,152 | Full word-buffer contents, including overlapping ranges | Flip a stored bit |
| `select_word` (`0x2297`) | 24,576 | Near pointer offset for signed indices within the buffer | Add one word to the offset |

All 88,064 comparisons pass, and the four control executables fail at
the expected function. See `.cache/agent-tool-output/point-leaves-real-dos/`
and `point-leaves-real-dos.exit` (0). Whole-program acceptance still
requires `main` and the complete rebuilt DOS comparison.

The compiled `main` diagnostic with a 164-second function budget reaches
the absolute tail guard and exits 4. All 12 call-input plans materialize.
The guard records two reads of uninitialized `SS:BP-3` and a predicate
mismatch at `0x2359`. The binary decodes `CMP byte ptr [BP-1], 3` at
`0x2355` followed by `JNE 0x2367`. The emitted conditional instead
reads the uninitialized local defined at `SS:BP-3`. The preceding
native fill call passes `BP-7` and leaves `BP-1` outside its six-byte
write, corresponding to the source check of `bytes[7]`. See
`point-main-post-codegen.{c,log,trace,exit}` and
`point-main-2359-native.log`. This run is an isolated failure diagnostic;
the normal whole-case budget remains unchanged.
The declared-entry IR itself contains a stable one-byte load from
`Address(space=SS, base=(BP,), offset=-1)` at `0x2355`. The byte identity
is therefore preserved at import. See `point-main-2359-ir.log` (exit 0).
The compiled diagnostic with condition storage tracing reached the same
failure (exit 4, 131.1 seconds). Its pre-rewrite AST already binds the
`0x2359` condition from `0x2355` to a one-byte `CVariable` with both raw
and resolved offsets at `BP-3`. The divergence is visible before rewrite
and final C emission. See `point-main-storage-stages.log`.
The isolated worker trace shows the final structuring condition still
uses the correct `BP-1` projection on a stack variable whose raw offset
is `-3`. The projection is lost between that checkpoint and pre-rewrite
validation, which sees the same named byte at raw and resolved `BP-3`.
The post-rewrite check sees the condition on field 15 of the object at
`BP-16`, resolving to `BP-1`. The live-out invariant rejects that delta
against the pre-rewrite baseline and the worker exits 4. See
`point-main-stack-worker.ast.log` and `point-main-stack-worker.log`.
The baseline transaction trace isolates the loss to restoring the copied
C function. The `BP-1` registry projection is still present before and
after restore, but its original variable has no angr identifier and its
stored display name predates a collision-driven rename. The restored AST
contains a different variable object, so name-based rebinding misses the
exact byte. See `point-baseline-owner.ast.log`.
Rollback now carries the exact original-to-copy variable correspondence
from the AST copy memo. It consumes that correspondence during restore
and keeps transient bindings off the live AST. The focused regression
reproduces `BP-3` before the change and verifies `BP-1` across two
restores after it, including an unrelated local with the old name.
See `point-clone-rollback-red.log` and `point-clone-rollback-source.log`.
Both native extensions rebuild and the 28 focused tests pass. The normal
compiled `POINT::main` run now reads `BP-1` on both sides of validation,
retains the aggregate field in generated C, materializes all 12 call plans,
and recompiles with both portable-flat GCC and Borland DOSBox. The run
is `conditional` (exit 5). Whole-program acceptance still requires the DOS
comparison and discharge of its entry premises. See
`point-main-clone-validated.{c,trace,log,exit}`.

The canonical `first16` run for `array_pointer_writes@bc31-small` built
the authenticated original, emitted all six required functions, linked
the generated C, and ran both executables under DOSBox. Both exited 255.
The case records `passed`, scope `full_program`, and proof `conditional`
because the function evidence still uses a declared entry and code scope.
The suite exits 1 and records `full_program_accepted=false`. See
`point-clone-first16/summary.json` and `case-000/coverage-result.json`
under that directory.

The same case without a declared entry builds the byte-identical original
and runs it to exit 255. It ends at tail validation in 97.7 seconds
with zero function timeouts, before generating a rebuilt executable.
See `point-clone-first16-authenticated/case-000/coverage-result.json`.
The focused `offset_copy` run refuses at the IR entry boundary
(`entry_ambiguous`) for its two indexed near calls. The native loop
entry jump at `0x10326` targets `0x10340` at `1000:0326`, while the
same instruction fetch at `0033:fff6` wraps to `0033:0010`, linear
`0x00340`. The universal entry-window refusal is therefore sound.
See `point-offset-copy-authenticated.log`, `point-offset-copy-incoming.log`,
and `point-offset-copy-window-controls.log`.

For `main` at `0x1035a`, the native MZ startup contains the sole indexed
near call at `0x10158`. The raw boot proof stops at `0x1000a` with
`declared_service_unproven`. That instruction is `INT 21h` after
`MOV AH, 30h`. The universal CFG proof also reports 12 pending transfers
with unproved paths. See `point-main-authenticated.log`,
`point-main-incoming.log`, and `point-authenticated-startup-native.log`.
The static MZ seed supplies only `CS`, `SS`, and `SP`. The existing
interrupt relation requires proven `AH` and `AL` and an authenticated
environment binding. The startup writes `AH` and leaves the initial
`AL` live at the service boundary. An entry proof must establish that
selector and the service effects from the original loader environment.

The pinned DOSBox Staging executable was observed under GDB while
running byte-identical `POINT.EXE`. The DOS loader installed return
coordinate `01a3:0000` and left `AX=0000`. The first INT 21h passed
`AX=3000`, with guest return `01a3:000c`, and produced `AX=0005`.
The emulator fetched `main` and both entries to `offset_copy` under
`CS=01a3`, with near return offsets `015b`, `046f`, and `049f`.
The guest still exited 255 with empty stdout.

Nine DOS service calls precede `main`. They query the DOS version,
read four IVT slots, update slot zero, resize the PSP allocation,
and query device information for handles zero and one. The canonical
model reproduces the version result, all nine IVT operations over the
whole execution, and all six post-resize MCB headers. For `AX=4400h`,
the runner writes both `AX` and `DX` (`80d3h` and `0002h` respectively
for the two handles), but the current device-info model preserves
`AX=4400h`. The loader and service observations establish the behavior
of this runner. Discharging the startup proof still requires typed
authority to consume that environment and its service effects. See
`point-dosbox-startup-effects.log` and `point-dosbox-check-effects.log`.
The device-info contract now accepts an explicit `copy_information`
effect for AX in both replay and the native path proof. Both Cython
extensions rebuild and 94 focused tests pass. The loader-derived replay
reproduces the original DOS version exchange with the first four
instructions through `INT 21h` in its code range. Whole-image replay still classifies the data word
at `CS:02beh` as code and refuses the original startup write. An
authenticated instruction census must separate those bytes before the
rest of the captured environment can serve the whole-program proof.
See `point-dosbox-environment-replay.log`.

The diagnostic using the prior native fetch spans first verifies both
captures use the byte-identical original EXE, then relocates those spans
to the captured DOSBox load segment. With the original DOS environment
block added, replay reaches 239 instructions and consumes the version
query, five IVT operations, and DOSBox allocation resize. The next
refusal is BIOS `INT 1Ah` at `01a3:0122`, before the device queries.
The fetched spans are evidence for this observed path and do not close
the static instruction census.
The original clock calls use `AH=00h`. Two runs return different ticks
(`000c:9ad7` and `000c:9af3`), with `AL=0` in both. The CRT stores the
tick words and branches on `AL`. A startup proof needs the clock contract
and its effects on those stores and the rollover branch. The two native
traces are `point-dosbox-clock-a.log` and `point-dosbox-clock-b.log`.

Concrete replay now admits the declared BIOS handler and uses its live
BDA clock bytes, including the midnight-byte clear. The native clock
call starts with `SP=0`. Its saved IP, CS and flags occupy `FFFAh`
through `FFFFh` in one contiguous frame. The replay frame model admits
that case and still refuses a split frame for `SP=1..5`.

Two further original runs supplied clock samples `000c:b44f` and
`000c:b46b`. With each original loader snapshot and the rebased fetched
spans, the independent executor replays `POINT.EXE` through 1778
instructions and exits 255. The clock event reports the corresponding
sample in each run. See `point-clock-observed-{a,b}/replay.log`. Whole
program certification still needs static entry and instruction authority.

Static invocation proof now accepts an authenticated `bios_clock` site
from the declared environment. Its native census checks the live IVT,
the architectural interrupt frame and the known BDA bytes, writes the
low register lanes, and records the consumed clock bytes and rollover
clear. It admits an intact frame for `SP=0`. The Cython modules rebuild
and 116 scoped tests pass, including clock state reaching a native CALL.

The captured DOSBox environment parses with nine service sites and no
declared function entries. In the normal CLI probe for `main` (`0x1d8a`),
the raw bootstrap route has no pending transfers. The ordinary registered
proof gets through the version query and stops at the startup near CALL
`0x1a55 -> 0x1bdc` with `call_boundary_unproven`. The callee closure
reports `entry_domain_call_dependency_unproven`. The function CLI also
fails native call Semantics reauthentication. See
`point-clock-startup-native.log` and `point-static-clock-native-tests.log`.
The native helper at `0x1bdc` saves DS, reads four vectors, updates one,
restores DS and returns. The next proof must account for the five typed
interrupt effects inside this ordinary near-call dependency. See
`point-startup-vector-helper-native.log`.

The registered boot prefix now admits a chained invocation to the helper's
unique native RET at `0x1c1e`. Before the DOSBox frame repair the chain first
refused `INT 21h` at `0x1be0` even with proven `AX=3500h`, SS:SP and a
matching service relation. The pinned libdosbox handler saves the PSP stack
pointer and nine register words before dispatch for the admitted vector and
device-info calls, so the entry-frame model now includes these calls.
The rebuilt Cython module passed 50 focused frame and scoped-return tests.
The synthetic MZ caller can construct the scoped return automatically
and prove the next call with its resulting preservation record. The
native POINT replay reaches the helper's RET with no invocation refusal.
The boot retry consumes the successful record for `0x1a55` and advances
to `REPNE SCASB` at `0x1a67`, where it refuses with
`comparison_destination_index_unproven`. The first entry explicitly
zeros DI and the backedge from `0x1a6f` revisits the scan with an advanced
index. The next probe must distinguish these incoming states.
The function CLI with a 115-second limit returned exit 4 and still
reported a native-call Semantics reauthentication failure. The full
program remains unaccepted. See `point-vector-entry-effect.log`,
`point-vector-continuation-tests.log`, `point-vector-boot-retry.log`
and `point-vector-integration.log`.

The first scan entry already lost DI. The 16-bit frontend emitted two
independent temporary reads for `XOR AX,AX` at `0x1a5d`, so the exact
census could not establish either captured value once AX was unknown.
Both word ModR/M XOR encodings now emit the architectural zero for a
register XORed with itself while using the existing logical flag updater.
A native-byte MZ regression proves a subsequent store base in both
encodings after a load makes that register unknown. The POINT boot retry
now reaches `0x1a67` with proven `DI=0`, `AL=0`, `CX=0x7fff` and
forward direction. ES is still absent and the scan operand remains
unproven. The earlier multiply-refusal control also fails when the
previous XOR bodies are restored in the same worktree. See
`point-scan-xor-point.log`, `point-scan-xor-regression.log` and
`point-scan-xor-baseline-controls.log`.

The scoped replay of `0x1bdc` computes DS=0x0285 and ES=0xf000 at its
unique return. The return-value meet previously projected only general
purpose registers, so the caller discarded both segment values.
The meet now carries independently proven DS, ES, FS and GS across
checked returns, with CS and SS still governed by the call contracts.
The instrumented boot census then crosses the scan at `0x1a67` and first
refuses the DOS resize request (INT 21h AH=4Ah) at `0x1ae5`. Its declared
service identity and dispatch slot bind in the accepted prefix, with
`AX=0x4a93`, `ES=0x0193` and unknown BX. The resize census gets BX from
DI via `MOV BX,DI` at `0x1acf`, where DI is already unknown. The census
proves DI=0x1000 after the load at `0x1a8d`, yet still visits the
fallthrough from the unsigned `JAE` at `0x1a95`, which replaces it with
0x0200. The resulting meet loses DI at `0x1a9e`.
The compiled return transport and scoped return checks passed 43 tests.
The refreshed native function run still exits 4 on Semantics
reauthentication at `0x1d8a`, with tail evidence uncollected.
See `point-return-segments-point.log`,
`point-return-segments-green.log`, `point-startup-resize-di.log` and
`point-return-segments-native.log`.

The JAE predicate is typed correctly. Edge feasibility loses the state
earlier, when the scratch replay of `0x1a55` detects a write into the
protected caller footprint. The startup instruction at `0x1a33` writes
the word at `0x1cee`. Protecting exact native block extents instead of the
entire decode window fixes an overbroad check for genuine gaps. It leaves
the POINT refusal intact because the native CFG includes a block starting
at `0x1cee` via the putative return from `0x1ceb -> 0x1fb4`.
The block's bytes remain protected. The error-path call passes a constant
zero to `0x1f58` through `0x1fb4`. That routine has a conditional return
and a path through `0x1bca` to DOS INT 21h AH=4Ch. A terminal-edge proof
must bind the arguments, intervening call effects and the actual DOS
termination. The existence of a terminal instruction alone is insufficient.
The declared initial data has a zero callback count at DS:0x00aa and
pointers 0x0527 at DS:0x00ac, DS:0x00ae and DS:0x00b0. At the captured
CS base that pointer lands on the one-byte RET at `0x1f57`.
See `point-footprint-point.log`, `point-overlap-cfg.log`,
`point-bootstrap-native.log`, `point-terminal-inner-native.log` and
`point-terminal-service-native.log`. The initial words and RET bytes are
retained in `point-terminal-entry-words.log` and
`point-terminal-default-callback.log`.
The footprint regression and edge refinement passed 28 tests with the
rebuilt extension. The suite including scratch monkeypatch tests passed
51 in the interpreted lane. The 17 failures when running those
monkeypatch tests against the extension reproduced against the previous
extension. See `point-footprint-final-native.log`,
`point-footprint-final-source.log` and
`point-footprint-baseline-native-scratch.log`.

The error path now has a separate runtime regression envelope. The
byte-identical `POINT.EXE` exits 255 in DOSBox Staging with no LOADFIX
and with `LOADFIX -623`, then exits 3 with 625, 626 and 627 KiB
reserved. The 626 KiB capture records PSP=0x9e55, a 6816-byte allocation
and the final INT 21h AX=0x4c03 at relative IP 0x01a1, with no DOS
handler return. Independent replay from that captured allocation
executed 399 instructions, matched the IP and AX of all 12 DOS
interrupts, and exited 3. It visited relative IP 0x02bb, the call to
`0x1fb4` in normal coordinates, without fetching its continuation
0x02be. This is evidence about the bound low-memory execution. Static
admission of the nonreturning edge still needs the argument and effect
proof. See `point-dosbox-low-memory-626/RESULT.TXT`,
`point-dosbox-low-memory-trace/trace.log` and
`point-dosbox-low-memory-trace/replay-captured-verified.log`.
On this route, the wrapper's three argument words produce SI=1 and
SS:[BP+6]=0 in `0x1f58`. The replay confirms these values at all three
controlling branches and skips all four indirect callback sites. It
visits the direct callees `0x1c1f` and `0x1ba2` before the final call to
`0x1bca`. A static proof for this callsite can establish the branch
facts and account for those direct callees without resolving the
callbacks on the other paths. See
`point-dosbox-low-memory-trace/replay-error-branches.log` and
`point-terminal-direct-callees.log`.

The standalone symbolic terminal verifier now registers the production
real16 lifter when loading its DOS image. A fresh-process MZ regression
failed before this change with `native_lift_incomplete` and passes after
it. All 225 symbolic terminal tests pass. On the exact low-memory POINT
capture, the cold verifier now decodes the entry at 0x9e650, crosses
the DOS version service and reaches the first ordinary call at relative
IP 0x0025 (`0x1a55 -> 0x1bdc` in normal coordinates). It refuses with
`call_boundary` because this verifier only admits declared service
calls. The successful concrete replay does not discharge that boundary.
See `point-terminal-cold-red.log`, `point-terminal-cold-green.log`
and `point-dosbox-low-memory-trace/trace-symbolic-cold-fixed.log`.

The symbolic terminal lane now follows native rel16 near CALLs and
checks each near RET against its native call continuation, using the
value actually read by the lifted return from audited stack memory.
The independent receipt census re-decodes ordinary CALL and RET
boundaries and checks their order and successors. Regressions cover a
checked return, a rewritten return word, termination inside a callee,
an indirect call and a direct call that leaves the loaded image.
The same lane now admits real-mode register-to-DS/ES moves, with the
stack-segment write refusal retained. All 231 terminal tests pass.
The captured low-memory POINT replay through the symbolic lane enters
`0x1bdc` and first refuses the vector query at `0x1be0` with
`undeclared_service` for INT 21h AH=35h. The separate invocation-domain
path already has a typed vector model, but the symbolic terminal lane
does not consume it yet. See `point-terminal-data-segment-suite.log`
and `point-dosbox-low-memory-trace/trace-symbolic-near-data-segment.log`.

The symbolic lane now uses the shared DOS vector response for
`INT 21h AH=35h/25h`. It reads the live four-byte IVT slot, checks that
the interrupt frame does not overlap it, and consumes or commits the
exact response in SSA state. Verification rederives the execution from
the retained input and limits when a vector policy is present. A test
queries a slot, changes it, queries it again and checks that replacing
the final receipt with the initial value is refused. Real-mode
`POP DS/ES` now uses the audited stack load. `POP SS` still refuses.
The 234 symbolic terminal tests pass. On the low-memory POINT capture,
the symbolic run now crosses all five vector calls, returns from
`0x1bdc` and reaches the startup continuation at `0x1a58`.
With a 48-block diagnostic budget, the first refusal becomes
`unproved_pointer` on DS:0x008c in that block. The restored segment
still contains a stack-derived load term when the read auditor checks
the next address. See `point-terminal-vector-pop-suite.log`,
`point-dosbox-low-memory-trace/trace-symbolic-vector-boundary.log` and
`point-dosbox-low-memory-trace/trace-symbolic-vector-pointer.log`.

The symbolic real16 walk now supports bounded repeated comparisons and
direct conditional branches when it can prove the native guard. A
proved VEX side exit stops the block before subsequent effects.
Independent verification rederives guarded traces, and the receipt
census refuses a native guarded edge whose guard marker was removed.
After admitting the edge and its reads, exact register values are
retained as constants, which keeps bounded scan iterations from
growing unbounded expression depth. Regressions cover zero CX with an
unmapped operand, matched and exhausted scans, a 32-iteration scan and
a taken conditional jump. A 16-bit memory-to-DS/ES move is now admitted
through the existing read auditor; SS operations remain outside this
scope. All 242 symbolic terminal tests pass.
On the captured low-memory POINT boot, the proof now crosses the scan
and the memory-limit branches, loads DS from CS:0x02be at `0x1cdf` and
reaches the error output interrupt `0x1cd6`. Its first refusal is now
`undeclared_service` for INT 21h AH=40h. See
`point-terminal-branch-final-suite.log` and
`point-dosbox-low-memory-trace/trace-symbolic-memory-segment.log`.

The symbolic terminal read auditor now resolves nested pointer terms
from previously audited SSA memory loads. The same byte-level resolver
serves live IVT reads and ordinary memory, so newer stores win per byte
and uncovered bytes still require the declared initial memory. The
actual access remains subject to range admission after the pointer is
resolved. Regressions cover a restored DS, a pointer formed by two
byte stores and a resolved pointer that reaches undeclared memory.
All 237 symbolic terminal tests pass. In the captured low-memory POINT
trace, the read at `0x1a58` now passes. The next block starts at
`0x1a67` with `REPNE SCASB` and refuses with `conditional_control`
because the symbolic lane does not yet discharge that ordinary
conditional exit. See `point-terminal-indirect-load-final-suite.log`
and `point-dosbox-low-memory-trace/trace-symbolic-indirect-load.log`.

The symbolic lane now consumes bounded DOS stream output (AH=40h)
through the shared output policy. It authenticates the live payload,
accounts for the aggregate byte cap, records the ordered output event,
returns the byte count in AX and clears CF. It uses audited memory-derived
register values for DOS selectors and vector updates, and follows the
native LOOP family through proved counter guards. On the low-memory
POINT boot this covers error printing, vector restoration, the checksum
loop and the final DOS exit. The verifier rederives each real16 trace
and checks all retained stores against the resulting fetched code,
including later fetches. Separate controls allow writes to unfetched
loaded data and reject writes to later-fetched instructions.

The proof for the actual `LOADFIX -626` capture now verifies to
completion. It covers 150 blocks and 399 instructions, matches all
11 returning DOSBox service sites and selectors, matches stderr
output, and reaches INT 21h AH=4Ch at relative IP 0x01a1. Under the
retained initial-byte premises, Z3 proves the exit payload is 3.
The relative call at 0x02bb is fetched and its continuation 0x02be
is never fetched. This discharges nonreturning behavior for this
captured startup execution. General POINT control-flow admission
remains pending. All 248 symbolic
terminal tests pass. See `point-terminal-verified-suite.log` and
`point-dosbox-low-memory-trace/trace-terminal-verified.log`.

A paired run in DOSBox Staging compared original `POINT.EXE`
(`88010708f994a9f0a492d54e35a93c8391d2c428b26c15f93f471c4351d14794`)
with the Borland round-trip candidate `DPOIN01.EXE`
(`a7cca660deb6a44936215c386e0e1eddd0068005d773a648da9435c6b37d7d51`).
Both produced empty stdout and exited 255 at baseline and at `LOADFIX -614`.
At reserves of 619 through 622 KiB the original exited 255 and the candidate
exited 3. At 620 KiB both loaded into the same 12,960-byte arena. The Borland
startup guard at relative IP `0x0081` saw 568 paragraphs available against 301
required for the original, and 235 available against 304 required for the
candidate. The trace reached `main` in the original. The candidate took the
startup error branch and terminated before entering `main`.

At 623 and 626 KiB, a separate native trace of DOSBox `DOS_Execute` confirmed
the original loaded and the candidate's load was rejected. Both load calls
returned success in the 620 KiB control. The original exited 255 at 623 KiB
and 3 at 626 KiB. The candidate's shell status 0 at those two reserves is
not a program exit. See
`.cache/agent-tool-output/point-dosbox-memory-pair/load-boundary/`.

A diagnostic rebuild from the same generated C using `-O` in place of `-Od`
reduced the executable from 10,140 to 9,596 bytes. It matched the original at
619 KiB and still exited 3 at 620 KiB, where the original exited 255. The
round-trip candidate remains conditional. Evidence is in
`.cache/agent-tool-output/point-dosbox-memory-pair/{comparison.json,guard-proved.log}`
and `.cache/agent-tool-output/point-rebuilt-size-probe/compare-focused.log`.

The same `in_window_i16` body admits its own declared entry and emits a
signed inclusive range test in the normal CLI. Both `portable-flat` and
`msc-dos` checks pass with Borland DOSBox, and the function reports
`conditional` (exit 5). The standalone declared-entry result does not
authenticate the caller's derived entry at `0x2404`. See
`cmp16-window-entry-causes.log` and `cmp16-window-cli.{c,log,trace,exit}`.
An independent Borland DOS comparison runs all 65,536 values for each
of 12 signed intervals, including reversed bounds and singletons.
All 786,432 returns agree with the function compiled from the original C.
The comparator catches replacement of the inclusive upper comparison
with a strict comparison at `(value, low, high) = (0, 0, 0)`.
See `.cache/agent-tool-output/cmp16-window-dos/` (exit 0).
The run without that declaration, using the same 120-second scoped proof
budget, exceeds the 220-second case limit after the original guest run and
before writing a case report. The runner records `timed_out`, `unproven`,
and `full_program_accepted=false`. See
`.cache/agent-tool-output/fptr-bc31-dosbox-full/coverage-result.json`.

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

With the fresh authenticated function-entry declaration and the local
DOSBox profile, the normal CLI recovers `dec_one` and passes both the
`portable-flat` and `msc-dos` checks. It exits 5 with `conditional` for
the declared entry premises. The same address under ordinary discovery
exits 5 with function recovery failed. Compare
`fptr-dec-new-declared.{log,trace,exit}` with `fptr-dec-dosbox.log`.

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

A fresh standalone diagnostic on the same Borland MZ identifies the
first refusal at `0x2234`. The universal position solver reports
`UNPROVEN_EFFECT`. The call coordinates record `CALL_TARGET_UNRESOLVED`,
`CALLEE_TERMINAL_EVIDENCE_UNAVAILABLE` and
`CALLEE_STACK_EFFECT_UNPROVEN`; the lowering pass has no position
authority. The proofs for both callbacks established from `select_and_apply`
are bound to that enclosing invocation. Standalone lowering of
`apply_twice` starts without either of those call scopes. See
`.cache/agent-tool-output/apply-position-source.trace` and
`apply-position-source.exit` (4).
After the two Cython rebuilds, the normal CLI independently reproduces
the same first refusal at `0x2234`, exit 4. See
`apply-pos-stage-ready.trace` and `apply-pos-stage-ready.exit`.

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

### MS C apply_twice (0x1f90)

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

### Function 0x1294 — prefix and budget checks

On the retained 0x16a2 return, all 31 scalar stores miss the caller's
fetched code. A focused nested-return regression also exercises the opposite
case. Writing to a grandparent CALL, even writing its original opcode back,
must refuse when the grandparent consumes the otherwise valid child record.
The ordinary coverage verdict is still open.

A replay of 0x130d used to retain a continuation snapshot containing ten DOS
service receipts. The admission check excludes these snapshots. The builder
now skips their preparation. The same function proof and all ten receipts
survived, with 139,178 shared work units instead of 139,905. The next
0x1310 replay still exhausted its local bound (233,557 shared units).
See `resume-live-closure.log` and `continued-prefix-green.log` (145 tests).
Fresh source and receipt-verified native replays under the same five device declarations authenticate
0x130d at 155,756 units, the return at 0x170f at 228,047, and the caller's
record at 198,417. The request for 0x1310 stops at 0x16c5 after 233,475
shared units. The ordinary local limit remains 20,000. See
`continued-frontier-source.log` and `continued-frontier-native.log`. Both returned exit 2 for the open 0x1310 query.

Independent validation at RET 0x170f and the callee simulation performed on
behalf of its caller produce identical registers, direction and memory. All
four validation ledgers add the same 1,525 rows with zero overlap with the
caller's earlier rows. They occupy 14 block addresses. The callee adds
31 checked stores (caller 54 to 85), zero service receipts, and 29 newly
fetched ranges. Union with the independently validated native manifest exactly
equals the caller's replayed manifest (222 to 251). This is measured in the
declared five-handle environment. Production still performs the second walk.
The tiny three-level call fixture now checks that an actual leaf store of
5Ah to DS:0200h survives the return to its grandparent.
See `resume-live-closure.log` (terminal-agreement, effects-ledger and
manifest-agreement) and `continued-storing-return-check.log`.

Counted-loop preflight now charges the final branch before classifying an
uncertain successor or admitting an exit. Both resource-refusal controls
failed before the change and passed afterwards. The full resize/copy file
passed 38 tests in source mode and 38 in native mode
(`continued-counted-{red2,green,native}.log`).

### Function 0x16a2 — string and pointer-table copy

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

### Function 0x1764 — resize decision and return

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

### SIMPLE function 0x1346 — indexed writes across five service returns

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

SIMPLE startup function 0x1346 now reaches its own RET at 0x1409 in the
source-mode diagnostic launch. The second near call (0x1406 -> 0x1493) has
SI=DI=00feh, and its complete terminal domain at 0x14a1 excludes the edge
0x1493 -> 0x1497. The full graph walk leaves just the entry and RET. The raw
body has five blocks and no pending selector markers. Its conditional return
view reauthenticates the native source and preserves all five blocks; the
collector produces the second call-preservation record. With both records
supplied, the domain at 0x1409 passes public replay. The final shared
traversal used 109,417 units of the declared-entry allowance. This is
invocation-specific startup evidence; compiler-corpus acceptance is open.
The enclosing boot call at 0x1308 still needs a preservation record. Of
37 blocks in 0x1346, 28 are reachable. Its backward selector jump
0x13c2 -> 0x13a9 is reachable; the other pending selector jump at 0x14d6
is unreachable. The caller must consume positive selector evidence for the
former together with the return partition. The retained terminal witness
for 0x1409 alone spends 107,507 units when publicly replayed in a fresh
declared-entry traversal (`.cache/agent-tool-output/return-outer-graph.log`).
Reproducer: `.cache/agent-tool-output/u1-preentry/helper-second-status.py both`,
result: `.cache/agent-tool-output/return-second-clean.log`. The native replay checked
source receipts for all eleven selected Cython extensions, both helper records,
and the caller RET (`return-both-native.log`, exit 0). The focused source suite
finished with 61 passed (`return-final-suite.log`).


For the 0x13fd call, the scoped effect closure and the public call-preservation
collector now consume a supplied return-domain witness. The native return view
replays the exact entry, source bytes, unique reachable RET and complete CFG
partition. The raw jump obligation at 0x14b2 remains attached to its unreachable
block. Returning the same bytes with a reachable pending jump, or substituting
a different caller row, fails the focused controls. The source-mode SIMPLE prefix
through 0x1406 now passes independent public replay using the collected record.
Reproducer: `.cache/agent-tool-output/u1-preentry/helper-collected-return.py both`;
result: `.cache/agent-tool-output/return-view-collected.log`. It still uses the
diagnostic handle table and the declared-entry allowance.

The receipt-checked native build and the four SIMPLE prefix checks both exited
zero. Native 0x1346 reproduces all five device answers through 0x13fd
(`.cache/agent-tool-output/service-loop-native-four.log`).

For 0x14a2, an independently replayed source-mode invocation at the RET 0x14b4
is complete under the diagnostic five-handle launch and the existing
declared-entry traversal allowance. Initial derivation spends 20,365 work units;
public replay brings cumulative work to 40,730. Its infeasible edge
0x14a2 -> 0x14a6 leaves precisely 0x14a2 -> 0x14b4, with no pending reachable
block. Removing the edge evidence makes the full native graph walk refuse.
Querying the first CMP instead truncates the block before its guard and yields
`cs_path_unproven` at 0x14b0 under the same allowance. The ordinary 20,000-unit
route remains unaccepted. Before the native return view, the preservation consumer refused the
RET-domain witness: its only pending selector jump (0x14b2) is unreachable,
and the ordinary selector application has no materialized jump
(`application_empty`, then `scoped_view_refused`). The new scoped projection authenticates the complete terminal domain and every reachable native effect
while retaining the raw obligation for other entries. Exact probes and results:
`.cache/agent-tool-output/u1-preentry/helper-return-live.py both`,
`helper-return-live.log`, `helper-return-projection.log` under the same log root.

Both raw nested-call routes now consult the authenticated caller boundary when
the project index omits its direct call row. A three-function MZ regression
proves the nested entry with a root-only project index and refuses a substituted
caller address. The source-mode suite passed all 47 tests and the owner translated
to C. On SIMPLE, the ordinary raw route now reaches the fresh entry proof for
0x14a2. Its actual refusal is `census_work_exceeded`. Instrumented charges were
6,178 units at 0x1308 and 13,394 at 0x13fd before work on 0x14a2. The largest
charge group in both caller prefixes is edge feasibility. Reproduce with
`.cache/agent-tool-output/u1-preentry/helper-authenticated-work.py both`.
The original route without a supplied return witness still refuses at 0x13fd.

The scoped index for 0x1346 contains a unique row at 0x13fd and authenticates
its direct target 0x14a2. The nested census records the excluded edge
0x14a2 -> 0x14a6 but exhausts the existing shared work limit. The ordinary
selected-call collector returns entry_domain_call_callee_unresolved; supplying
that record to the 0x1406 query still yields call_boundary_unproven at 0x13fd.
See .cache/agent-tool-output/service-loop-scoped-helper.log and service-loop-collect-helper.log.

With the diagnostic launch the chained census now admits the DOS query at 0x13e6
and the following call at 0x13fd. Each handle from 4 through 0 has an individual
authenticated response. The cyclic premise carries only unanimous incoming facts.
After the loop the census uses the state of the witnessed exit. The synthetic MZ
checks distinct handle answers, per-visit memory and an absent interior handle.
Evidence is in .cache/agent-tool-output/service-loop-integer-branches.log,
service-loop-after.log and service-loop-after-controls.log. The function remains open.


### SIMPLE function 0x1346 — comparison loop with three exits

The chained census follows the proved comparison-loop exit, retaining the distinct
DI values across visits. Two synthetic MZ exit choices match Unicorn, and an
independent control keeps an alternate incoming path. With a diagnostic five-handle
environment the next refusal is store_address_unproven at 0x13de, before the DOS
query on a later loop iteration. See .cache/agent-tool-output/multiexit-repeat-frontier.log.

### SIMPLE function 0x1346 — AX=4400h path evidence

In source mode, the diagnostic launch with handles 0 through 4 now admits the
straight-line device query under a live launch binding. In the original binary the
shorter call-chained prefixes at 0x13b5 and 0x13c2 pass. Extending the proof through
0x13e6 reaches a comparison at 0x13b5 with an unproved destination index.
A traced run authenticates the first IOCTL crossing for BX=4, producing DX=8002h
and a six-byte frame at linear 2186h. The overall census discards partial receipts
on refusal. See .cache/agent-tool-output/live-handle-effects.log.
This function remains open. See .cache/agent-tool-output/live-handle-frontier.log.


## Acceptance and current work

### MS C 5.1 branches and loops, helper replay (2026-12-13)

The frozen case built and ran the original twice. Decompilation timed
out at 120.51 s and 120.29 s respectively. In the second run only
application main (11FAh) lacked a result. A separate timing run of the
same binary with the same launch receipt and no outer suite timer
exited 0 after 145.55 s. All four application functions passed tail
validation. The fifth result (1294h) is the known astart helper model
with an empty body. It provides no independent startup equivalence.

Main took 101.64 s. Its emitted calls retain the five source arguments
in order (7, 6, 2, FFFCh, 0) as values. The combined translation unit
declares signed parameters for classify and switch_fold but returns
unsigned short for both and main, where the source returns int.
The separate main fragment uses unsigned prototypes. The emitted text
alone establishes neither interface equivalence nor a DOS round trip.
No new coverage is accepted. See
`.cache/agent-tool-output/sort-boot.X56x/{branch-wrap,branch-quiet}`,
including `branch-wrap/diagnostic`, and
`.cache/agent-tool-output/sortfix.{8JDicJ,HOR9Ib,rOCbZr}`.

### Universal call evidence through AIL conversion (2026-12-12)

The helper evidence now also requires a selector-invariant near-call
target. For E8 0F 00 at 11010h, two legal CS values lead to 1022h and
11022h. Matching a helper at only the latter previously admitted the
following jump. The frontend now shares its complete fetch-window
calculation with IR helper replay. The regression refuses the ambiguous
call and keeps the low-address positive control. Explicit enumeration
agreed on 112 cases. The isolated native tests passed 23 checks, and the
main tree reported 78 passes (the parent did not retain the exit code).
Changed-file type checks exited 0. Scoped Ruff still reports pre-existing
formatting and complexity findings. Evidence under
`.cache/agent-tool-output/` includes
`sortfix.{9zB63T,qhaXch,kkvBpa,gEWf2d,amdHST,yy4hpF}` and
`sort-boot.X56x/pairlint`. This check grants no additional matrix cell.

A narrower proof for 119eh does not require selecting a caller at 1223h.
The unconditional entry-window proof for 119eh was missing a call
preservation record for 11a4h. With the exact artifact's bound record
replayed without any conditional scope, the focused run went from
16 raw, 5 normalized, 5 classified, 0 materialized and 5 failed to
16 raw, 5 normalized, 5 classified, 5 materialized and 0 failed.
The same gate now supplies that proof during AIL conversion. The negative
control changes the saved-return transfer from JMP CX to JMP DX and must
leave the pending jump unresolved. Conditional records still cannot cross
this boundary.

Before conversion consumed this evidence, GCC rejected the portable output
at three jumps with a value-less return in a non-void function. Afterward,
the binary-only 119eh probe exited 0 with passed validation. The four arms
of switch_fold return 10, x + 20, 2*x and x - 5, with no missing source
calls. The generated unsigned short return still differs from the signed
source. The frozen run validated 1110h, 1154h and 119eh and then timed
out. Main and startup remain unverified on this run. No new acceptance.
See `.cache/agent-tool-output/sortfix.{Q96JRC,cuUUJ2,duam06,LPdMvI,JC2SgC}`
and `.cache/agent-tool-output/sort-boot.X56x/branch-transport/case-000`.

After the complete instruction fetch correction, the frozen branches case
built and ran the original. Its decompiler timed out in 120.50 seconds.
1110h and 1154h validated. The suite parent exited without a final status
receipt, so this is direct runner evidence only. The first CLI loading
message appeared about 31 seconds after process startup. Separately, on
the same host, importing cli_core with import timing enabled took 24.22
seconds. This diagnostic is not an attribution of all startup time to
imports. Keep the original deadline. Evidence is under
`.cache/agent-tool-output/sort-boot.X56x/branch-fetch/case-000/`
in `runner.log` and `SIMPLE.dec.err.txt`, with the import profile in
`.cache/agent-tool-output/sortfix.ZHXKQT`.

### Startup service binding and remaining call dependency (2026-12-12)

The pinned kvikdos startup policy now includes INT 21h vector zero reads
and writes (AX=3500h and 2500h) and device information (AX=4400h).
The latter requires the measured stream inventory. The invocation still
needs proof of the actual site and service inputs. Other vectors, missing
stream evidence and launches without the pinned policy remain negative
controls. The version 2 digest invalidates earlier boot evidence.

The eight static launch tests passed in isolation. In the MSC 5.1 small
branches fixture, the diagnostic targeting linear 130dh still stopped
at the call from 1308h to 1346h after 60.7 seconds. The trace includes
a repeated in-flight dependency and unresolved selector windows. This
does not prove a cycle in the executable. The diagnostic made no new
matrix admission. Logs under `.cache/agent-tool-output/` are
`sortfix.tq744N` and `sortfix.19WANT`.

The version 2 startup policy run for `branches_loops@msc51-small` finished
the sweep. Four functions (1110h, 1154h, 11fah and 1294h) passed validation.
The only remaining selected function, 119eh, failed in the IR entry gate.
At the backward near call at 1223h, fetching the three instruction bytes
does not establish the selector range required for 119eh. The gate counted
one raw, normalized and classified fact, zero materializations and one
failure. The emitted call in 11fah is insufficient to prove its target.
For `bitfield_neighbors@msc51-small`, the original binary built and ran.
1110h, 1144h, 115ch and 12e2h passed but the sweep timed out in 120.24s
without a completed 11a2h. Neither case qualifies for acceptance. See
`.cache/agent-tool-output/sort-boot.X56x/{v2-branch,v2-bitfield}/case-000`.


### Verified launch transport and first two U1 services (2026-12-12)

The original-run adapter now stores the pinned launch in a content-addressed
receipt. The sweep passes it with `--kvikdos-launch` and keeps its boot
digest and load base in failure reports too. Each CLI project reconstructs
the same MZ from the mounted bytes, argv, runner identity and stream types.
The receipt supplies no function entries, register snapshots or service sites.
A changed receipt, executable, selector or environment fails binding. Manual
declarations retain their own admission rules and conditional verdict.
The verified startup policy changes the boot digest relative to the older
loader-only projection below.

The invocation census can now bind INT 21h version (3000h) and resize (4Ah)
at a proven site under this startup policy. With no supplied service list,
the compiled SORTDEMO startup probe reached 0110:1031 in 20.79s with
SS:SP=06ea:13a8. The inventory still refused. This proves a prefix only.
See `.cache/agent-tool-output/sortfix.ALon9W`.

In the frozen BITNBR run, Rizin's cached entry 101e2h now maps to 12e2h at
load base 1100h. Both the layout-only run and the receipt run passed tail
validation for 1110h, 1144h, 115ch and 12e2h. Both timed out before the
whole sweep completed. No new matrix cell is accepted. Evidence is in
`.cache/agent-tool-output/sort-boot.X56x/{mapped2,services}/case-000`.
The focused native and transport cohort passed 359 tests
(`.cache/agent-tool-output/sortfix.pTxM84`).

After separating independent validation reads from shared snapshot roots,
the isolated binary-only 11a2h run at a diagnostic 240-second limit passed
tail validation in 122.16s. Both calls to 115ch, the call to 1110h and the
call to 1144h receive pointers to the same local object. The second input
to 1110h is a scalar. This matches the four source call sites in order.
The unchanged frozen sweep still timed out with four validated functions.
See `.cache/agent-tool-output/sortfix.{Ccewnw,6pVXpJ}` and the
`sort-boot.X56x/snapshot/case-000` receipts. This does not prove a DOS
round trip. Snapshot regressions passed 77 tests. Across 614 validation
tests, the two-module HEAD control and candidate each passed 592, with the
same 22 failures (`sortfix.XveJNf` and `sortfix.eiLQNs`).

After the call-stack retention and validation fixes, the same validation
selection plus one file-routing regression passed all 615 tests. The frozen
BITNBR run again validated 1110h, 1144h, 115ch and 12e2h before timeout.
There is no main or rebuilt execution verdict. See
`.cache/agent-tool-output/sortfix.{H6h7XO,wYqtrM}` and
`.cache/agent-tool-output/sort-boot.X56x/reattach/case-000`.

### Pinned top-level MZ launch projection (2026-12-12)

For the pinned kvikdos runner (`a720efdd4f12…`), original-build receipts
now carry `kvikdos_launch.initial_registers` and `boot_sha256` for an
ordinary full-grant MZ with the harness's exact empty-tail invocation.
The proof binds the mounted EXE hash, drive, current directory, program
arguments and runner profile. It covers the default MS C invocation and
Borland's `--dpmi=off`. Unsupported layouts and possible EXEPACK rewrites
receive no projection. The static inputs are the PSP, anonymous allocation,
interrupt vectors, PSP-owned final MCB, register file and existing service
policies. The executable image is relocated from source. The unmodeled
BIOS data and DOS environment below the PSP stay outside the memory layout.

The independent entry-only loader harness agreed on all 16 register fields
and all 652,304 modeled bytes per image for SIMPLE, BITNBR, POINT and
SORTDEMO. The original BITNBR build ran successfully and its retained
runner, arguments, stream types and EXE reproduced the same boot digest.
See `.cache/agent-tool-output/sort-boot.X56x/{verify.py,recheck.py,projected/}`.
The guest snapshots are verification controls only.

In the static prefix diagnostic with explicit version and resize relations,
SIMPLE reached 0x1308 in 6.94s. Without relations it refused at 0x1296.
At the measured image base 0x1100, SORTDEMO admitted its ordinary startup
IR and reached 0x2131 in 10.10s with CS=0110 and SS:SP=06ea:13a8.
These probes use the conditional intake with independently supplied service
sites. They do not authorize undeclared service dispatch, prove a caller
chain to main or count as accepted matrix cells. The original runner's
load layout must remain distinct from the CLI's generic 0x10000 layout.

### MS C 5.1 bitfield_neighbors paired run (2026-12-12)

The frozen `bitfield_neighbors@msc51-small` case passed the whole-file
round trip with `.cache/decl-BITNBR/declared-bitnbr.json` in 231 seconds.
The suite reports `proof_discharge=conditional` and
`full_program_accepted=false`. Without the declaration, compilation and
original execution passed, but decompilation failed in 87 seconds. The
uncollected function at 0x100a2 refused its native entry (`entry_unproved`).
Both runs used `first16.json` and the existing budgets. Their reports are
under `.cache/agent-tool-output/sort-first16-bn{,-static}/`.

The separate stack tracker experiment passed 31 focused checks but caused
GCC to reject the initial field read in the declared main. The experiment
is excluded from both runs. The matrix audit passed. No new unconditional
acceptance or matrix credit follows from these runs.

A re-audit of retained first-batch results matched frozen source digests,
compiler profiles, exit expectations and budgets, then reclassified
available underlying reports with the current classifier. All sixteen cases
had a matching record. The best recorded outcomes were four conditional
passes, seven decompilation failures, three timeouts and two harness
refusals. The conditional passes cover `pointer_memory` on both compilers,
plus Microsoft C `branches_loops` and `bitfield_neighbors`. The Microsoft
C pointer case is scoped to a declared function. The other three have a
full-program inventory with conditional proofs. The matrix consistency
check passed and earned no new acceptance. See
`.cache/agent-tool-output/{coverage-first16-current-audit.json,coverage-matrix-current.log}`.

Current blockers, diagnostic gaps and closure criteria are tracked in
[known issues](known-issues.md). A passing focused test or worker report does not
close a whole-program acceptance item.

For SIMPLE, static first-visit effects for CMPSB at 0x13b5 and SCASB at
0x13be match the declared replay. With CX=148 the chained proof excludes
the JCXZ edge from 0x139a to 0x13db. The chained proof retains DI=0 and DI=9 on the two
visits to 0x13a9 and proves the prefixes to 0x13b5 and 0x13c2. With the archived declaration, the
query at 0x13e6 refuses at the INT itself (`declared_service_unproven`).
Its return effects flow around a live backedge. The static chain needs a
declared, authenticated AX=4400h response. The static catalog accepts a
`device_info` site bound to its initial handle table and the declared DOS
entry. The live-binding results above supersede the earlier diagnostic
refusal at the IOCTL. The enclosing function remains open.

Host KVM rerun (2026-12-04): both `bitfield_neighbors@msc51-small` and
`array_pointer_writes@bc31-small` reproduced their full-program conditional
verdict and byte-identical `*.dec.txt` after the lowering split. The original
and rebuilt programs exited 255 in each case. Receipts are under
`.cache/sweep-1204-host-kvm/`. First-batch acceptance remains 0/16.
On the undeclared SIMPLE image the raw boot proof to the call of main now has
a focused 5.78-second reproducer. It refuses the first DOS interrupt at
`0x10196` with `DECLARED_SERVICE_UNPROVEN` (U1 in known issues).

The compiler harness now maps declared-image addresses from the authenticated
MZ boot used by the decompiler. This also covers a declaration with no
function captures. An entry inconsistent with that boot makes the mapping
unavailable. Both retained host runs reproduce their original decompiler
image base of 0x1f50. This is the declared environment's coordinate system;
fresh kvikdos top-level MZ launch loads SIMPLE at 0x1100. The undeclared
analysis still needs a separate binding to that launcher.

With the pinned kvikdos launch environment and declared version and resize
services, the static SIMPLE prefix now reaches the near call at 0x1308.
The resize at 0x12f0 consumes ES=0100, BX=107b and records the free header
at 0x117b0, the marker at 0xff0 and the size at 0xff3. Extending the prefix
to 0x1321 refuses the call at 0x1308 (target 0x1346) with
`call_boundary_unproven`. This remains conditional on the declared environment.
The pending callee proof at 0x1346 includes an error path through 0x1338.
The declared guest instead reads the zero MZ initializer at 017b:00f4 and
takes JCXZ at 0x136a. With version and vector services declared at their
callee sites, the independently checked CALL entry now proves that branch
statically and reaches the back edge at 0x13c2. For the chained terminal prefix at 0x13e6, a fresh native-import request
now spends 1,910 units on the callee block selection (previously 3,783).
The callee returns a single detached copy of the selected rows.
The enclosing proof to main still stops at 0x1308.

The static SIMPLE reproducer also imports successfully at the kvikdos base.
At entry 0110:0194 the prefix reaches the interrupt at linear 0x1296;
the proof to the call at 0x1321 stops at that interrupt with
`declared_service_unproven`. The compiler harness now checks the pinned
kvikdos executable again at guest launch. New original-build checkpoints
include `kvikdos_launch` for completed pinned invocations, with the actual
command and SHA-256 hashes of the runner and mounted guest image. The
`standard_stream_types` array records POSIX file types for descriptors
0, 1 and 2. The runner inherits a duplicate of the measured stdin open
file description. An unavailable input binding is null; subprocess output
capture supplies a pipe for each of stdout and stderr. This matters at
the CRT's initial DOS AX=4400 query, where the pinned implementation
distinguishes character devices from pipes. A guest
hash inconsistent with the retained EXE prevents publication of the checkpoint.
Earlier host receipts predate this field. The launch record by itself
does not authenticate the CPU state or interrupt handler at a callsite.

Concrete replay now supports the PSP-owned kvikdos split-tail allocator
through the public dosunit manifest. On SIMPLE the captured launch,
declared device responses and MSC linker code range gave 973 executed
instructions and exit 255. For MSC BITNBR the original and rebuild each
also returned 255; the comparator retained `incomplete` because their
captured boot environments differ. On BC31 POINT the linker CODE segment
contains a word written at CS:02be during startup. Using the independently
recorded instruction fetch ranges as a diagnostic code boundary takes both
images through resize to BIOS INT 1Ah/AH=00h (0110:0122), a clock service
outside the replay contract. Neither diagnostic supplies static acceptance.
Logs: `.cache/agent-tool-output/u1-preentry/{msc-range-replay,pair-replay,fetched-pair-replay}.log`.

Checkpoint (2026-12-03): three first-batch round trips pass with conditional
proof on the declared lane — `branches_loops@msc51-small`,
`bitfield_neighbors@msc51-small` and, new, `array_pointer_writes@bc31-small`
(`outcome=passed`, `coverage_scope=full_program`, `proof_discharge=conditional`;
`full_program_accepted` stays false until the accepted lane can authenticate a C
startup). The bc31 sample is the first Borland-built file at whole-file scope
(`.cache/sweep-1203s/apw-bc31/case-000`, 176 s on a quiet host, rebuilt exit 255 =
original). Closing it took two lowering defects around angr's native stack
anchors, one masked by the other: the reuse decision read a one-byte anchor's
entry-SP offset as a machine-BP displacement through the identity fallback (every
push store landed two bytes high), and a storage promoted over an anchor was
shrunk back to `char` by the variable-manager replay. Two harness provenance
readers then kept the scope at `declared_function` although the round trip passed:
Borland builds have no `COD` listing, and Turbo Link's `idle` flag column dropped
every program function from the map labels. All fixed with red/green tests; the
anchor record reaches only the storage-identity query behind the reuse decision,
because inside the general coordinate query it shifted the known-offset set the
stack-carrier delta inference is calibrated to, and canonicalizing the matcher's
displacement rerouted msc51 byte accesses: both broke `bitfield_neighbors@msc51-small`
(regressions that its rerun caught and that were closed before the commit). The
earlier chain of owner fixes for main `0x22aa` (byte-frame CMP lifter,
condition-storage validator, low-byte push-source composition, frame-object
extent, interior addresses as member addresses) and the harness `MK_FP` header
defect are recorded in known-issues under the 2026-12-03 headings. Open from this
sample: the validator accepts a mis-targeted store whose bytes are dead, and the
accepted lane (U1–U4) still cannot authenticate a C startup.

Latest checkpoint (2026-11-27): **branches_loops@msc51-small round trip passed with
conditional proof** — `outcome=passed`, `coverage_scope=full_program`,
`proof_discharge=conditional` (acceptance still requires unconditional proof, so
`full_program_accepted` stays false). The original runs with exit 255; the decompiled
set (main, classify, sum_to, switch_fold) is recompiled and the rebuilt program runs
with exit 255. Receipts: `.cache/sw-bl-decl8/case-000/coverage-result.json` (199 s),
`.cache/sw-bl-decl8/case-000/report.json`. The entry premise comes from live captures
(`tools/compiler_toolchain/declared_entry_capture.py`); functions with an indirect
jump (switch_fold) need their own declared entry, otherwise the near-call entry
pipeline refuses `entry_unproved`. main and two callees are `conditional` (≈16–73 s
each), sum_to is unconditional `ok`. Eight defects that each masked the next were
fixed to reach this; they are listed in known-issues under the 2026-11-23/27 headings
(def-use walk of multi-statement expressions, readiness fingerprint scheme, CLI
argument replay outside the call-context protocol, validation stricter than the
runtime-SP ownership gate, callee-saved spill prune dropping live SP bookkeeping,
call contexts named differently on the two compared sides, call arguments resolving
from carriers to values). The emitted main is still ugly (a leftover push-di byte
store, `inertia_ebp` prologue arithmetic, an unused `si`).

Latest work (2026-11-17): CMP16 function splitting, returning-SP proof repair,
and an audit of whole-program acceptance. Earlier dated status sections below
are historical checkpoints.

Latest checkpoint (2026-11-18): POINT's original startup calls user main
at image offset `0x10d`. DOSBox entry controls establish that the original
reaches it and all five source-defined helpers. The old helper-only rebuild
still produces the same exit code and empty stdout as the original. Its fixed
return demonstrates why the previous receipt cannot establish application scope.
The scope-verdict suite passed 49 tests. Whole-program acceptance remains
**0/118**. Evidence is in `.cache/devin-r182/POINT-parent-evidence.md`.
POINT initial state and all six function entries have also been captured with
the user's kvikdos at /home/xor/kvikdos/kvikdos. The recorded return addresses
and relocated code bytes match the original.

The latest isolated run on those frozen POINT bytes crossed AST publication
with canonical `IRAddress` encoding and reached the final-emission guard
for an `ss << 4` expression. The encoding repair is now installed through a
scoped native rebuild. Both new regressions failed with the previous module,
and all 46 structured AST tests passed on ordinary import after activation.
Full POINT recompile and differential execution remain open. Evidence is in
`.cache/devin-r188/point-structuring/HANDOFF.md` and
`.cache/devin-r199/ast-native/activation.json`.

The fresh standard `array_pointer_writes@msc51-small` round trip rebuilt the
exact frozen original and verified its native exit. The five helpers produced
conditional results. Genuine main `0x120d` timed out during decompilation after
127.52 seconds, and the case ended `decompile_failed` after 470.74 seconds.
The current native build therefore has no full POINT candidate rebuild.
See `.cache/devin-r200/point-fresh/case-000/coverage-result.json`.

Case receipts now retain separate recovery fields for the acceptance reason,
the outer timeout flag, and the number of timed-out functions. The actual
POINT report projects `tail_validation_failed`, outer timeout false, and one
timed-out function. SIMPLE projects `timeout`, outer timeout true, and zero
recorded function timeouts. The retained replay of both reports is
`.cache/devin-r201/recovery-diagnostics.json`; all 128 compiler coverage
result, scope, and matrix tests passed.

Use `tools.dev.repro_near_call_stack_effect` for the POINT fix loop. On the
frozen executable the two caller sites reproduced `external_effect` in
9.30 seconds wall time. Following the retained call dependency to `0x1116`
→ `0x165c` reproduced `boundary_missing` in 4.39 seconds. The wrong-target
control returned `call_target_unproven`, and the one-second probe deadline
returned exit 124 with typed status `timeout`. Receipts are under
`.cache/devin-r202/point-final-*.json` and `.cache/devin-r202/point-inner-proof.json`.

An independent source-mode replay of the frozen POINT stack-probe candidate
changed both `0x1110` call effects from `external_effect` to a proved return
SP transfer of 2. Baseline and candidate took 8.55 and 8.94 seconds wall.
The wrong-target and wrong-continuation controls still report
`call_target_unproven`, and nine focused stack-effect contract tests passed
in 17.17 seconds wall. A separate 28.98-second replay of the caller
coordinates proves net SP delta zero at both calls and isolates the next
refusal to `argument_region_ambiguous`. The candidate is a private snapshot
pending source review and the caller argument proof. Receipts are under
`.cache/devin-r203/point-short-*.json` and
`.cache/devin-r203/point-caller-position.json`.

The native argument-window matcher now accepts the actual interleaved `MOV`
and `LEA` heads when they write only a non-frame word register and all heads
form a contiguous native span. It verifies every recorded PUSH and its
width. A four-variant focused fixture ran red in 12.60 seconds wall on the
old module. The rebuilt Cython 3.3.1 extension passed all 18 coordinate tests
on ordinary import in 19.70 seconds wall, including SP writes and a memory
store as refusal controls. The real POINT combined probe loaded this native
fix and the private callee SP candidate together. In 40.49 seconds wall it
proved the argument region and zero net SP delta at `0x1224` and `0x12cb`;
the next refusal is `unknown_position`. See
`.cache/devin-r204/point-ordered-combined-coordinates.json` and
`.cache/devin-r204/coordinates-native/activation.json`.

The POINT prologue call `0x1213 → 0x165c` is the earliest loss of a known
SP position. Kvikdos measured a 20-byte allocation with BP preserved at the
real invocation. Inputs exercising the borrow and below-limit guards both
exit before the continuation with `R6000 stack overflow`. A private candidate
propagated positions to both downstream calls in 43.36 seconds. A returning
failure-tail control that clobbers BP exposed a false allocation in that
candidate and in the installed alias fallback.

The alias consumer now requires an authenticated call transfer before
publishing a stack position. Two machine-code regression controls showed a
false −18 after-offset in the previous native extension in 14.10 seconds.
Both return `UNPROVEN_EFFECT` with the rebuilt Cython 3.3.1 extension.
The 39 focused tests passed on the installed native build in 16.72 seconds.
The original POINT call returns `unproven_effect` in 34.23 seconds in the
focused run. The later private snapshot still allows the returning failure-tail
control. Both original guards reach `0x166d → 0x14b7`. The failure tail
contains an indirect call at `0x14c2` through `DS:0x46`. POINT still requires
a proved invocation guard or proof of the returning effect and of termination
on failure. Evidence is under `.cache/devin-r205/`.

Four Kvikdos controls isolate the indirect call on the failure path. At
`0x14c2`, both guards read the live near target `CS:0x04a1` from `DS:0x46`.
The real target ends in exit 255. A near RET control reaches a failure-only
continuation marker and ends in 101, with the error message preserved in all
cases. All four runs took 0.31 seconds. A decoded `SS:0x46` write at
`0x14b0` makes segmented reaching storage an explicit target-proof obligation.

The installed stack-transfer proof also refuses the two previous direct calls
on the failure tail. The 9.36-second diagnostic isolates the missing nested
transfer at `0x163d` and the leaf effect at `0x18db`, a native `INT 21h/AH=40h`
represented as a synthetic CALL. Replays and structured receipts are under
`.cache/devin-r206/`. The proved-success guard route can avoid all of these
failure-path obligations for this specific invocation.

The success-guard route first needs a startup bound over admitted process
inputs. The MZ boot SP is `0x800` and native `0x1433` adds `0x1de`.
Kvikdos measured zero SP change across the first two returning startup calls.
The third call, `0x1490 → 0x1694`, consumes 18 bytes without arguments and 32
with `ABCD EFGH`. The native subtraction is at `0x1760` in startup argument
allocation. `SS:0xec` stayed 736 in both runs. Receipts are
`.cache/devin-r206/startup-sp/receipt.json` and
`.cache/devin-r206/startup-sp-arguments/receipt.json`. The installed proof
currently refuses the startup transfers at `0x1488`, `0x148d`, and `0x1490`
with `ir_unavailable`, `external_effect`, and `boundary_missing`.

The POINT guard candidate also needs proof that the threshold word reaches
the invocation. Native writes over the same two bytes and partial overlap
from one byte below both escaped the initial check, because native STORE
keeps its typed address in the operand and has an empty destination field.
The private repair uses classified scalar effects and complete SS intervals.
Five machine-code cases pass in 11.94 seconds. The real prologue prefix
preserves its threshold in the explicit entry domain and refuses a stack
alias in 17.34 seconds. Receipts and patch are under `.cache/devin-r207/`.
The original-byte derivation of startup and threshold assumptions remains
an independent obligation.

At SIMPLE `0x2059`, the installed target proof refuses
`selector_window_unproved`. A frozen candidate binds `0x1f60` on the same
machine window and refuses a changed displacement paired with the stale
lift. Cython 3.3.1 initially rejected closures in two private `ccall`
helpers. An isolated build with those two private decorators removed passes
the same real positive and negative controls in 45.31 seconds and all 19
direct-call semantics tests. A changed caller entry refuses in 6.93 seconds
on a fresh project. The positive followed by a mutation of the same cached
project hit the 54-second diagnostic deadline. Warm provenance remains open.
Four original sites still lack proof, and selector proof cost remains open. See
`.cache/devin-r206/simple-site-native-candidate.json`.

Fresh POINT runtime controls distinguish the memory and branch obligations.
The six missing branch surfaces consume 16-bit comparisons at `SS:BP-18`,
`SS:BP-16`, and `SS:BP-14`. Inverting each Jcc on its own changes the
original's exit from 255 to 8 or 9 under Kvikdos. Independent RAM and register
captures before and after calls `0x1224` and `0x12cb` show the same callee
writing eight bytes at `SS:BP-12` and six at `SS:BP-11`, respectively, within
the captured 12-byte window. These observations are for the executed startup
context, where the captures show `DS=SS`. Use the byte-backed call argument
and memory-effect proof to transport this evidence before final lowering.
Receipts are `.cache/devin-r200/point-polarity/receipt.json` and
`.cache/devin-r200/point-call-writes/write-windows.json`.
Changing either pointer LEA displacement by one byte independently changes
the original Kvikdos exit from 255 to 5. Both exact coordinate controls are
in `.cache/devin-r201/point-pointer-controls/receipt.json`.

The FPTR selector-window and entry-binding candidates remain private. The
existing selector API requires invariance across the complete legal fetch
window. With identical source-mode loading, all 44 selector tests passed on
production and 18 failed with the narrower candidate, including 17 symbolic
controls. The entry candidate also changes an ambiguous incoming-call control
from `refused` to `conditional` by selecting a row. A conditional new route
needs independently bound selector and caller premises before promotion.
Review logs are under `.cache/agent-tool-output/r200-*source.log` and
`.cache/agent-tool-output/r200-selector-overlay-tests.log`.

All 16 frozen starter originals have also been matched to existing
build reports and replayed in kvikdos. Their exit and expected output
contracts hold. Hashes and raw streams are retained at
.cache/devin-r191/frozen-originals/runtime-verified.json for future
rebuilt comparisons.
The current Ruff gate result and remaining semantic blockers are recorded in
[known issues](known-issues.md).

**The previous 2/16 whole-program starter count is withdrawn pending scope
verification; 0/118 matrix cells accepted.** A fresh audit found that POINT's
successful receipt selected only `fill_bytes` (`sub_1f60`), then discarded its
result and returned a fixed 255 from the generated harness. That is a declared
function experiment, not a complete application round trip.

The saved SIMPLE/DSIMP01 pair has now passed an independent Kvikdos scope
audit. The original matches the frozen `branches_loops@msc51-small` binary.
From native startup, entry probes reached its four program bodies and the four
corresponding rebuilt bodies plus the rebuilt startup wrapper. Changing each
verified main body's return to `7` and `29` produced the corresponding
process exits on both sides. The untouched pair returned `255` with empty
stdout. The raw receipt is `.cache/devin-r196/simple-scope/receipt.json`.
This establishes the saved pair's scope. The fresh run reproduced the exact
original, passed its native execution, and hit the 480-second outer budget
before publishing a result for `main` at `0x204a`. Three helper results were
published. Fresh rebuild and runtime comparison remain open. The failure
receipt is `.cache/devin-r196/simple-fresh/report.json`.

An isolated clean-worker profile of the same SIMPLE `main` reproduced the
120-second per-function timeout during x86-16 function recovery. The profiler
recorded 4,405 PyVEX instruction lifts (30.56 s cumulative), 1,456 lift preambles
(5.07 s), and 2.53 million deep-copy calls (9.92 s cumulative). Recomputing the
declared program boot consumed 0.63 s over 65 calls. Use these instrumented
measurements to rank recovery costs. The raw profile is
`.cache/devin-r198/simple-main/worker.prof` and the ordinary focused deadline
run is recorded in `.cache/agent-tool-output/r197-simple-main-profile-actual.log`.
The five unknown-callee warnings in the same main have a common typed cause.
The native direct-call proof identifies the decoded targets but refuses each
with `SELECTOR_WINDOW_UNPROVED`. The focused CFG consequently records unresolved
extern target `0x100014`. The typed proof and CFG receipts are retained in
`.cache/devin-r198/simple-call-evidence.json` and
`.cache/devin-r198/simple-cfg-calls.json`.

The plain-char probe resolves the undecided compiler-fact cell. Both
`msc51-small` and `bc31-small` produced 8-bit signed plain `char`. Their
headers reported `CHAR_MIN` as `-127` and `-128`, respectively. Both accepted
the matching compile-time assertion and rejected the contradictory assertion
at its array bound. The matrix records these observations and the executable
hashes. This admits the probe obligation while preserving the runtime
round-trip denominator. Raw evidence is in
`.cache/devin-r196/char-probes/receipt.json`.

CMP16 remains unaccepted. A separate diagnostic source splits its original
565-byte main into eight groups and a 191-byte main. The compiled DOS program
matches the original's exit/stdout, including under kvikdos. The first ordinary
120-second decompiler run still failed semantic validation with missing
call-stack inputs. Non-leaf returning-SP composition and its refusal controls
are under verification; splitting has not established a faster accepted round
trip. The frozen original remains required. Current evidence is retained under
`.cache/devin-r86/cmp16-split/`, `.cache/devin-r88/cmp16-split-decompile/`, and
`.cache/devin-r90/`.
The latest ordinary seed-0 split-main probe took 136.12 seconds, exited 3
with a decompilation timeout, and collected no tail-validation result.
All `inertia/` Python/native artifact hashes were stable across the run
(`.cache/devin-r90/parent-main120/receipt.json`). This is failed acceptance,
not a verified performance improvement.

The complete
MS C5.1/Borland3.1 corpus and final Watcom11.0b phase below remain required.
Original-only builds, generated diagnostic C and passing unit tests do not
complete a round trip. Do not run SORTDEMO for this plan.

Each completed change must increase the number of genuinely decompiled
functions on the fixed corpus. Record before/after function identities and
validation outcomes on the same inputs. Unit tests, lower work counts, fewer
refusals and generated diagnostic C are intermediate evidence, not delivery.
Keep a coherent repair open until it produces that increase; do not substitute
an optimization-only milestone for the required decompiler result.

### Verified checkpoint (2026-11-17)

The earlier **2/16 starter** claim from this checkpoint was subsequently
withdrawn by the whole-program scope audit above. **0/118 matrix cells**
remain accepted; the complete MS C5.1/Borland3.1 corpus and final Watcom
phase remain required. The component checks below do not restore the
withdrawn whole-program count.

The native census-fact authority now pins actual class descriptors instead of
fresh Cython method wrappers. Parent independently verified stable producer
identities, a current ownership receipt, and **27/27** focused native tests.
This restores a required reuse precondition; its performance contribution is
not isolated. The original-budget ordinary CMP16 attempt still failed:
main `status=timeout`, elapsed **127.508s**, whole case **345.84s**, exit 1.
Six helper functions emitted conditional C. The separate coherent-overlay
attempt with the original 120-second budget also timed out. Censored timeouts do not locate the
dominant phase or prove equal performance between the two artifact sets.
Evidence: `.cache/devin-r86/cmp120-post-fact-fix/` and
`.cache/agent-tool-output/r86-default-budget-parent-review.log`.

The user-requested decomposition is retained as a diagnostic copy:
`.cache/devin-r86/cmp16-split/compare16_split.c`. Original main's authenticated
range is **565 bytes**, not 565 source lines. Eight extracted check groups
retain all 16 conditions, 21 original calls, evaluation order, short-circuit
expressions and failure codes; parent independently checked the source AST.
MS C5.1 small-model compilation and DOSBox execution reproduce exit 255 and
empty stdout. COD bounds give main **191 bytes**, groups **73–107 bytes**.
No decompiler speedup or starter acceptance is claimed; the original frozen
565-byte witness remains mandatory. The unchanged helper source does not imply
identical linked executable bytes: call relocation operands differ.

Seven current-source native owners have been activated at ordinary adjacent
import paths, replacing the need for their diagnostic loader overrides.
Parent independently checked current source/artifact pins and normal imports.
The scoped cohort of 372 tests changed **102 failed/270 passed** to
**100 failed/272 passed**, including four newly exposed condition-transfer
failures requiring review. Full gates remain red. Rollback review found that
the condition-transfer manifest referenced the live artifact instead of the
correctly retained original backup. Parent corrected the manifest path and
independently verified all seven original backups, ordinary native imports,
current source/artifact pins, and the census ownership receipt.
Evidence: `.cache/devin-r86/native-activation/activation-manifest.json` and
`.cache/agent-tool-output/r86-parent-activated-native-final.log`.

### Current state (2026-11-16, sixty-seventh pass — SECOND STARTER
CLOSED: branches_loops@msc51-small = PASSED, 2/16): differential
execution named the diverging head — original SIMPLE.C says
switch_fold(2)=22 while the rebuilt DSIMP01.C arm read `if (ax)
return 10` (case 0's body on the WRONG polarity; COD ground truth at
0x2022: `or ax,ax; jne → next test; ZF set → return 10`). Per-pass
CIfElse probes (file-append; fork pipes stderr) bisected the
corruption to `_condition_evidence_transfer_8616` →
`_rewrite_decoded_jcc_conditions_8616`'s NESTED walk, which replaced
the guard's leaf CONSTANTS (the 0x40 ZF mask and the ITE's 0/1
Boolean-encoding arms, all carrying the branch tags) with the decoded
truthy operand view — collapsing `ITE(Not(flags&64),0,1)` (true ⟺
ax==0) into `ITE((flags&ax)==ax, ax, ax)` ≡ `ax != 0`. Three owner
fixes: (1) nested `CConstant`s are data, never decoded-guard hosts
(jcc nested walk refuses them); (2) the whole-CITE rewrite was
blocked because the ZF lane `!x && !x` tripped
`requires_composite_condition_ownership_8616` — an idempotent
DESCENDANT lane has one effective predicate (root-level `x||x` still
refused; pinned by `[compound]`); (3) a re-materialized
`CmpEQ(x,0)` (the canonicalized inverse) must invert the decoded
`CmpNE(x,0)` truthy guard (`_cond_is_inverted_zero_equality_8616`).
Emitted arm is now `if (!ax) return 10;`; direct run rc=5
conditional. Suite 22 then BEHAVIOR-MATCHED (255==255) but the
per-function census refused: premises 3/4 — sum_to validated
UNCONDITIONALLY so no premise record existed; the composition now
emits an authenticated `unconditional` census record per OK head
(status+address+image/base+payload sha; 64-hex pinned) and the
composition contract test pins 7/7 coverage. LESSON: tools/ has
compiled shadows too — the stale
`conditional_case_composition.cpython-315…so` silently masked the
.py fix for two suite runs; check tool .so mtypes before rerunning.
Suite 24 = **passed** (re-verified by suite 25; POINT control
`.cache/point-suite-r73` passed after every edit). Battery: jcc
100/100 interpreted, existing-loop-exits 24/24 (compound contract
restored), composition 44/44; remaining focus failures are the
documented pre-existing compiled-monkeypatch family (r63/r64 logs).
Acceptance: **2/16 and 0/118**. Diff:
`.cache/switchfold-polarity-20261116.patch`.

### Current state (2026-11-16, sixty-sixth pass — FULL PIPELINE
REACHED; branches_loops = BEHAVIOR_FAILED exit 5 vs 255): the flaky
composition root is named and fixed — the ok-head (sum_to) came from
the serial clean-worker lane whose transport LEGITIMATELY carries no
scalar receipt (documented: clean-worker records hold no prototype
authority), so `_unconditional_source_bound` refused; the receipt
existed only when the head happened to run on the direct lane (suite
fourteen). Fix: FULL_SWEEP-origin unconditional heads may satisfy the
bound by the attempt's own authenticated payload digests (validated ==
gcc-checked == payload sha; the contract already pins image/base). The
reconciliation locator rewritten conservative (AST decides WHICH names
defer; a structural single-prototype-line match removes exactly one
line; zero/multiple candidates leaves the text untouched; Decl
iteration fixed after a TypeError). Suite twenty-one verdict:
decompile OK → conditional rebuild → MS C COMPILED and LINKED →
rebuilt EXE RAN → **BEHAVIOR_FAILED: exit 5 vs original 255**
(stdout equal). The zero-arg entry wrapper (`return (int)sub_204a();`)
faithfully returns the recovered main's value; 5 means one of main's
checks FAILED in the rebuilt program — per the recovered C, the
final else returns 5 when the switch_fold result check fails
(`stack_sp_m6_2 != 22`), so switch_fold's (or a callee's) recovered
semantics differ under execution. NEXT: differential-execute heads
(the rebuilt sub_1fee vs original bytes for input 2 → expect 22) to
name the diverging head; that head's tail validation passed
structurally, so the divergence is a genuine semantic gap to root.
POINT suite re-PASSED after every edit (exit 0, verify13).
Acceptance: **1/16 and 0/118**. Diff:
`.cache/composition-receipt-and-locator-20261116.patch`.

### Current state (2026-11-16, sixty-fifth pass — C2086
defeated; composition flakiness named): the cross-head declaration
reconciliation shipped at the conditional-rebuild owner
(`_reconcile_cross_head_declarations_8616`: non-defining
declarations naming a symbol DEFINED by another joined payload are
dropped — the definition is the authority; a material count or
value/pointer-class conflict raises an evidence error instead of a
text patch; parse coordinates are mapped back through the filtered
stream line-by-line). Suite fifteen/sixteen: the C2086 redefinition
is GONE (decls now match definitions) — but the runs exposed a
DEEPER nondeterminism: `_compose_retained_sweep` returned
`function_refused` in suite sixteen/seventeen while suite fourteen
composed CONDITIONAL_READY with IDENTICALLY green head results (3
CONDITIONAL + 1 ok, inventory decoded). The refused composition
drops the case into the normal rebuild lane, which uses the worker's
portable display payload (C2054 'inline' under MS C — that error is
the SYMPTOM, not the defect). NEXT: per-head probe inside
`prepare_conditional_case_composition` (function identity / payload
integrity / `_unconditional_delivery_complete` for the ok-head)
to name which head refuses and why it varies between runs. POINT
suite re-PASSED after every edit (exit 0, verify12). Acceptance:
**1/16 and 0/118**. Diff: `.cache/cross-head-reconcile-20261116.patch`.

### Current state (2026-11-16, sixty-fourth pass — decompile
ACCEPTED; rebuild reaches MS C with ONE typed conflict left): the
bit-test fingerprint projection shipped
(`_project_masked_word_bit_test_8616` in validation_condition_identity:
word&255&1 == byte&1 on the SAME slot with EQ(0)/NE(1) polarity; every
mask/const/slot checked — sum_to DIRECT = validation PASSED exit 0);
the harness's combined-text refusal clause now respects the typed
acceptance decision (`final_output_accepted` gates the
whole-tail-failed text fallback — suite reason=None at profile level);
and the msc-dos dialect detection hardened (`extern uint8_t
inertia_memory[]` absence proves the DOS header — the portable payload
fooled the old SEG_U8+dos.h heuristic). Suite fourteen: decompile
ACCEPTED (rc 5, conditional premises, 4/4 heads green), entrypoint
BOUND (sub_204a), MS C compile reaches line 241 and fails ONE typed
conflict: main's payload carries forward declarations of its callees
with ITS inferred signatures (`unsigned short sub_1f60(unsigned short
a0)`) while each head's own body defines its own recovered signature
(`sub_1f60(short arg_4)`) → MS C C2086 redefinition. NEXT (typed, at
the conditional-case rebuild owner): reconcile cross-head callee
declarations — a payload's forward declaration that names a symbol
DEFINED by another payload must defer to the definition's recovered
signature (conflicting recovered signatures are an evidence conflict to
resolve per-head, not text-patch). POINT suite re-PASSED after every
edit (exit 0, verify11). Acceptance: **1/16 and 0/118**. Diff:
`.cache/bit-test-and-accept-20261116.patch`.

### Current state (2026-11-16, sixty-third pass — BOTH
switch_fold gates CLOSED; direct run exit 5; run-level verdict is the
LAST step): (a) probe-frame: a MEASURED `allocation_size == 0`
(`mov ax, 0` before aNchkstk — switch_fold's frame) is a no-op
probe; admitted for removal under the same occurrence/arity/return
conditions (None still refuses) → the aNchkstk call VANISHED from
the emitted C; (b) the validator's call-census now consumes the
owner's typed probe record (`_inertia_probe_consumed_callsites_8616`)
exactly as the lowering gate does. EN ROUTE a SECOND compiled
bound-method-tuple crash surfaced (gdb -g: `StructuredSimplifyRun.
_run_binary_arms_8616` `__Pyx_NewRef(0x0)`) — converted to
sequential explicit calls (11 arms; the proven family pattern).
RESULT: switch_fold 0x1fee DIRECT = exit 5 CONDITIONAL (first time);
suite eleven: ALL FOUR heads green (classify/main/switch_fold
CONDITIONAL, sum_to ok). The whole-run child still fails its OWN
final structuring validation on ONE predicate-mismatch at jcc 0x1fce
(sum_to's loop): expected `CmpEQ(And(bp-4 byte,1),0)` vs actual
`CmpNE(And(And(bp-4 word,255),1),0)` — the SAME bit-0 computation in
byte-view vs word-mask form (plus EQ(0)/NE(1) polarity); per-head
result for sum_to is ok — this is a fingerprint-normalization gap
(byte-view of a word slot + complement polarity), the next named fix.
POINT suite re-PASSED after every edit (exit 0, verify10). 
Acceptance: **1/16 and 0/118**. Diff:
`.cache/zeroprobe-and-armfixes-20261116.patch`.

### Current state (2026-11-16, sixty-second pass — 0x1fee SIGSEGV
ROOTED and fixed; branches_loops down to ONE head): the compiled
crash is the same family as the r57 apply_step conversion — gdb on a
-g build names it exactly: `_PostprocessPassRun8616.
_classify_validation_delta_8616` dereferences a garbage bound-method
pointer (`__Pyx_NewRef(0x1950)` with `arm==NULL`) from the
tuple-of-bound-methods loop over sixteen `_delta_*` arms. Converted to
sequential explicit calls (the proven r57 pattern) — SIGSEGV GONE,
0x1fee now emits honest validation refusals instead. Suite ten:
classify CONDITIONAL, sum_to ok, main CONDITIONAL — **only 0x1fee
remains**, with two precisely named gates: (a) `call_stack_input_
missing@0x1ff4` — the aNchkstk probe call SURVIVES in the emitted C
(comma-expression, not consumed by the probe-frame lowering: its
allocation classification presumably failed for switch_fold's frame),
(b) `uninitialized-read:register-carrier` (v7/v8 flags temporaries at
reg+0x24/0x1014 feeding the first if condition — flags-lane reads
without owners). POINT suite re-PASSED after the fix (exit 0,
verify9); postprocess battery 970/75 — the 75 are pre-existing
families (HEAD-stash check: codegen_parentheses 15/15 fail on HEAD
too; the rest are the known monkeypatch/inspect sets). Acceptance:
**1/16 and 0/118**. Diff: `.cache/seq-arms-sigsegv-fix-20261116.patch`.

### Current state (2026-11-16, sixty-first pass — classify
predicate FIXED; suite within ONE blocker): the equality
sign-view projection shipped
(`_project_equality_sign_views_8616` in validation_condition_identity —
a same-width signedness view changes no machine bit and no eq/ne
outcome, so the typed fingerprint now projects it exactly as the
candidate side always did; classify 0x1f60 = CONDITIONAL in-suite).
Stage budget scaled with the declared workload
(`_declared_sweep_head_count_8616`: stage deadline and child allowance
cover heads × the per-function cap — per-function limits unchanged);
per-function timeout doubled 60→120 (policy: double only). Suite nine:
classify CONDITIONAL, sum_to ok, main 0x204a CONDITIONAL (fits now) —
ONLY 0x1fee (switch_fold) crashes: clean-worker child SIGSEGV
(reproduced 2× direct; faulthandler C-trace inside
decompiler_postprocess_stage.so). DISCRIMINATOR: interpreted
postprocess_stage → NO crash (validation refusals instead:
call_stack_input_missing@0x1ff4 + uninitialized register reads — the
crash is compiled-mode-only in the postprocess stage, likely the same
compiled-defect family as the r57 thread-unsafe repr; note 0x1fee
never reached postprocess before this session's entry-proof fixes).
FILE INCIDENT r67: a bad python splice truncated
build_msc6_examples.py to 3823 lines — RESTORED (checkout + session
patch hunks via --3way + clean re-application of the head-count
scaling; import-verified). Acceptance: **1/16 and 0/118**. Diffs:
`.cache/capture-revalidate-and-scalar-ladder-20261116.patch` +
uncommitted head-count/equality edits (save next).

### Current state (2026-11-16, sixtieth pass — classify
unowned_sp DEFEATED; one predicate-mismatch left): the capture root is
proven and fixed with a new typed owner — regeneration drops the
entry-SP capture assignment (observe: cens=0 after a prepare that saw
captures=1), so the unowned-SP gate refused reads the capture owned.
Shipped: `revalidate_entry_stack_pointer_capture_8616` (owner:
entry_stack_pointer_capture) — pure observe first; if None and this
owner's retained marker (`_inertia_last_entry_capture_marker_8616`,
recorded on every successful prepare: function + ordered proof uses)
matches the current function and source, ONE re-publication through
the same prepare contract; never a new proof. The SP gate now uses it.
ALSO shipped: scalar-return ladder stamping (multi-arm wide chain
refuses scalar bodies — every arm's condition exactly matches its
proven fact, so the arms get the cfg-materialized identity exactly as
the wide chain would stamp). EVIDENCE: classify went 3×
missing-surface → 1× `predicate-mismatch:jcc=0x1f7e:expected=CmpEQ(
SemanticCast(signed->unsigned))…` — an honest semantic mismatch
(signedness of the comparison), the true remaining defect for
classify. POINT suite re-PASSED (exit 0, verify7); battery 100/1 (the
1 = the proven compiled-monkeypatch probe-replay test). Suite-level
branches_loops still needs main's stage budget (load) AND classify's
predicate-mismatch. Acceptance: **1/16 and 0/118**. Diff:
`.cache/capture-revalidate-and-scalar-ladder-20261116.patch`.

### Current state (2026-11-16, fifty-ninth pass — the shared
call-return branch family DEFEATED; SIMPLE main emits conditional C):
root cause of the family (shared with CMP16): the semantic-call arm of
the condition materializer short-circuits BEFORE the arm matchers,
counted conditions as materialized in ITS stats, and (crucially)
else-if ladders arrive as ONE CIfElse with several condition_and_nodes
— the arm stamped identity on NONE of them, so the evidence closure saw
materialized_keys=∅. Shipped (evidence-based): `_semantic_arm_stamp_fact_8616`
(exact key match, else unique producer_insn census match, else refuse)
plus stamping of EVERY ladder arm (marker + ins/vex from the matched
fact). Second gate cleared: `stack_sp_[mp]<hex>_<size>` is the typed
display-name convention for a RESOLVED bp-relative local — the
final-emission placeholder regex now exempts it (raw `stack_…`
placeholders still refuse). RESULT: SIMPLE main 0x204a DIRECT run =
exit 5 conditional (`simple-final17.log`) — the first branches_loops
emission ever. POINT suite re-PASSED after every edit (exit 0,
`.cache/point-suite-verify6`). Battery note: tests/validation/
test_x86_16_structuring_pass_validation.py shows 28 failures —
PROVEN PRE-EXISTING by full-HEAD .so rebuilds of all three touched
modules (28 failed identically). Suite-level branches_loops still
blocked by: (a) main's 120s stage budget under load (direct run needs
~90–240s; host load), (b) classify 0x1f60 unowned_sp (non-first-entry
capture chain). Acceptance: **1/16 and 0/118**. Diff:
`.cache/branch-surface-fixes-20261116.patch`.

### Current state (2026-11-15, fifty-eighth pass — refresh
refusal DEFEATED; SIMPLE main's remaining gates = the shared
call-return branch-condition family): the dead-slot acceptance landed
(`_render_refresh_lost_slot_has_no_live_reads_8616` in
cli_decompilation — a text-level conservation check inside the
preservation gate's own class: when the lost slot's variable has NO
read occurrence in the candidate, the dropped write fed no live value
— the outgoing push-argument store absorbed by its materialized call
argument; ANY remaining read keeps the refusal). Direct proof
(`simple-fix12.log`): the render-refresh refusal is GONE (0
occurrences) and the regenerated tree is now KEPT. Simple main's
remaining refusals: (1) `branch-condition:missing-surface` ×4 at jcc
0x209f/0x20ae/0x20bd/0x20cc — the emitted tree keeps the four
call-comparison branches but without condition surfaces: this is the
KNOWN shared call-return else-arm CFG family (memory:
"successor map drops branch-local edges; single-branch matcher never
runs") — same defect as CMP16 word_comparisons, so fixing it advances
TWO starters; (2) `leaked unresolved stack locals into final C`
(final_emission_semantics). POINT suite re-PASSED after all edits
(exit 0, `.cache/point-suite-verify3`); battery 74/10 with all 10
proven pre-existing (7 cli_core-inspect family interpreted-verified +
3 compiled-monkeypatch trio identical to r63). Acceptance: **1/16 and
0/118**. Diff: `.cache/dead-slot-acceptance-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-seventh pass —
lost-slot mechanism fully named; one owner record left to wire): the
refusal anatomy is now complete. The render-refresh gate
(`_render_refresh_preservation_evidence_8616`) compares TEXT-level
slot-write counts; the regenerated tree legitimately drops the dead
push-argument store (`local_6 = 7` at bp-0x8) once the call's argument
is materialized (`sub_1f60(7)`), and acceptance requires the slot in
`_direct_stack_materialization_evidence_offsets_8616`. Shipped this
pass (evidence-based, no guessing): the callsite materializer records
slot tokens (`_inertia_callsite_pruned_stack_write_tokens_8616`) on
every outgoing-placeholder drop path AND on backtracked argument-source
stores even when the prune is disabled by the regen replay
(`_record_pruned_stack_write_tokens_for_indices_8616`); the refresh
gate now consumes those tokens as evidence offsets
(`_PRUNED_SLOT_TOKEN_RE_8616` in cli_decompilation). REMAINING WIRE:
for SIMPLE main the argument store is not reached by those paths —
the materializer's per-callsite summary HAS `push_arg_sources`
(callsite_summary.py) but the SP→bp slot math that the stack lowering
used to create `local_6` (bp-0x8) is not projected into tokens; next
probe: derive the push-slot bp offset from the summary's SP
coordinates at the `_materialize` call site (where
`has_push_arg_evidence` is decided) or record at the stack-lowering
owner when it lowers a push whose callsite later materializes.
Battery 90/3 (all three proven pre-existing compiled-monkeypatch —
module interpreted: 70/70). POINT suite RE-PASSED after all edits
(exit 0, `.cache/point-suite-verify2`). Host root FS hit 99%
(unrelated /tmp content, 12G); build staging moved to
`.cache/build-staging`. Acceptance: **1/16 and 0/118**. Diff:
`.cache/refresh-token-evidence-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-sixth pass — IR gap
was a phantom; main's REAL gate = structuring collapse):
instrumented probes (per-stage evidence recording + scoped-entry type;
probes since stripped) proved the FULL evidence chain DOES record for
main 0x204a under the 4-entry declaration — IR (scoped_call_semantic
pipeline, ×3), Alias (×2), Widening, Types, Structuring, Rewrite (×2)
— the earlier "Alias/IR unknown_refuse" was a stale-load artifact of
the pre-recovery build. The current direct refusal (exit 4) is at the
FINAL gates and reveals the real defect: **structuring collapses for
main** — the emitted C is a flat statement dump with NO loops and raw
comparisons (`if (sub_1f60(0xfffc) == 0xffff)`), preceded by
`render refresh replay refused for 0x204a
tag=regen-cfunc-text-after-call-arg-materialization
decision=restore_stack_write_effects lost_stack_slots=('bp-0x8',)` —
the render-refresh regen replay refuses over a lost stack slot, the
fallback restores the pre-structuring tree, and four branch-condition
surfaces (jcc 0x209f/0x20ae/0x20bd/0x20cc — four typed conditions of
main's loops) end up unclaimed (loop pass processes ZERO loops because
the final tree HAS no loop nodes). Next root: the regen-replay refusal
path (`lost_stack_slots bp-0x8` — a stack slot the call-argument
materialization consumed but the regen tree cannot reproduce; likely
the same family as the `stack_sp_m6_2`/`[bp+0x0]` slot confusion
visible in the dump). classify unowned_sp still open (non-first-entry
capture). POINT re-verified after probe strip: direct exit 5
conditional (host load now 1.2). Acceptance: **1/16 and 0/118**.

### Current concrete blocker (2026-11-15, fifty-fifth pass — profile
truth + refuted memo; SIMPLE main's real gate = Alias IR-evidence):
**measurement truth first**: the cProfile hook in the fork child
(`.cache/child-cprofile-hook-20261115.patch`, env
INERTIA_CHILD_CPROFILE=path) shows SIMPLE main 0x204a really takes
~51s of child compute (cProfile inflates ~3×; the old 62s-timeout and
148s span numbers were load/profile artifacts — clean direct run is 47s
and fits the 60s stage budget on an idle host; host load 3.5 inflates
everything ~2×). Profile split: ~26s = 46 full canonical_source_graph
re-encodings (digest machinery across 14 caller sites) + ~8.4s pyvex.
**Door-2 experiment REFUTED by measurement**: a per-object weak digest
memo made the run WORSE (timeout at 150/300s) — reverted entirely; the
repository freshness controls stay the guard. INCIDENT+RECOVERY: a
`git checkout` of function_readiness_contracts.py during the revert
wiped the round-52 identity edits — restored from the saved patch hunk
(`/tmp/frc-restore.patch` logic; `_SOURCE_IDENTITY_CACHE_8616` back),
.so rebuilt, POINT direct run verified exit 5 conditional (tree
semantically intact); the one suite-level POINT failure observed was
load-induced timeout at 65s (host load 3.5). **SIMPLE main's REAL
remaining gate** (unmasked now the timeout was an artifact):
`Alias consumption refused: IR evidence is unknown_refuse
(layer=structing_lowering; blocking_stage=IR)` — the IR stage evidence
never publishes for main in the multi-entry declared lane (classify
passes this stage; POINT's single-entry lane did too after the
IR-evidence wiring). Next: probe why the IR evidence publication
(source-owner/semantic-pipeline path) skips main 0x204a under the
4-entry declaration; then classify's unowned_sp (capture chain for
non-first entries); re-run both suites on an idle host. Acceptance:
**1/16 and 0/118**.

### Current decisions + state (2026-11-15, fifty-fourth pass):
**OWNER DECISION RECEIVED: Door 2 (traversal-boundary merge)** for the
SIMPLE/CMP16 selector cost — merge the 4–6 selector graph walks into one
(owner selected it over digest-comparisons; the selection is the
maintainer sign-off). Implementation target: the declared-selector walk
owners in `inertia/ir/declared_selector_*.py` (CONTINUE.md baseline:
"four actual graph walks replace six" — merge to fewer).
Multi-entry declarations LANDED: per-callee single-stop INT3 captures
executed (classify@0x10 ret 0x10c, sum_to@0x54 ret 0x119,
switch_fold@0x9e ret 0x126 — E8-verified, prologues restored; recipe:
one gdb session per callee, loader stop → patch callee byte → 742
stop → restore+snapshot → quit; resuming from a 742 stop or arming
137-breakpoints from a 742 callback both FAIL — hang/never-fire).
`declared-simple-main.json` now declares FOUR entries (main+callees,
authenticated); `prepare_conditional_case_request` extended to
multi-entry (roots == all declared addresses; contract carries all
declarations; `_declarations_coherent`/`_conditional_premise` already
multi-capable) — closure READY with exactly the 4 heads. Suite rerun:
classify STILL refuses `unowned_sp` (replayed arguments lack call
contexts) DESPITE its declared entry — the entry-SP capture machinery
does not engage for the callee in the sweep (direct run of --addr
0x1f60 with the 4-entry declaration reproduces); needs the
observe_entry_stack_pointer_capture chain probed for non-first
declared entries. Switch_fold/main not re-reached (stage timeout
order). Acceptance: **1/16 and 0/118**. Artifacts:
`.cache/simple-suite/`, `simple-native-main-flags/saved-callee-*`.
Diff: `.cache/multi-entry-request-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-third pass —
second starter (branches_loops) captured; THREE named per-head failures):
the POINT chain reproduced mechanically for SIMPLE — two-stop INT3
capture executed (`simple-native-main-flags/`; note the SIMPLE module
layout differs: astart IS the MZ entry at 0x194 and main sits at 0xfa
BELOW it, prologue `55 8b ec b8 06 00` byte-verified, next prologue
0x30a, return_ip 0x224 E8-verified; `declared-simple-main.json`
authenticated: entry 0x204a, 528 bytes). The suite run
(`.cache/simple-suite`, `simple-suite-r59.log`) reaches the declared
sweep and writes all four closure-head results — with three precisely
named per-head failures: (1) head 0x1f60 (classify): `unowned_sp` —
replayed arguments lack call contexts (the callee has NO declared entry
capture, so its GP-lowered esp reads stay unowned — POINT never hit
this because its closure had only the exempt probe call); (2) head
0x1fee (switch_fold): `entry_unproved` native entry scoped CFG (same
root: callee without declared premises); (3) head 0x204a (main):
decompilation timeout at 62s (the long-standing SIMPLE cost family; the
two performance doors remain unanswered). Head 0x1fa4 (sum_to) PASSED
unconditionally — proof callees can validate without premises when they
avoid the unowned-esp family. Next: multi-entry declarations for callees
(the schema already supports multiple function_entries — capture each
callee's first-call state from the SAME run) or an owner decision on
treating closure callees as unconditional-only heads; and the main
timeout needs one of the two performance doors. Acceptance: **1/16 and
0/118**. Artifacts: `.cache/simple-suite/case-000/SIMPLE.attempt1-*/`.

### Current milestone (2026-11-15, fifty-second pass — FIRST STARTER
ROUND TRIP PASSED: array_pointer_writes@msc51-small, 1/16): the
conditional-premise round trip now completes THROUGH THE CORPUS HARNESS
(suite exit 0, `roundtrips_passed: true`, deterministically reproduced).
The final three pieces this pass: (1) parse shims — `_PARSE_PREFIX`
gained `#define far`/`#define near` (the msc-dos runtime header uses the
real DOS qualifiers; pycparser rejected them at the fixture-entry
binder); (2) premise-synthesizing fixture entry —
`bind_msc6_fixture_entrypoint` now accepts `entry_premise` +
`expected_exit_code`: for parameterized entries every argument
initializer comes from the AUTHENTICATED declared stack words (the
declaration was extended with the entry argument window from the same
two-stop capture: `dst=0x09b6, value=3, count=8` — real captured
values, nothing guessed), pointers via the neutral `(void *)` cast,
word-ints literally, any other shape refuses; the wrapper returns the
case's harvested exit expectation; (3) classifier/harness closing —
`_validated_functions` accepts the conditional_case census
(status conditional_ready + premises == functions) and the conditional
rebuild reports `decompile_ok = compiled`. End-to-end evidence
(`.cache/point-suite-r56/case-000/report.json`): binding bound,
recompile ok, rebuilt run exit 255 == original 255, stdout identical,
profile conditional with verified premises. Battery 102 passed
(entrypoint + classifier + runner + declared transport). Remaining:
the other 15 first16 starters through this chain (each needs its own
two-stop capture + declared input), bc31 families, 118 matrix cells,
Watcom phase. Diffs:
`.cache/premise-entry-and-suite-pass-20261115.patch` (this pass) plus
`.cache/worker-threadsafe-and-conditional-accept-20261115.patch` (r57).

### Current concrete blocker (2026-11-15, fifty-first pass — worker
lane ROOTED and parity restored; conditional case BUILDS; last gap =
premise-synthesizing fixture entry): the sweep-worker divergence is a
COMPILED-MODE thread bug, not a flow difference. The clean serial worker
runs the pass in a worker THREAD, and the Cython-generated dataclass
``__repr__`` of ``CallsiteMaterializationStats`` consults a thread-local
spec cache — cross-thread it raises ``'_thread._local' object has no
attribute 'running'`` (minimal repro: repr() from a second thread), which
crashed the postprocess-failure acceptance chain and surfaced as the
Rewrite `stage_not_produced` refusal. Shipped: explicit thread-safe
``__repr__`` on the stats class + explicit ``__init__`` for
``_SimplifyExpressionRun8616`` (its compiled default constructor raised
TypeError at the same site). The sweep now emits conditional C (exit 5,
parity with direct). Harness wiring completed: conditional candidate
acceptance at both gates (``_is_conditional_premise_run_8616``), the
retained-sweep composition reaches CONDITIONAL_READY in-run, and the
rebuild compiles AND LINKS the conditional case (DPOIN01.EXE exists,
`.cache/point-suite-r56`) after prepending the case-dialect runtime
header (transported payloads carry the portable-flat header; MS C 5.1
rejected its store macro). Remaining, precisely: (1) the fixture-entry
binder's parser needs a `far` shim in ``_PARSE_PREFIX``
(generated_c_contracts); (2) the entry wrapper must SYNTHESIZE THE
DECLARED PREMISES for parameterized entries — sub_1f60 takes
(arg_4, arg_6, arg_8) while ``bind_msc6_fixture_entrypoint`` demands a
zero-argument integer entry; the premise payload (registers/memory/
stack args from declared-point-main.json) needs an entry-call
synthesizer, then the run-compare verdict follows. Battery 248 passed /
5 failed — all five proven pre-existing (4 compiled monkeypatch + 1
interpreted failure reproducing on HEAD). Acceptance remains **0/16 and
0/118**. Diff at `.cache/worker-threadsafe-and-conditional-accept-20261115.patch`.

### Current concrete blocker (2026-11-15, fiftieth pass — harness
conditional lane built; registry repinned+probed; last gap = sweep worker
Rewrite evidence): the answer to the counting question is NO — the
conditional lane did not count (the profile parser only knew
passed/clean/failed/uncollected; `_clean_function` demanded rc=0). The
missing runner lane is now implemented end to end: (1) conditional
acceptance in the harness (typed `CONDITIONAL` terminal record as the
premises proof — `conditional_premises` field; acceptance boundary +
classifier accept rc=5 conditional with premises; behavioral comparison
stages still gate PASSED; red/green in test_compiler_coverage_result.py);
(2) registry drift repaired per the user-authorized repin procedure —
kvikdos repinned to sha a720efdd…, dosbox to /opt/dosbox-staging, and ALL
FOUR profile probes reverified BYTE-IDENTICAL (stdout+exit 255, evidence
in .cache/toolchain-probe-20261115); (3) the suite child invocation fixed
for the compiled tree (`-m` cannot execute compiled modules; import-driver
form); (4) the wiped library-skip rebuilt evidence-based —
`_without_byte_proven_helper_targets_8616` in declared_function_discovery
exempts masked-image byte-proven compiler helpers (never names) from the
closure pending set; POINT's closure is now READY (aNchkstk exempt,
roots=(0x1f60,)). The suite now runs END TO END
(`point-suite-final.log`): build=ok run=ok, declared sweep writes
00001f60.result.json — the remaining refusal is INSIDE the sweep worker:
"Rewrite consumption refused: Rewrite evidence is unknown_refuse
(stage_not_produced, layer=pipeline_contract:function_readiness)" — the
prefork worker lane diverges from the direct CLI run (which emits the
conditional C, exit 5). Next: root the worker-lane Rewrite stage evidence
gap, then the full suite verdict (behavioral comparison still pending
behind it). Toolchain battery 93 passed. Acceptance remains **0/16 and
0/118**. Diff at `.cache/conditional-harness-lane-20261115.patch`.

### Current milestone (2026-11-15, forty-ninth pass — POINT main
0x1f60 completes its declared-premise round trip): the recompile tier is
closed by a render-boundary syntax pass,
`_normalize_pointer_param_numeric_view_text` in the accepted-payload
normalization chain (cli_c_text_postprocess.py + cli_core wiring), which
routes numeric uses of pointer-typed parameters (scalar-cast and
shift-left contexts exactly) through the runtime header's own
`PTR_U32`/`(uintptr_t)` policy — idempotent, pointer contexts untouched,
red/green in tests/cli/test_cli_c_text_postprocess.py. RESULT
(`point-fix9.log`, exit 5): prototype `void sub_1f60(unsigned char
*arg_4, unsigned short arg_6, short arg_8)`; semantic guard clean;
portable-flat gcc AND msc-dos recompile gates pass (verified
`gcc_checked_payload_hash` integrity); conditional C emitted per the
declared-premise lane ("explicit entry premises; merge gate hold") —
the plan's own conditional-validation form for authenticated declared
inputs. Battery: 158 passed / 9 failed — all nine PROVEN pre-existing
(7× accepted-payload-integrity `inspect.getsource` on compiled cli_core
(verified identical on a HEAD-built .so), frames-replay and fingerprint
compiled-monkeypatch families). Next: whether the corpus harness counts
the conditional lane toward the 16 starters (acceptance still 0/16,
0/118 as counted by the matrix), then the remaining first16 starters on
this now-proven chain. Diff at
`.cache/pointer-view-render-pass-20261115.patch`.

### Current concrete blocker (2026-11-15, forty-eighth pass —
POINT main semantically CLEAN; last gate = portable recompile of pointer
casts): both round-53 defects are fixed in their typed owners. (a) the
near-pointer type now commits from the binary fact alone
(`commit_only=True` in `_materialize_binary_proven_near_pointer_argument_8616`;
the entry-DS identity gate no longer blocks the class because the library
aNchkstk CALL boundary leaves ds UNKNOWN — access rewrites keep their own
mandatory DS gate in `_near_pointer_arg_access_8616`). (b) the loop-exit
condition surface materializes through two additions in the loop-continuation
owner: `_ins_only_condition_keys_8616` completes the (jcc, block) key from
ins-only structured guards (admitted only when the typed census uniquely
claims that instruction), and `_sole_unowned_body_exit_8616` lets the pass
own the `while (1)` guard rewrite when the key is the loop's only typed
body-exiting branch. RESULT (`point-r54-final.log`): prototype
`void sub_1f60(unsigned char *arg_4, unsigned short arg_6, short arg_8)`,
tail validation verdict conditional/hold with coverage 0 missing 0 — NO
defect tokens. The remaining failure is the NEXT acceptance tier:
`gcc portable-flat syntax check failed: generated.c:147:22 cast from
pointer to integer (-Werror=pointer-to-int-cast)` — the regenerated body
keeps numeric uses `(unsigned short)arg_4 | (arg_4 >> 8)`. In-tree early
hops are proven non-viable (regenerations wipe them; per-parent deep
replace loops without `should_process_child` guards). Next: apply the
runtime header's own PTR_U32/PTR_U16 intermediate-cast policy
(c_runtime_header.py) as a syntax-only pass where the accepted payload is
assembled for `check_c_recompiles_8616` (cli_core.py ~3735) or at the
final render boundary. Focused battery 68 passed / 3 failed, all three
proven pre-existing compiled-mode monkeypatch family (each passes with
the owner `.so` removed). Acceptance remains **0/16 and 0/118** (C
generated, semantic guard clean, recompile tier open); diff at
`.cache/pointer-class-and-loop-exit-20261115.patch`.

### Current concrete blocker (2026-11-15, forty-seventh pass — POINT main
GENERATES C; two named semantic defects left): the identity gate now binds
the declared lane's unbound structured calls — `_bind_site_callee_from_
ledger_8616` at the `_collect_plans_8616` gate keys the CLI `_call_sites`
ledger by the position authority's site instruction (no import; KB Function
with `_project` slot; red/green in `test_call_stack_inputs.py`). Enriched
probes (stripped) then proved the residual `call_identity` refusal was the
fixed stack-probe owner REMOVING the aNchkstk call (site 0x1f66 → 0x24ac)
under its typed census while the gate demanded one structured call per
site: the owner now publishes the consumed-callsite record
(`removed_callsite_addrs` + `_inertia_probe_consumed_callsites_8616`,
unioned), the gate counts such sites (`probe_consumed_count` in
`CallStackInputStats8616`) instead of refusing, and a compiled typed-dict
`.get` TypeError in `stack_pointer_alias_map` (tuple default into a
list-typed slot — first time reachable) was fixed with the membership form.
RESULT: POINT main 0x1f60 emits generated C (`point-run3.log`; loop, args,
SEG_U8 store) and tail validation now reports exactly two semantic
defects: `function-parameter:class-mismatch:bp=+0x4:
expected-class=pointer:actual-class=value` and
`branch-condition:missing-surface:jcc=0x1f7c:block=0x1f76`. Focused
battery 191 passed / 5 failed — all five proven PRE-EXISTING compiled-mode
monkeypatch/fingerprint failures (each verified passing with the owner
`.so` removed or with the git-HEAD module), zero regressions from this
pass; patch at `.cache/ledger-bind-and-probe-exemption-20261115.patch`.
Acceptance remains **0/16 and 0/118** (validation=failed, C not yet
accepted). Next: fix the bp+4 pointer-class parameter recovery and the
jcc 0x1f7c branch-condition surface for the declared lane.

Superseded forty-sixth pass entry (the ledger bind runs but the calls
carry NO ins_addr tags at that point): the
callee-stub binding was moved to the replay owner
(`run_call_stack_input_aware_lowering_8616` entry — no lowering-layer
import change; reads the CLI `_call_sites` ledger directly from the
project's current-function attribute). Probes (since stripped) show it
ENTERS with `function=ok ledger=1`, but binds NOTHING because the
structured `CFunctionCall` nodes at that moment carry `ins_addr=None`
in their tags (`point-rpb3.log`: every call prints `ins=None
callee=None`) — while at the later identity gate the SAME site 0x1f66
matched by ins_addr (the earlier cid-dbg). So the callsite tag is
attached to the tree BETWEEN the replay point and the gate, and the
ledger-keyed bind at replay time is keyless. Resolution came from the
gate-side bind keyed by the authority's site instruction (this pass).
Battery 137/137 after probe strip (both modules clean).
Diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-fifth entry (naive binding crashes): the authority-driven `callee_func` binding was implemented in
`_collect_plans_8616` (kb lookup at the proven target + `_project`
attach; 21/21 module tests green) — but the POINT run then dies with a
REPRODUCIBLE fork-child SIGSEGV BEFORE the semantic stage, with the
bind probe never firing (baseline without the change: same build runs
cleanly to the `call_identity` refusal; `point-bind3/4/5.log` vs
`point-baseline-crash.log`). Merely importing
`inertia.frontend.x86_16.function_knowledge_base` from the compiled
`call_stack_inputs` module — even lazily — changes import order and
crashes the fork child (lazy CLI import crashed identically earlier).
The binding idea is sound; the MECHANISM is wrong for this layer.
Next: bind `callee_func` in the CLI layer where the stub registration
already lives (`_register_direct_call_target_function_stubs` — the
same `_attach_project_context_to_function_8616` context), e.g. attach
the stub Function onto the structured call when the declared-lane
structured tree is produced — no lowering-layer import change. Battery
143/143 after the revert. Acceptance remains **0/16 and 0/118**; diff
at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-fourth entry (refusing call named to the field): the `call_identity` refusal is the SECOND
branch (not the matches-count one): at site **0x1f66** the structured
`CFunctionCall` has **`callee_func=None`** while the authority's
position target is **0x24ac** (`point-cid3.log` probe — the enriched
dump distinguishes callee_func-None from project-mismatch; it is None).
So the structured call at 0x1f66 never received its native callee
binding — the callee-stub identity family, exactly as predicted: the
stub registration exists ("registered 2 direct callee stub(s)") but the
binding does not reach the structured CFunctionCall in the declared
lane. Next: find where callee_func IS bound on structured calls (the
universal lane's callsite_maker / stub-binding path) and give the
declared lane's structured call at 0x1f66 its 0x24ac callee binding —
then `call_identity` compares 0x24ac == 0x24ac and POINT proceeds.
Battery 143/143 after probe strip. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-third entry (BREAKTHROUGH: unowned-SP gate passed):
both pieces shipped this pass — (1) the capture observer's position
requirement relaxed from `root.statements[0]` to top-level entry-block
membership (closure-free form; immutability and marker checks kept; a
capture displaced INTO A LOOP still refuses — dedicated control
`test_displaced_entry_capture_still_refuses_inside_loop`), and (2) with
the seam from the previous pass, the POINT main run now PASSES
`unowned_sp_use` entirely and advances to the NEXT contract in the
same layer: `types:call_stack_inputs — call_identity` (exit 4,
`point-after-posrelax.log`) — a genuinely new pipeline stage reached
for the third starter, one contract further each pass. Battery 143/143
including both new controls. Next: diagnose `call_identity` (the call
at 0x1f66 → 0x24ac's identity proof — likely the callee stub's
identity binding in the declared lane; the same family the MSC lane
solved with the astart model). Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-second-pass entry: the
GP-lowering/capture seam is implemented and green —
`_has_unowned_sp` now accepts esp-lane runtime-state CVariables when a
capture publication exists (exact slot/size/category/region match;
foreign-region lookalikes refuse; the no-capture control stays red) —
with a red/green unit test covering loop-body reads, foreign regions,
and the no-capture refusal (battery 137/137). The POINT run still
refuses `unowned_sp_use` because at gate time the OBSERVER returns
None — `_existing_capture_value_8616` requires the tagged capture
assignment to be `root.statements[0]`, and sibling lowerings (packed-
flags initializers, GP-lane publications) PREPEND statements at
`[0:0]`, displacing the capture off position zero after its creation.
Next bounded fix: relax the observer's position requirement from
"first statement" to "top-level entry-block statement" (bounded, with a
control: a capture displaced into a loop body must still refuse), then
POINT's gate sees the capture and the seam activates. Acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-first-pass entry:
the 0x1_0018 flags/esp collision is FIXED — the flags word moved to the
next free doubleword 0x1_0020 with a red/green segregation test
(`tests/lowering/test_runtime_state_slot_segregation.py`, registered in
the component catalog; battery 135/135 including it). The refusing
inertia_esp node's producer is now NAMED: it is NOT a sixth external
caller — the internal `_runtime_gp_cvar_8616` helper (the minter's own
sibling constructor) fired 14× for esp via two internal arms (bare
live-in projections at line ~561, 9×; subview writes at ~656, 5×),
all inside `lower_architectural_gp_register_state_8616` — the
structuring pass that materializes live-in register reads into
inertia_esp CVariables throughout the tree (including the while loop)
BEFORE the entry-SP capture machinery creates its owning publication.
esp IS in state_owned_names for POINT (probe: owned={ebp,edi,esi,esp},
capture_lanes empty) — so the GP lowering legitimately materializes esp
reads, but nothing marks them as capture-owned. The fix (next session,
one bounded change): the GP lowering's esp materializations must be
routed through / registered with the entry-SP capture — either emit
them inside the capture's allowed set or have `_has_unowned_sp` accept
GP-lowered esp reads backed by the capture publication (the capture
proves the entry SP; the GP lowering's reads are that same entry
value's projections). Red/green: tree with a live-in esp read in a
loop must pass with a capture present. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fortieth-pass entry: the constructor-line
probe shows the minter ran exactly **2×** for POINT main (both
`parent=esp reg='sp' fn=0x1f60` — the capture prepare and the
observer), NOT 12×. The earlier 12-count came from the ctor shim
counting ALL `SimMemoryVariable(0x10018)` — and the discrepancy is
EXPLAINED by a genuine discovery: **`packed_flags_state.py` reserves
`_RUNTIME_FLAGS_ADDRESS_8616 = 0x1_0018` — the SAME linear address as
the esp GP state slot** (`_RUNTIME_GP_STATE_ADDRESSES_8616["esp"]`).
Ten of the twelve constructions are packed-FLAGS variables at the
colliding address. The refusing node itself is still an
`inertia_esp`-named esp variable from one of the two minter calls —
the capture prepare's copy is owned, so the surviving suspect is a tree
rebuild that re-wrapped a SimVariable into a new CVariable inside the
while loop. Next session: (a) fix or segregate the 0x1_0018 collision
(flags vs esp) — a real correctness hazard for any runtime-state reader
keyed by address; (b) for the refusing node, dump the SimVariable's
`ident`/`category` of the allowed capture's variable vs the refusing
one (same ident ⇒ aliasing through the shared slot is plausible).
Battery 91/91 after probe strip. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-ninth-pass entry: the identity probe
answered `same_var_in_allowed=False` (different object than the
capture's), and the interpreted `SimMemoryVariable.__init__` shim
recorded **12 constructions at addr 0x10018 during the run** whose
stacks show ONLY wrapper frames — every ctor call originates inside
COMPILED (Cython) code invisible to Python tracebacks, and none matches
the five probed import sites (all zero). The record-then-match shim
tied the refusing node to its recorded ctor: same picture. So a SIXTH
caller of `runtime_gp_state_expr_8616` exists in compiled code — the
grep-based importer census missed it (likely a re-exported/bound
reference). Next session: instrument the minter itself
(`gp_register_state.runtime_gp_state_expr_8616` — the ROUND-41 probe
there printed zero for "esp" but the views table shows the call may use
parent-key "esp" via a DIFFERENT entry point `_runtime_parent_...` or
the size-4 path; re-check with a probe at the CONSTRUCTOR line inside
the minter, which fires on every call regardless of key) — one run
names the sixth caller; then give it ownership. All instrumentation
stripped; battery 114/114. Acceptance remains **0/16 and 0/118**; diff
at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-eighth-pass entry: the tree-preview probe shows the unowned `inertia_esp` use sits
in a `CWhileLoop` body (POINT main's array-index loop), NOT in any
return or capture assignment. Direct probes at ALL FIVE minter call
sites (condition_lowering ×2, gp_stack_restore, runtime_call_results,
segmented-load-carriers, balanced-stack-restore, plus the capture's own
two) fired ZERO times for "sp"/"esp" — except the capture's :307
prepare (once, insert branch). The capture assignment's subtree
(`value = inertia_esp`) IS allowed; the loop-body use is a different
CVariable instance whose creator is none of the probed minters — the
remaining candidate is the loop's own condition/indexing materialization
in structuring (condition lowering's deep projection path or the array
index arithmetic builder) constructing the parent expression through a
DIFFERENT route than `runtime_gp_state_expr_8616` (e.g. directly
wrapping the capture value's variable in new nodes). Next one probe:
id-identity check between the refusing node and the capture assignment's
inertia_esp (same object? then allowed-set construction drops it;
different object? dump its constructor via `__init__` patch on
SimMemoryVariable). All instrumentation stripped; battery 116/116.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-seventh-pass entry: the :307 probe
fired exactly ONCE for POINT (`captures=0, expected=ok, tagged=0` at
entry) — `_prepare_entry_capture` ran via the numeric-SP-return
inventory and went down the insert branch (creating the tagged capture
assignment), and ZERO regenerations occurred all run (`rengen-dbg` count
0) — so no tag loss and no cache. The refusing `inertia_esp` CVariable
(tags={}) is therefore a SECOND, separate USE of the esp state emitted
between prepare and the gate — by the numeric-SP-return materialization
itself (its SP-value expressions reference the esp parent) — sitting
OUTSIDE the capture assignment's subtree. For SIMPLE the same flow
passes because its numeric-return uses land inside wrappers. Next one
probe: dump the refusing node's enclosing statement (which producer's
shape it matches — numeric-return SP expression vs other) and give THAT
producer ownership (numeric-return materialization must either route its
esp reads through the capture value or emit them inside the capture's
allowed set). All instrumentation stripped (zero residual diffs);
battery 111/111. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-sixth-pass entry: wiping `.cache/frontend` and
rerunning POINT main reproduced the SAME `unowned_sp_use` — the node is
NOT cache-borne. Reviewing the views table exposed the probe gap: the
minter is invoked with the KEY `"sp"` (mapping to parent `"esp"`), while
the root-mint probe matched only `"esp"` — so the root minter may well
have been invoked with `"sp"` all along, and the three call-site probes
(zero hits) leave `entry_stack_pointer_capture.py:307`
(`_prepare_entry_capture` — the ONLY minter that also INSERTS the
assignment into `function.statements`) as the prime suspect: the numeric-
SP-return inventory may run prepare (inserting the tagged capture), and a
LATER tree regeneration drops the tag while keeping the variable. Next
one probe: fire at :307 with ("sp","esp") AND at each regeneration entry
counting tagged captures before/after — names the dropping pass in one
run; then re-tag after that regeneration (the jcc-replay pattern).
Acceptance remains **0/16 and 0/118**; battery 111/111; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-fifth-pass entry: a probe at the ROOT minter
(`runtime_gp_state_expr_8616`, firing for ANY "esp" materialization with
a full caller stack) recorded ZERO invocations for the whole POINT run —
on top of the three cleared call sites and `captures=0`. The
`inertia_esp` CVariable therefore enters the structured tree WITHOUT any
mint this run: the only remaining source is REPLAYED RENDERED TEXT — a
cached/replayed structured C (from the declared lane's structured-AST or
codegen cache, or a text-regeneration path that re-parses previously
rendered C containing `inertia_esp` from an earlier attempt) carries the
variable in, unowned. This redirects the fix: the declared lane's
structured-text/codegen replay must be audited for stale-tree reuse (the
variable is legitimate output of a PRIOR run's capture machinery that no
longer owns it). Next: locate the replay (probe the codegen cache
loads / `regenerate_text` re-parses for the declared lane) and either
invalidate stale structured text or re-own the carried variable. All
probes stripped; battery 111/111. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-fourth-pass entry: env-gated
probes at all three suspected mint sites
(`gp_stack_restore.py:466`, `runtime_call_results.py:258`,
`condition_lowering.py:693`) fired ZERO times for POINT main — none of
them inserted the esp-parent node. Combined with the earlier
`captures=0` observer result, the surviving hypothesis is TAG LOSS
ACROSS REGENERATION: the capture machinery (the only remaining minter of
that exact `SimMemoryVariable(0x10018, "inertia_esp", category=
inertia_gp_register_state)`) created the tagged capture assignment in an
earlier pass invocation, and a later text/AST regeneration rebuilt the
assignment WITHOUT the `_CAPTURE_TAG` — leaving the variable present but
unowned (the same regeneration-drops-markers family the jcc replay was
built for). Next: replay/reattach the entry-SP capture tag after
regeneration in the call-stack-inputs owner (mirror the decoded-JCC
replay pattern), or find the regeneration that drops it with one probe
on the capture-tag inventory before/after each structuring regeneration.
Battery 86/86 after probe strip. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-third-pass entry: `Mem 0x10018` is NOT a program
global — it is the CANONICAL runtime-state slot for `esp`
(`_RUNTIME_GP_STATE_ADDRESSES_8616["esp"] = 0x1_0018` in
gp_register_state.py). The refusing node is therefore the legitimate
esp-parent runtime variable minted by `runtime_gp_state_expr_8616("sp")`,
inserted into the tree by a NON-capture owner. Only two capture-machinery
sites mint it; the other three minters are
`condition_lowering.py:693/699` (reaching-register projections),
`gp_stack_restore.py:466` (saved-register restores), and
`runtime_call_results.py:258` (call result registers). One of those
inserted an esp-parent expression into POINT main's tree without giving
it an owning capture/wrapper — the gate correctly refuses. Next: one
probe at each mint site's insertion point (which pass inserted for
POINT; `push di/si` + the 0x1f66 call make stack-restore the prime
suspect), then add the ownership at that producer (tag its assignment
as a capture use or route through the capture preparer).
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-second-pass entry: the
prepare-before-check reorder was implemented and immediately REFUSED by
the repo's own adversarial control
(`test_unowned_retained_sp_read_refuses_atomic_lowering` — "introducing
call writes cannot silently retime an unproved SP live-in": preparing a
capture for an SP read unrelated to any call authority is exactly the
silent retime the control forbids; 1 failed → reverted → 18/18 green).
The ordering is contractual, not accidental. The real root therefore
lies UPSTREAM of the gate: WHERE POINT's esp-parented variable is minted.
The refusing node reads global Mem 0x10018 yet carries an esp parent —
that combination (global load materialized with an esp-parent runtime
view) points at the runtime-GP-expression materialization or the
segmented-global lowering that produced it, not at the call-stack-inputs
gate. Next: trace the mint site of that specific node (probe
`runtime_gp_expression_view_8616`'s parent assignment for a
global-address expression in the declared lane) and fix the parent there.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-first-pass entry: the observer probe returned
`captures=0 uses=0 source_current=True` for POINT main — no tagged entry-
SP capture exists at the check. The flow confirms the ordering cause:
`_has_unowned_sp` runs BEFORE `prepare_entry_stack_pointer_capture_8616`
(call_stack_inputs.py ~330 vs ~347), and the only EARLIER capture creator
is the numeric-SP-return inventory (numeric_stack_pointer_returns.py:187),
which for POINT finds no numeric returns and never prepares. So POINT's
tree already contains a minted `inertia_esp` use (from runtime expression
building) while the owning capture is created only later — the check
fires first. For SIMPLE the earlier numeric-return inventory (or a prior
pass invocation) had already created the capture. The bounded fix, next
session: when the tree has runtime-SP uses but no capture and no wrappers,
PREPARE the capture before the unowned check (same owner, same proofs
from `_collect_plans_8616`) and re-check — with a red/green test in
tests/lowering/test_call_stack_inputs.py. Battery 77/77 after probe
strip. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirtieth-pass entry: the `unowned_sp_use` refusal
for POINT main is now identified to the exact node — an `inertia_esp`
CVariable (32-bit unsigned long, referencing global Mem 0x10018) sitting
in the structured tree OUTSIDE every owned call-context wrapper
(`point-spu3.log` probe; `allowed_ids=30`). This is the entry
stack-pointer capture variable (`observe_entry_stack_pointer_capture`
family) leaking without its owning assignment/wrapper for the declared
lane — the capture for POINT main either returns None at this stage or
its assignment tree diverges from the structured copy that holds this
node. Next: probe `observe_entry_stack_pointer_capture_8616`'s result
for POINT (None vs assignment identity) and find where the structured
copy of `inertia_esp` is minted; give it the owning wrapper the
universal lane already produces. Entry/CFG/Alias/Types all still pass;
probes stripped, battery 92/92 green. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-ninth-pass entry: the
interpreted shim caught the exact failing signature —
`address_sizes.get(offset)` on a compiled value-typed dict whose `.get`
coerces the MISSING-KEY DEFAULT into the value type (`int`), raising
"an integer is required" for an absent key (interpreted `.get` returns
None). Fixed with the membership form (`offset in address_sizes`),
preserving interpreted semantics exactly; battery 120/120 green
(`final-r35.log`). With the gate unblocked, POINT main 0x1f60 PASSES the
Types stage and advances one stage further into a NEW typed refusal:
`types:call_stack_inputs — unowned_sp_use` (a structured CVariable with
an esp-parent runtime view outside the owned call-context wrappers;
`point-after-getfix.log` exit 4) — a genuine semantic contract frontier
for the declared lane, not a compiled-strictness defect. The chain
capture → declared input → entry/CFG/Alias/Types all pass for the third
starter. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-eighth-pass entry: the
ordering puzzle resolved — the render fires AFTER the stack-lowering
gate, which itself FAILS for POINT with `TypeError: an integer is
required` in `lower_stack_accesses_from_alias_facts_8616` →
`build_stack_variable_bindings_from_alias_facts_8616` (traceback
`point-exc.log`); the gate's except swallows it, structuring aborts, and
the later render then refuses Types because the lowering (the only TYPES
producer) never completed. A sound `operator.index` normalization was
shipped at the StackVariableBinding constructor (integral types
normalize; garbage still raises loudly) but the TypeError persists — the
exact compiled boundary demanding the int is still unnamed because
compiled frames collapse in the traceback (`point-after-index.log`).
Next: one interpreted shim (a plain-Python wrapper module calling the
chain) or piecemeal invocation to name the failing compiled signature;
then fix the coercion at its owner. The full evidence chain (capture →
declared input → entry/CFG/Alias pass) is working. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-seventh-pass entry: instrumenting the
lowering flow (`_lower_prepared_structuring_stack_semantics_8616`, where
the only TYPES evidence producer records) produced **zero probe lines**
for POINT while the render lease still refused Types — the render
(`_regenerate_structuring_text_safely_8616` →
`function_structuring_production_scope_8616`) fired in a flow where the
lowering had NEVER run, so the evidence gap is not "Types producer
refuses" but "render runs before the stack-lowering gate in POINT's
lane". The gate (`_StructuringCodegenRun.run` → `_stack_lowering_gate`)
orders lowering before passes for the normal lane; POINT's refusing
render must therefore come from an earlier/alternate lane entry. Next
diagnostic: probe the GATE entry (not just the lowering) plus both render
call sites' stacks, one run, to name the lane that renders pre-gate —
then either route that lane through the gate or record provisional
evidence the way IR got it. POINT's declared input itself is fully
authenticated and working (entry/CFG/Alias pass). Acceptance remains
**0/16 and 0/118**; probes stripped, battery 102/102 green; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-sixth-pass entry: the two-stop
INT3 capture for `array_pointer_writes@msc51-small` was executed
end to end this pass — entry stop at the loader transfer, INT3 patched at
main module offset 0x10 (byte-verified against the image: `55 8b ec…`
prologue; astart at 0x314 confirmed by its `b4 30 cd 21` bytes), main
snapshot taken with the instrumented byte RESTORED first, and the
authenticate chain produced `declared-point-main.json` (status
`authenticated_conditional_input`, entry 0x1f60, 53 bytes, return_ip
0x127, all byte/register assertions green). The focused run of POINT main
with the new declared input then passed the entry admission, scoped CFG
and Alias stages — refusing one stage FURTHER than before: now at Types
(`stage_not_produced`, `point-main-declared2.log` exit 4) — the same
lifecycle-recording family the SIMPLE run exhibited at Alias before the
IR-evidence wiring. Next: give the declared lane's Types stage its
production evidence the same way IR got it (find the Types producer for
the declared/conditional projection and record its stage evidence).
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-fifth-pass entry: the contract-safe lane prepared the declared-entry capture
for `array_pointer_writes@msc51-small`: verified the reusable
infrastructure is intact (debug dosbox
`/home/xor/dosbox-staging/build/debug-linux/dosbox`, capture.conf, the
gdb single/two-stop script in `compare16-native-entry-current/capture.gdb`)
and recorded POINT's coordinates (SHA-256
`d6d874a2…598464fb05`, MZ entry cs=0 ip=0x1e; C main at file offset
0x10010 needs the two-stop INT3 variant like `native-main-raw-flags`).
The capture itself (patch INT3 at the relocated main, stop, snapshot,
restore byte, convert via the `authenticate_*` chain) is staged as the
next session's first executable step — a multi-hour flow beyond this
session's remaining capacity. The two-door owner decision remains
twice-unanswered. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-fourth-pass entry: `array_pointer_writes@msc51-small` (POINT.EXE) ran on the
repaired tree for the first time post-migration: no crash, 7 functions
queued, 1 decompiled (the astart helper model), 6 to asm/detail fallback
(`point-msc-baseline.log`). The focused run of its main 0x10010 without
a declared input refuses with the known undeclared-lane
`entry_ambiguous` (`point-main-focused.log`) — this starter needs the
historical per-case work (native entry capture + declared input), not a
quick repair. Third-starter conclusion: the repaired tree RUNS every
starter attempted (3/3), each landing in its own known family — SIMPLE
and CMP16 in the publish/revalidation cost family, POINT in the missing
declared-entry lane. The two-door decision remains twice-unanswered;
contract-safe work continues starter-by-starter. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-third-pass entry: the two-door decision (digest comparisons
~2 s vs traversal merge ~8–12 s, the latter explicitly MAINTAINER
SIGN-OFF REQUIRED) was presented to the owner twice via the interactive
decision tool with the full cost map and risk previews; no answer came
either time. Per the plan's own rules neither contract-affecting door may
proceed without it, and an engineering analysis this pass showed door (a)'s
advertised saving is itself optimistic: the ~2.5 s IS the serialization —
a digest over the same `to_dict` saves nothing, and only half-side digest
caching (~1.2 s) is real. Work on MAIN's performance therefore remains
paused pending the owner; the contract-safe lane (applying shipped repairs
to the remaining starters — confirmed generalizing on CMP16) is the active
alternative. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-second-pass entry: the session's
shipped repairs were applied to the second starter
(`word_comparisons@bc31-small`, CMP16 MAIN 0x1dc3) for the first time
since the compiled migration — and the pipeline now runs END TO END
through the semantic owners (previously it refused in preparation with
`scope_unbound`/`APPLICATION_EMPTY`): at 240 s the full semantic prefix
completes with `call_stack_effects` at **49.7 s** (CMP16 MAIN is larger
than SIMPLE: more callsites/callees; the cost is the same
freshness-contracted family scaled up). Still times out at 120 s and
240 s (`cmp16-main-repaired-120.log`, `cmp16-main-timing-240.log`). This
confirms the session's repairs generalize across starters and that the
single remaining blocker family (publish/revalidation cost, scaled by
function size) is what the two owner-presented doors address. The
decision request stands unanswered; no contract-changing work may
proceed. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-first-pass entry: the two design-level doors for the
publish dominant (9.26 s) were formally presented with the full cost map
and risk/benefit previews — (a) canonical-digest comparisons replacing the
six `to_dict` serializations (~2 s saving; requires an equivalence proof
of forged-output rejection plus extended controls), (b) merging the ~4–6
traversal boundaries into one synchronous preparation (~8–12 s saving;
changes the freshness contract's granularity — maintainer sign-off
required), with the third option of freezing MAIN's performance state and
redirecting to the remaining 15 starters and the Watcom phase, where the
session's shipped repairs (compiled-strictness, width masks, two SIGSEGV,
declared-entry wiring) have not yet been applied or measured. No answer
was provided in-session; per the repo's own rules neither contract-changing
door may proceed without it. Work therefore paused on MAIN's performance;
all shipped repairs remain green (battery 163/166, three baselined
unrelated). Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twentieth-pass entry: fresh split of
`call_stack_effects` (16.28 s): scoped_input 4.35 s, build 1.70 s,
**publish 9.26 s (dominant)**, record_info 0.97 s. Publish is
`projection.complete` ≈ 8.8 s: the scoped `authenticate()` census re-walk
(~4.2 s, protected by the recheck-after-callback control as the drift
detector) plus six full `to_dict` deep comparisons (~2.5 s, the
forged-output rejection contract) — both freshness-contracted work whose
only session-scale levers were tried and lawfully rejected. The census
ENGINE is below ~6 s/run (8 shipped levers); the owner's cost is now
two-thirds freshness-contracted revalidation, one-third construction.
Every session-scale lever on this path is shipped or measured-rejected;
the remaining doors are design-level (traversal merge, maintainer
sign-off) or engine-deep (cheaper authenticate/compare internals with
extended adversarial controls). Battery 163/166 (three baselined);
probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded nineteenth-pass entry:
the deeper profile of `_simulate_callee_8616` (55 calls) splits into
scope-simulation 2.54 s (avg 46.2 ms) + feasibility walk 1.29 s (avg
23.5 ms) — the same shape as the caller level but smaller, and the census
engine TOTAL has now shrunk below ~6 s per run (callee 3.8 s + binding
1.3 s + caller scopes), thanks to the session's eight shipped levers.
MAIN's owner remains ~16 s and the pre-owner phase ~16 s: the remaining
owner cost is now dominated by the scoped-input construction, the semantic
build, and the projection revalidation gates — NOT the census engine. The
two design-level doors stand unchanged: (a) continue the recursion
(feasibility walk 23.5 ms/callee is the next named target), or (b) the
traversal-boundary merge — maintainer sign-off required. Every
session-scale lever is shipped or measured-rejected; the engine profile
recursion has reached diminishing returns (46 ms scope sims are 5-block
callees doing genuine first-time work). Battery 154/157 (three baselined);
probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eighteenth-pass entry: the canonical-seed-keyed callee-exit reuse was
implemented with hit/miss counters and measured on the stable build:
**55 cache-MISS, 0 cache-HIT across the whole run** — every CALL row's
callee simulation runs under a distinct live seed (registers evolve and
memory overlay roots differ at every row), so within-context reuse has a
0 % hit rate and the cache was removed as dead machinery (battery 163/166
with the three baselined failures after removal). The 7.25 s of CALL-row
callee simulation is therefore genuine first-time work under distinct
seeds — irreducible by any within-context reuse. The only remaining
levers are making `_simulate_callee_8616` itself algorithmically cheaper
(the callee-census loop's own row machinery — the same profile would
recurse one level deeper into the callee's blocks), or the design-level
traversal-boundary merge (maintainer sign-off required). Every
session-scale lever on this path has now been either shipped (8 accepted)
or measured-and-rejected (2: verdict memo by control, seed cache by 0 %
hit rate). Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded seventeenth-pass entry: the identity-keyed
consumed-CALL-boundary cache is implemented and green (128/131 with the
three baselined unrelated failures; the boundary proof and its preserved
projection are state-independent, so reuse compares the same objects).
Measured: MAIN's owner unchanged at ~16.3 s — the boundary consumption
was not the CALL row's dominant cost either. The 79.6 ms per CALL row
therefore sits in `_simulate_callee_8616` itself — the callee's raw-effect
census seeded with the caller's LIVE register/memory state. That result
legitimately varies with the entry state, so identity-keyed reuse is
unsound there; the sound next lever is canonical-seed-keyed callee-exit
reuse within one census context (hash the canonical seed state; identical
seeds reproduce identical exits for the same callee artifact — same
objects, same verdicts), or making the callee census itself cheaper.
Session totals: compiled tree restored, declared-entry chain proves
in-CLI first time, both SIGSEGV fixed, seven accepted performance levers
(one rejected by the repo's own control), the complete cost map
120 s → single CALL row at 79.6 ms. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixteenth-pass entry: per-row timing across the whole run answers the question
outright — **`op=CALL` rows: 91 rows totaling 7.25 s, avg 79.6 ms per
row; every other row type is free** (59,050 non-CALL rows — MOV, Iop_*,
STORE — sum to <0.01 s). The complete census engine chain is now:
`_resume_path_block_8616`'s suffix loop 8.9 s, of which CALL-row transfer
7.25 s (the callee-boundary proof recursively entering the chained
derivation census), plus block binding 1.3 s (already reduced by the
shipped ctx-memo/identity levers from ~2 s). The CALL row's 80 ms is the
callee closure/boundary proof per simulation — the same recursive census
the 66-derivation multiplier counts. Attacking it means the callee-proof
reuse inside ONE census context (contract-clean identity-keyed, like the
shipped binding cache) or cheaper callee-boundary proofs. Probes
stripped; battery 154/157 (three baselined unrelated); acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifteenth-pass entry: the ctx-shared binding memo and the
identity-first rebind cache are implemented and green (128/131 with the
three baselined unrelated failures; the binding path compares the same
objects through one memo and one identity-keyed verdict per census).
Measured on the stable build: MAIN's owner is unchanged at 16.02 s — the
binding comparison was NOT the dominant per-block cost after all; with
repeats cached, the residual ~0.2 s per block simulation sits in the row
transfer machinery itself (`_simulate_path_block_8616`'s per-row state
transfer + memory copy + repeated-store analysis), spread across 125
census contexts that each see a handful of blocks. Next measured target:
time the row-transfer loop inside `_simulate_path_block_8616` per row
type (STORE/LOAD/CALL/JMP) on a stable build. Both shipped levers stay —
they are sound, tested, and remove the duplicate term walks that DO
occur; they simply were not this run's bottleneck. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourteenth-pass entry: the census simulation split shows 125
`_simulate_scope_8616` calls totaling 11.9 s with only **813 block
simulations and 316 fixpoint rounds** — the loop counts are tiny; the cost
is PER BLOCK (~0.2 s each; worst: 0.57 s for a 3-block/2-round scope).
Each block simulation runs `_bind_path_block_before_transfer_8616` →
`_native_block_bound_8616`, a whole-block structural term comparison
(`_native_term_equal_8616` with a fresh per-call memo) against the
authoritative re-derived native block — the same comparator family the
November sessions measured at 153k term comparisons. Binding is charged
on every one of the 813 simulations even when the same block re-binds
within one census (fixpoint rounds revisit blocks). Sound levers at this
leaf: (1) reuse one memo per census context (`ctx`-scoped) instead of a
fresh `_NativeTermMemo8616()` per binding; (2) skip re-binding a block
whose artifact object identity is unchanged within one ctx (identity
check first, term compare on miss). Both are freshness-clean (they
compare the same objects); neither was attempted this session.
`retained_domains` analysis: it serves only the prefix-extension
machinery — nested-chain re-derivations create new domain objects each
time, so the identity-keyed verdict cache cannot hit; value-keyed reuse
within one traversal is the contract-compatible extension point. Battery
121/123 + baselined pair; probes stripped (zero residual); acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirteenth-pass entry: instrumenting the derivation
body across the whole 120 s run gives the final engine split — the
path-state census simulation (`_census_invocation_8616`) totals
**18.2 s over 66 derivation calls** (avg 0.28 s; the fetch+simulate loop
with backedge meets), the entry-seed stage totals 6.6 s, and the census
count rollups are free. 66 derivations per run is itself the multiplier:
each of the ~4–6 traversals re-derives the whole chain, and the chain's
nested callees multiply derivations internally. The engine fix targets are
now fully quantified: (1) per-census simulation cost (0.28 s avg over
20–1117-fact domains) and (2) the 66-call derivation count. Both are
contract-clean to attack; neither has a shortcut. Battery 110/112 +
baselined pair; probes stripped (stray import removed; diff = shipped
fixes only); acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twelfth-pass entry: the 4.2 s premise replay is
`Real16InvocationDomain8616.complete` → `_replay_complete_8616` →
`_derive_invocation_domain_8616` — one FULL chained derivation of MAIN's
domain (MAIN's 20 census facts PLUS the nested callee chains: classify 81,
sum_to 539, switch_fold 1117). A completion verdict cache DOES exist
(`_consume_invocation_admission_8616` → `traversal.domain_verdicts`), and
a cached positive returns without replay — but it is per-traversal BY
CONTRACT ("cached verdicts never survive that request"), and the run opens
~4–6 separate bounded traversals (each outer consumption/authentication
boundary), so each re-derives the whole chain. Extending the cache across
traversals is precisely the rejected cross-request verdict cache; making
each derivation cheaper is November-scale engine work in the path-state
census; merging traversal boundaries changes the freshness contract's
granularity. All three doors are design-level, none is a session-scale
fix. The session's deliverables stand: the compiled tree runs, the
declared-entry chain proves in-CLI for the first time, both crashes are
fixed, 19.46 s → 16.03 s with contract-clean optimizations, and the cost
map is complete and internally consistent down to this boundary. Battery
119/121 + baselined pair; probes all stripped (zero residual diffs);
acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eleventh-pass entry: the 4.2 s replay cost is now localized to its final leaf —
inside the entry-jump-domain application's input authentication
(`_application_stale_detail_8616`), specifically
`_application_admission_failure_8616` at **4.2 s per call**, whose
per-admission `_premise_redischarges_8616` performs the premise's own
end-to-end replay (the path-state derivation census again — the same
engine measured at 20–1117 facts per domain). The digest recomputation is
cheap (source_digest ≪ 0.02 s); every other application stage is
microseconds. The freshness web is circular by design — each layer
revalidates the layer below, and the bottom is the derivation census — so
no single-layer fix exists; speeding MAIN requires either reducing the
per-census cost in `real16_invocation_domain`'s path-state simulation (the
November-scale engine work) or reducing how many premise replays the run
performs (~4–6 today). All probes stripped (zero residual diff in
entry_jump_domain); battery 119/121 + baselined pair; acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded tenth-pass entry: one build with both probes interleaved shows the 4.2 s sits
INSIDE `cfg_projection_for` for the invocation-domain-scope calls only (the
39 cheap 0.2 s calls are other consumers), specifically in
`ScopedFunctionIRView8616._validated_application_for` →
`_replay_authentic_8616` at **4.3 s per replay** (~4–6 replays per run) —
the whole retained derivation chain replay (the entry-jump-domain
application re-derivation: the same path-state census family the round-4
probes measured at 20–1117 facts per domain). The cost is the derivation
engine doing its contracted freshness work — the November sessions'
multi-week territory, not a caching defect. Battery 150/152 (baselined
pair); all probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded ninth-pass entry: instrumenting INSIDE
`consume_scoped_ir_boundary_projection_8616` shows every one of its 39
calls costs **0.17–0.2 s** (cfg_projection 0.17, census 0.000, native
0.04) — contradicting the earlier 4.2–4.4 s per-call measurement taken
around the same call inside `authenticate()` (`simple-auth2-120.log` vs
`simple-consdbg-120.log`). Plausible causes to check first next session:
the earlier timer may have absorbed deferred import/census machinery
entered per `native_import_request_8616()` on first use per request, or
the 4.2 s sits between the authenticate() wrapper and the consumption
(something in `ScopedCallSemanticInput8616.authenticate`'s own frame). The
reconciliation measurement is: one build with BOTH probes active, same
run. All probes are stripped; battery green (`close-battery.log`);
acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eighth-pass entry: the
round-2 `projection.complete` evaluation inside
`_fresh_native_projection_bound_8616` is itself the drift detector the
recheck-after-callback control relies on — loader-byte drift is caught by
the fresh block consumption inside `complete` (`source_graphs_equal`
against freshly consumed blocks), so consolidating or reusing that
evaluation (lever a) or memoizing the consumption (lever b) disables
exactly the adversarial check the control demands. Both levers are
therefore unsound at any level that skips the fresh consumption; the only
sound direction left is making the census walk itself algorithmically
faster (`consume_scoped_ir_boundary_projection_8616`, 4.2–4.4 s per call,
3+ calls) — real engineering in the invocation-domain machinery, not a
caching change. Session close: 14 shipped repairs (compiled-tree
runnability, identity, width masks, two SIGSEGV, declared-entry wiring,
three accepted performance optimizations with one rejected by the repo's
own control), battery 163/166 baselined, full cost map to 0.04 s
granularity, working diff 1065 lines at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`. Acceptance
remains **0/16 and 0/118**; MAIN's remaining gap is ~16 s owner + ~16 s
pre-owner under the 120 s budget.

Superseded seventh-pass entry:
inside `authenticate()`, `consume_scoped_ir_boundary_projection_8616` =
**4.2–4.4 s per call** (the whole scoped boundary census re-walk) while
`source_graphs_equal_8616` = 0.04 s — the census re-walk IS the remaining
hotspot, invoked 3+ times via the `projection.complete` gates. Battery
163/166 (the three baselined unrelated failures). The two levers stand,
now with the true target named: (a) consolidate the round-2
`projection.complete` evaluations under a proven-unchanged attachment
identity (the recheck-after-callback control keeps its own cheap
`_native_census_facts_8616` drift check either way); (b) make
`consume_scoped_ir_boundary_projection_8616` itself cheaper or reused
within one synchronous preparation — it is the same census family the
resolution-scope reuse already covers for callee closures; extending that
scope to the boundary projection consumption is the natural next design.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixth-pass entry:
`projection.complete` is evaluated at four gates in this lane —
`_publish_semantic_artifacts_8616` (publish),
`_reusable_projection_8616` (round-2 reuse), and
`_fresh_native_projection_bound_8616` (round-2 freshness) — each ~6.7 s
after the rebuild memo (authenticate 4.3 s + six deep `to_dict` compares
2.5 s). The verdict cannot be memoized (the recheck-after-callback control
forbids it), so the two remaining levers, both mapped and unstarted:
(a) consolidate the round-2 evaluations (the reuse gate and the freshness
gate run back-to-back on the same unchanged attachment — one evaluation can
serve both if the attachment identity is proven unchanged between them),
and (b) split `authenticate()`'s 4.3 s — it is
`consume_scoped_ir_boundary_projection_8616` (the whole scoped boundary
census re-walk) plus `source_graphs_equal_8616` (block-graph deep compare);
time those two next (scoped_call_projection instrumentation is cache-safe).
Battery 150/152 (baselined pair); acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifth-pass entry: the publish branch split on a stable build
(`simple-pubsplit-120.log`): `projection.complete` = 8.8 s (dominant),
attach = 0 s, IR-evidence record = 0.53 s (the identity memoization already
removed its former ~10 s). Inside `complete`, the scoped
`authenticates_outputs` re-runs the whole semantic build and six deep
`to_dict` comparisons, and ran **4+ times** per projection. Two memoization
attempts: (a) memoizing the rebuilt triple on input identity — KEPT (passes
all controls incl. the recheck-after-callback pair; kills repeat rebuilds);
(b) memoizing the `complete` verdict on the frozen projection — REVERTED:
`test_retained_projection_rechecks_after_authentication_callback` requires
`complete` to re-run after a callback mutates loader bytes/SSA, so the
verdict is deliberately NOT a pure function of the frozen fields
(`round11.log` 4 failed → reverted → `round11b.log` 150/152 with only the
baselined dead-block pair). Final stable measurement: the owner holds at
~16 s — scoped_input 4.7 s + build 2.2 s + authenticate 4.3 s + compares
2.5 s + record 0.5 s — each now an irreducible freshness-contract cost on
this path; the honest remaining lever is restructuring WHEN revalidation
runs (fewer `complete` evaluations upstream), not caching its verdict.
Battery 150/152; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourth-pass entry: `entry_domain_call_resolution_scope_8616` now holds the first root
callee-resolution session across one synchronous prepare+lower pair, so later
collections in the same preparation join the session and reuse retained
closures (each hit still fully revalidates through
`_retained_closure_bound_8616`; the aggregate budget and deadline stay
bounded; nothing survives the request — the rejected cross-request verdict
cache is NOT reintroduced). Red/green
`test_resolution_scope_holds_session_across_collections`; battery 118/120
with only the two baselined dead-block failures. Measured effect on MAIN's
stable build: 16.42 s → 16.03 s — marginal, because the owner's 16 s is
round-1's own cost (scoped_input ~4.7 s + build ~2.2 s + publish remainder),
not round-2 re-proving. The decisive next measurement is a one-level-deeper
split of `_publish_semantic_artifacts_8616`'s conditional branch on a stable
build — instrumenting `call_stack_effect_pipeline.py` is cache-safe (it is
NOT in the identity producer triple; only vex_import.py and lift_86_16.py
rebuilds invalidate identity-sensitive caches). Acceptance remains **0/16
and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded third-pass entry: `_source_identity_keys_8616` now memoizes the (arch, producer)
identity pair per exact producer-object triple with a pinned reference (the
architecture key is recomputed every call, so in-place arch mutation still
invalidates; a replaced callable is a new object and misses; the underlying
implementation digests keep their per-call file-freshness contract — both
adversarial controls pass, 108/108 battery, red/green
`test_source_identity_keys_reuse_per_producer_triple`). Measured on a stable
build (env-only timing, no rebuilds): `call_stack_effects` dropped
19.46 s → **16.42 s** — so the publish cost is dominated by the conditional
projection's REVALIDATION, not the identity digests. Remaining frontier:
the ~13 s projection revalidation inside `_publish_semantic_artifacts_8616`
(`projection.complete` → per-record `complete_for` re-proof of every call
preservation) plus the ~16 s pre-owner phase; both need the same
one-level-deeper timing split on a STABLE build next. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded second profiling entry: `call_stack_effects` = 4.7 s scoped-input construction +
2.2 s semantic build (×2 rounds; the builder itself is fast: summaries 0.02 s,
effects ~1 s) + **11.1 s inside `_publish_semantic_artifacts_8616`** (the
conditional branch: projection revalidation + attach + the IR-evidence
recording whose default source observation re-streams module-file digests) +
1.3 s record-info — the digest streaming of multi-megabyte compiled modules
on every observation is the dominant recurring cost, but memoizing it on
file stat identity is UNSOUND by this repo's own adversarial control
(`test_class_implementation_digest_reads_current_module_bytes` rewrites
content preserving mtime/size and requires invalidation) — attempted and
reverted (`round8-tests.log` 2 failed → reverted → 73 passed). Threading the
builder's already-observed revision into the record instead produced
`IR evidence is stale` (the evaluator compares against a fresh boundary
observation; `simple-revfix-120.log`) — also reverted. Measurement caution:
every .so rebuild changes producer digests and invalidates the cross-run
caches, so probe-instrumented builds run much slower than stable ones —
profile only on stable builds with warm caches. Remaining sound directions:
reduce the NUMBER of observations (batch or reuse one observation within a
single synchronous preparation for arch+producer identity — identity keys
per project instance), or speed the observation itself. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded first profiling entry:
the "condition_materialization:provenance" stage label is STALE — it is set at
condition_materialization.py:3861 and never updated, so every later phase
inherits it in timeout messages. Direct probes showed the named suspects are
innocent: `classify_condition_evidence_closure_8616` runs in 0.001 s and the
provenance replay is a cache hit. The real distribution (INERTIA_DEBUG_TIMING
run, `simple-timing-120b.log`): ~29 s before the first semantic owner
(discovery + declared admission + selector collection), then **one owner —
`call_stack_effects` — takes 19.46 s alone** (the semantic SSA build with
callee closures and selector records on an 18-block function; every other
owner is ≤0.42 s), ~2 s of remaining owners, and a ~14 s tail before the
120 s budget dies. The 480 s run spends its remainder in the unprofiled
postprocess stretch. Two named hotspots to attack: (1) the
`call_stack_effects` owner's per-round re-proving — the callee-closure
session retains closures per resolution but the two prepare rounds rebuild
them; a cross-round retained-closure reuse within one synchronous
preparation (not the rejected cross-request verdict cache) is the sound
direction; (2) the unprofiled postprocess span — add the same owner timing
gates there first. Note: runs with env-diagnostics enabled died earlier than
runs without on two occasions (`simple-passprof-120.log`,
`simple-allprobe-480.log` — zero probe lines) while identical no-probe runs
reached the owners; treat that correlation as unexplained until reproduced.
Battery 109/109 green (`round7-final.log`); all probes removed; acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixth-pass entry (second crash): the second crash reproduced safely in
a focused test — under compilation the bound-method-tuple loop in
`_PostprocessPassRun8616.apply_step_8616` handed the loop variable to the
call site as a ``bool`` (interpreted runs were unaffected; in the deep
pipeline the same misdispatch surfaced as the SIGSEGV's corrupted callable).
The five gates are now explicit sequential calls with identical semantics
(``result = self.<gate>(); if result is not None: return result``), and
`tests/postprocess/test_postprocess_pass_run_dispatch.py` (registered in both
ownership catalogs) drives all five gates plus the step call end to end —
red under the old loop, green after. Evidence: `pp-dispatch-test*.log`,
`gdb-segv5.log` (old), `simple-diag480b.log` (no crash at 480 s). With both
crashes fixed, the 120 s and 480 s runs both end in a **clean timeout** with
no native failure: the remaining frontier is performance in the
`condition_materialization:provenance` stage label's continuation
(`replay_codegen_structured_condition_segment_provenance_8616` and the
evidence-closure classification in condition_materialization.py:3861-3876);
INERTIA_DEBUG_CONDITION_MATERIALIZATION events do not surface through the
fork child's logging, so the next step is a timing/env probe inside the
replay. Focused battery 87/87 green (`round6-final-battery.log`); the two
lint findings in decompiler_postprocess_stage.py are the pre-existing
``tuple(sorted(tuple(...)))`` pattern at HEAD. Acceptance remains **0/16 and
0/118**; diff saved at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifth-pass entry (first SIGSEGV): the lowering crash was NOT a cyclic AST. Under gdb (unstripped
rebuilds) the crash is a NULL dereference in compiled code:
`recover_dword_global_zero_test_evidence_8616` executed
`reg_sources.pop(reg_name, None)` on a value-typed dict, and Cython's
generated result check (`PyTuple_CheckExact` on the pop result) dereferenced
NULL. All four `reg_sources.pop(key, None)` sites now use the equivalent
membership-guarded `del` (focused lowering modules 14/14 green). With that
fix the 120-second MAIN run **no longer crashes**: it advances through the
full structuring pass suite and times out inside
`condition_materialization:provenance` (clean timeout, exit 3). A one-off
480-second diagnostic run (the plan's documented diagnostic exception)
advances into postprocess and hits a SECOND compiled crash, pinpointed with
an unstripped `decompiler_postprocess_stage` build:
`_PostprocessPassRun8616.apply_step_8616` → `__Pyx_PyObject_FastCallDict`
with a corrupted callable (frames at C:320992/321290; the call target reads
as `_PyRuntime+345464` — a dangling/mis-dispatched step function reference).
Evidence: `gdb-segv2.log`–`gdb-segv5.log`, `simple-popfix-120.log`,
`simple-diag480.log`, `simple-round5-final.log`. Next: fix the
`apply_step_8616` dispatch crash (likely a Cython cclass-attribute or
vectorcall interaction — reproduce in a focused postprocess test first),
then the condition-materialization provenance pass's 120-second overrun.
Acceptance remains **0/16 and 0/118**; diff saved at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourth-pass entry (master root cause):
and fixed; MAIN reaches lowering for the first time): the entire declared-lane
"circularity" was a symptom of one compiled-arithmetic defect.
`_eval_binary_op_8616` computed its wrap mask as `(1 << width) - 1`; under the
compiled tree the literal ``1`` is a C ``int``, so widths 32/64 hit C undefined
behavior (x86 masks the shift count) and produced mask **0** — every 32/64-bit
whitelisted binop evaluated to 0. The invocation census therefore could not
prove any segmented address (``SS<<4 + SP-2`` → 0), refusing every domain with
``store_address_unproven`` at the first instruction; that single zero-mask also
explained the 21 pre-existing test failures of the ``store_address_unproven``
fixture family. Repairs, all with the object-arithmetic width-mask owner
(`_width_mask_8616`) and widened ``object`` signatures for full-width unsigned
64-bit values (which exceed signed longlong): real16_invocation_domain
(`_eval_binary_op_8616`/`_eval_comparison_or_product_8616`) and
real16_edge_feasibility8616 (12 ``width_mask`` params + comparison locals);
real16_wide_multiply8616 operands. Evidence: direct probes (Add32 512+4 was 0,
now 516; Shl32 512<<4 was 0, now 8192), red/green regression in
`tests/ir/test_real16_scalar_comparison.py` (12 new width cases; module fully
green incl. the CmpLE64S full-width case), and **18 of 21 pre-existing
failures repaired** across the scoped-route modules (131 passed / 3 failed
battery; the 3 are baselined unrelated failures). With the mask fixed, all
four per-callsite domain derivations succeed in-CLI (MAIN 20/20, classify
81/81, sum_to 539/539, switch_fold chained 1117/1117 — zero failures).

Two compiled-strictness follow-ups fixed on the newly-reached path: the typed
dict `.get(..., ())` default in segment_stack_restore_carriers (compiled
dicts require a `set` default; now `_NO_ROLES_8616`), and — design wiring,
not defects — the declared-entry branch of `apply_x86_16_vex_ir_artifact` now
binds the codegen function's source owner (the declared bundle never
publishes universally, and kb.functions lacks the declared entry), and the
scoped branch of `_publish_semantic_artifacts_8616` now records the IR
lifecycle evidence for its conditional projection (the designed
attach-without-publish path previously left the IR stage permanently
untracked). With these, **MAIN's declared scope proves in-CLI for the first
time** (`retained_input=DeclaredEntryPipeline8616`), structuring runs, and
lowering is reached. The new frontier is a **SIGSEGV**: a cyclic structured
AST drives one of segmented_global_loads' self-recursive `cython.ccall`
walkers into unbounded C-level recursion (same-PC frames in the faulthandler
C stack; compiled recursion has no Python recursion-limit guard). Evidence:
`simple-wired2-120.log`, `simple-round4-final.log` (fork child killed by
SIGSEGV), C stack in `simple-wired-fh.log`. Next: find where the structured
AST gains a cycle (structuring/rewrite boundary) or bound the walker; this is
the only remaining blocker between MAIN and generated C. Acceptance remains
**0/16 and 0/118**; diff saved at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded third-pass entry (knot map):
following HANDOFF item 1, the switch_fold (0x225a) integration was traced to
its true root and is a **circular dependency inside the deferred declared
route**, not a missing mechanism. The conditional-indirect-edge path EXISTS
(`_scoped_callee_boundary_8616` caller-scope fallback →
`discover_invocation_indirect_target_8616` → `ConditionalIndirectEdge8616` →
boundary census), and one real wiring defect was fixed:
`_construct_chained_nested_scope_8616` now threads `caller_scope=scope` into
its boundary call (matching the sibling call in `_raw_callee_call_scope_8616`;
one-line diff, verified non-regressive: identical pre-existing failure sets
on `test_scoped_indirect_target_view`/`test_pending_indirect_terminal`/
`test_forward_declared_call_scope` before and after — those modules carry 21
pre-existing compiled-tree failures of the `store_address_unproven` fixture
family, a separate debt). The live refusal chain, each step observed
(`simple-scb-dbg60.log`, `simple-bdr-dbg60.log`): the deferred route's
binding-first ordering means `_bind_deferred_raw_callee_scope_8616` runs
`_construct_direct_near_call_target_binding_from_decoded_8616`, whose factory
`_construct_declared_invocation_domain_8616` returns None (the same
constructor that refuses MAIN's entry-level scope), so the binding fails
`selector_window_unproved`, so the conditional callee boundary is never
reached, so the selector obligation `CALLEE_MISSING @0x22b1` never
discharges, so the entry scope cannot be constructed — a closed loop. The
escape must break the binding-first order for conditional callees (for
example: resolve the conditional boundary and pending scoped closure in the
record-pool phase BEFORE the caller binding, or supply a caller-scope
authority that does not require the completed caller domain) without
weakening the selector-window check. Acceptance remains **0/16 and 0/118**;
updated diff saved at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Current concrete blocker (2026-11-14, second repair): the compiled-migration
landmine below the fingerprint fix was that the entire function
source-observation subsystem was blind under compilation.
`_implementation_digest_8616` only knew Python `FunctionType` producers, and
`_source_identity_keys_8616` rejected non-`FunctionType` producers outright, so
under the compiled tree every
`observed_function_source_revision_8616` returned None (`identity-keys-none`),
every `publish_function_ir_artifact_8616` refused `source_unavailable`, the
on-demand callee import could never register classify/sum_to, and the declared
selector collapsed to CALLEE_MISSING. Repairs in
`inertia/ir/function_readiness_contracts.py`: a compiled extension callable
now binds through its defining module's loaded file bytes plus qualified name
(`_compiled_callable_digest_8616`, same authority model the class digest
already used), the producer gate delegates to the digest, closure cells over
compiled callables encode through the digest (`impl:` constants), and instances
fall back to their type's `__qualname__`. Evidence: 28 previously failing
`tests/ir/test_function_readiness.py` tests now pass (47/47; red/green
`compiled-digest-red.log`/`readiness-green*.log`); scoped MyPy matches the
47-error baseline exactly (`mypy-final.log`); the one remaining lint finding
in the module is the pre-existing `tuple(sorted(tuple(...)))` at HEAD.

After this repair the ordinary SIMPLE MAIN run resolves classify (0x2212) and
sum_to (0x223a) end to end inside the CLI for the first time: their on-demand
mapped-entry import publishes, attests and closes (importer trace
`simple-imp-dbg60.log`/`simple-imp3-dbg60.log`). The remaining blocker chain
is now a single known integration gap: switch_fold (0x225a) has no
mapped-entry boundary (its CS-indexed indirect jump table — the open
"scoped callee-boundary integration point" from 2026-11-11), and the declared
bundle's MAIN artifact is intentionally never published
(`_attach_vex_ir_surface_8616` publishes only unscoped artifacts), so with the
selector still refusing on switch_fold the IR lifecycle stage stays untracked
and structuring refuses `Alias consumption refused: IR stage_not_produced`
(`simple-round2-final60c.log`, exit 4, no C). Acceptance remains **0/16 round
trips and 0/118 matrix cells**. Working diff saved:
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Earlier 2026-11-14 state: the workspace now runs the Cython-migrated
tree (commit 791b4e1a0) with 32 compiled venv angr modules. First post-migration
SIMPLE MAIN runs crashed before any verdict: compiled `SPropagator.replace`
rejected the `defaultdict` its own `_analyze` passes (`TypeError: expected dict`),
violating the migration's own CPython-equivalence goal. All 32 Cython-built venv
angr modules were rebuilt with `# cython: annotation_typing=False` (script and
receipts: `.cache/agent-tool-output/rebuild-venv-annotation-typing.sh`,
`rebuild-venv-annot.log`, 32 OK / 0 FAIL). That restored runnability, not
acceptance.

The unanalyzed last November run (`simple-mixed-seal60.log`) in fact ended at
`allocation convergence refused: fingerprint: unsupported expression form
NoneType/None` for MAIN 0x2291. Root cause, captured with INERTIA_AF_DBG path
tracking: the fingerprint keyers read classic-angr field names while the
installed rustylib dialect stores different ones — `Extract.offset/.base`
(keyer read `bit_offset`/`operand`; MAIN's self-XOR chain
`Extract(Conv(...)) Xor Extract(Conv(...))` refused the whole function),
`Insert.base/offset/value` (read `src`/`dst`), width fields `bits` (read
`size`), `Load.guard/.alt`, `Store.guard`, `SideEffectStatement.fp_ret_expr`,
`CAS.endness`, `DirtyStatement.dirty` (read `cee`), and Convert/Reinterpret
type fields. `inertia/frontend/x86_16/variable_allocation_convergence.py` now
keys the dialect's real constructor surface (verified against the venv marker
classes); red/green regressions in
`tests/frontend/test_native_variable_allocation_restart.py`
(`dialect-red.log`/`dialect-green*.log`; 23+11 focused tests pass; the
module's two lint findings and its MyPy 412-error baseline are pre-existing
debt, unchanged by the fix). No corpus acceptance follows from this repair
alone.

After the fingerprint fix, the ordinary SIMPLE MAIN run passes native variable
recovery for the first time and stops at a fully pinned typed chain (each step
observed with env-gated diagnostics, all since removed): structuring refuses
`Alias consumption refused: IR evidence is unknown_refuse / stage_not_produced`
because the retained input is `UnprovedDeclaredEntry8616`; its selector is
`REFUSED` with obligation `CALLEE_MISSING @0x229b → 0x2212` at work 107/1875 —
not a budget refusal. The scoped collection
(`ScopedSelectorCollection8616.collect`) selected only `0x22b1` (classify and
sum_to already have exact boundaries), produced three records for
0x229b/0x22a6/0x22b1, and the acceptance filter dropped all three:
`required_scope=None`, `callee=None`, `binding=ok`,
failure `entry_domain_call_callee_incomplete`. Per-callsite: the direct binding
fails `selector_window_unproved`; the deferred raw-callee route then finds no
universal closure for any of classify/sum_to/switch_fold; classify's
chained-invocation construction refuses outright, and sum_to/switch_fold
construct but the route still refuses. This is the same integration family the
2026-11-11 sessions localized (scoped callee-boundary retry / selector-window
proof at direct binding), now reproduced inside the ordinary CLI with a
complete typed chain and no budget pressure. Logs:
`simple-af-dbg60*.log`, `simple-prep-dbg60*.log`, `simple-sel-dbg60.log`,
`simple-coll-dbg60*.log`, `simple-pool-dbg60.log`, `simple-raw-dbg60.log`,
`simple-final-clean60.log` (all exit 4, no C emitted). Acceptance remains
**0/16 round trips and 0/118 matrix cells**.

Previous blocker (2026-11-11): the normal SIMPLE MAIN run now
materializes all five jump-domain edges: counts **18/5/5/5/0**. Application
then refuses because CALL dependencies cannot be freshly closed
(`APPLICATION_REFUSED`, `STALE_INPUT`/`STALE_SOURCE`):
`simple-snapshot-final60.log`, exit 4. The unchanged-producer observer confirms
that the first selector batch succeeds at work 118207, while application's
fresh selector batch reaches **128302/128000**, with about 31 seconds remaining
(`call-consumer-final-observations.jsonl`). No function C is emitted; actual
acceptance remains **0/16 and 0/118**. All time/work/cache limits are unchanged.

The open repair authenticates an offered root without repeating its resolver,
snapshots each shared CALL index once per fresh proof graph, and shares only
the beginning scoped-record snapshot within a synchronous selector batch.
Fresh closure authentication, ending snapshots and late-mutation refusals
remain mandatory. The two-CALL resource regression now fits 6500 work
(previously 7529). Final scoped cohort: **51 passed, 7 skipped** (canonical
BITNBR not staged); scoped lint and MyPy pass. Earlier actual attempts sometimes
stopped at the selector deadline under host load; they are not acceptance.
Next: combine compatible collection obligations into one fresh native seal,
without weakening target or CS requirements, then repeat normal SIMPLE and
the required full acceptance gates. This coherent repair remains open until
actual generated-C acceptance increases.

Declared scoped CALL-target follow-up (2026-11-11): a native two-CALL
regression reproduced `UNPROVED` admission for valid original scoped callee
records. The view producer had omitted their explicitly supplied root scope,
and declared target admission only consumed selector-projection records.
The producer now retains the conditional root; application consumes the full
canonical CALL dependencies and native continuations while preserving original
records and raw operands. Scoped lint passed; focused native tests passed,
including native corruption, foreign scope, altered target and late-mutation
controls. Evidence and preimages are in `parent-declared-scoped-target/`.
The actual SIMPLE retry still exited 4 with `APPLICATION_EMPTY`; a subsequent
observed run stopped earlier at `scope_unbound`. No corpus acceptance follows.
The full architecture check remains failed on files outside this change:
`render_compat.py`, `cli_access_profiles.py`, `cli_storage_objects.py`, and
`hotspot_import.py`; retain `scoped-target-architecture.log` for diagnostics.
Declared-entry errors now retain typed selector verdict and per-CALL refusal
states to make the normal CLI's next failure actionable without an observer.

Allocation fingerprint follow-up (2026-11-11): an observed actual CLI run
refused `fingerprint: unsupported expression form NoneType/None`. The installed
native AIL contract permits absent incoming Phi values, and a focused native
regression independently reproduced that exact fingerprint refusal. The
frontend adapter now records an explicit absent-Phi-input structural key while
retaining the predecessor and still refusing missing required expressions.
Scoped lint passed; all 32 tests in the native allocation restart and Lowering
convergence modules passed. Preimages, diff and review are retained in
`parent-phi-fingerprint/`. The original CLI exception's parent expression was
not captured: a later observer run stopped earlier at `scope_unbound`. This
fix therefore remains a component result, not a claim that SIMPLE is fixed.
The uninstrumented post-fix CLI retry (`simple-phi-fingerprint60.log`)
finished with exit 4 and `scope_unbound`, before allocation; tail validation is
uncollected and no function C was written. It neither validates the full function
nor exercises the new Phi handling end to end. All probes are terminal.

Latest standalone selector evidence (2026-11-11): the unchanged-limit
`selector-native-binding-counts` probe completed with `proven_conditional`,
all five CALL edges preserved, and a successful `ScopedIndirectTargetView8616`
projection for `switch_fold` at `0x225a`. It used 19836 local/55598 shared work,
22.01 seconds elapsed and 21.56 seconds CPU. The observer only recorded native
callee sizes and did not replace proof producers. This is component evidence,
not generated C, tail validation, or round-trip acceptance. The subsequent
actual SIMPLE retry is recorded in `simple-selector-indirect-proven60.log`.
That actual retry is terminal, exit 4: `APPLICATION_EMPTY`, tail validation
uncollected, and no output C directory. It does not establish that the actual
CLI selector succeeded merely because the separate standalone probe did.
Subsequent standalone preparation observations instead refused `scope_unbound`.
The stage trace (`simple-entry-stages-result.json`) records the selector refusing
at 26.83 seconds elapsed, with 33044 shared work and 23.44 seconds remaining in
the shared request. Later scope authentication exhausted the original shared
50-second deadline at 61842 work, below the 128000 cap. These are distinct runs;
the exact CALL-target admission reason in the actual `APPLICATION_EMPTY` run
is still unobserved. Neither guard relaxation nor budget expansion is justified.

Bounded follow-up (2026-11-11): the selector recheck again refused
`DEADLINE_EXCEEDED` before reaching the indirect-control consumer (27.38 seconds
elapsed, 18.09 seconds CPU; 1249 local/20741 shared work). A separate diagnostic
cProfile run identified 153183 native term comparisons and 73252 sequence
comparisons; profiling perturbs timing and does not establish acceptance.
Raw data is retained as `selector-indirect-proof.pstats` and
`selector-indirect-profile-summary.json` in the resume directory. The native
comparator already memoizes within each comparison; do not add redundant caches
or bypass fresh source binding. No production edits resulted from this profile.
The root filesystem subsequently reported no free space, causing intermittent
sandbox startup failures. `/home` retained 13 GiB free, and the existing plan
was checked intact after failed writes. This environmental issue is separate
from the previously observed proof deadline. Acceptance remains unchanged.

Provisional indirect-control consumer (2026-11-11): selector CFG induction and
control binding now consume `ScopedIndirectTargetView8616` through fresh scoped
projection, exact native-byte/instruction binding and target geometry. Pending
marker discharge is restricted to the proved block. Scoped lint and startup
architecture passed. The focused run completed with 70 passed and one
`DEADLINE_EXCEEDED` failure in the existing conditional near-return test; all
eight new binding tests passed. Both exact preimage and candidate controls later
passed at unchanged limits, although an earlier isolated candidate retry failed
the deadline. The optional timing observer captured no calls and is not CPU evidence.
A further native-marker regression caught a wrong `IRRefusal.addr` access;
the consumer now uses the authoritative `block_addr`. Marker/corruption and
near-return controls passed together (two tests). Final scoped lint passed;
explicit MyPy on both consumers reports only the two existing baseline errors.
No new corpus acceptance is claimed. Candidate/preimages/review and the unresolved exploratory caller-fixture
diagnostic are retained in `parent-selector-indirect-control/`; the live test
results and continuation steps are recorded in the resume `CONTINUE.md`.

The actual indirect-consumer SIMPLE retry reached the unchanged outer supervisor
limit (exit 124), without a function verdict or accepted C. Its recovery banner
appeared about 80 seconds after log creation, leaving about 40 seconds of the
120-second process envelope. The standalone probe also stopped before reaching
the indirect consumer: `DEADLINE_EXCEEDED`, no call edges, 33.61 wall / 15.53 CPU
seconds and 6,427 shared work units. Integration correctness remains unverified.
Separate `--help` import profiling found 38.10 seconds cumulative beneath
`direct_request_fast_path`, including 18.71 seconds for `default_signature_catalog`
and 17.19 seconds for `cache_source_manifest`. These overlapping times must not
be summed. Inspect eager imports and preserve all cache source fingerprints and
the original acceptance limits; faster help alone is not completion.

Selector loop-entry correction (2026-11-11): two real native loop layouts
reproduced `cs_unbound`. The solver now distinguishes unvisited predecessor
edges from visited states with unknown registers and propagates only from
reached predecessors. Bounded convergence, full equation replay, native checks
and source seals remain mandatory. The focused suite passed **59 tests**, with
14 BITNBR-dependent tests skipped because their corpus fixture is not staged;
scoped lint passed. Scoped MyPy still reports the same two baseline errors.

The ordinary SIMPLE retry exits 4 with **`APPLICATION_EMPTY`**, rather than the
earlier `SCOPE_UNBOUND`; tail validation remains uncollected and no C is accepted.
A separate one-function observer completed in 22.12 wall / 20.70 CPU seconds:
all five calls retain segment effects, and only switch-fold remains refused.
Its authenticated callee carries `ScopedIndirectTargetView8616`, unsupported by
the selector's near-return-only conditional projection/control consumers.
Sum-to's loop and classify no longer produce selector obligations in that probe.
The next repair must consume the existing invocation-scoped indirect-target
authority without bypassing native control binding or guessing a target.
Evidence: `parent-selector-loop-entry/`, `selector-loop-corrected-records-result.json`
under the resume directory; logs `selector-loop-entry-focused.log` and
`simple-selector-loop-entry60.log` under `.cache/agent-tool-output/`.
Acceptance remains **0/16 round trips and 0/118 matrix cells**.

Retained native-callee correction (2026-11-11): selector induction previously
required a conditional near-return CFG view even for authenticated raw-native
callee records. A real `MOV AX,7; RET` regression failed for that reason while
failed-record and foreign-artifact controls refused correctly. Native records
now retain authentication and use the ordinary closed-native-CFG path; conditional
near-return records retain their projection requirements. The focused suite
passed 55 tests, including changed-native-byte refusal, and scoped lint passed.
Scoped MyPy reports two `no-any-return` errors also reproduced with exact
pre-change source through MyPy's shadow-file facility.

The ordinary SIMPLE retry still exits 4 with `SCOPE_UNBOUND` and no accepted C.
The subsequent unchanged-limit standalone selector probe completed in 19.42
wall / 18.64 CPU seconds with all five call effects preserved. The old three
generic callee refusals narrowed to an unsupported conditional view for
switch-fold and `FETCH_OUT_OF_WINDOW` / `cs_unbound` at sum-to's loop join.
This is a repaired regression and more precise evidence, not corpus acceptance.
Candidate/preimages/review: `parent-native-selector-callee/`; probe receipt:
`selector-native-callee-result.json` in the resume evidence directory. Logs:
`.cache/agent-tool-output/selector-native-callee-focused.log` and
`.cache/agent-tool-output/simple-native-selector-callee60.log`.

Nested selector deadline follow-up (2026-11-11): nested callsite collection
now receives the earliest selector, request and project deadline. The local
cap restores on exit, including exceptions, without renewing the request or
resetting charged work. All deadline consumers use the effective cap.
Six new baseline cases failed before this change; all eight new cases pass
within the focused candidate run (155 passed, 14 skipped, five failures).
The same five nonleaf-budget integration failures reproduce with the exact
pre-change owner modules (23 passed); they remain open baseline failures.
Additional selector controls passed 78 tests, and scoped lint passed.

The ordinary SIMPLE retry still fails acceptance: exit 4, `SCOPE_UNBOUND`,
tail validation uncollected, no generated C. Its 60-second function and
120-second supervisor limits were unchanged. This is a resource-contract
correction, not an accepted semantic improvement. Acceptance remains
**0/16 round trips and 0/118 matrix cells**. Evidence and four-question review:
`.cache/compiler-coverage-resume-20261110/parent-selector-nested-deadline/`;
runtime log: `.cache/agent-tool-output/simple-nested-deadline60.log`.

The separate selector diagnostic completed in 19.91 wall / 19.65 CPU seconds
with 35,801 shared work units. All five call edges retained segment effects,
but selector induction refused all three callee heads with `CFG_INCOMPLETE`
(unproved scoped callee). This is diagnostic evidence, not full CLI acceptance.
Two subsequent return-observer runs exhausted the selector deadline before
reaching that final check (27.01/15.25 and 31.81/23.96 wall/CPU seconds).
A later host snapshot showed load 22.81 on eight CPUs; contention is plausible,
but these runs do not establish the cause of the earlier CFG refusal.
The next diagnostic must distinguish the retained scoped-view type from
record reauthentication failure without adding proof calls or loosening limits.
Receipts: `selected-call-nested-deadline-result.json`,
`selector-authentication-observer-result.json`, and
`selector-scoped-records-result.json` under the resume evidence directory.

Current cost evidence (2026-11-11): baseline logs also contain normalization
and callee-stub registration; the candidate's core timeout is not evidence of
progress beyond the earlier scope refusal. Worker-thread samples remain in
native lifting, source authentication and invocation/selector proof work.
The first sampler only saw the waiting parent; its data must not be treated
as worker profiling. The all-thread sampler reached the unchanged120s outer
supervisor (exit124), so it provides sampled stacks, not a function verdict.

A separate nine-operation cost observer completed with the ordinary core
timeout (exit3). Its last cumulative snapshot reports **inclusive** CPU/wall
seconds: declared preparation39.12/50.97; selector proof35.79/46.95; scoped
call collection25.94/32.98; five invocation derivations16.03/20.82. Native
surface requests consumed8.88CPU across16 calls. Entry-source digest58 calls
consumed5.50CPU; artifact-body digest41 calls consumed4.84CPU. These nested
totals must not be added. Evidence: `proof-cost-summary.json`,
`proof-cost-observer/`, `simple-proof-cost-observation.log` under the existing
resume/output directories. The candidate's three code/test/doc files still
match their tested hashes.

No optional prefix was selected in a separate residency observation, which
exited4/SCOPE_UNBOUND. Do not implement cache-residency advice on the basis of
that run. Earlier encoder/serialization experiments also did not establish a
safe pipeline improvement. The current concrete target is deadline
propagation: the selector defaults to25s, but nested scoped collection inherits
the enclosing declared census deadline (50s) through `_census_deadline_8616`.
`_Budget.charge` observes the tighter selector deadline only after nested work
returns. A repair must bound the nested work while preserving/restoring the
parent allowance, rather than permanently shrinking or renewing the outer
request. Native/source/call guards and acceptance limits remain mandatory.
No accepted function or round trip is established.

Current scoped-selector prerequisite candidate (2026-11-11): the standalone
SIMPLE selector refuses `CALLEE_MISSING` for `switch_fold` at MAIN callsite
`0x22b1`. A narrow native observation shows ordinary surfaces for `classify`
and `sum_to`, but no closed boundary for `switch_fold`. Scoped collection then
selects only `0x22b1` and accepts no record. Its ordinary invocation census
still requires preceding CALLs; the restricted collection omitted those
prerequisite proofs. Restored-source baseline: selector refused in8.20s wall,
8.01s CPU, work1299/shared2743, with the same obligation. This diagnostic is
not whole-function acceptance (`selected-call-baseline.log`).

`declared_selector_scoped_callee.py` now expands missing-callee requests to
CALLs in the canonical invocation predecessor cone, bounded by instruction
order in the terminal block. It does not demand later calls in that block,
assume address order, grant call effects, or change resource limits. Two
regressions fail on the preimage; scoped lint and126 native/selector controls
pass. The same selector probe now attempts the prerequisite proofs but refuses
`DEADLINE_EXCEEDED`:51.69s wall/44.30s CPU, shared work33475. This does not
increase acceptance. The normal60s SIMPLE retry exits3 with a **core** timeout,
after function normalization and direct-callee stub registration. The earlier
normal retry stopped at SCOPE_UNBOUND, but inspection confirms those earlier
runs also normalized and registered stubs. Therefore the changed terminal
status does **not** establish progress to a later stage. A subsequent run
with a parent-only stack sampler again exits4/SCOPE_UNBOUND. No accepted
function gain is established; tail validation remains uncollected. Evidence:
`simple-prerequisites60.log` and
`parent-selected-call-prerequisites/runtime-result.json`. The next diagnostic
must sample the actual forked CLI worker, not the parent waiting for its
result. The narrower selector probe does not reproduce all CLI discovery
and context state. Evidence and review:
`.cache/compiler-coverage-resume-20261110/parent-selected-call-prerequisites/`.

The prior scratch-source isolation experiment is **withdrawn**, despite104
focused passes: `_PrefixSourceBindings8616` explicitly requires shared
invalidation so scratch scopes cannot hide missing authority. Independent
source records had not been shown to preserve that contract and produced no
accepted corpus gain. Its three files were restored from hash-checked exact
preimages; candidate code and results remain in
`parent-scratch-source-isolation/withdrawn-candidate/` and `withdrawal.json`.
Earlier budget-reservation work and unrelated edits were preserved. The normal
SIMPLE retry for that withdrawn experiment exited4/SCOPE_UNBOUND; a candidate
observer timed out. Do not treat either as an accepted repair.

Earlier SIMPLE work-allocation observation (2026-11-11; superseded next steps): the context-identity
observer completed with exit 4. Its three successful `sum_to` simulations and
one exhausted simulation belonged to four distinct proof contexts, although
they shared an artifact identity. This does not support a context-local cache
as a remedy for the observed repetition. Evidence:
`.cache/compiler-coverage-resume-20261110/simple-loop-context-analysis.json`;
full run: `.cache/agent-tool-output/simple-loop-context-observation.log`.

A separate production observation, without producer replacement, recorded 35
completed callee/scope operations. Successful `sum_to` calls charged 1,469 units
for optional feasibility and 2,574 for mandatory simulation. A later proof
context entered MAIN simulation already at 17,346 units; its first `classify`
simulation returned a typed failure at 18,922 units. This run alone does not
identify that typed failure's reason: the observer retained the result type,
not its fields. The command exited 4 with `SCOPE_UNBOUND` and CLI
`validation=failed`, not semantic equivalence. The next diagnostic must locate
work charged before MAIN simulation and retain typed failure reasons, rather
than assume optional loop feasibility is the remaining cause. Evidence:
`.cache/compiler-coverage-resume-20261110/context-cost-analysis.json` and
`.cache/agent-tool-output/simple-context-cost-observation.log`. Both observer
runs are terminal; acceptance remains **0/16 and 0/118**.

Native build recovery: dangling `.cache/mypyc` and `.cache/cython-vex` links
were preserved before replacing them with local build directories. The VEX
build exited 0, and the strict mypyc import smoke passed for all 39 modules
without forcing a Python-backend fallback. Evidence: `cython-vex-build-after-cache-repair.log`
and `mypyc-after-vex-repair.log` under `.cache/agent-tool-output/`. The full
`quality-fast` rerun passed groups of 309, 1,509 and 26 tests, but its large
pipeline group was interrupted after reported failures, deadline exhaustion
and memory-allocation failures under contention. In particular,
`test_loop_constant_scratch_register[msc8-none]` passed alone but failed after
20 tests in its containing module; the proof refusal remains unresolved.
Full gate evidence is `quality-fast-after-native-cache-repair.log`; no clean
gate or compiler round-trip acceptance is claimed.

A separate per-case diagnostic run, `first16-individual-current/` under the
evidence root, completed all 16 frozen starters with unchanged budgets:
15 decompile timeouts and one original-build failure; **0 accepted**. Original
build and execution passed for 15 cases. All 1,353 tracked source/input hashes
were unchanged across that run. It overlapped the gate, so these contended
timings cannot establish a performance improvement. See `parent-summary.json`
and the retained per-case logs in that directory.

The Microsoft comparison build produced a fresh, nonempty executable that the
harness rejected because DOS write timestamps have two-second granularity.
The reviewed repair is now integrated: clear and verify removal of prior
artifacts before each stage, require completion evidence, and allow strictly
less than two seconds of timestamp quantization. Missing, empty and genuinely
stale artifacts remain failures. Scoped lint and production-file type checking passed. The first canonical
regression run passed 144 tests; two pre-existing default-registry controls
expected KvikDOS drift instead of the earlier missing-DOSBox refusal. Their
helper now checks both configured runners. The final run passed 145 tests;
the process-cleanup timing control failed at 1.80 seconds against its unchanged
1.50-second ceiling under host contention (it passed in the earlier run).
Both registry controls now pass. See `canonical-ts-tests-final.log`; this is
not a clean module or full-gate result.
All four fresh native compiler probes passed and their new registry was admitted
by the normal loader (`timestamp-profile-admission.json`,
`toolchains-dosbox-timestamp-fixed.json`). The affected Microsoft comparison
case now builds and runs successfully (exit 255) with unchanged budgets,
then times out during decompilation: `case000-timestamp-fixed/case-000/coverage-result.json`.
The rebuilt executable is byte-identical to the previously rejected artifact
(`timestamp-affected-case-receipt.json`). The artifact rejection is repaired;
the round trip remains unaccepted. The isolated
native build/run and 18 independent timestamp controls also passed; none of
these results constitutes a decompiler round trip.

A provisional universal-closure trial now occupies the canonical
`inertia/ir/entry_domain_call_preservation.py`, with a hash-checked preimage
and `tests/ir/test_fresh_universal_closure.py`. It skips only the immediate
repeat of a fresh universal closure verdict; scoped and retained consumption
keep their evidence revalidation. The isolated candidate passed 23 tests;
the independent baseline reproduced the extra replay. The isolated MAIN
attempt was refused by startup architecture checks because the copied
package did not have canonical repository paths; it supplied no decompilation
evidence. Canonical lint and startup architecture checks passed. Scoped
type checking now reports the same 38 errors as the independent preimage,
with no added errors; it is not a clean typing gate. The new regression is
registered in the authoritative `reference/components/decompiler.json` and
its compatibility catalog. All 62 canonical freshness, mutation, scoped-consumption and budget controls
passed (`universal-canonical-controls-v3.log`). Normal-CLI MAIN verification
still timed out at 60 seconds and generated no C
(`universal-canonical-main60-result.json`). A separate isolated encoder trial
now tests avoiding unused record-factory allocation on operation-local memo
hits. Both native variants built and passed all 98 graph controls. Canonical
encoder source and its matching native bundle remain unchanged. Paired compiled
CPU ratios were 1.033, 1.031, 1.094 and 0.970 across four synthetic cases;
the candidate is rejected as a general optimization. Evidence: `parent-encoder-factory-trial/native-benchmark.json`.
A second isolated variant moves the memo lookup without repeating it on misses;
its native build and all 98 graph controls passed. Paired compiled CPU ratios
were 1.004, 0.974, 0.893 and 1.124: mixed results, not a general improvement
(`native-benchmark-single_lookup.json`). A real-MAIN artifact benchmark exhausted
its unchanged 120-second bound before reaching encoder timing; it supplies no
real-artifact speed result. The lower-load normal-CLI MAIN retry also exhausted
its unchanged 60-second bound (`universal-main60-lower-load.log`). These trials
remain unaccepted.

An isolated scalar-dispatch shortcut passed 16 differential controls but
duplicated the existing scalar path in `_native_sequence_equal_8616`: lookup
counts were unchanged and CPU ratios were 0.971, 1.035 and 1.067. It is rejected
(`parent-native-leaf-dispatch-trial/measurement.json`). A separate immutable
registry index trial passed 16 differential controls and 23 focused native
binding regressions; its independent baseline also passed those 23 regressions.
After adding fallback on replacement of the derived index, 17 differential
controls passed. Initial synthetic CPU ratios were 1.006, 1.011 and 0.904;
with the extra guard they were 1.168, 0.945 and 0.954. These mixed results do
not establish a real workflow gain. The latest guarded variant still needs
its focused regression rerun if pursued. Its source remains isolated in
`parent-native-indexed-dispatch-trial/`; canonical comparator bytes still match
the pinned preimage. No production comparator change or additional accepted
function is claimed.


A direct raw-MAIN diagnostic completed import in 4.82 seconds: 59 blocks,
3,957 instructions, with 4,182 raw temporary facts and 225 classified/materialized
removals (zero normalization failures). This is a raw surface, not a finished
artifact or accepted function. An isolated native build of the unchanged whole
invocation-domain module was rejected by Cython's parser at its Python type
alias. A generated subset containing the exact 16 comparator definitions built
and passed 16 differential controls; its real raw-MAIN comparison CPU ratio was
0.904. It is not integrated. Evidence: `parent-native-comparator-subset/`.

Selected-stage monitoring of direct artifact construction then narrowed the
cost to repeated target binding. The 120-second diagnostic ended with exit124;
35 completed `_bind_direct_call_target_8616` calls accumulated 80.35 seconds of
inclusive time, versus 10.00 seconds across 11 `_callee_closure_8616` calls.
Individual MAIN callsites 0x1dfd, 0x1e13, 0x1e2a and 0x1e58 took 12.91–18.10
seconds in binding. Inclusive timings overlap enclosing stages and are not a
baseline speed comparison. Producers were not replaced. The earlier normal-CLI
monitor emitted no selected-stage events and provides no stage-cost evidence.
See `callsite-stage-events.jsonl` and `callsite-stage-analysis.json`. The next
investigation is caller-premise construction versus its consumption in direct
near-call binding; scalar/encoder microbenchmarks do not address this evidence.


A narrower trace attributes 69.87 inclusive seconds across ten completed requests
to caller-premise construction, versus 11.01 seconds in 45 binding-core calls.
Normal CLI route observation confirms the direct indexed-Alias preflight asks
for universal SSA before declared-entry preparation
(`cli-route-observer/route-1961268.txt`). A provisional orchestration repair now
selects authenticated exact-head declarations through the IR owner and returns
`DECLARED_ENTRY_DEFERRED` from that optional preflight, without publishing scoped
IR or asserting any global-object requirement. Its new regression failed before
the change on the unwanted universal probe. Focused controls then produced
62 passes and one existing cache-reuse failure; that failure also reproduces
with both changed production files restored to their independent preimages.
Scoped lint passes. The normal MAIN run now reaches decompilation but still
exhausts the unchanged 60-second limit with uncollected tail validation and no
accepted function. This is not delivery. Preimages, hashes and the four-question
review are in `parent-declared-probe-deferral/`; `declared-probe-main60.log` holds
the real run. Post-change observation confirms declared-entry preparation now
runs first (`declared-probe-route-observer/route-1997401.txt`).

A second provisional repair changes bounded native-surface cache eviction to
prefer retaining surfaces with more blocks, using oldest insertion for ties;
the four-record/256-block caps and all source/proof checks remain unchanged.
The new final-rebind regression failed before the change; 73 focused cache,
native-rebind, census and scoped-view tests pass afterward, as does scoped lint.
Inside actual preparation, the selector now returns `proven_conditional` with
zero obligations (`retention-main-selector-result.json`, 11.959 seconds including
construction), versus refusal with five obligations before the change. Its
25-second/20,000-work limits are unchanged. This subproof is not acceptance:
the normal MAIN run still times out at 60 seconds with uncollected tail validation
(`native-retention-main60.log`). A subsequent unmodified-stage observation
reaches CALL collection but refuses the scoped CFG: retained dependencies do not
close over the source CALL census (`retention-declared-stage-error.json`).
A following unchanged-producer observation completes scoped preparation in
44.374 seconds with all 20 source CALL dependencies matched
(`census-declared-observation.log` and `census-declared-stage-events.jsonl`).
The refusal is therefore intermittent in current observations, rather than
evidence that a CALL record is always absent. Scoped-view proof takes 26.588
inclusive seconds, including 12.814 seconds reconstructing the CALL census.
Batch-consumption cost and deadline behavior remain under investigation; no
proof check has been relaxed. A subsequent typed observer explicitly returns
`UnprovedDeclaredEntry8616` with `unknown_refuse` / `scope_absent`, following a
refused selector (`typed-batch-outcomes.jsonl`). An ordinary producer return
must therefore not be counted as scoped proof success. This observation took
54.808 seconds in preparation, including 26.479 in the refusing selector;
contemporaneous host load was roughly 23 on eight CPUs. Timing variability is
not permission to raise proof limits or claim acceptance. Another normal
60-second MAIN run (`typed-outcome-main60.log`) still times out; its worker
observer produced no outcome receipt, so it does not localize the timeout.
A CPU/wall observer then measured 24.226 CPU seconds in the selector's 25.233
wall seconds (`cpu-batch-costs.json`): scheduler waiting alone does not explain
that refusal. The subsequent ordinary CALL collection consumed another 25.587
CPU seconds and ended with `scope_unbound` (`cpu-batch-declared-stage-error.json`).
Native import and artifact-digest reuse remain the investigation target; high
host load is not established as the blocker. A separate-process capacity experiment returned a proven scoped entry with
16 records/256 blocks (41.251 wall seconds,39.257 CPU seconds,227600KiB peak RSS),
versus a CALL-census refusal at four records (50.617 wall seconds,44.859 CPU
seconds,226640KiB peak RSS). This does not establish a function gain. The normal
CLI candidate hit its120-second outer supervisor without a terminal function
result (`capacity16-main60.log`), so the exact four-record preimage was restored
under hash guards (`parent-capacity-trial/result.json`). No capacity change is
integrated and no proof limits are changed.

A fresh normal-CLI boundary observer confirms declared preparation starts in
an angr `Clinic` for MAIN, but records no return before the normal function
request times out (`cli-preparation-observer/`, `cli-preparation-observation.log`).
This does not establish repeated preparation or a successful scoped result.
The smaller SIMPLE starter is the next affected-case check: current declaration
`declared-main-fresh.json` matches the retained Borland SIMPLE binary SHA256
`db648516dff460be1d1c631a492bb010975dd21cf4b197d2496644a50d5b86ab` and its
capture-authentication receipt, selecting entry0x2291 with the table-memory
premise. Older `.cache/simple-main-capture/` paths are absent in this workspace;
`simple-current-identity.json` records the current matches. Its normal60-second MAIN check finishes with `scope_unbound`, not acceptance
(`simple-main-current60.log`). Replay observation also produces
`application_empty`; the earlier derivation refuses with
`census_work_exceeded` at the sum_to call0x22a6 (539 raw/normalized/classified
facts,538 materialized,one failure). The budget observer locates the local
20,007/20,000 exhaustion inside optional callee feasibility before mandatory
simulation; shared work is56,638/128,000, so the local limit is decisive.
Evidence: `simple-auth-observer/`, `simple-budget-observer/`.

An unconditional full-scope cyclic bypass was rejected despite89 passing
focused controls: a native cyclic guard with an unreachable self-modifying
write passes the pre-edit orchestrator but the candidate refuses
`code_write_violation`. Its normal SIMPLE run still failed. Exact preimages,
including the attempted geometry-advice changes, were restored; retained
comparison is `cyclic-pruning-preservation-result.json` and rejected source is
under `parent-cyclic-feasibility/`.

The replacement candidate preserves optional pruning but offers an unordered
refinement only half of the remaining local work, leaving room for required
simulation. Ordered refinement keeps its original allowance; actual work and
all original limits remain accounted. Native live/dead code-write controls
pass before this change, while a new optional-exhaustion regression fails as
expected. Scoped lint and all91 focused controls pass (`callee-reservation-controls.log`).
Scoped MyPy passes for both the exact pre-edit shadow and current owner.
The normal SIMPLE retry still exits4 with `scope_unbound`
(`simple-main-reservation60.log`), so no function or matrix gain is claimed.
Post-change observation shows exhaustion has moved into mandatory simulation:
20,001 units at instruction simulation and20,026 at block rebinding, against
the unchanged20,000 local limit (`simple-reservation-observer/`).
The next trace finds five successful sum_to simulations that converge in at
most five visits per block (0.113–0.340CPU seconds), plus two attempts that
exhaust work after only three/one block visits. All seven have the same recorded
register/known-memory/unknown-memory input hash. Thus nonconvergence or lost
argument transport is not established; repeated attempts with depleted work
are the next target (`simple-loop-analysis.json`, `simple-loop-observer/`).
Context identity and complete source/input freshness still need checking before
any reuse is considered. Preimages, hashes and review are in
`parent-callee-budget-reservation/`.

Preimages and review are in `parent-native-cache-retention/`.
Acceptance remains **0/16 starter round trips and 0/118 matrix cells**.

Supporting WIP: the pure Python-code encoding candidate passed 14 independent
baseline-equivalence, depth, mutable-constant/default/closure and deep-refusal
controls. Only successful encodings of proved-immutable code-value graphs are
retained, with code identity/depth keys, strong references and a 4,096-entry cap;
source/native/artifact verdicts remain freshly observed. This is not delivered
compiler coverage: the real MAIN run still times out and emits no C. Review:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-code-fingerprint/PARENT_REVIEW.md`.
The recursive timing sums are inclusive and do not prove a whole-pipeline gain;
normal admission completed at unchanged 101,873 work units, 49.42 wall/48.93 CPU
seconds. The cause of timing variation has not been isolated. The canonical-body
serialization follow-up finished without a patch: all six owned files match
its baseline hashes. Parent foreign-payload codec controls pass (23 tests),
but this adds no accepted functions. Worker stage measurements identify graph
canonicalization as the dominant digest cost; those timings remain diagnostic,
not independently established pipeline savings. Evidence:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-body-serialization/PARENT_REVIEW.md`.
Current parent CLI verification of helper0x1ce2 on the declared BC31 binary
exits0 with statusOK, validation=passed and emitted C, at ordinary60s timeout.
Receipt: `.cache/compiler-coverage-resume-20261110/cmp-helper-full-route-baseline/parent-receipt.json`.
The separate near-call intake rejects its three incoming edges as
`entry_ambiguous`, but the normal pipeline succeeds; this narrow refusal does
not justify changing multi-caller authority. Legacy0x102c2 maps to0x1ce2 when
the load base changes from0x10000 to0x1a20. Work returns to repeated boundary
coverage authentication in MAIN, with the original worker deadline and all
freshness/cardinality gates preserved. The helper baseline is not a new
accepted round trip or evidence of an improvement.
The boundary-local memo experiment was not retained: real MAIN still timed
out with validation uncollected, and measured bindings remained153/51blocks.
Its two owned files were restored to verified dirty preimages;16focused tests
pass. Candidate and parent review remain under
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-boundary-observation/`.
The immediate producer/caller repeat was in `_caller_premise_surface_8616`.
It now consumes the freshly produced typed failure; retained/public coverage
checks still reauthenticate. Parent native-byte and registry-republication
controls within one traversal both pass, and the supported catalog checker
passes. Worker reports3focused and67neighbor tests plus lint passed.
Admission work fell101873→101715 at unchanged128000 limit, but MAIN still
times out60s with validation uncollected and no C. This remains supporting
WIP, not a function gain. Parent review and hashes:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-fresh-caller-observation/PARENT_REVIEW.md`.
The graph profiling follow-up identified no safe local encoder repair and
left all four owned files byte-identical. Its interpreted profile includes
Cython-Shadow costs absent from the compiled backend; no production gain was
claimed. Next work measures whether fresh live-to-existing-snapshot comparison
can avoid table reconstruction in the scoped native seal while preserving
all current-field, snapshot-canonicality and refusal checks. This is an
investigated hypothesis, with no patch retained: the current-source capture
subset measured22calls/3.21s, but a generic matcher would duplicate schemas
and miss computed observation callbacks. All four owned files remained
baseline-identical. No cross-request verdict cache or budget increase is
authorized.

The traversal-wide closure-verdict cache from Devin `married-cormorant` was
rejected and removed after independent review. Its final code accepted changed
native bytes and changed segment-state facts between queries in the same
ambient traversal; both parent controls failed. The final MAIN run also still
timed out with validation uncollected. Exact dirty pre-worker closure source
was restored after the session exited, with final source hashes checked before
restoration. Two permanent same-traversal freshness controls were retained;
scoped lint and 49 closure/preservation/nonleaf tests pass. Candidate archives,
review and logs are under
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/` and
`.cache/agent-tool-output/closure-final-candidate-parent-controls.log`.
Reduced observation counts are not proof that a whole traversal is immutable.

Fresh BC31 comparison MAIN entry admission now has a successful bounded probe
under the authenticated native declaration: `DeclaredEntryPipeline8616`, exit 0,
101,873/128,000 ambient work units, 21.64 seconds (unchanged local proof limits).
This is admission evidence only. Full direct decompilation at `0x1dc3` still
expires after the unchanged 60-second recovery budget and emits no C. Evidence:
`.cache/agent-tool-output/compare-main-budget-baseline.log` and
`compare-main-declared-decompile.log` in the same directory.

The diagnostic MS worker run confirms that cold imports alone do not explain
the timeouts. Five-second stack sampling catches repeated SSA canonicalization
from source-readiness fingerprints/registry admission and postprocess activity
in `0x101b3`; that function still times out. These are samples, not exclusive CPU
costs or permission to weaken source authentication. The profiled case remains
`decompile_failed`; its only `ok` record is the `astart` helper model. Full stacks
and per-function sample chains are retained in
`.cache/compiler-coverage-resume-20261110/worker-profile-final-analysis.json`.

Local gate checkpoint: `quality-fast` exposed four optional read-trace list
errors in the replay helper. The already-admitted collection is now passed
explicitly; scoped lint, MyPy and 58 replay tests pass. The repeated full gate
previously failed on dangling `.cache/locks` and `.cache/npm-cache` symlinks.
Those links are now preserved under
`.cache/agent-tool-output/gate-symlinks-20261110T220533Z/` and replaced by
writable local directories; external targets were untouched. The fresh
`quality-fast` now reaches MyPy and fails at
`function_readiness_contracts.py:520`: an exact-type-guarded container remains
`object` to the type checker. This retained CodeType optimization now uses
an explicit guarded container union; direct MyPy/Ruff,46owned tests and
14independent controls pass. The full rerun then failed on another dangling
cache link, `.cache/mypyc` (the typing error was gone). That link was also
preserved and replaced by a local directory; the isolated mypyc target is now
building successfully past directory creation. Completion remains pending.
No broad gate pass is claimed. Full rerun log:
`.cache/agent-tool-output/quality-fast-after-readiness-typing.log` (exit2);
active build: `.cache/agent-tool-output/mypyc-after-cache-repair.log`.

The current full-batch invocation (`first16-dosbox-current/` under the evidence
root below) stopped after the first MS C comparison case exceeded the unchanged
120-second decompiler stage limit. Original compilation/execution passed;
all 1,408 recorded source hashes stayed unchanged. Schema-2 runner policy stops
on a timeout, so the remaining fifteen cases are **not attempted**, not failed
or passed. Two serialized function results timed out (`0x101b3`, `0x100d6`);
the latter reports 82.46 seconds in the clean-process path. The next diagnostic
must separate worker startup from decompilation work without extending frozen
budgets. Raw cases and source stability are recorded in
`.cache/compiler-coverage-resume-20261110/first16-current-progress.json`.

The Devin callee-transcript experiment was rejected after independent review.
Its native-cache/identity guard accepted cached exits after the live IR block
inventory changed; the new negative regression failed. It also still refused
MAIN within the unchanged local budget. The exact worker delta was removed,
restoring the recorded dirty pre-worker invocation source. Candidate sources,
failed control and review are retained under
`.cache/compiler-coverage-resume-20261110/rejected-callee-transcript/`.
This is not an accepted optimization or function improvement.

The fresh MS C5.1 `word_comparisons` baseline ends `decompile_failed`:
one passed and four failed function records are serialized before a CLI
`AttributeError` aborts the sweep at `0x10402`. The receiving process tries to
export a new scalar interface from a `SimpleNamespace` function identity that
has no prototype. Transport now uses typed execution origin: new interfaces
come only from live in-process function authority; cache/clean-worker results
with no receipt keep that optional evidence absent. Retained receipts still
undergo source/generation authentication. Both cache and fresh-worker
identity regressions failed before their guards; 22 related tests and scoped
lint pass afterward (`scalar-cache-before.log`, `scalar-clean-before.log`,
`scalar-clean-after.log`, `scalar-clean-lint.log`). The frozen-tree rerun completed its sweep without that exception and serialized
all eight selected function records, including `0x10402`. Binary SHA-256 is
unchanged and all five recorded source hashes remained stable. This repairs
result transport, not semantic acceptance: seven records failed or timed out;
the sole `ok` result is the existing `astart` helper model. Previously passing
`0x101b3` timed out in this sweep, but the same-binary focused rerun completed
with `status=ok`, `validation=passed` and exit 0
(`.cache/agent-tool-output/msc-101b3-focused.log`). The sweep timeout remains
unresolved; this focused success does not accept the whole case. The case
still ends `decompile_failed`; no starter or matrix cell is accepted. Evidence:
`.cache/compiler-coverage-resume-20261110/msc-transport-review.json` and
`compare16-msc51-after-worker-transport/` in that same evidence directory.

Current-host toolchain prerequisite: all four MS C5.1/Borland3.1
small/large profiles now have successful explicit DOSBox compile/link/run
probes (exit255, int2/long4, data/function pointers2 for small and4 for large,
arithmetic checks PASS). Canonical admission of
`.cache/compiler-coverage-resume-20261110/toolchains-dosbox-all.json`
accepts all four profiles; its evidence registry pins current runner bytes,
compiler dependencies and complete probe artifacts. A copied registry with an
altered runner hash is refused (`dosbox-profile-negative-control.json`).
The repository's default KVM registry is unchanged. These are environment
prerequisites only; all round-trip and matrix acceptance counts remain zero.

The latest follow-up keeps **0/16 and 0/118** unchanged. The absorbing
prefix now performs one structural row census; 108 related tests passed, but
the uninstrumented MAIN probe still refuses (101,415 ambient charged work,
18.26 seconds). Reversed cyclic scheduling was measured and rejected: it did
not improve acceptance and increased the loop's work. Its implementation was
removed. Scoped indirect-view diagnostics now reauthenticate their retained
entry before publishing edges; stale or absent authority emits no accepted
edges. The regression failed before the repair; 22 indirect-view/segment
closure tests and the three-owner MyPy check pass afterward (logs
`view-serialization-before.log`, `view-diagnostics-after-fixed.log`, and
`view-diagnostics-types.log` under `.cache/agent-tool-output/`).

A fresh frozen `word_comparisons@bc31-small` round trip using the measured
DOSBox registry finished `decompile_failed`; no feature witness was accepted.
The raw report is in
`.cache/compiler-coverage-resume-20261110/compare16-bc31-roundtrip/`.
Observed failures include `entry_ambiguous`. Native entry capture and converter
source authentication subsequently passed in `compare16-native-entry-current/`.
The current native debugger build requires a different dispatch coordinate;
the diagnostic adapter records the binary/source/script hashes and retains the
live CS:IP and linear-IP guards. Failed capture attempts remain preserved.
The binary-bound declared-input rerun in `compare16-bc31-bound-roundtrip/`
finished `timed_out`. `cmp_i16` (module offset `0x2c2`) validates under the
measured entry, whereas the undeclared baseline refused it. This is a change
of explicit premises, not a same-input before/after code acceptance claim.
The undeclared baseline contains two passed and eight failed function verdicts;
the declared attempt times out before completing the same function set.
Limits and frozen corpus hashes remain unchanged.

**2026-11-10 continuation — MAIN still unaccepted.** On the authenticated
Borland small-model `simple_control` input, local invocation censuses for CALLs
at `0x22bc` and `0x22cd` exhaust the unchanged 20,000-work limit. The ambient
128,000-work budget and wall deadline are not the initial cause. Two generic
repairs remain intermediate evidence: absorbing prefix cuts now exclude only
exact mirrored refusals in blocks outside their absorbing region, and a separately
authorized snapshot walk can omit a confined terminal CALL effect after fresh
pre-CALL capture. Raw refusals and full-function refusal remain intact.
The latter reduced the uninstrumented MAIN probe's charged work from 109,822
to 100,713, but it still exits with `declared entry scoped CFG is unproved`.
The initial failure was source reauthentication of the retained prefix.
Mapped callee discovery had retained the image suffix as its extent (3,226
bytes for `classify`, 3,186 for `sum_to`). Native freshness already reads only
decoded blocks; no accounting discount was introduced. The frontend now
independently reproves a tighter upper bound for owned native blocks, retains
backward reachability, and checks live bytes against cached decode records.
Twenty boundary/context regressions pass. Prefix source authentication now
passes with 468 charged operations, but the subsequent terminal CALL transfer
still exhausts the local budget at 20,004. No function or round-trip acceptance
count increased. Focused evidence is in
`.cache/agent-tool-output/prefix-suffix-before.log`,
`prefix-suffix-after.log`, `captured-call-before.log`,
`captured-call-related-after.log` (151 passed), and
`captured-final-guard-tests.log` (36 passed after the fresh-capture guard).
These checks do not replace the required pipeline and semantic gates.

**2026-11-10 environment recovery — not round-trip acceptance.** The earlier
cache artifacts referenced below are absent in the current workspace. All46
source/runtime/signature references of the frozen16-case manifest still match
their recorded hashes. The default registry currently refuses because its
`/usr/bin/dosbox` path is missing; `/dev/kvm` is also unavailable. A fresh
Borland3.1 small-model probe compiled, linked and executed under the installed
`/usr/local/bin/dosbox`: observed exit255, expected width/arithmetic/indirect-call
output and `PASS failures=0`, with stable runner hash and seven dependency hashes
verified. The first Boolean of the runtime helper denotes exit0, so its false
value for the expected255 is not an execution failure. Exact native observations
and the separately checked explicit DOSBox registry are retained under
`.cache/compiler-coverage-resume-20261110/`. The canonical
`branches_loops@bc31-small` PTY run completed with `timed_out`: original
build/run succeeded (exit255, empty stdout), but decompilation emitted zero
functions before the unchanged120-second stage budget (120.49s observed).
Binary discovery queued seven functions. Evidence is in
`simple-dosbox-pty/summary.json` and `case-000/runner.log` beneath that directory.
The earlier non-PTY run ended with SIGTERM143; its initial summary is not a final
result. A separate same-budget diagnostic records periodic process stacks to
locate the delay. Both canonical and stack-instrumented runs timed out.
The retained worker results additionally refuse CLASSIFY because multiple
incoming CALL rows are ambiguous to the current single-entry owner. A focused
MAIN diagnostic (exit4) preserves the deeper typed failure:
`native_near_call_entry_selector_window_unproved`, caused by
`near_call_selector_target_not_window_invariant` at callsite0x10158 to0x10341.
This requires authenticated selector context; choosing a convenient CS or
weakening the universal selector-window check would be unsound. Fresh capture
recovery succeeded for the executable entry using the installed debug DOSBox
and its current loader/interpreter ABI: CS0x1f5, IP0, a full1MiB memory snapshot,
and full-width registers. The canonical capture converter returned exit0 and
`status=captured`; its report explicitly retains
`proof_status=not_established_by_execution`. See `native-entry-v2/` and
`native-entry-verified/`. A fresh two-stop MAIN capture
now also exists in `native-main-raw-flags/`. The temporary guest INT3 byte was
restored before the MAIN memory snapshot, and the full115-byte function and
eight-byte table match the relocated source. The caller E8 target and captured
return slot agree. `declared-main-authentication.json` records canonical
declaration admission (exit0), source/tool/script hashes and exact premises.
`declared-main-fresh.json` fixes the observed word registers, two return-slot
bytes and eight table bytes; environment-memory reuse is disabled. Lazy flags
type23 is retained as raw evidence and flags are omitted from the declaration.
The external DOS-vector coordinate comes from the authenticated IVT as an
explicit conditional policy; no service sites or handler semantics are inferred.
The focused MAIN check at0x2291 with that declaration completed exit4:
`declared entry scoped CFG is unproved`, typed `application_empty` because the
retained application did not satisfy the unchanged-surface acceptance contract.
Evidence: `.cache/agent-tool-output/latest-main-declared-baseline.log`. The
underlying application is `empty`, with no application refusals and
CALL-target status `not_requested`. Per-check observation localizes the failed
identity check to five retained `terminal_jump_selector_window_unproved`
refusals in the raw MAIN artifact (blocks0x22d5,0x22e0,0x22eb,0x22f6,0x22fb).
They must be discharged by the scoped jump owner, not erased by the view.
See `main-scope-applications.jsonl` and `main-scope-checks.jsonl`; both diagnostic
runs returned exit4. Further observation confirms all five pending jumps reach the proof owner:
its ledger retains five `entry_jump_domain_call_on_path` refusals because
CALL0x22a6 to sum_to0x223a lacks preservation evidence. The first CALL0x229b
to classify0x2212 has a complete retained callee closure. sum_to and later
calls return `entry_domain_call_callee_incomplete`, not budget exhaustion.
Evidence: `main-domain-proof.jsonl`, `main-domain-preservations.jsonl` and
`main-raw-callee-receipts.jsonl`. A focused check of the authenticated32-byte sum_to body at0x223a passes
canonical IR publication, boundary coverage and segment-effect closure:
no refusals, closure counts[1,1,1,1,0], complete=true (0.79s owner work).
Evidence: `sum-to-leaf-published.json`; native body SHA-256
`7d074076942bf457ab7c778b195875f7a5df68ad0cde9fabf90cf8bb3ef0a459`.
This proves isolated closure, not generated-C equivalence or caller acceptance.
Fresh direct MAIN preparation both with and without preimporting sum_to still
refuses. A later instrumented direct run binds sum_to successfully (21.94s),
so its earlier missing closure is not a context-independent leaf defect.
The next CALL, 0x22b1 to switch_fold0x225a, has a valid near-return frame premise
but no mapped callee boundary. Both ordinary and deferred scoped boundary
lookups refuse before importing the CS-indexed indirect jump at0x2269.
Evidence: `direct-factory-refusals.jsonl` and `switch-scope-refusals.jsonl`.
These direct owner runs do not establish exact equivalence with CLI recovery.

A separate producer-to-consumer regression confirms an integration gap:
`ScopedIndirectTargetView8616` produces an authenticated CFG projection, but
scoped boundary coverage refuses it with `scoped_view_refused`. The existing
indirect theorem is not admitted by that consumer. The baseline regression
failed1/1 in49.54s; retained log:
`.cache/agent-tool-output/indirect-coverage-gap-before.log`.
The provisional repair now admits the exact owned view through scoped
coverage and segment-state analysis. Its producer→coverage→segment-effect
regression passes1/1 (115.90s), including foreign-project/stale-native coverage
refusal and context-free incompleteness. Scoped lint, startup architecture and
MyPy pass for the three changed owners. Evidence:
`.cache/agent-tool-output/indirect-effects-after.log`.
On-demand theorem selection, source-bound conditional callee boundaries and
deferred exact-caller construction are now connected. Known-input intake
succeeds conditionally; unknown inputs refuse without universal publication.
The five related regression files pass62tests (42.43s), including mutation
controls and existing nested-call behavior. Retained log:
`.cache/agent-tool-output/indirect-callee-related-regressions.log`.
Combined MyPy retains the same38 pre-existing call-owner diagnostics at the
same original lines/error codes; the other changed owners pass. No new type
errors are hidden. The subsequent canonical MAIN run still times out during
function recovery at the unchanged60s diagnostic limit, with tail validation
`uncollected` (exit3), so this is not a decompiled-function gain. Evidence:
`.cache/agent-tool-output/main-declared-after-indirect-intake.log`.
Separate direct MAIN preparation is being rechecked before attributing that
CLI timeout to this repaired proof path. The repair remains open until canonical function and corpus
acceptance improves; admitting a view alone is not delivery. Later broad diagnostic runs
were inconclusive under host load around24 on8CPUs and hit recovery/watchdog
limits; their timeouts are not new semantic defects. Capture authentication is not semantic
equivalence. KVM absence does not block this DOSBox capture path. Evidence: `main-binding-refusals.jsonl`,
`retained-worker-results/`, and `diagnostic-site/` in the same recovery directory.
No new accepted function or round trip is claimed.
The following paragraphs describe earlier retained reports, not reverified
current artifacts.

The fresh run in `.cache/bc31-seven-word-casts/` validates all six helpers and
emits conditional MAIN (340.22s). All seven exact generated bodies rebuild with
Borland3.1; fresh original/rebuilt executions both return255 with empty stdout
under the same frozen compiler/runtime context. GCC syntax checking also passes.
Evidence: `rebuild-fixed/comparison.json` beneath that directory. MAIN retains
its declared-entry premise and diagnostic480s function timeout; this is concrete
whole-program execution evidence, not unconditional or formal corpus acceptance.

The Widening repair recomposes Alias-owned byte lanes before Structuring checks
shared return arms (54 focused tests; native clamp validation passed). The rebuild
boundary now includes its existing fixed-width/Boolean compatibility headers
without changing authenticated function bodies (97 builder tests, lint/MyPy).
The next frozen starter is `branches_loops@bc31-small` (SIMPLE, four functions),
tested through the canonical manifest command with the explicit verified
DOSBox registry `.cache/bc31-first-acceptance/toolchains.json` in
`.cache/compiler-coverage/simple-bc31-dosbox-next/`. The initial kvikdos profile
attempt is retained as build-failed because `/dev/kvm` is unavailable.
The DOSBox original builds and returns255; decompilation remains failed.
For sum_to0x102ea, loop-topology collection incorrectly consulted the default
angr KB instead of codegen's authenticated private function. It now uses the
canonical function resolver. Three new owner regressions failed before the
repair;49 focused tests, scoped lint/MyPy and startup architecture checks pass.
The subsequent shared-storage Alias proof admits DX initialization and its
loop increment as writes to the same authenticated runtime lane, while the
unique-value-definition API remains strict. Missing/partial writes, calls,
foreign storage and register changes between CMP and JCC refuse.32 focused
tests pass. The final native run `.cache/simple-sum-storage-final/` emits
sum_to0x102ea with statusOK and validation=passed (34.56s,774MiB, unchanged
sources); GCC C99 syntax checking passes. Its signed loop guard now compares
`(short)(inertia_edx & 0xffff)` against `arg_4`; accumulator/update behavior
and the source's absence of calls are preserved. This adds one validated
SIMPLE application function, not a completed four-function program.
The default pipeline was interrupted (exit130), not passed; log
`.cache/simple-sum-pipeline.log`. The GNU Make oracle subset passes43 tests
with writable TMPDIR. Scoped fixture and comparator failures remain unresolved.
Scoped MyPy still reports two pre-existing no-any-return findings in
condition_lowering.py, outside the new shared-storage implementation.
A fresh two-stop native capture for SIMPLE main is authenticated in
`.cache/simple-main-capture/declared-main.json` (observed entry0x1d61,
module offset0x341,115 native bytes). This supplies explicit input premises only;
execution did not establish semantic equivalence. No CMP16 entry state is reused.
MAIN currently refuses because switch_fold0x1d2a has no closed native boundary:
the reachability census leaves its table dispatch at0x1d39 unresolved
(`jmp word ptr cs:[bx+0x339]`, after an unsigned BX<=3 guard and SHL BX,1).
The declared selector invariant consequently reports CALLEE_MISSING at call0x1d81;
the later missing sum_to preservation is downstream, not a diagnosed loop defect.
Evidence: `.cache/simple-main-surface-diagnosis/` (unchanged sources,13.28s).
Next is bounded, authenticated indirect-table reachability using the caller's
CS premise and proven index domain, with invalid-table/index/CS controls.
Do not admit incomplete boundaries or silently promote declared CS to universal.
The scoped callee-boundary retry is the integration point: transport the
authenticated caller-prefix register state and path-memory overlay before
closing the callee census. Selector preservation alone does not prove table
contents. The frontend reachability tests now retain the actual guarded-table
bytes at three load addresses and require refusal without those premises
(28 tests pass); they are safety controls, not switch support or corpus acceptance.
The CS-address prerequisite is implemented in typed IR, VEX address recovery,
path-memory segment resolution and segment contracts. Focused verification:
43 passed; the separate direct-byte logical-capture failure reproduces against
the exact pre-edit owners. Iteration lint passes. Scoped MyPy still reports
four findings in existing persistent-memory/scalar-effect code, outside this
change. Conditional table-edge proof and its consumer integration remain open;
this prerequisite adds no accepted SIMPLE function by itself.
Caller-prefix recovery now succeeds after fixing an independent native-binding
defect: universally normalized leaf jump rows were compared to raw VEX rows.
The census independently reproves that same universal normalization and retains
full row/operand equality; changed native bytes, targets and proof producers
still refuse.35 focused tests and iteration lint pass; scoped MyPy diagnostics
match the exact pre-edit baseline. Evidence: `.cache/simple-callee-normalization/`.
The uninstrumented MAIN retry completes in40.58s, with unchanged sources and
exit4 (`APPLICATION_EMPTY`), not validation success. The separate authenticated
prefix diagnostic now reaches switch_fold with CS=0x1a2 and retained stack/memory
evidence (`.cache/simple-switch-prefix-normalized/events.jsonl`); previously
this prefix refused. Next, consume that invocation evidence to prove the
indirect target without treating conditional table contents as universal.
The original declaration supplies only its return-slot memory and explicitly
disables environment-memory reuse. A separate declaration now includes the
eight table bytes observed in the authenticated MAIN capture:
`.cache/simple-main-capture/declared-main-table.json`. Its conversion validates
capture/source/tool identities and the full captured-memory hash; canonical
declaration intake passes. The original declaration is unchanged. These are
explicit input premises, not a claim that loader bytes remain immutable or that
the function has passed validation. Unknown or overwritten table memory still
requires proof before an indirect edge can be admitted.
The bounded invocation discovery now evaluates the actual native callee prefix
with the shared scalar/path-memory engine and returns target0x1d43 for this
call. Evidence: `.cache/simple-indirect-singleton/` (26.42s,292MB, unchanged
sources, diagnostic exit0). This is a conditional discovery result only;
scoped CFG consumption and complete MAIN validation remain open. The existing
entry-jump owner handles decoded relative jumps, so indirect discharge must
retain its own evidence rather than inventing a relative-jump record.

### Retained generated-only Borland 3.1 CMP16 evidence

Historical evidence below is not currently available at its recorded
`.cache/bc31-prototype-integration/` path. It must be reproduced or recovered
before it can support present acceptance; the fresh helper receipt above
proves only that one function.

All seven application functions now compose into one generated C translation
unit. GCC accepts it; the pinned original Borland toolchain compiles/links it;
the resulting DOS EXE returns255 with empty guest stdout, matching a fresh run
of the original under the same frozen compiler/runtime context. No original
function bodies are included. Only the existing entrypoint binding and runtime
support are added by the established rebuild route.

Evidence: `.cache/bc31-prototype-integration/generated-case/comparison.json`,
`receipt.json`, `assembled.c`, `GEN.C`, `GEN.EXE`, compiler logs, and the sibling
`original-runtime.json`. Generated EXE SHA256:
`01dcc772dfd2f1270b3c5bab9a34007bfb1ae117efd5c95949681b800bfb2ad6`.

The six helpers (0x1ce2,0x1d0c,0x1d47,0x1d82,0x1d99,0x1db6) retain statusOK.
MAIN0x1dc3 remains conditional under its explicit declared-entry premise;
its emitted/validated/GCC payload SHA256 is
`1efed5b218b515742e06f641ad746ffd365575404e6eb54814ae7ef3445c92a6`.
It finished413.76s with no timeout/source drift using diagnostic work cap200000
and CLI480s. Ordinary cap20000 is still unresolved. The complete generated
program now compiles/runs, but this is a diagnostic round trip, not another
formally accepted starter/matrix cell or an unconditional equivalence claim.

The coherent repair transports accepted scalar interfaces across existing
worker IPC and fresh-project cloning, authenticating source/native/ABI/payload/
producer bindings. Declaration lowering consumes them for proven VALUE slots,
including when no callee Function exists in the caller CFG. Pointer/unknown
storage retains its own authority. A portable integration test covers the full
worker→fresh project→storage→declaration chain; native observation confirmed all
six correct prototypes before the successful whole-source compilation. Source
preimages and the earlier conflicting-prototype failure remain in the same
integration directory. Targeted tests/lint and startup architecture checks pass;
broad integration gates remain outstanding.

The normal CLI now selects the native call closure of an explicitly declared
root and schedules its six helpers before MAIN. Environment-only declarations
retain ordinary discovery; unresolved targets remain explicit obligations. This
does not classify or discard the extra candidates in a whole-image sweep.

The normal sweep retained all seven final worker records: six OK with generated
C and source-bound scalar interfaces, MAIN timeout in recovery before its
decompiling marker. Runtime195.59s, peak744.5MiB, source identities unchanged;
ordinary60s function budget, no proof-budget override. Evidence:
`.cache/bc31-normal-sweep/summary.json` and `main-final-diagnostic.json`.
One bounded actual-worker observation then localized65.21s inside
`function_ssa_artifact_for_boundary_8616`, called by eager local Alias preparation
in the direct fast-probe phase. CFG recovery and caller-context setup finished
within1.4s. No decompilation-header event occurred. This establishes the slow
owner, not its internal root cause; do not bypass Alias or raise timeouts.
Evidence: `.cache/bc31-preheader-observer/events.jsonl` and `receipt.json`.

The narrower collector observation attributes64.49s to call-preservation
collection, including17 distinct caller-prefix derivations totaling57.49s.
Sharing a completed-proof traversal across independent collection requests was
tested and reverted: changing a descendant's native bytes between sibling
requests incorrectly reused success. Native regressions in
`tests/ir/test_entry_collection_sibling_freshness.py` preserve rejection at
both sibling and independent public-root boundaries. Budget sharing must not
extend completed-proof lifetime. The current CPU-profile capture uses fresh
six-helper receipts and the actual collector thread to distinguish derivation
cost from authentication cost; outer-stage timings alone cannot choose a fix.

The CLI now closes heavy fallback lanes after typed decompilation timeouts,
preserving their cause and partial output. This prevents a measured124s
redundant fallback path; focused regressions pass, but native savings and a
new accepted MAIN result remain unverified. Neither this fix nor the rejected
shared-traversal experiment increases accepted coverage.

Actual-thread cProfile now identifies a concrete copy cost:78 census requests
spend13.95s in their returned selected-block deepcopy calls. The census owner
now seeds those copies with the existing fully detached typed IR copier, also
used for native surfaces. It retains ordinary deepcopy fallback, graph aliases,
mutation isolation, freshness and unchanged work charges. Copier aliases join
the existing producer key; the caller already binds internal copier producers.
69 focused copy/freshness tests and scoped lint pass; independent review found
no binding gap. The separate equality optimization was abandoned without edits
because bounded DAG and schema memos already exist. A fresh ordinary sweep is
required before accepting a speed or coverage improvement. Profile and checks:
`.cache/bc31-collector-cprofile/`; sweep: `.cache/bc31-typed-copy-sweep/`.
Devin's independent isolated review also selects the same existing copier:
17 mutation/fallback/alias tests pass; a synthetic480-instruction graph copies
in31.95ms median versus94.48ms with plain deepcopy. These are microbenchmark
results, not MAIN latency or coverage evidence. Report:
`.cache/devin-native-copy-profile/findings.md` (process exit0).

The ordinary typed-copy sweep finished191.72s (baseline195.59s), peak748MiB,
with unchanged sources. Six leaves retain identical validated/GCC payloads;
MAIN reaches its decompilation header after roughly52s but still times out
at65.55s, with heavy fallback correctly disabled. No accepted-function gain:
the coherent MAIN repair remains open. Evidence:
`.cache/bc31-typed-copy-sweep/REPORT.md` and `summary.json`. Further work must
address remaining comparison/derivation cost or the later decompilation stage,
not claim the copying microbenchmark completed this repair.

Three full-source candidate prefilters now avoid native block comparison for
empty LOAD/interior-CALL maps. Nonempty maps retain full binding and original
post-binding iteration; exact IRInstr guards preserve malformed-row refusal.
Native controls show LOAD-map comparisons4→1 and empty-CALL comparisons4→0;
47 combined tests and11 final expanded tests pass, scoped lint passes. Devin's
independent review caught the missing malformed-row guards before the sweep.
The ordinary sweep is172.22s/670MiB, sources unchanged, still six identical OK
leaves and MAIN timeout65.22s. MAIN reaches its header after45s rather than52s.
Evidence: `.cache/bc31-feasibility-prefilter-sweep/` and
`.cache/native-equality-next/`. This is the second optimization without an
accepted-function gain: stop collector micro-optimization and measure the
remaining post-header stage. Reuse only this sweep's same-generation accepted
leaf receipts for that diagnostic; never rebind stale evidence or repeat the
six unchanged leaf runs merely to profile MAIN.

Observer correction: live `cProfile.dump_stats()` disables the profiler.
The collector capture's50s watchdog and post-header10s watchdog therefore
truncate their CPU coverage; their later dumps do not extend it. Their measured
prefix costs remain evidence, but cannot identify the entire request's hot path.
The corrected observer must use non-disabling snapshots and pass a smoke test
showing additional workload calls after the first snapshot before another
native diagnostic. Preserve the defective captures, label their limits, and
do not use identical late snapshots as evidence of stalled decompiler work.

The corrected live observer now proves coverage through shutdown (9.34M→
35.29M calls). MAIN progresses through Clinic simplification and variable/type
recovery, but has not reached recursive structuring or semantic tail validation.
There is no measured single remaining hot operation that justifies another
small collector optimization. Following the user's explicit authorization to
temporarily double the timeout and obtain a result, the next diagnostic is one
uninstrumented120s MAIN, unchanged proof-work cap and current-generation leaf
interfaces, supervisor150s/2GiB. Preserve the ordinary60s failures separately;
a120s result does not establish60s performance acceptance. Evidence directory:
`.cache/bc31-main-120/`. Prioritize generated C and its actual validation/rebuild
or the next concrete refusal over further infrastructure work.

The120s diagnostic reached structuring and reported `+reg:eax`, then timed out.
The bounded witness in `.cache/bc31-eax-native/` identifies a validation defect:
four existing EAX assignments are unchanged, but the baseline observation walker
skipped their reads inside `CITE` conditions. Simplification exposed those same
reads. The validation owner now visits the condition and both value arms.
Six new regressions reproduce the defect and preserve rejection of a genuine
extra write;25 focused tests and scoped lint pass. This is not MAIN acceptance.
A fresh seven-function sweep with the temporarily doubled120s timeout and a
pre-frozen whole-case request retained six validated helpers but MAIN timed out
(`.cache/bc31-cite-fix-run/`). A separate240s MAIN diagnostic completed in184.36s
of decompilation, with stable structuring and all20 required calls retained.
Final validation refuses12 uninitialized `SS:BP-4:size1` reads and four missing
branch-condition surfaces at `1f11`, `1f23`, `1f3a`, `1f4c`; partial C and exact
failure evidence are in `.cache/bc31-main-240/`. The native argument PUSH/POP
dataflow and the four AX/EAX condition projections are the next repair targets.
No whole-case rebuild was admitted. The ordinary60s performance target and
complete-case acceptance remain open; the larger diagnostic limit changes neither.

The next combined repair retains typed stack PUSH definitions still read by the
AST, projects a proven AX view from a stored EAX result without re-evaluating its
call, and preserves completed PUSH/POP pairing windows across an unmatched
epilogue POP. Existing word widening consumes those pairs; no rendered-C repair
or validation exemption was added.67 combined regressions and architecture-fast
pass. The fresh seven-function run in `.cache/bc31-main-semantic-fixes/` includes
the existing consumed-PUSH diagnostic. It finished with six helpers passed and
MAIN timed out at247.36s (402.73s total,764MiB peak, sources unchanged).
Composition refused the incomplete inventory; no rebuild ran. The diagnostic
did not capture the relevant PUSH LHS, so applicability remains unverified.
Intermediate validation lost all20 direct-call projections after a rejected
DCE rollback. A separate minimal reproducer confirms that snapshot/restore
alone loses call metadata: cloned AST identities no longer match the restored
summary keys. Repair that exact provenance defect before another native run;
neither the call projection loss nor focused tests establish a native semantic
mismatch or a function gain.

The rollback repair now transports exact source-to-clone call identities from
the copy memo, removes temporary provenance before publishing the live AST, and
rebinds only retained call occurrences. Repeated restores and duplicate calls
are covered without address/name matching.117 focused snapshot tests, scoped
lint, direct MyPy on the new owner, and architecture-fast pass. The independent
contextual-summary reproducer now retains its call description across rollback.
Fresh native evidence in `.cache/bc31-main-call-rollback-fix/` retains all six
validated helpers. MAIN completes in147.65s rather than timing out, with stable
structuring, all20 required calls retained, and zero control-flow guard failures.
The four missing condition surfaces are fixed. Final validation still refuses12
uninitialized `SS:BP-4:size1` reads; no accepted MAIN or rebuild exists. Total
wall312.0s, peak789MiB, sources unchanged. The opt-in PUSH monitor produced no
events, so it does not establish the removed stores' LHS or deletion path.
Next fix: establish which argument-consumption path deletes the still-read
stores, and preserve their definitions before existing word materialization.

The argument-consumption memory safety regression is fixed: consuming a call
argument no longer unconditionally deletes an unknown-identity memory store.
Late argument seeds also respect the existing replacement policy unless backed
by complete instruction-bound PUSH facts.251 focused tests, lint, and
architecture-fast pass. The fresh `.cache/bc31-main-memory-store-fix/` run keeps
six helpers passed and all20 MAIN calls, but MAIN still fails the same12 reads
(172.44s,303.96s total,780MiB peak, unchanged sources). No rebuild was admitted.
Read-only observation now proves the actual missing definitions are typed byte
stack stores: `1de1` writes `BP-4/BP-3`, and `1de5` writes `BP-6/BP-5`.
All four exist on entry to `_run_rewrite_root` and are absent on return. Neither
of the two previously investigated deletion predicates executes. Focus next on
the materializer's direct list-removal paths; further changes to those unused
predicates cannot fix this MAIN failure.

The actual third deletion funnel is now fixed: probe-frame cleanup no longer
deletes memory/typed stack stores on instruction/value matching without a
memory-liveness proof. Two native-backed bytepair regressions reproduce the
old loss, including an address-taken high byte;253 focused tests, lint, and
architecture-fast pass. In `.cache/bc31-main-typed-store-fix/`, all four watched
definitions survive the materializer. MAIN's12 uninitialized-read errors are
gone, and both structuring and postprocess are stable. Six helpers remain OK.
MAIN is still `validation_failed`: final emission rejects `ss << 4` in the
remaining byte-to-word stack expressions. Its partial C also retains CS-base
arithmetic in call/goto targets. Do not treat stable tail summaries as accepted
or compilable C. This run took145.61s for MAIN/291.27s total,788MiB peak, with
unchanged sources. No rebuild was admitted. Next work is typed stack-word and
control-coordinate materialization at their owning layers, not text replacement
or removal of the final-emission guard.

The shared-storage widening order defect is repaired: POP matching now runs
before changing its shared byte-sized variable to a word. The exact expression
regression is red-before/green-after;13 owning tests and scoped lint pass.
However, `.cache/bc31-main-word-rebind-fix/` still retains all17 SS expressions:
six helpers pass, MAIN143.60s remains validation_failed, both tail stages stable.
Total331.16s,790MiB peak, source hashes unchanged; no rebuild. This is not a
MAIN improvement. Existing worker debug logging did not reach retained output,
so it cannot establish whether pair admission or materialization was invoked.
Next diagnostic must observe that boundary directly rather than extend syntax.
An independent native Clinic regression also exposes missing CALL-target
admission under declared CS: plain CALL+RET has no raw refusal and incorrectly
skips collecting selector evidence. Backward JMP transport passes that fixture;
unrestricted CS cancellation remains unsound because IP16 wraps.

CALL admission now requests the existing bounded selector proof for typed raw
CALL instructions even when raw import has no refusals. Seven native controls
pass, including no-declaration and unknown-INT21-callee cases; scoped lint and
architecture pass. The affected cohort has55passes and one fixture failure
while monkeypatching the immutable compiled source-graph encoder, before its
assertions. No proof limits increased. Full tiny fixtures measured0.303s for
CALL,0.136s for JMP and0.254s for unknown callee; MAIN cost/benefit remains to
be measured. The new regression is enrolled in the routine test pipeline.

The actual focused worker diagnostic `.cache/bc31-main-call-target-fix/` is
terminal:178.19s,1057MiB peak, unchanged sources, exit4/final-emission refusal.
It still emits17SS shifts and72CS shifts. Thus the tiny CALL fix has not yet
improved MAIN. The external monitor confirms correct16-bit decoded operands
and12 completed immediate-only materializations with zero transfers; no
completed general stack rebinding or pair collector was observed. Investigate
actual dispatch/authority rather than adding expression recognizers. General
rebinding currently lives behind call-return-frame cleanup gates; ordinary
lowering only schedules the immediate-specific pass. Any dispatch repair must
retain alias/call/stack-effect evidence. A separate cheap native-entry probe
must expose why actual MAIN lacks the target authority that the tiny test has.

That preparation-only probe now pins the target blocker: selector induction
is PROVEN_CONDITIONAL with no obligations and20preserved call edges, at19104
shared work. Subsequent collection emits20budget-exhausted call records; fresh
head admission refuses at20078work against20000, with64domains remaining.
See `.cache/bc31-actual-target-admission/internal-result.json`; preparation
took8.75s. Preserve the cap and remove redundant authenticated collection work
where demonstrated; do not replace symbolic targets without admitted authority.

The actual stack-expression blocker is now fixed by canonical AST traversal:
SS lowering previously stopped at owned CSemanticCast nodes because it admitted
only angr module types. Existing alias projection already recognizes the saved
high-byte address;77owning tests now pass with exact high-variable identity and
foreign-node refusal controls. In the uninstrumented MAIN diagnostic
`.cache/bc31-main-stack-cast-fix/`, all17SS shifts disappear and whole-tail
validation remains clean. MAIN now reaches GCC, which refuses symbolic CALLs
and computed-goto adaptations.72CS shifts remain. Total233.77s/1032MiB, sources
unchanged, exit4; this is concrete emission progress, not function acceptance.

Measured budget authentication covers distinct surfaces; its6912unit final
charge cannot honestly be discarded as duplicate work. A bounded explicit
shared-work configuration is being added for diagnosis, keeping20000default
and existing proof checks. A30000unit/25s/2GiB preparation experiment must be
reported separately from default-budget acceptance. No budget increase has yet
been accepted as a normal-case result.

The explicit shared-work setting now exists with20000default and inherited
nested accounting. Its10new controls are in the routine pipeline. The affected
cohort is81pass/21fail; a reverse-delta module overlay reproduces identical21
node IDs and first errors, not a clean-HEAD claim. At30000work, actual MAIN still
exhausts the shared budget. One100000work calibration under the same25s/2GiB
caps reaches head admission at42121units in14.31s/279MiB. It then refuses all20
call records as callee_incomplete and the scoped view as application_empty.
Phase observation rules out the universal-closure factory: the existing
CS-only authority fails a later call-record seal. Investigate that precise
seal invariant; no further budget increase is warranted. Default-budget and
whole-program acceptance remain open.

The later seal refusal is now traced to a second, local resource cap:
the CS-preservation batch consumes21086units against20000. Index/callee seals
are valid; the rejected batch was mislabeled CALLEE_INCOMPLETE. Typed budget
obligations are now propagated separately, and an explicit local batch setting
keeps20000default with inherited nested accounting. A25000local/100000shared
preparation diagnostic retains the same25s/2GiB caps. Do not describe this
resource refusal as a demonstrated incomplete callee proof.

That diagnostic now admits all20 call records and the caller head, but the
scoped view still refuses: shared work reaches101793. Preparation takes16.45s
and282MiB. Observation identifies three complete selector batches, each21847
units: collection, CFG fixpoint, final revalidation. Native lifting and premise
callbacks occur between the last two, so retaining an earlier positive verdict
would be unsound. The next bounded change is a nonpublishing CFG proposal with
mandatory final authentication, not another cap increase or a new cache.
The budget/refusal controls pass28tests; this is not MAIN acceptance.

The nonpublishing selector proposal removes one21847unit batch; final graph
and application authentication remain mandatory.55existing tests and3native
mutation/performance controls pass. Full preparation calibration now succeeds
with20valid records, CALL_TARGETS and no view failure:101793work units,
17.24s preparation,282MiB, under the same25s deadline. Its explicit shared
allowance was250000; the actual charge, not that allowance, is the measured
requirement. Ordinary preparation-budget integration and real MAIN validation
remain pending; this is not an accepted function or generated-only rebuild.

The ordinary declared-preparation root now allows128000shared/25000local work
with its existing50s deadline. Nested requests keep their original limits,
consumed work and earlier deadline;40focused tests pass. Real MAIN then exits4
after68.23s/878MiB with unchanged sources: preparation succeeds, but Clinic's
fresh CFG projection refuses before AIL conversion. Tail evidence is uncollected;
no C is accepted. The next focused reproducer is preparation followed by
cfg_projection_for, whose replay currently opens another default-budget scope.
Evidence: `.cache/bc31-main-call-targets/REPORT.md`.

The build harness now allocates fresh attempt directories, freezes declared
selection before execution, decodes the exact final inventory, and routes
conditional-ready fragments through existing compilation/runtime machinery.
Aggregate process exits and conditional premises remain visible; compilation
does not promote conditional proof to unconditional acceptance. Request refusals
cannot fall back to ordinary acceptance. Portable wiring tests pass; the actual
normal sweep still cannot reach complete-case rebuilding until MAIN finishes.

The six previously validated MS C CMP16 leaves remain baseline successes.
The full sixteen-starter/118-cell/final-Watcom scope is unchanged.

## Scoped selector and target contract

Input is an authenticated declared entry/native caller, exact decoded near CALL
and native callee boundary under its near-return frame. Selector preservation
is conditional on that exact caller/callsite premise, never a universal summary.
Every consumer binds current source, callsite, frame, selector and callee surface;
scoped evidence participates in the final seal. STORE/fetch/control checks,
budgets and native mutation rejection remain mandatory.

One batch serves repeated CALL demands, with fresh authentication at each public
use. Foreign caller/frame/selector, changed bytes, lost premises, unknown effects,
late callbacks and exhausted budgets refuse. Target admission proves neither
calling convention, termination nor callee effects. Keep original raw CALLs and
CFG unchanged; apply proven targets through the private typed scoped projection.
A later target refusal must not silently erase an independently proved earlier
target or promote an incomplete whole region to proved. Preserve this partial
coverage obligation when extending beyond the current complete20target case.

## Next actions, in order

**Current order (2026-12-08 night).** The scoreboard this list works from is
the table "The ten other cells, by first refusal" under *Acceptance and current
work*; steps 4–7 of *Execution And Completion* are open.

1. Quiet-host suite evidence (machine probe at the 0.9–1.0 s reference). On
   the tree with cut #9 three cells hold a whole-file conditional suite pass:
   `bitfield_neighbors@msc51` (153 s) and `array_pointer_writes@bc31` (174 s),
   both in `sweep-1208a`, and `branches_loops@msc51` (138 s, `sweep-1208d`,
   2026-12-08 night, probe 0.84 s). `sweep-1208c` (the same night, probe
   0.83 s) added none: `word_comparisons@msc51` lost its `main` to the stage
   budget again ("Timed out after 121s" on a quiet host; the cell passed once,
   in `sweep-1207d`), `bitfield_neighbors@bc31` ended as in `sweep-1208a`,
   and `multidim_alias@msc51` ended without a verdict (item 6a). Cut #9 did
   not move the runtime of the `word_comparisons` `main` (direct-lane A/B in
   known-issues). **On the current tree** (with `0145e0923`, the dead-flag
   carrier cut) four cells hold a whole-file conditional suite pass — the
   three above, reconfirmed in `sweep-1208e` and `-1208f`, and
   `multidim_alias@msc51` (`sweep-1208j`, 171 s, probe 0.60 s) — and
   `word_comparisons@msc51` holds none: its `main` met the budget in
   `sweep-1208k` (load about 10) and in `sweep-1208l` (probe 0.71 s). Strict
   accepted coverage is 0 of 118.
2. `array_pointer_writes@msc51`: the only cell whose suite verdict is a wrong
   rebuilt program after a `conditional` decompile. Night reading (known-issues,
   section of the cell): two coupled cuts. (A) The native stack tracker adapter
   must consume the Semantics stack-probe contract instead of writing `None`
   — the alias layer already consumes it, and a rebound adapter places the
   pushes at the true slots (SP is BP − 0x14 after `call 0x24ac`, not BP − 2).
   (B) With a scalar SP the argument pushes lose the SP expression chain that
   `call_stack_inputs.py` recognises, so the calls keep unassigned argument
   temporaries and the structuring validation reports `changed` (exit 4).
   (B) sits in a module with uncommitted edits, and (A) alone is a regression
   in verdict for this cell and moves every PUSH after a fixed probe in every
   msc51 main.
3. Both `call_composition` cells and `branches_loops@bc31`: an invocation-bound
   indirect CALL target. The declared closure already keeps a register or
   memory CALL as a typed open obligation of a closed direct closure
   (`197127695`), so the suite lane reaches the functions. What refuses now,
   in the postprocess, with `call_interfaces: call stack input positions
   unproven`: the indirect-calling callee itself — `apply_twike` `0x1f90`
   (msc51), `compose` `0x2228` and then `pick` `0x2247` (bc31) — and the
   `main` of `branches_loops@bc31` (`0x2291`), whose call at `0x22b1` targets
   a switch function with a CS-indexed jump table. On the direct lane
   `call_composition@bc31` `main` `0x22af` refuses every call to a non-leaf
   callee as `entry_domain_call_callee_incomplete` (the caller census cost
   comes after that).
4. `struct_value_abi@msc51`: the MSC struct-return ABI (the callee returns the
   address of its result and the caller copies it); on the suite lane the cell
   first meets a recompile gate — MS C 5.1 stops on the generated `GEN.C` with
   `C1056: out of macro expansion space`. The line is in `sub_1f60`, which is
   `shift_mixrec` (four `movsw` into the static result buffer), not in the
   startup, and it is the byte load of the third `movsw`: its `SEG_U8` offset
   renders to 249 characters. No declared function contains `cld` or `std`;
   the direction term there is the function-entry FLAGS and has to stay. The
   gate is the compiler's limit on macro-argument text, not a flag-proof gap
   of the lifter or IR (an earlier version of this item said so and was wrong;
   see the corrected entry in known-issues). Replaying the worker's own C
   through the suite's MS C 5.1 check shows that naming every segmented
   offset longer than 190 characters compiles the function. A naming step is
   rewrite-boundary formatting in clean modules, but the per-pass postprocess
   validation rejects a store whose offset moved into a temporary
   (`segmented_writes` delta), so the step needs either a delta arm in
   `decompiler_postprocess_stage.py` or a write-location fingerprint that
   resolves an adjacent temporary; neither is in the tree.
   For the second route (read, 2026-12-08 afternoon, not implemented): the
   fingerprint owner is `inertia/validation/tail_validation_fingerprint.py`
   (clean) — `_location_fingerprint` → `_deref_location_fingerprint_8616`;
   its `resolve_copy_alias` flag concerns dirty expressions, not temporaries.
   `_assignment_write_locations_8616` (`inertia/validation/tail_validation.py`,
   clean) receives only the left-hand side, and its two call sites — the block
   walk and the assignment recorder — each iterate statements, so a per-block
   map of temporaries defined by the immediately preceding statement can be
   threaded from there. The substituted fingerprint must equal the one of the
   original address expression, and the reads of `inertia_ebp` and `flags_5`
   that the naming moves one statement earlier must leave every other compared
   family unchanged; a wrong resolution would hide a real write change, so the
   rule has to refuse everything but that exact shape.
   **Shape of that route (read further, 2026-12-08, 17:10).** The hook has a
   precedent: `_cvariable_location_fingerprint_impl_8616` in
   `inertia/validation/tail_validation_fingerprint.py` already resolves a
   named variable through a proof kept on the codegen
   (`_widened_carrier_slot_fingerprint_8616`, for widened carriers), and
   `_assignment_write_locations_8616` reaches every write-location consumer,
   per-pass and final. A named offset needs the same kind of resolution: a
   variable named by the naming step fingerprints as its defining expression.
   The validation must not trust a map written by the pass — it has to verify
   from the tree that the variable is defined once, by a pure expression, in
   the statement immediately before its only use; the naming step of the draft
   emits exactly that shape (`.cache/agent-tool-output/segmented_argument_naming.draft.py`).
   The pass needs a home that needs no new file: the draft is a new module,
   and a new module is registered in `tools/dev/test_ownership_manifest.py` and
   the Makefile lists, which carry other sessions' uncommitted edits, so the
   function belongs in an existing clean optimization module with one spec in
   `pass_driver.py`. Confirmed again on 2026-12-08 (17:08, scratch export
   tree, `sub_1f60`): the per-pass validation rejects the draft
   (`pass=optimization:segmented_argument_naming verdict=changed`, restored).
   **Done (2026-12-08, evening; evidence and the traps of the port are in
   known-issues).** The second route is in the tree, in four clean modules and
   without a spec in `pass_driver.py`: a spec of its own, and a naming at the
   end of the dedupe pass, each lost the store offsets again before the emitted
   C, because angr regenerates the tree and the CLI re-materializes store
   destinations after the optimization step. `name_long_segmented_access_offsets_8616`
   (`inertia/postprocess/optimization/local_declarations.py`) now runs as the
   last step of the carrier cleanup `prune_adjacent_temporary_copy_assignments_8616`,
   which both the stage and the emission-time cleanup run on the live C AST. It
   names a segmented-access offset of 120 characters or more only when the
   offset is pure (`offset_expression_is_pure_8616`,
   `inertia/lowering/runtime_segment_access.py`) and its assignment makes no
   call and evaluates no conditional operator; every other candidate stays with
   a typed refusal and the account is published on the codegen.
   `inertia/validation/tail_validation.py` resolves a write location through a
   temporary that the preceding statement defines from a pure expression — the
   index is derived from the tree at every collect, not read from the pass — so
   a named store keeps the fingerprint of its address expression and the
   per-pass validation needs no delta arm in the stage. On the compiled tree
   `sub_1f60` ends `conditional` (exit 5) and the suite's MS C 5.1 check passes
   on its function C where the `sweep-1208p` payload fails with `C1056`. The
   compiled eight-file regression keeps every baseline verdict (30 failed, 505
   passed, 21 new tests). On the suite lane under host load (`sweep-1208qL`)
   `0x1f60` ends `conditional` in 102 s. **The cell's first refusal is now its
   `main` `0x1fdf`** (`Cannot reopen unproved call contexts`), whose owner
   carries another session's uncommitted edits; the quiet-host suite rerun is
   `sweep-1208q`.
   `struct_value_abi@bc31`: a
   selector round trip through the BC++ struct copy helper (a segment-state
   proof or a byte-proven helper contract in the manner of the stack probes).
5. `bitfield_neighbors@bc31`: the fourth gate had two causes. The first is
   fixed (2026-12-08 night, cut #9 `89e1d703d`): the compared validation dropped a write
   to a frame-object member because a member read did not observe its slot
   (`inertia/validation/tail_validation.py`). The `main` `0x2273` keeps exit 4
   on one delta that is a real defect: the result of `call 0x2242` is
   published into `inertia_eax` while the guard reads a never-assigned
   `tmp_9` (`if (tmp_9 != 897)`); the owner is the call-result binding of
   the call-input lowering, a module with uncommitted edits.
6. The runtime of the large mains against the 120 s stage budget: the
   `word_comparisons@msc51` `main` `0x211d` takes 137–152 s on the direct lane
   on a quiet host and its suite verdict alternates around the budget; about a
   third of its marked time is per-pass postprocess validation and whole-tail
   collects, and the `multidim_alias@msc51` `main` ended at 119.4 s. Profile,
   then remove redundant work; budgets stay. **Profiled 2026-12-08** (stage
   tables in known-issues): in `0x211d` the callsite-input materialization
   takes a quarter of the span and call-stack effects another sixth; in
   `0x1ab8` binding validity is recomputed fifteen times and the tail
   validation collects eight times. The owners carry uncommitted edits of
   other sessions, so the removal waits for them. **`sweep-1208m` (2026-12-08):**
   on a quiet host (machine probe 0.78) the `array_pointer_writes@msc51`
   `main` `0x205d` is stopped at 122 s and the `word_comparisons@msc51`
   `main` `0x211d` at 121 s, while every other function of both cells
   decompiles `conditional` in 6–20 s: two more cells whose first refusal
   is the budget of one `main`.
   **Uncapped, 2026-12-08 12:22–12:30:** the `word_comparisons@msc51` `main` `0x211d`
   run through the suite's own worker command with `--timeout 900` ends
   `conditional` (the `inertia-terminal` status; both the structuring and the
   postprocess stage `conditional`) in 472 s under a host load of 15: the cell fails
   on the budget of that one function only. **Remeasured on the quietest host
   state** (`sweep-1208n`, machine probe 0.60, load 1.5, 13:04–13:09): the `main`
   is still stopped at 121 s (127 s wall) and the cell ends `decompile_failed` with
   one attempt tail failure, while its six other functions decompile `conditional` in
   7–21 s. A linear estimate from the machine probe (about 108 s at 0.60) was wrong;
   the `main` needs more than its budget on every host state seen. The budget, not a
   later gate, is this cell's refusal. **One clean-owner cut, 2026-12-08
   (afternoon):** the comparison phase of the thirteen output authentications of
   that `main` was 98 % `to_dict()` conversions, and each CALL instruction's
   serialization re-ran its coordinate proof (27 coordinates objects observed 410
   times per authentication). `call_stack_coordinate_observation_scope_8616()`
   shares one fresh observation per coordinates object inside one synchronous
   comparison and retains nothing across reads: the attached side costs 80 %
   less (14.2 s → 2.8 s, 4,920 → 324 walks), the emitted C is byte-identical and
   the verdicts of the eleven neighbouring test files are unchanged (details in
   known-issues). **Suite lane, `sweep-1208o` (2026-12-08, 15:08–15:48, machine
   probe 0.62–0.80):** no verdict moved. The four whole-file conditional passes
   hold on the tree with the cut (`bitfield_neighbors@msc51` 171 s,
   `branches_loops@msc51` 168 s, `multidim_alias@msc51` 199 s,
   `array_pointer_writes@bc31` 220 s); `word_comparisons@msc51` still loses its
   `main` `0x211d` at 122 s and `array_pointer_writes@msc51` its `main` `0x205d`
   at 121 s, and `branches_loops@bc31` and both `call_composition` cells keep
   their first refusals. The cut removes a phase of about 20 s from that
   `main`, which needs about 180 s on a lightly loaded host: the per-pass
   postprocess loop (eleven passes at 6–12 s) is the rest, and its cost is in
   the callsite-input owner and the per-pass stage, which carry other sessions'
   uncommitted edits. **Second cut, same afternoon:** each entry-premise
   collect replayed the scoped view twice (the projection's authentication,
   then its own `complete_for`); the binding is now typed
   (`CodegenSourceBinding8616`) and a complete control-only projection's
   authentication is the collect's one authentication (eight collects of
   that `main`: 7.3 s → 0.0 s in `complete_for`; emitted C byte-identical;
   call-target entries still replay). Five cells of the sweep were not run
   (`bitfield_neighbors@bc31`, `struct_value_abi` ×2, `word_comparisons@bc31`,
   `multidim_alias@bc31`): the chain was stopped at its gate on a busy host.
   **`sweep-1208p` ran them in the afternoon (16:10–18:59): no verdict moved.**
   Both cost cuts leave the typed first refusal of each of the five as it was;
   `struct_value_abi@msc51` is the only one whose set of receipts changed, because
   its `main` `0x1fdf` now ends in 46 s with `Cannot reopen unproved call
   contexts` where it earlier left no receipt (the scoreboard table and
   known-issues carry the five receipts).
6a. `multidim_alias@msc51`: the first suite run in which its `main` `0x1ab8`
   ended `conditional` inside the budget (119.4 s, `sweep-1208c`) failed one
   step later: MS C 5.1 compiled the file and the linker refused
   `_inertia_flags`, carried by a dead cycle of flag recombinations across the
   loop back edge in two functions, and the harness defines no such symbol on
   purpose; the suite then crashed in its classifier (`KeyError:
   'fallback_rebuild'` in
   `tools/compiler_toolchain/compiler_coverage_result.py`), so the cell had
   no verdict. **The cycle is closed** (`0145e0923`). Its owner was the
   dead-code elimination ladder: every statement of the cycle is a
   register-storage assignment (the entry reads are runtime-FLAGS live-ins
   of the Lowering owner; the recombinations write the flags register, their
   bit carriers instruction-addressed register storage), and the ladder keeps
   every register-backed left side as an observable architectural write.
   `inertia/postprocess/optimization/dce_strong_liveness.py` now removes a
   pure register-storage assignment that no retained statement reads,
   transitively, after the ordinary fixpoint; the runtime-header accessor
   macros (`PTR_U*`, `SEG_U*`, `MEM_U*`, `MK_FP`, `SEG_PTR`) prove through
   their owned tag that they read no status flags, which `sub_1a67` needed.
   Neither function references `inertia_flags` (direct lane: 117 s and 38 s,
   0 discards; the compared validation stayed equal in the experiment that
   removed 55 statements). An earlier version of this item excluded register
   observability as the cause on the strength of a probe whose log was never
   written (it wrote to stderr, which the pipeline redirects); the correction
   is in `reference/known-issues.md`. **The cell's verdict (`sweep-1208j`):** on a quiet host
   (machine probe 0.60 s, no other job) `multidim_alias@msc51-small` ends
   `passed` / `full_program` / `conditional` in 171 s — the startup in 15 s,
   `sub_1a67` in 24 s and the `main` in 118 s of its 120 s budget, 706 lines
   of C and no `inertia_flags`. Four earlier reruns (`sweep-1208e`,
   `-1208f`, `-1208g`, `-1208h`) had stopped the `main` at the budget
   (127.21–128.00 s): three under a VM, the fourth with a niced pytest
   concurrent. An in-process A/B on the suite's worker command (same tree and
   caches, the cut against its emulated pre-cut behaviour) puts the part after
   the DCE step at 31.5 s against 36.5 s and 20.7 s against 24.6 s, and the
   cut's two scans cost 0.2–0.6 s, so those timeouts were host-load effects.
   The `main` stays on the edge of the budget (118 s of 120 s): its pass needs
   a quiet host until the per-callsite derivation recorded on 2026-11-27 gets
   its owner fix. The classifier module still carries
   uncommitted edits.
7. `word_comparisons@bc31` and `multidim_alias@bc31`: the IR census context
   (20,000 units) and selector-dependent jump windows — cost and evidence
   structure, not limits. **Receipts of `sweep-1208p` (2026-12-08):** in
   `0x22f3` the receipt is `Alias consumption refused: IR evidence is
   unknown_refuse` — `blocking_stage` IR, `failure` `stage_not_produced` —
   51 s in, after its six callees decompiled `conditional` in 3–13 s (earlier
   probes attribute it to the per-context work cap: known-issues, the entry on
   that `main`); in `0x226d` the jump side closes (45 raw facts, 8
   normalized, classified and materialized, none failed) and the refusal is the
   call-target side alone: 15 raw targets, none normalized, 15 failures
   (`STALE_SOURCE`), so the retained dependencies do not close over the source
   CALL census; `application_status` is `STALE_INPUT`.
8. The undeclared lane: `full_program_accepted` needs the C startup
   authenticated (owner projects U1–U4); 0 of 118 cells are accepted.
   Standing default (2026-12-08): acceptance stays as this plan defines it —
   a batch case is accepted only when every premise of its startup path is
   authenticated without a declared capture, and declared-entry captures keep
   producing conditional evidence. Defining batch acceptance with declared
   captures would be a plan decision of the user; it stands open, so U1 is an
   owner project (typed DOS service contracts), not a redefinition.
9. The matrix cells outside first16 and the Watcom lane.

**Earlier list (rounds 75–76, mid-November 2026), retained for reference.**

1. Close CMP16 MAIN's lost-return blocker at its structuring owner. Round 75
   restored all three `sub_2103` calls with arguments, but the retained diagnostic
   still ends at an empty `LABEL_234c` and gcc reports a missing return. Preserve
   these calls and compare the focused function before/after; require semantic
   validation, not merely compilable output. Evidence:
   `.cache/agent-tool-output/cmp16-main6.log`; census fix `7c98eab1a`.
2. Profile CMP16 recovery and remove redundant work without increasing proof
   budgets. A 480-second diagnostic is not acceptance under the ordinary suite
   budget. Re-run the complete consumer/rebuild route and POINT control, then
   the required integration gates before counting a third starter round trip.
3. Separately reduce unnecessary CLI startup imports while preserving complete
   cache dependency lists and digests. Round 76 diagnostics distinguish module
   initialization from raw extension loading; startup improvements do not prove
   faster recovery or increase corpus acceptance. Keep before/after timing and
   import-origin evidence in `.cache/devin-r76/startup/`.
4. Complete the remaining starter cases, all 118 matrix cells and final Watcom
   phase. Preserve original-only compiler obligations and corruption controls.

## Preserve established behavior

- One shared typed projection policy serves Clinic and semantic construction/
  reauthentication; unchanged native control can be consumed independently of
  target/effect proof. Declared-head preparation does not require a whole-body
  selector survey merely to retain an unchanged raw CFG.
- Fresh nested-call construction transports the already-derived caller state;
  public retained-evidence use still reauthenticates. Selected CALL cuts,
  native/source/capture identity, code-write guards and all five evidence-loop
  counters remain mandatory. Unknown effects remain explicit.
- Validation must give equivalent Boolean call wrappers the same exact
  callsite/orientation before and after Structuring, while keeping argument
  differences observable.
- Cyclic generation snapshots may share work under identical active ancestry
  **within one root traversal only**. Clear contextual memo at both public
  root entrypoints; graph mutations between roots must be observed. Cap4096
  retained references; evict a cold contextual batch at saturation, falling back
  to ordinary traversal for a single oversized context. The native
  work-count control is2046->20; it is not an end-to-end speedup claim.
- Do not revive unreviewed `.cache/cmp16-ssa-reuse/` snapshots, identity-only
  proof caching, speculative prefix replay or detached transcript publication.
  They have no accepted semantic/performance evidence. Existing negative
  tests, not old implementation notes, preserve the required boundaries.

## Shared invariants for bounded optimization work

- Work on one smallest failing real function before corpus expansion. Keep one
  owner on the semantic defect and another on its measured bottleneck, with
  explicit disjoint ownership. Each cycle needs exact diagnosis, focused
  red/green and a native result. Reuse unchanged successful checks; run broad
  gates at integration boundaries. A repeated diagnostic needs a new question
  and a verified actual-worker observer. Frozen sources, compiler context,
  budgets and owned subprocess cleanup are mandatory during
  provenance-sensitive runs.
- Reduce repeated work without changing budgets, typed verdicts or freshness:
  synchronous factory consumers may inspect the exact just-derived result under
  the same accounting/depth/work/deadline admission; operation-local
  native/CFG/capture projections require current
  project/function/source/entry/Alias/configuration/producer bindings and
  detached copies; proof/discharge/finalization rerun; bounds remain 4
  records/256 blocks; caller work is shared only through dependent facts under
  existing proof owners with separate callsite/register/memory states.
- Measure actual work in the uncached worker: derivations/lifts/preparations,
  changed-input refusals, wall/CPU/contention/memory. Report the five
  evidence-loop counts. Overlapping test counts are never summed; diagnostic
  counters are not closed proof accounting; phase values that overlap nested
  derivations are not a disjoint whole-request profile.
- Charged-work reductions are not wall-time speedups and neither is acceptance.
  Unit-test/control counts never establish case acceptance. Supervisor-measured
  times only; before/after claims need identical source/input/context hashes on
  frozen sources.
- Preserve typed cause/function/stage/budget before fallback; refuse before
  expensive inputs when work exceeds the existing limit; owned typed contracts
  for mocks; frozen actual-case evidence for any optimization claim; exact
  source/module/load/environment/compiler/payload bindings for cross-run
  artifacts; explicit pinned runner context for execution; shared
  active-domain/depth/work/deadline admission before any producer; each phase
  retains its own premise/status so conditional/refused never merges into
  stable acceptance.
- Never clear raw refusals, lower work charges, or weaken freshness to force
  admission. Unknown raw effects remain code, never universal proof. Remove
  only demonstrably redundant verification, with measured benefit required
  before claiming speed.

## Scope and open acceptance obligations

All 36 source entries are present/retained and hash-pinned; all 16 baseline
originals compile and meet runtime contracts. These are original-only facts.
MS C 5.1 signed bitfields and automatic array initializers remain compiler
obligations; do not change sources/flags to hide them. Fresh unchanged-source
MS C 5.10 probes reproduce five C2073 initializer errors (no object) and three
C4014 bitfield warnings followed by exit 2 instead of 255. Evidence:
`.cache/msc51-original-obligation/compile-receipt.json`. No compatible spelling
or exclusion is verified. Manifests/profiles/receipts are owned by
`compiler-coverage-matrix.md`, `examples/compiler_coverage/` and
`../PROGRESS.md`. Entry capture belongs to
`tools/compiler_toolchain/capture_real16_entry.py`. Service/allocator policies
are explicit measured declarations. DOSBox and kvikdos evidence are distinct:
resolve an explicitly pinned available runner, never substitute it silently.
The prior broad pipeline was red with incomplete attribution; focused checks do
not discharge it. Recheck at integration, keeping unrelated failures separate.
Full CRT recovery is not a corpus deliverable. The existing signature filter
already excludes matched library bodies and retains application bodies. Do not
build another filter or recover CRT merely to emit application C. Calls remain
external only with authenticated ABI/effects; names/extent alone prove neither
preservation, memory effects nor termination. Unresolved required effects
block.

## Source-free conditional application boundary

Function validation may be conditional on explicit typed entry premises; all
consumers must bind the same premise. Use the existing
`--real16-declared-input` loading path and frontend admissions, not a parallel
registry or MZ-entry rewrite. Bind original MZ/relocated module/load/function
entry+extent/native digest, environment digest, known register lanes/memory
spans and near/far return frame. Omitted lanes stay unknown. Loaded code
authenticates decoding, not unchanged writable globals: baseline data requires
explicit `use_environment_memory`. Otherwise only declared spans/observed
writes supply data knowledge. Services cannot reacquire undeclared initial
IVT/metadata assumptions.

Initialized contents and address authority are separate. With environment
contents disabled, freshly authenticated environment/image ranges may authorize
reading bytes proved written by the native census. They supply no initial byte
values: absent, unknown, tainted or out-of-range writes remain unknown. The
memory owner must retain this distinction in typed contracts and descendants.
Acceptance controls require known stack-write transport without a baseline,
unchanged refusal for unwritten module data, malformed/outside ranges and stale
source/environment rejection. The first CMP16 call must transport its return
value from those native writes before another whole-case run is justified.

Replay rechecks live native bytes, source/environment/declaration and exact
artifact/boundary identity; normal bounded census proves local effects. Retain
scope through raw IR, Semantics, Alias/SSA, scoped private Clinic partitions,
segment state, validation/cache keys and persisted snapshots. Original function
CFG remains unchanged; private control projections require current
authenticated partition/context and all-or-nothing edges. Refresh consumed
scopes explicitly; foreign/changed/detached evidence refuses rather than
falling back unscoped. Identity control views require complete source-bound native CFG coverage
without unresolved control candidates or refusals. Native CALLs remain intact;
control-only admission grants no target, stack, memory or callee-effect proof.

Near-callee entry and its eventual return theorem are separate: entry-only
binding authenticates exact caller prefix/native CALL/index/callee head while
chain seed proves CS/stack/memory. Keep unfinished return candidates visible
and unconsumed; ordinary links keep existing edge checks, explicit stale edges
refuse. Never relabel caller scope as callee scope or weaken raw/final native
equality. Known effects can refine feasible edges only through source-bound
consumers; unknown/refused effects retain edges. Early and post-simulation
authentication, whole fetched-code write guards, detached scratch ledgers and
budgets stay intact. Declared interrupts consume current IVT/frame/memory
effects, including vector query/update/query; unsupported handlers/selectors/
frame aliases refuse.

Conditional C still runs final quality/recompilation/payload-integrity checks.
Its companion receipt binds exact emitted SHA256 and premise. Exit 5 /
acceptedFalse and merge hold remain; it never enters unconditional accepted
caches. Missing/damaged/different premise or failed compilation/payload binding
remains failure. Complete-case consumer requires all selected functions exactly
once at final attempts, coherent source/load/environment bindings, fresh
payload/validation/compiler hashes, and original/rebuilt runs pinned to the
same compiler context and declared observations. Missing main or arbitrary
self-signed conditional JSON cannot pass. Freeze the original
observation/expectation contract bytes independently of current proof status;
changed expectations refuse. Per-function declaration entry and range start
must equal that selected function address; differing legitimate register
domains remain allowed. Concrete native behavior stays separate from symbolic
conditions.

## Objective And Limits

Build a systematic corpus of small C examples that exposes missing decompiler
support across language constructs and compiler-emitted structures. Large
programs such as SORTDEMO and unrelated random sources combine too many causes,
make repair slow and leave coverage accidental. Existing working tiny examples
are the foundation; new examples must fill a named gap or interaction.

Use **Microsoft C 5.1 and Borland C++ 3.1**, targeting **16-bit real-mode DOS,
C mode**. Start with small model; retain the original plan's targeted large-model
near/far ABI subset without duplicating the entire corpus. Decompile without
source-assisted semantic recovery, rebuild generated C with the same compiler/
configuration, and compare behavior. Fix the small failing witnesses at their
owning layers; whole-game repairs are not prerequisites.

After the MS/Borland corpus is accepted, run the required final Watcom 11.0b
16-bit phase below. It adds a third compiler lane, not another language corpus.

Both compiler directories exist under `/home/xor/inertia_player/dos_compilers/`.
Verify exact versions, flags, target bitness and compile/link/run availability
before freezing the batch. Do not silently substitute MS C 6, another Borland
version or a 32-bit target. Borland 3.1 is a representative choice, not a claim
of measured market-share leadership. The original Wolfenstein 3D release
[documents Borland 3.0/3.1 support](https://github.com/id-Software/wolf3d).

FPU, handwritten assembly, unpacking, protected mode and Ghidra/Reko parity remain
outside this plan. No exhaustive claim over all C programs or every optimizer
output is possible. Define finite required feature/output families and selected
compiler configurations, record missing coverage and preserve regressions.

## Coverage Matrix Is The Deliverable

Reuse the original variation inventory in `examples/compiler_coverage/pilot.json`.
Its historical `admitted`/`later` lists and old compiler profile are inventory,
not a completed coverage claim or permission to leave required families untested.
Map existing tiny fixtures before writing code; freeze exact obligations and
explicit exclusions for the finite pilot, then add gap-driven examples in batches.

| Family | C inputs and interactions to inventory | Binary/output evidence to check |
| --- | --- | --- |
| Values | Byte/word/long signedness, promotions, casts, arithmetic, shifts, Boolean conditions | Extension/truncation, multiword carry/compare/shift, flags and materialized conditions |
| Storage | Scalars, arrays including multidimensional, pointer aliases, globals/static state, structs/unions/bitfields | Field layout, strides, overlapping reads/writes, partial updates and preserved neighbors |
| Calls | Direct/indirect, nested arguments, scalar/pointer/aggregate arguments and returns, variadic and bounded recursive patterns | Stack/register transport, hidden result storage where emitted, cleanup, call-live state and target recovery |
| Flow | If/else, short circuit, switch, for/while/do, nested loops, break/continue/goto/early return | Branch chains, jump tables when emitted, joins, backedges and loop-carried values |
| DOS model/ABI | Small near code/data plus targeted large far calls/data/pointer transport | Segment:offset state, near/far returns, pointer width and segment preservation |
| Optimization | Representative verified configurations on selected witnesses | Folded versus runtime expressions, strength reduction, shared expressions, register/spill changes |
| Boundaries | Matched library calls and compiler-generated helpers used by these cases | Preserved call arguments/results/effects; no silent application-function exclusion |

Track language-feature coverage separately from emitted-pattern coverage and
compiler/configuration coverage. Each required matrix cell needs an identified
small source, defined input/output contract, compiler flags/model, actual binary
mechanism, round-trip verdict and evidence location. If a switch compiles to
comparisons it covers comparisons, not a jump table. If a construct disappears
under optimization, it is not an emitted witness. Select constants/runtime inputs
and verified configurations to obtain missing patterns; do not count source text.

Use the original 32–64-source pilot as a planning budget, counting reused sources,
not a quota or guarantee that every obligation fits. Freeze the actual source and
compiler/model selection before expansion; avoid a full Cartesian product.
If coverage cannot fit, report the exact missing cells and proposed budget/scope
change. Do not mark them covered, silently remove them or replace difficult cases.
Csmith supplies bounded interaction discovery; it cannot replace this matrix.

For a failure found in a large program, extract a small defined-behavior witness
for the missing construct/interaction. Confirm it reproduces the same semantic
failure before using it as the regression. Preserve the original failure as
evidence, but do not make whole-SORTDEMO repair the development loop.

## First Batch To Freeze (Not Full Coverage)

| Source ID | Required behavior | Configurations |
| --- | --- | --- |
| word_comparisons | Existing `compare16.c`: signed/unsigned comparisons, extreme values and unsigned wrap | MS C 5.1 small; Borland 3.1 small |
| array_pointer_writes | Existing `pointer_memory.c`: indexed writes, same-object alias, overlapping copies and pointer returns | Same two |
| branches_loops | Existing `simple_control.c`: conditions, loop-carried state and grouped switch cases/default | Same two |
| call_composition | Existing `function_pointers.c`: direct/indirect calls and nested arguments live across calls | Same two |
| struct_value_abi | Small mixed-width struct passed and returned by value, assigned to another object; check fields and unchanged caller input | Same two |
| bitfield_neighbors | Adjacent unsigned-int bitfields: assign/update one field while preserving neighbors and an ordinary member | Same two |
| multidim_alias | Small two-dimensional array passed as pointer-to-row; variable row/column indexing and same-array alias store/readback | Same two |
| csmith_seed2 | Pinned generated interactions with observable checksum/state | Same two |

Explicit scope revision following the user's existing-tiny-test correction:
four existing regression sources + three directed gap probes + one Csmith source
= eight sources, sixteen compiler/case pairs. The old five-source proposal was
not executed or frozen; no failed case is removed by this revision. Report the
subtotals separately: baseline N/8, directed additions N/6, Csmith N/2. Historical
tiny successes are useful regression evidence, not new-construction progress.

The three additions come from the original plan's structure ABI, bitfield and
multidimensional-array obligations. Direct inspection of `msc6_constructs/`
found ordinary struct-pointer access, scalar mixed-width arithmetic, globals,
loops and callbacks already represented; do not duplicate those as new coverage.
Before creating files, check existing fixture/runner mappings for an equivalent
probe and reuse it if present. Keep each addition to one interaction and 1–3
application functions, with a tiny deterministic input set.

For struct ABI, compare named fields, not padding; do not prescribe a hidden
return-pointer convention—the binary establishes it. For bitfields, use explicit
`unsigned int`, in-range values and a compiler probe for layout; never assume
matching packing across compilers. Each rebuilt binary is compared with its own
compiler's original. For multidimensional arrays, keep accesses within bounds,
use correct pointer-to-array types, and require both aliasing and disjoint cases.
Add matching negative controls: corrupt a returned struct field, clear a neighbor
bitfield, or change a row stride/store destination; each must be detected.
Other inventory items enter subsequent explicitly frozen coverage batches;
their admission and completion must be visible in the matrix.

These four sources already live in `examples/msc6_constructs/` and are selected
by `examples/compiler_coverage/pilot.json`; reuse their existing IDs, bodies and
checks. Do not create four equivalent new fixtures or a second runner. The old
pilot profile is MS C 6 small (`/Od /AS`), not evidence of MS C 5.1/Borland
acceptance. Add separate compiler profiles without overwriting historical ones.

The existing MS tiny-model lane and `examples/build_msc6_tiny/` remain useful
baseline evidence. Reuse source/runner infrastructure, but rebuild under each
new small-model compiler profile: tiny and small have different image/segment
contracts. Neither old tiny results nor existing build files establish new passes.
Preserve existing success exit255 instead of imposing the Csmith exit0 convention.

Freeze source hashes, inputs, observations and emitted-mechanism evidence before
repairs. Existing sources may contain more than three application functions;
keep all reachable application bodies and checks rather than splitting them
or dropping indirect calls to meet an artificial size limit. Use 1–3 functions
as a guideline only for genuinely missing new probes. Keep arrays/loops bounded.
An optimized-away construct is not a binary witness. Undefined
behavior, uninitialized/padding bytes and host-integer assumptions are not oracles.

Retain Csmith seed **2**, user fork branch `ms-c-dos`, revision
`35e702de01e158bc948a2024d0e187c1803d1ebb`, exact build/options and generated C.
Historical generated-source SHA-256:
`353845463705795ea0822c0ecaf5f956828405507d956d661e2fa124a4d66939`.
Verify retained artifacts; do not invent fresh equivalent evidence. Preserve
original failures when minimizing. Never replace a failing admitted seed or
source with an easier one, or drop a compiler to obtain a green denominator.

### Source-Informed Construct Selection

Bounded source review, 2026-10-06: the following two external reconstructed
compiler files informed the four directed cases. They are patched Hex-Rays
output with guessed types and host-x86-32 conventions, not original C source,
correctness oracles or proof of what the older DOS compilers will emit.

- Borland source: `/home/xor/inertia_player/dos_compilers/Borland C++ v5.02/BC5/BIN/rebuild/gen/BCC.c`.
  `fold_compare` (line 28521) branches on type/range/signedness;
  `make_bool` (line 28445) constructs explicit truth comparisons;
  `parse_decl_specifiers` (line 11949) combines repeated dispatch, grouped cases
  and short-circuit conditions. These inform the existing comparison/control cases.
- Microsoft source: `/home/xor/inertia_player/dos_compilers/Microsoft C v8/BIN/rebuild/gen/Q23.c`.
  `nibble_set` (line 3985) performs read/modify/write with masks and shifts;
  `page_cell_ref`/`page_cell_get` (lines 3911/3947) combine traversal
  and indexed fields; `rd_rec` (line 2139) copies words through an output pointer;
  `hash_walk_buckets` (line 3703) keeps traversal state live across a callback.
  These motivate masked updates, record/alias addressing and call-live state.

First map these patterns onto the existing fixtures. Additional nearby examples
already include `mixwidth.c`, `compare32.c`, `loops_jumps.c` and
`medium_structs.c`; consult them before adding code. Masks/nibble writes, mixed
widths and record fields are gap candidates, not automatic batch expansion.
Propose any missing-obligation extension before source freeze; preserve existing
checks and the first batch's eight-source/two-compiler denominator. Missing
required cells belong in the next declared batch, not silent changes to this one.
For a genuinely missing probe, write clean C89; do not copy raw casts,
numeric compiler opcodes, LOBYTE/LOWORD pseudo-assignments, guessed uninitialized
locals, calling-convention artifacts or suspicious pointer arithmetic. Use
unsigned operands for shifts, counts below width, and in-range signed arithmetic.
Exercise byte boundaries 127/128/255 and word boundaries 32767/32768/65535 via
appropriate typed inputs; check unsigned long carry across 65535 without signed
overflow. Do not assume
plain-char signedness or negative right-shift behavior is portable. Preserve
mask neighbors and alias readback as explicit observations, not only checksums.

Use runtime inputs to keep the target operation present, then inspect emitted
binary/IR evidence. Source presence alone is insufficient. The inspected BCC
folding/CSE machinery reinforces that rule; it is not a reason to add a compiler
exhaustive optimization matrix. Keep this batch's sixteen-case denominator and
existing bounds; later targeted configurations must fill a recorded output gap.
The existing `function_pointers.c` callback checks stay in call_composition;
do not defer or delete behavior already present in the selected source.
Additional C callback/recursion witnesses come from the coverage matrix, not a
port of these compilers. Their paged allocator, C++ types/exceptions and FPU do
not become mandatory implementations by appearing in these reference sources.

## Acceptance For Each Round Trip

`C → compile/link → original EXE → decompile → generated C → rebuilt EXE → compare`

1. Original compiles and executes under the frozen contract. Source expectations
   separately check compiler/harness correctness.
2. Every selected non-library application function is accounted for and emitted.
   Source/COD/listings cannot supply semantic answers or repair recovered bodies,
   arguments or types. Optional names/bounds remain diagnostic evidence only.
3. Semantic validation passes; required calls and value/pointer arguments survive.
   Generated C rebuilds without manual semantic repair or deletion of live code.
   Existing function-fix and tail-validation contracts remain in force.
4. Original/rebuilt termination, returns, output/checksum and declared memory
   observations match on frozen boundary/alias/branch inputs.
5. Reports separate symbolic validation from concrete execution. A checksum match
   is not all-input equivalence. Unknown/refusal/timeout never becomes success.
   Every frozen batch row remains accounted for, including blocked/failed rows;
   the first batch has sixteen.

Deliberately corrupt return, store and branch behavior on both compiler lanes;
the comparator/harness must detect each mutation. These negative controls
supplement the sixteen positive round trips and are mandatory acceptance evidence.

On 2026-12-04 the observation comparator detected all six source mutations
below. The test compiled and linked each mutation independently with the
original small-model compiler, flags and libraries. A headless DOSBox run
executed the original executable, the saved Inertia rebuild, and each mutated
executable. The DOS batch captured guest ERRORLEVEL immediately after each run.
All programs produced empty stdout. The table shows observed guest exit codes.

| Compiler and source | Original | Rebuild | Return 254 | Corrupted store | Inverted branch |
| --- | ---: | ---: | ---: | ---: | ---: |
| MSC 5.1 `bitfield_neighbors` | 255 | 255 | 254 | 2 | 2 |
| BC 3.1 `pointer_memory` | 255 | 255 | 254 | 1 | 1 |

The MSC store retained the old level and the branch inverted the first level
check. The Borland store wrote `value + 1` and the branch inverted the first
byte check. Replaying the actual exit and output observations through
`classify_roundtrip_report` yielded two `passed` positive controls and six
`behavior_failed` negative controls. Local evidence and replay source are under
`.cache/agent-tool-output/dos-mutation-controls/` (`replay.py`, `replay.log`,
and the two `*-v2/` directories). These are supplemental DOSBox executions.
The frozen KVM reports for the positive cases still carry conditional proof.

### Csmith Runtime Boundary

The historical seed-2 build emitted two application functions plus 67 runtime
helpers: `--max-funcs 1` did not bound linked runtime size. Establish this boundary
before another campaign. Use verified binary-signature matching, retain library
call ABI/effects and record matched addresses/provenance. No name-only exclusions
or source-membership shortcuts. Unmatched bodies remain accounted for and must
be analyzed or reported as blocking. Only dependencies of the frozen cases are
in scope; this is not a universal runtime-library recovery project.

## Execution And Completion

| Step | Required deliverable |
| --- | --- |
| 1. Probe and map | Both compiler probes; exact flags/libraries/backend/models; map existing tiny fixtures to required input/output obligations and freeze the finite coverage matrix |
| 2a. Freeze first batch | Sixteen-row manifest with sources, inputs, observations and budgets; record which matrix cells it does and does not cover |
| 2. Run the baseline | All sixteen attempted once; original/generated/rebuilt artifacts where available; typed per-stage failures/timings; corruption controls and timeout cleanup verified |
| 3. Repair one failure family | Retained reproducer, owning-layer fix, focused red/green, scoped lint/types and affected neighbors; rerun affected frozen cases without weakening acceptance |
| 4. Accept the batch | All sixteen complete round trips pass; negative controls detect corruption; reproducible rerun evidence and affected regressions pass; publish exclusions |
| 5. Fill named gaps | Subsequent small frozen batches from the matrix, reusing fixtures and adding only missing mechanisms/interactions; targeted large-model and configuration witnesses |
| 6. Accept MS/Borland corpus | Every required matrix cell has an accepted emitted witness under its selected MS/Borland configurations; all admitted cases and negative controls pass; missing/excluded cells and limits published |
| 7. Validate Watcom 16-bit | Reuse the corpus with installed Watcom 11.0b; prove its compiler/runtime profile, preserve independent ABI/layout evidence and pass the same applicable round-trip and corruption obligations |

Reuse `tools/compiler_toolchain/build_msc6_examples.py`, the compiler-coverage suite/manifest and
Csmith adapters. Extend their compiler boundary rather than build a second
pipeline. Existing `compiler-coverage-csmith` is a starting point, not evidence
of support for both requested compilers. Deliver documented commands for the
batch, compiler/case selection and failed-case reruns. Keep durable manifests,
fixtures and regressions in the repository; raw run artifacts in fresh directories.

Freeze stage/case/batch wall and memory limits before baseline. The existing Make
case default is 600 seconds; inspect actual limits and do not increase them to
turn failures green. Record source/toolchain/runtime/options/environment and
implementation identities. Reuse unchanged evidence only when relevant inputs
match; do not repeat the entire batch for documentation or unrelated edits.
Run Python/pytest at nice 10 with `PYTHON_JIT=1`, deterministic seeds and at most
six aggregate test workers. Begin external round trips serially; increase only
with measured resource evidence, at most two heavy jobs. Timeouts must stop owned
descendants and preserve partial artifacts. No endless seed campaigns.

Focused regression and changed-file lint are the development loop. Frozen-case
round trips and affected shared-owner tests are integration checks. Broad release/
PR gates are separate: record unrelated failures without making them milestone
blockers. Regressions caused by this work remain blockers. KVM-backed DOS execution
tests carry `requires_kvm`; static/Z3 tests do not. Missing execution is blocked
evidence, never an accepted case or permission to silently substitute backends.

**Runner operational** means batches execute with complete failure accounting
and passing corruption/timeout controls. **First batch accepted** means its
sixteen round trips pass. **Plan complete** means the required finite coverage
matrix and all admitted batch cases are accepted, including emitted-mechanism
witnesses and the final Watcom lane, not merely the initial sixteen results.
MS/Borland acceptance is a separate checkpoint and is not postponed by starting
Watcom early. Unit-test counts establish
none of these on their own. Report covered/required cells separately for language,
output and compiler/model configuration; also accepted cases per batch, exact
blocking families, next bounded action, time and peak memory.

Historical results are not automatically current acceptance. If a blocker
requires a substantial new subsystem, report the concrete dependency and leave
its case open; do not silently expand or weaken the plan. Large-program repair
queues and unrelated gates stay separate. Required missing constructs remain
visible obligations even when a simpler smoke batch passes.

## Staged Analysis: Raw Facts Before Deep Proof

Use existing source-bound raw intake, invocation census and scoped discharge.
Raw pending artifacts never enter the universal proven-function registry.

1. **Collect:** decode/lift exact source-bound instruction/effect facts once per
   analysis context; retain unresolved edges/typed reasons. Raw boot intake binds
   authenticated MZ state, project/artifact/boundary and current byte evidence.
2. **Propagate:** local SSA/Alias/control facts before recursive caller demands;
   deterministic dependency order, revisit only changed proof inputs, separate
   unknown/proven facts and retain the five evidence-loop counts.
3. **Close:** fixed point or existing request budget; deeper proofs only for
   required unresolved dependencies. Full source/evidence context, never address
   alone, governs any allowed reuse. Exhaustion stays unresolved.

Initial CS does not prove preservation. Census live calls/stores/interrupts/
selectors. Do not fabricate complete coverage, delete unknown edges, create a
parallel scheduler or renew budgets on identical retries. Native/decoded/image
bytes must agree. Both ordinary/raw imports stop lifts and finishing on expiry;
partial collected blocks remain diagnostics. Changes must reject foreign source/
artifact/boundary, unsupported selector/effects and code-writing stores. Retain
the selector-wrap leaf control: no calls does not authorize skipping entry proof.
Measure imports/dependency retries/time/memory on the frozen actual case.

## Final Phase: Watcom C/C++ 11.0b, 16-bit DOS

Selected installation:
`/home/xor/inertia_player/dos_compilers/Watcom C++ v11b/`.
This is the preferred installed candidate because it provides the 11.0 B-level
fixes and the 16-bit C compiler, linker and DOS runtimes together. This is a
selection rationale, not an assertion that it is fastest or universally best.
Local inspection found `binw/wcc.exe`, `binw/wcl.exe`, `binw/wlink.exe`, and
`lib286/dos/clibs.lib`/`clibl.lib`. The installation's `readme.txt` identifies
`wcc` as the 16-bit x86 C compiler and `wcc386` as the 32-bit compiler. No live
compile/link/run probe has yet established usability in the current environment.

1. Start only after the MS/Borland corpus checkpoint. Pin compiler/linker/library
   hashes, actual version, host runner, target, flags and environment. Use WCC
   (or WCL driving WCC), explicitly targeting 16-bit real-mode DOS. Do not use
   WCC386, DOS/4GW or a 32-bit extender. Compiler-host bitness is not target
   bitness: verify actual emitted objects and linked executable behavior.
2. Compile/link/run a small-model probe, then reuse the eight starter sources
   as eight additional Watcom round trips. Extend to the same admitted corpus
   and targeted large-model witnesses through frozen selections. Keep existing
   MS/Borland receipts and denominators unchanged; report Watcom separately.
3. Probe and record actual argument registers/stack use, preserved registers,
   multiword returns, struct return transport, near/far control and packing.
   Preserve the selected Watcom ABI instead of forcing every case to MS-style
   cdecl merely to avoid a decompiler limitation. Additional ABI options need a
   named coverage obligation, not an exhaustive configuration matrix. The
   [Open Watcom guide](https://open-watcom.github.io/open-watcom-1.9/cguide.html)
   is supplemental documentation; installed 11.0b binaries/probes determine
   this lane's exact behavior.
4. Compare each Watcom original with its own rebuilt output. Across compilers,
   compare only explicitly portable source observations; do not demand identical
   assembly, layout, padding, checksums over representations or calling conventions.
   Account for compiler-specific helpers with the same library boundary rules.
5. Acceptance requires every applicable admitted Watcom case, emitted-pattern
   witness and negative control to pass at the frozen budgets. Compiler errors,
   unsupported ABI recovery and runtime failures remain explicit open cases;
   they are not success or permission to silently drop a difficult construct.
   Fix only defects exposed by this lane and their affected regressions. Reuse
   unchanged primary-lane evidence; rerun relevant checks for shared-owner edits.

No further compiler release is added automatically. Watcom adds portability and
ABI/code-generation diversity to the same systematic small-example corpus;
it does not reopen whole-game repair or unrelated repository-wide gate work.


## Round 76 compiled return recovery verification (2026-11-16)

Accepted coverage remains **2/16 first16 witnesses and 0/118 matrix cells**.
CMP16 has not satisfied the function or full-program acceptance contract.

The five-module private return/census build matches current source and frozen
binary hashes (`.cache/devin-r76/returns/parent-final-manifest-check.json`).
The same focused scope reports source 236 passed, private compiled 212 passed
and 24 failed. Those 24 failures exercise Python monkeypatch observation of
internal Cython C calls; they also fail in the installed compiled baseline.
They remain failed tests, not semantic acceptance evidence.

The canonical private-extension, ordinary-budget CMP16 suite completed with
`decompile_failed` under the independently admitted debug-DOSBox compiler
profile (`.cache/devin-r76/returns/suite-word-msc51/summary.json`). Six helper
functions report `conditional`; main at 0x211d reports `timeout`, decompilation
stage, elapsed 127.234 seconds against the ordinary 120-second stage budget.
Whole-tail validation failed; rebuild/runtime acceptance was not established.
Startup loader receipts match all five frozen artifacts for six observed
processes (`returns/parent-acceptance-loader-check.json`); this alone does not
prove post-import identity. Shared production extensions for this change
have not been activated.

The source-graph optimization preserves all compared fact fields, canonical
projection and equality verdict in the independent synthetic compiled/source
check (`performance/evidence/parent-private-value-equivalence.json`).
Its measured evidence is reduced operation counts, not established end-to-end
wall-time gain. The unsafe dataclass metadata cache was removed; the atom
builder retains baseline semantics.

A separate pristine private rebuild of `real16_invocation_domain` crashes
in generated C at `PyObject_GetIter(NULL)`. Generated-C inspection identifies
missing attribute fetches around `iter(...)` generator inputs. A disclosed
private `builtins.iter` diagnostic transform avoids the observed crashes.
The working shared binary is unchanged; minimal trigger reduction is pending.
This finding does not establish the cause of intermittent scope refusal.

Next acceptance boundary: inspect the completed normal-budget CMP16 suite,
verify actual private-module use, required calls and native behavior, and
retain 2/16 unless the complete existing acceptance contract is met.

The proposed same-seal graph snapshot reuse was rejected and removed after
review found a dynamic project-property read after capture. An independent
probe confirms that read can execute caller code; this is boundary evidence,
not a complete end-to-end stale-seal exploit test. Fresh outer digest checks
remain required. The earlier per-encode optimization remains separate.

The direct 120-second profile is not a clean timing baseline: relevant source
files changed during the run, and approximately 82% of profiler time is opaque
in the compiled entrypoint aggregate. Absence from Python-visible leaf timings
does not exclude a compiled owner as a hotspot. The private loader now checks
binary hashes before execution and fails closed; a disposable corrupted-copy
probe exited 2 without reaching the entrypoint.

Current-source private Cython source-graph parity is **failed**: six equivalence
categories completed, then the cyclic record case terminated the process with
SIGSEGV (`.cache/devin-r76/scope-auth/sourcegraph-backend/PARITY_VERDICT.md`).
Parent independently confirmed the rich positive case produces equal valid JSON
for Python and Cython; that does not override the crash. No verified bundle was
issued, no shared activation occurred, and the prepared six-module CMP16 loader
is not authorized for acceptance execution. The production Python fallback
remains necessary until full refusal/positive parity is established. Exact crash
mechanism is under isolated investigation; matching source hashes alone do not
prove it is the same Cython defect as the real16 generator crash.

A durable post-capture mutation regression now covers the rejected reuse
boundary (`tests/ir/test_final_seal_deadline_mutation.py`). The first draft
mutated too early and was corrected to arm only after real graph capture.
Parent independently observed the real authentication results while running
both tests: all were true, the unchanged seal accepted, and the mutated
post-capture surface was refused by the outer seal. Both tests passed
(`.cache/agent-tool-output/parent-final-seal-real-auth-tests.log`, observations
in `parent-seal-auth-observations.jsonl`). Mutation is injected at the deadline
check seam; the separate property probe establishes why that dynamic read
is a potential callback boundary. No production guard was relaxed.

A narrow `builtins.iter` source repair now prevents the reproduced cyclic
record SIGSEGV in a rebuilt private source-graph extension. Current source
`a58a4bb8…` and private binary `e1134385…` passed independent hash/confinement
checks. The 99 focused tests passed; contract-positive encodings matched,
and cyclic input raises `RecursionError`. Deeper recursion capacity differs
as a disclosed resource threshold; its returned structure was independently
validated. The durable subprocess regression is in
`tests/ir/test_source_graph_binding.py`; parent also executed its exact snippet
with the private compiled backend and observed clean `RecursionError`, exit 0.
The repeated synthetic benchmark improved about 26%; this is not end-to-end
acceptance or an installed production backend speedup.

The six-module main diagnostic completed in 20.6 seconds with exit 4 and
`declared entry native surface changed` at IR for 0x211d. This is a failure,
not successful completion within budget. The Python-backend exact-command
control completed: exit 3, elapsed 132.9 seconds, the same ordinary 120-second
function-recovery timeout. Fresh before/after hashes of binary, declared input,
and relevant sources match. The private Cython route's earlier refusal is
therefore a distinct integration failure, not successful acceleration; its exact
cause (backend behavior versus loading/identity integration) remains unproven.
Coverage remains 2/16 and 0/118. All three Devin sessions completed their final
bounded jobs without extending the original four-hour deadline.

Post-window parent review identified a concrete defect in the private six-module
loader: it replaces `source_graph_binding` after its consumers import Python
definitions. The Python control has zero mismatched bindings; the private
Cython route has 22. Current-owner facts fail the native cache's exact type
guard despite matching qualified class names. See
`.cache/devin-r76/returns/PARENT_SIX_MODULE_IDENTITY_REVIEW.md` and its receipts.
The early native-surface refusal therefore cannot establish a defect in the
compiled encoder itself. Repair FIRST-import resolution and require zero stale
bindings before another backend comparison; do not weaken exact type guards
or repair consumers by ad hoc alias replacement.

An isolated parent loader experiment now loads the verified sourcegraph first:
zero stale bindings, and the durable cyclic-record pytest passes with explicitly
requested Cython (`1 passed`). Its otherwise unchanged main120 diagnostic
returns to the ordinary recovery timeout: exit 3, elapsed 134.5 seconds.
No early native-surface refusal occurs. This resolves the private-loader
comparison defect, not the performance blocker. Source/input hashes remain
unchanged from the honestly labeled initial post-launch snapshot. Review patch
and evidence: `.cache/devin-r76/returns/PARENT_SIX_MODULE_IDENTITY_REVIEW.md`.
Original production/Devin loader files are unchanged; no new Devin window
has been authorized. Accepted coverage remains 2/16 and 0/118.

### Round 77: renewed window and measured CMP16 recovery cost

The user subsequently authorized a new four-hour Devin window. The deadline
is recorded in `.cache/devin-r77/window.json`; it does not extend on follow-up
jobs. The earlier no-renewal statement describes the end of round 76 only.

The private loader now uses the supported first-import sourcegraph finder
before loading return-recovery modules. Loader controls report zero stale
bindings and exact native-cache class identity. An uninstrumented canonical
main120 run still times out (exit 3, about 140 seconds wall time):
`.cache/devin-r77/returns/diag7-receipt.json`. The matching diagnostic profile
uses the actual recovery child, not the waiting CLI parent; its 13 recovery
samples repeatedly include function-body digests, source-revision checks and
IR canonicalization. These are directional stack observations, not exclusive
percentages. See `PROFILE_REPORT.md`, `diag8-receipt.json` and
`CANONICAL_MAIN120_COMMAND.md` in that directory.

A narrow candidate removes duplicate validation in the scoped callee-stack
pointer consumer by returning the authenticated projection from the same
operation. It does not cache mutable graph state between operations. Initial
source/private compiled checks and independent review are recorded under
`.cache/devin-r77/contract-review/` and
`.cache/devin-r77/returns/ATOMIC_INDEPENDENT_REVIEW.md`. Review found a vacuous
CALL_TARGETS test; the replacement now uses a real scoped function view and
checks zero versus one target across the two modes. After scoped lint changed
imports, both private extensions were rebuilt; the repeated focused runs report
22 Python tests and 20 compiled tests passing (two source-only tests excluded
from the compiled run). Negative-oracle and final gate review remain pending.
Integration with the canonical main120 route is pending. Earlier diag9/diag10
timings are invalid candidate evidence: their launchers named nonexistent
loader directories. The corrected source-drift refusal is also not a timing
result. Require actual process identity and loaded-extension paths for the next
comparison. A local reduction in validation
calls is not evidence of end-to-end acceleration or semantic acceptance.

A separate default-signature-catalog rebuild was observed on a different CLI
route. That route omitted the pinned explicit catalog and cannot explain the
canonical recovery timeout. Its diagnostic worker manually rewrote a generated
cache manifest without rebuilding the catalog; that assertion of freshness is
unproven and is being restored from evidence or quarantined. Do not reuse that
manifest as correctness evidence. Catalog contents must remain preserved.

Accepted coverage remains **2/16 first witnesses and 0/118 matrix cells**.
CMP16 still requires a complete canonical run, `validation=passed`, preserved
calls/arguments and source-shape comparison before it can become 3/16.

Round-77 integration now has a valid candidate run: `diag13-receipt.json`
under `.cache/devin-r77/returns/` records the actual `site9v2` loader, CLI PID
190 and both private atomic extensions in descendants 236 and 237. Parent
review is `.cache/agent-tool-output/parent-r77-diag13-review.json`. Hashes did
not drift. The result remains exit 3, recovery timeout, 139.3 seconds wall
(control approximately 140 seconds). This does not establish meaningful
end-to-end acceleration. The atomic projection removes a local duplicate but
does not close CMP16. Accepted counts remain 2/16 and 0/118.

The POINT regression control does **not** reproduce its historical acceptance
under the eight-module `site9v2` candidate. Original binary and declared-input
hashes match the accepted control; loaded private origins are recorded with
zero stale bindings. Validation reports `branch-condition:conflicting-facts`
at `jcc=0x1f7c` plus `missing-surface`, then falls back to file sweep and times
out before rebuilding. Evidence: `.cache/devin-r77/point-control/`.
Attribution between the atomic pair, five return modules and sourcegraph
backend is unresolved. The installed baseline and the six-module candidate
without the atomic pair are being compared on identical inputs. Do not adopt
the eight-module candidate or describe its POINT regression as preserved.
The 2/16 count records historical accepted runs, not acceptance of this
candidate; no matrix cell has been added.

POINT attribution controls now separate the installed baseline from the private
candidate: control A passes the native round trip; control B (private
sourcegraph plus five return modules, installed atomic pair) reproduces the
same conflicting-facts/missing-surface failure. Thus the atomic pair is not
necessary for the failure; this does not independently prove that pair safe.
Input and code hashes did not drift. See
`.cache/devin-r77/point-control/ATTRIBUTION_RECEIPT.md`. Sourcegraph-only and
five-return-module-only controls are next. The condition-transfer admission
change is a candidate owner, but exact contradictory typed facts still need
to be captured before proposing a semantic fix. Do not suppress newly admitted
facts or weaken validation to recover the baseline's pass.

The POINT owner-admission correction now has a passing full native control F:
`.cache/devin-r77/point-control/suite-F-ownerfix/`. Authenticated extra-block
facts merge only with a uniquely proven existing owner when whole-condition
equality holds after removing only the block-start attribution. Different
register bindings, relative edges, producer semantics or predicates remain
separate; fallback membership grants no merge authority. Duplicate counts are
reported. Eight focused tests pass in source and private compiled lanes.
Control F decompiles, recompiles and runs successfully: original and rebuilt
exits are 255, stdout matches; decompilation takes 84.41 seconds, suite exit 0,
source/binary snapshot drift is empty. Parent review:
`.cache/agent-tool-output/parent-r77-point-F-review.json`. The private compiled
route is verified; the installed condition-transfer extension has not been
replaced. This restores a regression control, not a third accepted witness.
Canonical CMP16 main120 under the corrected route is running as diag15.

A supported default sourcegraph cache activation was rolled back after a
clean-worker failure. Saved traceback identifies stale scalar-interface
producer generation: condition-transfer source changed during that run.
The binary was byte-identical to the successful private sourcegraph control;
that failure does not by itself establish a backend defect. All application
sources are now frozen for one fresh default-route E2 gate. Keep activation
only if that complete gate passes without source drift; otherwise restore the
previous pointer. The separate key-first encoder experiment is not promoted:
matched native median improvement was only 2.3%, superseding the noisy 14%
estimate, with no whole-CMP16 gain demonstrated.

Round-77 final verified gates: CMP16 diag15 remains timeout (exit3,139.0s,
no drift), so coverage is unchanged. Default sourcegraph native activation
E2 passed after freezing all application sources: POINT decompiled79.8s,
rebuilt/native exit255, suiteexit0 and unchanged full source inventory.
Supported active cache remains enabled for sourcea58a4bb8/extensione1134385.
The earlier E failure was a stale producer-generation refusal during concurrent
source edits. CT owner fix is accepted by the private compiled POINT F gate;
installed CT remains old, and broad quality/pipeline/deployment gates are
outstanding. One native sourcegraph unit test still relies on unsupported
instance monkeypatching and needs an explicit source-lane oracle. See the
latest root HANDOFF.md for exact remaining scope and evidence limitations.

Parent default-route verification after the native cache activation reports
99 passed and 9 failed across the sourcegraph and new extra-owner merge test
files. Eight failures are missing new CT helper/ownership-field APIs in the
old installed extension; one is the Cython instance-monkeypatch oracle.
Read-only Ruff on the changed owner surfaces reports unsorted imports and an
unused dataclass import in condition_transfer.py (exit1). These current failures
remain unresolved; they are not waived by the passing private POINT gate.
Logs: `.cache/agent-tool-output/parent-r77-default-owner-tests.log` and
`parent-r77-owned-ruff-readonly.log`. No auto-fix or new Devin task was launched
while awaiting authorization to extend the time window.


### Round78 verified test repair and first quantitative profile

The reviewed sourcegraph test split is applied to tests/ir/test_source_graph_binding.py. Parent independently ran the full file via ordinary default imports, nice10/JIT1/4GiB and shared CPU lock:101 passed, exit0,2.69s, no deselections. Raw log/status: .cache/agent-tool-output/r78-parent-sgb-full.log/.exit. Devin integration supervisor59931 and parent test39527 are terminal0. Eight stale condition-transfer owner failures remain pending coherent deployment.

First instrumented CMP16 attempt lost rows because os._exit bypassed atexit; discard it for call counts and overhead claims. Second attempt uses per-row flushing: exit3,142.9s,hash_drift[]. Parent parsed1212 rows independently: encoder.prepare470calls/30.515s inclusive; canonical_source_graph333calls/16.972s and179336755 output bytes; capture79calls/11.397s; equality22calls/2.637s; instruction graph14calls/2.144s; call effects294calls/0.046s. Nested timings must not be summed. Altered-producer run is diagnostic-only; wrapper identity/path effects and event coverage remain qualified. No end-to-end speedup or new starter acceptance. Parent summary .cache/devin-r78/parent-instrumentation-summary.json; raw .cache/devin-r78/performance/logs/instr15.jsonl.

Performance supervisor71728 remains live, preparing private digest/registry callsite instrumentation because native callers did not expose Python frames. No shared inertia-source or native deployment authorized while measured runs remain active. Full goal remains2/16 starters,0/118 matrix and final Watcom still required.



### Round78 diagnostic CMP16 native round trip (not accepted starter)

Parent verified `suite-cmp16-480b`: all7 selected functions decompiled; original and regenerated programs built and ran; both exits255 and both stdout streams empty. Parent source audit confirms255 is the intended success return after all checks (failure returns1..16), and the original fixture source matches480c source SHA256 `d2295f9c...`; empty stdout is expected. Evidence: `.cache/devin-r78/parent-review/cmp16-source-success-oracle.json`. Case outcome passed in544.316s (decompile519.022s; main266.456s), wrapper exit0/550s, no Inertia source drift. Original EXE SHA256 matches the declared input pin `be15d9c8...`. Evidence: `.cache/devin-r78/parent-review/native480b-verification.json`, `native480b-function-times.json`, and `.cache/devin-r78/cmp16-completion/suite-cmp16-480b/case-000/report.json`.

This is **diagnostic only**: per-function budget480 and private case budget1500; private native owner loaders; final tail verdicts conditional; private runner ROOT mismatch independently found. It does not satisfy the ordinary120 recovery gate or coherent default deployment. The earlier default suite failed decompilation at main's120s cap; initial480 suite hit the frozen600s case cap. The root-correct 480c baseline subsequently passed the diagnostic native round trip (wrapper exit 0, 590.0s; decompile 554.590s; main 250.013s; seven functions; no source drift). Both exits remained 255 with empty stdout. Evidence: `.cache/devin-r78/cmp16-completion/suite-cmp16-480c-receipt.json` and its case report. Enlarged budgets and conditional verdicts still prevent acceptance. Accepted counts remain **2/16 starters,0/118 matrix cells**, with the final Watcom phase still required.

Unsafe frozen-object identity caching was rejected. Consumer reuse v1 and v2 were rejected by same-operation mutation/getter regressions. The no-op salvage preparation candidate was also rejected: deferring fingerprint collection exposes a stale JCC expression cache to the repair, and restoring metadata loses refusal evidence and summary entries. Its single-run salvage interval difference was only about 0.86s, not established speedup. No candidate has been applied to production. The next decision uses one completed-run profile and the largest measured controllable cost; see `.cache/devin-r78/TACTIC_RESET.md`.


### Round 80: parent-verified performance evidence, integration pending

Accepted coverage remains **2/16 starters and 0/118 matrix cells**; final
Watcom and the ordinary CMP16 120-second recovery gate remain open.

The private sourcegraph encoder revision `f0e2d349` completed the frozen
480-second diagnostic route: wrapper exit 0, no source/candidate drift. Parent
independently verified all seven generated C files byte-identical and all seven
result JSONs differing only in elapsed time. Original and rebuilt programs both
returned the source-defined success code 255. In this sequential comparison,
decompilation was 554.590 to 499.838 seconds; main was 250.013 to 237.443 seconds.
These measurements justify integration review, not starter acceptance. Final
type-contract and native-spy-test repairs and repository gates are pending.
Evidence: `.cache/devin-r78/parent-review/r79-encoder-route-parity.json`,
`r79-encoder-roundtrip.json`, and the sourcegraph candidate run receipt. The
receipt's actual `canddigest_before/after` identifies the measured revision;
its separate hardcoded `candidate_source_sha256` field is stale.

The global normalization memo was rejected: independent unchanged-input tests
prove cached-output poisoning and stale canonical-pattern policy. It was also
slower in the main-function comparison. No memo is deployed.

A separate GC-observed pair preserved all seven C files and every result field
except elapsed time: main 234.770 to 181.335 seconds, both conditional. Baseline
direct-decomp GC occupied 36.85 seconds; the candidate performed one final
collection of about 0.98 seconds. Observer overhead and normal run variation
remain to be controlled; peak RSS is unmeasured. The prototype's generic timeout
runner changes caller-owned disabled GC state (independent failing oracle), so
process ownership, restoration, timeout behavior and memory must be repaired
before integration. Clean timing controls are in progress. Evidence:
`.cache/devin-r78/parent-review/r80-gc-pair.json`, `r80-gc-observer-pair.json`,
`r80-guard-disabled-state.py`, and their retained raw logs. Neither diagnostic
changes the conditional proof status or closes the full coverage objective.

The observer-free GC control pair subsequently reproduced the gain: main
228.984 to 177.324 seconds (22.56% in this sequential pair), both conditional.
Parent again verified all seven C files exact and all seven result JSONs
differing only in elapsed time. Evidence:
`.cache/devin-r78/parent-review/r80-gc-clean-pair.json`. The generic-runner
state-restoration defect and process/memory integration requirements remain
open; this result does not satisfy the 120-second or proof acceptance gate.

The sourcegraph slice is now applied to the two serialization owners and three
test files. Final deployed binding source `6ba4ca55` / native `f011c73e`, JSON
source `2a60dd94` / native `95b00a8e`; parent independently verified ordinary
native imports and 137 focused tests (exit 0, 4.51 seconds). Required broad
gates remain red. The preserved audit at
`.cache/devin-r81/sourcegraph-gate-audit/` proves zero introduced mypy
diagnostics (57 to 50, seven resolved) and identical SS-suite failures with
original and current serializers (2 failed, 12 passed); full pipeline was
307 passed, 2 failed. The SS test's compiled-helper monkeypatch observation is
being checked before attributing this to storage semantics. No acceptance
counts change; the GC process-policy candidate remains private.

The SS naming failures were subsequently proved to be an unobservable
compiled-helper monkeypatch: installed native observed zero calls and used
its real `local_4` policy; the interpreted lane observed one call and
published the controlled `arg_4`. The original test now checks both lanes
honestly (18 passed). This allowed 313 decompiler contracts to pass, but
**the complete test-pipeline gate is still failing**: later stages report
268 failures/eight errors and 151 failures/one error, plus guardian failures.
These expanded failures are not yet attributed. The observed invalid-float
coordinate acceptance is being checked at the frontend/native boundary;
no storage semantics were changed to satisfy the naming mock. Coverage
remains 2/16 and 0/118.

The relative-edge decoder now validates raw coordinate input before native
narrowing (source `c9fb60f0`, native `1f442c6a`). Its focused suite reports
40 passes. Parent independently verified an ordinary native import rejects
float, bool, string, negative and arbitrarily wide coordinates with the owned
TypeError/ValueError contract; evidence
`.cache/devin-r78/parent-review/r82-coordinate-native-check.json`. Full
pipeline failures remain open; this boundary repair is not a starter or
performance acceptance claim.
