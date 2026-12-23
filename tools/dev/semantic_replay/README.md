# Semantic replay harness (development tooling)

Layer: Tooling/development harness. Owner of nothing in the decompiler
pipeline. It consumes the validation owners, the existing frontend lifter and
IR importer and the existing Unicorn replay; it adds no interpreter and no
second truth.

The harness compares the observable effects of two typed IR views of one
region: a source and a candidate produced by one transformation or by a typed
mutant. The encoding, the obligation statuses and the witness live in
`inertia/validation/symbolic_encoding.py`, `symbolic_region.py` and
`symbolic_obligation.py`. Design and plan: `reference/semantic-replay-sdd.md`
and `reference/semantic-replay-plan.md`.

## Commands

```sh
python -m tools.dev.semantic_replay check       --case adc16-carry --stage widening --mode focused --output DIR
python -m tools.dev.semantic_replay replay      --bundle DIR/CASE/ATTEMPT
python -m tools.dev.semantic_replay reduce      --bundle DIR/CASE/ATTEMPT --output NEW_DIR --budget 6
python -m tools.dev.semantic_replay c-reference --bundle DIR/CASE/ATTEMPT
python -m tools.dev.semantic_replay check-c     --bundle DIR/CASE/ATTEMPT --emitted UNIT.c [--profile msc51-small]
python -m tools.dev.semantic_replay coverage    --output DIR
python -m tools.dev.semantic_replay sweep       --output DIR --cell NAME=CASE[,CASE] [--cell ?OPTIONAL=CASE] [--workers N]
python -m tools.dev.semantic_replay report      --output DIR [--inventory DIR/sweep.json | --cell ...] [--previous DIR/summary.json]
python -m tools.dev.semantic_replay capture     --output DIR -- <function worker arguments>
```

`DIR` is one run directory whose name is a lower-case identifier. Every
command that decides something publishes one attempt under
`DIR/<case>/<attempt>/` and prints its path; an attempt is either complete or
absent.

| Artifact | Contents |
| --- | --- |
| `manifest.json` | identity, parent attempt, fixture digests, source revision and dirty sources, tool versions, inventory, bounds, artifact digests |
| `obligation.json` | per obligation: typed view references, premises with provenance, observation set, method, lemma id, query steps, digests, labeled differences |
| `witness.json` | decoded inputs as width and hex, definedness, pinned assumptions, expected differing effect, original and reduced fixture ids |
| `query.smt2` | retained solver text of every non-proved query; omitted with a reason when none ran |
| `result.json` | separate proof, replay and acceptance fields, stage coverage, first cause, counts, exit, timing, decisions |
| `progress.json` | run-level inventory positions, rebuilt from published attempts after every publication |
| `sweep.json` | inventory membership, per-case state, interruption, failures, refusals and timings of one sweep |
| `summary.json` | the typed report of `report`: reconciled totals, verdict classes, failure groups with replay commands, a page, a comparison |
| `coverage.json` | the required family fixtures by representation (bytes lifted, typed IR, path sets, replay) |

Exit status: 0 every requested check is satisfied in its declared scope, 1 a
demonstrated difference (a reproduced mismatch stays 1), 2 invalid input or an
infrastructure error, 3 incomplete work, 4 the harness itself failed on a
resource. Precedence is 2, 1, 3, 0.

### Executable reuse and native prerequisites

`check-c` reuses a successful build only if the executable in the build
directory matches the SHA-256 recorded when the build succeeded. An absent
receipt or a changed executable forces a rebuild. The host target runs
`program` and the DOS profiles run `GEN.EXE`. Keep these directories local
and trusted. The digest checks for accidental replacement. It does not authenticate a build.

The registered kvikdos profiles require read-write KVM access. Without it,
the command reports `unavailable_tool` before building. Run the native tests
with `-m requires_kvm` and the independent checks with `-m 'not requires_kvm'`.
A skip leaves native acceptance open. The real worker checks both compiler
targets before emitting either unit. The portable-flat worker test and the
capture comparison therefore also need KVM. The standalone GCC controls
run without it.

## Modes and statuses

`focused` runs the obligations of the selected boundary. `regression` first
rechecks the latest published witness of the case and records the decision; a
replay match alone never closes a proof. `audit` runs the same obligations
without shortcuts and records that none are enabled.

An obligation is `proved` only when the difference is unsatisfiable on the
whole entry domain and the source premise is defined. `counterexample`
carries the first differing observation and a decoded witness. The first
differing observation is the earliest one in program order that can differ:
the event of the earliest machine instruction comes first (inside one
instruction a load, then a store, then the call; inside one event its space,
its offset and its data), then the exit and the registers at the boundary;
observations at one position keep the contract order. In regions that hold
the same machine instructions an event is named by its site on both sides,
so an inserted or dropped event shifts no other; regions that do not keep
the sequence number of each side. A mutant that adds a dereference is
therefore located at the added load and a wrong stack cleanup at the offset
of the return address the `ret` reads, not at the register that inherits the
difference. After a difference is found, the observations before the one the
solver's model happened to change are asked together, and one by one only when
one of them can differ, so the cause does not depend on which model a run
returns. A question the solver cannot decide leaves the shown observation as
the first known difference.
`infeasible`, `inconclusive`, `limit`, `unsupported` and `error` are typed
non-results and never count as agreement. Replay and the C reference are
evidence for the executed state only; they never turn into a proof status.

The report of a run keeps three proof classes apart: `proved` (unconditional
over the entry domain), `conditional` (resting on a lemma or on a premise
other than the free inputs and the entry contract) and `bounded` (one
concrete input: a replay or a hand-worked vector). A control is judged by its
expectation: a mutant that must show a counterexample and shows one is a
satisfied control, as the classifier decided it.

## Sweeps and reports

`sweep` freezes an inventory of cells, runs each pending case in a fresh
interpreter of its own (z3 state is never shared between cases) and reuses a
durable attempt only when its recorded input digests and premises equal the
current ones and its artifacts verify. The dependency names must match in
both directions. A reduced region has an extra dependency and cannot stand
in for the original check. Stage, check mode, timeout and Z3 version also
participate in the comparison. Older attempts without the options digest
remain readable and will run again on resume. A change to one fixture invalidates
its case alone; a change to the shared harness code invalidates every case.
An interruption at a publication barrier, or a disk that fills, stops the
sweep before any further case starts and leaves every unrun case pending with
the reason. `--inject CASE:POINT[:exit|enospc]` places a failure for a test;
`--mode retry-failed` reruns failed cases, `--mode fresh` keeps the
checkpoint directory and reuses nothing.

`report` selects the newest verified final attempt of every case, counts it
once and lists its history; a final attempt that does not verify is a typed
problem and never reads as a result. Unknown totals are unavailable. The
first actionable failure carries the exact command that replays it in a
fresh process. `--previous` compares with an earlier `summary.json` and lists
added and removed cases, regressions, recoveries and failures that appeared
or disappeared even when the accepted totals tie. Tests:
`tools/dev/tests/test_semantic_replay_sweep.py` (25) and
`tools/dev/tests/test_semantic_replay_summary.py` (30).

## Frame slots and credit views

`SymbolicFrameSlot8616` names one byte of the frame: the offset term is a
frame register lane (`bp`, else `sp`) plus a constant, reached through `SS`
or through a segment register the path loaded from `ss`. Its `identity` is
the validation's name form (`SS:BP-0x14`); the names of the register term,
its displacement and its generation take no part in the slot's equality, a
term is the same lane when z3 simplifies the two to one expression, and a
frame register the path replaced starts another generation (`SS:BP[1]-0x2`).
A load event carries `frame` and `defined`: `True` when a store of the path
provably wrote that byte, `False` when no store can reach it, undecided when
a store reaches it only under a condition the solver does not settle (a
segment register pushed through `sp`, a byte `bp` reads while the two
registers are not proven related). A load at an offset no store resolved
reads the entry array of its backing: a free input, unless a fixed entry
cell or a named input covers that byte. The latest store to a byte is what
a read returns.

`tools/dev/semantic_replay/frames.py` lifts the real B0 function (STRVAL.EXE
`main` 0x1fdf), encodes its all-equal path to the argument pushes as one
named path (`paths.encode_named_path_8616`) and shows the frame reads under
two credit rules. `FrameCreditRule8616.EVERY_STORE` is the machine: every
store of the path counts. `BP_RELATIVE_STORE` is the credit rule of the
validation's evidence owner (`inertia/ir/machine_uninitialized_stack_reads.py`):
only a store addressed relative to `bp` through the stack segment counts. The
entry premises of that pair are part of the evidence: `cs = 0` (the frontend
linear image; call targets are computed through `cs`), the direction flag
clear at entry (`movsw` steps `di` and `si` through bit 10), `ds` bound to
the same backing as `ss` with the provenance of `push ss; pop ds`, and a
typed contract per called function; `_achkstk` releases the stack by the
value of `ax` (`stack_release_view`). On that path the machine leaves one
frame read undefined (`SS:BP-0x8`, the padding byte no store wrote) and the
evidence rule nineteen, among them the three recorded identities
`SS:BP-0x14:size2`, `SS:BP-0xe:size2` and `SS:BP-0x8:size2`: the recorded
cause is reproduced. The two views first disagree at `0x2036`, a register
`pop`ped through `sp`, and first on a recorded slot at `0x2047`, where the
string copy stored through `es` what the rule does not credit.

## Capability table

Tests named without a directory live in `tests/validation/`; the others in
`tools/dev/tests/`.

| Capability | Owner | Caller | Widths and effects | Premises it relies on | Known gaps | Focused tests |
| --- | --- | --- | --- | --- | --- | --- |
| Exact-width terms | `inertia/validation/symbolic_encoding.py` | the region encoder, the lemmas, the wire | bit vectors of 1, 8, 16 and 32 bits; memory cells of 1 or 2 bytes; definedness is a mask of the same width; every guard is a Boolean | a lane is defined only through Boolean rules | the canonicalize fallback (`inertia/validation/canonicalize.py`) still compares unbounded integers and collapses unknown, timeout and unavailable into DIFFERENT | `test_x86_16_symbolic_region.py` (`add_vector`, `subregister_updates_keep_the_other_byte`, `wrong_width_mutant_passes_only_under_unbounded_arithmetic`); `test_semantic_replay_families.py` (`every_symbolic_term_is_an_exact_width_bit_vector_and_every_guard_is_boolean`) |
| Scalar region encoding | `symbolic_region.py` (`SymbolicRegionEncoder8616`) | `check.py`, `paths.py`, `lemmas.py` | MOV, flags with defined masks, shifts, select; a dead definition is a typed premise gap, never a refusal | a move is its operand once every read of its destination is rebound; an undecorated move cannot impersonate an earned decoration | none found by these tests | `test_x86_16_symbolic_region.py` (`shift_rules_prove_vacated_bits_and_refuse_out_of_range_counts`, `select_uses_the_one_bit_guard`, `a_missing_definition_is_a_typed_premise_gap_not_a_refusal`, `an_undecorated_move_cannot_impersonate_an_earned_decoration`) |
| Segmented memory | `symbolic_region.py` (`_Memory8616`) | LOAD and STORE fixtures | SS, DS and ES are distinct spaces; equal segment values share one backing, values 0x1000 apart are disjoint; word accesses are little-endian and no access wraps | only a proven relation propagates a write across spaces; entry bytes belong to the backing, not to one space; the latest store to a byte is what a read returns | an unproven overlap refuses as `unsupported_mapping` | `equal_offsets_in_disjoint_spaces_keep_independent_storage`, `only_a_proven_shared_backing_propagates_a_write_across_spaces`, `an_unproven_overlap_refuses_as_soon_as_both_spaces_are_accessed`, `word_accesses_are_little_endian_and_no_access_can_wrap_the_offset`, `a_load_at_a_free_offset_reads_the_entry_array_of_its_backing`, `the_latest_store_to_one_byte_is_what_a_read_returns` |
| Calls and exits | `symbolic_region.py` | CALL, RET and control-flow fixtures | calls are ordered events with arguments, stack and contract responses; a path leaves through a return or an outer jump and goes on through an inner one; a conditional exit keeps its predicate | a call needs a contract and a resolved target; a contract may release the stack by the value of a register (`stack_release_view`) | a call without a contract refuses as `unsupported_effect` | `calls_are_ordered_events_with_arguments_stack_and_the_contract_responses`, `a_call_contract_may_release_the_stack_by_the_value_of_a_register`, `a_call_without_a_contract_or_with_an_unresolved_target_refuses`, `a_path_leaves_through_a_return_or_an_outer_jump_and_goes_on_through_an_inner_one` |
| Frame slots | `symbolic_region.py` (`SymbolicFrameSlot8616`) | `tools/dev/semantic_replay/frames.py` | a byte of the frame keeps one slot over the names of its register term; a replaced frame register is another generation; a load says whether a store of the path defined its byte | the frame register lane is judged on the path: a guarded lane takes the branch the path guard implies | a store through `sp` and a read through `bp` of one byte stay undecided while the two registers are not proven related | `test_x86_16_symbolic_region.py` (`a_frame_slot_is_the_value_of_a_frame_register_plus_a_constant`, `a_segment_register_the_path_loaded_from_ss_reaches_the_frame_and_another_one_does_not`, `a_push_and_a_frame_read_share_one_byte_under_one_name`, `a_frame_register_the_path_replaced_names_another_generation`); `tools/dev/tests/test_semantic_replay_frames.py` (3 tests) |
| One obligation | `symbolic_obligation.py` (`check_obligation_8616`) | every comparison in the harness | feasibility, difference and premise queries; statuses proved, counterexample, infeasible, inconclusive, unsupported, limit, error; the first differing observation is the earliest in program order that can differ | a contradictory domain is infeasible before any difference query; an undefined source premise is inconclusive, not agreement; both sides place every observation of the contract | differing observation sets are an unsupported mapping | `test_x86_16_symbolic_obligation.py` (39 tests) |
| Solver termination | `symbolic_obligation.py` (`QueryStatus8616`, `QueryCause8616`) | the retained sessions in `solver.py` | not run, sat, unsat, unknown, timeout, unavailable and error each keep one typed cause: decided, solver timeout, solver unavailable, resource exhausted, solver unknown, solver exception | a refusal never becomes an answer | none found by these tests | `every_termination_has_one_distinct_typed_cause`, `an_unavailable_solver_is_inconclusive_with_its_own_cause`, `a_memory_limit_is_a_resource_stop_not_an_undecidable_formula`, `undecided_difference_query_keeps_feasibility` |
| Fresh and reused solvers | `tools/dev/semantic_replay/solver.py` | `check.py`, `lemmas.py`, `paths.py` | a reused context decides the same obligations as fresh queries in any order; a spent budget defers each query with its bound | isolation after an error and a forced timeout | none found by these tests | `test_semantic_replay_solver.py` (6 tests) |
| Lemmas and proof reuse | `tools/dev/semantic_replay/lemmas.py` | `check.py` | the concatenated-sum lemma and the copy rule; a hit needs the whole key | a changed width, a stale carry, an extra live output or an intervening clobber reject the site | reuse stays off unless it measurably helps | `test_semantic_replay_lemmas.py` (7 tests) |
| Slicing and bounded paths | `tools/dev/semantic_replay/slicing.py`, `paths.py` | `check.py` | a slice and the whole contract decide the same for every straight fixture; paths bounded by a visit count keep their bound | a change that aligns nowhere and has no effect is not sliced | none found by these tests | `test_semantic_replay_slicing.py` (19 tests) |
| Witness and replay | `tools/dev/semantic_replay/replay.py` over `tools/dosunit/runtime/real16_replay.py` | `check.py`, the `replay` command | concrete inputs through the existing real-mode owner; the owner reports registers at the return while the frame is still on the stack (`at_return_8616`) | a witness outside the entry contract is refused before any replay | a reduced reproducer is a typed slice, not runnable bytes | `test_semantic_replay.py` (19 tests), `test_semantic_replay_families.py` (45 tests) |
| DOS MZ fixtures | `tools/dev/semantic_replay/mz.py` over the MZ loader | the `mz-relocation` fixture | a minimal relocatable executable built from constants; three malformed inputs | a verified relocation reaches a checked pass | none found by these tests | `test_semantic_replay_mz.py` (9 tests) |
| Emitted C | `tools/dev/semantic_replay/emitted_c.py` over the compiler toolchain | `check-c` | the unit the function worker emitted, compiled and run on the host and under DOS against the stored prediction: the five hand-written constructs and the DX:AX return the real worker emits for the ADD/ADC fixture (`01 d8 11 ca c3`), each operand once and each word inside 16 bits | the driver writes the register lanes the unit reads | native execution requires KVM and the registered libraries, including `LIBH.LIB` for MS C large | `test_semantic_replay_emitted_c.py` covers agreement and a deliberate mismatch in all four mandatory DOS profiles |
| Opt-in pass capture | `inertia/pipeline/pass_observers.py`, `capture_site/` | `capture` | per-pass typed snapshots; the first pass that introduced an undefined read | a disabled observer changes no output and creates no query | capture does not yet extract a before/after IR pair; the recorded B0 cause is reproduced by the frame views (see "Frame slots and credit views"), the defect itself stays open in `reference/known-issues.md` | `test_semantic_replay_snapshots.py` (8 tests), `test_semantic_replay_baseline.py` (9 tests) |

## Costs

Counts do not depend on host load; the times below were taken at host load
20–23 and are void as timing evidence
(`.cache/agent-tool-output/semantic-replay/probe/costs_final.log`, regenerate
with `probe/costs_probe.py CASE`). The real failure (STRVAL.EXE
0x1fdf) reaches its verdict without the SMT comparator: zero z3 checks in
three instrumented reruns.

| Fixture | Kind | Obligations | Solver queries | Cold / warm (void) |
| --- | --- | --- | --- | --- |
| `adc16-carry` | arithmetic | 6: 2 symbolic (identity, mutant), 4 bounded (two vectors and their replays) | 6 | 5280 / 8182 ms |
| `cmp-jcc-boundary` | control flow, bounded path sets | 6 | 38 | 11079 / 10542 ms |
| `ss-ds-override` | memory | 6 | 5 | 4342 / 4405 ms |
| `call-ret-cleanup` | call | 6 | 6 | 5446 / 5237 ms |

Locating the first differing observation costs one query over every
observation ranked before the one the model shows, and one more per
observation only when one of them can differ; that is the sixth query of the
carry and call cases.

Setup (lift and encode) is about 0.7 s of a straight case; the symbolic
`identity` and `mutant` obligations are the only solver work, so repeated
work is the bounded checks of the same region. The cheapest missing
capability for the real failure was the placement of its cause before the
first checked stage, which `capture` now records; no new solver path was
added. The disabled pass observer costs about 0.3 microseconds per pass body
(`probe/seam_overhead.log`). The real frame path of STRVAL.EXE `main` (18 of
39 lifted blocks, 73 typed accesses) encodes both credit views in 11.9 s;
`test_semantic_replay_frames.py` takes about 31 s for its 3 tests
(`.cache/agent-tool-output/semantic-replay/b04/frame_views.txt` and `q04/frames_test.log`).
Both were taken at host load 20–25 and are void as timing evidence.

## Fast check

For a focused solver and host-C check, run these 52 tests with GCC installed.
They cover fixed-width obligations, counterexamples, failure classification,
cache corruption and executable controls. They do not start a function worker
or a DOS compiler. Use the full selection below for CLI, replay, fixture,
sweep, report and native integration coverage.

```sh
PYTHONHASHSEED=0 PYTHON_JIT=1 nice -n 10 ./.venv/bin/python -m pytest -q --tb=short --durations=10 \
  tests/validation/test_x86_16_symbolic_obligation.py \
  tools/dev/tests/test_semantic_replay_emitted_c.py \
  -m 'not requires_kvm' -k 'not check_c_publishes'
```

CLI tests invoke the real argument parser and handler in the pytest process
for ordinary commands. The two pinned replay tests still launch a fresh
interpreter. Read-only family assertions share one widening report per
case within their module. Tests changing the registry obtain fresh reports.

## Native ADD/ADC checks

Run the two modules together so capture and emission can use the same
plain DOS worker result. Keep one pytest process for this selection.

```sh
PYTHONHASHSEED=0 PYTHON_JIT=1 nice -n 10 ./.venv/bin/python -m pytest -q --tb=short --durations=10 \
  tools/dev/tests/test_semantic_replay_emitted_c.py \
  tools/dev/tests/test_semantic_replay_snapshots.py
```

The session starts up to three independent interpreters for the selected
tests. The portable target, plain DOS target and captured DOS target have
separate results. The two DOS workers use the same blob and empty catalog.
Each must create its own solver log, even with zero queries. The plain
output also feeds all four compiler profiles. Each profile still builds
and executes its own positive, mutant and worker-generated programs.
Only the common prediction and profile discovery are shared across models.
With xdist each pytest process starts its own workers on demand. No result
is reused across pytest invocations.

## Full replay and owner checks

After an owner change run the complete test selection and the full function
decompilation before the project gates. Check skips separately, especially
on hosts without KVM.

```sh
export PYTHONHASHSEED=0 PYTHON_JIT=1
nice -n 10 ./.venv/bin/python -m pytest tools/dev/tests/test_semantic_replay*.py \
  tests/validation/test_x86_16_symbolic_region.py tests/validation/test_x86_16_symbolic_obligation.py \
  tests/ir/test_machine_uninitialized_stack_reads.py \
  tests/frontend/test_x86_16_return_expression_preservation.py tests/structuring/test_x86_16_structuring_register_dependencies.py \
  tests/structuring/test_x86_16_structuring_wide_return_values.py tests/frontend/test_x86_16_native_integer_operations.py \
  tests/frontend/test_x86_16_native_unsigned_constant_casts.py tests/lowering/test_x86_16_carry_borrow_bit_cfg_ownership.py \
  -q -n 4 -p no:cacheprovider

# one full decompilation of the real B0 function through the function worker; 484 s at host load about 1
INERTIA_SEMANTIC_REPLAY_REAL_BASELINE=1 nice -n 10 ./.venv/bin/python -m pytest \
  tools/dev/tests/test_semantic_replay_baseline.py::test_the_real_function_places_the_recorded_cause_as_the_record_states -q
```

Both commands need the native VEX lifter built in the checkout, as every
decompiler test does (the main `README.md`); a fresh checkout builds it first
with `tools/dev/build_cython_vex.py`.

The real function costs the minutes itself: the same decompilation takes 452 s
with the pass observer recording boundaries only, and the sweep of 21 December
timed its cell out at 365 s. The default gate holds no test on that function,
so this decompilation has to run after every owner change. The opt-in test
needs the recorded sweep artifact (`.cache/sweep-1221b/`), which is ignored
and present on the host that recorded the baseline; elsewhere the test skips.

## Limits

The harness is not wired into pipeline boundaries: `check` lifts checked-in
fixture bytes, and `capture` observes a real decompile without yet extracting
a before/after IR pair for a symbolic comparison. Open items are listed under
"Semantic replay" in `reference/known-issues.md`.
