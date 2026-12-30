# Inertia handoff, 30 December 2026

The checkout is `/home/xor/vextest` on `master`. Work in English and
report in Russian. The last code commit in this batch is `7db155895` (toolchain
only: the Borland data-group image and the leading link object). It follows
`1ac953ca4`, `1c6ff0271`, `39df0f8ec`, `bb45a85e4`, `174df95d8`, `11accd5e7`
(records), `50ff57d0f` and `160315b60` (records); before those `fd0eaca6e`, `52257602e` (records), `cf98c2eda`, `9e8176a31` (records), `7c4ece1d9`, `d38fe96d1` (records), `6d3114f8f`, `f2bcedad8` (records), `f1de99b66`, `8305795c0` (records), `11da6ac23`, `822bbcf41` (records), `adcf3f5ac`
(records), `9bcf3a3f4`, `b0cd0148f` (records), `573cf9b01`, `6e8212429` (records), `bb2c79fdd`,
`ceb870162`, `4de13c36b`, `dcf64180d`,
`4adf68ce3`, `c672badc6` and `f24327ffd`. Run any clang at the lowest
priority (`nice -n 20`); a Cython module build starts one. The `.pth` hook
`tools/dev/cython_sync.py` rebuilds a stale module inside whatever process
imports it first, at that process's priority: never leave an edited Cython
source unbuilt while the quiet pass or another worker can start, and pause
the pass before a build. Develop a repair in a separate worktree
(`git worktree add --detach /tmp/<name> master`, run tests with
`PYTHONPATH=<worktree>:/home/xor/vextest INERTIA_VEX_BACKEND=python`), then
apply the patch to this tree, rebuild and resume the pass.

## Compiler coverage

The [plan](reference/compiler-coverage-plan.md) remains open.
The [matrix](reference/compiler-coverage-matrix.md) records 5/16 first-batch
round trips across revisions, including one conditional result. The second
batch records 7/48 distinct round trips, two unconditional and five
conditional; the declared rerun of 30 December on `50ff57d0f` reproduced six of
them (known issues, "The declared pass of 30 December") and the Borland
data-group repair of the same day restored the seventh,
`struct_array_fields@bc31-small` (known issues, "The Borland data group starts
at its first data segment, and the image object leads the link"). Strict
acceptance remains 0/118. No matrix cell is promoted.

`globals_statics@msc51-small` passed on a quiet host with the frozen
budgets: `passed`, scope `full_program`, proof `conditional`. Two owners
closed it.

- Lowering: the raw load-site arm of the indexed segmented-global
  materializer names a DS object only when the segment access policy
  proves the site reads the entry DS object. The indexed load at 1154h
  in `sum_globals` is now `SEG_U8((uint32_t)inertia_ds, 0x44 + local_4)`,
  the same form as the direct accesses. Red test and controls:
  `tests/lowering/test_x86_16_indexed_load_subviews.py`.
- Tooling: a rebuilt program reads its own default data group through
  those offsets, so the rebuild links the original one
  (`tools/compiler_toolchain/msc6_data_group_image.py`): 414 bytes at DS
  0042h for STORE, from the load image and the linker map. The profile
  carries a typed `data_group_image` record. The rebuilt map must show
  the image offset, the entry wrapper returns exit code 167 when the copy
  is misplaced, and a generated `main`, a missing map or a non-MZ image
  refuse the run. Since 30 December the tool also proves the group of a
  Turbo Link map (Borland C++ 3.1), which prints no origin table: the
  paragraph of the lowest `G=DGROUP` detailed row, all such rows inside one
  64 KiB window. And the object that defines the image is linked first:
  `CompilerToolchain.link_argv` takes leading objects, every profile binds
  `{leading_objs}` in `link_argument` and renders it with
  `leading_object_format`, and the Borland startup object `C0S`/`C0L` no
  longer holds the first 0AAh bytes of `DGROUP`. Without an image the link
  line is unchanged. Red tests and controls:
  `tools/compiler_toolchain/tests/test_msc6_data_group_image.py`,
  `test_compiler_coverage_profile.py`, and
  `tests/integration/test_msc6_data_group_image_dos.py` on both toolchains.

A second owner closed a loss before the owned stages. In the declared clean
worker the Clinic owns a knowledge base separate from `project.kb`, which is
empty. angr's callsite calling-convention analysis built its nested
reaching-definitions analysis without that KB, so it raised `KeyError` on the
function's own address and the callee ended `empty` in 0.3 s. Eight callees
were lost this way (`ulong_carry`, `scalar_types_io`, `char_boundaries` at
`msc51-small`). `inertia/lowering/type_clinic_return_compat.py` now hands the
Clinic KB to that nested analysis. Red and green test:
`test_clinic_cca_scope_reaches_nested_call_site_definitions`. No round trip
changed.

A third owner closed a lost evidence record. Both callees of
`long_shift@msc51-small` refused at the Structuring handoff with
`evidence_not_representable`: the observer of the final C AST met an owned
fact that Lowering leaves on a statement whose register assignment it cannot
prove (`NativeStackGpOutput8616`) and had no encoding for it.
`inertia/pipeline/structured_ast_output.py` now encodes the fact. Red and
green test: `test_native_stack_gp_output_is_complete_and_live`. The callee
reaches tail validation; no round trip changed.

A fourth change is diagnostics only. A readiness refusal of an unobservable
AST now carries a typed cause: the failed record's producer and the
diagnostic projections of its AST publications, with the observation failure
and field path. `FunctionStageRefusalCause8616` lives in
`inertia/ir/function_lifecycle.py`; the readiness walk and the admission path
attach it. Red, green and a control are in
`tests/pipeline/test_function_readiness.py`.

A fifth change is diagnostics too. A declared entry whose premise proof
produced no scope publishes no IR, and every consumer refused with `IR
evidence is unknown_refuse` and no cause. The IR owner now retains a typed
non-proof on the project (`DeclaredEntryNonProof8616`): selector status,
open obligations, failed call preservations with their callees and budgets,
and the view failure. A proven pipeline drops it.
`assert_function_stage_ready_8616` merges it into a refusal whose blocking
stage is IR. The `compare32@msc51-small` `main` worker now reports those
fields, and the diagnostics report names three missing producer fields
(`admission`, `scope_consumed`, `evidence_received`) instead of six. Red,
green and two controls are in `tests/ir/test_unproved_declared_entry.py` and
`tests/pipeline/test_function_readiness.py`. No round trip changed.

A sixth change is the first step of a semantic repair. MS C 5.1 emits `and
ax,0xffff; and dx,0xffff` for a 32-bit result masked with `0xFFFFFFFF`, and
the terminal return census read them as new definitions and lost the DX:AX
carrier pair. The operand-effect owner now classifies masks that keep a
return carrier's value, and the census leaves the lanes and a proven pair
unchanged through them. All four callees of `ulong_carry@msc51-small` prove
the pair; the 1F60h worker now reports a `long` return in `dx_ax`, two
32-bit argument coordinates and passes the gcc check with status
`conditional`. The function is not recovered: the 32-bit add with carry is
not modeled and the body stays at machine level. Red, green and a control
are in `tests/semantics/test_x86_16_terminal_register_return_semantics.py`.

A seventh change makes one generated file compile again. angr prints its
`Concat` operation as a literal `CONCAT` token, and the typed concat fold
of `inertia/postprocess/decompiler_postprocess_simplify.py` ran only in the
structuring-stage pass and in the regenerated non-call finalization. The
forced live-AST render lane goes through the render binding alone, so
`mix_uc` of `scalar_types_io@msc51-small` printed the token and the whole
file failed the gcc syntax check. The owner now exposes
`_normalize_unrepresentable_operators_8616` (only the concat fold), the
render binding calls it before every regenerated render, and a low part
without a proven width keeps its node. The 1F7Bh worker passes the gcc
check with status `conditional` instead of `validation_failed`. The
function is not recovered (see the open items). Red, green and two controls
are in `tests/postprocess/test_x86_16_decompiler_postprocess_simplify.py`
and `tests/cli/test_cli_decompilation_render_refresh.py`. No round trip
changed.

An eighth change fixes a wrong operand in the same function. The final
projection replay of Types/Lowering
(`argument_region_reads.redirect_argument_region_reads_8616`) redirects a
stack-variable read to the parameter its located instruction machine-loads,
and a read without its own instruction tag inherits its parent expression's
address. The `arg_4` leaf of `mix_uc`, carried at `xor al,[bp+6]`, became
`arg_6`. A read whose variable is itself a caller-pushed argument byte now
keeps its argument, with a typed counter for the refusal. The 1F7Bh worker
now returns `(arg_4 << 1) ^ arg_6` with a zero high byte; the status stays
`conditional` on the declared premise. Red and green are in
`tests/lowering/test_x86_16_argument_region_reads.py`. The comparator would
not have caught the wrong operand although the premise holds concrete
argument bytes (known issues, "An argument read keeps its own argument at
another argument's load"). No round trip changed.

A ninth change gives a JCC's flag test its typed fact. Borland's 32-bit
compare (`cmp hi; jl; jne; cmp lo; jb`) left the `jne` arm of a composite
goto condition as a read of the entry flags, and the validator refused the
output as `branch-condition:missing-surface`. The same-block register
projection pass of Structuring found the `jne`'s comparison node by its
exact key and skipped it because its operator is not its fact's kind; such
a node is now retyped in taken sense when it is the only comparison that
resolves to its fact, and the negated operand comparison and an ambiguous
key stay. Red, green and two controls are in
`tests/structuring/test_x86_16_structuring_condition_materialization.py`;
the compiled focused selection passed 375 tests. On the compiled tree
`compare32@bc31-small` 0x2397 moved from `validation_failed` to
`conditional`, and 0x2212 passes the semantic guard and stops at the gcc
check, `stack_sp_p4_4 may be used uninitialized`: the 32-bit argument and
return through DX:AX is the next contract, at Types/Widening. A signed
predicate is two flag tests (`ZF == 0`, `SF == OF`), so `jg` and `jl` keep
two comparisons under one key and stay open (`compare32@bc31` 0x2239,
`mixwidth@bc31` 0x2212) (known issues, "A JCC's flag test takes its typed
fact"). No round trip changed.

A tenth change closes those two-test predicates under a structured
condition. The `jg` of `compare32@bc31` 0x2239 is `ZF == 0 && SF == OF`; in
the tree its four comparison nodes of one key nest (the equality `SF == OF`
holds the two nonzero tests as operands) under one `And` inside a composite
condition of two JCCs. Structuring now takes, after its walk, the lowest node
that holds each of the fact's in-condition comparisons exactly once as the
predicate: one comparison for a one-test family, a logical combination that
holds no other comparison for a two-test family, and only when the predicate
reads exactly the status-flag bits of its family through masks of one
packed-flags word. Two tightenings came with it, both red before: a lone
`ZF == 0` of a `jg` and a flag test outside every condition were retyped
before and stay now. Red on master's compiled module (8 failed, 8 passed),
green from source and compiled (63), the compiled focused selection passes
388, ty 271 = master. Cython rejects comprehensions and generator
expressions inside `ccall` functions: the helpers use explicit loops. On the
compiled tree `compare32@bc31` 0x2239 and `mixwidth@bc31` 0x2212 moved from
`validation_failed` with `missing-surface` to `conditional`; 0x2212 and
0x2397 unchanged (known issues, "A JCC's two flag tests take their typed
fact"). No round trip changed.

An eleventh change traces the two `char_boundaries` functions to the
lifter. `mov al,[bp+n]` recorded no register value, so `cbw` had no byte to
extend and the typed `sge(ax, dx)` fact lost its left operand; the untyped
`if` compared the argument as `unsigned char`, wrong for a negative `char`.
The lifter now records the frame byte with its access, `cbw` drops the index
provenance of the word it replaces, a high-byte write ends the parent's word
provenance, and IR publishes a register binding only at the producer's width
(the byte value of `dl` had collided with the alias binding of `dx`). Four
contracts, each red before; green from source and compiled; the 41 focused
files pass except the known architecture contract. On the source lane the
flag-test family keeps its payloads and statuses. Structuring now types both
functions (`(short)(signed char)arg_4 < (short)((signed char)arg_6 & 0xff)`)
and they stop one stage later: every postprocess variant fails with
`predicate-mismatch` because the direct stack move cleanup forwards the
predicate's frame slots to the argument slots and the validator compares
storage fingerprints (known issues, "A frame byte load keeps its value for
`cbw`"). A lifter source is part of the Cython VEX extension: the `.pth`
sync does not rebuild it; run
`nice -n 20 .venv/bin/python tools/dev/build_cython_vex.py` (2 min 24 s), and
until then the compiled backend import fails. No round trip changed. The
twelfth change closes that mismatch and names the real forwarder.

A twelfth change closes the `char_boundaries` predicate mismatch. The reads
of the copied frame slots are forwarded by the Widening copy propagation
(`inertia/widening/widening_copyprop_8616.py`,
`_propagate_direct_condition`: `local_bp_minus_1 -> arg_4`), not by a
postprocess cleanup, while the typed predicate names the frame slots
`[bp-1]`/`[bp-2]`; the SSA reload context is incomplete for these functions,
so the proof rests on Lowering's decoded-instruction inventory. Lowering now
reads its materialized stack moves into typed slot copies
(`read_direct_stack_slot_copies_8616`, closed counts) and publishes the
instruction classes of its write inventory (proven reads, execution barriers
from Capstone groups and ids, direct branch targets, unresolved branches,
`instruction_classes_complete`); Validation projects a typed frame slot to its
copied source only when `_prove_stack_slot_copy_8616` proves a same-width
whole-slot copy whose copy, typed read and branch lie in one straight-line
decoded run with no inventoried write on either slot, and every refusal names
its cause (`StackSlotCopyProofKind8616`, `stack_copy=…` in the issue token).
A register operand stands for its proven binding; a bound value without a
read instruction is anchored at the one proven read of that slot. Three
contracts, each red before (the new test modules do not import on master);
green from source and compiled (32 new tests; the compiled owner files 311;
the compiled focused selection 1380 with the architecture contract red at
302). Both functions end `postprocess conditional` on source and compiled
lanes, the flag-test family keeps its statuses. A compiled module cannot
evaluate `cast(frozenset[cython.longlong], …)` at runtime (`NameError`): name
`frozenset[int]` in a runtime cast. No round trip changed: 0x2272 returns
`unsigned short` where the source returns `int`, 0x1fe0 keeps the DI and SI
saves as byte locals and `v11` as the result carrier.

A thirteenth change closes the `compare32@bc31` wide return. The terminal
return census (`inertia/semantics/terminal_register_returns.py`) proved a
DX:AX pair only when AX was written before DX, and refused a direct jump
into an instruction inside a block the angr block set did not split; Borland
writes the high word first and jumps into the epilogue inside a later block,
so 0x2212 returned AX only on one path (the never-assigned
`stack_sp_p4_4`) and the census stayed incomplete for 47 of the 156 declared
functions in the 30 captured cells. `_LaneFlow8616.dx_mov_ready` pairs a DX
written by a plain `mov` with a later `mov` into AX; `scan_from(block_addr,
start_index, flow)` continues at an instruction inside a known block and
keeps every other address a recorded failure. Seven decoded tests join the
owner file (three red before, four controls); green from source and compiled
(24). The census is incomplete for 6 functions now and 3 more prove a wide
return. Replayed on both lanes (16 functions, `run-k5-*` and `run-k5c-*`):
0x2212 and 0x22d1 (`clamp_window`) go `validation_failed` to `conditional`
as `long` functions with `return ((uint32_t)(unsigned int)v19 << 16) | v20;`;
the family keeps its statuses and payloads; `compare32@bc31` 0x2239 and
`mixwidth@bc31` 0x2212 change only their header (`int` to `unsigned short`,
the existing AX-word contract of `terminal_register_return_types`, which the
refused census had hidden). A signed header is a caller-wide signedness
decision (the caller storage-type proof for AX refuses `signedness_unknown`
at 0x2239), not a local change; it stays open with `sub_2272`. Which
refusal stops `char_boundaries@bc31` 0x229e and `ulong_carry@bc31` 0x226a
depends on the IR budget (`budget_exceeded` under load, otherwise "declared
entry scoped CFG is unproved"), on both lanes. Next for 0x2212: four scalar
formals for two `long` arguments. The frontend already builds
`(long, long) -> long` (`_wide_stack_arg_prototype_from_function_8616`,
`k7p1.out`) and `apply_x86_16_wide_stack_prototype_evidence` sets it during
function discovery; Lowering's positive-BP materialization replaces it with
one `short` per word (`positive_bp_arguments.py`, `k7p3.out`) because the
Widening width proof (`inertia/widening/stack_argument_widths.py`) reads
only the low-then-high order: `_cmp_seed_triples_8616` wants `mov low; mov
high; cmp high` where Borland emits `mov high; mov low; cmp high`
(`mov ax,[bp+6]; mov dx,[bp+4]; cmp ax,[bp+a]`), and
`_mov_return_pairs_8616` wants AX before DX.

A fourteenth change closes the `compare32@bc31` wide arguments. Widening
(`inertia/widening/stack_argument_widths.py`) read one load order only: it orients the
mov pair over two adjacent BP words by its offsets now (`_ordered_seed_pair_8616`), the
compare must test the register that loaded the higher word, and the movs of a proven
compare (`_high_compare_owns_pair_8616`) or of a complete carry chain belong to that
chain, not to the passthrough return. Lowering
(`inertia/lowering/callee_argument_count_evidence.py`) projects the callers' word pushes
through the callee the decompiler retained: the positive-BP materializer passes
`callee_function=run.function`, which lives in its analysis owner and not in the default
project KB; a census cached without it is joined again from its own facts through the
retained function, the callers are never collected again, and a census that keeps no
facts is returned unchanged (the first form collected them again and replaced a supplied
census by a callerless one: three positive-BP plan tests, `k7/focused_src.log`). The
proven pairs then exposed two defects of the consumers. Validation
(`inertia/validation/validation_condition_identity.py`) failed the guard on the source
signedness of a truncating cast: the live typed view of `compare_signed` was built with
`unsigned long`, the declaration's type at that time, and the guard's current-type view
says `long`; `project_truncating_cast_source_sign_8616` drops that signedness for
narrowing casts only. Structuring
(`inertia/structuring/wide_stack_condition_chains.py`, `condition_materialization.py`)
materialized the `a == b` chain as one 32-bit equality without binding the provenance of
the second JCC it consumed, a `missing-surface` failure at 0x2239 and 0x2397; the
recovery result carries `consumed_conditions` now and the wide expression is bound to
them. The return guard of `compare_signed` (0x2239) takes the single-return path
(`inertia/structuring/wide_stack_single_branches.py`) and had the same gap
(`missing-surface:jcc=0x2278`); that recovery carries the consumed word conditions and
the orientation binds them after lowering. Seven decoded width tests (six red before,
one control, `k7_red2.log`), five evidence tests, five truncating-cast view tests and
six chain provenance tests. Green from source and compiled (the Lowering and
Widening owners (73), the structuring and validation owners (84 from source,
120 compiled), the 90-file selection (1857 passed; the failures are the three
known ones and the four `compare32` CLI tests, which fail on the previous tree
with the same header, `k7/final3_compiled.log` and `k7/cmp32/`)). Replayed on
both lanes (16 functions, `run-k7-*` and `run-k7c-*`; the earlier source
replays stay as `run-k7a-*` with the width proof alone and as `run-k7p-*`
without the single-return part): 0x2212, 0x2239 (`compare_signed`), 0x22d1 and
0x2397 take 32-bit
arguments (`long sub_2212(long arg_4, unsigned long arg_8)`, `unsigned short
sub_2239(long arg_4, unsigned long arg_8)`, `long sub_22d1(long arg_4, unsigned long
arg_8, unsigned long arg_c)`, `unsigned short sub_2397(unsigned long arg_4, unsigned
long arg_8)`) and stay `conditional`; with the width proof alone 0x2239, 0x22d1 and
0x2397 ended `validation_failed`, and 0x2239 still did with the chain repair alone
(`run-k7a-*`, `run-k7p-*`); the other twelve keep their statuses and payloads, and
both lanes print the same payloads. Open for these functions: the synthesized
argument is `unsigned long` where the source says `long`, only the equality
chain is merged into `a == b` while the relational compares stay word chains
with `goto`, and the high word of the first operand of `select_max` is rebuilt
byte-wise into a dead `v5`.

The frozen `STORE.EXE` has SHA-256
`5bbe85c5414a943c0ebf016170fe32eaa65d5732576b56c0df5c0fd195fdeacb`.
The original and the rebuilt program both return 255. The decompile took
112.68 s of its 120 s deadline, so the case is near the budget and needs
a quiet host. A deliberate mismatch control exits 1 after one image byte
changes from 3 to 4.

Still open after these repairs:

- The 1F60h callees of `ulong_carry` and `long_shift` at `msc51-small` failed
  the gcc check: `'local_bp_plus_4' undeclared`. For `ulong_carry` the
  identity-mask repair moved the callee on (see above); its open gap is the
  32-bit add with carry across DX:AX with memory operands (Widening): the
  header still names eight byte views and the body writes DX to
  `inertia_edx`. For `long_shift` the gcc failure remains: `shl32` loops
  over `shl ax,1; rcl dx,1`, and `rcl` is no accepted DX producer, so the
  census still refuses the wide return. The interface is built from word and
  byte views of one or two 32-bit stack arguments (for `long_shift`:
  `unsigned short sub_1f60(long local_bp_plus, unsigned char local_5, …,
  unsigned char local_8)`). Owner: Types/lowering interface recovery in the
  isolated clean worker (`positive_bp_arguments.py`,
  `machine_stack_names.py`). Logs: `ulongcar_worker_fix2.log` with
  `INERTIA_DEBUG_ARGUMENT_NAMES=1`, `longshift_worker_fixD1.log`.
- `shl32` and `shr32` of `long_shift@msc51-small`: a census change that
  proves their wide return is prepared and tested but not landed, because
  the later stages then drop the shift from the loop body (known issues,
  "A wide return survives identity masks"). Dependency: a shift of the
  DX:AX pair through carry in Lowering and Widening. The patch is
  `repair-h-unlanded.patch` under `.cache/agent-tool-output/cov-1224/`.
- `mix_uc` of `scalar_types_io@msc51-small` (`sub_1f7b`) now reads the
  right operand (`(arg_4 << 1) ^ arg_6`) and is still not recovered: the
  header says `unsigned short` where the source returns `unsigned char`,
  AH is rendered as `*(&ax + 1)` and the DI/SI saves as byte locals. The
  validation answers `conditional` and would not flag a wrong operand: the
  `live_out` delta fingerprints returned storage, not values, although the
  declared premise holds `arg_4 = 7` and `arg_6 = 3` (the old body returned
  5 where the machine returns 13). The same carried-location mechanism can
  still redirect a frame variable read at an instruction that loads an
  argument; a sound redirect needs the leaf's own instruction tag, which
  node rebuilds drop. Fast reproducer: `direct_worker.sh` on the cell's
  `TYPES.EXE` at `0x1f7b` with entry `0x230a` and timeout 600 (88 s of
  decompile time under load 22); `lift_probe.py` prints the VEX of the
  body in seconds.
- Borland's 32-bit compare (`cmp hi; jl; jne; cmp lo; jb`) failed six cells
  of the December records as `postprocess:
  branch-condition:missing-surface`. The one-test skip is closed (ninth
  change) and the two-test predicate under a structured condition is closed
  (tenth change); on the compiled tree `compare32@bc31` 0x2397, 0x2239,
  `mixwidth@bc31` 0x2212 and `loops_jumps` are `conditional`, and 0x2212
  passes the semantic guard (`family_surface_k2.log`). Still open there: since
  the fourteenth change `compare32@bc31-small` 0x2212, 0x2239, 0x22d1 and
  0x2397 take 32-bit arguments and end `conditional` on both lanes (`run-k7-*`,
  `run-k7c-*`); what separates them from the source is the `unsigned long` of a
  synthesized argument that the source declares `long`, the relational compares
  that stay word chains with `goto` (only the equality chain is merged into
  `a == b`) and the dead byte-wise copy of the high word. The two `char_boundaries` functions (0x1FE0 at
  `msc51`, 0x2272 at `bc31`) pass the whole-tail validation since the twelfth
  change (`postprocess conditional` on both lanes). What separates them from
  the source `a = (signed char)av; b = (unsigned char)bv; return (int)a <
  (int)b;` is typing and register saves: 0x2272 returns `unsigned short`
  where the source returns `int`, 0x1fe0 keeps the DI and SI saves as byte
  locals and `v11` as the result carrier. The forwarded storage is the
  Widening copy propagation's doing, and the validator now proves it from
  Lowering's decoded-instruction inventory (known issues, "A copied frame
  slot is read through its proven copy").
  Reproduce with `replay_cell.sh char_boundaries-bc31-small 0x2272 <out> 500`
  (no fifth argument leaves the pass alone); `lift_probe2.py`-style probes
  under `/tmp/cov-1224-j` lift a byte
  sequence in an isolated condition session in seconds.
  Reproduce the family with `replay_cell.sh compare32-bc31-small 0x2239 <out> 500
  482218`, trace with `INERTIA_DEBUG_CONDITION_MATERIALIZATION=1` (event
  `flag-test-predicate` prints the predicate, its flag bits and its family);
  `src_probe.sh <cell> <addr> <out> <probe.py|-> [timeout] [VAR=value]`
  runs the worktree source lane and `retype_probe5.py` dumps every
  structured condition as a tree with the chains of the key's comparisons.
- The architecture contract counts 302 static violations in this tree:
  299 before the declared-entry repair and three unqualified `getattr`
  reads that it added (`_inertia_declared_entry_non_proof_8616` in
  `inertia/ir/declared_entry_pipeline.py`, lines 217, 229 and 239); they
  need the boundary reason or dot access. A clean worktree counts one more
  (the tracked `.understand-anything/config.json`, absent from this tree),
  so `repair_i_arch_base.log` reads 300 and 303 there. Eleven tests of
  `tests/cli/test_cli_decompilation_render_refresh.py` fail with the
  compiled CLI module because they observe calls through monkeypatched
  module attributes that Cython binds statically; they pass from source.
- The 32-bit add and subtract with carry on stack arguments (the four
  callees of `ulong_carry`) reach the carry projection but stay at machine
  level; the recorded `source_range_mismatch` of the alias carry projection
  is the same owner. It reproduces in two minutes with the blob worker
  (`serial_clean_worker_cli <bin> --addr 0x1000 --blob --base-addr 0x1000
  --entry-point 0x1000 --timeout 60 --api-style modern --c-target
  portable-flat --signature-catalog <catalog.json>`, as in
  `.cache/agent-tool-output/semantic-replay/c01/emit.sh`):
  `.cache/agent-tool-output/semantic-replay/c01/long_add/input.bin` gives
  `classified=1 materialized=0 failures=source_range_mismatch@projection`
  (`long_add_blob1.err`), because its low and high memory sources are not
  adjacent (`[bp+6]` and `[bp+0xa]`). The blob lane is not the declared
  clean-worker lane: `add_u32` there fails the gcc check on syntax
  (`add_u32_blob1.err`).
- `main` in about thirteen second-batch cells ends at `Alias consumption
  refused: IR evidence is unknown_refuse`. The receipt has several causes.
  The largest is the recorded many-call main entry proof (known issues,
  "MAIN ENTRY PROOF ON MANY-CALL MAINS"): `compare32@msc51-small` decompiles
  its six callees `ok` and still refuses `main`. Measured on that `main`
  (known issues, "Second-batch measurement"): the ledger caps no longer
  bind; one scoped call site spends the whole wall-time deadline of the
  shared record collection and the other sites refuse at entry. It needs a
  cheaper derivation, which is owner-level work and not a bounded repair.
  On a quiet host the ledger binds instead (30 December,
  `mixwidth@msc51-small` `main` 0x1fb5, known issues, "A many-call `main`
  spends the request ledger on the same callee"): the first call site of
  callee 0x1f60 is proven, each of the five later sites spends about 22000
  units on the nested authentication of that same earlier call and ends
  `census_work_exceeded`, and the request ledger (128000) is spent before
  the caller's own induction (118 units) runs; `main_ledger_probe.py`
  reproduces it in 19 s on the source lane.
  The typed non-proof of that IR is now carried in the refusal details.
  Under host load 13 to 15 the `main` worker times out under the frozen
  budget before any refusal (`Timed out after 95s.`, no failure record), and
  a callee of the same case ended `conditional` in `live_out` where the quiet
  24 December run validated it `ok` in `binary_evidence_recovery`; the quiet
  rerun decides whether that is only load.
- Indexed stores through DS statics pass the store lvalue materializers
  without the segment access policy. No corpus case exercises one yet.
- The fallback lane `_build_from_function_decompiles` and ES-based statics
  link no image. DS reads through a generated `main` are a typed refusal.
- The second batch's declared rerun on the current tree is done
  (`.cache/matrix-1224a/quiet-run-log.txt`, `verdicts.txt`, `cell-log.txt`). The
  host rebooted at about 04:25 on 30 December and ended the previous runner
  (its last gate line is 00:11:25 at `compare32-bc31-small`, load 14.81;
  `/tmp` was wiped with it). It was restarted at 06:36:11 on `50ff57d0f` and ran
  43 cells in 1 h 44 min at load 1.2 to 2.5; `word32_comparisons@msc51-small` ran
  by hand at 08:30 after its 29 December directory moved to
  `.cache/matrix-1224a/run-dec29-stale/`. Result: 6 `passed` with conditional
  proof, 36 `decompile_failed`, one `recompile_failed` (`struct_array_fields@bc31-small`,
  since repaired: the original data group image had no Turbo Link map support
  and the Borland startup object was linked first) and one
  `harness_failed` (`dense_switch@msc51-small`: declared preflight closure refused);
  four cells have no declared input. Eighteen cells stop at `main` refusing with
  four `budget_exceeded` obligations (known issues, "A many-call `main` spends the
  request ledger on the same callee"). The 24 December run directories are in
  `.cache/matrix-1224a/run-dec24-stale/`. To rerun a cell: move its directory out
  of `.cache/matrix-1224a/run/`, then `MAXLOAD=2.0
  .cache/agent-tool-output/cov-1224/matrix_cell.sh .cache/matrix-1224a <source>
  <profile> dsuite` and append the last `cell-log.txt` line to `verdicts.txt`;
  the quiet runner skips every cell that has a run directory. A cell starts only
  when the machine probe is at most 1.10 s and the load is at most 2.0, and other
  sessions have kept the gate closed all day, so expect no result under
  load. Do not start a heavy job while a cell runs, and pause the pass
  before editing a Cython source: `kill -STOP` the `matrix_quiet_run.sh`
  process while it waits in its gate loop, edit, rebuild at `nice -n 20`,
  verify, commit, then `kill -CONT` it (or restart it on the new tree, as
  done at 22:09 and at 12:09). Check `df /home` first: the partition was
  full on the evening of 28 December (8 KB free; a probe died with `No
  space left on device`), and a cell cannot write its result there.
- `tests/frontend/test_x86_16_conditional_pointer_output_native.py` and
  `tests/integration/test_x86_16_terminal_stack_byte_width.py` are red on
  the compiled tree (23 failed, 9 passed) before and after the identity-mask
  repair: `project.factory.block(CODE_BASE, num_inst=1)` of an
  `angr.load_shellcode` project with `Arch86_16` yields no bytes, so the
  tests fail at `insns[0]`. Owner: frontend block decoding of shellcode
  projects.
- The four `requires_kvm` CLI tests of
  `tests/integration/test_x86_16_msc6_cmp32_regression.py` are red on the
  previous tree and on this one: `decompile.py --no-alternate-source-c --addr
  0x1004e --window 0x75 --timeout 60` on `tests/fixtures/msc6/compare32/COMP32.EXE`
  ends `validation=failed` with `unsigned short sub_1004e(long local_bp_plus,
  long local_6, long local_8, short local_a)` (39 s on both trees,
  `k7/cmp32/`), where the test expects `int sub_1004e(long a, long b)`. The
  four formals overlap, so the wide argument plan of that MS C 6 build is not
  proven. Not repaired.
- `tools/compiler_toolchain/tests/test_compiler_coverage_matrix.py::`
  `test_passing_execution_alone_cannot_earn_matrix_cell[conditional_case-value1]`
  is red on this tree and on the untouched tree at `11accd5e7`: the audit
  names no "full-program acceptance" issue. Not repaired.
- EUNION startup prefix to 1258h, the Borland accumulator, far-call entry
  capture for `explicit_far_abi`, and the MS C originals `array_init` and
  `bitfield_signed`. Watcom remains 0 of 40.

See [known issues](reference/known-issues.md).

## Checks and evidence

Local logs and artifacts are under
`/home/xor/vextest/.cache/agent-tool-output/cov-1224/`.

- `run-storage_classes-msc51-small-img2` is the accepted run;
  `store_quiet_gate1.log` holds the gate lines. `-img1` is the
  inconclusive run under load.
- `run-storage_classes-msc51-small-diag1` is the diagnostic whole case
  with only the decompiler deadline raised. `store-image-control1` is the
  mismatch control on its rebuilt program.
- `tests/integration/test_msc6_data_group_image_dos.py` runs under MS C 6
  through kvikdos: 23 for the linked image, 24 after one byte changes.
- `dgi/` holds the Borland data-group repair of 30 December: `red.log` (five
  new tests red before the change), `green2.log` (187 passed in the two
  static modules), `dos_both.log` (the four DOS tests: MS C 6 and Borland
  C++ 3.1, placed 23 and one changed byte 24), `toolchain_tests.log` (the
  package: 715 passed, 1 failed, the matrix audit test that is red on the
  untouched tree too), `ty.log`, `lint.log`, and the three cell launches
  `cell_*.launch.log`.
- 111 toolchain tests passed with the manifest and entry suites
  (`store_fixB_tests5.log`). The lowering owner selection passed 306
  tests with the compiled owner (`store_fixA_compiled_lowering.log`).
- The test run itself rebuilt `inertia.lowering.segmented_global_loads`
  (about 18 minutes). `inertia.lowering.gp_word_runtime` was rebuilt after
  its return annotation became `str`.
- `rda_scope_red2.log` is the red run of the nested-analysis test with the
  compiled owner, `rda_scope_green_src1.log` and
  `rda_scope_green_compiled1.log` the green runs, and
  `rda_scope_focus_tests2.log` the focused selection of that owner (605
  passed). `ulongcar_worker_direct2.log` holds the traceback that located
  the raise and `ulongcar_worker_fix1.log` the callee after the repair.
- `test_current_decompiler_architecture_contract_is_clean` fails with 299
  static violations on 91 paths, none in the files of this batch
  (`arch_after.json`). It was deselected from the focused run.
- `gp_output_red1.log` is the red run of the observer test with the compiled
  owner, `gp_output_green_src1.log` and `gp_output_green_compiled1.log` the
  green runs (52 passed each), `gp_output_focus_tests1.log` the focused
  selection of that owner (547 passed) and `longshift_worker_fixD1.log` the
  callee after the repair. `flag_direct6.log` names the refused tag.
- `cause_red1.log` is the red run of the refusal-cause tests with the
  compiled owner, `cause_green_src1.log` the green source run and
  `cause_green_compiled1.log` the compiled run (757 passed). `cause_build1.log`
  holds the refused first build (a generator expression inside a `ccall`).
- `run-long_shift-msc51-small-flag1` is the whole `long_shift@msc51-small`
  case through the harness under host load 18 (`timed_out`); its two
  callees refused at the Structuring handoff before the observer repair.
  `flag_capture1/` holds the clean worker command, environment and evidence
  file of that lane.
- `entry_timeline_cmp32_1.txt` is the deadline timeline of the `compare32`
  `main` entry proof (`entry_timeline_probe.py`, the ledger probe plus a
  sampler).
- `nonproof_red_src1.log` to `nonproof_red_src3.log` are the red runs of the
  non-proof tests from source with the production change stashed,
  `nonproof_green_src4.log` and `nonproof_green_compiled1.log` the green runs
  (78 passed each), `nonproof_focus_tests1.log` the focused selection of both
  owners with every importing test file (967 passed, 38 skipped) and
  `nonproof_build1.log` the build of both modules (3.5 minutes, nice 20).
- `nonproof_cmp32_main_result2_diag.json` is the `compare32` `main` worker
  result with the non-proof in the refusal details (only the decompiler
  budget raised, host load 13, 183.7 s); `nonproof_cmp32_main_result1.json`
  is the same worker under the frozen budget (timeout, no failure record).
  `nonproof_replay_cmp32.sh` is the direct worker command;
  `nonproof_replay_cmp32_1.log` shows why it needs the parent's discovery
  evidence file. `run-compare32-msc51-small-nonproof1` is a whole-case run
  stopped under load after two callees.
- `identity_red1.log` is the red run of the identity-mask tests with the
  compiled owner, `identity_green_src1.log` the green source run (42
  passed), `identity_focus_tests2.log` the compiled focused selection of
  both owners with every importing test file (790 passed),
  `identity_probe_compiled1.txt` the fast census probe of the four
  `ulong_carry` callees with the compiled owner and `identity_build1.log`
  the build of both modules. `ulong_1f60_compiled1_result.json` and
  `ulong_1f60_src2_result.json` are the 1F60h worker after the repair,
  compiled and from source; `ulong_interface_probe1.log` is the same worker
  before it with the return type and argument name debug lines.
  `identity_native_compiled_head1.log` and `identity_native_compiled1.log`
  hold the two red native files without and with the repair.
  `direct_worker.sh` runs one clean worker the way the harness does;
  `identity_mask_probe.py` is the fast reproducer at the census boundary.
- `shiftpair_red2.log`, `shiftpair_green_src3.log`,
  `longshift_interface_src1.log` and `longshift_1f60_src1_result.json`
  belong to the unlanded shift-pair change (the tests live only in its
  patch); `ulong_interface_probe1.log` and `cmp32_interface_probe1.log`
  hold the return type and argument name debug lines of the first callees
  of `ulong_carry` and `compare32` before the identity-mask repair.
- `scalar_1f7b_head2.log` is the traced HEAD replay of `sub_1f7b` (one
  render tag, `regen-cfunc-text-forced-live-ast`, gcc `CONCAT` failure),
  `concat_probe1.log` the fold probe, `lift_1f7b_2.log` the lifted body,
  `repair_i_red2.log` the red run from the pristine worktree,
  `repair_i_green_src3.log` the green source run (68 passed),
  `repair_i_focus_tests1.log` the compiled focused selection (873 passed,
  12 failed), `repair_i_build1.log` the build of both modules,
  `scalar_1f7b_fix1.log` and `run-scalar-1f7b-fix1/result.json` the worker
  after the repair, and `repair_i_arch_base.log` the architecture counts at
  `ceb870162` and `b0cd0148f`. `repair-i.patch` under
  `.cache/agent-tool-output/cov-1224/` is the landed patch.
- `scalar_1f7b_tree11.txt` is the per-read dump of the two redirect calls
  (`arg_4` located at 0x1f8b with `loaded=(6,)` in the second);
  `repair_j_red1.log` the red run, `repair_j_green_src3.log` the green
  source run (12 passed), `repair_j_ruff1.log` and `repair_j_ty2.log` the
  linters (ty 8 → 3 diagnostics, base in `repair_j_ty_base1.log`),
  `repair_j_owner_compiled1.log` the compiled owner tests (12 passed),
  `repair_j_focus_tests2.log` the compiled focused selection (598 passed,
  1 failed: the architecture contract), `repair_j_build1.log` the build,
  `scalar_1f7b_fixj1.log`, `run-scalar-1f7b-fixj1/result.json` and
  `scalar_1f7b_fixj1_payload.c` the worker after the repair, and
  `repair_j_arch2.log` the architecture list (302, unchanged). The red and
  lint runs were written under `/tmp/cov-1224-j/` while `/home` was full
  and are copied next to the others; `repair-j.patch` is the landed patch.
- `families_j2.log` groups the December refusals of
  `.cache/matrix-1224a/run-dec24-stale` (25 cells, 30 families);
  `run-cmp32bc-2212-cur1`, `cmp32bc_2212_cond3.txt` and
  `cmp32bc_2212_dbg1.log` are the replay, the condition-surface probe and
  the materialization debug of the Borland 32-bit compare;
  `run-loops-bc31-224c-cur2` is the already-correct member of that family.
- `repair_k_red3.log` is the red run of the flag-test retyping on the
  pristine source, `repair_k_green_src4.log` the green source run (50
  passed), `repair_k_ruff2.log` and `repair_k_ty3.log` the linters (ty 297
  → 271), `repair_k_build1.log` the build of
  `inertia/structuring/condition_materialization`,
  `repair_k_owner_compiled1.log` the compiled owner tests (50 passed),
  `repair_k_focus_tests1.log` the compiled focused selection (375 passed),
  `run-cmp32bc-2212-fixk-src1` the source-lane replay and
  `cmp32bc_2212_fixk_src1_partial.c` its function text;
  `family_surface_k1.log` replays six family functions on the compiled
  tree with the repair, `cmp32bc_2239_cond1.txt` traces the two-test
  predicate that stays open, and `repair_k_arch1.log` is the architecture
  list after the repair. `repair-k.patch` is the landed patch.
- `repair_k2_red3.log` is the red run of the two-test retyping against
  master's compiled module (`--import-mode=importlib`, 8 failed, 8 passed;
  a plain run from the worktree puts the worktree first on `sys.path` and
  tests the new code against itself), `repair_k2_green_src6.log` the green
  source run (63 passed), `repair_k2_ty9.log` with `ty_kbase.counts` and
  `ty_wt9.counts` the type check (271 = master), `repair_k2_build1.log` the
  failed build (comprehensions in `ccall`) and `repair_k2_build2.log` the
  build, `repair_k2_owner_compiled1.log` (63 passed),
  `repair_k2_focus_tests1.log` (388 passed) and `repair_k2_arch1.log` (302)
  the compiled checks; `cmp32bc_2239_retype5.txt` is the tree dump that
  showed the nested flag tests; `run-cmp32bc-2239-k2c-src1`,
  `run-mixwidthbc-2212-k2c-src1`, `run-cmp32bc-2212-k2c-src1` and
  `run-cmp32bc-2397-k2c-src1` are the source-lane replays,
  `run-charboundbc-2272-k2d-src1` and `run-charboundmsc-1fe0-k2d-src1` the
  two traced `char_boundaries` functions, and `family_surface_k2.log`
  replays the six on the compiled tree. `repair-k2.patch` is the landed
  patch.
- `repair_k3_red1.log` and `repair_k4_red1.log` are the red runs of the
  frame-byte provenance and of the stale-provenance controls on master's
  source (2 failed each), `repair_k4_green_src2.log` the green source run of
  the three owner files (74 passed), `repair_k3_focus_src1.log` the 41 focused
  files from source (1047 passed; the architecture contract and
  `test_lifter_backend`, which needs a compiled VEX extension, fail),
  `repair_k3_lifter_backend_base.log` the same test on master (passed),
  `repair_k3_ty2.log` with `ty_k3_base.counts` and `ty_k3_wt2.counts` the
  type check (159 = master), `repair_k3_build1.log` the `.pth` sync that
  rebuilt only the IR module, `repair_k3_vexbuild1.log` the Cython VEX
  extension build, `repair_k3_owner_compiled1.log` (74 passed),
  `repair_k3_focus_tests1.log` (1048 passed, the architecture contract red)
  and `repair_k3_arch1.log` (302) the compiled checks;
  `run-charboundbc-2272-k3a-src1` and `run-charboundmsc-1fe0-k3a-src1` the
  source-lane replays of the two functions, `run-k3r-*` the seven
  regression replays, `family_surface_k3.log` the nine compiled replays.
  `lift_probe2.py` and `lift_probe5.py` lift byte sequences in an isolated
  condition session. `repair-k3.patch` is the landed patch.
- `.cache/agent-tool-output/cov-1224/k4/` holds the twelfth change:
  `focused_src.log` the 19 focused files from source (1757 passed; 52
  failures of `tests/cli/test_x86_16_cli.py`, which `cli_base_src.log` shows
  failing the same way on master's source lane, plus the architecture
  contract), `owner_compiled1.log` (311 passed) and `focus_compiled2.log`
  (1380 passed, the architecture contract red at 302) the compiled runs,
  `build_k4_1.log` and `build_k4_2.log` the `.pth` sync builds.
  `k4p1.out` to `k4p7.out` are the probes (`k4p5.out` names the Widening
  copy propagation as the forwarder, `k4p7.out` the typed fact's bindings and
  the inventory); `k4-final-bc` and `k4-final-msc` are the source-lane
  replays, `family_surface_k4.log` the nine compiled replays;
  `repair-k4.patch` (`/tmp/cov-1224-j`) is the landed patch, and
  `/tmp/cov-1224-j/fmt/in_my_additions.py` reports formatter hunks that fall
  inside a branch's own additions.
- `.cache/agent-tool-output/cov-1224/k5/` holds the thirteenth change:
  `focused_src.log` the 32 non-CLI files that import the census or its
  consumers from source (941 passed; the architecture contract is the one
  failure), `red_master_src.log` the seven new tests on the previous source
  (3 failed, 4 passed), `focused_compiled.log` the compiled selection of 35
  files (1413 passed; the failures are the CLI files and the architecture
  contract, see `cli_base_compiled.log` for the same tests on the previous
  tree), `build_k5_1.log` and `build_k5_2.log` the `.pth` sync builds.
  `census_sweep.py` (`/tmp/cov-1224-j/census_master.txt`,
  `census_wt2.txt`) runs the census alone over the 156 declared functions of
  the 30 captured cells in 20 s; `k5_status.py run-k5- run-k5c-` compares
  replay payloads. `k5_probe1.py` to `k5_probe3.py` are the probes;
  `family_surface_k5.log` the source-lane replays, `family_surface_k5.log`
  and `family_surface_k5base.log` the compiled replays and their baselines;
  `repair-k5.patch` is the landed patch. `k6_probe1.py` (`k6p1.out`) traces
  the AX header decision and `k7_probe1.py` to `k7_probe3.py`
  (`k7p1.out`, `k7p3.out`) the prototype history of 0x2212.
- `.cache/agent-tool-output/cov-1224/k7/` holds the fourteenth change:
  `focused_src.log` the source-lane owners under the first cache rule (three
  positive-BP plan regressions), `red_prefix_rule.log` its red tests,
  `owner_after_cache_fix.log` the Lowering and Widening owners (73 passed),
  `k7b_red.log` and `k7b_green.log`, `k7c_red_src.log` and
  `k7c_green_src.log`, `k7c2_red_src.log` and `k7c2_green_src.log` the three
  consumer repairs red and green, `owner_final_compiled.log` the compiled
  structuring and validation owners (120 passed), `final3_compiled.log` the
  compiled 90-file selection (1857 passed), and `cmp32/` the `COMP32.EXE`
  fixture CLI runs on the previous tree and on this one. `k7p1.out` to
  `k7p6.out`, `k7p8.out`, `k7p9.out` and `k7_red2.log` in the parent directory
  are the probes and the red width tests. `k5_status.py run-k5c- run-k7c-` and
  `run-k5- run-k7-` compare the replays: `run-k7a-*` is the source lane with
  the width proof alone, `run-k7p-*` without the single-return part, `run-k7-*`
  and `run-k7c-*` the final tree; `family_surface_k7*.log` are their logs.
- `.cache/agent-tool-output/cov-1224/pass1230/` holds the declared rerun of 30
  December: `refusal_families.txt` (the first refusals of the 36 cells that hold
  one) and `cell_table.py` (`cell_table.txt`; its verdict column does not map
  the manifest case names to the run directories, use `verdicts.txt`). The run
  directories are named by source stem (`medium_structs` is `struct_array_fields`,
  `loops_jumps` is `nested_loop_goto`, `enum_union` is `enum_union_overlay`,
  `storage_classes` is `globals_statics`, `sortdemo_patterns` is
  `sortdemo_interactions`, `compare32@msc51` is `word32_comparisons`).
- The probes of 30 December, all source-lane workers through `src_probe.sh`:
  `main_ledger_probe.py` (`mainledger-mixmsc-1fb5c.out` to `1fb5g.out`: the
  request ledger, the shared ledger by statement, the local census by statement),
  `prefix_probe.py` (`prefix-mixmsc-1fb5b.out`: the retention and selection
  gates of the prefix continuation), `spdirty_probe.py`
  (`spdirty-sortbc-2562b.out`: the AIL variable inside a `CDirtyExpression`),
  `fold_probe.py` (`fold-storebc-2221/result.json`: the source-lane refusal of
  `storage_classes@bc31-small` 0x2221). A probe writes its trace to the file
  named by its `*_OUT` variable; lines printed to stderr during a run do not
  reach the worker log.

Not run in this batch: `make quality-fast`, `make test-pipeline` and
`make quality-hard`. The repository-wide Ruff, ty and dead-code findings
recorded on 27 December remain open.

Use ty for type checking and Cython for native builds. Semantic replay is
on master. See the [replay design](reference/semantic-replay-sdd.md).
