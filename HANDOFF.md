# Inertia handoff, 30 December 2026 (replaced at the end of the day)

The checkout is `/home/xor/vextest` on `master`. Work in English and report
in Russian. This file is the short handoff; the per-change log of the December
repairs is in [known issues](reference/known-issues.md) and in the
[plan](reference/compiler-coverage-plan.md). The long handoff it replaces is
`git show 65dd0a7fb:HANDOFF.md`.

## Tree state

- The latest accepted compiler-coverage repair is `7db155895`. Later
  master commits record evidence and handoff updates.
- Code commits of 30 December, in order: `50ff57d0f` (K7: order-independent
  wide stack pair, caller projection through the retained callee, truncating
  cast signedness, consumed conditions of a wide chain) and `7db155895`
  (toolchain only: the Borland data-group image and the leading link object).
  Everything after them is records.
- The GP reload work is on `origin/wip/gp-word-reload` at `24fc8914f`,
  checked out in `/tmp/inertia-wt-j`. Its patch series is also in
  `.cache/agent-tool-output/cov-1224/gpsr/gp_word_reload_resume.mbox`.
  The checked worktree extensions are disposable.

## Latest GP reload checkpoint

- For `union_widths@bc31-small` at 0x2227, the exact word save and
  reload share an unchanged argument after value forwarding. The Lowering
  check now verifies an adjacent reaching store, matching typed word
  source and a disjoint stack range. A rewritten source word still refuses.
- CLI dead-local pruning had removed the save at 0x2230 after forwarding.
  It now retains stores that match a proven restoration's save instruction
  and exact word storage. The focused test reproduces the loss and checks
  that the final Lowering replay still succeeds.
- The same 35 focused tests passed from source and with three verified
  Cython extensions. The native test run took 1.99 seconds. The three
  existing Ruff findings remain. Repository gates and whole cells were
  outside this checkpoint's verification.
- Function 0x2227 advanced from `validation_failed` to `conditional`
  on the same declared input. The source and compiled module runs produced
  the same payload hash. Both used the Python VEX backend. Read
  `gpsr-resume-dce-native/result.json` and `gpsr-resume-dce-kept/result.json`
  under `cov-1224/`. Focused test and build logs are in `cov-1224/gpsr/`.
- Continue with the final AST of `pointer_ops@bc31-small` at 0x225c. The
  0x226D reload is folded into its reader, so the adjacent word projection
  from 0x2227 is a separate case. The remaining duplicate-save form from
  sortdemo also needs its own proof. The compiler-coverage counts remain
  at the last recorded matrix.

## Rules that are easy to break

- User: check yourself with unit tests after every change and say so; run
  every clang (a Cython module build starts one) at the lowest priority
  (`nice -n 20`); commit and push periodically; only unit tests plus one full
  function decompilation, so the repository gates (`quality-fast`,
  `test-pipeline`, `quality-hard`) are not run and a result must say so; no
  long blocking waits (a foreground sleep of 25 s or more is rejected: use a
  background `until` loop); work on `master`.
- One writer at a time. Never edit a Cython source, harness or owner code
  while a run, a gate, a replay or a build is in progress.
- The `.pth` hook `tools/dev/cython_sync.py` rebuilds a stale module inside
  the first process that imports it, at that process's priority (about 18
  minutes for one module). Never leave an edited Cython source unbuilt where
  the quiet pass or another worker can start. A lifter source belongs to the
  Cython VEX extension instead:
  `nice -n 20 .venv/bin/python tools/dev/build_cython_vex.py` (2 min 24 s).
- Cython modules under `inertia/**` get manual Ruff fixes only; no
  comprehensions or generator expressions inside `ccall` functions; a runtime
  `cast` must not name `cython.longlong`; do not write `type: ignore`.
- Tool output stays within 20 lines and 2 KiB; full logs go under
  `.cache/agent-tool-output/` (`cov-1224/` for this work).
- A run above load 2 is void as timing evidence. No replays beside a gate.
  Check `df /home` before a cell: the partition was full on 28 December.
- Python and pytest run at nice 10 with `PYTHON_JIT=1 PYTHONHASHSEED=0` and
  at most six workers.

## Compiler coverage: where it stands

- Second-batch records: **7/48 distinct round trips**, two unconditional and
  five conditional. First batch 5/16. Strict acceptance 0/118. Watcom 0 of 40.
  No matrix cell is promoted while `main` stays conditional.
- The declared rerun of 30 December on `50ff57d0f` (frozen budgets, quiet
  host, 44 cells with a declared input): 6 `passed` with conditional proof,
  36 `decompile_failed`, one `recompile_failed`, one `harness_failed`; four
  cells have no declared input. Refusal families:
  `.cache/agent-tool-output/cov-1224/pass1230/refusal_families.txt`.
- The seventh record is back. `struct_array_fields@bc31-small` had refused
  its rebuilt program since 28 December. `7db155895` proves the group of a
  Turbo Link map from its detailed rows (the paragraph of the lowest
  `G=DGROUP` row, every such row inside one 64 KiB window; an origin table,
  when printed, decides alone) and links the object that holds the image
  first: every profile binds `{leading_objs}` in `link_argument` and renders
  it with `leading_object_format`; the Borland startup object `C0S`/`C0L` no
  longer holds the first 0AAh bytes of `DGROUP`. Without an image the link
  line is unchanged.
- Re-run on the new tree under the frozen budgets, all `passed`,
  `full_program`, `conditional`: `struct_array_fields@bc31-small` 97 s,
  `struct_array_fields@msc51-small` 116 s, `globals_statics@msc51-small`
  83 s. The other four records (`enum_union_overlay` and `nested_loop_goto`
  under both compilers) bind no image; they passed in the declared rerun and
  were not re-run. Proof of the toolchain change: five static tests red then
  green, 187 in the two modules; the toolchain package 715 passed and 1
  failed (a baseline red, below); `tests/integration/test_msc6_data_group_image_dos.py`
  passes on MS C 6 and on Borland C++ 3.1, each placed at 23 and at 24 after
  one image byte changes.

## Work in flight: GP stack reloads through a word local (not accepted)

Three Borland cells stop at "GP stack-restore facts were classified but none
materialized" (Lowering, `materialize_gp_stack_restores_8616`): Alias proves
the fact and the materializer can neither recognize nor snapshot it.

- `union_widths@bc31-small` 0x2227: `mov ax,[bp+4]; mov [bp-6],ax;
  mov ax,[bp-6]`. The C is `inertia_ax = arg_4; local_4 = arg_4;
  inertia_ax = local_4`. `_stores_for_local` accepted a whole-word store only
  for a call result, so the reload was not "already the local".
- `pointer_ops@bc31-small` 0x225c: `mov [bp-2],ax; ...; mov bx,[bp-2];
  add bx,ax`. The structurer folds the reload into its reader:
  `inertia_bx = local_2 + (arg_6 << 1)`, tagged 0x2268, 0x226b, 0x2270 and
  not 0x226d, so no leaf owns the reload address and the saved register (ax)
  differs from the restored one (bx).
- `sortdemo_patterns-bc31-small` 0x2224: the reload is a standalone
  `tmp_2 = local_2`, but its save at 0x2238 renders as two byte stores of
  `tmp_0` plus a word store `local_2 = g_00CA[arg_4]`. Not covered by the
  patch. (0x223c of that cell is not a declared entry and cannot be run by
  the clean worker.)

The branch `wip/gp-word-reload` changes three files:

- `inertia/lowering/gp_stack_local_reload.py`: a whole-word store into the
  exact local is a reaching store when it writes the saved register's own
  value or follows a word publication of that register in the same
  unconditional sequence of pure assignments
  (`_published_register_word_8616`). A reload folded into the first reader
  of its register is accepted through the IR (`_register_reader_after_8616`):
  the one statement owning that reader's address must assign the register
  from an expression that reads the exact local, and the local's proven
  stores must dominate it (`has_consumed_gp_local_reload_8616`).
- `inertia/lowering/gp_stack_restore.py`: `_already_satisfied` calls the
  new recognizer.
- `tests/lowering/test_x86_16_gp_stack_restore.py`: six tests. Two accept
  cases were red before (they raised `PipelineHardError`); four refusal
  controls were red-and-stay-red by design (a publication of another
  register, a reader that does not read the local, a reader in another IR
  block, a write to the register between reload and reader).

Verified on the source lane only (`PYTHONPATH=/tmp/inertia-wt-j:...`,
`INERTIA_VEX_BACKEND=python`): 21 passed (`gpsr/green_src3.log`, red in
`gpsr/red.log`); 0x225c and 0x2227 pass the materializer with classified 1,
materialized 1, no snapshot (`gpsr-fix3-*`), and then end
`validation_failed` (tail validation, mode `live_out`; `postprocess/changed`
False at 0x225c, True at 0x2227). The cause of that failure is not examined.
Ruff (read-only) reports only the three findings the module already had at
`65dd0a7fb` (import block order, two literal concatenations at lines 327 and
362).

The observations above describe the first WIP revision. The latest
checkpoint resolves its final materialization failure at 0x2227. The
0x225c replay, the other family members and whole-cell verification
remain open.

## Next bounded repairs

Pick one, reproduce at the earliest failing boundary with a probe under one
minute, red test, fix at the owning layer, green test, then the cell.

1. The in-flight repair above.
2. `call_stack_input_missing`: `bounded_recursion` under both compilers,
   `long_shift@bc31-small` (Postprocess).
3. Carry-bit Lowering that classifies but does not materialize:
   `scalar_types_io@msc51-small` 0x2087, `ulong_carry@msc51-small`
   (`carry_predicate_mi…`), `long_arith@bc31-small` (`carrier_assignment…`).
4. Function-parameter class mismatch in Postprocess: `nested_struct` under
   both compilers (`function-parameter:class-mismatch … expected-class=pointer`).
5. `dense_switch@msc51-small`: the declared preflight refuses its closure,
   "declared closure incomplete: pending_heads=[0x1f60]".
6. A destructive rejected postprocess delta (`cond_side_effects@msc51-small`,
   `long_arith@msc51-small`) and the two `library_call_boundary` cells
   (replayed arguments lack call contexts; gcc syntax errors).

## Open owners (not bounded repairs)

- The request ledger of a many-call `main` (18 cells; 13 more stop at
  "declared entry scoped CFG is unproved", probably the same cause on
  Borland mains). Five call sites of one callee each spend about 22000 units
  on the nested authentication of an earlier call and exhaust the 128000
  ledger before the caller's own induction. `main_ledger_probe.py`
  reproduces it in 19 s on `mixwidth@msc51-small` `main` 0x1fb5. Owner rule:
  still authenticate every crossing.
- The stack pointer of a loop survives as a native variable in
  `sortdemo_patterns@bc31-small` (`CDirtyExpression` over an AIL
  `VirtualVariable`; `main` 0x24ef 7 lines, 0x2562 3 lines).
- The lanes disagree on the typed loop condition of
  `storage_classes@bc31-small` 0x2221: source lane "classified typed loop
  condition was not materialized"; compiled lane a dead masked read of AX.
- Wide arguments: the synthesized `unsigned long arg_8` where the source
  says `long`; relational compares stay word chains with `goto`; the dead
  byte-wise copy `v5`; four scalar formals for two `long` arguments at
  0x2212.
- Headers: `char_boundaries` 0x2272 and `mix_uc` return `unsigned short`
  where the source returns `int` or `unsigned char`; the DI/SI saves stay
  byte locals; the 32-bit add with carry across DX:AX is not modelled;
  `rcl` is no accepted DX producer for `shl32` of `long_shift@msc51-small`
  (an unlanded census patch is `repair-h-unlanded.patch`).
- Indexed stores through DS statics pass the store lvalue materializers
  without the segment access policy (no corpus case yet).
- EUNION startup prefix to 1258h, the Borland accumulator, far-call entry
  capture for `explicit_far_abi`, the MS C originals `array_init` and
  `bitfield_signed`.
- Cleanup debt: three unqualified `getattr` reads in
  `inertia/ir/declared_entry_pipeline.py` (217, 229, 239); duplicate direct
  stack move evidence parsers; alias binding from a register subview drops
  the leaf `memory_access_insn`; `non-pep695-type-alias` debt repo-wide;
  formatter debt in the five toolchain files touched on 30 December and in
  two structuring test files.

## Baseline red tests (red before this work; do not count them against a repair)

- `test_current_decompiler_architecture_contract_is_clean`: 302 static
  violations.
- Eleven tests of `tests/cli/test_cli_decompilation_render_refresh.py` with
  the compiled CLI module (they pass from source).
- `tests/frontend/test_x86_16_conditional_pointer_output_native.py` and
  `tests/integration/test_x86_16_terminal_stack_byte_width.py` on the
  compiled tree (23 failed, 9 passed).
- The four `requires_kvm` tests of
  `tests/integration/test_x86_16_msc6_cmp32_regression.py` (overlapping
  formals of `sub_1004e`).
- `tools/compiler_toolchain/tests/test_compiler_coverage_matrix.py::`
  `test_passing_execution_alone_cannot_earn_matrix_cell[conditional_case-value1]`
  (red on the untouched tree at `11accd5e7` too).
- `test_closed_local_access_refusal_cannot_prove_catalog_unnecessary` and
  `test_live_les_segment_return_has_defined_input_bytes` on both lanes; the
  CLI and COD baseline of 86 failures.

## Recipes

- Cell rerun: move its directory out of `.cache/matrix-1224a/run/`, then
  `MAXLOAD=2.0 .cache/agent-tool-output/cov-1224/matrix_cell.sh
  .cache/matrix-1224a <source> <profile> dsuite` and append the last
  `cell-log.txt` line to `verdicts.txt`. A cell starts only when the machine
  probe is at most 1.10 s and the load at most 2.0. The quiet runner
  `matrix_quiet_run.sh` skips every cell that has a run directory. Old
  directories: `run-dec24-stale/`, `run-dec29-stale/`, `run-dec30-stale/`.
- Run directories are keyed by source stem, not by case name:
  `medium_structs` is `struct_array_fields`, `loops_jumps` is
  `nested_loop_goto`, `enum_union` is `enum_union_overlay`,
  `storage_classes` is `globals_statics`, `sortdemo_patterns` is
  `sortdemo_interactions`, `compare32@msc51` is `word32_comparisons`.
- One function on the source lane:
  `direct_worker.sh <exe> <addr> 0x1f50 <declared.json> <out> <timeout>
  "WORKER_PY=<probe>" "PYTHONPATH=/tmp/inertia-wt-j:/home/xor/vextest"
  INERTIA_VEX_BACKEND=python "INERTIA_SRC=/tmp/inertia-wt-j"`. Every path
  absolute (the script changes into `INERTIA_SRC`); the entry is 0x1f50 for
  the second-batch executables; only an address listed in the declared
  input's `function_entries` decompiles. `src_probe.sh <cell> <addr> <out>
  <probe.py> [timeout] [VAR=val]` wraps this and reads the executable from
  `run-dec24-stale/`.
- Probes write to the file named by their `*_OUT` variable, never to stderr
  during a run: `gpsr_probe.py` (restore facts, compact IR, materializer
  statistics), `stmt_probe.py` (statements with addresses and text around
  the passes named in `STMT_PASSES=module.attr,…`). angr C nodes render with
  `c_repr()`, a method here. The node walker is
  `inertia.lowering.c_ast_utils._iter_c_nodes_deep_8616`.
- Debug dumps: `INERTIA_DEBUG_GP_STACK_RESTORE=1` with
  `INERTIA_DEBUG_PASS_TIMES=<file>` prints the restore recognizers' trees.
- A compiled-lane change: apply the patch to `master`, let the `.pth` sync
  rebuild at `nice -n 20`, run the owner file from source and compiled, then
  the focused selection, then the cell.
- Pause a running pass before any edit: `kill -STOP` the
  `matrix_quiet_run.sh` process while it waits in its gate loop; `kill -CONT`
  after the commit, or restart it on the new tree.

## Evidence

All under `/home/xor/vextest/.cache/agent-tool-output/cov-1224/`.

- `pass1230/`: the declared rerun (families, cell table). `dgi/`: the Borland
  data-group repair (`red.log`, `green2.log`, `dos_both.log`,
  `toolchain_tests.log`, `ty.log`, `cell_*.launch.log`). `gpsr/`: the
  in-flight stack reload work (`red.log`, `green_src3.log`, the fix runs and
  the WIP patch).
- `k7/`, `k5/`, `k4/`: the thirteenth and fourteenth changes and their
  replays (`run-k7-*`, `run-k7c-*`). `store_*` and
  `run-storage_classes-msc51-small-img2`: the accepted `globals_statics` run
  and its mismatch control.

See [known issues](reference/known-issues.md).
