# Inertia handoff, 28 December 2026

The checkout is `/home/xor/vextest` on `master`. Work in English and
report in Russian. The last code commit in this batch is `c672badc6`, after
`f24327ffd`. Run any clang at the lowest priority (`nice -n 20`); a Cython
module build starts one.

## Compiler coverage

The [plan](reference/compiler-coverage-plan.md) remains open.
The [matrix](reference/compiler-coverage-matrix.md) records 5/16 first-batch
round trips across revisions, including one conditional result. The second
batch now records 7/48, two unconditional and five conditional. Strict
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
  refuse the run.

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

The frozen `STORE.EXE` has SHA-256
`5bbe85c5414a943c0ebf016170fe32eaa65d5732576b56c0df5c0fd195fdeacb`.
The original and the rebuilt program both return 255. The decompile took
112.68 s of its 120 s deadline, so the case is near the budget and needs
a quiet host. A deliberate mismatch control exits 1 after one image byte
changes from 3 to 4.

Still open after these repairs:

- The 1F60h callee of `ulong_carry` now decompiles and fails the gcc check:
  `'local_bp_plus_4' undeclared`. Its interface is built from eight word and
  byte views of two 32-bit stack arguments, and the body keeps a discovery
  name the header does not use. Owner: Types/lowering
  (`positive_bp_arguments.py`, `machine_stack_names.py`). Log:
  `ulongcar_worker_fix2.log` with `INERTIA_DEBUG_ARGUMENT_NAMES=1`.
- `main` in about thirteen second-batch cells ends at `Alias consumption
  refused: IR evidence is unknown_refuse`. The receipt has several causes.
  The largest is the recorded many-call main entry proof (known issues,
  "MAIN ENTRY PROOF ON MANY-CALL MAINS"): `compare32@msc51-small` decompiles
  its six callees `ok` and still refuses `main`. It needs a cheaper
  derivation, which is owner-level work and not a bounded repair. The typed
  record that keeps that IR unpublished is not carried into the result.
- Indexed stores through DS statics pass the store lvalue materializers
  without the segment access policy. No corpus case exercises one yet.
- The fallback lane `_build_from_function_decompiles` and ES-based statics
  link no image. DS reads through a generated `main` are a typed refusal.
- The quiet rerun of the remaining second-batch cells is running again
  behind the host gate (`.cache/matrix-1224a/quiet-run-log.txt`, restarted
  12:43 after `c672badc6`; 30 run directories exist). A cell starts only
  when the machine probe is at most 1.10 s and the load is at most 2.0, and
  other sessions have kept the gate closed most of the day. The refusals
  grouped so far come from the earlier loaded runs and are provisional
  until this pass completes.
- EUNION startup prefix to 1258h, the Borland accumulator, far-call entry
  capture for `explicit_far_abi`, and the MS C originals `array_init` and
  `bitfield_signed`. Watcom remains 0 of 40.
- One test, `test_runtime_segment_access_context_reuses_index_for_copied_segment`,
  passes from source and fails with the compiled owner; it counts calls
  through a monkeypatched attribute.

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

Not run in this batch: `make quality-fast`, `make test-pipeline` and
`make quality-hard`. The repository-wide Ruff, ty and dead-code findings
recorded on 27 December remain open.

Use ty for type checking and Cython for native builds. Semantic replay is
on master. See the [replay design](reference/semantic-replay-sdd.md).
