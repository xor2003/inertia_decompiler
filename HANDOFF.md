# Inertia handoff, 28 December 2026

The checkout is `/home/xor/vextest` on `master`. Work in English and
report in Russian. The last code commit in this batch is `f24327ffd`.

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

The frozen `STORE.EXE` has SHA-256
`5bbe85c5414a943c0ebf016170fe32eaa65d5732576b56c0df5c0fd195fdeacb`.
The original and the rebuilt program both return 255. The decompile took
112.68 s of its 120 s deadline, so the case is near the budget and needs
a quiet host. A deliberate mismatch control exits 1 after one image byte
changes from 3 to 4.

Still open after this repair:

- Indexed stores through DS statics pass the store lvalue materializers
  without the segment access policy. No corpus case exercises one yet.
- The fallback lane `_build_from_function_decompiles` and ES-based statics
  link no image. DS reads through a generated `main` are a typed refusal.
- About thirty second-batch cells hold junk or timed-out results from
  runs under load and need a quiet rerun before their refusals can be
  grouped by cause.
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

Not run in this batch: `make quality-fast`, `make test-pipeline` and
`make quality-hard`. The repository-wide Ruff, ty and dead-code findings
recorded on 27 December remain open.

Use ty for type checking and Cython for native builds. Semantic replay is
on master. See the [replay design](reference/semantic-replay-sdd.md).
