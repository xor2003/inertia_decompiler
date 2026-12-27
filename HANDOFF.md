# Inertia handoff, 28 December 2026

The checkout is `/home/xor/vextest` on `master`. Work in English and
report in Russian. The last code commit in this batch is `503ee8040`.

## Compiler coverage

The [plan](reference/compiler-coverage-plan.md) remains open.
The [matrix](reference/compiler-coverage-matrix.md) records 5/16 first-batch
round trips across revisions, including one conditional result. The second
batch records 6/48, two unconditional and four conditional. Strict acceptance
remains 0/118. This batch adds no accepted cell.

For `globals_statics@msc51-small`, Lowering now recognizes a direct ADD to
segmented memory without treating the addend as an immediate store value.
Validation requires the decoded store and checks both operands against the
same live DS, offset, width, function and instruction. Negative tests cover
stale selectors, wrong reads and missing evidence.

The frozen `STORE.EXE` has SHA-256
`5bbe85c5414a943c0ebf016170fe32eaa65d5732576b56c0df5c0fd195fdeacb`.
The native function replay at 1110h returned `validation=passed` in 44.43
seconds. At 111Bh the instruction `83 06 48 00 02` now emits a read and
write through `SEG_U16(inertia_ds, 72)`. The separate `g_0048` reference
is gone. This matches the update and return in `bump_static`.

The real DOS case returned 255 for the original. The generated C reached
LINK 3.65 and failed with L2029 for `_g_0044` alone. The case reports
`recompile_failed`, with unproven scope and missing proof. On resume,
start with the indexed byte access in `sum_globals` at 112Ch and establish
the storage backing and initialized DS bytes from binary and launch
evidence. Then rebuild and compare under DOS with a deliberate mismatch
control. See [known issues](reference/known-issues.md).

## Checks and evidence

Local logs and artifacts are under
`/home/xor/vextest/.cache/agent-tool-output/cov-1227/`.

- `store-1110-sgu1/` and `store-1110-add1/` contain the before and after
  function replays. The complete DOS rerun is in
  `run-storage_classes-msc51-small-add1/case-000/report.json`.
- The focused selection passed 254 tests with three verified Cython
  extensions loaded. Pytest took 5.45 seconds and elapsed time was 12.13
  seconds. The isolated regression took 9.22 seconds for 13 tests.
- Startup architecture checks passed. Scoped ty diagnostics fell from
  805 to 802, with no new findings. `storeadd-hard1.log` records
  `quality-hard` exit 2 on Ruff, 20,055 ty findings and 89 dead-code
  findings. Those repository-wide gates remain open.
- The full pipeline passed preliminary selections of 315 and 300 tests.
  The subsequent broad pytest selection was stopped after 8 minutes total
  elapsed. The gate is incomplete. See `storeadd-pipeline1.log`.

Use ty for type checking and Cython for native builds. The previous batch
removed the retired tool configuration, preserved the verified native
cache receipt and applied the permitted Ruff fixes to Cython modules.
The prior verification logs remain in `verified-logs/`. Semantic replay
is on master. See the [replay design](reference/semantic-replay-sdd.md).
