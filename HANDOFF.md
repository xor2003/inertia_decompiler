# Inertia handoff, 27 December 2026

The user asked to finish the work in flight, replace this file and stop.
The compiler coverage goal is paused. Resume only on the user's request.
Work in English and report in Russian. The checkout is `/home/xor/vextest`
on `master`. The last implementation commit before this handoff is
`364f50616`. No test, build or sweep from this session is still running.

## Current state

The [plan](reference/compiler-coverage-plan.md) remains open. The
[matrix](reference/compiler-coverage-matrix.md) records 5/16 first-batch
round trips across revisions, including one conditional result. The second
batch has 6/48, two unconditional and four conditional. Strict acceptance
remains 0/118. These counts come from saved evidence across increments.
The latest work did not rerun the matrix or earn a new accepted cell.
[Semantic replay](reference/semantic-replay-sdd.md) is already on master.

The last increments removed the retired compiler and checker configuration.
Use ty for typing and Cython for native builds. `4c41aad4d` restores the
extension path and digest on a verified cache hit. `364f50616` keeps VEX
and hotspot extensions out of the source baseline and checks isolated
Cython imports. The lockfile retains `mypy-extensions` for MonkeyType.
`54a5bd701` applied all 20 allowed Ruff edits in 18 Cython modules.
Use `make lint-iteration` with explicit paths and keep the nested Ruff
policy in force. The [known issues](reference/known-issues.md) record
the checks, residual debt and the earlier DOS failures.

## Verification

Local evidence is under `/home/xor/vextest/.cache/agent-tool-output/cov-1227/`.
Selected logs and exit codes are in `verified-logs/`. The prior local
handoff is preserved as `HANDOFF.before-1227.md`.

- The automatic edits preserved normalized syntax trees. The two focused
  selections passed 129 and 157 tests each in Python and Cython. Their
  624 ty diagnostics were unchanged. Ruff findings fell from 158 to 136.
- Native build and policy tests passed 50 checks. Tooling selections passed
  164 and 131 checks with overlap. All 231 native checks passed after the
  rebuild. The deployment test had failed with a Python backend module
  present while the test deliberately blocked the Cython package.
- The isolated smoke verified VEX and `inertia.cli.sidecar_policy` only.
  The other 38 hotspots have no new isolated smoke receipt.
- Startup architecture, agent context, ownership, scoped tooling ty and
  the offline lock check passed. `cyonly-hard1.log` records `quality-hard`
  exit 2 on Ruff and 20,058 ty diagnostics, with 89 dead-code findings.
  There is no fresh green full pipeline.

## First unfinished case on resume

Use `globals_statics@msc51-small` in `examples/compiler_coverage/second24.json`.
The source is `examples/msc6_constructs/storage_classes.c`. The original
`run-storage_classes-msc51-small-solo2/case-000/STORE.EXE` exited 255.
The rebuild failed at LINK L2029 for `_g_0044` and `_g_0048`. The
`-decl2` report preserves that failure. The later `-sgu1` and `-sgd1`
runs timed out at 120 s and 360 s. No rebuilt comparison is admissible.

1. Start with the 1110h helper. At 111Bh the bytes `83 06 48 00 02`
   update a word at DS offset 0048h. In `sg-diag-1110-b/evidence.log`
   the assignment has a two-byte memory variable at offset 72. The read
   becomes a DS helper but the anonymous store phase receives no evidence.
   The two diagnostic replays have the same validated payload hash.
   This is a localization result only. The direct store classifier in
   `inertia/lowering/segmented_global_loads.py` currently admits MOV.
2. Isolate the read-modify-write case at the decoded evidence boundary.
   Prove the read and write share storage while keeping SS, ES, ambiguous
   selectors and unrelated reads distinct. Preserve both calls in main.
   The 112Ch indexed byte access and the initial DS bytes are separate
   obligations. Stack declarations and selector values cannot supply them.
3. After focused red/green tests and a native rebuild, replay the helper
   and the full case on frozen inputs. Retain decompiled C, validation,
   actual compiler and linker results, DOS observations and negative
   controls. Keep any missing proof or deadline visible.
