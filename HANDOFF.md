# Handoff — 23 December 2026

## Semantic replay on master

The [design](reference/semantic-replay-sdd.md) and [plan](reference/semantic-replay-plan.md)
cover 34 completed items at the scope recorded in G02. The replay branch
through `26d83ca20` is on `master`. The review isolated universal proofs,
rejected stale replay attempts and executables, distinguished unavailable
KVM from compiler failures, and cut repeated CLI startup in the tests.

Validation owns symbolic encoding, regions and obligations over the existing
typed IR. The [replay tools](tools/dev/semantic_replay/README.md) own
orchestration. The original ADD/ADC repairs covered return compatibility,
carry placement and widening conversion at C construction. Keep the five
address-preservation tests when changing conversions. AIL can simplify away
redundant masks. Check the emitted C after simplification. Keep Z3 cases in
separate interpreter processes.

**Native recheck at `2ce0d8396`.** All four mandatory DOS profiles ran the
positive case, detected the deliberate mismatch and matched the typed ADD/ADC
prediction for the worker's generated C. MS C 5.1 large needs `LIBH.LIB` for
`__aFldiv`. The EXEPACK notice also appears when the linker succeeds.
All four standard toolchain probes reproduced their recorded EXE hashes.
The emitted-C, snapshot and compiler-profile suites passed 177 tests with
no skips. Logs in `.cache/agent-tool-output/` are `merge-replay.wNPX91`
and `merge-replay.1UGkys`.

**Limits.** The opt-in STRVAL.EXE test passed on the original implementation.
The later recheck at `05ff87a32` ran out of time after 1,496 seconds.
See the [recheck and evidence](reference/known-issues.md#semantic-replay-recheck-on-23-december-2026).
The last completed broad pipeline run had 26 failures, 1,976 passes and
15 skips. Repository-wide Ruff and ty checks also remain open. The latest
focused checks do not establish a passing full pipeline.

## Compiler coverage checkpoint from 21 December

The [compiler coverage plan](reference/compiler-coverage-plan.md) remains
paused at 3 of 16 first-batch round trips and 0 of 118 matrix cells.
Watcom 11.0b follows the matrix. The earlier 4 December handoff is available
with `git show 26d83ca20:HANDOFF.md`.

- **Passing:** `branches_loops@msc51`, `bitfield_neighbors@msc51`, `array_pointer_writes@msc51`. Two Csmith cells lack declared input.
- **Landed in `be63aa309`:** machine-read gcc tolerance; macro-argument refusal; negated-guard view; typed recompile timeout; the AX selector keeping a captured call result (`tmp_9`); text cleanup keeping a cast's parenthesis. Each red then green in both lanes, mutants caught, A/B, SORTDEMO, ruff and ty at baseline.
- **`gates-1221e`** (13:12–14:55) is clean for both repairs and the helpers' typing: ruff 4004, ty 20298 (was 20310), comparator unchanged, failed nodes 113 against 116, none new. The later scanner split still needs its gate.
- **Cost of large `main`s:** each needs 80 to 100 s of the 120 s stage budget on a quiet host, so a host burst fails a passing cell (`sub_1ff2`: 127 s timeout in `sweep-1221i`; 0x2273: 84.7 s at load 1.6). Sharing an invocation-domain verdict across snapshots is refused with evidence; the remaining cuts are proof-core design changes (known-issues, last entry), none landed.
- **`call_composition` (both compilers):** stops at the unbound indirect CALL through a function-pointer argument.
- **Other first refusals:** `struct_value_abi@msc51` 0x1fdf (`ES` store equals `SS`); `array_pointer_writes@bc31` 0x22aa and `word_comparisons@msc51` 0x211d (census); `multidim_alias@msc51` 0x1ab8.
- Debt: 19 source-lane-only tests; retained `_INSERT` forms; any-base `_INSERT` cleanup; bogus `xffff0000` externs.

### Next coverage checks

1. `sweep-1221i` stopped after six cells at load 4 to 7; `bitfield_neighbors@bc31` not reached. On a quiet host run `sweep-1218/run.sh <root>`; if that cell passes, run its negative controls (`cov-1217/cells/ap31/run.py`, mutants as in `cells-a/mut-bitnbr-msc51`) and record 4 of 16.
2. A proof-core cost cut (candidates in known-issues), the unbound indirect CALL, then the refusals above.
3. One gate pair for everything since `gates-1221e`; `gates-1221j/run_gates.sh` is prepared, not run.

### Reproducers

The paths below are local evidence under `.cache/agent-tool-output/`.

- Capture with `bfb-1221/capture_bitnbr.sh` or `cc-1221/capture_fptr.sh`.
- Replay with `bfb-1221/one_func_cap_trace.py <cap> <tag> 0x<addr> 900`
  and `CAP_NO_EVIDENCE=1`. Use the project Python with nice 10 and
  `PYTHON_JIT=1`. For the source lane use `-P` and check the paths in
  `bfb-1221/fix/source_lane_pytest.py`.
- Check native freshness with `tools/dev/build_cython_module.py --only-stale <module>`
  from the repository. The A/B and gate scripts are `mr-1220c/ab.sh` and
  `gates-1221j/run_gates.sh`. Check free disk space first. A previous
  `make test-pipeline` run used about 1 GB.

### Open evidence

For STRVAL.EXE `0x1fdf`, prove the storage identity of the copy through
`es:di` after `push ss; pop es` in alias before crediting it in IR. Run
the opt-in placement test with `INERTIA_SEMANTIC_REPLAY_REAL_BASELINE=1`
after changing the owner. Blob runs still report `uncollected` tail
validation. The long-addition fixture starting `55 8b ec 8b 46 04` reaches
an alias refusal. The emitted C for `movsx eax, ax` zero-extends the value.
These findings remain in [known issues](reference/known-issues.md).
