# Active handoff — 2026-12-04 (compiler coverage; `real_mode_linear` split)

## Objective

1. **Active request (plan approved 2026-12-04):** split `inertia/lowering/real_mode_linear.py`
   (23.7k lines; gcc ≈10 min quiet / 33 min loaded, 3.3 GB RSS) into several compilation
   units behind a re-export facade, so an edit rebuilds one part. The coverage goal is
   paused until the user resumes it.
2. **Paused goal:** finish `reference/compiler-coverage-plan.md`: 16 first-batch round
   trips accepted (not conditional), then the remaining matrix cells, large-model
   witnesses and Watcom 11.0b. Every whole-file pass so far is `proof_discharge=conditional`.

## Settled decisions and invariants

- Report to the user in Russian; work in English. Commit each verified round by explicit
  paths; never commit `AGENTS.md` (another session edits it).
- No edits of tracked `inertia/*.py` and no `.so` rebuilds while a case/suite runs or a
  module builds. Launch builds with `setsid nohup bash -c '…' &`; a tool-owned build dies
  with the turn and leaves a mixed tree.
- Timeouts under host load are INCONCLUSIVE; limits are not raised. Check `/proc/loadavg`
  and AC power before suite runs (machine probe `.cache/bl-entry-repro/machine_probe.py`,
  quiet reference 0.9–1.0).
- angr native stack anchors are address origins in entry-SP coordinates (machine-BP =
  entry-SP − frame delta). Their record is consumed only by the storage-identity query
  behind the reuse decision. The general coordinate query must stay unchanged: its offset
  fallback calibrates the SP-carrier delta inference behind msc51 callee-saved pushes.
- The matcher keeps its HEAD wrapped displacement (the canonicalization was dropped).
- Lower layers never import `inertia.cli.telemetry`; harness runtime never defines
  `inertia_flags`.
- Split rules: parts never import the facade (12 sibling lowering modules import it at
  import time); the module graph of the parts is acyclic; every statement is moved
  verbatim with its leading comments; the facade re-exports every original top-level name.

## Current state

- The lowering fix is verified on the final compiled tree and committed together with
  this handoff: direct probes (msc51 `sub_1f60`, msc51 main `0x1ff2`, bc31 main `0x22aa`,
  all exit 5) and the suite (`bitfield_neighbors@msc51-small` and
  `array_pointer_writes@bc31-small`, both `passed scope=full_program proof=conditional`,
  `.cache/sweep-1204a`). The 88-file compiled consumer baseline is 1994 passed / 89 failed,
  none caused by the fix (breakdown in `reference/known-issues.md`).
- Pre-split A/B baseline is saved: `.cache/agent-tool-output/ab-pre/` (per function:
  `dec.c`, `err.log`, `stages.txt`, `layers/` with six layer dumps), suite out-dirs in
  `.cache/sweep-1204a/`, failed-id list `r210-baseline-failed-ids.txt`.
- Split tooling: `.cache/agent-tool-output/split_real_mode_linear.py` parses the monolith
  into 729 top-level statements, condenses mutually recursive definitions and places each
  one in its natural line-range part unless a dependency sits in a higher-ranked module
  (then it moves to that dependency's module). `ab_probes.sh <out-dir>` and
  `ab_suite.sh <sweep-root>` reproduce the baseline runs.

## Next actions

1. Settle the rank order and module names (`.cache/agent-tool-output/r219-optimise-fine.txt`),
   generate parts + facade, validate in source mode (88-file list with the facade loaded
   from `.py`), then registries: `Makefile` (three lists plus the append block),
   `tools/dev/check_decompiler_architecture.py` (two file lists, four file-bound checks),
   `tools/dev/test_ownership_manifest.py` rule `real-mode-linear-lowering`, `ARCHITECTURE.md`.
2. Tests: `patch_real_mode_linear` helper for the 17 `monkeypatch.setattr(real_mode_linear, …)`
   sites in 5 files; the source-lane loader in `test_x86_16_ss_traversal_contract.py` loads
   the part that defines `_ensure_stack_cvar_has_identifier_8616`.
3. Build parts then facade with `tools/dev/build_cython_module.py`; no runs until every
   part reports `INSTALLED`.
4. A/B against `ab-pre`: layer dumps and `dec.c` byte-identical, suite `*.dec.txt`
   identical with the same verdicts, the same test pass/fail set, stage time within +5 %.
5. Gates (`make architecture-check`, `make test-ownership-check`, ruff/mypy on the new
   files, `check_changed_non_test_types.py`), commit by explicit paths.

## Blockers and risks

- `/home` has under 1 GB free (987 MB at 05:50); part builds need transient space for
  generated C and objects.
- Cross-module `ccall` calls go through the Python wrapper (≈+30–50 ns per call); hot
  helpers that cross parts may need to move.
- Open: validator accepts mis-targeted dead stores; the CLI copy of
  `_promote_direct_stack_cvariable` records no variable-manager type; the inferred SP
  carrier for `__chkstk` frames is a calibrated guess; the accepted lane (U1–U4) cannot
  authenticate a C startup.
- Trust only compiled verdicts; source-loaded runs can differ (exit 4 versus 5 seen).

## Files

- Lowering fix: `inertia/lowering/` `stack_variable_coordinates.py`,
  `stack_address_coordinates.py`, `real_mode_linear.py`, `stack_lowering_from_facts.py`;
  `inertia/cli/sidecar_parsers.py`; `tools/compiler_toolchain/build_msc6_examples.py`;
  tests and references listed in the 2026-12-04 commit.
- Scratch tools in `.cache/agent-tool-output/`: `split_real_mode_linear.py`,
  `ab_probes.sh`, `ab_suite.sh`, `probe_base.py`, `ir_probe.py`,
  `source_load_pytest_roots.py`, `ruff_diff.py`.

Earlier cumulative rounds are in git history (`git show ddb27b6d1:HANDOFF.md`).
