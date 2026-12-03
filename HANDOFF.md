# Active handoff — 2026-12-03 (compiler coverage)

## Objective

Finish `reference/compiler-coverage-plan.md`: 16 first-batch round trips accepted (not
conditional), then the remaining matrix cells, large-model witnesses and Watcom 11.0b.
The scoreboard counts `full_program_accepted`; every whole-file pass so far is
`proof_discharge=conditional`.

## Settled decisions and invariants

- Report to the user in Russian; work in English. Commit each verified round by explicit
  paths; never commit `AGENTS.md` (another session edits it).
- No edits of tracked `inertia/*.py` and no `.so` rebuilds while a case/suite runs or a
  module builds.
- Timeouts under host load are INCONCLUSIVE; limits are not raised. Check `/proc/loadavg`
  and AC power before suite runs.
- angr native stack anchors are address origins in entry-SP coordinates (machine-BP =
  entry-SP − frame delta). Their record is consumed only by the storage-identity query
  behind the reuse decision. The general coordinate query must stay unchanged: its offset
  fallback calibrates the SP-carrier delta inference behind msc51 callee-saved pushes.
- Lower layers never import `inertia.cli.telemetry`; harness runtime never defines
  `inertia_flags`.

## Current state (uncommitted, HEAD `f9513dce4`)

- `array_pointer_writes@bc31-small` passed whole-file conditional (`.cache/sweep-1203s`,
  rebuilt exit 255 = original) after three lowering fixes (anchor reuse, canonical matcher
  displacement, promoted width kept in `cfunc.variable_manager`) and two harness provenance
  readers (Borland has no COD; Turbo Link `idle` map column).
- That tree regressed `bitfield_neighbors@msc51-small` (`.cache/sweep-1203t`,
  `decompile_failed`). Fix applied in source: the record now reaches only
  `machine_bp_offset_for_stack_variable_storage_8616`; red/green and direct probes pass
  with the edited modules loaded from source for both binaries.
- Compiled tree is MIXED right now: `stack_variable_coordinates.so` is rebuilt,
  `real_mode_linear.so` is still the old build; its rebuild runs in the background. No
  compiled verdict is valid until it finishes.
- Patch backup: `.cache/agent-tool-output/patch-1203-anchor-fixes.diff`.

## Next actions

1. Wait for the `real_mode_linear` build (`.cache/agent-tool-output/r188-build-rml.log`
   ends with `INSTALLED` and exit 0).
2. Compiled tests for the two lowering test files; only the known mock-drift failures
   may remain.
3. Direct probes (compiled): msc51 `sub_1f60` prunes `push di; push si`; bc31 main
   `0x22aa` exits 5 with `unsigned short local_14` and no `ss << 4`.
4. Suite, sequentially on a quiet host: `bitfield_neighbors@msc51-small`, then
   `array_pointer_writes@bc31-small`; close each only on `outcome=passed` with
   `coverage_scope=full_program`.
5. Lint at HEAD baseline, refresh the suite lines in known-issues, update memory, commit
   (lowering, harness, docs), report in Russian.
6. Continue the remaining first-batch cases.

## Blockers and risks

- Another session holds the host load at 5–10; `/home` has under 1 GB free.
- Open: validator accepts mis-targeted dead stores; the CLI copy of
  `_promote_direct_stack_cvariable` records no variable-manager type; the inferred SP
  carrier for `__chkstk` frames is a calibrated guess; the accepted lane (U1–U4) cannot
  authenticate a C startup.
- Source-loaded runs can differ from compiled ones (exit 4 versus 5 seen); trust only
  compiled verdicts.

## Files

- `inertia/lowering/`: `stack_variable_coordinates.py`, `stack_address_coordinates.py`,
  `real_mode_linear.py`, `stack_lowering_from_facts.py`
- `inertia/cli/sidecar_parsers.py`, `tools/compiler_toolchain/build_msc6_examples.py`
- `tests/lowering/test_x86_16_stack_frame_projection.py`,
  `tests/lowering/test_x86_16_segmented_stack_alias.py`
- `reference/known-issues.md` (bc31 section), `reference/compiler-coverage-plan.md`
- Scratch tools in `.cache/agent-tool-output/`: `probe_base.py`, `ir_probe.py`,
  `source_load_pytest_roots.py`, `ruff_diff.py`

Earlier cumulative rounds are in git history (`git show ddb27b6d1:HANDOFF.md`).
