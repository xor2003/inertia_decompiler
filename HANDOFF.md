# Handoff — 2026-11-14 (evening)

## Objective

Implement `reference/compiler-coverage-plan.md`: MS C 5.1 / Borland C++ 3.1
round-trip corpus (first16 witnesses), then Watcom 11.0b lane. Generated C
must rebuild under the same compiler/config and match original behavior.
Acceptance today: **0/16 starters, 0/118 matrix cells**.

## Standing user rules (memory)

1. Reports in plain Russian (official terms, 15-year-old readable).
2. Library functions can always be skipped.
3. Work in English.
4. Timeouts may be doubled (double only).
5. `ulimit -v 6000000` before every Python/build invocation.

## Environment facts that changed since 2026-11-02 (READ FIRST)

- The tree went through the automated Cython migration (commits 791b4e1a0,
  a8e1ba631, b05286d81, Nov 14) and now runs **compiled**: every `inertia/**.py`
  has a shadowing `.so`. **Editing a .py requires rebuilding its .so** or your
  change silently does not run. Rebuild with
  `tools/cythonize_rewrite/build_perfile.sh` (resumable, mtime-based) or the
  single-module cython+gcc incantation used in
  `.cache/agent-tool-output/*.log` runs this session.
- The migration also compiled **32 angr modules inside the venv**; compiled
  Cython rejects builtin subclasses (e.g. `defaultdict`) at annotated
  parameters. All 32 were rebuilt with `# cython: annotation_typing=False`
  (script: `.cache/agent-tool-output/rebuild-venv-annotation-typing.sh`). If a
  venv module is ever recompiled, keep that directive.
- **The 2026-11-02 session's uncommitted work was wiped** by the migration
  lineage (successor-polarity, else-arm probe, regeneration replay, CLI stub
  repair, budget doubles, /dev/shm captures — all gone, never committed).
  Lesson: commit or save patches of working state every round.
- `make lint-iteration` AUTOFIXES files (it rewrites imports etc.). Never run
  it while `git stash` holds your work; it will conflict the pop.
- Compiled tests shadow edited test .py files too (11 test .so exist) — delete
  the specific `tests/**.so` when editing that test.

## This session's delivered repairs (uncommitted; diff saved as
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`)

1. **Allocation-fingerprint dialect fix** (production):
   `inertia/frontend/x86_16/variable_allocation_convergence.py` — keyers now
   read the installed rustylib AIL's real fields (`Extract.base/.offset`,
   `Insert.base/.offset/.value`, `bits` widths, `Load.guard/.alt`,
   `Store.guard`, `SideEffect.fp_ret_expr`, `CAS.endness`,
   `DirtyStatement.dirty`, Convert/Reinterpret types, Call `bits/arg_vvars`,
   VVar `bits/reg_vvars`). Red/green:
   `tests/frontend/test_native_variable_allocation_restart.py` (2 new tests,
   module 23 passed; `tests/lowering/test_allocation_convergence.py` 11
   passed). Lint/MyPy findings in the module are pre-existing baseline debt.
2. **Venv compiled-angr lenient typing** (32 modules rebuilt): unblocks every
   run; evidence `rebuild-venv-annot.log`.

## Current SIMPLE MAIN (0x2291) typed chain — fully pinned this session

Run: `decompile.py .cache/compiler-coverage-resume-20261110/simple-dosbox-pty/case-000/SIMPLE.EXE
--addr 0x2291 --timeout 60 --window 0x200 --real16-declared-input
.cache/compiler-coverage-resume-20261110/declared-main-fresh.json
--ignore-local-sidecar-hints --no-alternate-source-c --signature-catalog
examples/compiler_coverage/signatures/lib-bcc31s.pat`

- Variable recovery passes (was: fingerprint refusal — FIXED).
- Structuring: `Alias consumption refused: IR stage_not_produced` because
  retained input is `UnprovedDeclaredEntry8616` (declared scope proof None).
- Selector: `REFUSED`, obligation `CALLEE_MISSING @0x229b → 0x2212 (classify)`,
  work 107/1875 — NOT budget.
- Scoped collection: selected only 0x22b1; produced 3 records; ALL dropped by
  acceptance: `required_scope=None`, `callee=None`, `binding=ok`,
  failure `entry_domain_call_callee_incomplete`.
- Per-callsite: binding failure `selector_window_unproved`; deferred raw route:
  universal closure None for classify/sum_to/switch_fold; classify's
  `_construct_declared_chained_invocation_domain_8616` refuses; sum_to/
  switch_fold construct but route still REFUSED.
- Diagnostic evidence logs (diagnostics since removed from sources):
  `.cache/agent-tool-output/simple-{af-dbg,prep-dbg,sel-dbg,coll-dbg,pool-dbg,raw-dbg}60*.log`.

## Next actions (in order)

1. **2/16 starters closed** (POINT array_pointer_writes + SIMPLE
   branches_loops, both suite-PASSED with behavior match; POINT control
   `.cache/point-suite-r73`, SIMPLE `.cache/simple-suite24`/`25`).
   The switch_fold polarity repair chain is in
   `.cache/switchfold-polarity-20261116.patch` (jcc nested-constant gate,
   idempotent-lane ownership carve-out, inverted-zero-equality rebuild,
   unconditional census records). Tools have compiled shadows — rebuild
   tool .so files after editing tools/**.py.
2. **CMP16 (word_comparisons@msc51-small) declared lane next**: capture
   (recipe in memory: ONE gdb session PER callee, loader stop → patch
   callee byte → 742 stop → restore+snapshot), authenticate
   (compare16 authenticator exists at
   .cache/compiler-coverage-resume-20261110/authenticate_compare16_main.py),
   multi-entry declared JSON → suite. All landed branch-condition fixes
   (sign-view equality, bit-test projection, jcc polarity lanes) apply.
3. Then remaining 13 starters each need capture+argument-window
   declaration; bc31 twins; 118 matrix cells; Watcom 11.0b phase.

## Verification discipline reminders

- Focused regression before/after every function fix; keep evidence loops
  (raw/normalized/classified/materialized/failure counts) green.
- Frozen budgets: stage ≤240s (doubled), case ≤1200s — do not exceed double.
- Record every repair in `reference/compiler-coverage-plan.md` under
  "Current verification" (newest first) with log paths.
