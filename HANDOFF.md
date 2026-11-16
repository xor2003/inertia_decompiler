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

1. **2/16 closed** (POINT + SIMPLE; controls .cache/point-suite-r74c,
   .cache/simple-suite24/25).
2. **CMP16 (word_comparisons@msc51-small)**: declared lane built (7
   entries), 6/7 heads CONDITIONAL direct; call-render FIXED r75
   (declared-extent census completion — all add_wrap sites now
   sub_2103(args); commit 7c98eab1a). REMAINING blockers, both main
   0x211d: (a) goto-collapse LOSES the per-path `return N` constants —
   fail-paths became `goto LABEL_234c;` with an EMPTY label body → gcc
   "control reaches end of non-void" (witness .cache/agent-tool-output/
   cmp16-main6.log); root in the return-chain/goto-collapse owner
   (return_chains.py family); (b) x86-16 function recovery cost —
   120s suite timeout insufficient, 480s completes (cmp16-main6 did);
   profile INERTIA_CHILD_CPROFILE. Then suite → 3/16 + POINT control.
3. Compiled hazards: any fresh cli_decompilation.py rebuild resurfaces a
   pre-existing mock-crash in _rewrite_round_apply_8616 (interpreted
   passes; production unaffected). Tools AND inertia have compiled
   shadows; staging cp must use FULL module .so names.

## Verification discipline reminders

- Focused regression before/after every function fix; keep evidence loops
  (raw/normalized/classified/materialized/failure counts) green.
- Frozen budgets: stage ≤240s (doubled), case ≤1200s — do not exceed double.
- Record every repair in `reference/compiler-coverage-plan.md` under
  "Current verification" (newest first) with log paths.
