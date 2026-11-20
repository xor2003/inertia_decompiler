# Active handoff — r207

Goal: finish the full compiler coverage plan (16 starters, 118 case/profile cells, then Watcom). Whole-program acceptance **0/118**. English work and Russian reports. Devin performs bounded work. Preserve the dirty tree. No commits.

## Compiler coverage — r97 (2026-11-21)

- CALM TRUTH (commit 02260895b): load 0.19 → direct main rc5 wall
  **168s** (CORE **31.8s** — r92 fixes deliver on idle host); suite 4
  (calm): 6/7 conditional, main timeout at 120s (gap ~48s). The
  semantic-families skip landed but needs the ABSOLUTE-GUARD report
  surface (the validation dict has no semantic_failures key at discard).
  Remaining owners: first validation ~40s + 2 retries ~30s + fallback
  ~20s (calm).

## Compiler coverage — r96 (2026-11-20)

- Typed post-discard retry short-circuit landed (commit 80822581a):
  discard records failing delta fields; retries skip when outside family
  influence (conservative). Head rc5; main rc5 wall 331s (366→331).
  Skips don't fire for main yet — its refusal is a semantic-guard
  category (call_interfaces), not a delta field. NEXT: record
  semantic-failure categories at discard + family influence map → skip
  fires (~76s), then the 21-site position proof structural work.

## Compiler coverage — r95 (2026-11-20)

- r94 diagnosis CORRECTED (commit ff3d73ad2): the wrapper lowering NEVER
  succeeds on main (all 5 decision points probed; only unowned-sp and
  position_unproven fire). rc=5 = conditional FALLBACK (pre-postprocess C
  + declared premises + merge-gate hold). Tail: 73s first validation
  (semantic guards ×21) + 62s + 14s identical-repro retries + 54s
  fallback emission. The 21-site position proof is a REAL semantic gap;
  perf lever = bounded retry reproduction; structural = the position
  proof itself.

## Compiler coverage — r94 (2026-11-20)

- Retry-convergence root NAMED (commit 684ef2342): attempt 1 UNOWNED_SP
  (no entry-SP capture), attempt 2 POSITION_UNPROVEN (capture present,
  positions refuse), acceptance via an unlogged lane
  (apply_call_stack_input_lowering retry / postprocess callsite-argument
  materializer — two wrapper mechanisms). Levers: capture-ready first
  attempt; POSITION_UNPROVEN evidence need. Killing both refusals ≈ -120s
  → main <120s becomes reachable.

## Compiler coverage — r93 (2026-11-20)

- Calm-window measure (commit 4412612ff): main rc5 wall 366s; CORE
  **59.2s** (r92 fixes visible, was 68-77); post-CORE window 82s; **NEW
  dominant owner ~203s post-pass discard/retry** — whole-tail discard
  (call_stack_input_missing ×21) → rejected retries +62s/+14s →
  acceptance +54s, all cycles the SAME refusal; ~60s/cycle = call-
  interface guards over 21 sites. Next: retry-convergence root + the
  21-site verify walk.

## Compiler coverage — r92 (2026-11-20)

- "angr CORE" unmasked (commit e6df808a1): the wrapper time is Inertia's
  source_graph_binding (canonical/capture ×353/225) + capstone re-lifts;
  upstream share smaller than believed. Landed: compiled angr
  condition_processor + engines/ail/engine_light (PEP-695 alias
  transform), pinned-identity memo on canonical_source_graph. 111/111 +
  104/104; head/main rc5. CORE 68.6s under load 6-8; calm-window measure
  pending to quantify the combined r90+r92 effect.

## Compiler coverage — r91 (2026-11-20)

- Validation-tail hypothesis REFUTED by measurement (commit f191215c3):
  main's tail-validation collects cost **3.4s total** (6 rounds); the old
  "~10×11s" estimate predates the atoms memo. Fingerprint-gating would
  save ~3s — not the lever. The <120s path runs through angr CORE
  (~70s calm, upstream) + the 70.7s post-CORE window (bind 27.2,
  call-stack-effects 11.4, continue 7.0).

## Compiler coverage — r90 (2026-11-20)

- DOUBLE CSE BUILD DEFEATED (commit 97bbf547f): source_digest recorded at
  publish; admission on current-raw-IR-digest == build-input-digest;
  re-attach on SSA identity drift (the missing piece — without it the
  boundary keeps raw SSA → rc4). Head+main: ONE build, CSE reused;
  **main measured window 161-200s → 70.7s** (load 4-6). 104/104.
- Suite3: 6/7 heads conditional; main STILL timeout at 120s/function —
  the FINAL-VALIDATION TAIL (~120s+ calm, outside the probe window) +
  angr CORE (~70s) are the remaining owners. Next round: fingerprint-
  gated skip of unchanged repair-round validations.

## Compiler coverage — r89 (2026-11-20)

- Admission lattice fully mapped (commit bebb094a0): the pre-attacher was
  call-1's own projection on the SAME boundary (one writer only); context
  admission passes (digest-aware); FINAL blocker = content-divergent RAW
  IR between prefix and pass-loop invocations (ir/ssa digests False;
  source-IR digest stable). NEXT: diff the raw pickles — import
  nondeterminism (defect) vs stage divergence (admit on source digest).
  104/104; head rc5.

## Compiler coverage — r88 (2026-11-20)

- Project-level content-keyed projection store landed (commit 1ebcdb6be):
  digest stable across both CSE builds (same key), 104/104 tests. Reuse
  blocked: the rebuilt boundary already carries a pre-attached projection
  (provenance unnamed) and two admission legs refuse silently. NEXT:
  name the pre-attacher, probe the silent legs, then content admission —
  that kills the 9-17s second build.
- Host: disk hit 100% (staging cleaned — delete .c/.so after builds);
  external CPU load persists (11-19). Wall measurements still invalid.

## Compiler coverage — r87 (2026-11-20)

- CSE double-build named (prefix 23-29s + pass-loop 9-17s); projection is
  CODEGEN-boundary-scoped so the rebuilt codegen loses it — content-
  identity digest gate landed (harmless, right primitive) but the fix
  needs a PROJECT-level content-keyed projection store with context-
  equivalence admission. Commits 764e55d06, aecb65b85.
- HOST under external load (avg 10-12+, hours): bind 30.8→107.9s; wall
  measurements INVALID for the <120s target until calm (load <3). Owner
  decision stands: main <120s strict, no budget exceptions.
- Remaining owners: project-level projection store (kills 9-17s + enables
  cross-rebuild caching), tail validation rounds (~120s calm), angr CORE
  (~70s upstream), bind (31s calm).

## Compiler coverage — r86 suite evidence (2026-11-20)

- SUITE RUN (.cache/cmp16-suite2): **6/7 heads conditional under the
  suite's own 120s budget**; main 0x211d = timeout → process_refused →
  decompile_failed. ONE function, ONE number left.
- prepare-stack split: apply_x86_16_call_stack_effects ~19s (rest
  instant). Final-validation tail re-measured ~200s under load (r78 calm:
  ~120s).
- OWNER DECISION REQUIRED (surfaced in PROGRESS r86b, commit a6f796a97):
  (A) head-scaled per-function budget (r67 mechanism) or beyond-double
  approval, (B) continue perf into angr CORE + final-validation rounds,
  or (C) both. Suite cannot pass until decided — main exceeds 120s on
  every observed run (host under sustained external load 12-30).

## Compiler coverage — r85 cache verdict (2026-11-20)

- Incremental (block,register) cache CONFIRMED: bind-filter 65.5 → 30.8s
  (calm-window run, CORE 68.5s comparable). Commit 360744463. Main map
  ~150-160s; gap to 120s = angr CORE (~70s, upstream) + prepare-stack
  (~25s, probe first).
- Suite: 120s/function (already doubled once from 60). After the next
  lever (prepare-stack or budget decision), run word_comparisons +
  POINT control.

## Compiler coverage — r83 (2026-11-20)

- Lifter COMPILED (lift_86_16.cpython-315…so installed; only imported in
  production) — the relift artifact resolution dropped to 0.75s; the
  r82 "RELIFT 65s" attribution is exonerated. Commit 8328d1dd7.
- TRUE 65s owner: `_bind_and_filter_conditions_8616` → per-operand
  `recover_register_source_before_instruction_8616` — per call it walks the
  block inventory AND computes `_block_transfer_8616` per block with the
  prefix-before-sink per register (O(conditions × blocks × instructions));
  zero_extended_register_storage doubles it (high/low views).
- FIX (next round): incremental per-(block, register) prefix sweep in
  semantics/callsite_register_provenance.py — one backward sweep per block
  per register instead of per-sink re-analysis; red/green on the
  provenance tests (tests/ir/test_x86_16_stack_pointer_provenance.py has
  1 pre-existing native-lane failure). Then main ≤120s → suite + POINT.

## Compiler coverage — r82 overturn (2026-11-20)

- r81's "fragment placement 107s" OVERTURNED (probe bundled two functions;
  2nd anchor lesson). The 58-65s = **transfer_typed_conditions_to_codegen
  → condition RELIFT** (re-lifting all function blocks via pyvex per
  ConditionIR collection; once per codegen; every regeneration re-relifts).
  Fragment placement, ownership bind, condition cleanup: all instant.
- Map (rc5, ~180-200s window): CORE 71-77 + prepare-stack 20-33 +
  continue 8-14 + RELIFT 58-65 + rest <10. Commits cb6a9314b (+ earlier
  734799266/23268229d/7bbcd963e probes all env-gated).
- NEXT: incremental/cached relift across codegen rebuilds
  (inertia/ir/condition_cache_relift.py + _resolve_condition_relift_
  artifact); verify on cmp_i16 head (8s); target main ≤120s; then suite
  word_comparisons + POINT control.

## Compiler coverage — r81 THE hotspot (2026-11-20)

- **apply_instruction_fragment_placement_8616 = 106.8s first call / 3.6s
  second** (inertia/structuring/instruction_fragment_placement.py, 222
  lines) — everything else in the prime prefix is 0-1s. Cascade: r78
  areas → r79 steps (cond-cleanup suspected) → r80 exonerated cleanup →
  r81 named this one function. Commits 23268229d + 7bbcd963e.
- NEXT: probe its two internals (condition_chain_successors vs the
  restore walk) on the cmp_i16 fast head (8s), fix the pathological loop,
  re-measure main (≤120s target), suite word_comparisons + POINT control.
- Run-to-run variance is large (CORE 71-139s; frag-place 63-150s) —
  always measure solo, never concurrently.

## Compiler coverage — r79 named hotspots (2026-11-20)

- CMP16 main ~400s rc5 = angr core 72-85s + PRIME PREFIX 101s
  (cond-cleanup **56.8s** + prepare-stack **32.1s** + continue-stack 10.8s)
  + baseline/fingerprint ~15s (FP cheap: 0.6-1.6s/call — r78's "129s
  fingerprint" was the prefix) + validated rounds ~100s (10+ × 7-41s) +
  final ~90-120s. Commits 734799266 + 341292610 (all probes env-gated).
- NEXT: root run_structuring_condition_cleanup (multi-arm walks, 21
  call-return sites) then _prepare_structuring_stack_semantics; verify on
  the cmp_i16 head loop (<1min), re-measure main, then suite + POINT.

## Compiler coverage — r78 wall-clock map (2026-11-20)

- NEW: INERTIA_DEBUG_PASS_TIMES=<file> hook (structuring passes, postprocess
  loop, angr core) — child stderr is piped, file-append is the only channel.
- CMP16 main ~440s rc5 splits: intake/recovery 22s; angr core 69s; VALIDATED
  PRE-PASS PHASES 123s (baseline + guard/jcc/refresh repair, revalidating);
  pass loop 108s (passes 47s: call_stack_effect 19s + codegen 18s; gaps 51s;
  postprocess 0.7s); final validation+emit+report ~120s (22s/round).
- The 120s suite budget = broad campaign over four owners; no single lever.
  Start with the validated pre-pass phases (123s) and the final-validation
  round count. r77's "~20 postprocess rounds" guess is superseded.
- Background shells: ALWAYS absolute paths (relative redirect killed a run).

## Compiler coverage — r77 perf map (2026-11-20)

- CMP16 main 0x211d: recovery=9s, structuring+validation=441s, text=2s
  (clean solo run rc5, 471s). The validation loop is the cost: one round
  ≈22s (collect 7.5+3.6s, tail_validation 11.1s); ~20 rounds/run. The
  call_stack_input_missing×21 refusals fire in EVERY run mid-pipeline and
  are recovered by later rounds when time allows — NOT nondeterminism;
  runs sit ON the 480s line (461/471s pass, +timing env → timeout).
- Suite gap: 120s/function budget vs ~465s work = 3.8×. Levers: (1) round
  count (~20 validation rounds — why so many retries after discard?), 
  (2) per-round cost (collect+tail_validation 22s). capstone reg_name
  (3.3M calls from 2774 block re-lifts, ~25s) is secondary.
- Regenerated declared inputs live at .cache/declared-{compare16,point}-msc51-main.json
  (recipes .cache/cmp16-native-regen/, .cache/point-native-regen/).

## Compiler coverage — r207

- A machine-byte control exposed a guard memory-lifetime error in the active POINT candidate. The native lift writes a word as two byte `STORE` rows with `dst=None`. Both an exact write to `SS:0xec` and a partial write starting at `SS:0xeb` were accepted when `DS=SS`. A normalized span starting at `SS:0xeb` also passed because the old test inspected the start byte. The two independent failing probes took 4.59 s and 2.92 s.
- The private repair `.cache/devin-r207/guard-memory.patch` consumes the owned typed scalar effects and SS stack snapshots. It compares the complete write span with the two-byte guard word. Unknown control or memory effects and wrapped spans refuse. Five native controls passed in 11.94 s. The real POINT prologue's 57-row prefix preserves the original guard word under the explicit SP/SS inputs and refuses when the threshold is moved to alias a stack write. The paired check took 17.34 s. See `.cache/devin-r207/typed-native-guard-prefix-controls.json` and `.cache/devin-r207/typed-point-prefix.json`.
- Both snapshots report the same two lint findings outside the revised prefix check. The private repair has not been activated. Review note for the agent is `.cache/devin-r206/point-guard-worker/PARENT-REVIEW.md`. Full production acceptance remains **0/16 and 0/118**. The current POINT and SIMPLE Devin runs continue under handles 49431 and 13835.

## Compiler coverage — r206

- Both original POINT stack-probe failure routes resolve `DS:0x46` to `CS:0x04a1` immediately before the near CALL at `0x14c2`. With the authentic slot, Kvikdos ends in 255. Replacing only the slot target with a near RET and using a failure-only continuation marker yields exit 101. All four replays emitted the same `R6000 stack overflow` diagnostic and took 0.31 s in total. Exact receipts and replay script are `.cache/devin-r206/error-slot-controls.json` and `.cache/devin-r206/verify_error_slot.py`.
- Native `0x14b0` writes `0x048a` through `SS:0x46`. Reaching storage and segment identity are proof obligations at the indirect call. The file-initialized value alone cannot establish the target. The owner ledger is in the r206 parent review note under `.cache/devin-r200/point-call-stack-write/`.
- The two earlier calls on the failure tail refuse `external_effect` in the installed stack-pointer proof in 13.30/15.39 s. A 9.36 s replay isolated the missing nested transfer at `0x163d → 0x18bb`, and the leaf blocker at `0x18db`, which is native `INT 21h` with `AH=40h` and is represented by a synthetic CALL. See `.cache/devin-r206/first-external-rows.json`. A proof of the actual invocation guard bypasses these error-path obligations for the scoped transfer. The separate abort proof needs authenticated interrupt and memory effects.
- Changed proof order to the invocation guard. The MZ header gives SP `0x800`. The startup executes `add sp, 0x1de` at `0x1433`. Two Kvikdos runs checked five sites in 0.17/0.15 s. Calls at `0x1488` and `0x148d` preserve SP. The next call `0x1490 → 0x1694` subtracts 18 without arguments and 32 with `ABCD EFGH`. The native subtraction is at `0x1760` in startup argument allocation. Across both runs `SS:0xec=736`. Prior transfers currently refuse `ir_unavailable`, `external_effect`, and `boundary_missing`; see `.cache/devin-r206/startup-returning-sp.json`. The dynamic allocation calls for a proved bound over admitted launch inputs.
- Both Devin supervisors from r198/r200 exited 0. The refactored POINT snapshot still falsely accepts a returning failure tail in 5.81 s, so its 13 reported positions cannot be installed. A later isolated pipeline probe cannot establish guard authority. SIMPLE's isolated patch reports one proved direct-call binding (`0x2059`) with four still refused.
- Reproduced the real SIMPLE positive and stale-lift control independently. Installed native refused `selector_window_unproved` in 4.59 s. Frozen interpreted candidate bound `0x1f60` in 49.39 s. Both refused changed displacement. Cython 3.3.1 rejected closures in two new private `ccall` helpers. With those two decorators removed in an isolated copy, the build took 12.51 s and the real native positive/negative replay passed in 45.31 s. The native candidate passed 19 focused semantics tests in 5.98 s. The broader pair of source-shadowed and installed suites both had 35 pass with the same five baseline CLI numeric-ceiling failures. Changing the live caller entry before proof returned `selector_window_unproved` in 6.93 s. The paired positive plus post-cache mutation exceeded the 54 s focused deadline, so warm provenance remains unverified. No shared source edit or extension activation. Receipts under `.cache/devin-r206/simple-site-*.json` and raw logs under `.cache/agent-tool-output/r206-simple-*.log`.
- Resumed both authorized Devin sessions. **49431 / polite-coyote** owns the success-guard frontier in `.cache/devin-r206/point-guard-worker/`. **13835 / unmarred-bathroom** owns the next SIMPLE site and selector cost in `.cache/devin-r206/simple-selector-next/`. Their logs are `.cache/agent-tool-output/r206-point-guard-worker.log` and `.cache/agent-tool-output/r206-simple-next-worker.log`. Both runs currently work on static evidence and retain the independent Kvikdos acceptance gate. Whole-program acceptance remains **0/16 and 0/118**.

## Compiler coverage — r205

- POINT first loses SP at the prologue call `0x1213 → 0x165c`. The native provenance probe found that boundary in 28.46 s. Kvikdos measured SP 2498 → 2478 and BP 2498 throughout the real call. Both real-image guard-failure controls terminate before the continuation with `R6000 stack overflow`. See `.cache/devin-r205/point-sp-loss.json`, `.cache/devin-r205/initial-sp/receipt.json`, and `.cache/devin-r205/guard-exit-controls/receipt.json`.
- The ordered private SP candidate produced positions for `0x1213`, `0x1224`, and `0x12cb` in 43.36 s. A 7.10 s negative control showed that the same snapshot published an allocation even when the failure branch changed BP and returned. The snapshot remains isolated. See `.cache/devin-r205/point-prefix-green.json` and `.cache/devin-r205/probe-tail-review.json`.
- Removed the identity-based fallback in `inertia/alias/call_stack_positions.py`. The old native extension published after-offset −18 in both regression controls in 14.10 s. The rebuilt Cython 3.3.1 extension returned `UNPROVEN_EFFECT` in both. The staged and installed suites each passed 39 tests in 17.41 s and 16.72 s respectively. The original POINT focused run returned `unproven_effect` at `0x1213` in 34.23 s (`.cache/devin-r205/point-prologue-installed.json`). Source and binary digests and rollback location are in `.cache/devin-r205/positions-native/activation.json`.
- POINT still needs an authenticated invocation guard, or a decoded returning effect with proven failure termination. The later snapshot still failed the returning-tail control in 13.62 s (`.cache/devin-r205/probe-tail-review-latest.json`). Native decoding places both original guard failures at `0x166d → 0x14b7` and finds an indirect call through `DS:0x46` at `0x14c2` on that tail. The Devin review note for the active lane is `.cache/devin-r200/point-call-stack-write/PARENT-REVIEW.md`. Full coverage remains **0/16 and 0/118**.

## Compiler coverage — r204

- The archived `SIMPLE.EXE`/`DSIMP01.EXE` pair passed independent Kvikdos startup-scope controls. All original and rebuilt user bodies executed from their actual program start. Mock returns `7` and `29` from each recovered main reached process exit. `.cache/devin-r196/simple-scope/receipt.json` records images, native entries, calls, and controls. This verifies archive scope only. Current acceptance remains 0/16 complete starters and 0/118 case/profile pairs.
- Fresh exact-original SIMPLE round trip ended **exit 1**. Its 480-second outer deadline expired after publishing three helper results (`conditional`, `ok`, `conditional`), with no `0x204a` result. Original build and Kvikdos run passed. Inherited address-space limit was 4 GiB. Source `.cache/devin-r196/simple-fresh/report.json`. The ordinary focused handle **71506** exited **124** at 145 seconds. The separately instrumented in-process profile **34935** exited **3**, with typed function-recovery timeout and raw `.cache/devin-r198/simple-main/worker.prof`. PyVEX instruction lifting consumed 30.56 s cumulative over 4,405 calls and copying 9.92 s over 2.53 million calls. Declared boot recomputation totaled 0.63 s.
- For all five SIMPLE unknown-callee warnings, independent decoding of the authenticated declared project from both the warning block and the exact CALL opcode recovered the expected targets. CFG inspection **40471** exited 0 and found placeholder target `0x100014` on the focused graph, although the byte-backed inventory had six direct-call seeds. All five isolated native `Ijk_Call` blocks reproduce the owning proof's typed `SELECTOR_WINDOW_UNPROVED` refusal, each with one raw, normalized and classified fact and zero materialized facts. Receipts `.cache/devin-r198/simple-cfg-calls.json` and `.cache/devin-r198/simple-call-evidence.json`. Repair the authenticated selector-window authority supplied to `native_direct_call_evidence_8616` while retaining the next-IP, width, scope, and byte-identity checks.
- Devin `unmarred-bathroom` remains active as **8333** for the SIMPLE selector-window repair. Log `.cache/agent-tool-output/r198-simple-selector-worker-retry.log`. The first launch terminated because its environment lacked `/dev/kvm`.
- FPTR Devin **30122** exited 0 with private candidates and open whole-case gates. Parent source-mode review found 44 passing baseline selector tests versus 18 failures with the candidate, including 17 existing Z3 controls. The arbitrary first-row entry candidate also makes the existing ambiguous-call negative control `conditional`. Leave both changes uninstalled. Explicit proof premises are required for any narrower conditional domain or selected caller. See `.cache/agent-tool-output/r200-selector-production-source.log`, `r200-selector-overlay-tests.log`, and `r200-entry-candidate-source.log`.
- Standard fresh POINT round trip **79432** ended exit 1, `decompile_failed` after 470.74 s, case `array_pointer_writes@msc51-small`. The rebuilt original matches the frozen EXE and passed Kvikdos. Five helpers were `conditional` and genuine main `0x120d` timed out during decompilation after 127.52 s. No candidate rebuild executed. Log `.cache/agent-tool-output/r200-point-fresh-roundtrip.log`, case `.cache/devin-r200/point-fresh/case-000/`, inherited 4 GiB cap, ordinary 600-second suite budget. Repeat after a measured repair.
- POINT's six missing control-flow surfaces are 16-bit compares of `SS:BP-18/-16/-14`; each native Jcc inversion independently changes Kvikdos exit 255 to 8 or 9. At calls `0x1224` and `0x12cb`, before/after snapshots show `0x1110` writing eight and six bytes at `SS:BP-12` and `SS:BP-11` in the captured caller window. In these captures `DS=SS`. Machine and execution receipts live under `.cache/devin-r200/point-branch-operands.json`, `point-polarity/receipt.json`, and `point-call-writes/write-windows.json`. The observations guide the call-interface and storage proofs and do not grant coverage credit.
- Devin `polite-coyote` is working under **1638** on the caller-side POINT write proof. The real `0x120d` probe reports `unowned_sp_use` with 13 raw and zero normalized/classified call-stack facts. See `.cache/devin-r200/point-call-stack-write/lowering-outcome.json` and `.cache/agent-tool-output/r200-point-write-worker.log`. Native pointer-displacement controls subsequently ran successfully with KVM. Each one-byte LEA change independently produced exit 5 instead of 255. Receipt `.cache/devin-r201/point-pointer-controls/receipt.json`.
- Production case diagnostics now retain three structured recovery fields. A replay of actual reports distinguishes POINT's one timed-out function and aggregate `tail_validation_failed` from SIMPLE's outer `timeout`. Lint passed and 128 focused tests passed. Evidence `.cache/devin-r201/recovery-diagnostics.json`, `.cache/agent-tool-output/r201-coverage-focused.log`.
- User set a focused troubleshooting target below one minute, with above two minutes too slow and above five minutes critical. `AGENTS.md` and `reference/agent-execution.md` now record it. `tools/dev/repro_near_call_stack_effect.py` ran the two POINT sites in 9.30 s wall with `external_effect`; running only the nested `0x1116` → `0x165c` edge found `boundary_missing` in 4.39 s wall. Wrong-target and one-second deadline controls passed. Scoped lint passed. Artifacts `.cache/devin-r202/point-final-*.json` and `.cache/devin-r202/point-inner-proof.json`.
- Parent independently froze five candidate overlay files under `.cache/devin-r203/point-candidate/` and reproduced an exact POINT red/green in 8.55/8.94 s wall. Both callee SP transfers prove 2, wrong target and continuation refuse, and nine focused contracts pass in 17.17 s. Caller proof in 28.98 s finds proven net SP delta zero with `argument_region_ambiguous` and `unknown_position` for both target sites. Wider two-file test cohorts hit their deliberate 54 s cutoff on both variants. New candidate `call_stack_probe_discharge.py` has three lint findings. No source activation from the snapshot. Artifacts `.cache/devin-r203/point-short-*.json`, `.cache/devin-r203/point-caller-position.json`, and `.cache/agent-tool-output/r203-point-*.log`.
- Parent landed and activated the independent argument-window repair in `inertia/semantics/call_stack_coordinates.py`. It accepts exact contiguous PUSH evidence with proven inert register-only MOV/LEA interleaving. Old native red was one failure plus three negative-control passes in 12.60 s. After Cython 3.3.1 rebuild, staged and normal imports each passed all 18 coordinate tests in 20.36/19.70 s wall. Native rollback backup and identity receipt under `.cache/devin-r204/coordinates-native/`. Authentic POINT caller test with ordered native-coordinate and private-SP bindings proved both argument tops and zero net SP delta in 40.49 s. `position_refusal=unknown_position` remains at both sites, with no coordinate refusals. Receipt `.cache/devin-r204/point-ordered-combined-coordinates.json`. Use the ordered loader for the combined proof. The earlier mixed loader bound old call effects ahead of the overlay. The next owner is `_observed_call_positions_8616` in `inertia/alias/call_stack_positions.py`.
- Devin `hammerhead-cupboard`, handle **30122**, owns `call_composition@msc51-small` in `.cache/devin-r196/call-composition`. The first KVM launch failed on device visibility. The retried handle is live and verified the frozen original under Kvikdos. Log `.cache/agent-tool-output/r196-call-composition-kvm-retry.log`. Other r194 handles returned exit 0 with private candidates and open whole-program gates.
- `values.plain_char_probe` is now admitted. Pinned MS C 5.1 and Borland 3.1 small-model builds both report 8-bit signed plain `char`, with header minima -127 and -128 respectively. Positive compile-time assertions compiled and the contradictory assertions failed at the array bound on each toolchain. Canonical matrix holds provenance and observations. `.cache/devin-r196/char-probes/receipt.json` has raw evidence. Matrix audit and 26 focused tests passed. The runtime acceptance counts are unchanged. Watcom remains `not_started` in the matrix.

## Dosunit automatic fallback — r195

- `compare-ssa --runtime-functions … --runtime-candidate-functions …` now routes unresolved function pairs to ordered Kvikdos replay. Full byte identity and region proof skip replay. Comparator differences stop validation for the function.
- Devin `hammerhead-cupboard` wrote the path generator. The integration adds `reachable-edge`, `signedness`, and `auto`, per-generator bounds, signed jump predicates, and exact replay-input deduplication. The legacy entry/edge generator remains available, followed by seeded fuzz.
- Scoped lint and 38 tests passed. `.cache/dosunit-auto-smoke/` contains current real Kvikdos evidence. Identity skipped replay, the equivalent fallback pair passed five unique tests, and the signed-to-unsigned jump mutation failed in the Z3 tier (`AX` output `0x2002` versus `0x1001`). The signed input `0x8000` exercises the taken branch on the original fixture. Generic branch trace coverage and unsupported path prefixes remain open. This diagnostic adds no rebuilt compiler matrix cells.

## Active Devin sessions

- **82387 / polite-coyote** — POINT Structuring refusal at true main. Prior 91964 exited 0 with the six-body ordinary result. Private .cache/devin-r188/point-structuring.
- **21096 / hammerhead-cupboard** — produce the real caller/cell memory proof needed by V3. Prior 24597 ended 0. Private r186/cell-producer and r181/helper-failure. V3 independently rejects the predecessor counterexample, but genuine SIMPLE still refuses.
- **40465 / unmarred-bathroom** — ordinary clean-worker typed context transport and throughput. Prior 20714 exited 0. Private .cache/devin-r189/clean-worker-context; exact kvikdos only.
- **65427 / easy-summer** — independent SIMPLE SS:BP slot width/storage identity. Prior 34207 exited 0. Private .cache/devin-r194/simple-stack-identity.

All four current handles were independently verified live. Logs: .cache/agent-tool-output/r182-*-worker.log, r184-kvikdos-profile-worker.log r186-helper-producer-worker.log, and r187-simple-stack-input-worker.log. No duplicate resume.

## Latest verified results

- r193 POINT candidate left a terminal timeout marker, without an exit receipt after the tool lost old handle 61662. No evidence it passed the old AST boundary. Resource exhaustion stays separate from the type-only semantic refusal.
- AST failure visibility private candidate now keeps the actual blocking publication cause and field path in the structured hard-error/worker JSON. Baseline proves missing details; 3 candidate controls pass (JSON transport, resolved replacement, missing observation and existing current gate). No rule semantics changed; not installed. .cache/devin-r194/ast-failure-visibility/HANDOFF.md.
- Old r189 performance, r188 Structuring and r186 helper handles were missing, exit receipts unavailable; matched processes/log handles absent. Resumed existing separate Devin sessions as 40465/82387/21096. SIMPLE r189 lifecycle ended 0 and identifies mixed-coordinate SimStackVariable collision; repair lane 65427.
- POINT actual rejected lhs.tags.value runtime type is inertia.ir.core.IRAddress (user kvikdos main, exit 4). Scoped canonical address projection candidate patch isolated; 4 controls pass, native/rebuild acceptance outstanding; genuine 0x120d candidate run **61662** active. See .cache/devin-r193/address-tag-overlay/HANDOFF.md.
- Independent POINT AX-use audit across original main: 5 of 13 call continuations read AX, other 8 safely showed overwrite before read at walk frontiers. Handles both successors of direct conditional branches. Local witness only; no DX or global ABI proof. See .cache/devin-r193/POINT-RESULT-USE.md.
- Parent POINT observer **56504** ended 4. Its full 67-field path ends in lhs.tags.value, agreeing with Devin. An initial display cut mid-path gave a wrong state diagnosis; corrected after reading the complete JSONL. Type-only diagnostic **47446** live and focused tests 2/2 passed. .cache/devin-r192/point-type-observer/HANDOFF.md.
- SIMPLE high-byte width negative validated on exact frozen binary: full word compare expected 0003 -> guest 255, expected 0103 -> 4, low-byte compare 03 -> 255. Same original branch destinations. See .cache/devin-r192/simple-width/HANDOFF.md.
- POINT original main has 13 CALLs. All 12 unknown-CC warnings identify block starts whose actual straight-line CALL targets a declared function. The 13th is a separate runtime stack allocator candidate. Coordinates and raw join in .cache/devin-r192/POINT-CALLS.md. No ABI established by this audit.
- All 16 frozen original binaries selected from existing build reports (exact input source bytes and profile). Fresh user's kvikdos runs matched all 16 exit contracts and both Csmith checksum markers with empty stderr. Evidence .cache/devin-r191/frozen-originals/runtime-verified.json. These are original runtime references; matrix acceptance unchanged.
- Parent private AST-observer narrow instrument logs typed refusal + field path at the boundary without GC scans. 2 focused tests pass. Genuine POINT probe **56504** active, same frozen binary and declaration; no production changes. See .cache/devin-r191/point-observer/HANDOFF.md.
- SIMPLE original compares distinct word slots BP-2=1, BP-4=3 and BP-6=22. Kvikdos negative redirects only BP-4 compare to BP-6: guest 255 -> 4; matching expected 22 restores 255. Useful independent slot guard check for upcoming alias patch. .cache/devin-r190/simple-slot-guard/HANDOFF.md.
- Real POINT guard negative confirmed via kvikdos. Pointer write/CMP both 15 -> guest 255, store only changed to 14 -> 11, both 14 -> 255. Exact artifact and controls .cache/devin-r189/point-guard/HANDOFF.md. Shared diagnostic lost that condition; no acceptance.
- Prior r182 isolated worker reloads context and repeats whole discovery; shared diagnostic finishes but typed semantic/compile gates refuse. Performance work targets the ordinary clean worker, not replacement with shared mode.
- Stale signature cache archive verified decompressed SHA; 760,819,171 bytes compressed into 29,225,548 bytes. Both removed obsolete key paths can be restored from the same archive. Active key 1e542707243a remains. Space immediate 72.4 -> 758.0 MiB. See .cache/devin-r189/archived-signature-cache/receipt.json.
- Full kvikdos-only POINT decompile reached true main and refused after 345.748 s: unknown_refuse/evidence_not_representable at structuring_handoff. Five conditional helpers pass GCC syntax-only. No complete rebuild nor runtime acceptance.
- Ordinary profiler recorded CFGFast 33.738 s before main. The separate 87.263 s timed-out child was in Clinic when killed. See .cache/devin-r188/analysis-audit/FINDINGS.md.
- SIMPLE's five PUSH AX sites have actual input words 7, 6, 2, fffc, 0 in the six validated pre-call kvikdos observations. The register-parameter helper has AX 6. See .cache/devin-r188/simple-calls/HANDOFF.md.
- /home hit ENOSPC. Freed 760,848,384 allocated bytes by removing one older stale signature-cache duplicate after checking identical SHA, current key and visible handles. Byte-identical restore source preserved. Available 246.3 -> 971.9 MiB immediately. See .cache/devin-r188/reclaim-duplicate-cache.json. No tracked source removed.
- POINT normalized PyVEX lift count is complete through the last pre-timeout snapshot. Main worker 697 requests/537 keys, 13.996 s inclusive of a 77.935 s interval, 3.419 s estimated duplicate time. Parent two large out-of-image lifts cost 10.104 s combined. Only the full case can establish acceptance. See .cache/devin-r187/POINT-PERFORMANCE.md.
- Parent direct POINT main diagnostic **25552** exited 3 (timeout, no C/tail validation). Local OTEL confirmed the forked decompile job used 100.995 s, 71 blocks/512 recovered bytes, and was killed at its 100 s worker bound. Warm architecture guard passed in 1.776 s without rewriting its cache. The supported in-process sampler **42630** finished with exit 3 (97.012 s job span), seven consecutive PyVEX samples, and no production changes. See .cache/devin-r186/profile/PERF-FINDINGS.md.
- SIMPLE source-bound call coordinate receipt distinguishes E8 at 0x2050 from continuation 0x2053 (PUSH DI). The stack worker's mismatch is visible; diagnose producer from these coordinates, not a fixed delta. See .cache/devin-r186/SIMPLE-coordinate-review.md.
- Helper V2 is rejected from integration. The overlay claims nonreturn after a preceding MOV [BX],imm16 changes the dispatch cell; Unicorn actually reaches the caller continuation with DS 0x0012. The result uses the same image and load base. See .cache/devin-r185/HELPER-V2-REVIEW.md.
- The official matrix audit passed. All 16 frozen case-source entries and all 18 tool/linker/library references of the configured MSC/Borland profiles match their locked SHA-256. See .cache/devin-r185/frozen-input-audit.json.
- POINT's older six-entry decompile hit timeout at 900.43 s. Five conditionals were produced, no main result, compile or runtime. The kvikdos manifest has six source-bound entries with CS 0x110, PSP 0x100, and main 0x120d. The ordinary new sweep has begun producing conditional leaves. No matrix admission.
- All six POINT user-body entries and the initial MZ entry now have checked kvikdos-only RAM/register captures. Pair diffs outside the probe footprints are empty. All 2567 relocated initial bytes match the original EXE and all loaded text bytes match at each body entry. Body return words bind to decoded calls. See .cache/devin-r184/point-kvikdos/HANDOFF.md. Typed importer and rebuilt validation are pending.
- Use the user’s `/home/xor/kvikdos/kvikdos` for DOS execution. The coverage runner already defaults to it. All eight POINT controls passed with empty output, and the frozen original also passed under explicit `workspace_sandbox.py --with-kvm` (guest 255). See .cache/devin-r183/point-kvikdos/verified-runtime.json.
- r182 rebased chained-premise patch passes apply preflight and 14 independent overlay tests in 72.25 s (one warning, one audited overlay, zero violations). It produces a conditional receipt. The interior selector dependency remains separate.
- Original POINT reachability proved in DOSBox. Original guest exit 255, main sentinel 77, old helper-only rebuild 255. Five independently perturbed helper entries all gave their own sentinel exits. Use .cache/devin-r182/POINT-parent-evidence.md and JSON inputs. No rebuilt scope acceptance.
- Makefile Ruff checks are read-only by default, with explicit fix commands retained. The real Ruff target still fails on 4,729 findings. Before/after manifests match across all 4,565 tracked files. Evidence: .cache/devin-r181/readonly-gate/.
- Focused scope verdict suite: 49 passed, one warning, 16.10 s. Full log .cache/agent-tool-output/r182-scope-tests.log. It includes rejection of the helper-only POINT scope. Unit evidence excludes any matrix admission.
- r181 helper qualification now refuses the unsafe returning tails. Real helper exits remain unproved. The stack projection moved into lowering in its private candidate, but real incoming-read and helper proofs are still needed.
- Chained-premise fixture produces a conditional receipt on restored native backend. On the ordinary loop-fixture route, the selector rejects with application_empty; no real SIMPLE promotion established. The r179 patch needs repo-relative paths and review of incidental import edits before application.

## Verified installed work

Four test-only seam fixes installed: original153node cohort passes native78.39s/source90.10s, unchanged collection, sourceaudit1032modules/0violations. Parent installed hashes equal reviewed patch. No semantic candidate integrated.
Cython3.3.1 installed/dependencies pinned; parent verified60/60 selected current source+artifactSHA bindings (`r180-native-sixty-verified.log`). Last stage.so rebuilt privately and matched deployed artifact byte-for-byte, no deployment needed.

## Parent gate incident — recovered

Parent ran required `make quality-hard`; target Ruff used --fix and altered1260files, invalidating VEX source bindings. All1260 restored using exact pre-gate source hashes, preserved copies/patches, prior-clean+exact Ruff-delta checks, and final test full original bytecode equality. Completion audit `.cache/devin-r180/recovery/completion-audit.json`:1260verified/0unresolved;1032pre-gate source audit hashes now match. Preserve recovery archive. Do NOT run source-mutating gate again; worker29691 fixes workflow.
Prior1434lint messages describe failed post-autofix run, not a current read-only baseline. No broad gate success claimed. Use fresh processes; mixed-epoch source audits need revalidation. Rebase any candidate copied during transient Ruff state onto restored originals; do not carry incidental cleanup.

Root current issues: reference/known-issues.md. Shared compact review: `.cache/devin-r92/recovery/PARENT_REVIEW.md`. Earlier evidence: archived handoffs under r169/r180. Keep every response<=20lines/2KiB and complete raw logs/exit under ignored cache.
- Parent landed the POINT `IRAddress` structured AST publication fix in `inertia/pipeline/structured_ast_output.py` and its two regressions. Both failed with the previous ordinary native import and passed with the Cython 3.3.1 build. All 46 AST tests passed on the staged extension and again on ordinary import after atomic activation. Source and binary receipts and the retained original extension are under `.cache/devin-r199/ast-native/`. The prior isolated actual POINT candidate crossed publication and failed later at final emission. A fresh whole-case rerun remains required. No matrix pair is counted from this repair.
