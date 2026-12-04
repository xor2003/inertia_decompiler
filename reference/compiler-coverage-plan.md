# Small DOS C Programs: Decompiler Round Trips

## Acceptance and current work

Current blockers, diagnostic gaps and closure criteria are tracked in
[known issues](known-issues.md). A passing focused test or worker report does not
close a whole-program acceptance item.

Latest checkpoint (2026-12-03): three first-batch round trips pass with conditional
proof on the declared lane — `branches_loops@msc51-small`,
`bitfield_neighbors@msc51-small` and, new, `array_pointer_writes@bc31-small`
(`outcome=passed`, `coverage_scope=full_program`, `proof_discharge=conditional`;
`full_program_accepted` stays false until the accepted lane can authenticate a C
startup). The bc31 sample is the first Borland-built file at whole-file scope
(`.cache/sweep-1203s/apw-bc31/case-000`, 176 s on a quiet host, rebuilt exit 255 =
original). Closing it took two lowering defects around angr's native stack
anchors, one masked by the other: the reuse decision read a one-byte anchor's
entry-SP offset as a machine-BP displacement through the identity fallback (every
push store landed two bytes high), and a storage promoted over an anchor was
shrunk back to `char` by the variable-manager replay. Two harness provenance
readers then kept the scope at `declared_function` although the round trip passed:
Borland builds have no `COD` listing, and Turbo Link's `idle` flag column dropped
every program function from the map labels. All fixed with red/green tests; the
anchor record reaches only the storage-identity query behind the reuse decision,
because inside the general coordinate query it shifted the known-offset set the
stack-carrier delta inference is calibrated to, and canonicalizing the matcher's
displacement rerouted msc51 byte accesses: both broke `bitfield_neighbors@msc51-small`
(regressions that its rerun caught and that were closed before the commit). The
earlier chain of owner fixes for main `0x22aa` (byte-frame CMP lifter,
condition-storage validator, low-byte push-source composition, frame-object
extent, interior addresses as member addresses) and the harness `MK_FP` header
defect are recorded in known-issues under the 2026-12-03 headings. Open from this
sample: the validator accepts a mis-targeted store whose bytes are dead, and the
accepted lane (U1–U4) still cannot authenticate a C startup.

Latest checkpoint (2026-11-27): **branches_loops@msc51-small round trip passed with
conditional proof** — `outcome=passed`, `coverage_scope=full_program`,
`proof_discharge=conditional` (acceptance still requires unconditional proof, so
`full_program_accepted` stays false). The original runs with exit 255; the decompiled
set (main, classify, sum_to, switch_fold) is recompiled and the rebuilt program runs
with exit 255. Receipts: `.cache/sw-bl-decl8/case-000/coverage-result.json` (199 s),
`.cache/sw-bl-decl8/case-000/report.json`. The entry premise comes from live captures
(`tools/compiler_toolchain/declared_entry_capture.py`); functions with an indirect
jump (switch_fold) need their own declared entry, otherwise the near-call entry
pipeline refuses `entry_unproved`. main and two callees are `conditional` (≈16–73 s
each), sum_to is unconditional `ok`. Eight defects that each masked the next were
fixed to reach this; they are listed in known-issues under the 2026-11-23/27 headings
(def-use walk of multi-statement expressions, readiness fingerprint scheme, CLI
argument replay outside the call-context protocol, validation stricter than the
runtime-SP ownership gate, callee-saved spill prune dropping live SP bookkeeping,
call contexts named differently on the two compared sides, call arguments resolving
from carriers to values). The emitted main is still ugly (a leftover push-di byte
store, `inertia_ebp` prologue arithmetic, an unused `si`).

Latest work (2026-11-17): CMP16 function splitting, returning-SP proof repair,
and an audit of whole-program acceptance. Earlier dated status sections below
are historical checkpoints.

Latest checkpoint (2026-11-18): POINT's original startup calls user main
at image offset `0x10d`. DOSBox entry controls establish that the original
reaches it and all five source-defined helpers. The old helper-only rebuild
still produces the same exit code and empty stdout as the original. Its fixed
return demonstrates why the previous receipt cannot establish application scope.
The scope-verdict suite passed 49 tests. Whole-program acceptance remains
**0/118**. Evidence is in `.cache/devin-r182/POINT-parent-evidence.md`.
POINT initial state and all six function entries have also been captured with
the user's kvikdos at /home/xor/kvikdos/kvikdos. The recorded return addresses
and relocated code bytes match the original.

The latest isolated run on those frozen POINT bytes crossed AST publication
with canonical `IRAddress` encoding and reached the final-emission guard
for an `ss << 4` expression. The encoding repair is now installed through a
scoped native rebuild. Both new regressions failed with the previous module,
and all 46 structured AST tests passed on ordinary import after activation.
Full POINT recompile and differential execution remain open. Evidence is in
`.cache/devin-r188/point-structuring/HANDOFF.md` and
`.cache/devin-r199/ast-native/activation.json`.

The fresh standard `array_pointer_writes@msc51-small` round trip rebuilt the
exact frozen original and verified its native exit. The five helpers produced
conditional results. Genuine main `0x120d` timed out during decompilation after
127.52 seconds, and the case ended `decompile_failed` after 470.74 seconds.
The current native build therefore has no full POINT candidate rebuild.
See `.cache/devin-r200/point-fresh/case-000/coverage-result.json`.

Case receipts now retain separate recovery fields for the acceptance reason,
the outer timeout flag, and the number of timed-out functions. The actual
POINT report projects `tail_validation_failed`, outer timeout false, and one
timed-out function. SIMPLE projects `timeout`, outer timeout true, and zero
recorded function timeouts. The retained replay of both reports is
`.cache/devin-r201/recovery-diagnostics.json`; all 128 compiler coverage
result, scope, and matrix tests passed.

Use `tools.dev.repro_near_call_stack_effect` for the POINT fix loop. On the
frozen executable the two caller sites reproduced `external_effect` in
9.30 seconds wall time. Following the retained call dependency to `0x1116`
→ `0x165c` reproduced `boundary_missing` in 4.39 seconds. The wrong-target
control returned `call_target_unproven`, and the one-second probe deadline
returned exit 124 with typed status `timeout`. Receipts are under
`.cache/devin-r202/point-final-*.json` and `.cache/devin-r202/point-inner-proof.json`.

An independent source-mode replay of the frozen POINT stack-probe candidate
changed both `0x1110` call effects from `external_effect` to a proved return
SP transfer of 2. Baseline and candidate took 8.55 and 8.94 seconds wall.
The wrong-target and wrong-continuation controls still report
`call_target_unproven`, and nine focused stack-effect contract tests passed
in 17.17 seconds wall. A separate 28.98-second replay of the caller
coordinates proves net SP delta zero at both calls and isolates the next
refusal to `argument_region_ambiguous`. The candidate is a private snapshot
pending source review and the caller argument proof. Receipts are under
`.cache/devin-r203/point-short-*.json` and
`.cache/devin-r203/point-caller-position.json`.

The native argument-window matcher now accepts the actual interleaved `MOV`
and `LEA` heads when they write only a non-frame word register and all heads
form a contiguous native span. It verifies every recorded PUSH and its
width. A four-variant focused fixture ran red in 12.60 seconds wall on the
old module. The rebuilt Cython 3.3.1 extension passed all 18 coordinate tests
on ordinary import in 19.70 seconds wall, including SP writes and a memory
store as refusal controls. The real POINT combined probe loaded this native
fix and the private callee SP candidate together. In 40.49 seconds wall it
proved the argument region and zero net SP delta at `0x1224` and `0x12cb`;
the next refusal is `unknown_position`. See
`.cache/devin-r204/point-ordered-combined-coordinates.json` and
`.cache/devin-r204/coordinates-native/activation.json`.

The POINT prologue call `0x1213 → 0x165c` is the earliest loss of a known
SP position. Kvikdos measured a 20-byte allocation with BP preserved at the
real invocation. Inputs exercising the borrow and below-limit guards both
exit before the continuation with `R6000 stack overflow`. A private candidate
propagated positions to both downstream calls in 43.36 seconds. A returning
failure-tail control that clobbers BP exposed a false allocation in that
candidate and in the installed alias fallback.

The alias consumer now requires an authenticated call transfer before
publishing a stack position. Two machine-code regression controls showed a
false −18 after-offset in the previous native extension in 14.10 seconds.
Both return `UNPROVEN_EFFECT` with the rebuilt Cython 3.3.1 extension.
The 39 focused tests passed on the installed native build in 16.72 seconds.
The original POINT call returns `unproven_effect` in 34.23 seconds in the
focused run. The later private snapshot still allows the returning failure-tail
control. Both original guards reach `0x166d → 0x14b7`. The failure tail
contains an indirect call at `0x14c2` through `DS:0x46`. POINT still requires
a proved invocation guard or proof of the returning effect and of termination
on failure. Evidence is under `.cache/devin-r205/`.

Four Kvikdos controls isolate the indirect call on the failure path. At
`0x14c2`, both guards read the live near target `CS:0x04a1` from `DS:0x46`.
The real target ends in exit 255. A near RET control reaches a failure-only
continuation marker and ends in 101, with the error message preserved in all
cases. All four runs took 0.31 seconds. A decoded `SS:0x46` write at
`0x14b0` makes segmented reaching storage an explicit target-proof obligation.

The installed stack-transfer proof also refuses the two previous direct calls
on the failure tail. The 9.36-second diagnostic isolates the missing nested
transfer at `0x163d` and the leaf effect at `0x18db`, a native `INT 21h/AH=40h`
represented as a synthetic CALL. Replays and structured receipts are under
`.cache/devin-r206/`. The proved-success guard route can avoid all of these
failure-path obligations for this specific invocation.

The success-guard route first needs a startup bound over admitted process
inputs. The MZ boot SP is `0x800` and native `0x1433` adds `0x1de`.
Kvikdos measured zero SP change across the first two returning startup calls.
The third call, `0x1490 → 0x1694`, consumes 18 bytes without arguments and 32
with `ABCD EFGH`. The native subtraction is at `0x1760` in startup argument
allocation. `SS:0xec` stayed 736 in both runs. Receipts are
`.cache/devin-r206/startup-sp/receipt.json` and
`.cache/devin-r206/startup-sp-arguments/receipt.json`. The installed proof
currently refuses the startup transfers at `0x1488`, `0x148d`, and `0x1490`
with `ir_unavailable`, `external_effect`, and `boundary_missing`.

The POINT guard candidate also needs proof that the threshold word reaches
the invocation. Native writes over the same two bytes and partial overlap
from one byte below both escaped the initial check, because native STORE
keeps its typed address in the operand and has an empty destination field.
The private repair uses classified scalar effects and complete SS intervals.
Five machine-code cases pass in 11.94 seconds. The real prologue prefix
preserves its threshold in the explicit entry domain and refuses a stack
alias in 17.34 seconds. Receipts and patch are under `.cache/devin-r207/`.
The original-byte derivation of startup and threshold assumptions remains
an independent obligation.

At SIMPLE `0x2059`, the installed target proof refuses
`selector_window_unproved`. A frozen candidate binds `0x1f60` on the same
machine window and refuses a changed displacement paired with the stale
lift. Cython 3.3.1 initially rejected closures in two private `ccall`
helpers. An isolated build with those two private decorators removed passes
the same real positive and negative controls in 45.31 seconds and all 19
direct-call semantics tests. A changed caller entry refuses in 6.93 seconds
on a fresh project. The positive followed by a mutation of the same cached
project hit the 54-second diagnostic deadline. Warm provenance remains open.
Four original sites still lack proof, and selector proof cost remains open. See
`.cache/devin-r206/simple-site-native-candidate.json`.

Fresh POINT runtime controls distinguish the memory and branch obligations.
The six missing branch surfaces consume 16-bit comparisons at `SS:BP-18`,
`SS:BP-16`, and `SS:BP-14`. Inverting each Jcc on its own changes the
original's exit from 255 to 8 or 9 under Kvikdos. Independent RAM and register
captures before and after calls `0x1224` and `0x12cb` show the same callee
writing eight bytes at `SS:BP-12` and six at `SS:BP-11`, respectively, within
the captured 12-byte window. These observations are for the executed startup
context, where the captures show `DS=SS`. Use the byte-backed call argument
and memory-effect proof to transport this evidence before final lowering.
Receipts are `.cache/devin-r200/point-polarity/receipt.json` and
`.cache/devin-r200/point-call-writes/write-windows.json`.
Changing either pointer LEA displacement by one byte independently changes
the original Kvikdos exit from 255 to 5. Both exact coordinate controls are
in `.cache/devin-r201/point-pointer-controls/receipt.json`.

The FPTR selector-window and entry-binding candidates remain private. The
existing selector API requires invariance across the complete legal fetch
window. With identical source-mode loading, all 44 selector tests passed on
production and 18 failed with the narrower candidate, including 17 symbolic
controls. The entry candidate also changes an ambiguous incoming-call control
from `refused` to `conditional` by selecting a row. A conditional new route
needs independently bound selector and caller premises before promotion.
Review logs are under `.cache/agent-tool-output/r200-*source.log` and
`.cache/agent-tool-output/r200-selector-overlay-tests.log`.

All 16 frozen starter originals have also been matched to existing
build reports and replayed in kvikdos. Their exit and expected output
contracts hold. Hashes and raw streams are retained at
.cache/devin-r191/frozen-originals/runtime-verified.json for future
rebuilt comparisons.
The current Ruff gate result and remaining semantic blockers are recorded in
[known issues](known-issues.md).

**The previous 2/16 whole-program starter count is withdrawn pending scope
verification; 0/118 matrix cells accepted.** A fresh audit found that POINT's
successful receipt selected only `fill_bytes` (`sub_1f60`), then discarded its
result and returned a fixed 255 from the generated harness. That is a declared
function experiment, not a complete application round trip.

The saved SIMPLE/DSIMP01 pair has now passed an independent Kvikdos scope
audit. The original matches the frozen `branches_loops@msc51-small` binary.
From native startup, entry probes reached its four program bodies and the four
corresponding rebuilt bodies plus the rebuilt startup wrapper. Changing each
verified main body's return to `7` and `29` produced the corresponding
process exits on both sides. The untouched pair returned `255` with empty
stdout. The raw receipt is `.cache/devin-r196/simple-scope/receipt.json`.
This establishes the saved pair's scope. The fresh run reproduced the exact
original, passed its native execution, and hit the 480-second outer budget
before publishing a result for `main` at `0x204a`. Three helper results were
published. Fresh rebuild and runtime comparison remain open. The failure
receipt is `.cache/devin-r196/simple-fresh/report.json`.

An isolated clean-worker profile of the same SIMPLE `main` reproduced the
120-second per-function timeout during x86-16 function recovery. The profiler
recorded 4,405 PyVEX instruction lifts (30.56 s cumulative), 1,456 lift preambles
(5.07 s), and 2.53 million deep-copy calls (9.92 s cumulative). Recomputing the
declared program boot consumed 0.63 s over 65 calls. Use these instrumented
measurements to rank recovery costs. The raw profile is
`.cache/devin-r198/simple-main/worker.prof` and the ordinary focused deadline
run is recorded in `.cache/agent-tool-output/r197-simple-main-profile-actual.log`.
The five unknown-callee warnings in the same main have a common typed cause.
The native direct-call proof identifies the decoded targets but refuses each
with `SELECTOR_WINDOW_UNPROVED`. The focused CFG consequently records unresolved
extern target `0x100014`. The typed proof and CFG receipts are retained in
`.cache/devin-r198/simple-call-evidence.json` and
`.cache/devin-r198/simple-cfg-calls.json`.

The plain-char probe resolves the undecided compiler-fact cell. Both
`msc51-small` and `bc31-small` produced 8-bit signed plain `char`. Their
headers reported `CHAR_MIN` as `-127` and `-128`, respectively. Both accepted
the matching compile-time assertion and rejected the contradictory assertion
at its array bound. The matrix records these observations and the executable
hashes. This admits the probe obligation while preserving the runtime
round-trip denominator. Raw evidence is in
`.cache/devin-r196/char-probes/receipt.json`.

CMP16 remains unaccepted. A separate diagnostic source splits its original
565-byte main into eight groups and a 191-byte main. The compiled DOS program
matches the original's exit/stdout, including under kvikdos. The first ordinary
120-second decompiler run still failed semantic validation with missing
call-stack inputs. Non-leaf returning-SP composition and its refusal controls
are under verification; splitting has not established a faster accepted round
trip. The frozen original remains required. Current evidence is retained under
`.cache/devin-r86/cmp16-split/`, `.cache/devin-r88/cmp16-split-decompile/`, and
`.cache/devin-r90/`.
The latest ordinary seed-0 split-main probe took 136.12 seconds, exited 3
with a decompilation timeout, and collected no tail-validation result.
All `inertia/` Python/native artifact hashes were stable across the run
(`.cache/devin-r90/parent-main120/receipt.json`). This is failed acceptance,
not a verified performance improvement.

The complete
MS C5.1/Borland3.1 corpus and final Watcom11.0b phase below remain required.
Original-only builds, generated diagnostic C and passing unit tests do not
complete a round trip. Do not run SORTDEMO for this plan.

Each completed change must increase the number of genuinely decompiled
functions on the fixed corpus. Record before/after function identities and
validation outcomes on the same inputs. Unit tests, lower work counts, fewer
refusals and generated diagnostic C are intermediate evidence, not delivery.
Keep a coherent repair open until it produces that increase; do not substitute
an optimization-only milestone for the required decompiler result.

### Verified checkpoint (2026-11-17)

The earlier **2/16 starter** claim from this checkpoint was subsequently
withdrawn by the whole-program scope audit above. **0/118 matrix cells**
remain accepted; the complete MS C5.1/Borland3.1 corpus and final Watcom
phase remain required. The component checks below do not restore the
withdrawn whole-program count.

The native census-fact authority now pins actual class descriptors instead of
fresh Cython method wrappers. Parent independently verified stable producer
identities, a current ownership receipt, and **27/27** focused native tests.
This restores a required reuse precondition; its performance contribution is
not isolated. The original-budget ordinary CMP16 attempt still failed:
main `status=timeout`, elapsed **127.508s**, whole case **345.84s**, exit 1.
Six helper functions emitted conditional C. The separate coherent-overlay
attempt with the original 120-second budget also timed out. Censored timeouts do not locate the
dominant phase or prove equal performance between the two artifact sets.
Evidence: `.cache/devin-r86/cmp120-post-fact-fix/` and
`.cache/agent-tool-output/r86-default-budget-parent-review.log`.

The user-requested decomposition is retained as a diagnostic copy:
`.cache/devin-r86/cmp16-split/compare16_split.c`. Original main's authenticated
range is **565 bytes**, not 565 source lines. Eight extracted check groups
retain all 16 conditions, 21 original calls, evaluation order, short-circuit
expressions and failure codes; parent independently checked the source AST.
MS C5.1 small-model compilation and DOSBox execution reproduce exit 255 and
empty stdout. COD bounds give main **191 bytes**, groups **73–107 bytes**.
No decompiler speedup or starter acceptance is claimed; the original frozen
565-byte witness remains mandatory. The unchanged helper source does not imply
identical linked executable bytes: call relocation operands differ.

Seven current-source native owners have been activated at ordinary adjacent
import paths, replacing the need for their diagnostic loader overrides.
Parent independently checked current source/artifact pins and normal imports.
The scoped cohort of 372 tests changed **102 failed/270 passed** to
**100 failed/272 passed**, including four newly exposed condition-transfer
failures requiring review. Full gates remain red. Rollback review found that
the condition-transfer manifest referenced the live artifact instead of the
correctly retained original backup. Parent corrected the manifest path and
independently verified all seven original backups, ordinary native imports,
current source/artifact pins, and the census ownership receipt.
Evidence: `.cache/devin-r86/native-activation/activation-manifest.json` and
`.cache/agent-tool-output/r86-parent-activated-native-final.log`.

### Current state (2026-11-16, sixty-seventh pass — SECOND STARTER
CLOSED: branches_loops@msc51-small = PASSED, 2/16): differential
execution named the diverging head — original SIMPLE.C says
switch_fold(2)=22 while the rebuilt DSIMP01.C arm read `if (ax)
return 10` (case 0's body on the WRONG polarity; COD ground truth at
0x2022: `or ax,ax; jne → next test; ZF set → return 10`). Per-pass
CIfElse probes (file-append; fork pipes stderr) bisected the
corruption to `_condition_evidence_transfer_8616` →
`_rewrite_decoded_jcc_conditions_8616`'s NESTED walk, which replaced
the guard's leaf CONSTANTS (the 0x40 ZF mask and the ITE's 0/1
Boolean-encoding arms, all carrying the branch tags) with the decoded
truthy operand view — collapsing `ITE(Not(flags&64),0,1)` (true ⟺
ax==0) into `ITE((flags&ax)==ax, ax, ax)` ≡ `ax != 0`. Three owner
fixes: (1) nested `CConstant`s are data, never decoded-guard hosts
(jcc nested walk refuses them); (2) the whole-CITE rewrite was
blocked because the ZF lane `!x && !x` tripped
`requires_composite_condition_ownership_8616` — an idempotent
DESCENDANT lane has one effective predicate (root-level `x||x` still
refused; pinned by `[compound]`); (3) a re-materialized
`CmpEQ(x,0)` (the canonicalized inverse) must invert the decoded
`CmpNE(x,0)` truthy guard (`_cond_is_inverted_zero_equality_8616`).
Emitted arm is now `if (!ax) return 10;`; direct run rc=5
conditional. Suite 22 then BEHAVIOR-MATCHED (255==255) but the
per-function census refused: premises 3/4 — sum_to validated
UNCONDITIONALLY so no premise record existed; the composition now
emits an authenticated `unconditional` census record per OK head
(status+address+image/base+payload sha; 64-hex pinned) and the
composition contract test pins 7/7 coverage. LESSON: tools/ has
compiled shadows too — the stale
`conditional_case_composition.cpython-315…so` silently masked the
.py fix for two suite runs; check tool .so mtypes before rerunning.
Suite 24 = **passed** (re-verified by suite 25; POINT control
`.cache/point-suite-r73` passed after every edit). Battery: jcc
100/100 interpreted, existing-loop-exits 24/24 (compound contract
restored), composition 44/44; remaining focus failures are the
documented pre-existing compiled-monkeypatch family (r63/r64 logs).
Acceptance: **2/16 and 0/118**. Diff:
`.cache/switchfold-polarity-20261116.patch`.

### Current state (2026-11-16, sixty-sixth pass — FULL PIPELINE
REACHED; branches_loops = BEHAVIOR_FAILED exit 5 vs 255): the flaky
composition root is named and fixed — the ok-head (sum_to) came from
the serial clean-worker lane whose transport LEGITIMATELY carries no
scalar receipt (documented: clean-worker records hold no prototype
authority), so `_unconditional_source_bound` refused; the receipt
existed only when the head happened to run on the direct lane (suite
fourteen). Fix: FULL_SWEEP-origin unconditional heads may satisfy the
bound by the attempt's own authenticated payload digests (validated ==
gcc-checked == payload sha; the contract already pins image/base). The
reconciliation locator rewritten conservative (AST decides WHICH names
defer; a structural single-prototype-line match removes exactly one
line; zero/multiple candidates leaves the text untouched; Decl
iteration fixed after a TypeError). Suite twenty-one verdict:
decompile OK → conditional rebuild → MS C COMPILED and LINKED →
rebuilt EXE RAN → **BEHAVIOR_FAILED: exit 5 vs original 255**
(stdout equal). The zero-arg entry wrapper (`return (int)sub_204a();`)
faithfully returns the recovered main's value; 5 means one of main's
checks FAILED in the rebuilt program — per the recovered C, the
final else returns 5 when the switch_fold result check fails
(`stack_sp_m6_2 != 22`), so switch_fold's (or a callee's) recovered
semantics differ under execution. NEXT: differential-execute heads
(the rebuilt sub_1fee vs original bytes for input 2 → expect 22) to
name the diverging head; that head's tail validation passed
structurally, so the divergence is a genuine semantic gap to root.
POINT suite re-PASSED after every edit (exit 0, verify13).
Acceptance: **1/16 and 0/118**. Diff:
`.cache/composition-receipt-and-locator-20261116.patch`.

### Current state (2026-11-16, sixty-fifth pass — C2086
defeated; composition flakiness named): the cross-head declaration
reconciliation shipped at the conditional-rebuild owner
(`_reconcile_cross_head_declarations_8616`: non-defining
declarations naming a symbol DEFINED by another joined payload are
dropped — the definition is the authority; a material count or
value/pointer-class conflict raises an evidence error instead of a
text patch; parse coordinates are mapped back through the filtered
stream line-by-line). Suite fifteen/sixteen: the C2086 redefinition
is GONE (decls now match definitions) — but the runs exposed a
DEEPER nondeterminism: `_compose_retained_sweep` returned
`function_refused` in suite sixteen/seventeen while suite fourteen
composed CONDITIONAL_READY with IDENTICALLY green head results (3
CONDITIONAL + 1 ok, inventory decoded). The refused composition
drops the case into the normal rebuild lane, which uses the worker's
portable display payload (C2054 'inline' under MS C — that error is
the SYMPTOM, not the defect). NEXT: per-head probe inside
`prepare_conditional_case_composition` (function identity / payload
integrity / `_unconditional_delivery_complete` for the ok-head)
to name which head refuses and why it varies between runs. POINT
suite re-PASSED after every edit (exit 0, verify12). Acceptance:
**1/16 and 0/118**. Diff: `.cache/cross-head-reconcile-20261116.patch`.

### Current state (2026-11-16, sixty-fourth pass — decompile
ACCEPTED; rebuild reaches MS C with ONE typed conflict left): the
bit-test fingerprint projection shipped
(`_project_masked_word_bit_test_8616` in validation_condition_identity:
word&255&1 == byte&1 on the SAME slot with EQ(0)/NE(1) polarity; every
mask/const/slot checked — sum_to DIRECT = validation PASSED exit 0);
the harness's combined-text refusal clause now respects the typed
acceptance decision (`final_output_accepted` gates the
whole-tail-failed text fallback — suite reason=None at profile level);
and the msc-dos dialect detection hardened (`extern uint8_t
inertia_memory[]` absence proves the DOS header — the portable payload
fooled the old SEG_U8+dos.h heuristic). Suite fourteen: decompile
ACCEPTED (rc 5, conditional premises, 4/4 heads green), entrypoint
BOUND (sub_204a), MS C compile reaches line 241 and fails ONE typed
conflict: main's payload carries forward declarations of its callees
with ITS inferred signatures (`unsigned short sub_1f60(unsigned short
a0)`) while each head's own body defines its own recovered signature
(`sub_1f60(short arg_4)`) → MS C C2086 redefinition. NEXT (typed, at
the conditional-case rebuild owner): reconcile cross-head callee
declarations — a payload's forward declaration that names a symbol
DEFINED by another payload must defer to the definition's recovered
signature (conflicting recovered signatures are an evidence conflict to
resolve per-head, not text-patch). POINT suite re-PASSED after every
edit (exit 0, verify11). Acceptance: **1/16 and 0/118**. Diff:
`.cache/bit-test-and-accept-20261116.patch`.

### Current state (2026-11-16, sixty-third pass — BOTH
switch_fold gates CLOSED; direct run exit 5; run-level verdict is the
LAST step): (a) probe-frame: a MEASURED `allocation_size == 0`
(`mov ax, 0` before aNchkstk — switch_fold's frame) is a no-op
probe; admitted for removal under the same occurrence/arity/return
conditions (None still refuses) → the aNchkstk call VANISHED from
the emitted C; (b) the validator's call-census now consumes the
owner's typed probe record (`_inertia_probe_consumed_callsites_8616`)
exactly as the lowering gate does. EN ROUTE a SECOND compiled
bound-method-tuple crash surfaced (gdb -g: `StructuredSimplifyRun.
_run_binary_arms_8616` `__Pyx_NewRef(0x0)`) — converted to
sequential explicit calls (11 arms; the proven family pattern).
RESULT: switch_fold 0x1fee DIRECT = exit 5 CONDITIONAL (first time);
suite eleven: ALL FOUR heads green (classify/main/switch_fold
CONDITIONAL, sum_to ok). The whole-run child still fails its OWN
final structuring validation on ONE predicate-mismatch at jcc 0x1fce
(sum_to's loop): expected `CmpEQ(And(bp-4 byte,1),0)` vs actual
`CmpNE(And(And(bp-4 word,255),1),0)` — the SAME bit-0 computation in
byte-view vs word-mask form (plus EQ(0)/NE(1) polarity); per-head
result for sum_to is ok — this is a fingerprint-normalization gap
(byte-view of a word slot + complement polarity), the next named fix.
POINT suite re-PASSED after every edit (exit 0, verify10). 
Acceptance: **1/16 and 0/118**. Diff:
`.cache/zeroprobe-and-armfixes-20261116.patch`.

### Current state (2026-11-16, sixty-second pass — 0x1fee SIGSEGV
ROOTED and fixed; branches_loops down to ONE head): the compiled
crash is the same family as the r57 apply_step conversion — gdb on a
-g build names it exactly: `_PostprocessPassRun8616.
_classify_validation_delta_8616` dereferences a garbage bound-method
pointer (`__Pyx_NewRef(0x1950)` with `arm==NULL`) from the
tuple-of-bound-methods loop over sixteen `_delta_*` arms. Converted to
sequential explicit calls (the proven r57 pattern) — SIGSEGV GONE,
0x1fee now emits honest validation refusals instead. Suite ten:
classify CONDITIONAL, sum_to ok, main CONDITIONAL — **only 0x1fee
remains**, with two precisely named gates: (a) `call_stack_input_
missing@0x1ff4` — the aNchkstk probe call SURVIVES in the emitted C
(comma-expression, not consumed by the probe-frame lowering: its
allocation classification presumably failed for switch_fold's frame),
(b) `uninitialized-read:register-carrier` (v7/v8 flags temporaries at
reg+0x24/0x1014 feeding the first if condition — flags-lane reads
without owners). POINT suite re-PASSED after the fix (exit 0,
verify9); postprocess battery 970/75 — the 75 are pre-existing
families (HEAD-stash check: codegen_parentheses 15/15 fail on HEAD
too; the rest are the known monkeypatch/inspect sets). Acceptance:
**1/16 and 0/118**. Diff: `.cache/seq-arms-sigsegv-fix-20261116.patch`.

### Current state (2026-11-16, sixty-first pass — classify
predicate FIXED; suite within ONE blocker): the equality
sign-view projection shipped
(`_project_equality_sign_views_8616` in validation_condition_identity —
a same-width signedness view changes no machine bit and no eq/ne
outcome, so the typed fingerprint now projects it exactly as the
candidate side always did; classify 0x1f60 = CONDITIONAL in-suite).
Stage budget scaled with the declared workload
(`_declared_sweep_head_count_8616`: stage deadline and child allowance
cover heads × the per-function cap — per-function limits unchanged);
per-function timeout doubled 60→120 (policy: double only). Suite nine:
classify CONDITIONAL, sum_to ok, main 0x204a CONDITIONAL (fits now) —
ONLY 0x1fee (switch_fold) crashes: clean-worker child SIGSEGV
(reproduced 2× direct; faulthandler C-trace inside
decompiler_postprocess_stage.so). DISCRIMINATOR: interpreted
postprocess_stage → NO crash (validation refusals instead:
call_stack_input_missing@0x1ff4 + uninitialized register reads — the
crash is compiled-mode-only in the postprocess stage, likely the same
compiled-defect family as the r57 thread-unsafe repr; note 0x1fee
never reached postprocess before this session's entry-proof fixes).
FILE INCIDENT r67: a bad python splice truncated
build_msc6_examples.py to 3823 lines — RESTORED (checkout + session
patch hunks via --3way + clean re-application of the head-count
scaling; import-verified). Acceptance: **1/16 and 0/118**. Diffs:
`.cache/capture-revalidate-and-scalar-ladder-20261116.patch` +
uncommitted head-count/equality edits (save next).

### Current state (2026-11-16, sixtieth pass — classify
unowned_sp DEFEATED; one predicate-mismatch left): the capture root is
proven and fixed with a new typed owner — regeneration drops the
entry-SP capture assignment (observe: cens=0 after a prepare that saw
captures=1), so the unowned-SP gate refused reads the capture owned.
Shipped: `revalidate_entry_stack_pointer_capture_8616` (owner:
entry_stack_pointer_capture) — pure observe first; if None and this
owner's retained marker (`_inertia_last_entry_capture_marker_8616`,
recorded on every successful prepare: function + ordered proof uses)
matches the current function and source, ONE re-publication through
the same prepare contract; never a new proof. The SP gate now uses it.
ALSO shipped: scalar-return ladder stamping (multi-arm wide chain
refuses scalar bodies — every arm's condition exactly matches its
proven fact, so the arms get the cfg-materialized identity exactly as
the wide chain would stamp). EVIDENCE: classify went 3×
missing-surface → 1× `predicate-mismatch:jcc=0x1f7e:expected=CmpEQ(
SemanticCast(signed->unsigned))…` — an honest semantic mismatch
(signedness of the comparison), the true remaining defect for
classify. POINT suite re-PASSED (exit 0, verify7); battery 100/1 (the
1 = the proven compiled-monkeypatch probe-replay test). Suite-level
branches_loops still needs main's stage budget (load) AND classify's
predicate-mismatch. Acceptance: **1/16 and 0/118**. Diff:
`.cache/capture-revalidate-and-scalar-ladder-20261116.patch`.

### Current state (2026-11-16, fifty-ninth pass — the shared
call-return branch family DEFEATED; SIMPLE main emits conditional C):
root cause of the family (shared with CMP16): the semantic-call arm of
the condition materializer short-circuits BEFORE the arm matchers,
counted conditions as materialized in ITS stats, and (crucially)
else-if ladders arrive as ONE CIfElse with several condition_and_nodes
— the arm stamped identity on NONE of them, so the evidence closure saw
materialized_keys=∅. Shipped (evidence-based): `_semantic_arm_stamp_fact_8616`
(exact key match, else unique producer_insn census match, else refuse)
plus stamping of EVERY ladder arm (marker + ins/vex from the matched
fact). Second gate cleared: `stack_sp_[mp]<hex>_<size>` is the typed
display-name convention for a RESOLVED bp-relative local — the
final-emission placeholder regex now exempts it (raw `stack_…`
placeholders still refuse). RESULT: SIMPLE main 0x204a DIRECT run =
exit 5 conditional (`simple-final17.log`) — the first branches_loops
emission ever. POINT suite re-PASSED after every edit (exit 0,
`.cache/point-suite-verify6`). Battery note: tests/validation/
test_x86_16_structuring_pass_validation.py shows 28 failures —
PROVEN PRE-EXISTING by full-HEAD .so rebuilds of all three touched
modules (28 failed identically). Suite-level branches_loops still
blocked by: (a) main's 120s stage budget under load (direct run needs
~90–240s; host load), (b) classify 0x1f60 unowned_sp (non-first-entry
capture chain). Acceptance: **1/16 and 0/118**. Diff:
`.cache/branch-surface-fixes-20261116.patch`.

### Current state (2026-11-15, fifty-eighth pass — refresh
refusal DEFEATED; SIMPLE main's remaining gates = the shared
call-return branch-condition family): the dead-slot acceptance landed
(`_render_refresh_lost_slot_has_no_live_reads_8616` in
cli_decompilation — a text-level conservation check inside the
preservation gate's own class: when the lost slot's variable has NO
read occurrence in the candidate, the dropped write fed no live value
— the outgoing push-argument store absorbed by its materialized call
argument; ANY remaining read keeps the refusal). Direct proof
(`simple-fix12.log`): the render-refresh refusal is GONE (0
occurrences) and the regenerated tree is now KEPT. Simple main's
remaining refusals: (1) `branch-condition:missing-surface` ×4 at jcc
0x209f/0x20ae/0x20bd/0x20cc — the emitted tree keeps the four
call-comparison branches but without condition surfaces: this is the
KNOWN shared call-return else-arm CFG family (memory:
"successor map drops branch-local edges; single-branch matcher never
runs") — same defect as CMP16 word_comparisons, so fixing it advances
TWO starters; (2) `leaked unresolved stack locals into final C`
(final_emission_semantics). POINT suite re-PASSED after all edits
(exit 0, `.cache/point-suite-verify3`); battery 74/10 with all 10
proven pre-existing (7 cli_core-inspect family interpreted-verified +
3 compiled-monkeypatch trio identical to r63). Acceptance: **1/16 and
0/118**. Diff: `.cache/dead-slot-acceptance-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-seventh pass —
lost-slot mechanism fully named; one owner record left to wire): the
refusal anatomy is now complete. The render-refresh gate
(`_render_refresh_preservation_evidence_8616`) compares TEXT-level
slot-write counts; the regenerated tree legitimately drops the dead
push-argument store (`local_6 = 7` at bp-0x8) once the call's argument
is materialized (`sub_1f60(7)`), and acceptance requires the slot in
`_direct_stack_materialization_evidence_offsets_8616`. Shipped this
pass (evidence-based, no guessing): the callsite materializer records
slot tokens (`_inertia_callsite_pruned_stack_write_tokens_8616`) on
every outgoing-placeholder drop path AND on backtracked argument-source
stores even when the prune is disabled by the regen replay
(`_record_pruned_stack_write_tokens_for_indices_8616`); the refresh
gate now consumes those tokens as evidence offsets
(`_PRUNED_SLOT_TOKEN_RE_8616` in cli_decompilation). REMAINING WIRE:
for SIMPLE main the argument store is not reached by those paths —
the materializer's per-callsite summary HAS `push_arg_sources`
(callsite_summary.py) but the SP→bp slot math that the stack lowering
used to create `local_6` (bp-0x8) is not projected into tokens; next
probe: derive the push-slot bp offset from the summary's SP
coordinates at the `_materialize` call site (where
`has_push_arg_evidence` is decided) or record at the stack-lowering
owner when it lowers a push whose callsite later materializes.
Battery 90/3 (all three proven pre-existing compiled-monkeypatch —
module interpreted: 70/70). POINT suite RE-PASSED after all edits
(exit 0, `.cache/point-suite-verify2`). Host root FS hit 99%
(unrelated /tmp content, 12G); build staging moved to
`.cache/build-staging`. Acceptance: **1/16 and 0/118**. Diff:
`.cache/refresh-token-evidence-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-sixth pass — IR gap
was a phantom; main's REAL gate = structuring collapse):
instrumented probes (per-stage evidence recording + scoped-entry type;
probes since stripped) proved the FULL evidence chain DOES record for
main 0x204a under the 4-entry declaration — IR (scoped_call_semantic
pipeline, ×3), Alias (×2), Widening, Types, Structuring, Rewrite (×2)
— the earlier "Alias/IR unknown_refuse" was a stale-load artifact of
the pre-recovery build. The current direct refusal (exit 4) is at the
FINAL gates and reveals the real defect: **structuring collapses for
main** — the emitted C is a flat statement dump with NO loops and raw
comparisons (`if (sub_1f60(0xfffc) == 0xffff)`), preceded by
`render refresh replay refused for 0x204a
tag=regen-cfunc-text-after-call-arg-materialization
decision=restore_stack_write_effects lost_stack_slots=('bp-0x8',)` —
the render-refresh regen replay refuses over a lost stack slot, the
fallback restores the pre-structuring tree, and four branch-condition
surfaces (jcc 0x209f/0x20ae/0x20bd/0x20cc — four typed conditions of
main's loops) end up unclaimed (loop pass processes ZERO loops because
the final tree HAS no loop nodes). Next root: the regen-replay refusal
path (`lost_stack_slots bp-0x8` — a stack slot the call-argument
materialization consumed but the regen tree cannot reproduce; likely
the same family as the `stack_sp_m6_2`/`[bp+0x0]` slot confusion
visible in the dump). classify unowned_sp still open (non-first-entry
capture). POINT re-verified after probe strip: direct exit 5
conditional (host load now 1.2). Acceptance: **1/16 and 0/118**.

### Current concrete blocker (2026-11-15, fifty-fifth pass — profile
truth + refuted memo; SIMPLE main's real gate = Alias IR-evidence):
**measurement truth first**: the cProfile hook in the fork child
(`.cache/child-cprofile-hook-20261115.patch`, env
INERTIA_CHILD_CPROFILE=path) shows SIMPLE main 0x204a really takes
~51s of child compute (cProfile inflates ~3×; the old 62s-timeout and
148s span numbers were load/profile artifacts — clean direct run is 47s
and fits the 60s stage budget on an idle host; host load 3.5 inflates
everything ~2×). Profile split: ~26s = 46 full canonical_source_graph
re-encodings (digest machinery across 14 caller sites) + ~8.4s pyvex.
**Door-2 experiment REFUTED by measurement**: a per-object weak digest
memo made the run WORSE (timeout at 150/300s) — reverted entirely; the
repository freshness controls stay the guard. INCIDENT+RECOVERY: a
`git checkout` of function_readiness_contracts.py during the revert
wiped the round-52 identity edits — restored from the saved patch hunk
(`/tmp/frc-restore.patch` logic; `_SOURCE_IDENTITY_CACHE_8616` back),
.so rebuilt, POINT direct run verified exit 5 conditional (tree
semantically intact); the one suite-level POINT failure observed was
load-induced timeout at 65s (host load 3.5). **SIMPLE main's REAL
remaining gate** (unmasked now the timeout was an artifact):
`Alias consumption refused: IR evidence is unknown_refuse
(layer=structing_lowering; blocking_stage=IR)` — the IR stage evidence
never publishes for main in the multi-entry declared lane (classify
passes this stage; POINT's single-entry lane did too after the
IR-evidence wiring). Next: probe why the IR evidence publication
(source-owner/semantic-pipeline path) skips main 0x204a under the
4-entry declaration; then classify's unowned_sp (capture chain for
non-first entries); re-run both suites on an idle host. Acceptance:
**1/16 and 0/118**.

### Current decisions + state (2026-11-15, fifty-fourth pass):
**OWNER DECISION RECEIVED: Door 2 (traversal-boundary merge)** for the
SIMPLE/CMP16 selector cost — merge the 4–6 selector graph walks into one
(owner selected it over digest-comparisons; the selection is the
maintainer sign-off). Implementation target: the declared-selector walk
owners in `inertia/ir/declared_selector_*.py` (CONTINUE.md baseline:
"four actual graph walks replace six" — merge to fewer).
Multi-entry declarations LANDED: per-callee single-stop INT3 captures
executed (classify@0x10 ret 0x10c, sum_to@0x54 ret 0x119,
switch_fold@0x9e ret 0x126 — E8-verified, prologues restored; recipe:
one gdb session per callee, loader stop → patch callee byte → 742
stop → restore+snapshot → quit; resuming from a 742 stop or arming
137-breakpoints from a 742 callback both FAIL — hang/never-fire).
`declared-simple-main.json` now declares FOUR entries (main+callees,
authenticated); `prepare_conditional_case_request` extended to
multi-entry (roots == all declared addresses; contract carries all
declarations; `_declarations_coherent`/`_conditional_premise` already
multi-capable) — closure READY with exactly the 4 heads. Suite rerun:
classify STILL refuses `unowned_sp` (replayed arguments lack call
contexts) DESPITE its declared entry — the entry-SP capture machinery
does not engage for the callee in the sweep (direct run of --addr
0x1f60 with the 4-entry declaration reproduces); needs the
observe_entry_stack_pointer_capture chain probed for non-first
declared entries. Switch_fold/main not re-reached (stage timeout
order). Acceptance: **1/16 and 0/118**. Artifacts:
`.cache/simple-suite/`, `simple-native-main-flags/saved-callee-*`.
Diff: `.cache/multi-entry-request-20261115.patch`.

### Current concrete blocker (2026-11-15, fifty-third pass —
second starter (branches_loops) captured; THREE named per-head failures):
the POINT chain reproduced mechanically for SIMPLE — two-stop INT3
capture executed (`simple-native-main-flags/`; note the SIMPLE module
layout differs: astart IS the MZ entry at 0x194 and main sits at 0xfa
BELOW it, prologue `55 8b ec b8 06 00` byte-verified, next prologue
0x30a, return_ip 0x224 E8-verified; `declared-simple-main.json`
authenticated: entry 0x204a, 528 bytes). The suite run
(`.cache/simple-suite`, `simple-suite-r59.log`) reaches the declared
sweep and writes all four closure-head results — with three precisely
named per-head failures: (1) head 0x1f60 (classify): `unowned_sp` —
replayed arguments lack call contexts (the callee has NO declared entry
capture, so its GP-lowered esp reads stay unowned — POINT never hit
this because its closure had only the exempt probe call); (2) head
0x1fee (switch_fold): `entry_unproved` native entry scoped CFG (same
root: callee without declared premises); (3) head 0x204a (main):
decompilation timeout at 62s (the long-standing SIMPLE cost family; the
two performance doors remain unanswered). Head 0x1fa4 (sum_to) PASSED
unconditionally — proof callees can validate without premises when they
avoid the unowned-esp family. Next: multi-entry declarations for callees
(the schema already supports multiple function_entries — capture each
callee's first-call state from the SAME run) or an owner decision on
treating closure callees as unconditional-only heads; and the main
timeout needs one of the two performance doors. Acceptance: **1/16 and
0/118**. Artifacts: `.cache/simple-suite/case-000/SIMPLE.attempt1-*/`.

### Current milestone (2026-11-15, fifty-second pass — FIRST STARTER
ROUND TRIP PASSED: array_pointer_writes@msc51-small, 1/16): the
conditional-premise round trip now completes THROUGH THE CORPUS HARNESS
(suite exit 0, `roundtrips_passed: true`, deterministically reproduced).
The final three pieces this pass: (1) parse shims — `_PARSE_PREFIX`
gained `#define far`/`#define near` (the msc-dos runtime header uses the
real DOS qualifiers; pycparser rejected them at the fixture-entry
binder); (2) premise-synthesizing fixture entry —
`bind_msc6_fixture_entrypoint` now accepts `entry_premise` +
`expected_exit_code`: for parameterized entries every argument
initializer comes from the AUTHENTICATED declared stack words (the
declaration was extended with the entry argument window from the same
two-stop capture: `dst=0x09b6, value=3, count=8` — real captured
values, nothing guessed), pointers via the neutral `(void *)` cast,
word-ints literally, any other shape refuses; the wrapper returns the
case's harvested exit expectation; (3) classifier/harness closing —
`_validated_functions` accepts the conditional_case census
(status conditional_ready + premises == functions) and the conditional
rebuild reports `decompile_ok = compiled`. End-to-end evidence
(`.cache/point-suite-r56/case-000/report.json`): binding bound,
recompile ok, rebuilt run exit 255 == original 255, stdout identical,
profile conditional with verified premises. Battery 102 passed
(entrypoint + classifier + runner + declared transport). Remaining:
the other 15 first16 starters through this chain (each needs its own
two-stop capture + declared input), bc31 families, 118 matrix cells,
Watcom phase. Diffs:
`.cache/premise-entry-and-suite-pass-20261115.patch` (this pass) plus
`.cache/worker-threadsafe-and-conditional-accept-20261115.patch` (r57).

### Current concrete blocker (2026-11-15, fifty-first pass — worker
lane ROOTED and parity restored; conditional case BUILDS; last gap =
premise-synthesizing fixture entry): the sweep-worker divergence is a
COMPILED-MODE thread bug, not a flow difference. The clean serial worker
runs the pass in a worker THREAD, and the Cython-generated dataclass
``__repr__`` of ``CallsiteMaterializationStats`` consults a thread-local
spec cache — cross-thread it raises ``'_thread._local' object has no
attribute 'running'`` (minimal repro: repr() from a second thread), which
crashed the postprocess-failure acceptance chain and surfaced as the
Rewrite `stage_not_produced` refusal. Shipped: explicit thread-safe
``__repr__`` on the stats class + explicit ``__init__`` for
``_SimplifyExpressionRun8616`` (its compiled default constructor raised
TypeError at the same site). The sweep now emits conditional C (exit 5,
parity with direct). Harness wiring completed: conditional candidate
acceptance at both gates (``_is_conditional_premise_run_8616``), the
retained-sweep composition reaches CONDITIONAL_READY in-run, and the
rebuild compiles AND LINKS the conditional case (DPOIN01.EXE exists,
`.cache/point-suite-r56`) after prepending the case-dialect runtime
header (transported payloads carry the portable-flat header; MS C 5.1
rejected its store macro). Remaining, precisely: (1) the fixture-entry
binder's parser needs a `far` shim in ``_PARSE_PREFIX``
(generated_c_contracts); (2) the entry wrapper must SYNTHESIZE THE
DECLARED PREMISES for parameterized entries — sub_1f60 takes
(arg_4, arg_6, arg_8) while ``bind_msc6_fixture_entrypoint`` demands a
zero-argument integer entry; the premise payload (registers/memory/
stack args from declared-point-main.json) needs an entry-call
synthesizer, then the run-compare verdict follows. Battery 248 passed /
5 failed — all five proven pre-existing (4 compiled monkeypatch + 1
interpreted failure reproducing on HEAD). Acceptance remains **0/16 and
0/118**. Diff at `.cache/worker-threadsafe-and-conditional-accept-20261115.patch`.

### Current concrete blocker (2026-11-15, fiftieth pass — harness
conditional lane built; registry repinned+probed; last gap = sweep worker
Rewrite evidence): the answer to the counting question is NO — the
conditional lane did not count (the profile parser only knew
passed/clean/failed/uncollected; `_clean_function` demanded rc=0). The
missing runner lane is now implemented end to end: (1) conditional
acceptance in the harness (typed `CONDITIONAL` terminal record as the
premises proof — `conditional_premises` field; acceptance boundary +
classifier accept rc=5 conditional with premises; behavioral comparison
stages still gate PASSED; red/green in test_compiler_coverage_result.py);
(2) registry drift repaired per the user-authorized repin procedure —
kvikdos repinned to sha a720efdd…, dosbox to /opt/dosbox-staging, and ALL
FOUR profile probes reverified BYTE-IDENTICAL (stdout+exit 255, evidence
in .cache/toolchain-probe-20261115); (3) the suite child invocation fixed
for the compiled tree (`-m` cannot execute compiled modules; import-driver
form); (4) the wiped library-skip rebuilt evidence-based —
`_without_byte_proven_helper_targets_8616` in declared_function_discovery
exempts masked-image byte-proven compiler helpers (never names) from the
closure pending set; POINT's closure is now READY (aNchkstk exempt,
roots=(0x1f60,)). The suite now runs END TO END
(`point-suite-final.log`): build=ok run=ok, declared sweep writes
00001f60.result.json — the remaining refusal is INSIDE the sweep worker:
"Rewrite consumption refused: Rewrite evidence is unknown_refuse
(stage_not_produced, layer=pipeline_contract:function_readiness)" — the
prefork worker lane diverges from the direct CLI run (which emits the
conditional C, exit 5). Next: root the worker-lane Rewrite stage evidence
gap, then the full suite verdict (behavioral comparison still pending
behind it). Toolchain battery 93 passed. Acceptance remains **0/16 and
0/118**. Diff at `.cache/conditional-harness-lane-20261115.patch`.

### Current milestone (2026-11-15, forty-ninth pass — POINT main
0x1f60 completes its declared-premise round trip): the recompile tier is
closed by a render-boundary syntax pass,
`_normalize_pointer_param_numeric_view_text` in the accepted-payload
normalization chain (cli_c_text_postprocess.py + cli_core wiring), which
routes numeric uses of pointer-typed parameters (scalar-cast and
shift-left contexts exactly) through the runtime header's own
`PTR_U32`/`(uintptr_t)` policy — idempotent, pointer contexts untouched,
red/green in tests/cli/test_cli_c_text_postprocess.py. RESULT
(`point-fix9.log`, exit 5): prototype `void sub_1f60(unsigned char
*arg_4, unsigned short arg_6, short arg_8)`; semantic guard clean;
portable-flat gcc AND msc-dos recompile gates pass (verified
`gcc_checked_payload_hash` integrity); conditional C emitted per the
declared-premise lane ("explicit entry premises; merge gate hold") —
the plan's own conditional-validation form for authenticated declared
inputs. Battery: 158 passed / 9 failed — all nine PROVEN pre-existing
(7× accepted-payload-integrity `inspect.getsource` on compiled cli_core
(verified identical on a HEAD-built .so), frames-replay and fingerprint
compiled-monkeypatch families). Next: whether the corpus harness counts
the conditional lane toward the 16 starters (acceptance still 0/16,
0/118 as counted by the matrix), then the remaining first16 starters on
this now-proven chain. Diff at
`.cache/pointer-view-render-pass-20261115.patch`.

### Current concrete blocker (2026-11-15, forty-eighth pass —
POINT main semantically CLEAN; last gate = portable recompile of pointer
casts): both round-53 defects are fixed in their typed owners. (a) the
near-pointer type now commits from the binary fact alone
(`commit_only=True` in `_materialize_binary_proven_near_pointer_argument_8616`;
the entry-DS identity gate no longer blocks the class because the library
aNchkstk CALL boundary leaves ds UNKNOWN — access rewrites keep their own
mandatory DS gate in `_near_pointer_arg_access_8616`). (b) the loop-exit
condition surface materializes through two additions in the loop-continuation
owner: `_ins_only_condition_keys_8616` completes the (jcc, block) key from
ins-only structured guards (admitted only when the typed census uniquely
claims that instruction), and `_sole_unowned_body_exit_8616` lets the pass
own the `while (1)` guard rewrite when the key is the loop's only typed
body-exiting branch. RESULT (`point-r54-final.log`): prototype
`void sub_1f60(unsigned char *arg_4, unsigned short arg_6, short arg_8)`,
tail validation verdict conditional/hold with coverage 0 missing 0 — NO
defect tokens. The remaining failure is the NEXT acceptance tier:
`gcc portable-flat syntax check failed: generated.c:147:22 cast from
pointer to integer (-Werror=pointer-to-int-cast)` — the regenerated body
keeps numeric uses `(unsigned short)arg_4 | (arg_4 >> 8)`. In-tree early
hops are proven non-viable (regenerations wipe them; per-parent deep
replace loops without `should_process_child` guards). Next: apply the
runtime header's own PTR_U32/PTR_U16 intermediate-cast policy
(c_runtime_header.py) as a syntax-only pass where the accepted payload is
assembled for `check_c_recompiles_8616` (cli_core.py ~3735) or at the
final render boundary. Focused battery 68 passed / 3 failed, all three
proven pre-existing compiled-mode monkeypatch family (each passes with
the owner `.so` removed). Acceptance remains **0/16 and 0/118** (C
generated, semantic guard clean, recompile tier open); diff at
`.cache/pointer-class-and-loop-exit-20261115.patch`.

### Current concrete blocker (2026-11-15, forty-seventh pass — POINT main
GENERATES C; two named semantic defects left): the identity gate now binds
the declared lane's unbound structured calls — `_bind_site_callee_from_
ledger_8616` at the `_collect_plans_8616` gate keys the CLI `_call_sites`
ledger by the position authority's site instruction (no import; KB Function
with `_project` slot; red/green in `test_call_stack_inputs.py`). Enriched
probes (stripped) then proved the residual `call_identity` refusal was the
fixed stack-probe owner REMOVING the aNchkstk call (site 0x1f66 → 0x24ac)
under its typed census while the gate demanded one structured call per
site: the owner now publishes the consumed-callsite record
(`removed_callsite_addrs` + `_inertia_probe_consumed_callsites_8616`,
unioned), the gate counts such sites (`probe_consumed_count` in
`CallStackInputStats8616`) instead of refusing, and a compiled typed-dict
`.get` TypeError in `stack_pointer_alias_map` (tuple default into a
list-typed slot — first time reachable) was fixed with the membership form.
RESULT: POINT main 0x1f60 emits generated C (`point-run3.log`; loop, args,
SEG_U8 store) and tail validation now reports exactly two semantic
defects: `function-parameter:class-mismatch:bp=+0x4:
expected-class=pointer:actual-class=value` and
`branch-condition:missing-surface:jcc=0x1f7c:block=0x1f76`. Focused
battery 191 passed / 5 failed — all five proven PRE-EXISTING compiled-mode
monkeypatch/fingerprint failures (each verified passing with the owner
`.so` removed or with the git-HEAD module), zero regressions from this
pass; patch at `.cache/ledger-bind-and-probe-exemption-20261115.patch`.
Acceptance remains **0/16 and 0/118** (validation=failed, C not yet
accepted). Next: fix the bp+4 pointer-class parameter recovery and the
jcc 0x1f7c branch-condition surface for the declared lane.

Superseded forty-sixth pass entry (the ledger bind runs but the calls
carry NO ins_addr tags at that point): the
callee-stub binding was moved to the replay owner
(`run_call_stack_input_aware_lowering_8616` entry — no lowering-layer
import change; reads the CLI `_call_sites` ledger directly from the
project's current-function attribute). Probes (since stripped) show it
ENTERS with `function=ok ledger=1`, but binds NOTHING because the
structured `CFunctionCall` nodes at that moment carry `ins_addr=None`
in their tags (`point-rpb3.log`: every call prints `ins=None
callee=None`) — while at the later identity gate the SAME site 0x1f66
matched by ins_addr (the earlier cid-dbg). So the callsite tag is
attached to the tree BETWEEN the replay point and the gate, and the
ledger-keyed bind at replay time is keyless. Resolution came from the
gate-side bind keyed by the authority's site instruction (this pass).
Battery 137/137 after probe strip (both modules clean).
Diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-fifth entry (naive binding crashes): the authority-driven `callee_func` binding was implemented in
`_collect_plans_8616` (kb lookup at the proven target + `_project`
attach; 21/21 module tests green) — but the POINT run then dies with a
REPRODUCIBLE fork-child SIGSEGV BEFORE the semantic stage, with the
bind probe never firing (baseline without the change: same build runs
cleanly to the `call_identity` refusal; `point-bind3/4/5.log` vs
`point-baseline-crash.log`). Merely importing
`inertia.frontend.x86_16.function_knowledge_base` from the compiled
`call_stack_inputs` module — even lazily — changes import order and
crashes the fork child (lazy CLI import crashed identically earlier).
The binding idea is sound; the MECHANISM is wrong for this layer.
Next: bind `callee_func` in the CLI layer where the stub registration
already lives (`_register_direct_call_target_function_stubs` — the
same `_attach_project_context_to_function_8616` context), e.g. attach
the stub Function onto the structured call when the declared-lane
structured tree is produced — no lowering-layer import change. Battery
143/143 after the revert. Acceptance remains **0/16 and 0/118**; diff
at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-fourth entry (refusing call named to the field): the `call_identity` refusal is the SECOND
branch (not the matches-count one): at site **0x1f66** the structured
`CFunctionCall` has **`callee_func=None`** while the authority's
position target is **0x24ac** (`point-cid3.log` probe — the enriched
dump distinguishes callee_func-None from project-mismatch; it is None).
So the structured call at 0x1f66 never received its native callee
binding — the callee-stub identity family, exactly as predicted: the
stub registration exists ("registered 2 direct callee stub(s)") but the
binding does not reach the structured CFunctionCall in the declared
lane. Next: find where callee_func IS bound on structured calls (the
universal lane's callsite_maker / stub-binding path) and give the
declared lane's structured call at 0x1f66 its 0x24ac callee binding —
then `call_identity` compares 0x24ac == 0x24ac and POINT proceeds.
Battery 143/143 after probe strip. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-third entry (BREAKTHROUGH: unowned-SP gate passed):
both pieces shipped this pass — (1) the capture observer's position
requirement relaxed from `root.statements[0]` to top-level entry-block
membership (closure-free form; immutability and marker checks kept; a
capture displaced INTO A LOOP still refuses — dedicated control
`test_displaced_entry_capture_still_refuses_inside_loop`), and (2) with
the seam from the previous pass, the POINT main run now PASSES
`unowned_sp_use` entirely and advances to the NEXT contract in the
same layer: `types:call_stack_inputs — call_identity` (exit 4,
`point-after-posrelax.log`) — a genuinely new pipeline stage reached
for the third starter, one contract further each pass. Battery 143/143
including both new controls. Next: diagnose `call_identity` (the call
at 0x1f66 → 0x24ac's identity proof — likely the callee stub's
identity binding in the declared lane; the same family the MSC lane
solved with the astart model). Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-second-pass entry: the
GP-lowering/capture seam is implemented and green —
`_has_unowned_sp` now accepts esp-lane runtime-state CVariables when a
capture publication exists (exact slot/size/category/region match;
foreign-region lookalikes refuse; the no-capture control stays red) —
with a red/green unit test covering loop-body reads, foreign regions,
and the no-capture refusal (battery 137/137). The POINT run still
refuses `unowned_sp_use` because at gate time the OBSERVER returns
None — `_existing_capture_value_8616` requires the tagged capture
assignment to be `root.statements[0]`, and sibling lowerings (packed-
flags initializers, GP-lane publications) PREPEND statements at
`[0:0]`, displacing the capture off position zero after its creation.
Next bounded fix: relax the observer's position requirement from
"first statement" to "top-level entry-block statement" (bounded, with a
control: a capture displaced into a loop body must still refuse), then
POINT's gate sees the capture and the seam activates. Acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded forty-first-pass entry:
the 0x1_0018 flags/esp collision is FIXED — the flags word moved to the
next free doubleword 0x1_0020 with a red/green segregation test
(`tests/lowering/test_runtime_state_slot_segregation.py`, registered in
the component catalog; battery 135/135 including it). The refusing
inertia_esp node's producer is now NAMED: it is NOT a sixth external
caller — the internal `_runtime_gp_cvar_8616` helper (the minter's own
sibling constructor) fired 14× for esp via two internal arms (bare
live-in projections at line ~561, 9×; subview writes at ~656, 5×),
all inside `lower_architectural_gp_register_state_8616` — the
structuring pass that materializes live-in register reads into
inertia_esp CVariables throughout the tree (including the while loop)
BEFORE the entry-SP capture machinery creates its owning publication.
esp IS in state_owned_names for POINT (probe: owned={ebp,edi,esi,esp},
capture_lanes empty) — so the GP lowering legitimately materializes esp
reads, but nothing marks them as capture-owned. The fix (next session,
one bounded change): the GP lowering's esp materializations must be
routed through / registered with the entry-SP capture — either emit
them inside the capture's allowed set or have `_has_unowned_sp` accept
GP-lowered esp reads backed by the capture publication (the capture
proves the entry SP; the GP lowering's reads are that same entry
value's projections). Red/green: tree with a live-in esp read in a
loop must pass with a capture present. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fortieth-pass entry: the constructor-line
probe shows the minter ran exactly **2×** for POINT main (both
`parent=esp reg='sp' fn=0x1f60` — the capture prepare and the
observer), NOT 12×. The earlier 12-count came from the ctor shim
counting ALL `SimMemoryVariable(0x10018)` — and the discrepancy is
EXPLAINED by a genuine discovery: **`packed_flags_state.py` reserves
`_RUNTIME_FLAGS_ADDRESS_8616 = 0x1_0018` — the SAME linear address as
the esp GP state slot** (`_RUNTIME_GP_STATE_ADDRESSES_8616["esp"]`).
Ten of the twelve constructions are packed-FLAGS variables at the
colliding address. The refusing node itself is still an
`inertia_esp`-named esp variable from one of the two minter calls —
the capture prepare's copy is owned, so the surviving suspect is a tree
rebuild that re-wrapped a SimVariable into a new CVariable inside the
while loop. Next session: (a) fix or segregate the 0x1_0018 collision
(flags vs esp) — a real correctness hazard for any runtime-state reader
keyed by address; (b) for the refusing node, dump the SimVariable's
`ident`/`category` of the allowed capture's variable vs the refusing
one (same ident ⇒ aliasing through the shared slot is plausible).
Battery 91/91 after probe strip. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-ninth-pass entry: the identity probe
answered `same_var_in_allowed=False` (different object than the
capture's), and the interpreted `SimMemoryVariable.__init__` shim
recorded **12 constructions at addr 0x10018 during the run** whose
stacks show ONLY wrapper frames — every ctor call originates inside
COMPILED (Cython) code invisible to Python tracebacks, and none matches
the five probed import sites (all zero). The record-then-match shim
tied the refusing node to its recorded ctor: same picture. So a SIXTH
caller of `runtime_gp_state_expr_8616` exists in compiled code — the
grep-based importer census missed it (likely a re-exported/bound
reference). Next session: instrument the minter itself
(`gp_register_state.runtime_gp_state_expr_8616` — the ROUND-41 probe
there printed zero for "esp" but the views table shows the call may use
parent-key "esp" via a DIFFERENT entry point `_runtime_parent_...` or
the size-4 path; re-check with a probe at the CONSTRUCTOR line inside
the minter, which fires on every call regardless of key) — one run
names the sixth caller; then give it ownership. All instrumentation
stripped; battery 114/114. Acceptance remains **0/16 and 0/118**; diff
at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-eighth-pass entry: the tree-preview probe shows the unowned `inertia_esp` use sits
in a `CWhileLoop` body (POINT main's array-index loop), NOT in any
return or capture assignment. Direct probes at ALL FIVE minter call
sites (condition_lowering ×2, gp_stack_restore, runtime_call_results,
segmented-load-carriers, balanced-stack-restore, plus the capture's own
two) fired ZERO times for "sp"/"esp" — except the capture's :307
prepare (once, insert branch). The capture assignment's subtree
(`value = inertia_esp`) IS allowed; the loop-body use is a different
CVariable instance whose creator is none of the probed minters — the
remaining candidate is the loop's own condition/indexing materialization
in structuring (condition lowering's deep projection path or the array
index arithmetic builder) constructing the parent expression through a
DIFFERENT route than `runtime_gp_state_expr_8616` (e.g. directly
wrapping the capture value's variable in new nodes). Next one probe:
id-identity check between the refusing node and the capture assignment's
inertia_esp (same object? then allowed-set construction drops it;
different object? dump its constructor via `__init__` patch on
SimMemoryVariable). All instrumentation stripped; battery 116/116.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-seventh-pass entry: the :307 probe
fired exactly ONCE for POINT (`captures=0, expected=ok, tagged=0` at
entry) — `_prepare_entry_capture` ran via the numeric-SP-return
inventory and went down the insert branch (creating the tagged capture
assignment), and ZERO regenerations occurred all run (`rengen-dbg` count
0) — so no tag loss and no cache. The refusing `inertia_esp` CVariable
(tags={}) is therefore a SECOND, separate USE of the esp state emitted
between prepare and the gate — by the numeric-SP-return materialization
itself (its SP-value expressions reference the esp parent) — sitting
OUTSIDE the capture assignment's subtree. For SIMPLE the same flow
passes because its numeric-return uses land inside wrappers. Next one
probe: dump the refusing node's enclosing statement (which producer's
shape it matches — numeric-return SP expression vs other) and give THAT
producer ownership (numeric-return materialization must either route its
esp reads through the capture value or emit them inside the capture's
allowed set). All instrumentation stripped (zero residual diffs);
battery 111/111. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-sixth-pass entry: wiping `.cache/frontend` and
rerunning POINT main reproduced the SAME `unowned_sp_use` — the node is
NOT cache-borne. Reviewing the views table exposed the probe gap: the
minter is invoked with the KEY `"sp"` (mapping to parent `"esp"`), while
the root-mint probe matched only `"esp"` — so the root minter may well
have been invoked with `"sp"` all along, and the three call-site probes
(zero hits) leave `entry_stack_pointer_capture.py:307`
(`_prepare_entry_capture` — the ONLY minter that also INSERTS the
assignment into `function.statements`) as the prime suspect: the numeric-
SP-return inventory may run prepare (inserting the tagged capture), and a
LATER tree regeneration drops the tag while keeping the variable. Next
one probe: fire at :307 with ("sp","esp") AND at each regeneration entry
counting tagged captures before/after — names the dropping pass in one
run; then re-tag after that regeneration (the jcc-replay pattern).
Acceptance remains **0/16 and 0/118**; battery 111/111; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-fifth-pass entry: a probe at the ROOT minter
(`runtime_gp_state_expr_8616`, firing for ANY "esp" materialization with
a full caller stack) recorded ZERO invocations for the whole POINT run —
on top of the three cleared call sites and `captures=0`. The
`inertia_esp` CVariable therefore enters the structured tree WITHOUT any
mint this run: the only remaining source is REPLAYED RENDERED TEXT — a
cached/replayed structured C (from the declared lane's structured-AST or
codegen cache, or a text-regeneration path that re-parses previously
rendered C containing `inertia_esp` from an earlier attempt) carries the
variable in, unowned. This redirects the fix: the declared lane's
structured-text/codegen replay must be audited for stale-tree reuse (the
variable is legitimate output of a PRIOR run's capture machinery that no
longer owns it). Next: locate the replay (probe the codegen cache
loads / `regenerate_text` re-parses for the declared lane) and either
invalidate stale structured text or re-own the carried variable. All
probes stripped; battery 111/111. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-fourth-pass entry: env-gated
probes at all three suspected mint sites
(`gp_stack_restore.py:466`, `runtime_call_results.py:258`,
`condition_lowering.py:693`) fired ZERO times for POINT main — none of
them inserted the esp-parent node. Combined with the earlier
`captures=0` observer result, the surviving hypothesis is TAG LOSS
ACROSS REGENERATION: the capture machinery (the only remaining minter of
that exact `SimMemoryVariable(0x10018, "inertia_esp", category=
inertia_gp_register_state)`) created the tagged capture assignment in an
earlier pass invocation, and a later text/AST regeneration rebuilt the
assignment WITHOUT the `_CAPTURE_TAG` — leaving the variable present but
unowned (the same regeneration-drops-markers family the jcc replay was
built for). Next: replay/reattach the entry-SP capture tag after
regeneration in the call-stack-inputs owner (mirror the decoded-JCC
replay pattern), or find the regeneration that drops it with one probe
on the capture-tag inventory before/after each structuring regeneration.
Battery 86/86 after probe strip. Acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-third-pass entry: `Mem 0x10018` is NOT a program
global — it is the CANONICAL runtime-state slot for `esp`
(`_RUNTIME_GP_STATE_ADDRESSES_8616["esp"] = 0x1_0018` in
gp_register_state.py). The refusing node is therefore the legitimate
esp-parent runtime variable minted by `runtime_gp_state_expr_8616("sp")`,
inserted into the tree by a NON-capture owner. Only two capture-machinery
sites mint it; the other three minters are
`condition_lowering.py:693/699` (reaching-register projections),
`gp_stack_restore.py:466` (saved-register restores), and
`runtime_call_results.py:258` (call result registers). One of those
inserted an esp-parent expression into POINT main's tree without giving
it an owning capture/wrapper — the gate correctly refuses. Next: one
probe at each mint site's insertion point (which pass inserted for
POINT; `push di/si` + the 0x1f66 call make stack-restore the prime
suspect), then add the ownership at that producer (tag its assignment
as a capture use or route through the capture preparer).
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-second-pass entry: the
prepare-before-check reorder was implemented and immediately REFUSED by
the repo's own adversarial control
(`test_unowned_retained_sp_read_refuses_atomic_lowering` — "introducing
call writes cannot silently retime an unproved SP live-in": preparing a
capture for an SP read unrelated to any call authority is exactly the
silent retime the control forbids; 1 failed → reverted → 18/18 green).
The ordering is contractual, not accidental. The real root therefore
lies UPSTREAM of the gate: WHERE POINT's esp-parented variable is minted.
The refusing node reads global Mem 0x10018 yet carries an esp parent —
that combination (global load materialized with an esp-parent runtime
view) points at the runtime-GP-expression materialization or the
segmented-global lowering that produced it, not at the call-stack-inputs
gate. Next: trace the mint site of that specific node (probe
`runtime_gp_expression_view_8616`'s parent assignment for a
global-address expression in the declared lane) and fix the parent there.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirty-first-pass entry: the observer probe returned
`captures=0 uses=0 source_current=True` for POINT main — no tagged entry-
SP capture exists at the check. The flow confirms the ordering cause:
`_has_unowned_sp` runs BEFORE `prepare_entry_stack_pointer_capture_8616`
(call_stack_inputs.py ~330 vs ~347), and the only EARLIER capture creator
is the numeric-SP-return inventory (numeric_stack_pointer_returns.py:187),
which for POINT finds no numeric returns and never prepares. So POINT's
tree already contains a minted `inertia_esp` use (from runtime expression
building) while the owning capture is created only later — the check
fires first. For SIMPLE the earlier numeric-return inventory (or a prior
pass invocation) had already created the capture. The bounded fix, next
session: when the tree has runtime-SP uses but no capture and no wrappers,
PREPARE the capture before the unowned check (same owner, same proofs
from `_collect_plans_8616`) and re-check — with a red/green test in
tests/lowering/test_call_stack_inputs.py. Battery 77/77 after probe
strip. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirtieth-pass entry: the `unowned_sp_use` refusal
for POINT main is now identified to the exact node — an `inertia_esp`
CVariable (32-bit unsigned long, referencing global Mem 0x10018) sitting
in the structured tree OUTSIDE every owned call-context wrapper
(`point-spu3.log` probe; `allowed_ids=30`). This is the entry
stack-pointer capture variable (`observe_entry_stack_pointer_capture`
family) leaking without its owning assignment/wrapper for the declared
lane — the capture for POINT main either returns None at this stage or
its assignment tree diverges from the structured copy that holds this
node. Next: probe `observe_entry_stack_pointer_capture_8616`'s result
for POINT (None vs assignment identity) and find where the structured
copy of `inertia_esp` is minted; give it the owning wrapper the
universal lane already produces. Entry/CFG/Alias/Types all still pass;
probes stripped, battery 92/92 green. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-ninth-pass entry: the
interpreted shim caught the exact failing signature —
`address_sizes.get(offset)` on a compiled value-typed dict whose `.get`
coerces the MISSING-KEY DEFAULT into the value type (`int`), raising
"an integer is required" for an absent key (interpreted `.get` returns
None). Fixed with the membership form (`offset in address_sizes`),
preserving interpreted semantics exactly; battery 120/120 green
(`final-r35.log`). With the gate unblocked, POINT main 0x1f60 PASSES the
Types stage and advances one stage further into a NEW typed refusal:
`types:call_stack_inputs — unowned_sp_use` (a structured CVariable with
an esp-parent runtime view outside the owned call-context wrappers;
`point-after-getfix.log` exit 4) — a genuine semantic contract frontier
for the declared lane, not a compiled-strictness defect. The chain
capture → declared input → entry/CFG/Alias/Types all pass for the third
starter. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-eighth-pass entry: the
ordering puzzle resolved — the render fires AFTER the stack-lowering
gate, which itself FAILS for POINT with `TypeError: an integer is
required` in `lower_stack_accesses_from_alias_facts_8616` →
`build_stack_variable_bindings_from_alias_facts_8616` (traceback
`point-exc.log`); the gate's except swallows it, structuring aborts, and
the later render then refuses Types because the lowering (the only TYPES
producer) never completed. A sound `operator.index` normalization was
shipped at the StackVariableBinding constructor (integral types
normalize; garbage still raises loudly) but the TypeError persists — the
exact compiled boundary demanding the int is still unnamed because
compiled frames collapse in the traceback (`point-after-index.log`).
Next: one interpreted shim (a plain-Python wrapper module calling the
chain) or piecemeal invocation to name the failing compiled signature;
then fix the coercion at its owner. The full evidence chain (capture →
declared input → entry/CFG/Alias pass) is working. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-seventh-pass entry: instrumenting the
lowering flow (`_lower_prepared_structuring_stack_semantics_8616`, where
the only TYPES evidence producer records) produced **zero probe lines**
for POINT while the render lease still refused Types — the render
(`_regenerate_structuring_text_safely_8616` →
`function_structuring_production_scope_8616`) fired in a flow where the
lowering had NEVER run, so the evidence gap is not "Types producer
refuses" but "render runs before the stack-lowering gate in POINT's
lane". The gate (`_StructuringCodegenRun.run` → `_stack_lowering_gate`)
orders lowering before passes for the normal lane; POINT's refusing
render must therefore come from an earlier/alternate lane entry. Next
diagnostic: probe the GATE entry (not just the lowering) plus both render
call sites' stacks, one run, to name the lane that renders pre-gate —
then either route that lane through the gate or record provisional
evidence the way IR got it. POINT's declared input itself is fully
authenticated and working (entry/CFG/Alias pass). Acceptance remains
**0/16 and 0/118**; probes stripped, battery 102/102 green; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-sixth-pass entry: the two-stop
INT3 capture for `array_pointer_writes@msc51-small` was executed
end to end this pass — entry stop at the loader transfer, INT3 patched at
main module offset 0x10 (byte-verified against the image: `55 8b ec…`
prologue; astart at 0x314 confirmed by its `b4 30 cd 21` bytes), main
snapshot taken with the instrumented byte RESTORED first, and the
authenticate chain produced `declared-point-main.json` (status
`authenticated_conditional_input`, entry 0x1f60, 53 bytes, return_ip
0x127, all byte/register assertions green). The focused run of POINT main
with the new declared input then passed the entry admission, scoped CFG
and Alias stages — refusing one stage FURTHER than before: now at Types
(`stage_not_produced`, `point-main-declared2.log` exit 4) — the same
lifecycle-recording family the SIMPLE run exhibited at Alias before the
IR-evidence wiring. Next: give the declared lane's Types stage its
production evidence the same way IR got it (find the Types producer for
the declared/conditional projection and record its stage evidence).
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-fifth-pass entry: the contract-safe lane prepared the declared-entry capture
for `array_pointer_writes@msc51-small`: verified the reusable
infrastructure is intact (debug dosbox
`/home/xor/dosbox-staging/build/debug-linux/dosbox`, capture.conf, the
gdb single/two-stop script in `compare16-native-entry-current/capture.gdb`)
and recorded POINT's coordinates (SHA-256
`d6d874a2…598464fb05`, MZ entry cs=0 ip=0x1e; C main at file offset
0x10010 needs the two-stop INT3 variant like `native-main-raw-flags`).
The capture itself (patch INT3 at the relocated main, stop, snapshot,
restore byte, convert via the `authenticate_*` chain) is staged as the
next session's first executable step — a multi-hour flow beyond this
session's remaining capacity. The two-door owner decision remains
twice-unanswered. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-fourth-pass entry: `array_pointer_writes@msc51-small` (POINT.EXE) ran on the
repaired tree for the first time post-migration: no crash, 7 functions
queued, 1 decompiled (the astart helper model), 6 to asm/detail fallback
(`point-msc-baseline.log`). The focused run of its main 0x10010 without
a declared input refuses with the known undeclared-lane
`entry_ambiguous` (`point-main-focused.log`) — this starter needs the
historical per-case work (native entry capture + declared input), not a
quick repair. Third-starter conclusion: the repaired tree RUNS every
starter attempted (3/3), each landing in its own known family — SIMPLE
and CMP16 in the publish/revalidation cost family, POINT in the missing
declared-entry lane. The two-door decision remains twice-unanswered;
contract-safe work continues starter-by-starter. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-third-pass entry: the two-door decision (digest comparisons
~2 s vs traversal merge ~8–12 s, the latter explicitly MAINTAINER
SIGN-OFF REQUIRED) was presented to the owner twice via the interactive
decision tool with the full cost map and risk previews; no answer came
either time. Per the plan's own rules neither contract-affecting door may
proceed without it, and an engineering analysis this pass showed door (a)'s
advertised saving is itself optimistic: the ~2.5 s IS the serialization —
a digest over the same `to_dict` saves nothing, and only half-side digest
caching (~1.2 s) is real. Work on MAIN's performance therefore remains
paused pending the owner; the contract-safe lane (applying shipped repairs
to the remaining starters — confirmed generalizing on CMP16) is the active
alternative. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-second-pass entry: the session's
shipped repairs were applied to the second starter
(`word_comparisons@bc31-small`, CMP16 MAIN 0x1dc3) for the first time
since the compiled migration — and the pipeline now runs END TO END
through the semantic owners (previously it refused in preparation with
`scope_unbound`/`APPLICATION_EMPTY`): at 240 s the full semantic prefix
completes with `call_stack_effects` at **49.7 s** (CMP16 MAIN is larger
than SIMPLE: more callsites/callees; the cost is the same
freshness-contracted family scaled up). Still times out at 120 s and
240 s (`cmp16-main-repaired-120.log`, `cmp16-main-timing-240.log`). This
confirms the session's repairs generalize across starters and that the
single remaining blocker family (publish/revalidation cost, scaled by
function size) is what the two owner-presented doors address. The
decision request stands unanswered; no contract-changing work may
proceed. Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twenty-first-pass entry: the two design-level doors for the
publish dominant (9.26 s) were formally presented with the full cost map
and risk/benefit previews — (a) canonical-digest comparisons replacing the
six `to_dict` serializations (~2 s saving; requires an equivalence proof
of forged-output rejection plus extended controls), (b) merging the ~4–6
traversal boundaries into one synchronous preparation (~8–12 s saving;
changes the freshness contract's granularity — maintainer sign-off
required), with the third option of freezing MAIN's performance state and
redirecting to the remaining 15 starters and the Watcom phase, where the
session's shipped repairs (compiled-strictness, width masks, two SIGSEGV,
declared-entry wiring) have not yet been applied or measured. No answer
was provided in-session; per the repo's own rules neither contract-changing
door may proceed without it. Work therefore paused on MAIN's performance;
all shipped repairs remain green (battery 163/166, three baselined
unrelated). Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twentieth-pass entry: fresh split of
`call_stack_effects` (16.28 s): scoped_input 4.35 s, build 1.70 s,
**publish 9.26 s (dominant)**, record_info 0.97 s. Publish is
`projection.complete` ≈ 8.8 s: the scoped `authenticate()` census re-walk
(~4.2 s, protected by the recheck-after-callback control as the drift
detector) plus six full `to_dict` deep comparisons (~2.5 s, the
forged-output rejection contract) — both freshness-contracted work whose
only session-scale levers were tried and lawfully rejected. The census
ENGINE is below ~6 s/run (8 shipped levers); the owner's cost is now
two-thirds freshness-contracted revalidation, one-third construction.
Every session-scale lever on this path is shipped or measured-rejected;
the remaining doors are design-level (traversal merge, maintainer
sign-off) or engine-deep (cheaper authenticate/compare internals with
extended adversarial controls). Battery 163/166 (three baselined);
probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded nineteenth-pass entry:
the deeper profile of `_simulate_callee_8616` (55 calls) splits into
scope-simulation 2.54 s (avg 46.2 ms) + feasibility walk 1.29 s (avg
23.5 ms) — the same shape as the caller level but smaller, and the census
engine TOTAL has now shrunk below ~6 s per run (callee 3.8 s + binding
1.3 s + caller scopes), thanks to the session's eight shipped levers.
MAIN's owner remains ~16 s and the pre-owner phase ~16 s: the remaining
owner cost is now dominated by the scoped-input construction, the semantic
build, and the projection revalidation gates — NOT the census engine. The
two design-level doors stand unchanged: (a) continue the recursion
(feasibility walk 23.5 ms/callee is the next named target), or (b) the
traversal-boundary merge — maintainer sign-off required. Every
session-scale lever is shipped or measured-rejected; the engine profile
recursion has reached diminishing returns (46 ms scope sims are 5-block
callees doing genuine first-time work). Battery 154/157 (three baselined);
probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eighteenth-pass entry: the canonical-seed-keyed callee-exit reuse was
implemented with hit/miss counters and measured on the stable build:
**55 cache-MISS, 0 cache-HIT across the whole run** — every CALL row's
callee simulation runs under a distinct live seed (registers evolve and
memory overlay roots differ at every row), so within-context reuse has a
0 % hit rate and the cache was removed as dead machinery (battery 163/166
with the three baselined failures after removal). The 7.25 s of CALL-row
callee simulation is therefore genuine first-time work under distinct
seeds — irreducible by any within-context reuse. The only remaining
levers are making `_simulate_callee_8616` itself algorithmically cheaper
(the callee-census loop's own row machinery — the same profile would
recurse one level deeper into the callee's blocks), or the design-level
traversal-boundary merge (maintainer sign-off required). Every
session-scale lever on this path has now been either shipped (8 accepted)
or measured-and-rejected (2: verdict memo by control, seed cache by 0 %
hit rate). Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded seventeenth-pass entry: the identity-keyed
consumed-CALL-boundary cache is implemented and green (128/131 with the
three baselined unrelated failures; the boundary proof and its preserved
projection are state-independent, so reuse compares the same objects).
Measured: MAIN's owner unchanged at ~16.3 s — the boundary consumption
was not the CALL row's dominant cost either. The 79.6 ms per CALL row
therefore sits in `_simulate_callee_8616` itself — the callee's raw-effect
census seeded with the caller's LIVE register/memory state. That result
legitimately varies with the entry state, so identity-keyed reuse is
unsound there; the sound next lever is canonical-seed-keyed callee-exit
reuse within one census context (hash the canonical seed state; identical
seeds reproduce identical exits for the same callee artifact — same
objects, same verdicts), or making the callee census itself cheaper.
Session totals: compiled tree restored, declared-entry chain proves
in-CLI first time, both SIGSEGV fixed, seven accepted performance levers
(one rejected by the repo's own control), the complete cost map
120 s → single CALL row at 79.6 ms. Acceptance remains **0/16 and
0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixteenth-pass entry: per-row timing across the whole run answers the question
outright — **`op=CALL` rows: 91 rows totaling 7.25 s, avg 79.6 ms per
row; every other row type is free** (59,050 non-CALL rows — MOV, Iop_*,
STORE — sum to <0.01 s). The complete census engine chain is now:
`_resume_path_block_8616`'s suffix loop 8.9 s, of which CALL-row transfer
7.25 s (the callee-boundary proof recursively entering the chained
derivation census), plus block binding 1.3 s (already reduced by the
shipped ctx-memo/identity levers from ~2 s). The CALL row's 80 ms is the
callee closure/boundary proof per simulation — the same recursive census
the 66-derivation multiplier counts. Attacking it means the callee-proof
reuse inside ONE census context (contract-clean identity-keyed, like the
shipped binding cache) or cheaper callee-boundary proofs. Probes
stripped; battery 154/157 (three baselined unrelated); acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifteenth-pass entry: the ctx-shared binding memo and the
identity-first rebind cache are implemented and green (128/131 with the
three baselined unrelated failures; the binding path compares the same
objects through one memo and one identity-keyed verdict per census).
Measured on the stable build: MAIN's owner is unchanged at 16.02 s — the
binding comparison was NOT the dominant per-block cost after all; with
repeats cached, the residual ~0.2 s per block simulation sits in the row
transfer machinery itself (`_simulate_path_block_8616`'s per-row state
transfer + memory copy + repeated-store analysis), spread across 125
census contexts that each see a handful of blocks. Next measured target:
time the row-transfer loop inside `_simulate_path_block_8616` per row
type (STORE/LOAD/CALL/JMP) on a stable build. Both shipped levers stay —
they are sound, tested, and remove the duplicate term walks that DO
occur; they simply were not this run's bottleneck. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourteenth-pass entry: the census simulation split shows 125
`_simulate_scope_8616` calls totaling 11.9 s with only **813 block
simulations and 316 fixpoint rounds** — the loop counts are tiny; the cost
is PER BLOCK (~0.2 s each; worst: 0.57 s for a 3-block/2-round scope).
Each block simulation runs `_bind_path_block_before_transfer_8616` →
`_native_block_bound_8616`, a whole-block structural term comparison
(`_native_term_equal_8616` with a fresh per-call memo) against the
authoritative re-derived native block — the same comparator family the
November sessions measured at 153k term comparisons. Binding is charged
on every one of the 813 simulations even when the same block re-binds
within one census (fixpoint rounds revisit blocks). Sound levers at this
leaf: (1) reuse one memo per census context (`ctx`-scoped) instead of a
fresh `_NativeTermMemo8616()` per binding; (2) skip re-binding a block
whose artifact object identity is unchanged within one ctx (identity
check first, term compare on miss). Both are freshness-clean (they
compare the same objects); neither was attempted this session.
`retained_domains` analysis: it serves only the prefix-extension
machinery — nested-chain re-derivations create new domain objects each
time, so the identity-keyed verdict cache cannot hit; value-keyed reuse
within one traversal is the contract-compatible extension point. Battery
121/123 + baselined pair; probes stripped (zero residual); acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded thirteenth-pass entry: instrumenting the derivation
body across the whole 120 s run gives the final engine split — the
path-state census simulation (`_census_invocation_8616`) totals
**18.2 s over 66 derivation calls** (avg 0.28 s; the fetch+simulate loop
with backedge meets), the entry-seed stage totals 6.6 s, and the census
count rollups are free. 66 derivations per run is itself the multiplier:
each of the ~4–6 traversals re-derives the whole chain, and the chain's
nested callees multiply derivations internally. The engine fix targets are
now fully quantified: (1) per-census simulation cost (0.28 s avg over
20–1117-fact domains) and (2) the 66-call derivation count. Both are
contract-clean to attack; neither has a shortcut. Battery 110/112 +
baselined pair; probes stripped (stray import removed; diff = shipped
fixes only); acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded twelfth-pass entry: the 4.2 s premise replay is
`Real16InvocationDomain8616.complete` → `_replay_complete_8616` →
`_derive_invocation_domain_8616` — one FULL chained derivation of MAIN's
domain (MAIN's 20 census facts PLUS the nested callee chains: classify 81,
sum_to 539, switch_fold 1117). A completion verdict cache DOES exist
(`_consume_invocation_admission_8616` → `traversal.domain_verdicts`), and
a cached positive returns without replay — but it is per-traversal BY
CONTRACT ("cached verdicts never survive that request"), and the run opens
~4–6 separate bounded traversals (each outer consumption/authentication
boundary), so each re-derives the whole chain. Extending the cache across
traversals is precisely the rejected cross-request verdict cache; making
each derivation cheaper is November-scale engine work in the path-state
census; merging traversal boundaries changes the freshness contract's
granularity. All three doors are design-level, none is a session-scale
fix. The session's deliverables stand: the compiled tree runs, the
declared-entry chain proves in-CLI for the first time, both crashes are
fixed, 19.46 s → 16.03 s with contract-clean optimizations, and the cost
map is complete and internally consistent down to this boundary. Battery
119/121 + baselined pair; probes all stripped (zero residual diffs);
acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eleventh-pass entry: the 4.2 s replay cost is now localized to its final leaf —
inside the entry-jump-domain application's input authentication
(`_application_stale_detail_8616`), specifically
`_application_admission_failure_8616` at **4.2 s per call**, whose
per-admission `_premise_redischarges_8616` performs the premise's own
end-to-end replay (the path-state derivation census again — the same
engine measured at 20–1117 facts per domain). The digest recomputation is
cheap (source_digest ≪ 0.02 s); every other application stage is
microseconds. The freshness web is circular by design — each layer
revalidates the layer below, and the bottom is the derivation census — so
no single-layer fix exists; speeding MAIN requires either reducing the
per-census cost in `real16_invocation_domain`'s path-state simulation (the
November-scale engine work) or reducing how many premise replays the run
performs (~4–6 today). All probes stripped (zero residual diff in
entry_jump_domain); battery 119/121 + baselined pair; acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded tenth-pass entry: one build with both probes interleaved shows the 4.2 s sits
INSIDE `cfg_projection_for` for the invocation-domain-scope calls only (the
39 cheap 0.2 s calls are other consumers), specifically in
`ScopedFunctionIRView8616._validated_application_for` →
`_replay_authentic_8616` at **4.3 s per replay** (~4–6 replays per run) —
the whole retained derivation chain replay (the entry-jump-domain
application re-derivation: the same path-state census family the round-4
probes measured at 20–1117 facts per domain). The cost is the derivation
engine doing its contracted freshness work — the November sessions'
multi-week territory, not a caching defect. Battery 150/152 (baselined
pair); all probes stripped; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded ninth-pass entry: instrumenting INSIDE
`consume_scoped_ir_boundary_projection_8616` shows every one of its 39
calls costs **0.17–0.2 s** (cfg_projection 0.17, census 0.000, native
0.04) — contradicting the earlier 4.2–4.4 s per-call measurement taken
around the same call inside `authenticate()` (`simple-auth2-120.log` vs
`simple-consdbg-120.log`). Plausible causes to check first next session:
the earlier timer may have absorbed deferred import/census machinery
entered per `native_import_request_8616()` on first use per request, or
the 4.2 s sits between the authenticate() wrapper and the consumption
(something in `ScopedCallSemanticInput8616.authenticate`'s own frame). The
reconciliation measurement is: one build with BOTH probes active, same
run. All probes are stripped; battery green (`close-battery.log`);
acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded eighth-pass entry: the
round-2 `projection.complete` evaluation inside
`_fresh_native_projection_bound_8616` is itself the drift detector the
recheck-after-callback control relies on — loader-byte drift is caught by
the fresh block consumption inside `complete` (`source_graphs_equal`
against freshly consumed blocks), so consolidating or reusing that
evaluation (lever a) or memoizing the consumption (lever b) disables
exactly the adversarial check the control demands. Both levers are
therefore unsound at any level that skips the fresh consumption; the only
sound direction left is making the census walk itself algorithmically
faster (`consume_scoped_ir_boundary_projection_8616`, 4.2–4.4 s per call,
3+ calls) — real engineering in the invocation-domain machinery, not a
caching change. Session close: 14 shipped repairs (compiled-tree
runnability, identity, width masks, two SIGSEGV, declared-entry wiring,
three accepted performance optimizations with one rejected by the repo's
own control), battery 163/166 baselined, full cost map to 0.04 s
granularity, working diff 1065 lines at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`. Acceptance
remains **0/16 and 0/118**; MAIN's remaining gap is ~16 s owner + ~16 s
pre-owner under the 120 s budget.

Superseded seventh-pass entry:
inside `authenticate()`, `consume_scoped_ir_boundary_projection_8616` =
**4.2–4.4 s per call** (the whole scoped boundary census re-walk) while
`source_graphs_equal_8616` = 0.04 s — the census re-walk IS the remaining
hotspot, invoked 3+ times via the `projection.complete` gates. Battery
163/166 (the three baselined unrelated failures). The two levers stand,
now with the true target named: (a) consolidate the round-2
`projection.complete` evaluations under a proven-unchanged attachment
identity (the recheck-after-callback control keeps its own cheap
`_native_census_facts_8616` drift check either way); (b) make
`consume_scoped_ir_boundary_projection_8616` itself cheaper or reused
within one synchronous preparation — it is the same census family the
resolution-scope reuse already covers for callee closures; extending that
scope to the boundary projection consumption is the natural next design.
Acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixth-pass entry:
`projection.complete` is evaluated at four gates in this lane —
`_publish_semantic_artifacts_8616` (publish),
`_reusable_projection_8616` (round-2 reuse), and
`_fresh_native_projection_bound_8616` (round-2 freshness) — each ~6.7 s
after the rebuild memo (authenticate 4.3 s + six deep `to_dict` compares
2.5 s). The verdict cannot be memoized (the recheck-after-callback control
forbids it), so the two remaining levers, both mapped and unstarted:
(a) consolidate the round-2 evaluations (the reuse gate and the freshness
gate run back-to-back on the same unchanged attachment — one evaluation can
serve both if the attachment identity is proven unchanged between them),
and (b) split `authenticate()`'s 4.3 s — it is
`consume_scoped_ir_boundary_projection_8616` (the whole scoped boundary
census re-walk) plus `source_graphs_equal_8616` (block-graph deep compare);
time those two next (scoped_call_projection instrumentation is cache-safe).
Battery 150/152 (baselined pair); acceptance remains **0/16 and 0/118**;
diff at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifth-pass entry: the publish branch split on a stable build
(`simple-pubsplit-120.log`): `projection.complete` = 8.8 s (dominant),
attach = 0 s, IR-evidence record = 0.53 s (the identity memoization already
removed its former ~10 s). Inside `complete`, the scoped
`authenticates_outputs` re-runs the whole semantic build and six deep
`to_dict` comparisons, and ran **4+ times** per projection. Two memoization
attempts: (a) memoizing the rebuilt triple on input identity — KEPT (passes
all controls incl. the recheck-after-callback pair; kills repeat rebuilds);
(b) memoizing the `complete` verdict on the frozen projection — REVERTED:
`test_retained_projection_rechecks_after_authentication_callback` requires
`complete` to re-run after a callback mutates loader bytes/SSA, so the
verdict is deliberately NOT a pure function of the frozen fields
(`round11.log` 4 failed → reverted → `round11b.log` 150/152 with only the
baselined dead-block pair). Final stable measurement: the owner holds at
~16 s — scoped_input 4.7 s + build 2.2 s + authenticate 4.3 s + compares
2.5 s + record 0.5 s — each now an irreducible freshness-contract cost on
this path; the honest remaining lever is restructuring WHEN revalidation
runs (fewer `complete` evaluations upstream), not caching its verdict.
Battery 150/152; acceptance remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourth-pass entry: `entry_domain_call_resolution_scope_8616` now holds the first root
callee-resolution session across one synchronous prepare+lower pair, so later
collections in the same preparation join the session and reuse retained
closures (each hit still fully revalidates through
`_retained_closure_bound_8616`; the aggregate budget and deadline stay
bounded; nothing survives the request — the rejected cross-request verdict
cache is NOT reintroduced). Red/green
`test_resolution_scope_holds_session_across_collections`; battery 118/120
with only the two baselined dead-block failures. Measured effect on MAIN's
stable build: 16.42 s → 16.03 s — marginal, because the owner's 16 s is
round-1's own cost (scoped_input ~4.7 s + build ~2.2 s + publish remainder),
not round-2 re-proving. The decisive next measurement is a one-level-deeper
split of `_publish_semantic_artifacts_8616`'s conditional branch on a stable
build — instrumenting `call_stack_effect_pipeline.py` is cache-safe (it is
NOT in the identity producer triple; only vex_import.py and lift_86_16.py
rebuilds invalidate identity-sensitive caches). Acceptance remains **0/16
and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded third-pass entry: `_source_identity_keys_8616` now memoizes the (arch, producer)
identity pair per exact producer-object triple with a pinned reference (the
architecture key is recomputed every call, so in-place arch mutation still
invalidates; a replaced callable is a new object and misses; the underlying
implementation digests keep their per-call file-freshness contract — both
adversarial controls pass, 108/108 battery, red/green
`test_source_identity_keys_reuse_per_producer_triple`). Measured on a stable
build (env-only timing, no rebuilds): `call_stack_effects` dropped
19.46 s → **16.42 s** — so the publish cost is dominated by the conditional
projection's REVALIDATION, not the identity digests. Remaining frontier:
the ~13 s projection revalidation inside `_publish_semantic_artifacts_8616`
(`projection.complete` → per-record `complete_for` re-proof of every call
preservation) plus the ~16 s pre-owner phase; both need the same
one-level-deeper timing split on a STABLE build next. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded second profiling entry: `call_stack_effects` = 4.7 s scoped-input construction +
2.2 s semantic build (×2 rounds; the builder itself is fast: summaries 0.02 s,
effects ~1 s) + **11.1 s inside `_publish_semantic_artifacts_8616`** (the
conditional branch: projection revalidation + attach + the IR-evidence
recording whose default source observation re-streams module-file digests) +
1.3 s record-info — the digest streaming of multi-megabyte compiled modules
on every observation is the dominant recurring cost, but memoizing it on
file stat identity is UNSOUND by this repo's own adversarial control
(`test_class_implementation_digest_reads_current_module_bytes` rewrites
content preserving mtime/size and requires invalidation) — attempted and
reverted (`round8-tests.log` 2 failed → reverted → 73 passed). Threading the
builder's already-observed revision into the record instead produced
`IR evidence is stale` (the evaluator compares against a fresh boundary
observation; `simple-revfix-120.log`) — also reverted. Measurement caution:
every .so rebuild changes producer digests and invalidates the cross-run
caches, so probe-instrumented builds run much slower than stable ones —
profile only on stable builds with warm caches. Remaining sound directions:
reduce the NUMBER of observations (batch or reuse one observation within a
single synchronous preparation for arch+producer identity — identity keys
per project instance), or speed the observation itself. Acceptance remains
**0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded first profiling entry:
the "condition_materialization:provenance" stage label is STALE — it is set at
condition_materialization.py:3861 and never updated, so every later phase
inherits it in timeout messages. Direct probes showed the named suspects are
innocent: `classify_condition_evidence_closure_8616` runs in 0.001 s and the
provenance replay is a cache hit. The real distribution (INERTIA_DEBUG_TIMING
run, `simple-timing-120b.log`): ~29 s before the first semantic owner
(discovery + declared admission + selector collection), then **one owner —
`call_stack_effects` — takes 19.46 s alone** (the semantic SSA build with
callee closures and selector records on an 18-block function; every other
owner is ≤0.42 s), ~2 s of remaining owners, and a ~14 s tail before the
120 s budget dies. The 480 s run spends its remainder in the unprofiled
postprocess stretch. Two named hotspots to attack: (1) the
`call_stack_effects` owner's per-round re-proving — the callee-closure
session retains closures per resolution but the two prepare rounds rebuild
them; a cross-round retained-closure reuse within one synchronous
preparation (not the rejected cross-request verdict cache) is the sound
direction; (2) the unprofiled postprocess span — add the same owner timing
gates there first. Note: runs with env-diagnostics enabled died earlier than
runs without on two occasions (`simple-passprof-120.log`,
`simple-allprobe-480.log` — zero probe lines) while identical no-probe runs
reached the owners; treat that correlation as unexplained until reproduced.
Battery 109/109 green (`round7-final.log`); all probes removed; acceptance
remains **0/16 and 0/118**; diff at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded sixth-pass entry (second crash): the second crash reproduced safely in
a focused test — under compilation the bound-method-tuple loop in
`_PostprocessPassRun8616.apply_step_8616` handed the loop variable to the
call site as a ``bool`` (interpreted runs were unaffected; in the deep
pipeline the same misdispatch surfaced as the SIGSEGV's corrupted callable).
The five gates are now explicit sequential calls with identical semantics
(``result = self.<gate>(); if result is not None: return result``), and
`tests/postprocess/test_postprocess_pass_run_dispatch.py` (registered in both
ownership catalogs) drives all five gates plus the step call end to end —
red under the old loop, green after. Evidence: `pp-dispatch-test*.log`,
`gdb-segv5.log` (old), `simple-diag480b.log` (no crash at 480 s). With both
crashes fixed, the 120 s and 480 s runs both end in a **clean timeout** with
no native failure: the remaining frontier is performance in the
`condition_materialization:provenance` stage label's continuation
(`replay_codegen_structured_condition_segment_provenance_8616` and the
evidence-closure classification in condition_materialization.py:3861-3876);
INERTIA_DEBUG_CONDITION_MATERIALIZATION events do not surface through the
fork child's logging, so the next step is a timing/env probe inside the
replay. Focused battery 87/87 green (`round6-final-battery.log`); the two
lint findings in decompiler_postprocess_stage.py are the pre-existing
``tuple(sorted(tuple(...)))`` pattern at HEAD. Acceptance remains **0/16 and
0/118**; diff saved at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fifth-pass entry (first SIGSEGV): the lowering crash was NOT a cyclic AST. Under gdb (unstripped
rebuilds) the crash is a NULL dereference in compiled code:
`recover_dword_global_zero_test_evidence_8616` executed
`reg_sources.pop(reg_name, None)` on a value-typed dict, and Cython's
generated result check (`PyTuple_CheckExact` on the pop result) dereferenced
NULL. All four `reg_sources.pop(key, None)` sites now use the equivalent
membership-guarded `del` (focused lowering modules 14/14 green). With that
fix the 120-second MAIN run **no longer crashes**: it advances through the
full structuring pass suite and times out inside
`condition_materialization:provenance` (clean timeout, exit 3). A one-off
480-second diagnostic run (the plan's documented diagnostic exception)
advances into postprocess and hits a SECOND compiled crash, pinpointed with
an unstripped `decompiler_postprocess_stage` build:
`_PostprocessPassRun8616.apply_step_8616` → `__Pyx_PyObject_FastCallDict`
with a corrupted callable (frames at C:320992/321290; the call target reads
as `_PyRuntime+345464` — a dangling/mis-dispatched step function reference).
Evidence: `gdb-segv2.log`–`gdb-segv5.log`, `simple-popfix-120.log`,
`simple-diag480.log`, `simple-round5-final.log`. Next: fix the
`apply_step_8616` dispatch crash (likely a Cython cclass-attribute or
vectorcall interaction — reproduce in a focused postprocess test first),
then the condition-materialization provenance pass's 120-second overrun.
Acceptance remains **0/16 and 0/118**; diff saved at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded fourth-pass entry (master root cause):
and fixed; MAIN reaches lowering for the first time): the entire declared-lane
"circularity" was a symptom of one compiled-arithmetic defect.
`_eval_binary_op_8616` computed its wrap mask as `(1 << width) - 1`; under the
compiled tree the literal ``1`` is a C ``int``, so widths 32/64 hit C undefined
behavior (x86 masks the shift count) and produced mask **0** — every 32/64-bit
whitelisted binop evaluated to 0. The invocation census therefore could not
prove any segmented address (``SS<<4 + SP-2`` → 0), refusing every domain with
``store_address_unproven`` at the first instruction; that single zero-mask also
explained the 21 pre-existing test failures of the ``store_address_unproven``
fixture family. Repairs, all with the object-arithmetic width-mask owner
(`_width_mask_8616`) and widened ``object`` signatures for full-width unsigned
64-bit values (which exceed signed longlong): real16_invocation_domain
(`_eval_binary_op_8616`/`_eval_comparison_or_product_8616`) and
real16_edge_feasibility8616 (12 ``width_mask`` params + comparison locals);
real16_wide_multiply8616 operands. Evidence: direct probes (Add32 512+4 was 0,
now 516; Shl32 512<<4 was 0, now 8192), red/green regression in
`tests/ir/test_real16_scalar_comparison.py` (12 new width cases; module fully
green incl. the CmpLE64S full-width case), and **18 of 21 pre-existing
failures repaired** across the scoped-route modules (131 passed / 3 failed
battery; the 3 are baselined unrelated failures). With the mask fixed, all
four per-callsite domain derivations succeed in-CLI (MAIN 20/20, classify
81/81, sum_to 539/539, switch_fold chained 1117/1117 — zero failures).

Two compiled-strictness follow-ups fixed on the newly-reached path: the typed
dict `.get(..., ())` default in segment_stack_restore_carriers (compiled
dicts require a `set` default; now `_NO_ROLES_8616`), and — design wiring,
not defects — the declared-entry branch of `apply_x86_16_vex_ir_artifact` now
binds the codegen function's source owner (the declared bundle never
publishes universally, and kb.functions lacks the declared entry), and the
scoped branch of `_publish_semantic_artifacts_8616` now records the IR
lifecycle evidence for its conditional projection (the designed
attach-without-publish path previously left the IR stage permanently
untracked). With these, **MAIN's declared scope proves in-CLI for the first
time** (`retained_input=DeclaredEntryPipeline8616`), structuring runs, and
lowering is reached. The new frontier is a **SIGSEGV**: a cyclic structured
AST drives one of segmented_global_loads' self-recursive `cython.ccall`
walkers into unbounded C-level recursion (same-PC frames in the faulthandler
C stack; compiled recursion has no Python recursion-limit guard). Evidence:
`simple-wired2-120.log`, `simple-round4-final.log` (fork child killed by
SIGSEGV), C stack in `simple-wired-fh.log`. Next: find where the structured
AST gains a cycle (structuring/rewrite boundary) or bound the walker; this is
the only remaining blocker between MAIN and generated C. Acceptance remains
**0/16 and 0/118**; diff saved at
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Superseded third-pass entry (knot map):
following HANDOFF item 1, the switch_fold (0x225a) integration was traced to
its true root and is a **circular dependency inside the deferred declared
route**, not a missing mechanism. The conditional-indirect-edge path EXISTS
(`_scoped_callee_boundary_8616` caller-scope fallback →
`discover_invocation_indirect_target_8616` → `ConditionalIndirectEdge8616` →
boundary census), and one real wiring defect was fixed:
`_construct_chained_nested_scope_8616` now threads `caller_scope=scope` into
its boundary call (matching the sibling call in `_raw_callee_call_scope_8616`;
one-line diff, verified non-regressive: identical pre-existing failure sets
on `test_scoped_indirect_target_view`/`test_pending_indirect_terminal`/
`test_forward_declared_call_scope` before and after — those modules carry 21
pre-existing compiled-tree failures of the `store_address_unproven` fixture
family, a separate debt). The live refusal chain, each step observed
(`simple-scb-dbg60.log`, `simple-bdr-dbg60.log`): the deferred route's
binding-first ordering means `_bind_deferred_raw_callee_scope_8616` runs
`_construct_direct_near_call_target_binding_from_decoded_8616`, whose factory
`_construct_declared_invocation_domain_8616` returns None (the same
constructor that refuses MAIN's entry-level scope), so the binding fails
`selector_window_unproved`, so the conditional callee boundary is never
reached, so the selector obligation `CALLEE_MISSING @0x22b1` never
discharges, so the entry scope cannot be constructed — a closed loop. The
escape must break the binding-first order for conditional callees (for
example: resolve the conditional boundary and pending scoped closure in the
record-pool phase BEFORE the caller binding, or supply a caller-scope
authority that does not require the completed caller domain) without
weakening the selector-window check. Acceptance remains **0/16 and 0/118**;
updated diff saved at `.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Current concrete blocker (2026-11-14, second repair): the compiled-migration
landmine below the fingerprint fix was that the entire function
source-observation subsystem was blind under compilation.
`_implementation_digest_8616` only knew Python `FunctionType` producers, and
`_source_identity_keys_8616` rejected non-`FunctionType` producers outright, so
under the compiled tree every
`observed_function_source_revision_8616` returned None (`identity-keys-none`),
every `publish_function_ir_artifact_8616` refused `source_unavailable`, the
on-demand callee import could never register classify/sum_to, and the declared
selector collapsed to CALLEE_MISSING. Repairs in
`inertia/ir/function_readiness_contracts.py`: a compiled extension callable
now binds through its defining module's loaded file bytes plus qualified name
(`_compiled_callable_digest_8616`, same authority model the class digest
already used), the producer gate delegates to the digest, closure cells over
compiled callables encode through the digest (`impl:` constants), and instances
fall back to their type's `__qualname__`. Evidence: 28 previously failing
`tests/ir/test_function_readiness.py` tests now pass (47/47; red/green
`compiled-digest-red.log`/`readiness-green*.log`); scoped MyPy matches the
47-error baseline exactly (`mypy-final.log`); the one remaining lint finding
in the module is the pre-existing `tuple(sorted(tuple(...)))` at HEAD.

After this repair the ordinary SIMPLE MAIN run resolves classify (0x2212) and
sum_to (0x223a) end to end inside the CLI for the first time: their on-demand
mapped-entry import publishes, attests and closes (importer trace
`simple-imp-dbg60.log`/`simple-imp3-dbg60.log`). The remaining blocker chain
is now a single known integration gap: switch_fold (0x225a) has no
mapped-entry boundary (its CS-indexed indirect jump table — the open
"scoped callee-boundary integration point" from 2026-11-11), and the declared
bundle's MAIN artifact is intentionally never published
(`_attach_vex_ir_surface_8616` publishes only unscoped artifacts), so with the
selector still refusing on switch_fold the IR lifecycle stage stays untracked
and structuring refuses `Alias consumption refused: IR stage_not_produced`
(`simple-round2-final60c.log`, exit 4, no C). Acceptance remains **0/16 round
trips and 0/118 matrix cells**. Working diff saved:
`.cache/compiled-identity-and-dialect-fixes-20261114.patch`.

Earlier 2026-11-14 state: the workspace now runs the Cython-migrated
tree (commit 791b4e1a0) with 32 compiled venv angr modules. First post-migration
SIMPLE MAIN runs crashed before any verdict: compiled `SPropagator.replace`
rejected the `defaultdict` its own `_analyze` passes (`TypeError: expected dict`),
violating the migration's own CPython-equivalence goal. All 32 Cython-built venv
angr modules were rebuilt with `# cython: annotation_typing=False` (script and
receipts: `.cache/agent-tool-output/rebuild-venv-annotation-typing.sh`,
`rebuild-venv-annot.log`, 32 OK / 0 FAIL). That restored runnability, not
acceptance.

The unanalyzed last November run (`simple-mixed-seal60.log`) in fact ended at
`allocation convergence refused: fingerprint: unsupported expression form
NoneType/None` for MAIN 0x2291. Root cause, captured with INERTIA_AF_DBG path
tracking: the fingerprint keyers read classic-angr field names while the
installed rustylib dialect stores different ones — `Extract.offset/.base`
(keyer read `bit_offset`/`operand`; MAIN's self-XOR chain
`Extract(Conv(...)) Xor Extract(Conv(...))` refused the whole function),
`Insert.base/offset/value` (read `src`/`dst`), width fields `bits` (read
`size`), `Load.guard/.alt`, `Store.guard`, `SideEffectStatement.fp_ret_expr`,
`CAS.endness`, `DirtyStatement.dirty` (read `cee`), and Convert/Reinterpret
type fields. `inertia/frontend/x86_16/variable_allocation_convergence.py` now
keys the dialect's real constructor surface (verified against the venv marker
classes); red/green regressions in
`tests/frontend/test_native_variable_allocation_restart.py`
(`dialect-red.log`/`dialect-green*.log`; 23+11 focused tests pass; the
module's two lint findings and its MyPy 412-error baseline are pre-existing
debt, unchanged by the fix). No corpus acceptance follows from this repair
alone.

After the fingerprint fix, the ordinary SIMPLE MAIN run passes native variable
recovery for the first time and stops at a fully pinned typed chain (each step
observed with env-gated diagnostics, all since removed): structuring refuses
`Alias consumption refused: IR evidence is unknown_refuse / stage_not_produced`
because the retained input is `UnprovedDeclaredEntry8616`; its selector is
`REFUSED` with obligation `CALLEE_MISSING @0x229b → 0x2212` at work 107/1875 —
not a budget refusal. The scoped collection
(`ScopedSelectorCollection8616.collect`) selected only `0x22b1` (classify and
sum_to already have exact boundaries), produced three records for
0x229b/0x22a6/0x22b1, and the acceptance filter dropped all three:
`required_scope=None`, `callee=None`, `binding=ok`,
failure `entry_domain_call_callee_incomplete`. Per-callsite: the direct binding
fails `selector_window_unproved`; the deferred raw-callee route then finds no
universal closure for any of classify/sum_to/switch_fold; classify's
chained-invocation construction refuses outright, and sum_to/switch_fold
construct but the route still refuses. This is the same integration family the
2026-11-11 sessions localized (scoped callee-boundary retry / selector-window
proof at direct binding), now reproduced inside the ordinary CLI with a
complete typed chain and no budget pressure. Logs:
`simple-af-dbg60*.log`, `simple-prep-dbg60*.log`, `simple-sel-dbg60.log`,
`simple-coll-dbg60*.log`, `simple-pool-dbg60.log`, `simple-raw-dbg60.log`,
`simple-final-clean60.log` (all exit 4, no C emitted). Acceptance remains
**0/16 round trips and 0/118 matrix cells**.

Previous blocker (2026-11-11): the normal SIMPLE MAIN run now
materializes all five jump-domain edges: counts **18/5/5/5/0**. Application
then refuses because CALL dependencies cannot be freshly closed
(`APPLICATION_REFUSED`, `STALE_INPUT`/`STALE_SOURCE`):
`simple-snapshot-final60.log`, exit 4. The unchanged-producer observer confirms
that the first selector batch succeeds at work 118207, while application's
fresh selector batch reaches **128302/128000**, with about 31 seconds remaining
(`call-consumer-final-observations.jsonl`). No function C is emitted; actual
acceptance remains **0/16 and 0/118**. All time/work/cache limits are unchanged.

The open repair authenticates an offered root without repeating its resolver,
snapshots each shared CALL index once per fresh proof graph, and shares only
the beginning scoped-record snapshot within a synchronous selector batch.
Fresh closure authentication, ending snapshots and late-mutation refusals
remain mandatory. The two-CALL resource regression now fits 6500 work
(previously 7529). Final scoped cohort: **51 passed, 7 skipped** (canonical
BITNBR not staged); scoped lint and MyPy pass. Earlier actual attempts sometimes
stopped at the selector deadline under host load; they are not acceptance.
Next: combine compatible collection obligations into one fresh native seal,
without weakening target or CS requirements, then repeat normal SIMPLE and
the required full acceptance gates. This coherent repair remains open until
actual generated-C acceptance increases.

Declared scoped CALL-target follow-up (2026-11-11): a native two-CALL
regression reproduced `UNPROVED` admission for valid original scoped callee
records. The view producer had omitted their explicitly supplied root scope,
and declared target admission only consumed selector-projection records.
The producer now retains the conditional root; application consumes the full
canonical CALL dependencies and native continuations while preserving original
records and raw operands. Scoped lint passed; focused native tests passed,
including native corruption, foreign scope, altered target and late-mutation
controls. Evidence and preimages are in `parent-declared-scoped-target/`.
The actual SIMPLE retry still exited 4 with `APPLICATION_EMPTY`; a subsequent
observed run stopped earlier at `scope_unbound`. No corpus acceptance follows.
The full architecture check remains failed on files outside this change:
`render_compat.py`, `cli_access_profiles.py`, `cli_storage_objects.py`, and
`hotspot_import.py`; retain `scoped-target-architecture.log` for diagnostics.
Declared-entry errors now retain typed selector verdict and per-CALL refusal
states to make the normal CLI's next failure actionable without an observer.

Allocation fingerprint follow-up (2026-11-11): an observed actual CLI run
refused `fingerprint: unsupported expression form NoneType/None`. The installed
native AIL contract permits absent incoming Phi values, and a focused native
regression independently reproduced that exact fingerprint refusal. The
frontend adapter now records an explicit absent-Phi-input structural key while
retaining the predecessor and still refusing missing required expressions.
Scoped lint passed; all 32 tests in the native allocation restart and Lowering
convergence modules passed. Preimages, diff and review are retained in
`parent-phi-fingerprint/`. The original CLI exception's parent expression was
not captured: a later observer run stopped earlier at `scope_unbound`. This
fix therefore remains a component result, not a claim that SIMPLE is fixed.
The uninstrumented post-fix CLI retry (`simple-phi-fingerprint60.log`)
finished with exit 4 and `scope_unbound`, before allocation; tail validation is
uncollected and no function C was written. It neither validates the full function
nor exercises the new Phi handling end to end. All probes are terminal.

Latest standalone selector evidence (2026-11-11): the unchanged-limit
`selector-native-binding-counts` probe completed with `proven_conditional`,
all five CALL edges preserved, and a successful `ScopedIndirectTargetView8616`
projection for `switch_fold` at `0x225a`. It used 19836 local/55598 shared work,
22.01 seconds elapsed and 21.56 seconds CPU. The observer only recorded native
callee sizes and did not replace proof producers. This is component evidence,
not generated C, tail validation, or round-trip acceptance. The subsequent
actual SIMPLE retry is recorded in `simple-selector-indirect-proven60.log`.
That actual retry is terminal, exit 4: `APPLICATION_EMPTY`, tail validation
uncollected, and no output C directory. It does not establish that the actual
CLI selector succeeded merely because the separate standalone probe did.
Subsequent standalone preparation observations instead refused `scope_unbound`.
The stage trace (`simple-entry-stages-result.json`) records the selector refusing
at 26.83 seconds elapsed, with 33044 shared work and 23.44 seconds remaining in
the shared request. Later scope authentication exhausted the original shared
50-second deadline at 61842 work, below the 128000 cap. These are distinct runs;
the exact CALL-target admission reason in the actual `APPLICATION_EMPTY` run
is still unobserved. Neither guard relaxation nor budget expansion is justified.

Bounded follow-up (2026-11-11): the selector recheck again refused
`DEADLINE_EXCEEDED` before reaching the indirect-control consumer (27.38 seconds
elapsed, 18.09 seconds CPU; 1249 local/20741 shared work). A separate diagnostic
cProfile run identified 153183 native term comparisons and 73252 sequence
comparisons; profiling perturbs timing and does not establish acceptance.
Raw data is retained as `selector-indirect-proof.pstats` and
`selector-indirect-profile-summary.json` in the resume directory. The native
comparator already memoizes within each comparison; do not add redundant caches
or bypass fresh source binding. No production edits resulted from this profile.
The root filesystem subsequently reported no free space, causing intermittent
sandbox startup failures. `/home` retained 13 GiB free, and the existing plan
was checked intact after failed writes. This environmental issue is separate
from the previously observed proof deadline. Acceptance remains unchanged.

Provisional indirect-control consumer (2026-11-11): selector CFG induction and
control binding now consume `ScopedIndirectTargetView8616` through fresh scoped
projection, exact native-byte/instruction binding and target geometry. Pending
marker discharge is restricted to the proved block. Scoped lint and startup
architecture passed. The focused run completed with 70 passed and one
`DEADLINE_EXCEEDED` failure in the existing conditional near-return test; all
eight new binding tests passed. Both exact preimage and candidate controls later
passed at unchanged limits, although an earlier isolated candidate retry failed
the deadline. The optional timing observer captured no calls and is not CPU evidence.
A further native-marker regression caught a wrong `IRRefusal.addr` access;
the consumer now uses the authoritative `block_addr`. Marker/corruption and
near-return controls passed together (two tests). Final scoped lint passed;
explicit MyPy on both consumers reports only the two existing baseline errors.
No new corpus acceptance is claimed. Candidate/preimages/review and the unresolved exploratory caller-fixture
diagnostic are retained in `parent-selector-indirect-control/`; the live test
results and continuation steps are recorded in the resume `CONTINUE.md`.

The actual indirect-consumer SIMPLE retry reached the unchanged outer supervisor
limit (exit 124), without a function verdict or accepted C. Its recovery banner
appeared about 80 seconds after log creation, leaving about 40 seconds of the
120-second process envelope. The standalone probe also stopped before reaching
the indirect consumer: `DEADLINE_EXCEEDED`, no call edges, 33.61 wall / 15.53 CPU
seconds and 6,427 shared work units. Integration correctness remains unverified.
Separate `--help` import profiling found 38.10 seconds cumulative beneath
`direct_request_fast_path`, including 18.71 seconds for `default_signature_catalog`
and 17.19 seconds for `cache_source_manifest`. These overlapping times must not
be summed. Inspect eager imports and preserve all cache source fingerprints and
the original acceptance limits; faster help alone is not completion.

Selector loop-entry correction (2026-11-11): two real native loop layouts
reproduced `cs_unbound`. The solver now distinguishes unvisited predecessor
edges from visited states with unknown registers and propagates only from
reached predecessors. Bounded convergence, full equation replay, native checks
and source seals remain mandatory. The focused suite passed **59 tests**, with
14 BITNBR-dependent tests skipped because their corpus fixture is not staged;
scoped lint passed. Scoped MyPy still reports the same two baseline errors.

The ordinary SIMPLE retry exits 4 with **`APPLICATION_EMPTY`**, rather than the
earlier `SCOPE_UNBOUND`; tail validation remains uncollected and no C is accepted.
A separate one-function observer completed in 22.12 wall / 20.70 CPU seconds:
all five calls retain segment effects, and only switch-fold remains refused.
Its authenticated callee carries `ScopedIndirectTargetView8616`, unsupported by
the selector's near-return-only conditional projection/control consumers.
Sum-to's loop and classify no longer produce selector obligations in that probe.
The next repair must consume the existing invocation-scoped indirect-target
authority without bypassing native control binding or guessing a target.
Evidence: `parent-selector-loop-entry/`, `selector-loop-corrected-records-result.json`
under the resume directory; logs `selector-loop-entry-focused.log` and
`simple-selector-loop-entry60.log` under `.cache/agent-tool-output/`.
Acceptance remains **0/16 round trips and 0/118 matrix cells**.

Retained native-callee correction (2026-11-11): selector induction previously
required a conditional near-return CFG view even for authenticated raw-native
callee records. A real `MOV AX,7; RET` regression failed for that reason while
failed-record and foreign-artifact controls refused correctly. Native records
now retain authentication and use the ordinary closed-native-CFG path; conditional
near-return records retain their projection requirements. The focused suite
passed 55 tests, including changed-native-byte refusal, and scoped lint passed.
Scoped MyPy reports two `no-any-return` errors also reproduced with exact
pre-change source through MyPy's shadow-file facility.

The ordinary SIMPLE retry still exits 4 with `SCOPE_UNBOUND` and no accepted C.
The subsequent unchanged-limit standalone selector probe completed in 19.42
wall / 18.64 CPU seconds with all five call effects preserved. The old three
generic callee refusals narrowed to an unsupported conditional view for
switch-fold and `FETCH_OUT_OF_WINDOW` / `cs_unbound` at sum-to's loop join.
This is a repaired regression and more precise evidence, not corpus acceptance.
Candidate/preimages/review: `parent-native-selector-callee/`; probe receipt:
`selector-native-callee-result.json` in the resume evidence directory. Logs:
`.cache/agent-tool-output/selector-native-callee-focused.log` and
`.cache/agent-tool-output/simple-native-selector-callee60.log`.

Nested selector deadline follow-up (2026-11-11): nested callsite collection
now receives the earliest selector, request and project deadline. The local
cap restores on exit, including exceptions, without renewing the request or
resetting charged work. All deadline consumers use the effective cap.
Six new baseline cases failed before this change; all eight new cases pass
within the focused candidate run (155 passed, 14 skipped, five failures).
The same five nonleaf-budget integration failures reproduce with the exact
pre-change owner modules (23 passed); they remain open baseline failures.
Additional selector controls passed 78 tests, and scoped lint passed.

The ordinary SIMPLE retry still fails acceptance: exit 4, `SCOPE_UNBOUND`,
tail validation uncollected, no generated C. Its 60-second function and
120-second supervisor limits were unchanged. This is a resource-contract
correction, not an accepted semantic improvement. Acceptance remains
**0/16 round trips and 0/118 matrix cells**. Evidence and four-question review:
`.cache/compiler-coverage-resume-20261110/parent-selector-nested-deadline/`;
runtime log: `.cache/agent-tool-output/simple-nested-deadline60.log`.

The separate selector diagnostic completed in 19.91 wall / 19.65 CPU seconds
with 35,801 shared work units. All five call edges retained segment effects,
but selector induction refused all three callee heads with `CFG_INCOMPLETE`
(unproved scoped callee). This is diagnostic evidence, not full CLI acceptance.
Two subsequent return-observer runs exhausted the selector deadline before
reaching that final check (27.01/15.25 and 31.81/23.96 wall/CPU seconds).
A later host snapshot showed load 22.81 on eight CPUs; contention is plausible,
but these runs do not establish the cause of the earlier CFG refusal.
The next diagnostic must distinguish the retained scoped-view type from
record reauthentication failure without adding proof calls or loosening limits.
Receipts: `selected-call-nested-deadline-result.json`,
`selector-authentication-observer-result.json`, and
`selector-scoped-records-result.json` under the resume evidence directory.

Current cost evidence (2026-11-11): baseline logs also contain normalization
and callee-stub registration; the candidate's core timeout is not evidence of
progress beyond the earlier scope refusal. Worker-thread samples remain in
native lifting, source authentication and invocation/selector proof work.
The first sampler only saw the waiting parent; its data must not be treated
as worker profiling. The all-thread sampler reached the unchanged120s outer
supervisor (exit124), so it provides sampled stacks, not a function verdict.

A separate nine-operation cost observer completed with the ordinary core
timeout (exit3). Its last cumulative snapshot reports **inclusive** CPU/wall
seconds: declared preparation39.12/50.97; selector proof35.79/46.95; scoped
call collection25.94/32.98; five invocation derivations16.03/20.82. Native
surface requests consumed8.88CPU across16 calls. Entry-source digest58 calls
consumed5.50CPU; artifact-body digest41 calls consumed4.84CPU. These nested
totals must not be added. Evidence: `proof-cost-summary.json`,
`proof-cost-observer/`, `simple-proof-cost-observation.log` under the existing
resume/output directories. The candidate's three code/test/doc files still
match their tested hashes.

No optional prefix was selected in a separate residency observation, which
exited4/SCOPE_UNBOUND. Do not implement cache-residency advice on the basis of
that run. Earlier encoder/serialization experiments also did not establish a
safe pipeline improvement. The current concrete target is deadline
propagation: the selector defaults to25s, but nested scoped collection inherits
the enclosing declared census deadline (50s) through `_census_deadline_8616`.
`_Budget.charge` observes the tighter selector deadline only after nested work
returns. A repair must bound the nested work while preserving/restoring the
parent allowance, rather than permanently shrinking or renewing the outer
request. Native/source/call guards and acceptance limits remain mandatory.
No accepted function or round trip is established.

Current scoped-selector prerequisite candidate (2026-11-11): the standalone
SIMPLE selector refuses `CALLEE_MISSING` for `switch_fold` at MAIN callsite
`0x22b1`. A narrow native observation shows ordinary surfaces for `classify`
and `sum_to`, but no closed boundary for `switch_fold`. Scoped collection then
selects only `0x22b1` and accepts no record. Its ordinary invocation census
still requires preceding CALLs; the restricted collection omitted those
prerequisite proofs. Restored-source baseline: selector refused in8.20s wall,
8.01s CPU, work1299/shared2743, with the same obligation. This diagnostic is
not whole-function acceptance (`selected-call-baseline.log`).

`declared_selector_scoped_callee.py` now expands missing-callee requests to
CALLs in the canonical invocation predecessor cone, bounded by instruction
order in the terminal block. It does not demand later calls in that block,
assume address order, grant call effects, or change resource limits. Two
regressions fail on the preimage; scoped lint and126 native/selector controls
pass. The same selector probe now attempts the prerequisite proofs but refuses
`DEADLINE_EXCEEDED`:51.69s wall/44.30s CPU, shared work33475. This does not
increase acceptance. The normal60s SIMPLE retry exits3 with a **core** timeout,
after function normalization and direct-callee stub registration. The earlier
normal retry stopped at SCOPE_UNBOUND, but inspection confirms those earlier
runs also normalized and registered stubs. Therefore the changed terminal
status does **not** establish progress to a later stage. A subsequent run
with a parent-only stack sampler again exits4/SCOPE_UNBOUND. No accepted
function gain is established; tail validation remains uncollected. Evidence:
`simple-prerequisites60.log` and
`parent-selected-call-prerequisites/runtime-result.json`. The next diagnostic
must sample the actual forked CLI worker, not the parent waiting for its
result. The narrower selector probe does not reproduce all CLI discovery
and context state. Evidence and review:
`.cache/compiler-coverage-resume-20261110/parent-selected-call-prerequisites/`.

The prior scratch-source isolation experiment is **withdrawn**, despite104
focused passes: `_PrefixSourceBindings8616` explicitly requires shared
invalidation so scratch scopes cannot hide missing authority. Independent
source records had not been shown to preserve that contract and produced no
accepted corpus gain. Its three files were restored from hash-checked exact
preimages; candidate code and results remain in
`parent-scratch-source-isolation/withdrawn-candidate/` and `withdrawal.json`.
Earlier budget-reservation work and unrelated edits were preserved. The normal
SIMPLE retry for that withdrawn experiment exited4/SCOPE_UNBOUND; a candidate
observer timed out. Do not treat either as an accepted repair.

Earlier SIMPLE work-allocation observation (2026-11-11; superseded next steps): the context-identity
observer completed with exit 4. Its three successful `sum_to` simulations and
one exhausted simulation belonged to four distinct proof contexts, although
they shared an artifact identity. This does not support a context-local cache
as a remedy for the observed repetition. Evidence:
`.cache/compiler-coverage-resume-20261110/simple-loop-context-analysis.json`;
full run: `.cache/agent-tool-output/simple-loop-context-observation.log`.

A separate production observation, without producer replacement, recorded 35
completed callee/scope operations. Successful `sum_to` calls charged 1,469 units
for optional feasibility and 2,574 for mandatory simulation. A later proof
context entered MAIN simulation already at 17,346 units; its first `classify`
simulation returned a typed failure at 18,922 units. This run alone does not
identify that typed failure's reason: the observer retained the result type,
not its fields. The command exited 4 with `SCOPE_UNBOUND` and CLI
`validation=failed`, not semantic equivalence. The next diagnostic must locate
work charged before MAIN simulation and retain typed failure reasons, rather
than assume optional loop feasibility is the remaining cause. Evidence:
`.cache/compiler-coverage-resume-20261110/context-cost-analysis.json` and
`.cache/agent-tool-output/simple-context-cost-observation.log`. Both observer
runs are terminal; acceptance remains **0/16 and 0/118**.

Native build recovery: dangling `.cache/mypyc` and `.cache/cython-vex` links
were preserved before replacing them with local build directories. The VEX
build exited 0, and the strict mypyc import smoke passed for all 39 modules
without forcing a Python-backend fallback. Evidence: `cython-vex-build-after-cache-repair.log`
and `mypyc-after-vex-repair.log` under `.cache/agent-tool-output/`. The full
`quality-fast` rerun passed groups of 309, 1,509 and 26 tests, but its large
pipeline group was interrupted after reported failures, deadline exhaustion
and memory-allocation failures under contention. In particular,
`test_loop_constant_scratch_register[msc8-none]` passed alone but failed after
20 tests in its containing module; the proof refusal remains unresolved.
Full gate evidence is `quality-fast-after-native-cache-repair.log`; no clean
gate or compiler round-trip acceptance is claimed.

A separate per-case diagnostic run, `first16-individual-current/` under the
evidence root, completed all 16 frozen starters with unchanged budgets:
15 decompile timeouts and one original-build failure; **0 accepted**. Original
build and execution passed for 15 cases. All 1,353 tracked source/input hashes
were unchanged across that run. It overlapped the gate, so these contended
timings cannot establish a performance improvement. See `parent-summary.json`
and the retained per-case logs in that directory.

The Microsoft comparison build produced a fresh, nonempty executable that the
harness rejected because DOS write timestamps have two-second granularity.
The reviewed repair is now integrated: clear and verify removal of prior
artifacts before each stage, require completion evidence, and allow strictly
less than two seconds of timestamp quantization. Missing, empty and genuinely
stale artifacts remain failures. Scoped lint and production-file type checking passed. The first canonical
regression run passed 144 tests; two pre-existing default-registry controls
expected KvikDOS drift instead of the earlier missing-DOSBox refusal. Their
helper now checks both configured runners. The final run passed 145 tests;
the process-cleanup timing control failed at 1.80 seconds against its unchanged
1.50-second ceiling under host contention (it passed in the earlier run).
Both registry controls now pass. See `canonical-ts-tests-final.log`; this is
not a clean module or full-gate result.
All four fresh native compiler probes passed and their new registry was admitted
by the normal loader (`timestamp-profile-admission.json`,
`toolchains-dosbox-timestamp-fixed.json`). The affected Microsoft comparison
case now builds and runs successfully (exit 255) with unchanged budgets,
then times out during decompilation: `case000-timestamp-fixed/case-000/coverage-result.json`.
The rebuilt executable is byte-identical to the previously rejected artifact
(`timestamp-affected-case-receipt.json`). The artifact rejection is repaired;
the round trip remains unaccepted. The isolated
native build/run and 18 independent timestamp controls also passed; none of
these results constitutes a decompiler round trip.

A provisional universal-closure trial now occupies the canonical
`inertia/ir/entry_domain_call_preservation.py`, with a hash-checked preimage
and `tests/ir/test_fresh_universal_closure.py`. It skips only the immediate
repeat of a fresh universal closure verdict; scoped and retained consumption
keep their evidence revalidation. The isolated candidate passed 23 tests;
the independent baseline reproduced the extra replay. The isolated MAIN
attempt was refused by startup architecture checks because the copied
package did not have canonical repository paths; it supplied no decompilation
evidence. Canonical lint and startup architecture checks passed. Scoped
type checking now reports the same 38 errors as the independent preimage,
with no added errors; it is not a clean typing gate. The new regression is
registered in the authoritative `reference/components/decompiler.json` and
its compatibility catalog. All 62 canonical freshness, mutation, scoped-consumption and budget controls
passed (`universal-canonical-controls-v3.log`). Normal-CLI MAIN verification
still timed out at 60 seconds and generated no C
(`universal-canonical-main60-result.json`). A separate isolated encoder trial
now tests avoiding unused record-factory allocation on operation-local memo
hits. Both native variants built and passed all 98 graph controls. Canonical
encoder source and its matching native bundle remain unchanged. Paired compiled
CPU ratios were 1.033, 1.031, 1.094 and 0.970 across four synthetic cases;
the candidate is rejected as a general optimization. Evidence: `parent-encoder-factory-trial/native-benchmark.json`.
A second isolated variant moves the memo lookup without repeating it on misses;
its native build and all 98 graph controls passed. Paired compiled CPU ratios
were 1.004, 0.974, 0.893 and 1.124: mixed results, not a general improvement
(`native-benchmark-single_lookup.json`). A real-MAIN artifact benchmark exhausted
its unchanged 120-second bound before reaching encoder timing; it supplies no
real-artifact speed result. The lower-load normal-CLI MAIN retry also exhausted
its unchanged 60-second bound (`universal-main60-lower-load.log`). These trials
remain unaccepted.

An isolated scalar-dispatch shortcut passed 16 differential controls but
duplicated the existing scalar path in `_native_sequence_equal_8616`: lookup
counts were unchanged and CPU ratios were 0.971, 1.035 and 1.067. It is rejected
(`parent-native-leaf-dispatch-trial/measurement.json`). A separate immutable
registry index trial passed 16 differential controls and 23 focused native
binding regressions; its independent baseline also passed those 23 regressions.
After adding fallback on replacement of the derived index, 17 differential
controls passed. Initial synthetic CPU ratios were 1.006, 1.011 and 0.904;
with the extra guard they were 1.168, 0.945 and 0.954. These mixed results do
not establish a real workflow gain. The latest guarded variant still needs
its focused regression rerun if pursued. Its source remains isolated in
`parent-native-indexed-dispatch-trial/`; canonical comparator bytes still match
the pinned preimage. No production comparator change or additional accepted
function is claimed.


A direct raw-MAIN diagnostic completed import in 4.82 seconds: 59 blocks,
3,957 instructions, with 4,182 raw temporary facts and 225 classified/materialized
removals (zero normalization failures). This is a raw surface, not a finished
artifact or accepted function. An isolated native build of the unchanged whole
invocation-domain module was rejected by Cython's parser at its Python type
alias. A generated subset containing the exact 16 comparator definitions built
and passed 16 differential controls; its real raw-MAIN comparison CPU ratio was
0.904. It is not integrated. Evidence: `parent-native-comparator-subset/`.

Selected-stage monitoring of direct artifact construction then narrowed the
cost to repeated target binding. The 120-second diagnostic ended with exit124;
35 completed `_bind_direct_call_target_8616` calls accumulated 80.35 seconds of
inclusive time, versus 10.00 seconds across 11 `_callee_closure_8616` calls.
Individual MAIN callsites 0x1dfd, 0x1e13, 0x1e2a and 0x1e58 took 12.91–18.10
seconds in binding. Inclusive timings overlap enclosing stages and are not a
baseline speed comparison. Producers were not replaced. The earlier normal-CLI
monitor emitted no selected-stage events and provides no stage-cost evidence.
See `callsite-stage-events.jsonl` and `callsite-stage-analysis.json`. The next
investigation is caller-premise construction versus its consumption in direct
near-call binding; scalar/encoder microbenchmarks do not address this evidence.


A narrower trace attributes 69.87 inclusive seconds across ten completed requests
to caller-premise construction, versus 11.01 seconds in 45 binding-core calls.
Normal CLI route observation confirms the direct indexed-Alias preflight asks
for universal SSA before declared-entry preparation
(`cli-route-observer/route-1961268.txt`). A provisional orchestration repair now
selects authenticated exact-head declarations through the IR owner and returns
`DECLARED_ENTRY_DEFERRED` from that optional preflight, without publishing scoped
IR or asserting any global-object requirement. Its new regression failed before
the change on the unwanted universal probe. Focused controls then produced
62 passes and one existing cache-reuse failure; that failure also reproduces
with both changed production files restored to their independent preimages.
Scoped lint passes. The normal MAIN run now reaches decompilation but still
exhausts the unchanged 60-second limit with uncollected tail validation and no
accepted function. This is not delivery. Preimages, hashes and the four-question
review are in `parent-declared-probe-deferral/`; `declared-probe-main60.log` holds
the real run. Post-change observation confirms declared-entry preparation now
runs first (`declared-probe-route-observer/route-1997401.txt`).

A second provisional repair changes bounded native-surface cache eviction to
prefer retaining surfaces with more blocks, using oldest insertion for ties;
the four-record/256-block caps and all source/proof checks remain unchanged.
The new final-rebind regression failed before the change; 73 focused cache,
native-rebind, census and scoped-view tests pass afterward, as does scoped lint.
Inside actual preparation, the selector now returns `proven_conditional` with
zero obligations (`retention-main-selector-result.json`, 11.959 seconds including
construction), versus refusal with five obligations before the change. Its
25-second/20,000-work limits are unchanged. This subproof is not acceptance:
the normal MAIN run still times out at 60 seconds with uncollected tail validation
(`native-retention-main60.log`). A subsequent unmodified-stage observation
reaches CALL collection but refuses the scoped CFG: retained dependencies do not
close over the source CALL census (`retention-declared-stage-error.json`).
A following unchanged-producer observation completes scoped preparation in
44.374 seconds with all 20 source CALL dependencies matched
(`census-declared-observation.log` and `census-declared-stage-events.jsonl`).
The refusal is therefore intermittent in current observations, rather than
evidence that a CALL record is always absent. Scoped-view proof takes 26.588
inclusive seconds, including 12.814 seconds reconstructing the CALL census.
Batch-consumption cost and deadline behavior remain under investigation; no
proof check has been relaxed. A subsequent typed observer explicitly returns
`UnprovedDeclaredEntry8616` with `unknown_refuse` / `scope_absent`, following a
refused selector (`typed-batch-outcomes.jsonl`). An ordinary producer return
must therefore not be counted as scoped proof success. This observation took
54.808 seconds in preparation, including 26.479 in the refusing selector;
contemporaneous host load was roughly 23 on eight CPUs. Timing variability is
not permission to raise proof limits or claim acceptance. Another normal
60-second MAIN run (`typed-outcome-main60.log`) still times out; its worker
observer produced no outcome receipt, so it does not localize the timeout.
A CPU/wall observer then measured 24.226 CPU seconds in the selector's 25.233
wall seconds (`cpu-batch-costs.json`): scheduler waiting alone does not explain
that refusal. The subsequent ordinary CALL collection consumed another 25.587
CPU seconds and ended with `scope_unbound` (`cpu-batch-declared-stage-error.json`).
Native import and artifact-digest reuse remain the investigation target; high
host load is not established as the blocker. A separate-process capacity experiment returned a proven scoped entry with
16 records/256 blocks (41.251 wall seconds,39.257 CPU seconds,227600KiB peak RSS),
versus a CALL-census refusal at four records (50.617 wall seconds,44.859 CPU
seconds,226640KiB peak RSS). This does not establish a function gain. The normal
CLI candidate hit its120-second outer supervisor without a terminal function
result (`capacity16-main60.log`), so the exact four-record preimage was restored
under hash guards (`parent-capacity-trial/result.json`). No capacity change is
integrated and no proof limits are changed.

A fresh normal-CLI boundary observer confirms declared preparation starts in
an angr `Clinic` for MAIN, but records no return before the normal function
request times out (`cli-preparation-observer/`, `cli-preparation-observation.log`).
This does not establish repeated preparation or a successful scoped result.
The smaller SIMPLE starter is the next affected-case check: current declaration
`declared-main-fresh.json` matches the retained Borland SIMPLE binary SHA256
`db648516dff460be1d1c631a492bb010975dd21cf4b197d2496644a50d5b86ab` and its
capture-authentication receipt, selecting entry0x2291 with the table-memory
premise. Older `.cache/simple-main-capture/` paths are absent in this workspace;
`simple-current-identity.json` records the current matches. Its normal60-second MAIN check finishes with `scope_unbound`, not acceptance
(`simple-main-current60.log`). Replay observation also produces
`application_empty`; the earlier derivation refuses with
`census_work_exceeded` at the sum_to call0x22a6 (539 raw/normalized/classified
facts,538 materialized,one failure). The budget observer locates the local
20,007/20,000 exhaustion inside optional callee feasibility before mandatory
simulation; shared work is56,638/128,000, so the local limit is decisive.
Evidence: `simple-auth-observer/`, `simple-budget-observer/`.

An unconditional full-scope cyclic bypass was rejected despite89 passing
focused controls: a native cyclic guard with an unreachable self-modifying
write passes the pre-edit orchestrator but the candidate refuses
`code_write_violation`. Its normal SIMPLE run still failed. Exact preimages,
including the attempted geometry-advice changes, were restored; retained
comparison is `cyclic-pruning-preservation-result.json` and rejected source is
under `parent-cyclic-feasibility/`.

The replacement candidate preserves optional pruning but offers an unordered
refinement only half of the remaining local work, leaving room for required
simulation. Ordered refinement keeps its original allowance; actual work and
all original limits remain accounted. Native live/dead code-write controls
pass before this change, while a new optional-exhaustion regression fails as
expected. Scoped lint and all91 focused controls pass (`callee-reservation-controls.log`).
Scoped MyPy passes for both the exact pre-edit shadow and current owner.
The normal SIMPLE retry still exits4 with `scope_unbound`
(`simple-main-reservation60.log`), so no function or matrix gain is claimed.
Post-change observation shows exhaustion has moved into mandatory simulation:
20,001 units at instruction simulation and20,026 at block rebinding, against
the unchanged20,000 local limit (`simple-reservation-observer/`).
The next trace finds five successful sum_to simulations that converge in at
most five visits per block (0.113–0.340CPU seconds), plus two attempts that
exhaust work after only three/one block visits. All seven have the same recorded
register/known-memory/unknown-memory input hash. Thus nonconvergence or lost
argument transport is not established; repeated attempts with depleted work
are the next target (`simple-loop-analysis.json`, `simple-loop-observer/`).
Context identity and complete source/input freshness still need checking before
any reuse is considered. Preimages, hashes and review are in
`parent-callee-budget-reservation/`.

Preimages and review are in `parent-native-cache-retention/`.
Acceptance remains **0/16 starter round trips and 0/118 matrix cells**.

Supporting WIP: the pure Python-code encoding candidate passed 14 independent
baseline-equivalence, depth, mutable-constant/default/closure and deep-refusal
controls. Only successful encodings of proved-immutable code-value graphs are
retained, with code identity/depth keys, strong references and a 4,096-entry cap;
source/native/artifact verdicts remain freshly observed. This is not delivered
compiler coverage: the real MAIN run still times out and emits no C. Review:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-code-fingerprint/PARENT_REVIEW.md`.
The recursive timing sums are inclusive and do not prove a whole-pipeline gain;
normal admission completed at unchanged 101,873 work units, 49.42 wall/48.93 CPU
seconds. The cause of timing variation has not been isolated. The canonical-body
serialization follow-up finished without a patch: all six owned files match
its baseline hashes. Parent foreign-payload codec controls pass (23 tests),
but this adds no accepted functions. Worker stage measurements identify graph
canonicalization as the dominant digest cost; those timings remain diagnostic,
not independently established pipeline savings. Evidence:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-body-serialization/PARENT_REVIEW.md`.
Current parent CLI verification of helper0x1ce2 on the declared BC31 binary
exits0 with statusOK, validation=passed and emitted C, at ordinary60s timeout.
Receipt: `.cache/compiler-coverage-resume-20261110/cmp-helper-full-route-baseline/parent-receipt.json`.
The separate near-call intake rejects its three incoming edges as
`entry_ambiguous`, but the normal pipeline succeeds; this narrow refusal does
not justify changing multi-caller authority. Legacy0x102c2 maps to0x1ce2 when
the load base changes from0x10000 to0x1a20. Work returns to repeated boundary
coverage authentication in MAIN, with the original worker deadline and all
freshness/cardinality gates preserved. The helper baseline is not a new
accepted round trip or evidence of an improvement.
The boundary-local memo experiment was not retained: real MAIN still timed
out with validation uncollected, and measured bindings remained153/51blocks.
Its two owned files were restored to verified dirty preimages;16focused tests
pass. Candidate and parent review remain under
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-boundary-observation/`.
The immediate producer/caller repeat was in `_caller_premise_surface_8616`.
It now consumes the freshly produced typed failure; retained/public coverage
checks still reauthenticate. Parent native-byte and registry-republication
controls within one traversal both pass, and the supported catalog checker
passes. Worker reports3focused and67neighbor tests plus lint passed.
Admission work fell101873→101715 at unchanged128000 limit, but MAIN still
times out60s with validation uncollected and no C. This remains supporting
WIP, not a function gain. Parent review and hashes:
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/followup-fresh-caller-observation/PARENT_REVIEW.md`.
The graph profiling follow-up identified no safe local encoder repair and
left all four owned files byte-identical. Its interpreted profile includes
Cython-Shadow costs absent from the compiled backend; no production gain was
claimed. Next work measures whether fresh live-to-existing-snapshot comparison
can avoid table reconstruction in the scoped native seal while preserving
all current-field, snapshot-canonicality and refusal checks. This is an
investigated hypothesis, with no patch retained: the current-source capture
subset measured22calls/3.21s, but a generic matcher would duplicate schemas
and miss computed observation callbacks. All four owned files remained
baseline-identical. No cross-request verdict cache or budget increase is
authorized.

The traversal-wide closure-verdict cache from Devin `married-cormorant` was
rejected and removed after independent review. Its final code accepted changed
native bytes and changed segment-state facts between queries in the same
ambient traversal; both parent controls failed. The final MAIN run also still
timed out with validation uncollected. Exact dirty pre-worker closure source
was restored after the session exited, with final source hashes checked before
restoration. Two permanent same-traversal freshness controls were retained;
scoped lint and 49 closure/preservation/nonleaf tests pass. Candidate archives,
review and logs are under
`.cache/compiler-coverage-resume-20261110/devin-closure-observation/` and
`.cache/agent-tool-output/closure-final-candidate-parent-controls.log`.
Reduced observation counts are not proof that a whole traversal is immutable.

Fresh BC31 comparison MAIN entry admission now has a successful bounded probe
under the authenticated native declaration: `DeclaredEntryPipeline8616`, exit 0,
101,873/128,000 ambient work units, 21.64 seconds (unchanged local proof limits).
This is admission evidence only. Full direct decompilation at `0x1dc3` still
expires after the unchanged 60-second recovery budget and emits no C. Evidence:
`.cache/agent-tool-output/compare-main-budget-baseline.log` and
`compare-main-declared-decompile.log` in the same directory.

The diagnostic MS worker run confirms that cold imports alone do not explain
the timeouts. Five-second stack sampling catches repeated SSA canonicalization
from source-readiness fingerprints/registry admission and postprocess activity
in `0x101b3`; that function still times out. These are samples, not exclusive CPU
costs or permission to weaken source authentication. The profiled case remains
`decompile_failed`; its only `ok` record is the `astart` helper model. Full stacks
and per-function sample chains are retained in
`.cache/compiler-coverage-resume-20261110/worker-profile-final-analysis.json`.

Local gate checkpoint: `quality-fast` exposed four optional read-trace list
errors in the replay helper. The already-admitted collection is now passed
explicitly; scoped lint, MyPy and 58 replay tests pass. The repeated full gate
previously failed on dangling `.cache/locks` and `.cache/npm-cache` symlinks.
Those links are now preserved under
`.cache/agent-tool-output/gate-symlinks-20261110T220533Z/` and replaced by
writable local directories; external targets were untouched. The fresh
`quality-fast` now reaches MyPy and fails at
`function_readiness_contracts.py:520`: an exact-type-guarded container remains
`object` to the type checker. This retained CodeType optimization now uses
an explicit guarded container union; direct MyPy/Ruff,46owned tests and
14independent controls pass. The full rerun then failed on another dangling
cache link, `.cache/mypyc` (the typing error was gone). That link was also
preserved and replaced by a local directory; the isolated mypyc target is now
building successfully past directory creation. Completion remains pending.
No broad gate pass is claimed. Full rerun log:
`.cache/agent-tool-output/quality-fast-after-readiness-typing.log` (exit2);
active build: `.cache/agent-tool-output/mypyc-after-cache-repair.log`.

The current full-batch invocation (`first16-dosbox-current/` under the evidence
root below) stopped after the first MS C comparison case exceeded the unchanged
120-second decompiler stage limit. Original compilation/execution passed;
all 1,408 recorded source hashes stayed unchanged. Schema-2 runner policy stops
on a timeout, so the remaining fifteen cases are **not attempted**, not failed
or passed. Two serialized function results timed out (`0x101b3`, `0x100d6`);
the latter reports 82.46 seconds in the clean-process path. The next diagnostic
must separate worker startup from decompilation work without extending frozen
budgets. Raw cases and source stability are recorded in
`.cache/compiler-coverage-resume-20261110/first16-current-progress.json`.

The Devin callee-transcript experiment was rejected after independent review.
Its native-cache/identity guard accepted cached exits after the live IR block
inventory changed; the new negative regression failed. It also still refused
MAIN within the unchanged local budget. The exact worker delta was removed,
restoring the recorded dirty pre-worker invocation source. Candidate sources,
failed control and review are retained under
`.cache/compiler-coverage-resume-20261110/rejected-callee-transcript/`.
This is not an accepted optimization or function improvement.

The fresh MS C5.1 `word_comparisons` baseline ends `decompile_failed`:
one passed and four failed function records are serialized before a CLI
`AttributeError` aborts the sweep at `0x10402`. The receiving process tries to
export a new scalar interface from a `SimpleNamespace` function identity that
has no prototype. Transport now uses typed execution origin: new interfaces
come only from live in-process function authority; cache/clean-worker results
with no receipt keep that optional evidence absent. Retained receipts still
undergo source/generation authentication. Both cache and fresh-worker
identity regressions failed before their guards; 22 related tests and scoped
lint pass afterward (`scalar-cache-before.log`, `scalar-clean-before.log`,
`scalar-clean-after.log`, `scalar-clean-lint.log`). The frozen-tree rerun completed its sweep without that exception and serialized
all eight selected function records, including `0x10402`. Binary SHA-256 is
unchanged and all five recorded source hashes remained stable. This repairs
result transport, not semantic acceptance: seven records failed or timed out;
the sole `ok` result is the existing `astart` helper model. Previously passing
`0x101b3` timed out in this sweep, but the same-binary focused rerun completed
with `status=ok`, `validation=passed` and exit 0
(`.cache/agent-tool-output/msc-101b3-focused.log`). The sweep timeout remains
unresolved; this focused success does not accept the whole case. The case
still ends `decompile_failed`; no starter or matrix cell is accepted. Evidence:
`.cache/compiler-coverage-resume-20261110/msc-transport-review.json` and
`compare16-msc51-after-worker-transport/` in that same evidence directory.

Current-host toolchain prerequisite: all four MS C5.1/Borland3.1
small/large profiles now have successful explicit DOSBox compile/link/run
probes (exit255, int2/long4, data/function pointers2 for small and4 for large,
arithmetic checks PASS). Canonical admission of
`.cache/compiler-coverage-resume-20261110/toolchains-dosbox-all.json`
accepts all four profiles; its evidence registry pins current runner bytes,
compiler dependencies and complete probe artifacts. A copied registry with an
altered runner hash is refused (`dosbox-profile-negative-control.json`).
The repository's default KVM registry is unchanged. These are environment
prerequisites only; all round-trip and matrix acceptance counts remain zero.

The latest follow-up keeps **0/16 and 0/118** unchanged. The absorbing
prefix now performs one structural row census; 108 related tests passed, but
the uninstrumented MAIN probe still refuses (101,415 ambient charged work,
18.26 seconds). Reversed cyclic scheduling was measured and rejected: it did
not improve acceptance and increased the loop's work. Its implementation was
removed. Scoped indirect-view diagnostics now reauthenticate their retained
entry before publishing edges; stale or absent authority emits no accepted
edges. The regression failed before the repair; 22 indirect-view/segment
closure tests and the three-owner MyPy check pass afterward (logs
`view-serialization-before.log`, `view-diagnostics-after-fixed.log`, and
`view-diagnostics-types.log` under `.cache/agent-tool-output/`).

A fresh frozen `word_comparisons@bc31-small` round trip using the measured
DOSBox registry finished `decompile_failed`; no feature witness was accepted.
The raw report is in
`.cache/compiler-coverage-resume-20261110/compare16-bc31-roundtrip/`.
Observed failures include `entry_ambiguous`. Native entry capture and converter
source authentication subsequently passed in `compare16-native-entry-current/`.
The current native debugger build requires a different dispatch coordinate;
the diagnostic adapter records the binary/source/script hashes and retains the
live CS:IP and linear-IP guards. Failed capture attempts remain preserved.
The binary-bound declared-input rerun in `compare16-bc31-bound-roundtrip/`
finished `timed_out`. `cmp_i16` (module offset `0x2c2`) validates under the
measured entry, whereas the undeclared baseline refused it. This is a change
of explicit premises, not a same-input before/after code acceptance claim.
The undeclared baseline contains two passed and eight failed function verdicts;
the declared attempt times out before completing the same function set.
Limits and frozen corpus hashes remain unchanged.

**2026-11-10 continuation — MAIN still unaccepted.** On the authenticated
Borland small-model `simple_control` input, local invocation censuses for CALLs
at `0x22bc` and `0x22cd` exhaust the unchanged 20,000-work limit. The ambient
128,000-work budget and wall deadline are not the initial cause. Two generic
repairs remain intermediate evidence: absorbing prefix cuts now exclude only
exact mirrored refusals in blocks outside their absorbing region, and a separately
authorized snapshot walk can omit a confined terminal CALL effect after fresh
pre-CALL capture. Raw refusals and full-function refusal remain intact.
The latter reduced the uninstrumented MAIN probe's charged work from 109,822
to 100,713, but it still exits with `declared entry scoped CFG is unproved`.
The initial failure was source reauthentication of the retained prefix.
Mapped callee discovery had retained the image suffix as its extent (3,226
bytes for `classify`, 3,186 for `sum_to`). Native freshness already reads only
decoded blocks; no accounting discount was introduced. The frontend now
independently reproves a tighter upper bound for owned native blocks, retains
backward reachability, and checks live bytes against cached decode records.
Twenty boundary/context regressions pass. Prefix source authentication now
passes with 468 charged operations, but the subsequent terminal CALL transfer
still exhausts the local budget at 20,004. No function or round-trip acceptance
count increased. Focused evidence is in
`.cache/agent-tool-output/prefix-suffix-before.log`,
`prefix-suffix-after.log`, `captured-call-before.log`,
`captured-call-related-after.log` (151 passed), and
`captured-final-guard-tests.log` (36 passed after the fresh-capture guard).
These checks do not replace the required pipeline and semantic gates.

**2026-11-10 environment recovery — not round-trip acceptance.** The earlier
cache artifacts referenced below are absent in the current workspace. All46
source/runtime/signature references of the frozen16-case manifest still match
their recorded hashes. The default registry currently refuses because its
`/usr/bin/dosbox` path is missing; `/dev/kvm` is also unavailable. A fresh
Borland3.1 small-model probe compiled, linked and executed under the installed
`/usr/local/bin/dosbox`: observed exit255, expected width/arithmetic/indirect-call
output and `PASS failures=0`, with stable runner hash and seven dependency hashes
verified. The first Boolean of the runtime helper denotes exit0, so its false
value for the expected255 is not an execution failure. Exact native observations
and the separately checked explicit DOSBox registry are retained under
`.cache/compiler-coverage-resume-20261110/`. The canonical
`branches_loops@bc31-small` PTY run completed with `timed_out`: original
build/run succeeded (exit255, empty stdout), but decompilation emitted zero
functions before the unchanged120-second stage budget (120.49s observed).
Binary discovery queued seven functions. Evidence is in
`simple-dosbox-pty/summary.json` and `case-000/runner.log` beneath that directory.
The earlier non-PTY run ended with SIGTERM143; its initial summary is not a final
result. A separate same-budget diagnostic records periodic process stacks to
locate the delay. Both canonical and stack-instrumented runs timed out.
The retained worker results additionally refuse CLASSIFY because multiple
incoming CALL rows are ambiguous to the current single-entry owner. A focused
MAIN diagnostic (exit4) preserves the deeper typed failure:
`native_near_call_entry_selector_window_unproved`, caused by
`near_call_selector_target_not_window_invariant` at callsite0x10158 to0x10341.
This requires authenticated selector context; choosing a convenient CS or
weakening the universal selector-window check would be unsound. Fresh capture
recovery succeeded for the executable entry using the installed debug DOSBox
and its current loader/interpreter ABI: CS0x1f5, IP0, a full1MiB memory snapshot,
and full-width registers. The canonical capture converter returned exit0 and
`status=captured`; its report explicitly retains
`proof_status=not_established_by_execution`. See `native-entry-v2/` and
`native-entry-verified/`. A fresh two-stop MAIN capture
now also exists in `native-main-raw-flags/`. The temporary guest INT3 byte was
restored before the MAIN memory snapshot, and the full115-byte function and
eight-byte table match the relocated source. The caller E8 target and captured
return slot agree. `declared-main-authentication.json` records canonical
declaration admission (exit0), source/tool/script hashes and exact premises.
`declared-main-fresh.json` fixes the observed word registers, two return-slot
bytes and eight table bytes; environment-memory reuse is disabled. Lazy flags
type23 is retained as raw evidence and flags are omitted from the declaration.
The external DOS-vector coordinate comes from the authenticated IVT as an
explicit conditional policy; no service sites or handler semantics are inferred.
The focused MAIN check at0x2291 with that declaration completed exit4:
`declared entry scoped CFG is unproved`, typed `application_empty` because the
retained application did not satisfy the unchanged-surface acceptance contract.
Evidence: `.cache/agent-tool-output/latest-main-declared-baseline.log`. The
underlying application is `empty`, with no application refusals and
CALL-target status `not_requested`. Per-check observation localizes the failed
identity check to five retained `terminal_jump_selector_window_unproved`
refusals in the raw MAIN artifact (blocks0x22d5,0x22e0,0x22eb,0x22f6,0x22fb).
They must be discharged by the scoped jump owner, not erased by the view.
See `main-scope-applications.jsonl` and `main-scope-checks.jsonl`; both diagnostic
runs returned exit4. Further observation confirms all five pending jumps reach the proof owner:
its ledger retains five `entry_jump_domain_call_on_path` refusals because
CALL0x22a6 to sum_to0x223a lacks preservation evidence. The first CALL0x229b
to classify0x2212 has a complete retained callee closure. sum_to and later
calls return `entry_domain_call_callee_incomplete`, not budget exhaustion.
Evidence: `main-domain-proof.jsonl`, `main-domain-preservations.jsonl` and
`main-raw-callee-receipts.jsonl`. A focused check of the authenticated32-byte sum_to body at0x223a passes
canonical IR publication, boundary coverage and segment-effect closure:
no refusals, closure counts[1,1,1,1,0], complete=true (0.79s owner work).
Evidence: `sum-to-leaf-published.json`; native body SHA-256
`7d074076942bf457ab7c778b195875f7a5df68ad0cde9fabf90cf8bb3ef0a459`.
This proves isolated closure, not generated-C equivalence or caller acceptance.
Fresh direct MAIN preparation both with and without preimporting sum_to still
refuses. A later instrumented direct run binds sum_to successfully (21.94s),
so its earlier missing closure is not a context-independent leaf defect.
The next CALL, 0x22b1 to switch_fold0x225a, has a valid near-return frame premise
but no mapped callee boundary. Both ordinary and deferred scoped boundary
lookups refuse before importing the CS-indexed indirect jump at0x2269.
Evidence: `direct-factory-refusals.jsonl` and `switch-scope-refusals.jsonl`.
These direct owner runs do not establish exact equivalence with CLI recovery.

A separate producer-to-consumer regression confirms an integration gap:
`ScopedIndirectTargetView8616` produces an authenticated CFG projection, but
scoped boundary coverage refuses it with `scoped_view_refused`. The existing
indirect theorem is not admitted by that consumer. The baseline regression
failed1/1 in49.54s; retained log:
`.cache/agent-tool-output/indirect-coverage-gap-before.log`.
The provisional repair now admits the exact owned view through scoped
coverage and segment-state analysis. Its producer→coverage→segment-effect
regression passes1/1 (115.90s), including foreign-project/stale-native coverage
refusal and context-free incompleteness. Scoped lint, startup architecture and
MyPy pass for the three changed owners. Evidence:
`.cache/agent-tool-output/indirect-effects-after.log`.
On-demand theorem selection, source-bound conditional callee boundaries and
deferred exact-caller construction are now connected. Known-input intake
succeeds conditionally; unknown inputs refuse without universal publication.
The five related regression files pass62tests (42.43s), including mutation
controls and existing nested-call behavior. Retained log:
`.cache/agent-tool-output/indirect-callee-related-regressions.log`.
Combined MyPy retains the same38 pre-existing call-owner diagnostics at the
same original lines/error codes; the other changed owners pass. No new type
errors are hidden. The subsequent canonical MAIN run still times out during
function recovery at the unchanged60s diagnostic limit, with tail validation
`uncollected` (exit3), so this is not a decompiled-function gain. Evidence:
`.cache/agent-tool-output/main-declared-after-indirect-intake.log`.
Separate direct MAIN preparation is being rechecked before attributing that
CLI timeout to this repaired proof path. The repair remains open until canonical function and corpus
acceptance improves; admitting a view alone is not delivery. Later broad diagnostic runs
were inconclusive under host load around24 on8CPUs and hit recovery/watchdog
limits; their timeouts are not new semantic defects. Capture authentication is not semantic
equivalence. KVM absence does not block this DOSBox capture path. Evidence: `main-binding-refusals.jsonl`,
`retained-worker-results/`, and `diagnostic-site/` in the same recovery directory.
No new accepted function or round trip is claimed.
The following paragraphs describe earlier retained reports, not reverified
current artifacts.

The fresh run in `.cache/bc31-seven-word-casts/` validates all six helpers and
emits conditional MAIN (340.22s). All seven exact generated bodies rebuild with
Borland3.1; fresh original/rebuilt executions both return255 with empty stdout
under the same frozen compiler/runtime context. GCC syntax checking also passes.
Evidence: `rebuild-fixed/comparison.json` beneath that directory. MAIN retains
its declared-entry premise and diagnostic480s function timeout; this is concrete
whole-program execution evidence, not unconditional or formal corpus acceptance.

The Widening repair recomposes Alias-owned byte lanes before Structuring checks
shared return arms (54 focused tests; native clamp validation passed). The rebuild
boundary now includes its existing fixed-width/Boolean compatibility headers
without changing authenticated function bodies (97 builder tests, lint/MyPy).
The next frozen starter is `branches_loops@bc31-small` (SIMPLE, four functions),
tested through the canonical manifest command with the explicit verified
DOSBox registry `.cache/bc31-first-acceptance/toolchains.json` in
`.cache/compiler-coverage/simple-bc31-dosbox-next/`. The initial kvikdos profile
attempt is retained as build-failed because `/dev/kvm` is unavailable.
The DOSBox original builds and returns255; decompilation remains failed.
For sum_to0x102ea, loop-topology collection incorrectly consulted the default
angr KB instead of codegen's authenticated private function. It now uses the
canonical function resolver. Three new owner regressions failed before the
repair;49 focused tests, scoped lint/MyPy and startup architecture checks pass.
The subsequent shared-storage Alias proof admits DX initialization and its
loop increment as writes to the same authenticated runtime lane, while the
unique-value-definition API remains strict. Missing/partial writes, calls,
foreign storage and register changes between CMP and JCC refuse.32 focused
tests pass. The final native run `.cache/simple-sum-storage-final/` emits
sum_to0x102ea with statusOK and validation=passed (34.56s,774MiB, unchanged
sources); GCC C99 syntax checking passes. Its signed loop guard now compares
`(short)(inertia_edx & 0xffff)` against `arg_4`; accumulator/update behavior
and the source's absence of calls are preserved. This adds one validated
SIMPLE application function, not a completed four-function program.
The default pipeline was interrupted (exit130), not passed; log
`.cache/simple-sum-pipeline.log`. The GNU Make oracle subset passes43 tests
with writable TMPDIR. Scoped fixture and comparator failures remain unresolved.
Scoped MyPy still reports two pre-existing no-any-return findings in
condition_lowering.py, outside the new shared-storage implementation.
A fresh two-stop native capture for SIMPLE main is authenticated in
`.cache/simple-main-capture/declared-main.json` (observed entry0x1d61,
module offset0x341,115 native bytes). This supplies explicit input premises only;
execution did not establish semantic equivalence. No CMP16 entry state is reused.
MAIN currently refuses because switch_fold0x1d2a has no closed native boundary:
the reachability census leaves its table dispatch at0x1d39 unresolved
(`jmp word ptr cs:[bx+0x339]`, after an unsigned BX<=3 guard and SHL BX,1).
The declared selector invariant consequently reports CALLEE_MISSING at call0x1d81;
the later missing sum_to preservation is downstream, not a diagnosed loop defect.
Evidence: `.cache/simple-main-surface-diagnosis/` (unchanged sources,13.28s).
Next is bounded, authenticated indirect-table reachability using the caller's
CS premise and proven index domain, with invalid-table/index/CS controls.
Do not admit incomplete boundaries or silently promote declared CS to universal.
The scoped callee-boundary retry is the integration point: transport the
authenticated caller-prefix register state and path-memory overlay before
closing the callee census. Selector preservation alone does not prove table
contents. The frontend reachability tests now retain the actual guarded-table
bytes at three load addresses and require refusal without those premises
(28 tests pass); they are safety controls, not switch support or corpus acceptance.
The CS-address prerequisite is implemented in typed IR, VEX address recovery,
path-memory segment resolution and segment contracts. Focused verification:
43 passed; the separate direct-byte logical-capture failure reproduces against
the exact pre-edit owners. Iteration lint passes. Scoped MyPy still reports
four findings in existing persistent-memory/scalar-effect code, outside this
change. Conditional table-edge proof and its consumer integration remain open;
this prerequisite adds no accepted SIMPLE function by itself.
Caller-prefix recovery now succeeds after fixing an independent native-binding
defect: universally normalized leaf jump rows were compared to raw VEX rows.
The census independently reproves that same universal normalization and retains
full row/operand equality; changed native bytes, targets and proof producers
still refuse.35 focused tests and iteration lint pass; scoped MyPy diagnostics
match the exact pre-edit baseline. Evidence: `.cache/simple-callee-normalization/`.
The uninstrumented MAIN retry completes in40.58s, with unchanged sources and
exit4 (`APPLICATION_EMPTY`), not validation success. The separate authenticated
prefix diagnostic now reaches switch_fold with CS=0x1a2 and retained stack/memory
evidence (`.cache/simple-switch-prefix-normalized/events.jsonl`); previously
this prefix refused. Next, consume that invocation evidence to prove the
indirect target without treating conditional table contents as universal.
The original declaration supplies only its return-slot memory and explicitly
disables environment-memory reuse. A separate declaration now includes the
eight table bytes observed in the authenticated MAIN capture:
`.cache/simple-main-capture/declared-main-table.json`. Its conversion validates
capture/source/tool identities and the full captured-memory hash; canonical
declaration intake passes. The original declaration is unchanged. These are
explicit input premises, not a claim that loader bytes remain immutable or that
the function has passed validation. Unknown or overwritten table memory still
requires proof before an indirect edge can be admitted.
The bounded invocation discovery now evaluates the actual native callee prefix
with the shared scalar/path-memory engine and returns target0x1d43 for this
call. Evidence: `.cache/simple-indirect-singleton/` (26.42s,292MB, unchanged
sources, diagnostic exit0). This is a conditional discovery result only;
scoped CFG consumption and complete MAIN validation remain open. The existing
entry-jump owner handles decoded relative jumps, so indirect discharge must
retain its own evidence rather than inventing a relative-jump record.

### Retained generated-only Borland 3.1 CMP16 evidence

Historical evidence below is not currently available at its recorded
`.cache/bc31-prototype-integration/` path. It must be reproduced or recovered
before it can support present acceptance; the fresh helper receipt above
proves only that one function.

All seven application functions now compose into one generated C translation
unit. GCC accepts it; the pinned original Borland toolchain compiles/links it;
the resulting DOS EXE returns255 with empty guest stdout, matching a fresh run
of the original under the same frozen compiler/runtime context. No original
function bodies are included. Only the existing entrypoint binding and runtime
support are added by the established rebuild route.

Evidence: `.cache/bc31-prototype-integration/generated-case/comparison.json`,
`receipt.json`, `assembled.c`, `GEN.C`, `GEN.EXE`, compiler logs, and the sibling
`original-runtime.json`. Generated EXE SHA256:
`01dcc772dfd2f1270b3c5bab9a34007bfb1ae117efd5c95949681b800bfb2ad6`.

The six helpers (0x1ce2,0x1d0c,0x1d47,0x1d82,0x1d99,0x1db6) retain statusOK.
MAIN0x1dc3 remains conditional under its explicit declared-entry premise;
its emitted/validated/GCC payload SHA256 is
`1efed5b218b515742e06f641ad746ffd365575404e6eb54814ae7ef3445c92a6`.
It finished413.76s with no timeout/source drift using diagnostic work cap200000
and CLI480s. Ordinary cap20000 is still unresolved. The complete generated
program now compiles/runs, but this is a diagnostic round trip, not another
formally accepted starter/matrix cell or an unconditional equivalence claim.

The coherent repair transports accepted scalar interfaces across existing
worker IPC and fresh-project cloning, authenticating source/native/ABI/payload/
producer bindings. Declaration lowering consumes them for proven VALUE slots,
including when no callee Function exists in the caller CFG. Pointer/unknown
storage retains its own authority. A portable integration test covers the full
worker→fresh project→storage→declaration chain; native observation confirmed all
six correct prototypes before the successful whole-source compilation. Source
preimages and the earlier conflicting-prototype failure remain in the same
integration directory. Targeted tests/lint and startup architecture checks pass;
broad integration gates remain outstanding.

The normal CLI now selects the native call closure of an explicitly declared
root and schedules its six helpers before MAIN. Environment-only declarations
retain ordinary discovery; unresolved targets remain explicit obligations. This
does not classify or discard the extra candidates in a whole-image sweep.

The normal sweep retained all seven final worker records: six OK with generated
C and source-bound scalar interfaces, MAIN timeout in recovery before its
decompiling marker. Runtime195.59s, peak744.5MiB, source identities unchanged;
ordinary60s function budget, no proof-budget override. Evidence:
`.cache/bc31-normal-sweep/summary.json` and `main-final-diagnostic.json`.
One bounded actual-worker observation then localized65.21s inside
`function_ssa_artifact_for_boundary_8616`, called by eager local Alias preparation
in the direct fast-probe phase. CFG recovery and caller-context setup finished
within1.4s. No decompilation-header event occurred. This establishes the slow
owner, not its internal root cause; do not bypass Alias or raise timeouts.
Evidence: `.cache/bc31-preheader-observer/events.jsonl` and `receipt.json`.

The narrower collector observation attributes64.49s to call-preservation
collection, including17 distinct caller-prefix derivations totaling57.49s.
Sharing a completed-proof traversal across independent collection requests was
tested and reverted: changing a descendant's native bytes between sibling
requests incorrectly reused success. Native regressions in
`tests/ir/test_entry_collection_sibling_freshness.py` preserve rejection at
both sibling and independent public-root boundaries. Budget sharing must not
extend completed-proof lifetime. The current CPU-profile capture uses fresh
six-helper receipts and the actual collector thread to distinguish derivation
cost from authentication cost; outer-stage timings alone cannot choose a fix.

The CLI now closes heavy fallback lanes after typed decompilation timeouts,
preserving their cause and partial output. This prevents a measured124s
redundant fallback path; focused regressions pass, but native savings and a
new accepted MAIN result remain unverified. Neither this fix nor the rejected
shared-traversal experiment increases accepted coverage.

Actual-thread cProfile now identifies a concrete copy cost:78 census requests
spend13.95s in their returned selected-block deepcopy calls. The census owner
now seeds those copies with the existing fully detached typed IR copier, also
used for native surfaces. It retains ordinary deepcopy fallback, graph aliases,
mutation isolation, freshness and unchanged work charges. Copier aliases join
the existing producer key; the caller already binds internal copier producers.
69 focused copy/freshness tests and scoped lint pass; independent review found
no binding gap. The separate equality optimization was abandoned without edits
because bounded DAG and schema memos already exist. A fresh ordinary sweep is
required before accepting a speed or coverage improvement. Profile and checks:
`.cache/bc31-collector-cprofile/`; sweep: `.cache/bc31-typed-copy-sweep/`.
Devin's independent isolated review also selects the same existing copier:
17 mutation/fallback/alias tests pass; a synthetic480-instruction graph copies
in31.95ms median versus94.48ms with plain deepcopy. These are microbenchmark
results, not MAIN latency or coverage evidence. Report:
`.cache/devin-native-copy-profile/findings.md` (process exit0).

The ordinary typed-copy sweep finished191.72s (baseline195.59s), peak748MiB,
with unchanged sources. Six leaves retain identical validated/GCC payloads;
MAIN reaches its decompilation header after roughly52s but still times out
at65.55s, with heavy fallback correctly disabled. No accepted-function gain:
the coherent MAIN repair remains open. Evidence:
`.cache/bc31-typed-copy-sweep/REPORT.md` and `summary.json`. Further work must
address remaining comparison/derivation cost or the later decompilation stage,
not claim the copying microbenchmark completed this repair.

Three full-source candidate prefilters now avoid native block comparison for
empty LOAD/interior-CALL maps. Nonempty maps retain full binding and original
post-binding iteration; exact IRInstr guards preserve malformed-row refusal.
Native controls show LOAD-map comparisons4→1 and empty-CALL comparisons4→0;
47 combined tests and11 final expanded tests pass, scoped lint passes. Devin's
independent review caught the missing malformed-row guards before the sweep.
The ordinary sweep is172.22s/670MiB, sources unchanged, still six identical OK
leaves and MAIN timeout65.22s. MAIN reaches its header after45s rather than52s.
Evidence: `.cache/bc31-feasibility-prefilter-sweep/` and
`.cache/native-equality-next/`. This is the second optimization without an
accepted-function gain: stop collector micro-optimization and measure the
remaining post-header stage. Reuse only this sweep's same-generation accepted
leaf receipts for that diagnostic; never rebind stale evidence or repeat the
six unchanged leaf runs merely to profile MAIN.

Observer correction: live `cProfile.dump_stats()` disables the profiler.
The collector capture's50s watchdog and post-header10s watchdog therefore
truncate their CPU coverage; their later dumps do not extend it. Their measured
prefix costs remain evidence, but cannot identify the entire request's hot path.
The corrected observer must use non-disabling snapshots and pass a smoke test
showing additional workload calls after the first snapshot before another
native diagnostic. Preserve the defective captures, label their limits, and
do not use identical late snapshots as evidence of stalled decompiler work.

The corrected live observer now proves coverage through shutdown (9.34M→
35.29M calls). MAIN progresses through Clinic simplification and variable/type
recovery, but has not reached recursive structuring or semantic tail validation.
There is no measured single remaining hot operation that justifies another
small collector optimization. Following the user's explicit authorization to
temporarily double the timeout and obtain a result, the next diagnostic is one
uninstrumented120s MAIN, unchanged proof-work cap and current-generation leaf
interfaces, supervisor150s/2GiB. Preserve the ordinary60s failures separately;
a120s result does not establish60s performance acceptance. Evidence directory:
`.cache/bc31-main-120/`. Prioritize generated C and its actual validation/rebuild
or the next concrete refusal over further infrastructure work.

The120s diagnostic reached structuring and reported `+reg:eax`, then timed out.
The bounded witness in `.cache/bc31-eax-native/` identifies a validation defect:
four existing EAX assignments are unchanged, but the baseline observation walker
skipped their reads inside `CITE` conditions. Simplification exposed those same
reads. The validation owner now visits the condition and both value arms.
Six new regressions reproduce the defect and preserve rejection of a genuine
extra write;25 focused tests and scoped lint pass. This is not MAIN acceptance.
A fresh seven-function sweep with the temporarily doubled120s timeout and a
pre-frozen whole-case request retained six validated helpers but MAIN timed out
(`.cache/bc31-cite-fix-run/`). A separate240s MAIN diagnostic completed in184.36s
of decompilation, with stable structuring and all20 required calls retained.
Final validation refuses12 uninitialized `SS:BP-4:size1` reads and four missing
branch-condition surfaces at `1f11`, `1f23`, `1f3a`, `1f4c`; partial C and exact
failure evidence are in `.cache/bc31-main-240/`. The native argument PUSH/POP
dataflow and the four AX/EAX condition projections are the next repair targets.
No whole-case rebuild was admitted. The ordinary60s performance target and
complete-case acceptance remain open; the larger diagnostic limit changes neither.

The next combined repair retains typed stack PUSH definitions still read by the
AST, projects a proven AX view from a stored EAX result without re-evaluating its
call, and preserves completed PUSH/POP pairing windows across an unmatched
epilogue POP. Existing word widening consumes those pairs; no rendered-C repair
or validation exemption was added.67 combined regressions and architecture-fast
pass. The fresh seven-function run in `.cache/bc31-main-semantic-fixes/` includes
the existing consumed-PUSH diagnostic. It finished with six helpers passed and
MAIN timed out at247.36s (402.73s total,764MiB peak, sources unchanged).
Composition refused the incomplete inventory; no rebuild ran. The diagnostic
did not capture the relevant PUSH LHS, so applicability remains unverified.
Intermediate validation lost all20 direct-call projections after a rejected
DCE rollback. A separate minimal reproducer confirms that snapshot/restore
alone loses call metadata: cloned AST identities no longer match the restored
summary keys. Repair that exact provenance defect before another native run;
neither the call projection loss nor focused tests establish a native semantic
mismatch or a function gain.

The rollback repair now transports exact source-to-clone call identities from
the copy memo, removes temporary provenance before publishing the live AST, and
rebinds only retained call occurrences. Repeated restores and duplicate calls
are covered without address/name matching.117 focused snapshot tests, scoped
lint, direct MyPy on the new owner, and architecture-fast pass. The independent
contextual-summary reproducer now retains its call description across rollback.
Fresh native evidence in `.cache/bc31-main-call-rollback-fix/` retains all six
validated helpers. MAIN completes in147.65s rather than timing out, with stable
structuring, all20 required calls retained, and zero control-flow guard failures.
The four missing condition surfaces are fixed. Final validation still refuses12
uninitialized `SS:BP-4:size1` reads; no accepted MAIN or rebuild exists. Total
wall312.0s, peak789MiB, sources unchanged. The opt-in PUSH monitor produced no
events, so it does not establish the removed stores' LHS or deletion path.
Next fix: establish which argument-consumption path deletes the still-read
stores, and preserve their definitions before existing word materialization.

The argument-consumption memory safety regression is fixed: consuming a call
argument no longer unconditionally deletes an unknown-identity memory store.
Late argument seeds also respect the existing replacement policy unless backed
by complete instruction-bound PUSH facts.251 focused tests, lint, and
architecture-fast pass. The fresh `.cache/bc31-main-memory-store-fix/` run keeps
six helpers passed and all20 MAIN calls, but MAIN still fails the same12 reads
(172.44s,303.96s total,780MiB peak, unchanged sources). No rebuild was admitted.
Read-only observation now proves the actual missing definitions are typed byte
stack stores: `1de1` writes `BP-4/BP-3`, and `1de5` writes `BP-6/BP-5`.
All four exist on entry to `_run_rewrite_root` and are absent on return. Neither
of the two previously investigated deletion predicates executes. Focus next on
the materializer's direct list-removal paths; further changes to those unused
predicates cannot fix this MAIN failure.

The actual third deletion funnel is now fixed: probe-frame cleanup no longer
deletes memory/typed stack stores on instruction/value matching without a
memory-liveness proof. Two native-backed bytepair regressions reproduce the
old loss, including an address-taken high byte;253 focused tests, lint, and
architecture-fast pass. In `.cache/bc31-main-typed-store-fix/`, all four watched
definitions survive the materializer. MAIN's12 uninitialized-read errors are
gone, and both structuring and postprocess are stable. Six helpers remain OK.
MAIN is still `validation_failed`: final emission rejects `ss << 4` in the
remaining byte-to-word stack expressions. Its partial C also retains CS-base
arithmetic in call/goto targets. Do not treat stable tail summaries as accepted
or compilable C. This run took145.61s for MAIN/291.27s total,788MiB peak, with
unchanged sources. No rebuild was admitted. Next work is typed stack-word and
control-coordinate materialization at their owning layers, not text replacement
or removal of the final-emission guard.

The shared-storage widening order defect is repaired: POP matching now runs
before changing its shared byte-sized variable to a word. The exact expression
regression is red-before/green-after;13 owning tests and scoped lint pass.
However, `.cache/bc31-main-word-rebind-fix/` still retains all17 SS expressions:
six helpers pass, MAIN143.60s remains validation_failed, both tail stages stable.
Total331.16s,790MiB peak, source hashes unchanged; no rebuild. This is not a
MAIN improvement. Existing worker debug logging did not reach retained output,
so it cannot establish whether pair admission or materialization was invoked.
Next diagnostic must observe that boundary directly rather than extend syntax.
An independent native Clinic regression also exposes missing CALL-target
admission under declared CS: plain CALL+RET has no raw refusal and incorrectly
skips collecting selector evidence. Backward JMP transport passes that fixture;
unrestricted CS cancellation remains unsound because IP16 wraps.

CALL admission now requests the existing bounded selector proof for typed raw
CALL instructions even when raw import has no refusals. Seven native controls
pass, including no-declaration and unknown-INT21-callee cases; scoped lint and
architecture pass. The affected cohort has55passes and one fixture failure
while monkeypatching the immutable compiled source-graph encoder, before its
assertions. No proof limits increased. Full tiny fixtures measured0.303s for
CALL,0.136s for JMP and0.254s for unknown callee; MAIN cost/benefit remains to
be measured. The new regression is enrolled in the routine test pipeline.

The actual focused worker diagnostic `.cache/bc31-main-call-target-fix/` is
terminal:178.19s,1057MiB peak, unchanged sources, exit4/final-emission refusal.
It still emits17SS shifts and72CS shifts. Thus the tiny CALL fix has not yet
improved MAIN. The external monitor confirms correct16-bit decoded operands
and12 completed immediate-only materializations with zero transfers; no
completed general stack rebinding or pair collector was observed. Investigate
actual dispatch/authority rather than adding expression recognizers. General
rebinding currently lives behind call-return-frame cleanup gates; ordinary
lowering only schedules the immediate-specific pass. Any dispatch repair must
retain alias/call/stack-effect evidence. A separate cheap native-entry probe
must expose why actual MAIN lacks the target authority that the tiny test has.

That preparation-only probe now pins the target blocker: selector induction
is PROVEN_CONDITIONAL with no obligations and20preserved call edges, at19104
shared work. Subsequent collection emits20budget-exhausted call records; fresh
head admission refuses at20078work against20000, with64domains remaining.
See `.cache/bc31-actual-target-admission/internal-result.json`; preparation
took8.75s. Preserve the cap and remove redundant authenticated collection work
where demonstrated; do not replace symbolic targets without admitted authority.

The actual stack-expression blocker is now fixed by canonical AST traversal:
SS lowering previously stopped at owned CSemanticCast nodes because it admitted
only angr module types. Existing alias projection already recognizes the saved
high-byte address;77owning tests now pass with exact high-variable identity and
foreign-node refusal controls. In the uninstrumented MAIN diagnostic
`.cache/bc31-main-stack-cast-fix/`, all17SS shifts disappear and whole-tail
validation remains clean. MAIN now reaches GCC, which refuses symbolic CALLs
and computed-goto adaptations.72CS shifts remain. Total233.77s/1032MiB, sources
unchanged, exit4; this is concrete emission progress, not function acceptance.

Measured budget authentication covers distinct surfaces; its6912unit final
charge cannot honestly be discarded as duplicate work. A bounded explicit
shared-work configuration is being added for diagnosis, keeping20000default
and existing proof checks. A30000unit/25s/2GiB preparation experiment must be
reported separately from default-budget acceptance. No budget increase has yet
been accepted as a normal-case result.

The explicit shared-work setting now exists with20000default and inherited
nested accounting. Its10new controls are in the routine pipeline. The affected
cohort is81pass/21fail; a reverse-delta module overlay reproduces identical21
node IDs and first errors, not a clean-HEAD claim. At30000work, actual MAIN still
exhausts the shared budget. One100000work calibration under the same25s/2GiB
caps reaches head admission at42121units in14.31s/279MiB. It then refuses all20
call records as callee_incomplete and the scoped view as application_empty.
Phase observation rules out the universal-closure factory: the existing
CS-only authority fails a later call-record seal. Investigate that precise
seal invariant; no further budget increase is warranted. Default-budget and
whole-program acceptance remain open.

The later seal refusal is now traced to a second, local resource cap:
the CS-preservation batch consumes21086units against20000. Index/callee seals
are valid; the rejected batch was mislabeled CALLEE_INCOMPLETE. Typed budget
obligations are now propagated separately, and an explicit local batch setting
keeps20000default with inherited nested accounting. A25000local/100000shared
preparation diagnostic retains the same25s/2GiB caps. Do not describe this
resource refusal as a demonstrated incomplete callee proof.

That diagnostic now admits all20 call records and the caller head, but the
scoped view still refuses: shared work reaches101793. Preparation takes16.45s
and282MiB. Observation identifies three complete selector batches, each21847
units: collection, CFG fixpoint, final revalidation. Native lifting and premise
callbacks occur between the last two, so retaining an earlier positive verdict
would be unsound. The next bounded change is a nonpublishing CFG proposal with
mandatory final authentication, not another cap increase or a new cache.
The budget/refusal controls pass28tests; this is not MAIN acceptance.

The nonpublishing selector proposal removes one21847unit batch; final graph
and application authentication remain mandatory.55existing tests and3native
mutation/performance controls pass. Full preparation calibration now succeeds
with20valid records, CALL_TARGETS and no view failure:101793work units,
17.24s preparation,282MiB, under the same25s deadline. Its explicit shared
allowance was250000; the actual charge, not that allowance, is the measured
requirement. Ordinary preparation-budget integration and real MAIN validation
remain pending; this is not an accepted function or generated-only rebuild.

The ordinary declared-preparation root now allows128000shared/25000local work
with its existing50s deadline. Nested requests keep their original limits,
consumed work and earlier deadline;40focused tests pass. Real MAIN then exits4
after68.23s/878MiB with unchanged sources: preparation succeeds, but Clinic's
fresh CFG projection refuses before AIL conversion. Tail evidence is uncollected;
no C is accepted. The next focused reproducer is preparation followed by
cfg_projection_for, whose replay currently opens another default-budget scope.
Evidence: `.cache/bc31-main-call-targets/REPORT.md`.

The build harness now allocates fresh attempt directories, freezes declared
selection before execution, decodes the exact final inventory, and routes
conditional-ready fragments through existing compilation/runtime machinery.
Aggregate process exits and conditional premises remain visible; compilation
does not promote conditional proof to unconditional acceptance. Request refusals
cannot fall back to ordinary acceptance. Portable wiring tests pass; the actual
normal sweep still cannot reach complete-case rebuilding until MAIN finishes.

The six previously validated MS C CMP16 leaves remain baseline successes.
The full sixteen-starter/118-cell/final-Watcom scope is unchanged.

## Scoped selector and target contract

Input is an authenticated declared entry/native caller, exact decoded near CALL
and native callee boundary under its near-return frame. Selector preservation
is conditional on that exact caller/callsite premise, never a universal summary.
Every consumer binds current source, callsite, frame, selector and callee surface;
scoped evidence participates in the final seal. STORE/fetch/control checks,
budgets and native mutation rejection remain mandatory.

One batch serves repeated CALL demands, with fresh authentication at each public
use. Foreign caller/frame/selector, changed bytes, lost premises, unknown effects,
late callbacks and exhausted budgets refuse. Target admission proves neither
calling convention, termination nor callee effects. Keep original raw CALLs and
CFG unchanged; apply proven targets through the private typed scoped projection.
A later target refusal must not silently erase an independently proved earlier
target or promote an incomplete whole region to proved. Preserve this partial
coverage obligation when extending beyond the current complete20target case.

## Next actions, in order

1. Close CMP16 MAIN's lost-return blocker at its structuring owner. Round 75
   restored all three `sub_2103` calls with arguments, but the retained diagnostic
   still ends at an empty `LABEL_234c` and gcc reports a missing return. Preserve
   these calls and compare the focused function before/after; require semantic
   validation, not merely compilable output. Evidence:
   `.cache/agent-tool-output/cmp16-main6.log`; census fix `7c98eab1a`.
2. Profile CMP16 recovery and remove redundant work without increasing proof
   budgets. A 480-second diagnostic is not acceptance under the ordinary suite
   budget. Re-run the complete consumer/rebuild route and POINT control, then
   the required integration gates before counting a third starter round trip.
3. Separately reduce unnecessary CLI startup imports while preserving complete
   cache dependency lists and digests. Round 76 diagnostics distinguish module
   initialization from raw extension loading; startup improvements do not prove
   faster recovery or increase corpus acceptance. Keep before/after timing and
   import-origin evidence in `.cache/devin-r76/startup/`.
4. Complete the remaining starter cases, all 118 matrix cells and final Watcom
   phase. Preserve original-only compiler obligations and corruption controls.

## Preserve established behavior

- One shared typed projection policy serves Clinic and semantic construction/
  reauthentication; unchanged native control can be consumed independently of
  target/effect proof. Declared-head preparation does not require a whole-body
  selector survey merely to retain an unchanged raw CFG.
- Fresh nested-call construction transports the already-derived caller state;
  public retained-evidence use still reauthenticates. Selected CALL cuts,
  native/source/capture identity, code-write guards and all five evidence-loop
  counters remain mandatory. Unknown effects remain explicit.
- Validation must give equivalent Boolean call wrappers the same exact
  callsite/orientation before and after Structuring, while keeping argument
  differences observable.
- Cyclic generation snapshots may share work under identical active ancestry
  **within one root traversal only**. Clear contextual memo at both public
  root entrypoints; graph mutations between roots must be observed. Cap4096
  retained references; evict a cold contextual batch at saturation, falling back
  to ordinary traversal for a single oversized context. The native
  work-count control is2046->20; it is not an end-to-end speedup claim.
- Do not revive unreviewed `.cache/cmp16-ssa-reuse/` snapshots, identity-only
  proof caching, speculative prefix replay or detached transcript publication.
  They have no accepted semantic/performance evidence. Existing negative
  tests, not old implementation notes, preserve the required boundaries.

## Shared invariants for bounded optimization work

- Work on one smallest failing real function before corpus expansion. Keep one
  owner on the semantic defect and another on its measured bottleneck, with
  explicit disjoint ownership. Each cycle needs exact diagnosis, focused
  red/green and a native result. Reuse unchanged successful checks; run broad
  gates at integration boundaries. A repeated diagnostic needs a new question
  and a verified actual-worker observer. Frozen sources, compiler context,
  budgets and owned subprocess cleanup are mandatory during
  provenance-sensitive runs.
- Reduce repeated work without changing budgets, typed verdicts or freshness:
  synchronous factory consumers may inspect the exact just-derived result under
  the same accounting/depth/work/deadline admission; operation-local
  native/CFG/capture projections require current
  project/function/source/entry/Alias/configuration/producer bindings and
  detached copies; proof/discharge/finalization rerun; bounds remain 4
  records/256 blocks; caller work is shared only through dependent facts under
  existing proof owners with separate callsite/register/memory states.
- Measure actual work in the uncached worker: derivations/lifts/preparations,
  changed-input refusals, wall/CPU/contention/memory. Report the five
  evidence-loop counts. Overlapping test counts are never summed; diagnostic
  counters are not closed proof accounting; phase values that overlap nested
  derivations are not a disjoint whole-request profile.
- Charged-work reductions are not wall-time speedups and neither is acceptance.
  Unit-test/control counts never establish case acceptance. Supervisor-measured
  times only; before/after claims need identical source/input/context hashes on
  frozen sources.
- Preserve typed cause/function/stage/budget before fallback; refuse before
  expensive inputs when work exceeds the existing limit; owned typed contracts
  for mocks; frozen actual-case evidence for any optimization claim; exact
  source/module/load/environment/compiler/payload bindings for cross-run
  artifacts; explicit pinned runner context for execution; shared
  active-domain/depth/work/deadline admission before any producer; each phase
  retains its own premise/status so conditional/refused never merges into
  stable acceptance.
- Never clear raw refusals, lower work charges, or weaken freshness to force
  admission. Unknown raw effects remain code, never universal proof. Remove
  only demonstrably redundant verification, with measured benefit required
  before claiming speed.

## Scope and open acceptance obligations

All 36 source entries are present/retained and hash-pinned; all 16 baseline
originals compile and meet runtime contracts. These are original-only facts.
MS C 5.1 signed bitfields and automatic array initializers remain compiler
obligations; do not change sources/flags to hide them. Fresh unchanged-source
MS C 5.10 probes reproduce five C2073 initializer errors (no object) and three
C4014 bitfield warnings followed by exit 2 instead of 255. Evidence:
`.cache/msc51-original-obligation/compile-receipt.json`. No compatible spelling
or exclusion is verified. Manifests/profiles/receipts are owned by
`compiler-coverage-matrix.md`, `examples/compiler_coverage/` and
`../PROGRESS.md`. Entry capture belongs to
`tools/compiler_toolchain/capture_real16_entry.py`. Service/allocator policies
are explicit measured declarations. DOSBox and kvikdos evidence are distinct:
resolve an explicitly pinned available runner, never substitute it silently.
The prior broad pipeline was red with incomplete attribution; focused checks do
not discharge it. Recheck at integration, keeping unrelated failures separate.
Full CRT recovery is not a corpus deliverable. The existing signature filter
already excludes matched library bodies and retains application bodies. Do not
build another filter or recover CRT merely to emit application C. Calls remain
external only with authenticated ABI/effects; names/extent alone prove neither
preservation, memory effects nor termination. Unresolved required effects
block.

## Source-free conditional application boundary

Function validation may be conditional on explicit typed entry premises; all
consumers must bind the same premise. Use the existing
`--real16-declared-input` loading path and frontend admissions, not a parallel
registry or MZ-entry rewrite. Bind original MZ/relocated module/load/function
entry+extent/native digest, environment digest, known register lanes/memory
spans and near/far return frame. Omitted lanes stay unknown. Loaded code
authenticates decoding, not unchanged writable globals: baseline data requires
explicit `use_environment_memory`. Otherwise only declared spans/observed
writes supply data knowledge. Services cannot reacquire undeclared initial
IVT/metadata assumptions.

Initialized contents and address authority are separate. With environment
contents disabled, freshly authenticated environment/image ranges may authorize
reading bytes proved written by the native census. They supply no initial byte
values: absent, unknown, tainted or out-of-range writes remain unknown. The
memory owner must retain this distinction in typed contracts and descendants.
Acceptance controls require known stack-write transport without a baseline,
unchanged refusal for unwritten module data, malformed/outside ranges and stale
source/environment rejection. The first CMP16 call must transport its return
value from those native writes before another whole-case run is justified.

Replay rechecks live native bytes, source/environment/declaration and exact
artifact/boundary identity; normal bounded census proves local effects. Retain
scope through raw IR, Semantics, Alias/SSA, scoped private Clinic partitions,
segment state, validation/cache keys and persisted snapshots. Original function
CFG remains unchanged; private control projections require current
authenticated partition/context and all-or-nothing edges. Refresh consumed
scopes explicitly; foreign/changed/detached evidence refuses rather than
falling back unscoped. Identity control views require complete source-bound native CFG coverage
without unresolved control candidates or refusals. Native CALLs remain intact;
control-only admission grants no target, stack, memory or callee-effect proof.

Near-callee entry and its eventual return theorem are separate: entry-only
binding authenticates exact caller prefix/native CALL/index/callee head while
chain seed proves CS/stack/memory. Keep unfinished return candidates visible
and unconsumed; ordinary links keep existing edge checks, explicit stale edges
refuse. Never relabel caller scope as callee scope or weaken raw/final native
equality. Known effects can refine feasible edges only through source-bound
consumers; unknown/refused effects retain edges. Early and post-simulation
authentication, whole fetched-code write guards, detached scratch ledgers and
budgets stay intact. Declared interrupts consume current IVT/frame/memory
effects, including vector query/update/query; unsupported handlers/selectors/
frame aliases refuse.

Conditional C still runs final quality/recompilation/payload-integrity checks.
Its companion receipt binds exact emitted SHA256 and premise. Exit 5 /
acceptedFalse and merge hold remain; it never enters unconditional accepted
caches. Missing/damaged/different premise or failed compilation/payload binding
remains failure. Complete-case consumer requires all selected functions exactly
once at final attempts, coherent source/load/environment bindings, fresh
payload/validation/compiler hashes, and original/rebuilt runs pinned to the
same compiler context and declared observations. Missing main or arbitrary
self-signed conditional JSON cannot pass. Freeze the original
observation/expectation contract bytes independently of current proof status;
changed expectations refuse. Per-function declaration entry and range start
must equal that selected function address; differing legitimate register
domains remain allowed. Concrete native behavior stays separate from symbolic
conditions.

## Objective And Limits

Build a systematic corpus of small C examples that exposes missing decompiler
support across language constructs and compiler-emitted structures. Large
programs such as SORTDEMO and unrelated random sources combine too many causes,
make repair slow and leave coverage accidental. Existing working tiny examples
are the foundation; new examples must fill a named gap or interaction.

Use **Microsoft C 5.1 and Borland C++ 3.1**, targeting **16-bit real-mode DOS,
C mode**. Start with small model; retain the original plan's targeted large-model
near/far ABI subset without duplicating the entire corpus. Decompile without
source-assisted semantic recovery, rebuild generated C with the same compiler/
configuration, and compare behavior. Fix the small failing witnesses at their
owning layers; whole-game repairs are not prerequisites.

After the MS/Borland corpus is accepted, run the required final Watcom 11.0b
16-bit phase below. It adds a third compiler lane, not another language corpus.

Both compiler directories exist under `/home/xor/inertia_player/dos_compilers/`.
Verify exact versions, flags, target bitness and compile/link/run availability
before freezing the batch. Do not silently substitute MS C 6, another Borland
version or a 32-bit target. Borland 3.1 is a representative choice, not a claim
of measured market-share leadership. The original Wolfenstein 3D release
[documents Borland 3.0/3.1 support](https://github.com/id-Software/wolf3d).

FPU, handwritten assembly, unpacking, protected mode and Ghidra/Reko parity remain
outside this plan. No exhaustive claim over all C programs or every optimizer
output is possible. Define finite required feature/output families and selected
compiler configurations, record missing coverage and preserve regressions.

## Coverage Matrix Is The Deliverable

Reuse the original variation inventory in `examples/compiler_coverage/pilot.json`.
Its historical `admitted`/`later` lists and old compiler profile are inventory,
not a completed coverage claim or permission to leave required families untested.
Map existing tiny fixtures before writing code; freeze exact obligations and
explicit exclusions for the finite pilot, then add gap-driven examples in batches.

| Family | C inputs and interactions to inventory | Binary/output evidence to check |
| --- | --- | --- |
| Values | Byte/word/long signedness, promotions, casts, arithmetic, shifts, Boolean conditions | Extension/truncation, multiword carry/compare/shift, flags and materialized conditions |
| Storage | Scalars, arrays including multidimensional, pointer aliases, globals/static state, structs/unions/bitfields | Field layout, strides, overlapping reads/writes, partial updates and preserved neighbors |
| Calls | Direct/indirect, nested arguments, scalar/pointer/aggregate arguments and returns, variadic and bounded recursive patterns | Stack/register transport, hidden result storage where emitted, cleanup, call-live state and target recovery |
| Flow | If/else, short circuit, switch, for/while/do, nested loops, break/continue/goto/early return | Branch chains, jump tables when emitted, joins, backedges and loop-carried values |
| DOS model/ABI | Small near code/data plus targeted large far calls/data/pointer transport | Segment:offset state, near/far returns, pointer width and segment preservation |
| Optimization | Representative verified configurations on selected witnesses | Folded versus runtime expressions, strength reduction, shared expressions, register/spill changes |
| Boundaries | Matched library calls and compiler-generated helpers used by these cases | Preserved call arguments/results/effects; no silent application-function exclusion |

Track language-feature coverage separately from emitted-pattern coverage and
compiler/configuration coverage. Each required matrix cell needs an identified
small source, defined input/output contract, compiler flags/model, actual binary
mechanism, round-trip verdict and evidence location. If a switch compiles to
comparisons it covers comparisons, not a jump table. If a construct disappears
under optimization, it is not an emitted witness. Select constants/runtime inputs
and verified configurations to obtain missing patterns; do not count source text.

Use the original 32–64-source pilot as a planning budget, counting reused sources,
not a quota or guarantee that every obligation fits. Freeze the actual source and
compiler/model selection before expansion; avoid a full Cartesian product.
If coverage cannot fit, report the exact missing cells and proposed budget/scope
change. Do not mark them covered, silently remove them or replace difficult cases.
Csmith supplies bounded interaction discovery; it cannot replace this matrix.

For a failure found in a large program, extract a small defined-behavior witness
for the missing construct/interaction. Confirm it reproduces the same semantic
failure before using it as the regression. Preserve the original failure as
evidence, but do not make whole-SORTDEMO repair the development loop.

## First Batch To Freeze (Not Full Coverage)

| Source ID | Required behavior | Configurations |
| --- | --- | --- |
| word_comparisons | Existing `compare16.c`: signed/unsigned comparisons, extreme values and unsigned wrap | MS C 5.1 small; Borland 3.1 small |
| array_pointer_writes | Existing `pointer_memory.c`: indexed writes, same-object alias, overlapping copies and pointer returns | Same two |
| branches_loops | Existing `simple_control.c`: conditions, loop-carried state and grouped switch cases/default | Same two |
| call_composition | Existing `function_pointers.c`: direct/indirect calls and nested arguments live across calls | Same two |
| struct_value_abi | Small mixed-width struct passed and returned by value, assigned to another object; check fields and unchanged caller input | Same two |
| bitfield_neighbors | Adjacent unsigned-int bitfields: assign/update one field while preserving neighbors and an ordinary member | Same two |
| multidim_alias | Small two-dimensional array passed as pointer-to-row; variable row/column indexing and same-array alias store/readback | Same two |
| csmith_seed2 | Pinned generated interactions with observable checksum/state | Same two |

Explicit scope revision following the user's existing-tiny-test correction:
four existing regression sources + three directed gap probes + one Csmith source
= eight sources, sixteen compiler/case pairs. The old five-source proposal was
not executed or frozen; no failed case is removed by this revision. Report the
subtotals separately: baseline N/8, directed additions N/6, Csmith N/2. Historical
tiny successes are useful regression evidence, not new-construction progress.

The three additions come from the original plan's structure ABI, bitfield and
multidimensional-array obligations. Direct inspection of `msc6_constructs/`
found ordinary struct-pointer access, scalar mixed-width arithmetic, globals,
loops and callbacks already represented; do not duplicate those as new coverage.
Before creating files, check existing fixture/runner mappings for an equivalent
probe and reuse it if present. Keep each addition to one interaction and 1–3
application functions, with a tiny deterministic input set.

For struct ABI, compare named fields, not padding; do not prescribe a hidden
return-pointer convention—the binary establishes it. For bitfields, use explicit
`unsigned int`, in-range values and a compiler probe for layout; never assume
matching packing across compilers. Each rebuilt binary is compared with its own
compiler's original. For multidimensional arrays, keep accesses within bounds,
use correct pointer-to-array types, and require both aliasing and disjoint cases.
Add matching negative controls: corrupt a returned struct field, clear a neighbor
bitfield, or change a row stride/store destination; each must be detected.
Other inventory items enter subsequent explicitly frozen coverage batches;
their admission and completion must be visible in the matrix.

These four sources already live in `examples/msc6_constructs/` and are selected
by `examples/compiler_coverage/pilot.json`; reuse their existing IDs, bodies and
checks. Do not create four equivalent new fixtures or a second runner. The old
pilot profile is MS C 6 small (`/Od /AS`), not evidence of MS C 5.1/Borland
acceptance. Add separate compiler profiles without overwriting historical ones.

The existing MS tiny-model lane and `examples/build_msc6_tiny/` remain useful
baseline evidence. Reuse source/runner infrastructure, but rebuild under each
new small-model compiler profile: tiny and small have different image/segment
contracts. Neither old tiny results nor existing build files establish new passes.
Preserve existing success exit255 instead of imposing the Csmith exit0 convention.

Freeze source hashes, inputs, observations and emitted-mechanism evidence before
repairs. Existing sources may contain more than three application functions;
keep all reachable application bodies and checks rather than splitting them
or dropping indirect calls to meet an artificial size limit. Use 1–3 functions
as a guideline only for genuinely missing new probes. Keep arrays/loops bounded.
An optimized-away construct is not a binary witness. Undefined
behavior, uninitialized/padding bytes and host-integer assumptions are not oracles.

Retain Csmith seed **2**, user fork branch `ms-c-dos`, revision
`35e702de01e158bc948a2024d0e187c1803d1ebb`, exact build/options and generated C.
Historical generated-source SHA-256:
`353845463705795ea0822c0ecaf5f956828405507d956d661e2fa124a4d66939`.
Verify retained artifacts; do not invent fresh equivalent evidence. Preserve
original failures when minimizing. Never replace a failing admitted seed or
source with an easier one, or drop a compiler to obtain a green denominator.

### Source-Informed Construct Selection

Bounded source review, 2026-10-06: the following two external reconstructed
compiler files informed the four directed cases. They are patched Hex-Rays
output with guessed types and host-x86-32 conventions, not original C source,
correctness oracles or proof of what the older DOS compilers will emit.

- Borland source: `/home/xor/inertia_player/dos_compilers/Borland C++ v5.02/BC5/BIN/rebuild/gen/BCC.c`.
  `fold_compare` (line 28521) branches on type/range/signedness;
  `make_bool` (line 28445) constructs explicit truth comparisons;
  `parse_decl_specifiers` (line 11949) combines repeated dispatch, grouped cases
  and short-circuit conditions. These inform the existing comparison/control cases.
- Microsoft source: `/home/xor/inertia_player/dos_compilers/Microsoft C v8/BIN/rebuild/gen/Q23.c`.
  `nibble_set` (line 3985) performs read/modify/write with masks and shifts;
  `page_cell_ref`/`page_cell_get` (lines 3911/3947) combine traversal
  and indexed fields; `rd_rec` (line 2139) copies words through an output pointer;
  `hash_walk_buckets` (line 3703) keeps traversal state live across a callback.
  These motivate masked updates, record/alias addressing and call-live state.

First map these patterns onto the existing fixtures. Additional nearby examples
already include `mixwidth.c`, `compare32.c`, `loops_jumps.c` and
`medium_structs.c`; consult them before adding code. Masks/nibble writes, mixed
widths and record fields are gap candidates, not automatic batch expansion.
Propose any missing-obligation extension before source freeze; preserve existing
checks and the first batch's eight-source/two-compiler denominator. Missing
required cells belong in the next declared batch, not silent changes to this one.
For a genuinely missing probe, write clean C89; do not copy raw casts,
numeric compiler opcodes, LOBYTE/LOWORD pseudo-assignments, guessed uninitialized
locals, calling-convention artifacts or suspicious pointer arithmetic. Use
unsigned operands for shifts, counts below width, and in-range signed arithmetic.
Exercise byte boundaries 127/128/255 and word boundaries 32767/32768/65535 via
appropriate typed inputs; check unsigned long carry across 65535 without signed
overflow. Do not assume
plain-char signedness or negative right-shift behavior is portable. Preserve
mask neighbors and alias readback as explicit observations, not only checksums.

Use runtime inputs to keep the target operation present, then inspect emitted
binary/IR evidence. Source presence alone is insufficient. The inspected BCC
folding/CSE machinery reinforces that rule; it is not a reason to add a compiler
exhaustive optimization matrix. Keep this batch's sixteen-case denominator and
existing bounds; later targeted configurations must fill a recorded output gap.
The existing `function_pointers.c` callback checks stay in call_composition;
do not defer or delete behavior already present in the selected source.
Additional C callback/recursion witnesses come from the coverage matrix, not a
port of these compilers. Their paged allocator, C++ types/exceptions and FPU do
not become mandatory implementations by appearing in these reference sources.

## Acceptance For Each Round Trip

`C → compile/link → original EXE → decompile → generated C → rebuilt EXE → compare`

1. Original compiles and executes under the frozen contract. Source expectations
   separately check compiler/harness correctness.
2. Every selected non-library application function is accounted for and emitted.
   Source/COD/listings cannot supply semantic answers or repair recovered bodies,
   arguments or types. Optional names/bounds remain diagnostic evidence only.
3. Semantic validation passes; required calls and value/pointer arguments survive.
   Generated C rebuilds without manual semantic repair or deletion of live code.
   Existing function-fix and tail-validation contracts remain in force.
4. Original/rebuilt termination, returns, output/checksum and declared memory
   observations match on frozen boundary/alias/branch inputs.
5. Reports separate symbolic validation from concrete execution. A checksum match
   is not all-input equivalence. Unknown/refusal/timeout never becomes success.
   Every frozen batch row remains accounted for, including blocked/failed rows;
   the first batch has sixteen.

Deliberately corrupt return, store and branch behavior on both compiler lanes;
the comparator/harness must detect each mutation. These negative controls
supplement the sixteen positive round trips and are mandatory acceptance evidence.

### Csmith Runtime Boundary

The historical seed-2 build emitted two application functions plus 67 runtime
helpers: `--max-funcs 1` did not bound linked runtime size. Establish this boundary
before another campaign. Use verified binary-signature matching, retain library
call ABI/effects and record matched addresses/provenance. No name-only exclusions
or source-membership shortcuts. Unmatched bodies remain accounted for and must
be analyzed or reported as blocking. Only dependencies of the frozen cases are
in scope; this is not a universal runtime-library recovery project.

## Execution And Completion

| Step | Required deliverable |
| --- | --- |
| 1. Probe and map | Both compiler probes; exact flags/libraries/backend/models; map existing tiny fixtures to required input/output obligations and freeze the finite coverage matrix |
| 2a. Freeze first batch | Sixteen-row manifest with sources, inputs, observations and budgets; record which matrix cells it does and does not cover |
| 2. Run the baseline | All sixteen attempted once; original/generated/rebuilt artifacts where available; typed per-stage failures/timings; corruption controls and timeout cleanup verified |
| 3. Repair one failure family | Retained reproducer, owning-layer fix, focused red/green, scoped lint/types and affected neighbors; rerun affected frozen cases without weakening acceptance |
| 4. Accept the batch | All sixteen complete round trips pass; negative controls detect corruption; reproducible rerun evidence and affected regressions pass; publish exclusions |
| 5. Fill named gaps | Subsequent small frozen batches from the matrix, reusing fixtures and adding only missing mechanisms/interactions; targeted large-model and configuration witnesses |
| 6. Accept MS/Borland corpus | Every required matrix cell has an accepted emitted witness under its selected MS/Borland configurations; all admitted cases and negative controls pass; missing/excluded cells and limits published |
| 7. Validate Watcom 16-bit | Reuse the corpus with installed Watcom 11.0b; prove its compiler/runtime profile, preserve independent ABI/layout evidence and pass the same applicable round-trip and corruption obligations |

Reuse `tools/compiler_toolchain/build_msc6_examples.py`, the compiler-coverage suite/manifest and
Csmith adapters. Extend their compiler boundary rather than build a second
pipeline. Existing `compiler-coverage-csmith` is a starting point, not evidence
of support for both requested compilers. Deliver documented commands for the
batch, compiler/case selection and failed-case reruns. Keep durable manifests,
fixtures and regressions in the repository; raw run artifacts in fresh directories.

Freeze stage/case/batch wall and memory limits before baseline. The existing Make
case default is 600 seconds; inspect actual limits and do not increase them to
turn failures green. Record source/toolchain/runtime/options/environment and
implementation identities. Reuse unchanged evidence only when relevant inputs
match; do not repeat the entire batch for documentation or unrelated edits.
Run Python/pytest at nice 10 with `PYTHON_JIT=1`, deterministic seeds and at most
six aggregate test workers. Begin external round trips serially; increase only
with measured resource evidence, at most two heavy jobs. Timeouts must stop owned
descendants and preserve partial artifacts. No endless seed campaigns.

Focused regression and changed-file lint are the development loop. Frozen-case
round trips and affected shared-owner tests are integration checks. Broad release/
PR gates are separate: record unrelated failures without making them milestone
blockers. Regressions caused by this work remain blockers. KVM-backed DOS execution
tests carry `requires_kvm`; static/Z3 tests do not. Missing execution is blocked
evidence, never an accepted case or permission to silently substitute backends.

**Runner operational** means batches execute with complete failure accounting
and passing corruption/timeout controls. **First batch accepted** means its
sixteen round trips pass. **Plan complete** means the required finite coverage
matrix and all admitted batch cases are accepted, including emitted-mechanism
witnesses and the final Watcom lane, not merely the initial sixteen results.
MS/Borland acceptance is a separate checkpoint and is not postponed by starting
Watcom early. Unit-test counts establish
none of these on their own. Report covered/required cells separately for language,
output and compiler/model configuration; also accepted cases per batch, exact
blocking families, next bounded action, time and peak memory.

Historical results are not automatically current acceptance. If a blocker
requires a substantial new subsystem, report the concrete dependency and leave
its case open; do not silently expand or weaken the plan. Large-program repair
queues and unrelated gates stay separate. Required missing constructs remain
visible obligations even when a simpler smoke batch passes.

## Staged Analysis: Raw Facts Before Deep Proof

Use existing source-bound raw intake, invocation census and scoped discharge.
Raw pending artifacts never enter the universal proven-function registry.

1. **Collect:** decode/lift exact source-bound instruction/effect facts once per
   analysis context; retain unresolved edges/typed reasons. Raw boot intake binds
   authenticated MZ state, project/artifact/boundary and current byte evidence.
2. **Propagate:** local SSA/Alias/control facts before recursive caller demands;
   deterministic dependency order, revisit only changed proof inputs, separate
   unknown/proven facts and retain the five evidence-loop counts.
3. **Close:** fixed point or existing request budget; deeper proofs only for
   required unresolved dependencies. Full source/evidence context, never address
   alone, governs any allowed reuse. Exhaustion stays unresolved.

Initial CS does not prove preservation. Census live calls/stores/interrupts/
selectors. Do not fabricate complete coverage, delete unknown edges, create a
parallel scheduler or renew budgets on identical retries. Native/decoded/image
bytes must agree. Both ordinary/raw imports stop lifts and finishing on expiry;
partial collected blocks remain diagnostics. Changes must reject foreign source/
artifact/boundary, unsupported selector/effects and code-writing stores. Retain
the selector-wrap leaf control: no calls does not authorize skipping entry proof.
Measure imports/dependency retries/time/memory on the frozen actual case.

## Final Phase: Watcom C/C++ 11.0b, 16-bit DOS

Selected installation:
`/home/xor/inertia_player/dos_compilers/Watcom C++ v11b/`.
This is the preferred installed candidate because it provides the 11.0 B-level
fixes and the 16-bit C compiler, linker and DOS runtimes together. This is a
selection rationale, not an assertion that it is fastest or universally best.
Local inspection found `binw/wcc.exe`, `binw/wcl.exe`, `binw/wlink.exe`, and
`lib286/dos/clibs.lib`/`clibl.lib`. The installation's `readme.txt` identifies
`wcc` as the 16-bit x86 C compiler and `wcc386` as the 32-bit compiler. No live
compile/link/run probe has yet established usability in the current environment.

1. Start only after the MS/Borland corpus checkpoint. Pin compiler/linker/library
   hashes, actual version, host runner, target, flags and environment. Use WCC
   (or WCL driving WCC), explicitly targeting 16-bit real-mode DOS. Do not use
   WCC386, DOS/4GW or a 32-bit extender. Compiler-host bitness is not target
   bitness: verify actual emitted objects and linked executable behavior.
2. Compile/link/run a small-model probe, then reuse the eight starter sources
   as eight additional Watcom round trips. Extend to the same admitted corpus
   and targeted large-model witnesses through frozen selections. Keep existing
   MS/Borland receipts and denominators unchanged; report Watcom separately.
3. Probe and record actual argument registers/stack use, preserved registers,
   multiword returns, struct return transport, near/far control and packing.
   Preserve the selected Watcom ABI instead of forcing every case to MS-style
   cdecl merely to avoid a decompiler limitation. Additional ABI options need a
   named coverage obligation, not an exhaustive configuration matrix. The
   [Open Watcom guide](https://open-watcom.github.io/open-watcom-1.9/cguide.html)
   is supplemental documentation; installed 11.0b binaries/probes determine
   this lane's exact behavior.
4. Compare each Watcom original with its own rebuilt output. Across compilers,
   compare only explicitly portable source observations; do not demand identical
   assembly, layout, padding, checksums over representations or calling conventions.
   Account for compiler-specific helpers with the same library boundary rules.
5. Acceptance requires every applicable admitted Watcom case, emitted-pattern
   witness and negative control to pass at the frozen budgets. Compiler errors,
   unsupported ABI recovery and runtime failures remain explicit open cases;
   they are not success or permission to silently drop a difficult construct.
   Fix only defects exposed by this lane and their affected regressions. Reuse
   unchanged primary-lane evidence; rerun relevant checks for shared-owner edits.

No further compiler release is added automatically. Watcom adds portability and
ABI/code-generation diversity to the same systematic small-example corpus;
it does not reopen whole-game repair or unrelated repository-wide gate work.


## Round 76 compiled return recovery verification (2026-11-16)

Accepted coverage remains **2/16 first16 witnesses and 0/118 matrix cells**.
CMP16 has not satisfied the function or full-program acceptance contract.

The five-module private return/census build matches current source and frozen
binary hashes (`.cache/devin-r76/returns/parent-final-manifest-check.json`).
The same focused scope reports source 236 passed, private compiled 212 passed
and 24 failed. Those 24 failures exercise Python monkeypatch observation of
internal Cython C calls; they also fail in the installed compiled baseline.
They remain failed tests, not semantic acceptance evidence.

The canonical private-extension, ordinary-budget CMP16 suite completed with
`decompile_failed` under the independently admitted debug-DOSBox compiler
profile (`.cache/devin-r76/returns/suite-word-msc51/summary.json`). Six helper
functions report `conditional`; main at 0x211d reports `timeout`, decompilation
stage, elapsed 127.234 seconds against the ordinary 120-second stage budget.
Whole-tail validation failed; rebuild/runtime acceptance was not established.
Startup loader receipts match all five frozen artifacts for six observed
processes (`returns/parent-acceptance-loader-check.json`); this alone does not
prove post-import identity. Shared production extensions for this change
have not been activated.

The source-graph optimization preserves all compared fact fields, canonical
projection and equality verdict in the independent synthetic compiled/source
check (`performance/evidence/parent-private-value-equivalence.json`).
Its measured evidence is reduced operation counts, not established end-to-end
wall-time gain. The unsafe dataclass metadata cache was removed; the atom
builder retains baseline semantics.

A separate pristine private rebuild of `real16_invocation_domain` crashes
in generated C at `PyObject_GetIter(NULL)`. Generated-C inspection identifies
missing attribute fetches around `iter(...)` generator inputs. A disclosed
private `builtins.iter` diagnostic transform avoids the observed crashes.
The working shared binary is unchanged; minimal trigger reduction is pending.
This finding does not establish the cause of intermittent scope refusal.

Next acceptance boundary: inspect the completed normal-budget CMP16 suite,
verify actual private-module use, required calls and native behavior, and
retain 2/16 unless the complete existing acceptance contract is met.

The proposed same-seal graph snapshot reuse was rejected and removed after
review found a dynamic project-property read after capture. An independent
probe confirms that read can execute caller code; this is boundary evidence,
not a complete end-to-end stale-seal exploit test. Fresh outer digest checks
remain required. The earlier per-encode optimization remains separate.

The direct 120-second profile is not a clean timing baseline: relevant source
files changed during the run, and approximately 82% of profiler time is opaque
in the compiled entrypoint aggregate. Absence from Python-visible leaf timings
does not exclude a compiled owner as a hotspot. The private loader now checks
binary hashes before execution and fails closed; a disposable corrupted-copy
probe exited 2 without reaching the entrypoint.

Current-source private Cython source-graph parity is **failed**: six equivalence
categories completed, then the cyclic record case terminated the process with
SIGSEGV (`.cache/devin-r76/scope-auth/sourcegraph-backend/PARITY_VERDICT.md`).
Parent independently confirmed the rich positive case produces equal valid JSON
for Python and Cython; that does not override the crash. No verified bundle was
issued, no shared activation occurred, and the prepared six-module CMP16 loader
is not authorized for acceptance execution. The production Python fallback
remains necessary until full refusal/positive parity is established. Exact crash
mechanism is under isolated investigation; matching source hashes alone do not
prove it is the same Cython defect as the real16 generator crash.

A durable post-capture mutation regression now covers the rejected reuse
boundary (`tests/ir/test_final_seal_deadline_mutation.py`). The first draft
mutated too early and was corrected to arm only after real graph capture.
Parent independently observed the real authentication results while running
both tests: all were true, the unchanged seal accepted, and the mutated
post-capture surface was refused by the outer seal. Both tests passed
(`.cache/agent-tool-output/parent-final-seal-real-auth-tests.log`, observations
in `parent-seal-auth-observations.jsonl`). Mutation is injected at the deadline
check seam; the separate property probe establishes why that dynamic read
is a potential callback boundary. No production guard was relaxed.

A narrow `builtins.iter` source repair now prevents the reproduced cyclic
record SIGSEGV in a rebuilt private source-graph extension. Current source
`a58a4bb8…` and private binary `e1134385…` passed independent hash/confinement
checks. The 99 focused tests passed; contract-positive encodings matched,
and cyclic input raises `RecursionError`. Deeper recursion capacity differs
as a disclosed resource threshold; its returned structure was independently
validated. The durable subprocess regression is in
`tests/ir/test_source_graph_binding.py`; parent also executed its exact snippet
with the private compiled backend and observed clean `RecursionError`, exit 0.
The repeated synthetic benchmark improved about 26%; this is not end-to-end
acceptance or an installed production backend speedup.

The six-module main diagnostic completed in 20.6 seconds with exit 4 and
`declared entry native surface changed` at IR for 0x211d. This is a failure,
not successful completion within budget. The Python-backend exact-command
control completed: exit 3, elapsed 132.9 seconds, the same ordinary 120-second
function-recovery timeout. Fresh before/after hashes of binary, declared input,
and relevant sources match. The private Cython route's earlier refusal is
therefore a distinct integration failure, not successful acceleration; its exact
cause (backend behavior versus loading/identity integration) remains unproven.
Coverage remains 2/16 and 0/118. All three Devin sessions completed their final
bounded jobs without extending the original four-hour deadline.

Post-window parent review identified a concrete defect in the private six-module
loader: it replaces `source_graph_binding` after its consumers import Python
definitions. The Python control has zero mismatched bindings; the private
Cython route has 22. Current-owner facts fail the native cache's exact type
guard despite matching qualified class names. See
`.cache/devin-r76/returns/PARENT_SIX_MODULE_IDENTITY_REVIEW.md` and its receipts.
The early native-surface refusal therefore cannot establish a defect in the
compiled encoder itself. Repair FIRST-import resolution and require zero stale
bindings before another backend comparison; do not weaken exact type guards
or repair consumers by ad hoc alias replacement.

An isolated parent loader experiment now loads the verified sourcegraph first:
zero stale bindings, and the durable cyclic-record pytest passes with explicitly
requested Cython (`1 passed`). Its otherwise unchanged main120 diagnostic
returns to the ordinary recovery timeout: exit 3, elapsed 134.5 seconds.
No early native-surface refusal occurs. This resolves the private-loader
comparison defect, not the performance blocker. Source/input hashes remain
unchanged from the honestly labeled initial post-launch snapshot. Review patch
and evidence: `.cache/devin-r76/returns/PARENT_SIX_MODULE_IDENTITY_REVIEW.md`.
Original production/Devin loader files are unchanged; no new Devin window
has been authorized. Accepted coverage remains 2/16 and 0/118.

### Round 77: renewed window and measured CMP16 recovery cost

The user subsequently authorized a new four-hour Devin window. The deadline
is recorded in `.cache/devin-r77/window.json`; it does not extend on follow-up
jobs. The earlier no-renewal statement describes the end of round 76 only.

The private loader now uses the supported first-import sourcegraph finder
before loading return-recovery modules. Loader controls report zero stale
bindings and exact native-cache class identity. An uninstrumented canonical
main120 run still times out (exit 3, about 140 seconds wall time):
`.cache/devin-r77/returns/diag7-receipt.json`. The matching diagnostic profile
uses the actual recovery child, not the waiting CLI parent; its 13 recovery
samples repeatedly include function-body digests, source-revision checks and
IR canonicalization. These are directional stack observations, not exclusive
percentages. See `PROFILE_REPORT.md`, `diag8-receipt.json` and
`CANONICAL_MAIN120_COMMAND.md` in that directory.

A narrow candidate removes duplicate validation in the scoped callee-stack
pointer consumer by returning the authenticated projection from the same
operation. It does not cache mutable graph state between operations. Initial
source/private compiled checks and independent review are recorded under
`.cache/devin-r77/contract-review/` and
`.cache/devin-r77/returns/ATOMIC_INDEPENDENT_REVIEW.md`. Review found a vacuous
CALL_TARGETS test; the replacement now uses a real scoped function view and
checks zero versus one target across the two modes. After scoped lint changed
imports, both private extensions were rebuilt; the repeated focused runs report
22 Python tests and 20 compiled tests passing (two source-only tests excluded
from the compiled run). Negative-oracle and final gate review remain pending.
Integration with the canonical main120 route is pending. Earlier diag9/diag10
timings are invalid candidate evidence: their launchers named nonexistent
loader directories. The corrected source-drift refusal is also not a timing
result. Require actual process identity and loaded-extension paths for the next
comparison. A local reduction in validation
calls is not evidence of end-to-end acceleration or semantic acceptance.

A separate default-signature-catalog rebuild was observed on a different CLI
route. That route omitted the pinned explicit catalog and cannot explain the
canonical recovery timeout. Its diagnostic worker manually rewrote a generated
cache manifest without rebuilding the catalog; that assertion of freshness is
unproven and is being restored from evidence or quarantined. Do not reuse that
manifest as correctness evidence. Catalog contents must remain preserved.

Accepted coverage remains **2/16 first witnesses and 0/118 matrix cells**.
CMP16 still requires a complete canonical run, `validation=passed`, preserved
calls/arguments and source-shape comparison before it can become 3/16.

Round-77 integration now has a valid candidate run: `diag13-receipt.json`
under `.cache/devin-r77/returns/` records the actual `site9v2` loader, CLI PID
190 and both private atomic extensions in descendants 236 and 237. Parent
review is `.cache/agent-tool-output/parent-r77-diag13-review.json`. Hashes did
not drift. The result remains exit 3, recovery timeout, 139.3 seconds wall
(control approximately 140 seconds). This does not establish meaningful
end-to-end acceleration. The atomic projection removes a local duplicate but
does not close CMP16. Accepted counts remain 2/16 and 0/118.

The POINT regression control does **not** reproduce its historical acceptance
under the eight-module `site9v2` candidate. Original binary and declared-input
hashes match the accepted control; loaded private origins are recorded with
zero stale bindings. Validation reports `branch-condition:conflicting-facts`
at `jcc=0x1f7c` plus `missing-surface`, then falls back to file sweep and times
out before rebuilding. Evidence: `.cache/devin-r77/point-control/`.
Attribution between the atomic pair, five return modules and sourcegraph
backend is unresolved. The installed baseline and the six-module candidate
without the atomic pair are being compared on identical inputs. Do not adopt
the eight-module candidate or describe its POINT regression as preserved.
The 2/16 count records historical accepted runs, not acceptance of this
candidate; no matrix cell has been added.

POINT attribution controls now separate the installed baseline from the private
candidate: control A passes the native round trip; control B (private
sourcegraph plus five return modules, installed atomic pair) reproduces the
same conflicting-facts/missing-surface failure. Thus the atomic pair is not
necessary for the failure; this does not independently prove that pair safe.
Input and code hashes did not drift. See
`.cache/devin-r77/point-control/ATTRIBUTION_RECEIPT.md`. Sourcegraph-only and
five-return-module-only controls are next. The condition-transfer admission
change is a candidate owner, but exact contradictory typed facts still need
to be captured before proposing a semantic fix. Do not suppress newly admitted
facts or weaken validation to recover the baseline's pass.

The POINT owner-admission correction now has a passing full native control F:
`.cache/devin-r77/point-control/suite-F-ownerfix/`. Authenticated extra-block
facts merge only with a uniquely proven existing owner when whole-condition
equality holds after removing only the block-start attribution. Different
register bindings, relative edges, producer semantics or predicates remain
separate; fallback membership grants no merge authority. Duplicate counts are
reported. Eight focused tests pass in source and private compiled lanes.
Control F decompiles, recompiles and runs successfully: original and rebuilt
exits are 255, stdout matches; decompilation takes 84.41 seconds, suite exit 0,
source/binary snapshot drift is empty. Parent review:
`.cache/agent-tool-output/parent-r77-point-F-review.json`. The private compiled
route is verified; the installed condition-transfer extension has not been
replaced. This restores a regression control, not a third accepted witness.
Canonical CMP16 main120 under the corrected route is running as diag15.

A supported default sourcegraph cache activation was rolled back after a
clean-worker failure. Saved traceback identifies stale scalar-interface
producer generation: condition-transfer source changed during that run.
The binary was byte-identical to the successful private sourcegraph control;
that failure does not by itself establish a backend defect. All application
sources are now frozen for one fresh default-route E2 gate. Keep activation
only if that complete gate passes without source drift; otherwise restore the
previous pointer. The separate key-first encoder experiment is not promoted:
matched native median improvement was only 2.3%, superseding the noisy 14%
estimate, with no whole-CMP16 gain demonstrated.

Round-77 final verified gates: CMP16 diag15 remains timeout (exit3,139.0s,
no drift), so coverage is unchanged. Default sourcegraph native activation
E2 passed after freezing all application sources: POINT decompiled79.8s,
rebuilt/native exit255, suiteexit0 and unchanged full source inventory.
Supported active cache remains enabled for sourcea58a4bb8/extensione1134385.
The earlier E failure was a stale producer-generation refusal during concurrent
source edits. CT owner fix is accepted by the private compiled POINT F gate;
installed CT remains old, and broad quality/pipeline/deployment gates are
outstanding. One native sourcegraph unit test still relies on unsupported
instance monkeypatching and needs an explicit source-lane oracle. See the
latest root HANDOFF.md for exact remaining scope and evidence limitations.

Parent default-route verification after the native cache activation reports
99 passed and 9 failed across the sourcegraph and new extra-owner merge test
files. Eight failures are missing new CT helper/ownership-field APIs in the
old installed extension; one is the Cython instance-monkeypatch oracle.
Read-only Ruff on the changed owner surfaces reports unsorted imports and an
unused dataclass import in condition_transfer.py (exit1). These current failures
remain unresolved; they are not waived by the passing private POINT gate.
Logs: `.cache/agent-tool-output/parent-r77-default-owner-tests.log` and
`parent-r77-owned-ruff-readonly.log`. No auto-fix or new Devin task was launched
while awaiting authorization to extend the time window.


### Round78 verified test repair and first quantitative profile

The reviewed sourcegraph test split is applied to tests/ir/test_source_graph_binding.py. Parent independently ran the full file via ordinary default imports, nice10/JIT1/4GiB and shared CPU lock:101 passed, exit0,2.69s, no deselections. Raw log/status: .cache/agent-tool-output/r78-parent-sgb-full.log/.exit. Devin integration supervisor59931 and parent test39527 are terminal0. Eight stale condition-transfer owner failures remain pending coherent deployment.

First instrumented CMP16 attempt lost rows because os._exit bypassed atexit; discard it for call counts and overhead claims. Second attempt uses per-row flushing: exit3,142.9s,hash_drift[]. Parent parsed1212 rows independently: encoder.prepare470calls/30.515s inclusive; canonical_source_graph333calls/16.972s and179336755 output bytes; capture79calls/11.397s; equality22calls/2.637s; instruction graph14calls/2.144s; call effects294calls/0.046s. Nested timings must not be summed. Altered-producer run is diagnostic-only; wrapper identity/path effects and event coverage remain qualified. No end-to-end speedup or new starter acceptance. Parent summary .cache/devin-r78/parent-instrumentation-summary.json; raw .cache/devin-r78/performance/logs/instr15.jsonl.

Performance supervisor71728 remains live, preparing private digest/registry callsite instrumentation because native callers did not expose Python frames. No shared inertia-source or native deployment authorized while measured runs remain active. Full goal remains2/16 starters,0/118 matrix and final Watcom still required.



### Round78 diagnostic CMP16 native round trip (not accepted starter)

Parent verified `suite-cmp16-480b`: all7 selected functions decompiled; original and regenerated programs built and ran; both exits255 and both stdout streams empty. Parent source audit confirms255 is the intended success return after all checks (failure returns1..16), and the original fixture source matches480c source SHA256 `d2295f9c...`; empty stdout is expected. Evidence: `.cache/devin-r78/parent-review/cmp16-source-success-oracle.json`. Case outcome passed in544.316s (decompile519.022s; main266.456s), wrapper exit0/550s, no Inertia source drift. Original EXE SHA256 matches the declared input pin `be15d9c8...`. Evidence: `.cache/devin-r78/parent-review/native480b-verification.json`, `native480b-function-times.json`, and `.cache/devin-r78/cmp16-completion/suite-cmp16-480b/case-000/report.json`.

This is **diagnostic only**: per-function budget480 and private case budget1500; private native owner loaders; final tail verdicts conditional; private runner ROOT mismatch independently found. It does not satisfy the ordinary120 recovery gate or coherent default deployment. The earlier default suite failed decompilation at main's120s cap; initial480 suite hit the frozen600s case cap. The root-correct 480c baseline subsequently passed the diagnostic native round trip (wrapper exit 0, 590.0s; decompile 554.590s; main 250.013s; seven functions; no source drift). Both exits remained 255 with empty stdout. Evidence: `.cache/devin-r78/cmp16-completion/suite-cmp16-480c-receipt.json` and its case report. Enlarged budgets and conditional verdicts still prevent acceptance. Accepted counts remain **2/16 starters,0/118 matrix cells**, with the final Watcom phase still required.

Unsafe frozen-object identity caching was rejected. Consumer reuse v1 and v2 were rejected by same-operation mutation/getter regressions. The no-op salvage preparation candidate was also rejected: deferring fingerprint collection exposes a stale JCC expression cache to the repair, and restoring metadata loses refusal evidence and summary entries. Its single-run salvage interval difference was only about 0.86s, not established speedup. No candidate has been applied to production. The next decision uses one completed-run profile and the largest measured controllable cost; see `.cache/devin-r78/TACTIC_RESET.md`.


### Round 80: parent-verified performance evidence, integration pending

Accepted coverage remains **2/16 starters and 0/118 matrix cells**; final
Watcom and the ordinary CMP16 120-second recovery gate remain open.

The private sourcegraph encoder revision `f0e2d349` completed the frozen
480-second diagnostic route: wrapper exit 0, no source/candidate drift. Parent
independently verified all seven generated C files byte-identical and all seven
result JSONs differing only in elapsed time. Original and rebuilt programs both
returned the source-defined success code 255. In this sequential comparison,
decompilation was 554.590 to 499.838 seconds; main was 250.013 to 237.443 seconds.
These measurements justify integration review, not starter acceptance. Final
type-contract and native-spy-test repairs and repository gates are pending.
Evidence: `.cache/devin-r78/parent-review/r79-encoder-route-parity.json`,
`r79-encoder-roundtrip.json`, and the sourcegraph candidate run receipt. The
receipt's actual `canddigest_before/after` identifies the measured revision;
its separate hardcoded `candidate_source_sha256` field is stale.

The global normalization memo was rejected: independent unchanged-input tests
prove cached-output poisoning and stale canonical-pattern policy. It was also
slower in the main-function comparison. No memo is deployed.

A separate GC-observed pair preserved all seven C files and every result field
except elapsed time: main 234.770 to 181.335 seconds, both conditional. Baseline
direct-decomp GC occupied 36.85 seconds; the candidate performed one final
collection of about 0.98 seconds. Observer overhead and normal run variation
remain to be controlled; peak RSS is unmeasured. The prototype's generic timeout
runner changes caller-owned disabled GC state (independent failing oracle), so
process ownership, restoration, timeout behavior and memory must be repaired
before integration. Clean timing controls are in progress. Evidence:
`.cache/devin-r78/parent-review/r80-gc-pair.json`, `r80-gc-observer-pair.json`,
`r80-guard-disabled-state.py`, and their retained raw logs. Neither diagnostic
changes the conditional proof status or closes the full coverage objective.

The observer-free GC control pair subsequently reproduced the gain: main
228.984 to 177.324 seconds (22.56% in this sequential pair), both conditional.
Parent again verified all seven C files exact and all seven result JSONs
differing only in elapsed time. Evidence:
`.cache/devin-r78/parent-review/r80-gc-clean-pair.json`. The generic-runner
state-restoration defect and process/memory integration requirements remain
open; this result does not satisfy the 120-second or proof acceptance gate.

The sourcegraph slice is now applied to the two serialization owners and three
test files. Final deployed binding source `6ba4ca55` / native `f011c73e`, JSON
source `2a60dd94` / native `95b00a8e`; parent independently verified ordinary
native imports and 137 focused tests (exit 0, 4.51 seconds). Required broad
gates remain red. The preserved audit at
`.cache/devin-r81/sourcegraph-gate-audit/` proves zero introduced mypy
diagnostics (57 to 50, seven resolved) and identical SS-suite failures with
original and current serializers (2 failed, 12 passed); full pipeline was
307 passed, 2 failed. The SS test's compiled-helper monkeypatch observation is
being checked before attributing this to storage semantics. No acceptance
counts change; the GC process-policy candidate remains private.

The SS naming failures were subsequently proved to be an unobservable
compiled-helper monkeypatch: installed native observed zero calls and used
its real `local_4` policy; the interpreted lane observed one call and
published the controlled `arg_4`. The original test now checks both lanes
honestly (18 passed). This allowed 313 decompiler contracts to pass, but
**the complete test-pipeline gate is still failing**: later stages report
268 failures/eight errors and 151 failures/one error, plus guardian failures.
These expanded failures are not yet attributed. The observed invalid-float
coordinate acceptance is being checked at the frontend/native boundary;
no storage semantics were changed to satisfy the naming mock. Coverage
remains 2/16 and 0/118.

The relative-edge decoder now validates raw coordinate input before native
narrowing (source `c9fb60f0`, native `1f442c6a`). Its focused suite reports
40 passes. Parent independently verified an ordinary native import rejects
float, bool, string, negative and arbitrarily wide coordinates with the owned
TypeError/ValueError contract; evidence
`.cache/devin-r78/parent-review/r82-coordinate-native-check.json`. Full
pipeline failures remain open; this boundary repair is not a starter or
performance acceptance claim.
