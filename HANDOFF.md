# Active handoff — 2026-12-04 (compiler coverage; `real_mode_linear` split)

Use the standard .venv CLI for routine validation. The installed import hook
checks hashes and rebuilds stale local Cython extensions before import.
Compare forced source and native runs only for a suspected Cython-specific
behavior or a change to the compilation mechanism.

### Borland select_and_apply (0x2247)

At 0x225d the binary calls apply_twice directly. It pushes the value from
SS:[BP+6] and the callback word from SI. The partial C chooses between
the two callback offsets but emits `sub_2228()` and a bare return.
The final guard reports an expected argument count of two, an actual count
of zero and `call_stack_input_missing`. The CLI exits 4. Under the captured
entry the native prefix proves the argument words 0x2c2 and 5 and return
offset 0x310. The call-preservation collector returns DEPENDENCY_UNPROVEN
for this direct boundary. Changing captured SI invalidates the domain.
Reproduce with `ret-select.sh next-source-cli ret-bc-select` and
`ret-select-scope.py` under `.cache/agent-tool-output`. Logs are
`ret-bc-select.log` and `ret-select-scope2.log`.

The two declared selectors independently prove word arguments (0x2cd, 5)
and (0x2c2, 5). Both authenticate return offset 0x310 and refuse the
callee dependency. The earlier universal argument solve reported
CALLER_CLEANUP_UNPROVEN and CALLEE_STACK_EFFECT_UNPROVEN at 0x225d.
The machine continuation executes POP CX twice. Current cleanup recovery
consumes an ADD SP witness. The terminal result census sees 0x2228 but
cannot resolve it to an active function in this direct-entry CLI run.
See `sel-two-paths-{0,1}.log`, `sel-pass.log` and `sel-return-trace.log`.

The return-edge coordinate proof now recognizes the two adjacent word
pops at 0x2260 and 0x2261 as an exact four-byte reclaim. Their CX writes
remain in the IR, and the callsite summary still distinguishes this from
ADD SP cleanup. A POP followed by a PUSH remains an unproven reclaim.
Current CLI evidence retains only `CALLEE_STACK_EFFECT_UNPROVEN` for
the call coordinates at 0x225d. The actual C call still has zero
materialized arguments at the final interface guard. Evidence:
`sel-pop-coordinates-states.log`, `sel-pop-coordinates.log`, and
`sel-pop-tests.log` under `.cache/agent-tool-output/`.

In the scoped call into Borland `apply_twice`, the callee census contains
0x2234 and 0x223a, both decoded as `CALL DI`. The nested resolver asks
the direct-call index for both sites and receives no entry, even with an
invocation scope. The closure carries zero child proofs and zero call
retentions for those sites. Evidence: `sel-nested-binding-probe.log`.
The POP coordinate change leaves the normal `nested_arguments`
compiler payload byte-identical to the DOS-tested payload.
Evidence: `sel-pop-nested-payload-cmp.exit`.

The existing chained-prefix owner authenticates the state at the first
indirect CALL 0x2234 under both selector inputs. Selector zero reaches
CS:IP 01f5:02cd and selector one reaches 01f5:02c2. In both cases DI
equals the captured IP, the call-row SP is 65500, and changing IP in the
retained state revokes the proof. Replaying up to 0x223a without the
first CALL's return proof refuses the prefix. Evidence:
`apply-prefix-seal-{0,1}.log` under `.cache/agent-tool-output/`.

`prove_scoped_near_register_target_8616` authenticates the exact `FF D7`
bytes and binds the live DI value to the captured destination for each
selector. The real caller probes rejected a substituted target and an
altered snapshot. Focused semantics tests passed (54). Evidence is in
`register-near-borland-{0,1}.log` and `register-near-tests.log` under
`.cache/agent-tool-output/`. `CALL SP` requires different evidence because
the call snapshot captures SP after the return address was pushed.
In separate probes the existing whole-body stack proof reports a 2-byte
return delta for both bound targets, `dec_one` and `inc_one`. See
`register-near-leaf-{0,1}.log` in the same directory.
The same two targets also pass the segment-effect closure check with an
empty call census and preserved CS at every return. The closed native IR
contains no writes to DI or EDI. See `register-near-leaf-closure-{0,1}.log`.
The existing native boundary consumer replays the admitted callee's full
register and memory effects. It can use the ordinary body closure after
the register operand has been admitted as the boundary's target.
The scoped target evidence now projects CS:IP with the frontend's concrete
loader-coordinate rule. The Borland probes used this derived address to
look up both closures and rejected substitution of the derived address
(`near-boundary-loader-{0,1}.log`). The first prefix and its consuming
callee-entry scope share authenticated entry provenance for selector zero
(`near-boundary-scope.log`).
The nested resolver still needs to consume this binding in a callee-return
proof before replaying to 0x223a. The focused CLI remains partial (exit 4).

### Borland combine_args (0x2267)

The focused CLI emits a six-byte-parameter interface and fails the final
semantic guard on an uninitialized byte read at SS:BP-2. At 0x2272 the
binary pushes the full word product of the second input and 3, and at
0x2276 it reads that word into DX. In the initial emitted body the high
byte of that product is materialized, while the low byte of the same
stack word is read before assignment. A DOSBox comparison against the
36 original Borland bytes compiled the emitted C using Borland C++ 3.1.
For the three input words (0, 1, 0) the original returned 3 and the
rebuilt C returned 0 in the observed run. The caller supplied the six
emitted byte parameters explicitly. See `abi-combine.{c,log}` and
`abi-combine-dos/SAMPLE.TXT` under `.cache/agent-tool-output`.

The native IR import retains both component STORE bytes at 0x2272 and both
LOAD bytes at 0x2276. The two stores target SS:SP-2 and SS:SP-1 relative to
the incoming PUSH SP, and the loads use offsets 0 and 1 relative to the
incoming POP SP. The missing store is already absent in the first
post-structured-codegen C snapshot. Thus the lifted instruction has the
write and the final C has lost it. See `mul-ir.log` and
`abi-combine-stages.log`.

The native invocation census previously refused at the first IMUL, 0x2270.
The importer emits both its signed widening product and a fixed-width
`Iop_Mul32` row used by the flag calculation. The scalar effect registry
now admits exact fixed-width multiplication through the shared width and
operand checks. Known constant products are reduced modulo their result
width. Unsupported division and malformed effects still refuse.

The native prefix now reaches the PUSH 0x2272, POP 0x2276 and RET 0x228a.
For declared words (3, 4, 5) it proves AX=50 at the return. For the separate
declared words (0, 1, 0) it proves AX=3, agreeing with the original DOS
result. The latter run derives the low product byte 3 at the first PUSH
and DX=3 after the POP. See `mul-prefix-fixed.log` and
`mul-prefix-010.log` under `.cache/agent-tool-output`.
The same checkout's standard CLI still exits 4 with the uninitialized
SS:BP-2 read in C (`mul-stock-fixed.log`). The focused 122 tests and
changed-file lint passed.

The first angr C snapshot still has both stores at 0x2272. Per-owner
snapshots track them through SS lowering. The low-byte store disappears
exactly between the control-stack-escape and callee-save prune timing
points. The prune can associate the first PUSH AX with a later POP AX
despite the intervening POP DX. The outside read of that slot is live.
See `low-core-1.txt`, `low-owner-states.log` and
`low-timeline-states.log`.

An independent diagnostic DOS reconstruction restored only that one
assignment. Borland C++ 3.1 then matched the original on 262144 input
triples. The original output with the store absent failed the same
comparison. This diagnostic supplies the emitted six byte parameters
explicitly. See `low-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

The callee-save prune now keeps a candidate stack-slot store when a
surviving statement references the same slot or an overlapping byte range.
Two focused regressions exercise a full-word read and a high-byte read.
Twenty-one frame tests and four runtime frame cases passed. The standard
CLI now emits the assignment `local_2 = v5` before its first read. The
tail is conditional and the standard recompile runner requires /dev/kvm.

Borland C++ 3.1 and MS C 5.1 compiled the emitted body and matched the original return
word in 262144 DOS comparisons per compiler. Removing the assignment from that emitted
body triggered the comparator. The harness passes the six emitted byte
parameters explicitly. See `low-stock-verified.{c,log}` and
the receipts in `low-stock-dos` and `low-stock-msc`. The first failure diagnostic and
earlier sample mismatch above are historical. The frame pairing census,
word-parameter interface and whole-program acceptance remain open.

The frame recognizer now follows stack order within the available linear
instruction span. Each word POP consumes the top word, including a POP
into an ineligible register. An unresolved control edge, SP update, or
operand-size override closes the current set of pending candidates.
A second outstanding push of one register stays an unclassified stack
word. This prevents the matcher from skipping an intervening temporary
in order to pair a later POP by register name.

On the original Borland bytes the recognizer reports only 0x2279 to
0x2284 for combine_args, after POP DX consumes the word at 0x2272.
It leaves the indirect-call-spanning frame in apply_twice explicit.
The current apply_twice CLI emitted the same C bytes as the prior run,
with the same call-input-position refusal. See `pair-real-final.log` and
`pair-apply.log` under `.cache/agent-tool-output`.
The standard combine_args CLI retained both data stores with conditional
tail validation. The fresh Borland DOS build passed 262144 comparisons
and detected the deleted-store control. Scoped lint and 29 tests passed.
See `pair-combine-warm.{c,log}`, `pair-clean-tests.log`, and
`pair-dos/{ROUND.TXT,CONTROL.TXT}`.

### Borland nested_arguments (0x228b) and the inc_one interface

The initial direct nested_arguments CLI refused argument replay with
`ARGUMENT_EFFECT`. Its inc_one call at 0x229f is also the only incoming
caller summary in the independent inc_one interface solve. That summary
attributes the three PUSH instructions at 0x2297, 0x229d and 0x229e
to inc_one. The positive BP planner has already formed the exact two-byte
body slot at BP+4 but refuses it against the claimed six-byte call.

The original continuation at 0x22a2 pops one word into CX and then
pushes AX. The two earlier pushes are consumed by combine_args at 0x22a4,
whose continuation reclaims all six bytes with `ADD SP,6`. In the pinned
declared replay both direct calls have complete preservation records and
both entry captures succeed. For the input 2 the first stack snapshot
contains return offset 0x352 followed by 2, 4, 5. The second contains return
offset 0x357 followed by 3, 4, 5. SP is 65510 at both call entries and
CX=2 at the second. A cleanup proof must preserve that POP register
effect as well as resolve the argument extent. The implementation
currently recognizes ADD SP for explicit caller cleanup. See
`abi-plan-trace.log`, `abi-nested-scope.{py,log}` and `abi-nested.log`
under `.cache/agent-tool-output`. Both interfaces remain open.

A fresh standard CLI run separates the replay failure from the earlier
caller-width evidence conflict. The initial call-stack lowering creates
authenticated contexts for both direct calls. Immediately before the
argument replay the binding check still accepts both contexts. The replay
then changes the AST so the only argument of the call at 0x22a4 is a
nested CFunctionCall for 0x229f with no arguments. Context collection
authenticates one plan and rejects the second as ARGUMENT_EFFECT.
Its existing guard requires arguments that can be evaluated before
architectural frame setup. The observed replay both moves the first
call and still lacks the two carried words. The production CLI exits 4
and emits the fallback, so no generated function body is accepted.
See `pop-pass.log`, `pop-replay-states.log`, and `pop-stored.log`.
The native POP and the two stack snapshots above remain the control
for preserving the actual order and arguments.

Lowering now reuses the assigned call result when its virtual register offset,
width, and C type match the requested architectural return lane and the
producer-to-consumer path has no interfering effects. The normal CLI resolves
the argument of the call at 0x22a4 to the captured value from 0x229f and keeps
the two call occurrences separate. This exposes a multiply handler dispatch
error in pointer-parameter analysis. The handler now takes its mnemonic from
the decoded instruction and retains only derived evidence for a multiplied
pointer.

That intermediate CLI run exited 4 with live-out call-interface validation refused.
At 0x229f it still expects three argument words from the PUSH window and
sees zero materialized C arguments. At 0x22a4 only the return word is
materialized. Neither function interface has passed whole-tail validation.
Evidence: `nest-register-warm.log`, `nest-mul-after.log`,
`nest-register-focused.log`, and `nest-mul-regression.log`.

The exact Borland target bodies provide an independent stack-access census.
With offsets relative to each callee's entry SP, `inc_one` reads argument
bytes [2, 4) and `combine_args` reads [2, 8). Both also read their two-byte
return address. Their only writes are within [-2, 0) and [-4, 0),
respectively. All lifted stack accesses resolve using the existing Alias
stack-state observer across both reachable blocks in each target. The
logical operand census closes at 4/4 and 10/10 with zero IR refusals.
The production boundary resolver and registered raw IR also pass CFG
coverage for both targets and reproduce the same ranges. Evidence:
`abi-typed-frame.log` and `abi-live-target-footprint-v2.log` under
`.cache/agent-tool-output/`. The caller still needs to connect those
ranges to reaching argument definitions across the `POP CX; PUSH AX`
transition and preserve both register effects.

The callsite summarizer now limits a direct near call's argument window
when the closed body proves exactly one incoming word, no writes into the
caller-owned range, and an adjacent POP/PUSH replaces that word. The POP
still contributes its register effect. The Borland probe at
0x229f produces one word from SI, physical widths `(2,)`, and zero callee
cleanup. The 0x22a4 summary still produces only the replaced AX word while
its caller cleanup remains six bytes. Evidence: `ca-real-summary-v3.log`
and `ca-tests-v3.log`.

The full caller CLI materializes `arg_4` at 0x229f, retains the separate
call result at 0x22a4, and reaches the DOS toolchain requirement for
`/dev/kvm` (`ca-nested-lifecycle-long.log`). The separate 0x2212 baseline reached
the same external gate. Early target proof publication instead caused a
stale IR revision in the first new standalone run. The word-consumer
now defers to a target's lifecycle owner when raw IR is still unpublished.
The standalone CLI with this guard again reaches the DOS toolchain gate
without the stale IR refusal (`ca-inc-lifecycle.log`).

The argument scan now carries the older PUSH instructions across the
proven POP/PUSH replacement. The width, source and instruction-address
collectors use the same rewind. Contiguous replacement, a unique CFG
predecessor chain and callee stack effects are all required. Negative
regressions cover a callee write to the carried words and an alternate
entry into the continuation. The word-source scan also follows exact
16-bit register copies through existing reaching-source logic.

The Borland caller now materializes three logical arguments at 0x22a4 in
the order `inc_one` result, `arg_4 + 2`, `arg_4 + 3`. The C captured
at the normal compiler boundary retains the result as `v13` and supplies
it through `tmp_6` to `sub_2267`. Its portable-flat syntax check passes.
The same C compiled with Borland 3.1 in DOSBox agrees with the original
`nested_arguments` machine code on all 65536 return values. A deliberate
input shift is detected on input 0, with expected 28 and actual 39. Evidence:
`rewind-accepted-payload-{portable-flat,msc-dos}.c`,
`rewind-canonical-gcc-v2.log`, and `rewind-nested-dos/{SAMPLE,CONTROL}.TXT`.
The full compiler-coverage gate still needs the declared DOS toolchain
under KVM and whole-tail validation.

The DOS driver links the same original `inc_one` and `combine_args`
bodies to the generated caller, so the exhaustive comparison isolates
caller behavior. A separate DOS register probe observes native CX equal to
the input after all four sampled invocations, while the generated virtual
CX remains at its seeded 0x73a1. The returned values still agree for those
samples. Evidence: `rewind-nested-dos/REGISTRS.TXT`. Return-value
equivalence therefore leaves the POP's architectural CX effect open.
Current typed IR still has the 16-bit CX assignment and SP update at
0x22a2 (`rewind-cx-ir.log`). The structured C snapshot before call
argument materialization already lacks the CX write
(`rewind-cx-cast-states.log`), placing the loss before the new rewind.

The Clinic retains the POP's CX virtual definition through variable
recovery. Structured codegen initially emits it as a local assignment,
and stack-lowered register carrier pruning removes that assignment before
the GP-state owner runs. Evidence: `cx-clinic-vvar-summary.log`,
`cx-codegen-assignments.log`, and `cx-owner-stages.log`.

Native return observation now tags the unique stack-backed GP definition
it retains. Lowering binds the tag to the exact structured SSA variable
and publishes the result to the architectural lane before register
carrier pruning. In the checked C, CX receives the stack word before
`combine_args`. An independent Borland DOS comparison finds all 65536
return values and low CX words equal to the original. The generated
upper ECX word keeps its seeded value. The deliberate input mutation
is detected at input zero. Evidence:
`cx-emitted-payload-msc-dos.c`, `cx-nested-dos/SAMPLE.TXT`, and
`cx-nested-dos/CONTROL.TXT`.
The final normal compiler payload is byte-identical to the DOS-tested
payload, and the portable-flat GCC gate passes. The normal DOS compiler
gate still exits at missing `/dev/kvm`. Evidence:
`cx-final-payload-comparison.exit`, `cx-final-gcc.log`, and
`cx-final-c-acceptance.log`.

The diagnostic mode with tail validation disabled has a separate C
output defect. It emits the first producer into `tmp_1` and uses an
unbound external `ax` in the second call. GCC rejects the discarded
comma expression and the Borland DOS link rejects undefined `_ax`.
Evidence: `rewind-copy-real-source.{c,log}`, `rewind-replay-states.log`, and
`rewind-nested-dos/POS-DIAGNOSTIC-AX.LOG`.

In the unchecked diagnostic mode, the replay trace starts with an already
wrapped producer assigning `tmp_1` while the consumer already uses `ax`.
The architectural GP-state refresh preserves both observations. The
checked mode reaches the compiler with a bound return capture, so the
unchecked-mode path needs separate diagnosis.

The current `make test-pipeline PYTHON=./.venv/bin/python PYTEST_WORKERS=2`
run is in command session 80738. The 313-test decompiler contract step
passed. The remaining lanes report through `cx-test-pipeline.log` and
`cx-test-pipeline.exit` under `.cache/agent-tool-output/`.

### Borland inc_one (0x2212)

A DOS comparison against the 11 original Borland bytes found a wrong
return at input 256. The prior rebuilt body returned 1, while the original
returned 257. Two Widening transformations confused the size of the stack
object with the width of its C value: the word recomposition collapsed to
an 8-bit owner, and the scalar byte projection extracted the high bits of
that same 8-bit owner. Both now require the owner value to cover the
proven storage width. Explicit unsigned word owners still fold.

The regular CLI now emits the expression using both input bytes.
Borland C++ 3.1 and MS C 5.1 each compiled it and matched the original
return word under DOS for all 65536 input words. The harness supplies
the two emitted byte parameters explicitly. Incrementing the rebuilt
result by one triggered both comparators. The formal tail reported
conditional and the standard recompile launch hit missing /dev/kvm.
The split parameter interface and full program acceptance remain open.
See `hi-final.{c,log}`, `hi-final-dos` and `hi-msc-dos` in
`.cache/agent-tool-output`. The 38 focused tests passed in source and
receipt-checked Cython.

### Borland dec_one (0x221d)

The direct CLI reports a clean tail and emits the word decrement. The
subsequent required MS C 5.1 toolchain launch fails because /dev/kvm is
absent. An independent DOSBox run compiled that C with Borland C++ 3.1
and compared its return with the 11 original Borland machine bytes
linked into the same harness. All 65536 input words matched, including
zero. Adding one to the emitted result was detected. This check covers
the return word. See `sel-bc-dec.{c,log}` and
`sel-dec-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

### Borland apply_twice (0x2228)

The regular declared CLI emits a partial C body with both register-indirect
calls. Both sites (0x2234 and 0x223a) project their tagged CS-base addition
and unsigned word offset to a near function pointer. The lowering rechecks
the original address on replay. Distinct BP locations +1 and -1 previously
shared a generated local name. Their proved coordinates now distinguish the
declarations. A word-sized selector shift cannot certify the full CS base.
Source and receipt-checked Cython produced identical C, and the focused
90-test selection passed in both modes. See
`.cache/agent-tool-output/reg-final-source.{c,log}` and `reg-final-native.{c,log}`.

Both MS C 5.1 and Borland C++ 3.1 compiled this emitted body under DOS.
For each compiler the output agreed with the 31 original Borland bytes on
both callback inputs, their count and the return word for all 65536 word
inputs with increment and decrement callbacks. Both builds detected an
intentionally changed second argument. See `reg-real-dos` and
`reg-borland-dos` under `.cache/agent-tool-output` for the compiler logs
and guest ROUND.TXT and CONTROL.TXT.

A separate Borland run also compared the original CPU SI and DI with the
emitted register words over the same input range. It checked caller SP
balance around the original and the emitted SP carrier on return. Flipping
DI bit zero immediately before the emitted return, with the callback
arguments and return value unchanged, was detected. The original register
observer and guest receipts are in `reg-state-dos/{OBS.ASM,ROUND.TXT,CONTROL.TXT}`.

The CLI still exits 4 on call-input position validation. Under the recorded
entry, the first CALL DI captures DI=IP=0x2c2 (inc_one at 0x2212), the
return offset 0x2e6 and argument 5. Changing the captured IP invalidates
the domain. The direct-call record collector refuses both indirect sites.
The census for the second site stops at the first call boundary.

A diagnostic native replay derives the first continuation 0x2236 from the
return word pushed by CALL DI, executes inc_one, and loads the second
continuation 0x223c from the second pushed return word. The recorded argument
5 becomes 6 then 7. Changing only the declared argument to 65535 produces
0 then 1 and leaves the original declaration intact. Both runs restore
SI=646, DI=652, BP=65526 and SP=65522 at the outer return. The regular
census still refuses at 0x2234 in both runs. The existing return chain binds
a decoded direct near-call row, while this diagnostic joins the captured
states manually. See `ret-bc-chain.py` and `ret-bc-chain-{inc,wrap}.log`. See
`reg-borland-scope.{py,log}`. Function and whole-program acceptance remain open.

The 31 original Borland bytes at image offset 0x2d8 have no MZ fixups;
their sole direct jump stays inside the body. Linking those bytes as an OMF
function and calling them under DOS agreed with the MSC-derived emitted C
on both callback inputs, count and result in 131072 cases. Changing only
the second callback input was detected. See `ind-cross-dos/extract.py`,
`ind-cross-dos/ROUND.TXT` and `ind-cross-dos/CONTROL.TXT`. The Borland
decompilation and whole-program acceptance remain open.

## Functions inc_one, dec_one and apply_twice

The MS C 5.1 declared FPTR leaf entries 0x1f60 and 0x1f78 both have a
conditional tail. For an independent DOS execution check, the standard
MS C payload preparer produced INC.C and DEC.C. In DOSBox Staging using
the offscreen SDL driver, the actual MS C 5.1 compiled them and the
original FPTR source. VERIFY.EXE compared both returns against the original
functions on all 65,536 possible argument bit patterns. RESULT.TXT says
PASS. CONTROL.EXE replaced the emitted increment with +2 and the same
comparison recorded DETECTED. This diagnostic only checks the returned
word. The pinned kvikdos route still stops at missing /dev/kvm.
Artifacts, batch files and sources are in
`.cache/agent-tool-output/next-fptr-dos/`. Hashes are in
`next-fptr-dos-hashes.txt` alongside it.

The partial C for apply_twice (0x1f90) now passes the current value from
SS:[BP+6] to both indirect calls, stores each result back into the value
slot and returns the second result. Lowering previously attributed the CALL
target operand to its arguments across shared expression nodes. The CLI now
also emits the register declarations required to compile the partial unit.

MS C 5.1 compiled the emitted body. Under DOSBox, the original and rebuilt
functions agreed on the return word, callback count and both argument words
for every 16-bit input with increment and decrement callbacks (131072 cases).
Changing only the second callback argument triggered the comparator.
See `.cache/agent-tool-output/args-complete-unit.{c,log}` and
`.cache/agent-tool-output/args-dos/{VERIFY.C,ROUND.TXT,CONTROL.TXT}`.

The direct CLI still exits 4. The first call at 0x1f9e has a proved
two-byte return frame and a two-byte argument bound to the push at 0x1f9b.
The tail validator lacks the target and post-return SP proof it needs to
admit the call-input positions. Explicitly requesting preservation records for
all three callsites accepts the helper at 0x1f96 and yields CALLSITE_UNPROVEN
at both 0x1f9e and 0x1faa (`args-all-sites.log`). The receipt-checked native
CLI produced byte-identical C and the same exit status as the source CLI.
Function acceptance remains open.

Under the saved FPTR entry, consuming the authenticated helper record at
0x1f96 allows the native prefix to complete at the indirect CALL 0x1f9e.
Its CS:IP identifies 0x1f60 (inc_one). The return offset is 0x51, and
the first argument is 5. SS:[BP+4] contains offset 0x10 and SS:[BP+6]
contains 5. Substituting 0x28 (dec_one) for the proved IP makes the
domain fail revalidation. Reaching 0x1faa still requires a return record
for 0x1f9e. See `.cache/agent-tool-output/frame-callback-target.py`
and its log. The discovered target is conditional on this exact entry.

The controlled native replay now reaches both returns. For the recorded
increment callback the first callee exits with AX=6, SP=2482 and BP=2488.
The caller's real instruction at 0x1fa4 stores 6 to SS:[BP+6], and the
CALL at 0x1faa receives 6 with a return offset of 0x5d. The second callee
returns 7. The outer RET leaves AX=7, SP=2492 and BP=2500. Changing only
the declared callback and input to the decrement callback and 8 gives
arguments 8 and 7 and outer AX=6. The diagnostic manually joins authenticated
entry and terminal simulations. The production boundary still refuses at
the first indirect CALL. The independent DOSBox MS C 5.1 run confirms both
call sequences and rejects an intentionally wrong second argument. See
`.cache/agent-tool-output/callback-chain.log`, `callback-select-dec.log`
and `next-fptr-dos/SEQTRACE.TXT`.

For both callsites the binary summary reports a word BP-value source at
offset 6, one push (0x1f9b or 0x1fa7), and live AX return use. Its callback
parameter fact identifies offset 4 separately. Both rows are in
`callback-operand-sources.log`. A read-only probe at the normal lowering
refusal shows that the early codegen inventory is empty. On the later
pass its owned inventory already contains both exact BP+6 sources
(`callback-phase-inputs.log`). The direct-position authority still
refuses at 0x1f9e even with these facts present. A source and native regression now checks that CALL reads its
target before pushing its return IP when the two words alias. A separate
unknown-target case verifies that a preceding known IP cannot leak through.

## Function 0x1294 — call at 0x1310

The latest cold source and native runs both reach 233,475 shared units and
refuse at 0x16a2:0x16c5. The isolated return from 0x16a2 contributes 1,525
rows in 14 blocks, with no block shared with the 1,870 caller rows. The 31
scalar stores cover four intervals disjoint from the five caller fetch
intervals. Combining the two measured fact sets reproduces the replay counts
(3,395 raw, normalized and classified, 3,394 materialized, zero failures).
The outstanding row is the active caller instruction. These figures describe
one captured entry. The production verifier still replays the child. See
`.cache/agent-tool-output/u1-preentry/measure-closed-row-transfer.py` and
`.cache/agent-tool-output/resume-live-closure.log` for the measurement.

Use a fresh interpreter for the nested-return regression. The long-lived
measurement process retains an older `_simulate_callee_8616` code object
without the local CFG projection and fails the projection-retention guard
in eight cases. The isolated source rerun on the current checkout passes
all 23 cases (`return-ledger-isolated-check.log`).

The source and receipt-checked native runs now accept the record for CALL
0x130d. The next CALL at 0x1310 targets 0x1514. Its boot domain is still
open. An earlier native run expired at 221,740 shared units. With the
longer diagnostic deadline it reaches the same local refusal as source. The diagnostic
local ledger exceeded 20,000 independently of the 256,000 shared allowance.

A retained entry to the 11-block callee isolates the work refusal in
0.052 s (18,717 units on entry, 20,049 on refusal). A measurement with a
50,000-unit local allowance took 8,378 units for the whole callee. A
separately authenticated prefix at 0x130d is structurally profitable but
contains ten DOS service receipts and a nested call. The ordinary extension
refuses both currently unsupported obligations. The cold/native and
retained/source logs are `resume-live-closure-native.log` and
`resume-live-closure.log` under `.cache/agent-tool-output/`.

The retried integration gate passed 313 decompiler-contract tests before
moving on to the next stage. The current scoped source selection passed
43 tests and the native return/transport selection passed 38. Five
additional native tests that intercept private Python call sites failed.
The scoped CFG owner passed its lint/type ratchet and native rebuild.

## Function 0x1294 — prefix and budget checks

A replay of 0x130d used to retain a continuation snapshot containing ten DOS
service receipts. The admission check excludes these snapshots. The builder
now skips their preparation. The same function proof and all ten receipts
survived, with 139,178 shared work units instead of 139,905. The next
0x1310 replay still exhausted its local bound (233,557 shared units).
See `resume-live-closure.log` and `continued-prefix-green.log` (145 tests).
Fresh source and receipt-verified native replays under the same five device declarations authenticate
0x130d at 155,756 units, the return at 0x170f at 228,047, and the caller's
record at 198,417. The request for 0x1310 stops at 0x16c5 after 233,475
shared units. The ordinary local limit remains 20,000. See
`continued-frontier-source.log` and `continued-frontier-native.log`. Both returned exit 2 for the open 0x1310 query.

The immediate callee transfer now uses one freshly authenticated CFG projection
for both the set of live blocks and the raw terminal rows. A later transfer
still authenticates its own projection. On 0x16a2 the second lookup formerly
took 0.170 s; consuming the supplied projection took 0.000027 s in the
same diagnostic process. Neither lookup contributed shared work units.
The source return/transport/authentication selection passed 43 tests, and
the foreign-scope control passed. Reproduce the whole source frontier with
`PYTHONPATH=.:tests PYTHON_JIT=1 nice -n10 .venv/bin/python -u .cache/agent-tool-output/u1-preentry/continued-return-frontier.py both`.
The driver returns status 2 for an open query at 0x1310.

Independent validation at RET 0x170f and the callee simulation performed on
behalf of its caller produce identical registers, direction and memory. All
four validation ledgers add the same 1,525 rows with zero overlap with the
caller's earlier rows. They occupy 14 block addresses. The callee adds
31 checked stores (caller 54 to 85), zero service receipts, and 29 newly
fetched ranges. Union with the independently validated native manifest exactly
equals the caller's replayed manifest (222 to 251). This is measured in the
declared five-handle environment. Production still performs the second walk.
The tiny three-level call fixture now checks that an actual leaf store of
5Ah to DS:0200h survives the return to its grandparent.
See `resume-live-closure.log` (terminal-agreement, effects-ledger and
manifest-agreement) and `continued-storing-return-check.log`.

Counted-loop preflight now charges the final branch before classifying an
uncertain successor or admitting an exit. Both resource-refusal controls
failed before the change and passed afterwards. The full resize/copy file
passed 38 tests in source mode and 38 in native mode
(`continued-counted-{red2,green,native}.log`).

## Function 0x16a2 — string and pointer-table copy

Function 0x16a2 reaches RET 0x170f in both the source and receipt-verified native replays. Its current
derivation reproduces. It writes CX=0 at SS:09E0h after copying nine bytes.
Construction and confirmation cost 230,727 shared work units under the
256,000-unit, 120-second diagnostic window. The selected source suite passed 158 tests
(`resume-return-final-source.log`). All 15 selected native modules matched
their source and binary digests for 72 passing checks
(`resume-preheader-native.tests.log`). The compiled caller now authenticates this return at
0x130d (200,446 units; closure census 1 raw, 1 normalized, 1 classified,
1 materialized, 0 failed). See `resume-live-closure-native.log`. Boot site
0x1310 still refuses at 0x16c5 in the copy routine with `census_work_exceeded`
(236,155 shared units in the source diagnostic). See `resume-scan-preheader.log` and `resume-preheader-native.log`. The current
sandbox's attempt to open /dev/kvm returned ENOENT (`resume-kvm-status.log`).

Before the projection repair at 0x130d the retained closure reported `coverage_incomplete` with
`ir_not_project_owned` in `resume-scan-closure.log`. A straight-line native
leaf with a current chained RET reproduced the refusal. Scoped coverage now
checks the raw native body and full CFG even when every edge is live and
there are no pending obligations. The focused source regression passed
(`resume-straight-leaf-final.log`). On the real RET all 11 blocks are live.
Exactly two edges to 0x16cb are infeasible (from 0x16a2 and 0x16bb).
The retained projection exposed both and the old census refused with
`scoped_cfg_mismatch`. A three-block join reproduces this case. The new
census requires the exact authenticated edge difference and entry reachability.
Missing and substituted edge evidence both refuse. The native return/transport
suite passed 38 tests (`resume-live-join-native-suite.log`). Separately, five
tests with internal call observers failed on the compiled invocation module
(`resume-straight-leaf-native.log`); the source observer suite passed.

With DF transported, the real counted loop reads nine bytes and reaches
16-bit offsets SI=0009h, DI=09EBh and BP=09E0h. The first replay still
merged the direct JCXZ bypass into 0x1706, losing BP. The scalar census now
checks the preheader's conditional edge from its actual entry state and
bound native rows before omitting that bypass from the loop-exit join.
An unknown JZ retains both incoming states. Seven copy controls pass in
12.52 seconds, including the case where preliminary feasibility retains
both JCXZ edges. See `resume-scan-df.log`, `resume-copy-guard-red.log`
and `resume-copy-guard-controls.log` under `.cache/agent-tool-output/`.

At the return of 0x16a2, a diagnostic with 256,000 shared units and a
120-second request window identifies the store at 0x1706 (`MOV [BP],CX`).
With an authenticated 0x1764 return record, this refuses after 194,354
units (`resume-scan-diagnostic-window.log`). The zero-, one- and two-string
MZ controls isolate the counted copy in seconds. The one- and two-string
cases originally refused the final store. Their typed LOOP itinerary now
carries BP through each visit, producing 0202h and 0204h respectively,
with the copied bytes verified. An attempt to overwrite fetched code and
a partial itinerary beyond the visit bound both refuse. See
`resume-counted-red.log`, `resume-counted-negative.log` and
`resume-counted-final-suite.log` (155 passed). The first real replay with
this change still refuses 0x1706 (`resume-counted-parent.log`).
The ordinary integration gate exited 2 on ENOSPC during decompiler-contracts.
Verified cleanup removed 341,414,426 bytes of superseded Cython cohorts, build objects and generated C. The retry
is recorded in `resume-plan-pipeline-retry.log`.

The real copy reaches its LOOP header with BP=09DEh, CX=1, SI=0 and
unknown DF after returning from 0x1764. It reads the first byte, then
loses the next source address (`resume-counted-state.log`). Independent
CLD/RET and STD/RET helper controls reproduced this loss. Scalar call
reconciliation now exposes the agreed DF of every authenticated return,
including a nested near call. Conflicting, unknown and missing RET exits
leave DF unknown. See `resume-callee-direction.log` (before) and
`resume-df-closure.log` (41 passing checks including revocation).

## Function 0x1764 — resize decision and return

At 0x16c8, SCASB now transports the proven DF through a partial FLAGS
word. The call at 0x16dc enters 0x1764 with AX=000Eh. Under the
five-handle diagnostic environment the unsigned comparison branches
from block 0x176c to 0x1797. The fallthrough to 0x1772 is infeasible,
so this invocation returns at 0x17a0 without resizing. The source replay
and the receipt-checked Cython edge-feasibility module both prove the
return (170,892 units) and authenticate its call-preservation record
(146,639 units). These measurements use a diagnostic budget of 192,000.
A direct query for the bypassed INT 21h previously reported a stack
write refusal at 0x1775 after reaching the dead block with an empty state.
The feasibility owner now publishes a disconnected target after the bounded
forward/backward walk finishes. The root census returns `callsite_unreachable`
for 0x178c. The return proof for 0x17a0 still succeeds. The parent query
at 0x170f, using the authenticated record, reaches the 192,000-unit shared
diagnostic limit (192,001 charged). See `resume-scan-parent-green.log`
and the focused regression `resume-dead-call-green.log` (110 passed).
An additional 131 source checks passed in `resume-domain-regression.log`.
All 15 selected Cython extensions matched their build receipts for the
46 passing tests in `resume-native-dead-call.log`. With the full native set
the whole startup diagnostic exceeded the wall deadline before 0x130d
(`resume-return-native-final.log`, 127,707 units).

At 0x1776 the ALU also folds the concrete count in RCR AX,1. Before
SCASB recovered AX, a diagnostic replay could follow the resize branch
to the interrupt with AH=4Ah and ES=0100h but without a proven BX.
Matched SCASB controls check both directions and a negative mask with
unknown CF. Evidence under `.cache/agent-tool-output/` includes
`resume-scasb-return.log`, `resume-edge-native-return.log`,
`resume-partial-direction.log` and `resume-rcr-registered-suite.log`.

## SIMPLE function 0x1346 — all five device queries and the call at 0x13fd

The production source path now crosses both nested near calls in function
0x1346 (0x13fd to 0x14a2 and 0x1406 to 0x1493). It binds a unique child
record and matching input capture, checks the original CALL bytes before
and after the transfer, checks prior writes against protected code and
consumes the complete callee exit. Returning invalidates the initial DOS
device authority. A speculative call with unknown DF refuses before its
native census when its required scope has known DF. Neither work limit
changed. Raw boot site 0x130d in 0x1294 is now reachable and replays under
the five-handle diagnostic and the 192,000-unit diagnostic limit (154,394
units). See `.cache/agent-tool-output/live-nested-early-df.log`. The
three-function DOS regression reaches the next outer CALL under the original
state and refuses the same call after changing its nested AX input.

The 0x130d construction charges 138,739 units; independent completion
adds 15,655 in the same diagnostic traversal. Seven of the construction
censuses recheck the parent at 0x1308. Under a fresh diagnostic traversal
0x130d binds the 110-byte callee 0x16a2 (11 blocks, RET 0x170f). The
chained proof reaches 0x16dc, its only CALL, whose rel16 target is 0x1764.
See `.cache/agent-tool-output/live-nested-next-function.log`,
`live-nested-next-native-rows.log` and `live-nested-repeat-counts.log`.

Earlier diagnostic history follows.

Caller 0x1294 now transports proven DF across the ordinary CALL at 0x1308.
With an identical register snapshot, memory overlay, DF, service authority and
call edge, the nested simulation uses the authenticated 0x1346 return partition.
In the 192,000-unit diagnostic it passes the dead block 0x136c and stops at
the first live nested near CALL, 0x13fd (callee 0x14a2), with
`callee_write_unproven`. Replaying the declared device loop recovers BX=FFFFh at the call.
Replaying the comparison loop under the same authenticated RET coordinate
also recovers CX, ES and the entire memory overlay. On the source path the
current state at 0x13fd matches the retained 0x14a2 entry byte-for-byte,
including DF; its callee bytes have yet to enter the nested census. The
diagnostic stops after 142,736 units at this CALL. See
`.cache/agent-tool-output/live-boot-final-seed.log`. With the unchanged 128,000 budget, the rebuilt Cython
extension accepts the record at 0x1308 and refuses 0x130d at 131,727 charged
units. With a diagnostic limit of 192,000 the same extension reports
`callee_write_unproven` at 0x13fd (141,716 units). See
`.cache/agent-tool-output/live-final-partition-native.log`; 181 focused tests pass
in `live-final-partition-suite.log`.
The small DOS regression in `tests/ir/test_scoped_return_reachability.py`
reaches the caller's next CALL with BX=FFFFh and five device receipts in
order; disabling only the nested loop transfer gives `store_address_unproven`.

An isolated diagnostic at 0x13fd revalidates the child record, checks the
original CALL bytes, imports 0x14a2, proves prior writes disjoint from the
protected code, simulates its body, and reconciles its exit. It then reaches
the second near CALL (0x1406 to 0x1493) and refuses the incoming capture.
Register lanes, DF, known bytes, unknown addresses and taint match. The
sole mismatch is the initial DOS-device environment digest: an ordinary
near return invalidates this authority. Honoring that lifetime makes the
second capture match in full. The disjointness check for 0x1493 fails
with an exhausted census work budget before it can form the protected
interval union. This run establishes neither an overlap nor disjointness.
See `live-final-nested-memory.log`, `live-final-nested-device-lifetime.log`
and `live-final-nested-overlap.log`.
These steps are diagnostic only; the production nested-call consumer still
refuses at 0x13fd. See `.cache/agent-tool-output/live-final-nested-transfer.log`.

SIMPLE 0x1346 now produces a conditional preservation record for its caller
at 0x1308. The live EB E5 jump at 0x13c2 has CS=0110h and proven target 0x13a9;
the same site witness refuses the foreign jump at 0x14d9. A native return view
retains separate authenticated jump-site domains across consumers. The full
28-block reachable partition closes with six callsites and one RET at 0x1409.
Four INT 21h sites bind their service relation, intersecting preserved lanes
across repeated visits; the two near calls bind their exact entry records.
AH=35h omits ES from the retained segment set. The state keeps these effects
separately from byte-proven stack probes. The record at 0x1308 passes
`complete_for(parent)`. The fresh declared-entry attempt at boot site 0x130d
still exhausts census work. The source and freshly rebuilt Cython runs both accept the record
at 0x1308 under the diagnostic device table (see
`.cache/agent-tool-output/live-effects-native.log`). See `.cache/agent-tool-output/live-jump-discharge.log`,
`live-outer-typed.log`, `live-outer-ledger.log` and `live-outer-fresh.log`.

SIMPLE startup function 0x1346 now reaches its own RET at 0x1409 in the
source-mode diagnostic launch. The second near call (0x1406 -> 0x1493) has
SI=DI=00feh, and its complete terminal domain at 0x14a1 excludes the edge
0x1493 -> 0x1497. The full graph walk leaves just the entry and RET. The raw
body has five blocks and no pending selector markers. Its conditional return
view reauthenticates the native source and preserves all five blocks; the
collector produces the second call-preservation record. With both records
supplied, the domain at 0x1409 passes public replay. The final shared
traversal used 109,417 units of the declared-entry allowance. This is
invocation-specific startup evidence; compiler-corpus acceptance is open.
The enclosing boot call at 0x1308 still needs a preservation record. Of
37 blocks in 0x1346, 28 are reachable. Its backward selector jump
0x13c2 -> 0x13a9 is reachable; the other pending selector jump at 0x14d6
is unreachable. The caller must consume positive selector evidence for the
former together with the return partition. The retained terminal witness
for 0x1409 alone spends 107,507 units when publicly replayed in a fresh
declared-entry traversal (`.cache/agent-tool-output/return-outer-graph.log`).
Reproducer: `.cache/agent-tool-output/u1-preentry/helper-second-status.py both`,
result: `.cache/agent-tool-output/return-second-clean.log`. The native replay checked
source receipts for all eleven selected Cython extensions, both helper records,
and the caller RET (`return-both-native.log`, exit 0). The focused source suite
finished with 61 passed (`return-final-suite.log`).


For the 0x13fd call, the scoped effect closure and the public call-preservation
collector now consume a supplied return-domain witness. The native return view
replays the exact entry, source bytes, unique reachable RET and complete CFG
partition. The raw jump obligation at 0x14b2 remains attached to its unreachable
block. Returning the same bytes with a reachable pending jump, or substituting
a different caller row, fails the focused controls. The source-mode SIMPLE prefix
through 0x1406 now passes independent public replay using the collected record.
Reproducer: `.cache/agent-tool-output/u1-preentry/helper-collected-return.py both`;
result: `.cache/agent-tool-output/return-view-collected.log`. It still uses the
diagnostic handle table and the declared-entry allowance.

The receipt-checked native build and the four SIMPLE prefix checks both exited
zero. Native 0x1346 reproduces all five device answers through 0x13fd
(`.cache/agent-tool-output/service-loop-native-four.log`).

For 0x14a2, an independently replayed source-mode invocation at the RET 0x14b4
is complete under the diagnostic five-handle launch and the existing
declared-entry traversal allowance. Initial derivation spends 20,365 work units;
public replay brings cumulative work to 40,730. Its infeasible edge
0x14a2 -> 0x14a6 leaves precisely 0x14a2 -> 0x14b4, with no pending reachable
block. Removing the edge evidence makes the full native graph walk refuse.
Querying the first CMP instead truncates the block before its guard and yields
`cs_path_unproven` at 0x14b0 under the same allowance. The ordinary 20,000-unit
route remains unaccepted. Before the native return view, the preservation consumer refused the
RET-domain witness: its only pending selector jump (0x14b2) is unreachable,
and the ordinary selector application has no materialized jump
(`application_empty`, then `scoped_view_refused`). The new scoped projection authenticates the complete terminal domain and every reachable native effect
while retaining the raw obligation for other entries. Exact probes and results:
`.cache/agent-tool-output/u1-preentry/helper-return-live.py both`,
`helper-return-live.log`, `helper-return-projection.log` under the same log root.

Both raw nested-call routes now consult the authenticated caller boundary when
the project index omits its direct call row. A three-function MZ regression
proves the nested entry with a root-only project index and refuses a substituted
caller address. The source-mode suite passed all 47 tests and the owner translated
to C. On SIMPLE, the ordinary raw route now reaches the fresh entry proof for
0x14a2. Its actual refusal is `census_work_exceeded`. Instrumented charges were
6,178 units at 0x1308 and 13,394 at 0x13fd before work on 0x14a2. The largest
charge group in both caller prefixes is edge feasibility. Reproduce with
`.cache/agent-tool-output/u1-preentry/helper-authenticated-work.py both`.
The original route without a supplied return witness still refuses at 0x13fd.

The scoped index for 0x1346 contains a unique row at 0x13fd and authenticates
its direct target 0x14a2. The nested census records the excluded edge
0x14a2 -> 0x14a6 but exhausts the existing shared work limit. The ordinary
selected-call collector returns entry_domain_call_callee_unresolved; supplying
that record to the 0x1406 query still yields call_boundary_unproven at 0x13fd.
See .cache/agent-tool-output/service-loop-scoped-helper.log and service-loop-collect-helper.log.

The source-mode chained census with an explicit five-handle diagnostic launch now
admits 0x13e6 and 0x13fd. The receipts at 0x13e6 record BX=4,3,2,1,0 and DX=8002h
in order. The cyclic query exports the register and memory facts common to all visits.
The following near call consumes the state on the exiting visit. The independent 20-byte
MZ control checks both premises, distinct answers, all five indexed bytes and refusal
on an absent middle handle. Reuse of a terminal branch observation requires a completed
known-bits round, an inert repeat hook and a callback-free block. Observable hooks and
requested call cuts keep their replay. The budget remains 20,000.
Evidence under .cache/agent-tool-output/: service-loop-integer-branches.log,
service-loop-after.log, service-loop-after-controls.log, service-loop-branch-tests.log.
The diagnostic table is independent of the archived launch. Full-function and corpus
acceptance remain open. The next transfer is the call at 0x13fd into 0x14a2; inspect
service-loop-first-helper.log for current closure and the following caller site at 0x1406.


The admitted state at 0x13fd has SI=DI=00feh, BX=ffffh and SP=09dah.
Unicorn on the original relocated bytes executes 0x13fd,0x14a2,0x14a4,0x14b4,
returns to 0x1400, and restores SP=09dah (service-loop-helper-cpu.log).
The query at 0x1406 without a call-preservation certificate refuses at 0x13fd.
The global decoded index contains two entries for that physical call under other
caller roots. Keep caller-scoped index ownership and static return proof explicit.
The empty-table archive control still refuses at 0x13e6 (service-loop-archived.log).
Four old pytest fixture directories freed 115,996 KiB (service-loop-temp-final.log).

## SIMPLE function 0x1346 — indexed store in the second loop

The read-only comparison component has one incoming edge and three outgoing edges.
Exact replay preserves independent visits until a witnessed exit and excludes a block
only if it loses every path from the function head. Alternate incoming paths still
contribute to the exterior meet. Both exits of a synthetic MZ scan agree with Unicorn
for DI and BL. Tests also cover a bypass and an initially disconnected block.
Source controls: .cache/agent-tool-output/multiexit-focused-final.log and multiexit-ctl-final.log.
The diagnostic five-handle query at 0x13e6 now refuses at 0x13de (store_address_unproven),
inside the descending BX loop. The comparison at 0x13b5 no longer terminates this proof.
The project work budget is unchanged. Evidence: .cache/agent-tool-output/multiexit-repeat-frontier.log.
The current-tree trace (multiexit-store.log) shows DS=017bh and DI=9 on
both store visits; BX=4 on the first and is absent on the second.
The isolated 20-byte MZ caller reproduces this exact failure at 0x1103 in 7.70s of
test execution (test_device_loop_minimal.py in .cache/agent-tool-output/).
Its independent CPU control with the declared service response visits handles
4,3,2,1,0, clears bit 6 in five bytes and exits with BX=ffffh (multiexit-small-cpu.log).
Keep per-visit stores, responses and carry effects distinct. The pre-call premise
for a cyclic query must cover all feasible visits.
The current declaration is diagnostic and the function remains open.

## SIMPLE function 0x1346 — live device query and next refusal

The source-mode census now carries the authenticated launch handle binding through the
call into 0x1346. Its frozen snapshot and joins retain the identity only on agreement.
An ordinary returned call revokes the binding. The AX=4400h service authenticates BX
before committing DX, carry and the interrupt frame. The straight-line test includes
a handle absent from the environment and three forged declarations.
With the diagnostic five-handle table, prefixes to 0x13b5 and 0x13c2 complete.
The prefix to 0x13e6 refuses at 0x13b5 with comparison_destination_index_unproven.
A traced run authenticates the first IOCTL crossing for BX=4, producing DX=8002h
and a six-byte frame at linear 2186h. The overall census discards partial receipts
on refusal. See .cache/agent-tool-output/live-handle-effects.log.
Trace where DI loses its value on the additional path used by that query.
Evidence in .cache/agent-tool-output/live-handle-frontier.log and live-handle-boundary.log.
The diagnostic table is independent of the archived original run's launch record.


## Objective

1. **Split task (plan approved 2026-12-04):** split `inertia/lowering/real_mode_linear.py`
   (23.7k lines; gcc ≈10 min quiet / 33 min loaded, 3.3 GB RSS) into several compilation
   units behind a re-export facade, so an edit rebuilds one part.
2. **Active goal (resumed 2026-12-04):** finish `reference/compiler-coverage-plan.md`: 16 first-batch round
   trips accepted (not conditional), then the remaining matrix cells, large-model
   witnesses and Watcom 11.0b. Every whole-file pass so far is `proof_discharge=conditional`.

## Settled decisions and invariants

The catalog now mints a typed `device_info` site for AX=4400h, verifies the
declared INT21 entry and binds the initial inventory digest. Adding a diagnostic
handle-4 table and site to the SIMPLE fixture changes the 0x13e6 refusal to
`device_handle_binding_unproven`; the preceding 0x13b5 and 0x13c2 prefixes
still pass. This diagnostic declaration is not host launch evidence.
`.cache/agent-tool-output/u1-preentry/ioctl-site-frontier.py both` checks all
three. `ioctl-static-handle-path.log` lists the actual parent and callee call
crossings. Next, transport handle continuity through provenance, state copying,
joins, snapshots and replay. The initial table cannot itself prove a current
binding or authorize writes to DX/CF. Catalog, replay and native boundary
selection: 115 passed (`ioctl-site-final.log`).

Four verified Cython extensions reproduced the two positive prefixes and
the exact refusal at INT 0x13e6 after the queried-call repair
(`.cache/agent-tool-output/queried-int-compiled.log`).
A subsequent change transports CF from a declared resize receipt and keeps
the independently known DF. With STD set and whole flags unavailable, both
the success and failure controls exclude the opposite branch and reach the
next CALL with DF set (`resize-partial-flags-green.log`). SIMPLE source
prefixes remain checked in `resize-partial-flags-frontier.log`.

For the startup function at 0x1346, new pinned kvikdos original-build
receipts now carry an initial DOS handle policy beside the measured POSIX
stream types. Ten answers agree with the two software-CPU traces of
SIMPLE at 0x13e6 (`.cache/agent-tool-output/initial-device-policy-native.log`).
Earlier traces are controls only. The static handoff still needs an actual
image-bound launch record and proven live handle continuity.
The pipeline previously stopped at four collection errors caused by a
truncated 64 KiB generated C file for carry_borrow_projection. The normal
Cython build repaired that module after the receipt-miss regeneration fix;
all eleven build-receipt controls passed (`truncated-cgen-final.log`).
The four-file rerun and pipeline logs use the `truncated-cgen-` prefix.

Static DOS service identities now include the exact declared device handle
responses used by replay. The source-mode catalog, replay, vector and IR
boundary selection passed 84 tests; an additional guest-boundary control
revoked a version relation minted for a character-device boot when reused
under a pipe-bound boot, and admitted a freshly minted relation. Logs are
`.cache/agent-tool-output/device-contract-final.log` and
`device-contract-live.log`. The active SIMPLE declaration has no device
table; device IOCTL site minting, preservation and consumption remain open.
The older cold ordinary interpreter run finished with four comparison test
failures (`loop-i1-default-venv.log`); all 13 comparison tests passed in the current-tree ordinary interpreter rerun
(`region-current-ordinary.log`) and its three-extension control
(`region-single-transfer-compiled-case.log`).

Each read-only loop visit now shares its authenticated REP comparison result
between scalar and branch analysis. On SIMPLE.EXE the source-mode A/B counted
54 versus 48 comparison evaluations for each admitted prefix (0x13b5 and
0x13c2). Both modes retained the same service receipts and excluded edges.
Evidence: `.cache/agent-tool-output/count-region-{baseline,optimized}-v2.log`
and `region-single-transfer-suite.log` (246 passed). That earlier scoped
source probe still reported `census_work_exceeded`.

The compiled SIMPLE chained proof now has `complete=True` at 0x13b5 and
0x13c2. The read-only comparison loop preserves separate visits to 0x13a9.
Run `PYTHONPATH=. PYTHON_JIT=1 nice -n10 .venv/bin/python .cache/agent-tool-output/u1-preentry/region-assert-complete.py both`
for both admissions. The ordinary public prefix with three verified extensions
is recorded in `.cache/agent-tool-output/region-compiled-prefix.log`. A
246-test source selection and 31 targeted tests with the three extensions
passed. The genuine-MZ control also checks DI against Unicorn after one and
two visits. See `region-final-focused.log`, `region-compiled-tests.log` and
`region-cpu-controls.log` under `.cache/agent-tool-output/`.

At 0x13e6 the scoped public source-mode proof now returns
`declared_service_unproven` at the INT itself in function 0x1346. The prior
`store_address_unproven` at 0x13ef was downstream of clearing registers
after the queried CALL on a live backedge. A minimal loop accepted an
unknown interrupt before the fix; it now refuses, while a bound version
service and an acyclic prefix pass. The 86-test boundary selection passed
(`queried-int-suite.log`). A cold terminal
selection avoids retaining a second copy of the callee graph. Reproduce
with `.cache/agent-tool-output/u1-preentry/queried-int-frontier.py both`
under the project interpreter and PYTHONPATH=.; this asserts the two earlier
positive admissions as well. The block-selection charge for 0x1346 decreased
from 3,783 to 1,910 in the same request. The path includes the 4400h DOS
query and its loop back edge. The exact device-information relation still
needs static discharge. The overall batch remains 0/16.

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

### Resume checkpoint after the split, 2026-12-04

The working tree already contains the facade, eighteen compiled parts, their
registrations and consumer-test changes. Generation and initial builds are
complete. The split still awaits acceptance.

- The AST comparison against HEAD found all 622 original functions and classes,
  each in exactly one part. The only definition difference was the added
  `project: AngrProjectValue` annotation on `_expr_register_name_8616`.
- Restored the monolith's three unannotated `TypeAliasType` assignments in the
  contracts part. The redundant variable annotations hid the aliases from mypy.
  Rebuilt that extension. Mypy reports 2116 diagnostics in the split modules,
  versus 2117 in the monolith, with zero additional messages after normalizing
  module names. Existing typing debt keeps mypy red. The type-ratchet and SS
  traversal regressions passed together (71 tests).
- The fresh compiled 88-file run finished in 132.26 s with 2000 passed,
  82 failed and one skipped. All 82 failed node IDs belong to the 89-failure
  baseline. The earlier KVM-enabled split run had 2001 passed and 82 failed.
  Full log and ID comparison: `.cache/agent-tool-output/resume-compiled.log`
  and `resume-added.ids` (empty).
- Saved A/B outputs agree byte-for-byte for all six C dumps and final C on
  `sub_1f60` and bc31 main. For msc51 main, the first structured-codegen dump
  already differs. The source-loaded monolith and compiled monolith produced
  the same two variants seen across three compiled split repeats. A fixed
  `PYTHONHASHSEED=0` did not give reproducible output. Stage-time acceptance
  within +5% is still open.
- After rebuilding contracts, the three fresh direct probes matched the
  saved baseline byte-for-byte in final C and all 18 C layer dumps. All three
  returned 4 because native recompilation could not open KVM (baseline 5).
  Their wall times were 29, 131 and 96 seconds. Evidence is under
  `.cache/agent-tool-output/ab-resume-contracts/` and `resume-probes.log`.
- The ownership check passed. The architecture check exited 2. The full output
  is in `.cache/agent-tool-output/resume-architecture-check.log`. The two DOS
  cases both stopped during original compilation in `.cache/sweep-resume-1204/`.
  The host kernel advertises KVM device 10:232, but this command sandbox's
  `/dev` lacks the node. The repository probe returned `MISSING, errno=2`.
  Repeat the DOS A/B using the declared runners when that probe succeeds.
  No acceptance commit has been made.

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

## Remaining acceptance

### Structuring compilation units (2026-12-04)

The user chose to keep Cython for frequently edited, expensive modules.
Over non-merge commits since November 4, `decompiler_structuring_stage.py`
changed in 23 commits. Ten touched the prepared-stack lowering function.
`structuring_stack_lowering.py` now owns that function and its widening
and timing helpers. `structuring_validation_deltas.py` owns the stage's
pass-specific validation predicates. Each compiles independently. A fresh
monolithic build took 95.72 s; the stack unit took 11.36 s, and the
validation unit took 15.60–20.02 s. These are wall times on the local host.
The stage and its external import surface remain in the original module.
The final orchestration unit took 224.15 s under host load, so the timing
evidence establishes a shorter incremental build for edits to the two
extracted units. It does not establish a faster full rebuild.

Evidence is under `.cache/agent-tool-output/`: `churn-30d.raw`,
`churn-stage-diffs.raw`, `churn-build-windows.log`, `struct-split-audit.log`,
and the `struct-*.time` and `struct-split-*test.log` files. On the compiled
split, the 697-test selection reproduced the 67 baseline failures, and the
147-test stack selection reproduced its 53 baseline failures. The two
selections overlap.
The final source preserves all 176 definitions, including the old logger
name. The three-module mypy diagnostic multiset matches all 186 messages
from the monolith, and the three compiled imports are present in the
production decompilation cache source set. The command sandbox mounts
`.git` read-only; these changes are in the working tree.
Final receipts: `struct-final-retest.log` and
`struct-final-retest.compare.exit` (0 for identical failed IDs and counts);
`struct-split-stack-post.log` (identical 53 failed IDs);
`struct-direct-emission.log` (all 21 C payloads identical across the three
compiled probes, exit 4 before and after with KVM missing). Whole-program
host KVM results below predate the structuring split. Architecture-check
retains its baseline failures; ownership and changed-type checks passed.

### Lowering split

1. Host KVM rerun complete in `.cache/sweep-1204-host-kvm/`. Both cases
   passed at full-program scope with conditional proof, originals and rebuilds
   exited 255, and both emitted `*.dec.txt` matched `.cache/sweep-1204a/`
   byte-for-byte. Suite exit 1 for each case reflects pending acceptance.
   The two wall times were 154 s (BITNBR) and 219 s (POINT).
2. Compare direct compiled probe verdicts and stage times under matched load
   with native recompilation available. Investigate the two cast renderings
   at the structured-codegen boundary before claiming byte determinism.
3. Reconcile the architecture and lint gate results and the seven formerly
   failing tests that now pass before committing the verified paths.

## Original execution plan (historical)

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

### Compiler coverage matrix and DOS version witness, 2026-12-04

Compiler matrix cells now require the canonical full-program acceptance verdict.
A passing conditional round trip still counts as source-roundtrip evidence. When
a report lacks a compound discharge, the final attempt of each selected fallback
body determines discharge. A selected conditional body keeps the proof conditional.
The focused matrix, verdict and suite checks passed (154 tests). Replay of twelve
historical passing reports found ten full-program conditional and two
declared-function conditional verdicts. Neither host KVM case earned a matrix cell.

An exhaustive AL selector sweep under headless DOSBox is saved under
`.cache/agent-tool-output/u1-selector-witness/` (NASM source, config, guest
output and inspection log). With AH=30h, BX=5A73h and CX=1234h, every selector
returned AX=0005h and CX=0000h. BX was FF00h for selector 0, 1000h for 1 and
5A00h for 2 through 255. DOSBox preserves incoming BH in the last group, unlike
the frozen kvikdos implementation. The MZ prefix proves AH alone. This witness
does not discharge the PSP version or selector-dependent register effects.
