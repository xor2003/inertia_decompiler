# Inertia handoff, 2 January 2027

The checkout is `/home/xor/vextest` on `master`. Work in English and report
in Russian. This file is the short handoff; the per-change log of the December
repairs is in [known issues](reference/known-issues.md) and in the
[plan](reference/compiler-coverage-plan.md). The long handoff it replaces is
`git show 65dd0a7fb:HANDOFF.md`.

## Tree state

GP223 (d35a4bfdb). The GP222 intermediate array failure is closed
in the isolated DENSW replay. All four comparisons are conditional,
three calls retained and no missing captures. Both strict and isolated
runs timed out before a complete main result. See first plan entry
and gp223/after.times.3574856 for the timing evidence. Address the
repeated proof cost before another sweep. The independent selector
at 0x1110 is still unproved. Do not promote the declared-input lane.

GP222 (5ef52b1d2). Read the first plan entry. The GP221 setup now
gives conditional structuring, no acceptance. The array comparison
fails even before its pass. Inspect after.times.3564874 lines 252–376.
The guarded input is rebuilt and capture republish happens too late.
Check retained Semantics admission at _admit_retained_projection_8616
and the guarded prefix regression. Preserve new-artifact reproof,
source checks, refusal on malformed state and unconditional separation.
Strict timed out, separate 0x1110 selector proof still open.

GP221 (737d29536). Guarded capture reproof passed on the small caller
and the isolated DENSW body now gets past invalid_binding. The first
plan entry lists the regression and the GP221 saved traces. Strict
gp221f-dos timed out. Isolate the first structuring live-out delta
at 0x11a0 and compare the GP217 saved stack writes, conditions and
flow. Final brace normalization was rejected and restored. Do not
weaken validation. The independent 0x1110 selector is still open.

GP220 (ed7b1d734). Trace serialization repaired. GP219 invalid_binding
now isolated to source_changed on regenerated guarded entry capture.
See the first plan entry and gp220/test_repeat.py before any further
DOS replay. _reproject_capture_use checks declared bindings but has
no route for the very same guarded entry. Require the same live
entry and scope and re-prove all stack positions on both artifacts.
Keep unsupported source copies and expired proof inputs refused.

GP219 (e2ec07de7). Start with the first plan entry. Compiled IR
cloning costs 18.7% less CPU on the measured normalization surface.
Strict gp219r-dos reached invalid_binding at 0x11a0, all four sites
classified. Inspect the earlier wrapper publication and the second
pass in inertia/lowering/call_stack_inputs.py. Preserve guarded source
and stack authority checks, including stale inputs. See the retained
worker details before running more DOS cells.

GP218 (2889ce980). Guarded call positions prepared on real DENSW at
0x11c8/0x11ee/0x1208. Read the first plan entry for the unit reproducer
and direct worker replay. Strict gp218f-dos timed out, gp218r-dos hit
the guarded return deadline, and the isolated worker hit the parent
deadline. Compare preparation before and after decompiling starts.
Keep the original budgets. Recheck GP217 stack writes and postprocess
once the guarded view completes. Conditional DOS and controls passed.

GP217 (e04a4c02a). Integrated guarded entry, Clinic and semantic
consumption. The first plan entry has the 11.46s unit reproducer
and jq command. Read .cache/gp217f-dos/dense_switch-msc51-small/
case-000/DENSW.attempt*/000011a0.result.json before more DOS runs.
Strict 0x11a0 now produces partial C with three scalar calls but
fails tail validation. First isolate the SS:BP writes and the
unproved call stack input positions. Check the guarded input at
the scoped lowering boundary. Keep the separate 0x1110 selector
refusal. Never treat guarded target admission as a callee effect
or a declared function entry. GP217 supplemental remains conditional.

GP216 (864512c7b). The GP215 real --guarded-entry command now
proves the full conditional jump and target projection, including all
four CALLs, on both source and installed Cython. See gp216/installed.json.
Next carry this exact proof through worker entry and Clinic without
converting it to a declared admission or universal native near-call
pipeline. Revalidate consumed scope, incoming row and source identity.
The strict worker and independent 0x1110 witness remain open. Do not
repeat GP215 prefix diagnosis unless the host is quiet and it recurs.

GP215 (4a97e8bca). Run the first plan entry's --guarded-entry
reproducer on a quiet host. It derives the sole boot CALL and
checks scoped jump application using the pending worker artifact.
DENSW exhausted time at prefix (42119/128000), before the parent.
The three-call fixture passed. The proof is still separate from
worker admission. Next check residual transfers and call targets
on that view before consumption at _prepare_pending_native_entry_8616.
Preserve the conditional invocation and stale-input controls.
GP214 remains the last full DOS attempt.

GP214 (dc46cdb41, c1768718c). See the first plan entry for the fast
four-test reproducer and --boot-view. Three verified guarded returns
now supply scoped CS evidence at import. Recheck the command on a
quiet machine first. The real default route exceeded its parent
deadline under load. The earlier explicit-record probe applied the
jump, with four call targets not requested. Next trace the worker
boundary at _prepare_pending_native_entry_8616 and the exact incoming
edge. Keep the GP208 controls, preserve conditional scope and require
the independent boundary witness for the dispatcher. The strict DOS
cell timed out. GP137 supplemental proof remains conditional.

GP213 (205df18cd). See the first plan entry for one 36.55s command
and gp213/installed.json. A single managed return carries all three
guarded returns, each with the live selector and its own return IP.
GP212 remains the diagnostic for individual pre-call snapshots.
Next bind the verified return group to the worker's exact decoded
sites and scope. Investigate the conditional callee route and its
boundary witness. A returned call alone does not prove arbitrary
register preservation or unconditional entry. Keep GP208 controls.

GP212 (91dd9bac3 plus test repair 5b26e1d4b). Follow the first
plan entry. All three managed calls independently prove CS 0x110.
The guard and table withdrawal controls pass. Native entry 0x11a0
still refuses the first callee. 0x1110 has no independent witness.
Next investigate sharing one authenticated parent and all three
prefixes within the same traversal, then consume the live scope at
worker intake. Keep explicit scope and unbound selector refusals.
Do not infer program acceptance from the isolated requests.

GP211 (15aca67fb). The first plan entry reproduces a complete
managed 0x11a0 -> 0x11c8 demand, exit 0. See gp211/installed.json.
CS is 0x110 at this particular CALL. Next bind the target 0x1110
to this live call and its memory through existing scoped controls.
Do not project it onto sibling calls or the independent selector
window. GP208 native refusals persist (gp211/0x11a0.json and
0x1110.json). Test byte and authority withdrawal before DOS replay.

GP210 (bf7eb4952). Run GP209's --boot-managed --boot-caller command.
gp210/installed.json and post.trace show the first 0x11c8 passes
and a sibling 0x11ee exhausts work during publication. Next test a
targeted demand for an unregistered caller using native IR and
_prefix_call_sites_8616, retaining the full CFG including loops.
Keep the registered surface and independent GP208 worker checks
separate. Never publish a prefix as a complete function.

GP209 (12632bce3). The first plan entry gives the exact nested
--boot-managed --boot-caller command. Look at gp209/log.qjYhcm
and worktree.json. 0x11c8 can now succeed once during publication
of 0x11a0. Trace the next 0x12b3 request inside the importer's
collection, including the requesting site and artifact identity.
Check whether a scoped demand can avoid collecting later sites
before accepting any shared evidence. Preserve the public
withdrawal test and the independent GP208 selector refusal.

GP208 (be68f3d40). See the first plan entry for --native-entry
commands on GP207f. 0x11a0 reproduces the exact strict worker
refusal in 3.59s. For 0x1110 the three near CALLs permit CS
[0,0x111]. The 12-edge inventory under 0x110 is provisional.
near_call_entry_context._callee_witness_8616 cannot restore it
from unconditional block hashes. Next trace how the worker can
consume GP207's authenticated boot invocation as a scoped input.
Do not widen the ordinary native near entry to trust a guessed CS
or silently drop indirect_terminal_pending.

GP207 (e03e93ebf). GP206's enclosing return now passes on installed
master, exit 0, 35.92s, 1992/1992. See gp207/with-prefix.json and
managed.json. The GP206 resource issue is historical. Next inspect
.cache/gp207f-dos/dense_switch-msc51-small/case-000/DENSW.attempt*/
000011a0.result.json for call_preservation_unproved at 0x11c8
(entry_domain_call_callee_unresolved) and 00001110.result.json
for indirect_terminal_pending at 0x117a blocking the relative jump
at 0x1177. Trace authority from authenticated entry to independent
callee validation. A traversal-local return alone cannot discharge
either refusal. Keep table, guard, saved-IP and worker controls.

GP206 (3b1459196). The GP203 child-prefix command now proves
0x11c8 (41.46s, 1306/1306, installed.json). Keep the independent
negative control. Next run the same GP141f command replacing
--boot-child 0x11c8 --boot-child-prefix with --boot-return, retaining
--boot-with-prefix. gp206/with-prefix.json row 20 reports
census_work_exceeded inside 0x1110 at 0x1172 row 17 while checking
the outer 0x1225 exit. Local 20001/20000, shared 127080/128000
there. Later shared exhaustion and deadline are separate. Measure
repeated native body binding per loop before replaying the suite.
Tests now cover overwrites before dispatch and by a returning arm.

GP205 (5ecabe799). _cross_live_boot_body_8616 now allows verified
probe calls within the live near frame. The conditional dispatch is
still a separate obligation. See gp205/test_switch.py for a small
two-arm probe with a control that writes to the table before dispatch.
The valid case still fails. Keep the changed-table case refused.

GP204. Live CS now binds backward relative jumps in closed leaves.
DENSW still requires the guarded switch and nested probe. The isolated
GP141f experiment .cache/agent-tool-output/cov-1224/gp204/fast.py
uses a hypothetical CS and initial table, never admission evidence.
It confirms _return_path_jump_8616 for 0x1177 -> 0x1169 and
_evaluate_indices for 12/12. corrupt.py changes the first table
word and fails at index 0. Next derive the same inputs from the
live boot frame, verify the helper at 0x1116 and memory reaching
the guard at 0x1172 before consuming edges. Keep both original
refusals on the imported artifact until the proofs hold.

GP203 (9ffc44001). Reuse the GP202 input below with --boot-child
0x11c8 --boot-child-prefix --boot-with-prefix in place of
--boot-independent-child 0x11c8. See gp203/installed.json row 20.
Live near frame now binds, then coverage_unbound at 0x11c8.
Next check the 12 provisional switch edges for 0x1110 with the
authenticated selector and verify the nested 0x1116 call separately.
Keep GP202 as a negative control. DOS still conditional only.

GP202 (5fe54a6a2). Fastest DENSW check uses GP141f DENSW.EXE and its
receipt with tools.dev.repro_entry_projection 0x11a0 --boot-call
0x12b3 --boot-independent-child 0x11c8. Installed 2.83s wall. See
gp202/installed.json for selector_window_unproved. This is the
universal-only result, not proof of an impossible invocation.
Next inspect _selector_window_outcome_8616 and existing scoped
selector induction for a backward near CALL on a live backedge.
Keep the independent negative, GP200 full child prefix, GP199
enclosing return and separate strict/conditional DOS controls.

GP201 (185f3d09a). GP200 command now reaches call_boundary_unproven
at 0x11c8 in 39.49s, no deadline expiry. The BP-4 symptom came from
clearing all registers at the queried call even on live backedges.
See tests/ir/test_raw_boot_call_prefix.py -k queried_loop_call and
tools/dev/tests/test_repro_entry_projection.py -k independent_loop_return.
Next inspect the universal_only collector result in
prove_nested_boot_prefix_8616 before _derive. Preserve its typed
cause. Determine which independent evidence can bind the near call
0x11c8 to 0x1110 and its switch without using the queried prefix
as its own premise. See GP138/139, GP199 and GP200. Native 278 tests
passed. DOS conditional passed with mutations, strict still open.

GP200 (291226999). Use the exact GP200 command in the plan to
isolate 0x11c8 with --boot-child-prefix. The GP199 whole return and
the isolated prefix have different first failures. gp200/child.json
shows row 20 at 0x11b3 store_address_unproven. Check the fetched
bytes in ctx.machine_bytes and the SS:BP-4 effective address at
the loop increment. Inspect the meet after the target CALL before
assuming BP was lost. Add a small synthetic loop test to isolate
this without 40s of startup. Keep GP199 and both DOS gates.
Check census_deadline_expired before interpreting a short ledger.

GP199 (1c198542f). Guarded indirect return at 0x11a6 now consumed.
Run tools.dev.repro_entry_projection with GP141f DENSW.EXE, receipt,
0x11a0 --boot-call 0x12b3 --boot-return --boot-with-prefix. In
gp199/pre.json inspect row 20 before the later shared exhaustion.
First refusal is 0x11c8 to 0x1110 in block 0x11bf on the path to
0x1225. See GP138 and GP139. Check _conditional_call_proofs in
real16_boot_return.py and the caller prefix needed for switch
closure. Preserve the verified helper record when proving a call
on a branch. Do not assume every branch calls it. 239 native tests
passed. DENSW conditional and controls passed, strict still open.

GP198 (9f4311e65). GP197 work exhaustion resolved. GP196 prefixed
probe now refuses callsite_unreachable, 107648/128000, index 15.
Use gp198/with-prefix.json and near.json. 0x11a6 to 0x146e matches
a 17-byte guarded stack probe with an indirect return. Inspect
_child_record and the existing compiler helper proof. Test actual
SP, AX, stack limit read, guard exits and continuation binding
before consuming a helper return. Do not infer return from segment
preservation or force the unreachable RET at 0x139b. GP149 managed
proved at 105748. 179 tests in each mode. Conditional DENSW 255/255,
dispatch 16/16, three mutations detected. Strict remains open.

GP197 (41ee22b54). The GP196 question is resolved. Index 15 is
0x11a0 CALL 0x11a6 into 0x146e targeting its sole reachable RET
0x139b. Index 5 reaches the same RET from a different entry.
Inspect caller_edge and first_exhaustion in gp197/with-prefix.json.
All 16 census rows preserve the prior ledger. 189 tests passed in
both modes. The resource stop remains. Measure repeated copies in
_request_native_census_blocks_8616 for sibling selections using
the same GP196 prefixed probe. Keep live byte checks and limits.

GP196 (439371927). GP149 managed 0x12b3 PROVED, exit 0 on installed
master, 5260 facts, 19778 local and 124940 shared. 172 focused and
341 expanded native tests passed. Conditional DENSW 255/255, dispatch
16/16 and mutations detected. Strict remains open. Next use GP141f
DENSW.EXE and its receipt with tools.dev.repro_entry_projection
0x11a0 --boot-call 0x12b3 --boot-return --boot-with-prefix. Inspect
.cache/agent-tool-output/cov-1224/gp196/with-prefix.json index 15
after 0x11a6. Trace why 0x139b is visited again for 0x146e before
changing reuse. Keep edge.json as the successful managed control.
The unprefixed isolated return probe lacks the earlier calls.

GP195 (d95870876). 133 focused and 340 adjacent native tests passed.
Conditional DENSW 255/255, dispatch 16/16, all mutations detected.
Strict still fails. GP149 local stop reached block 0x1525 of 0x14a6,
exact triggering row unavailable. See .cache/agent-tool-output/cov-1224/gp195/
edge.json and stop2.log. Investigate why _callee_feasible_scope_8616
retains 86 blocks before simulation. Check actual transfer order and
remaining optional work versus the 0x1630 control. Keep unconditional
proof separate from declared runs. No changes to limits or budgets.

GP194 (374734949). 99 focused and 340 adjacent native tests passed.
Conditional DENSW 255/255, dispatch 16/16, three mutations detected.
Strict remains open. Use .cache/agent-tool-output/cov-1224/gp194/
edge.json for the installed GP149 local stop in 0x14a6 at 0x14c6
row 71. live.log shows all 86 blocks in the indirect CFG projection.
Measure actual simulated scope and native copy work separately.
Compare the earlier 0x1630 proof. No skipping fetched byte protection,
no suffix authority from a prefix, no budget changes. Later 0x1254
unreachable and 0x12cd shared work stop remain separate.

GP193 (83937a707). 75 focused and 340 adjacent native tests passed.
DENSW conditional 255/255, dispatch 16/16, three mutations detected.
Strict remains open. GP149 managed 0x12b3 now hits LOCAL work first
at 0x1634 block 0x1690 instruction 0x1692 row 76. Compare the 0x16a1
census and nested 0x129f simulation. Isolate the repeated row binding
or transfer cost, keep exact scalar effects and both budgets. 0x1254
later exceeds shared. See .cache/agent-tool-output/cov-1224/gp193/
edge.json and trial.json. Never reuse a scoped path verdict based
on a byte match.

GP192 (77b761a24). 340 native passed. Conditional DENSW 255/255,
dispatch 16/16, mutations detected, strict still fails. Reproduce
GP149 using .cache/agent-tool-output/cov-1224/gp192/postdos.json.
The shared stop now reaches 0x1634 block 0x165d at 0x166e, local
19913/20000, shared 128007/128000. Inspect the nested 0x166e
crossing and its earlier successful census at 53777 shared.
Measure remaining binding and replay work separately. No inference
of total required work from first excess. Keep native copies isolated
across censuses and retain the nonleaf prefix refusal.

GP191 (e55b661cd). Conditional DENSW 255/255, dispatch 16/16 and
all mutations detected. Strict still fails. GP190 output variation
reproduced by disabling three simplifiers, original cause unknown.
Use INERTIA_DEBUG_PASS_TIMES for per-worker .decisions.jsonl on
recurrence. Evidence .cache/agent-tool-output/cov-1224/gp191/normal/.
Resume GP149 0x12b3 at the 0x129a shared work limit. Compare GP188
with the GP190 0x129f control before any further full cell run.

GP190 (60da224a6). Register-only branch deferral saves another 995
shared units on the isolated 0x129f control. 337 native passed. GP149
expired before 0x12b3 twice. Conditional DOS passed on retry, strict
still fails. New reproducible discrepancy in GP190 body.diff between
two partial dispatch bodies and the successful conditional run.
Check typed pass receipts and stage budgets for 0x1f60 before another
full cell. Use .cache/gp190{,r,q}-dos/ and
.cache/agent-tool-output/cov-1224/gp190/. Keep GP188/189 work and
deadline failures visible. No rendered C recovery.

GP189 (b2821dabf). Service-loop terminal guard saves 1525 units on
the 0x129f control. Native 333 passed. GP149 0x12b3 expired three
times on 0x12a2. Inspect .cache/agent-tool-output/cov-1224/gp189/
trace2.log for remaining intermediate transfers. Check whether the
bound scalar direction tracker can supply the complete bit exit for
a read-only branch. Require the same incoming state, exact typed rows
and all memory effects. Retain fallback for inherited carry, loads,
stores and unknown transitions. Strict DENSW remains open.

GP188 (bfb59a36d). Isolate 0x1634 --boot-call 0x129f --boot-managed
on GP149. This proves in 12s installed, 410 fewer shared units. Inspect
.cache/agent-tool-output/cov-1224/gp188/{verdict.log,postdos.json}.
The 0x12b3 work stop now lacks a scalar budget site, still crossing
0x129a. Next isolate loop replay work in 0x12d8, especially known-bit
branch transfer after scalar execution. Preserve every STORE and guard
and compare the 1927-fact control before the full worker. Native 299
passed. Strict DENSW remains unproven.

GP187 (d32b4413a). CALL scratch now respects branch demand. Managed
GP149 reaches simulation. See .cache/agent-tool-output/cov-1224/gp187/
again.json for first shared work excess inside 0x12d8, instruction
0x1370 row 28, from 0x129a while proving 0x12b3. Next isolate cost
of repeated callee visits across 0x129f, 0x12a2 and 0x12b3. Check
callee feasibility and binding before simulation. Preserve budgets.
301 native passed. Strict DENSW remains open. Check /home space before
building. Twenty older gp30-backup extensions now have individual
verified .so.tar.gz archives beside their previous locations.

GP186 (b06046f8a). Graph interning checks passed in both backends.
GP149 still expires in 0x12b3. Next investigate feasibility scratch
for CALLs after the last reachable CJMP. Check reverse reachability
within the dangerous CFG, preserve cuts, loops reaching branches and
observable hooks. Keep actual census and simulation. Test the managed
worker before drawing conclusions. DENSW remains conditional only.

GP185 (3afe9695a). Native resource diagnostics landed. GP149
again.json reaches 0x12b3 and reports callee_bytes for 0x12a2 at
12686 units. The deadline may precede its detection there.
profile.json expired earlier in feasibility. Inspect frames.gz
under .cache/agent-tool-output/cov-1224/gp185/. Next isolate repeated
closure validation for the same entry record in feasibility scratch
and callee consumption. Confirm a shared proof before considering
reuse, including scope, mutable native bytes and callback controls.
240 native tests passed. DENSW conditional only, strict still fails.

GP184 (abe5cc514). Scoped indirect views now compare immutable
source_facts including function refusals. Native 155 passed, six
installed. GP149 still expires near 0x12b3. The exact 12686 stop
remains unknown. Avoid repeating source-only timed probes which
expire before the target. Next add typed phase evidence to the
existing InvocationCensusObservation8616 for resource failures
inside the native worker, including the active callsite if present.
Test the deadline and work controls, keep the original limits and
replay GP149. See .cache/agent-tool-output/cov-1224/gp184/
and .cache/gp184{,f}-dos/. GP176, GP179 and GP184 frames and pc
are gzip-compressed. Strict DENSW remains unproved.

GP183 (a66e31519). The native key now binds copied x86 operands
as well as raw detail, using 37% less CPU per key by paired median.
Installed 138 passed. Managed GP149 reached 0x12b3 with 15969
units remaining, deadline after 12686 local units as in GP181.
Next locate the 12686 stop inside invocation feasibility or nested
replay. Use the GP182 stage probe on 0x12b3 with all three prior
records. Check whether the deadline interrupts a repeated proof
rather than an ordinary instruction transfer. Measure before changing
anything and retain worker limits. No new strict cell.
Evidence .cache/agent-tool-output/cov-1224/gp183/ and .cache/gp183{,f}-dos/.

GP182 (2be620d13). The GP149 ledger through 0x1630 settlement
now costs 112031/128000. Six sites saved 732 units. No timing gain
established. The 0x12b3 row expired after 3116 local units. Native
225 passed and six targeted checks passed on source and installed.
Next target actual CPU time. Measure how frequently the same decoded
instruction key is recomputed inside raw_boot_native_surface_cache
on the 0x12d8 --boot-call 0x129a --boot-return probe. It appeared
in 257 of 5207 GP179 stacks. Compare exact signature inputs, avoid
retaining mutable instruction identities and test changes to bytes,
operands, CFG and producer ownership. Preserve GP149 limits.
Evidence .cache/agent-tool-output/cov-1224/gp182/ including
{first,after,edge,installededge}.json and .cache/gp182{,f}-dos/.

GP181 (55d92366d). Native return leaves now consume the sealed
projection once. Do not drop the post-projection byte check. The
mutation control reproduced stale success without it. 186 native
and five installed tests passed. GP149 on master reached 0x12b3
and expired after 12686 local units at 125449 shared (index 13).
The 0x12a2 proof now spends 112763, leaving 15237. Next isolate
the cost of the repeated nested caller replay. Focus on the earlier
0x12d8 target and 0x138f, 0x1398, 0x139b sibling proofs which
share one native graph. Check the active native import request
before considering reuse. Preserve mutation controls, the full
ledger and GP149 limits. Evidence in .cache/agent-tool-output/cov-1224/gp181/
and .cache/gp181{,f}-dos/. Strict DENSW remains unproved.

GP180 (e644fca44). On GP149 DENSW use 0x11a0 --boot-call 0x12b3
--boot-return --boot-with-prefix. Inspect boot_call.return.work_checkpoints.
Two runs expired during prefix preparation with 112375 of 128000
spent. The last 0x1630 census reported 104715. The remaining 15625
were untouched after preparation. No evidence of exhaustion at 0x12b3.
Next isolate 0x1634 --boot-call 0x129f --boot-return --boot-with-prefix,
then the 0x14a6 target at 0x12a2. Measure redundant graph checks in
the same native caller descent. Preserve caller mutation detection
and nested proof checks. Keep the single request and existing limits.
Logs .cache/agent-tool-output/cov-1224/gp180/{master.json,timed.log}.

GP179 (762f09eea). Automatic capture at 0x129a costs at least 973
for only 962 simulation units, so leave it off. Direct native graph
capture and two comparisons on the real DENSW startup graph cost
18.6% less CPU by paired median. No end-to-end claim. Managed GP149
expired at 112375/128000 after 0x1630. Strict DENSW remains unproved.
Next isolate 0x12b3 with preceding records and separate the remaining
15625 shared units from the deadline. Inspect repro_entry_projection
and the existing prefix preparation path. Record row and first typed
failure for that crossing before optimizing further. Keep all gates.
Evidence .cache/agent-tool-output/cov-1224/gp179/ and .cache/gp179{,f}-dos/.

GP178 (dadc7c51d). The joined explicit version and KvikDOS tail
resize fixture now passes with high savings advice, including MCB
and staged-write controls. Source and installed 15 passed, native
366 passed. GP149 still expires before a 0x12b3 row. No new cell.
Next measure actual startup eligibility and cost at 0x129a and
0x129f. RawBootCallRequest8616.construct currently passes an empty
explicit pool. Check automatic service derivation, the native source
key and savings decision before changing admission. Verify whether
scratch crossings include suffix or nested services. Keep the exact
ordered prefix, native identity and leaf-only checks. If no savings
are possible, profile the nested replay instead. Evidence in
.cache/agent-tool-output/cov-1224/gp178/ and .cache/gp178{,f}-dos/.

GP177 (c687cb3f6). The GP176 joined version-service fixture now
matches fresh traversal with forced high savings advice. Source and
installed 8 passed, native selection 312 passed. No new accepted cell.
The actual DENSW boot path still needs mixed automatic services.
Start at the 0x129a version and resize pair. In test_raw_boot_call_prefix.py
compare fresh and extended states with real resize evidence from
test_x86_16_resize_path_memory.py. Change MCB bytes, request, carry,
frame and staged writes independently. Keep automatic pools outside
reuse until every consumed relation is replayed. Check the leaf-only
callee restriction separately for 0x129f and 0x12a2. Retain the original
deadlines and measure savings before enabling capture on startup.
See .cache/agent-tool-output/cov-1224/gp177/ and .cache/gp177{,f}-dos/.

GP176 (7cb66dd96). The first two GP149 calls had capture disabled
and recorded 2 and 10 service consumptions. The managed worker still expires.
Next isolate the service-bearing raw prefix on a small joined caller
with a deterministic service and two mandatory calls. Compare a fresh
second census with a continuation under the identical boot and exact
call state. Test refusal after changed service input, receipt order,
caller bytes or write evidence before extending eligibility.
Inspect _prefix_inputs_equal_8616, _retain_prefix_census_8616 and
_prefix_enrolled_current_8616 in real16_invocation_domain.py.
Do not drop service evidence. The GP175 15625 remaining shared
budget still needs measurement at 0x12b3.
Graph builds require tools/dev/build_cython_source_graph.py and explicit
INERTIA_SOURCE_GRAPH_BACKEND=cython for a verified native check.
Evidence .cache/agent-tool-output/cov-1224/gp176/.

GP175 (2ca149d24) supersedes the GP174 demand order. Same GP149
input and arguments below. The unindexed spill now requests proof
before 0x12b3. The 0x12a2 record with 0x1630 domain costs 112375
shared units leaving 15625. See .cache/agent-tool-output/cov-1224/gp175/
{direct.log,edge.json,again.json}. The first managed run expired
in the 0x12b3 census. Check the GP175 plan entry for the rerun.
Next measure _select_prefix_extension_8616 for 0x12b3. Check whether
the 0x12a2 terminal capture exists, its service consumption, whether
the prefix is eligible and where the earliest actual refusal occurs.
Keep native binding, call-entry equality and the independent spill replay.
Prior GP121 and GP123 profiling logs are now frames.gz.

GP174 (9323f73d5, b8af48b35). Run GP149 with the GP141f launch
receipt and DENSW.EXE, 0x11a0 --boot-call 0x12b3 --boot-managed.
The prior local exhaustion is gone. The first attempt now stops on
the 0x12a2 boundary at 18688/20000. Demand retries the same prefix
at 0x12a2 (18239/20000) then reaches 0x1630 at 123392 shared.
Read managed.shared_work for final usage after the last census.
Evidence .cache/agent-tool-output/cov-1224/gp174/ (edge.json, observed.log, probe.json, again.json).
The two post-report runs hit the wall deadline earlier at 111695 and
120224 units respectively. Check census_deadline_expired separately.
Next isolate the work after 0x1630. The earlier GP173 record path
spends another 15320 units rediscovering the terminal twice. Also
measure avoiding the duplicate caller walk before changing demand.
Exact bounds are absent at 0x12a2 during prefix selection. Retain
negative tests for missing inventory, HLT and mutated code.

GP173 (ce7fe8e8b, 9f4136022) closes the GP172 record question.
boot_return_record_8616 now retains the 0x1630 return domain for
0x12a2 with its two authenticated predecessors. Reproduce with the
GP148 arguments below, replacing -m tools.dev.repro_entry_projection
with .cache/agent-tool-output/cov-1224/gp173/typed/direct.py and
setting PYTHONPATH to the repo root. The regular --boot-return
probe checks the domain alone. See the GP173 plan entry for tests.
Next measure the GP149 mandatory prefix and _has_return_candidate_8616
at 0x12a2 before scheduling additional calls. A standalone positive
record leaves 5355 shared units. Preserve the HLT and missing-site
negative controls and check total work before extending demand.

GP172 (756be281e, master) supersedes the GP171 terminal refusal.
The same GP148 command below proves the 0x14a6 return at 0x1630
(11697/20000 local, 107325/128000 shared). See the GP172 plan entry
and .cache/agent-tool-output/cov-1224/gp172/{proof,edge}.json.
GP149 managed 0x11a0 --boot-call 0x12b3 --boot-managed still reports
census_missing (first exhaustion 20154/20000 at 0x12b3).
Next check whether real16_boot_return._record can consume the proved
0x12a2 call under the same prefix. Check preservation before changing
_has_return_candidate_8616, which currently requires a native RET.
Keep direct discovery, call preservation and strict acceptance separate.

GP171 (c2093ce90) binds the 86-block 0x14a6 callee and reaches
the 0x1630 terminal census. The raw JMP stays pending. A scoped
MZ test proves the projected return and rejects mutated bytes.
Use the GP141f image and launch receipt with GP148 arguments
0x14a6 --boot-call 0x12a2 --boot-return --boot-with-prefix.
Run alone. See .cache/agent-tool-output/cov-1224/gp171/isolated.json
(41.41 s). Next trace the first pre-classification work exhaustion
at census 12, 20120/20000 local and 115748/128000 shared. Do not
raise budgets. GP149 remains separate. No strict promotion.

GP170 (9a94b09ab) reaches the real 0x1630 JMP and discovers 0x12a5
from the invocation at 0x12a2. See gp170/direct.log and the plan.
GP163 still reports parent_unbound. Next distinguish this return
from an ordinary within-function indirect edge at the scoped callee
boundary. Require replay of the same parent, decoded near CALL and
stored return word before scoped projection. Preserve the changed
SP and the raw pending JMP. Do not follow the edge into the caller
as callee code or register the conditional discovery universally.
The fast GP167 probe has no invocation and must still refuse.

GP169 (a22623f85) keeps direct DS spills through scans and register
arithmetic. GP163 confirmed DS = ES = SS = 0x174, SP = 0x9ec before
0x12a2 (gp169/direct.log). Use that invocation's proof only. Next
bound DX at 0x1572 and writes through BX/DI up to 0x162c, including
REP counts and segment restoration. The conditional DOS result is
unchanged. Strict GP169f still fails. See the plan for the probes.

GP168 (7f3ede8fc, e0c5a27a3) proves direct DS return spills when
the word survives every path. Run GP148 with 0x14a6 --boot-call
0x12a2 --boot-continuation (2.56 s). For DENSW the next step is
to track DS restoration and bound possible writes through SS:BX,
ES:DI and DS:BX under this caller. See gp168/writes.log and
installedquick.json. Keep 0x1630 pending without that evidence.
GP163 and GP149 remain separate failures. The conditional DOS
rebuild matched, including 16 helper inputs. No strict promotion.

GP167 adds --boot-continuation. Use GP148 with 0x14a6 --boot-call
0x12a2 --boot-continuation. The GP141f strict image reports
near_return_continuation_memory_form_unproved at 0x1630 in 2.45 s
including startup. See gp167/quick.json. Next trace the DS spill and
its intervening writes, aliases and call effects before admitting
any new continuation. Recheck full GP163 and GP149 separately.

GP166 (142afd6d3) closes the 0x12a2 caller census at 19990/20000
with 3482 facts. The call binding exists. The scoped callee 0x14a6
still lacks a proven return at 0x1630. See gp166/direct.log and
quick.log for near_return_continuation_memory_form_unproved. Next
make the 5.33 s isolated probe durable. Keep the full GP163 check,
separate GP149 failure at 0x12b3 and both budget limits. No strict
acceptance yet.

GP165 (a7b54b85b) stages scalar copy loops. GP163 probes in
gp165/{proof,edge}.json both save 787 units at 0x16a1, with all
1520 facts. At 0x12b3 work now stops at 0x1692 row 47 in private
replay. The 0x12a2 parent exceeds work outside a scalar row.
Next isolate costly native selection or replay before 0x1634.
Retain every service receipt from 0x12d8 and both work caps.

GP164 (6dadc4e34) adds first_exhaustion.budget_site to the census
summary when scalar work exceeds budget. Repeat GP163. See
gp164/proof.json for 0x1692, IR row 82, inside 0x1634. Counted
preflight finished at 19552. Next isolate repeated flag work and
LOAD/STORE state in the 94-row block at 0x1690. Keep GP149 separate,
gp164/edge.json index 11 exceeds 20000 by 3 without a scalar site.

GP163 (2d8de8b61) extends GP162 to 0x14a6 --boot-call 0x12a2
--boot-return --boot-with-prefix. Both prior calls are prepared.
See gp163/proof.json for local exhaustion on 0x129f and edge.json
for a distinct deadline at 0x12b3. Next isolate replay of 0x12d8
and 0x1634 when consuming both records. Preserve service evidence
and the local work cap. No exact single RET is available for 0x14a6.

GP162 (1bfbb3588) adds --boot-with-prefix. Use the GP148 command
with 0x1634 --boot-call 0x129f --boot-return --boot-with-prefix.
This proves the return with 0x129a first (69534 shared). Without
the flag the parent is unbound. See gp162/final.json and raw.json.
Next isolate consumption at 0x12a2 with both preceding records.
GP149 baseline timed out at 0x16a1. Check /home before more cells.

GP161 (ab78e0ee8) omits unobserved terminal exits. GP148 child_bound
14761 shared. GP149 source.json reaches 0x12b3 cost limit 20003 at
index 12. Installed edge.json timed out there, matching the first 12
rows. Recheck on a quiet host. Inspect service and native evidence
required to reuse earlier 0x12d8 work. Declared gp161-dos conditional,
strict blockers open. Check disk before more cells (875 MiB free).

GP160 (738ae6a2d) projects authenticated REP comparison effects.
GP148 child 14872 shared. GP149 edge.json reached index 12 at
103367 shared, 20003 local, deadline flag after 17 rows. Fresh
declared gp160-dos conditional. GP159 strict blockers remain.
Measure the preliminary caller feasibility walk and check suffix
control and call-cut consumers. Do not skip any required evidence.

GP159 (57c336c33) prepares the first mandatory boot call after
branches. See gp159/edge.json. GP149 saves 4760 shared units but
0x12b3 still exhausts local work at index 12 crossing 0x129f.
Inspect repeated 0x12d8, not 0x1634, using leaf.log and prefix.log.
Nested calls and ten services preclude ordinary leaf or service-free
reuse. Fresh declared DENSW conditional, strict 0x1110 and 0x11a0 open.

GP158 (48bca5fbf) removes temporary storage for unchanged tuples.
Fresh declared gp158-dos completed conditionally with controls.
GP149 repeat.json reached index 13 without deadline, 0x12b3 crossing
0x129f at 20003 local. Native identity pairs did not recur. Check
0x1634 replay inputs and the eligibility of its existing verified
leaf transfer. Keep strict acceptance open.

GP157 (af6d44552) shares admitted edges. See gp157/base.json and
candidate.json for 0x138f, 15078 to 14990 with identical facts.
GP149 deadline after 0x129f. Fresh declared gp157-dos main timed
out, dispatch matched 16/16. Retry on a quiet host. Next measure
which frozen native block pairs recur across sibling censuses before
considering reuse. Keep all work and deadline gates intact.

GP156 (4e9a21e1b) reuses counted scalar branch proofs while exact
loads agree. See gp156/source.json for GP149 index 13, still blocked.
Both installed probes expired under load. Repeat on a quiet host and
measure repeated adjacency construction inside 0x12d8. DOS controls
reused GP155 C. No new cell accepted.

GP155 (bfc65b232) excludes already owned guard bodies. Rerun GP149.
See gp155/installed.json at index 13, 0x12b3 crossing 0x129f. Local
work exhausted at 20003 after 3048 materialized facts. Profile loop
visits inside 0x1634 (gp155/cost.log). Declared DENSW matched DOS
and all controls. Strict still refuses 0x1110 and 0x11a0.

GP154 (f14ea3ac1) closes the GP153 count-one string copy. All 141
selected tests passed, plus 11 installed controls. Fresh strict
BITNBR passed unconditionally in gp154b-dos with three mutations
detected after a loaded timeout. LONGSHFT and DENSW remain open.

GP153 (9806309fe) skips loop discovery on proved forward scopes.
GP152 projection now stops inside 0x2395 at 0x2371, 20001 local.
See gp153/installed.json and the GP153 plan entry. The fresh Borland
cell still fails validation. 138/139 installed tests passed. The
count-one string copy failed on baseline too. Closed by GP154.

GP152 adds census_summary.first_deadline alongside first_exhaustion.
LONGSHFT 0x223e now first exceeds local work at 0x2395 in gp152/after.json
(index 9, instruction 0x2237 in 0x222b, 20028/20000). Compare the
first six costs with GP83 before relying on the older stopping site.

GP151 (599a878e8) removes a private copy for warm callee selections.
Native 110 passed. Repeat GP149 on a quiet host. In gp151/edge.json
work through 0x1354 fell by 192, but the deadline expired under load
before the second 0x12b3 attempt. GP150 remains the deeper baseline.

GP150 (471743a89) defers branch-local closure until a complete return
proof without it fails. GP148 return work fell to 40697 from 92560.
GP149 managed intake now passes 0x129f. Inspect gp150/edge.json row
13 at 0x12b3, refusal instruction 0x166e. Local work 20054/20000
precedes shared exhaustion. Keep both budgets. Fresh declared DENSW
matched DOS 255/255 and dispatch 16/16 with all mutations detected.
Strict gp150f-dos still fails 0x1110 and 0x11a0. Both suite exits 1.
Timing under load remains unqualified. See GP150 in the plan.

GP149 adds a managed probe for the caller after GP148. Use GP141f
DENSW with 0x11a0 --boot-call 0x12b3 --boot-managed. In gp149/deadline.json
the second 0x12b3 attempt reached 0x129f after crossing 0x129a. The
0x129f census expired under load at 121393/128000. Repeat on a quiet
host with the two pending GP148 cells. No new matrix credit.

GP148 (44d11f637) proves the DENSW nested startup return inside the
worker's request ledger: the installed `--boot-return` probe reports
`return_proved` at 92560 of 128000 shared units in 32 s, and
`--boot-child 0x138f` reports `child_bound`. Budgets are unchanged.
Installed focused selection 234 passed; no full gates. The strict and
declared DOS cells still need a quiet-host rerun: the GP148 strict cell
timed out at 120 s under load 5 to 8 while `/home` was full, with 0x1226
unchanged and 0x1110 still refusing. `/home` had 7 MB free at 01:55
because `/home/xor/win11vm/w11run-ovl.qcow2` kept growing (4 GB free at
02:00); check `df /home` before any cell or build.
GP62–63 (a40012eb6, 4242bba6d) fixed the sampled E8 return-IP
failures and DS-indexed immediate CMP reads. GP66 (ce1be3038) resolved the
nine remaining sampled port reads using explicit verifier-only no-device
inputs. All 1083 required first cases passed. Full vectors remain open.
GP67 reduced the same 197-test selection from 65.79 to 17.45 s.
GP68 found six differences at four vectors per file. GP69 (4a8065d7d)
resolved overlapping Jcc. GP70 (b10adf309) modeled invalid scaled SIB
forms only in the 386EX verifier. All 4315 required comparisons and
eight separate fault checks passed. The strict MS C BITNBR replay and
three DOS mutation controls passed again. See GP70 in known issues.
GP64 (2e9f604da) rechecked CMP16 on MS C after the timeout. It passed
strictly, including 8/8 functions, rebuild and three negative controls.
The last worker still takes about 82 s. See GP64 in the plan. The BC31
declared BITNBR DOS replay still matches with conditional proof.

GP65 (6499c08fa) restored the strict MS C BITNBR round trip. Both
tail stages are stable at 0x11a2. The single machine uninitialized
read remains reported. Four application calls and their argument
classes survive. See GP65 in the plan and known issues. The separate
Borland 0x1423 strict proof is still conditional. Do not promote it
from the declared run or infer a new matrix count.

- An earlier recovered round trip is `7db155895` (the Borland
  data group and leading link object). Later repairs `3e197c064`,
  `f6f96c67f`, `337b7222c`, `f56861212` and `4e2f57b47` have focused evidence. The two
  affected programs still fail decompilation.

## Fast comparison replay

GP57 (433a08fb7) rechecks ordinary leaf writes and consumes a current
feasibility transfer only after full materialization. The installed
char_boundaries trace in gp57/installed-char.json reaches 15/19.
Successful local work is 117782. The first refusal at 0x23d0 now has
9286 units available. The other two probes remain at their GP56 sites.
See known issues for comparisons and exact logs. The next candidate is
caller binding and simulation. The caller fusion gate needs more than
205 rows with the measured 188 producers. Most caller blocks are shorter.
Any amortization must detect changes at callback boundaries.

GP55–56 (ccd4c42c5) retains alternating native projections within one
census and bounds optional repeated CALL retries. See known issues for
the negative controls, the deferred work and four DOS runs. Use
.cache/agent-tool-output/cov-1224/gp56/installed-mix.json as baseline.
The first mixwidth refusal moved from 0x1fec to 0x200a. The initial
selector collection proves three of nine records, with two deferred.
The independent view still exhausts shared work on its second 0x1fec
attempt. Measure callee feasibility and transfer separately next.
The 26 helper censuses at 0x230a themselves usually cost only 117 units.

GP53 exposes census failures without a patched probe. Use the matrix
root from this checkout. Exit 1 is expected for an unproved entry.
Inspect setup_censuses in exit order. Each work snapshot precedes
optional handoff. Skipped attempts before census entry are absent.

```bash
q=.cache/matrix-1224a
cell=long_shift-bc31-small
nice -n10 env PYTHON_JIT=1 PYTHONHASHSEED=0 .venv/bin/python -m tools.dev.repro_entry_projection "$q/build/$cell/case-000/"*.EXE "$q/decl/$cell/"declared-*.json 0x223e
```

Use char_boundaries-bc31-small with 0x229e for shared exhaustion.
The first long_shift refusal at 0x234d is local, inside 0x2212 at 0x221e.
See GP53 in known issues for the paired verification and mixwidth repeats.

GP49 (28d025d44) adds two fast checks for any opcode in a saved
matrix census. Run from the repo root. Both commands retain all sites
and exit 1 on incomplete coverage. The second also fails on a lost
storage proof. Only the second checks condition queries. Both are
diagnostics. Use the original suite for acceptance.

```bash
d=.cache/agent-tool-output/cov-1224/gp49
compare=(nice -n10 env PYTHON_JIT=1 PYTHONHASHSEED=0 .venv/bin/python -m tools.dev.compare_condition_registers)
"${compare[@]}" "$d/before.json" --replay --out "$d/recheck.json"
"${compare[@]}" "$d/before.json" "$d/candidate.json" --out "$d/comparison.json"
```

The final masks retain all 577 verdicts. Seven cells remain incomplete.
GP50 closes the ten test failures by initializing the native frontend
and comparing CFGFast with exact function ranges. See GP50 in known
issues for the two GP50 DOS runs and the original char_boundaries
selector reproducer. Compare with
long_shift below using the same budgets.
GP51 (8f17c462f) reduces successful char_boundaries call work by 3863.
The failed site is unchanged. See gp51/char and gp51-preflight-dos under
the same evidence root. All 14 function results match GP50 or GP48.
GP52 (9ea94ac4d) reaches 15/19. Call 0x23b8 now succeeds. The first
failed attempt is 0x23d0. See gp52/char and gp52-covered-dos. The
first seven long_shift calls cost 73847 and 0x234d still hits 20001.

```bash
cell=char_boundaries-bc31-small
q=.cache/matrix-1224a
d=.cache/agent-tool-output/cov-1224
nice -n10 env PYTHON_JIT=1 PYTHONHASHSEED=0 PYTHONPATH="$PWD" .venv/bin/python -BP "$d/gp43/pair.py" "$q/build/$cell/case-000/CHARBND.EXE" "$q/decl/$cell"/declared-*.json 0x229e
```

- `02b46331d` and `57b96779c` project DI and AX at 0x23de in Borland
  pointer main. The original returned 255, helpers remained conditional,
  main timed out. A separate diagnostic caught a predicate mismatch.
- Use `ae555cdff` before another full worker. It checks native register
  hypotheses over all declared ranges. This does not run C recovery.
  From the repo root run the following for the matrix or one changed
  write set. The matrix exits 1 for any incomplete cell and keeps results.

```bash
q=.cache/matrix-1224a
d=.cache/agent-tool-output/cov-1224
cell=pointer_ops-bc31-small
run_probe=(nice -n10 env PYTHON_JIT=1 PYTHONHASHSEED=0 .venv/bin/python -m tools.dev.repro_condition_registers)
"${run_probe[@]}" --matrix "$q" --out "$d/registers-rerun.json"
"${run_probe[@]}" "$q/build/$cell/case-000/PTROPS.EXE" --declared "$q/decl/$cell"/declared-*.json --omit-write 0x23d9 --out "$d/omit-rerun.json"
```

- `9a6ef8f13` removed the 0x23de mismatch. On `60a20cdf9` the four call
  guards passed the first branch check. The earlier application_empty
  refusal did not recur. `68fdc2024` prevents stale propagation past
  feed_slot. The first branch check now reports zero issues at 0x227a.
- `815150d8f` checks BP evidence once per side in scoped call
  authentication. The declared cell still times out in main. See
  `gp31-bp-dos/` and `gp31-bp-logs/`. Before this change two summary
  comparisons reported unchanged and entry premise checks dominated
  repeated summary collection. Four raw records were already cached.
  On `5cdefc0a0` the selector rebind reuses its input snapshot. The
  source replay now makes 37 graph preparations including five instead
  of six full root traversals. See `gp31-bp-logs/graph-pass.py` with the
  warm replay arguments below in a source checkout. Instrumentation of
  internal calls requires source dispatch. Keep the live final seals
  and the separate control-only and call-target checks.
- `8c858ebe8` and `4aa49ceef` close the late field reload refusal on
  the direct probe. Pass ten changed from 0/2 to 2/2 for both BX and AX
  (`gp32/pass3.out`, `gp32/pass4.out`). Run the 30 short field cases
  with `-k stack_field_reload` in the GP restore test file.
- `64f851778` skips redundant scalar pointer conversions at render
  replay. The 47 scoped tests and ty passed. Both clean runs timed
  out in main. Only the instrumented worker reported a single remaining
  exposed value delta and it had a probe error. No new cell accepted.
- `d8944156e` corrects the indexed stack byte locations and preserves
  partial writes to exposed words. The GP33 reproducer and 357 tests
  pass. Use `tests/validation/test_stack_byte_locations.py` for the
  fast loop. See `gp34-bytes-dos/` and `gp34/trace.out`. The real
  input showed correct coordinates through pass seven. Both workers
  timed out before late replay.
- `d6a4a2b7b` reuses 37,516 exact scalar keys on the captured 98,920
  record replay. See GP35 in known issues for the paired check.
  The partial native profile identified graph preparation within entry
  authentication. The ordinary run in `gp35-keys-dos/` timed out in
  main before a postprocess receipt.
- `5980bf0e2` reduces source graph traversal for all leaf nodes.
  GP36 in known issues records the sub-minute main replay and
  installed GCC comparison. The declared run in `gp36-leaves-dos/`
  still hit the clean worker deadline. Check repeated entry
  authentication before retrying the full postprocess delta.

```bash
PYTHONPATH=$PWD nice -n10 env PYTHON_JIT=1 PYTHONHASHSEED=0 .venv/bin/python -BP "$d/gp31-bp-logs/warm-replay.py" "$q" "$cell" 0x227a
```

For a reproducible entry probe without private caches or monkeypatches,
use the following from the checkout. See GP38 in known issues for timings.
The second command currently reports scope_absent with selector
budget_exceeded and exits nonzero. A successful probe only verifies boundary consumption.

```bash
q=.cache/matrix-1224a
probe_entry() {
  local cell="$1"
  PYTHONPATH="$PWD" PYTHON_JIT=1 PYTHONHASHSEED=0 nice -n10 .venv/bin/python -BP -m tools.dev.repro_entry_projection "$q/build/$cell/case-000/"*.EXE "$q/decl/$cell/"declared-*.json "$2"
}
probe_entry pointer_ops-bc31-small 0x227a
probe_entry long_shift-bc31-small 0x223e
```

- `cc31c83c4` joins possible calls to first caller uses. In
  `registers-use-30.json` 259 of 360 candidates match both witness address
  and AX or AL view. Check callee definitions and C carrier evidence
  independently. A DX comparison cannot inherit an AX observation.
- See [known issues](reference/known-issues.md) for test results and the
  limits of the matrix. Older runs below describe the state before DI.

## Earlier GP reload checkpoint

- Both `pointer_ops@bc31-small` 0x225c and `union_widths@bc31-small`
  0x2227 reach conditional validation. Their C hashes match across the
  source and native runs. The original DOS programs each return 255.
- On `337b7222c`, `pointer_ops@bc31-small` 0x2212 (`index_of`) now
  validates conditionally, including the branch at 0x2235. All three
  helpers are conditional on the declared rerun. Original DOS exit 255.
  The same three payloads are unchanged on `4e2f57b47`.
- **Previous declared run** on `4e2f57b47`, original KvikDOS exit 255,
  suite exit 1. Only main 0x227a fails. First isolate the Structuring
  refusal `branch-condition:invalid-fingerprint:jcc=0x23de:matches=0:cause=operands`.
  On `937a590c3` the focused replay reports the actual AX/DI comparison
  at 0x23dc, block 0x23d9. AX has no retained LEA assignment and DI
  crosses a call at 0x23c9. See the 0x23de entry in known issues and
  `cov-1224/gp30-jde/` for the register census and decoded input.
  Separately, Postprocess calls `replay_final_codegen_projections` and
  loses both reloads (BX at 0x2300 and AX at 0x234a, materialized 0/2).
  No generated main passed validation or went to DOS.
- The first six GP lowering calls now close 2/2 on the isolated worker.
  `f56861212` proves the contiguous word / high-byte duplicate / read.
  `4e2f57b47` preserves the exact BX reload when the segmented read now
  uses the local directly. That corrects the sixth call only. Compare
  `gp30-live-logs/gp30-watch1.out` and `gp30-live-logs/gp30-six1.out`.
  For late replay extend the observation past the sixth pass and inspect
  which assignment or source changes first. Keep the stage budget at 120 s.
  See `gp30-live-dos/` and [known issues](reference/known-issues.md).
- For `union_widths`, start with the two GP reloads in `round_dword`
  at 0x223c. The AST dump `gp30-wide1.out` shows paired byte stores from
  distinct temporaries, DX published through another temporary and the low
  word consumed directly by the return. Keep the two stack ranges separate.
- Earlier reports are in `cov-1224/gp30-dos/` (both cases) and
  `cov-1224/gp30-sar-dos/` (pointer rerun). See the 30 December GP
  reload entry in [known issues](reference/known-issues.md) for checks.

## Rules that are easy to break

- User: check yourself with unit tests after every change and say so; run
  every clang (a Cython module build starts one) at the lowest priority
  (`nice -n 20`); commit and push periodically; only unit tests plus one full
  function decompilation, so the repository gates (`quality-fast`,
  `test-pipeline`, `quality-hard`) are not run and a result must say so; no
  long blocking waits (a foreground sleep of 25 s or more is rejected: use a
  background `until` loop); work on `master`.
- One writer at a time. Never edit a Cython source, harness or owner code
  while a run, a gate, a replay or a build is in progress.
- The `.pth` hook `tools/dev/cython_sync.py` rebuilds a stale module inside
  the first process that imports it, at that process's priority (about 18
  minutes for one module). Never leave an edited Cython source unbuilt where
  the quiet pass or another worker can start. A lifter source belongs to the
  Cython VEX extension instead:
  `nice -n 20 .venv/bin/python tools/dev/build_cython_vex.py` (2 min 24 s).
- Cython modules under `inertia/**` get manual Ruff fixes only; no
  comprehensions or generator expressions inside `ccall` functions; a runtime
  `cast` must not name `cython.longlong`; do not write `type: ignore`.
- Tool output stays within 20 lines and 2 KiB; full logs go under
  `.cache/agent-tool-output/` (`cov-1224/` for this work).
- A run above load 2 is void as timing evidence. No replays beside a gate.
  Check `df /home` before a cell: the partition was full on 28 December.
- Python and pytest run at nice 10 with `PYTHON_JIT=1 PYTHONHASHSEED=0` and
  at most six workers.

## Compiler coverage: where it stands

- Second-batch records: **7/48 distinct round trips**, two unconditional and
  five conditional. First batch 5/16. Strict acceptance 0/118. Watcom 0 of 40.
  No matrix cell is promoted while `main` stays conditional.
- The declared rerun of 30 December on `50ff57d0f` (frozen budgets, quiet
  host, 44 cells with a declared input): 6 `passed` with conditional proof,
  36 `decompile_failed`, one `recompile_failed`, one `harness_failed`; four
  cells have no declared input. Refusal families:
  `.cache/agent-tool-output/cov-1224/pass1230/refusal_families.txt`.
- The seventh record is back. `struct_array_fields@bc31-small` had refused
  its rebuilt program since 28 December. `7db155895` proves the group of a
  Turbo Link map from its detailed rows (the paragraph of the lowest
  `G=DGROUP` row, every such row inside one 64 KiB window; an origin table,
  when printed, decides alone) and links the object that holds the image
  first: every profile binds `{leading_objs}` in `link_argument` and renders
  it with `leading_object_format`; the Borland startup object `C0S`/`C0L` no
  longer holds the first 0AAh bytes of `DGROUP`. Without an image the link
  line is unchanged.
- Re-run on the new tree under the frozen budgets, all `passed`,
  `full_program`, `conditional`: `struct_array_fields@bc31-small` 97 s,
  `struct_array_fields@msc51-small` 116 s, `globals_statics@msc51-small`
  83 s. The other four records (`enum_union_overlay` and `nested_loop_goto`
  under both compilers) bind no image; they passed in the declared rerun and
  were not re-run. Proof of the toolchain change: five static tests red then
  green, 187 in the two modules; the toolchain package 715 passed and 1
  failed (a baseline red, below); `tests/integration/test_msc6_data_group_image_dos.py`
  passes on MS C 6 and on Borland C++ 3.1, each placed at 23 and at 24 after
  one image byte changes.

## Next bounded repairs

GP76–77 (bab420f4f, f9b5fea16) reuse identical helper topology and
whole caller bindings. MS C CHARBND still reaches census_work_exceeded
at 0x20ce. See gp77/installed.json. GP76 rows2 is diagnostic only.
The repeated transfers include non-leaf calls. Preserve source, frame,
branch, store and return checks. BITNBR passed all controls.

For a cross-opcode smoke check (43.59 s here), run in Bash with
PYTHON_JIT=1 and nice -n10, retaining the full log and exit status.

```bash
PYTHON_JIT=1 nice -n10 .venv/bin/python -BP -m pytest -q --tb=short \
  tests/frontend/test_x86_16_borrow_80{2,3}86_lifter_corpus.py \
  tests/frontend/test_x86_16_lifting_opcode_tables.py -k 'not opt_in'
```

This checks lifting on samples. Keep the DOS and call proof checks separate.

Pick one, reproduce at the earliest failing boundary with a probe under one
minute, red test, fix at the owning layer, green test, then the cell.

1. The branch and final replay above, then the duplicate byte/word save in
   `sortdemo_patterns-bc31-small` at 0x2238 (function 0x2224).
2. GP83 Borland long_shift main 0x223e. gp83/installed.json (9.53 s)
   and gp83/records show 11/13 intermediate records. 0x23b9 passes.
   0x23dd exhausts shared work at 131901. Store scans are eliminated. Check
   repeated outer CALL transfers across successive stops. Preserve fresh
   admission, nested frame and store checks. No scoped calls retained
   after exhaustion. The full cell fails Alias and postprocess.
   Earlier blockers include
   `call_stack_input_missing`: `bounded_recursion` under both compilers,
   `long_shift@bc31-small` (Postprocess).
3. Carry-bit Lowering that classifies but does not materialize:
   `scalar_types_io@msc51-small` 0x2087, `ulong_carry@msc51-small`
   (`carry_predicate_mi…`), `long_arith@bc31-small` (`carrier_assignment…`).
4. Function-parameter class mismatch in Postprocess: `nested_struct` under
   both compilers (`function-parameter:class-mismatch … expected-class=pointer`).
5. GP96 dense_switch@msc51-small. Replay 0x1ff0 with --call-path
   and gp93/capture/declared-densw.json. The main path through all 14
   calls returns 255 in 7.72 s under the two additional read windows
   listed in the plan. The frozen input lacks these observations.
   GP148 44d11f637 proves 0x12d8 --boot-call 0x129a --boot-return inside
   the worker's request ledger: installed `return_proved`, 92560 of
   128000 in 32 s. The 3750 feasibility charge was never the blocker;
   the per-session 20000 ledgers were a probe artifact, and the record
   request repeated per caller call site and was refused only after its
   full proof when cyclic. See the GP148 plan entry. Next: on a quiet
   host with free disk rerun the strict cell (`.cache/gp148f-dos`) and
   the declared cell (`.cache/gp148-dos`). Strict still refuses 0x1110
   with terminal_jump_selector_window_unproved. The GP148 strict cell
   timed out at 120 s before 0x11a0 reported (load 5 to 8); 0x1226 still
   passes validation with output identical to GP147. Declared DOS last
   matched at GP147 (255/255, 16/16, three mutations detected).
   GP144 GP141f --boot-call 0x129a --boot-child 0x138f with target
   0x12d8 now binds the first nested return. Trace 0x1398 using the
   actual prior record in prove_nested_boot_return_8616. Preserve live
   channels, mutation checks and the 20000-unit shared work budget.
   GP142 strict boot reaches 0x129a with CS 0x110. The later main call
   at 0x12b3 refuses at 0x129a -> 0x12d8. Use the two --boot-call
   probes in the plan before working on call preservation and services.
   GP141 strict DENSW retains the indirect JMP in 0x117a. Its pending
   target blocks the 0x1177 selector proof. Require an authenticated
   control and table proof. Keep GP140 provisional boundaries private.
   GP141e reproduces the GP140d conditional full DOS result.
   GP138 in the coverage plan has the two-second three-call probe.
   GP137 --observe-switch-tables --observe-ds-reads selects CS and DS
   windows from the GP93 snapshots with no manual data spans. All 14
   declarations include one additional observed DS word. The generated
   C matches GP135c. Full-program proof remains conditional.
   GP135 with GP93 input passes full_program conditional. The first
   scalar call reads SS:BP-2 and all twelve arms reach C. Recheck the
   frozen input separately. See GP135 in the plan. GP125 preserves
   the CFG flag policy through final replay. SIMPLE 0x2291 retains all five
   scalar bindings in 37.08 s. DOS and mutation controls pass for
   conditional Borland SIMPLE and unconditional MS C BITNBR. See
   GP125 in the plan. Preserve budgets and pursue unconditional proof.
   For strict Borland SIMPLE use the GP126 three-call reproducer
   in reference/known-issues.md before repeating the full run.
   GP127 binds both guard exits. Verify SIMPLE indices 0 and 3 before
   claiming complete switch recovery. See GP127 in known issues.
   GP128 in the plan gives the 5 s DOS function probe. It reproduces
   the missing arms at 0 and 3 and passes on the MS C control.
   GP129–130 checks dispatch independently of the observed word.
   GP131–132 binds that graph to native blocks and the default jump.
   GP133 records the terminal table index for each slot, including AX to BX exchange.
   GP134 carries all four slots into private Clinic control. Borland
   SIMPLE matches all six function inputs and full_program remains
   conditional. Keep the GP128 vectors and GP134 negative controls.
   The strict selector and declaration obligations are still open.
6. A destructive rejected postprocess delta (`cond_side_effects@msc51-small`,
   `long_arith@msc51-small`) and the two `library_call_boundary` cells
   (replayed arguments lack call contexts; gcc syntax errors).

## Open owners (not bounded repairs)

- The request ledger of a many-call `main` (18 cells; 13 more stop at
  "declared entry scoped CFG is unproved", probably the same cause on
  Borland mains). Five call sites of one callee each spend about 22000 units
  on the nested authentication of an earlier call and exhaust the 128000
  ledger before the caller's own induction. `main_ledger_probe.py`
  reproduces it in 19 s on `mixwidth@msc51-small` `main` 0x1fb5. Owner rule:
  still authenticate every crossing.
- The stack pointer of a loop survives as a native variable in
  `sortdemo_patterns@bc31-small` (`CDirtyExpression` over an AIL
  `VirtualVariable`; `main` 0x24ef 7 lines, 0x2562 3 lines).
- The lanes disagree on the typed loop condition of
  `storage_classes@bc31-small` 0x2221: source lane "classified typed loop
  condition was not materialized"; compiled lane a dead masked read of AX.
- Wide arguments: the synthesized `unsigned long arg_8` where the source
  says `long`; relational compares stay word chains with `goto`; the dead
  byte-wise copy `v5`; four scalar formals for two `long` arguments at
  0x2212.
- Headers: `char_boundaries` 0x2272 and `mix_uc` return `unsigned short`
  where the source returns `int` or `unsigned char`; the DI/SI saves stay
  byte locals; the 32-bit add with carry across DX:AX is not modelled;
  `rcl` is no accepted DX producer for `shl32` of `long_shift@msc51-small`
  (an unlanded census patch is `repair-h-unlanded.patch`).
- Indexed stores through DS statics pass the store lvalue materializers
  without the segment access policy (no corpus case yet).
- EUNION startup prefix to 1258h, the Borland accumulator, far-call entry
  capture for `explicit_far_abi`, the MS C originals `array_init` and
  `bitfield_signed`.
- Cleanup debt: three unqualified `getattr` reads in
  `inertia/ir/declared_entry_pipeline.py` (217, 229, 239); duplicate direct
  stack move evidence parsers; alias binding from a register subview drops
  the leaf `memory_access_insn`; `non-pep695-type-alias` debt repo-wide;
  formatter debt in the five toolchain files touched on 30 December and in
  two structuring test files.

## Baseline red tests (red before this work; do not count them against a repair)

- `test_current_decompiler_architecture_contract_is_clean`: 302 static
  violations.
- Eleven tests of `tests/cli/test_cli_decompilation_render_refresh.py` with
  the compiled CLI module (they pass from source).
- `tests/frontend/test_x86_16_conditional_pointer_output_native.py` and
  `tests/integration/test_x86_16_terminal_stack_byte_width.py` on the
  compiled tree (23 failed, 9 passed).
- The four `requires_kvm` tests of
  `tests/integration/test_x86_16_msc6_cmp32_regression.py` (overlapping
  formals of `sub_1004e`).
- `tools/compiler_toolchain/tests/test_compiler_coverage_matrix.py::`
  `test_passing_execution_alone_cannot_earn_matrix_cell[conditional_case-value1]`
  (red on the untouched tree at `11accd5e7` too).
- `test_closed_local_access_refusal_cannot_prove_catalog_unnecessary` and
  `test_live_les_segment_return_has_defined_input_bytes` on both lanes; the
  CLI and COD baseline of 86 failures.

## Recipes

- Cell rerun: move its directory out of `.cache/matrix-1224a/run/`, then
  `MAXLOAD=2.0 .cache/agent-tool-output/cov-1224/matrix_cell.sh
  .cache/matrix-1224a <source> <profile> dsuite` and append the last
  `cell-log.txt` line to `verdicts.txt`. A cell starts only when the machine
  probe is at most 1.10 s and the load at most 2.0. The quiet runner
  `matrix_quiet_run.sh` skips every cell that has a run directory. Old
  directories: `run-dec24-stale/`, `run-dec29-stale/`, `run-dec30-stale/`.
- Run directories are keyed by source stem, not by case name:
  `medium_structs` is `struct_array_fields`, `loops_jumps` is
  `nested_loop_goto`, `enum_union` is `enum_union_overlay`,
  `storage_classes` is `globals_statics`, `sortdemo_patterns` is
  `sortdemo_interactions`, `compare32@msc51` is `word32_comparisons`.
- One function on the source lane:
  `direct_worker.sh <exe> <addr> 0x1f50 <declared.json> <out> <timeout>
  "WORKER_PY=<probe>" "PYTHONPATH=/tmp/inertia-wt-j:/home/xor/vextest"
  INERTIA_VEX_BACKEND=python "INERTIA_SRC=/tmp/inertia-wt-j"`. Every path
  absolute (the script changes into `INERTIA_SRC`); the entry is 0x1f50 for
  the second-batch executables; only an address listed in the declared
  input's `function_entries` decompiles. `src_probe.sh <cell> <addr> <out>
  <probe.py> [timeout] [VAR=val]` wraps this and reads the executable from
  `run-dec24-stale/`.
- Probes write to the file named by their `*_OUT` variable, never to stderr
  during a run: `gpsr_probe.py` (restore facts, compact IR, materializer
  statistics), `stmt_probe.py` (statements with addresses and text around
  the passes named in `STMT_PASSES=module.attr,…`). angr C nodes render with
  `c_repr()`, a method here. The node walker is
  `inertia.lowering.c_ast_utils._iter_c_nodes_deep_8616`.
- Debug dumps: `INERTIA_DEBUG_GP_STACK_RESTORE=1` with
  `INERTIA_DEBUG_PASS_TIMES=<file>` prints the restore recognizers' trees.
- A compiled-lane change: apply the patch to `master`, let the `.pth` sync
  rebuild at `nice -n 20`, run the owner file from source and compiled, then
  the focused selection, then the cell. The explicit form is
  `nice -n 20 .venv/bin/python -m tools.dev.build_cython_module <dotted.module>`
  (`real16_boot_return` took about a minute; the hotspot builder refuses
  modules outside its cohort). A source-lane check runs from a clean worktree
  with `PYTHONPATH=<worktree>:/home/xor/vextest INERTIA_VEX_BACKEND=python`.
- One strict DOS cell (about one to two minutes; create the parent directory
  first): `PYTHONPATH=/home/xor/vextest nice -n10 timeout 1500 .venv/bin/python
  -BP -m tools.compiler_toolchain.compiler_coverage_suite --manifest
  examples/compiler_coverage/second24.json --out-dir
  /home/xor/vextest/.cache/<name>/dense_switch-msc51-small --case
  dense_switch@msc51-small`; add `--real16-declared-input` for the declared
  cell. `-P` drops the current directory, hence `PYTHONPATH`.
- Pause a running pass before any edit: `kill -STOP` the
  `matrix_quiet_run.sh` process while it waits in its gate loop; `kill -CONT`
  after the commit, or restart it on the new tree.

## Evidence

All under `/home/xor/vextest/.cache/agent-tool-output/cov-1224/`.

- `pass1230/`: the declared rerun (families, cell table). `dgi/`: the Borland
  data-group repair (`red.log`, `green2.log`, `dos_both.log`,
  `toolchain_tests.log`, `ty.log`, `cell_*.launch.log`). `gpsr/`: the
  in-flight stack reload work (`red.log`, `green_src3.log`, the fix runs and
  the WIP patch).
- `k7/`, `k5/`, `k4/`: the thirteenth and fourteenth changes and their
  replays (`run-k7-*`, `run-k7c-*`). `store_*` and
  `run-storage_classes-msc51-small-img2`: the accepted `globals_statics` run
  and its mismatch control.
- `gp148/`: the nested startup return (`gp148.patch`, `t1`–`t9` and
  `focus_src*`/`focus_installed` test logs, `ty_*`, `arch_*`,
  `installed_return.json`, `installed_child.json`, the raised-limit
  diagnostics `measure1`, `records1`–`3` and `boot_records.py`, which are
  never acceptance evidence). `.cache/gp148f-dos`: the strict cell that
  timed out under load.

See [known issues](reference/known-issues.md).
