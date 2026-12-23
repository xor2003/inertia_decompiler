# Semantic replay — implementation plan and Definition of Done

Proposed 2026-12-21 · [Software design description](semantic-replay-sdd.md) ·
[Parent compiler coverage plan](compiler-coverage-plan.md)

All tasks start open. This plan adds a diagnostic path to shorten a repair
cycle. It does not authorize a compiler sweep, modify the acceptance matrix
or mark any compiler case fixed. Coordinate with the active developer before
taking a production seam. One writer at a time, including generated changes.
Review and reproduction can proceed read-only.

## Execution strategy

Start with one cheap, falsifiable question at a real failing boundary. Build
one vertical slice from typed input through a diagnostic and replay before
generalizing. Optimize for time to a trustworthy first cause. A solver call
is only one possible step. No new IR or general-purpose interpreter.

| ID | Depends on | Deliverable and primary owner | Evidence that unlocks the next task |
| --- | --- | --- | --- |
| B0 | Current checkout | Capability and cost audit by development tooling | Reused APIs, missing facts and a reproducible cause |
| P0.1 | B0 | Exact symbolic observations in validation | Typed model checked against independent vectors |
| P0.2 | P0.1 | Scoped comparison at a real pass owner | One surviving proof and one detected mutant |
| P0.3 | P0.2 | Counterexample replay and reduction in owner tests | Pinned state reproduces a named effect |
| P0.4 | P0.3 | Byte fixtures and small MZ corpus in frontend tests | Rule, lift and real-case evidence clearly separated |
| P1.1 | P0 pilot and a supported fixture | Independent emitted C check in compiler tooling | Printer mutation reaches the compiled output |
| P1.2 | B0 and stable P0.3 records | Durable progress in CLI and suite owners | Interrupted and clean inventories agree |
| P1.3 | P0.3, P1.1 and P1.2 | Reconciled diagnostic reporting | A report row leads to a reproducible failure |

**First implementation slice.** Complete B0. Use a typed ADD/ADC pair and
a lost-carry mutant to exercise P0.1–P0.3. Run a small independent C control
before expanding infrastructure. Apply the same workflow to one control-flow
case and one segmented memory or call case. If the real refusal is a missing
premise, demonstrate that the cheap check reports it without invoking Z3.
Never turn a diagnostic pilot into a project-wide gate without controls.

**Then scale.** Expand P0.4 by observed failure families. Implement P1.1 on
the required profiles. Add P1.2 at cell granularity before function-level
reuse. Start P1.3 with the first failure record and finish aggregation after
recovery works. Each implementation change should have one named writer,
owner, test, acceptance command and rollback. Keep long audits out of the
repair loop. All 34 checkboxes below are required for full delivery.

## B0 — Measure and choose the smallest seam

Use the project focus tool and current source to trace actual callers of
the comparison, validation and cache APIs in the SDD. Inventory typed
expressions, existing execution oracles, solver access, retained evidence
and native mode differences. Do not infer active usage from a helper name.

- [x] **B01** Record a current failing compiler case, exact typed cause,
  segmented entry, affected stage, input digests, passing neighbor and
  deliberate mismatch. Repeat the focused failure twice. If the cause moved,
  replace the baseline with current evidence and preserve the earlier record.
  Recorded twice in `reference/known-issues.md` (STRVAL.EXE 0x1fdf, `def_use: uninitialized-read:stack-local`, raw 42 / classified 7 / materialized 7); the real capture corrected the stage to `before_checked_stages` and kept the earlier record.
  Evidence: tools/dev/tests/test_semantic_replay_baseline.py::test_the_baseline_record_states_the_recorded_cause_with_the_owner_identities; tools/dev/tests/test_semantic_replay_baseline.py::test_a_check_of_the_fixture_links_the_original_input_to_its_attempt; tools/dev/tests/test_semantic_replay_baseline.py::test_the_real_function_places_the_recorded_cause_as_the_record_states (opt-in, 653 s); `.cache/agent-tool-output/semantic-replay/b01/`.
- [x] **B02** Deliver a capability table with owner, caller, supported
  widths, effects, alias premises, known gaps and focused tests. Demonstrate
  which existing helpers distinguish SAT, UNSAT, UNKNOWN and unavailable
  solvers. Test overflow and Boolean versus integer sorts before reuse.
  Capability table in `tools/dev/semantic_replay/README.md`: owner, caller, widths, effects, premises, gaps and focused tests; every solver termination keeps one typed cause, the 16-bit wrap is decided by the exact width and every guard is a Boolean.
  Evidence: tests/validation/test_x86_16_symbolic_obligation.py::test_every_termination_has_one_distinct_typed_cause; tests/validation/test_x86_16_symbolic_obligation.py::test_an_unavailable_solver_is_inconclusive_with_its_own_cause; tests/validation/test_x86_16_symbolic_region.py::test_wrong_width_mutant_passes_only_under_unbounded_arithmetic; tools/dev/tests/test_semantic_replay_families.py::test_every_symbolic_term_is_an_exact_width_bit_vector_and_every_guard_is_boolean; `.cache/agent-tool-output/semantic-replay/probe/b02_solver_outcomes.log`.
- [x] **B03** Capture baseline cold and warm costs and normal solver call
  counts on arithmetic, control flow and memory or call fixtures plus the
  real failure. Record setup, repeated work and unique obligations. Select
  the cheapest missing capability. If existing checks suffice, add the
  missing regression or diagnostic only and document the mapping.
  Costs in `tools/dev/semantic_replay/README.md`: six obligations and 6 solver queries for `adc16-carry`, 5 queries for `ss-ds-override`, 38 for the bounded control-flow case, zero for the real failure; the cheapest missing capability was the placement capture, no solver path.
  Evidence: tools/dev/tests/test_semantic_replay_solver.py::test_a_spent_budget_defers_each_query_with_its_bound_and_issues_no_solver_call; tools/dev/tests/test_semantic_replay_baseline.py::test_the_real_function_places_the_recorded_cause_as_the_record_states; `.cache/agent-tool-output/semantic-replay/probe/costs_final.log`, `.cache/agent-tool-output/semantic-replay/probe/seam_overhead.log`; `final5/optin_summary.txt` (opt-in test passed on the final tree, 484 s).

## P0.1 — Define exact symbolic observations

Start with existing typed operands. Add adapters only for measured gaps.
Keep the domain, observation list and independent expected values in each
fixture. Test the representation before using it to judge transformations.

- [x] **M01** Verify ADD AX,1 at AX=0xffff gives AX=0, CF=1, ZF=1,
  OF=0. ADC BX,0 at BX=0 then produces BX=1, CF=0. Independently check
  signed overflow, borrow, INC preserving CF, subregister updates, signed
  and unsigned comparisons. Include a wrong-width mutant that would pass
  under unbounded arithmetic.
  Evidence: tests/validation/test_x86_16_symbolic_region.py::test_add_vector; tests/validation/test_x86_16_symbolic_region.py::test_add_then_adc_carries_the_first_carry; tests/validation/test_x86_16_symbolic_region.py::test_inc_preserves_the_incoming_carry; tests/validation/test_x86_16_symbolic_region.py::test_subregister_updates_keep_the_other_byte; tests/validation/test_x86_16_symbolic_region.py::test_signed_and_unsigned_comparison_vectors; tests/validation/test_x86_16_symbolic_region.py::test_wrong_width_mutant_passes_only_under_unbounded_arithmetic.
- [x] **M02** Check equal offsets in SS and DS with independent storage,
  proven shared backing and unknown overlap. Only a proven mapping permits
  cross-space propagation. Test endianness and refuse unsupported wrap.
  Evidence: tests/validation/test_x86_16_symbolic_region.py::test_equal_offsets_in_disjoint_spaces_keep_independent_storage; tests/validation/test_x86_16_symbolic_region.py::test_only_a_proven_shared_backing_propagates_a_write_across_spaces; tests/validation/test_x86_16_symbolic_region.py::test_an_unproven_overlap_refuses_as_soon_as_both_spaces_are_accessed; tests/validation/test_x86_16_symbolic_region.py::test_word_accesses_are_little_endian_and_no_access_can_wrap_the_offset; tools/dev/tests/test_semantic_replay_families.py::test_a_segment_override_fixture_binds_ds_apart_from_ss_so_the_override_reads_another_byte.
- [x] **M03** Test target, argument class, call order, SP, near and far
  return layout, clobbers and ordered writes. Dropping a call or an
  overwritten visible store must fail even if final register values agree.
  Evidence: tests/validation/test_x86_16_symbolic_region.py::test_calls_are_ordered_events_with_arguments_stack_and_the_contract_responses; tools/dev/tests/test_semantic_replay_families.py::test_a_dropped_call_is_a_difference_even_where_the_registers_agree; tools/dev/tests/test_semantic_replay_families.py::test_an_overwritten_store_is_a_difference_even_where_the_registers_and_memory_agree; tools/dev/tests/test_semantic_replay_families.py::test_every_family_proves_identity_detects_its_mutant_and_asserts_its_vectors (call-ret-cleanup, call-far-layout, nested-calls, push-pop).
- [x] **M04** A missing live input is inconclusive. A dead unknown needs
  liveness evidence. An infeasible domain, unsupported operation, unavailable
  solver, actual timeout and infrastructure error retain distinct causes.
  Exercise every outcome deterministically with controlled test doubles where
  needed. Keep one real solver test per supported formula family.
  Evidence: tests/validation/test_x86_16_symbolic_obligation.py::test_an_undefined_source_premise_is_inconclusive_not_agreement; tests/validation/test_x86_16_symbolic_obligation.py::test_contradictory_domain_is_infeasible_before_any_difference_query; tests/validation/test_x86_16_symbolic_obligation.py::test_every_termination_has_one_distinct_typed_cause; tests/validation/test_x86_16_symbolic_obligation.py::test_a_memory_limit_is_a_resource_stop_not_an_undecidable_formula; tests/validation/test_x86_16_symbolic_region.py::test_a_missing_definition_is_a_typed_premise_gap_not_a_refusal; tests/validation/test_x86_16_symbolic_region.py::test_each_formula_family_is_proved_for_real_and_detects_its_mutant; tools/dev/tests/test_semantic_replay_solver.py::test_a_missing_live_input_is_reported_before_any_solver_query_and_the_audit_may_find_more.
- [x] **M05** Immutable snapshots survive in-place changes. Capture on and off
  produce identical normal output, facts and validation verdict. Verify
  disabled diagnostics create no new queries, snapshots or artifacts.
  Evidence: tools/dev/tests/test_semantic_replay_snapshots.py::test_snapshots_survive_in_place_changes_and_name_the_pass_that_made_them; tools/dev/tests/test_semantic_replay_snapshots.py::test_capture_on_and_off_leave_the_same_output_diagnostics_and_solver_checks; tools/dev/tests/test_semantic_replay_snapshots.py::test_without_an_observer_the_pipeline_runner_is_handed_on_unchanged; `.cache/agent-tool-output/semantic-replay/probe/seam_overhead.log`.

## P0.2 — Localize the earliest changed observation

Run cheap structural checks before constructing symbolic formulas. Compare
one changed region with an unsliced reference query on supported small cases.
Introduce reusable rules only after measuring repetition.

- [x] **Q01** Check domain feasibility separately. Prove a correct arithmetic
  pair and detect the carry mutant. Exercise a swapped guard, removed path
  and new early return. A contradictory premise must never pass. A bounded
  loop result explicitly retains its bound.
  Evidence: tools/dev/tests/test_semantic_replay.py::test_real_lift_proves_identity_and_detects_the_lost_carry_mutant; tools/dev/tests/test_semantic_replay_families.py::test_a_removed_path_is_detected_through_the_reachability_of_its_block; tools/dev/tests/test_semantic_replay_families.py::test_an_early_return_is_detected_on_the_paired_path; tools/dev/tests/test_semantic_replay_families.py::test_a_bounded_loop_keeps_its_bound_and_a_contradictory_premise_never_passes; tests/validation/test_x86_16_symbolic_obligation.py::test_contradictory_domain_is_infeasible_before_any_difference_query; tests/validation/test_x86_16_symbolic_obligation.py::test_the_first_observation_is_the_earliest_one_that_can_differ_whatever_the_model_shows; tests/validation/test_x86_16_symbolic_obligation.py::test_a_real_counterexample_locates_its_first_observation_with_one_query_unless_an_earlier_observation_can_differ; tests/validation/test_x86_16_symbolic_obligation.py::test_the_program_order_of_the_observations_decides_the_first_difference_not_the_contract_order; tests/validation/test_x86_16_symbolic_obligation.py::test_an_event_one_side_did_not_produce_is_ranked_where_the_other_side_produced_it; tools/dev/tests/test_semantic_replay.py::test_regions_with_the_same_machine_instructions_name_an_event_by_its_site_so_an_inserted_event_shifts_no_other.
- [x] **Q02** Compare sliced and unsliced checks for each pilot family.
  Inject a lost flag dependency, missing memory effect and call clobber.
  Require the same verdict and a valid observable witness for every
  mismatch. When scope is uncertain expand or refuse. Report earlier
  unchecked stages instead of assigning an unsupported root cause.
  Evidence: tools/dev/tests/test_semantic_replay_slicing.py::test_the_slice_and_the_whole_contract_decide_the_same_for_every_straight_fixture; tools/dev/tests/test_semantic_replay_slicing.py::test_a_lost_flag_dependency_is_found_on_a_slice_of_two_registers; tools/dev/tests/test_semantic_replay_slicing.py::test_a_dropped_store_keeps_every_store_event_because_the_registers_agree; tools/dev/tests/test_semantic_replay_slicing.py::test_a_call_response_the_source_does_not_have_is_found_with_the_call_events_kept; tools/dev/tests/test_semantic_replay_baseline.py::test_a_cause_present_before_the_first_pass_is_placed_before_the_checked_stages.
- [x] **Q03** For one repeated rule test verified substitution and reject
  changed width, stale CF, extra live output and intervening clobber.
  Exercise a non-arithmetic rule or typed invariant too. A cache hit must
  agree with fresh checking. A changed premise, version or bound misses.
  If reuse has no measurable benefit, leave it disabled and retain the
  comparison experiment.
  Reuse stays off in `run_case`; the comparison experiment is the lemma module.
  Evidence: tools/dev/tests/test_semantic_replay_lemmas.py::test_a_site_of_another_width_is_rejected; tools/dev/tests/test_semantic_replay_lemmas.py::test_a_stale_carry_is_rejected_and_its_site_is_left_to_the_direct_query; tools/dev/tests/test_semantic_replay_lemmas.py::test_an_observation_the_conclusion_does_not_cover_stays_open_and_decides_the_obligation; tools/dev/tests/test_semantic_replay_lemmas.py::test_proof_reuse_hits_only_on_the_whole_key_and_never_stores_a_refuted_lemma.
  The dropped-carry mutant must still fail under a local AX=0 assumption.
  See `test_universal_lemma_ignores_local_assumptions_without_bypassing_budget`.
- [x] **Q04** Compare fresh and incremental solvers using the same obligations
  and order permutations. Verify isolation after errors and forced timeout.
  Respect query and wall budgets, report deferred work, and issue zero SMT
  queries for the missing-premise control. Reproduce the real B0 cause.
  Fresh and reused solvers decide the same obligations in any order, stay isolated after an error and a forced timeout, defer each query of a spent budget with its bound, and issue no solver call for the missing-premise control. Frame slots are encoded, and the real B0 cause is reproduced on the real frame path of STRVAL.EXE `main`: 19 undefined frame reads under the evidence rule against 1 under the machine credit, the three recorded identities among them. The opt-in real-function placement test passes on the final tree.
  Evidence: tools/dev/tests/test_semantic_replay_solver.py; tools/dev/tests/test_semantic_replay_frames.py; tests/validation/test_x86_16_symbolic_region.py; tests/validation/test_x86_16_symbolic_obligation.py; `.cache/agent-tool-output/semantic-replay/b04/frame_views.txt`, `q04/frames_test.log`, `final4/summary.txt`, `final5/optin_summary.txt`.

## P0.3 — Save a witness and make it runnable

Use a SAT difference model as the starting point. When no difference query
is appropriate, save the failing typed inputs and evidence instead. A saved
input must be usable even after the original bug is fixed.

- [x] **W01** Decode widths, flags, segment bindings, required memory and
  call responses. Pin deterministic completions and verify feasibility plus
  the original difference. Never depend on the solver choosing the same
  model twice. Reject a witness outside the real entry contract.
  Evidence: tools/dev/tests/test_semantic_replay.py::test_hand_witness_matches_the_worked_example; tools/dev/tests/test_semantic_replay.py::test_stored_witness_still_proves_the_original_difference; tools/dev/tests/test_semantic_replay.py::test_a_witness_outside_the_entry_contract_is_refused_before_any_replay; tools/dev/tests/test_semantic_replay_families.py::test_the_mutant_witness_reproduces_the_original_bytes; tools/dev/tests/test_semantic_replay_families.py::test_a_bounded_loop_publishes_a_witness_whose_source_path_returns; tools/dev/tests/test_semantic_replay_bundle.py::test_a_decoded_counterexample_requires_its_witness.
- [x] **W02** Replay a pinned failure in a fresh process without searching
  for another model. Check the actual observer against an independent
  reference. Inject a model versus replay disagreement and an unavailable
  oracle. Both preserve the original solver evidence and remain visible.
  Evidence: tools/dev/tests/test_semantic_replay.py::test_witness_replays_through_the_existing_concrete_owner; tools/dev/tests/test_semantic_replay.py::test_an_oracle_disagreement_is_reported_as_a_model_mismatch; tools/dev/tests/test_semantic_replay.py::test_an_unavailable_oracle_is_incomplete_and_keeps_the_solver_evidence; tools/dev/tests/test_semantic_replay.py::test_independent_c_reference_agrees_with_the_source_and_refutes_the_mutant; tools/dev/tests/test_semantic_replay.py::test_cli_publishes_complete_attempts_and_replays_the_stored_witness (fresh process).
- [x] **W03** Remove an irrelevant instruction or input from a padded
  fixture. Reject reductions changing the earliest cause, stage, observation
  or domain. A budget stop retains the last valid reduction. Re-run the
  neighbor, mutant and original input with linked evidence and timings.
  Evidence: tools/dev/tests/test_semantic_replay.py::test_reduction_removes_only_cause_preserving_instructions; tools/dev/tests/test_semantic_replay.py::test_reduction_keeps_the_causal_origin_and_lists_changed_effects; tools/dev/tests/test_semantic_replay.py::test_reduction_rejects_a_removal_once_the_stored_witness_stops_reproducing; tools/dev/tests/test_semantic_replay.py::test_reduced_records_name_the_original_fixture_and_the_slice_and_rerun_the_original_input.
- [x] **W04** Verify stable case IDs and classifications across worker
  counts and scheduling. Reject bad schema, invalid widths, missing files,
  changed digests, escaping paths and empty selections. Check exit codes
  and mixed-outcome precedence. A checked-in regression must run without
  the original ignored bundle.
  Evidence: tools/dev/tests/test_semantic_replay_bundle.py (13 tests); tools/dev/tests/test_semantic_replay.py::test_exit_code_precedence_for_mixed_outcomes; tools/dev/tests/test_semantic_replay.py::test_cli_rejects_invalid_selections_and_bundles; tools/dev/tests/test_semantic_replay_sweep.py::test_case_identities_and_verdicts_do_not_depend_on_the_worker_count; tools/dev/tests/test_semantic_replay_sweep.py::test_a_second_coordinator_leaves_one_loadable_record_per_attempt; tools/dev/tests/test_semantic_replay.py::test_stored_witness_still_proves_the_original_difference (checked-in witness, no bundle).


## P0.4 — Exercise the frontend with small binaries

1. Add scoped builders for raw instruction streams and a minimal relocatable
   DOS MZ. Test malformed length, invalid relocation and invalid entry separately.
2. Pair explicit expected effects with the real decoded and lifted path.
   Make the first positive, neighbor and mutant per family named fixtures.
3. Promote the B0 reduction into the appropriate owner suite. Register fast
   and slow selections separately using existing test pipeline conventions.

| Required family | One-fact variation | Mutant that must be detected |
| --- | --- | --- |
| ADD/ADC and SUB/SBB | Carry in or borrow in | Clear carry between operations |
| CMP/Jcc | Signed versus unsigned boundary | Flip the branch condition |
| INC/DEC | Incoming CF | Replace preserved CF |
| AL/AH/AX | Low versus high byte | Overwrite the other byte |
| SS versus DS | Segment override at equal offset | Read the other segment |
| LEA versus MOV | Address versus content | Add a dereference |
| PUSH/POP | Stack sentinel and SP | Change adjustment by one word |
| CALL/RET and far forms | Return width and cleanup owner | Drop CS or clean twice |
| Nested calls | Distinct clobbers and arguments | Reuse the first return value |
| Adjacent fields | One changed mask bit | Write a neighbor bit |
| Loop exits | Zero, one and multiple iterations | Invert the exit test |

**Definition of Done**

- [x] **F01** All eleven rows have a passing input, a separately asserted neighbor and
  a detected mutant. Exercise both alternatives in combined rows. Report
  coverage by representation so an IR-only test cannot count for byte lifting.
  Report on this tree: `complete=True byte_lifted=16`.
  Evidence: tools/dev/tests/test_semantic_replay_coverage.py (5 tests); tools/dev/tests/test_semantic_replay_families.py::test_every_family_proves_identity_detects_its_mutant_and_asserts_its_vectors; `.cache/agent-tool-output/semantic-replay/probe/coverage_debug7.log`.
- [x] **F02** At least one valid MZ applies a verified relocation and reaches a checked
  pass. All three malformed inputs fail at the appropriate loader boundary.
  Evidence: tools/dev/tests/test_semantic_replay_mz.py::test_the_relocated_program_passes_its_checked_pass_and_detects_the_unrelocated_image; tools/dev/tests/test_semantic_replay_mz.py::test_each_malformed_executable_is_refused_at_the_loader_boundary_with_one_typed_cause.
- [x] **F03** No sidecar, large binary, DOS process or compiler is required for these
  tests. A clean checkout can regenerate fixtures deterministically.
  Evidence: tools/dev/tests/test_semantic_replay_mz.py::test_the_minimal_executable_regenerates_from_constants_and_parses; tools/dev/tests/test_semantic_replay_families.py::test_every_family_proves_identity_detects_its_mutant_and_asserts_its_vectors.
- [x] **F04** The focused B0 test and original input have linked evidence. Record any
  remaining real defect separately. Diagnostic success cannot close that defect.
  The remaining real defect (uninitialized stack-local reads of STRVAL.EXE 0x1fdf) is recorded apart in `reference/known-issues.md`.
  Evidence: tools/dev/tests/test_semantic_replay_baseline.py::test_a_check_of_the_fixture_links_the_original_input_to_its_attempt; tools/dev/tests/test_semantic_replay_baseline.py::test_the_real_function_places_the_recorded_cause_as_the_record_states; `.cache/agent-tool-output/semantic-replay/b01/`; `final5/optin_summary.txt` (opt-in test passed on the final tree, 484 s).

## P1.1 — Check the emitted translation unit

1. Start with one portable-flat scalar function, its typed signature and a
   fixed-width driver. Bind compiler flags, headers, driver and emitted bytes
   to each result. Compare a hand-computed reference and the P0 prediction for the same inputs.
2. Add branch, memory and scripted-call examples. Explicitly state which
   outputs the driver can observe. Reject unsupported pointer or ABI mappings.
3. Add a compiler-built source fixture and use the existing DOS comparator.
   Retain per-profile outcomes and required negative comparisons.

Compile once per verified build identity and replay multiple isolated inputs.
Compare original behavior, predicted effects and actual rebuilt behavior.
When they disagree, follow the SDD triage table before assigning the defect.

**Definition of Done**

- [x] **C01** Compile and execute unchanged emitted C for short-circuit conditions,
  signed comparison, loop exit, switch fallthrough and a return expression.
  For each, an emission-only mutant alters an observable result while the
  pre-emission view remains correct. At least one case detects a missing call.
  Run the same inputs in reverse order to detect leaked state. Check that
  changing the driver or runtime invalidates the build.
  The five constructs and the DX:AX return the real worker emits for `01 d8 11 ca c3` compile, run unchanged and agree with the typed prediction on host gcc and all four mandatory DOS profiles. Three owner defects of that return were fixed, each with a red-before test: return compatibility, carry placement, and the native C construction of a widening conversion. A regression of that construction on the real B0 function (it also reduced the address below loads and stores) was found by the opt-in test and fixed with five owner tests. The large-model library dependency is covered by C03.
  Evidence: tools/dev/tests/test_semantic_replay_emitted_c.py; tests/frontend/test_x86_16_return_expression_preservation.py; tests/structuring/test_x86_16_structuring_register_dependencies.py; tests/lowering/test_x86_16_carry_borrow_bit_cfg_ownership.py::test_a_flags_word_folded_into_its_one_carry_mask_keeps_the_proven_carry; tests/frontend/test_x86_16_native_integer_operations.py; `.cache/agent-tool-output/semantic-replay/gates2/emitted_c_final.log`, `c01/mask_adc16/`, `c01/word/carry_red_summary.txt`, `c01/final2/summary.txt`, `final5/address_red.log` (3 failed before the address fix), `final5/native_green5.log`, `final5/swap_summary.txt` (attribution).
- [x] **C02** Distinguish compile rejection, runtime failure, unavailable tool,
  unsupported observation, undefined input and genuine mismatch. Preserve
  diagnostics and do not weaken warning flags to get a passing sample. Exercise a host-only
  agreement with a deliberate target mismatch and retain both outcomes.
  Failed links retain the compiler and linker diagnostics, including when kvikdos reports loading a packed tool.
  Evidence: tools/dev/tests/test_semantic_replay_emitted_c.py (outcome classes, unavailable tool, runtime mismatch, build identity); `.cache/agent-tool-output/semantic-replay/probe/emitted/real_units_debug.log`.
- [x] **C03** Run one small positive case and a detected deliberate mismatch in
  each mandatory MS C 5.1 and Borland 3.1 small and large profile. Keep
  original-versus-rebuilt evidence and the classifier verdict. Record blocked
  profiles as open. Watcom and full matrix acceptance remain with the parent.
  On 23 December, KVM ran the positive and deliberate mismatch cases and
  the worker's ADD/ADC unit on MS C 5.1 and Borland 3.1 in both models.
  MS C large needs [LIBH.LIB for far long division](known-issues.md#semantic-replay-recheck-on-23-december-2026).
  The same profile failed without the library and passed with it. Logs under
  `.cache/agent-tool-output/` are `merge-replay.l4KmBJ` (before),
  `merge-replay.upEktM` (after) and `merge-replay.wNPX91` (all profiles).
  Evidence: tools/dev/tests/test_semantic_replay_emitted_c.py::test_each_mandatory_dos_profile_runs_a_positive_case_and_detects_a_mismatch; tools/dev/tests/test_semantic_replay_emitted_c.py::test_the_unit_the_worker_emits_for_msc_dos_agrees_with_the_typed_prediction; `.cache/agent-tool-output/semantic-replay/emitted_c_all2.log`.

## P1.2 — Resume without accepting stale work

Separate scheduling, ordinary function caching and proof reuse. Test them
independently with a cheap synthetic inventory before running real compilers.
Start from existing suite and failed-case selection. Avoid a second scheduler.

1. Freeze a three-cell test inventory with at least two functions in one cell.
   Publish immutable attempts and a single coordinated manifest using the
   SDD protocol. Emit progress before the slowest cell finishes.
2. Add explicit resume, retry-failed and clean-run modes. Reuse existing cache
   eligibility checks. Make stale dependencies visible in the report.
3. Inject interruptions at deterministic publication barriers using test
   processes. Compare every resumed result with a clean run on identical inputs.

| Interruption or change | Required observation |
| --- | --- |
| Before artifact completion | No result published, item runs again |
| Artifacts complete, record absent | Orphan ignored, item runs again |
| Record durable, summary absent | Summary regenerated, valid item retained |
| One function complete, cell incomplete | Function visible, cell remains pending |
| Corrupt payload or missing reference | Reject reuse and identify bad artifact |
| Changed binary, options, compiler, runtime or loaded code | Invalidate affected work for each input independently |
| Unknown dependency or changed inventory | Recompute enclosing scope or start a fresh run |
| Duplicate worker or concurrent coordinator | One authoritative record, conflicting writer refused |
| Previously failed case | Preserved on resume, new attempt only on selected retry |
| Disk full during publication | Visible resource failure, last durable results intact |

**Definition of Done**

- [x] **R01** Each row has an automated failure-injection test. In a real interrupted
  small sweep the first durable result is readable before completion. Resume
  skips verified work, executes missing work and agrees with a clean run on
  canonical results, required inventory and proof discharge.
  Evidence: tools/dev/tests/test_semantic_replay_sweep.py (every row: before artifacts, artifacts without a record, record durable, one function of a cell, corrupt or missing payload, changed inputs, changed inventory, second coordinator, failed case, disk full); tools/dev/tests/test_semantic_replay_sweep.py::test_the_command_line_sweeps_real_cases_in_fresh_interpreters_and_resumes_them (real interrupted sweep, resume, agreement); `.cache/agent-tool-output/semantic-replay/sweep/tests_full2.log`.
- [x] **R02** A change confined to one proven independent fixture reuses unaffected
  fixtures. Unverifiable independence leads to conservative invalidation.
  A cached function alone never grants a passing cell. Change one
  premise and verify invalidation of its downstream obligations. Prove that
  an old witness can still run as a regression after proof invalidation.
  Evidence: tools/dev/tests/test_semantic_replay_sweep.py::test_changed_inputs_invalidate_each_case_on_its_own_and_a_shared_change_invalidates_everything; tools/dev/tests/test_semantic_replay_sweep.py::test_a_failed_case_is_preserved_on_resume_and_runs_again_only_on_a_selected_retry.
  Check both added and removed dependencies and changed solver bounds.
  See `test_removed_dependency_invalidates_only_its_case` and
  `test_changed_check_options_force_fresh_work`.
- [x] **R03** Record cold and warm timings, first durable time, work executed versus
  reused, worker counts, cache cost and artifact size. Verify fresh mode with
  the checkpoint directory present and progress reuse disabled. Confirm independent rollback of proof reuse.
  Measure marginal recovery cost before adding finer checkpoint boundaries.
  Cold and warm timings of a real sweep are saved with the host load stated; they are void as timing evidence above load 2.
  Evidence: tools/dev/tests/test_semantic_replay_sweep.py::test_a_resumed_sweep_skips_verified_work_runs_missing_work_and_agrees_with_a_clean_run; tools/dev/tests/test_semantic_replay_sweep.py::test_a_failed_case_is_preserved_on_resume_and_runs_again_only_on_a_selected_retry (fresh mode with the checkpoint directory present, reuse off); `.cache/agent-tool-output/semantic-replay/probe/sweep_timings.log`.

## P1.3 — Report partial progress honestly

1. Build typed aggregation from frozen inventory, selected attempts, classifier
   verdicts and diagnostic outcomes. Generate JSON first, then a short human
   summary and paged detail from the same records.
2. Add a mixed fixture with missing and duplicated functions, a retry, a
   fallback, changed and uncollected validation, an unknown inventory and a
   budget stop. Include one case for each proof outcome, each replay status and each solver
  termination reason. Include an original failure fixed in one case and a
  new failure in another so the total stays constant.
3. Compare the report before interruption, after recovery and after a retry.
   Include the exact replay command and cause for each actionable failure.

**Definition of Done**

- [x] **D01** Reconcile requested = pending + running + terminal at every known scope.
  The four-function example in the SDD is a golden test. Unknown totals display
  as unavailable. Duplicate attempts cannot increase coverage. Verify
  conditional and bounded checks stay separate from unconditional proofs.
  Evidence: tools/dev/tests/test_semantic_replay_summary.py::test_the_four_function_example_is_the_golden_report; tools/dev/tests/test_semantic_replay_summary.py::test_every_known_scope_reconciles_and_an_unknown_inventory_stays_unavailable; tools/dev/tests/test_semantic_replay_summary.py::test_duplicate_attempts_and_observers_never_increase_coverage; tools/dev/tests/test_semantic_replay_summary.py::test_conditional_and_bounded_checks_stay_apart_from_unconditional_proofs; `.cache/agent-tool-output/semantic-replay/summary/tests_full2.log`.
- [x] **D02** Human and JSON summaries agree. Paging the frozen inventory has no gaps
  or duplicates across restarts. Sort ties by stable identity. Compare two inventories and expose
  changed membership, regressions and recoveries even with equal totals.
  Evidence: tools/dev/tests/test_semantic_replay_summary.py::test_the_human_summary_and_the_json_report_agree; tools/dev/tests/test_semantic_replay_summary.py::test_pages_of_the_frozen_inventory_have_no_gaps_or_duplicates_across_restarts; tools/dev/tests/test_semantic_replay_summary.py::test_ties_keep_a_stable_identity_inside_groups_and_between_them; tools/dev/tests/test_semantic_replay_summary.py::test_two_reports_are_compared_by_membership_regressions_and_recoveries_even_when_the_totals_tie.
- [x] **D03** A decrease in unknowns does not increase accepted cells on its own.
  A missing required function, invalid proof binding or classified facts with
  zero materialization remains a visible failure. Resource and semantic causes
  have separate totals. Existing classifier results are unchanged.
  Evidence: tools/dev/tests/test_semantic_replay_summary.py::test_fewer_unknowns_never_raise_the_accepted_count_on_their_own; tools/dev/tests/test_semantic_replay_summary.py::test_a_proof_without_supporting_evidence_is_a_visible_failure; tools/dev/tests/test_semantic_replay_summary.py::test_classified_facts_that_were_never_materialized_remain_a_visible_failure; tools/dev/tests/test_semantic_replay_summary.py::test_resource_and_semantic_causes_have_separate_totals_and_the_classifier_results_are_unchanged.
- [x] **D04** The first actionable failure can be replayed from the report on a fresh
  process. Group identical causes without merging verdicts. Rank groups by
  affected required cases, then reproducibility and focused cost. Link to
  the smallest reproducer. Corrupt or absent evidence is a typed error.
  Evidence: tools/dev/tests/test_semantic_replay_summary.py::test_the_first_actionable_failure_replays_from_the_report_in_a_fresh_process; tools/dev/tests/test_semantic_replay_summary.py::test_failures_are_grouped_by_cause_without_merging_verdicts_ranked_and_linked_to_the_smallest_reproducer; tools/dev/tests/test_semantic_replay_summary.py::test_corrupt_or_absent_evidence_is_a_typed_problem_that_never_reads_as_a_result; tools/dev/tests/test_semantic_replay_summary.py::test_the_mixed_fixture_compares_before_interruption_after_recovery_and_after_a_retry.

## Integration gates and evidence

### Feedback targets

Follow [the parent timing policy](compiler-coverage-plan.md). Measure cold
startup separately, then use a fixed warm worker and 30 measured runs per
fast representative after one warm-up. Publish median, p95 and worst time,
host load, worker count, mode and cache state. For expensive integration cases
report individual wall times. Compare the same workload before and after.

| Scope | Development target |
| --- | ---: |
| L0 single operation | <10 ms |
| L1 isolated fragment | <100 ms |
| L2 small function on initialized worker | <1 s |
| L3 small program | <10 s |
| Focused regression including setup | <30 s |
| L4 original EXE and DOS acceptance | Existing budgets |

A miss opens a profiling task. Do not increase a correctness timeout or trim
observations to meet a timing target. Check disabled capture overhead against
baseline noise before enabling any production seam. Report measurements before
making a speedup claim.

### Cost and correctness decision

Report time to first actionable cause, number of regions, observations,
unique formulas, structural decisions, solver calls, cache hits and misses,
timeouts and end-to-end duration. Compare on a fixed inventory with the same
budgets. A faster run that drops an observer, increases incomplete outcomes
or changes a verdict fails the comparison. Require repeatable improvement
beyond baseline variation before enabling an optimization. If the solver
dominates, inspect the largest repeated query before tuning anything global.

### Common Definition of Done for each slice

- [x] **G01** Specify the first broken contract, owner, exact input, red result and
  expected observable difference. Keep negative controls failing for the
  intended reason and positive controls passing.
  Every fixture names its exact input and the observation the mutant must first differ at; a control is judged by its expectation and the emitted-C defects are strict expected failures.
  Evidence: tools/dev/tests/test_semantic_replay_families.py::test_every_family_proves_identity_detects_its_mutant_and_asserts_its_vectors; tools/dev/tests/test_semantic_replay_families.py::test_an_early_return_is_detected_on_the_paired_path; tools/dev/tests/test_semantic_replay_families.py::test_a_dropped_call_is_a_difference_even_where_the_registers_agree; tools/dev/tests/test_semantic_replay_emitted_c.py; `final/semantic_set.log` (4 xfailed strict).
- [x] **G02** Run the [required local gates](agent-execution.md#linter-cadence) on
  touched code. Check Ruff policy before autofix. Use scoped lint-iteration,
  focused regression, then quality-fast. Rebuild affected compiled modules
  before proof tests. Compare interpreted and project compiled behavior on
  supported paths. Record any mode that could not run.
  Accepted scope: the user's decision of 23 December 2026, given in answer to the question whether "unit tests and one full function decompilation" is the accepted scope for this item. On the final tree: scoped lint-iteration, ty and the ownership check exit 0 on the files of this work; the read-only Ruff pass over the touched Cython modules reports 22 findings, all pre-existing (HEAD: 23); the unit tests of the harness and its owners give 450 passed, 3 skipped (four workers); the three skips are named in `final6/semantic_set_compiled.log`: the opt-in real-function placement test, which passes on request (484 s), and two `msc51-large` skips later resolved in C03; the validation owners and the IR evidence owner were last loaded from their source in `final6` (328 passed, 3 skipped). Modes that did not run to a green result on the final tree are recorded, not hidden: `make quality-fast` and `make quality-hard` exit 2 on repository-wide Ruff (4003 findings) and ty (20307 diagnostics) debt in files this work does not touch, with no file above the gate of 11:15 in Ruff findings and no higher ty total; `make test-pipeline` last ran to the end on the tree before a type-only change (`gates4/`): 26 failed, 1976 passed, 15 skipped, 67 min, DOS round-trip cells 4 failed, 5 passed, 9 selected, no failing test id new against the 21 December baseline or the 11:15 gate; its rerun on the final tree (`gates5/`) was stopped at the user's request after 35 min and is no result. The committed tree `08b0eef75` alone, checked out in a separate worktree without any uncommitted file (`final8/summary.txt`): the scoped lint-iteration and the ownership check exit 0 and leave the tree unchanged, the unit tests give 450 passed, 3 skipped, 4 warnings in 147 s with four workers, the opt-in real-function test passes (under host load, void as timing evidence), and `make quality-fast` exits 2 with the same Ruff (4003) and ty (20307) totals; a first attempt of that worktree stopped at import because a fresh checkout carries no native VEX lifter build (`final8/attempt1/`).
  Evidence: tools/dev/tests/test_semantic_replay.py; tools/dev/tests/test_semantic_replay_frames.py; tools/dev/tests/test_semantic_replay_solver.py; tools/dev/tests/test_semantic_replay_baseline.py::test_the_real_function_places_the_recorded_cause_as_the_record_states; tests/validation/test_x86_16_symbolic_region.py; tests/ir/test_machine_uninitialized_stack_reads.py; tests/frontend/test_x86_16_native_integer_operations.py; `.cache/agent-tool-output/semantic-replay/final7/summary.txt`, `final7/unit_tests_parallel.log`, `final7/quality_fast.log`, `final7/quality_hard.log`, `final5/optin_summary.txt`, `gates4/summary.txt`, `gates4/compare_failures.txt`, `gates5/summary.txt`, `final8/summary.txt`; commands in the "Fast check" section of `tools/dev/semantic_replay/README.md`.
- [x] **G03** Preserve typed contracts, public documentation and the owning test
  selection. Check that the ordinary pipeline still works with the feature
  disabled. Review the diff for unrelated changes before handing off.
  The typed contracts, the README, the component catalog and the owning test selection are in place; the real command-line core produces the same output, diagnostics and solver checks with the capture off and on.
  Evidence: tools/dev/tests/test_semantic_replay_snapshots.py::test_capture_on_and_off_leave_the_same_output_diagnostics_and_solver_checks; tools/dev/tests/test_semantic_replay_snapshots.py; `final/ownership.log` (test-ownership-check exit 0); the diff was reviewed for unrelated changes: the two Basta `--entry` lines in `Makefile` declare the harness entry points.
- [x] **G04** Save command, revision and dirty inputs, configuration, wall time,
  exit code, counts, full logs, first typed cause and artifact path. Update
  the checkbox only with a durable test reference and evidence location.
  A skipped or blocked required check leaves that item open.
  Commands, revision, dirty inputs, exit statuses, counts, full logs, first typed causes and the modes that could not run are saved.
  Evidence: `.cache/agent-tool-output/semantic-replay/EVIDENCE.md`; with `final/summary.txt`, `final_compiled/summary.txt` and `gates/summary.txt` beside it.

### Milestone exit decisions

**P0 ready** requires B0 and P0.1–P0.4 complete, a clean deterministic
fast selection, all eleven families, one pinned symbolic counterexample,
one real reduced regression and a rerun
of its original input. Publish the before/after cost of diagnosing it. Keep
diagnostics opt-in. List false positives, unsupported stages and open
premises. The implementation must work without a new interpreter.

**P1 ready** additionally requires P1.1–P1.3 complete, the four profile
controls, an interrupted and recovered sweep matching a clean sweep, and
the mixed report test. Verify rollback by disabling capture and resume
independently. Verify all CLI examples against the delivered commands.

At each integration milestone run the following from the checkout with the
project's logging, nice level, JIT and shared six-worker limit. Capture the
real exit status of each command. Use the expanded pipeline for broad audits.

```sh
make quality-hard PYTHON=./.venv/bin/python
make test-pipeline PYTHON=./.venv/bin/python
```

Publish separate results for focused regressions, project gates, original
function validation and compiler acceptance. Baseline failures remain visible
with their owners and rerun evidence. Do not claim a green integration gate
while it is blocked. Completion of this plan cannot close the parent plan.
