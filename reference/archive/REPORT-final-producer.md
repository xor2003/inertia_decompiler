# Final native producer freshness — worker report

> Historical experiment. The paths and work limits below describe the
> prototype. See [the selector invariant](../../inertia/ir/declared_selector_invariant.py)
> and [its tests](../../tests/ir/test_declared_selector_invariant.py)
> for the current implementation.

## Delta

`.cache/selector-invariant/segment_invariant.py`:

- New `ObligationKind.CONSUMED_SURFACE_STALE` (typed status, no text matching).
- New receipt field `DeclaredSegmentInvariant.consumed_surfaces: int = 0`
  (default keeps all early-return constructors unchanged).
- Every consumed `(boundary, artifact)` pair is now retained in a
  boundary-address-keyed map: induced surfaces via `_native_blocks` in
  `_induce`, and phase-A callee premise closures via
  `_resolve_callsite`/`_caller_premise_surface_8616`. Plumbed through
  `_walk_surfaces`/`_prepare_machine` only; no signature or semantic change
  to induction, fetch/store/control/return obligations.
- New `_rebind_consumed_surfaces` runs AFTER the final
  `_authenticate_authority` (the second `boot_recompute` callback). For
  each retained pair it charges `len(blocks) + sum(instrs)` to the shared
  ledger (same convention as `_resolve_callsite`) and calls the existing
  `_scoped_native_failure_8616`, which dynamically imports the CURRENT
  `real16_native_census_import_8616`. First stale pair or exhausted budget
  refuses. No catch-alls, no fake success. Production 20k/25s contract
  untouched.

`.cache/selector-invariant/test_final_producer.py` (new, 3 tests):

- `test_final_callback_producer_swap_refuses` — mirrors
  `test_post_callback.py`: second `boot_recompute` callback replaces
  `inertia.ir.real16_invocation_domain.real16_native_census_import_8616`
  with an exact-signature callable returning a `dataclasses.replace`
  altered immutable artifact (first instruction `size + 1`). Loader,
  module bytes, boot object unchanged. No `object.__setattr__`, no frozen
  mutation.
- `test_final_consumed_rebind_positive` — real BITNBR proof stays
  `PROVEN_CONDITIONAL` (57 stores / 151 fetched spans / 4 consumed
  surfaces), seedless + forged admissions still refuse.
- `test_final_consumed_rebind_obeys_budget` — `work_limit = measured - 1`
  refuses with `BUDGET_EXCEEDED`; rebind work is charged, never waived.

## Evidence

- Red (pre-fix): `.cache/selector-final-producer/red.log` — swap callback
  exercised, proof still returned `PROVEN_CONDITIONAL` (false conditional).
- Green (post-fix): `.cache/selector-final-producer/green-own.log` —
  own 3 tests pass; negative now refuses with `CONSUMED_SURFACE_STALE`.
- Required suite: `.cache/selector-final-producer/green-required.log` —
  11 passed, 1 failed (see below).
- Lint: `.cache/selector-final-producer/lint.log` —
  `make lint-iteration` on both owned paths, exit 0.

## Measured work

`PYTHON_JIT=1 PYTHONHASHSEED=0`, nice 10:

- work_units = **12842** (shared ledger identical: importer does not
  double-charge; rebind charges are the explicit per-pair blocks+instrs).
- Baseline before this slice: 10218 (= 9765 + ~453 from the earlier
  staged census fix). Rebind adds **2624** across 4 surfaces:
  `0x1d43` (23 blocks/1808 instrs → 1831), `0x1d12` (332),
  `0x1ce2` (263), `0x1d04` (198).
- `_real_receipt` wall: ~2.67 s (was ~0.75 s in the earlier note);
  per-run proof ~0.9 s. 25 s deadline unaffected.

## Unresolved integration

- `test_final_work.py::test_disjoint_code_hull_leaves_budget_for_control_geometry`
  fails: its `work_limit=11000` test cap is below the honest new total
  12842, so it refuses (BUDGET_EXCEEDED inside the rebind). That file is
  outside my ownership; the cap needs a measured update (handoff
  anticipated: "may need a measured update"). Production 20000 cap was
  NOT touched and still holds. Reducing the rebind charge to fit 11000
  would under-charge real re-derivation work — refused per contract.
- `consumed_surfaces=4` on the real corpus: declared entry plus three
  unique callee premise surfaces; the fourth callsite shares a callee
  boundary already keyed.
- Remaining gap for canonical integration: boundary freshness is only
  re-derived implicitly (the producer re-imports under the retained
  boundary); a swapped boundary producer is not yet rebound — flagged for
  the owning layer, no new production owner added here.
