"""Native call effects refine a following branch without publishing scratch facts."""

import hashlib
import io
import time
from dataclasses import replace

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.declared_function_entry import admit_declared_function_entry_8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import entry_domain_call_preservation as intake
from inertia.ir import real16_invocation_domain as owner
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from tests.ir.test_raw_callee_scoped_call_chain import _collect, _recompute
from tests.ir.test_raw_callee_scoped_call_chain import calls_with_pending_helper as calls_with_pending_helper
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("resource", ["work", "deadline"])
def test_feasibility_resource_stop_precedes_callee_authentication(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch, resource: str,
) -> None:
    """An exhausted feasibility phase cannot enter further proof consumers."""
    import time

    from tests.ir.test_invocation_entry_pool_reads import _derive

    census = owner._census_invocation_8616
    feasibility = owner.invocation_feasible_scope_8616
    active = []

    def capture(ctx: owner._PathCensusContext8616, *args: object, **kwargs: object) -> object:
        active.append(ctx)
        try:
            return census(ctx, *args, **kwargs)
        finally:
            active.pop()

    def exhaust(*args: object, **kwargs: object) -> object:
        result = feasibility(*args, **kwargs)
        ctx = active[-1]
        if resource == "deadline":
            ctx.deadline = time.monotonic() - 1
            return result
        return replace(result, work_units=ctx.work_limit - ctx.work_units + 1)

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("feasibility exhausted resources before callee authentication")

    monkeypatch.setattr(owner, "_census_invocation_8616", capture)
    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", exhaust)
    monkeypatch.setattr(owner, "_census_path_callees_8616", forbidden)
    _domain, derived = _derive(calls_with_pending_helper, 0x1043, ())
    expected = (
        owner.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED
        if resource == "work" else owner.Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED
    )
    assert derived.failure is expected
    assert derived.domain is None


def _branch_world(world: tuple) -> tuple:
    """Rebind real native CALL/CMP/JNE bytes under the existing declared source."""
    _, original, _, _, _, admission = world
    caller = bytes.fromhex("b83412e8caff3d00007505bb0100eb03bb0200e8baffc3")
    helper = bytes.fromhex("eb13c3") + b"\x90" * 18 + bytes.fromhex("33c0ebe9")
    source = bytearray(original.source)
    source[0x60 : 0x60 + len(caller)] = caller
    source[0x30 : 0x30 + len(helper)] = helper
    boot = program_from_mz_bytes(
        bytes(source),
        original.environment,
        code_ranges=(
            LinearRange(0x1000, 2),
            LinearRange(0x1010, 25),
            LinearRange(0x1040, len(caller)),
            LinearRange(0x1070, 1),
        ),
    )
    module = boot.image.chunks[0][1]
    project = angr.Project(
        io.BytesIO(module),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
        auto_load_libs=False,
    )
    boundary = exact_function_range_boundary_8616(project, 0x1040, 0x1040 + len(caller))
    assert boundary is not None
    artifact = owner.real16_native_census_import_8616(project, boundary)
    assert artifact is not None
    spec = replace(
        admission.spec,
        source_sha256=hashlib.sha256(boot.source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(),
        native_sha256=hashlib.sha256(caller).hexdigest(),
        range_end=0x1040 + len(caller),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=spec.environment_sha256
    )

    def resolver(instruction: owner.IRInstr) -> int | None:
        return resolve_direct_call_target_from_instruction_8616(project, instruction)

    index = build_boundary_direct_callsite_index_8616(boundary, direct_target_resolver=resolver)
    intake.install_real16_invocation_source_8616(
        project,
        intake.Real16InvocationSource8616(
            boot,
            _recompute,
            index,
            function_entries=(admission,),
        ),
    )
    return project, boot, artifact, boundary, resolver, admission


@pytest.mark.parametrize("resource", ["work", "shared_work", "deadline"])
def test_call_authentication_resource_stop_preserves_typed_cause(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch, resource: str,
) -> None:
    """A proof lookup exhausting resources cannot masquerade as a missing call."""
    import time

    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
    from tests.ir.test_invocation_entry_pool_reads import _derive

    census = owner._census_invocation_8616
    contexts = []

    def capture(ctx: owner._PathCensusContext8616, *args: object, **kwargs: object) -> object:
        result = census(ctx, *args, **kwargs)
        contexts.append(ctx)
        return result

    monkeypatch.setattr(owner, "_census_invocation_8616", capture)
    _domain, derived = _derive(calls_with_pending_helper, 0x1043, ())
    assert derived.failure is None and contexts
    ctx = contexts[-1]
    artifact = calls_with_pending_helper[2]
    block, row = next(
        (block, row) for block in artifact.blocks for row in block.instrs
        if row.op == "CALL" and row.addr == 0x1046
    )

    with segment_call_dependency_traversal_scope_8616() as traversal:
        # Set the same resource fields on the same real objects before the
        # consult: ``_consume_cross_call_boundary_8616`` is invoked only
        # intra-module and does not dispatch under compiled code, so the
        # mutation is applied where the consult begins instead of inside
        # the proof lookup. Production's own resource check must produce
        # the typed cause before any declared-service fallback.
        if resource == "work":
            ctx.work_units = ctx.work_limit + 1
        elif resource == "shared_work":
            traversal.census_work_units = owner._CENSUS_WORK_LIMIT_8616 + 1
        else:
            ctx.deadline = time.monotonic() - 1

        def forbidden(*args: object, **kwargs: object) -> None:
            raise AssertionError("resource refusal must precede declared-service fallback")

        monkeypatch.setattr(owner, "_declared_service_crossing_8616", forbidden)
        failure = owner._cross_call_8616(
            ctx, artifact, block, row, {}, owner.path_memory_initial_8616(),
        )
    expected = (
        owner.Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED
        if resource == "deadline" else owner.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED
    )
    assert failure is expected


def test_native_return_zero_prunes_following_branch(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A simulated source-bound XOR result makes the native JNE edge infeasible."""
    world = _branch_world(calls_with_pending_helper)
    caller_boundary = world[3]
    # The originals patched ``owner._census_invocation_8616``,
    # ``owner._feasibility_call_scratch_8616`` and
    # ``owner._census_callee_bytes_8616`` — all invoked only intra-module
    # under compiled dispatch, so the counters never fired natively. The
    # substitutes below observe the identical events at boundaries that
    # resolve dynamically in both modes (equivalence measured on identical
    # source bytes in source mode: manifests 12 == 12, authentications
    # 24 == 2*12, feasibility observations 3/3):
    # * ``invocation_feasible_scope_8616`` — a from-imported ``def``
    #   consulted once per callsite with ``callsite_addr``; its return IS
    #   the object assigned to ``ctx.edge_feasibility``.
    # * its ``apply_call`` keyword carries the real
    #   ``_FeasibilityCallBinding8616`` whose ``__call__`` performs exactly
    #   one speculative scratch consult — wrapping it reproduces
    #   ``speculative_depth``.
    # * callee manifests — in-consult
    #   ``_request_native_census_blocks_8616`` calls at the callee's
    #   boundary (a local ``from``-import, dynamic in both modes).
    # * authentications — ``preserved_registers_for`` calls during a
    #   consult; every in-consult caller is a consume function (measured),
    #   so the count equals the original's frame-checked ``complete_for``
    #   tally without stack introspection, which compiled frames lack.
    # * ``ctx.callsite_call_state`` — written by ``_cross_call_8616``
    #   during the full-scope path simulation; read after the real
    #   ``_simulate_scope_8616`` consult for the same callsite.
    seen, depth, requests, states = _consult_seams(monkeypatch)
    authentications = 0
    authenticate = intake.EntryDomainCallPreservation8616.preserved_registers_for

    def tracked_preserved(self: object, scope: object) -> object:
        """Count proof-register reads during speculative consumption."""
        nonlocal authentications
        if depth["n"]:
            authentications += 1
        return authenticate(self, scope)

    monkeypatch.setattr(
        intake.EntryDomainCallPreservation8616,
        "preserved_registers_for",
        tracked_preserved,
    )
    records = _collect(world)
    edge_evidence = [edge for addr, edge in seen if addr == 0x1053]
    assert len(records) == 2
    assert any(edge.infeasible_edges for edge in edge_evidence)
    assert records[1].failure is None
    assert states and all(state is not None for state in states)
    assert all(state.get("ax") == 0 and state.get("bx") == 1 for state in states)
    manifests = sum(
        1 for boundary in requests
        if getattr(boundary, "addr", None) != caller_boundary.addr
    )
    assert manifests > 0
    assert authentications == 2 * manifests


def _ledger(ctx: owner._PathCensusContext8616) -> tuple:
    """Snapshot published receipts independently of authorized work accounting."""
    return (
        tuple(ctx.manifest),
        ctx.fetched_span_admissions,
        dict(ctx.machine_bytes),
        {address: dict(blocks) for address, blocks in ctx.native_blocks.items()},
        tuple(ctx.service_consumptions),
        set(ctx.censused_callees),
        set(ctx.raw_facts),
        set(ctx.normalized_facts),
        set(ctx.classified_facts),
        set(ctx.materialized_facts),
        ctx.failures,
        ctx.checked_stores,
        ctx.callsite_call_state,
        ctx.callsite_memory,
        ctx.first_failure_site,
    )


@pytest.mark.parametrize(
    "mode", ["missing_proof", "caller_native", "callee_native", "work", "deadline", "caller_store", "callee_store"]
)
def test_unproven_native_effects_keep_edges(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Refused speculative crossings never publish constants or census facts."""

    world = _branch_world(calls_with_pending_helper)
    # The original replaced ``owner._feasibility_call_scratch_8616`` and
    # observed ``owner._census_invocation_8616`` — both invoked only
    # intra-module under compiled dispatch. Here each speculative consult
    # is intercepted at the ``apply_call`` boundary the feasibility scope
    # engine actually calls: the adverse inputs run the REAL scratch
    # function once per consult with arguments rebuilt from the binding's
    # own internals — identical to production's consult — and the same
    # ``False`` observable is returned.
    seen, depth, _requests, _states = _consult_seams(monkeypatch)
    outcomes = []
    _install_adverse_consults(monkeypatch, world, mode, depth, outcomes)
    records = _collect(world)
    assert len(records) == 2 and outcomes
    edge_evidence = [edge for addr, edge in seen if addr == 0x1053]
    assert edge_evidence and all(not evidence.infeasible_edges for evidence in edge_evidence)


def _consult_seams(monkeypatch: pytest.MonkeyPatch) -> tuple:
    """Observe speculative consults at the dynamic scope boundary.

    ``invocation_feasible_scope_8616`` is a from-imported ``def`` consulted
    once per callsite census with ``callsite_addr``; its return is the
    object assigned to ``ctx.edge_feasibility``. Its ``apply_call`` keyword
    carries the real ``_FeasibilityCallBinding8616`` whose ``__call__``
    performs the guards plus exactly one scratch consult — wrapping it
    reproduces consult depth. ``_request_native_census_blocks_8616`` is
    re-imported per native-effect consult (a local ``from``-import, dynamic
    in both modes); ``_simulate_scope_8616`` is a module-global ``def``
    carrying the census ``ctx`` and ``callsite_addr``.
    """
    seen = []
    states = []
    requests = []
    depth = {"n": 0}

    from inertia.ir import native_import_surface_cache as nisc

    real_scope = owner.invocation_feasible_scope_8616
    real_request = nisc._request_native_census_blocks_8616
    real_simulate = owner._simulate_scope_8616

    def scope(**kwargs: object) -> object:
        binding = kwargs.get("apply_call")
        if binding is not None:
            def proxy(instruction: object, registers: object, memory: object) -> object:
                depth["n"] += 1
                try:
                    return binding(instruction, registers, memory)
                finally:
                    depth["n"] -= 1
            kwargs["apply_call"] = proxy
        result = real_scope(**kwargs)
        if kwargs.get("callsite_addr") is not None and result is not None:
            seen.append((kwargs["callsite_addr"], result))
        return result

    def request(project: object, boundary: object, builder: object, **kw: object) -> object:
        if depth["n"]:
            requests.append(boundary)
        return real_request(project, boundary, builder, **kw)

    def simulate(ctx: object, artifact: object, live: object, head: object, seed: object, *, stop_after: object, callsite_addr: object, **kw: object) -> object:
        result = real_simulate(
            ctx, artifact, live, head, seed,
            stop_after=stop_after, callsite_addr=callsite_addr, **kw)
        if callsite_addr == 0x1053 and ctx.callsite_call_state is not None:
            states.append(dict(ctx.callsite_call_state))
        return result

    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", scope)
    monkeypatch.setattr(nisc, "_request_native_census_blocks_8616", request)
    monkeypatch.setattr(owner, "_simulate_scope_8616", simulate)
    return seen, depth, requests, states


def _binding_reaches_scratch(binding: object, instruction: object) -> bool:
    """Replicate the binding's pre-consult guards so the adverse probe runs
    only where the real consult would reach the scratch function."""
    ctx = binding.ctx
    pair = binding.selected_rows.get(id(instruction))
    if time.monotonic() > ctx.deadline or owner._census_work_exceeded_8616(ctx):
        return False
    if pair is None or pair[1] is not instruction:
        return False
    boundary = binding.boundary
    return (
        binding.artifact.blocks is binding.blocks
        and boundary.blocks is binding.native_blocks
        and boundary.project is ctx.project
        and boundary.addr == binding.artifact.function_addr
        and binding.captured == (boundary.decode_start, boundary.decode_end)
    )


def _scratch_args(binding: object, instruction: object) -> tuple:
    """Rebuild the exact arguments the binding passes to the scratch consult."""
    ctx = binding.ctx
    pair = binding.selected_rows.get(id(instruction))
    assert pair is not None and pair[1] is instruction
    start, end = binding.captured
    caller_spans = (*tuple(ctx.manifest), (start, end - start))
    return ctx, binding.artifact, pair[0], owner.ScratchCallerRange8616(start, end), caller_spans


def test_scratch_callee_effects_receive_the_authenticated_crossing_row(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bind the interior CALL in scratch without publishing it to the caller."""
    real_scope = owner.invocation_feasible_scope_8616
    real_simulate = owner._simulate_scope_8616
    active = []
    observed = []

    def scope(**kwargs: object) -> object:
        binding = kwargs.get("apply_call")
        if binding is not None:
            def proxy(instruction: object, registers: object, memory: object) -> object:
                if not _binding_reaches_scratch(binding, instruction):
                    return binding(instruction, registers, memory)
                caller = binding.ctx
                prior_crossing = caller.crossing_row
                prior_ledger = _ledger(caller)
                active.append((caller, binding.selected_rows[id(instruction)][0], instruction))
                try:
                    return binding(instruction, registers, memory)
                finally:
                    active.pop()
                    assert caller.crossing_row is prior_crossing
                    assert _ledger(caller) == prior_ledger

            kwargs["apply_call"] = proxy
        return real_scope(**kwargs)

    def simulate(ctx: object, artifact: object, *args: object, **kwargs: object) -> object:
        if active and kwargs.get("callsite_addr") is None:
            caller, expected_block, expected_instruction = active[-1]
            observed.append((ctx is not caller, ctx.crossing_row, expected_block, expected_instruction, artifact))
        return real_simulate(ctx, artifact, *args, **kwargs)

    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", scope)
    monkeypatch.setattr(owner, "_simulate_scope_8616", simulate)
    assert _collect(_branch_world(calls_with_pending_helper))
    assert observed
    for detached, crossing_row, expected_block, expected_instruction, artifact in observed:
        assert detached
        assert crossing_row is not None
        block, instruction, proof = crossing_row
        assert block is expected_block
        assert instruction is expected_instruction
        assert proof.callsite_addr == instruction.addr
        assert proof.callee.coverage.artifact is artifact


def _adverse_memory(world: tuple, mode: str, artifact: object, instruction: object, memory: object) -> object:
    """Build the mode's adverse memory input from real objects."""
    actual_memory = memory.copy()
    if mode in ("caller_store", "callee_store"):
        actual_memory.apply_write(artifact.function_addr if mode == "caller_store" else 0x1025, 1, b"\x90")
    if mode in ("caller_native", "callee_native"):
        # Authentic stale-byte mutation: the real
        # ``_feasibility_callsite_bytes_current_8616`` consult inside the
        # real scratch run detects the diverged image itself — no seam.
        world[0].loader.memory.store(
            instruction.addr if mode == "caller_native" else 0x1025, b"\x90")
    return actual_memory


def _adverse_instruction(mode: str, instruction: object) -> object:
    """Re-aim the row at an unbound address for the unproven consult."""
    return replace(instruction, addr=0x13ff) if mode == "missing_proof" else instruction


def _install_adverse_consults(
    monkeypatch: pytest.MonkeyPatch, world: tuple, mode: str,
    depth: dict, outcomes: list,
) -> None:
    """Substitute each speculative consult with one adverse real-scratch run.

    Each consult rebuilds the exact scratch arguments from binding
    internals, invokes the REAL scratch function once with the mode's
    adverse change, asserts the refusal and the unchanged
    ledger/registers/memory, and returns ``False`` — the identical
    observable the engine consumed from the original scratch replacement.
    The forbidden-authentication tripwire sits on ``complete_for``, the
    single dynamic gate every consume path reaches — any call during an
    exhausted consult is the forbidden progression.
    """
    import time as _time

    scratch = owner._feasibility_call_scratch_8616

    def attempt(binding: object, instruction: object, registers: object, memory: object) -> object:
        if not _binding_reaches_scratch(binding, instruction):
            return binding(instruction, registers, memory)
        ctx, artifact, block, caller_range, caller_spans = _scratch_args(
            binding, instruction)
        before = _ledger(ctx)
        before_registers, before_memory = dict(registers), memory.copy()
        target = (
            replace(ctx, work_limit=0)
            if mode == "work"
            else replace(ctx, deadline=_time.monotonic() - 1)
            if mode == "deadline"
            else ctx
        )
        actual_memory = _adverse_memory(world, mode, artifact, instruction, memory)
        instruction = _adverse_instruction(mode, instruction)
        with monkeypatch.context() as patch:
            if mode in ("work", "deadline"):

                def forbidden(*args: object) -> None:
                    raise AssertionError("budget must refuse before proof authentication")

                patch.setattr(intake.EntryDomainCallPreservation8616, "complete_for", forbidden)
            result = scratch(target, artifact, block, instruction, registers, actual_memory, caller_spans, caller_range=caller_range)
        outcomes.append(result)
        assert not result
        assert registers == before_registers and memory == before_memory
        assert _ledger(ctx) == before
        return False

    # ``outer`` is already the seam wrapper — it records ``seen`` and depth
    # once per consult — so this layer only substitutes the consult itself.
    outer = owner.invocation_feasible_scope_8616

    def scope_adverse(**kwargs: object) -> object:
        binding = kwargs.get("apply_call")
        if binding is not None:
            def proxy(instruction: object, registers: object, memory: object) -> object:
                depth["n"] += 1
                try:
                    return attempt(binding, instruction, registers, memory)
                finally:
                    depth["n"] -= 1
            kwargs["apply_call"] = proxy
        return outer(**kwargs)

    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", scope_adverse)
