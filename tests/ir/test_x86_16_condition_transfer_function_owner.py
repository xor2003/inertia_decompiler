"""Keep typed condition evidence attached to its recovered function owner."""

import io
from types import SimpleNamespace

import angr
import pytest

import inertia.frontend.x86_16.public_api  # noqa: F401
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.condition_transfer import transfer_typed_conditions_to_codegen_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics import register_source_block_inventory
from inertia.structuring.condition_register_expression import condition_register_expression_8616

pytestmark = pytest.mark.decompiler


def _project() -> angr.Project:
    """Decode a signed compare/branch near function without DOS execution."""
    return angr.Project(
        io.BytesIO(bytes.fromhex("3bc37c0231c0c3")),  # cmp ax,bx; jl +2; xor ax,ax; ret
        main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000,
                   "entry_point": 0x1000},
        auto_load_libs=False,
    )


def _register_branch_blocks(project: angr.Project, function: object) -> None:
    """Register the branch-split block inventory on the function's own KB."""
    for addr, size in ((0x1000, 4), (0x1004, 2), (0x1006, 1)):
        function._register_node(True, project.factory.block(addr, size=size).codenode)


@pytest.mark.parametrize("stale_default", [False, True])
def test_condition_transfer_uses_retained_analysis_function(stale_default):
    """An empty or same-address default KB cannot discard the recovery owner."""
    project = _project()
    analysis_kb = angr.KnowledgeBase(project)
    function = analysis_kb.functions.function(addr=0x1000, create=True)
    _register_branch_blocks(project, function)
    if stale_default:
        project.kb.functions.function(addr=0x1000, create=True)
    codegen = SimpleNamespace(
        project=project, _func=function,
        cfunc=SimpleNamespace(addr=0x1000),
    )

    transferred = transfer_typed_conditions_to_codegen_8616(project, 0x1000, codegen)

    assert transferred == 1
    [condition] = codegen._inertia_typed_conditions
    assert condition.op == "slt"
    assert condition.lhs.name == "ax"
    assert condition.rhs.name == "bx"
    assert condition.src_insn == 0x1002
    assert condition.taken_target == 0x1006
    assert condition.fallthrough_target == 0x1004
    stats = codegen._inertia_condition_ownership_stats
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1


def test_address_only_codegen_still_uses_default_kb_function():
    """Codegen without a retained owner keeps the default project lookup."""
    project = _project()
    function = project.kb.functions.function(addr=0x1000, create=True)
    _register_branch_blocks(project, function)
    codegen = SimpleNamespace(
        project=project,
        cfunc=SimpleNamespace(addr=0x1000),
    )

    transferred = transfer_typed_conditions_to_codegen_8616(project, 0x1000, codegen)

    assert transferred == 1
    [condition] = codegen._inertia_typed_conditions
    assert condition.op == "slt"


def test_foreign_retained_function_is_rejected():
    """A same-address function from a foreign project cannot supply conditions."""
    project = _project()
    foreign = _project()
    function = foreign.kb.functions.function(addr=0x1000, create=True)
    codegen = SimpleNamespace(
        project=project, _func=function,
        cfunc=SimpleNamespace(addr=0x1000),
    )

    with pytest.raises(PipelineHardError, match="different project"):
        transfer_typed_conditions_to_codegen_8616(project, 0x1000, codegen)


def test_requested_address_cannot_replace_retained_owner():
    """A conflicting transfer request cannot fall back to a different function."""
    project = _project()
    analysis_kb = angr.KnowledgeBase(project)
    function = analysis_kb.functions.function(addr=0x1000, create=True)
    _register_branch_blocks(project, function)
    project.kb.functions.function(addr=0x1004, create=True)
    codegen = SimpleNamespace(
        project=project, _func=function,
        cfunc=SimpleNamespace(addr=0x1000),
    )

    with pytest.raises(PipelineHardError, match="requested function address"):
        transfer_typed_conditions_to_codegen_8616(project, 0x1004, codegen)


@pytest.mark.parametrize("stale_default", [False, True])
def test_register_binding_reads_retained_function_inventory(monkeypatch, stale_default):
    """Register binding and branch transfer must use the same function owner."""
    project = _project()
    analysis_kb = angr.KnowledgeBase(project)
    function = analysis_kb.functions.function(addr=0x1000, create=True)
    _register_branch_blocks(project, function)
    if stale_default:
        project.kb.functions.function(addr=0x1000, create=True)
    codegen = SimpleNamespace(_func=function, cfunc=SimpleNamespace(addr=0x1000))
    observed = []
    collect = register_source_block_inventory.collect_register_source_block_inventory_8616

    def record_owner(owner):
        observed.append(owner)
        return collect(owner)

    monkeypatch.setattr(
        register_source_block_inventory, "collect_register_source_block_inventory_8616", record_owner,
    )
    # This function has no AX definition: owner selection must not turn its
    # incoming AX into an invented C definition, even with a candidate tag.
    result = condition_register_expression_8616(
        project, codegen, {(0x1000, "ax", 2): object()},
        instruction_addr=0x1000, register="ax", size=2,
    )
    assert observed == [function]
    assert result is None


def test_register_binding_rejects_foreign_retained_function():
    """A foreign owner must fail before its register facts can be consumed."""
    project, foreign = _project(), _project()
    function = foreign.kb.functions.function(addr=0x1000, create=True)
    codegen = SimpleNamespace(_func=function, cfunc=SimpleNamespace(addr=0x1000))
    with pytest.raises(PipelineHardError, match="different project"):
        condition_register_expression_8616(
            project, codegen, {}, instruction_addr=0x1000, register="ax", size=2,
        )


def _entry_branch_fixture(back_edge: bool) -> tuple[angr.Project, object]:
    """The default graph misses an entry into the middle of the first block."""
    # mov dx,[bp+4]; or dx,dx; jle done; dec dx; jmp test (or done); ret
    code = bytes.fromhex("8b5604 09d2 7e03 4a eb") + (b"\xf9" if back_edge else b"\x00") + b"\xc3"
    project = angr.Project(
        io.BytesIO(code),
        main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000},
        auto_load_libs=False,
    )
    function = project.kb.functions.function(addr=0x1000, create=True)
    entry, body, done = (
        project.factory.block(addr, size=size).codenode for addr, size in ((0x1000, 7), (0x1007, 3), (0x100A, 1))
    )
    for node in (entry, body, done):
        function._register_node(True, node)
    function.graph.add_edges_from(((entry, body), (entry, done)))
    spec = SimpleNamespace(entry_segment=0x100, entry_offset=0, range_start=0x1000, range_end=0x100B)
    project._inertia_real16_invocation_source_8616 = SimpleNamespace(function_entries=(SimpleNamespace(spec=spec),))
    return project, function


@pytest.mark.parametrize("back_edge", [True, False])
@pytest.mark.parametrize("declared", [False, True])
def test_branch_entry_controls_the_reaching_value_of_dx(back_edge: bool, declared: bool) -> None:
    """Only a single-entry compare may read the original argument on every visit."""
    project, function = _entry_branch_fixture(back_edge)
    if not declared:
        del project._inertia_real16_invocation_source_8616
    codegen = SimpleNamespace(project=project, _func=function, cfunc=SimpleNamespace(addr=0x1000))
    count = transfer_typed_conditions_to_codegen_8616(project, 0x1000, codegen)
    assert count == 1, codegen._inertia_typed_conditions
    [condition] = codegen._inertia_typed_conditions
    assert condition.src_insn == 0x1005
    if back_edge:
        assert condition.block_addr == 0x1003
        assert condition.lhs.name == "dx"
        assert not condition.register_bindings
    else:
        assert condition.block_addr == 0x1000
        [binding] = condition.register_bindings
        assert binding.register_name == "dx"
        assert condition.lhs == binding.value


def test_exact_partition_keeps_both_loop_predecessors() -> None:
    """The dec-bearing back edge and prefix must reach the split register source block."""
    from inertia.frontend.x86_16.frontend_function_boundary import bounded_entry_function_boundary_8616

    project, _function = _entry_branch_fixture(True)
    boundary = bounded_entry_function_boundary_8616(project, 0x1000, 0x1000, 0x100B)
    assert boundary is not None
    assert boundary.predecessors_by_block[0x1003] == {0x1000, 0x1007}
    inventory = register_source_block_inventory.collect_register_source_block_inventory_8616(boundary)
    assert inventory.complete
    blocks = {row.block_addr: row for row in inventory.blocks}
    assert set(blocks[0x1003].predecessors) == {0x1000, 0x1007}
    assert len(blocks[0x1000].instructions) == 1


def test_loop_register_projection_refuses_prefix_only_definition() -> None:
    """An expression for the initial load cannot cover the decrement back edge."""
    project, function = _entry_branch_fixture(True)
    codegen = SimpleNamespace(project=project, _func=function, cfunc=SimpleNamespace(addr=0x1000))
    expression = object()
    result = condition_register_expression_8616(
        project, codegen, {(0x1000, "dx", 2): expression},
        instruction_addr=0x1003, register="dx", size=2,
    )
    assert result is None


def test_loop_successors_use_the_same_split_as_the_guard() -> None:
    """The body jumps to the comparison, skipping the initial load."""
    from inertia.structuring.condition_materialization import condition_chain_successors_8616

    project, function = _entry_branch_fixture(True)
    codegen = SimpleNamespace(project=project, _func=function, cfunc=SimpleNamespace(addr=0x1000))
    successors = condition_chain_successors_8616(project, codegen)
    assert successors[0x1000] == (0x1003,)
    assert set(successors[0x1003]) == {0x1007, 0x100A}
    assert successors[0x1007] == (0x1003,)



def test_partition_rejects_foreign_owner_and_dropped_blocks() -> None:
    """An interior entry cannot justify replacing another function or omitting a retained node."""
    from inertia.frontend.x86_16.frontend_function_boundary import partitioned_function_boundary_8616

    project, function = _entry_branch_fixture(True)
    partition = partitioned_function_boundary_8616(project, function, 0x1000)
    assert partition is not None
    assert partitioned_function_boundary_8616(project, partition, 0x1003) is None
    extra = SimpleNamespace(addr=0x1000, block_addrs_set={*function.block_addrs_set, 0x1006}, blocks=function.blocks)
    assert partitioned_function_boundary_8616(project, extra, 0x1000) is None
    wrong = SimpleNamespace(addr=0x1003, block_addrs_set=function.block_addrs_set, blocks=function.blocks)
    assert partitioned_function_boundary_8616(project, wrong, 0x1000) is None


def test_incomplete_native_partition_does_not_replace_function() -> None:
    """The same retained graph loses partition authority when the declaration excludes RET."""
    from inertia.frontend.x86_16.frontend_function_boundary import partitioned_function_boundary_8616

    project, function = _entry_branch_fixture(True)
    assert partitioned_function_boundary_8616(project, function, 0x1000) is not None
    project._inertia_real16_invocation_source_8616.function_entries[0].spec.range_end = 0x100A
    assert partitioned_function_boundary_8616(project, function, 0x1000) is None
