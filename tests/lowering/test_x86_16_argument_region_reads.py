"""Layer: Types/Lowering tests.
Responsibility: a machine load at an argument-region byte that a unified spill variable
swallowed renders as that byte's parameter; loads of the variable's own bytes, loads
without a parameter, writes, and reads of an argument byte at another argument's load
stay unchanged.
"""
from __future__ import annotations

from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.core import AddressStatus, IRAddress, IRBlock, IRInstr, MemSpace, SegmentOrigin
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.lowering.argument_region_reads import redirect_argument_region_reads_8616


class _Codegen:
    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False
        self.next_idx = lambda _name: 0
        self.next_node_idx = lambda: 0
        self.next_ident = lambda name: name
        self.stmt_comments = {}
        self.ins_comments = {}
        self.expr_comments = {}
        self.display_vvar_ids = False
        self.show_local_types = False
        self.show_casts = False
        self.use_compound_assignments = False
        self.const_formats = {}
        self.cfunc: SimpleNamespace = SimpleNamespace()
        self._inertia_vex_ir_artifact: IRFunctionArtifact | None = None


def _param(codegen: _Codegen, name: str, offset: int) -> CVariable:
    return CVariable(
        SimStackVariable(offset, 1, base="bp", name=name),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _ir_address(offset: int, *, base: tuple = ("bp",)) -> IRAddress:
    return IRAddress(
        space=MemSpace.SS,
        base=base,
        offset=offset,
        size=1,
        status=AddressStatus.STABLE,
        segment_origin=SegmentOrigin.PROVEN,
    )


def _artifact(*rows: tuple[int, str, int]) -> IRFunctionArtifact:
    """One entry block whose LOAD rows are (addr, op, bp offset) triples."""
    instrs = tuple(
        IRInstr(op=op, dst=None, args=(_ir_address(offset),), size=1, addr=addr)
        for addr, op, offset in rows
    )
    return IRFunctionArtifact(function_addr=0x225D, blocks=(IRBlock(addr=0x225D, instrs=instrs),))


def _world(load_rows: tuple[tuple[int, str, int], ...], *, unified_offset: int = -4):
    """A caller whose body reads one unified spill variable under a tagged assignment.

    The unified variable's machine offset is ``unified_offset``; the assignment
    carries the machine instruction that loads an argument-region byte.
    """
    codegen = _Codegen()
    parameter = _param(codegen, "local", 4)
    spill = CVariable(
        SimStackVariable(unified_offset, 1, base="bp", name="local_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    read = CBinaryOp(
        "And", spill, CConstant(0xFF, SimTypeShort(False), codegen=codegen),
        tags={"ins_addr": 0x226C, "vex_block_addr": 0x225D},
        codegen=codegen,
    )
    result = _param(codegen, "saved", -8)
    root = CStatements(
        [CAssignment(result, read, tags={"ins_addr": 0x226C}, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x225D, statements=root, arg_list=[parameter],
        functy=None, prototype=None,
    )
    artifact = _artifact(*load_rows)
    codegen._inertia_vex_ir_artifact = artifact
    return codegen, root, spill, parameter


def _render(node) -> str:
    return node.c_repr(0, indent=False)


def test_an_argument_region_load_reads_its_parameter() -> None:
    """The machine load at BP+4 reads the caller-pushed parameter, not the spill."""
    codegen, root, _spill, parameter = _world(((0x226C, "LOAD", 4),))

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.changed is True
    assert stats.raw_fact_count == stats.classified_fact_count == 1
    assert stats.materialized_count == 1 and stats.failure_count == 0
    assert stats.closed is True
    [statement] = root.statements
    assert _render(statement.rhs.lhs) == _render(parameter)


def test_a_load_of_the_variables_own_bytes_stays() -> None:
    """The spill variable's own machine bytes are its reads: no redirect."""
    codegen, root, spill, _parameter = _world(((0x226C, "LOAD", -4),))

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.changed is False
    assert stats.normalized_fact_count == 0
    [statement] = root.statements
    assert statement.rhs.lhs is spill


def test_a_load_without_a_parameter_at_that_offset_stays() -> None:
    """An argument-region offset the interface did not materialize keeps the read."""
    codegen, root, spill, _parameter = _world(((0x226C, "LOAD", 9),))

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.changed is False
    assert stats.normalized_fact_count == 1 and stats.classified_fact_count == 0
    [statement] = root.statements
    assert statement.rhs.lhs is spill


def test_a_read_without_a_located_instruction_stays() -> None:
    """An untagged read carries no machine instruction: it stays."""
    codegen, root, spill, _parameter = _world(((0x226C, "LOAD", 4),))
    statement = root.statements[0]
    statement.rhs.tags = {}
    statement.tags = {}

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.raw_fact_count == 0 and stats.changed is False
    [kept] = root.statements
    assert kept.rhs.lhs is spill


def test_a_write_is_never_redirected() -> None:
    """The LHS of an assignment is a definition: the pass leaves it alone."""
    codegen = _Codegen()
    parameter = _param(codegen, "local", 4)
    spill = CVariable(
        SimStackVariable(-4, 1, base="bp", name="local_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    write = CAssignment(
        spill,
        CConstant(7, SimTypeShort(False), codegen=codegen),
        tags={"ins_addr": 0x2271, "vex_block_addr": 0x225D},
        codegen=codegen,
    )
    root = CStatements([write], codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x225D, statements=root, arg_list=[parameter],
        functy=None, prototype=None,
    )
    codegen._inertia_vex_ir_artifact = _artifact((0x2271, "STORE", 4))

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.raw_fact_count == 0 and stats.changed is False
    [kept] = root.statements
    assert kept is write


def test_a_world_without_an_artifact_is_a_no_op() -> None:
    codegen = _Codegen()
    parameter = _param(codegen, "local", 4)
    root = CStatements(
        [CAssignment(_param(codegen, "saved", -8), parameter, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x225D, statements=root, arg_list=[parameter],
        functy=None, prototype=None,
    )

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.changed is False and stats.raw_fact_count == 0


def test_call_operand_load_does_not_reidentify_its_argument() -> None:
    """Only the call target reads the word at the CALL's own instruction address."""
    from angr.analyses.decompiler.structured_codegen.c import CFunctionCall

    codegen, root, argument, parameter = _world(((0x226C, "LOAD", 4),))
    target = CVariable(SimStackVariable(-8, 2, base="bp"), variable_type=SimTypeShort(False), codegen=codegen)
    call = CFunctionCall(target, None, [argument], tags={"ins_addr": 0x226C}, codegen=codegen)
    root.statements[0].rhs = call
    redirect_argument_region_reads_8616(codegen)
    assert call.args[0] is argument
    assert call.callee_target is parameter


def test_shared_read_with_disagreeing_instruction_sources_stays() -> None:
    """A shared C node needs compatible instruction evidence at every use."""
    codegen, root, shared, _ = _world(((0x226C, "LOAD", 4), (0x2270, "LOAD", 8)))
    original = root.statements[0].rhs
    other = CBinaryOp("And", shared, original.rhs, tags={"ins_addr": 0x2270}, codegen=codegen)
    root.statements[0].rhs = CBinaryOp("Add", other, original, codegen=codegen)
    redirect_argument_region_reads_8616(codegen)
    assert original.lhs is shared and other.lhs is shared


def test_tagged_call_argument_keeps_its_own_load_evidence() -> None:
    """The argument's own instruction still identifies the loaded parameter."""
    from angr.analyses.decompiler.structured_codegen.c import CFunctionCall

    codegen, root, _, parameter = _world(((0x226C, "LOAD", 4),))
    value = root.statements[0].rhs
    call = CFunctionCall(CConstant(7, SimTypeShort(False), codegen=codegen), None, [value],
                         tags={"ins_addr": 0x2270}, codegen=codegen)
    root.statements[0].rhs = call
    redirect_argument_region_reads_8616(codegen)
    assert value.lhs is parameter


def test_adjacent_formals_from_same_word_load_keep_distinct_bytes() -> None:
    """A word load tagged on both reads cannot turn one argument into its neighbor."""
    codegen, root, spill, _parameter = _world(((0x226C, "LOAD", 4), (0x226C, "LOAD", 5)), unified_offset=5)
    stats = redirect_argument_region_reads_8616(codegen)
    assert stats.materialized_count == 0
    assert root.statements[0].rhs.lhs is spill


def _two_arguments(codegen: _Codegen) -> tuple[CVariable, CVariable]:
    """Parameters at BP+4 and BP+6; the instruction at 0x1F8B machine-loads BP+6."""
    codegen._inertia_vex_ir_artifact = _artifact((0x1F8B, "LOAD", 6))
    return _param(codegen, "arg_4", 4), _param(codegen, "arg_6", 6)


def test_an_argument_read_keeps_its_argument_at_another_arguments_load() -> None:
    """mix_uc: the BP+4 byte is consumed where the machine loads BP+6."""
    codegen = _Codegen()
    first, second = _two_arguments(codegen)
    consumed = CVariable(
        SimStackVariable(4, 1, base="bp", name="arg_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    xor = CBinaryOp(
        "Xor",
        consumed,
        second,
        tags={"ins_addr": 0x1F8B, "vex_block_addr": 0x1F84},
        codegen=codegen,
    )
    root = CStatements(
        [CAssignment(_param(codegen, "saved", -8), xor, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x1F84,
        statements=root,
        arg_list=[first, second],
        functy=None,
        prototype=None,
    )

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.changed is False and stats.materialized_count == 0
    # Both reads are argument bytes: the loaded one and the consumed one.
    assert stats.classified_fact_count == 0 and stats.argument_slot_count == 2
    assert stats.closed is True
    [statement] = root.statements
    assert statement.rhs.lhs is consumed and statement.rhs.rhs is second


def test_the_swallowed_spill_is_redirected_beside_a_kept_argument_read() -> None:
    """The frame spill the load swallowed becomes the parameter; the argument read stays."""
    codegen, root, _spill, _parameter = _world(((0x226C, "LOAD", 6),))
    second = _param(codegen, "other", 6)
    codegen.cfunc.arg_list.append(second)
    kept = CVariable(
        SimStackVariable(4, 1, base="bp", name="local"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    read = root.statements[0].rhs
    root.statements[0].rhs = CBinaryOp("Xor", read, kept, tags=dict(read.tags), codegen=codegen)

    stats = redirect_argument_region_reads_8616(codegen)

    assert stats.raw_fact_count == 2 and stats.normalized_fact_count == 2
    assert stats.classified_fact_count == stats.materialized_count == 1
    assert stats.argument_slot_count == 1 and stats.failure_count == 0
    assert stats.closed is True
    assert root.statements[0].rhs.lhs.lhs is second and root.statements[0].rhs.rhs is kept
