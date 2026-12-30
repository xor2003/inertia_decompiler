"""Focused tests for Alias-proven GP stack restoration lowering."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeChar, SimTypeNum, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.alias.segment_stack_restore import (
    SegmentStackRestoreArtifact8616 as StackRegisterRestoreArtifact8616,
)
from inertia.alias.segment_stack_restore import (
    StackRegisterRestoreFact8616,
    StackRegisterRestoreVerdict8616,
)
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.core import IRBlock, IRInstr, IRValue, MemSpace
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.lowering.gp_register_state import (
    runtime_gp_expression_view_8616,
)
from inertia.lowering.gp_stack_restore import (
    materialize_gp_stack_restores_8616,
)
from inertia.lowering.segmented_memory_lowering import (
    replay_final_codegen_projections_8616,
)
from inertia.pipeline.errors import PipelineHardError
from inertia.postprocess.optimization.dce import (
    _dead_code_elimination_8616,
)


class _Codegen(SimpleNamespace):
    """Minimal structured-codegen boundary for focused lowering tests."""

    cstyle_null_cmp = False
    _index = 0

    def next_node_idx(self) -> int:
        """Return one deterministic node index."""
        self._index += 1
        return self._index

    def next_ident(self, name: str) -> str:
        """Return the requested deterministic identifier."""
        return name


def _assignment(
    codegen: object,
    lhs: structured_c.CExpression,
    instruction_addr: int,
) -> structured_c.CAssignment:
    """Build one tagged assignment with an irrelevant initial RHS."""
    return structured_c.CAssignment(
        lhs,
        structured_c.CConstant(0, SimTypeChar(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": instruction_addr},
    )


def _artifact() -> StackRegisterRestoreArtifact8616:
    """Return one proven AX save/restore fact."""
    return StackRegisterRestoreArtifact8616(
        facts=(
            StackRegisterRestoreFact8616(
                block_addr=0x1000,
                restore_instruction_addr=0x1008,
                restore_register="ax",
                saved_instruction_addr=0x1000,
                saved_register="ax",
                stack_offsets=(-2, -1),
                verdict=StackRegisterRestoreVerdict8616.PROVEN,
            ),
        ),
    )


def test_materializes_exact_ax_push_bytes_and_observes_pop_write() -> None:
    """A wide stack snapshot replaces the exact POP byte recomposition."""
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    low = _assignment(
        codegen,
        structured_c.CVariable(
            SimStackVariable(-2, 1, base="bp", name="local_2"),
            variable_type=SimTypeChar(False),
            codegen=codegen,
        ),
        0x1000,
    )
    high = _assignment(
        codegen,
        structured_c.CVariable(
            SimStackVariable(-1, 1, base="bp", name="local_1"),
            variable_type=SimTypeChar(False),
            codegen=codegen,
        ),
        0x1000,
    )
    ax_offset, ax_size = codegen.project.arch.registers["ax"]
    restore = structured_c.CAssignment(
        structured_c.CVariable(
            SimRegisterVariable(ax_offset, ax_size, name="ax"),
            variable_type=SimTypeShort(False),
            codegen=codegen,
        ),
        structured_c.CBinaryOp(
            "Or",
            low.lhs,
            structured_c.CBinaryOp(
                "Shl",
                high.lhs,
                structured_c.CConstant(8, SimTypeChar(False), codegen=codegen),
                codegen=codegen,
            ),
            codegen=codegen,
        ),
        codegen=codegen,
        tags={"ins_addr": 0x1008},
    )
    marker = _assignment(codegen, low.lhs, 0x1001)
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements([marker, restore], codegen=codegen),
        unified_local_vars={},
        variables_in_use={},
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()

    assert materialize_gp_stack_restores_8616(codegen) is True
    snapshot = codegen.cfunc.statements.statements[0]
    assert isinstance(snapshot, structured_c.CAssignment)
    assert runtime_gp_expression_view_8616(snapshot.rhs).register_name == "ax"
    assert isinstance(restore.rhs, structured_c.CVariable)
    assert restore.rhs.variable.size == 2
    assert restore.rhs.tags["inertia_x86_16_gp_stack_restore"] == (0x1000, 0x1008, "ax")
    assert codegen._inertia_gp_stack_restore_snapshots_8616 == (snapshot.lhs,)

    codegen.cfunc.statements.statements.remove(snapshot)
    marker.tags["ins_addr"] = 0x0
    unified_snapshot = SimStackVariable(-2, 2, base="bp", name="local_2")
    restore.rhs.unified_variable = unified_snapshot
    assert replay_final_codegen_projections_8616(codegen) is True
    snapshot = codegen.cfunc.statements.statements[0]
    assert isinstance(snapshot, structured_c.CAssignment)
    assert snapshot.lhs.variable is restore.rhs.variable
    assert snapshot.lhs.unified_variable is unified_snapshot

    _dead_code_elimination_8616(codegen)
    assert snapshot in codegen.cfunc.statements.statements
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.closed
    assert materialize_gp_stack_restores_8616(codegen) is False
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 1


def test_materializes_restore_nested_in_terminal_return() -> None:
    """A terminal return owner accepts the proven save snapshot before it."""
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    low = _assignment(
        codegen,
        structured_c.CVariable(
            SimStackVariable(-2, 1, base="bp", name="local_2"),
            variable_type=SimTypeChar(False),
            codegen=codegen,
        ),
        0x1000,
    )
    high = _assignment(
        codegen,
        structured_c.CVariable(
            SimStackVariable(-1, 1, base="bp", name="local_1"),
            variable_type=SimTypeChar(False),
            codegen=codegen,
        ),
        0x1000,
    )
    restore = structured_c.CBinaryOp(
        "Or",
        low.lhs,
        structured_c.CBinaryOp(
            "Shl",
            high.lhs,
            structured_c.CConstant(8, SimTypeChar(False), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
        tags={"ins_addr": 0x1008},
    )
    terminal = structured_c.CReturn(
        restore,
        codegen=codegen,
        tags={"ins_addr": 0x1009},
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements([terminal], codegen=codegen),
        unified_local_vars={},
        variables_in_use={},
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()

    assert materialize_gp_stack_restores_8616(codegen) is True
    snapshot, observed_terminal = codegen.cfunc.statements.statements
    assert isinstance(snapshot, structured_c.CAssignment)
    assert runtime_gp_expression_view_8616(snapshot.rhs).register_name == "ax"
    assert observed_terminal is terminal
    assert isinstance(terminal.retval, structured_c.CVariable)
    assert terminal.retval.variable.size == 2
    assert terminal.retval.tags["inertia_x86_16_gp_stack_restore"] == (
        0x1000,
        0x1008,
        "ax",
    )
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.closed


def test_classified_restore_without_push_carriers_hard_fails() -> None:
    """Closed evidence accounting rejects a fact that cannot reach C."""
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements([], codegen=codegen),
        unified_local_vars={},
        variables_in_use={},
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()

    with pytest.raises(PipelineHardError, match="classified but none materialized") as failure:
        materialize_gp_stack_restores_8616(codegen)
    assert failure.value.function_addr == codegen.cfunc.addr
    assert failure.value.details["restore_obligations"] == ((0x1008, "ax", (-2, -1)),)


def test_unmatched_restore_does_not_publish_snapshot_declarations() -> None:
    """A valid insertion point alone must not publish an unused stack snapshot."""
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    local = structured_c.CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    restore = _assignment(codegen, local, 0x1008)
    declarations = {local.variable: {(local, local.type)}}
    uses = {local.variable: local}
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements([restore], codegen=codegen),
        unified_local_vars=dict(declarations),
        variables_in_use=dict(uses),
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()

    with pytest.raises(PipelineHardError, match="classified but none materialized"):
        materialize_gp_stack_restores_8616(codegen)

    assert codegen.cfunc.unified_local_vars == declarations
    assert codegen.cfunc.variables_in_use == uses
    assert codegen.cfunc.statements.statements == [restore]
    assert restore.lhs is local
    assert restore.rhs.value == 0


@pytest.mark.parametrize("base", ["bp", "sp"])
@pytest.mark.parametrize("mutation", ["none", "read", "shared", "partial", "wrong_save"])
def test_write_only_restore_requires_full_save_without_reads(base, mutation):
    """A surviving read cannot count as an eliminated POP, even on a shared AST node."""
    from inertia.lowering.gp_stack_restore import _restore_reload_is_dead_8616

    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    size = 1 if mutation == "partial" else 2
    local = structured_c.CVariable(
        SimStackVariable(-2, size, base=base, name="saved"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    save = _assignment(codegen, local, 0x1001 if mutation == "wrong_save" else 0x1000)
    statements = [save]
    if mutation == "shared":
        save.rhs = local
    if mutation == "read":
        read = _assignment(codegen, local, 0x1008)
        read.rhs = local
        statements.append(read)
    container = structured_c.CStatements(statements, codegen=codegen)
    assert _restore_reload_is_dead_8616(codegen, (container,), _artifact().facts[0]) == (mutation == "none")


def _stack_word(codegen: object, offset: int, name: str) -> structured_c.CVariable:
    """Build one two-byte BP-based stack variable."""
    return structured_c.CVariable(
        SimStackVariable(offset, 2, base="bp", name=name), variable_type=SimTypeShort(False), codegen=codegen,
    )


def _native_word(codegen: _Codegen, name: str) -> structured_c.CVariable:
    """Build one native two-byte register variable."""
    offset, size = codegen.project.arch.registers[name]
    return structured_c.CVariable(
        SimRegisterVariable(offset, size, name=name), variable_type=SimTypeShort(False), codegen=codegen,
    )


def _store(
    codegen: object, lhs: structured_c.CExpression, rhs: structured_c.CExpression, instruction_addr: int,
) -> structured_c.CAssignment:
    """Build one assignment tagged with one instruction address."""
    return structured_c.CAssignment(lhs, rhs, codegen=codegen, tags={"ins_addr": instruction_addr})


def _cross_fact(restore_register: str, saved_register: str) -> StackRegisterRestoreArtifact8616:
    """Prove that the restored register reloads the word of the saved register."""
    return StackRegisterRestoreArtifact8616(
        facts=(
            StackRegisterRestoreFact8616(
                block_addr=0x1000,
                restore_instruction_addr=0x1008,
                restore_register=restore_register,
                saved_instruction_addr=0x1000,
                saved_register=saved_register,
                stack_offsets=(-2, -1),
                verdict=StackRegisterRestoreVerdict8616.PROVEN,
            ),
        ),
    )


def _ir_after_reload(blocks: tuple[tuple[tuple[int, str, str | None, tuple[str, ...]], ...], ...]) -> IRFunctionArtifact:
    """Build IR blocks of ``(address, op, destination, arguments)`` register rows."""
    def value(name: str) -> IRValue:
        return IRValue(space=MemSpace.REG, name=name, size=2)

    return IRFunctionArtifact(
        function_addr=0x1000,
        blocks=tuple(
            IRBlock(
                addr=rows[0][0],
                instrs=tuple(
                    IRInstr(
                        op=op,
                        dst=None if destination is None else value(destination),
                        args=tuple(value(argument) for argument in arguments),
                        addr=address,
                    )
                    for address, op, destination, arguments in rows
                ),
            )
            for rows in blocks
        ),
    )


@pytest.mark.parametrize("source", ["published", "live_in", "other_register", "forwarded", "changed_input", "wrong_site", "wrong_value", "bytes", "fixed_word", "narrow", "mixed_bytes"])
def test_whole_word_store_and_reload_of_a_published_register_needs_no_snapshot(source: str) -> None:
    """`mov ax, arg; mov [bp-2], ax; mov ax, [bp-2]` reloads through the local that holds the store.

    Borland stores and reloads a register by whole words. The reload is already
    the local read when the store follows a word publication of the saved
    register or writes its own value; a publication of another register keeps
    the refusal.
    """
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    arg_4 = _stack_word(codegen, 4, "arg_4")
    local = _stack_word(codegen, -2, "local_2")
    publication = _store(codegen, _native_word(codegen, "dx" if source == "other_register" else "ax"), arg_4, 0x0FFE)
    store = _store(codegen, local, _native_word(codegen, "ax") if source == "live_in" else arg_4, 0x1000)
    if source in {"bytes", "mixed_bytes", "fixed_word", "narrow"}:
        high_source = arg_4 if source != "mixed_bytes" else _stack_word(codegen, 6, "arg_6")
        shift = structured_c.CConstant(8, SimTypeChar(False), codegen=codegen)
        high = structured_c.CBinaryOp("Shr", high_source, shift, codegen=codegen)
        high_byte = structured_c.CTypeCast(None, SimTypeChar(False), high, codegen=codegen)
        shifted = structured_c.CBinaryOp("Shl", high_byte, shift, codegen=codegen)
        width = SimTypeShort(False) if source == "bytes" else SimTypeNum(8 if source == "narrow" else 16, False)
        publication.rhs = structured_c.CBinaryOp(
            "Or",
            structured_c.CTypeCast(None, SimTypeChar(False), arg_4, codegen=codegen),
            structured_c.CTypeCast(None, width, shifted, codegen=codegen),
            codegen=codegen,
        )
    if source == "wrong_site":
        store.tags["ins_addr"] = 0x1002
    if source == "wrong_value":
        store.rhs = _stack_word(codegen, 6, "arg_6")
    reload_rhs = arg_4 if source in {"forwarded", "changed_input"} else local
    reload = _store(codegen, _native_word(codegen, "ax"), reload_rhs, 0x1008)
    statements = [] if source == "live_in" else [publication]
    reload_sequence = [*statements, store]
    if source == "changed_input":
        reload_sequence.append(_store(codegen, arg_4, _native_word(codegen, "dx"), 0x1004))
    reload_sequence.append(reload)
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements(reload_sequence, codegen=codegen),
        unified_local_vars={},
        variables_in_use={},
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()

    if source in {"other_register", "changed_input", "wrong_site", "wrong_value", "mixed_bytes", "narrow"}:
        with pytest.raises(PipelineHardError):
            materialize_gp_stack_restores_8616(codegen)
        return
    assert materialize_gp_stack_restores_8616(codegen) is False
    assert reload.rhs is reload_rhs

    if source == "forwarded":
        from inertia.cli.cli_c_ast_rewrites import _prune_dead_local_assignments

        _prune_dead_local_assignments(codegen)
        assert store in codegen.cfunc.statements.statements
        assert materialize_gp_stack_restores_8616(codegen) is False
    stats = codegen._inertia_gp_stack_restore_lowering_stats_8616
    assert (stats.classified_fact_count, stats.materialized_count, stats.failure_count) == (1, 1, 0)


@pytest.mark.parametrize("mutation", ["none", "other_operand", "reader_elsewhere", "writer_between"])
def test_reload_consumed_by_the_next_reader_of_its_register_needs_no_snapshot(mutation: str) -> None:
    """`mov bx, [bp-2]; add bx, ax` folds into one statement that still reads the exact local.

    The statement carries the reader's address, not the reload's. The IR names
    that reader: the first instruction after the reload that reads ``bx``. The
    statement owning it must assign ``bx`` from the exact local; another operand,
    a reader in another block or a write in between keep the refusal.
    """
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    arg_4 = _stack_word(codegen, 4, "arg_4")
    arg_6 = _stack_word(codegen, 6, "arg_6")
    local = _stack_word(codegen, -2, "local_2")
    publication = _store(codegen, _native_word(codegen, "ax"), arg_4, 0x0FFE)
    store = _store(codegen, local, arg_4, 0x1000)
    consumer = _store(
        codegen, _native_word(codegen, "bx"),
        structured_c.CBinaryOp("Add", arg_6 if mutation == "other_operand" else local, arg_6, codegen=codegen),
        0x100B,
    )
    statements = [publication, store, consumer]
    if mutation == "other_operand":
        # A later read keeps the slot live, so the reload is not a dead write.
        statements.append(_store(codegen, _native_word(codegen, "cx"), local, 0x100E))
    codegen.cfunc = SimpleNamespace(
        addr=0x1000,
        statements=structured_c.CStatements(statements, codegen=codegen),
        unified_local_vars={},
        variables_in_use={},
    )
    codegen._inertia_stack_register_restore_artifact_8616 = _cross_fact("bx", "ax")
    reload_row = (0x1008, "MOV", "bx", ("t0",))
    reader_row = (0x100B, "Iop_Add16", "t1", ("bx", "ax"))
    if mutation == "reader_elsewhere":
        blocks = ((reload_row,), (reader_row,))
    elif mutation == "writer_between":
        blocks = ((reload_row, (0x100A, "MOV", "bx", ("t2",)), reader_row),)
    else:
        blocks = ((reload_row, reader_row),)
    codegen._inertia_vex_ir_artifact = _ir_after_reload(blocks)

    if mutation != "none":
        with pytest.raises(PipelineHardError):
            materialize_gp_stack_restores_8616(codegen)
        return
    assert materialize_gp_stack_restores_8616(codegen) is False
    assert isinstance(consumer.rhs, structured_c.CBinaryOp) and consumer.rhs.lhs is local
    stats = codegen._inertia_gp_stack_restore_lowering_stats_8616
    assert (stats.classified_fact_count, stats.materialized_count, stats.failure_count) == (1, 1, 0)


def _word_field_factory(cg, word, byte, field_case):
    """Make independently projected views of one packed stack object."""
    from angr.sim_type import SimStruct

    layout = SimStruct({"low": word, "high": byte if field_case == "width" else word}, pack=True).with_arch(cg.project.arch)
    assert isinstance(layout, SimStruct)
    base = SimStackVariable(-4, 2 if field_case == "bounds" else 4, base="bp", name="object")

    member_layout = SimStruct({"low": byte, "high": word}, pack=True) if field_case == "disagree" else layout
    if field_case == "rebound":
        member_layout = SimStruct({"low": word, "high": word}, pack=True)
    if field_case in {"rebound", "disagree"}:
        member_layout = member_layout.with_arch(cg.project.arch)
        assert isinstance(member_layout, SimStruct)
        assert member_layout is not layout

    def field(offset, storage=base):
        owner = structured_c.CVariable(storage, variable_type=layout, codegen=cg)
        name = "low" if offset == 0 or field_case == "layout" else "high"
        member = structured_c.CStructField(member_layout, offset, name, codegen=cg)
        return structured_c.CVariableField(owner, member, var_is_ptr=field_case == "pointer", codegen=cg)

    read_base = SimStackVariable(-4, 4, base="bp", name="other") if field_case == "owner" else base
    read = field(0 if field_case in {"range", "sibling"} else 2, read_base)
    return field(0 if field_case == "range" else 2), field(0), read


def _word_read(damage, binary, store, bx, local, pair, other):
    """Read a word directly or in the next register-consuming operation."""
    folded = damage in {"folded", "missing_reader", "reversed"}
    value = binary("Sub", other, pair) if damage == "reversed" else binary("Sub", pair, other)
    reload = store(bx, value if folded else pair, 0x100B if folded else 0x1008)
    if damage in {"collapsed", "wrong_local"}:
        reload.rhs = local if damage == "collapsed" else other
    return reload


def _adjacent_word_case(damage: str, field_case: str = "") -> _Codegen:
    """Build an Alias-proven register reload and an unrelated outgoing jump."""
    from angr.sim_type import SimTypePointer

    cg = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    local = _stack_word(cg, -2, "local_2")
    other = _stack_word(cg, -4, "local_4")
    ax = _native_word(cg, "ax")
    bx = _native_word(cg, "bx")
    byte = SimTypeChar(False)
    word = SimTypeShort(False)

    def number(value):
        return structured_c.CConstant(value, byte, codegen=cg)

    def binary(op, left, right):
        return structured_c.CBinaryOp(op, left, right, codegen=cg)

    def store(dst, src, pc):
        result = _store(cg, dst, src, pc)
        result.tags["vex_block_addr"] = 0x1000
        return result

    read = local
    if field_case:
        local, other, read = _word_field_factory(cg, word, byte, field_case)

    first = store(local, ax, 0x1000)
    address = structured_c.CUnaryOp("Reference", other if damage == "target" else local, codegen=cg)
    ptr = structured_c.CTypeCast(None, SimTypePointer(byte), address, codegen=cg)
    lane = structured_c.CIndexedVariable(ptr, number(0 if damage == "lane" else 1), codegen=cg)
    high = binary("Shr", bx if damage == "source" else ax, number(7 if damage == "shift" else 8))
    mirror = store(lane, high, 0x1001 if damage == "save_pc" else 0x1000)
    if damage == "block":
        mirror.tags["vex_block_addr"] = 0x1003
    local = read
    lo = structured_c.CTypeCast(None, SimTypeChar(damage == "signed"), local, codegen=cg)
    shifted = binary("Shr", other if damage == "other_operand" else local, number(8))
    hi = structured_c.CTypeCast(None, byte, shifted, codegen=cg)
    pair = binary("Or", lo, structured_c.CTypeCast(None, word, binary("Shl", hi, number(8)), codegen=cg))
    pair.tags = {"ins_addr": 0x1007 if damage == "other_reload" else 0x1008}
    reload = _word_read(damage, binary, store, bx, local, pair, other)
    seq = [first, mirror, reload]
    if damage == "gap":
        seq.insert(2, store(local, bx, 0x1004))
    if damage == "label":
        seq.insert(2, structured_c.CLabel("join", codegen=cg))
    if damage == "missing_byte":
        seq.remove(mirror)
    seq.append(structured_c.CGoto(0x1100, None, codegen=cg))
    cg.cfunc = SimpleNamespace(
        addr=0x1000, statements=structured_c.CStatements(seq, codegen=cg),
        unified_local_vars={}, variables_in_use={},
    )
    cg._inertia_stack_register_restore_artifact_8616 = _cross_fact("bx", "ax")
    if damage != "missing_reader":
        cg._inertia_vex_ir_artifact = _ir_after_reload((
            ((0x1008, "MOV", "bx", ("t0",)), (0x100B, "Iop_Sub16", "t1", ("bx", "ax"))),
        ))
    return cg


@pytest.mark.parametrize("damage", [
    "direct", "folded", "collapsed", "wrong_local", "gap", "label", "source", "lane", "shift", "target", "save_pc", "block",
    "missing_byte", "other_operand", "missing_reader", "reversed", "other_reload", "signed",
])
def test_adjacent_word_and_high_store_require_an_uninterrupted_register_copy(damage: str) -> None:
    """A jump outside the three assignments cannot enter between either store and the read."""
    cg = _adjacent_word_case(damage)
    if damage not in {"direct", "folded", "collapsed"}:
        with pytest.raises(PipelineHardError):
            materialize_gp_stack_restores_8616(cg)
        return
    assert materialize_gp_stack_restores_8616(cg) is False
    stats = cg._inertia_gp_stack_restore_lowering_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count,
            stats.materialized_count, stats.failure_count) == (1, 1, 1, 1, 0)


@pytest.mark.parametrize("damage", ["none", "register", "range", "address", "block"])
def test_replayed_word_read_survives_register_carrier_pruning(damage: str) -> None:
    """A restored word remains live for proof even after its users consume the local directly."""
    from inertia.lowering.dead_register_carriers import prune_unread_stack_lowered_register_carriers_8616

    cg = _adjacent_word_case("collapsed")
    root = cg.cfunc.statements
    reload = root.statements[2]
    if damage == "register":
        reload.lhs = _native_word(cg, "cx")
    if damage == "range":
        reload.rhs = _stack_word(cg, -4, "other")
    if damage == "address":
        reload.tags["ins_addr"] += 1
    if damage == "block":
        reload.tags["vex_block_addr"] += 1
    reload.lhs.variable.ident = "ir_5"
    reload.lhs.variable.region = 0x1000
    prune_unread_stack_lowered_register_carriers_8616(cg)
    assert (reload in root.statements) is (damage == "none")
    if damage == "none":
        assert materialize_gp_stack_restores_8616(cg) is False
        stats = cg._inertia_gp_stack_restore_lowering_stats_8616
        assert stats.materialized_count == 1 and stats.failure_count == 0


@pytest.mark.parametrize("form", ["collapsed", "folded", "direct"])
@pytest.mark.parametrize("field_case", ["valid", "width", "bounds", "pointer", "layout", "range", "sibling", "owner", "rebound", "disagree"])
def test_stack_field_reload_requires_same_exact_word(form: str, field_case: str) -> None:
    """Late field projections preserve exact word reloads only inside the same object."""
    cg = _adjacent_word_case(form, field_case)
    if field_case not in {"valid", "rebound"}:
        with pytest.raises(PipelineHardError):
            materialize_gp_stack_restores_8616(cg)
        return
    assert not materialize_gp_stack_restores_8616(cg)
    stats = cg._inertia_gp_stack_restore_lowering_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count,
            stats.materialized_count, stats.failure_count) == (1, 1, 1, 1, 0)
