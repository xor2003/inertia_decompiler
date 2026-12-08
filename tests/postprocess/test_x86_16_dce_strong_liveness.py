"""Strong liveness for pure register carriers after the DCE fixpoint."""

from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.postprocess.optimization.dce import _dead_code_elimination_8616

_FLAGS_OFFSET = Arch86_16().registers["flags"][0]
_AX_OFFSET = Arch86_16().registers["ax"][0]
_CARRIER_OFFSET = 0x1000
_OTHER_CARRIER_OFFSET = 0x1004


class _Codegen:
    """Minimal dynamic angr codegen boundary for DCE strong-liveness tests."""

    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False
        self._next_idx = 0
        self.cfunc = SimpleNamespace(statements=structured_c.CStatements([], codegen=self))

    def next_idx(self, _name: str) -> int:
        """Return one deterministic C-AST node index."""
        self._next_idx += 1
        return self._next_idx

    def next_node_idx(self) -> int:
        """Return one deterministic C-AST node index for current angr APIs."""
        return self.next_idx("")

    def next_ident(self, name: str) -> str:
        """Return a deterministic generated identifier."""
        return name


def _constant(codegen: _Codegen, value: int) -> structured_c.CConstant:
    return structured_c.CConstant(value, SimTypeShort(False), codegen=codegen)


def _register(
    codegen: _Codegen,
    offset: int,
    name: str,
    unified: SimRegisterVariable | None = None,
) -> structured_c.CVariable:
    """Build one 16-bit register variable with an optional emitted (unified) variable."""
    return structured_c.CVariable(
        SimRegisterVariable(offset, 2, name=name, ident=f"ir_{name}"),
        unified_variable=unified,
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _assign(lhs: structured_c.CVariable, rhs: structured_c.CExpression) -> structured_c.CAssignment:
    return structured_c.CAssignment(lhs, rhs, codegen=lhs.codegen)


def _and(source: structured_c.CVariable, mask: int) -> structured_c.CBinaryOp:
    return structured_c.CBinaryOp("And", source, _constant(source.codegen, mask), codegen=source.codegen)


def _or(left: structured_c.CExpression, right: structured_c.CExpression) -> structured_c.CBinaryOp:
    return structured_c.CBinaryOp("Or", left, right, codegen=left.codegen)


def _shifted_bit(source: structured_c.CVariable, shift: int) -> structured_c.CBinaryOp:
    codegen = source.codegen
    return structured_c.CBinaryOp(
        "And",
        structured_c.CBinaryOp("Shr", source, _constant(codegen, shift), codegen=codegen),
        _constant(codegen, 1),
        codegen=codegen,
    )


def _runtime_flags_read(codegen: _Codegen) -> structured_c.CVariable:
    """Build the runtime FLAGS-state read the Lowering live-in owner declares."""
    return structured_c.CVariable(
        SimMemoryVariable(0x10020, 2, name="inertia_flags", region=0x1000, category="inertia_flags_state"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _packed_flags_chain(codegen: _Codegen) -> tuple[list[structured_c.CStatement], dict[str, structured_c.CVariable]]:
    """Build the dead packed-FLAGS chain of a real main: live-ins, recombinations, bit carriers."""
    flags_a = _register(codegen, _FLAGS_OFFSET, "flags_a")
    flags_b = _register(codegen, _FLAGS_OFFSET, "flags_b")
    carry = _register(codegen, _CARRIER_OFFSET, "carry")
    zero = _register(codegen, _OTHER_CARRIER_OFFSET, "zero")
    statements: list[structured_c.CStatement] = [
        _assign(flags_a, _runtime_flags_read(codegen)),
        _assign(flags_b, _runtime_flags_read(codegen)),
        _assign(flags_a, _or(_and(flags_b, 0xF7A0), carry)),
        _assign(flags_b, _or(_and(flags_a, 0xF7A0), zero)),
        _assign(carry, _shifted_bit(flags_a, 0)),
        _assign(zero, _shifted_bit(flags_b, 6)),
    ]
    return statements, {"flags_a": flags_a, "flags_b": flags_b}


def _statements(codegen: _Codegen) -> list[structured_c.CStatement]:
    return list(codegen.cfunc.statements.statements)


def _strong_liveness_stats(codegen: _Codegen) -> object:
    return codegen._inertia_dce_strong_liveness_stats_8616


def test_dce_removes_dead_packed_flags_chain_and_keeps_the_lowering_owned_live_ins() -> None:
    codegen = _Codegen()
    chain, _variables = _packed_flags_chain(codegen)
    result = _register(codegen, _AX_OFFSET, "ax_result")
    chain.append(_assign(result, _constant(codegen, 7)))
    codegen.cfunc.statements = structured_c.CStatements(chain, codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    assert changed is True
    # The runtime FLAGS live-ins belong to the Lowering expiry pass; AX belongs to the ladder.
    assert [statement.lhs.name for statement in _statements(codegen)] == ["flags_a", "flags_b", "ax_result"]
    # The counters merge both scans: the closing scan that removes nothing sees the three kept facts again.
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 10
    assert stats.normalized_fact_count == stats.classified_fact_count == 4
    assert stats.materialized_count == 4
    assert stats.live_count == 0
    assert stats.refused_count == 6
    assert stats.failure_count == 0
    assert stats.closed


def test_dce_keeps_packed_flags_chain_a_condition_reads() -> None:
    codegen = _Codegen()
    chain, variables = _packed_flags_chain(codegen)
    result = _register(codegen, _AX_OFFSET, "ax_result")
    branch = structured_c.CIfElse(
        [
            (
                _and(variables["flags_a"], 0x40),
                structured_c.CStatements([_assign(result, _constant(codegen, 2))], codegen=codegen),
            )
        ],
        codegen=codegen,
    )
    codegen.cfunc.statements = structured_c.CStatements([*chain, branch], codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    assert changed is False
    assert _statements(codegen) == [*chain, branch]
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 7
    assert stats.normalized_fact_count == 4
    assert stats.materialized_count == 0
    assert stats.live_count == 4
    assert stats.refused_count == 3
    assert stats.closed


def test_dce_refuses_flags_candidates_when_a_call_lacks_the_no_status_input_proof() -> None:
    codegen = _Codegen()
    chain, _variables = _packed_flags_chain(codegen)
    call = structured_c.CFunctionCall("unknown_callee", None, [], codegen=codegen)
    codegen.cfunc.statements = structured_c.CStatements([*chain, call], codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    assert changed is False
    assert _statements(codegen) == [*chain, call]
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 6
    assert stats.normalized_fact_count == 2
    assert stats.materialized_count == 0
    assert stats.live_count == 2
    assert stats.refused_count == 4
    assert stats.failure_count == 0
    assert stats.closed


def test_dce_refuses_the_whole_scan_on_an_opaque_machine_statement() -> None:
    codegen = _Codegen()
    chain, _variables = _packed_flags_chain(codegen)
    opaque = structured_c.CUnsupportedStatement("int 21h", codegen=codegen)
    codegen.cfunc.statements = structured_c.CStatements([*chain, opaque], codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    assert changed is False
    assert _statements(codegen) == [*chain, opaque]
    stats = _strong_liveness_stats(codegen)
    assert stats.failure_count == 1
    assert stats.raw_fact_count == stats.materialized_count == 0
    assert not stats.closed


def test_dce_keeps_a_carrier_read_through_a_unified_sibling_version() -> None:
    codegen = _Codegen()
    emitted = SimRegisterVariable(0x2000, 2, name="v_emitted", ident="ir_emitted")
    definition = _register(codegen, _CARRIER_OFFSET, "v_first", unified=emitted)
    reader = _register(codegen, _AX_OFFSET, "ax_result")
    sibling_read = _register(codegen, _OTHER_CARRIER_OFFSET, "v_second", unified=emitted)
    expected = [_assign(definition, _constant(codegen, 7)), _assign(reader, sibling_read)]
    codegen.cfunc.statements = structured_c.CStatements(expected, codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    assert changed is False
    assert _statements(codegen) == expected
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 2
    assert stats.normalized_fact_count == stats.live_count == 1
    assert stats.materialized_count == 0
    assert stats.refused_count == 1
    assert stats.closed


def test_dce_retires_the_stack_feeder_of_a_removed_carrier_through_the_ordinary_fixpoint() -> None:
    codegen = _Codegen()
    local = structured_c.CVariable(
        SimStackVariable(-4, 2, base="bp", name="i", region=0x4010),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    carrier = _register(codegen, _CARRIER_OFFSET, "carry")
    result = _register(codegen, _AX_OFFSET, "ax_result")
    result_assignment = _assign(result, _constant(codegen, 3))
    feeder = _assign(local, _constant(codegen, 5))
    carrier_assignment = _assign(
        carrier,
        structured_c.CBinaryOp("Add", local, _constant(codegen, 1), codegen=codegen),
    )
    codegen.cfunc.statements = structured_c.CStatements(
        [feeder, carrier_assignment, result_assignment], codegen=codegen
    )

    changed = _dead_code_elimination_8616(codegen)

    assert changed is True
    assert _statements(codegen) == [result_assignment]
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 3
    assert stats.normalized_fact_count == stats.materialized_count == 1
    assert stats.live_count == 0
    assert stats.refused_count == 2
    assert stats.closed


def _accessor(codegen: _Codegen, name: str, tag: str | None, *args: structured_c.CExpression) -> structured_c.CFunctionCall:
    """Build one generated runtime accessor call, with or without its owned marker."""
    tags = {tag: name} if tag is not None else None
    return structured_c.CFunctionCall(name, None, list(args), tags=tags, codegen=codegen)


def test_dce_removes_flags_chain_beside_generated_runtime_accessor_calls() -> None:
    codegen = _Codegen()
    chain, _variables = _packed_flags_chain(codegen)
    source = _register(codegen, _OTHER_CARRIER_OFFSET, "source")
    result = _register(codegen, _AX_OFFSET, "ax_result")
    pointer_view = _accessor(codegen, "PTR_U16", "inertia_x86_16_runtime_pointer_helper", source)
    segmented_read = _accessor(
        codegen, "SEG_U16", "inertia_x86_16_runtime_segment_helper", source, _constant(codegen, 8)
    )
    expected = [chain[0], chain[1], _assign(result, pointer_view), _assign(result, segmented_read)]
    codegen.cfunc.statements = structured_c.CStatements([*chain, *expected[2:]], codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    # The runtime-header macros read no status flags, so the dead chain is not their implicit input.
    assert changed is True
    assert _statements(codegen) == expected
    stats = _strong_liveness_stats(codegen)
    assert stats.raw_fact_count == 12
    assert stats.materialized_count == 4
    assert stats.refused_count == 8
    assert stats.failure_count == 0
    assert stats.closed


def test_dce_refuses_flags_chain_beside_an_untagged_accessor_name() -> None:
    codegen = _Codegen()
    chain, _variables = _packed_flags_chain(codegen)
    source = _register(codegen, _OTHER_CARRIER_OFFSET, "source")
    untagged_view = _accessor(codegen, "PTR_U16", None, source)
    expected = [*chain, untagged_view]
    codegen.cfunc.statements = structured_c.CStatements(expected, codegen=codegen)

    changed = _dead_code_elimination_8616(codegen)

    # A generated name without its owned marker is an unknown call: the flags chain stays.
    assert changed is False
    assert _statements(codegen) == expected
    stats = _strong_liveness_stats(codegen)
    assert stats.materialized_count == 0
    assert stats.refused_count == 4
    assert stats.closed
