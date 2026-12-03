"""Caller pushes prove one callee's pointer argument classes.

Layer: Types/Lowering regression tests.
Responsibility: pin the closed evidence loop that joins every direct caller's
address-of-frame PUSH into callee pointer classes by BP offset.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import CStatements, CVariable
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import SimTypeFunction, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.callee_argument_class_evidence import (
    CalleeArgumentClassVerdict8616,
    collect_callee_argument_class_evidence_8616,
)
from inertia.lowering.callee_argument_count_evidence import (
    CalleeArgumentCountEvidence8616,
    CalleeArgumentCountVerdict8616,
)
from inertia.lowering.near_pointer_type import near_pointer_type_8616
from inertia.lowering.positive_bp_arguments import materialize_positive_bp_arguments_8616
from inertia.semantics.callsite_summary import CallsiteSummary8616

TARGET = 0x2297


def _summary(callsite_addr: int, *sources_in_push_order: tuple) -> CallsiteSummary8616:
    """Build one summarized call site whose PUSH sources are given first-pushed first."""
    count = len(sources_in_push_order)
    return CallsiteSummary8616(
        callsite_addr=callsite_addr,
        target_addr=TARGET,
        return_addr=callsite_addr + 3,
        kind="direct_near",
        arg_count=count,
        arg_widths=(2,) * count,
        stack_cleanup=2 * count,
        return_register="ax",
        return_used=True,
        push_arg_sources=sources_in_push_order,
    )


def _closed_count_evidence(*summaries: CallsiteSummary8616) -> CalleeArgumentCountEvidence8616:
    """Close the caller arity census over exactly these sites."""
    count = len(summaries)
    return CalleeArgumentCountEvidence8616(
        target_addr=TARGET,
        verdict=CalleeArgumentCountVerdict8616.CONSISTENT,
        argument_count=summaries[0].arg_count,
        raw_fact_count=count,
        normalized_fact_count=count,
        classified_fact_count=count,
        materialized_count=count,
        callsite_addrs=tuple(summary.callsite_addr for summary in summaries),
        callsite_summaries=summaries,
    )


def _project(count_evidence: CalleeArgumentCountEvidence8616 | None) -> SimpleNamespace:
    """Supply the decoder boundary, the cached caller census and no decoded body."""
    return SimpleNamespace(
        factory=SimpleNamespace(
            block=lambda *_args, **_kwargs: SimpleNamespace(capstone=SimpleNamespace(insns=())),
        ),
        _inertia_callee_argument_count_evidence_8616=(
            {} if count_evidence is None else {TARGET: count_evidence}
        ),
    )


def test_slot_is_a_pointer_when_every_caller_pushes_a_frame_address() -> None:
    project = _project(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            _summary(0x2432, ("imm", 3), ("bp_addr", -16)),
        )
    )

    evidence = collect_callee_argument_class_evidence_8616(project, TARGET)

    assert evidence.verdict is CalleeArgumentClassVerdict8616.CONSISTENT
    assert evidence.closes_census is True
    # PUSH order is opposite to argument order: the address is argument zero.
    assert evidence.pointer_stack_offsets == (4,)
    assert (
        evidence.raw_fact_count,
        evidence.normalized_fact_count,
        evidence.classified_fact_count,
        evidence.materialized_count,
        evidence.failure_count,
    ) == (4, 1, 1, 1, 0)
    assert evidence.count_evidence is not None
    assert evidence.count_evidence.closes_census is True


def test_slot_receiving_an_address_at_some_sites_only_conflicts() -> None:
    project = _project(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            _summary(0x2432, ("imm", 3), ("reg", "ax")),
        )
    )

    evidence = collect_callee_argument_class_evidence_8616(project, TARGET)

    assert evidence.verdict is CalleeArgumentClassVerdict8616.CONFLICT
    assert evidence.closes_census is False
    assert evidence.pointer_stack_offsets == ()
    assert (evidence.normalized_fact_count, evidence.classified_fact_count, evidence.failure_count) == (1, 0, 1)


def test_slots_without_any_address_evidence_make_no_claim() -> None:
    project = _project(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("imm", 3)),
            _summary(0x2432, ("reg", "ax"), ("imm", 0)),
        )
    )

    evidence = collect_callee_argument_class_evidence_8616(project, TARGET)

    assert evidence.verdict is CalleeArgumentClassVerdict8616.CONSISTENT
    assert evidence.closes_census is True
    assert evidence.pointer_stack_offsets == ()
    assert (evidence.raw_fact_count, evidence.normalized_fact_count, evidence.classified_fact_count) == (4, 0, 0)


def test_address_of_an_indexed_frame_element_proves_the_pointer_class() -> None:
    project = _project(
        _closed_count_evidence(
            _summary(0x2418, ("bp_index_addr", -16, "si", 2), ("bp_addr", -4)),
        )
    )

    evidence = collect_callee_argument_class_evidence_8616(project, TARGET)

    assert evidence.pointer_stack_offsets == (4, 6)
    assert evidence.verdict is CalleeArgumentClassVerdict8616.CONSISTENT


@pytest.mark.parametrize(
    "count_evidence",
    [
        None,
        CalleeArgumentCountEvidence8616(
            target_addr=TARGET,
            verdict=CalleeArgumentCountVerdict8616.CONSISTENT,
            argument_count=2,
            raw_fact_count=2,
            normalized_fact_count=1,
            classified_fact_count=1,
            materialized_count=1,
            callsite_summaries=(_summary(0x2418, ("imm", 2), ("bp_addr", -16)),),
        ),
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            _summary(0x2432, ("bp_addr", -16)),
        ),
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            _summary(0x2432, ("imm", 3), ("imm", 4), ("bp_addr", -16)),
        ),
    ],
    ids=["no_census", "open_census", "missing_source", "extra_source"],
)
def test_open_census_or_incomplete_sources_prove_nothing(count_evidence) -> None:
    """Only a closed census with one source per argument at every site proves a class."""
    project = _project(count_evidence)

    evidence = collect_callee_argument_class_evidence_8616(project, TARGET)

    assert evidence.verdict is CalleeArgumentClassVerdict8616.UNKNOWN
    assert evidence.closes_census is False
    assert evidence.pointer_stack_offsets == ()
    assert evidence.validate() is None


def test_sites_that_disagree_on_push_widths_prove_nothing() -> None:
    """A slot's BP offset needs one physical layout shared by every caller."""
    wide = _summary(0x2432, ("imm", 3), ("bp_addr", -16))
    wide = replace(wide, arg_widths=(2, 4), stack_cleanup=6)

    evidence = collect_callee_argument_class_evidence_8616(
        _project(
            _closed_count_evidence(
                _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
                wide,
            )
        ),
        TARGET,
    )

    assert evidence.verdict is CalleeArgumentClassVerdict8616.UNKNOWN
    assert evidence.pointer_stack_offsets == ()


def _incoherent_evidence() -> SimpleNamespace:
    """Build evidence whose counters and pointer slots disagree."""
    from dataclasses import replace

    closed = collect_callee_argument_class_evidence_8616(
        _project(
            _closed_count_evidence(
                _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            )
        ),
        TARGET,
    )
    return replace(closed, pointer_stack_offsets=(4, 6))


def test_validation_rejects_pointer_slots_the_counters_do_not_close() -> None:
    evidence = _incoherent_evidence()

    with pytest.raises(ValueError, match="not materialized"):
        evidence.validate()
    assert evidence.closes_census is False


def _callee_shape(count_evidence: CalleeArgumentCountEvidence8616) -> tuple[SimpleNamespace, SimpleNamespace]:
    """Build a callee whose body reads two word arguments as scalars."""
    arch = Arch86_16()
    word_type = SimTypeShort(False).with_arch(arch)
    prototype = SimTypeFunction([word_type, word_type], word_type, arg_names=("arg_4", "arg_6")).with_arch(arch)
    function = SimpleNamespace(
        addr=TARGET,
        prototype=prototype,
        prototype_source=PrototypeSource.CCA_DECOMPILER,
        is_prototype_guessed=False,
        info={},
    )
    project = _project(count_evidence)
    project.arch = arch
    project.kb = SimpleNamespace(functions=SimpleNamespace(function=lambda addr, create=False: function))
    codegen = SimpleNamespace(
        project=project,
        next_idx=lambda _name: 1,
        next_ident=lambda name: f"{name}_0",
        next_node_idx=lambda: 1,
    )
    first = CVariable(SimStackVariable(4, 2, base="bp", name="arg_4", region=TARGET), variable_type=word_type, codegen=codegen)
    second = CVariable(SimStackVariable(6, 2, base="bp", name="arg_6", region=TARGET), variable_type=word_type, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=TARGET,
        arg_list=[first, second],
        functy=prototype,
        prototype=prototype,
        statements=CStatements([first, second], codegen=codegen),
        variables_in_use={first.variable: first, second.variable: second},
        unified_local_vars={},
    )
    return project, codegen


def test_callee_header_takes_the_pointer_class_its_callers_prove() -> None:
    """A pointer the callee passes through untouched still reaches its own header."""
    project, codegen = _callee_shape(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
            _summary(0x2432, ("imm", 3), ("bp_addr", -16)),
        )
    )

    assert materialize_positive_bp_arguments_8616(project, codegen) is True

    arguments = tuple(codegen.cfunc.arg_list)
    assert tuple(argument.variable.name for argument in arguments) == ("arg_4", "arg_6")
    assert isinstance(arguments[0].variable_type, SimTypePointer)
    assert arguments[0].variable_type.size == 16
    assert arguments[1].variable_type == SimTypeShort(False).with_arch(project.arch)
    assert isinstance(codegen.cfunc.functy.args[0], SimTypePointer)
    assert codegen.cfunc.functy.args[1] == SimTypeShort(False).with_arch(project.arch)
    # The materialized interface is stable: a second pass changes nothing.
    assert materialize_positive_bp_arguments_8616(project, codegen) is False


def test_callee_header_keeps_scalars_no_caller_proves_to_be_pointers() -> None:
    project, codegen = _callee_shape(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("imm", 3)),
            _summary(0x2432, ("imm", 3), ("reg", "ax")),
        )
    )

    assert materialize_positive_bp_arguments_8616(project, codegen) in {False, True}

    for argument in codegen.cfunc.arg_list:
        assert not isinstance(argument.variable_type, SimTypePointer)


def test_callee_header_keeps_a_body_proven_pointee() -> None:
    """A pointer class the body proved keeps its own pointee type object."""
    project, codegen = _callee_shape(
        _closed_count_evidence(
            _summary(0x2418, ("imm", 2), ("bp_addr", -16)),
        )
    )
    char_pointer = near_pointer_type_8616(SimTypeShort(True).with_arch(project.arch), project.arch)
    first = codegen.cfunc.arg_list[0]
    first.variable_type = char_pointer

    materialize_positive_bp_arguments_8616(project, codegen)

    assert codegen.cfunc.arg_list[0].variable_type is char_pointer
