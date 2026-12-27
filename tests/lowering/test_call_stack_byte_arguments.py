"""Real near-call bytes reduce a Borland union example to the stack binding."""

from dataclasses import replace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeChar, SimTypePointer, SimTypeShort

from inertia.lowering.call_stack_input_contracts import call_stack_context_layout_8616
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from inertia.semantics.callsite_summary import summarize_x86_16_callsite
from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616
from inertia.validation.validation_dataflow import validate_structured_def_use_8616
from tests.lowering.test_call_stack_inputs import _fixture, _wrapper

pytestmark = pytest.mark.decompiler


def _byte_call(*, operation="8a 46 04", between="", first="b0 12", formal=None, framed=False):
    """Push two words with unknown AH, then copy two argument bytes to a local."""
    prefix = bytes.fromhex("55 8b ec 83 ec 02") if framed else b""
    pushes = bytes.fromhex(f"{first} 50 {between} b0 34 50")
    # The near transfer skips POP CX twice, ADD AX,1, and the caller's return.
    tail = bytes.fromhex("59 59 83 c0 01 " + ("8b e5 5d c3" if framed else "c3 90"))
    caller = prefix + pushes + b"\xe8" + len(tail).to_bytes(2, "little") + tail
    callee = bytes.fromhex(
        f"55 8b ec 83 ec 02 {operation} 88 46 fe 8a 46 06 88 46 ff 8b 46 fe eb 00 8b e5 5d c3"
    )
    target = 0x1000 + len(caller)
    site = target - len(tail) - 3
    if formal is None:
        formal = SimTypeShort(False)
    codegen, call = _fixture(code=caller + callee, callsite=site, target_addr=target,
                             target_arguments=(formal, formal))
    summary = summarize_x86_16_callsite(codegen._func, site)
    assert summary is not None
    return codegen, call, summary


@pytest.mark.parametrize("published", [False, True])
def test_low_byte_arguments_survive_native_stack_materialization(published):
    codegen, call, summary = _byte_call()
    assert summary.push_arg_sources == (None, None)
    if published:
        codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    layout = call_stack_context_layout_8616(_wrapper(codegen))
    assert layout is not None and layout.call is call
    assert len(layout.original_arguments) == 2
    for arg, expected in zip(layout.original_arguments, (0x34, 0x12), strict=True):
        assert isinstance(arg, c.CConstant) and arg.value == expected
        assert isinstance(arg.type, SimTypeChar) and arg.type.size == 8
    assert len(call.args) == 2
    assert summary.push_arg_sources == (None, None)
    validation = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert validation.materialized_count == 1 and not validation.issues


@pytest.mark.parametrize("change", [
    {"operation": "8b 46 04"},  # AX reads the unproved high byte
    {"operation": "8a 46 04 88 46 07"},  # write into a caller slot
    {"between": "89 e3 88 07"},  # extra instruction affecting storage
    {"first": "b4 12"},  # AH does not define AL
    {"formal": SimTypePointer(SimTypeChar(False))},
])
def test_partial_push_refuses_unproved_call_contract(change):
    codegen, call, summary = _byte_call(**change)
    codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    lower_call_stack_inputs_8616(codegen)
    assert not call.args


@pytest.mark.parametrize("damage", ["target", "site_order", "constant"])
def test_low_byte_arguments_cannot_borrow_other_evidence(damage):
    codegen, call, summary = _byte_call()
    assert summary.target_addr is not None
    if damage == "target":
        summary = replace(summary, target_addr=summary.target_addr + 1)
    elif damage == "site_order":
        summary = replace(summary, push_arg_instruction_addrs=summary.push_arg_instruction_addrs[::-1])
    else:
        first, last = summary.push_arg_address_break_evidence
        assert first is not None
        summary = replace(summary, push_arg_address_break_evidence=(replace(first, immediate=0x44), last))
    codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    lower_call_stack_inputs_8616(codegen)
    assert not call.args


def test_compiled_call_uses_stack_order_and_one_invocation(tmp_path):
    """Check generated argument values and entry SP with a native C consumer."""
    import shutil
    import subprocess

    compiler = shutil.which("gcc")
    assert compiler is not None
    codegen, _, _ = _byte_call(first="b0 de", formal=SimTypeChar(False))
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    declarations = "\n".join(f"{v.type.c_repr()} {v.c_repr()};" for v in codegen.cfunc.variables_in_use.values())
    text = f"""#include <stdint.h>
#include <stdio.h>
uint32_t inertia_esp = 0x12341000;
unsigned calls;
unsigned short callee(unsigned char lo, unsigned char hi) {{
    ++calls;
    if (inertia_esp != 0x12340ffa) return 0;
    return lo | (hi << 8);
}}
unsigned short caller(void) {{ {declarations} {codegen.cfunc.statements.c_repr()} }}
int main(void) {{ unsigned value = caller(); printf("%u %u", value, calls); }}
"""
    source = tmp_path / "caller.c"
    binary = tmp_path / "caller"
    source.write_text(text)
    build = subprocess.run([compiler, "-std=c11", str(source), "-o", str(binary)], capture_output=True, text=True)
    assert build.returncode == 0, build.stderr + text
    run = subprocess.run([str(binary)], check=True, capture_output=True, text=True)
    assert tuple(map(int, run.stdout.split())) == (0xDE35, 1)


def test_missing_call_coordinates_do_not_bind_an_unidentified_structured_call():
    """Two absent addresses cannot prove that two calls are the same site."""
    from inertia.lowering.call_stack_inputs import _collect_plans_8616
    from inertia.pipeline.call_stack_input_outcome import CallStackInputFailure8616

    codegen, call, _ = _byte_call()
    call.tags.clear()
    source = codegen._inertia_vex_ir_artifact
    block = source.blocks[0]
    index = next(i for i, ins in enumerate(block.instrs) if ins.op == "CALL")
    instructions = list(block.instrs)
    instructions[index] = replace(instructions[index], addr=None)
    unknown = replace(block, instrs=tuple(instructions))
    result = _collect_plans_8616(codegen, source, (call,), [(unknown, index, unknown.instrs[index])], {}, None, None)
    assert result == ((), CallStackInputFailure8616.CALL_IDENTITY, 0)


def test_relabelled_stack_byte_cannot_supply_a_partial_argument_list():
    """Mutate the second low store without changing either decoded PUSH record."""
    from inertia.alias.call_stack_positions import prove_call_stack_position_8616
    from inertia.alias.pushed_byte_immediates import PushedByteFailure8616, prove_pushed_bytes_8616
    from inertia.ir.core import IRAddress, MemSpace

    codegen, _, summary = _byte_call()
    source = codegen._inertia_vex_ir_artifact
    block = source.blocks[0]
    call_index = next(i for i, ins in enumerate(block.instrs) if ins.op == "CALL")
    position = prove_call_stack_position_8616(source, block.addr, call_index).proof
    assert position is not None
    sites = summary.push_arg_instruction_addrs
    facts = summary.push_arg_address_break_evidence
    valid = prove_pushed_bytes_8616(block, position, sites, facts)
    assert valid.complete and valid.values == (0x34, 0x12)
    assert (valid.raw_fact_count, valid.normalized_fact_count, valid.classified_fact_count,
            valid.materialized_count, valid.failure_count) == (2, 2, 2, 2, 0)

    insns = list(block.instrs)
    index = next(i for i, ins in enumerate(insns) if ins.addr == sites[1] and ins.op == "STORE")
    store = insns[index]
    address, value = store.args
    assert isinstance(address, IRAddress) and address.space is MemSpace.SS
    insns[index] = replace(store, args=(replace(address, space=MemSpace.DS), value))
    refused = prove_pushed_bytes_8616(replace(block, instrs=tuple(insns)), position, sites, facts)
    assert not refused.complete and not refused.values
    assert refused.failure is PushedByteFailure8616.STACK_STORE and refused.failed_site == sites[1]
    assert (refused.raw_fact_count, refused.normalized_fact_count, refused.classified_fact_count,
            refused.materialized_count, refused.failure_count) == (2, 1, 0, 0, 1)


def _stack_actuals(codegen, offsets, *, region=0x1000, size=2, site=0x100C):
    """Model angr's exact two incoming word slots for the adjacent PUSH pair."""
    from angr.sim_variable import SimStackVariable

    word = SimTypeShort(False).with_arch(codegen.project.arch)
    return [c.CVariable(SimStackVariable(offset, size, base="bp", region=region),
                        variable_type=word, codegen=codegen, tags={"ins_addr": site}) for offset in offsets]


@pytest.mark.parametrize("published", [False, True])
def test_byte_projection_replaces_only_the_current_outgoing_slots(published):
    """The full-program lane binds BP stack variables before the logical bytes are known."""
    codegen, call, summary = _byte_call(framed=True)
    call.args = _stack_actuals(codegen, (-8, -6))
    if published:
        codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    else:
        for arg in call.args:
            arg.tags = {}
            arg.unified_variable = arg.variable
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    layout = call_stack_context_layout_8616(_wrapper(codegen))
    assert layout is not None and layout.call is call
    assert len(layout.original_arguments) == 2
    for arg, expected in zip(layout.original_arguments, (0x34, 0x12), strict=True):
        assert isinstance(arg, c.CConstant) and arg.value == expected
    assert len(call.args) == 2
    assert validate_structured_def_use_8616(codegen.cfunc.statements).issues == ()


@pytest.mark.parametrize("change", ["reversed", "offset", "region", "site", "width", "value", "unified", "callee"])
def test_byte_projection_keeps_independent_arguments(change):
    from angr.sim_variable import SimStackVariable

    operation = "8b 46 04" if change == "callee" else "8a 46 04"
    codegen, call, summary = _byte_call(operation=operation, framed=True)
    offsets = {"reversed": (-6, -8), "offset": (-8, -10)}.get(change, (-8, -6))
    args = _stack_actuals(codegen, offsets, region=0x2000 if change == "region" else 0x1000,
                          site=0x100D if change == "site" else 0x100C, size=1 if change == "width" else 2)
    if change == "value":
        args = [c.CConstant(77, SimTypeShort(False).with_arch(codegen.project.arch), codegen=codegen), args[1]]
    elif change == "unified":
        args[0].unified_variable = SimStackVariable(-6, 2, base="bp", region=0x1000)
    call.args = args
    codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    layout = call_stack_context_layout_8616(_wrapper(codegen))
    assert layout is not None and len(layout.original_arguments) == 2
    assert all(actual is expected for actual, expected in zip(layout.original_arguments, args, strict=True))


@pytest.mark.parametrize("framed", [True, False])
def test_byte_census_proves_a_declaration_with_padded_slots(framed):
    """Both the strict and declared callers must agree with the two byte inputs."""
    from inertia.lowering.callsite_prototype_declarations import _select_call_declaration_8616

    codegen, call, summary = _byte_call(framed=framed)
    if framed:
        call.args = _stack_actuals(codegen, (-8, -6))
    codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    declaration, _, proof = _select_call_declaration_8616(
        codegen.project, codegen, call, summary, "callee", "unsigned short",
    )
    assert declaration == "unsigned short callee(unsigned char a0, unsigned char a1);"
    assert proof is not None and tuple(arg.width for arg in proof.arguments) == (2, 2)
    evidence = proof.byte_census
    assert evidence is not None and evidence.sites == (summary.callsite_addr,)
    assert (evidence.raw_fact_count, evidence.normalized_fact_count, evidence.classified_fact_count,
            evidence.materialized_count, evidence.failure_count) == (1, 1, 1, 1, 0)
    assert summary.arg_widths == (2, 2) and summary.push_arg_sources == (None, None)


@pytest.mark.parametrize("change", ["missing", "other", "duplicate", "arg", "read", "target", "conflict"])
def test_byte_declaration_requires_a_closed_and_current_census(change):
    """A typed byte argument alone cannot decide the program's arity."""
    from inertia.lowering.call_stack_byte_arguments import prove_stack_byte_census_8616
    from inertia.lowering.callee_argument_count_evidence import (
        CalleeArgumentCountVerdict8616,
        collect_callee_argument_count_evidence_8616,
    )

    codegen, call, summary = _byte_call(operation="8b 46 04" if change == "read" else "8a 46 04")
    byte = SimTypeChar(False).with_arch(codegen.project.arch)
    call.args = [c.CConstant(52, byte, codegen=codegen), c.CConstant(18, byte, codegen=codegen)]
    assert summary.target_addr is not None
    census = collect_callee_argument_count_evidence_8616(codegen.project, summary.target_addr)
    assert len(census.callsite_facts) == 1
    fact = census.callsite_facts[0]
    if change == "missing":
        census = replace(census, raw_fact_count=2)
    elif change == "other":
        census = replace(census, callsite_facts=(replace(fact, caller_addr=0x8000),))
    elif change == "duplicate":
        census = replace(census, raw_fact_count=2, normalized_fact_count=2, callsite_facts=(fact, fact))
    elif change == "arg":
        call.args[0] = c.CConstant(52, SimTypeShort(False).with_arch(codegen.project.arch), codegen=codegen)
    elif change == "target":
        summary = replace(summary, target_addr=0x8000)
    elif change == "conflict":
        census = replace(census, verdict=CalleeArgumentCountVerdict8616.CONFLICT)
    assert prove_stack_byte_census_8616(codegen.project, codegen, call, summary, census) is None
