"""Check that a callee input prefix depends on every lifted SS effect."""

import io
from types import SimpleNamespace

import angr
import networkx
import pytest

from inertia.alias.callee_stack_input_prefix import (
    CalleeStackInputPrefixFailure8616,
    prove_callee_stack_input_prefix_8616,
)
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.lift_86_16 import Lifter86_16  # noqa: F401
from inertia.ir.function_ir_registry import registered_function_ir_artifact_8616
from inertia.ir.function_lifecycle import function_lifecycle_state_8616
from inertia.semantics.callee_stack_effects import _body_stack_proof_8616, callee_stack_word_replacement_proven_8616
from inertia.semantics.callsite_summary import summarize_x86_16_callsite

pytestmark = pytest.mark.decompiler


def _blob_project(code):
    return angr.Project(
        io.BytesIO(code),
        main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000},
        auto_load_libs=False,
        simos="DOS",
    )


@pytest.mark.parametrize(
    ("operation", "reads", "failure"),
    [
        ("8b 46 04", (2, 3), None),  # MOV AX, [BP+4]
        ("8b 46 06", (4, 5), CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH),
        ("8b 46 04 8b 56 06", (2, 3, 4, 5), CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH),
        ("8b 46 04 89 46 06", (2, 3), CalleeStackInputPrefixFailure8616.CALLER_STORAGE_WRITE),
    ],
)
def test_callee_input_word_requires_exact_reads_and_no_caller_writes(operation, reads, failure):
    # Establish BP and jump to a separate epilogue block.
    code = bytes.fromhex("55 8b ec " + operation + " eb 00 5d c3")
    project = _blob_project(code)
    body, body_failure, ir_refusals = _body_stack_proof_8616(project, 0x1000)
    assert not ir_refusals
    assert body is not None, body_failure

    evidence = prove_callee_stack_input_prefix_8616(body, 2)

    assert evidence.incoming_reads == reads
    assert evidence.failure is failure
    assert evidence.complete == (failure is None)


@pytest.mark.parametrize(("callee_offset", "widths"), [(4, (2,)), (6, (2, 2, 2))])
def test_callsite_uses_exact_input_word_without_claiming_pop_as_cleanup(callee_offset, widths):
    # PUSH 5; PUSH 4; PUSH SI; CALL callee; POP CX; PUSH AX; ADD SP,6; RET.
    caller = bytes.fromhex("6a 05 6a 04 56 e8 08 00 59 50 83 c4 06 c3 90 90")
    callee = bytes.fromhex("55 8b ec 8b 46") + bytes([callee_offset]) + bytes.fromhex("eb 00 5d c3")
    function = SimpleNamespace(
        project=_blob_project(caller + callee), addr=0x1000, block_addrs_set={0x1000, 0x1008},
    )

    summary = summarize_x86_16_callsite(function, 0x1005)

    assert summary is not None
    assert summary.arg_widths == widths
    assert summary.stack_cleanup == 0
    assert summary.stack_cleanup_instruction_addr is None


def test_word_replacement_leaves_unpublished_lifecycle_ir_to_its_owner():
    project = _blob_project(bytes.fromhex("55 8b ec 8b 46 04 eb 00 5d c3"))
    function_lifecycle_state_8616(project, 0x1000)

    assert not callee_stack_word_replacement_proven_8616(project, 0x1000)
    assert registered_function_ir_artifact_8616(project, 0x1000).artifact is None


@pytest.mark.parametrize(("caller_write", "alternate_entry"), [(False, False), (True, False), (False, True)])
def test_rewind_keeps_older_words_across_proven_call_path(caller_write, alternate_entry):
    # PUSH 5; PUSH 4; PUSH SI; CALL first; POP CX; PUSH AX; CALL second; ADD SP,6; RET.
    caller = bytes.fromhex("6a 05 6a 04 56 e8 18 00 59 50 e8 33 00 83 c4 06 c3")
    write = bytes.fromhex("89 46 06") if caller_write else b""
    first = bytes.fromhex("55 8b ec 8b 46 04") + write + bytes.fromhex("eb 00 5d c3")
    second = bytes.fromhex("55 8b ec 8b 46 04 03 46 06 03 46 08 5d c3")
    edges: list[tuple[int, int]] = [(0x1000, 0x1008), (0x1008, 0x100D)]
    graph = networkx.DiGraph(edges)
    if alternate_entry:
        graph.add_edge(0x1012, 0x1008)
    function = SimpleNamespace(
        project=_blob_project(caller.ljust(0x20, b"\x90") + first.ljust(0x20, b"\x90") + second),
        addr=0x1000,
        block_addrs_set={0x1000, 0x1008, 0x100D},
        graph=graph,
    )

    summary = summarize_x86_16_callsite(function, 0x100A)

    assert summary is not None
    assert summary.stack_cleanup == 6
    assert summary.stack_cleanup_instruction_addr == 0x100D
    if caller_write or alternate_entry:
        assert summary.arg_widths == (2,)
        assert summary.push_arg_instruction_addrs == (0x1009,)
    else:
        assert summary.arg_widths == (2, 2, 2)
        assert summary.push_arg_sources[:2] == (("imm", 5), ("imm", 4))
        assert summary.push_arg_instruction_addrs == (0x1000, 0x1002, 0x1009)


@pytest.mark.parametrize(
    ("copy", "source"),
    [
        ("8b c6", ("expr", ("bp", 4, 2), (("add", 3),))),
        ("8a c1", None),
    ],
)
def test_pushed_word_recovers_full_width_register_copy(copy, source):
    # MOV SI,[BP+4]; copy; ADD AX,3; PUSH AX; CALL callee; ADD SP,2; RET.
    caller = bytes.fromhex(f"8b 76 04 {copy} 83 c0 03 50 e8 14 00 83 c4 02 c3")
    callee = bytes.fromhex("55 8b ec 8b 46 04 5d c3")
    function = SimpleNamespace(
        project=_blob_project(caller.ljust(0x20, b"\x90") + callee),
        addr=0x1000,
        block_addrs_set={0x1000, 0x100C},
    )

    summary = summarize_x86_16_callsite(function, 0x1009)

    assert summary is not None
    assert summary.arg_widths == (2,)
    assert summary.push_arg_sources == (source,)


def _byte_pair_project(prefix="", callee_read="8a 46 04", between=""):
    """Two complete word pushes whose low bytes come from separate reaching definitions."""
    caller = bytes.fromhex(f"{prefix} b0 12 50 {between} b0 34 50 e8 07 00 59 59 c3 90 90 90 90")
    callee = bytes.fromhex(
        f"55 8b ec 83 ec 02 {callee_read} 88 46 fe 8a 46 06 88 46 ff 8b 46 fe eb 00 8b e5 5d c3"
    )
    target = 0x1000 + len(caller)
    function = SimpleNamespace(
        project=_blob_project(caller + callee), addr=0x1000, block_addrs_set={0x1000, target - 7},
    )
    return function, target


@pytest.mark.parametrize(
    ("prefix", "sources"),
    [
        ("31 c0", (("imm", 0x12), ("imm", 0x34))),  # XOR AX, AX
        ("b8 cc ab", (("imm", 0xAB12), ("imm", 0xAB34))),
        ("30 e4", (("expr", ("imm", 0x12), (("and", 0xff),)), ("expr", ("imm", 0x34), (("and", 0xff),)))),
        ("", (None, None)),  # AH unknown
        ("b8 cc ab 98", (None, None)),  # CBW overwrites AH
        ("b8 cc ab f6 e1", (None, None)),  # MUL CL overwrites AX
    ],
)
def test_each_pushed_word_uses_its_nearest_byte_definition(prefix, sources):
    """Walking through an older PUSH cannot replace a later MOV or skip implicit writes."""
    function, target = _byte_pair_project(prefix)
    summary = summarize_x86_16_callsite(function, target - 10)
    assert summary is not None
    assert summary.arg_widths == (2, 2)
    assert summary.push_arg_sources == sources


@pytest.mark.parametrize(
    ("operation", "reads", "failure"),
    [
        ("8a 46 04", (2, 4), None),
        ("8b 46 04", (2, 3, 4), CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH),
        ("8a 46 05", (3, 4), CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH),
        ("8a 46 04 88 46 07", (2, 4), CalleeStackInputPrefixFailure8616.CALLER_STORAGE_WRITE),
        ("8a 46 04 8a 56 08", (2, 4, 6), CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH),
    ],
)
def test_exact_incoming_byte_reads_bound_partial_arguments(operation, reads, failure):
    """Neither an adjacent high byte nor a hidden later access is padding."""
    from inertia.alias.callee_stack_input_prefix import prove_callee_stack_input_bytes_8616

    function, target = _byte_pair_project(callee_read=operation)
    body, cause, refusals = _body_stack_proof_8616(function.project, target)
    assert body is not None and body.complete, (cause, refusals)
    evidence = prove_callee_stack_input_bytes_8616(body, (2, 4))
    assert evidence.incoming_reads == reads
    assert evidence.failure is failure
    assert evidence.complete == (failure is None)
    assert evidence.raw_fact_count >= 4
    assert evidence.failure_count == int(failure is not None)
    if failure is None:
        assert evidence.materialized_count == evidence.raw_fact_count
    else:
        assert evidence.materialized_count == 0
    assert not prove_callee_stack_input_prefix_8616(body, 4).complete
