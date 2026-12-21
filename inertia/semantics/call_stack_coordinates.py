# cython: language_level=3, infer_types=True
"""Prove per-call machine-SP coordinates from binary terminal evidence.

Layer: Semantics.
Responsibility: bind the admitted IR CALL, the caller block's decoded head
inventory, the terminal callee cleanup census, and linked return-segment
frames into the IR coordinate contract. Summary or prototype hints alone
never prove callee purge, caller cleanup, or argument extent, and a caller
post-call cleanup instruction never proves a zero callee purge.
``IRCallStackEffect8616.net_stack_delta`` remains the owned SP projection
this proof derives and validates.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
Forbidden: source/COD/name evidence, rendered-text recovery, or prototype repair.
"""

from __future__ import annotations

import builtins
import operator
from itertools import pairwise
from typing import Any, cast

import cython
from angr.errors import SimEngineError, SimTranslationError
from capstone import CsInsn
from capstone.x86 import X86Op
from capstone.x86_const import (
    X86_INS_CALL,
    X86_INS_LCALL,
    X86_INS_LEA,
    X86_INS_MOV,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AX,
    X86_REG_BX,
    X86_REG_CX,
    X86_REG_DI,
    X86_REG_DX,
    X86_REG_SI,
)

from inertia.frontend.x86_16.frontend_block_inventory import (
    decoded_block_instructions_8616,
)
from inertia.frontend.x86_16.frontend_instruction_kinds import (
    is_x86_16_call_mnemonic_8616,
)
from inertia.frontend.x86_16.near_register_call import unprefixed_near_word_call_register_8616
from inertia.ir.call_stack_coordinates import (
    CALL_STACK_COORDINATE_SLOTS_8616,
    CallArgumentAnchorKind8616,
    CallStackCoordinateRefusal8616,
    IRCallArgumentTop8616,
    IRCallStackCoordinates8616,
)
from inertia.ir.core import IRBlock, IRInstr, IRValue, MemSpace

from .call_return_segment import ReturnSegmentFrame8616
from .call_stack_coordinate_source import CallStackCoordinateSource8616
from .callee_stack_effects import (
    CalleeStackCallResult8616,
    prove_direct_callee_stack_effect_8616,
    stack_probe_trampoline_proof_8616,
)
from .callsite_summary import (
    CallsiteMachineFrameKind8616,
    CallsiteSummary8616,
    callsite_machine_frame_kind_8616,
)
from .direct_near_call_target_binding import prove_direct_near_call_target_binding_8616
from .terminal_return_contract import (
    TerminalReturnFrameKind8616,
    decoded_return_operand_bits_8616,
)
from .terminal_stack_cleanup import (
    terminal_stack_cleanup_at_address_8616,
)

__all__ = ["prove_call_stack_coordinates_8616"]


_WORD_SP_MASK_8616: cython.longlong = 0xFFFF
_WORD_SP_SIGN_BIT_8616: cython.longlong = 0x8000
_OPERAND_BITS_WORD_8616: cython.longlong = 16
_IMM_OPERAND_TYPE_8616: cython.longlong = 2

# Typed terminal-frame to callsite-frame correspondence: the machine return
# shape a callee census must agree with for the admitted call frame kind.
_TERMINAL_TO_CALLSITE_FRAME_8616: dict[
    TerminalReturnFrameKind8616, CallsiteMachineFrameKind8616
] = {
    TerminalReturnFrameKind8616.NEAR: CallsiteMachineFrameKind8616.NEAR,
    TerminalReturnFrameKind8616.FAR: CallsiteMachineFrameKind8616.FAR,
}


@cython.ccall
def _inner_instruction_8616(insn: object) -> object:
    """Return a dynamic Capstone instruction beneath an optional angr wrapper."""
    try:
        return cast(Any, insn).insn
    except AttributeError:
        return cast(Any, insn)


@cython.ccall
def _mnemonic_8616(insn: object) -> object:
    """Return a normalized mnemonic across the dynamic Capstone boundary."""
    try:
        return str(cast(Any, insn).mnemonic or "").lower()
    except AttributeError:
        try:
            return str(cast(Any, _inner_instruction_8616(insn)).mnemonic or "").lower()
        except AttributeError:
            return ""


@cython.ccall
def _instruction_addr_8616(insn: object) -> int | None:
    """Return one instruction address across the dynamic Capstone boundary."""
    candidate: object
    for candidate in (insn, _inner_instruction_8616(insn)):
        try:
            address = cast(Any, candidate).address
        except AttributeError:
            continue
        if isinstance(address, int) and not isinstance(address, bool):
            return address
    return None


@cython.ccall
def _instruction_size_8616(insn: object) -> int | None:
    """Return the decoded instruction byte length across the Capstone boundary."""
    candidate: object
    for candidate in (insn, _inner_instruction_8616(insn)):
        try:
            size = cast(Any, candidate).size
        except AttributeError:
            continue
        if isinstance(size, int) and not isinstance(size, bool) and size > 0:
            return size
    return None


@cython.ccall
def _operands_8616(insn: object) -> tuple[object, ...]:
    """Return decoded operand objects across the dynamic Capstone boundary."""
    try:
        return tuple(cast(Any, _inner_instruction_8616(insn)).operands or ())
    except AttributeError:
        return ()


@cython.ccall
def _imm_operand_value_8616(insn: object) -> int | None:
    """Return the single immediate operand value, or None when not unary-imm."""
    operands = _operands_8616(insn)
    if len(operands) != 1:
        return None
    operand = operands[0]
    try:
        operand_type = cast(Any, operand).type
        imm = cast(Any, operand).imm
    except AttributeError:
        return None
    if operand_type != _IMM_OPERAND_TYPE_8616:
        return None
    return imm if isinstance(imm, int) and not isinstance(imm, bool) else None


@cython.ccall
def _signed_word_delta_8616(byte_count: cython.longlong) -> cython.longlong:
    """Project a modular 16-bit SP byte delta into the affine offset model."""
    masked = byte_count & _WORD_SP_MASK_8616
    return masked - 0x10000 if masked >= _WORD_SP_SIGN_BIT_8616 else masked


@cython.ccall
def _caller_block_heads_8616(
    project: object,
    block: IRBlock,
) -> object:
    """Decode the real head inventory of the CALL's own IR block."""
    try:
        return tuple(decoded_block_instructions_8616(project, block.addr, opt_level=0))
    except (
        AttributeError, KeyError, RuntimeError, SimEngineError,
        SimTranslationError, TypeError, ValueError,
    ):
        return None


def _admitted_call_head_8616(
    heads: object,
    instruction: IRInstr,
    summary: CallsiteSummary8616,
    refusals: object,
) -> object | None:
    """Bind the summary's return edge to the decoded CALL head.

    The callsite must be a real decoded head, decode as a machine CALL, and
    the summary's ``return_addr`` must equal the physical fallthrough of that
    head. A wrong return hint cannot ride along to the SP projection.
    """
    call_head: object
    size: object
    call_head = next(
        (insn for insn in iter(heads) if operator.eq(_instruction_addr_8616(insn), summary.callsite_addr)),
        None,
    )
    if call_head is None or not is_x86_16_call_mnemonic_8616(_mnemonic_8616(call_head)):
        refusals.append(CallStackCoordinateRefusal8616.CALL_HEAD_NOT_FOUND)
        return None
    operand_bits = decoded_return_operand_bits_8616(_inner_instruction_8616(call_head))
    if operand_bits != _OPERAND_BITS_WORD_8616:
        refusals.append(CallStackCoordinateRefusal8616.CALL_OPERAND_WIDTH_UNPROVEN)
        return None
    size = _instruction_size_8616(call_head)
    if size is None or operator.ne(summary.return_addr, summary.callsite_addr + size):
        refusals.append(CallStackCoordinateRefusal8616.RETURN_ADDRESS_MISMATCH)
        return None
    if operator.ne(instruction.addr, summary.callsite_addr):
        refusals.append(CallStackCoordinateRefusal8616.CALL_IDENTITY_UNPROVEN)
        return None
    return _inner_instruction_8616(call_head)


def _bound_target_8616(
    project: object,
    heads: object,
    instruction: IRInstr,
    block: IRBlock,
    summary: CallsiteSummary8616,
    refusals: object,
) -> cython.bint:
    """Authenticate the summary target against the real decoded CALL."""
    call_head: object
    imm_target: object
    if summary.target_addr is None:
        refusals.append(CallStackCoordinateRefusal8616.CALL_TARGET_UNRESOLVED)
        return False
    call_head = next(
        (insn for insn in iter(heads) if operator.eq(_instruction_addr_8616(insn), summary.callsite_addr)),
        None,
    )
    imm_target = None if call_head is None else _imm_operand_value_8616(call_head)
    if imm_target is not None:
        bound = operator.eq(imm_target, summary.target_addr)
    else:
        arg = instruction.args[0] if instruction.args else None
        bound = (
            isinstance(arg, IRValue)
            and arg.space is MemSpace.CONST
            and type(arg.const) is int
            and operator.eq(arg.const, summary.target_addr)
        )
        if not bound:
            binding = prove_direct_near_call_target_binding_8616(
                project, block=block, instruction=instruction, summary=summary,
            )
            bound = binding.complete
    if not bound:
        refusals.append(CallStackCoordinateRefusal8616.CALL_TARGET_CONFLICT)
    return bound


@cython.ccall
def _indirect_word_frame_8616(head: object) -> CallsiteMachineFrameKind8616 | None:
    """Read an indirect word CALL's physical frame from its admitted native head."""
    if not isinstance(head, CsInsn) or len(head.operands) != 1:
        return None
    operand = cast(X86Op, head.operands[0])
    if head.id == X86_INS_CALL and operand.size == 2:
        if operand.type == X86_OP_REG:
            if head.size == 2 and unprefixed_near_word_call_register_8616(bytes(head.bytes)) != head.reg_name(operand.reg):
                return None
            return CallsiteMachineFrameKind8616.NEAR
        if operand.type == X86_OP_MEM:
            return CallsiteMachineFrameKind8616.NEAR
    if head.id == X86_INS_LCALL and operand.type == X86_OP_MEM and operand.size == 4:
        return CallsiteMachineFrameKind8616.FAR
    return None


@cython.ccall
def _callee_purge_and_frame_extra_8616(
    terminal: object,
    frame_kind: object,
    return_frame: object,
    summary: CallsiteSummary8616,
    refusals: object,
) -> tuple[int | None, int | None]:
    """Classify callee purge and linked return extra from terminal evidence.

    The caller's own post-call cleanup can never prove a zero callee purge;
    only the closed callee return census establishes ``callee_purged_bytes``.
    """
    extra: object
    if terminal is None:
        refusals.append(
            CallStackCoordinateRefusal8616.CALLEE_TERMINAL_EVIDENCE_UNAVAILABLE
        )
        return None, None
    if not terminal.complete:
        refusals.append(
            CallStackCoordinateRefusal8616.CALLEE_TERMINAL_EVIDENCE_INCOMPLETE
        )
        return None, None
    if operator.ne(terminal.consistent_return_operand_bits, _OPERAND_BITS_WORD_8616):
        refusals.append(
            CallStackCoordinateRefusal8616.CALLEE_RETURN_OPERAND_WIDTH_UNPROVEN
        )
        return None, None
    terminal_kind = terminal.consistent_return_frame_kind
    purge = terminal.consistent_cleanup
    if not isinstance(purge, int) or isinstance(purge, bool):
        refusals.append(
            CallStackCoordinateRefusal8616.CALLEE_TERMINAL_EVIDENCE_INCOMPLETE
        )
        return None, None
    if _TERMINAL_TO_CALLSITE_FRAME_8616.get(cast(TerminalReturnFrameKind8616, terminal_kind)) is None:
        refusals.append(CallStackCoordinateRefusal8616.RETURN_FRAME_KIND_UNSUPPORTED)
        return None, None
    if frame_kind is None:
        # The callsite frame refusal is recorded by the caller; the purge
        # amount is still independently proven by the terminal census.
        return purge, None
    if _TERMINAL_TO_CALLSITE_FRAME_8616[cast(TerminalReturnFrameKind8616, terminal_kind)] is frame_kind:
        return purge, 0
    if (
        frame_kind is CallsiteMachineFrameKind8616.NEAR
        and terminal_kind is TerminalReturnFrameKind8616.FAR
        and return_frame is not None
        and operator.eq(return_frame.callsite_addr, summary.callsite_addr)
        and return_frame.refusal is None
    ):
        extra = return_frame.additional_return_bytes
        if extra is not None:
            return purge, extra
    refusals.append(CallStackCoordinateRefusal8616.RETURN_FRAME_KIND_CONFLICT)
    return purge, None


@cython.ccall
def _decoded_add_sp_amount_8616(head: object) -> int | None:
    """Return the proven immediate of a decoded ``add sp, imm`` head."""
    if head is None or _mnemonic_8616(head) != "add":
        return None
    operands = _operands_8616(head)
    if len(operands) != 2:
        return None
    try:
        inner = cast(Any, _inner_instruction_8616(head))
        reg_name = str(inner.reg_name(cast(Any, operands[0]).reg)).lower()
    except (AttributeError, TypeError):
        reg_name = ""
    if reg_name not in {"sp", "esp"}:
        return None
    try:
        amount = cast(Any, operands[1]).imm
    except AttributeError:
        return None
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        return None
    return amount


@cython.ccall
def _decoded_word_pop_8616(head: object, address: cython.longlong) -> cython.bint:
    """Prove a contiguous one-byte pop into an ordinary word register."""
    if (
        _mnemonic_8616(head) != "pop"
        or _instruction_addr_8616(head) != address
        or _instruction_size_8616(head) != 1
    ):
        return False
    operands = _operands_8616(head)
    if len(operands) != 1:
        return False
    try:
        inner = cast(Any, _inner_instruction_8616(head))
        operand = cast(Any, operands[0])
        return operand.size == 2 and inner.reg_name(operand.reg) in {"ax", "bx", "cx", "dx", "si", "di"}
    except (AttributeError, TypeError):
        # Dynamic Capstone wrappers may omit optional operand metadata.
        return False


def _decoded_word_pop_cleanup_8616(
    edge_heads: object, summary: CallsiteSummary8616, return_addr: cython.longlong,
) -> int | None:
    """Prove the exact return prefix reclaims the already observed argument words."""
    widths = summary.arg_widths
    count = len(widths)
    if summary.stack_cleanup not in (None, 0) or count == 0 or len(edge_heads) <= count:
        return None
    if any(width != 2 for width in iter(widths)):
        return None
    for index in range(count):
        if not _decoded_word_pop_8616(edge_heads[index], return_addr + index):
            return None
    continuation = edge_heads[count]
    if _instruction_addr_8616(continuation) != return_addr + count:
        return None
    if _mnemonic_8616(continuation).startswith(("pop", "push")) or _decoded_add_sp_amount_8616(continuation) is not None:
        return None
    return count * 2


@cython.ccall
def _caller_cleanup_8616(
    project: object,
    summary: CallsiteSummary8616,
    return_bound: cython.bint,
    refusals: object,
) -> tuple[int | None, int | None]:
    """Classify caller post-call cleanup from the decoded return-edge head.

    A summarized ``add sp, imm`` must match the exact decoded head. A bounded
    word-pop prefix can also reclaim a proven argument extent. This observation
    leaves each POP's register assignment and stack effect in the IR.
    """
    claimed_addr: object
    decoded_amount: object
    head: object
    if project is None or not return_bound or summary.return_addr is None:
        refusals.append(CallStackCoordinateRefusal8616.CALLER_CLEANUP_UNPROVEN)
        return None, None
    try:
        edge_heads = decoded_block_instructions_8616(
            project, summary.return_addr, opt_level=0,
        )
    except (
        AttributeError, KeyError, RuntimeError, SimEngineError,
        SimTranslationError, TypeError, ValueError,
    ):
        edge_heads = ()
    head = edge_heads[0] if edge_heads else None
    decoded_amount = _decoded_add_sp_amount_8616(head) if head is not None else None
    claimed_addr = summary.stack_cleanup_instruction_addr
    if claimed_addr is None:
        if decoded_amount is None:
            decoded_amount = _decoded_word_pop_cleanup_8616(edge_heads, summary, summary.return_addr)
        if decoded_amount is None:
            refusals.append(CallStackCoordinateRefusal8616.CALLER_CLEANUP_UNPROVEN)
            return None, None
        return decoded_amount, summary.return_addr
    if (
        operator.ne(claimed_addr, summary.return_addr)
        or decoded_amount is None
        or operator.ne(summary.stack_cleanup, decoded_amount)
    ):
        refusals.append(CallStackCoordinateRefusal8616.CALLER_CLEANUP_EVIDENCE_CONFLICT)
        return None, None
    return decoded_amount, claimed_addr


@cython.ccall
def _argument_window_push_width_8616(insn: object) -> int | None:
    """Return the proven stack width of one decoded single-operand PUSH head."""
    if _mnemonic_8616(insn) != "push" or len(_operands_8616(insn)) != 1:
        return None
    operand_bits = decoded_return_operand_bits_8616(_inner_instruction_8616(insn))
    if not isinstance(operand_bits, int) or isinstance(operand_bits, bool):
        return None
    return operand_bits // 8


def _argument_top_8616(
    heads: object,
    summary: CallsiteSummary8616,
    refusals: object,
) -> IRCallArgumentTop8616 | None:
    """Prove the contiguous argument-region top above caller-entry SP.

    The region is proven only against the caller block's real head inventory:
    the recorded PUSH heads and their operand widths must agree in execution
    order. An intervening head is allowed only when it is a proven register-only
    preparation instruction in the contiguous native window. Operand-interior
    addresses, group pushes, and hints without head evidence stay unknown.
    """
    arg_count: object
    call_index: object
    extent: object
    arg_count = summary.arg_count
    if arg_count is None:
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_COUNT_UNKNOWN)
        return None
    if heads is None:
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_WINDOW_DECODE_REFUSED)
        return None
    call_index = next(
        (index for index, insn in builtins.iter(enumerate(heads))
         if operator.eq(_instruction_addr_8616(insn), summary.callsite_addr)),
        None,
    )
    if call_index is None:
        refusals.append(CallStackCoordinateRefusal8616.CALL_HEAD_NOT_FOUND)
        return None
    if arg_count == 0:
        # A summary's zero is not an arity proof. Arguments can have been
        # prepared before intervening instructions or with stack stores.
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_ZERO_ARITY_UNPROVEN)
        return None
    push_addrs = summary.push_arg_instruction_addrs
    widths = summary.arg_widths
    if (
        operator.ne(len(push_addrs), arg_count)
        or operator.ne(len(widths), arg_count)
        or arg_count > call_index
    ):
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_SETUP_INCOMPLETE)
        return None
    start = next((i for i, insn in enumerate(heads[:call_index])
                  if operator.eq(_instruction_addr_8616(insn), push_addrs[0])), None)
    if start is None:
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_REGION_AMBIGUOUS)
        return None
    window = heads[start:call_index]
    if len(window) != arg_count and not _contiguous_argument_heads_8616(heads[start:call_index + 1]):
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_REGION_AMBIGUOUS)
        return None
    extent = _proven_window_extent_8616(window, push_addrs, widths, refusals)
    if extent is None:
        return None
    return IRCallArgumentTop8616(
        MemSpace.SS,
        CallArgumentAnchorKind8616.CALLER_SP_BEFORE_CALL,
        0,
        extent,
        push_addrs,
    )


def _contiguous_argument_heads_8616(heads: object) -> cython.bint:
    """Require a gap-free decoded span through the CALL for interleaved setup."""
    for insn, following in pairwise(heads):
        addr = _instruction_addr_8616(insn)
        native = _inner_instruction_8616(insn)
        if type(addr) is not int or not isinstance(native, CsInsn) or native.size <= 0:
            return False
        if operator.ne(addr + native.size, _instruction_addr_8616(following)):
            return False
    return True


_ARG_PREP_SOURCE_KIND_8616: dict[int, int] = {X86_INS_MOV: X86_OP_IMM, X86_INS_LEA: X86_OP_MEM}
_ARG_PREP_DESTINATIONS_8616: frozenset[int] = frozenset({
    X86_REG_AX, X86_REG_BX, X86_REG_CX, X86_REG_DX, X86_REG_SI, X86_REG_DI,
})


def _argument_preparation_preserves_window_8616(insn: object) -> cython.bint:
    """Admit native immediate MOV or LEA into a non-frame word register."""
    native = _inner_instruction_8616(insn)
    if not isinstance(native, CsInsn):
        return False
    source_kind = _ARG_PREP_SOURCE_KIND_8616.get(native.id)
    operands = _operands_8616(insn)
    if source_kind is None or len(operands) != 2:
        return False
    destination, source = cast(X86Op, operands[0]), cast(X86Op, operands[1])
    return (
        destination.type == X86_OP_REG
        and destination.reg in _ARG_PREP_DESTINATIONS_8616
        and source.type == source_kind
    )


@cython.ccall
def _proven_window_extent_8616(
    window: object,
    push_addrs: object,
    widths: object,
    refusals: object,
) -> int | None:
    """Verify the recorded PUSH run and the intervening native preparation."""
    push_width: object
    index: object
    insn: object
    extent = 0
    index = 0
    for insn in window:
        if index >= len(push_addrs) or operator.ne(_instruction_addr_8616(insn), push_addrs[index]):
            if _argument_preparation_preserves_window_8616(insn):
                continue
            refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_REGION_AMBIGUOUS)
            return None
        push_width = _argument_window_push_width_8616(insn)
        if push_width is None:
            refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_OPERAND_WIDTH_UNPROVEN)
            return None
        if operator.ne(push_width, widths[index]):
            refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_REGION_AMBIGUOUS)
            return None
        extent += push_width
        index += 1
    if operator.ne(index, len(push_addrs)):
        refusals.append(CallStackCoordinateRefusal8616.ARGUMENT_REGION_AMBIGUOUS)
        return None
    return extent


@cython.ccall
@cython.ccall
def _measured_probe_allocation_8616(
    summary: object, instruction: object, block: object,
) -> object:
    """Measure the probe allocation from the exact IR sequence before CALL.

    A boundary-surface summary carries no decoded caller heads, so the helper
    measurement is absent; the artifact's own IR still holds the exact
    ``mov ax, N`` immediately before this CALL. The measurement is a pure
    function of (instruction, block), so every re-proof reproduces it.
    """
    from .call_stack_allocation import _constant_ax_write

    if instruction is None or block is None:
        return None
    for index, row in enumerate(block.instrs):
        if row is instruction:
            if index == 0:
                return None
            return _constant_ax_write(block.instrs[index - 1])
    return None


def _closed_probe_failure_8616(project: object, target: int) -> bool:
    """Require a closed, selector-independent jump cycle on both failure edges.

    The near probe pattern's borrow and limit checks both branch to the
    byte immediately past the trampoline. A returning failure handler can
    bypass the allocation. Reject unknown code and incomplete fetches.
    """
    from inertia.frontend.x86_16.relative_control_edge import (
        DecodedRelativeEdge,
        decode_relative_edge,
        invariant_relative_destination,
    )

    from .compiler_helpers import CompilerHelperEvidenceKind8616, identify_x86_16_compiler_helper_at_8616

    evidence = identify_x86_16_compiler_helper_at_8616(project, target)
    if evidence is None or evidence.kind is not CompilerHelperEvidenceKind8616.STACK_PROBE or evidence.addr != target:
        return False
    failure = target + evidence.matched_bytes
    # The guard branches must reach the same physical failure address
    # under every possible selector, including at a word wrap.
    try:
        memory = cast(Any, project).loader.memory
        for offset in (5, 11):
            head = target + offset
            guard = decode_relative_edge(head, bytes(memory.load(head, 2)))
            if not isinstance(guard, DecodedRelativeEdge) or invariant_relative_destination(guard).target != failure:
                return False
        visited: set[int] = set()
        cursor = failure
        while cursor not in visited:
            visited.add(cursor)
            size = {b"\xeb": 2, b"\xe9": 3}.get(bytes(memory.load(cursor, 1)))
            if size is None:
                return False
            edge = decode_relative_edge(cursor, bytes(memory.load(cursor, size)))
            if not isinstance(edge, DecodedRelativeEdge):
                return False
            destination = invariant_relative_destination(edge).target
            if destination is None:
                return False
            cursor = destination
    except (AttributeError, KeyError):
        return False
    return True


def _probe_failure_cannot_return_8616(project: object, target: int, return_addr: int) -> bool:
    """Accept a closed failure cycle, or a failure path proved to end without returning.

    The Microsoft C near probe branches into a runtime exit chain rather than
    a jump cycle. ``prove_stack_probe_failure_nonreturn_8616`` follows that
    chain under the call-return assumption every call effect rests on and
    refuses a tail that returns, so the pattern alone still authorizes nothing.
    """
    if _closed_probe_failure_8616(project, target):
        return True
    from .compiler_helpers import prove_stack_probe_failure_nonreturn_8616

    return prove_stack_probe_failure_nonreturn_8616(project, target, return_addr).proven


def proven_stack_probe_release_8616(
    project: object, target_addr: object, allocation_size: object, return_addr: object,
) -> int | None:
    """Return the stack bytes one registered near probe releases at a call, else None.

    The release is the caller-measured request that reaches a registered probe. It
    holds for the call's continuation only where the failure path cannot come back to
    that continuation, so a tail that may return leaves the call without a release.
    Scalar consumers of the release, the native stack tracker among them, project
    this one value; the coordinates above decompose it for Alias and lowering.
    """
    from .call_stack_allocation import proven_stack_probe_allocation_8616

    if type(target_addr) is not int or type(return_addr) is not int:
        return None
    measured = proven_stack_probe_allocation_8616(project, target_addr, allocation_size)
    if measured is None:
        return None
    return measured if _probe_failure_cannot_return_8616(project, target_addr, return_addr) else None


def _bound_probe_site_8616(
    project: object, summary: CallsiteSummary8616, allocation: int, parent: object, delta: int,
) -> tuple[object, CallsiteSummary8616] | None:
    """Bind the caller's MOV AX,imm16 and E8 at both physical coordinates."""
    from dataclasses import replace

    from .direct_ret_call_effect import direct_near_call_target_is_bound_8616

    active = cast(Any, project)
    site = summary.callsite_addr
    target = summary.target_addr
    if parent is None or type(delta) is not int or target is None or site < 3:
        return None
    if summary.return_addr != site + 3 or site + delta < 3 or not 0 <= allocation < 0x8000:
        return None
    if not direct_near_call_target_is_bound_8616(
        parent, site + delta, site + delta + 3, target, CallsiteMachineFrameKind8616.NEAR,
    ):
        return None
    if not _probe_failure_cannot_return_8616(parent, target, site + delta + 3):
        return None
    try:
        actual = bytes(active.loader.memory.load(site - 3, 6))
        original = bytes(cast(Any, parent).loader.memory.load(site + delta - 3, 6))
    except (AttributeError, KeyError):
        return None
    if actual != original or len(actual) != 6 or actual[:3] != b"\xb8" + allocation.to_bytes(2, "little"):
        return None
    return parent, replace(summary, callsite_addr=site + delta, return_addr=site + delta + 3)


def _probe_body_site_8616(
    project: object, summary: CallsiteSummary8616, allocation: int,
) -> tuple[object, CallsiteSummary8616] | None:
    """Choose a physically bound helper with no return through the failure path."""
    active = cast(Any, project)
    try:
        original = active._inertia_original_project
    except AttributeError:
        original = None
    if original is None or summary.target_addr is None or active.loader.find_object_containing(summary.target_addr) is not None:
        return _bound_probe_site_8616(project, summary, allocation, project, 0)
    try:
        delta = active._inertia_original_linear_delta
    except AttributeError:
        return None
    return _bound_probe_site_8616(project, summary, allocation, original, delta)


def _stack_probe_contract_coordinates_8616(
    project: object, summary: CallsiteSummary8616, allocation: cython.longlong,
    instruction: IRInstr | None, block: IRBlock | None, return_frame: ReturnSegmentFrame8616 | None,
    retained: CalleeStackCallResult8616 | None, recheck_retained: cython.bint,
) -> IRCallStackCoordinates8616 | None:
    """Prove the near stack-probe trampoline coordinates from live bytes.

    The byte-pattern owner publishes the whole-callee transfer (popped return
    address minus the measured allocation), so the coordinate decomposition is
    the same near-frame census with the purge set to the allocation and no
    separately decoded caller cleanup. A retained proof re-enters this
    discharge by its identity quad, keeping ``source.matches`` re-authentication
    exact; anything else falls back to the generic (refusing) chain.
    """
    known = 5
    site = _probe_body_site_8616(project, summary, allocation)
    if site is None:
        return None
    body_project, physical = site
    if recheck_retained:
        if retained is None or retained.project is not project:
            return None
        if (retained.callsite_addr, retained.return_addr, retained.target_addr,
                retained.frame_kind) != (
                summary.callsite_addr, summary.return_addr, summary.target_addr,
                CallsiteMachineFrameKind8616.NEAR):
            return None
        if (
            retained.body is None or retained.body.coverage.boundary.project is not body_project
            or retained.observed_return_sp_delta != 2 - allocation
        ):
            return None
        proof = retained
    else:
        proof = stack_probe_trampoline_proof_8616(body_project, physical, allocation)
        if proof is None:
            return None
        if body_project is not project:
            from dataclasses import replace

            # The transfer belongs to the local CALL. Only the helper body
            # belongs to the original image. Reauthenticate both on reuse.
            proof = replace(
                proof, project=project, callsite_addr=summary.callsite_addr,
                return_addr=summary.return_addr,
            )
    return IRCallStackCoordinates8616(
        callsite_addr=summary.callsite_addr,
        target_addr=summary.target_addr,
        return_addr=summary.return_addr,
        return_frame_bytes=2,
        callee_purged_bytes=allocation,
        caller_cleanup_bytes=None,
        caller_cleanup_instruction_addr=None,
        additional_return_bytes=0,
        net_sp_delta=-allocation,
        argument_top=None,
        callee_sp_proof=proof,
        source=CallStackCoordinateSource8616(project, summary, instruction, block, return_frame),
        refusals=(),
        raw_fact_count=CALL_STACK_COORDINATE_SLOTS_8616,
        normalized_fact_count=CALL_STACK_COORDINATE_SLOTS_8616,
        classified_fact_count=known,
        materialized_count=known,
        failure_count=CALL_STACK_COORDINATE_SLOTS_8616 - known,
    )


def _admitted_body_sp_proof_8616(
    project: object, summary: CallsiteSummary8616,
    frame_kind: CallsiteMachineFrameKind8616 | None, target_bound: cython.bint,
    retained: object,
    recheck_retained: cython.bint,
) -> CalleeStackCallResult8616 | None:
    """Produce body evidence once; rechecks consume only the retained scope."""
    if project is None or not target_bound:
        return None
    if recheck_retained:
        if retained is None or retained.project is not project:
            return None
        if (retained.callsite_addr, retained.return_addr, retained.target_addr, retained.frame_kind) != (
            summary.callsite_addr, summary.return_addr, summary.target_addr, frame_kind,
        ):
            return None
        return retained
    return prove_direct_callee_stack_effect_8616(
        project, summary.callsite_addr, summary.return_addr, summary.target_addr, frame_kind,
    )


def _bind_call_heads_8616(
    project: object, instruction: IRInstr | None, block: IRBlock | None,
    summary: CallsiteSummary8616, frame_kind: CallsiteMachineFrameKind8616 | None,
    refusals: list[CallStackCoordinateRefusal8616],
) -> tuple[object, bool, bool, CallsiteMachineFrameKind8616 | None]:
    """Bind the caller's fetched head, physical frame and optional callee independently."""
    heads = None
    call_bound = False
    target_bound = False
    admitted_ir = bool(
        instruction is not None and block is not None
        and instruction.op == "CALL"
        and any(row is instruction for row in iter(block.instrs))
    )
    if project is not None and instruction is not None and block is not None and admitted_ir:
        heads = _caller_block_heads_8616(project, block)
        if heads is None:
            refusals.append(CallStackCoordinateRefusal8616.CALL_HEAD_DECODE_REFUSED)
        else:
            call_head = _admitted_call_head_8616(heads, instruction, summary, refusals)
            call_bound = call_head is not None
            if call_bound and summary.target_addr is None:
                frame_kind = _indirect_word_frame_8616(call_head) or frame_kind
            if call_bound:
                target_bound = _bound_target_8616(
                    project, heads, instruction, block, summary, refusals,
                )
    elif project is not None:
        refusals.append(CallStackCoordinateRefusal8616.CALL_IDENTITY_UNPROVEN)

    return heads, call_bound, target_bound, frame_kind


def prove_call_stack_coordinates_8616(
    project: object,
    summary: CallsiteSummary8616,
    *,
    instruction: IRInstr | None = None,
    block: IRBlock | None = None,
    return_frame: ReturnSegmentFrame8616 | None = None,
    _retained_body_sp_proof: CalleeStackCallResult8616 | None = None,
    _recheck_retained_body: cython.bint = False,
) -> IRCallStackCoordinates8616:
    """Prove independently evidenced SP coordinates for one exact CALL.

    Every field derives from its own evidence owner: the callee purge from
    the closed terminal census at the admitted call target, the caller
    cleanup from the decoded head at the authenticated return address, the
    return-frame width from the callsite machine frame kind, and the
    argument top from the caller block's real head inventory. Without the
    actual CALL instruction and its block, hint fields are not re-certified.
    """
    additional_return: object
    callee_return_delta: object
    callee_sp_proof: object
    frame_kind: object
    heads: object
    return_frame_bytes: object
    refusals: list[CallStackCoordinateRefusal8616] = []

    frame_kind = callsite_machine_frame_kind_8616(summary)

    allocation = summary.stack_probe_allocation_size
    if allocation is None and summary.stack_probe_helper:
        allocation = _measured_probe_allocation_8616(summary, instruction, block)
    pattern_verified = True
    if summary.stack_probe_helper and project is not None:
        from .compiler_helpers import (
            identify_x86_16_compiler_helper_at_8616,
            is_x86_16_stack_probe_evidence_kind_8616,
        )

        helper_evidence = identify_x86_16_compiler_helper_at_8616(project, summary.target_addr)
        pattern_verified = (
            helper_evidence is not None
            and is_x86_16_stack_probe_evidence_kind_8616(helper_evidence.kind)
        )
    if (
        summary.stack_probe_helper
        and pattern_verified
        and isinstance(allocation, int) and not isinstance(allocation, bool)
        and 0 <= allocation < 0x8000
    ):
        # The registered near stack-probe trampoline (pop cx; sp -= ax; jmp cx)
        # has no RET for the terminal census and a register-parametric SP
        # write, so the generic body solver must refuse it; its byte pattern
        # plus the caller-measured constant AX prove the whole per-site
        # contract instead. Retained-proof rechecks re-enter this same
        # discharge so the coordinate source stays re-authenticating.
        contract = _stack_probe_contract_coordinates_8616(
            project, summary, allocation, instruction, block, return_frame,
            _retained_body_sp_proof, _recheck_retained_body,
        )
        if contract is not None:
            return contract

    heads, call_bound, target_bound, frame_kind = _bind_call_heads_8616(
        project, instruction, block, summary, frame_kind, refusals,
    )

    # The frame width is published only once the call is admitted; a bare
    # summary kind spelling is not physical return-frame proof.
    return_frame_bytes = None
    if frame_kind is None:
        refusals.append(CallStackCoordinateRefusal8616.CALL_FRAME_KIND_UNKNOWN)
    elif call_bound:
        return_frame_bytes = frame_kind.return_frame_width

    caller_cleanup_bytes, caller_cleanup_addr = _caller_cleanup_8616(
        project, summary, call_bound, refusals,
    )

    if project is None:
        refusals.append(
            CallStackCoordinateRefusal8616.CALLEE_TERMINAL_EVIDENCE_UNAVAILABLE
        )
    terminal = (
        terminal_stack_cleanup_at_address_8616(project, summary.target_addr)
        if target_bound and project is not None and summary.target_addr is not None
        else None
    )
    callee_purged, additional_return = _callee_purge_and_frame_extra_8616(
        terminal, frame_kind, return_frame, summary, refusals,
    )

    callee_sp_proof = _admitted_body_sp_proof_8616(
        project, summary, frame_kind, target_bound,
        _retained_body_sp_proof, _recheck_retained_body,
    )
    callee_return_delta = None if callee_sp_proof is None else callee_sp_proof.return_sp_delta
    if callee_return_delta is None:
        refusals.append(CallStackCoordinateRefusal8616.CALLEE_STACK_EFFECT_UNPROVEN)
    net_sp_delta: int | None = None
    if callee_return_delta is not None and return_frame_bytes is not None and additional_return is not None:
        net_sp_delta = _signed_word_delta_8616(callee_return_delta - return_frame_bytes)

    argument_top = _argument_top_8616(heads, summary, refusals)

    slots = (
        return_frame_bytes,
        callee_purged,
        caller_cleanup_bytes,
        additional_return,
        net_sp_delta,
        argument_top,
        callee_return_delta,
    )
    materialized = sum(slot is not None for slot in iter(slots))
    return IRCallStackCoordinates8616(
        callsite_addr=summary.callsite_addr,
        target_addr=summary.target_addr,
        return_addr=summary.return_addr,
        return_frame_bytes=return_frame_bytes,
        callee_purged_bytes=callee_purged,
        caller_cleanup_bytes=caller_cleanup_bytes,
        caller_cleanup_instruction_addr=caller_cleanup_addr,
        additional_return_bytes=additional_return,
        net_sp_delta=net_sp_delta,
        argument_top=argument_top,
        callee_sp_proof=callee_sp_proof,
        source=CallStackCoordinateSource8616(project, summary, instruction, block, return_frame),
        refusals=tuple(dict.fromkeys(refusals)),
        raw_fact_count=CALL_STACK_COORDINATE_SLOTS_8616,
        normalized_fact_count=CALL_STACK_COORDINATE_SLOTS_8616,
        classified_fact_count=materialized,
        materialized_count=materialized,
        failure_count=CALL_STACK_COORDINATE_SLOTS_8616 - materialized,
    )
