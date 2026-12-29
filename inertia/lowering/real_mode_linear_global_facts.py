# cython: language_level=3, infer_types=True
"""Capstone facts of direct global update instructions.

Layer: Types/Lowering.
Responsibility: decode candidate instructions, immediate and arithmetic global update facts, the direct
stack write inventory and indexed stack operand sources.
One compilation unit of the former ``real_mode_linear`` monolith; the facade
``inertia.lowering.real_mode_linear`` re-exports every name.
Consumes alias, widening, and typed facts by translating proven segment:offset
carriers into stack/global lowering inputs.
Do not recover semantics from COD, source, assembly, or rendered C text.
Dynamic boundary: attribute access in this legacy module is limited to angr
structured-C and codegen compatibility objects; avoidable owned-contract
getattr/setattr is cleanup debt and must be removed when touching nearby code.
"""

from __future__ import annotations

import builtins
import contextlib
import operator
import os
from types import SimpleNamespace

import cython
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86_const import (
    X86_GRP_CALL,
    X86_GRP_INT,
    X86_GRP_IRET,
    X86_GRP_JUMP,
    X86_GRP_PRIVILEGE,
    X86_GRP_RET,
    X86_INS_ADD,
    X86_INS_CMPSB,
    X86_INS_CMPSD,
    X86_INS_CMPSQ,
    X86_INS_CMPSW,
    X86_INS_DEC,
    X86_INS_ENTER,
    X86_INS_INC,
    X86_INS_INSB,
    X86_INS_INSD,
    X86_INS_INSW,
    X86_INS_LEAVE,
    X86_INS_LODSB,
    X86_INS_LODSD,
    X86_INS_LODSQ,
    X86_INS_LODSW,
    X86_INS_MOV,
    X86_INS_MOVSB,
    X86_INS_MOVSD,
    X86_INS_MOVSQ,
    X86_INS_MOVSW,
    X86_INS_OUTSB,
    X86_INS_OUTSD,
    X86_INS_OUTSW,
    X86_INS_POP,
    X86_INS_POPAL,
    X86_INS_POPAW,
    X86_INS_POPF,
    X86_INS_POPFD,
    X86_INS_PUSH,
    X86_INS_PUSHAL,
    X86_INS_PUSHAW,
    X86_INS_PUSHF,
    X86_INS_PUSHFD,
    X86_INS_SCASB,
    X86_INS_SCASD,
    X86_INS_SCASQ,
    X86_INS_SCASW,
    X86_INS_STOSB,
    X86_INS_STOSD,
    X86_INS_STOSQ,
    X86_INS_STOSW,
    X86_INS_SUB,
    X86_INS_XLATB,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DS,
    X86_REG_DX,
    X86_REG_ES,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_SP,
    X86_REG_SS,
)

from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectGlobalUpdateFact8616,
    DirectStackUpdateFact8616,
    DirectStackUpdateOp8616,
    DirectStackUpdateSourceKind8616,
    DirectStackWriteInventory8616,
    DirectStackWriteSite8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    _linear_block_covered_8616,
    log,
)
from .stack_lowering_from_facts import _canonical_stack_offset_8616


@cython.ccall
def _append_linear_block_8616(
    blocks: tuple[StructuredAstValue, ...],
    project: StructuredAstValue,
    function: StructuredAstValue,
) -> tuple[StructuredAstValue, ...]:
    """Append the fallback linear block unless an existing block covers it."""
    linear_addr: object
    linear_size: object
    linear = _linear_capstone_function_block_8616(project, function)
    if not linear:
        return blocks
    linear_addr = getattr(linear[0], "addr", None)
    linear_size = getattr(linear[0], "size", None)
    linear_insns = _boundary_tuple_8616(getattr(getattr(linear[0], "capstone", None), "insns", ()) or ())
    if _linear_block_covered_8616(blocks, linear_addr, linear_size, linear_insns):
        return blocks
    return blocks + linear


@cython.ccall
def _direct_global_update_blocks_8616(
    project: StructuredAstValue, function: StructuredAstValue
) -> tuple[StructuredAstValue, ...]:
    """Return candidate blocks for direct stack/global instruction facts."""
    block_addr: object
    local_blocks = _boundary_tuple_8616((getattr(function, "_local_blocks", {}) or {}).values())
    if local_blocks:
        return _append_linear_block_8616(local_blocks, project, function)
    blocks = _boundary_tuple_8616(getattr(function, "blocks", ()) or ())
    if blocks:
        return _append_linear_block_8616(blocks, project, function)
    block_addrs = _boundary_tuple_8616(sorted(getattr(function, "block_addrs_set", ()) or ()))
    if project is None:
        return ()
    if not block_addrs:
        return _linear_capstone_function_block_8616(project, function)
    decoded = []
    for block_addr in block_addrs:
        try:
            decoded.append(project.factory.block(block_addr, opt_level=0))
        except Exception:
            continue
    if decoded:
        return _append_linear_block_8616(tuple(decoded), project, function)
    return _linear_capstone_function_block_8616(project, function)


@cython.ccall
def _capstone_candidate_code_8616(
    candidate_project: StructuredAstValue,
    load_addr: cython.longlong,
    size: cython.longlong,
    addr: cython.longlong,
    disasm_addr: cython.longlong,
    original_project: StructuredAstValue,
) -> bytes | None:
    """Load the candidate byte window, returning None on any boundary miss."""
    loader: object
    memory: object
    loader = getattr(candidate_project, "loader", None)
    memory = getattr(loader, "memory", None)
    debug = bool(os.environ.get("INERTIA_DEBUG_STACK_NOISE"))
    if memory is None:
        if debug:
            log.warning(
                "[linear-capstone] skip no-memory function=%#x load=%#x disasm=%#x original=%s",
                addr,
                load_addr,
                disasm_addr,
                candidate_project is original_project,
            )
        return None
    try:
        code = bytes(memory.load(load_addr, size))
    except Exception as exc:
        if debug:
            log.warning(
                "[linear-capstone] load-failed function=%#x load=%#x disasm=%#x original=%s error=%s",
                addr,
                load_addr,
                disasm_addr,
                candidate_project is original_project,
                exc.__class__.__name__,
            )
        return None
    if not code:
        if debug:
            log.warning(
                "[linear-capstone] empty-bytes function=%#x load=%#x disasm=%#x original=%s",
                addr,
                load_addr,
                disasm_addr,
                candidate_project is original_project,
            )
        return None
    return code


def _capstone_candidate_insns_8616(
    candidate_project: StructuredAstValue,
    code: bytes,
    load_addr: cython.longlong,
    disasm_addr: cython.longlong,
    addr: cython.longlong,
    original_project: StructuredAstValue,
) -> tuple[StructuredAstValue, ...] | None:
    """Disassemble the candidate window, returning None on any boundary miss."""
    capstone: object
    capstone = getattr(getattr(candidate_project, "arch", None), "capstone", None)
    if capstone is None:
        return None
    debug = bool(os.environ.get("INERTIA_DEBUG_STACK_NOISE"))
    with contextlib.suppress(Exception):
        capstone.detail = True
    try:
        insns = tuple(capstone.disasm(code, disasm_addr))
    except Exception as exc:
        if debug:
            log.warning(
                "[linear-capstone] disasm-failed function=%#x load=%#x disasm=%#x original=%s error=%s",
                addr,
                load_addr,
                disasm_addr,
                candidate_project is original_project,
                exc.__class__.__name__,
            )
        return None
    if not insns:
        if debug:
            log.warning(
                "[linear-capstone] no-insns function=%#x load=%#x disasm=%#x original=%s bytes=%d",
                addr,
                load_addr,
                disasm_addr,
                candidate_project is original_project,
                len(code),
            )
        return None
    if debug:
        preview = _boundary_tuple_8616(
            (
                getattr(insn, "address", None),
                getattr(insn, "mnemonic", None),
                getattr(insn, "op_str", None),
            )
            for insn in iter(insns[:8])
        )
        log.warning(
            "[linear-capstone] decoded function=%#x load=%#x disasm=%#x original=%s bytes=%d insns=%d preview=%r",
            addr,
            load_addr,
            disasm_addr,
            candidate_project is original_project,
            len(code),
            len(insns),
            preview,
        )
    return insns


@cython.ccall
def _linear_capstone_function_block_8616(
    project: StructuredAstValue, function: StructuredAstValue
) -> tuple[StructuredAstValue, ...]:
    """Return a lightweight full-function Capstone block when CFG blocks are absent.

    Direct stack move/update evidence is instruction-local. If CFG block
    metadata is unavailable for a recovered function, decode the function byte
    window directly instead of silently producing no evidence.
    """
    addr: object
    code: object
    delta: object
    insns: object
    original_project: object
    size: object
    candidate_project: object
    disasm_addr: object
    load_addr: object
    if project is None or function is None:
        return ()
    addr = getattr(function, "addr", None)
    if not isinstance(addr, int):
        return ()
    size = getattr(function, "size", None)
    if not isinstance(size, int) or size <= 0:
        size = 0x300
    size = max(1, min(int(size), 0x600))
    candidates: list[tuple[StructuredAstValue, cython.longlong, cython.longlong]] = [(project, addr, addr)]
    delta = getattr(project, "_inertia_original_linear_delta", None)
    original_project = getattr(project, "_inertia_original_project", None)
    if original_project is not None and isinstance(delta, int) and delta:
        candidates.append((original_project, addr + delta, addr))

    seen: set[tuple[cython.longlong, cython.longlong, cython.longlong]] = set()
    for candidate_project, load_addr, disasm_addr in candidates:
        key = (id(candidate_project), int(load_addr), int(disasm_addr))
        if key in seen:
            continue
        seen.add(key)
        code = _capstone_candidate_code_8616(
            candidate_project, load_addr, size, addr, disasm_addr, original_project
        )
        if code is None:
            continue
        insns = _capstone_candidate_insns_8616(
            candidate_project, code, load_addr, disasm_addr, addr, original_project
        )
        if insns is None:
            continue
        return (SimpleNamespace(addr=disasm_addr, size=size, capstone=SimpleNamespace(insns=insns)),)
    return ()


@cython.ccall
def _capstone_insns_for_direct_global_update_8616(
    project: AngrProjectValue, block: StructuredAstValue
) -> tuple[StructuredAstValue, ...]:
    block_addr: object
    block_bytes: object
    block_size: object
    cached: object
    capstone: object
    cached = getattr(block, "_inertia_capstone_insns_8616", None)
    if isinstance(cached, tuple):
        return cached
    capstone = getattr(block, "capstone", None)
    insns = _boundary_tuple_8616(getattr(capstone, "insns", ()) or ())
    if insns or project is None:
        with contextlib.suppress(Exception):
            block._inertia_capstone_insns_8616 = insns
        return insns
    block_addr = getattr(block, "addr", None)
    if not isinstance(block_addr, int):
        return ()
    block_size = getattr(block, "size", None)
    if not isinstance(block_size, int) or block_size <= 0:
        block_bytes = getattr(block, "bytes", None)
        block_size = len(block_bytes) if isinstance(block_bytes, (bytes, bytearray)) else None
    with contextlib.suppress(Exception):
        if isinstance(block_size, int) and block_size > 0:
            decoded = project.factory.block(block_addr, size=block_size, opt_level=0)
        else:
            decoded = project.factory.block(block_addr, opt_level=0)
        insns = _boundary_tuple_8616(getattr(getattr(decoded, "capstone", None), "insns", ()) or ())
        with contextlib.suppress(Exception):
            block._inertia_capstone_insns_8616 = insns
        return insns
    return ()


def _dedup_sorted_capstone_insns_by_addr_8616(wrappers: StructuredAstValue) -> tuple[StructuredAstValue, ...]:
    """Return a deterministic instruction stream from overlapping evidence blocks."""
    ins_addr: object
    insn: object
    wrapper: object
    ordered = sorted(
        wrappers,
        key=lambda wrapper: int(getattr(getattr(wrapper, "insn", wrapper), "address", 0) or 0),
    )
    deduped: list[StructuredAstValue] = []
    seen_addrs: set[cython.longlong] = set()
    for wrapper in ordered:
        insn = getattr(wrapper, "insn", wrapper)
        ins_addr = getattr(insn, "address", None)
        if isinstance(ins_addr, int):
            if int(ins_addr) in seen_addrs:
                continue
            seen_addrs.add(int(ins_addr))
        deduped.append(wrapper)
    return tuple(deduped)


@cython.ccall
def _global_update_insn_delta_8616(
    insn: StructuredAstValue,
) -> tuple[StructuredAstValue, int] | None:
    """Decode INC/DEC/ADD/SUB update targets into (operand, signed delta)."""
    insn_id: object
    width: object
    insn_id = getattr(insn, "id", None)
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if insn_id in {X86_INS_INC, X86_INS_DEC}:
        if len(operands) != 1:
            return None
        return operands[0], 1 if operator.eq(insn_id, X86_INS_INC) else -1
    if insn_id in {X86_INS_ADD, X86_INS_SUB}:
        if len(operands) != 2 or operator.ne(getattr(operands[1], "type", None), X86_OP_IMM):
            return None
        operand = operands[0]
        width = getattr(operand, "size", None)
        imm = int(getattr(operands[1], "imm", 0) or 0)
        if width == 1:
            imm &= 0xFF
            if imm & 0x80:
                imm -= 0x100
        else:
            imm &= 0xFFFF
            if imm & 0x8000:
                imm -= 0x10000
        return operand, imm if operator.eq(insn_id, X86_INS_ADD) else -imm
    return None


@cython.ccall
def _global_update_mem_target_8616(
    operand: StructuredAstValue, insn: StructuredAstValue
) -> tuple[int, int, int] | None:
    """Validate a bare-displacement memory target and return (disp, width, addr)."""
    base: object
    displacement: object
    index: object
    ins_addr: object
    mem: object
    width: object
    width = getattr(operand, "size", None)
    if operator.ne(getattr(operand, "type", None), X86_OP_MEM) or width not in {1, 2}:
        return None
    mem = getattr(operand, "mem", None)
    if mem is None:
        return None
    base = getattr(mem, "base", X86_REG_INVALID)
    index = getattr(mem, "index", X86_REG_INVALID)
    if base not in {0, X86_REG_INVALID} or index not in {0, X86_REG_INVALID}:
        return None
    displacement = getattr(mem, "disp", None)
    ins_addr = getattr(insn, "address", None)
    if not isinstance(displacement, int) or not isinstance(ins_addr, int):
        return None
    return displacement, int(width), ins_addr


@cython.ccall
def _direct_global_update_instruction_facts_8616(
    project: AngrProjectValue, function: StructuredAstValue
) -> tuple[DirectGlobalUpdateFact8616, ...]:
    cached: object
    decoded: object
    insn: object
    mem_target: object
    block: object
    wrapper: object
    cached = getattr(function, "_inertia_direct_global_update_instruction_facts_8616", None)
    if isinstance(cached, tuple):
        return cached
    facts: list[DirectGlobalUpdateFact8616] = []
    for block in _direct_global_update_blocks_8616(project, function):
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = getattr(wrapper, "insn", wrapper)
            decoded = _global_update_insn_delta_8616(insn)
            if decoded is None:
                continue
            operand, delta = decoded
            mem_target = _global_update_mem_target_8616(operand, insn)
            if mem_target is None:
                continue
            displacement, width, ins_addr = mem_target
            facts.append(
                DirectGlobalUpdateFact8616(
                    displacement & 0xFFFF,
                    int(width),
                    int(delta),
                    ins_addr,
                )
            )
    result = tuple(dict.fromkeys(facts))
    with contextlib.suppress(Exception):
        function._inertia_direct_global_update_instruction_facts_8616 = result
    return result


@cython.ccall
def _incdec_stack_update_fact_8616(
    insn: StructuredAstValue, operands: StructuredAstValue
) -> DirectStackUpdateFact8616 | None:
    """Recover a direct stack INC/DEC update."""
    ins_addr: object
    insn_id: object
    slot: object
    insn_id = getattr(insn, "id", None)
    if insn_id not in {X86_INS_INC, X86_INS_DEC}:
        return None
    if len(operands) != 1:
        return None
    slot = _stack_mem_operand_offset_width_8616(operands[0])
    if slot is None:
        return None
    offset, width = slot
    ins_addr = getattr(insn, "address", None)
    if not isinstance(ins_addr, int):
        return None
    return DirectStackUpdateFact8616(offset, int(width), 1 if operator.eq(insn_id, X86_INS_INC) else -1, ins_addr)


@cython.ccall
def _arith_immediate_update_fact_8616(
    source: StructuredAstValue,
    offset: StructuredAstValue,
    width: StructuredAstValue,
    sign: cython.longlong,
    ins_addr: cython.longlong,
    operation: StructuredAstValue,
) -> DirectStackUpdateFact8616 | None:
    """Recover an immediate-operand stack arithmetic update."""
    value: object
    value = getattr(source, "imm", None)
    if not isinstance(value, int):
        return None
    if operation in {
        DirectStackUpdateOp8616.SHIFT_LEFT,
        DirectStackUpdateOp8616.SHIFT_RIGHT,
    }:
        value = int(value) & 0x1F
        if value == 0:
            return None
    return DirectStackUpdateFact8616(
        offset,
        int(width),
        sign * abs(int(value)),
        ins_addr,
        DirectStackUpdateSourceKind8616.IMMEDIATE,
        abs(int(value)),
        None,
        operation,
    )


def _filter_direct_stack_update_facts_for_active_function_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
    facts: tuple[DirectStackUpdateFact8616, ...],
) -> tuple[DirectStackUpdateFact8616, ...]:
    """Filter broad-slice stack update facts to the active focused function."""
    active_addr: object
    function_addr: object
    original_delta: object
    # Dynamic project boundary: direct PROC fallback can decompile a broad
    # synthetic slice while accepting one focused function from that slice.
    active_addr = getattr(project, "_inertia_tv_active_function_addr", None)
    function_addr = getattr(function, "addr", None)
    if not isinstance(active_addr, int) or not isinstance(function_addr, int) or operator.eq(function_addr, active_addr):
        return facts
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(original_delta, int) and operator.eq(function_addr + original_delta, active_addr):
        return facts
    if function_addr > active_addr:
        return facts
    return tuple(fact for fact in iter(facts) if fact.ins_addr >= active_addr)


@cython.ccall
def _stack_mem_operand_offset_width_8616(operand: StructuredAstValue) -> tuple[int, int] | None:
    base: object
    index: object
    mem: object
    width: object
    width = getattr(operand, "size", None)
    if operator.ne(getattr(operand, "type", None), X86_OP_MEM) or width not in {1, 2}:
        return None
    mem = getattr(operand, "mem", None)
    if mem is None:
        return None
    base = getattr(mem, "base", X86_REG_INVALID)
    index = getattr(mem, "index", X86_REG_INVALID)
    if operator.ne(base, X86_REG_BP) or index not in {0, X86_REG_INVALID}:
        return None
    offset = _canonical_stack_offset_8616(getattr(mem, "disp", None))
    if not isinstance(offset, int):
        return None
    return offset, int(width)


def _direct_stack_write_inventory_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
) -> DirectStackWriteInventory8616:
    """Inventory exact decoded instructions, their explicit BP writes and their classes.

    The instruction classes come from Capstone's typed metadata, never from the
    rendered mnemonic: an instruction transfers control through its groups, and
    the stack and string forms reach memory without a BP-relative operand.
    """
    access: object
    ins_addr: object
    insn: object
    slot: object
    operand: object
    wrapper: object
    wrappers = _dedup_sorted_capstone_insns_by_addr_8616(
        wrapper
        for block in builtins.iter(_direct_global_update_blocks_8616(project, function))
        for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
    )
    decoded_instruction_addrs: set[cython.longlong] = set()
    write_sites: list[DirectStackWriteSite8616] = []
    unknown_write_sites: list[DirectStackWriteSite8616] = []
    read_sites: list[DirectStackWriteSite8616] = []
    barrier_addrs: set[cython.longlong] = set()
    target_addrs: set[cython.longlong] = set()
    unresolved_branch_addrs: set[cython.longlong] = set()
    classes_complete = True
    classified = 0
    for wrapper in wrappers:
        insn = getattr(wrapper, "insn", wrapper)
        ins_addr = getattr(insn, "address", None)
        if not isinstance(ins_addr, int):
            continue
        decoded_instruction_addrs.add(ins_addr)
        if not _classify_decoded_instruction_8616(insn, ins_addr, barrier_addrs, target_addrs, unresolved_branch_addrs):
            classes_complete = False
        operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
        for operand in operands:
            slot = _stack_mem_operand_offset_width_8616(operand)
            if slot is None:
                continue
            classified += 1
            dst_offset, width = slot
            site = DirectStackWriteSite8616(dst_offset, width, ins_addr)
            access = getattr(operand, "access", 0)
            if isinstance(access, int) and access & CS_AC_WRITE:
                write_sites.append(site)
            else:
                unknown_write_sites.append(site)
                if isinstance(access, int) and access & CS_AC_READ:
                    read_sites.append(site)
    normalized_write_sites = tuple(
        sorted(
            set(write_sites),
            key=lambda site: (site.ins_addr, site.dst_offset, site.width),
        )
    )
    normalized_unknown_sites = tuple(
        sorted(
            set(unknown_write_sites),
            key=lambda site: (site.ins_addr, site.dst_offset, site.width),
        )
    )
    return DirectStackWriteInventory8616(
        decoded_instruction_addrs=frozenset(decoded_instruction_addrs),
        write_sites=normalized_write_sites,
        unknown_write_sites=normalized_unknown_sites,
        raw_fact_count=len(wrappers),
        normalized_fact_count=len(decoded_instruction_addrs),
        classified_fact_count=classified,
        materialized_count=len(normalized_write_sites),
        failure_count=len(normalized_unknown_sites),
        instruction_classes_complete=classes_complete,
        read_sites=tuple(sorted(set(read_sites), key=lambda site: (site.ins_addr, site.dst_offset, site.width))),
        execution_barrier_addrs=frozenset(barrier_addrs),
        branch_target_addrs=frozenset(target_addrs),
        unresolved_branch_addrs=frozenset(unresolved_branch_addrs),
    )


#: Capstone groups whose instruction transfers control before the next decoded instruction.
_CONTROL_TRANSFER_GROUPS_8616: frozenset[int] = frozenset(
    {
        X86_GRP_CALL,
        X86_GRP_INT,
        X86_GRP_IRET,
        X86_GRP_JUMP,
        X86_GRP_PRIVILEGE,
        X86_GRP_RET,
    }
)
#: Capstone instruction ids whose memory access has no explicit BP-relative operand:
#: the stack pushes and pops and the string forms that write through SP, SI or DI.
_IMPLICIT_MEMORY_INSTRUCTIONS_8616: frozenset[int] = frozenset(
    {
        X86_INS_PUSH,
        X86_INS_PUSHAL,
        X86_INS_PUSHAW,
        X86_INS_PUSHF,
        X86_INS_PUSHFD,
        X86_INS_POP,
        X86_INS_POPAL,
        X86_INS_POPAW,
        X86_INS_POPF,
        X86_INS_POPFD,
        X86_INS_ENTER,
        X86_INS_LEAVE,
        X86_INS_MOVSB,
        X86_INS_MOVSW,
        X86_INS_MOVSD,
        X86_INS_MOVSQ,
        X86_INS_STOSB,
        X86_INS_STOSW,
        X86_INS_STOSD,
        X86_INS_STOSQ,
        X86_INS_LODSB,
        X86_INS_LODSW,
        X86_INS_LODSD,
        X86_INS_LODSQ,
        X86_INS_SCASB,
        X86_INS_SCASW,
        X86_INS_SCASD,
        X86_INS_SCASQ,
        X86_INS_CMPSB,
        X86_INS_CMPSW,
        X86_INS_CMPSD,
        X86_INS_CMPSQ,
        X86_INS_INSB,
        X86_INS_INSW,
        X86_INS_INSD,
        X86_INS_OUTSB,
        X86_INS_OUTSW,
        X86_INS_OUTSD,
        X86_INS_XLATB,
    }
)
#: Sentinel for a branch whose decoded operands state no direct target.
_UNRESOLVED_BRANCH_8616: object = object()


@cython.ccall
def _classify_decoded_instruction_8616(
    insn: StructuredAstValue,
    ins_addr: cython.longlong,
    barrier_addrs: set,
    target_addrs: set,
    unresolved_branch_addrs: set,
) -> cython.bint:
    """Classify one decoded instruction into the inventory's sets.

    Return whether the instruction exposed the typed metadata the classes are
    derived from; an instruction without it leaves every set unchanged.
    """
    # Dynamic Capstone boundary: group, id and operand metadata of a decoded third-party instruction.
    if getattr(insn, "groups", None) is None or getattr(insn, "id", None) is None:
        return False
    if _instruction_is_execution_barrier_8616(insn):
        barrier_addrs.add(ins_addr)
    target = _direct_branch_target_8616(insn)
    if target is _UNRESOLVED_BRANCH_8616:
        unresolved_branch_addrs.add(ins_addr)
    elif isinstance(target, int):
        target_addrs.add(target)
    return True


@cython.ccall
def _instruction_is_execution_barrier_8616(insn: StructuredAstValue) -> cython.bint:
    """Return whether an instruction transfers control or reaches memory without a BP operand."""
    # Dynamic Capstone boundary: group and id metadata of a decoded third-party instruction.
    for group in getattr(insn, "groups", ()) or ():
        if group in _CONTROL_TRANSFER_GROUPS_8616:
            return True
    return getattr(insn, "id", None) in _IMPLICIT_MEMORY_INSTRUCTIONS_8616


@cython.ccall
def _direct_branch_target_8616(insn: StructuredAstValue) -> object:
    """Return a branch's direct target, ``_UNRESOLVED_BRANCH_8616`` when it states none, else ``None``."""
    # Dynamic Capstone boundary: group and operand metadata of a decoded third-party instruction.
    groups = getattr(insn, "groups", ()) or ()
    if X86_GRP_JUMP not in groups and X86_GRP_CALL not in groups:
        return None
    for operand in getattr(insn, "operands", ()) or ():
        if getattr(operand, "type", None) == X86_OP_IMM:
            target = getattr(operand, "imm", None)
            return target if isinstance(target, int) else _UNRESOLVED_BRANCH_8616
    return _UNRESOLVED_BRANCH_8616


@cython.ccall
def _indexed_stack_mem_operand_8616(
    operand: StructuredAstValue,
) -> tuple[int, int, int, int] | None:
    """Return an exact BP+index stack destination from a Capstone operand."""
    index: object
    mem: object
    width: object
    width = getattr(operand, "size", None)
    if operator.ne(getattr(operand, "type", None), X86_OP_MEM) or width not in {1, 2}:
        return None
    mem = getattr(operand, "mem", None)
    if mem is None or operator.ne(getattr(mem, "base", X86_REG_INVALID), X86_REG_BP):
        return None
    index = getattr(mem, "index", X86_REG_INVALID)
    scale = int(getattr(mem, "scale", 1) or 1)
    if not isinstance(index, int) or index in {0, X86_REG_INVALID} or scale != 1:
        return None
    offset = _canonical_stack_offset_8616(getattr(mem, "disp", None))
    if not isinstance(offset, int):
        return None
    return offset, int(width), index, scale


@cython.ccall
def _index_mem_source_kind_8616(src: StructuredAstValue) -> tuple[str, int] | None:
    """Classify a MOV memory source as a BP-stack or bare-global load."""
    base: object
    mem: object
    if operator.ne(getattr(src, "type", None), X86_OP_MEM) or int(getattr(src, "size", 0) or 0) != 2:
        return None
    mem = getattr(src, "mem", None)
    if mem is None or getattr(mem, "index", X86_REG_INVALID) not in {0, X86_REG_INVALID}:
        return None
    displacement = _canonical_stack_offset_8616(getattr(mem, "disp", None))
    if not isinstance(displacement, int):
        return None
    base = getattr(mem, "base", X86_REG_INVALID)
    if operator.eq(base, X86_REG_BP):
        return "stack", displacement
    if base in {0, X86_REG_INVALID}:
        return "global", displacement & 0xFFFF
    return None


@cython.ccall
def _immediate_predecessor_index_source_8616(
    insns: tuple[StructuredAstValue, ...], index: cython.longlong, reg_id: cython.longlong
) -> tuple[str, int] | None:
    """Classify an index register from the immediately preceding MOV only."""
    previous: object
    value: object
    if index <= 0:
        return None
    previous = getattr(insns[index - 1], "insn", insns[index - 1])
    if operator.ne(getattr(previous, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(previous, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, src = operands
    if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(dst, "reg", None), reg_id):
        return None
    if operator.eq(getattr(src, "type", None), X86_OP_IMM):
        value = getattr(src, "imm", None)
        return ("immediate", int(value)) if isinstance(value, int) else None
    return _index_mem_source_kind_8616(src)


_DIRECT_STACK_MOVE_REGISTER_NAMES_8616 = {
    X86_REG_AL: "al",
    X86_REG_AX: "ax",
    X86_REG_BX: "bx",
    X86_REG_CX: "cx",
    X86_REG_DH: "dh",
    X86_REG_DL: "dl",
    X86_REG_DX: "dx",
    X86_REG_SI: "si",
    X86_REG_DI: "di",
    X86_REG_BP: "bp",
    X86_REG_SP: "sp",
    X86_REG_DS: "ds",
    X86_REG_ES: "es",
    X86_REG_SS: "ss",
}


@cython.ccall
def _direct_stack_move_register_name_8616(insn: StructuredAstValue, reg_id: int | None) -> str | None:
    if not isinstance(reg_id, int) or reg_id == X86_REG_INVALID:
        return None
    with contextlib.suppress(Exception):
        name = insn.reg_name(reg_id)
        if isinstance(name, str) and name:
            return name.lower()
    return _DIRECT_STACK_MOVE_REGISTER_NAMES_8616.get(int(reg_id))


@cython.ccall
def _direct_stack_move_segment_name_8616(insn: StructuredAstValue, reg_id: int | None) -> str | None:
    if not isinstance(reg_id, int) or reg_id in {0, X86_REG_INVALID}:
        return "ds"
    name = _direct_stack_move_register_name_8616(insn, reg_id)
    if name in {"ds", "es", "ss"}:
        return name
    return None
