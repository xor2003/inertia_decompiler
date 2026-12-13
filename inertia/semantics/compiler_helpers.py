# cython: language_level=3, infer_types=True
"""Layer: Recovery metadata.

Responsibility: identify and hook proven compiler helper patterns such as stack probes,
and prove what the registered near probe's failure path establishes about a return to its caller.
Forbidden: helper signature synthesis from COD/source names or rendered C.

Package ownership contract (canonical inertia/semantics package):
Layer: Semantics.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import weakref
from enum import Enum
from typing import NoReturn, Protocol, cast

import cython
from angr import SimProcedure
from capstone import (
    CS_ARCH_X86,
    CS_GRP_CALL,
    CS_GRP_IRET,
    CS_GRP_JUMP,
    CS_GRP_RET,
    CS_MODE_16,
    Cs,
    CsInsn,
)
from capstone.x86 import X86Op
from capstone.x86_const import (
    X86_INS_CALL,
    X86_INS_HLT,
    X86_INS_INT,
    X86_INS_INT1,
    X86_INS_INT3,
    X86_INS_INTO,
    X86_INS_JMP,
    X86_INS_MOV,
    X86_INS_SUB,
    X86_INS_XOR,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AH,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BH,
    X86_REG_BL,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CH,
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DS,
    X86_REG_DX,
    X86_REG_EAX,
    X86_REG_EBP,
    X86_REG_EBX,
    X86_REG_ECX,
    X86_REG_EDI,
    X86_REG_EDX,
    X86_REG_ESI,
    X86_REG_ESP,
    X86_REG_SI,
    X86_REG_SP,
    X86_REG_SS,
)

from .callee_name_normalization import normalize_callee_name_8616

__all__ = [
    "CompilerHelperEvidence8616",
    "CompilerHelperEvidenceKind8616",
    "StackProbeFailureProof8616",
    "StackProbeFailureRefusal8616",
    "X86_16MscStackProbeFarSimProcedure8616",
    "X86_16MscStackProbeSimProcedure8616",
    "hook_x86_16_compiler_helper_at_8616",
    "hook_x86_16_known_compiler_helpers_8616",
    "identify_x86_16_compiler_helper_at_8616",
    "is_x86_16_registered_stack_probe_target_8616",
    "is_x86_16_stack_probe_evidence_kind_8616",
    "is_x86_16_stack_probe_helper_at_8616",
    "is_x86_16_stack_probe_name_8616",
    "prove_stack_probe_failure_nonreturn_8616",
    "transfer_x86_16_compiler_helper_evidence_8616",
    "x86_16_compiler_helper_targets_8616",
]


class CompilerHelperEvidenceKind8616(Enum):
    """Binary evidence category for a recognized compiler helper."""

    STACK_PROBE = "stack_probe"
    STACK_PROBE_FAR = "stack_probe_far"
    SIGNED_LONG_DIVIDE = "signed_long_divide"


@dataclasses.dataclass(frozen=True, )
class CompilerHelperEvidence8616:
    """Evidence for a compiler helper recognized from binary bytes."""

    addr: cython.longlong
    name: object
    kind: CompilerHelperEvidenceKind8616
    pattern_name: object
    matched_bytes: cython.longlong


class X86_16MscStackProbeSimProcedure8616(SimProcedure):  # type: ignore[misc, unused-ignore] # dynamic angr SimProcedure base
    """Retain probe identity while delegating every effect to its native bytes.

    Pattern recognition is not an ABI or complete-effect proof. In particular,
    native execution owns the DS limit checks, flags, wrapped SS frame loads,
    and CS-relative return. The one-step NoHook edge avoids recursive hook
    dispatch without replacing these effects with an unconditional return.
    """

    NO_RET = False

    def run(self) -> None:  # pylint:disable=arguments-differ
        """Resume the unchanged entry through angr's native hook-bypass edge."""
        self.jump(self.addr, jumpkind="Ijk_NoHook")


class X86_16MscStackProbeFarSimProcedure8616(SimProcedure):  # type: ignore[misc, unused-ignore] # dynamic angr SimProcedure base
    """Retain far-probe identity without replacing its native guarded effects."""

    NO_RET = False

    def run(self) -> None:  # pylint:disable=arguments-differ
        """Execute native far-return, memory and failure paths after one bypass."""
        self.jump(self.addr, jumpkind="Ijk_NoHook")


_STACK_PROBE_NORMALIZED_NAMES_8616 = frozenset(
    {
        "anchkstk",
        "afchkstk",
        "chkstk",
        "analloca_probe",
    }
)


_MSC_ANCHKSTK_PATTERN_8616: tuple[int | None, ...] = (
    0x59,  # pop cx
    0x8B,
    0xDC,  # mov bx, sp
    0x2B,
    0xD8,  # sub bx, ax
    0x72,
    0x0A,  # jb past the returning path, not into its stack writes
    0x3B,
    0x1E,
    None,
    None,  # cmp bx, word ptr [limit]
    0x72,
    0x04,  # jb past the returning path
    0x8B,
    0xE3,  # mov sp, bx
    0xFF,
    0xE1,  # jmp cx
)

_MSC_AFCHKSTK_PATTERN_8616: tuple[int | None, ...] = (
    0x59,  # pop cx
    0x5A,  # pop dx
    0x8B,
    0xDC,  # mov bx, sp
    0x2B,
    0xD8,  # sub bx, ax
    0x72,
    0x0B,  # jb past the returning path, not into its stack writes
    0x3B,
    0x1E,
    None,
    None,  # cmp bx, word ptr [limit]
    0x72,
    0x05,  # jb past the returning path
    0x8B,
    0xE3,  # mov sp, bx
    0x52,  # push dx
    0x51,  # push cx
    0xCB,  # retf
)

_MSC_ANLDIV_PATTERN_8616: tuple[int | None, ...] = tuple(
    bytes.fromhex("55 8b ec 57 56 53 33 ff 8b 46 06 0b c0 7d 11 47 8b 56 04 f7 d8 f7 da 1d 00 00 89 46 06 89 56 04")
)


class _ArchWithStackProbeRegistry8616(Protocol):
    _inertia_stack_probe_helper_targets_8616: object


class _ProjectArchSurface8616(Protocol):
    """Third-party project field needed to transport compiler-helper evidence."""

    arch: object


@cython.ccall
def is_x86_16_stack_probe_name_8616(name: object) -> cython.bint:
    """Return whether a normalized symbol name is a known stack-probe spelling."""
    normalized = normalize_callee_name_8616(name)
    if not isinstance(normalized, str):
        return False
    return normalized.strip().lower().lstrip("_") in _STACK_PROBE_NORMALIZED_NAMES_8616


@cython.ccall
def _project_arch_name_8616(project: object) -> object:
    """Read the architecture name from a dynamic angr project boundary."""
    return getattr(getattr(project, "arch", None), "name", None)


@cython.ccall
def _load_project_bytes_8616(project: object, addr: cython.longlong, size: cython.longlong) -> object:
    """Read bytes from a dynamic angr loader memory boundary."""
    load: object
    loader: object
    memory: object
    loader = getattr(project, "loader", None)
    memories = (
        getattr(loader, "memory", None),
        getattr(getattr(loader, "main_object", None), "memory", None),
    )
    for memory in memories:
        load = getattr(memory, "load", None)
        if not callable(load):
            continue
        try:
            raw = load(addr, size)
        except Exception:
            continue
        if isinstance(raw, bytes):
            return raw
        if isinstance(raw, bytearray | memoryview):
            return bytes(raw)
    return None


@cython.ccall
def _main_object_addr_range_8616(project: object) -> object:
    """Return the main-object address range from a dynamic angr loader boundary."""
    main_object: object
    max_addr: object
    min_addr: object
    main_object = getattr(getattr(project, "loader", None), "main_object", None)
    min_addr = getattr(main_object, "min_addr", None)
    max_addr = getattr(main_object, "max_addr", None)
    if not isinstance(min_addr, int) or not isinstance(max_addr, int) or max_addr < min_addr:
        return None
    return min_addr, max_addr


def _matches_masked_prefix_8616(data: object, pattern: object) -> cython.bint:
    if len(data) < len(pattern):
        return False
    return all(not (expected is not None and operator.ne(data[index], expected)) for index, expected in builtins.iter(enumerate(pattern)))


_STACK_PROBE_PATTERNS_8616: tuple[
    tuple[tuple[int | None, ...], CompilerHelperEvidence8616, CompilerHelperEvidenceKind8616], ...
] = (
    (
        _MSC_ANCHKSTK_PATTERN_8616,
        CompilerHelperEvidence8616(
            addr=0,
            name="aNchkstk",
            kind=CompilerHelperEvidenceKind8616.STACK_PROBE,
            pattern_name="msc_aNchkstk_popcx_sp_ax",
            matched_bytes=len(_MSC_ANCHKSTK_PATTERN_8616),
        ),
        CompilerHelperEvidenceKind8616.STACK_PROBE,
    ),
    (
        _MSC_AFCHKSTK_PATTERN_8616,
        CompilerHelperEvidence8616(
            addr=0,
            name="aFchkstk",
            kind=CompilerHelperEvidenceKind8616.STACK_PROBE_FAR,
            pattern_name="msc_aFchkstk_popcx_popdx_sp_ax_retf",
            matched_bytes=len(_MSC_AFCHKSTK_PATTERN_8616),
        ),
        CompilerHelperEvidenceKind8616.STACK_PROBE_FAR,
    ),
)

_STACK_PROBE_EVIDENCE_KINDS_8616: frozenset[CompilerHelperEvidenceKind8616] = frozenset(
    {
        CompilerHelperEvidenceKind8616.STACK_PROBE,
        CompilerHelperEvidenceKind8616.STACK_PROBE_FAR,
    }
)


@cython.ccall
def identify_x86_16_compiler_helper_at_8616(
    project: object, addr: int | None
) -> CompilerHelperEvidence8616 | None:
    """Identify a helper through binary bytes and a dynamic angr project boundary."""
    original_delta: object
    original_project: object
    signed_divide_code: object
    stack_probe_code: object
    _kind: object
    candidate_addr: object
    candidate_project: object
    pattern: object
    template: object
    if not isinstance(addr, int) or _project_arch_name_8616(project) != "86_16":
        return None

    candidates: list[tuple[object, cython.longlong]] = [(project, addr)]
    original_project = getattr(project, "_inertia_original_project", None)
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if original_project is not None:
        # Exact-slice calls may preserve a linked absolute external target or
        # expose a slice-local target. Both coordinates require byte proof.
        candidates.append((original_project, addr))
        if isinstance(original_delta, int):
            candidates.append((original_project, addr + original_delta))
    seen: set[tuple[cython.longlong, cython.longlong]] = set()
    for candidate_project, candidate_addr in candidates:
        key = id(candidate_project), candidate_addr
        if key in seen:
            continue
        seen.add(key)
        for pattern, template, _kind in _STACK_PROBE_PATTERNS_8616:
            stack_probe_code = _load_project_bytes_8616(
                candidate_project,
                candidate_addr,
                len(pattern),
            )
            if stack_probe_code is not None and _matches_masked_prefix_8616(stack_probe_code, pattern):
                return dataclasses.replace(template, addr=addr)
        signed_divide_code = _load_project_bytes_8616(
            candidate_project,
            candidate_addr,
            len(_MSC_ANLDIV_PATTERN_8616),
        )
        if signed_divide_code is not None and _matches_masked_prefix_8616(
            signed_divide_code,
            _MSC_ANLDIV_PATTERN_8616,
        ):
            return CompilerHelperEvidence8616(
                addr=addr,
                name="aNldiv",
                kind=CompilerHelperEvidenceKind8616.SIGNED_LONG_DIVIDE,
                pattern_name="msc_aNldiv_signed_dx_ax",
                matched_bytes=len(_MSC_ANLDIV_PATTERN_8616),
            )
    return None


@cython.ccall
def is_x86_16_stack_probe_evidence_kind_8616(kind: CompilerHelperEvidenceKind8616) -> cython.bint:
    """Return whether an evidence kind is any binary-proven stack-probe helper."""
    return kind in _STACK_PROBE_EVIDENCE_KINDS_8616


@cython.ccall
def is_x86_16_stack_probe_helper_at_8616(project: object, addr: int | None) -> cython.bint:
    """Return whether binary evidence identifies exactly a stack-probe helper."""
    evidence: object
    evidence = identify_x86_16_compiler_helper_at_8616(project, addr)
    return evidence is not None and is_x86_16_stack_probe_evidence_kind_8616(evidence.kind)


@cython.ccall
def hook_x86_16_compiler_helper_at_8616(project: object, addr: int | None) -> CompilerHelperEvidence8616 | None:
    """Hook a recognized compiler helper through the dynamic angr project API."""
    evidence: object
    hook: object
    is_hooked: object
    evidence = identify_x86_16_compiler_helper_at_8616(project, addr)
    if evidence is None:
        return None
    if is_x86_16_stack_probe_evidence_kind_8616(evidence.kind):
        procedure_class = (
            X86_16MscStackProbeFarSimProcedure8616
            if evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE_FAR
            else X86_16MscStackProbeSimProcedure8616
        )
        # Dynamic boundary: project is an angr.Project-like object supplied by callers.
        is_hooked = getattr(project, "is_hooked", None)
        # Dynamic boundary: hook installation is provided by the same angr.Project-like object.
        hook = getattr(project, "hook", None)
        if callable(is_hooked) and callable(hook) and not is_hooked(evidence.addr):
            hook(evidence.addr, procedure_class(display_name=evidence.name))
    return evidence


@cython.ccall
def hook_x86_16_known_compiler_helpers_8616(
    project: object, *, max_scan_bytes: cython.longlong = 0x20000
) -> tuple[CompilerHelperEvidence8616, ...]:
    """Scan the main object for known compiler helpers and hook proven matches."""
    addr_range: object
    evidence: object
    _kind: object
    _template: object
    pattern: object
    if _project_arch_name_8616(project) != "86_16":
        return ()
    addr_range = _main_object_addr_range_8616(project)
    if addr_range is None:
        return ()
    start, end = addr_range
    scan_size = min(end - start + 1, max_scan_bytes)
    data = _load_project_bytes_8616(project, start, scan_size)
    if not data:
        return ()

    found: list[CompilerHelperEvidence8616] = []
    for pattern, _template, _kind in _STACK_PROBE_PATTERNS_8616:
        pattern_len = len(pattern)
        for offset in range(max(0, len(data) - pattern_len + 1)):
            if not _matches_masked_prefix_8616(data[offset : offset + pattern_len], pattern):
                continue
            evidence = hook_x86_16_compiler_helper_at_8616(project, start + offset)
            if evidence is not None:
                found.append(evidence)
    if found:
        _register_compiler_helper_targets_on_arch_8616(project, tuple(found))
    return tuple(found)


@cython.ccall
def _register_compiler_helper_targets_on_arch_8616(
    project: object,
    evidence: object,
) -> None:
    """Register stack-probe helper addresses on the dynamic angr arch object."""
    arch: object
    item: object
    # Dynamic boundary: project is an angr.Project-like object with a runtime arch.
    arch = getattr(project, "arch", None)
    if arch is None:
        return
    targets: set[cython.longlong] = set()
    for item in evidence:
        if is_x86_16_stack_probe_evidence_kind_8616(item.kind):
            targets.add(item.addr)
            targets.add(item.addr & 0xFFFF)
    if targets:
        registry = cast(_ArchWithStackProbeRegistry8616, arch)
        registry._inertia_stack_probe_helper_targets_8616 = frozenset(sorted(targets))


@cython.ccall
def is_x86_16_registered_stack_probe_target_8616(arch: object, target: int | None) -> cython.bint:
    """Return whether an arch has recorded a target as a proven stack probe."""
    targets: object
    if not isinstance(target, int):
        return False
    # Dynamic boundary: arch is an angr Arch object carrying optional runtime metadata.
    targets = getattr(arch, "_inertia_stack_probe_helper_targets_8616", frozenset())
    return target in targets or (target & 0xFFFF) in targets


def x86_16_compiler_helper_targets_8616(project: object) -> object:
    """Return binary-proven helper targets from a dynamic angr project."""
    try:
        arch = cast(_ProjectArchSurface8616, project).arch
        targets = cast(_ArchWithStackProbeRegistry8616, arch)._inertia_stack_probe_helper_targets_8616
    except AttributeError:
        return frozenset()
    if not isinstance(targets, frozenset) or not all(isinstance(target, int) for target in iter(targets)):
        raise TypeError("compiler-helper target evidence must be a frozenset[int]")
    return targets


@cython.ccall
def transfer_x86_16_compiler_helper_evidence_8616(
    source_project: object,
    destination_project: object,
) -> cython.longlong:
    """Copy binary-proven compiler-helper targets across a project boundary."""
    try:
        source_arch = cast(_ProjectArchSurface8616, source_project).arch
        destination_arch = cast(_ProjectArchSurface8616, destination_project).arch
    except AttributeError:
        return 0
    try:
        source_targets = cast(_ArchWithStackProbeRegistry8616, source_arch)._inertia_stack_probe_helper_targets_8616
    except AttributeError:
        return 0
    try:
        destination_targets = cast(
            _ArchWithStackProbeRegistry8616,
            destination_arch,
        )._inertia_stack_probe_helper_targets_8616
    except AttributeError:
        destination_targets = frozenset()
    merged_targets = destination_targets | source_targets
    registry = cast(_ArchWithStackProbeRegistry8616, destination_arch)
    registry._inertia_stack_probe_helper_targets_8616 = frozenset(sorted(merged_targets))
    return len(source_targets)


# --- Failure path of the registered near stack probe -------------------------

#: INT 21h services (by AH) after which a DOS program no longer runs.
_DOS_TERMINATE_SERVICES_8616: frozenset[int] = frozenset({0x00, 0x31, 0x4C})

#: Instructions that hand control to an interrupt handler or wait for one.
_FAILURE_PATH_INTERRUPTS_8616: frozenset[int] = frozenset({X86_INS_HLT, X86_INS_INT, X86_INS_INT1, X86_INS_INT3, X86_INS_INTO})

#: Instructions one failure-path proof may decode, shared by every routine it enters.
_FAILURE_PATH_INSTRUCTION_BUDGET_8616 = 4096

#: How many CALLs deep one failure-path proof follows into other routines.
_FAILURE_PATH_WALK_DEPTH_8616 = 16

#: Instructions of the entry code one proof decodes while it looks for the stack group.
_FAILURE_PATH_ENTRY_SCAN_BUDGET_8616 = 128

#: Instruction prefixes the slot census skips before it reads an opcode.
_FAILURE_PATH_PREFIX_BYTES_8616: frozenset[int] = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})

#: Mnemonics whose first memory operand only reads it; any other mnemonic that addresses the
#: slot first is taken to write it.
_FAILURE_PATH_SLOT_READERS_8616: frozenset[str] = frozenset({"call", "cmp", "jmp", "lcall", "lea", "ljmp", "push", "test"})

#: Proofs kept per project; a proof reads bytes only, so it stays valid for that project.
_FAILURE_PATH_PROOF_CACHE_LIMIT_8616 = 256

#: The 16-bit register each register of one family can change.
_FAILURE_PATH_REGISTER_FAMILIES_8616: dict[int, int] = {
    X86_REG_AL: X86_REG_AX, X86_REG_AH: X86_REG_AX, X86_REG_AX: X86_REG_AX, X86_REG_EAX: X86_REG_AX,
    X86_REG_CL: X86_REG_CX, X86_REG_CH: X86_REG_CX, X86_REG_CX: X86_REG_CX, X86_REG_ECX: X86_REG_CX,
    X86_REG_DL: X86_REG_DX, X86_REG_DH: X86_REG_DX, X86_REG_DX: X86_REG_DX, X86_REG_EDX: X86_REG_DX,
    X86_REG_BL: X86_REG_BX, X86_REG_BH: X86_REG_BX, X86_REG_BX: X86_REG_BX, X86_REG_EBX: X86_REG_BX,
    X86_REG_SP: X86_REG_SP, X86_REG_ESP: X86_REG_SP,
    X86_REG_BP: X86_REG_BP, X86_REG_EBP: X86_REG_BP,
    X86_REG_SI: X86_REG_SI, X86_REG_ESI: X86_REG_SI,
    X86_REG_DI: X86_REG_DI, X86_REG_EDI: X86_REG_DI,
}

#: The registers whose immediate load the entry scan remembers.
_FAILURE_PATH_WORD_REGISTERS_8616: frozenset[int] = frozenset(_FAILURE_PATH_REGISTER_FAMILIES_8616.values())

_FAILURE_PATH_PROOF_CACHE_8616: weakref.WeakKeyDictionary[object, dict[tuple[int, int | None], StackProbeFailureProof8616]] = (
    weakref.WeakKeyDictionary()
)

_FAILURE_PATH_DISASSEMBLER_8616 = Cs(CS_ARCH_X86, CS_MODE_16)
_FAILURE_PATH_DISASSEMBLER_8616.detail = True


class StackProbeFailureRefusal8616(Enum):
    """Typed reason a near stack probe's failure path is not proved unable to return."""

    NOT_NEAR_PROBE = "not_near_probe"
    GUARD_EDGE_UNBOUND = "guard_edge_unbound"
    UNDECODED = "undecoded"
    BUDGET_EXCEEDED = "budget_exceeded"
    UNSUPPORTED_CONTROL = "unsupported_control"
    INDIRECT_JUMP = "indirect_jump"
    RETURNS = "returns"
    RETURN_ADDRESS_REACHED = "return_address_reached"


#: ``(ends without a return, refusal, routines reached through image pointers)``.
_FAILURE_PATH_OUTCOME_8616 = tuple[bool, StackProbeFailureRefusal8616 | None, tuple[tuple[int, int], ...]]

#: ``(states to walk next, refusal that ends the walk, routine reached through an image pointer)``.
_FAILURE_PATH_STEP_8616 = tuple[list[tuple[int, int | None]], StackProbeFailureRefusal8616 | None, tuple[tuple[int, int], ...] | None]


@dataclasses.dataclass(frozen=True, )
class StackProbeFailureProof8616:
    """Whether the failure path of a registered near stack probe can reach its caller.

    ``proven`` holds only when every path from the failure address ends at a DOS
    terminate service, in a closed cycle, or inside a routine proved the same way.
    Every CALL and every other interrupt is assumed to return to the next
    instruction, which is the assumption every call effect in this decompiler
    rests on. ``terminal_addrs`` lists the terminating interrupts and
    ``exit_addrs`` the routines reached through near pointers; ``exit_addr`` and
    ``exit_pointer_addr`` name the first of them and the image word that held its
    near offset. Such a word is placed in the group the program's entry code
    loads into ``ss``, and every value the loaded image or a constant store in it
    can put there is proved the same way. The failing routine is taken to run
    with that group in ``ds``, as a run-time error service requires. A
    constant store to that word anywhere in the image adds a value to prove and
    any other instruction in it that writes the word leaves the call
    unresolved; a write through a computed address is not visible here.
    """

    proven: bool
    refusal: StackProbeFailureRefusal8616 | None
    helper_addr: int
    failure_addr: int | None
    exit_addr: int | None
    exit_pointer_addr: int | None
    exit_addrs: tuple[tuple[int, int], ...]
    terminal_addrs: tuple[int, ...]
    instruction_count: int


class _FailurePathLedger8616:
    """Instruction budget and terminating sites shared by one proof's walks."""

    __slots__ = ("remaining", "terminals")

    def __init__(self) -> None:
        """Start one proof with the full instruction budget and no terminating site."""
        self.remaining = _FAILURE_PATH_INSTRUCTION_BUDGET_8616
        self.terminals: list[int] = []


def _failure_path_proof_8616(
    proven: bool, refusal: StackProbeFailureRefusal8616 | None, target: int, failure: int | None,
    exits: tuple[tuple[int, int], ...], terminals: tuple[int, ...], decoded: int,
) -> StackProbeFailureProof8616:
    """Assemble one typed proof outcome."""
    return StackProbeFailureProof8616(
        proven=proven, refusal=refusal, helper_addr=target, failure_addr=failure,
        exit_addr=exits[0][0] if exits else None,
        exit_pointer_addr=exits[0][1] if exits else None,
        exit_addrs=exits, terminal_addrs=terminals, instruction_count=decoded,
    )


def _failure_path_concrete_only_8616(value: object, width: object) -> NoReturn:
    """Refuse a symbolic coordinate at the control owner's projection boundary."""
    raise TypeError(f"expected a concrete control coordinate, received {value!r}:{width!r}")


def _failure_path_code_base_8616(project: object) -> int | None:
    """Return the loaded object's first paragraph, the code segment of a near helper."""
    window = _main_object_addr_range_8616(project)
    if window is None:
        return None
    return cast("tuple[int, int]", window)[0] & ~0xF


def _failure_path_decode_8616(project: object, pc: int) -> CsInsn | None:
    """Decode the one instruction at an address, or None where the bytes do not decode."""
    raw = _load_project_bytes_8616(project, pc, 15)
    if raw is None:
        return None
    return next(iter(_FAILURE_PATH_DISASSEMBLER_8616.disasm(raw, pc, count=1)), None)


def _failure_path_relative_target_8616(instruction: CsInsn, code_base: int | None) -> int | None:
    """Project one decoded relative transfer to its loaded target.

    With the code segment bound the WORD offset wraps inside it. Without it
    the target counts only where it is the same under every possible CS.
    """
    from inertia.frontend.x86_16.relative_control_edge import (
        DecodedRelativeEdge,
        decode_relative_edge,
        invariant_relative_destination,
    )

    edge = decode_relative_edge(instruction.address, bytes(instruction.bytes))
    if not isinstance(edge, DecodedRelativeEdge):
        return None
    if code_base is None:
        return invariant_relative_destination(edge).target
    destination = edge.taken_control(code_base // 16, _failure_path_concrete_only_8616)
    return destination if type(destination) is int else None


def _failure_path_pointer_displacement_8616(instruction: CsInsn) -> int | None:
    """Return the displacement of ``call word ptr [disp16]`` through the data segment, else None."""
    operands = instruction.operands
    if instruction.id != X86_INS_CALL or len(operands) != 1:
        return None
    operand = cast(X86Op, operands[0])
    if operand.type != X86_OP_MEM or operand.size != 2:
        return None
    memory = operand.mem
    if memory.base != 0 or memory.index != 0 or memory.segment not in (0, X86_REG_DS):
        return None
    return memory.disp


def _failure_path_ah_after_8616(instruction: CsInsn, ah: int | None) -> int | None:
    """Return the constant AH after one instruction, or None once an unknown value reaches it."""
    _read, written = instruction.regs_access()
    if X86_REG_AX not in written and X86_REG_AH not in written and X86_REG_EAX not in written:
        return ah
    operands = instruction.operands
    immediate_load = (
        instruction.id == X86_INS_MOV and len(operands) == 2
        and operands[0].type == X86_OP_REG and operands[1].type == X86_OP_IMM
    )
    if immediate_load and operands[0].reg == X86_REG_AH:
        return cast(X86Op, operands[1]).imm & 0xFF
    if immediate_load and operands[0].reg in (X86_REG_AX, X86_REG_EAX):
        return (cast(X86Op, operands[1]).imm >> 8) & 0xFF
    self_cancel = (
        instruction.id in (X86_INS_XOR, X86_INS_SUB) and len(operands) == 2
        and operands[0].type == X86_OP_REG and operands[1].type == X86_OP_REG
        and operands[0].reg == operands[1].reg
    )
    return 0 if self_cancel and operands[0].reg in (X86_REG_AX, X86_REG_EAX) else None


def _failure_path_interrupt_8616(
    instruction: CsInsn, following: int, ah: int | None, ledger: _FailurePathLedger8616,
) -> list[tuple[int, int | None]]:
    """Return where control continues after an interrupt; an empty list means the program ended."""
    if instruction.id == X86_INS_INT:
        vector = cast(X86Op, instruction.operands[0]).imm
        if vector == 0x20 or (vector == 0x21 and ah in _DOS_TERMINATE_SERVICES_8616):
            ledger.terminals.append(instruction.address)
            return []
    # A returning service owns its registers.
    return [(following, None)]


def _failure_path_jump_8616(
    instruction: CsInsn, following: int, ah: int | None, code_base: int | None,
) -> _FAILURE_PATH_STEP_8616:
    """Follow a JMP or a conditional jump through its relative target."""
    destination = _failure_path_relative_target_8616(instruction, code_base)
    if destination is not None:
        successors = [(destination, ah)]
        if instruction.id != X86_INS_JMP:
            successors.append((following, ah))
        return successors, None, None
    operands = instruction.operands
    if instruction.id == X86_INS_JMP and not (len(operands) == 1 and operands[0].type == X86_OP_IMM):
        return [], StackProbeFailureRefusal8616.INDIRECT_JUMP, None
    return [], StackProbeFailureRefusal8616.UNSUPPORTED_CONTROL, None


def _failure_path_call_8616(
    project: object, instruction: CsInsn, following: int, return_addr: int | None, code_base: int | None,
    depth: int, ledger: _FailurePathLedger8616, memo: dict[tuple[int, int | None], object],
) -> _FAILURE_PATH_STEP_8616:
    """Follow a CALL: a callee proved to end the program ends the path, any other returns."""
    if depth >= _FAILURE_PATH_WALK_DEPTH_8616:
        return [(following, None)], None, None
    callee = _failure_path_relative_target_8616(instruction, code_base)
    if callee is None and instruction.id == X86_INS_CALL:
        displacement = _failure_path_pointer_displacement_8616(instruction)
        if displacement is not None:
            exit_records = _failure_path_exit_through_pointer_8616(
                project, displacement, return_addr, code_base, depth, ledger, memo,
            )
            if exit_records is not None:
                return [], None, exit_records
    if callee is not None:
        outcome = _failure_path_callee_8616(
            project, callee, return_addr, code_base, depth, ledger, memo,
        )
        if outcome is StackProbeFailureRefusal8616.RETURN_ADDRESS_REACHED:
            return [], outcome, None
        if outcome is True:
            return [], None, None
    # An unknown or returning callee hands control back with unknown registers.
    return [(following, None)], None, None


def _failure_path_step_8616(
    project: object, instruction: CsInsn, following: int, ah: int | None, return_addr: int | None,
    code_base: int | None, depth: int, ledger: _FailurePathLedger8616,
    memo: dict[tuple[int, int | None], object],
) -> _FAILURE_PATH_STEP_8616:
    """Return the states that follow one instruction, or the refusal that ends the walk."""
    if instruction.id in _FAILURE_PATH_INTERRUPTS_8616:
        return _failure_path_interrupt_8616(instruction, following, ah, ledger), None, None
    if instruction.group(CS_GRP_IRET) or instruction.group(CS_GRP_RET):
        return [], StackProbeFailureRefusal8616.RETURNS, None
    if instruction.group(CS_GRP_JUMP):
        return _failure_path_jump_8616(instruction, following, ah, code_base)
    if instruction.group(CS_GRP_CALL):
        return _failure_path_call_8616(
            project, instruction, following, return_addr, code_base, depth, ledger, memo,
        )
    return [(following, _failure_path_ah_after_8616(instruction, ah))], None, None


def _failure_path_walk_8616(
    project: object, entry: int, return_addr: int | None, code_base: int | None, depth: int,
    ledger: _FailurePathLedger8616, memo: dict[tuple[int, int | None], object],
) -> _FAILURE_PATH_OUTCOME_8616:
    """Follow every path from one entry until each ends without a return to the caller.

    A path ends at a terminating interrupt, at a CALL into a routine already
    proved to end the same way, or where it revisits a decoded state. It is
    refused where it returns, jumps through a register or memory, reaches the
    caller's return address, or cannot be decoded inside the budget.
    """
    pending: list[tuple[int, int | None]] = [(entry, None)]
    seen: set[tuple[int, int | None]] = set()
    exits: list[tuple[int, int]] = []
    while pending:
        pc, ah = pending.pop()
        if return_addr is not None and pc == return_addr:
            return False, StackProbeFailureRefusal8616.RETURN_ADDRESS_REACHED, ()
        if (pc, ah) in seen:
            continue
        seen.add((pc, ah))
        ledger.remaining -= 1
        if ledger.remaining < 0:
            return False, StackProbeFailureRefusal8616.BUDGET_EXCEEDED, ()
        instruction = _failure_path_decode_8616(project, pc)
        if instruction is None:
            return False, StackProbeFailureRefusal8616.UNDECODED, ()
        successors, refusal, exit_record = _failure_path_step_8616(
            project, instruction, pc + instruction.size, ah, return_addr, code_base, depth, ledger, memo,
        )
        if refusal is not None:
            return False, refusal, ()
        if exit_record is not None:
            exits.extend(exit_record)
        pending.extend(successors)
    return True, None, tuple(exits)


def _failure_path_callee_8616(
    project: object, callee: int, return_addr: int | None, code_base: int | None, depth: int,
    ledger: _FailurePathLedger8616, memo: dict[tuple[int, int | None], object],
) -> object:
    """Return whether a called routine ends the program, or the refusal that it reaches the caller.

    ``True`` means the routine never returns, ``False`` that it returns or is
    unknown, and ``RETURN_ADDRESS_REACHED`` that a path of the routine reaches
    the caller's return address. A routine still being walked counts as returning.
    """
    key = (callee, return_addr)
    if key in memo:
        return memo[key]
    memo[key] = False
    ok, refusal, _exits = _failure_path_walk_8616(
        project, callee, return_addr, code_base, depth + 1, ledger, memo,
    )
    if refusal is StackProbeFailureRefusal8616.RETURN_ADDRESS_REACHED:
        memo[key] = refusal
        return refusal
    memo[key] = ok
    return ok


def _failure_path_group_base_8616(project: object, value: int, word_addr: int, image_base: int) -> int:
    """Return the linear base of a segment value the startup loaded into ``ss``.

    An MZ loader adds the load module's segment to every word its relocation
    table names, so a relocated word already holds the group's absolute segment.
    A word outside the table keeps its link-time value, a count of paragraphs
    from the first paragraph of the load module.
    """
    from inertia.frontend.x86_16.load_dos_mz import DOSMZ

    main_object = project.loader.main_object
    if isinstance(main_object, DOSMZ):
        for reloc_offset, reloc_segment in main_object.mz_relocation_entries:
            if word_addr == image_base + (reloc_segment << 4) + reloc_offset:
                return (value & 0xFFFF) << 4
    return image_base + (value & 0xFFFF) * 16


def _failure_path_stack_group_source_8616(instruction: CsInsn) -> int | None:
    """Return the register an instruction moves into ``ss``; 0 when it comes from memory, None if it does not."""
    operands = instruction.operands
    if instruction.id != X86_INS_MOV or len(operands) != 2:
        return None
    target = cast(X86Op, operands[0])
    source = cast(X86Op, operands[1])
    if target.type != X86_OP_REG or target.reg != X86_REG_SS:
        return None
    return cast(int, source.reg) if source.type == X86_OP_REG else 0


def _failure_path_entry_immediate_8616(instruction: CsInsn, pc: int) -> tuple[int, int, int] | None:
    """Return ``(register, value, word address)`` of a ``mov r16, imm16`` decoded at ``pc``, else None."""
    operands = instruction.operands
    if instruction.id != X86_INS_MOV or len(operands) != 2:
        return None
    target = cast(X86Op, operands[0])
    source = cast(X86Op, operands[1])
    if target.type != X86_OP_REG or source.type != X86_OP_IMM or target.reg not in _FAILURE_PATH_WORD_REGISTERS_8616:
        return None
    return target.reg, cast(int, source.imm), pc + instruction.encoding.imm_offset


def _failure_path_entry_scan_8616(
    project: object, entry: int, image_base: int,
) -> tuple[int, dict[int, tuple[int, int]]] | None:
    """Walk the entry code up to the instruction that loads ``ss``.

    Returns the source register of that instruction with the ``mov r16, imm16``
    values still live at that point, each with the address of its word. Any
    write to a register of a value's family drops it. A jump is followed, and
    anything the budget or the decoder ends before ``ss`` is loaded is unknown.
    """
    immediates: dict[int, tuple[int, int]] = {}
    pc = entry
    for _index in range(_FAILURE_PATH_ENTRY_SCAN_BUDGET_8616):
        instruction = _failure_path_decode_8616(project, pc)
        if instruction is None:
            return None
        group_source = _failure_path_stack_group_source_8616(instruction)
        if group_source is not None:
            return group_source, immediates
        loaded = _failure_path_entry_immediate_8616(instruction, pc)
        if loaded is not None:
            immediates[loaded[0]] = (loaded[1], loaded[2])
        elif instruction.id == X86_INS_JMP:
            destination = _failure_path_relative_target_8616(instruction, image_base)
            if destination is None:
                return None
            pc = destination
            continue
        else:
            _read, written = instruction.regs_access()
            for register in written:
                immediates.pop(_FAILURE_PATH_REGISTER_FAMILIES_8616.get(register, register), None)
        pc += instruction.size
    return None


def _failure_path_data_base_8616(project: object) -> int | None:
    """Pin the linear base of the runtime's data and stack group from the entry code.

    The startup loads one 16-bit register with an immediate and moves that
    register into ``ss`` before its first stack use; the same group is what the
    runtime keeps in ``ds`` while it services a run-time error. Without an
    entry code of exactly that shape the base is unknown, never assumed.
    """
    image_base = _failure_path_code_base_8616(project)
    entry = getattr(project, "entry", None)  # dynamic angr project boundary
    if image_base is None or type(entry) is not int:
        return None
    scan = _failure_path_entry_scan_8616(project, entry, image_base)
    if scan is None or scan[0] not in scan[1]:
        return None
    return _failure_path_group_base_8616(project, *scan[1][scan[0]], image_base)


def _failure_path_slot_write_8616(instruction: CsInsn, displacement: int) -> tuple[bool, int | None]:
    """Return whether one decoded instruction writes the word the displacement addresses, and its constant.

    The constant is the immediate of a ``mov word ptr [displacement], imm16``;
    it is None for an instruction that writes the word in any other way. An
    instruction that only reads the word, or does not address it, writes nothing.
    """
    operands = instruction.operands
    first = 0
    for index in range(len(operands)):
        operand = cast(X86Op, operands[index])
        memory = operand.mem
        if (operand.type == X86_OP_MEM and memory.base == 0 and memory.index == 0
                and memory.disp == displacement):
            first = index + 1
            break
    if not first or instruction.mnemonic in _FAILURE_PATH_SLOT_READERS_8616:
        return False, None
    if first > 1:
        # A source operand is read; only XCHG writes both of its operands.
        return instruction.mnemonic == "xchg", None
    source = cast(X86Op, operands[1]) if len(operands) == 2 else None
    constant_store = (
        instruction.mnemonic == "mov" and source is not None
        and cast(X86Op, operands[0]).size == 2 and source.type == X86_OP_IMM
    )
    return True, cast(int, source.imm) & 0xFFFF if constant_store else None


def _failure_path_slot_census_8616(
    project: object, image: bytes, image_base: int, displacement: int,
) -> tuple[tuple[int, ...], cython.bint]:
    """Census the loaded image for every instruction that can write the slot.

    Returns the immediates of the constant stores to the displacement-addressed
    word and whether any other instruction writes it. Every byte offset is
    tried as an instruction start, so a reference inside another instruction
    or in data is counted as well: a spurious constant only adds a value to
    prove and a spurious write only refuses. A read never changes the slot. A
    write through a computed address is not an instruction the image shows.
    """
    values: dict[int, None] = {}
    dynamic = False
    size = len(image)
    for start in range(size - 6):
        cursor = start
        while cursor < size - 3 and image[cursor] in _FAILURE_PATH_PREFIX_BYTES_8616:
            cursor += 1
        if image[cursor] in (0xA2, 0xA3) and image[cursor + 1] | (image[cursor + 2] << 8) == displacement:
            dynamic = True
            continue
        if image[cursor + 1] & 0xC7 != 0x06 or image[cursor + 2] | (image[cursor + 3] << 8) != displacement:
            continue
        instruction = _failure_path_decode_8616(project, image_base + start)
        if instruction is None:
            continue
        written, constant = _failure_path_slot_write_8616(instruction, displacement)
        if not written:
            continue
        if constant is None:
            dynamic = True
        else:
            values[constant] = None
    return tuple(values), dynamic


def _failure_path_exit_through_pointer_8616(
    project: object, displacement: int, return_addr: int | None, code_base: int | None, depth: int,
    ledger: _FailurePathLedger8616, memo: dict[tuple[int, int | None], object],
) -> tuple[tuple[int, int], ...] | None:
    """Resolve ``call word ptr [displacement]`` to routines that all end the program.

    The slot's paragraph base is pinned from the entry code. At the call the
    slot holds the loaded image's word or an immediate that a constant store
    to the slot writes. Any other write to the slot, a slot outside the image
    or a value that is not a near offset of code leaves the call unresolved.
    It ends the program only when every routine the slot can name is proved to.
    """
    window = _main_object_addr_range_8616(project)
    data_base = _failure_path_data_base_8616(project)
    if window is None or code_base is None or data_base is None:
        return None
    low, high = cast("tuple[int, int]", window)
    loaded = _load_project_bytes_8616(project, low, high - low + 1)
    if loaded is None:
        return None
    image = bytes(loaded)
    image_base = low & ~0xF
    slot = data_base + displacement - image_base
    if not 0 <= slot <= len(image) - 2:
        return None
    values, dynamic = _failure_path_slot_census_8616(project, image, image_base, displacement)
    if dynamic:
        return None
    pointer_addr = data_base + displacement
    candidates = [image[slot] | (image[slot + 1] << 8), *values]
    exits: list[tuple[int, int]] = []
    for value in dict.fromkeys(candidates):
        target = code_base + value
        if not low <= target <= high:
            return None
        if _failure_path_callee_8616(
            project, target, return_addr, code_base, depth + 1, ledger, memo,
        ) is not True:
            return None
        exits.append((target, pointer_addr))
    return tuple(exits)


def _prove_stack_probe_failure_nonreturn_8616(
    project: object, target: int, return_addr: int | None,
) -> StackProbeFailureProof8616:
    """Prove the failure path once, without the per-project proof cache."""
    from inertia.frontend.x86_16.relative_control_edge import (
        DecodedRelativeEdge,
        decode_relative_edge,
        invariant_relative_destination,
    )

    evidence = identify_x86_16_compiler_helper_at_8616(project, target)
    if (
        evidence is None or evidence.kind is not CompilerHelperEvidenceKind8616.STACK_PROBE
        or evidence.addr != target
    ):
        return _failure_path_proof_8616(
            False, StackProbeFailureRefusal8616.NOT_NEAR_PROBE, target, None, (), (), 0,
        )
    failure = target + evidence.matched_bytes
    # Both guard branches must reach the same failure address under every fetch selector.
    for offset in (5, 11):
        head = target + offset
        raw = _load_project_bytes_8616(project, head, 2)
        guard = decode_relative_edge(head, raw) if type(raw) is bytes else None
        if not isinstance(guard, DecodedRelativeEdge) or invariant_relative_destination(guard).target != failure:
            return _failure_path_proof_8616(
                False, StackProbeFailureRefusal8616.GUARD_EDGE_UNBOUND, target, failure, (), (), 0,
            )
    ledger = _FailurePathLedger8616()
    ok, refusal, exits = _failure_path_walk_8616(
        project, failure, return_addr, _failure_path_code_base_8616(project), 0, ledger, {},
    )
    return _failure_path_proof_8616(
        ok, None if ok else refusal, target, failure, exits if ok else (),
        tuple(dict.fromkeys(ledger.terminals)) if ok else (),
        _FAILURE_PATH_INSTRUCTION_BUDGET_8616 - max(ledger.remaining, 0),
    )


def prove_stack_probe_failure_nonreturn_8616(
    project: object, target: object, return_addr: int | None,
) -> StackProbeFailureProof8616:
    """Prove from bytes that a near stack probe's failure path cannot return to its caller.

    The registered probe branches to the byte past its pattern when the request
    borrows or falls below the stack limit. That path is accepted only when
    every way out of it ends the program: a DOS terminate service, a closed
    cycle, or a routine proved the same way. A failure tail that jumps through
    CX, returns, or reaches ``return_addr`` is refused with the typed reason,
    so the pattern alone never authorizes the stack adjustment. The result is
    cached per project because it reads bytes only.
    """
    if type(target) is not int:
        return _failure_path_proof_8616(
            False, StackProbeFailureRefusal8616.NOT_NEAR_PROBE, -1, None, (), (), 0,
        )
    try:
        cache = _FAILURE_PATH_PROOF_CACHE_8616.setdefault(project, {})
    except TypeError:
        # A project that cannot be hashed or weakly referenced is simply proved again.
        return _prove_stack_probe_failure_nonreturn_8616(project, target, return_addr)
    key = (target, return_addr)
    cached = cache.get(key)
    if cached is not None:
        return cached
    proof = _prove_stack_probe_failure_nonreturn_8616(project, target, return_addr)
    if len(cache) >= _FAILURE_PATH_PROOF_CACHE_LIMIT_8616:
        cache.clear()
    cache[key] = proof
    return proof
