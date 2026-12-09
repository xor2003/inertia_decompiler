"""Bounded returning DOS/BIOS service effects for the real16 symbolic terminal slice.

Layer: dosunit symbolic program proof.
Responsibility: own the ordered returning-service event type, the live IVT
authentication, frame-alias range declaration and low-half register effects
for the declared ``INT 21h/AH=30h AL=00`` version query and the declared
``INT 10h/AH=0Fh`` video-state query inside the bounded terminal comparison.
Every admission check reuses the concrete contract owners —
``program_version_query``, ``version_event_data``, ``vector_bytes``,
``video_dispatch_refusal`` and ``video_query_event_data`` — and produces
typed ``TerminalRefusal`` evidence; unsupported selectors, prefixed or
wrapping frames, frame aliasing, unproved live vector bytes and missing
policies refuse rather than guess. A declared service model is a visible
environment premise, never real DOS/BIOS proof: the events record exactly
the caller-declared response bytes, and the upper register halves, every
flag and every segment are preserved by leaving the SSA versions untouched.
The module also owns the verification census — a complete, unique, ordered
derivation of executed returning-service boundaries from the authenticated
block receipts and the declared selectors — so a trace's retained receipts
must answer every executed boundary, never a caller-supplied subset.
``ProgramEnvironment`` is imported under ``TYPE_CHECKING`` only, so this
module stays free of the native lifter chain and the census controls can
run before the parent proof release.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

import capstone
from capstone import x86_const as decoded_ids

from tools.dosunit.architectures.terminal_native_decode import (
    DEFAULT_NATIVE_LIMITS,
    NativeDecodeLimits,
    decode_terminal_block,
)
from tools.dosunit.compare import straightline_ssa as S
from tools.dosunit.compare.terminal_memory_effects import (
    TerminalRefusal,
    TerminalRefusalKind,
    concrete_memory_bytes,
    const_eval,
)
from tools.dosunit.contracts.proof_contracts import FactCounters
from tools.dosunit.runtime.real16_program_memory import ProgramMemoryLayout
from tools.dosunit.runtime.real16_program_model import ProgramEventKind
from tools.dosunit.runtime.real16_program_vectors import (
    DOS_VECTOR,
    DOS_VECTOR_RANGE,
    VECTOR_BYTES,
    VectorRefusal,
    vector_bytes,
)
from tools.dosunit.runtime.real16_program_version import (
    VERSION_FUNCTION,
    VersionAnswered,
    VersionPolicy,
    VersionRefused,
    program_version_query,
    version_event_data,
)
from tools.dosunit.runtime.real16_program_video import (
    VIDEO_FUNCTION,
    VIDEO_VECTOR,
    VideoQueryPolicy,
    video_query_event_data,
)
from tools.dosunit.runtime.real16_program_video_boundary import (
    VIDEO_VECTOR_RANGE,
    VideoDispatchRefusal,
    video_dispatch_refusal,
)
from tools.dosunit.runtime.real16_replay_model import LinearRange

if TYPE_CHECKING:
    from tools.dosunit.runtime.real16_program_boot import ProgramEnvironment


@dataclass(frozen=True, slots=True)
class TerminalServiceEvent:
    """One ordered returning-service observation under the declared model.

    ``kind`` and ``data`` are the observable receipt — the same payload the
    concrete replay reports for the declared policy — while ``address``,
    ``vector`` and ``function`` retain the native dispatch site for
    stale-evidence verification. Events are compared in execution order:
    a repeated, removed or reordered call is a different observable history.
    """

    kind: ProgramEventKind
    address: int
    vector: int
    function: int
    data: bytes


@dataclass(frozen=True, slots=True)
class ReturningService:
    """One applied returning-service dispatch and its native continuation.

    ``fallthrough`` is the exact linear address of the instruction after the
    ``CD vector`` boundary; ``fallthrough_ip`` is the CS-relative offset the
    service leaves in IP — the same value the entry frame pushes. Both are
    derived from proved concrete coordinates only.
    """

    event: TerminalServiceEvent
    fallthrough: int
    fallthrough_ip: int


def declared_frame_aliases(environment: ProgramEnvironment) -> tuple[tuple[LinearRange, str], ...]:
    """Return the live-vector ranges a service frame may never overwrite.

    Mirrors the concrete ``_service_frame`` guards: a declared DOS vector
    policy binds slot 0x21, and either declared video policy binds slot
    0x10. Each range carries the exact typed refusal detail the concrete
    dispatch reports.
    """
    aliases: list[tuple[LinearRange, str]] = []
    if environment.vector_policy is not None:
        aliases.append((DOS_VECTOR_RANGE, VectorRefusal.FRAME_ALIAS.value))
    if environment.video_policy is not None or environment.video_state_policy is not None:
        aliases.append((VIDEO_VECTOR_RANGE, VideoDispatchRefusal.FRAME_ALIAS.value))
    return tuple(aliases)


def live_ivt_bytes(
    mem_version: S.SsaExpr,
    address: int,
    initial_bytes: Callable[[int, int], bytes | None],
    *,
    evaluate: Callable[[S.SsaExpr], int | None] = const_eval,
) -> bytes | None:
    """Read an IVT slot using only proved effects of preceding stores."""
    return concrete_memory_bytes(mem_version, address, VECTOR_BYTES, initial_bytes, evaluate=evaluate)


def check_dos_vector(
    *,
    environment: ProgramEnvironment,
    layout: ProgramMemoryLayout,
    mem_version: S.SsaExpr,
    initial_bytes: Callable[[int, int], bytes | None],
    evaluate: Callable[[S.SsaExpr], int | None],
) -> None:
    """Authenticate the declared external DOS entry before any INT21 dispatch.

    Without a declared ``vector_policy`` no declared memory may cover slot
    0x21 — the concrete ``POLICY_REQUIRED`` boundary. With one, the declared
    entry must be external to the program arena and the live vector bytes —
    through any prefix stores — must still encode it exactly.
    """
    policy = environment.vector_policy
    if policy is None:
        if any(
            region.overlaps(DOS_VECTOR_RANGE.address, VECTOR_BYTES)
            for region in layout.ranges
        ):
            raise TerminalRefusal(
                TerminalRefusalKind.UNSUPPORTED_ENVIRONMENT,
                VectorRefusal.POLICY_REQUIRED.value,
            )
        return
    arena_start = environment.psp_segment * 16
    if arena_start <= policy.dos_entry.linear() < arena_start + len(environment.allocation):
        raise TerminalRefusal(
            TerminalRefusalKind.UNSUPPORTED_ENVIRONMENT, VectorRefusal.OWNED_HANDLER.value
        )
    live = live_ivt_bytes(mem_version, DOS_VECTOR_RANGE.address, initial_bytes, evaluate=evaluate)
    if live is None:
        raise TerminalRefusal(
            TerminalRefusalKind.SERVICE_GUARD_UNPROVED,
            "live DOS vector bytes are not proved under the declared state",
        )
    if live != vector_bytes(policy.dos_entry):
        raise TerminalRefusal(
            TerminalRefusalKind.UNSUPPORTED_ENVIRONMENT, VectorRefusal.DOS_REDIRECTED.value
        )


def check_video_vector(
    *,
    policy: VideoQueryPolicy,
    environment: ProgramEnvironment,
    mem_version: S.SsaExpr,
    initial_bytes: Callable[[int, int], bytes | None],
) -> None:
    """Authenticate the declared external BIOS entry before an INT10 dispatch.

    Reuses ``video_dispatch_refusal`` against the effective live vector
    bytes: a program-owned entry or a redirected slot refuses with the
    concrete refusal detail; unproved live bytes are a guard refusal.
    """
    live = live_ivt_bytes(mem_version, VIDEO_VECTOR_RANGE.address, initial_bytes)
    if live is None:
        raise TerminalRefusal(
            TerminalRefusalKind.SERVICE_GUARD_UNPROVED,
            "live BIOS vector bytes are not proved under the declared state",
        )
    failure = video_dispatch_refusal(
        policy,
        live,
        arena_start=environment.psp_segment * 16,
        arena_size=len(environment.allocation),
    )
    if failure is not None:
        raise TerminalRefusal(TerminalRefusalKind.UNSUPPORTED_ENVIRONMENT, failure.value)


def version_answer(*, policy: VersionPolicy, state: S._IrsbLowerState) -> VersionAnswered:
    """Admit one INT21/AH=30 query under the declared policy.

    The AL selector must be proved concrete under the declared seed;
    ``program_version_query`` then decides admission, and its typed refusal
    becomes an ``UNDECLARED_SERVICE`` rather than an emulated DOS error.
    """
    selector = const_eval(S.SsaExpr("trunc", 8, (state.reg_versions["ax"],)))
    if selector is None:
        raise TerminalRefusal(
            TerminalRefusalKind.SERVICE_GUARD_UNPROVED,
            "AL selector is not proved under the declared state",
        )
    result = program_version_query(policy, selector=selector)
    if isinstance(result, VersionRefused):
        raise TerminalRefusal(
            TerminalRefusalKind.UNDECLARED_SERVICE, result.refusal.value
        )
    return result


def apply_version_effect(state: S._IrsbLowerState, answered: VersionAnswered) -> None:
    """Install the documented AX/BX/CX low halves, preserving upper halves.

    The 386 high halves live in separate SSA registers, so writing the low
    halves alone models the concrete ``(reg & 0xFFFF0000) | answer`` writes;
    flags and segments are untouched exactly as the declared contract
    requires.
    """
    state.reg_versions["ax"] = S.SsaExpr("const", 16, value=answered.ax)
    state.reg_versions["bx"] = S.SsaExpr("const", 16, value=answered.bx)
    state.reg_versions["cx"] = S.SsaExpr("const", 16, value=answered.cx)


def apply_video_effect(state: S._IrsbLowerState, policy: VideoQueryPolicy) -> None:
    """Install AL=mode, AH=columns and BH=page, preserving every other bit.

    The term form keeps the prior BL and the separate ``ebx_hi`` storage,
    matching the concrete ``(ebx & 0xFFFF00FF) | page << 8`` write.
    """
    state.reg_versions["ax"] = S.SsaExpr(
        "const", 16, value=(policy.columns << 8) | policy.mode
    )
    bx = state.reg_versions["bx"]
    state.reg_versions["bx"] = S.SsaExpr(
        "or",
        16,
        (
            S.SsaExpr("and", 16, (bx, S.SsaExpr("const", 16, value=0x00FF))),
            S.SsaExpr("const", 16, value=policy.page << 8),
        ),
    )


def version_event(site_address: int, policy: VersionPolicy) -> TerminalServiceEvent:
    """Record the declared DOS version receipt at one dispatch site."""
    return TerminalServiceEvent(
        ProgramEventKind.DOS_VERSION,
        site_address,
        DOS_VECTOR,
        VERSION_FUNCTION,
        version_event_data(policy),
    )


def video_event(site_address: int, policy: VideoQueryPolicy) -> TerminalServiceEvent:
    """Record the declared BIOS video-state receipt at one dispatch site."""
    return TerminalServiceEvent(
        ProgramEventKind.BIOS_VIDEO_QUERY,
        site_address,
        VIDEO_VECTOR,
        VIDEO_FUNCTION,
        video_query_event_data(policy),
    )


@dataclass(frozen=True, slots=True)
class ServiceBlockEnding:
    """One admitted block receipt's verified native ending.

    Verification maps each byte-authenticated ``TerminalBlockReceipt`` into
    this boundary view; the census re-derives the tail encoding from the
    retained image bytes, never from trace tags.
    """

    address: int
    size: int
    jumpkind: str
    next_target: int | None


@dataclass(frozen=True, slots=True)
class ReturningBoundary:
    """One executed returning-service boundary in block-receipt order.

    ``receipt`` is the payload the declared environment must produce for
    the boundary's vector — the same bytes the concrete event owners
    report — so a retained event is valid only as the positional answer
    to one census entry.
    """

    site: int
    vector: int
    function: int
    kind: ProgramEventKind
    receipt: bytes


_MIDDLE_JUMPKINDS = frozenset({"Ijk_Boring", "Ijk_Call", "Ijk_Ret"})
"""Jumpkinds an honest acyclic walk may carry before its closing block."""


def _stale_census(detail: str) -> TerminalRefusal:
    """Name a retained-evidence authentication failure consistently."""
    return TerminalRefusal(TerminalRefusalKind.STALE_EVIDENCE, detail)


def real16_guarded_targets(instruction: capstone.CsInsn) -> tuple[int, int] | None:
    """Derive the successors of one admitted direct branch or repeated compare."""
    encoding = bytes(instruction.bytes)
    fallthrough = instruction.address + instruction.size
    if len(encoding) == 2 and encoding[0] in (0xF2, 0xF3) and encoding[1] in (0xA6, 0xA7, 0xAE, 0xAF):
        return fallthrough, instruction.address
    if len(encoding) == 2 and 0xE0 <= encoding[0] <= 0xE3 and instruction.id in (
        decoded_ids.X86_INS_LOOPNE, decoded_ids.X86_INS_LOOPE,
        decoded_ids.X86_INS_LOOP, decoded_ids.X86_INS_JCXZ,
    ):
        return fallthrough, fallthrough + int.from_bytes(encoding[1:], "little", signed=True)
    if not instruction.group(capstone.CS_GRP_JUMP):
        return None
    if len(encoding) == 2 and 0x70 <= encoding[0] <= 0x7F:
        return fallthrough, fallthrough + int.from_bytes(encoding[1:], "little", signed=True)
    if len(encoding) == 4 and encoding[0] == 0x0F and 0x80 <= encoding[1] <= 0x8F:
        return fallthrough, fallthrough + int.from_bytes(encoding[2:], "little", signed=True)
    return None


def real16_near_call_target(instruction: capstone.CsInsn) -> int | None:
    """Identify the unprefixed rel16 CALL and derive its linear target."""
    encoding = bytes(instruction.bytes)
    if instruction.id != decoded_ids.X86_INS_CALL or len(encoding) != 3 or encoding[0] != 0xE8:
        return None
    return instruction.address + instruction.size + int.from_bytes(encoding[1:], "little", signed=True)


def real16_near_return(instruction: capstone.CsInsn) -> bool:
    """Recognize a native near RET, optionally with immediate stack cleanup."""
    encoding = bytes(instruction.bytes)
    return instruction.id == decoded_ids.X86_INS_RET and (
        encoding == b"\xc3" or (len(encoding) == 3 and encoding[0] == 0xC2)
    )


def _checked_near_transfer(
    block: ServiceBlockEnding, instruction: capstone.CsInsn, returns: list[int],
) -> TerminalRefusal | None:
    """Require native near edges to match the recorded target and return stack."""
    if block.jumpkind == "Ijk_Call":
        target = real16_near_call_target(instruction)
        if target is None or block.next_target != target:
            return _stale_census("native near call disagrees with its recorded successor")
        returns.append(instruction.address + instruction.size)
        return None
    if block.jumpkind != "Ijk_Ret" or not real16_near_return(instruction):
        return _stale_census("retained control transfer is not an admitted near call or return")
    if not returns or block.next_target != returns.pop():
        return _stale_census("recorded near return disagrees with its caller continuation")
    return None


def _native_interrupt_boundary(
    block: ServiceBlockEnding, read: Callable[[int, int], bytes | None],
    limits: NativeDecodeLimits, returns: list[int],
) -> tuple[int, int] | TerminalRefusal | None:
    """Authenticate an INT ending from complete decoded instructions and bytes."""
    if not 0 < block.size <= limits.max_block_bytes:
        return _stale_census("block receipt exceeds native decoding budget")
    code = read(block.address, block.size)
    if code is None or len(code) != block.size:
        return _stale_census("block receipt lacks complete initialized bytes")
    try:
        instructions = decode_terminal_block(code, block.address, mode=capstone.CS_MODE_16, limits=limits)
    except TerminalRefusal as error:
        return _stale_census(f"block receipt cannot be decoded: {error}")
    transfers = (capstone.CS_GRP_INT, capstone.CS_GRP_CALL, capstone.CS_GRP_RET,
                 capstone.CS_GRP_IRET, capstone.CS_GRP_JUMP)
    if any(instruction.group(group) for instruction in instructions[:-1] for group in transfers) or any(
        real16_guarded_targets(instruction) is not None for instruction in instructions[:-1]
    ):
        return _stale_census("block receipt crosses an earlier native control transfer")
    final = instructions[-1]
    if final.id == decoded_ids.X86_INS_INT:
        encoding = bytes(final.bytes)
        if block.jumpkind != "Ijk_Call" or len(encoding) != 2 or encoding[0] != 0xCD:
            return _stale_census("native INT disagrees with retained transfer or supported encoding")
        return final.address, encoding[1]
    if final.group(capstone.CS_GRP_CALL) or final.group(capstone.CS_GRP_RET):
        return _checked_near_transfer(block, final, returns)
    if block.jumpkind in ("Ijk_Call", "Ijk_Ret") or any(final.group(group) for group in transfers[:-1]):
        return _stale_census("retained service boundary is not an admitted native INT")
    return _ordinary_successor_refusal(block, final)


def _ordinary_successor_refusal(
    block: ServiceBlockEnding, final: capstone.CsInsn,
) -> TerminalRefusal | None:
    """Authenticate ordinary fallthrough/direct-jump edges before the census."""
    if block.next_target is None:
        return None  # Fault outcome and fault-site evidence are checked separately.
    if real16_guarded_targets(final) is not None:
        return _stale_census("guarded real16 successor requires semantic rederivation")
    expected = final.address + final.size
    if final.group(capstone.CS_GRP_JUMP):
        operands = final.operands
        if final.id != decoded_ids.X86_INS_JMP or len(operands) != 1 or operands[0].type != decoded_ids.X86_OP_IMM:
            return _stale_census("ordinary successor lacks a supported native direct-jump target")
        expected = int(operands[0].imm)
    if block.next_target != expected:
        return _stale_census("ordinary successor disagrees with native instruction semantics")
    return None


def _closing_interrupt_refusal(
    block: ServiceBlockEnding, site: int, vector: int, *,
    terminal_site: int | None, terminal_target: int | None, fault_outcome: bool,
) -> TerminalRefusal | None:
    """Authenticate the closing interrupt against the terminal or fault outcome."""
    if fault_outcome:
        if block.next_target is not None or vector not in (DOS_VECTOR, VIDEO_VECTOR):
            return _stale_census("fault boundary claims a successor or unsupported dispatch")
        return None
    if terminal_site is None:
        return _stale_census("trace closes on a boundary its outcome does not declare")
    if vector != DOS_VECTOR or site != terminal_site or block.next_target != terminal_target:
        return _stale_census("closing native INT does not bind the declared DOS termination site")
    return None


def _declared_returning_boundary(
    site: int, vector: int, *, version_policy: VersionPolicy | None,
    video_policy: VideoQueryPolicy | None,
) -> ReturningBoundary | TerminalRefusal:
    """Project one authenticated returning vector through its declared contract."""
    if vector == DOS_VECTOR and version_policy is not None:
        return ReturningBoundary(
            site, vector, VERSION_FUNCTION, ProgramEventKind.DOS_VERSION,
            version_event_data(version_policy),
        )
    if vector == VIDEO_VECTOR and video_policy is not None:
        return ReturningBoundary(
            site, vector, VIDEO_FUNCTION, ProgramEventKind.BIOS_VIDEO_QUERY,
            video_query_event_data(video_policy),
        )
    return _stale_census(f"executed INT at {hex(site)} lacks a declared returning contract")


def _census_block(
    block: ServiceBlockEnding, native: tuple[int, int] | None, *, is_last: bool,
    version_policy: VersionPolicy | None, video_policy: VideoQueryPolicy | None,
    terminal_site: int | None, terminal_target: int | None, fault_outcome: bool,
) -> ReturningBoundary | TerminalRefusal | None:
    """Classify one byte-authenticated block without trusting its transfer tag."""
    if native is None:
        if is_last and terminal_site is not None:
            return _stale_census("declared terminal outcome lacks its native interrupt")
        if not is_last and block.jumpkind not in _MIDDLE_JUMPKINDS:
            return _stale_census("middle block has a non-admitted transfer")
        return None
    site, vector = native
    if is_last:
        return _closing_interrupt_refusal(
            block, site, vector, terminal_site=terminal_site,
            terminal_target=terminal_target, fault_outcome=fault_outcome,
        )
    if block.next_target != site + 2:
        return _stale_census("returning native INT does not continue at its exact fallthrough")
    return _declared_returning_boundary(
        site, vector, version_policy=version_policy, video_policy=video_policy,
    )


def returning_service_census(
    endings: tuple[ServiceBlockEnding, ...],
    read: Callable[[int, int], bytes | None],
    *,
    version_policy: VersionPolicy | None,
    video_policy: VideoQueryPolicy | None,
    terminal_site: int | None,
    terminal_target: int | None,
    fault_outcome: bool,
    limits: NativeDecodeLimits = DEFAULT_NATIVE_LIMITS,
) -> tuple[ReturningBoundary, ...] | TerminalRefusal:
    """Derive every returning INT from bounded native decode in execution order.

    Retained transfer tags alone cannot admit or suppress a service. Decode
    each complete block from authenticated bytes, reject hidden earlier control
    transfers, and require exact instruction-aligned INT endings and successor
    continuity. The declared native terminal/fault closes the census. Receipts
    are checked separately against this independently derived denominator.
    """
    if not endings or len(endings) > limits.max_blocks:
        return _stale_census("block census is empty or exceeds the existing block budget")
    if fault_outcome and terminal_site is not None:
        return _stale_census("trace claims a processor fault and terminal site together")
    boundaries: list[ReturningBoundary] = []
    returns: list[int] = []
    for index, block in enumerate(endings):
        is_last = index == len(endings) - 1
        if not is_last and block.next_target != endings[index + 1].address:
            return _stale_census("block does not continue to its recorded successor")
        native = _native_interrupt_boundary(block, read, limits, returns)
        if isinstance(native, TerminalRefusal):
            return native
        boundary = _census_block(
            block, native, is_last=is_last, version_policy=version_policy,
            video_policy=video_policy, terminal_site=terminal_site,
            terminal_target=terminal_target, fault_outcome=fault_outcome,
        )
        if isinstance(boundary, TerminalRefusal):
            return boundary
        if boundary is not None:
            boundaries.append(boundary)
    return tuple(boundaries)


def verify_returning_receipts(
    events: tuple[TerminalServiceEvent, ...],
    endings: tuple[ServiceBlockEnding, ...],
    read: Callable[[int, int], bytes | None],
    *,
    version_policy: VersionPolicy | None,
    video_policy: VideoQueryPolicy | None,
    terminal_site: int | None,
    terminal_target: int | None,
    fault_outcome: bool,
    outputs: int,
    counters: FactCounters,
    limits: NativeDecodeLimits = DEFAULT_NATIVE_LIMITS,
) -> TerminalRefusal | None:
    """Require the retained receipts to answer the executed-boundary census.

    The census — re-derived from the authenticated block evidence and the
    declared selectors — fixes the denominator: exactly one receipt per
    executed returning boundary, in receipt order, with its site, vector,
    function, kind and declared payload all re-derived rather than trusted.
    Count equality plus positional binding refutes removed, duplicated,
    reordered, mis-sited and mis-payloaded receipt lists alike, while
    legitimate repeated dispatches keep their per-occurrence receipts. The
    closed fact counters must also re-derive from the admitted evidence —
    ``raw``/``normalized`` count every block plus every boundary, the
    outcome is the one extra classified fact, every boundary and output
    must materialize, and nothing may fail silently — so a forged counter
    set refuses as ``STALE_EVIDENCE``.
    """
    census = returning_service_census(
        endings,
        read,
        version_policy=version_policy,
        video_policy=video_policy,
        terminal_site=terminal_site,
        terminal_target=terminal_target,
        fault_outcome=fault_outcome,
        limits=limits,
    )
    if isinstance(census, TerminalRefusal):
        return census
    if len(events) != len(census):
        return TerminalRefusal(
            TerminalRefusalKind.STALE_EVIDENCE,
            f"returning-service census admits {len(census)} executed boundaries "
            f"but the trace retains {len(events)} receipts",
        )
    for index, (event, boundary) in enumerate(zip(events, census, strict=True)):
        if (
            event.address != boundary.site
            or event.vector != boundary.vector
            or event.function != boundary.function
            or event.kind is not boundary.kind
        ):
            return TerminalRefusal(
                TerminalRefusalKind.STALE_EVIDENCE,
                f"receipt {index} does not bind the executed boundary at "
                f"{hex(boundary.site)}",
            )
        if event.data != boundary.receipt:
            return TerminalRefusal(
                TerminalRefusalKind.STALE_EVIDENCE,
                f"receipt at {hex(boundary.site)} does not re-derive from the "
                "declared environment",
            )
    evidence = len(endings) + len(census)
    expected = FactCounters(
        raw_fact_count=evidence,
        normalized_fact_count=evidence,
        classified_fact_count=evidence + 1,
        materialized_count=outputs + len(census),
        failure_count=0,
    )
    if counters != expected:
        return TerminalRefusal(
            TerminalRefusalKind.STALE_EVIDENCE,
            "trace fact counters do not re-derive from the admitted evidence census",
        )
    return None
