# cython: language_level=3, infer_types=True
"""Retain request-local decoded x86-16 block evidence.

Layer: Frontend.
Responsibility: reuse exact Capstone block requests, prefer closed direct byte
decoding, and preserve the legacy VEX-backed factory as a fail-closed fallback.
"""

from __future__ import annotations

import builtins
import dataclasses
from collections.abc import Iterable, Sequence
from enum import Enum
from typing import Any, Protocol, cast

import cython
from angr import Project
from cle.backends.externs import ExternObject

from .frontend_capstone_decode import decode_bounded_capstone_block_8616
from .frontend_instruction_kinds import is_x86_16_call_mnemonic_8616


class _InstructionBoundary8616(Protocol):
    """angr wrapper fields for one decoded Capstone instruction."""

    address: cython.longlong
    mnemonic: str


class _CapstoneBoundary8616(Protocol):
    """Decoded instruction sequence exposed by an angr block."""

    insns: Sequence[_InstructionBoundary8616]


class _BlockBoundary8616(Protocol):
    """angr block fields consumed by the frontend inventory."""

    capstone: _CapstoneBoundary8616


class _FactoryBoundary8616(Protocol):
    """Dynamic angr block factory boundary."""

    def block(
        self,
        addr: cython.longlong,
        *,
        opt_level: cython.longlong,
        num_inst: int | None = None,
    ) -> _BlockBoundary8616:
        """Decode one block at ``addr``."""
        ...


class _MainObjectBoundary8616(Protocol):
    """Loaded-image upper bound required by direct decoding."""

    max_addr: cython.longlong


class _LoaderBoundary8616(Protocol):
    """Loaded project image required by direct decoding."""

    main_object: _MainObjectBoundary8616


class _ProjectBoundary8616(Protocol):
    """Dynamic project boundary used by the block inventory."""

    factory: _FactoryBoundary8616
    loader: _LoaderBoundary8616
    _inertia_decoded_block_inventories_8616: dict[DecodedBlockRequest8616, DecodedBlockEvidence8616]


class _FunctionBoundary8616(Protocol):
    """Third-party recovered-function fields used for CFG instruction inventory."""

    blocks: Iterable[_BlockBoundary8616]
    block_addrs_set: Iterable[cython.longlong]
    project: _ProjectBoundary8616


@dataclasses.dataclass(frozen=True, )
class DecodedBlockRequest8616:
    """Exact request identity for one request-local frontend block decode."""

    address: cython.longlong
    instruction_limit: int | None
    optimization_level: cython.longlong


class DecodedBlockStatus8616(Enum):
    """Typed outcome of one immutable frontend block decode request."""

    DECODED = "decoded"
    REFUSED = "refused"


@dataclasses.dataclass(frozen=True, )
class DecodedBlockEvidence8616:
    """Cached instructions or a deterministic decode refusal."""

    request: DecodedBlockRequest8616
    status: DecodedBlockStatus8616
    instructions: tuple[_InstructionBoundary8616, ...]
    block: object | None
    failure_type: type[Exception] | None
    failure_message: str | None


@cython.ccall
def _raise_cached_decode_failure_8616(evidence: DecodedBlockEvidence8616) -> None:
    """Re-raise a cached refusal without retaining a traceback object."""
    failure_type = evidence.failure_type or RuntimeError
    message = evidence.failure_message or "cached x86-16 block decode refusal"
    try:
        failure = failure_type(message)
    except Exception:
        failure = RuntimeError(f"{failure_type.__name__}: {message}")
    raise failure


@cython.ccall
def _refuse_synthetic_memory_8616(project: object, address: cython.longlong) -> None:
    """Reject CLE external stubs before any cache, direct decode or VEX fallback."""
    # CLE's external object contains synthetic stubs, not input-program bytes.
    # Limit this adapter check to actual angr projects; standalone byte decoders
    # use the narrower factory protocol and have no CLE object ownership model.
    if isinstance(project, Project) and isinstance(project.loader.find_object_containing(address), ExternObject):
        raise ValueError("synthetic external memory is not binary instruction evidence")


@cython.ccall
def collect_decoded_block_evidence_8616(
    project: object,
    address: cython.longlong,
    *,
    num_inst: int | None = None,
    opt_level: cython.longlong = 0,
) -> DecodedBlockEvidence8616:
    """Collect one exact request, using VEX only when direct decode refuses."""
    block: object | None
    cached: object
    _refuse_synthetic_memory_8616(project, address)
    boundary = cast(_ProjectBoundary8616, project)
    request = DecodedBlockRequest8616(int(address), num_inst, int(opt_level))
    try:
        inventories = boundary._inertia_decoded_block_inventories_8616
    except AttributeError:
        inventories = {}
        boundary._inertia_decoded_block_inventories_8616 = inventories
    cached = inventories.get(request)
    if cached is not None:
        if cached.status is DecodedBlockStatus8616.DECODED:
            return cached
        _raise_cached_decode_failure_8616(cached)

    block = None
    instructions: tuple[Any, ...] = ()
    if num_inst is None and opt_level == 0:
        try:
            region_end = int(boundary.loader.main_object.max_addr) + 1
        except (AttributeError, TypeError, ValueError):
            region_end = address
        direct = decode_bounded_capstone_block_8616(project, address, region_end)
        if direct.complete and direct.block is not None:
            block = direct.block
            instructions = cast(tuple[Any, ...], direct.block.instructions)
    if block is None:
        try:
            if num_inst is None:
                lifted_block = boundary.factory.block(address, opt_level=opt_level)
            else:
                lifted_block = boundary.factory.block(
                    address,
                    num_inst=num_inst,
                    opt_level=opt_level,
                )
        except Exception as exc:
            inventories[request] = DecodedBlockEvidence8616(
                request=request,
                status=DecodedBlockStatus8616.REFUSED,
                instructions=(),
                block=None,
                failure_type=type(exc),
                failure_message=str(exc),
            )
            raise
        block = lifted_block
        instructions = tuple(lifted_block.capstone.insns)
    evidence = DecodedBlockEvidence8616(
        request=request,
        status=DecodedBlockStatus8616.DECODED,
        instructions=instructions,
        block=block,
        failure_type=None,
        failure_message=None,
    )
    inventories[request] = evidence
    return evidence


@cython.ccall
def decoded_block_instructions_8616(
    project: object,
    address: cython.longlong,
    *,
    num_inst: int | None = None,
    opt_level: cython.longlong = 0,
) -> tuple[_InstructionBoundary8616, ...]:
    """Return instructions from one exact typed frontend decode request."""
    return collect_decoded_block_evidence_8616(
        project,
        address,
        num_inst=num_inst,
        opt_level=opt_level,
    ).instructions


@cython.ccall
def _fold_instructions_by_address_8616(
    by_address: dict[int, _InstructionBoundary8616], instructions: Iterable[_InstructionBoundary8616]
) -> None:
    """Fold decoded instructions into one address-ordered inventory."""
    instruction: _InstructionBoundary8616
    for instruction in instructions:
        try:
            address = instruction.address
        except AttributeError:
            continue
        if isinstance(address, int):
            by_address.setdefault(address, instruction)


def decoded_function_instructions_8616(function: object) -> tuple[Any, ...]:
    """Return one address-ordered instruction inventory for a recovered function."""
    block: object
    block_addr: object
    boundary = cast(_FunctionBoundary8616, function)
    try:
        blocks = tuple(boundary.blocks)
    except Exception:
        blocks = ()

    by_address: dict[cython.longlong, Any] = {}
    if blocks:
        for block in blocks:
            try:
                instructions = tuple(block.capstone.insns)
            except (AttributeError, TypeError):
                continue
            _fold_instructions_by_address_8616(by_address, instructions)
        return tuple(by_address[address] for address in builtins.iter(sorted(by_address)))

    try:
        project = boundary.project
        block_addrs = tuple(
            sorted(address for address in iter(boundary.block_addrs_set) if isinstance(address, int))
        )
    except (AttributeError, TypeError):
        return ()
    for block_addr in block_addrs:
        try:
            instructions = decoded_block_instructions_8616(project, block_addr, opt_level=0)
        except Exception:
            continue
        _fold_instructions_by_address_8616(by_address, instructions)
    return tuple(by_address[address] for address in builtins.iter(sorted(by_address)))


@cython.ccall
def decoded_function_callsite_addresses_8616(function: object) -> tuple[cython.longlong, ...]:
    """Return every exact near or far call address decoded from one function CFG."""
    instruction: object
    callsites: list[cython.longlong] = []
    for instruction in decoded_function_instructions_8616(function):
        try:
            address = instruction.address
            mnemonic = instruction.mnemonic
        except AttributeError:
            continue
        if (
            isinstance(address, int)
            and isinstance(mnemonic, str)
            and is_x86_16_call_mnemonic_8616(mnemonic)
        ):
            callsites.append(address)
    return tuple(callsites)


__all__ = [
    "DecodedBlockEvidence8616",
    "DecodedBlockRequest8616",
    "DecodedBlockStatus8616",
    "collect_decoded_block_evidence_8616",
    "decoded_block_instructions_8616",
    "decoded_function_callsite_addresses_8616",
    "decoded_function_instructions_8616",
]
