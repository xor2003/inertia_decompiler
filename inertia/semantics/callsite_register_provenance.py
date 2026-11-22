# cython: language_level=3, infer_types=True
"""Recover exact register sources at decoded instruction boundaries.

Layer: Recovery metadata.
Responsibility: collect decoded register-transfer facts and delegate cross-CFG
source identity to the Alias owner. Callsite recovery is a compatibility
consumer of the generic instruction-boundary proof.
Forbidden: source/COD/rendered-C inference or semantic materialization.

Package ownership contract (canonical inertia/semantics package):
Layer: Semantics.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations
import typing
import cython

from typing import Protocol, cast

from inertia.alias.call_register_roles import call_role_preserves_register_8616
from inertia.alias.register_reaching_source import (
    RegisterBlockTransfer8616,
    RegisterBlockTransferKind8616,
    RegisterReachingSourceResult8616,
    callsite_source_reads_memory_8616,
    resolve_register_reaching_source_8616,
)
from inertia.frontend.x86_16.frontend_instruction_kinds import is_x86_16_call_mnemonic_8616
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from inertia.semantics.call_register_roles import (
    build_callsite_register_role_fact_8616,
)
from inertia.semantics.register_value_preservation import (
    decoded_instruction_preserves_register_value_8616,
)

from .callsite_register_instruction_facts import (
    DecodedInstructionFactSurface8616,
    instruction_writes_memory_8616,
    instruction_writes_register_8616,
    register_replacement_source_8616,
    register_storage_snapshot_source_8616,
)
from .register_source_block_inventory import (
    RegisterSourceBlockInventory8616,
    collect_register_source_block_inventory_8616,
)
import operator
import os

__all__ = (
    "recover_callsite_register_source_8616",
    "recover_register_source_before_instruction_8616",
)


class _Function8616(Protocol):
    """angr function fields consumed by exact register-source recovery."""

    addr: cython.longlong
    project: object


#: Preservation memo keyed by (project, callsite, register, inventory)
#: identities; each entry pins the project and inventory objects so the ids
#: stay unique while entries live. One binding pass asks the same call's
#: preservation repeatedly — every analyzed sink prefix re-asks each earlier
#: call — and the role fact is pure in these inputs with conservative
#: monotone verdicts (an early unknown stays a kill; proven preservation is
#: byte-bound and never revoked), so the repeat collapses.
_CALL_PRESERVES_MEMO_8616: dict[object, object] = {}


def reset_call_preservation_memo_8616() -> None:
    """Clear the call-preservation memo at one binding pass's start.

    The memo is valid for the synchronous duration of one alias binding
    pass, where the project's KB state is stable; a pass boundary may
    enrich callee evidence, so each pass re-derives fresh verdicts.
    """
    _CALL_PRESERVES_MEMO_8616.clear()


@cython.ccall
def _call_instruction_preserves_register_8616(
    project: object,
    instruction: DecodedInstructionFactSurface8616,
    register: object,
    caller_inventory: RegisterSourceBlockInventory8616 | None,
) -> cython.bint:
    """Prove one call instruction leaves ``register`` intact.

    The decision delegates to the canonical Alias consumer over the exact
    call register-role fact: complete may-clobber evidence may preserve a
    register; unknown, refused or spoiled bits always kill. Caller-dead,
    input and result roles never stand in for preservation.
    """
    try:
        callsite_addr = instruction.address
    except AttributeError:
        callsite_addr = None
    if not isinstance(callsite_addr, int) or isinstance(callsite_addr, bool):
        callsite_addr = None
    memo_key = (id(project), callsite_addr, register, id(caller_inventory))
    memo_entry = _CALL_PRESERVES_MEMO_8616.get(memo_key)
    if (memo_entry is not None and memo_entry[0] is project
            and memo_entry[1] is caller_inventory):
        return memo_entry[2]
    target = resolve_direct_call_target_from_instruction_8616(
        project,
        instruction,
    )
    fact = build_callsite_register_role_fact_8616(
        project,
        callsite_addr=callsite_addr,
        target_addr=target,
        caller_inventory=caller_inventory,
    )
    verdict = call_role_preserves_register_8616(fact, register)
    if len(_CALL_PRESERVES_MEMO_8616) > 4096:
        _CALL_PRESERVES_MEMO_8616.clear()
    _CALL_PRESERVES_MEMO_8616[memo_key] = (project, caller_inventory, verdict)
    return verdict


@cython.ccall
def _register_write_transfer_8616(
    instruction: DecodedInstructionFactSurface8616,
    register: object,
) -> object:
    """Classify one non-call register write as replace, kill, or untouched."""
    replacement: object
    if not instruction_writes_register_8616(instruction, register):
        return None
    if decoded_instruction_preserves_register_value_8616(instruction, register):
        return None
    replacement = register_replacement_source_8616(instruction, register)
    if replacement is None:
        return RegisterBlockTransferKind8616.KILL, None
    return RegisterBlockTransferKind8616.REPLACE, replacement


@cython.ccall
def _block_transfer_8616(
    project: object,
    instructions: object,
    register: object,
    caller_inventory: RegisterSourceBlockInventory8616 | None = None,
) -> tuple[RegisterBlockTransferKind8616, tuple[object, ...] | None, cython.bint]:
    """Collect one ordered block-prefix transfer from decoded instructions."""
    storage_source: object
    write_transfer: object
    instruction: object
    kind = RegisterBlockTransferKind8616.PRESERVE
    source: object = None
    clobbers_memory_sources = False
    for instruction in instructions:
        mnemonic = instruction.mnemonic.lower()
        writes_memory = instruction_writes_memory_8616(instruction) or is_x86_16_call_mnemonic_8616(mnemonic)
        if writes_memory:
            if kind is RegisterBlockTransferKind8616.REPLACE and callsite_source_reads_memory_8616(source):
                kind = RegisterBlockTransferKind8616.KILL
                source = None
            elif kind is RegisterBlockTransferKind8616.PRESERVE:
                clobbers_memory_sources = True
        storage_source = register_storage_snapshot_source_8616(instruction, register)
        if storage_source is not None:
            kind = RegisterBlockTransferKind8616.REPLACE
            source = storage_source
            clobbers_memory_sources = False
            continue
        if is_x86_16_call_mnemonic_8616(mnemonic):
            if not _call_instruction_preserves_register_8616(
                project, instruction, register, caller_inventory
            ):
                kind = RegisterBlockTransferKind8616.KILL
                source = None
                clobbers_memory_sources = False
            continue
        write_transfer = _register_write_transfer_8616(instruction, register)
        if write_transfer is None:
            continue
        kind, source = write_transfer
        clobbers_memory_sources = False
    return kind, source, clobbers_memory_sources


#: Full-block transfer cache keyed by inventory identity; each entry
#: pins its inventory so the id stays unique while entries live.
_FULL_BLOCK_TRANSFER_CACHE_8616: dict[cython.longlong, tuple[object, dict[tuple[object, object], tuple[object, object, cython.bint]]]] = {}
#: Diagnostic counters for the full-block transfer cache (env-gated reads).
_REACHING_CACHE_STATS_8616 = {"calls": 0, "hits": 0, "cold": 0, "sink_computes": 0, "seconds": 0.0}


#: Exact-source memo keyed by (id(function), instruction_addr, register); each
#: entry pins the function object so the id stays unique while entries live.
#: Recovery is pure in these inputs (decoded facts and CFG topology are
#: immutable during one decompile), so repeated requests for one producer
#: collapse — the binding layer's update/zero-extension paths re-recover keys
#: the primary path already proved (CMP16 main: bind 17.9s -> single pass).
_RECOVER_BEFORE_MEMO_8616: dict[object, object] = {}


#: Content-identity memo keyed by (function addr, instruction, register);
#: entries pin the sampled function and its block-address set, so a hit
#: requires the same block surface (regenerated function objects of one
#: generation share decoded content while scoped views differ).
_RECOVER_ADDR_MEMO_8616: dict[object, object] = {}


@cython.ccall
def recover_register_source_before_instruction_8616(
    function: object,
    *,
    instruction_addr: cython.longlong,
    register: object,
) -> RegisterReachingSourceResult8616:
    """Prove one register source reaches an exact instruction on every path."""
    memo_key = (id(function), instruction_addr, register)
    memo_entry = _RECOVER_BEFORE_MEMO_8616.get(memo_key)
    if memo_entry is not None and memo_entry[0] is function and memo_entry[1] is register:
        return memo_entry[2]
    result = _recover_register_source_before_instruction_uncached_8616(
        function,
        instruction_addr=instruction_addr,
        register=register,
    )
    if len(_RECOVER_BEFORE_MEMO_8616) > 1024:
        _RECOVER_BEFORE_MEMO_8616.clear()
    _RECOVER_BEFORE_MEMO_8616[memo_key] = (function, register, result)
    return result


@cython.ccall
def _recover_register_source_before_instruction_uncached_8616(
    function: object,
    *,
    instruction_addr: cython.longlong,
    register: object,
) -> RegisterReachingSourceResult8616:
    """Compute one register-source proof without the exact-source memo."""
    sink_addr: object
    block: object
    instruction: object
    boundary = cast(_Function8616, function)
    try:
        project = boundary.project
        entry_addr = boundary.addr
    except (AttributeError, TypeError):
        return resolve_register_reaching_source_8616((), entry_addr=0, sink_addr=0)
    addr_memo_key = (entry_addr, instruction_addr, register)
    addr_memo = _RECOVER_ADDR_MEMO_8616.get(addr_memo_key)
    if addr_memo is not None:
        pinned_function, pinned_blocks, pinned_result = addr_memo
        inventory = collect_register_source_block_inventory_8616(function)
        current_blocks: object = None
        if inventory.complete:
            current_addr_set: set = set()
            for block in inventory.blocks:
                current_addr_set.add(block.block_addr)
            current_blocks = frozenset(current_addr_set)
        if (current_blocks is not None
                and pinned_function.addr == entry_addr
                and current_blocks == pinned_blocks):
            return pinned_result
    inventory = collect_register_source_block_inventory_8616(function)
    if not inventory.complete or operator.ne(inventory.function_addr, entry_addr):
        return resolve_register_reaching_source_8616(
            (),
            entry_addr=entry_addr,
            sink_addr=0,
        )
    # A non-sink block's transfer covers its FULL instruction tuple (the
    # sink break never fires there), and that transfer is pure in
    # (inventory, register, block). Many reaching requests share one
    # inventory, so caching full-block transfers per register removes the
    # per-request re-analysis of every block (CMP16 main: hundreds of
    # condition operands over one function; 65s -> seconds). The cache
    # pins the inventory object, so its id cannot be reused while entries
    # are live; a changed function graph mints a new inventory object and
    # therefore a fresh cache.
    import time as _rp_time
    _rp_t0 = _rp_time.perf_counter()
    _REACHING_CACHE_STATS_8616["calls"] += 1
    cache_entry = _FULL_BLOCK_TRANSFER_CACHE_8616.get(id(inventory))
    if cache_entry is None or cache_entry[0] is not inventory:
        cache_entry = (inventory, {})
        _FULL_BLOCK_TRANSFER_CACHE_8616[id(inventory)] = cache_entry
    if len(_FULL_BLOCK_TRANSFER_CACHE_8616) > 8:
        _FULL_BLOCK_TRANSFER_CACHE_8616.clear()
        _FULL_BLOCK_TRANSFER_CACHE_8616[id(inventory)] = cache_entry
    full_block_transfers = cache_entry[1]
    transfers: list[RegisterBlockTransfer8616] = []
    sink_addr = None
    for block in inventory.blocks:
        prefix: list[DecodedInstructionFactSurface8616] = []
        for instruction in cast(tuple[DecodedInstructionFactSurface8616, ...], block.instructions):
            if operator.eq(instruction.address, instruction_addr):
                if sink_addr is not None:
                    return resolve_register_reaching_source_8616(
                        (),
                        entry_addr=entry_addr,
                        sink_addr=0,
                    )
                sink_addr = block.block_addr
                break
            prefix.append(instruction)
        if sink_addr == block.block_addr or sink_addr is None:
            _REACHING_CACHE_STATS_8616["sink_computes"] += 1
            kind, source, clobbers_memory_sources = _block_transfer_8616(
                project,
                tuple(prefix),
                register,
                caller_inventory=inventory,
            )
            if sink_addr is None:
                cache_key = (block.block_addr, register)
                full_block_transfers[cache_key] = (
                    kind,
                    source,
                    clobbers_memory_sources,
                )
        else:
            cached_transfer = full_block_transfers.get((block.block_addr, register))
            if cached_transfer is not None:
                _REACHING_CACHE_STATS_8616["hits"] += 1
                kind, source, clobbers_memory_sources = cached_transfer
            else:
                _REACHING_CACHE_STATS_8616["cold"] += 1
                kind, source, clobbers_memory_sources = _block_transfer_8616(
                    project,
                    tuple(prefix),
                    register,
                    caller_inventory=inventory,
                )
                full_block_transfers[(block.block_addr, register)] = (
                    kind,
                    source,
                    clobbers_memory_sources,
                )
        transfers.append(
            RegisterBlockTransfer8616(
                block.block_addr,
                block.predecessors,
                kind,
                source,
                clobbers_memory_sources,
            )
        )
    _REACHING_CACHE_STATS_8616["seconds"] += _rp_time.perf_counter() - _rp_t0
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES") and _REACHING_CACHE_STATS_8616["calls"] % 50 == 0:
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
            _rp_f.write("[pass] REACH stats %r\n" % (dict(_REACHING_CACHE_STATS_8616),))
    if sink_addr is None:
        result = resolve_register_reaching_source_8616((), entry_addr=entry_addr, sink_addr=0)
    else:
        result = resolve_register_reaching_source_8616(
            tuple(transfers),
            entry_addr=entry_addr,
            sink_addr=sink_addr,
        )
    if len(_RECOVER_ADDR_MEMO_8616) > 1024:
        _RECOVER_ADDR_MEMO_8616.clear()
    pinned_addr_set: set = set()
    for block in inventory.blocks:
        pinned_addr_set.add(block.block_addr)
    _RECOVER_ADDR_MEMO_8616[addr_memo_key] = (
        function,
        frozenset(pinned_addr_set),
        result,
    )
    return result


@cython.ccall
def recover_callsite_register_source_8616(
    function: object,
    *,
    push_instruction_addr: cython.longlong,
    register: object,
) -> RegisterReachingSourceResult8616:
    """Prove one register source reaches an exact argument PUSH on every path."""
    return recover_register_source_before_instruction_8616(
        function,
        instruction_addr=push_instruction_addr,
        register=register,
    )
