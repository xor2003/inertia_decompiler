# cython: language_level=3, infer_types=True
"""Prove exact register-definition identity at a condition boundary.

Layer: Alias.
Responsibility: join decoded register writes over the complete function CFG,
retaining a definition only when it reaches the requested boundary on all paths.
No AST inspection, expression substitution, or rendered-code recovery belongs here.
Owns storage identity across register-definition joins.
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from enum import StrEnum
from typing import cast

import cython
from capstone.x86_const import X86_OP_REG

from inertia.frontend.x86_16.frontend_instruction_kinds import is_x86_16_call_mnemonic_8616
from inertia.ir.condition_ir import ConditionIR
from inertia.semantics import callsite_register_provenance
from inertia.semantics.callsite_register_instruction_facts import DecodedInstructionFactSurface8616
from inertia.semantics.register_source_block_inventory import RegisterSourceBlockInventory8616
from inertia.semantics.register_value_preservation import decoded_register_bit_effects_8616

from .condition_register_bindings import condition_self_test_register_binding_8616
from .domains import register_view_for_name
from .register_reaching_source import (
    RegisterBlockTransfer8616,
    RegisterBlockTransferKind8616,
    RegisterReachingSourceResult8616,
    RegisterReachingSourceVerdict8616,
    resolve_register_reaching_source_8616,
)


@dataclasses.dataclass(frozen=True, )
class ConditionRegisterDefinition8616:
    """One exact definition address and the Alias join's evidence ledger."""

    instruction_addr: int | None
    evidence: RegisterReachingSourceResult8616


@cython.ccall
def _transfer_kind(
    instruction: DecodedInstructionFactSurface8616,
    register: str,
    size: cython.longlong,
    candidate_addrs: frozenset[int],
    inventory: RegisterSourceBlockInventory8616,
    storage_project: object | None,
) -> RegisterBlockTransferKind8616:
    """Calls require a represented result or a proven preserved storage view."""
    effects: object
    effects = decoded_register_bit_effects_8616(instruction, register)
    is_call = is_x86_16_call_mnemonic_8616(str(instruction.mnemonic).lower())
    full_write = effects is not None and operator.eq(effects[1], (1 << (size * 8)) - 1)
    represented_definition = instruction.address in candidate_addrs
    if represented_definition and (full_write or is_call):
        return RegisterBlockTransferKind8616.REPLACE
    if is_call and storage_project is not None:
        view = register_view_for_name(register.lower())
        if (
            view is not None and view.bit_width == size * 8
            and callsite_register_provenance._call_instruction_preserves_register_8616(
                storage_project, instruction, register, inventory,
            )
        ):
            # Preserve the incoming token, including an earlier kill.
            return RegisterBlockTransferKind8616.PRESERVE
    if is_call or effects is None or effects[1]:
        return RegisterBlockTransferKind8616.KILL
    return RegisterBlockTransferKind8616.PRESERVE


@cython.ccall
def _result(evidence: RegisterReachingSourceResult8616) -> ConditionRegisterDefinition8616:
    """Expose the definition coordinate only for a proven Alias source."""
    source: object
    source = evidence.source
    address = (
        source[1]
        if evidence.verdict is RegisterReachingSourceVerdict8616.PROVEN
        and source is not None
        else None
    )
    return ConditionRegisterDefinition8616(
        address if isinstance(address, int) else None,
        evidence,
    )


def _transfer_source_8616(
    effect: RegisterBlockTransferKind8616,
    instruction: DecodedInstructionFactSurface8616,
    register: str, size: int, shared_storage: bool,
) -> tuple[RegisterBlockTransferKind8616, tuple[object, ...] | None]:
    """Join storage tokens across definitions, but refuse implicit call clobbers."""
    if shared_storage and is_x86_16_call_mnemonic_8616(str(instruction.mnemonic).lower()):
        return RegisterBlockTransferKind8616.KILL, None
    if effect is not RegisterBlockTransferKind8616.REPLACE:
        return effect, None
    if shared_storage:
        return effect, ("storage", register.lower(), size)
    return effect, ("definition", instruction.address)


def _resolve_definition_tokens_8616(
    inventory: RegisterSourceBlockInventory8616,
    *,
    instruction_addr: cython.longlong,
    register: str,
    size: cython.longlong,
    candidate_addrs: frozenset[int],
    shared_storage: cython.bint = False,
    storage_project: object | None = None,
    preserve_self_test: bool = False,
) -> RegisterReachingSourceResult8616:
    """Resolve a represented full-register definition, never nearest address.

    Query prefixes are separate sinks. Original blocks retain their full effects,
    including writes after the query that can reach it on a later loop iteration.
    Unknown call effects and unrepresented writes conservatively kill identity.
    """
    prefix: object
    block: object
    instruction: object
    refused = resolve_register_reaching_source_8616((), entry_addr=0, sink_addr=0)
    if not inventory.complete or size <= 0:
        return refused
    sink_addr = max(block.block_addr for block in iter(inventory.blocks)) + 1
    transfers: list[RegisterBlockTransfer8616] = []
    prefix = None
    entry_addr = inventory.function_addr
    for block in inventory.blocks:
        kind = RegisterBlockTransferKind8616.PRESERVE
        source: object = None
        for instruction in cast(tuple[DecodedInstructionFactSurface8616, ...], block.instructions):
            if operator.eq(instruction.address, instruction_addr):
                if prefix is not None:
                    return refused
                prefix = RegisterBlockTransfer8616(sink_addr, block.predecessors, kind, source)
                if operator.eq(block.block_addr, inventory.function_addr):
                    # The first entry has unknown state even when a backedge exists.
                    entry_addr = sink_addr
                if preserve_self_test:
                    # The full block also feeds later iterations of the same loop.
                    continue
            effect = _transfer_kind(
                instruction, register, size, candidate_addrs, inventory, storage_project if shared_storage else None,
            )
            if effect is RegisterBlockTransferKind8616.PRESERVE:
                continue
            kind, source = _transfer_source_8616(effect, instruction, register, size, shared_storage)
        transfers.append(RegisterBlockTransfer8616(block.block_addr, block.predecessors, kind, source))
    if prefix is None:
        return refused
    transfers.append(prefix)
    return resolve_register_reaching_source_8616(
        tuple(transfers), entry_addr=entry_addr, sink_addr=sink_addr,
    )


@cython.ccall
def resolve_condition_register_definition_8616(
    inventory: RegisterSourceBlockInventory8616,
    *, instruction_addr: cython.longlong, register: str, size: cython.longlong,
    candidate_addrs: frozenset[int],
) -> ConditionRegisterDefinition8616:
    """Prove one unchanged value definition reaches the condition producer."""
    return _result(_resolve_definition_tokens_8616(
        inventory, instruction_addr=instruction_addr, register=register,
        size=size, candidate_addrs=candidate_addrs,
    ))


class LogicalRegisterIdentity8616(StrEnum):
    """A word-sized logical producer whose two inputs refer to the same register."""

    AND = "and"
    OR = "or"


def logical_register_identity_8616(
    condition: ConditionIR, register: str, size: int, bind: int,
) -> LogicalRegisterIdentity8616 | None:
    """Identify the tested lane before admitting any C or decoded identity witness."""
    binding = condition_self_test_register_binding_8616(condition)
    if not isinstance(binding, tuple) or size != 2 or bind != condition.producer_insn or binding[0] != register.lower():
        return None
    semantics = condition.producer_semantics
    if not isinstance(semantics, tuple):
        return None
    return {"and_reg_reg16": LogicalRegisterIdentity8616.AND, "or_reg_reg16": LogicalRegisterIdentity8616.OR}.get(
        semantics[0],
    )


def _decoded_self_test_8616(
    instruction: DecodedInstructionFactSurface8616,
    identity: LogicalRegisterIdentity8616,
    register: str,
    size: int,
) -> bool:
    """Cross-check a logical identity against both operands of the native instruction."""
    if size != 2 or str(instruction.mnemonic).lower() != identity.value:
        return False
    operands = instruction.insn.operands
    return len(operands) == 2 and all(
        operand.type == X86_OP_REG and operand.size == size
        and instruction.insn.reg_name(operand.reg) == register.lower()
        for operand in operands
    )


def _unchanged_to_consumer_8616(
    instructions: tuple[DecodedInstructionFactSurface8616, ...],
    register: str, size: int, identity: LogicalRegisterIdentity8616 | None,
) -> bool:
    """Allow only a verified identity at the producer and no subsequent clobber."""
    if identity is not None:
        if not _decoded_self_test_8616(instructions[0], identity, register, size):
            return False
        instructions = instructions[1:]
    for instruction in instructions:
        effects = decoded_register_bit_effects_8616(instruction, register)
        if is_x86_16_call_mnemonic_8616(str(instruction.mnemonic).lower()) or effects is None or effects[1]:
            return False
    return True


def resolve_condition_register_storage_8616(
    inventory: RegisterSourceBlockInventory8616,
    *, instruction_addr: cython.longlong, consumption_addr: cython.longlong, register: str, size: cython.longlong,
    materialized_writes: frozenset[int],
    storage_project: object | None = None,
    identity: LogicalRegisterIdentity8616 | None = None,
) -> RegisterReachingSourceResult8616:
    """Prove a single retained mutable lane is current on every incoming path.

    The consumer supplies writes to ONE authenticated C storage identity. Each
    must be a full native write; missing or partial writes kill coverage.
    A runtime register survives a call only with exact may-clobber evidence
    and no represented replacement at that instruction.
    Unlike a value-definition proof, different writes to that storage may join.
    Its live read is valid only with an unchanged lane from CMP through JCC.
    """
    refused = resolve_register_reaching_source_8616((), entry_addr=0, sink_addr=0)
    containing = tuple(
        block for block in iter(inventory.blocks)
        if any(
            operator.eq(ins.address, instruction_addr)
            for ins in builtins.iter(cast(tuple[DecodedInstructionFactSurface8616, ...], block.instructions))
        )
    )
    if not inventory.complete or len(containing) != 1:
        return refused
    instructions = cast(tuple[DecodedInstructionFactSurface8616, ...], containing[0].instructions)
    addresses = tuple(ins.address for ins in iter(instructions))
    if consumption_addr not in addresses:
        return refused
    first, last = addresses.index(instruction_addr), addresses.index(consumption_addr)
    if last <= first:
        return refused
    if not _unchanged_to_consumer_8616(instructions[first:last], register, size, identity):
        return refused
    return _resolve_definition_tokens_8616(
        inventory, instruction_addr=instruction_addr, register=register, size=size,
        candidate_addrs=materialized_writes, shared_storage=True, preserve_self_test=identity is not None,
        storage_project=storage_project,
    )
