# cython: language_level=3, infer_types=True
"""Layer: CLI/fallback/reporting.

Responsibility: select an explicit declared root's bounded native call closure.
This scope is conditional and never claims discovery of every program function.
"""
from __future__ import annotations

import builtins
import dataclasses
from enum import StrEnum
from typing import Protocol, cast

import cython
from capstone.x86_const import X86_INS_CALL, X86_INS_LCALL, X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from inertia.cli.mz_static_intake import MzStaticIntakeRequest8616, MzStaticIntakeStatus8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import DecodedDirectCallsiteIndex8616
from inertia.ir.entry_domain_call_preservation import Real16InvocationSource8616
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from inertia.semantics.compiler_helpers import (
    hook_x86_16_known_compiler_helpers_8616,
    is_x86_16_registered_stack_probe_target_8616,
)


class DeclaredDiscoveryStatus8616(StrEnum):
    """Completeness of only the explicitly requested native call closure."""

    CLOSED = "closed"
    CLOSED_WITH_INDIRECT_CALLS = "closed_with_indirect_calls"
    INCOMPLETE = "incomplete"
    REFUSED = "refused"


@dataclasses.dataclass(frozen=True)
class DeclaredFunctionDiscovery8616:
    """Selected heads and visible unresolved obligations, with scheduling hints.

    ``indirect_callsites`` are the ``(caller, callsite)`` pairs whose CALL names
    its target in a register or in memory: no static target exists for them.
    The direct closure is closed, and each site stays the obligation of the
    function that makes the call, where its target is proved per calling
    context or the function refuses.
    """

    status: DeclaredDiscoveryStatus8616
    roots: object
    heads: object
    pending_heads: object
    unresolved_callsites: object
    caller_targets: object
    indirect_callsites: object = ()


class _DecodedInstruction8616(Protocol):
    """Native Capstone instruction fields used for CALL classification."""

    insn: object
    address: cython.longlong


class _CapstoneOperand8616(Protocol):
    """Operand kind of one decoded Capstone instruction operand."""

    type: cython.longlong


class _CapstoneOpcode8616(Protocol):
    """Typed opcode and operand classification of the retained native decoder result."""

    id: cython.longlong
    operands: tuple[object, ...]


def _is_indirect_call_8616(insn: object) -> cython.bint:
    """Return whether one decoded CALL names its target in a register or in memory.

    An immediate operand is a direct target, whether or not it resolves to a
    function; such a site is never reported as indirect.
    """
    opcode = cast(_CapstoneOpcode8616, insn)
    kinds = tuple(cast(_CapstoneOperand8616, operand).type for operand in builtins.iter(opcode.operands))
    if not kinds or X86_OP_IMM in kinds:
        return False
    if opcode.id == X86_INS_CALL:
        return len(kinds) == 1 and kinds[0] in {X86_OP_REG, X86_OP_MEM}
    return opcode.id == X86_INS_LCALL and all(kind == X86_OP_MEM for kind in kinds)


def _without_byte_proven_helper_targets_8616(
    project: object, pending_heads: object,
) -> tuple:
    """Drop pending heads proven as compiler helpers by masked image bytes.

    ``hook_x86_16_known_compiler_helpers_8616`` is idempotent: it scans the
    loaded image against pinned masked patterns, hooks proven matches and
    registers their addresses on the project arch registry. Only heads in
    that registry are exempt; every other pending target is preserved.
    """
    head: object
    heads = tuple(pending_heads)
    if not heads:
        return heads
    arch = getattr(project, "arch", None)
    if arch is None:
        return heads
    if not any(
        is_x86_16_registered_stack_probe_target_8616(arch, head) for head in heads
    ):
        hook_x86_16_known_compiler_helpers_8616(project)
    retained = []
    for head in heads:
        if is_x86_16_registered_stack_probe_target_8616(arch, head):
            continue
        retained.append(head)
    return tuple(retained)


def declared_discovery_from_index_8616(
    project: object,
    roots: object,
    index: DecodedDirectCallsiteIndex8616,
    pending: object,
) -> DeclaredFunctionDiscovery8616:
    """Project native inventory into selection without asserting call effects."""
    target: object
    census: object
    instruction: object
    closed = {census.entry_addr for census in iter(index.caller_censuses)}
    targets: dict[cython.longlong, set[cython.longlong]] = {}
    unresolved: set[tuple[cython.longlong, cython.longlong]] = set()
    indirect: set[tuple[cython.longlong, cython.longlong]] = set()
    for census in index.caller_censuses:
        for instruction in census.instructions:
            native = cast(_DecodedInstruction8616, instruction)
            if cast(_CapstoneOpcode8616, native.insn).id not in (X86_INS_CALL, X86_INS_LCALL):
                continue
            target = resolve_direct_call_target_from_instruction_8616(project, instruction)
            if target is not None:
                targets.setdefault(census.entry_addr, set()).add(target)
            elif _is_indirect_call_8616(native.insn):
                indirect.add((census.entry_addr, native.address))
            else:
                unresolved.add((census.entry_addr, native.address))
    pending_heads = tuple(sorted(set(pending) | (set(roots) - closed)))
    # Byte-proven compiler helpers (masked-image patterns, never names) are
    # exempt library leaves: the caller's decoded CALL edge stays the
    # authenticated evidence and the helper needs no declared premise.
    # Library functions are skippable by standing policy; an unrecognized
    # target still refuses as a pending obligation.
    pending_heads = _without_byte_proven_helper_targets_8616(project, pending_heads)
    if pending_heads or unresolved or index.stats.failure_count:
        status = DeclaredDiscoveryStatus8616.INCOMPLETE
    elif indirect:
        status = DeclaredDiscoveryStatus8616.CLOSED_WITH_INDIRECT_CALLS
    else:
        status = DeclaredDiscoveryStatus8616.CLOSED
    return DeclaredFunctionDiscovery8616(
        status, roots, tuple(sorted(closed | set(pending_heads) | set(roots))),
        pending_heads, tuple(sorted(unresolved)),
        tuple((caller, tuple(sorted(callees))) for caller, callees in builtins.iter(sorted(tuple(targets.items())))),
        tuple(sorted(indirect)),
    )


def discover_declared_function_closure_8616(project: object) -> DeclaredFunctionDiscovery8616 | None:
    """Demand existing bounded intake only when explicit function entries exist.

    None preserves ordinary discovery for environment-only declarations. A
    refusal must remain visible, rather than silently selecting a hybrid scope.
    """
    request: object
    source: object
    # Dynamic third-party project boundary: the loader owns this optional slot.
    request = getattr(project, "_inertia_mz_static_invocation_request_8616", None)
    if not isinstance(request, MzStaticIntakeRequest8616) or not request.function_entries:
        return None
    roots = tuple(sorted((entry.spec.entry_segment << 4) + entry.spec.entry_offset
                         for entry in iter(request.function_entries)))
    receipt = request.install(project)
    if receipt.status is not MzStaticIntakeStatus8616.DECLARED_ENTRIES_INSTALLED:
        return DeclaredFunctionDiscovery8616(DeclaredDiscoveryStatus8616.REFUSED, roots, roots, roots, (), ())
    # Dynamic third-party project boundary: successful intake installs the owner.
    source = getattr(project, "_inertia_real16_invocation_source_8616", None)
    if not isinstance(source, Real16InvocationSource8616):
        raise TypeError("declared intake succeeded without a typed invocation source")
    return declared_discovery_from_index_8616(project, roots, source.callsite_index, source.pending_targets)
