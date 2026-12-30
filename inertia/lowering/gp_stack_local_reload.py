# cython: language_level=3, infer_types=True
"""Verify an existing word-local representation of a GP reload.

Layer: Types/Lowering.
Responsibility: consume Alias-proven storage and exact C byte or word stores
without inventing a second saved-register object. A word store counts when it
writes the operand its saved register was last published from; a reload folded
into the first reader of its register counts when the IR names that reader.
Unknown writers, escaped addresses, incomplete stores and conditional paths
refuse. No semantic recovery belongs
here; the machine save/reload identity must already be proven by Alias.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import operator
import typing

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable, SimTemporaryVariable
from archinfo import Arch

from inertia.alias.segment_stack_restore import (
    SegmentStackRestoreArtifact8616,
    SegmentStackRestoreFact8616,
    SegmentStackRestoreVerdict8616,
)
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

from .call_return_stack_bindings import call_return_stack_destination_matches_8616
from .call_return_stack_stores import classify_call_return_stack_store_8616
from .callsite_inventory import ensure_callsite_summary_inventory_8616
from .gp_register_state import runtime_gp_expression_view_8616, runtime_gp_live_in_name_8616
from .gp_stack_restore_identity import (
    _assignment_prefix_before_origin_8616,
    _disjoint_stack_write_8616,
    _entry_sp_byte_offset_8616,
    _independent_segment_assignment_8616,
    _is_saved_register_byte_8616,
    _masked_value_8616,
    _runtime_restore_word_8616,
    _shifted_view_8616,
    _unconditional_sequence_8616,
    _word_local_from_byte_views_8616,
    _word_source_from_byte_views_8616,
    word_byte_sources_8616,
)
from .physical_registers import physical_register_name_8616
from .segment_access_policy import instruction_addrs_from_node_8616

_WORD_BYTES = 2
_WORD_MASK = 0xFFFF
_UPPER_WORD_MASK = 0xFFFF0000
_PARENT_BYTES = 4
_BYTE_BITS = 8


@cython.ccall
def _stored_call_word(value: object) -> structured_c.CFunctionCall | None:
    """Read a word call result under exact masks, retaining all live effects."""
    view: object
    if isinstance(value, structured_c.CBinaryOp) and value.op == "Or":
        upper = _masked_value_8616(value.lhs, _UPPER_WORD_MASK)
        view = runtime_gp_expression_view_8616(upper)
        if view is None or operator.ne(view.width, _PARENT_BYTES):
            return None
        # The destination is independently proved to be a word. This pure
        # parent-register read contributes no bits to that stored value.
        value = value.rhs
    if isinstance(value, structured_c.CBinaryOp) and value.op == "And":
        value = _masked_value_8616(value, _WORD_MASK)
    while isinstance(value, structured_c.CTypeCast):
        if not isinstance(value.dst_type, SimTypeShort):
            return None
        value = value.expr
    return value if isinstance(value, structured_c.CFunctionCall) else None


@cython.ccall
def _proven_call_store(
    codegen: object, statement: structured_c.CAssignment, fact: SegmentStackRestoreFact8616,
    *, destination: object | None = None,
) -> cython.bint:
    """Join a call-result definition to its exact machine store and C destination."""
    evidence: object
    summary: object
    value: object
    value = _stored_call_word(statement.rhs)
    if value is None:
        return False
    callsite = value.tags.get("ins_addr") if isinstance(value.tags, dict) else None
    if not isinstance(callsite, int) or isinstance(callsite, bool):
        return False
    summary = ensure_callsite_summary_inventory_8616(codegen).get(callsite)
    if summary is None:
        return False
    evidence = classify_call_return_stack_store_8616(summary)
    if evidence is None:
        return False
    return bool(operator.eq(evidence.store_ins_addr, fact.saved_instruction_addr)
            and operator.eq(evidence.source_register_name, fact.saved_register)
            and operator.eq(evidence.width, _WORD_BYTES)
            and call_return_stack_destination_matches_8616(
                codegen, statement.lhs if destination is None else destination, evidence))


@cython.ccall
def _reads_saved_register_8616(codegen: object, operand: object, register: object) -> cython.bint:
    """Report whether one word operand is the saved register's own value."""
    view: object
    if isinstance(operand, structured_c.CVariable) and isinstance(operand.variable, SimRegisterVariable):
        return (
            operator.eq(physical_register_name_8616(operand), register)
            and operator.eq(operand.variable.size, _WORD_BYTES)
        )
    view = runtime_gp_expression_view_8616(operand)
    return view is not None and operator.eq(view.register_name, register) and operator.eq(view.width, _WORD_BYTES)


@cython.ccall
def _published_register_word_8616(
    statements: list[object], store_index: cython.longlong, store: structured_c.CAssignment,
    codegen: object, fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Require the actual save site and either the register or its adjacent word source.

    Forwarding may replace the register by its source word. An intervening
    assignment could change that source, so the reaching publication must
    immediately precede the store in the unconditional sequence.
    """
    register: object = fact.saved_register
    if register is None or fact.saved_instruction_addr not in instruction_addrs_from_node_8616(store):
        return False
    if _reads_saved_register_8616(codegen, store.rhs, register):
        return True
    if store_index == 0 or not isinstance(store.rhs, structured_c.CVariable):
        return False
    statement = statements[store_index - 1]
    if not isinstance(statement, structured_c.CAssignment):
        return False
    published = _runtime_restore_word_8616(statement, register)
    if not isinstance(published, structured_c.CVariable):
        published = _word_source_from_byte_views_8616(published)
    return (
        isinstance(published, structured_c.CVariable)
        and operator.eq(published.variable.size, _WORD_BYTES)
        and _same_local(store.rhs, published)
        and _entry_sp_byte_offset_8616(codegen, published) is not None
    )


@cython.ccall
def _published_register_word_store_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], store: structured_c.CAssignment, fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Find the store's unconditional sequence and prove its published operand there."""
    container: object
    statements: list[object]
    for container in iter(containers):
        statements = _unconditional_sequence_8616(container)
        for index in range(len(statements)):
            if statements[index] is store:
                return _published_register_word_8616(statements, index, store, codegen, fact)
    return False


def _declares_word_8616(layout: object, member: structured_c.CStructField, arch: Arch) -> bool:
    """Verify a packed word independently on the owner and the projected member."""
    if not isinstance(layout, SimStruct) or not layout.pack:
        return False
    bound = layout.with_arch(arch)
    if not isinstance(bound, SimStruct) or bound.offsets.get(member.field) != member.offset:
        return False
    scalar = bound.fields.get(member.field)
    return isinstance(scalar, SimTypeShort) and scalar.size == 16


@cython.ccall
def packed_stack_word_field_8616(node: object) -> tuple[structured_c.CVariable, int] | None:
    """Resolve a direct stack member against its own packed layout, never a pointer."""
    if not isinstance(node, structured_c.CVariableField) or node.var_is_ptr:
        return None
    owner = node.variable
    member = node.field
    if not isinstance(owner, structured_c.CVariable) or not isinstance(member, structured_c.CStructField):
        return None
    if not isinstance(owner.variable, SimStackVariable) or type(owner.variable.size) is not int:
        return None
    offset = member.offset
    if type(offset) is not int or not 0 <= offset <= owner.variable.size - _WORD_BYTES:
        return None
    arch = node.codegen.project.arch
    if not _declares_word_8616(owner.variable_type, member, arch):
        return None
    if not _declares_word_8616(member.struct_type, member, arch):
        return None
    return owner, offset


def _same_local(node: object, local: object) -> cython.bint:
    """Match a scalar or the same word of the identical stack object."""
    if isinstance(local, structured_c.CVariable):
        return isinstance(node, structured_c.CVariable) and operator.eq(node.variable, local.variable)
    left = packed_stack_word_field_8616(node)
    right = packed_stack_word_field_8616(local)
    return (left is not None and right is not None and left[0].variable is right[0].variable
            and left[1] == right[1])


@cython.ccall
def _stored_byte(node: object, local: object) -> int | None:
    """Require an unsigned-byte lvalue into the exact word object."""
    if not isinstance(node, structured_c.CIndexedVariable):
        return None
    index = node.index
    if not isinstance(index, structured_c.CConstant) or index.value not in {0, 1}:
        return None
    pointer = node.variable
    if not isinstance(pointer, structured_c.CTypeCast):
        return None
    pointer_type = pointer.dst_type
    if not isinstance(pointer_type, SimTypePointer):
        return None
    byte_type = pointer_type.pts_to
    if not isinstance(byte_type, SimTypeChar) or byte_type.signed is not False:
        return None
    reference = pointer.expr
    if not isinstance(reference, structured_c.CUnaryOp) or reference.op != "Reference":
        return None
    return int(index.value) if _same_local(reference.operand, local) else None


@cython.ccall
def _exact_local(codegen: object, node: object, fact: SegmentStackRestoreFact8616) -> cython.bint:
    """Require a complete two-byte local at the Alias-proven entry-SP range."""
    offset: object
    if not isinstance(node, structured_c.CVariable):
        return False
    if operator.ne(node.variable.size, _WORD_BYTES) or not isinstance(node.variable_type, SimTypeShort):
        return False
    offset = _entry_sp_byte_offset_8616(codegen, node)
    return offset is not None and operator.eq(fact.stack_offsets, (offset, offset + 1))


def _address_escapes(nodes: object, local: structured_c.CVariable, allowed: object) -> cython.bint:
    """Refuse address-taking outside the exact byte lvalues being verified."""
    return any(isinstance(node, structured_c.CUnaryOp) and node.op == "Reference"
               and _same_local(node.operand, local) and id(node) not in allowed
               for node in builtins.iter(nodes.values()))


@cython.ccall
def _snapshot_byte(node: object, byte: cython.longlong) -> structured_c.CVariable | None:
    """Read an unsigned word SSA variable or its exact high-byte projection."""
    if byte:
        if not isinstance(node, structured_c.CBinaryOp) or node.op != "Shr":
            return None
        if not isinstance(node.rhs, structured_c.CConstant) or operator.ne(node.rhs.value, _BYTE_BITS):
            return None
        node = node.lhs
    if not isinstance(node, structured_c.CVariable) or not isinstance(node.variable, (SimTemporaryVariable, SimRegisterVariable)):
        return None
    word_type = node.variable_type
    if operator.ne(node.variable.size, _WORD_BYTES) or not isinstance(word_type, SimTypeShort) or word_type.signed is not False:
        return None
    return node


def _nearest_publication(
    statements: list[object], store_index: cython.longlong, register: object, snapshot: structured_c.CVariable,
) -> int | None:
    """Require the last unconditionally preceding parent write to publish this value."""
    target: object
    expected = runtime_gp_live_in_name_8616(register)
    for index in range(store_index - 1, -1, -1):
        statement = statements[index]
        if not isinstance(statement, structured_c.CAssignment) or not isinstance(statement.lhs, structured_c.CVariable):
            return None
        if any(isinstance(node, (
            structured_c.CFunctionCall, structured_c.CAssignment,
            structured_c.CMultiStatementExpression, structured_c.CDirtyExpression,
        )) for node in builtins.iter(_iter_c_nodes_deep_8616(statement.rhs))):
            return None
        target = runtime_gp_expression_view_8616(statement.lhs)
        if target is not None and operator.eq(runtime_gp_live_in_name_8616(target.register_name), expected):
            word = _runtime_restore_word_8616(statement, register)
            return index if _same_local(word, snapshot) else None
    return None


def _published_snapshot_stores(
    nodes: object, containers: typing.Sequence[structured_c.CStatements],
    stores: object, register: object,
) -> cython.bint:
    """Join byte stores to a unique initialized temporary and its register publication.

    Register-version capture must not invalidate an existing save proof merely
    by sharing the exact word value. Tags alone do not prove this relation:
    require one definition, no address escape, and an uninterrupted publication.
    """
    publication: object
    snapshot: object
    container: object
    snapshot = _snapshot_byte(stores[0].rhs, 0)
    if snapshot is None or not _same_local(_snapshot_byte(stores[1].rhs, 1), snapshot):
        return False
    if _address_escapes(nodes, snapshot, set()) or any(isinstance(node, structured_c.CGoto) for node in builtins.iter(nodes.values())):
        return False
    definitions = tuple(node for node in builtins.iter(nodes.values())
                        if isinstance(node, structured_c.CAssignment) and _same_local(node.lhs, snapshot))
    if len(definitions) != 1:
        return False
    if any(_same_local(node, snapshot) for node in builtins.iter(_iter_c_nodes_deep_8616(definitions[0].rhs))):
        return False
    for container in containers:
        statements = _unconditional_sequence_8616(container)
        indices = [index for index, statement in builtins.iter(enumerate(statements))
                   if any(statement is store for store in iter(stores))]
        if operator.ne(len(indices), _WORD_BYTES) or operator.ne(indices[1], indices[0] + 1):
            continue
        publication = _nearest_publication(statements, indices[0], register, snapshot)
        if publication is not None and any(statement is definitions[0] for statement in iter(statements[:publication])):
            return True
    return False


def _call_snapshot_stores(
    codegen: object, nodes: object, containers: typing.Sequence[structured_c.CStatements],
    stores: object, local: structured_c.CVariable, fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Prove a native call-result value reaches both local bytes without escape."""
    snapshot: object
    container: object
    snapshot = _snapshot_byte(stores[0].rhs, 0)
    if snapshot is None or not _same_local(_snapshot_byte(stores[1].rhs, 1), snapshot):
        return False
    if _address_escapes(nodes, snapshot, set()) or any(isinstance(node, structured_c.CGoto) for node in builtins.iter(nodes.values())):
        return False
    definitions = tuple(node for node in builtins.iter(nodes.values())
                        if isinstance(node, structured_c.CAssignment) and _same_local(node.lhs, snapshot))
    if len(definitions) != 1 or not _proven_call_store(codegen, definitions[0], fact, destination=local):
        return False
    definition = definitions[0]
    if any(_same_local(node, snapshot) for node in builtins.iter(_iter_c_nodes_deep_8616(definition.rhs))):
        return False
    for container in containers:
        statements = _unconditional_sequence_8616(container)
        indices = [index for index, statement in builtins.iter(enumerate(statements))
                   if any(statement is owner for owner in iter((definition, *tuple(stores))))]
        if operator.ne(len(indices), 1 + _WORD_BYTES) or statements[indices[0]] is not definition or operator.ne(indices[2], indices[1] + 1):
            continue
        pure_prefix = all(isinstance(statement, structured_c.CAssignment) and not any(
            isinstance(node, (structured_c.CFunctionCall, structured_c.CDirtyExpression, structured_c.CMultiStatementExpression))
            for node in builtins.iter(_iter_c_nodes_deep_8616(statement)))
            for statement in iter(statements[indices[0] + 1:indices[1]]))
        if pure_prefix:
            return True
    return False


def _complete_byte_stores(
    codegen: object,
    nodes: object, containers: typing.Sequence[structured_c.CStatements],
    stores: object, local: structured_c.CVariable, fact: SegmentStackRestoreFact8616,
) -> object:
    """Require both bytes to preserve a direct register or its exact snapshot."""
    register: object
    register = fact.saved_register
    if operator.ne(len(stores), _WORD_BYTES) or register is None:
        return ()
    pair = (stores[0], stores[1])
    direct_register_bytes = all(_is_saved_register_byte_8616(store.rhs, register, byte)
                                for byte, store in builtins.iter(enumerate(pair)))
    if direct_register_bytes or _published_snapshot_stores(nodes, containers, pair, register):
        return pair
    if _call_snapshot_stores(codegen, nodes, containers, pair, local, fact):
        return pair
    return ()


def _local_writers(nodes: object, local: structured_c.CVariable) -> tuple[structured_c.CAssignment, ...]:
    """Collect all assignments whose destination contains the exact local storage."""
    return tuple(node for node in builtins.iter(nodes.values()) if isinstance(node, structured_c.CAssignment)
                 and any(_same_local(child, local) for child in iter((node.lhs, *_iter_c_nodes_deep_8616(node.lhs)))))


def _stores_for_local(
    codegen: object,
    containers: typing.Sequence[structured_c.CStatements],
    local: structured_c.CVariable,
    fact: SegmentStackRestoreFact8616,
    prior_writes: object = frozenset(),
) -> object:
    """Require complete reaching stores, refusing other writers and all escapes."""
    byte: object
    node: object
    stores: dict[cython.longlong, structured_c.CAssignment] = {}
    word_stores: list[structured_c.CAssignment] = []
    allowed_references: set[cython.longlong] = set()
    nodes = {id(node): node for container in iter(containers) for node in builtins.iter(_iter_c_nodes_deep_8616(container))}
    for node in _local_writers(nodes, local):
        if id(node) in prior_writes:
            if _stored_byte(node.lhs, local) is None and not _same_local(node.lhs, local):
                return ()
            allowed_references.update(id(child) for child in builtins.iter(_iter_c_nodes_deep_8616(node.lhs))
                                      if isinstance(child, structured_c.CUnaryOp) and child.op == "Reference")
            continue
        if _same_local(node.lhs, local):
            if not _proven_call_store(codegen, node, fact) and not _published_register_word_store_8616(
                codegen, containers, node, fact,
            ):
                return ()
            word_stores.append(node)
            continue
        byte = _stored_byte(node.lhs, local)
        if byte is None or byte in stores or fact.saved_register is None:
            return ()
        if fact.saved_instruction_addr not in instruction_addrs_from_node_8616(node):
            return ()
        stores[byte] = node
        allowed_references.update(id(child) for child in builtins.iter(_iter_c_nodes_deep_8616(node.lhs))
                                  if isinstance(child, structured_c.CUnaryOp) and child.op == "Reference")
    if _address_escapes(nodes, local, allowed_references):
        return ()
    if word_stores:
        return tuple(word_stores) if len(word_stores) == 1 and not stores else ()
    return _complete_byte_stores(codegen, nodes, containers, stores, local, fact)


def _dominates_reload(
    statements: list[object], restore_index: cython.longlong, stores: object,
) -> cython.bint:
    """Require adjacent byte stores and an assignment-only path to the reload."""
    statement: object
    indices = [index for index, statement in builtins.iter(enumerate(statements))
               if any(statement is store for store in iter(stores))]
    if not stores or operator.ne(len(indices), len(stores)) or indices[-1] >= restore_index:
        return False
    if operator.ne(indices[-1] - indices[0] + 1, len(stores)):
        return False
    for statement in statements[indices[-1] + 1:restore_index]:
        if not isinstance(statement, structured_c.CAssignment):
            return False
        if not isinstance(statement.lhs, structured_c.CVariable) and not _disjoint_stack_write_8616(statement, stores):
            return False
        if any(isinstance(node, structured_c.CFunctionCall) for node in builtins.iter(_iter_c_nodes_deep_8616(statement))):
            return False
    return True


def gp_restore_word_save_ids_8616(codegen: object, root: object) -> frozenset[int]:
    """Protect exact AST stores still needed to replay proven stack restoration."""
    # Angr supplies this typed Alias artifact through the codegen boundary.
    artifact = getattr(codegen, "_inertia_stack_register_restore_artifact_8616", None)
    if not isinstance(artifact, SegmentStackRestoreArtifact8616):
        return frozenset()
    saves: dict[int, list[SegmentStackRestoreFact8616]] = {}
    for fact in artifact.facts:
        if fact.verdict is SegmentStackRestoreVerdict8616.PROVEN and fact.saved_instruction_addr is not None:
            saves.setdefault(fact.saved_instruction_addr, []).append(fact)
    if not saves:
        return frozenset()
    protected: set[int] = set()
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, structured_c.CAssignment):
            continue
        for address in instruction_addrs_from_node_8616(node):
            facts = saves.get(address)
            if facts and any(_exact_local(codegen, node.lhs, fact) for fact in facts):
                protected.add(id(node))
    return frozenset(protected)


def _has_forwarded_word_reload_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], statements: list[object], index: int,
    value: object, fact: SegmentStackRestoreFact8616,
) -> bool:
    """Verify a forwarded reload using the adjacent store and its disjoint source word."""
    if index == 0 or not isinstance(value, structured_c.CVariable):
        return False
    if value.variable.size != _WORD_BYTES or not isinstance(value.variable_type, SimTypeShort):
        return False
    store = statements[index - 1]
    if not isinstance(store, structured_c.CAssignment) or not _exact_local(codegen, store.lhs, fact):
        return False
    if not _same_local(store.rhs, value) or store.rhs.variable_type != value.variable_type:
        return False
    offset = _entry_sp_byte_offset_8616(codegen, value)
    if offset is None or not isinstance(fact.stack_offsets, tuple):
        return False
    if offset in fact.stack_offsets or offset + 1 in fact.stack_offsets:
        return False
    prior = _assignment_prefix_before_origin_8616(statements, fact.saved_instruction_addr)
    stores = _stores_for_local(codegen, containers, store.lhs, fact, prior)
    return isinstance(stores, tuple) and len(stores) == 1 and stores[0] is store


def _has_dominating_local_reload_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], statements: list[object], index: int,
    value: object, fact: SegmentStackRestoreFact8616,
) -> bool:
    """Verify a runtime local word or its byte projections against the reaching stores."""
    if not _exact_local(codegen, value, fact):
        value = _word_local_from_byte_views_8616(codegen, value, fact)
    if not isinstance(value, structured_c.CVariable) or not _exact_local(codegen, value, fact):
        return False
    prior = _assignment_prefix_before_origin_8616(statements, fact.saved_instruction_addr)
    stores = _stores_for_local(codegen, containers, value, fact, prior)
    return _dominates_reload(statements, index, stores)


def _reader_artifact_8616(codegen: object) -> object:
    """Read the optional IR attachment at the dynamic angr codegen boundary."""
    return getattr(typing.cast(_IRCodegenBoundary8616, codegen), "_inertia_vex_ir_artifact", None)


def _exact_word_storage_8616(codegen: object, node: object, fact: SegmentStackRestoreFact8616) -> bool:
    """Match a scalar local or a projected word to both Alias entry-SP bytes."""
    if isinstance(node, structured_c.CVariable):
        return bool(_exact_local(codegen, node, fact))
    field = packed_stack_word_field_8616(node)
    if field is None:
        return False
    base = _entry_sp_byte_offset_8616(codegen, field[0])
    if base is None:
        return False
    start = base + field[1]
    return bool(operator.eq(fact.stack_offsets, (start, start + 1)))


def _adjacent_reload_operand_8616(
    codegen: object, statement: structured_c.CAssignment, value: object, fact: SegmentStackRestoreFact8616,
) -> object | None:
    """Require an exact word read or its projection into the first IR reader."""
    if not statement.tags or statement.tags.get("vex_block_addr") != fact.block_addr:
        return None
    pc = statement.tags.get("ins_addr")
    if pc == fact.restore_instruction_addr and isinstance(value, (structured_c.CVariable, structured_c.CVariableField)):
        # Canonicalization may already have joined the two byte reads.
        return value if _exact_word_storage_8616(codegen, value, fact) else None
    if pc != fact.restore_instruction_addr:
        if not isinstance(pc, int) or not isinstance(value, structured_c.CBinaryOp) or value.op not in {"Add", "Sub"}:
            return None
        artifact = _reader_artifact_8616(codegen)
        if _register_reader_after_8616(artifact, fact.restore_instruction_addr, fact.restore_register) != pc:
            return None
        value = value.lhs
    if fact.restore_instruction_addr not in instruction_addrs_from_node_8616(value):
        return None
    pair = word_byte_sources_8616(value)
    if pair is None or not _same_local(pair[0], pair[1]):
        return None
    return pair[0] if _exact_word_storage_8616(codegen, pair[0], fact) else None


def is_gp_word_restore_read_8616(statement: structured_c.CAssignment) -> bool:
    """Retain exact read evidence when downstream users now read the local directly.

    This is a liveness check only. Replay must still prove the reaching stores.
    """
    if not statement.tags:
        return False
    # The dynamic angr codegen boundary may have no stack restore inventory.
    artifact = getattr(statement.codegen, "_inertia_stack_register_restore_artifact_8616", None)
    if not isinstance(artifact, SegmentStackRestoreArtifact8616):
        return False
    for fact in artifact.facts:
        if fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN:
            continue
        if statement.tags.get("ins_addr") != fact.restore_instruction_addr:
            continue
        value = _runtime_restore_word_8616(statement, fact.restore_register)
        if _adjacent_reload_operand_8616(statement.codegen, statement, value, fact) is not None:
            return True
    return False


def _same_save_site_8616(
    store: structured_c.CAssignment, high: structured_c.CAssignment, fact: SegmentStackRestoreFact8616,
) -> bool:
    """Bind both parts of a projected word store to the same Alias instruction."""
    for assignment in (store, high):
        if not assignment.tags or assignment.tags.get("ins_addr") != fact.saved_instruction_addr:
            return False
        if assignment.tags.get("vex_block_addr") != fact.block_addr:
            return False
    return True


def _adjacent_mirrored_store_8616(
    codegen: object, statements: list[object], index: int, value: object, fact: SegmentStackRestoreFact8616,
) -> bool:
    """Prove the unconditional word store, duplicate high byte and word read.

    Each statement must own its instruction in the same Alias block. A label,
    branch or other intervening statement breaks adjacency. A jump elsewhere
    cannot enter between these assignments, even if the local is reused later.
    """
    if index < 2 or fact.saved_instruction_addr is None or fact.saved_register is None:
        return False
    store = statements[index - 2]
    high = statements[index - 1]
    reload = statements[index]
    if not isinstance(store, structured_c.CAssignment) or not isinstance(high, structured_c.CAssignment):
        return False
    if not isinstance(reload, structured_c.CAssignment):
        return False
    if not _same_save_site_8616(store, high, fact):
        return False
    local = store.lhs
    if not _exact_word_storage_8616(codegen, local, fact):
        return False
    if _stored_byte(high.lhs, local) != 1:
        return False
    source = store.rhs
    if not isinstance(source, structured_c.CVariable) or not isinstance(source.variable, SimRegisterVariable):
        return False
    if not _reads_saved_register_8616(codegen, source, fact.saved_register):
        return False
    if not _same_local(_shifted_view_8616(high.rhs, "Shr"), source):
        return False
    return bool(_same_local(_adjacent_reload_operand_8616(codegen, reload, value, fact), local))


def has_materialized_gp_local_reload_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Accept every exact runtime reload only when its local stores dominate it."""
    container: object
    index: object
    statement: object
    if fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN:
        return False
    has_goto = any(
        isinstance(node, structured_c.CGoto)
        for container in containers for node in _iter_c_nodes_deep_8616(container)
    )
    candidates: set[cython.longlong] = set()
    verified: set[cython.longlong] = set()
    for container in containers:
        statements = _unconditional_sequence_8616(container)
        for index, statement in enumerate(statements):
            if not isinstance(statement, structured_c.CAssignment):
                continue
            unrelated_effect = (fact.restore_instruction_addr not in instruction_addrs_from_node_8616(statement)
                                or _independent_segment_assignment_8616(statement))
            if unrelated_effect:
                continue
            candidates.add(id(statement))
            local = _runtime_restore_word_8616(statement, fact.restore_register)
            if _adjacent_mirrored_store_8616(codegen, statements, index, local, fact):
                verified.add(id(statement))
                continue
            if not has_goto and (
                _has_dominating_local_reload_8616(codegen, containers, statements, index, local, fact)
                or _has_forwarded_word_reload_8616(codegen, containers, statements, index, local, fact)
            ):
                verified.add(id(statement))
    # Transparent nested containers can revisit a statement without its
    # parent's prefix. A proof in that parent still dominates the same node.
    return bool(candidates) and candidates == verified


class _IRCodegenBoundary8616(typing.Protocol):
    """Typed IR artifact carried across the dynamic angr codegen boundary."""

    _inertia_vex_ir_artifact: object


def _register_reader_after_8616(artifact: object, reload_addr: cython.longlong, register: object) -> int | None:
    """Return the first IR instruction after the reload that reads ``register`` in its block.

    The reload is the instruction at ``reload_addr`` that writes the register. A
    write to the register before any read, or a block that ends first, names no
    consumer of the reload.
    """
    block: IRBlock
    instruction: IRInstr
    argument: object
    seen: cython.bint = False
    if not isinstance(artifact, IRFunctionArtifact) or register is None:
        return None
    for block in builtins.iter(artifact.blocks):
        for instruction in builtins.iter(block.instrs):
            if seen:
                if (
                    instruction.dst is not None
                    and instruction.dst.space is MemSpace.REG
                    and operator.eq(instruction.dst.name, register)
                ):
                    return None
                for argument in builtins.iter(instruction.args):
                    if (
                        isinstance(argument, IRValue)
                        and argument.space is MemSpace.REG
                        and operator.eq(argument.name, register)
                    ):
                        return instruction.addr
                continue
            if (
                operator.eq(instruction.addr, reload_addr)
                and instruction.dst is not None
                and instruction.dst.space is MemSpace.REG
                and operator.eq(instruction.dst.name, register)
            ):
                seen = True
        if seen:
            return None
    return None


@cython.ccall
def _reload_address_owned_8616(nodes: typing.Iterable[object], fact: SegmentStackRestoreFact8616) -> cython.bint:
    """Report whether any structured statement owns the reload's own address."""
    node: object
    for node in builtins.iter(nodes):
        if (
            isinstance(node, structured_c.CStatement)
            and fact.restore_instruction_addr in instruction_addrs_from_node_8616(node)
        ):
            return True
    return False


@cython.ccall
def _statement_local_read_8616(
    codegen: object, statement: structured_c.CAssignment, fact: SegmentStackRestoreFact8616,
) -> structured_c.CVariable | None:
    """Return the first exact local word read by one assignment's value, or None."""
    node: object
    for node in builtins.iter(_iter_c_nodes_deep_8616(statement.rhs)):
        if isinstance(node, structured_c.CVariable) and _exact_local(codegen, node, fact):
            return node
    return None


@cython.ccall
def _consumed_statement_proved_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], statements: list[object], index: cython.longlong,
    statement: structured_c.CAssignment, fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Require the reader's statement to assign the register from the saved local it reads."""
    local: object
    stores: object
    if _runtime_restore_word_8616(statement, fact.restore_register) is None:
        return False
    local = _statement_local_read_8616(codegen, statement, fact)
    if local is None:
        return False
    stores = _stores_for_local(
        codegen, containers, local, fact,
        _assignment_prefix_before_origin_8616(statements, fact.saved_instruction_addr),
    )
    return bool(stores) and _dominates_reload(statements, index, stores)


def has_consumed_gp_local_reload_8616(
    codegen: object, containers: typing.Sequence[structured_c.CStatements], fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Accept a reload that the structurer folded into the first reader of its register.

    ``mov bx, [bp-2]; add bx, ax`` becomes one statement that reads the local
    and carries the reader's address, not the reload's. The IR names that
    reader: the first instruction after the reload that reads the register in
    the same block. The one statement owning that address must assign the
    register from an expression that reads the exact saved local, and the
    local's proven stores must dominate it unchanged. A statement that owns
    the reload address itself belongs to the exact reload recognizers.
    """
    container: object
    statement: object
    reader: object
    if (
        fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN
        or fact.constant_value is not None
        or fact.saved_instruction_addr is None
        or fact.saved_register is None
        or fact.restore_register is None
    ):
        return False
    nodes = {id(node): node for container in builtins.iter(containers)
             for node in builtins.iter(_iter_c_nodes_deep_8616(container))}
    if any(isinstance(node, structured_c.CGoto) for node in builtins.iter(nodes.values())):
        return False
    if _reload_address_owned_8616(nodes.values(), fact):
        return False
    reader = _register_reader_after_8616(
        _reader_artifact_8616(codegen),
        fact.restore_instruction_addr,
        fact.restore_register,
    )
    if reader is None:
        return False
    candidates: set[cython.longlong] = set()
    verified: set[cython.longlong] = set()
    for container in builtins.iter(containers):
        statements = _unconditional_sequence_8616(container)
        for index, statement in builtins.iter(enumerate(statements)):
            if not isinstance(statement, structured_c.CAssignment):
                continue
            if reader not in instruction_addrs_from_node_8616(statement):
                continue
            candidates.add(id(statement))
            if _consumed_statement_proved_8616(codegen, containers, statements, index, statement, fact):
                verified.add(id(statement))
    # Transparent nested containers revisit a statement without its parent's
    # prefix. A proof in that parent still dominates the same node.
    return bool(candidates) and candidates == verified
