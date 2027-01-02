# cython: language_level=3, infer_types=True
"""Layer: Frontend/runtime.

Responsibility: install runtime compatibility patches needed before x86-16 decompilation.
Forbidden: recovering alias, type, or validation semantics through compatibility hooks.
"""

from __future__ import annotations
import typing
import cython

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol, cast

from angr import ailment
from angr.analyses.decompiler.clinic import Clinic
from angr.knowledge_plugins.functions.function import Function, PrototypeSource

from inertia.ir.native_segment_live_out import apply_native_segment_live_out_compatibility_8616
from inertia.lowering.codegen_return_origin import apply_codegen_return_origin_8616
from inertia.postprocess.codegen_parentheses import apply_codegen_parentheses_8616

from .ail_displacement_compat import apply_register_displacement_compatibility_8616
from .call_frame_compat import apply_call_frame_compatibility_8616
from .clinic_entry_jump_transport import (
    begin_clinic_entry_jump_conversion_8616,
    capture_clinic_converted_block_8616,
    transport_clinic_entry_jumps_8616,
)
from .clinic_terminal_control import (
    record_clinic_terminal_transport_8616,
    transport_terminal_direct_jump_8616,
)
from .patch_dirty import apply_patch as _apply_dirty_patch
from .stack_anchor_compat import apply_native_stack_anchor_compatibility_8616
from .stack_compat import apply_x86_16_stack_compatibility as _apply_stack_compatibility
from .typehoon_compat import apply_x86_16_typehoon_compatibility as _apply_typehoon_compatibility
import operator

__all__ = ["apply_x86_16_compatibility"]

_OUT_HELPER_OPERAND_COUNT = 3


class _AilBlockStatements8616(Protocol):
    """Mutable statement sequence shared by Python and Rust AIL blocks."""

    statements: object


class _AilConstantValue8616(Protocol):
    """Constant payload read only after the backend's Const class check."""

    value: object


class _AilDirtyExpression8616(Protocol):
    """Decoded dirty-helper fields needed to preserve an OUT side effect."""

    callee: object
    operands: Sequence[object]
    idx: int | None
    tags: Mapping[str, object]


class _AilDirtyStatement8616(Protocol):
    """Dirty-statement fields shared by the supported AIL backends."""

    dirty: _AilDirtyExpression8616
    idx: int | None
    tags: Mapping[str, object]


class _ClinicArchBoundary8616(Protocol):
    """Third-party architecture identity required by the Clinic guard."""

    name: object


class _ClinicProjectBoundary8616(Protocol):
    """Third-party project surface required by the Clinic guard."""

    arch: _ClinicArchBoundary8616


class _ClinicBoundary8616(Protocol):
    """Third-party Clinic surface required by the custom-lifter guard."""

    project: _ClinicProjectBoundary8616


class _AilManagerBoundary8616(Protocol):
    """Third-party AIL atom allocator required by the terminal transport."""

    next_atom: Callable[[], cython.longlong]


class _ClinicConversionBoundary8616(_ClinicBoundary8616, Protocol):
    """Third-party Clinic surface required by the conversion wrapper."""

    _ail_manager: _AilManagerBoundary8616
    function: Any


@cython.ccall
def _normalize_x86_16_io_dirty_statements(
    block: object,
) -> tuple[object, cython.longlong, cython.longlong, cython.longlong, cython.longlong]:
    """Convert typed OUT Dirty statements into ordinary AIL side-effect calls."""
    helper: object
    width: object
    statement: object
    if not isinstance(block, ailment.Block):
        return block, 0, 0, 0, 0
    ail_block = cast(_AilBlockStatements8616, block)
    raw_fact_count = 0
    normalized_fact_count = 0
    materialized_count = 0
    failure_count = 0
    statements: list[object] = []
    helper_by_width = {
        8: "inertia_io_out8",
        16: "inertia_io_out16",
        32: "inertia_io_out32",
    }
    for statement in ail_block.statements:
        if not isinstance(statement, ailment.Stmt.DirtyStatement):
            statements.append(statement)
            continue
        dirty_statement = cast(_AilDirtyStatement8616, statement)
        dirty = dirty_statement.dirty
        if dirty.callee != "x86g_dirtyhelper_OUT":
            statements.append(statement)
            continue
        raw_fact_count += 1
        operands = tuple(dirty.operands)
        width_value = (
            cast(_AilConstantValue8616, operands[-1]).value
            if operator.eq(len(operands), _OUT_HELPER_OPERAND_COUNT) and isinstance(operands[-1], ailment.Expr.Const) else None
        )
        width = width_value if isinstance(width_value, int) else None
        helper = helper_by_width.get(width) if width is not None else None
        if helper is None:
            failure_count += 1
            statements.append(statement)
            continue
        normalized_fact_count += 1
        call = ailment.Expr.Call(
            dirty.idx,
            helper,
            args=operands[:2],
            bits=0,
            **dict(dirty.tags),
        )
        statements.append(
            ailment.Stmt.SideEffectStatement(
                dirty_statement.idx,
                call,
                **dict(dirty_statement.tags),
            )
        )
        materialized_count += 1
    ail_block.statements = statements
    return block, raw_fact_count, normalized_fact_count, materialized_count, failure_count


def _apply_function_prototype_source_compatibility() -> None:
    """Restore the writable guessed-prototype view over angr's source enum."""
    guessed_property = Function.is_prototype_guessed
    if guessed_property.fset is not None:
        return

    def _set_is_prototype_guessed(function: Function, guessed: cython.bint) -> None:
        """Translate the legacy boolean assignment into typed prototype provenance."""
        if guessed:
            function.prototype_source = PrototypeSource.GUESSED
        elif function.prototype_source in {
            PrototypeSource.NONE,
            PrototypeSource.GUESSED,
            PrototypeSource.CCA_LOW,
        }:
            function.prototype_source = PrototypeSource.USER

    function_type = cast(Any, Function)
    function_type.is_prototype_guessed = property(
        guessed_property.fget,
        _set_is_prototype_guessed,
        guessed_property.fdel,
        guessed_property.__doc__,
    )


def _apply_clinic_custom_lifter_compatibility() -> None:
    """Keep Clinic's native fast relift from bypassing the x86-16 lifter.

    Dynamic boundary: marker attributes belong to third-party angr methods
    whose compatibility wrappers must remain idempotent across imports.
    """
    current = cast(Callable[[_ClinicBoundary8616, object], object | None], Clinic._convert_vex_fast)
    if getattr(current, "_inertia_x86_16_custom_lifter_guard", False):
        return

    def _convert_vex_fast_with_custom_lifter_guard(
        clinic: _ClinicBoundary8616,
        block: object,
    ) -> object | None:
        """Use cached custom VEX for x86-16 and retain angr's fast path otherwise."""
        if clinic.project.arch.name == "86_16":
            return None
        return current(clinic, block)

    guarded = cast(Any, _convert_vex_fast_with_custom_lifter_guard)
    guarded._inertia_x86_16_custom_lifter_guard = True
    Clinic._convert_vex_fast = guarded

    current_convert = cast(Callable[[_ClinicBoundary8616, object], object], Clinic._convert_vex)
    if getattr(current_convert, "_inertia_x86_16_io_dirty_normalizer", False):
        return

    def _convert_vex_with_io_normalization(
        clinic: _ClinicConversionBoundary8616,
        block: object,
    ) -> object:
        """Materialize x86-16 port writes and proven JMP targets post-conversion."""
        converted = current_convert(clinic, block)
        if clinic.project.arch.name != "86_16":
            return converted
        converted, raw, _normalized, materialized, failures = _normalize_x86_16_io_dirty_statements(converted)
        if raw > 0 and materialized == 0:
            msg = f"x86-16 I/O effects were not materialized: raw={raw} failures={failures}"
            raise TypeError(msg)
        transport = transport_terminal_direct_jump_8616(
            block,
            converted,
            next_atom=clinic._ail_manager.next_atom,
        )
        if not transport.stats.closed:
            raise ValueError(f"Unclosed x86-16 terminal transport ledger: {transport.stats.to_dict()}")
        record_clinic_terminal_transport_8616(clinic, transport)
        capture_clinic_converted_block_8616(clinic, block, converted, transport=transport)
        return converted

    convert_guarded = cast(Any, _convert_vex_with_io_normalization)
    convert_guarded._inertia_x86_16_io_dirty_normalizer = True
    Clinic._convert_vex = convert_guarded

    _install_clinic_entry_jump_conversion_8616()


def _install_clinic_entry_jump_conversion_8616() -> None:
    """Install the whole-conversion source-bound proof consumer."""
    current_all = cast(Callable[[_ClinicConversionBoundary8616], None], Clinic._convert_all)

    def _convert_all_with_entry_domain_transport(clinic: _ClinicConversionBoundary8616) -> None:
        """Consume one source-bound function proof before SSA and structuring."""
        entry: object
        if clinic.project.arch.name != "86_16":
            current_all(clinic)
            return
        from inertia.ir.declared_entry_pipeline import (
            DeclaredEntryPipeline8616,
            GuardedBootEntry8616,
            prepare_declared_entry_pipeline_8616,
            retain_declared_entry_pipeline_8616,
        )
        from inertia.ir.near_call_entry_pipeline import NativeNearCallPipeline8616

        from .clinic_scoped_control import (
            prepare_clinic_scoped_partition_8616,
            transport_clinic_scoped_control_8616,
        )

        entry = prepare_declared_entry_pipeline_8616(clinic.project, clinic, clinic.function.addr)
        if type(entry) is DeclaredEntryPipeline8616 or type(entry) is GuardedBootEntry8616 or type(entry) is NativeNearCallPipeline8616:
            prepare_clinic_scoped_partition_8616(clinic, entry)
        elif entry is not None:
            # Unproved declared entry: no premise authority reaches the
            # private scoped partition; keep the typed record visible.
            retain_declared_entry_pipeline_8616(clinic, entry)
        begin_clinic_entry_jump_conversion_8616(clinic)
        current_all(clinic)
        if type(entry) is DeclaredEntryPipeline8616 or type(entry) is GuardedBootEntry8616 or type(entry) is NativeNearCallPipeline8616:
            transport_clinic_scoped_control_8616(clinic, entry)
            return
        report = transport_clinic_entry_jumps_8616(clinic, next_atom=clinic._ail_manager.next_atom)
        if not report.stats.closed:
            raise ValueError(f"Unclosed entry-jump transport ledger: {report.stats.to_dict()}")

    Clinic._convert_all = cast(Any, _convert_all_with_entry_domain_transport)


@cython.ccall
def apply_x86_16_compatibility() -> None:
    """Install all frontend/runtime compatibility patches for x86-16 support."""
    _apply_function_prototype_source_compatibility()
    _apply_clinic_custom_lifter_compatibility()
    apply_native_segment_live_out_compatibility_8616()
    apply_call_frame_compatibility_8616()
    apply_register_displacement_compatibility_8616()
    apply_codegen_parentheses_8616()
    apply_codegen_return_origin_8616()
    _apply_stack_compatibility()
    apply_native_stack_anchor_compatibility_8616()
    _apply_typehoon_compatibility()
    _apply_dirty_patch()
