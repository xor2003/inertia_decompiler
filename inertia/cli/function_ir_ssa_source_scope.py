# cython: language_level=3, infer_types=True
"""Define implementation owners for the persistent function IR/SSA cache.

Layer: CLI/fallback/reporting orchestration.
Responsibility: enumerate code that can change the raw x86-16 IR/SSA bundle
without pulling downstream Alias, Widening, Types, Structuring, or Rewrite
implementation into the cache identity.

Keep this positive manifest synchronized when the frontend or IR importer gains
a new output-affecting dependency. Downstream consumers must not be added merely
because package initialization imports them.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_INERTIA_OWNER_NAMES_8616 = (
    "cache.py",
    "cache_io.py",
    "cache_lock.py",
    "cache_runtime_contract.py",
    "cache_source_manifest.py",
    "function_ir_ssa_cache.py",
    "function_ir_ssa_cache_codec.py",
    "function_ir_ssa_cache_identity.py",
    "function_ir_ssa_source_scope.py",
    "runtime_support.py",
)

_FRONTEND_OWNER_NAMES_8616 = (
    "__init__.py",
    "access.py",
    "addressing_helpers.py",
    "arch_86_16.py",
    "cr.py",
    "debug.py",
    "dev_io.py",
    "direction_step.py",
    "eflags.py",
    "emu.py",
    "emulator.py",
    "exception.py",
    "exec.py",
    "frontend_block_inventory.py",
    "frontend_capstone_block.py",
    "frontend_capstone_decode.py",
    "frontend_function_boundary.py",
    "frontend_instruction_kinds.py",
    "frontend_instruction_reachability.py",
    "hardware.py",
    "instr16.py",
    "instr32.py",
    "instr_base.py",
    "instruction.py",
    "interrupt.py",
    "interrupt_contract.py",
    "io.py",
    "jcc_condition.py",
    "lift_86_16.py",
    "memory.py",
    "msvc_x87_interrupts.py",
    "parse.py",
    "processor.py",
    "regs.py",
    "segment_offset_execution.py",
    "stack_helpers.py",
    "string_helpers.py",
)
# Historical frontend owners relocated by the layer reorganization resolve
# through canonical imports inside frontend_cache_source_files_8616:
# address_ir (ir.address_ir_8616), alu_helpers (semantics.alu_semantics),
# callee_name_normalization, compiler_helpers and string_instruction_artifact
# (all inertia/semantics).

_ANALYSIS_OWNER_NAMES_8616 = (
    "alias.py",
    "stack_frame_ir.py",
)

_SEMANTICS_OWNER_NAMES_8616 = (
    "alu_semantics.py",
    "evidence_cache.py",
    "immediate_semantics.py",
    "status_flag_cfg_liveness.py",
    "status_flag_contracts.py",
    "status_flag_liveness.py",
)


def _resolved_source_module_file_8616(module_name: str) -> Path | None:
    """Return the implementing file for an installed Inertia module.

    An already-loaded module contributes its bound ``__file__`` so the
    fingerprint keeps hashing the implementation the process actually
    imported; otherwise the standard import system's resolved origin is
    used without executing the module, so custom ``sys.meta_path``
    finders contribute the same file a real import would load. A
    ``None`` entry in ``sys.modules`` marks a halted import, not a
    loaded module, and ordinary import refuses it; resolution preserves
    that refusal instead of bypassing the marker.
    """
    if module_name in sys.modules:
        loaded = sys.modules[module_name]
        if loaded is None:
            raise ImportError(f"import of {module_name} halted; None in sys.modules")
        loaded_file = loaded.__file__
        return Path(loaded_file) if loaded_file is not None else None
    spec = importlib.util.find_spec(module_name)
    if spec is None:
        raise ImportError(f"cannot resolve source module {module_name}")
    if spec.origin is None:
        return None
    return Path(spec.origin)


def _source_package_dir_8616(module_name: str) -> Path:
    """Return the directory owning a resolved package or module file."""
    module_file = _resolved_source_module_file_8616(module_name)
    if module_file is None:
        raise ImportError(f"cannot resolve source directory for {module_name}")
    return module_file.parent


def frontend_cache_source_files_8616(root: Path) -> tuple[Path, ...]:
    """Follow canonical module resolution to authoritative source locations.

    Former frontend owners relocated by the layer reorganization resolve
    through their canonical package names so fingerprints hash
    implementations rather than compatibility shims.
    """
    from inertia.frontend.x86_16 import lifter_backend

    module_names = (
        "inertia.frontend",
        "inertia.frontend.real16_dosbox_entry_policy",
        "inertia.frontend.real16_dosbox_int21_frame",
        "inertia.frontend.real16_dosbox_resize",
        "inertia.frontend.x86_16",
        "inertia.frontend.x86_16.arch_86_16",
        "inertia.frontend.x86_16.control_coordinates",
        "inertia.frontend.x86_16.interrupt_contract",
        "inertia.frontend.x86_16.lifter_backend",
        "inertia.frontend.x86_16.lifter_import",
        "inertia.frontend.x86_16.load_dos_mz",
        "inertia.frontend.x86_16.load_dos_ne",
        "inertia.frontend.x86_16.ne_resources",
        "inertia.frontend.x86_16.simos_86_16",
        "inertia.frontend.x86_16.direction_step",
        "inertia.frontend.x86_16.vex_value_contract",
        "inertia.ir.vex_bit_source",
        "inertia.ir.address_ir_8616",
        "inertia.semantics",
        "inertia.semantics.alu_semantics",
        "inertia.semantics.callee_name_normalization",
        "inertia.semantics.compiler_helpers",
        "inertia.semantics.immediate_semantics",
        "inertia.semantics.status_flag_contracts",
        "inertia.semantics.status_flag_liveness",
        "inertia.semantics.status_flag_cfg_liveness",
        "inertia.semantics.string_instruction_artifact",
    )
    module_files = (
        _resolved_source_module_file_8616(name) for name in iter(module_names)
    )
    return (
        *(path for path in iter(module_files) if path is not None),
        root / lifter_backend.LIFTER_SOURCE,
    )


def function_ir_ssa_cache_source_files_8616(root: Path) -> tuple[Path, ...]:
    """Return exact frontend, IR, analysis, and cache artifact owners."""
    inertia_root = root / "inertia" / "cli"
    x86_root = _source_package_dir_8616("inertia.frontend.x86_16")
    ir_root = _source_package_dir_8616("inertia.ir")
    analysis_root = _source_package_dir_8616("inertia.ir.analysis")
    semantics_root = _source_package_dir_8616("inertia.semantics")
    pipeline_root = _source_package_dir_8616("inertia.pipeline")
    discovered = {
        *(inertia_root / name for name in iter(_INERTIA_OWNER_NAMES_8616)),
        *(x86_root / name for name in iter(_FRONTEND_OWNER_NAMES_8616)),
        *(analysis_root / name for name in iter(_ANALYSIS_OWNER_NAMES_8616)),
        *(semantics_root / name for name in iter(_SEMANTICS_OWNER_NAMES_8616)),
        pipeline_root / "errors.py",
        root / "pyvex_compat.py",
        root / "angr_platforms/__init__.py",
        root / "angr_platforms/angr_platforms/__init__.py",
        root / "angr_platforms/angr_platforms/import_identity.py",
        *ir_root.rglob("*.py"),
        *frontend_cache_source_files_8616(root),
    }
    return tuple(sorted(path for path in iter(discovered) if path.is_file()))


__all__ = ["function_ir_ssa_cache_source_files_8616"]
