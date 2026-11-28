# cython: language_level=3, infer_types=True
"""Layer: Frontend/runtime.

Responsibility: install x86-16 compatibility, structuring, return, and cleanup bootstrap hooks.
Forbidden: owning decompiler semantics or adding source-backed recovery during startup.
"""

from __future__ import annotations

import cython

from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616
from inertia.lowering.structured_intrinsics import apply_codegen_insert_widths_8616
from inertia.postprocess.decompiler_postprocess_stage import apply_x86_16_decompiler_postprocess
from inertia.structuring.clinic_option_policy import apply_x86_16_clinic_option_policy_8616
from inertia.structuring.decompiler_structuring_stage import apply_x86_16_decompiler_structuring
from pyvex_compat import apply_pyvex_runtime_compatibility

from .ail_remainder_compat import apply_remainder_compatibility_8616
from .calling_convention_compat import apply_x86_16_calling_convention_compatibility
from .compat import apply_x86_16_compatibility
from .decompiler_return_compat import apply_x86_16_decompiler_return_compatibility
from .frontend_cfg_direct_call import register_native_direct_call_resolver_8616
from .frontend_cfg_direct_jobs import register_native_direct_job_adapter_8616
from .frontend_cfg_direct_jump import register_native_direct_jump_resolver_8616
from .variable_recovery_compat import apply_stack_reference_compatibility_8616

__all__ = ["apply_x86_16_bootstrap"]


@cython.ccall
def describe_x86_16_bootstrap() -> tuple[str, ...]:
    """Return the startup hooks installed by the x86-16 frontend bootstrap."""
    return (
        "apply_pyvex_runtime_compatibility",
        "apply_x86_16_calling_convention_compatibility",
        "apply_x86_16_compatibility",
        "register_native_direct_jump_resolver_8616",
        "register_native_direct_call_resolver_8616",
        "register_native_direct_job_adapter_8616",
        "apply_remainder_compatibility_8616",
        "apply_stack_reference_compatibility_8616",
        "apply_x86_16_decompiler_return_compatibility",
        "apply_native_integer_constant_values_8616",
        "apply_x86_16_clinic_option_policy_8616",
        "apply_codegen_insert_widths_8616",
        "apply_x86_16_decompiler_structuring",
        "apply_x86_16_decompiler_postprocess",
    )


@cython.ccall
def apply_x86_16_bootstrap() -> None:
    """Install x86-16 frontend compatibility, structuring, return, and cleanup bootstrap hooks."""
    apply_pyvex_runtime_compatibility()
    apply_x86_16_calling_convention_compatibility()
    apply_x86_16_compatibility()
    register_native_direct_jump_resolver_8616()
    register_native_direct_call_resolver_8616()
    register_native_direct_job_adapter_8616()
    apply_remainder_compatibility_8616()
    apply_stack_reference_compatibility_8616()
    apply_x86_16_decompiler_return_compatibility()
    apply_native_integer_constant_values_8616()
    apply_x86_16_clinic_option_policy_8616()
    apply_codegen_insert_widths_8616()
    apply_x86_16_decompiler_structuring()
    apply_x86_16_decompiler_postprocess()
