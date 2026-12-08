# cython: language_level=3, infer_types=True
"""Classify generated runtime accessor helpers.

Layer: Types/Lowering.
Responsibility: expose typed identities for generated memory-read intrinsics and
for the address and pointer-view accessor macros at the angr C-AST boundary.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.

These helpers describe reads only.  Store helpers remain outside this contract,
so callers may use a successful classification as side-effect-free read
evidence after recursively checking helper arguments.  The address and
pointer-storage view helpers are casts: they build or narrow a pointer view
and read no memory.
"""

from __future__ import annotations

import operator
from enum import Enum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import CFunctionCall


class _NamedFunctionBoundary8616(Protocol):
    """Third-party function metadata exposing a rendered target name."""

    name: object


class _FunctionCallBoundary8616(Protocol):
    """Third-party structured-C call metadata used for helper classification."""

    callee_target: object
    callee_func: object


class MemoryPointerHelper8616(Enum):
    """Generated memory-read helper identities and dereference widths."""

    MEM_U8 = "MEM_U8"
    MEM_U16 = "MEM_U16"
    MEM_U32 = "MEM_U32"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""
        return self.value

    @property
    def width(self) -> cython.longlong:
        """Return the byte width dereferenced by the helper."""
        if self is MemoryPointerHelper8616.MEM_U8:
            return 1
        if self is MemoryPointerHelper8616.MEM_U32:
            return 4
        return 2


class SegmentedMemoryReadHelper8616(Enum):
    """Generated segmented memory-read helper identities and widths."""

    SEG_U8 = "SEG_U8"
    SEG_U16 = "SEG_U16"
    SEG_U32 = "SEG_U32"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""
        return self.value

    @property
    def width(self) -> cython.longlong:
        """Return the byte width read from segmented memory."""
        if self is SegmentedMemoryReadHelper8616.SEG_U8:
            return 1
        if self is SegmentedMemoryReadHelper8616.SEG_U32:
            return 4
        return 2


class SegmentedAddressHelper8616(Enum):
    """Generated segmented address helper identities (far-pointer construction)."""

    MK_FP = "MK_FP"
    SEG_PTR = "SEG_PTR"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""
        return self.value


class PointerStorageViewHelper8616(Enum):
    """Generated pointer-storage view helper identities and widths."""

    PTR_U16 = "PTR_U16"
    PTR_U32 = "PTR_U32"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""
        return self.value

    @property
    def width(self) -> cython.longlong:
        """Return the byte width of the pointer's guest storage view."""
        return 4 if self is PointerStorageViewHelper8616.PTR_U32 else 2


# Owned generated-helper tags, each paired with the identities its creators emit.
_POINTER_HELPER_TAG_8616: str = "inertia_x86_16_runtime_pointer_helper"
_SEGMENT_HELPER_TAG_8616: str = "inertia_x86_16_runtime_segment_helper"
_TAGGED_HELPER_FAMILIES_8616: tuple[tuple[object, str], ...] = (
    (MemoryPointerHelper8616, _POINTER_HELPER_TAG_8616),
    (PointerStorageViewHelper8616, _POINTER_HELPER_TAG_8616),
    (SegmentedMemoryReadHelper8616, _SEGMENT_HELPER_TAG_8616),
    (SegmentedAddressHelper8616, _SEGMENT_HELPER_TAG_8616),
)


@cython.ccall
def _runtime_memory_helper_name_8616(node: object) -> object:
    """Return one normalized generated-helper identity at the angr boundary."""
    call = cast(_FunctionCallBoundary8616, node)
    try:
        raw_name = call.callee_target
    except AttributeError:
        raw_name = None
    if not isinstance(raw_name, str):
        try:
            callee = cast(_NamedFunctionBoundary8616, call.callee_func)
            raw_name = callee.name
        except AttributeError:
            raw_name = None
    return raw_name.strip().upper() if isinstance(raw_name, str) else None


@cython.ccall
def memory_pointer_helper_8616(node: object) -> MemoryPointerHelper8616 | None:
    """Return a typed memory-read helper at the dynamic angr C-call boundary."""
    normalized: object
    helper: object
    normalized = _runtime_memory_helper_name_8616(node)
    if normalized is None:
        return None
    for helper in MemoryPointerHelper8616:
        if operator.eq(normalized, helper.helper_name):
            return helper
    return None


@cython.ccall
def proven_generated_runtime_accessor_8616(node: object) -> object | None:
    """Consume an owned generated-helper tag, never a machine callee's name alone.

    Return the typed identity of a runtime accessor whose owned marker equals
    its generated name, else None. The runtime header defines each accessor as a
    macro over pointer or memory expressions: the call has no machine callee and
    reads no status flags.
    """
    family: object
    tag_key: object
    tag_value: object
    helper: object
    call = cast(_FunctionCallBoundary8616, node)
    if not isinstance(node, CFunctionCall) or not isinstance(node.tags, dict) or call.callee_func is not None:
        return None
    normalized = _runtime_memory_helper_name_8616(node)
    if not isinstance(normalized, str):
        return None
    for family, tag_key in _TAGGED_HELPER_FAMILIES_8616:
        tag_value = node.tags.get(tag_key)
        if not isinstance(tag_value, str) or not operator.eq(tag_value.strip().upper(), normalized):
            continue
        for helper in family:
            if operator.eq(normalized, helper.helper_name):
                return helper
    return None


@cython.ccall
def proven_memory_pointer_helper_8616(node: object) -> MemoryPointerHelper8616 | None:
    """Consume an owned generated-read tag, never a machine callee's name alone.

    This proves only the outer read. Consumers must still inspect its argument
    for calls or other effects before preserving dataflow facts.
    """
    identity: object
    helper: object
    if (
        not isinstance(node, CFunctionCall)
        or not isinstance(node.tags, dict)
        or node.callee_func is not None
        or node.args is None
        or len(node.args) != 1
    ):
        return None
    identity = node.tags.get("inertia_x86_16_runtime_pointer_helper")
    for helper in MemoryPointerHelper8616:
        if operator.eq(identity, helper.value) and operator.eq(node.callee_target, helper.value):
            return helper
    return None


@cython.ccall
def segmented_memory_read_helper_8616(node: object) -> SegmentedMemoryReadHelper8616 | None:
    """Return a typed segmented read helper at the dynamic angr boundary."""
    normalized: object
    helper: object
    normalized = _runtime_memory_helper_name_8616(node)
    if normalized is None:
        return None
    for helper in SegmentedMemoryReadHelper8616:
        if operator.eq(normalized, helper.helper_name):
            return helper
    return None
