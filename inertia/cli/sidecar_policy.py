# cython: language_level=3, infer_types=True
"""Define sidecar precision policy for CLI discovery decisions.

Layer: CLI/fallback/reporting.
Responsibility: classify optional sidecar precision without owning semantic recovery.
"""

from __future__ import annotations

import builtins
from typing import Protocol

import cython

__all__ = ["metadata_has_precise_code_regions"]


class _MetadataLike(Protocol):
    """Metadata that exposes the names of its contributing formats."""

    @property
    def source_format(self) -> str | None:
        """Return the combined format names when available."""
        ...


_PRECISE_SOURCE_MARKERS = (
    "codeview",
    "cod_listing",
    "turbo_debug",
    "td",
    "source_listing",
    "ida_lst",
    "ida_map",
    "mzre_map",
    "debug",
)


def metadata_has_precise_code_regions(metadata: _MetadataLike | None) -> cython.bint:
    """Return whether sidecar metadata includes precise code-region evidence."""
    if metadata is None:
        return False
    source_format = metadata.source_format or ""
    parts = tuple(part.strip().lower() for part in builtins.iter(source_format.split("+")) if part.strip())
    return any(any(marker in part for marker in iter(_PRECISE_SOURCE_MARKERS)) for part in iter(parts))
