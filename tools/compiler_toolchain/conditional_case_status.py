"""Composition statuses shared by the DOS case builder and report reader.

Layer: Tooling/gates.
Responsibility: name composition outcomes without loading native decompiler workers.
"""

from __future__ import annotations

from enum import StrEnum


class CaseCompositionStatus(StrEnum):
    """Readiness and specific refusal categories; none denotes acceptance."""
    CONDITIONAL_READY = 'conditional_ready'
    INVENTORY_REFUSED = 'inventory_refused'
    INPUT_CHANGED = 'input_changed'
    FUNCTION_REFUSED = 'function_refused'
    PREMISE_REFUSED = 'premise_refused'
