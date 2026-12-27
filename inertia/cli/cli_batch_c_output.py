# cython: language_level=3, infer_types=True
"""Layer: CLI/fallback/reporting.

Responsibility: preserve legacy CLI helper surface while delegating semantic proof to X86_16 layers.
Forbidden: owning decompiler semantics, source-backed recovery, or postprocess semantic repair.

Export subresponsibility: assemble accepted or verified conditional C with
one declaration table while preserving the weakest contributing proof.
"""

from __future__ import annotations

import dataclasses
import operator
from collections.abc import Sequence
from enum import StrEnum

import cython

from inertia.cli.generated_translation_unit_assembly import assemble_generated_translation_unit


class BatchCOutputStatus8616(StrEnum):
    """Typed whole-binary C export outcomes."""

    READY = "ready"
    CONDITIONAL = "conditional"
    INCOMPLETE = "incomplete"
    CONFLICT = "conflict"
    ERROR = "error"


@dataclasses.dataclass(frozen=True, )
class BatchCOutputResult8616:
    """Canonical or partial C plus a typed export verdict."""

    status: BatchCOutputStatus8616
    source: str
    payload_count: cython.longlong
    function_count: cython.longlong
    detail: str | None = None

    @property
    def failed(self) -> cython.bint:
        """Return whether a complete batch failed export assembly."""
        return self.status in {
            BatchCOutputStatus8616.CONFLICT,
            BatchCOutputStatus8616.ERROR,
        }


def build_batch_c_output_8616(
    payloads: Sequence[str],
    *,
    expected_function_count: cython.longlong,
    conditional_payloads: Sequence[str] = (),
    compiler: str = "gcc",
) -> BatchCOutputResult8616:
    """Share internal declarations without discharging conditional premises.

    The CLI verifies the hashes and same-premise receipts immediately before
    passing conditional payloads. Complete syntax never upgrades that verdict.
    """
    normalized = tuple(payload for payload in iter(payloads) if payload.strip())
    conditional = tuple(payload for payload in iter(conditional_payloads) if payload.strip())
    normalized += conditional
    notice = "/* Conditional generated C requires explicit entry premises. Keep merge gate hold. */\n" if conditional else ""
    partial_source = "\n".join(payload.rstrip() for payload in iter(normalized))
    if partial_source:
        partial_source += "\n"
    if operator.ne(len(normalized), expected_function_count):
        return BatchCOutputResult8616(
            status=BatchCOutputStatus8616.INCOMPLETE,
            source=notice + partial_source,
            payload_count=len(normalized),
            function_count=len(normalized),
            detail=(
                f"available payload count {len(normalized)} does not match "
                f"expected function count {expected_function_count}"
            ),
        )
    try:
        assembled = assemble_generated_translation_unit(normalized, compiler=compiler)
    except ValueError as ex:
        return BatchCOutputResult8616(
            status=BatchCOutputStatus8616.ERROR,
            source="",
            payload_count=len(normalized),
            function_count=0,
            detail=str(ex),
        )
    if operator.ne(assembled.function_count, expected_function_count):
        return BatchCOutputResult8616(
            status=BatchCOutputStatus8616.ERROR,
            source="",
            payload_count=len(normalized),
            function_count=assembled.function_count,
            detail=(
                f"assembled function count {assembled.function_count} does not match "
                f"expected count {expected_function_count}"
            ),
        )
    if assembled.conflicts:
        conflicts = ", ".join(
            f"{conflict.kind.value}:{conflict.name}" for conflict in iter(assembled.conflicts)
        )
        return BatchCOutputResult8616(
            status=BatchCOutputStatus8616.CONFLICT,
            source="",
            payload_count=len(normalized),
            function_count=assembled.function_count,
            detail=f"conflicting generated declarations: {conflicts}",
        )
    return BatchCOutputResult8616(
        status=BatchCOutputStatus8616.CONDITIONAL if conditional else BatchCOutputStatus8616.READY,
        source=notice + assembled.source,
        payload_count=len(normalized),
        function_count=assembled.function_count,
    )


__all__ = [
    "BatchCOutputResult8616",
    "BatchCOutputStatus8616",
    "build_batch_c_output_8616",
]
