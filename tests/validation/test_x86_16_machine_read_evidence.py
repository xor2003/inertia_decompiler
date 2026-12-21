"""Undefined local reads the machine program makes too reach the tail snapshot as typed evidence.

Validation's def-use walk records each structured read of never-stored frame bytes that the
machine program makes at the same instruction as ``def_use_machine_reads``. The acceptance
consumer (the portable-flat compiler check) needs that evidence as a typed count on the
snapshot entry of the final stage, never as a failure family.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from inertia.validation.tail_validation import (
    X86_16TailValidationSummary,
    build_x86_16_tail_validation_cached_result,
    extract_x86_16_tail_validation_snapshot,
    persist_x86_16_tail_validation_snapshot,
    x86_16_tail_validation_result_passed,
)

_MACHINE_READ = "machine-uninitialized-read:stack-local:SS:BP-0xe:size2:root.stmt0.rhs@0x2016"
_ANOTHER_MACHINE_READ = "machine-uninitialized-read:stack-local:SS:BP-0xc:size2:root.stmt3.rhs@0x2051"


def _summary(*machine_reads: str) -> X86_16TailValidationSummary:
    """Return one stable summary that differs from its siblings only by its machine reads."""
    return X86_16TailValidationSummary(
        helper_calls=(),
        register_writes=("ax",),
        stack_writes=(),
        global_writes=(),
        segmented_writes=(),
        returns=(),
        conditions=(),
        control_flow_effects=(),
        def_use_machine_reads=machine_reads,
    )


def _stage_result(after: X86_16TailValidationSummary) -> dict[str, object]:
    """Return the postprocess stage result validation persists for one final AST."""
    return build_x86_16_tail_validation_cached_result(
        owner=None,
        stage="postprocess",
        mode="live_out",
        before_fingerprint="before",
        after_fingerprint="after",
        before_summary=_summary(),
        after_summary=after,
    )


@pytest.mark.parametrize(
    ("machine_reads", "expected"),
    [
        pytest.param((), None, id="no-machine-read"),
        pytest.param((_MACHINE_READ,), 1, id="one-machine-read"),
        pytest.param((_MACHINE_READ, _ANOTHER_MACHINE_READ), 2, id="two-machine-reads"),
    ],
)
def test_stage_result_counts_the_machine_reads_of_the_validated_ast(
    machine_reads: tuple[str, ...], expected: int | None
) -> None:
    result = _stage_result(_summary(*machine_reads))

    assert x86_16_tail_validation_result_passed(result)
    assert result.get("machine_uninitialized_read_count") == expected


@pytest.mark.parametrize(
    "count",
    [
        pytest.param(2, id="positive"),
        pytest.param(0, id="zero"),
        pytest.param(-1, id="negative"),
        pytest.param(True, id="bool"),
        pytest.param("2", id="text"),
        pytest.param(2.0, id="float"),
    ],
)
def test_snapshot_entry_keeps_only_a_positive_integer_machine_read_count(count: object) -> None:
    validation: dict[str, object] = {"changed": False, "status": "stable", "mode": "live_out"}
    validation["machine_uninitialized_read_count"] = count
    info: dict[str, object] = {}
    codegen = SimpleNamespace()

    entry = persist_x86_16_tail_validation_snapshot(
        function_info=info, codegen=codegen, stage="postprocess", validation=validation
    )

    expected = 2 if count == 2 and type(count) is int else None
    assert entry.get("machine_uninitialized_read_count") == expected
    persisted = extract_x86_16_tail_validation_snapshot(info)["postprocess"]
    assert persisted.get("machine_uninitialized_read_count") == expected


def test_persisted_machine_read_count_survives_the_stage_result() -> None:
    info: dict[str, object] = {}
    result = _stage_result(_summary(_MACHINE_READ, _ANOTHER_MACHINE_READ))

    persist_x86_16_tail_validation_snapshot(
        function_info=info, codegen=SimpleNamespace(), stage="postprocess", validation=result
    )

    entry = extract_x86_16_tail_validation_snapshot(info)["postprocess"]
    assert entry["machine_uninitialized_read_count"] == 2
    assert entry["status"] == "stable"
