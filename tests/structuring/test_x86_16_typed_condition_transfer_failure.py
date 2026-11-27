"""Layer: Structuring tests.
Responsibility: a failed typed-condition transfer at the structuring boundary is published, never hidden.
"""
from types import SimpleNamespace

import pytest

import inertia.structuring.decompiler_structuring_stage as stage
from inertia.structuring.condition_transfer_failure import (
    TypedConditionTransferFailure8616,
    publish_typed_condition_transfer_failure_8616,
)

pytestmark = pytest.mark.decompiler


def test_a_raising_transfer_is_recorded_and_structuring_continues(monkeypatch, caplog) -> None:
    """The baseline needs the transfer; when it raises, the cause survives on the codegen."""
    def _raise(_project: object, _func_addr: int, _codegen: object) -> int:
        raise TypeError("Expected list, got tuple")

    monkeypatch.setattr(stage, "transfer_typed_conditions_to_codegen_8616", _raise)
    codegen = SimpleNamespace(cfunc=SimpleNamespace(addr=0x2212))

    stage._ensure_structuring_typed_conditions_transferred_8616(SimpleNamespace(), codegen)

    assert codegen._inertia_typed_conditions_transferred is True
    failure = codegen._inertia_typed_condition_transfer_failure_8616
    assert isinstance(failure, TypedConditionTransferFailure8616)
    assert failure.function_addr == 0x2212
    assert failure.error_type == "TypeError"
    assert failure.message == "Expected list, got tuple"
    assert any("typed-condition-transfer" in record.message and "0x2212" in record.message for record in caplog.records)


def test_a_successful_transfer_publishes_no_failure(monkeypatch) -> None:
    """A working transfer leaves no failure record behind."""
    monkeypatch.setattr(stage, "transfer_typed_conditions_to_codegen_8616", lambda *_args: 3)
    codegen = SimpleNamespace(cfunc=SimpleNamespace(addr=0x2212))

    stage._ensure_structuring_typed_conditions_transferred_8616(SimpleNamespace(), codegen)

    assert codegen._inertia_typed_conditions_transferred is True
    assert not hasattr(codegen, "_inertia_typed_condition_transfer_failure_8616")


def test_publication_names_the_innermost_inertia_frame() -> None:
    """The record carries the raising project frame so the owner is findable."""
    codegen = SimpleNamespace()
    try:
        def _inner() -> None:
            raise ValueError("boom")

        _inner()
    except ValueError as error:
        failure = publish_typed_condition_transfer_failure_8616(codegen, 0x204A, error)

    assert failure.cause.endswith("_inner")
    assert codegen._inertia_typed_condition_transfer_failure_8616 is failure
