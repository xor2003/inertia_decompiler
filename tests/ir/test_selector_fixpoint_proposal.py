"""Fixpoint selector proposals need one fresh final native authentication."""
from types import SimpleNamespace

import pytest

from inertia.ir import entry_domain_call_preservation as calls
from inertia.ir.declared_entry_pipeline import DeclaredEntryPipeline8616, prepare_declared_entry_pipeline_8616
from inertia.pipeline.errors import PipelineHardError
from tests.ir.test_forward_declared_call_scope import _forward_world

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("damage", [None, "record", "native"])
def test_native_selector_proposal_is_sealed_after_transfer_callbacks(
    damage: str | None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalidate a genuine selector admission during the native branch re-lift."""
    caller = bytes.fromhex("b83412e82a00") + b"\x90" * 20 + bytes.fromhex("ebe4")
    project, *_ = _forward_world(helper_bytes=b"\x90", caller_bytes=caller)
    consume = calls.consume_entry_selector_call_preservation_batch_8616
    lift = project.factory.block
    admissions = []
    transfers = []
    records_in_use = []

    def observe_consumption(records, scope):
        verdicts = consume(records, scope)
        admissions.append(tuple(verdicts))
        if len(admissions) == 1:
            assert admissions == [(True,)]
            records_in_use.extend(records)
        return verdicts

    def observe_lift(addr, *args, **kwargs):
        lifted = lift(addr, *args, **kwargs)
        if records_in_use and not transfers and addr + lifted.size == 0x1040 + len(caller):
            transfers.append(len(admissions))
            (record,) = records_in_use
            if damage == "record":
                object.__setattr__(record, "failure_count", 1)
            elif damage == "native":
                project.loader.memory.store(0x1070, b"\x90")
        return lifted

    # These boundaries are visible to both interpreted and compiled callers.
    monkeypatch.setattr(calls, "consume_entry_selector_call_preservation_batch_8616", observe_consumption)
    monkeypatch.setattr(project.factory, "block", observe_lift)
    if damage is None:
        entry = prepare_declared_entry_pipeline_8616(project, SimpleNamespace(), 0x1040)
        assert isinstance(entry, DeclaredEntryPipeline8616)
        assert entry.view.failure is None
        assert admissions == [(True,), (True,)]
    else:
        with pytest.raises(PipelineHardError, match="scoped CFG is unproved"):
            prepare_declared_entry_pipeline_8616(project, SimpleNamespace(), 0x1040)
    # The solver saw exactly one authentic batch before the transfer. The
    # application must independently revalidate any evidence it receives.
    assert transfers == [1]
