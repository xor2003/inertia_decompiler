"""A proved probe release shifts the native SP; other guarded calls invalidate it."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest
from angr.analyses.stack_pointer_tracker import OffsetVal, Register

import inertia.frontend.x86_16.stack_tracker_allocation as consumer
import inertia.frontend.x86_16.stack_tracker_return_segment as adapter
from inertia.ir import IRBlock, IRInstr, IRValue, MemSpace
from tests.semantics.test_x86_16_compiler_helpers import _loaded_image, _runtime_exit_image

# The MS C 5.1 runtime fixture of the authority tests: the probe sits at 0x152A and the
# byte past its pattern is the failure tail. The aborting tail reaches the runtime's exit
# routine; the mutated tail jumps back through CX without the requested allocation.
PROBE_ADDR = 0x152A
ABORTING_TAIL = bytes.fromhex("33 c0 e9 45 fe")
RETURNING_TAIL = bytes.fromhex("bd ef be ff e1")
SP = 16
CALLSITE = 0x1203
#: The tracked SP after ``push bp``: the tracker keeps its 16-bit offsets wrapped.
AFTER_PUSH_BP = 0xFFFE


def _released(allocation_size: int) -> OffsetVal:
    """Return the coordinate the tracker holds after a release below ``push bp``."""
    return OffsetVal(Register(SP, 16), (AFTER_PUSH_BP - allocation_size) & 0xFFFF)


def _runtime_project(tail: bytes) -> Any:
    """Load the runtime fixture with one probe tail and the tracker's architecture surface."""
    project = _loaded_image(_runtime_exit_image(tail=tail))
    project.arch.sp_offset = SP
    return project


def _probe_call(allocation_size: int | None) -> tuple[IRBlock, IRInstr]:
    """Return a block whose only CALL is the probe, preceded by one complete AX request."""
    call = IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=PROBE_ADDR, size=2),), addr=CALLSITE)
    writes = () if allocation_size is None else (IRInstr(
        "MOV", IRValue(MemSpace.REG, name="ax", size=2),
        (IRValue(MemSpace.CONST, const=allocation_size, size=2),), size=2, addr=CALLSITE - 3,
    ),)
    return IRBlock(CALLSITE - 3, (*writes, call)), call


def _transfer(monkeypatch: pytest.MonkeyPatch, project: Any, block: IRBlock, call: IRInstr) -> Any:
    """Bind the tracker's native transfer of ``call`` to the IR block it was lifted from."""
    monkeypatch.setattr(adapter.NativeCallTransfer8616, "binding", (block, call, PROBE_ADDR))
    return adapter.NativeCallTransfer8616(project, Mock(addr=block.addr, size=6, jumpkind="Ijk_Call"))


def _state(before: object) -> tuple[SimpleNamespace, list]:
    """Return a tracker state holding ``before`` in SP and the sink that receives its puts."""
    puts: list = []
    state = SimpleNamespace(
        regs=SimpleNamespace(get=lambda _offset: before),
        put=lambda offset, value, *, force: puts.append((offset, value, force)),
    )
    return state, puts


def _apply(monkeypatch: pytest.MonkeyPatch, tail: bytes, allocation_size: int | None, before: object) -> tuple[list, IRBlock]:
    """Run the adapter on one probe call and return its puts and the bound block."""
    project = _runtime_project(tail)
    block, call = _probe_call(allocation_size)
    state, puts = _state(before)
    consumer._apply_allocation(
        SimpleNamespace(project=project, reg_offsets={SP}), _transfer(monkeypatch, project, block, call), state, CALLSITE,
    )
    return puts, block


@pytest.mark.parametrize("allocation_size", [0, 18, 32])
def test_native_consumer_projects_a_release_whose_failure_path_cannot_return(monkeypatch, allocation_size):
    """A measured request behind an aborting probe shifts the scalar SP by its release.

    Semantics admits the release under the same certificate the stack coordinates
    consume: the request is measured, the helper is registered, and every way out of
    the failure path ends the program instead of returning to the call. The native
    transfer models the CALL as balanced, so the caller's coordinate is the tracked
    value less the release.
    """
    puts, block = _apply(monkeypatch, ABORTING_TAIL, allocation_size, OffsetVal(Register(SP, 16), AFTER_PUSH_BP))
    assert puts == [(SP, _released(allocation_size), True)]
    assert block.instrs[-1].op == "CALL"


@pytest.mark.parametrize("allocation_size", [18, 32])
def test_native_consumer_keeps_a_failure_path_that_may_return_unprojected(monkeypatch, allocation_size):
    """A tail that jumps back through CX leaves the scalar SP unknown."""
    puts, _block = _apply(monkeypatch, RETURNING_TAIL, allocation_size, OffsetVal(Register(SP, 16), AFTER_PUSH_BP))
    assert puts == [(SP, None, True)]


@pytest.mark.parametrize("tail", [ABORTING_TAIL, RETURNING_TAIL], ids=["aborting-tail", "returning-tail"])
def test_native_consumer_keeps_an_unmeasured_request_unprojected(monkeypatch, tail):
    """No complete AX word, no release: the coordinate stays unknown under either tail."""
    puts, _block = _apply(monkeypatch, tail, None, OffsetVal(Register(SP, 16), AFTER_PUSH_BP))
    assert puts == [(SP, None, True)]


@pytest.mark.parametrize("before", [None, Register(SP, 16)], ids=["unknown", "bare-register"])
def test_native_consumer_keeps_an_unknown_coordinate_unknown(monkeypatch, before):
    """A release shifts a scalar coordinate only: an unknown one stays unknown."""
    puts, _block = _apply(monkeypatch, ABORTING_TAIL, 18, before)
    assert puts == [(SP, None, True)]


def test_native_consumer_leaves_ordinary_call_sp_intact(monkeypatch):
    """An ordinary return opcode does not become a guarded allocation."""
    puts = []
    call = IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=0x206A, size=2),), addr=0x1003)
    block = IRBlock(0x1000, (call,))
    project = Mock(
        arch=SimpleNamespace(name="86_16", sp_offset=SP),
        loader=SimpleNamespace(memory=SimpleNamespace(load=lambda _addr, _size: b"\xc3")),
    )
    state = SimpleNamespace(put=lambda offset, value, *, force: puts.append((offset, value, force)))
    monkeypatch.setattr(adapter.NativeCallTransfer8616, "binding", (block, call, 0x206A))
    transfer = adapter.NativeCallTransfer8616(project, Mock(addr=0x1000, size=3, jumpkind="Ijk_Call"))
    consumer._apply_allocation(SimpleNamespace(project=project, reg_offsets={SP}), transfer, state, 0x1003)
    assert puts == []
