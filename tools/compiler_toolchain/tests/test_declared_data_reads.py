"""Minimize captured DS data only under an identical checked replay."""

import pytest

from inertia.ir.declared_call_path import CallPath8616, CallPathFailure8616
from inertia.ir.declared_return_replay import ReturnReplay8616
from tools.compiler_toolchain import declared_data_reads as reads

pytestmark = pytest.mark.compiler_toolchain


def test_select_only_observed_bytes_and_repeat_even_with_holes():
    calls = []
    path = CallPath8616(None, root=ReturnReplay8616(None))

    def run(windows):
        calls.append(windows)
        return path, {(100, 2), (101, 2), (105, 1), (109, 2), (999, 1)}

    selected = reads.checked_windows(((100, 108), (110, 115)), run)
    assert selected == ((100, 103), (105, 106), (110, 111))
    assert calls == [((100, 108), (110, 115)), selected]


@pytest.mark.parametrize("fault", ["first", "second", "result", "reads"])
def test_projection_never_publishes_after_refusal_or_path_change(fault):
    attempts = []

    def run(windows):
        attempts.append(windows)
        if fault == ("first" if len(attempts) == 1 else "second"):
            return CallPath8616(CallPathFailure8616.RESOURCE), set()
        changed = len(attempts) == 2
        result = ReturnReplay8616(None, registers=(("ax", int(changed and fault == "result")),))
        return CallPath8616(None, root=result), {(102 if changed and fault == "reads" else 101, 1)}

    with pytest.raises(ValueError, match=r"call_path_resource_exhausted|changed"):
        reads.checked_windows(((100, 105),), run)
