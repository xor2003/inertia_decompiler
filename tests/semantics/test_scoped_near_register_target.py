"""Check the byte and scope admission gates for register CALL evidence."""

from types import SimpleNamespace

import pytest

from inertia.frontend.x86_16.near_register_call import unprefixed_near_word_call_register_8616
from inertia.semantics.scoped_near_register_target import (
    ScopedNearRegisterTargetFailure8616,
    prove_scoped_near_register_target_8616,
)

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("ordinal, register", enumerate(("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")))
def test_exact_word_register_call_decodes_hardware_register(ordinal, register):
    assert unprefixed_near_word_call_register_8616(bytes((0xFF, 0xD0 + ordinal))) == register


@pytest.mark.parametrize("encoded", ["ffd8", "ff17", "66ffd7", "e80000", "ffd7c3", "ff"])
def test_exact_word_register_call_refuses_other_encodings(encoded):
    assert unprefixed_near_word_call_register_8616(bytes.fromhex(encoded)) is None


def test_register_target_requires_a_native_invocation_receipt():
    foreign = SimpleNamespace(complete=True, callsite_memory=object())
    assert prove_scoped_near_register_target_8616(foreign) is ScopedNearRegisterTargetFailure8616.INVOCATION
