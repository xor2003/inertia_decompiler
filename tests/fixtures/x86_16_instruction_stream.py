"""Decode compact machine-code fixtures for frontend tests.

Layer: Tests.
Responsibility: provide a decoded instruction and its ordered lookahead.
"""

from collections.abc import Callable
from typing import cast

import bitstring

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.lift_86_16 import Instruction_ANY


def decode_instruction_with_successors(code: bytes, *, address: int = 0x4000) -> Instruction_ANY:
    """Decode the first instruction and attach the remaining instructions as lookahead."""
    stream = bitstring.ConstBitStream(bytes=code)
    arch = Arch86_16()
    # The dynamic PyVEX base advertises abstract attributes that this decoder supplies at runtime.
    decode = cast(Callable[[bitstring.ConstBitStream, Arch86_16, int], Instruction_ANY], Instruction_ANY)
    first = decode(stream, arch, address)
    future: list[Instruction_ANY] = []
    while stream.pos < stream.len:
        future.append(decode(stream, arch, address + stream.bytepos))
    first._future_instructions = tuple(future)
    return first
