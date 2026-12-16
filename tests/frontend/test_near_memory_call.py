"""Decode only exact 16-bit near CALL memory operands."""

import pytest

from inertia.frontend.x86_16.near_memory_call import NearMemoryCall8616, read_near_memory_call_8616
from inertia.frontend.x86_16.regs import sgreg_t

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize(("encoded", "segment", "modrm"), [
    (b"\xff\x56\x04", sgreg_t.SS, 0x56),            # [BP+4], disp8
    (b"\xff\x16\x00\x80", sgreg_t.DS, 0x16),        # [8000h], disp16
    (b"\x26\xff\x57\x02", sgreg_t.ES, 0x57),        # ES:[BX+2]
    (b"\xff\x17", sgreg_t.DS, 0x17),                # [BX], no displacement
    (b"\xff\x57\xfe", sgreg_t.DS, 0x57),            # [BX-2], disp8
    (b"\xff\x96\x00\x80", sgreg_t.SS, 0x96),        # [BP-8000h], disp16
    (b"\x3e\xff\x96\x04\x00", sgreg_t.DS, 0x96),    # DS:[BP+4], disp16
])
def test_reads_exact_near_memory_call_bytes(encoded: bytes, segment: sgreg_t, modrm: int) -> None:
    address = 0x1234
    image = encoded + b"\xcc"
    reads = []

    def read(start: int, size: int) -> bytes:
        reads.append((start, size))
        offset = start - address
        return image[offset:offset + size]

    assert read_near_memory_call_8616(read, address) == NearMemoryCall8616(encoded, segment, modrm)
    assert reads[-1] == (address, len(encoded))
    assert all(address <= start and start + size <= address + len(encoded) for start, size in reads)


@pytest.mark.parametrize("encoded", [
    b"",
    b"\xff",                      # Missing ModRM.
    b"\x26\xff",                  # Missing prefixed ModRM.
    b"\xff\x56",                  # Missing disp8.
    b"\xff\x16\x00",              # Missing high direct-address byte.
    b"\xff\x96\x00",              # Missing high disp16 byte.
    b"\x26\x36\xff\x57\x02",      # Conflicting segment overrides.
    b"\x66\xff\x56\x04",          # Operand-size override.
    b"\x67\xff\x56\x04",          # Address-size override.
    b"\x26\x66\xff\x57\x02",      # Segment plus operand-size override.
    b"\xff\xd7",                  # Register CALL DI.
    b"\xff\x5e\x04",              # Far CALL [BP+4], /3.
    b"\x26\xff\x5f\x02",          # Far CALL ES:[BX+2], /3.
])
def test_refuses_truncated_or_non_near_memory_calls(encoded: bytes) -> None:
    assert read_near_memory_call_8616(lambda address, size: encoded[address:address + size], 0) is None
