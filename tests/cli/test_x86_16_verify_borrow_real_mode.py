"""Bounded MOO reads retain complete tests and the upstream decoder."""

import io
import struct

import pytest

from tools.dev import verify_borrow_real_mode as audit


def _chunk(tag: bytes, data: bytes) -> bytes:
    return tag + struct.pack("<I", len(data)) + data


def test_prefix_stops_exactly_after_requested_test():
    prefix = _chunk(b"MOO ", bytes(12)) + _chunk(b"NOTE", b"TEST") + _chunk(b"TEST", b"one")
    stream = io.BytesIO(prefix + _chunk(b"TEST", b"two"))
    assert audit._moo_prefix(stream, 1) == prefix
    assert stream.tell() == len(prefix)


@pytest.mark.parametrize("tail", [b"TES", b"TEST", _chunk(b"TEST", b"one")[:-1]])
def test_prefix_rejects_incomplete_chunk(tail):
    with pytest.raises(ValueError, match="truncated"):
        audit._moo_prefix(io.BytesIO(_chunk(b"MOO ", bytes(12)) + tail), 1)


@pytest.mark.parametrize("cpu", ["80286", "80386"])
def test_sample_matches_full_decoder(cpu):
    path = audit.CORPUS_ROOTS[cpu] / "00.MOO.gz"
    if not path.exists():
        pytest.skip("optional borrowed corpus unavailable")
    name, cases = audit.load_moo_cases(path)
    assert audit._load_sample(path, 2) == (name, cases[:2])


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_invalid_sample_size_cannot_report_empty_success(monkeypatch, limit):
    monkeypatch.setattr("sys.argv", ["verify", "--limit-per-file", limit])
    with pytest.raises(SystemExit) as caught:
        audit._parse_args()
    assert caught.value.code == 2
