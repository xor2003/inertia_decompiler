"""Layer: IR tests.
Responsibility: bind selector controls to independent frozen BITNBR inputs.
"""
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

import pytest

from inertia.ir.segment_call_preservation import (
    SegmentCallDependencyTraversal8616,
    declared_entry_dependency_traversal_scope_8616,
    segment_call_dependency_traversal_scope_8616,
)

_CACHE = Path(__file__).resolve().parents[2] / ".cache"


@dataclass(frozen=True)
class BitfieldCorpus:
    """Keep the independent expected main and segment coordinates with each capture."""

    binary: Path
    declaration: Path
    head: int
    selectors: dict[str, int]
    store_count: int
    requires_invocation: bool
    traversal: Callable[[], AbstractContextManager[SegmentCallDependencyTraversal8616]]
    declaration_digest: str | None = None


@pytest.fixture(scope="module", params=[
    pytest.param(BitfieldCorpus(
        _CACHE / "bitfield-route/original-dosbox/BITNBR.EXE",
        _CACHE / "bitfield-route/main-declared-input.json",
        0x1D43, {"cs": 418, "ds": 631, "ss": 631}, 57, False, segment_call_dependency_traversal_scope_8616,
    ), id="main-1d43"),
    pytest.param(BitfieldCorpus(
        _CACHE / "decl-bc31-bitnbr/BITNBR.EXE",
        _CACHE / "decl-bc31-bitnbr/declared-bitnbr.json",
        0x2273, {"cs": 501, "ds": 714, "ss": 714, "es": 714, "fs": 0, "gs": 0},
        63, True, declared_entry_dependency_traversal_scope_8616,
        "f7c3279816f32cf74d251b14f0e77bdcedd1d28c471dd7f02b78407263efeb58",
    ), id="main-2273"),
])
def bitfield_corpus(request: pytest.FixtureRequest) -> BitfieldCorpus:
    """Report absent captures separately and reject drift in a staged pair."""
    corpus: BitfieldCorpus = request.param
    if not corpus.binary.is_file() or not corpus.declaration.is_file():
        pytest.skip(f"BITNBR main {corpus.head:#x} not staged")
    if corpus.declaration_digest is not None:
        assert sha256(corpus.declaration.read_bytes()).hexdigest() == corpus.declaration_digest
    return corpus
