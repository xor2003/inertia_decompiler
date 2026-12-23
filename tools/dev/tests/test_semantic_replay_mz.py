"""Minimal relocatable MZ fixtures: the real loader, a verified relocation and a checked pass.

Controls: a minimal executable built from constants loads through the real
loader backend, which adds exactly its load segment to the relocated word;
the entry block lifted from the loaded image is the fixture whose typed
region passes its symbolic check, detects the unrelocated image and replays
its vectors. The three malformed executables are refused by the format owner
at the loader boundary with one typed cause each; the strict reader of a
source-backed module refuses the first two the same way and the invocation
owner refuses the entry. Headers without a page count, which the loader
owner's own tests load, stay loadable. Everything regenerates from constants:
no sidecar, large binary, DOS process or compiler.
"""

from __future__ import annotations

import hashlib
import pathlib

import angr
import pytest

from inertia.frontend.x86_16.mz_invocation_source import mz_invocation_source_8616
from inertia.frontend.x86_16.mz_load_source import (
    MZFormatError8616,
    MZFormatRefusal8616,
    parse_mz,
    refuse_unloadable_mz_8616,
)
from inertia.validation.symbolic_obligation import ObligationStatus8616, Z3SolverSession8616
from tools.dev.semantic_replay.bundle import region_digest_8616
from tools.dev.semantic_replay.check import evaluate_family_8616
from tools.dev.semantic_replay.families import FAMILY_CASES_8616
from tools.dev.semantic_replay.fixtures import lift_block_8616
from tools.dev.semantic_replay.mz import (
    MZMalformation8616,
    lift_mz_entry_8616,
    load_mz_8616,
    malformed_mz_8616,
    relocatable_mz_8616,
    verified_relocation_8616,
)

_CASE_8616 = "mz-relocation"
_LOAD_BASE_8616 = 0x1000
# The executable the constants build, 50 bytes; pinned so a change in the
# builder or in the container owner is seen before anything else moves.
_MZ_SHA256_8616 = "5c8dcbe1b34c21feb9def18ca59f7cc83494bd3f0080dcdd68bd8d839f85a09d"
_REFUSALS_8616: dict[MZMalformation8616, MZFormatRefusal8616] = {
    MZMalformation8616.TRUNCATED_IMAGE: MZFormatRefusal8616.BAD_IMAGE_SIZE,
    MZMalformation8616.INVALID_RELOCATION: MZFormatRefusal8616.BAD_RELOCATION_TABLE,
    MZMalformation8616.INVALID_ENTRY: MZFormatRefusal8616.ENTRY_OUTSIDE_IMAGE,
}


def test_the_minimal_executable_regenerates_from_constants_and_parses(tmp_path: pathlib.Path) -> None:
    data = relocatable_mz_8616()
    assert hashlib.sha256(data).hexdigest() == _MZ_SHA256_8616 and hashlib.sha256(relocatable_mz_8616()).hexdigest() == _MZ_SHA256_8616
    assert data[:2] == b"MZ" and len(data) == 50
    exe = parse_mz(data)
    family = FAMILY_CASES_8616[_CASE_8616]
    assert family.mutant is not None
    # The raw image is the unrelocated program; its data paragraph follows the code paragraph.
    assert exe.image[:9] == family.mutant and exe.image[0x10:0x12] == bytes.fromhex("3412")
    assert exe.relocations == ((1, 0),) and (exe.entry_cs, exe.entry_ip) == (0, 0)


def test_the_loader_applies_the_relocation_and_the_loaded_entry_is_the_fixture(tmp_path: pathlib.Path) -> None:
    loaded = load_mz_8616(relocatable_mz_8616(), tmp_path, base=_LOAD_BASE_8616)
    family = FAMILY_CASES_8616[_CASE_8616]
    # One plus the load segment 0x100, read back from the loader's own memory at the immediate of ``mov ax``.
    assert (loaded.relocation_address, loaded.relocated_word) == (_LOAD_BASE_8616 + 1, 0x0101)
    assert verified_relocation_8616(loaded) and loaded.entry == _LOAD_BASE_8616 and loaded.load_segment == 0x100
    assert loaded.project.loader.memory.load(_LOAD_BASE_8616, 9) == family.source
    assert loaded.project.loader.main_object.initial_register_values == {"cs": 0x100, "ip": 0, "ss": 0x101, "sp": 0x100}
    lifted = lift_mz_entry_8616(loaded)
    reference = lift_block_8616(family.source, _LOAD_BASE_8616)
    assert region_digest_8616(lifted.instructions) == region_digest_8616(reference.instructions)
    assert lifted.successors == reference.successors and len(lifted.instructions) > 9


def test_the_relocated_program_passes_its_checked_pass_and_detects_the_unrelocated_image() -> None:
    reports, _views, _lost = evaluate_family_8616(Z3SolverSession8616(5000), FAMILY_CASES_8616[_CASE_8616])
    results = {item.name: item.result for item in reports}
    assert results["identity"].status is ObligationStatus8616.PROVED and results["identity"].first_observation is None
    assert results["mutant"].status is ObligationStatus8616.COUNTEREXAMPLE and results["mutant"].first_observation == "ds"
    assert set(dict(results["mutant"].witness)) == {"ax", "bx", "cx", "dx", "flags"}
    for name in ("passing_input", "neighbor", "passing_replay", "neighbor_replay"):
        assert results[name].status is ObligationStatus8616.PROVED, (name, results[name].first_observation)


@pytest.mark.parametrize("kind", tuple(MZMalformation8616))
def test_each_malformed_executable_is_refused_at_the_loader_boundary_with_one_typed_cause(kind: MZMalformation8616, tmp_path: pathlib.Path) -> None:
    data = malformed_mz_8616(kind)
    assert data != relocatable_mz_8616() and len(MZMalformation8616) == 3
    with pytest.raises(MZFormatError8616) as refused:
        refuse_unloadable_mz_8616(data)
    assert refused.value.kind is _REFUSALS_8616[kind] and refused.value.detail
    assert refuse_unloadable_mz_8616(relocatable_mz_8616()) is None  # the sound image passes the same check
    path = tmp_path / "malformed.exe"
    path.write_bytes(data)
    # The loader backend hands the file to the same format owner before it maps a byte of it.
    with pytest.raises(MZFormatError8616) as loaded:
        angr.Project(str(path), auto_load_libs=False, simos="DOS", main_opts={"base_addr": _LOAD_BASE_8616})
    assert loaded.value.kind is refused.value.kind
    if kind is MZMalformation8616.INVALID_ENTRY:
        # The entry is the invocation owner's contract: the strict reader accepts the file and that owner refuses it.
        assert parse_mz(data).relocations == ((1, 0),)
        with pytest.raises(ValueError, match="entry must lie"):
            mz_invocation_source_8616(data, 0x100)
    else:
        # A file the format owner cannot map is also no source-backed load module.
        with pytest.raises(MZFormatError8616) as strict:
            parse_mz(data)
        assert strict.value.kind is refused.value.kind
    with pytest.raises(ValueError, match="names no known malformation"):
        malformed_mz_8616("sound image")  # type: ignore[arg-type]


def _unpaged_header_8616(relocations: int) -> bytes:
    """Return the header the loader owner tests load: four paragraphs, a table at 0x20 and no page count."""
    header = bytearray(0x40)
    header[0:2] = b"MZ"
    header[0x06:0x08] = relocations.to_bytes(2, "little")
    header[0x08:0x0A] = (4).to_bytes(2, "little")
    header[0x18:0x1A] = (0x20).to_bytes(2, "little")
    return bytes(header)


@pytest.mark.parametrize(
    ("relocations", "image"),
    ((2, bytes(index & 0xFF for index in range(0x140))), (1, b"\x90" * 0x60), (0, bytes.fromhex("837e04007503eb0190c3"))),
    ids=("two-relocations", "one-relocation", "code-only"),
)
def test_the_loader_boundary_keeps_accepting_the_headers_its_owner_tests_load(relocations: int, image: bytes, tmp_path: pathlib.Path) -> None:
    """The loader check refuses only what no loader can map; it is not the strict reader of a source-backed module."""
    data = _unpaged_header_8616(relocations) + image
    assert refuse_unloadable_mz_8616(data) is None
    path = tmp_path / "unpaged.exe"
    path.write_bytes(data)
    project = angr.Project(str(path), auto_load_libs=False, simos="DOS", main_opts={"base_addr": _LOAD_BASE_8616})
    assert project.loader.main_object.__class__.__name__ == "DOSMZ" and project.entry == _LOAD_BASE_8616
    with pytest.raises(MZFormatError8616) as strict:
        parse_mz(data)
    assert strict.value.kind is MZFormatRefusal8616.BAD_SIZE_FIELDS
