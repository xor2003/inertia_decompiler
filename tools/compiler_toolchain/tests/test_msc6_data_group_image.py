"""The original data-group image reaches a rebuilt program at the original DS offsets."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import cast

import pytest

import tools.compiler_toolchain.build_msc6_examples as build
from tools.compiler_toolchain.msc6_data_group_image import (
    DATA_GROUP_IMAGE_GUARD_EXIT_CODE,
    DATA_GROUP_IMAGE_MISPLACED_SYMBOL,
    DATA_GROUP_IMAGE_SYMBOL,
    DataGroupImage,
    DataGroupImageBindingStatus,
    DataGroupImagePlacementStatus,
    DataGroupImageStatus,
    DsStateUse,
    LinkerSegment,
    check_data_group_image_placement,
    data_group_image_guard_exit_code,
    data_group_image_support_source,
    data_group_origin,
    generated_code_ds_state_use,
    load_image,
    parse_linker_segments,
    recover_data_group_image,
)
from tools.compiler_toolchain.msc6_entrypoint import EntryBindingKind, EntryBindingStatus, bind_msc6_fixture_entrypoint
from tools.compiler_toolchain.msc6_runtime_support import msc6_runtime_support_source

pytestmark = pytest.mark.compiler_toolchain

_USER_DATA = bytes.fromhex("0300 0102 0304 0a00")
_CRT_DATA = bytes.fromhex("1122 3344 5566 7788 99aa bbcc ddee ff11 aabb ccdd eeff")
_ORIGINAL_IMAGE = bytes(0x10) + bytes(0x42) + _USER_DATA + _CRT_DATA
_ORIGINAL_MAP = (
    "\n Start  Stop   Length Name                   Class\n"
    " 00000H 0000FH 00010H _TEXT                  CODE\n"
    " 00010H 00051H 00042H NULL                   BEGDATA\n"
    " 00052H 0006FH 0001EH _DATA                  DATA\n"
    " 00070H 00070H 00000H _BSS                   BSS\n"
    " 00070H 0026FH 00200H STACK                  STACK\n"
    "\n Origin   Group\n"
    " 0001:0   DGROUP\n"
    "\nProgram entry point at 0000:0000\n"
)
_DS_READER = "unsigned short sub_112c(void) { return SEG_U16((uint32_t)inertia_ds, 66); }\n"
#: Turbo Link prints no origin table: its group is known from detailed rows only,
#: and its stack is outside the group. Row shapes come from a Borland 3.1 map.
_TURBO_ORIGINAL_MAP = (
    "\n Start  Stop   Length Name               Class\n"
    "\n 00000H 00CF3H 00CF4H _TEXT              CODE\n"
    " 00D00H 00F85H 00286H _DATA              DATA\n"
    " 00F86H 00F8BH 00006H _INIT_             INITDATA\n"
    " 00F8CH 00FCBH 00040H _BSS               BSS\n"
    " 00FCCH 00FCCH 00000H _BSSEND            BSSEND\n"
    " 00FD0H 0104FH 00080H _STACK             STACK\n"
    "\nDetailed map of segments\n"
    "\n 00D0:0000 000AA C=DATA   S=_DATA          G=DGROUP  M=C0.ASM     ACBP=68\n"
    " 00D0:00AA 00000 C=DATA   S=_DATA          G=DGROUP  M=C:\\MEDIUM.C ACBP=48\n"
    " 00D0:028C 0000 C=BSS    S=_BSS           G=DGROUP  M=C0.ASM     ACBP=48\n"
    " 00D0:028C 0040 C=BSS    S=_BSS           G=DGROUP  M=ATEXIT     ACBP=48\n"
    " 00FD:0000 0080 C=STACK  S=_STACK         G=(none)  M=C0.ASM     ACBP=74\n"
    "\n  Address         Publics by Name\n"
    "\n 00D0:00AA       _INERTIA_GP_EAX\n"
)
#: A group row one window above the others cannot share their DS.
_TURBO_LATE_ROW = " 10D0:0000 0001 C=DATA   S=_DATA          G=DGROUP  M=LATE      ACBP=48\n"


def _mz(load: bytes) -> bytes:
    """Wrap one load image in the smallest well-formed MZ header."""
    total = 32 + len(load)
    header = struct.pack("<2s13H", b"MZ", total % 512 or 512, -(-total // 512), 0, 2, *(0,) * 9)
    return header.ljust(32, b"\x00") + load


def _rebuilt_map(null_length: int) -> str:
    """Render a rebuilt map whose data segment follows a NULL segment of the given size."""
    data_start = 0x970 + null_length
    return (
        " Start  Stop   Length Name                   Class\n"
        " 00000H 00962H 00963H _TEXT                  CODE\n"
        f" 00970H {0x970 + null_length - 1:04X}H {null_length:04X}H NULL                   BEGDATA\n"
        f" {data_start:04X}H 00A7FH 00CEH _DATA                  DATA\n"
        " 00B80H 0137FH 00800H STACK                  STACK\n"
        "\n Origin   Group\n"
        " 0097:0   DGROUP\n"
    )


def _options(tmp_path: Path, exe_path: Path) -> build._DecompileValidateOptions:
    """Return harness options bound to the synthetic original program."""
    return build._DecompileValidateOptions(
        exe_path=exe_path, out_dir=tmp_path, kvikdos=tmp_path, msc6_root=tmp_path,
        decompile_py=tmp_path / "decompile.py", decompile_timeout=1, decompile_run_timeout=60,
        decompile_stage_timeout=None, decompile_mode="functions", decompile_cod_path=None,
        decompile_max_functions=0, expected_exit_code=255, expected_stdout_contains=None,
        runtime_source_names=(), decompile_safe_names=None,
        decompile_function_discovery_backend="sidecars", decompile_seed_engine="",
        decompile_rizin_timeout=1, decompile_force_rizin_8616=False,
        decompile_ignore_local_sidecar_hints=False, decompile_pat_backend=None,
        decompile_signature_catalog=None, decompile_fallback_rebuild=None,
        memory_model=build.MSCMemoryModel.SMALL, toolchain=None, decompile_declared_input=None,
    )


def _image(initial_bytes: bytes | None = None) -> DataGroupImage:
    """Return the reference image of the synthetic original program."""
    return DataGroupImage(
        group_offset=0x42,
        initial_bytes=_USER_DATA + _CRT_DATA if initial_bytes is None else initial_bytes,
        segments=(LinkerSegment(0x52, 0x6F, "_DATA", "DATA"),),
        source_sha256="0" * 64,
    )


def test_parse_linker_segments_reads_the_table_in_order() -> None:
    """Segment rows carry linear load-image offsets and their printed class."""
    segments = parse_linker_segments(_ORIGINAL_MAP)

    assert [segment.name for segment in segments] == ["_TEXT", "NULL", "_DATA", "_BSS", "STACK"]
    assert (segments[2].start, segments[2].stop, segments[2].segment_class) == (0x52, 0x6F, "DATA")


@pytest.mark.parametrize("origin_line", ["", " 0010:0   DGROUP\n 0020:0   DGROUP\n", " 0010:0   DGRUP\n"])
def test_data_group_origin_requires_exactly_one_default_group(origin_line: str) -> None:
    """Zero or several origins, or a foreign group name, are no proof of the DS base."""
    assert data_group_origin(" Origin   Group\n" + origin_line) is None
    assert data_group_origin(_ORIGINAL_MAP) == 0x10


def test_data_group_origin_reads_a_turbo_link_group_from_its_detailed_rows() -> None:
    """Without an origin table the group base is the paragraph of its lowest detailed row."""
    assert data_group_origin(_TURBO_ORIGINAL_MAP) == 0xD00
    # A foreign group name is no proof, and rows that cannot share one 64 KiB DS are none either.
    assert data_group_origin(_TURBO_ORIGINAL_MAP.replace("G=DGROUP", "G=DGRUP")) is None
    assert data_group_origin(_TURBO_ORIGINAL_MAP + _TURBO_LATE_ROW) is None
    # An origin table stays authoritative: a map that prints one never falls back to rows.
    assert data_group_origin(" Origin   Group\n" + _TURBO_ORIGINAL_MAP) is None


def test_load_image_returns_the_bytes_behind_the_header() -> None:
    """The header size counts paragraphs; the page count bounds the image."""
    assert load_image(_mz(_ORIGINAL_IMAGE)) == _ORIGINAL_IMAGE


@pytest.mark.parametrize(
    "exe_bytes",
    [b"", b"ZX" + bytes(40), b"MZ" + bytes(40), _mz(_ORIGINAL_IMAGE)[:30]],
    ids=["empty", "not-mz", "no-header-paragraphs", "truncated-header"],
)
def test_load_image_refuses_malformed_executables(exe_bytes: bytes) -> None:
    """Anything that is not a bounded MZ image is refused."""
    assert load_image(exe_bytes) is None


def test_recover_copies_the_original_data_group_up_to_the_stack() -> None:
    """The image spans the first data segment to the stack start in DS-relative terms."""
    recovery = recover_data_group_image(_mz(_ORIGINAL_IMAGE), _ORIGINAL_MAP)

    assert recovery.status is DataGroupImageStatus.RECOVERED
    assert recovery.image is not None
    assert recovery.image.group_offset == 0x42
    assert recovery.image.initial_bytes == _USER_DATA + _CRT_DATA
    assert [segment.name for segment in recovery.image.segments] == ["_DATA"]
    assert len(recovery.image.source_sha256) == 64
    assert recovery.image.record()["size"] == 0x1E


def test_recover_zero_fills_uninitialized_storage_beyond_the_file() -> None:
    """Bytes the loader never reads are the original uninitialized storage."""
    short_file = _mz(_ORIGINAL_IMAGE[:0x5A])

    recovery = recover_data_group_image(short_file, _ORIGINAL_MAP)

    assert recovery.status is DataGroupImageStatus.RECOVERED
    assert recovery.image is not None
    assert recovery.image.size == 0x1E
    assert recovery.image.initial_bytes == _USER_DATA + bytes(0x16)


def test_recover_copies_a_turbo_link_data_group_from_its_first_data_segment() -> None:
    """The Turbo Link range runs from _DATA, which begins at the group base, up to _STACK."""
    load = bytes(0xD00) + b"\xAA\x55" + bytes(0x1000 - 0xD02)

    recovery = recover_data_group_image(_mz(load), _TURBO_ORIGINAL_MAP)

    assert recovery.status is DataGroupImageStatus.RECOVERED
    assert recovery.image is not None
    assert recovery.image.group_offset == 0
    assert recovery.image.size == 0x2D0
    assert recovery.image.initial_bytes[:3] == b"\xAA\x55\x00"
    assert [segment.name for segment in recovery.image.segments] == ["_DATA", "_INIT_", "_BSS", "_BSSEND"]
    refused = recover_data_group_image(_mz(load), _TURBO_ORIGINAL_MAP.replace("G=DGROUP", "G=(none)"))
    assert refused.status is DataGroupImageStatus.REFUSED_MAP_GROUP
    assert refused.image is None and "DGROUP" in refused.detail


@pytest.mark.parametrize(
    ("exe_bytes", "map_text", "status"),
    [
        (b"MZ" + bytes(40), _ORIGINAL_MAP, DataGroupImageStatus.REFUSED_NOT_MZ),
        (_mz(_ORIGINAL_IMAGE), _ORIGINAL_MAP.replace("STACK", "STAK "), DataGroupImageStatus.REFUSED_MAP_SEGMENTS),
        (_mz(_ORIGINAL_IMAGE), _ORIGINAL_MAP.replace("DGROUP", "OTHER"), DataGroupImageStatus.REFUSED_MAP_GROUP),
        (_mz(_ORIGINAL_IMAGE), _ORIGINAL_MAP.replace(" 0001:0", " 0060:0"), DataGroupImageStatus.REFUSED_RANGE),
        (_mz(bytes(0x40)), _ORIGINAL_MAP, DataGroupImageStatus.REFUSED_IMAGE_SHORT),
    ],
    ids=["not-mz", "no-stack", "no-group", "outside-group", "short-file"],
)
def test_recover_refuses_unproven_inputs(
    exe_bytes: bytes, map_text: str, status: DataGroupImageStatus
) -> None:
    """Every refusal is typed, carries a detail and yields no image."""
    recovery = recover_data_group_image(exe_bytes, map_text)

    assert recovery.status is status
    assert recovery.image is None
    assert recovery.detail


def test_support_source_writes_the_leading_bytes_and_leaves_the_rest_zero() -> None:
    """Only bytes up to the last nonzero one are written; C zero-fills the rest."""
    image = _image(_USER_DATA + bytes(0x16))

    source = data_group_image_support_source(image)

    assert f"unsigned char {DATA_GROUP_IMAGE_SYMBOL}[{image.size}] = {{" in source
    assert f"int {DATA_GROUP_IMAGE_MISPLACED_SYMBOL};" in source
    assert source.count("    0x03, 0x00, 0x01, 0x02, 0x03, 0x04, 0x0a,\n") == 1
    assert source.count("0x00,") == 1


def test_runtime_support_places_the_image_before_every_other_data_item() -> None:
    """The image array is defined first so the linker gives it the data segment start."""
    with_image = msc6_runtime_support_source(dos_segment_state=True, data_group_image=_image())
    without_image = msc6_runtime_support_source(dos_segment_state=True)

    assert with_image.index(DATA_GROUP_IMAGE_SYMBOL) < with_image.index("inertia_gp_eax")
    assert "    void far *image_address;\n" in with_image
    assert "    image_address = (void far *)(inertia_dgroup_image);\n" in with_image
    assert with_image.index("    void far *image_address;") < with_image.index("    segread(&state);")
    assert "FP_OFF(image_address) != 66;" in with_image
    assert DATA_GROUP_IMAGE_SYMBOL not in without_image
    assert "FP_OFF" not in without_image


@pytest.mark.parametrize(
    ("source", "use"),
    [
        (_DS_READER, DsStateUse.USED),
        ("extern unsigned short inertia_ds;\nunsigned short sub_112c(void) { return 13; }\n", DsStateUse.UNUSED),
    ],
)
def test_ds_state_use_counts_expressions_not_declarations(source: str, use: DsStateUse) -> None:
    """A declaration alone addresses no storage; an expression use does."""
    assert generated_code_ds_state_use(source) == (use, "")


def test_ds_state_use_refuses_an_unparsable_source_with_the_reason() -> None:
    """The parser's reason survives as the typed refusal detail."""
    use, detail = generated_code_ds_state_use("unsigned short sub_112c(void) { return ( }\n")

    assert use is DsStateUse.REFUSED
    assert "parser rejected" in detail


def test_guard_exit_code_never_equals_the_case_expectation() -> None:
    """A misplaced image must not be mistaken for the expected exit."""
    assert data_group_image_guard_exit_code(255) == DATA_GROUP_IMAGE_GUARD_EXIT_CODE
    assert data_group_image_guard_exit_code(DATA_GROUP_IMAGE_GUARD_EXIT_CODE) == (
        DATA_GROUP_IMAGE_GUARD_EXIT_CODE - 1
    )


@pytest.mark.parametrize("null_length", [0x42, 0x52])
def test_placement_compares_the_rebuilt_data_start_with_the_image_offset(null_length: int) -> None:
    """The same NULL segment size places the copy; a different one misplaces it."""
    placement = check_data_group_image_placement(_rebuilt_map(null_length), _image())

    if null_length == 0x42:
        assert placement.status is DataGroupImagePlacementStatus.PLACED
        assert placement.group_offset == 0x42
    else:
        assert placement.status is DataGroupImagePlacementStatus.MISPLACED
        assert placement.group_offset == 0x52
        assert "0x52" in placement.detail and "0x42" in placement.detail


def test_placement_refuses_a_map_without_rows_or_group() -> None:
    """An unverifiable rebuilt map is a refusal, never a placement."""
    for map_text in ("", " Origin   Group\n 0097:0   DGROUP\n"):
        assert check_data_group_image_placement(map_text, _image()).status is (
            DataGroupImagePlacementStatus.REFUSED_MAP_SEGMENTS
        )
    assert check_data_group_image_placement(_rebuilt_map(0x42).replace("DGROUP", "OTHER"), _image()).status is (
        DataGroupImagePlacementStatus.REFUSED_MAP_GROUP
    )


def _turbo_rebuilt_map(data_start: int) -> str:
    """Render a rebuilt Turbo Link map whose data begins at ``data_start``, the image object first."""
    return (
        "\n Start  Stop   Length Name               Class\n"
        "\n 00000H 0118FH 01190H _TEXT              CODE\n"
        f" {data_start:05X}H 01465H 002D6H _DATA              DATA\n"
        " 01470H 0147FH 00010H _BSS               BSS\n"
        "\nDetailed map of segments\n"
        "\n"
        " 0119:0000 002D0 C=DATA   S=_DATA          G=DGROUP  M=C:\\INERTIA.C ACBP=68\n"
        " 0119:02D0 000AA C=DATA   S=_DATA          G=DGROUP  M=C0.ASM     ACBP=68\n"
        " 0147:0000 0010 C=BSS    S=_BSS           G=DGROUP  M=C0.ASM     ACBP=48\n"
        " 0148:0000 0000 C=BSSEND S=_BSSEND        G=DGROUP  M=C0.ASM     ACBP=28\n"
        " 0149:0000 0080 C=STACK  S=_STACK         G=(none)  M=C0.ASM     ACBP=74\n"
    )


def test_placement_reads_a_turbo_link_rebuilt_map() -> None:
    """The rebuilt data start is compared with the base of the detailed group rows."""
    image = DataGroupImage(0, bytes(0x2D0), (), "0" * 64)

    placed = check_data_group_image_placement(_turbo_rebuilt_map(0x1190), image)

    assert placed.status is DataGroupImagePlacementStatus.PLACED
    assert placed.group_offset == 0
    misplaced = check_data_group_image_placement(_turbo_rebuilt_map(0x11A0), image)
    assert misplaced.status is DataGroupImagePlacementStatus.MISPLACED
    assert misplaced.group_offset == 0x10
    assert check_data_group_image_placement(_turbo_rebuilt_map(0x1190).replace("G=DGROUP", "G=(none)"), image).status is (
        DataGroupImagePlacementStatus.REFUSED_MAP_GROUP
    )


@pytest.mark.parametrize("premise", [None, {"memory": [{"address": 100, "data": "27010500"}]}])
def test_entry_wrappers_guard_the_image_after_the_segment_state(premise: dict | None) -> None:
    """Both appended wrappers refuse a misplaced image with the reserved exit code."""
    source = "int sub_1234(int argument) { return argument; }\n" if premise else (
        "unsigned short sub_1234(void) { return 255; }\n"
    )

    guarded = bind_msc6_fixture_entrypoint(
        source, main_address=0x1234, entry_premise=premise, expected_exit_code=7,
        data_group_guard_exit_code=DATA_GROUP_IMAGE_GUARD_EXIT_CODE,
    )
    plain = bind_msc6_fixture_entrypoint(source, main_address=0x1234, entry_premise=premise, expected_exit_code=7)

    assert guarded.status is EntryBindingStatus.BOUND
    assert f"inertia_init_segments(); if ({DATA_GROUP_IMAGE_MISPLACED_SYMBOL}) return 167;" in guarded.source
    assert DATA_GROUP_IMAGE_MISPLACED_SYMBOL not in plain.source


def test_existing_main_keeps_no_wrapper_and_no_guard() -> None:
    """A generated main is kept byte for byte, so the harness must refuse it separately."""
    guarded = bind_msc6_fixture_entrypoint(
        _DS_READER.replace("sub_112c", "main"), main_address=0x112C, data_group_guard_exit_code=167,
    )

    assert guarded.status is EntryBindingStatus.EXISTING
    assert guarded.kind is EntryBindingKind.EXISTING_MAIN
    assert guarded.source == _DS_READER.replace("sub_112c", "main")


def test_bind_recovers_the_image_for_generated_ds_reads(tmp_path: Path) -> None:
    """Generated DS reads bind the original data group and reserve a guard exit code."""
    exe_path = tmp_path / "STORE.EXE"
    exe_path.write_bytes(_mz(_ORIGINAL_IMAGE))
    (tmp_path / "STORE.MAP").write_text(_ORIGINAL_MAP)
    options = _options(tmp_path, exe_path)
    profile: dict[str, object] = {}

    record, image, guard_exit_code, refusal = build._bind_data_group_image(options, _DS_READER, profile)

    assert refusal is None
    assert image is not None and image.initial_bytes == _USER_DATA + _CRT_DATA
    assert guard_exit_code == DATA_GROUP_IMAGE_GUARD_EXIT_CODE
    assert record["status"] == DataGroupImageBindingStatus.EMITTED.value
    assert record["ds_state"] == DsStateUse.USED.value
    assert profile["data_group_image"] is record


@pytest.mark.parametrize(
    ("source", "status"),
    [
        ("unsigned short sub_112c(void) { return 13; }\n", DataGroupImageBindingStatus.UNUSED),
        ("unsigned short sub_112c(void) { return ( }\n", DataGroupImageBindingStatus.REFUSED_SOURCE),
    ],
)
def test_bind_leaves_programs_without_ds_reads_alone(
    tmp_path: Path, source: str, status: DataGroupImageBindingStatus,
) -> None:
    """No DS read or an unparsable source binds no image and refuses nothing."""
    options = _options(tmp_path, tmp_path / "absent.EXE")

    record, image, guard_exit_code, refusal = build._bind_data_group_image(options, source, {})

    assert (image, guard_exit_code, refusal) == (None, None, None)
    assert record["status"] == status.value


def test_bind_refuses_when_the_original_data_group_is_unavailable(tmp_path: Path) -> None:
    """A missing original map is a typed refusal that must stop the run."""
    options = _options(tmp_path, tmp_path / "STORE.EXE")

    record, image, guard_exit_code, refusal = build._bind_data_group_image(options, _DS_READER, {})

    assert (image, guard_exit_code) == (None, None)
    assert record["status"] == DataGroupImageBindingStatus.REFUSED_IMAGE.value
    assert "refused_map_segments" in str(record["detail"])
    assert refusal is not None


def _fake_rebuild(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, source: str, rebuilt_map: str, exit_code: int | None,
) -> tuple[bool, int | None, dict[str, object], str | None]:
    """Run the rebuild flow with a recorded link and run, and return its outcome."""
    exe_path = tmp_path / "STORE.EXE"
    exe_path.write_bytes(_mz(_ORIGINAL_IMAGE))
    (tmp_path / "STORE.MAP").write_text(_ORIGINAL_MAP)
    generated = tmp_path / "generated.c"
    generated.write_text(source)
    options = _options(tmp_path, exe_path)
    profile: dict[str, object] = {}
    seen_wrapper: list[str] = []

    def fake_compile_and_link(_source_path: Path, out_dir: Path, **kwargs: object) -> tuple[bool, str, str, str, str]:
        (out_dir / str(kwargs["exe_name"])).write_bytes(b"MZ")
        (out_dir / str(kwargs["map_name"])).write_text(rebuilt_map)
        image = cast("DataGroupImage | None", kwargs["data_group_image"])
        (out_dir / "INERTIA.C").write_text(
            msc6_runtime_support_source(dos_segment_state=True, data_group_image=image)
        )
        seen_wrapper.append((out_dir / str(kwargs["obj_name"])).with_suffix(".C").read_text())
        return True, "", "", "", ""

    monkeypatch.setattr(build, "_lookup_sidecar_code_labels", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(build, "_program_scope_record", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(build, "_compile_and_link", fake_compile_and_link)
    monkeypatch.setattr(build, "_run_example", lambda *_args, **_kwargs: (True, exit_code, "", ""))
    result = build._rebuild_and_run(options, generated, profile, main_address=0x112C)
    record = profile["data_group_image"]
    assert isinstance(record, dict)
    return result[0], result[5], record, seen_wrapper[0] if seen_wrapper else None


@pytest.mark.parametrize(
    ("null_length", "exit_code", "status", "recompiled"),
    [
        (0x42, 255, DataGroupImageBindingStatus.PLACED, True),
        (0x52, None, DataGroupImageBindingStatus.MISPLACED_LINK, False),
        (0x42, DATA_GROUP_IMAGE_GUARD_EXIT_CODE, DataGroupImageBindingStatus.MISPLACED_RUNTIME, False),
    ],
    ids=["placed", "misplaced-link", "misplaced-runtime"],
)
def test_rebuild_runs_only_a_placed_image(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, null_length: int, exit_code: int | None,
    status: DataGroupImageBindingStatus, recompiled: bool,
) -> None:
    """A misplaced copy fails the rebuild; only a placed one reaches the comparison."""
    recompiled_ok, run_exit, record, wrapper = _fake_rebuild(
        monkeypatch, tmp_path, source=_DS_READER, rebuilt_map=_rebuilt_map(null_length), exit_code=exit_code,
    )

    assert recompiled_ok is recompiled
    assert record["status"] == status.value
    expected_offset = 0x42 if null_length == 0x42 else 0x52
    assert record["link_group_offset"] == expected_offset
    assert run_exit == exit_code
    assert wrapper is not None and "if (inertia_dgroup_image_misplaced) return 167;" in wrapper


def test_rebuild_refuses_ds_reads_behind_a_generated_main(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A generated main never initializes the runtime DS state, so the run is refused."""
    recompiled_ok, run_exit, record, wrapper = _fake_rebuild(
        monkeypatch, tmp_path, source=_DS_READER.replace("sub_112c", "main"),
        rebuilt_map=_rebuilt_map(0x42), exit_code=255,
    )

    assert recompiled_ok is False
    assert run_exit is None
    assert record["status"] == DataGroupImageBindingStatus.REFUSED_SEGMENT_STATE_UNINITIALIZED.value
    assert wrapper is not None and "inertia_init_segments" not in wrapper
