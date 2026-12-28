"""The linked original data-group image is read at its original DS offsets in DOS.

Layer: Tests.
Responsibility: native MS C 6 acceptance of the data-group image through the
real toolchain, with a deliberate mismatch control; the static contract tests
live in ``tools/compiler_toolchain/tests/test_msc6_data_group_image.py``.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

import tools.compiler_toolchain.build_msc6_examples as build
from inertia.lowering.c_runtime_header import render_c_runtime_header_8616
from tools.compiler_toolchain.msc6_data_group_image import (
    DATA_GROUP_IMAGE_GUARD_EXIT_CODE,
    DataGroupImage,
    DataGroupImagePlacementStatus,
    LinkerSegment,
    check_data_group_image_placement,
)
from tools.compiler_toolchain.msc6_entrypoint import EntryBindingStatus, bind_msc6_fixture_entrypoint

pytestmark = pytest.mark.compiler_toolchain


@pytest.mark.requires_kvm
@pytest.mark.skipif(
    not build.DEFAULT_KVIKDOS.is_file() or not build.DEFAULT_MSC6_ROOT.is_dir(),
    reason="external DOS runtime gate requires kvikdos and MS C 6",
)
@pytest.mark.parametrize(("counter", "expected"), [(3, 23), (4, 24)], ids=["placed", "mismatch-control"])
def test_rebuilt_program_reads_the_original_data_group_bytes_in_dos(
    tmp_path: Path, counter: int, expected: int,
) -> None:
    """A rebuilt program reads its DS offsets in the linked original image.

    The mismatch control changes one original byte and expects the sum to
    change with it: the comparison observes the image content itself.
    """
    data = bytearray(0x19E)
    data[0:2] = struct.pack("<H", counter)
    data[2:6] = bytes.fromhex("01020304")
    data[6:8] = struct.pack("<H", 10)
    image = DataGroupImage(0x42, bytes(data), (LinkerSegment(0x642, 0x7DF, "_DATA", "DATA"),), "0" * 64)
    source = tmp_path / "DSTORE.C"
    source.write_text(render_c_runtime_header_8616("msc-dos") + """
unsigned short sub_112c(void)
{
    unsigned short total = SEG_U16((uint32_t)inertia_ds, 66);
    unsigned short index;
    for (index = 0; index < 4; ++index)
        total = (unsigned short)(total + SEG_U8((uint32_t)inertia_ds, 0x44 + index));
    return (unsigned short)(total + SEG_U16((uint32_t)inertia_ds, 72));
}
""")
    entry = bind_msc6_fixture_entrypoint(
        source.read_text(encoding="utf-8"), main_address=0x112C,
        data_group_guard_exit_code=DATA_GROUP_IMAGE_GUARD_EXIT_CODE,
    )
    assert entry.status is EntryBindingStatus.BOUND
    source.write_text('#include "STDINT.H"\n#include "STDBOOL.H"\n' + entry.source, encoding="utf-8")

    built, *diagnostics = build._compile_and_link(
        source, tmp_path, kvikdos=build.DEFAULT_KVIKDOS, msc6_root=build.DEFAULT_MSC6_ROOT,
        obj_name="DSTORE.OBJ", exe_name="DSTORE.EXE", map_name="DSTORE.MAP",
        runtime_support=True, data_group_image=image,
    )
    assert built, "\n".join(diagnostics)
    placement = check_data_group_image_placement((tmp_path / "DSTORE.MAP").read_text(encoding="utf-8"), image)
    assert placement.status is DataGroupImagePlacementStatus.PLACED
    _run_ok, exit_code, stdout, stderr = build._run_example(
        tmp_path / "DSTORE.EXE", tmp_path, kvikdos=build.DEFAULT_KVIKDOS,
    )

    assert exit_code == expected, (exit_code, stdout, stderr)
