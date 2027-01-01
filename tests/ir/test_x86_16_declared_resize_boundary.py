"""Controls for the declared INT21/AH=4A tail-resize census boundary.

Fixture: one genuine MZ whose entry surface runs ``mov ax/es/bx`` setup,
``mov ah,0x4a; int 21h`` then a direct near call — the generic CD21-shaped
boundary the census may cross only under an explicitly declared,
environment-bound resize relation projected through the shared canonical
owner. Every negative keeps refusal typed; positives retain the consumed
relation on the domain with the modeled MCB write evidence. The version
relation controls prove the shared digest and census paths stay intact.
"""

import io
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import cast

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_function_boundary import (
    exact_function_range_boundary_8616,
)
from inertia.frontend.x86_16.mz_static_boot import (
    mz_static_boot_8616,
    recompute_mz_static_boot_8616,
)
from inertia.ir.function_ir_registry import (
    publish_function_ir_artifact_8616,
)
from inertia.ir.ir_boundary_cfg import (
    prove_ir_boundary_coverage_8616,
)
from inertia.ir.real16_declared_interrupt8616 import (
    VERSION_PRESERVED_LANES_8616,
    DeclaredInterruptRefusal8616,
    DeclaredInterruptService8616,
    DeclaredResizeConsumption8616,
    DeclaredServiceConsumption8616,
)
from inertia.ir.real16_invocation_domain import (
    Real16InvocationAssumption8616,
    Real16InvocationDomain8616,
    Real16InvocationFailure8616,
    prove_real16_invocation_domain_8616,
    real16_invocation_discharges_8616,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from tools.dosunit.runtime.real16_declared_invocation8616 import (
    declared_int21_resize_service_8616,
    declared_int21_version_service_8616,
)
from tools.dosunit.runtime.real16_program_boot import (
    ProgramBoot,
    ProgramEnvironment,
    program_from_mz_bytes,
)
from tools.dosunit.runtime.real16_program_memory import InitialMemoryRegion
from tools.dosunit.runtime.real16_program_resize import (
    TailResizePolicy,
)
from tools.dosunit.runtime.real16_program_vectors import VectorPolicy, vector_bytes
from tools.dosunit.runtime.real16_program_version import VersionPolicy
from tools.dosunit.runtime.real16_replay_model import LinearRange, SegOffset

# The declared native profile fixes the loader PSP at 0x100; the module
# loads one paragraph-aligned image above it and the declared tail
# allocation reaches the conventional-memory ceiling (0xA000 paragraphs).
PSP_SEGMENT = 0x100
LOAD_SEGMENT = PSP_SEGMENT + 0x10
MODULE_BASE = LOAD_SEGMENT << 4  # 0x1100
MCB_LINEAR = (PSP_SEGMENT - 1) << 4  # 0x0FF0
MAXIMUM_PARAGRAPHS = 0xA000 - PSP_SEGMENT  # 0x9F00
DOS_ENTRY = SegOffset(0xF000, 0xF100)
NATIVE_SIGNATURE = b"\xb2KV1KPR0G"


def _mcb(size: int = MAXIMUM_PARAGRAPHS, marker: bytes = b"Z") -> bytes:
    """One declared native first/final MCB paragraph."""
    return (
        marker
        + (0x192).to_bytes(2, "little")
        + size.to_bytes(2, "little")
        + b"\0\0"
        + NATIVE_SIGNATURE
    )


def _ivt_bytes() -> bytes:
    """One fully declared 1024-byte IVT with slot 0x21 bound to DOS_ENTRY."""
    table = bytearray(0x400)
    table[0x84:0x88] = vector_bytes(DOS_ENTRY)
    return bytes(table)


_UNSET: object = object()


def _environment(
    *,
    resize: object = _UNSET,
    version: object = _UNSET,
    vector: object = _UNSET,
    ivt: bytes | None = None,
) -> ProgramEnvironment:
    return ProgramEnvironment(
        psp_segment=PSP_SEGMENT,
        allocation=bytes(MAXIMUM_PARAGRAPHS * 16),
        registers=tuple(
            (name, 0)
            for name in (
                "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
                "esp", "eflags",
            )
        ),
        fs=0,
        gs=0,
        version_policy=(
            VersionPolicy(major=5, minor=0, oem=0, serial=0)
            if version is _UNSET
            else cast(VersionPolicy | None, version)
        ),
        resize_policy=(
            TailResizePolicy(PSP_SEGMENT, _mcb())
            if resize is _UNSET
            else cast(TailResizePolicy | None, resize)
        ),
        vector_policy=(
            VectorPolicy(DOS_ENTRY)
            if vector is _UNSET
            else cast(VectorPolicy | None, vector)
        ),
        extra_memory=(
            InitialMemoryRegion(SegOffset(0, 0), _ivt_bytes() if ivt is None else ivt),
        ),
    )


def _mz(image: bytes, *, ss_field: int = 0x20, sp: int = 0x100) -> bytes:
    header_size = 2 * 16
    exe_size = header_size + len(image)
    header = bytearray(header_size)
    header[0:2] = b"MZ"
    header[0x02:0x04] = (exe_size % 512).to_bytes(2, "little")
    header[0x04:0x06] = ((exe_size + 511) // 512).to_bytes(2, "little")
    header[0x06:0x08] = (1).to_bytes(2, "little")
    header[0x08:0x0A] = (2).to_bytes(2, "little")
    header[0x0A:0x0C] = (0x10).to_bytes(2, "little")
    # The declared arena reaches the conventional ceiling, so the loader
    # grant bound (maxalloc) must admit the whole tail allocation.
    header[0x0C:0x0E] = (0xFFFF).to_bytes(2, "little")
    header[0x0E:0x10] = (ss_field).to_bytes(2, "little")  # ss = load+ss_field
    header[0x10:0x12] = (sp).to_bytes(2, "little")  # sp
    header[0x14:0x16] = (0).to_bytes(2, "little")  # ip
    header[0x16:0x18] = (0).to_bytes(2, "little")  # cs
    header[0x18:0x1A] = (0x1C).to_bytes(2, "little")
    header[0x1C:0x1E] = (0x20).to_bytes(2, "little")
    header[0x1E:0x20] = (0).to_bytes(2, "little")
    return bytes(header) + image


# mov ax,0x100 ; mov es,ax ; mov ax,0x4A00 ; mov bx,0x40 ; int 21h ;
# call +1 -> +17 ; ret ; callee ret
CALLER_RESIZE = bytes.fromhex("b80001 8ec0 b8004a bb4000 cd21 e80100 c3")
RESIZE_INT_ADDR = MODULE_BASE + 11
RESIZE_CALL_ADDR = MODULE_BASE + 13
CALLEE_CODE = bytes.fromhex("c3")


def _image(caller: bytes) -> bytes:
    image = caller + CALLEE_CODE
    return image + bytes(0x22 - len(image))


def _boot(
    caller: bytes = CALLER_RESIZE, env: ProgramEnvironment | None = None
) -> ProgramBoot:
    ranges = (
        LinearRange(MODULE_BASE, len(caller)),
        LinearRange(MODULE_BASE + len(caller), len(CALLEE_CODE)),
    )
    return program_from_mz_bytes(
        _mz(_image(caller)), _environment() if env is None else env,
        code_ranges=ranges,
    )


def _recompute(boot: object) -> object:
    typed = cast(ProgramBoot, boot)
    return program_from_mz_bytes(
        typed.source, typed.environment, code_ranges=typed.image.code_ranges
    )


def _world(boot: ProgramBoot, caller_len: int) -> tuple:
    """Build the project + registered caller artifact + coverage."""
    project = angr.Project(
        io.BytesIO(boot.image.chunks[0][1]),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": MODULE_BASE,
            "entry_point": MODULE_BASE,
        },
        auto_load_libs=False,
    )
    boundary = exact_function_range_boundary_8616(
        project, MODULE_BASE, MODULE_BASE + caller_len
    )
    assert boundary is not None
    raw = build_x86_16_ir_function_artifact(project, boundary)
    publish_function_ir_artifact_8616(project, raw)
    coverage = prove_ir_boundary_coverage_8616(project, boundary, raw)
    assert coverage.complete
    return project, raw, coverage


def _resize_premise(
    project: object,
    coverage: object,
    call_addr: int,
    boot: object,
    services: tuple = (),
) -> Real16InvocationDomain8616:
    return prove_real16_invocation_domain_8616(
        project,
        coverage,
        call_addr,
        boot=boot,
        boot_recompute=_recompute,
        declared_services=services,
    )


def _resize_relation(env: ProgramEnvironment, callsite: int) -> DeclaredInterruptService8616:
    relation = declared_int21_resize_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=callsite
    )
    assert isinstance(relation, DeclaredInterruptService8616)
    return relation


def test_declared_int21_resize_crosses_boundary_and_stays_visible() -> None:
    """Declared env + authenticated relation crosses AH=4A and replays."""
    env = _environment()
    boot = _boot(env=env)
    project, raw, coverage = _world(boot, len(CALLER_RESIZE))
    relation = _resize_relation(env, RESIZE_INT_ADDR)
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot, (relation,))
    assert premise.complete
    assert Real16InvocationAssumption8616.DECLARED_INTERRUPT_SERVICE in (
        premise.assumptions
    )
    assert len(premise.service_consumptions) == 1
    consumption = premise.service_consumptions[0]
    assert type(consumption) is DeclaredResizeConsumption8616
    assert consumption.callsite_addr == RESIZE_INT_ADDR
    assert consumption.vector == 0x21
    assert consumption.function == 0x4A
    assert consumption.request_ax == 0x4A00
    assert consumption.answer_ax == 0x4A00
    assert consumption.answer_bx == 0x40
    assert consumption.carry is False
    assert consumption.metadata_linear == MCB_LINEAR
    assert consumption.metadata_before == _mcb()
    assert consumption.metadata_after == _mcb(size=0x40)
    assert consumption.frame_bytes == 6
    call_block = next(b for b in raw.blocks if b.addr == MODULE_BASE)
    assert real16_invocation_discharges_8616(
        premise, project=project, block=call_block,
        callsite_addr=RESIZE_CALL_ADDR, target_addr=MODULE_BASE + 17,
    )
    serialized = premise.to_dict()
    assert serialized["service_consumptions"][0]["kind"] == "resize"
    assert serialized["service_consumptions"][0]["metadata_after_hex"] == _mcb(size=0x40).hex()


def test_resize_admits_any_proven_al() -> None:
    """AH=4A declares no AL selector — a proven nonzero AL still crosses."""
    caller = bytes.fromhex("b80001 8ec0 b8ff4a bb4000 cd21 e80100 c3")
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    relation = _resize_relation(env, MODULE_BASE + 11)
    premise = _resize_premise(
        project, coverage, MODULE_BASE + 13, boot, (relation,)
    )
    assert premise.complete
    consumption = premise.service_consumptions[0]
    assert type(consumption) is DeclaredResizeConsumption8616
    assert consumption.request_ax == 0x4AFF


def test_resize_adapter_refuses_missing_policy() -> None:
    """An environment without a resize policy is incomplete, never default."""
    env = _environment(resize=None)
    verdict = declared_int21_resize_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=RESIZE_INT_ADDR
    )
    assert verdict is DeclaredInterruptRefusal8616.ENVIRONMENT_INCOMPLETE


def test_resize_env_without_policy_refuses_consumption() -> None:
    """A relation minted under a resize env cannot bind a policy-free boot."""
    minted_env = _environment()
    bare_env = _environment(resize=None)
    boot = _boot(env=bare_env)
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    relation = _resize_relation(minted_env, RESIZE_INT_ADDR)
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot, (relation,))
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


def test_resize_env_without_relation_refuses() -> None:
    """A declared resize environment alone is not service evidence."""
    boot = _boot()
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot)
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN


def test_resize_relation_altered_metadata_refuses() -> None:
    """A forged declared MCB surface fails the re-derived expectation."""
    env = _environment()
    boot = _boot(env=env)
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    relation = _resize_relation(env, RESIZE_INT_ADDR)
    assert relation.resize is not None
    forged = replace(
        relation,
        resize=replace(relation.resize, metadata=_mcb(size=0x40)),
    )
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot, (forged,))
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


def test_resize_relation_altered_effect_fields_refuse() -> None:
    """Forged preserved-lane or capacity fields cannot keep authority."""
    env = _environment()
    boot = _boot(env=env)
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    relation = _resize_relation(env, RESIZE_INT_ADDR)
    assert relation.resize is not None
    forged_lanes = replace(relation, preserved=VERSION_PRESERVED_LANES_8616)
    premise = _resize_premise(
        project, coverage, RESIZE_CALL_ADDR, boot, (forged_lanes,)
    )
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN
    forged_capacity = replace(
        relation, resize=replace(relation.resize, maximum=0x100)
    )
    premise = _resize_premise(
        project, coverage, RESIZE_CALL_ADDR, boot, (forged_capacity,)
    )
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


def test_resize_adapter_refuses_changed_ivt_bytes() -> None:
    """Declared IVT bytes that differ from dos_entry refuse at the adapter."""
    bad_ivt = bytearray(_ivt_bytes())
    bad_ivt[0x84] ^= 0xFF
    env = _environment(ivt=bytes(bad_ivt))
    verdict = declared_int21_resize_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=RESIZE_INT_ADDR
    )
    assert verdict is DeclaredInterruptRefusal8616.IVT_MISMATCH


def test_resize_relation_for_foreign_callsite_refuses() -> None:
    """A relation bound to a different callsite cannot cross this one."""
    env = _environment()
    boot = _boot(env=env)
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    foreign = declared_int21_resize_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=RESIZE_INT_ADDR + 0x10
    )
    assert isinstance(foreign, DeclaredInterruptService8616)
    premise = _resize_premise(
        project, coverage, RESIZE_CALL_ADDR, boot, (foreign,)
    )
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN


def test_resize_frame_aliasing_metadata_refuses() -> None:
    """An INT frame landing on the declared MCB revokes the crossing."""
    # mov ax,0x100 ; mov es,ax ; mov ax,0xFF ; mov ss,ax ; mov sp,0x10 puts
    # the 6-byte frame at 0x0FFA..0x1000 — directly on MCB bytes 10..16.
    caller = bytes.fromhex(
        "b80001 8ec0 b8ff00 8ed0 bc1000 b8004a bb4000 cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    int_addr = MODULE_BASE + 19
    call_addr = MODULE_BASE + 21
    relation = _resize_relation(env, int_addr)
    premise = _resize_premise(project, coverage, call_addr, boot, (relation,))
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


def test_resize_other_block_refuses() -> None:
    """Proven ES naming a different block is a typed refusal, not a result."""
    caller = bytes.fromhex("b80002 8ec0 b8004a bb4000 cd21 e80100 c3")
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    relation = _resize_relation(env, MODULE_BASE + 11)
    premise = _resize_premise(
        project, coverage, MODULE_BASE + 13, boot, (relation,)
    )
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


def test_resize_chain_marker_refuses() -> None:
    """A proven 'M' write to the MCB makes the chain undeclared — refuse."""
    # mov ax,0xFF ; mov ds,ax ; mov byte[ds:0],0x4D ; then resize block.
    caller = bytes.fromhex(
        "b8ff00 8ed8 c6060000 4d"
        " b80001 8ec0 b8004a bb4000 cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    int_addr = MODULE_BASE + 21
    call_addr = MODULE_BASE + 23
    relation = _resize_relation(env, int_addr)
    premise = _resize_premise(project, coverage, call_addr, boot, (relation,))
    assert not premise.complete
    assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN


@pytest.mark.parametrize("undeclared", [False, True])
def test_resize_unknown_predecessor_store_refuses(undeclared: bool) -> None:
    """An unproven-byte store into the MCB leaves metadata incomplete."""
    # DS:0100 lies in declared allocation. FS:0500 is genuinely undeclared.
    # mov ax,0xFF ; mov ds,ax ; load AL ;
    # mov [0x0000],al ; then the resize block.
    caller = bytes.fromhex(
        "b8ff00 8ed8 " + ("64a00005" if undeclared else "a00001") + " 88060000"
        " b80001 8ec0 b8004a bb4000 cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    int_addr = MODULE_BASE + 23 + int(undeclared)
    call_addr = MODULE_BASE + 25 + int(undeclared)
    relation = _resize_relation(env, int_addr)
    premise = _resize_premise(project, coverage, call_addr, boot, (relation,))
    if undeclared:
        assert not premise.complete
        assert premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN
    else:
        assert premise.complete
        assert len(premise.service_consumptions) == 1
        assert premise.service_consumptions[0].carry is True


def test_resize_predecessor_store_changes_current_metadata() -> None:
    """A proven size-field store is the current MCB the crossing reads."""
    # mov ax,0xFF ; mov ds,ax ; mov word[ds:3],0x30 ; then resize to 0x40.
    caller = bytes.fromhex(
        "b8ff00 8ed8 c7060300 3000"
        " b80001 8ec0 b8004a bb4000 cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    int_addr = MODULE_BASE + 22
    call_addr = MODULE_BASE + 24
    relation = _resize_relation(env, int_addr)
    premise = _resize_premise(project, coverage, call_addr, boot, (relation,))
    assert premise.complete
    consumption = premise.service_consumptions[0]
    assert type(consumption) is DeclaredResizeConsumption8616
    assert consumption.metadata_before == _mcb(size=0x30)
    assert consumption.metadata_after == _mcb(size=0x40)


def test_repeated_resize_consumes_latest_metadata() -> None:
    """A second AH=4A reads the first response's metadata, not initial."""
    # resize to 0x40 ; mov bx,0x20 ; re-prove ax ; resize again ; call ; ret.
    caller = bytes.fromhex(
        "b80001 8ec0 bb4000 b8004a cd21"
        " bb2000 b8004a cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    site1 = MODULE_BASE + 11
    site2 = MODULE_BASE + 19
    call_addr = MODULE_BASE + 21
    relations = (
        _resize_relation(env, site1),
        _resize_relation(env, site2),
    )
    premise = _resize_premise(project, coverage, call_addr, boot, relations)
    assert premise.complete
    assert len(premise.service_consumptions) == 2
    first, second = premise.service_consumptions
    assert type(first) is DeclaredResizeConsumption8616
    assert type(second) is DeclaredResizeConsumption8616
    assert first.metadata_before == _mcb()
    assert first.metadata_after == _mcb(size=0x40)
    # The second crossing reads the first response's MCB bytes.
    assert second.metadata_before == first.metadata_after
    assert second.metadata_after == _mcb(size=0x20)
    assert second.answer_bx == 0x20


def test_mixed_version_and_resize_relations_cross() -> None:
    """Both declared kinds coexist under one environment digest."""
    # mov ax,0x3000 ; int 21h ; then the resize block.
    caller = bytes.fromhex(
        "b80030 cd21 b80001 8ec0 b8004a bb4000 cd21 e80100 c3"
    )
    env = _environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    version_site = MODULE_BASE + 3
    resize_site = MODULE_BASE + 16
    call_addr = MODULE_BASE + 18
    version_relation = declared_int21_version_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=version_site
    )
    assert isinstance(version_relation, DeclaredInterruptService8616)
    relations = (version_relation, _resize_relation(env, resize_site))
    premise = _resize_premise(project, coverage, call_addr, boot, relations)
    assert premise.complete
    assert len(premise.service_consumptions) == 2
    first, second = premise.service_consumptions
    assert type(first) is DeclaredServiceConsumption8616
    assert first.function == 0x30
    assert type(second) is DeclaredResizeConsumption8616
    assert second.function == 0x4A


def test_version_relation_still_consumes_under_shared_digest() -> None:
    """A version-only environment keeps the version control intact."""
    caller = bytes.fromhex("b80030 cd21 e80100 c3")
    env = _environment(resize=None)
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    int_addr = MODULE_BASE + 3
    call_addr = MODULE_BASE + 5
    relation = declared_int21_version_service_8616(
        env, caller_addr=MODULE_BASE, callsite_addr=int_addr
    )
    assert isinstance(relation, DeclaredInterruptService8616)
    premise = _resize_premise(project, coverage, call_addr, boot, (relation,))
    assert premise.complete
    consumption = premise.service_consumptions[0]
    assert type(consumption) is DeclaredServiceConsumption8616
    assert consumption.function == 0x30
    assert consumption.answer_ax == 0x0005
    serialized = premise.to_dict()
    assert serialized["service_consumptions"][0]["kind"] == "version"


def test_static_mz_resize_still_refuses() -> None:
    """The naked static MZ (no declared environment) keeps the refusal."""
    boot = mz_static_boot_8616(_mz(_image(CALLER_RESIZE)), LOAD_SEGMENT)
    env = _environment()
    project, _, coverage = _world(_boot(env=env), len(CALLER_RESIZE))
    premise = prove_real16_invocation_domain_8616(
        project,
        coverage,
        RESIZE_CALL_ADDR,
        boot=boot,
        boot_recompute=recompute_mz_static_boot_8616,
    )
    assert not premise.complete
    # Proven AX reaches relation binding; an absent relation is the same
    # typed boundary verdict the declared-env no-relation control keeps.
    assert premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN


def test_shared_resize_contract_imports_lightweight(tmp_path: Path) -> None:
    """The shared resize owner and dosunit module import without angr/X86_16."""
    code = (
        "import sys;"
        "import tools.dosunit.runtime.real16_program_resize as resize;"
        "import inertia.frontend.real16_resize_response8616 as shared;"
        "assert resize.resize_response_8616 is shared.resize_response_8616;"
        "assert 'angr' not in sys.modules;"
        "assert not any("
        "m == 'inertia.frontend.x86_16.public_api' or m.startswith('inertia.frontend.x86_16.public_api.')"
        " for m in sys.modules);"
        "mcb = (b'Z' + (0x192).to_bytes(2, 'little')"
        " + (0x9F00).to_bytes(2, 'little') + b'\\0\\0' + b'\\xb2KV1KPR0G');"
        "policy = resize.TailResizePolicy(0x100, mcb);"
        "result = resize.program_resize_call("
        "policy, segment=0x100, paragraphs=0x40, ax=0x4A00, metadata=mcb);"
        "assert not isinstance(result, resize.ResizeRefused);"
        "assert (result.ax, result.bx, result.carry) == (0x4A00, 0x40, False);"
        "assert result.metadata[3:5] == (0x40).to_bytes(2, 'little')"
    )
    pkgroot = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        (str(pkgroot), str(pkgroot / "angr_platforms"))
    )
    env["PYTHON_JIT"] = "1"
    subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )


def _split_tail_environment() -> ProgramEnvironment:
    """Construct the fresh signed allocator state of the pinned launcher."""
    from inertia.frontend.real16_kvikdos_resize import KvikdosSplitTailPolicy

    head = bytes.fromhex("5a0001009f0000b24b56314b50523047")
    return replace(_environment(), resize_policy=KvikdosSplitTailPolicy(0x100, head))


def test_split_tail_crosses_resize_and_retains_both_headers() -> None:
    """The prefix can use the native response only with its matching split-tail boot."""
    env = _split_tail_environment()
    boot = _boot(env=env)
    project, _, coverage = _world(boot, len(CALLER_RESIZE))
    relation = _resize_relation(env, RESIZE_INT_ADDR)
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot, (relation,))
    assert premise.complete
    receipt, = premise.service_consumptions
    assert receipt.split_request == (PSP_SEGMENT, 0x40)
    assert receipt.metadata_after[:5] == bytes.fromhex("4d00014000")
    assert receipt.split_writes == (
        (0x1400, bytes.fromhex("5a0000bf9e4000b24b56314b50523047")),
        (0xff0, b"M"), (0xff3, bytes.fromhex("4000")),
    )

@pytest.mark.parametrize(
    ("request_size", "failure"),
    [
        (0x9EFF, Real16InvocationFailure8616.DECLARED_SERVICE_HOST_TERMINATION),
        (0x10, Real16InvocationFailure8616.CODE_WRITE_VIOLATION),
    ],
)
def test_split_tail_refuses_without_committing_resize(
    request_size: int, failure: Real16InvocationFailure8616,
) -> None:
    """A host abort or free header inside live code cannot supply a guest return."""
    caller = CALLER_RESIZE[:9] + request_size.to_bytes(2, "little") + CALLER_RESIZE[11:]
    env = _split_tail_environment()
    boot = _boot(caller, env)
    project, _, coverage = _world(boot, len(caller))
    relation = _resize_relation(env, RESIZE_INT_ADDR)
    premise = _resize_premise(project, coverage, RESIZE_CALL_ADDR, boot, (relation,))
    assert premise.failure is failure
    assert not premise.service_consumptions


@pytest.mark.parametrize(("paragraphs", "jump", "carry"), [("4000", "72", False), ("ffff", "73", True)], ids=["success", "failure"])
def test_resize_carry_and_direction_survive_partial_flags(paragraphs, jump, carry) -> None:
    """The modeled resize answer excludes the opposite branch and preserves STD."""
    before = bytes.fromhex("b80001 8ec0 b8004a bb" + paragraphs + " fd 09db")
    # Unproved INT on the opposite branch would preclude the later CALL.
    after = bytes.fromhex(jump + "02 eb02 cd20 e80100 c3")
    code = before + bytes.fromhex("cd21") + after
    env = _environment()
    boot = _boot(code, env=env)
    project, _, coverage = _world(boot, len(code))
    service_ip = MODULE_BASE + len(before)
    branch_ip = service_ip + 2
    result = _resize_premise(project, coverage, MODULE_BASE + len(code) - 4, boot,
                             (_resize_relation(env, service_ip),))
    assert result.complete, result.failure
    assert (branch_ip, branch_ip + 4) in result.infeasible_edges
    assert result.service_consumptions[0].carry is carry
    assert result.callsite_direction is True


def test_immediate_rotate_in_resize_arithmetic_reaches_next_call():
    """An immediate RCR in paragraph rounding has no unresolved count operation."""
    code = bytes.fromhex("b8f8ff 050f00 50 d1d8 e80100 c3")
    boot = _boot(code)
    project, _, coverage = _world(boot, len(code))
    domain = _resize_premise(project, coverage, MODULE_BASE + 9, boot)
    assert domain.complete, domain.failure
    assert dict(domain.callsite_call_state)["sp"] == 0xfc


@pytest.mark.parametrize(("set_direction", "expected_di"), [(0xfc, 0x101), (0xfd, 0xff)])
def test_scasb_uses_the_proven_direction_with_partial_flags(set_direction, expected_di):
    """A known DF determines the index step even when the complete FLAGS word is unknown."""
    code = bytes([set_direction]) + bytes.fromhex("bf0001 ae e80100 c3")
    boot = _boot(code)
    project, _, coverage = _world(boot, len(code))
    domain = _resize_premise(project, coverage, MODULE_BASE + 5, boot)
    assert domain.complete, domain.failure
    assert dict(domain.callsite_call_state)["di"] == expected_di


def test_proven_branch_around_call_reports_unreachable() -> None:
    """A bypassed stack write cannot supply a refusal for a dead callsite."""
    code = bytes.fromhex("b80100 3d0100 7405 50 e80100 c3 c3")
    boot = _boot(code)
    project, _, coverage = _world(boot, len(code))
    domain = _resize_premise(project, coverage, MODULE_BASE + 9, boot)
    assert domain.failure is Real16InvocationFailure8616.CALLSITE_UNREACHABLE


def _counted_copy_point(count: int, destination: int = 0x300, *, preheader_opcode: int = 0xe3):
    """Build a DOS program copying NUL-terminated strings and recording their offsets."""
    setup = bytes.fromhex("fc bd0002 bf") + destination.to_bytes(2, "little") + bytes.fromhex("be9000 c7044100 c744020000 b9") + count.to_bytes(2, "little")
    body = bytes([preheader_opcode]) + bytes.fromhex("13 813c3b43 7405 897e00 45 45 ac aa 0ac0 75fa e2ed 894e00")
    caller = setup + body + bytes.fromhex("e80100 c3")
    image = caller + CALLEE_CODE
    source = bytearray(_mz(image + bytes(2)))
    source[0x1c:0x1e] = len(image).to_bytes(2, "little")
    ranges = (LinearRange(MODULE_BASE, len(caller)), LinearRange(MODULE_BASE + len(caller), 1))
    boot = program_from_mz_bytes(bytes(source), _environment(), code_ranges=ranges)
    project, _, coverage = _world(boot, len(caller))
    return _resize_premise(project, coverage, MODULE_BASE + len(setup) + len(body), boot)


@pytest.mark.parametrize(("count", "expected_bp", "expected_di"), [(0, 0x200, 0x300), (1, 0x202, 0x302), (2, 0x204, 0x303)])
def test_counted_string_copy_transports_each_proven_store(count: int, expected_bp: int, expected_di: int) -> None:
    """Known string terminators and LOOP counts determine the final pointer-table address."""
    point = _counted_copy_point(count)
    assert point.complete, point.failure
    state = dict(point.callsite_call_state)
    assert (state["bp"], state["di"], state["cx"]) == (expected_bp, expected_di, 0)
    memory = dict(point.callsite_memory.known)
    assert memory[state["ss"] * 16 + expected_bp] == 0
    if count:
        assert memory[state["es"] * 16 + 0x300] == ord("A")
        assert memory[state["es"] * 16 + 0x301] == 0


def test_counted_copy_into_fetched_code_refuses() -> None:
    """An exact itinerary still requires the native write guard on each store."""
    point = _counted_copy_point(1, destination=0x100)
    assert point.failure is Real16InvocationFailure8616.CODE_WRITE_VIOLATION


def test_counted_copy_beyond_visit_limit_keeps_ordinary_refusal() -> None:
    """A partial itinerary cannot publish its stores or assume that the loop exited."""
    point = _counted_copy_point(128)
    assert point.failure is Real16InvocationFailure8616.STORE_ADDRESS_UNPROVEN


def test_counted_copy_preserves_the_proven_preheader_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scalar prefix can prove JCXZ after the preliminary pass leaves both paths open."""
    from inertia.ir import real16_invocation_domain as domain

    original = domain.invocation_feasible_scope_8616

    def keep_both_edges(**kwargs):
        feasible = original(**kwargs)
        return replace(feasible, live_blocks=frozenset(kwargs["dangerous"]), infeasible_edges=(), proven_edges=0)

    monkeypatch.setattr(domain, "invocation_feasible_scope_8616", keep_both_edges)
    point = _counted_copy_point(1)
    assert point.complete, point.failure
    assert dict(point.callsite_call_state)["bp"] == 0x202


def test_counted_copy_keeps_unknown_bypass() -> None:
    """A preheader JZ on unknown flags keeps the bypass and its distinct BP at the join."""
    point = _counted_copy_point(1, preheader_opcode=0x74)
    assert point.failure is Real16InvocationFailure8616.STORE_ADDRESS_UNPROVEN


@pytest.mark.parametrize("successors", [[], [2]])
def test_counted_preflight_reports_budget_on_last_branch(monkeypatch: pytest.MonkeyPatch, successors: list[int]) -> None:
    """Both an uncertain branch and a proved exit must account the final transfer."""
    import time
    from types import SimpleNamespace

    from inertia.ir import real16_comparison_loop8616 as loops
    from inertia.ir import real16_invocation_domain as domain
    from inertia.ir.real16_path_memory8616 import PathMemory8616
    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

    ctx = SimpleNamespace(work_units=0, accounted_work_units=0, work_limit=10, deadline=time.monotonic() + 30)
    loop = loops.ComparisonLoop8616(frozenset({1}), 0, 1, frozenset({(1, 2)}), counted=True)
    seed = domain._PathState8616({}, PathMemory8616(), None)

    def last_branch(context, artifact, block, bits, effect, reads):
        context.work_units += 11
        return bits, successors

    monkeypatch.setattr(domain, "_bind_path_block_before_transfer_8616", lambda *args: None)
    monkeypatch.setattr(loops, "_branch_successors", last_branch)
    with segment_call_dependency_traversal_scope_8616(census_work_limit=100) as ledger:
        result = loops._counted_visits_8616(ctx, None, {1: None}, loop, seed, ())
        assert result is domain.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED
        assert ledger.census_work_units == 11


@pytest.mark.parametrize("known", [True, False])
def test_writable_self_edge_requires_a_proved_exit(known: bool) -> None:
    """STOSB with DEC/JNZ needs a concrete itinerary before any exit can be published."""
    setup = bytes.fromhex("fc bf0003 b041") + bytes.fromhex("b90300" if known else "8b0e0005")
    body = bytes.fromhex("aa 49 75fc")
    caller = setup + body + bytes.fromhex("e80100 c3")
    boot = _boot(caller, _environment())
    project, _, coverage = _world(boot, len(caller))
    point = _resize_premise(project, coverage, MODULE_BASE + len(setup) + len(body), boot)
    if not known:
        assert point.failure is Real16InvocationFailure8616.STORE_ADDRESS_UNPROVEN
        assert not point.complete
        return
    assert point.complete, point.failure
    state = dict(point.callsite_call_state)
    assert (state["cx"], state["di"]) == (0, 0x303)
    memory = dict(point.callsite_memory.known)
    assert bytes(memory[(state["es"] << 4) + offset] for offset in range(0x300, 0x303)) == b"AAA"


def test_counted_scalar_copy_proves_each_branch_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """The private itinerary already resolved the scalar visits before replaying stores."""
    from inertia.ir import real16_comparison_loop8616 as loops

    monkeypatch.setattr(loops, "_private_copy_walk_8616", lambda *_: None)
    evaluate = loops._branch_successors
    visits = []

    def record(context, artifact, block, bits, effect, reads=None):
        result = evaluate(context, artifact, block, bits, effect, reads)
        visits.append((block.addr, result[1]))
        return result

    preflight = loops._counted_visits_8616
    expected = []

    def trace(*args):
        itinerary = preflight(*args)
        assert isinstance(itinerary, tuple)
        expected.extend((visit.address, [visit.successor]) for visit in itinerary)
        return itinerary

    monkeypatch.setattr(loops, "_counted_visits_8616", trace)
    monkeypatch.setattr(loops, "_branch_successors", record)
    point = _counted_copy_point(2)
    assert point.complete, point.failure
    assert expected and [v for v in visits if v[0] in {a for a, _ in expected}] == expected


def test_counted_divergent_read_rechecks_the_remaining_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    """A changed input invalidates the suffix even when the first successor still agrees."""
    from inertia.ir import real16_comparison_loop8616 as loops

    monkeypatch.setattr(loops, "_private_copy_walk_8616", lambda *_: None)
    preflight = loops._counted_visits_8616
    evaluate = loops._branch_successors
    expected = []
    replayed = []

    def change_observation(*args):
        itinerary = preflight(*args)
        assert isinstance(itinerary, tuple)
        index = next(i for i, visit in enumerate(itinerary) if visit.reads)
        visit = itinerary[index]
        row, span, value = visit.reads[0]
        changed = (row, span, 0 if value is None else value ^ 1)
        expected.extend(step.address for step in itinerary[index:])
        return (*itinerary[:index], replace(visit, reads=(changed, *visit.reads[1:])), *itinerary[index + 1:])

    def record(context, artifact, block, bits, effect, reads=None):
        if reads is None:
            replayed.append(block.addr)
        return evaluate(context, artifact, block, bits, effect, reads)

    monkeypatch.setattr(loops, "_counted_visits_8616", change_observation)
    monkeypatch.setattr(loops, "_branch_successors", record)
    point = _counted_copy_point(2)
    assert point.complete, point.failure
    assert expected and [addr for addr in replayed if addr in expected] == expected


def test_counted_copy_uses_bound_scalar_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    """A writable copy can prove its own exit without evaluating the copy block twice."""
    from inertia.ir import real16_comparison_loop8616 as loops

    duplicate = []
    evaluate = loops._branch_successors

    def record(context, artifact, block, bits, effect, reads=None):
        if block.addr in block.successor_addrs and any(row.op == "STORE" for row in block.instrs):
            duplicate.append(block.addr)
        return evaluate(context, artifact, block, bits, effect, reads)

    monkeypatch.setattr(loops, "_branch_successors", record)
    point = _counted_copy_point(2)
    assert point.complete, point.failure
    assert dict(point.callsite_call_state)["di"] == 0x303
    assert not duplicate


def test_counted_private_copy_discards_incomplete_ledger(monkeypatch: pytest.MonkeyPatch) -> None:
    """Abandon after stores and compare the conventional walk with the fused result."""
    from inertia.ir import real16_comparison_loop8616 as loops

    direct = _counted_copy_point(2)
    private = loops._private_copy_walk_8616
    walk = loops._scalar_itinerary_8616
    staged = []

    def abandon(ctx, *args):
        before = ctx.checked_stores
        result = walk(ctx, *args)
        assert result is not None
        assert ctx.raw_facts == ctx.normalized_facts == ctx.classified_facts == ctx.materialized_facts
        staged.append(ctx.checked_stores - before)
        return None

    def verify_rollback(ctx, *args):
        def evidence():
            return (ctx.checked_stores, ctx.failures, ctx.first_failure_site, tuple(ctx.scratch_writes or ()),
                    *(frozenset(rows) for rows in (ctx.raw_facts, ctx.normalized_facts, ctx.classified_facts, ctx.materialized_facts)))

        before, work = evidence(), ctx.work_units
        result = private(ctx, *args)
        assert result is None and evidence() == before
        assert ctx.work_units > work
        return result

    monkeypatch.setattr(loops, "_private_copy_walk_8616", verify_rollback)
    monkeypatch.setattr(loops, "_scalar_itinerary_8616", abandon)
    fallback = _counted_copy_point(2)
    assert staged and min(staged) > 0
    assert direct.complete and fallback.complete
    assert direct.callsite_call_state == fallback.callsite_call_state
    assert direct.callsite_memory == fallback.callsite_memory


def test_counted_preheader_uses_the_completed_transfer(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bound JCXZ proof already owns the guard at the end of the ordinary transfer."""
    from inertia.ir import real16_comparison_loop8616 as loops

    replay = loops._predecessor_enters_8616
    calls = []

    def observe(ctx, artifact, block, entry, header):
        calls.append(block.addr)
        return replay(ctx, artifact, block, entry, header)

    monkeypatch.setattr(loops, "_predecessor_enters_8616", observe)
    point = _counted_copy_point(2)
    assert point.complete and dict(point.callsite_call_state)["bp"] == 0x204
    assert not calls


def test_counted_loop_defers_the_writable_fallback_scan() -> None:
    """Outer LOOP admission already visits the inner store when checking its members."""
    from types import SimpleNamespace

    from inertia.ir import real16_comparison_loop8616 as loops
    from inertia.ir.core import IRBlock, IRInstr

    ctx = SimpleNamespace(work_units=0, machine_bytes={1: b"\xaa", 2: b"\xe2\xfd"}, stop_block_addr=3)
    blocks = {
        0: IRBlock(0, (), successor_addrs=(1,)),
        1: IRBlock(1, (IRInstr("STORE", None, (), addr=1), IRInstr("CJMP", None, (), addr=1)), successor_addrs=(1, 2)),
        2: IRBlock(2, (IRInstr("CJMP", None, (), addr=2),), successor_addrs=(1, 3)),
        3: IRBlock(3, ()),
    }
    graph = loops._LoopGraph8616(ctx, blocks, blocks.keys(), ())
    loop = loops.counted_loop_8616(graph, 0, 3, ())
    assert loop is not None and loop.members == {1, 2}
    assert ctx.work_units == 3 + 4 + 2 * 5 + 4 + 3  # candidates, nodes, full passes, reverse edges, rows


def test_preheader_rejects_replaced_inputs_and_unresolved_choices() -> None:
    """Equality cannot authorize guard observations from a different transfer."""
    from inertia.ir import real16_invocation_domain as owner
    from inertia.ir.core import IRBlock
    from inertia.ir.real16_path_memory8616 import PathMemory8616

    block = IRBlock(1, (), successor_addrs=(2, 3))
    entry = owner._PathState8616({}, PathMemory8616())
    outgoing = owner._PathState8616({"cx": 1}, PathMemory8616())
    guard = owner._PreheaderGuard8616(block, entry, outgoing, 2)
    assert guard.enters(block, entry, outgoing, 2) is True
    assert guard.enters(block, entry, outgoing, 3) is False
    assert guard.enters(replace(block), entry, outgoing, 2) is None
    assert guard.enters(block, replace(entry), outgoing, 2) is None
    assert guard.enters(block, entry, replace(outgoing), 2) is None
    guard.successor = None
    assert guard.enters(block, entry, outgoing, 2) is None
