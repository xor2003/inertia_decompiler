"""Static DOS services bound to the exact original runner policy."""

import hashlib
import struct
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from inertia.frontend.real16_kvikdos_launch import KVIKDOS_RUNNER_SHA256
from inertia.ir.real16_declared_interrupt8616 import (
    DeclaredInterruptRefusal8616,
    DeclaredInterruptService8616,
    declared_environment_digest_8616,
    declared_memory_span_8616,
    service_relation_for_8616,
)
from tools.dosunit.runtime.real16_declared_invocation8616 import (
    declared_int21_resize_service_8616,
    declared_int21_version_service_8616,
)
from tools.dosunit.runtime.real16_kvikdos_launch import KvikdosLaunch
from tools.dosunit.runtime.real16_program_boot import ProgramEnvironment
from tools.dosunit.runtime.real16_program_memory import InitialMemoryRegion
from tools.dosunit.runtime.real16_replay_model import SegOffset


def _test_launch(tmp_path: Path, data: bytes) -> KvikdosLaunch:
    """Construct the runner command for the small serialized test module."""
    argv = ("kvikdos", f"--mount=c:{tmp_path}/", "--drive=c", "--cwd-dos=c:\\", "--prog=c:\\TEST.EXE", "c:\\TEST.EXE")
    return KvikdosLaunch(KVIKDOS_RUNNER_SHA256, hashlib.sha256(data).hexdigest(), argv, (None, 0, 0))


@pytest.fixture
def environment(tmp_path: Path) -> ProgramEnvironment:
    """Construct an ordinary full-grant image from serialized DOS bytes."""
    exe = tmp_path / "TEST.EXE"
    data = bytearray(128)
    struct.pack_into("<14H", data, 0, 0x5A4D, 128, 1, 0, 2, 8, 65535, 5, 32, 0, 3, 1, 28, 0)
    exe.write_bytes(data)
    launch = _test_launch(tmp_path, bytes(data))
    boot = launch.program_boot(exe)
    assert boot is not None
    return boot.environment


def _bind(environment: ProgramEnvironment, ah: int, al: int | None, *, relations: tuple[object, ...] = (),
          vector: int = 0x21, digest: str | None = None) -> object:
    return service_relation_for_8616(
        relations, caller_addr=0x1113, callsite_addr=0x1119, vector=vector, function=ah, selector=al,
        environment_sha256=digest or declared_environment_digest_8616(environment), environment=environment,
    )


@pytest.mark.parametrize(("ah", "al"), [(0x30, 0), (0x4A, 1)])
def test_static_service_has_canonical_effects(environment: ProgramEnvironment, ah: int, al: int) -> None:
    """Both static effects must agree exactly with independently minted relations."""
    mint = declared_int21_version_service_8616 if ah == 0x30 else declared_int21_resize_service_8616
    expected = mint(environment, caller_addr=0x1113, callsite_addr=0x1119)
    assert not isinstance(expected, DeclaredInterruptRefusal8616)
    assert _bind(environment, ah, al) == expected
    assert _bind(environment, ah, al, relations=(expected,)) == expected
    assert isinstance(_bind(environment, ah, al, relations=(expected, expected)), DeclaredInterruptRefusal8616)


def test_refuse_unbound_services(environment: ProgramEnvironment) -> None:
    """No inferred site may bypass selector, digest or explicit-relation checks."""
    plain = replace(environment, kvikdos_startup=None)
    assert declared_environment_digest_8616(plain) != declared_environment_digest_8616(environment)
    for result in (
        _bind(plain, 0x30, 0),
        _bind(plain, 0x4A, 1),
        _bind(environment, 0x30, 1),
        _bind(environment, 0x30, 0, vector=0x20),
        _bind(environment, 0x30, 0, digest="0" * 64),
        _bind(environment, 0x30, 0, relations=(None,)),
        _bind(environment, 0x44, 0),
        _bind(replace(environment, version_policy=None), 0x30, 0),
    ):
        assert isinstance(result, DeclaredInterruptRefusal8616)


def _repin_clock_test_environment(
    environment: ProgramEnvironment, regions: tuple[InitialMemoryRegion, ...],
) -> ProgramEnvironment:
    """Isolate service evidence checks from stale launch digest refusal."""
    policy = environment.kvikdos_startup
    assert policy is not None
    plain = replace(environment, kvikdos_startup=None, extra_memory=regions)
    digest = declared_environment_digest_8616(plain)
    assert digest is not None
    return replace(plain, kvikdos_startup=replace(policy, environment_sha256=digest))


def test_launch_initializes_only_the_clock_rollover_byte(environment: ProgramEnvironment) -> None:
    rollover = InitialMemoryRegion(SegOffset(0, 0x470), b"\0")
    assert rollover in environment.extra_memory
    assert declared_memory_span_8616(environment, 0x46C, 4) is None
    assert declared_memory_span_8616(environment, 0x1A * 4, 4) == bytes.fromhex("1a005400")


@pytest.mark.parametrize("al", [None, 0, 0xA5, 0xFF])
def test_pinned_launch_binds_bios_clock_without_a_selector(
    environment: ProgramEnvironment, al: int | None,
) -> None:
    relation = _bind(environment, 0, al, vector=0x1A)

    assert isinstance(relation, DeclaredInterruptService8616)
    assert (relation.vector, relation.function, relation.selector) == (0x1A, 0, None)
    assert (relation.ivt_entry_segment, relation.ivt_entry_offset) == (0x54, 0x1A)
    assert relation.ivt_slot_bytes == bytes.fromhex("1a005400")
    assert relation.answer_ax is None
    assert relation.answer_cx is None


@pytest.mark.parametrize("fault", ["missing_slot", "redirected_slot", "wrong_ah", "missing_rollover", "unpinned"])
def test_static_clock_requires_pinned_exact_ivt_and_rollover(
    environment: ProgramEnvironment, fault: str,
) -> None:
    if fault == "missing_slot":
        # The synthetic incomplete IVT cannot also claim vector service authority.
        environment = replace(environment, vector_policy=None)
    slot = 0x1A * 4
    regions = []
    for region in environment.extra_memory:
        if fault in ("missing_slot", "redirected_slot") and region.start == SegOffset(0, 0):
            prefix, suffix = region.data[:slot], region.data[slot + 4:]
            if fault == "missing_slot":
                regions.extend((replace(region, data=prefix), InitialMemoryRegion(SegOffset(0, slot + 4), suffix)))
            else:
                regions.append(replace(region, data=prefix + bytes.fromhex("1b005400") + suffix))
        elif fault != "missing_rollover" or region.start != SegOffset(0, 0x470):
            regions.append(region)
    if fault == "missing_slot":
        altered = replace(environment, extra_memory=tuple(regions))
        assert declared_memory_span_8616(altered, slot, 4) is None
        assert declared_environment_digest_8616(altered) is None
    else:
        altered = _repin_clock_test_environment(environment, tuple(regions))
    if fault == "unpinned":
        altered = replace(altered, kvikdos_startup=None)
    ah = 1 if fault == "wrong_ah" else 0

    assert isinstance(_bind(altered, ah, None, vector=0x1A), DeclaredInterruptRefusal8616)



def test_launch_policy_requires_exact_image(environment: ProgramEnvironment, tmp_path: Path) -> None:
    """A policy cannot be applied to different MZ bytes with the same header."""
    from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes

    original = (tmp_path / "TEST.EXE").read_bytes()
    boot = program_from_mz_bytes(original, environment)
    plain = program_from_mz_bytes(original, replace(environment, kvikdos_startup=None))
    assert plain.boot_sha256 != boot.boot_sha256
    with pytest.raises(ValueError, match="launch image mismatch"):
        program_from_mz_bytes(original[:-1] + b"X", environment)


def test_launch_receipt_binds_static_project(tmp_path: Path, environment: ProgramEnvironment) -> None:
    """Exercise CLI and worker reloads and reject mutable launch premises."""
    from inertia.cli.cli_arg_parser import parse_cli_arguments
    from inertia.cli.real16_declared_project import _DeclaredProjectMarker8616, build_declared_project_8616
    from tools.dosunit.catalog.real16_kvikdos_input import read_project_input, write_launch_receipt
    from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes

    binary = tmp_path / "TEST.EXE"
    data = binary.read_bytes()
    launch = _test_launch(tmp_path, data)
    boot = program_from_mz_bytes(data, environment)
    path = write_launch_receipt(tmp_path, launch, boot)
    receipt = read_project_input(path, binary, data, require_launch=True)
    assert receipt.boot == boot
    assert receipt.services == receipt.function_entries == ()
    for flag in ("--kvikdos-launch", "--real16-declared-input"):
        args = parse_cli_arguments([str(binary), flag, str(path)])
        assert args.base_addr == boot.image.load_segment
        assert args.entry_point == boot.entry.linear()
        assert args.real16_declared_input == path
    project = build_declared_project_8616(
        binary, path, force_blob=False, base_addr=boot.image.load_segment, entry_point=boot.entry.linear(),
    )
    request = cast(_DeclaredProjectMarker8616, project)._inertia_mz_static_invocation_request_8616
    assert request.declared_boot == boot
    assert request.declared_services == request.function_entries == ()
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="digest mismatch"):
        read_project_input(path, binary, data)
    changed = tmp_path / (hashlib.sha256(path.read_bytes()).hexdigest() + ".kvikdos-launch.json")
    path.rename(changed)
    with pytest.raises(ValueError, match="does not reproduce"):
        read_project_input(changed, binary, data)



@pytest.mark.parametrize("function", [0x35, 0x25])
def test_launch_vector_zero_requires_canonical_slot(environment: ProgramEnvironment, function: int) -> None:
    """Only the verified vector selection may use the live IVT transfer."""
    from tools.dosunit.runtime.real16_declared_invocation8616 import declared_int21_vector_service_8616

    expected = declared_int21_vector_service_8616(
        environment, caller_addr=0x1113, callsite_addr=0x1119, function=function,
    )
    assert not isinstance(expected, DeclaredInterruptRefusal8616)
    assert _bind(environment, function, 0) == expected
    assert isinstance(_bind(environment, function, 0x21), DeclaredInterruptRefusal8616)
    assert isinstance(_bind(replace(environment, kvikdos_startup=None), function, 0), DeclaredInterruptRefusal8616)
    assert isinstance(_bind(replace(environment, vector_policy=None), function, 0), DeclaredInterruptRefusal8616)


def test_launch_device_info_requires_measured_streams(tmp_path: Path, environment: ProgramEnvironment) -> None:
    """A supported query still needs the measured initial handle inventory."""
    import stat

    from tools.dosunit.runtime.real16_declared_invocation8616 import declared_int21_device_info_service_8616

    exe = tmp_path / "TEST.EXE"
    launch = replace(
        _test_launch(tmp_path, exe.read_bytes()),
        standard_stream_types=(stat.S_IFIFO, stat.S_IFCHR, stat.S_IFREG),
    )
    boot = launch.program_boot(exe)
    assert boot is not None
    measured = boot.environment
    expected = declared_int21_device_info_service_8616(measured, caller_addr=0x1113, callsite_addr=0x1119)
    assert not isinstance(expected, DeclaredInterruptRefusal8616)
    assert _bind(measured, 0x44, 0) == expected
    assert isinstance(_bind(measured, 0x44, 1), DeclaredInterruptRefusal8616)
    assert isinstance(_bind(environment, 0x44, 0), DeclaredInterruptRefusal8616)
    assert isinstance(_bind(replace(measured, kvikdos_startup=None), 0x44, 0), DeclaredInterruptRefusal8616)


def test_rebuild_uses_launched_main_address(tmp_path: Path, environment: ProgramEnvironment,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """Bind the image-relative offset in the address space used for recovery."""
    from types import SimpleNamespace

    from tools.compiler_toolchain import build_msc6_examples as runner

    exe = tmp_path / "TEST.EXE"
    boot = _test_launch(tmp_path, exe.read_bytes()).program_boot(exe)
    assert boot is not None and boot.environment == environment
    options = cast("runner._DecompileValidateOptions", SimpleNamespace(
        exe_path=exe, out_dir=tmp_path, decompile_signature_catalog=None, launch_boot=boot, decompile_safe_names=None,
        decompile_declared_input=None, kvikdos=tmp_path, msc6_root=tmp_path,
        runtime_source_names=(), decompile_run_timeout=2, memory_model=runner.MSCMemoryModel.SMALL,
        toolchain=None,
    ))
    monkeypatch.setattr(runner, "_lookup_sidecar_code_labels", lambda *a, **kw: {"main": 0x10013})
    monkeypatch.setattr(runner, "_program_scope_record", lambda *a, **kw: {})
    monkeypatch.setattr(runner, "_compile_and_link", lambda *a, **kw: (False, "", "", "", ""))
    source = tmp_path / "unit.c"
    symbol = f"sub_{(boot.image.load_segment << 4) + 0x13:x}"
    source.write_text(f"int {symbol}(void) {{ return 7; }}\n", encoding="utf-8")
    profile = {}
    runner._rebuild_and_run(options, source, profile)
    assert profile["entrypoint_binding"]["symbol"] == symbol
    assert profile["entrypoint_binding"]["status"] != "refused"
    assert runner._rebuild_main_address(options, {"_main": 0x10013}) == (boot.image.load_segment << 4) + 0x13
    assert runner._rebuild_main_address(options, {"main": 0x10013, "_main": 0x10014}) is None
    assert runner._rebuild_main_address(options, {"main": 0x13}) is None



def test_fixture_decompiler_requests_dos_runtime_dialect() -> None:
    """The target compiler must never receive the portable inline helper."""
    from tools.compiler_toolchain import build_msc6_examples as runner

    command = runner._decompile_base_cmd(
        Path("decompile.py"), decompile_timeout=120, decompile_function_discovery_backend="auto",
        decompile_seed_engine="auto", decompile_rizin_timeout=8, decompile_ignore_local_sidecar_hints=True,
        decompile_pat_backend=None, decompile_signature_catalog=None,
    )
    assert command[command.index("--c-target") + 1] == "msc-dos"


def test_launch_binds_root_environment_and_program_name(environment: ProgramEnvironment) -> None:
    """The PSP pointer must select the PATH, terminator, count and actual argv[0]."""
    segment = struct.unpack_from("<H", environment.allocation, 0x2C)[0]
    regions = [region for region in environment.extra_memory if region.start.linear() == segment * 16]
    assert [region.data for region in regions] == [b"PATH=c:\\\0\0\x01\0c:\\TEST.EXE\0"]


def test_launch_refuses_extra_environment_switch(tmp_path: Path, environment: ProgramEnvironment) -> None:
    """A user-provided DOS variable changes the block and invalidates the root layout."""
    exe = tmp_path / "TEST.EXE"
    launch = _test_launch(tmp_path, exe.read_bytes())
    changed = replace(launch, argv=(*launch.argv[:1], "--env=FOO=BAR", *launch.argv[1:]))
    assert changed.program_boot(exe) is None


def test_device_loop_discovery_requires_unique_cycle_and_authenticated_return(environment: ProgramEnvironment) -> None:
    """Allow discovery through startup policy without assuming the interrupt's result."""
    from types import SimpleNamespace

    from inertia.frontend.x86_16.interrupt_contract import interrupt_core_addr_8616
    from inertia.ir.core import IRBlock, IRInstr, IRValue, MemSpace
    from inertia.ir.real16_invocation_domain import _PathCensusContext8616
    from inertia.ir.real16_service_loop8616 import queried_service_loop_8616

    def interrupt(site: int) -> IRInstr:
        target = IRValue(MemSpace.CONST, const=interrupt_core_addr_8616(0x21), size=4)
        return IRInstr("CALL", None, (target,), addr=site)

    blocks = {
        1: IRBlock(1, (interrupt(1),), successor_addrs=(2,)),
        2: IRBlock(2, (IRInstr("STORE", None, (), addr=2), interrupt(3)), successor_addrs=(4,)),
        4: IRBlock(4, successor_addrs=(2, 5)),
        5: IRBlock(5),
    }
    predecessors = {1: (), 2: (1, 4), 4: (2,), 5: (4,)}
    ctx = SimpleNamespace(environment=environment, declared_services=(), work_units=0,
                          stop_block_addr=5, service_consumptions=[])

    def discover():
        return queried_service_loop_8616(cast(_PathCensusContext8616, ctx), blocks, set(blocks), 1, 5, (), predecessors)

    loop = discover()
    assert loop is not None
    assert (loop.site, loop.header, loop.outgoing) == (3, 2, (4, 5))
    assert loop._return_bits(ctx, blocks[2], 0, None) is None
    ctx.environment = None
    assert discover() is None
    ctx.environment = environment
    blocks[4] = IRBlock(4, (interrupt(4),), successor_addrs=(2, 5))
    assert discover() is None


def test_startup_returns_reject_unrelated_or_stale_service_receipts(
    tmp_path: Path, environment: ProgramEnvironment,
) -> None:
    """A valid startup service binds its preserved segments only to this caller."""
    from types import SimpleNamespace
    from typing import Any

    from inertia.ir.real16_declared_interrupt8616 import DeclaredInterruptService8616, declared_service_consumption_8616
    from inertia.ir.scoped_return_reachability import _intersect_return_services_8616

    exe = tmp_path / "TEST.EXE"
    boot = _test_launch(tmp_path, exe.read_bytes()).program_boot(exe)
    assert boot is not None
    relation = _bind(environment, 0x30, 0)
    assert isinstance(relation, DeclaredInterruptService8616)
    receipt = declared_service_consumption_8616(relation, frame_linear=0x2000)
    scope: Any = SimpleNamespace(boot=boot, declared_services=(), service_consumptions=(receipt,))
    sites = frozenset({receipt.callsite_addr})
    effects: dict[int, frozenset[str]] = {}
    _intersect_return_services_8616(scope, 0x1113, sites, effects)
    assert "cs" in effects[receipt.callsite_addr]
    effects.clear()
    _intersect_return_services_8616(scope, 0x1114, sites, effects)
    assert not effects
    scope.service_consumptions = (receipt, replace(receipt, relation_sha256="0" * 64))
    _intersect_return_services_8616(scope, 0x1113, sites, effects)
    assert not effects


@pytest.mark.parametrize("number", [1, 4, 5, 6, 0x80, 0xFF])
def test_launch_vector_read_uses_live_slot_without_authorizing_writes(
    environment: ProgramEnvironment, number: int,
) -> None:
    """The pinned DOS reader accepts byte selectors with a complete IVT."""
    expected = _bind(environment, 0x35, 0)
    assert not isinstance(expected, DeclaredInterruptRefusal8616)
    assert _bind(environment, 0x35, number) == expected
    assert isinstance(_bind(environment, 0x25, number), DeclaredInterruptRefusal8616)
    missing = replace(environment, vector_policy=None)
    assert isinstance(_bind(missing, 0x35, number), DeclaredInterruptRefusal8616)
