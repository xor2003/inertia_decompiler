"""One function worker shares bounded raw imports, never authenticated proofs."""
from types import SimpleNamespace
from typing import NoReturn

import pytest

from inertia.cli import cli_decompilation as cli
from inertia.ir import native_import_surface_cache as cache
from inertia.ir import vex_import
from tests.cli.test_x86_16_exact_region_function_owner import _private_cfg

pytestmark = pytest.mark.decompiler


@pytest.fixture
def native_request(monkeypatch: pytest.MonkeyPatch):
    """Lift a real MOV AX,1234h/RET surface in the worker's own CFG."""
    project, cfg, function = _private_cfg()
    artifact = vex_import.raw_x86_16_function_bundle_8616(project, function).artifact
    surface = SimpleNamespace(project=project, boundary=function, artifact=artifact)
    lift = vex_import._lift_x86_16_function_surface_8616
    calls = []

    def tracked(*args, **kwargs):
        calls.append(args[1].addr)
        return lift(*args, **kwargs)

    monkeypatch.setattr(vex_import, "_lift_x86_16_function_surface_8616", tracked)

    def consume():
        with cache.native_import_request_8616():
            return vex_import.raw_x86_16_import_bundle_for_artifact_8616(
                surface.project, surface.boundary, surface.artifact,
            )

    def invoke():
        return cli._decompile_function(
            project, cfg, function, 30, "dos", enable_postprocess=False, allow_isolated_retry=False,
        )

    return surface, calls, consume, invoke


def test_function_request_shares_real_imports_and_releases_between_functions(native_request, monkeypatch):
    """Successive nested consumers share raw work only within this function."""
    surface, calls, consume, invoke = native_request

    analyze = surface.project.analyses.Decompiler
    consumer_lifts: list[tuple[int, ...]] = []

    def run(*args, **kwargs):
        assert cache._ACTIVE.get() is not None
        before = len(calls)
        assert consume().artifact is surface.artifact
        assert calls[before:] == [surface.artifact.function_addr]
        assert consume().artifact is surface.artifact
        # The real analysis can lift further surfaces after these two consumers.
        consumer_lifts.append(tuple(calls[before:]))
        return analyze(*args, **kwargs)

    monkeypatch.setattr(surface.project.analyses, "Decompiler", run)
    status, source = invoke()
    assert status == "ok" and isinstance(source, str) and source.strip()
    one_lift = (surface.artifact.function_addr,)
    assert consumer_lifts == [one_lift]
    assert cache._ACTIVE.get() is None
    assert invoke() == ("ok", source)
    assert consumer_lifts == [one_lift, one_lift]
    assert cache._ACTIVE.get() is None


def test_function_request_rechecks_native_mutation(native_request, monkeypatch):
    """Raw reuse cannot conceal changed instruction bytes between consumers."""
    surface, calls, consume, invoke = native_request

    def run(*args: object, **kwargs: object) -> NoReturn:
        assert cache._ACTIVE.get() is not None
        assert consume() is not None
        # Change the MOV immediate, keeping instruction boundaries intact.
        surface.project.loader.memory.store(surface.artifact.function_addr + 1, b"\x35")
        assert consume() is None
        raise RuntimeError("changed bytes")

    monkeypatch.setattr(surface.project.analyses, "Decompiler", run)
    assert invoke() == ("error", "changed bytes")
    assert len(calls) >= 1
    assert cache._ACTIVE.get() is None


@pytest.mark.parametrize("error", [RuntimeError, cli._AnalysisTimeout])
def test_function_request_releases_after_error_or_timeout(
    native_request, monkeypatch: pytest.MonkeyPatch, error: type[Exception],
) -> None:
    """Exceptional function termination cannot leak records to the next run."""
    surface, calls, consume, invoke = native_request

    def interrupt_worker() -> NoReturn:
        with worker_policy():
            assert consume().artifact is surface.artifact
            assert consume().artifact is surface.artifact
            raise error("interrupted")

    worker_policy = cli.function_worker_gc_policy_8616
    monkeypatch.setattr(cli, "function_worker_gc_policy_8616", interrupt_worker)
    with pytest.raises(error, match="interrupted"):
        invoke()
    assert len(calls) == 1
    assert cache._ACTIVE.get() is None
    assert consume() is not None
    assert len(calls) == 2


def test_guarded_traversal_belongs_to_one_function_worker(native_request, monkeypatch):
    """Only the current project can activate the lazy ledger and it dies at worker exit."""
    from inertia.ir.guarded_boot_view import _share_worker_traversal
    from inertia.ir.segment_call_preservation import _AMBIENT_DEPENDENCY_TRAVERSAL_8616 as active

    surface, _, _, invoke = native_request
    analyze = surface.project.analyses.Decompiler
    ledgers = []

    def run(*args, **kwargs):
        _share_worker_traversal(object())
        assert active.get() is None
        _share_worker_traversal(surface.project)
        ledger = active.get()
        assert ledger is not None
        ledgers.append(ledger)
        return analyze(*args, **kwargs)

    monkeypatch.setattr(surface.project.analyses, "Decompiler", run)
    for _ in range(2):
        assert invoke()[0] == "ok"
        assert active.get() is None
    assert len(ledgers) == 2 and ledgers[0] is not ledgers[1]
