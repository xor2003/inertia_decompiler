from __future__ import annotations

import gc
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import pytest

from inertia.cli.function_worker_policy import (
    CLEAN_PROCESS_WORKER_CAP_8616,
    FUNCTION_WORKER_GC_THRESHOLDS_8616,
    CleanProcessOverride8616,
    FunctionWorkerGcThresholds8616,
    FunctionWorkerMode8616,
    clean_process_override_8616,
    dependency_ordered_function_work_8616,
    function_worker_gc_policy_8616,
    parse_function_worker_gc_thresholds_8616,
    prioritize_clean_function_work_8616,
    select_function_worker_policy_8616,
)


@dataclass(frozen=True, slots=True)
class _WorkItem:
    """Minimal deterministic clean-worker scheduling fixture."""

    index: int
    function: object


def _policy(**overrides: object):
    inputs: dict[str, object] = {
        "isolation_required": True,
        "sidecar_available": False,
        "full_sweep": True,
        "include_library_functions": False,
        "posix_available": True,
        "function_count": 20,
        "shared_worker_count": 7,
        "clean_process_override": CleanProcessOverride8616.DEFAULT,
    }
    inputs.update(overrides)
    return select_function_worker_policy_8616(**inputs)  # type: ignore[arg-type]


def test_pure_binary_whole_file_uses_bounded_clean_processes_by_default() -> None:
    policy = _policy()

    assert policy.mode is FunctionWorkerMode8616.CLEAN_PROCESS
    assert policy.workers == CLEAN_PROCESS_WORKER_CAP_8616


def test_sidecar_whole_file_uses_clean_processes_to_bound_native_state() -> None:
    policy = _policy(sidecar_available=True)

    assert policy.mode is FunctionWorkerMode8616.CLEAN_PROCESS
    assert policy.workers == CLEAN_PROCESS_WORKER_CAP_8616


def test_explicit_clean_process_override_supports_sidecar_runs() -> None:
    policy = _policy(
        sidecar_available=True,
        clean_process_override=CleanProcessOverride8616.ENABLED,
    )

    assert policy.mode is FunctionWorkerMode8616.CLEAN_PROCESS
    assert policy.workers == CLEAN_PROCESS_WORKER_CAP_8616


def test_explicit_disable_preserves_single_shared_worker() -> None:
    policy = _policy(clean_process_override=CleanProcessOverride8616.DISABLED)

    assert policy.mode is FunctionWorkerMode8616.SHARED
    assert policy.workers == 1


def test_clean_process_mode_is_bounded_by_functions_and_cpu_budget() -> None:
    assert _policy(function_count=2).workers == 2
    assert _policy(function_count=200).workers == CLEAN_PROCESS_WORKER_CAP_8616


def test_non_x86_policy_preserves_shared_worker_selection() -> None:
    policy = _policy(isolation_required=False, function_count=3, shared_worker_count=7)

    assert policy.mode is FunctionWorkerMode8616.SHARED
    assert policy.workers == 3


def test_clean_process_override_parser_returns_typed_states() -> None:
    assert clean_process_override_8616(None) is CleanProcessOverride8616.DEFAULT
    assert clean_process_override_8616("yes") is CleanProcessOverride8616.ENABLED
    assert clean_process_override_8616("0") is CleanProcessOverride8616.DISABLED
    assert clean_process_override_8616("unexpected") is CleanProcessOverride8616.DEFAULT


def test_clean_function_work_prioritizes_complexity_and_stable_index() -> None:
    costs = {
        "small": (2, 40),
        "large": (42, 320),
        "tie_late": (20, 180),
        "tie_early": (20, 180),
    }
    items = (
        _WorkItem(4, "small"),
        _WorkItem(3, "tie_late"),
        _WorkItem(1, "large"),
        _WorkItem(2, "tie_early"),
    )

    scheduled = prioritize_clean_function_work_8616(
        items,
        function_complexity=lambda function: costs[str(function)],
    )

    assert tuple(item.index for item in scheduled) == (1, 2, 3, 4)


@dataclass(frozen=True)
class _CallFunction:
    """Already recovered direct calls; no discovery work is permitted."""

    addr: int
    targets: tuple[int | None, ...] = ()

    def get_call_sites(self) -> tuple[int, ...]:
        return tuple(range(len(self.targets)))

    def get_call_target(self, callsite: int) -> int | None:
        return self.targets[callsite]


def test_dependency_order_preserves_items_and_input_order() -> None:
    caller = _WorkItem(1, _CallFunction(100, (200, 300)))
    middle = _WorkItem(2, _CallFunction(200, (300,)))
    leaf = _WorkItem(3, _CallFunction(300))
    items = [caller, middle, leaf]
    ordered = dependency_ordered_function_work_8616(items)
    assert ordered == (leaf, middle, caller)
    assert items == [caller, middle, leaf]
    assert all(actual is expected for actual, expected in zip(ordered, (leaf, middle, caller), strict=True))


def test_dependency_order_stable_recursive_components() -> None:
    items = (_WorkItem(4, _CallFunction(400, (400,))),
             _WorkItem(2, _CallFunction(200, (300,))),
             _WorkItem(1, _CallFunction(100, (200,))),
             _WorkItem(3, _CallFunction(300, (200,))))
    assert tuple(item.index for item in dependency_ordered_function_work_8616(items)) == (2, 3, 1, 4)


def test_dependency_order_unknown_ambiguous_and_placeholder_targets() -> None:
    items = (_WorkItem(1, _CallFunction(100, (None, 999, 200))),
             _WorkItem(3, _CallFunction(200)),
             _WorkItem(2, _CallFunction(200)),
             _WorkItem(4, object()))
    assert tuple(item.index for item in dependency_ordered_function_work_8616(items)) == (1, 2, 3, 4)
    assert dependency_ordered_function_work_8616(()) == ()


def test_dependency_order_uses_explicit_native_hints_for_placeholders() -> None:
    from types import SimpleNamespace

    items = (_WorkItem(1, SimpleNamespace(addr=100)),
             _WorkItem(2, SimpleNamespace(addr=200)),
             _WorkItem(3, SimpleNamespace(addr=300)))
    ordered = dependency_ordered_function_work_8616(items, caller_targets={100: (200, 300)})
    assert tuple(item.index for item in ordered) == (2, 3, 1)
    assert tuple(item.index for item in items) == (1, 2, 3)


def test_cold_worker_policy_defers_graph_dependency() -> None:
    """Basic worker policy stays light; dependency ordering loads its graph owner."""
    script = """
import sys
import inertia.cli.function_worker_policy as policy
assert "networkx" not in sys.modules
assert policy.clean_process_override_8616(None) is policy.CleanProcessOverride8616.DEFAULT
assert "networkx" not in sys.modules
assert policy.dependency_ordered_function_work_8616(()) == ()
assert "networkx" in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_worker_gc_policy_bounds_collections_and_restores_thresholds() -> None:
    """The request runs under its own thresholds and leaves the caller's intact."""
    before = gc.get_threshold()
    enabled = gc.isenabled()
    with function_worker_gc_policy_8616(
        FunctionWorkerGcThresholds8616(50_000, 20, 20),
    ) as applied:
        assert gc.get_threshold() == (50_000, 20, 20)
        assert gc.isenabled() == enabled
        assert applied == FunctionWorkerGcThresholds8616(50_000, 20, 20)
    assert gc.get_threshold() == before


def test_worker_gc_policy_restores_thresholds_after_failure() -> None:
    """A failed request must not leak the worker thresholds into its caller."""
    before = gc.get_threshold()
    with pytest.raises(RuntimeError), function_worker_gc_policy_8616(FunctionWorkerGcThresholds8616(5_000, 5, 5)):
        raise RuntimeError("request failed")
    assert gc.get_threshold() == before


def test_worker_gc_default_policy_keeps_the_collector_enabled() -> None:
    """The policy bounds collection frequency; it never disables collection."""
    thresholds = FUNCTION_WORKER_GC_THRESHOLDS_8616
    assert thresholds.young > 0
    assert thresholds.generation1 > 0
    assert thresholds.generation2 > 0
    assert thresholds.as_threshold() == (
        thresholds.young, thresholds.generation1, thresholds.generation2,
    )
    with function_worker_gc_policy_8616():
        assert gc.isenabled()
        assert gc.get_threshold() == thresholds.as_threshold()


def test_worker_gc_threshold_override_is_validated_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only three positive integers select an override; anything else is an error."""
    assert parse_function_worker_gc_thresholds_8616(None) is None
    assert parse_function_worker_gc_thresholds_8616("  ") is None
    assert parse_function_worker_gc_thresholds_8616(" 4000, 20 , 30 ") == FunctionWorkerGcThresholds8616(
        4000, 20, 30,
    )
    for raw in ("0,10,10", "10,10", "a,b,c", "10,10,10,10", "5,-1,5", "5,,5"):
        with pytest.raises(ValueError):
            parse_function_worker_gc_thresholds_8616(raw)
    monkeypatch.setenv("INERTIA_FUNCTION_WORKER_GC_THRESHOLDS", "4000,20,30")
    with function_worker_gc_policy_8616(FunctionWorkerGcThresholds8616(9, 9, 9)) as applied:
        assert gc.get_threshold() == (4000, 20, 30)
        assert applied == FunctionWorkerGcThresholds8616(4000, 20, 30)
    monkeypatch.setenv("INERTIA_FUNCTION_WORKER_GC_THRESHOLDS", "none")
    with pytest.raises(ValueError), function_worker_gc_policy_8616():
        pass


def test_decompile_function_request_applies_the_worker_gc_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every isolated worker lane decompiles through the function request."""
    import inertia.cli.cli_decompilation as cli_decompilation

    entered: list[object] = []

    class _PolicyEntered(Exception):
        """Stop the request at the policy boundary before any decompile work."""

    @contextmanager
    def _recording_policy(*args: object, **kwargs: object) -> Iterator[None]:
        entered.append((args, kwargs))
        raise _PolicyEntered
        yield

    monkeypatch.setattr(cli_decompilation, "function_worker_gc_policy_8616", _recording_policy)
    with pytest.raises(_PolicyEntered):
        cli_decompilation._decompile_function(None, None, None, 10, None)
    assert len(entered) == 1
