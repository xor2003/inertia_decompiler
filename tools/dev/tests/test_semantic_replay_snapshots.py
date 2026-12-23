"""Pass-boundary capture: immutable snapshots around the real postprocess pass runner.

Controls: without an attached observer the pipeline's per-pass runner is
handed on unchanged. With one attached every pass gets an immutable snapshot
before and after it through the existing generation owner, a snapshot survives
the in-place changes later passes make, a failing pass is recorded with its
cause and raised again, and the first pass that introduced an undefined read
is named from the existing tail-validation summary.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from inertia.pipeline.pass_observers import (
    PassRun8616,
    attached_pass_observer_8616,
    observed_pass_runner_8616,
    pass_observer_scope_8616,
)
from inertia.pipeline.structured_ast_generation import StructuredAstGeneration8616, structured_ast_generation_8616
from inertia.validation.tail_validation import X86_16TailValidationSummary
from inertia.validation.validation_dataflow import DefUseIssue8616, DefUseStorageKey8616, DefUseStorageKind8616
from tools.dev.semantic_replay import snapshots
from tools.dev.semantic_replay.__main__ import _capture_8616 as capture_command
from tools.dev.semantic_replay.__main__ import main as semantic_replay_main
from tools.dev.semantic_replay.baseline import unchecked_before_8616
from tools.dev.semantic_replay.exit_codes import EXIT_INCOMPLETE, EXIT_INVALID
from tools.dev.semantic_replay.snapshots import (
    CAPTURED_STAGES_8616,
    EffectField8616,
    PassCapture8616,
    capture_from_jsonl_8616,
)

# One node of the mutable tree the generation owner digests.
Tree = SimpleNamespace


def _function(first: str) -> Tree:
    """Return one mutable stand-in for a structured function of two statements."""
    return Tree(ident="function", op="Block", items=[Tree(ident="statement", op="Assign", value=first), Tree(ident="statement", op="Return", value=1)])


def _run(codegen: Tree, run_step: Callable[[str, Callable[[], bool]], bool] | None = None) -> PassRun8616:
    """Return one rewrite run over ``codegen`` whose runner applies each pass body it is given."""
    def apply(pass_name: str, step: Callable[[], bool]) -> bool:
        return bool(step())
    return PassRun8616("postprocess", Tree(), codegen, run_step if run_step is not None else apply)


def _digest(codegen: Tree) -> StructuredAstGeneration8616:
    """Return the generation token of one stand-in function."""
    return structured_ast_generation_8616(codegen)


def test_without_an_observer_the_pipeline_runner_is_handed_on_unchanged() -> None:
    def run_step(pass_name: str, step: Callable[[], bool]) -> bool:
        return bool(step())
    assert attached_pass_observer_8616() is None
    assert observed_pass_runner_8616("postprocess", object(), object(), run_step) is run_step


def test_snapshots_survive_in_place_changes_and_name_the_pass_that_made_them() -> None:
    codegen = Tree(cfunc=_function("a"))
    capture = PassCapture8616()
    with pass_observer_scope_8616(capture):
        runner = observed_pass_runner_8616("postprocess", Tree(), codegen, _run(codegen).run_step)
        outcomes = [
            runner("rewrite", lambda: setattr(codegen.cfunc.items[0], "value", "b") or True),
            runner("noop", lambda: False),
            runner("grow", lambda: codegen.cfunc.items.append(Tree(ident="statement", op="Nop")) or True),
        ]
    opening, untouched, growing = capture.records
    assert outcomes == [True, False, True]
    assert (opening.name, opening.continued, untouched.continued, growing.continued) == ("rewrite", True, False, True)
    assert capture.changed == (opening, growing) and capture.runs == 1 and capture.snapshots == 6
    # The snapshot taken before the first pass is the function as it was then, whatever later passes did to it.
    assert opening.before.structure == _digest(Tree(cfunc=_function("a")))
    assert opening.after is not None and untouched.after is not None
    assert opening.before.structure != _digest(codegen)
    assert opening.after.structure == untouched.before.structure == untouched.after.structure
    assert growing.after is not None and growing.after.structure == _digest(codegen)
    assert opening.before.effects is None and capture.changes(EffectField8616.DEF_USE_ISSUES) == ()


def test_a_failing_pass_is_recorded_with_its_cause_and_raised_again() -> None:
    codegen = Tree(cfunc=_function("a"))
    capture = PassCapture8616()
    def broken() -> bool:
        raise RuntimeError("pass body failed")
    with pass_observer_scope_8616(capture), pytest.raises(RuntimeError, match="pass body failed"):
        observed_pass_runner_8616("postprocess", Tree(), codegen, _run(codegen).run_step)("broken", broken)
    (record,) = capture.records
    assert (record.name, record.after, record.continued, record.error) == ("broken", None, None, "RuntimeError: pass body failed")
    assert record.before.structure == _digest(codegen) and capture.changed == ()
    assert attached_pass_observer_8616() is None


def test_the_scope_detaches_on_exit_and_restores_the_enclosing_observer() -> None:
    outer, inner = PassCapture8616(), PassCapture8616(effects=True)
    assert attached_pass_observer_8616() is None
    with pass_observer_scope_8616(outer):
        assert attached_pass_observer_8616() is outer
        with pass_observer_scope_8616(inner):
            assert attached_pass_observer_8616() is inner
        assert attached_pass_observer_8616() is outer
    assert attached_pass_observer_8616() is None


def _summary(*undefined: str) -> X86_16TailValidationSummary:
    """Return one immutable summary whose undefined reads are the given identities."""
    return X86_16TailValidationSummary((), (), ("stack",), (), (), (), (), (), def_use_issues=undefined)


def test_effects_name_the_first_pass_that_introduced_an_undefined_read(monkeypatch: pytest.MonkeyPatch) -> None:
    codegen = Tree(cfunc=_function("a"))
    first = DefUseIssue8616(DefUseStorageKey8616(DefUseStorageKind8616.STACK_LOCAL, -0x14, 2), "").semantic_token()
    second = DefUseIssue8616(DefUseStorageKey8616(DefUseStorageKind8616.STACK_LOCAL, -0x8, 2), "").semantic_token()
    collected: list[X86_16TailValidationSummary] = [_summary()]
    monkeypatch.setattr(snapshots, "collect_x86_16_tail_validation_summary", lambda project, codegen, mode: collected[0])
    capture = PassCapture8616(effects=True)

    def staged(pass_name: str, step: Callable[[], bool]) -> bool:
        """Apply the pass body, then let the pass leave the undefined reads it is named for."""
        changed = bool(step())
        collected[0] = {"hoist": _summary(first), "copy": _summary(first, second), "cleanup": _summary()}[pass_name]
        return changed

    with pass_observer_scope_8616(capture):
        runner = observed_pass_runner_8616("postprocess", Tree(), codegen, _run(codegen, staged).run_step)
        for name in ("hoist", "copy", "cleanup"):
            assert runner(name, lambda: True)
    hoist, copy, cleanup = capture.records
    assert hoist.before.effects == _summary() and hoist.after is not None and hoist.after.effects == _summary(first)
    # The first snapshot is immutable evidence: the later passes change the collected state, not the record.
    assert copy.before.effects == _summary(first) and cleanup.before.effects is not None and cleanup.before.effects == _summary(first, second)
    changes = capture.changes(EffectField8616.DEF_USE_ISSUES)
    assert [(change.record.name, change.added, change.removed) for change in changes] == [
        ("hoist", (first,), ()), ("copy", (second,), ()), ("cleanup", (), (first, second)),
    ]
    located = [capture.first_introducing(EffectField8616.DEF_USE_ISSUES, identity) for identity in (None, second)]
    assert all(change is not None for change in located) and [change.record.name for change in located if change is not None] == ["hoist", "copy"]
    assert capture.first_introducing(EffectField8616.DEF_USE_ISSUES, "uninitialized-read:absent") is None
    assert snapshots.introduced_identities_8616(changes) == (first, second)
    assert snapshots.effect_tokens_8616(collected[0], EffectField8616.STACK_WRITES) == ("stack",)


_ADC16_BYTES_8616: bytes = bytes.fromhex("01d811cac3")
_SUMMARY_PREFIXES_8616: tuple[str, ...] = ("capture: ", "def_use: ", "exit: ", "incomplete: ", "stages: ")


def _worker_arguments_8616(catalog: pathlib.Path) -> tuple[str, ...]:
    """Return the function worker arguments for the blob.

    The catalog is empty on purpose: five bytes match a library signature by
    name, and a named helper model runs no rewrite pass.
    """
    return (
        "--addr", "0x1000", "--blob", "--base-addr", "0x1000", "--entry-point", "0x1000", "--timeout", "60", "--c-target", "msc-dos", "--api-style", "modern",
        "--signature-catalog", str(catalog),
    )


def _worker_environment_8616(checks: pathlib.Path) -> dict[str, str]:
    """Return the environment of one function worker: the repository, the counting startup hook and no sidecar evidence."""
    site = pathlib.Path(snapshots.__file__).resolve().parent / "capture_site"
    return {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": os.pathsep.join([str(site), str(pathlib.Path(__file__).resolve().parents[3])]),
        "PYTHON_JIT": "1",
        "PYTHONHASHSEED": "0",
        "INERTIA_ENABLE_FORK_CLEAN_POOL": "0",
        "INERTIA_DEBUG_TIMING": "1",
        "INERTIA_IGNORE_LOCAL_SIDECAR_HINTS_8616": "1",
        "INERTIA_SEMANTIC_REPLAY_COUNT_SOLVER_CHECKS": str(checks),
    }


def _decompile_8616(binary: pathlib.Path, catalog: pathlib.Path, output: pathlib.Path, name: str, *, captured: bool) -> subprocess.CompletedProcess[str]:
    """Decompile ``binary`` through the real function worker once, with the pass capture on or off."""
    command = (
        [sys.executable, "-m", "tools.dev.semantic_replay", "capture", "--output", str(output / name), "--effects", "--"]
        if captured
        else [sys.executable, "-m", "inertia.cli.serial_clean_worker_cli"]
    )
    return subprocess.run(
        [*command, str(binary), *_worker_arguments_8616(catalog)], capture_output=True, text=True, check=False,
        env=_worker_environment_8616(output / f"{name}.checks"), timeout=280,
    )


def _diagnostics_8616(text: str) -> list[str]:
    """Return the lines of one worker run without clock times, heap addresses, durations or temporary paths."""
    lines = []
    for line in text.splitlines():
        line = re.sub(r"^\[\d\d:\d\d:\d\d\] ", "", line)
        line = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+", "<clock>", line)
        line = re.sub(r"0x[0-9a-f]{6,}", "<address>", line)
        line = re.sub(r"\d+\.\d+", "<duration>", line)
        line = re.sub(r"(_ms=|elapsed=|took )\d+", r"\1<duration>", line)
        lines.append(re.sub(r"tmp\w{8}", "<temporary>", line))
    return lines


def _solver_checks_8616(log: pathlib.Path) -> int:
    """Return how many solver checks one run recorded; a run without any leaves no log."""
    return len(log.read_text(encoding="utf-8").splitlines()) if log.exists() else 0


def test_capture_needs_the_worker_arguments(tmp_path: pathlib.Path) -> None:
    """A capture without function worker arguments is an invalid request, not an empty success."""
    assert semantic_replay_main(["capture", "--output", str(tmp_path / "capture")]) == EXIT_INVALID
    assert semantic_replay_main(["capture", "--output", str(tmp_path / "capture"), "--"]) == EXIT_INVALID


def test_a_capture_that_observed_no_rewrite_run_is_incomplete_and_leaves_the_environment(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A worker that ran no pass leaves an empty capture: the command reports incomplete work and restores its environment."""
    before = dict(os.environ)
    absent = argparse.Namespace(output=str(tmp_path / "absent"), effects=False, worker_args=["function.bin"])
    failed = argparse.Namespace(output=str(tmp_path / "failed"), effects=False, worker_args=["function.bin"])
    assert capture_command(absent, worker_main=lambda arguments: 0) == EXIT_INCOMPLETE
    assert capture_command(failed, worker_main=lambda arguments: 4) == 4
    assert {name: os.environ.get(name) for name in before} == before and "INERTIA_SEMANTIC_REPLAY_CAPTURE" not in os.environ
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("incomplete: ")]
    assert lines == ["incomplete: no rewrite run reached the pass transaction"]
    assert (tmp_path / "absent" / "capture.jsonl").read_text(encoding="utf-8") == ""


@pytest.mark.requires_kvm
def test_capture_on_and_off_leave_the_same_output_diagnostics_and_solver_checks(tmp_path: pathlib.Path) -> None:
    """Through the real command-line core: same emitted C, same diagnostics, same solver checks, artifacts only when on."""
    binary, catalog = tmp_path / "adc16.bin", tmp_path / "empty.pat"
    binary.write_bytes(_ADC16_BYTES_8616)
    catalog.write_bytes(b"")
    with ThreadPoolExecutor(max_workers=2) as pool:
        plain = pool.submit(_decompile_8616, binary, catalog, tmp_path, "plain", captured=False)
        taken = pool.submit(_decompile_8616, binary, catalog, tmp_path, "captured", captured=True)
        runs = (plain.result(), taken.result())
    off, on = runs
    assert off.returncode == 0 and on.returncode == 0, [run.stderr[-400:] for run in runs]
    emitted = [line for line in _diagnostics_8616(on.stdout) if not line.startswith(_SUMMARY_PREFIXES_8616)]
    assert emitted == _diagnostics_8616(off.stdout) and any(line.startswith("long _start(void)") for line in emitted)
    # Diagnostics carry the pass sequence, the fact counters and the validation verdict of the run.
    assert _diagnostics_8616(on.stderr) == _diagnostics_8616(off.stderr)
    assert _solver_checks_8616(tmp_path / "on.checks") == _solver_checks_8616(tmp_path / "off.checks")
    # A run without the capture writes no capture artifact.
    assert not (tmp_path / "plain").exists() and sorted(path.name for path in tmp_path.rglob("capture.jsonl")) == ["capture.jsonl"]
    capture = capture_from_jsonl_8616(tmp_path / "captured" / "capture.jsonl", effects=True)
    assert capture.runs == 2 and capture.stages == ("structuring", "postprocess") and len(capture.records) > 50 and capture.changed and all(record.error is None for record in capture.records)
    assert capture.snapshots == 2 * len(capture.records) and all(record.after is not None and record.after.effects is not None for record in capture.records)
    assert all(record.before.effects is not None for record in capture.records)
    # Every pass starts where the pass before it ended.
    befores = [record.before.structure for record in capture.records]
    afters = [record.after.structure for record in capture.records if record.after is not None]
    assert len(afters) == len(befores) and afters[:-1] == befores[1:]
    # Each record names the stage whose pass loop ran it, and the summary names what ran before the first observed stage.
    assert capture.stages == tuple(dict.fromkeys(record.stage for record in capture.records))
    # The structuring pass loop runs first; its first boundary is the earliest state a capture observes.
    stages = [record.stage for record in capture.records]
    assert stages == sorted(stages, key=CAPTURED_STAGES_8616.index) and stages[0] == "structuring"
    assert f"stages: {' '.join(capture.stages)} unchecked_before: {' '.join(stage.value for stage in unchecked_before_8616(capture.stages))}" in on.stdout
