# cython: language_level=3, infer_types=True
"""Opt-in observer seam of the per-pass loops of the structuring and rewrite stages.

Layer: Pipeline governance (no semantics of its own).
Responsibility: hand the per-pass runner of one structuring or rewrite run to
the diagnostic observer attached for the current process, and run each pass
body unchanged when none is. The seam holds no semantics: it inspects no C
AST, runs no validation, queries no solver and writes no artifact. Normal
decompilation never attaches an observer and pays one lookup per pass body,
so it performs no additional solver query, snapshot copy or artifact write.
Consumes already-proven IR, alias, widening, typed, and structuring facts.
Do not recover new semantics, storage identity, types, call signatures, control flow, or facts from rendered text, COD, source, or CLI/reporting evidence here.
"""

from __future__ import annotations

import dataclasses
import typing
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import Protocol

__all__ = [
    "PassObserver8616",
    "PassRun8616",
    "PassRunner8616",
    "attached_pass_observer_8616",
    "observed_pass_body_8616",
    "observed_pass_runner_8616",
    "pass_observer_scope_8616",
    "run_pass_body_unchanged_8616",
]

PassRunner8616 = typing.TypeAliasType(  # noqa: UP040 - Cython cannot parse PEP 695 type statements.
    "PassRunner8616", Callable[[str, Callable[[], bool]], bool]
)


@dataclasses.dataclass(frozen=True, )
class PassRun8616:
    """One rewrite run offered to an observer: its stage, its surfaces and its per-pass runner.

    ``run_step`` runs one pass by name: it takes the pass body, returns
    whether the pass loop goes on and is the runner the pass loop calls when
    no observer is attached.
    """

    stage: str
    project: object
    codegen: object
    run_step: PassRunner8616


class PassObserver8616(Protocol):
    """Diagnostic consumer of the per-pass runner of one rewrite run."""

    def observe_passes(self, run: PassRun8616) -> PassRunner8616:
        """Return the runner the pass loop calls instead of ``run.run_step``."""
        ...


_ATTACHED_8616: object = None


def attached_pass_observer_8616() -> PassObserver8616 | None:
    """Return the observer attached for the current process, or ``None`` in a normal run."""
    return typing.cast("PassObserver8616 | None", _ATTACHED_8616)


@contextmanager
def pass_observer_scope_8616(observer: PassObserver8616) -> Generator[None]:
    """Attach one diagnostic observer for the current process and detach it on exit.

    Scopes nest: leaving one restores the observer of the enclosing scope.
    """
    global _ATTACHED_8616
    previous = _ATTACHED_8616
    _ATTACHED_8616 = observer
    try:
        yield
    finally:
        _ATTACHED_8616 = previous


def observed_pass_runner_8616(stage: str, project: object, codegen: object, run_step: PassRunner8616) -> PassRunner8616:
    """Return ``run_step`` itself, or the observer's runner when one is attached.

    A normal run allocates nothing: the run description exists only for an
    attached observer.
    """
    observer = typing.cast("PassObserver8616 | None", _ATTACHED_8616)
    if observer is None:
        return run_step
    return observer.observe_passes(PassRun8616(stage, project, codegen, run_step))


def run_pass_body_unchanged_8616(pass_name: str, step: Callable[[], bool]) -> bool:
    """Run one pass body and report whether it changed anything: the runner of a stage that applies each body it is given."""
    return bool(step())


def observed_pass_body_8616(
    stage: str, project: object, codegen: object, pass_name: str, body: Callable[..., bool], needs_project: bool,
) -> bool:
    """Run one pass body where it stands, or through the runner of the attached observer.

    The body takes the codegen, and the project before it when
    ``needs_project`` holds. A normal run allocates nothing: the run
    description exists only for an attached observer.
    """
    observer = typing.cast("PassObserver8616 | None", _ATTACHED_8616)
    if observer is None:
        return bool(body(project, codegen) if needs_project else body(codegen))
    runner = observer.observe_passes(PassRun8616(stage, project, codegen, run_pass_body_unchanged_8616))
    return runner(pass_name, lambda: bool(body(project, codegen) if needs_project else body(codegen)))
