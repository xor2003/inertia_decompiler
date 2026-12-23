"""Attach the semantic-replay pass capture to a function worker the command-line core starts.

Layer: Tooling/development harness.
Responsibility: read what a capture names in the process environment and act
on it for the life of that process: attach the opt-in pass observer to the
file of its records, and count the solver checks the process issues. The
command-line core runs a decompile in a fresh interpreter it starts itself, so
this startup hook, found through ``PYTHONPATH``, is where the observer and the
counter reach it. Without the variables the hook does nothing.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tools.dev.semantic_replay.snapshots import PassCapture8616

CAPTURE_RECORDS_8616: str = "INERTIA_SEMANTIC_REPLAY_CAPTURE"
CAPTURE_EFFECTS_8616: str = "INERTIA_SEMANTIC_REPLAY_CAPTURE_EFFECTS"
SOLVER_CHECKS_8616: str = "INERTIA_SEMANTIC_REPLAY_COUNT_SOLVER_CHECKS"


def attach_capture_8616() -> PassCapture8616 | None:
    """Attach one pass capture when the environment names its record file; return it, or ``None``."""
    target = os.environ.get(CAPTURE_RECORDS_8616, "")
    if not target:
        return None
    from inertia.pipeline.pass_observers import pass_observer_scope_8616
    from tools.dev.semantic_replay.snapshots import PassCapture8616, append_jsonl_8616

    capture = PassCapture8616(effects=os.environ.get(CAPTURE_EFFECTS_8616) == "1", sink=append_jsonl_8616(Path(target)))
    # The scope is the life of the process: nothing detaches a capture early.
    pass_observer_scope_8616(capture).__enter__()
    return capture


def count_solver_checks_8616() -> Path | None:
    """Make every solver check of this process append one line to the named file; return the file, or ``None``."""
    target = os.environ.get(SOLVER_CHECKS_8616, "")
    if not target:
        return None
    import z3

    original: Callable[..., object] = z3.Solver.check
    lines = Path(target)

    def counted(self: z3.Solver, *arguments: object, **keywords: object) -> object:
        """Count one solver check, then run it unchanged."""
        with lines.open("a", encoding="utf-8") as handle:
            handle.write(f"{os.getpid()}\n")
        return original(self, *arguments, **keywords)

    # An empty log proves the counter loaded even when no solver call was made.
    lines.touch(exist_ok=True)
    z3.Solver.check = counted
    return lines


ATTACHED_CAPTURE_8616: PassCapture8616 | None = attach_capture_8616()
SOLVER_CHECK_LOG_8616: Path | None = count_solver_checks_8616()
