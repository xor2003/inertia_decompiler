"""Layer: Postprocess.
Responsibility: Record opt-in guarded pass decisions without changing validation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum

from inertia.postprocess.pass_transaction import PostprocessPassPreflightAction8616


class PassGate8616(StrEnum):
    """Last gate visited by a returning pass, independent of continuation."""

    PREFLIGHT = "preflight"
    SNAPSHOT = "snapshot"
    EXECUTION = "execution"
    CYCLE = "cycle"
    RETURN_CHAIN = "return_chain"
    VALIDATION = "validation"
    FINISHED = "finished"


@dataclass(slots=True)
class PassObservation8616:
    """Track rollback and acceptance independently for one invocation."""

    timing_path: str
    accepted_before: int
    restored: bool = False
    timed_out: bool = False

    def record(
        self,
        function_addr: int | None,
        pass_name: str,
        terminal_gate: PassGate8616,
        action: PostprocessPassPreflightAction8616,
        accepted_after: int,
        continue_pipeline: bool,
    ) -> None:
        """Append a structured decision beside the worker's human timing log."""
        row = {
            "function_addr": function_addr,
            "pass_name": pass_name,
            "terminal_gate": terminal_gate.value,
            "preflight_action": action.value,
            "accepted_change": accepted_after > self.accepted_before,
            "continue_pipeline": continue_pipeline,
            "restored": self.restored,
            "timed_out": self.timed_out,
        }
        with open(f"{self.timing_path}.decisions.jsonl", "a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
