"""Typed reports of one obligation, shared by the case pipeline and the path comparison.

Layer: Tooling/development harness.
Responsibility: hold one obligation with its typed views, premises, evidence
and the control it must reproduce. It is a record only: nothing here decides a
status. It lives apart from the case pipeline so that the path comparison can
build the same records without importing the pipeline.
"""

from __future__ import annotations

import dataclasses

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import ObligationResult8616, RetainedQuery8616

from .bundle import PremiseRecord8616

__all__ = ["ObligationReport8616"]


@dataclasses.dataclass(frozen=True, )
class ObligationReport8616:
    """One obligation of a case with its typed views, premises, evidence and the control it must reproduce."""

    name: str
    expected: str | None
    result: ObligationResult8616
    source: tuple[IRInstr, ...]
    candidate: tuple[IRInstr, ...]
    observations: tuple[str, ...]
    premises: tuple[PremiseRecord8616, ...]
    lemma_id: str | None
    retained: tuple[RetainedQuery8616, ...]
