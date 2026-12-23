"""The recorded baseline failure, the fixture that reproduces its cause class, and where a capture places the cause.

Layer: Tooling/development harness.
Responsibility: state, as typed data, the real failing compiler case the
semantic replay exists to localize: its cell, its input identity, its
function, the stage whose output reports it and its first typed cause, with
the undefined locals as the validation owner's own storage keys. The real
input is not part of the checkout; the record links to it by digest and by
evidence path. The checked-in fixture named here reproduces the same cause
class on seven bytes through the real lifter, the symbolic owner and the
replay owner. A result on that fixture is diagnostic evidence about the
cause class: it never closes the real defect, which stays open until its own
validation passes. A pass capture places the cause against the stages it
checked and names the stages it did not, instead of assigning a root cause.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from inertia.validation.validation_dataflow import DefUseIssue8616, DefUseStorageKey8616, DefUseStorageKind8616

from .snapshots import CAPTURED_STAGES_8616, EffectField8616, PassCapture8616

__all__ = [
    "B0_BASELINE_8616",
    "B0_FIXTURE_8616",
    "BaselineCause8616",
    "BaselineRecord8616",
    "CauseLocation8616",
    "LocatedCause8616",
    "PipelineStage8616",
    "baseline_identities_8616",
    "baseline_input_path_8616",
    "linked_inputs_8616",
    "locate_cause_8616",
    "unchecked_before_8616",
]


class BaselineCause8616(StrEnum):
    """The first typed cause family of one recorded baseline failure, as the validation owner names it."""

    UNDEFINED_STACK_READ = "def_use:uninitialized-read:stack-local"

    def identity(self, storage: DefUseStorageKey8616) -> str:
        """Return the tail-validation identity of one structured read of ``storage`` that has no definition.

        The identity is produced by the validation owner from the typed key;
        nothing here reads or splits a diagnostic text.
        """
        return DefUseIssue8616(storage, "").semantic_token()


class PipelineStage8616(StrEnum):
    """The stages one function decompile runs through, in execution order.

    The values of the stages a capture can observe are the wire names of the
    production seam. The decompile entry runs the rest as one core call, then
    the pre-validation priming owners, then collects the validation baseline;
    a capture observes none of them and says so.
    """

    CORE = "core"
    STRUCTURING = "structuring"
    PRE_VALIDATION_PRIME = "pre_validation_prime"
    VALIDATION_BASELINE = "validation_baseline"
    POSTPROCESS = "postprocess"


def unchecked_before_8616(checked: Iterable[str]) -> tuple[PipelineStage8616, ...]:
    """Return the stages that run before the first stage a capture checked; every stage when it checked none."""
    names = tuple(checked)
    unknown = sorted(set(names) - set(CAPTURED_STAGES_8616))
    if unknown:
        raise ValueError(f"a capture checked no known stage: {unknown}")
    order = tuple(PipelineStage8616)
    first = order.index(PipelineStage8616(names[0])) if names else 0
    return order[:first] if names else order


class CauseLocation8616(StrEnum):
    """Where one capture places a recorded cause relative to the stages it checked."""

    BEFORE_CHECKED_STAGES = "before_checked_stages"
    INTRODUCED = "introduced"
    ABSENT = "absent"
    UNCHECKED = "unchecked"


@dataclass(frozen=True, )
class LocatedCause8616:
    """The placement of one recorded cause by one pass capture."""

    location: CauseLocation8616
    checked: tuple[PipelineStage8616, ...]
    boundaries: int
    introducing: str | None
    unchecked_before: tuple[PipelineStage8616, ...]


@dataclass(frozen=True, )
class BaselineRecord8616:
    """One recorded real failure: what failed, where it is reported and placed, and under which input identity.

    ``stage`` is the stage whose output reports the cause; it is not a claim
    that the stage introduced it. ``placement`` is where the last real pass
    capture (``capture --effects`` on the recorded input, observing the
    structuring pass loop and the rewrite transaction) placed the cause
    against the stages it checked, as ``locate_cause_8616`` decides it: the
    reads exist before the first structuring pass, so the decompile core
    before that loop is the first unchecked stage;
    ``introducing_pass`` names the pass when the placement is ``introduced``.
    ``evidence`` and ``placement_evidence`` are paths under the ignored
    tool-output root, so they exist only on the host that recorded the
    failure. ``revision`` is the source revision the failure was recorded
    against.
    """

    case: str
    cell: str
    input_name: str
    input_sha256: str
    function: int
    stage: str
    cause: BaselineCause8616
    undefined: tuple[DefUseStorageKey8616, ...]
    placement: CauseLocation8616
    introducing_pass: str | None
    evidence: str
    placement_evidence: str
    revision: str


def _local_8616(offset: int) -> DefUseStorageKey8616:
    """Return the storage key of one two-byte local below the machine BP."""
    return DefUseStorageKey8616(kind=DefUseStorageKind8616.STACK_LOCAL, offset=offset, width=2)


B0_BASELINE_8616: BaselineRecord8616 = BaselineRecord8616(
    case="b01-strval-1fdf",
    cell="struct_value_abi@msc51-small",
    input_name="STRVAL.EXE",
    input_sha256="54726e4a4de656398f67ad871b81d03a667bf134f8e17919eccba59681e63731",
    function=0x1FDF,
    stage="postprocess",
    cause=BaselineCause8616.UNDEFINED_STACK_READ,
    undefined=(_local_8616(-0x14), _local_8616(-0xE), _local_8616(-0x8)),
    placement=CauseLocation8616.BEFORE_CHECKED_STAGES,
    introducing_pass=None,
    evidence=".cache/agent-tool-output/semantic-replay/b01/",
    placement_evidence=".cache/agent-tool-output/semantic-replay/b01/capture-1fdf-b/capture.jsonl",
    revision="be63aa309",
)

#: The checked-in fixture whose symbolic pair reproduces the baseline cause class.
B0_FIXTURE_8616: str = "undefined-stack-read"


def baseline_identities_8616(record: BaselineRecord8616) -> tuple[str, ...]:
    """Return the tail-validation identities of the undefined locals of one record."""
    return tuple(record.cause.identity(storage) for storage in record.undefined)


def linked_inputs_8616(case: str) -> tuple[tuple[str, str], ...]:
    """Return the recorded inputs a check of ``case`` links to by digest; none for an unrelated case."""
    if case != B0_FIXTURE_8616:
        return ()
    return ((f"baseline:{B0_BASELINE_8616.case}/{B0_BASELINE_8616.input_name}", B0_BASELINE_8616.input_sha256),)


def baseline_input_path_8616(record: BaselineRecord8616) -> str:
    """Return the path of the recorded input under the ignored sweep directory of its cell."""
    return f".cache/sweep-1221b/{record.cell.replace('@', '_').replace('-', '_')}/case-000/{record.input_name}"


def locate_cause_8616(capture: PassCapture8616, identities: Iterable[str]) -> LocatedCause8616:
    """Place one recorded cause against the pass boundaries a capture observed.

    The cause is the set of undefined-read identities the record names. It is
    before the checked stages when every identity is already among the
    undefined reads before the first recorded pass: no checked pass introduced
    it, and the stages that ran before the first checked one were not
    observed. Otherwise the first pass that added one of its identities is
    the first checked boundary that shows it, and the unchecked stages are
    those before its own stage that no capture observed. A capture that observed no
    boundary with effects places nothing.
    """
    wanted = frozenset(identities)
    checked = tuple(PipelineStage8616(name) for name in capture.stages)
    unchecked = unchecked_before_8616(capture.stages)
    boundaries = len(capture.records)
    if not capture.effects_complete():
        return LocatedCause8616(CauseLocation8616.UNCHECKED, checked, boundaries, None, tuple(PipelineStage8616))
    first = capture.records[0].before.effects
    assert first is not None
    if wanted <= set(first.def_use_issues):
        return LocatedCause8616(CauseLocation8616.BEFORE_CHECKED_STAGES, checked, boundaries, None, unchecked)
    for change in capture.changes(EffectField8616.DEF_USE_ISSUES):
        if wanted & set(change.added):
            earlier = tuple(stage for stage in unchecked_before_8616((change.record.stage,)) if stage not in checked)
            return LocatedCause8616(CauseLocation8616.INTRODUCED, checked, boundaries, change.record.name, earlier)
    return LocatedCause8616(CauseLocation8616.ABSENT, checked, boundaries, None, tuple(PipelineStage8616))
