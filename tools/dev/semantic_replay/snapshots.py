"""Immutable snapshots of one rewrite run at every pass boundary.

Layer: Tooling/development harness.
Responsibility: attach one opt-in observer to the pass transactions that
offer the seam, take one immutable snapshot of the function before and after
every pass through the existing generation and tail-validation owners, and
keep the per-pass records, each with the stage it belongs to, that name the
first pass after which one observation family changed. A snapshot never holds a live C AST node, so it survives the in-place
changes of every later pass. Every record is handed to a sink as soon as it
exists and a capture is rebuilt from the sink's file, because the
command-line core runs a decompile in processes it starts itself. With no
observer attached the pipeline hands its per-pass runner on unchanged: a
normal decompile takes no snapshot, issues no query and writes no artifact. A
located pass is the first checked boundary, never a proven root cause.
"""

from __future__ import annotations

import json
import os
import time
import typing
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from inertia.pipeline.pass_observers import PassRun8616, PassRunner8616
from inertia.pipeline.structured_ast_generation import StructuredAstGeneration8616, structured_ast_generation_8616
from inertia.validation.tail_validation import X86_16TailValidationSummary, collect_x86_16_tail_validation_summary

#: The stages whose pass loop offers the observer seam, in pipeline order; the
#: production seam names its stage with the same wire value.
CAPTURED_STAGES_8616: tuple[str, ...] = ("structuring", "postprocess")

__all__ = [
    "EffectChange8616",
    "EffectField8616",
    "PassCapture8616",
    "PassRecord8616",
    "PassSnapshot8616",
    "WireRecord8616",
    "append_jsonl_8616",
    "capture_from_jsonl_8616",
    "capture_json_8616",
    "effect_tokens_8616",
    "introduced_identities_8616",
    "record_json_8616",
    "run_json_8616",
    "stage_of_8616",
]

type WireRecord8616 = dict[str, object]


def stage_of_8616(name: object) -> str:
    """Return the captured stage one wire record names; an unknown name is an error, never a guess."""
    if name not in CAPTURED_STAGES_8616:
        raise ValueError(f"a capture record names no captured stage: {name!r}")
    return str(name)


class EffectField8616(StrEnum):
    """One observation family of the existing tail-validation summary."""

    HELPER_CALLS = "helper_calls"
    REGISTER_WRITES = "register_writes"
    STACK_WRITES = "stack_writes"
    GLOBAL_WRITES = "global_writes"
    SEGMENTED_WRITES = "segmented_writes"
    RETURNS = "returns"
    CONDITIONS = "conditions"
    CONTROL_FLOW_EFFECTS = "control_flow_effects"
    DEF_USE_ISSUES = "def_use_issues"
    MISSING_REQUIRED_CALLS = "missing_required_calls"
    CONTROL_FLOW_ISSUES = "control_flow_issues"
    CALL_INTERFACE_ISSUES = "call_interface_issues"
    CALL_ARGUMENT_CLASS_ISSUES = "call_argument_class_issues"
    FUNCTION_PARAMETER_ISSUES = "function_parameter_issues"
    FUNCTION_RETURN_CLASS_ISSUES = "function_return_class_issues"
    STORAGE_IDENTITY_ISSUES = "storage_identity_issues"
    CALLSITE_MULTIPLICITY_ISSUES = "callsite_multiplicity_issues"
    EXPOSED_STACK_VALUES = "exposed_stack_values"
    UNPROVEN_GOTO_TARGET_IDENTITIES = "unproven_goto_target_identities"


_EFFECT_TOKENS_8616: dict[EffectField8616, Callable[[X86_16TailValidationSummary], tuple[str, ...]]] = {
    EffectField8616.HELPER_CALLS: lambda summary: summary.helper_calls,
    EffectField8616.REGISTER_WRITES: lambda summary: summary.register_writes,
    EffectField8616.STACK_WRITES: lambda summary: summary.stack_writes,
    EffectField8616.GLOBAL_WRITES: lambda summary: summary.global_writes,
    EffectField8616.SEGMENTED_WRITES: lambda summary: summary.segmented_writes,
    EffectField8616.RETURNS: lambda summary: summary.returns,
    EffectField8616.CONDITIONS: lambda summary: summary.conditions,
    EffectField8616.CONTROL_FLOW_EFFECTS: lambda summary: summary.control_flow_effects,
    EffectField8616.DEF_USE_ISSUES: lambda summary: summary.def_use_issues,
    EffectField8616.MISSING_REQUIRED_CALLS: lambda summary: summary.missing_required_calls,
    EffectField8616.CONTROL_FLOW_ISSUES: lambda summary: summary.control_flow_issues,
    EffectField8616.CALL_INTERFACE_ISSUES: lambda summary: summary.call_interface_issues,
    EffectField8616.CALL_ARGUMENT_CLASS_ISSUES: lambda summary: summary.call_argument_class_issues,
    EffectField8616.FUNCTION_PARAMETER_ISSUES: lambda summary: summary.function_parameter_issues,
    EffectField8616.FUNCTION_RETURN_CLASS_ISSUES: lambda summary: summary.function_return_class_issues,
    EffectField8616.STORAGE_IDENTITY_ISSUES: lambda summary: summary.storage_identity_issues,
    EffectField8616.CALLSITE_MULTIPLICITY_ISSUES: lambda summary: summary.callsite_multiplicity_issues,
    EffectField8616.EXPOSED_STACK_VALUES: lambda summary: summary.exposed_stack_values,
    EffectField8616.UNPROVEN_GOTO_TARGET_IDENTITIES: lambda summary: summary.unproven_goto_target_identities,
}


def effect_tokens_8616(summary: X86_16TailValidationSummary, kind: EffectField8616) -> tuple[str, ...]:
    """Return the identities one observation family of a summary holds."""
    return _EFFECT_TOKENS_8616[kind](summary)


@dataclass(frozen=True, )
class PassSnapshot8616:
    """One immutable state of a function at a pass boundary.

    ``structure`` is the pipeline's neutral generation token of the structured
    C AST. ``effects`` is the existing immutable summary of observable effects;
    it is collected only when the capture asks for it.
    """

    structure: StructuredAstGeneration8616
    effects: X86_16TailValidationSummary | None = None


@dataclass(frozen=True, )
class PassRecord8616:
    """One pass with the snapshots taken around it and how the pass loop went on.

    ``stage`` is the pipeline stage whose pass loop ran the pass; ``ordinal``
    counts the records of one capture in the order they were taken, across
    every stage, so a record keeps its place in the pipeline run.
    """

    ordinal: int
    stage: str
    name: str
    before: PassSnapshot8616
    after: PassSnapshot8616 | None
    continued: bool | None
    error: str | None
    seconds: float

    @property
    def changed(self) -> bool:
        """Return whether the pass changed the structure of the function."""
        return self.after is not None and self.after.structure != self.before.structure


@dataclass(frozen=True, )
class EffectChange8616:
    """One pass after which one observation family of the effects changed."""

    record: PassRecord8616
    field: EffectField8616
    added: tuple[str, ...]
    removed: tuple[str, ...]


def _summary_tokens_8616(summary: X86_16TailValidationSummary) -> dict[str, tuple[str, ...]]:
    """Return the identities of every observation family of one summary."""
    return {kind.value: effect_tokens_8616(summary, kind) for kind in EffectField8616}


def _summary_from_tokens_8616(tokens: Mapping[str, Sequence[str]]) -> X86_16TailValidationSummary:
    """Rebuild one immutable summary from the identities its wire form holds; an unknown family is an error."""
    names = {kind.value: kind for kind in EffectField8616}
    unknown = sorted(set(tokens) - set(names))
    if unknown:
        raise ValueError(f"unknown tail-validation observation families {unknown}")
    held = {names[name]: tuple(tokens[name]) for name in names if name in tokens}

    def identities(kind: EffectField8616) -> tuple[str, ...]:
        """Return the identities one family holds, none when the wire form omits it."""
        return held.get(kind, ())

    return X86_16TailValidationSummary(
        helper_calls=identities(EffectField8616.HELPER_CALLS),
        register_writes=identities(EffectField8616.REGISTER_WRITES),
        stack_writes=identities(EffectField8616.STACK_WRITES),
        global_writes=identities(EffectField8616.GLOBAL_WRITES),
        segmented_writes=identities(EffectField8616.SEGMENTED_WRITES),
        returns=identities(EffectField8616.RETURNS),
        conditions=identities(EffectField8616.CONDITIONS),
        control_flow_effects=identities(EffectField8616.CONTROL_FLOW_EFFECTS),
        def_use_issues=identities(EffectField8616.DEF_USE_ISSUES),
        missing_required_calls=identities(EffectField8616.MISSING_REQUIRED_CALLS),
        control_flow_issues=identities(EffectField8616.CONTROL_FLOW_ISSUES),
        call_interface_issues=identities(EffectField8616.CALL_INTERFACE_ISSUES),
        call_argument_class_issues=identities(EffectField8616.CALL_ARGUMENT_CLASS_ISSUES),
        function_parameter_issues=identities(EffectField8616.FUNCTION_PARAMETER_ISSUES),
        function_return_class_issues=identities(EffectField8616.FUNCTION_RETURN_CLASS_ISSUES),
        storage_identity_issues=identities(EffectField8616.STORAGE_IDENTITY_ISSUES),
        callsite_multiplicity_issues=identities(EffectField8616.CALLSITE_MULTIPLICITY_ISSUES),
        exposed_stack_values=identities(EffectField8616.EXPOSED_STACK_VALUES),
        unproven_goto_target_identities=identities(EffectField8616.UNPROVEN_GOTO_TARGET_IDENTITIES),
    )


def _snapshot_json_8616(snapshot: PassSnapshot8616) -> WireRecord8616:
    """Return the wire form of one snapshot: its structure, then its effects when they were collected."""
    return {"structure": snapshot.structure.digest, "effects": None if snapshot.effects is None else _summary_tokens_8616(snapshot.effects)}


def _snapshot_from_json_8616(item: Mapping[str, object]) -> PassSnapshot8616:
    """Rebuild one snapshot from its wire form."""
    effects = item["effects"]
    return PassSnapshot8616(
        StructuredAstGeneration8616(typing.cast("str", item["structure"]), 0),
        None if effects is None else _summary_from_tokens_8616(typing.cast("Mapping[str, Sequence[str]]", effects)),
    )


def run_identity_8616(run: PassRun8616) -> tuple[str, str | None]:
    """Return what makes one run: its stage and the function it rewrites, as the structured function's address."""
    # Dynamic boundary: the angr codegen object is third-party; ``cfunc`` exists only while a function is rewritten.
    function = getattr(getattr(run.codegen, "cfunc", None), "addr", None)
    return stage_of_8616(run.stage), None if function is None else hex(function)


def run_json_8616(run: PassRun8616) -> WireRecord8616:
    """Return the wire form of the start of one run: its process, stage and function."""
    stage, function = run_identity_8616(run)
    return {"kind": "run", "pid": os.getpid(), "stage": stage, "function": function}


def record_json_8616(record: PassRecord8616) -> WireRecord8616:
    """Return the wire form of one record: the process that took it, then stable content, then its timing.

    A record carries both of its snapshots, so it stands alone whatever
    process wrote it and in what order the records are read back.
    """
    return {
        "kind": "pass",
        "pid": os.getpid(),
        "stage": record.stage,
        "ordinal": record.ordinal,
        "name": record.name,
        "continued": record.continued,
        "error": record.error,
        "before": _snapshot_json_8616(record.before),
        "after": None if record.after is None else _snapshot_json_8616(record.after),
        "seconds": round(record.seconds, 6),
    }


def append_jsonl_8616(path: Path) -> Callable[[WireRecord8616], None]:
    """Return a sink that appends the wire form of every record to one file.

    The command-line core runs the pass loop in processes it starts itself:
    the file is what the capture command can still read after they are gone.
    """
    def sink(item: WireRecord8616) -> None:
        """Append one record; an unwritable sink is an error, never a silent loss."""
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(item, sort_keys=True) + "\n")
    return sink


def capture_from_jsonl_8616(path: Path, *, effects: bool = False) -> PassCapture8616:
    """Rebuild one capture from the records appended to ``path``, in the order they were written."""
    capture = PassCapture8616(effects=effects)
    for line in path.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        kind = item.get("kind")
        if kind == "run":
            # One run is one stage over one function; the process that wrote it is part of its identity.
            capture._runs.add((typing.cast("int", item["pid"]), stage_of_8616(item.get("stage")), typing.cast("str | None", item.get("function"))))
            continue
        if kind != "pass":
            raise ValueError(f"a capture record names no known kind: {kind!r}")
        before, after = item["before"], item["after"]
        record = PassRecord8616(
            len(capture.records), stage_of_8616(item.get("stage")), typing.cast("str", item["name"]),
            _snapshot_from_json_8616(typing.cast("Mapping[str, object]", before)),
            None if after is None else _snapshot_from_json_8616(typing.cast("Mapping[str, object]", after)),
            None if item["continued"] is None else bool(item["continued"]),
            None if item["error"] is None else str(item["error"]), float(typing.cast("float", item["seconds"])),
        )
        capture.records.append(record)
        capture.snapshots += 1 if after is None else 2
    return capture


@dataclass
class PassCapture8616:
    """Opt-in observer that records one immutable snapshot pair around every pass.

    ``effects`` also collects the tail-validation summary of observable
    effects at every boundary. That is the existing per-pass observation and
    costs one summary collection per pass, so it stays off until asked for.
    ``sink`` receives every record as soon as it exists, so a pass loop in a
    process the command-line core started still leaves its evidence behind.
    """

    effects: bool = False
    sink: Callable[[WireRecord8616], None] | None = None
    snapshots: int = 0
    records: list[PassRecord8616] = field(default_factory=list)
    #: Every run observed so far: its process, its stage and its function.
    _runs: set[tuple[int, str, str | None]] = field(default_factory=set)

    @property
    def runs(self) -> int:
        """Return how many runs were observed: one per stage and function, in whichever process ran it."""
        return len(self._runs)

    def observe_passes(self, run: PassRun8616) -> PassRunner8616:
        """Return the runner the pass loop calls instead of the pipeline's own.

        A stage may offer every pass body separately; the run is announced
        once, when its stage and function are first seen in this process.
        """

        def observed(pass_name: str, step: Callable[[], bool]) -> bool:
            """Take the snapshots around one pass and record how the pass loop went on."""
            before = self._snapshot(run)
            started = time.perf_counter()
            try:
                continued = bool(run.run_step(pass_name, step))
            except BaseException as caught:
                # A failing pass is recorded with its cause and raised again: a
                # diagnostic never hides a pipeline error.
                self._record(str(pass_name), run.stage, before, run, None, f"{type(caught).__name__}: {caught}", started)
                raise
            self._record(str(pass_name), run.stage, before, run, continued, None, started)
            return continued

        identity = run_identity_8616(run)
        if (os.getpid(), *identity) not in self._runs:
            self._runs.add((os.getpid(), *identity))
            self._emit(run_json_8616(run))
        return observed

    def _snapshot(self, run: PassRun8616) -> PassSnapshot8616:
        """Take one immutable snapshot through the existing owners."""
        self.snapshots += 1
        return PassSnapshot8616(
            structured_ast_generation_8616(run.codegen),
            collect_x86_16_tail_validation_summary(run.project, run.codegen, mode="live_out") if self.effects else None,
        )

    def _record(
        self, name: str, stage: str, before: PassSnapshot8616, run: PassRun8616, continued: bool | None, error: str | None, started: float,
    ) -> None:
        """Append the record of one finished pass and hand it to the sink; a failing pass has no snapshot after it."""
        after = None if error is not None else self._snapshot(run)
        record = PassRecord8616(len(self.records), stage_of_8616(stage), name, before, after, continued, error, time.perf_counter() - started)
        self.records.append(record)
        self._emit(record_json_8616(record))

    def _emit(self, item: WireRecord8616) -> None:
        """Hand one wire record to the sink, when there is one."""
        if self.sink is not None:
            self.sink(item)

    @property
    def changed(self) -> tuple[PassRecord8616, ...]:
        """Return every pass after which the structure of the function differs from before it."""
        return tuple(record for record in self.records if record.changed)

    @property
    def stages(self) -> tuple[str, ...]:
        """Return the stages this capture observed, in the order their first pass ran."""
        return tuple(dict.fromkeys(record.stage for record in self.records))

    def effects_complete(self) -> bool:
        """Return whether every recorded boundary carries its effects; a failing pass has none after it."""
        if not self.records:
            return False
        for record in self.records:
            if record.before.effects is None:
                return False
            if record.error is None and (record.after is None or record.after.effects is None):
                return False
        return True

    def changes(self, kind: EffectField8616) -> tuple[EffectChange8616, ...]:
        """Return every pass after which one observation family gained or lost identities."""
        found: list[EffectChange8616] = []
        for record in self.records:
            if record.after is None or record.after.effects is None or record.before.effects is None:
                continue
            was, now = set(effect_tokens_8616(record.before.effects, kind)), set(effect_tokens_8616(record.after.effects, kind))
            if was != now:
                found.append(EffectChange8616(record, kind, tuple(sorted(now - was)), tuple(sorted(was - now))))
        return tuple(found)

    def first_introducing(self, kind: EffectField8616, identity: str | None = None) -> EffectChange8616 | None:
        """Return the first pass after which one family gained ``identity``, or any identity."""
        for change in self.changes(kind):
            if identity is None or identity in change.added:
                return change
        return None


def capture_json_8616(capture: PassCapture8616, *, source: Path | None = None) -> dict[str, object]:
    """Return the wire form of one capture: what was observed, then every pass with its timing last."""
    changes = capture.changes(EffectField8616.DEF_USE_ISSUES)
    return {
        "schema": "semantic-replay.capture/1",
        "runs": capture.runs,
        "snapshots": capture.snapshots,
        "effects": capture.effects,
        "stages": list(capture.stages),
        "records": None if source is None else source.name,
        "changed": [record.ordinal for record in capture.changed],
        "def_use_introduced": [[change.record.ordinal, change.record.name, *change.added] for change in changes],
        "passes": [
            {
                "ordinal": record.ordinal,
                "stage": record.stage,
                "name": record.name,
                "changed": record.changed,
                "continued": record.continued,
                "error": record.error,
                "before": record.before.structure.digest,
                "after": None if record.after is None else record.after.structure.digest,
                "seconds": round(record.seconds, 6),
            }
            for record in capture.records
        ],
    }


def introduced_identities_8616(changes: Sequence[EffectChange8616]) -> tuple[str, ...]:
    """Return, in first-seen order, every identity one sequence of changes introduced."""
    seen: dict[str, None] = {}
    for change in changes:
        for identity in change.added:
            seen.setdefault(identity, None)
    return tuple(seen)
