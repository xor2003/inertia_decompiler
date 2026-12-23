"""Versioned bundle of semantic-replay attempts: layout, records, publication and loading.

Layer: Tooling/development harness.
Responsibility: keep the immutable records of one attempt under
``<run>/<case>/<attempt>/``: the manifest, the obligations, the decoded
witness, the result and, for a retained failing query, the solver text. Every
load validates the schema version, the identifiers, the required fields, the
widths and the artifact digests and rejects an escaping path. A new attempt is
published by writing a hidden staging directory, syncing it and renaming it
into place, so an interrupted run leaves either a complete attempt or none.
Two publishers of one case never share an identifier: one that was taken
between its choice and the rename is detected and the publication repeats
under the next free identifier.
The run-level ``progress.json`` is rebuilt from published attempts after every
publication and never trusted on its own. Nothing here runs or deserializes
code.
"""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import importlib.metadata
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from enum import StrEnum
from typing import BinaryIO, ClassVar, Protocol, Self

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryStatus8616,
)

from . import SCHEMA_VERSION
from .wire import (
    ATTEMPT_8616,
    ATTEMPTS_8616,
    BIT_VECTORS_8616,
    BOOLEAN_8616,
    COUNTS_8616,
    DIGEST_8616,
    DIGESTS_8616,
    IDENTIFIER_8616,
    IDENTIFIERS_8616,
    INTEGER_8616,
    MEMORY_CELLS_8616,
    MILLISECONDS_8616,
    NUMBER_8616,
    SCHEMA_8616,
    STRINGS_8616,
    TEXT_8616,
    TEXTS_8616,
    BitVectorWire8616,
    BundleError8616,
    BundleErrorKind8616,
    EnumCodec8616,
    Field8616,
    ListCodec8616,
    MemoryCellWire8616,
    OptionalCodec8616,
    RecordCodec8616,
    attempt_identifier_8616,
    bundle_identifier_8616,
    record_from_json_8616,
    record_to_json_8616,
)

__all__ = [
    "ATTEMPT_FILE_8616",
    "AttemptBundle8616",
    "AttemptKind8616",
    "CauseRecord8616",
    "InventoryPosition8616",
    "InventoryState8616",
    "ManifestRecord8616",
    "ObligationRecord8616",
    "ObligationsRecord8616",
    "PremiseRecord8616",
    "ProgressRecord8616",
    "Provenance8616",
    "PublicationBarrier8616",
    "QueryRecord8616",
    "QueryStepWire8616",
    "ReplayStatus8616",
    "ResultRecord8616",
    "ViewReference8616",
    "WitnessRecord8616",
    "attempt_directory_8616",
    "attempt_kind_8616",
    "attempt_names_8616",
    "collect_provenance_8616",
    "load_attempt_8616",
    "load_attempt_path_8616",
    "next_attempt_id_8616",
    "publish_attempt_8616",
    "region_digest_8616",
    "write_progress_8616",
]

MANIFEST_FILE_8616: str = "manifest.json"
OBLIGATION_FILE_8616: str = "obligation.json"
WITNESS_FILE_8616: str = "witness.json"
RESULT_FILE_8616: str = "result.json"
QUERY_FILE_8616: str = "query.smt2"
PROGRESS_FILE_8616: str = "progress.json"
ATTEMPT_FILE_8616: frozenset[str] = frozenset(
    {MANIFEST_FILE_8616, OBLIGATION_FILE_8616, WITNESS_FILE_8616, RESULT_FILE_8616, QUERY_FILE_8616}
)
_ATTEMPT_NAME_8616 = re.compile(r"a[0-9]{4}")
_IDENTIFIER_NAME_8616 = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_STAGING_PREFIX_8616 = ".staging-"
_PUBLISH_RETRIES_8616: int = 8
_TAKEN_ERRNOS_8616: frozenset[int] = frozenset({errno.ENOTEMPTY, errno.EEXIST})


class _AttemptTaken8616(Exception):
    """Another publisher occupied the attempt identifier this one had chosen."""


_TOOL_DISTRIBUTIONS_8616: tuple[tuple[str, str], ...] = (
    ("python", ""),
    ("z3", "z3-solver"),
    ("angr", "angr"),
    ("unicorn", "unicorn"),
    ("capstone", "capstone"),
)


class AttemptKind8616(StrEnum):
    """Operation that produced one attempt record."""

    CHECK = "check"
    REPLAY = "replay"
    C_REFERENCE = "c_reference"
    REDUCE = "reduce"
    CHECK_C = "check_c"


# Kinds that only observe an earlier attempt: their evidence stays in the parent.
_OBSERVATION_KINDS_8616: frozenset[AttemptKind8616] = frozenset(
    {AttemptKind8616.REPLAY, AttemptKind8616.C_REFERENCE, AttemptKind8616.CHECK_C}
)


class PublicationBarrier8616(StrEnum):
    """The points of one publication between which an interruption leaves a different durable state."""

    BEFORE_ARTIFACTS = "before_artifacts"
    ARTIFACTS_WRITTEN = "artifacts_written"
    RECORD_DURABLE = "record_durable"
    AFTER_PROGRESS = "after_progress"


class InventoryState8616(StrEnum):
    """State of one frozen inventory position of a run."""

    PENDING = "pending"
    RUNNING = "running"
    TERMINAL = "terminal"


class ReplayStatus8616(StrEnum):
    """Typed outcome of replaying a witness through a concrete owner."""

    NOT_REQUESTED = "not_requested"
    REPRODUCED = "reproduced"
    MISMATCH_WITH_MODEL = "mismatch_with_model"
    UNAVAILABLE = "unavailable"
    RESOURCE_STOP = "resource_stop"
    ERROR = "error"


@dataclasses.dataclass(
    frozen=True,
)
class Provenance8616:
    """Identity of the sources and tools that produced an attempt."""

    source_revision: str
    dirty_sources: tuple[str, ...]
    tool_versions: tuple[tuple[str, str], ...]


@dataclasses.dataclass(
    frozen=True,
)
class ManifestRecord8616:
    """Identity, provenance and artifact digests of one attempt."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("schema", SCHEMA_8616),
        Field8616("run", IDENTIFIER_8616),
        Field8616("case", IDENTIFIER_8616),
        Field8616("attempt", ATTEMPT_8616),
        Field8616("kind", EnumCodec8616(AttemptKind8616)),
        Field8616("parent_attempt", OptionalCodec8616(ATTEMPT_8616)),
        Field8616("input_digests", DIGESTS_8616),
        Field8616("source_revision", TEXT_8616),
        Field8616("dirty_sources", TEXTS_8616),
        Field8616("profiles", TEXTS_8616),
        Field8616("tool_versions", STRINGS_8616),
        Field8616("selected_inventory", IDENTIFIERS_8616),
        Field8616("bounds", COUNTS_8616),
        Field8616("artifacts", DIGESTS_8616),
    )

    schema: int
    run: str
    case: str
    attempt: str
    kind: AttemptKind8616
    parent_attempt: str | None
    input_digests: tuple[tuple[str, str], ...]
    source_revision: str
    dirty_sources: tuple[str, ...]
    profiles: tuple[str, ...]
    tool_versions: tuple[tuple[str, str], ...]
    selected_inventory: tuple[str, ...]
    bounds: tuple[tuple[str, int], ...]
    artifacts: tuple[tuple[str, str], ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this manifest."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = MANIFEST_FILE_8616) -> Self:
        """Decode one manifest, validating every identifier, digest and wire value."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class ViewReference8616:
    """Typed reference to one encoded view: representation, content digest and region."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("representation", TEXT_8616),
        Field8616("region_digest", DIGEST_8616),
        Field8616("instructions", INTEGER_8616),
        Field8616("entry", OptionalCodec8616(TEXT_8616)),
        Field8616("exit", OptionalCodec8616(TEXT_8616)),
    )

    representation: str
    region_digest: str
    instructions: int
    entry: str | None
    exit: str | None

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this reference."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "view") -> Self:
        """Decode one view reference."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class PremiseRecord8616:
    """One premise an obligation relies on, with the owner that supplied it."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("name", TEXT_8616),
        Field8616("kind", TEXT_8616),
        Field8616("provenance", TEXT_8616),
        Field8616("width", OptionalCodec8616(INTEGER_8616)),
    )

    name: str
    kind: str
    provenance: str
    width: int | None

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this premise."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "premise") -> Self:
        """Decode one premise."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class QueryStepWire8616:
    """Termination, retained solver cause and cost of one query."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("status", EnumCodec8616(QueryStatus8616)),
        Field8616("cause", EnumCodec8616(QueryCause8616)),
        Field8616("reason", TEXT_8616),
        Field8616("milliseconds", NUMBER_8616),
    )

    status: QueryStatus8616
    cause: QueryCause8616
    reason: str
    milliseconds: float

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this step."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "query_step") -> Self:
        """Decode one query step."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class QueryRecord8616:
    """The queries behind one obligation and where their reproducible input is kept."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("feasibility", RecordCodec8616(QueryStepWire8616)),
        Field8616("difference", RecordCodec8616(QueryStepWire8616)),
        Field8616("premise", OptionalCodec8616(RecordCodec8616(QueryStepWire8616))),
        Field8616("digest", OptionalCodec8616(DIGEST_8616)),
        Field8616("expression_size", OptionalCodec8616(INTEGER_8616)),
        Field8616("retained_file", OptionalCodec8616(TEXT_8616)),
        Field8616("omitted_reason", OptionalCodec8616(TEXT_8616)),
        Field8616("labeled", STRINGS_8616),
    )

    feasibility: QueryStepWire8616
    difference: QueryStepWire8616
    premise: QueryStepWire8616 | None
    digest: str | None
    expression_size: int | None
    retained_file: str | None
    omitted_reason: str | None
    labeled: tuple[tuple[str, str], ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this query record."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "query") -> Self:
        """Decode one query record."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class ObligationRecord8616:
    """One obligation with its typed views, premises, observations, method and query evidence."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("name", TEXT_8616),
        Field8616("expected", OptionalCodec8616(TEXT_8616)),
        Field8616("status", EnumCodec8616(ObligationStatus8616)),
        Field8616("method", EnumCodec8616(ComparisonMethod8616)),
        Field8616("first_observation", OptionalCodec8616(TEXT_8616)),
        Field8616("observations", TEXTS_8616),
        Field8616("source", RecordCodec8616(ViewReference8616)),
        Field8616("candidate", RecordCodec8616(ViewReference8616)),
        Field8616("premises", ListCodec8616(RecordCodec8616(PremiseRecord8616))),
        Field8616("alias_bindings", TEXTS_8616),
        Field8616("call_bindings", TEXTS_8616),
        Field8616("lemma_id", OptionalCodec8616(TEXT_8616)),
        Field8616("query", RecordCodec8616(QueryRecord8616)),
        Field8616("refusal_kind", OptionalCodec8616(TEXT_8616)),
        Field8616("refusal_detail", OptionalCodec8616(TEXT_8616)),
        Field8616("refusal_index", OptionalCodec8616(INTEGER_8616)),
    )

    name: str
    expected: str | None
    status: ObligationStatus8616
    method: ComparisonMethod8616
    first_observation: str | None
    observations: tuple[str, ...]
    source: ViewReference8616
    candidate: ViewReference8616
    premises: tuple[PremiseRecord8616, ...]
    alias_bindings: tuple[str, ...]
    call_bindings: tuple[str, ...]
    lemma_id: str | None
    query: QueryRecord8616
    refusal_kind: str | None
    refusal_detail: str | None
    refusal_index: int | None

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this obligation."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "obligation") -> Self:
        """Decode one obligation."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class ObligationsRecord8616:
    """Every obligation of one attempt."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("schema", SCHEMA_8616),
        Field8616("run", IDENTIFIER_8616),
        Field8616("case", IDENTIFIER_8616),
        Field8616("attempt", ATTEMPT_8616),
        Field8616("obligations", ListCodec8616(RecordCodec8616(ObligationRecord8616))),
    )

    schema: int
    run: str
    case: str
    attempt: str
    obligations: tuple[ObligationRecord8616, ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this record."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = OBLIGATION_FILE_8616) -> Self:
        """Decode the obligation record of one attempt."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class WitnessRecord8616:
    """One decoded counterexample input: concrete values, definedness and what it must reproduce."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("schema", SCHEMA_8616),
        Field8616("run", IDENTIFIER_8616),
        Field8616("case", IDENTIFIER_8616),
        Field8616("attempt", ATTEMPT_8616),
        Field8616("obligation", TEXT_8616),
        Field8616("inputs", BIT_VECTORS_8616),
        Field8616("definedness", BIT_VECTORS_8616),
        Field8616("pinned_assumptions", TEXTS_8616),
        Field8616("expected_status", EnumCodec8616(ObligationStatus8616)),
        Field8616("expected_observation", OptionalCodec8616(TEXT_8616)),
        Field8616("original_fixture", IDENTIFIER_8616),
        Field8616("reduced_fixture", OptionalCodec8616(IDENTIFIER_8616)),
        Field8616("memory", MEMORY_CELLS_8616),
        Field8616("call_responses", STRINGS_8616),
        Field8616("entry_contract", TEXT_8616),
    )

    schema: int
    run: str
    case: str
    attempt: str
    obligation: str
    inputs: tuple[tuple[str, BitVectorWire8616], ...]
    definedness: tuple[tuple[str, BitVectorWire8616], ...]
    pinned_assumptions: tuple[str, ...]
    expected_status: ObligationStatus8616
    expected_observation: str | None
    original_fixture: str
    reduced_fixture: str | None
    memory: tuple[MemoryCellWire8616, ...]
    call_responses: tuple[tuple[str, str], ...]
    entry_contract: str

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this witness."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = WITNESS_FILE_8616) -> Self:
        """Decode the witness of one attempt."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class CauseRecord8616:
    """The first typed cause of an attempt with its coordinates and dependency chain."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("status", EnumCodec8616(ObligationStatus8616)),
        Field8616("obligation", TEXT_8616),
        Field8616("first_observation", OptionalCodec8616(TEXT_8616)),
        Field8616("refusal_kind", OptionalCodec8616(TEXT_8616)),
        Field8616("refusal_detail", OptionalCodec8616(TEXT_8616)),
        Field8616("instruction_index", OptionalCodec8616(INTEGER_8616)),
        Field8616("instruction_addr", OptionalCodec8616(TEXT_8616)),
        Field8616("dependency_chain", TEXTS_8616),
        Field8616("solver_reason", OptionalCodec8616(TEXT_8616)),
    )

    status: ObligationStatus8616
    obligation: str
    first_observation: str | None
    refusal_kind: str | None
    refusal_detail: str | None
    instruction_index: int | None
    instruction_addr: str | None
    dependency_chain: tuple[str, ...]
    solver_reason: str | None

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this cause."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "cause") -> Self:
        """Decode one cause."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class ResultRecord8616:
    """Proof, replay and acceptance of one attempt, kept as separate fields, with cost."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("schema", SCHEMA_8616),
        Field8616("run", IDENTIFIER_8616),
        Field8616("case", IDENTIFIER_8616),
        Field8616("attempt", ATTEMPT_8616),
        Field8616("stage", TEXT_8616),
        Field8616("mode", TEXT_8616),
        Field8616("proof", OptionalCodec8616(RecordCodec8616(CauseRecord8616))),
        Field8616("proof_statuses", STRINGS_8616),
        Field8616("replay_status", EnumCodec8616(ReplayStatus8616)),
        Field8616("replay_detail", TEXT_8616),
        Field8616("replay_observed", COUNTS_8616),
        Field8616("acceptance_exit", INTEGER_8616),
        Field8616("controls_satisfied", BOOLEAN_8616),
        Field8616("stage_coverage", TEXTS_8616),
        Field8616("counts", COUNTS_8616),
        Field8616("process_exit", INTEGER_8616),
        Field8616("timing", MILLISECONDS_8616),
        Field8616("cache_decisions", TEXTS_8616),
        Field8616("logs", TEXTS_8616),
        Field8616("details", STRINGS_8616),
    )

    schema: int
    run: str
    case: str
    attempt: str
    stage: str
    mode: str
    proof: CauseRecord8616 | None
    proof_statuses: tuple[tuple[str, str], ...]
    replay_status: ReplayStatus8616
    replay_detail: str
    replay_observed: tuple[tuple[str, int], ...]
    acceptance_exit: int
    controls_satisfied: bool
    stage_coverage: tuple[str, ...]
    counts: tuple[tuple[str, int], ...]
    process_exit: int
    timing: tuple[tuple[str, float], ...]
    cache_decisions: tuple[str, ...]
    logs: tuple[str, ...]
    details: tuple[tuple[str, str], ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this result."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = RESULT_FILE_8616) -> Self:
        """Decode the result of one attempt."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class InventoryPosition8616:
    """One frozen inventory position: its case, state, history and selected final attempt."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("position", INTEGER_8616),
        Field8616("case", IDENTIFIER_8616),
        Field8616("state", EnumCodec8616(InventoryState8616)),
        Field8616("selected", OptionalCodec8616(ATTEMPT_8616)),
        Field8616("history", ATTEMPTS_8616),
    )

    position: int
    case: str
    state: InventoryState8616
    selected: str | None
    history: tuple[str, ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this position."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = "position") -> Self:
        """Decode one inventory position."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class ProgressRecord8616:
    """Run-level inventory positions rebuilt from published attempts."""

    FIELDS: ClassVar[tuple[Field8616, ...]] = (
        Field8616("schema", SCHEMA_8616),
        Field8616("run", IDENTIFIER_8616),
        Field8616("inventory", IDENTIFIERS_8616),
        Field8616("positions", ListCodec8616(RecordCodec8616(InventoryPosition8616))),
    )

    schema: int
    run: str
    inventory: tuple[str, ...]
    positions: tuple[InventoryPosition8616, ...]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this progress record."""
        return record_to_json_8616(self)

    @classmethod
    def from_json(cls, value: object, location: str = PROGRESS_FILE_8616) -> Self:
        """Decode the progress record of one run."""
        return record_from_json_8616(cls, value, location)


@dataclasses.dataclass(
    frozen=True,
)
class AttemptBundle8616:
    """One loaded attempt: its validated records and, when retained, the solver text."""

    path: pathlib.Path
    manifest: ManifestRecord8616
    obligations: tuple[ObligationRecord8616, ...] | None
    witness: WitnessRecord8616 | None
    result: ResultRecord8616
    query_smt2: str | None


def _digest_bytes_8616(data: bytes) -> str:
    """Return the lower-case SHA-256 of one artifact payload."""
    return hashlib.sha256(data).hexdigest()


def _json_bytes_8616(payload: dict[str, object]) -> bytes:
    """Return the canonical record text: indented, key-sorted, newline-terminated."""
    return (json.dumps(payload, indent=1, sort_keys=True) + "\n").encode("utf-8")


def _synced_write_8616(handle: BinaryIO, data: bytes) -> None:
    """Write one payload completely and sync it before its name is published."""
    handle.write(data)
    handle.flush()
    os.fsync(handle.fileno())


def _write_file_8616(path: pathlib.Path, data: bytes) -> None:
    """Write one artifact completely and sync it before its directory is published."""
    with open(path, "wb") as handle:
        _synced_write_8616(handle, data)


def _sync_directory_8616(path: pathlib.Path) -> None:
    """Sync one directory entry so a published name survives a process death."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_json_8616(path: pathlib.Path) -> object:
    """Read one JSON artifact, reporting a missing or malformed file with its typed cause."""
    if not path.is_file():
        raise BundleError8616(BundleErrorKind8616.MISSING_FILE, path.name, "artifact is missing")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, path.name, f"not valid JSON: {error}") from error


def _git_state_8616(repository: pathlib.Path) -> tuple[str, tuple[str, ...]]:
    """Return the short revision and the dirty sources, or an explicit unavailable identity."""
    try:
        revision = subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        status = subprocess.run(
            ["git", "-C", str(repository), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return "unavailable", (f"git unavailable: {type(error).__name__}",)
    if revision.returncode != 0 or status.returncode != 0:
        return "unavailable", ("git refused the identity query",)
    return revision.stdout.strip(), tuple(sorted(line[3:] for line in status.stdout.splitlines() if line.strip()))


def collect_provenance_8616(repository: pathlib.Path) -> Provenance8616:
    """Collect the source revision, the dirty sources and the tool versions of one checkout."""
    revision, dirty = _git_state_8616(repository)
    versions: list[tuple[str, str]] = []
    for tool, distribution in _TOOL_DISTRIBUTIONS_8616:
        if tool == "python":
            versions.append((tool, platform.python_version()))
            continue
        try:
            versions.append((tool, importlib.metadata.version(distribution)))
        except importlib.metadata.PackageNotFoundError:
            versions.append((tool, "unavailable"))
    return Provenance8616(revision, dirty, tuple(versions))


def region_digest_8616(instructions: Sequence[IRInstr]) -> str:
    """Return the content digest of one typed region over its instruction fields.

    The digest covers every typed field of every instruction in order. It only
    locates a candidate for reuse: the canonical content and the dependencies
    are still checked before any reuse.
    """
    canonical = json.dumps([dataclasses.asdict(item) for item in instructions], sort_keys=True, default=repr)
    return _digest_bytes_8616(canonical.encode("utf-8"))


def attempt_directory_8616(run: pathlib.Path, case_id: str, attempt_id: str) -> pathlib.Path:
    """Return the directory of one attempt, refusing an escaping identifier or path."""
    case_id = bundle_identifier_8616(case_id, "case")
    attempt_id = attempt_identifier_8616(attempt_id, "attempt")
    root = run.resolve()
    path = (root / case_id / attempt_id).resolve()
    if path.parent.parent != root:
        raise BundleError8616(
            BundleErrorKind8616.ESCAPING_PATH, "attempt", f"{case_id}/{attempt_id} escapes the run directory"
        )
    return path


def next_attempt_id_8616(run: pathlib.Path, case_id: str) -> str:
    """Return the first unused attempt identifier of one case."""
    case_directory = run / bundle_identifier_8616(case_id, "case")
    used = (
        [int(item.name[1:]) for item in case_directory.iterdir() if _ATTEMPT_NAME_8616.fullmatch(item.name)]
        if case_directory.is_dir()
        else []
    )
    return f"a{(max(used) + 1) if used else 1:04d}"


def publish_attempt_8616(
    run: pathlib.Path,
    case_id: str,
    *,
    kind: AttemptKind8616,
    obligations: ObligationsRecord8616 | None,
    witness: WitnessRecord8616 | None,
    result: ResultRecord8616,
    provenance: Provenance8616,
    inventory: Sequence[str] = (),
    input_digests: Sequence[tuple[str, str]] = (),
    profiles: Sequence[str] = (),
    bounds: Sequence[tuple[str, int]] = (),
    query_smt2: str | None = None,
    parent_attempt: str | None = None,
    barrier: Callable[[PublicationBarrier8616], None] | None = None,
) -> pathlib.Path:
    """Publish one complete attempt atomically and republish the run progress.

    Artifacts are written into a hidden staging directory and synced; the
    directory is then renamed into place and its parent synced. A reader
    therefore sees either the whole attempt or no attempt. ``result`` and, when
    given, the obligations and the witness carry placeholder identities that
    are replaced by the identity of the published attempt. ``barrier`` is told
    at each point of the publication; an interruption it raises before the
    rename leaves no attempt, one after it leaves a durable attempt.
    """
    run_id = bundle_identifier_8616(run.name, "run")
    case_id = bundle_identifier_8616(case_id, "case")
    case_directory = run / case_id
    case_directory.mkdir(parents=True, exist_ok=True)
    for _round in range(_PUBLISH_RETRIES_8616):
        try:
            return _publish_under_next_identifier_8616(
                run,
                run_id,
                case_id,
                kind=kind,
                obligations=obligations,
                witness=witness,
                result=result,
                provenance=provenance,
                inventory=inventory,
                input_digests=input_digests,
                profiles=profiles,
                bounds=bounds,
                query_smt2=query_smt2,
                parent_attempt=parent_attempt,
                barrier=barrier,
            )
        except _AttemptTaken8616:
            continue
    raise BundleError8616(
        BundleErrorKind8616.PUBLISH_CONFLICT,
        "attempt",
        f"{case_id}: another publisher keeps taking the next attempt identifier",
    )


def _no_barrier_8616(_point: PublicationBarrier8616) -> None:
    """Stand in for the barrier of a publication that has none."""


def _publish_under_next_identifier_8616(
    run: pathlib.Path,
    run_id: str,
    case_id: str,
    *,
    kind: AttemptKind8616,
    obligations: ObligationsRecord8616 | None,
    witness: WitnessRecord8616 | None,
    result: ResultRecord8616,
    provenance: Provenance8616,
    inventory: Sequence[str] = (),
    input_digests: Sequence[tuple[str, str]] = (),
    profiles: Sequence[str] = (),
    bounds: Sequence[tuple[str, int]] = (),
    query_smt2: str | None = None,
    parent_attempt: str | None = None,
    barrier: Callable[[PublicationBarrier8616], None] | None = None,
) -> pathlib.Path:
    """Write and rename one attempt under the first free identifier, or report that it was taken."""
    reached = _no_barrier_8616 if barrier is None else barrier
    attempt_id = next_attempt_id_8616(run, case_id)
    case_directory = run / case_id
    payloads: list[tuple[str, bytes]] = []
    if obligations is not None:
        stamped = dataclasses.replace(obligations, run=run_id, case=case_id, attempt=attempt_id)
        payloads.append((OBLIGATION_FILE_8616, _json_bytes_8616(stamped.to_json())))
    if witness is not None:
        stamped_witness = dataclasses.replace(witness, run=run_id, case=case_id, attempt=attempt_id)
        payloads.append((WITNESS_FILE_8616, _json_bytes_8616(stamped_witness.to_json())))
    payloads.append(
        (
            RESULT_FILE_8616,
            _json_bytes_8616(dataclasses.replace(result, run=run_id, case=case_id, attempt=attempt_id).to_json()),
        )
    )
    if query_smt2 is not None:
        payloads.append((QUERY_FILE_8616, query_smt2.encode("utf-8")))
    manifest = ManifestRecord8616(
        SCHEMA_VERSION,
        run_id,
        case_id,
        attempt_id,
        kind,
        parent_attempt,
        tuple(sorted(input_digests)),
        provenance.source_revision,
        provenance.dirty_sources,
        tuple(profiles),
        tuple(sorted(provenance.tool_versions)),
        tuple(inventory),
        tuple(sorted(bounds)),
        tuple(sorted((name, _digest_bytes_8616(data)) for name, data in payloads)),
    )
    target = attempt_directory_8616(run, case_id, attempt_id)
    if target.exists():
        raise _AttemptTaken8616(attempt_id)
    staging = pathlib.Path(tempfile.mkdtemp(prefix=f"{_STAGING_PREFIX_8616}{attempt_id}-", dir=case_directory))
    published = False
    try:
        reached(PublicationBarrier8616.BEFORE_ARTIFACTS)
        for name, data in payloads:
            _write_file_8616(staging / name, data)
        _write_file_8616(staging / MANIFEST_FILE_8616, _json_bytes_8616(manifest.to_json()))
        reached(PublicationBarrier8616.ARTIFACTS_WRITTEN)
        try:
            os.rename(staging, target)
        except OSError as error:
            if error.errno in _TAKEN_ERRNOS_8616:
                raise _AttemptTaken8616(attempt_id) from error
            raise
        published = True
    finally:
        if not published:
            shutil.rmtree(staging, ignore_errors=True)
    _sync_directory_8616(case_directory)
    reached(PublicationBarrier8616.RECORD_DURABLE)
    write_progress_8616(run, inventory)
    reached(PublicationBarrier8616.AFTER_PROGRESS)
    return target


def attempt_names_8616(run: pathlib.Path, case_id: str) -> tuple[str, ...]:
    """Return the attempt directories of one case in identifier order; staging directories are not attempts."""
    case_directory = run / case_id
    if not case_directory.is_dir():
        return ()
    return tuple(
        sorted(
            item.name for item in case_directory.iterdir() if item.is_dir() and _ATTEMPT_NAME_8616.fullmatch(item.name)
        )
    )


def attempt_kind_8616(run: pathlib.Path, case_id: str, attempt_id: str) -> AttemptKind8616:
    """Return the kind of one published attempt from its manifest alone; its payload is not verified here."""
    location = f"{case_id}/{attempt_id}/{MANIFEST_FILE_8616}"
    return ManifestRecord8616.from_json(
        _read_json_8616(attempt_directory_8616(run, case_id, attempt_id) / MANIFEST_FILE_8616), location
    ).kind


def _attempt_history_8616(run: pathlib.Path, case_id: str) -> tuple[tuple[str, AttemptKind8616], ...]:
    """Return the published attempts of one case in identifier order with their kinds."""
    case_directory = run / case_id
    if not case_directory.is_dir():
        return ()
    history: list[tuple[str, AttemptKind8616]] = []
    for item in sorted(case_directory.iterdir()):
        if not _ATTEMPT_NAME_8616.fullmatch(item.name):
            continue
        manifest = ManifestRecord8616.from_json(
            _read_json_8616(item / MANIFEST_FILE_8616), f"{case_id}/{item.name}/{MANIFEST_FILE_8616}"
        )
        history.append((item.name, manifest.kind))
    return tuple(history)


def _published_cases_8616(run: pathlib.Path) -> tuple[str, ...]:
    """Return the case directories of one run that hold at least one attempt directory."""
    if not run.is_dir():
        return ()
    return tuple(
        sorted(
            item.name
            for item in run.iterdir()
            if item.is_dir()
            and _IDENTIFIER_NAME_8616.fullmatch(item.name)
            and any(peer.is_dir() and _ATTEMPT_NAME_8616.fullmatch(peer.name) for peer in item.iterdir())
        )
    )


def rebuild_progress_8616(
    run: pathlib.Path, inventory: Sequence[str], running: Sequence[str] = ()
) -> ProgressRecord8616:
    """Rebuild the run progress from published attempts; anything unpublished stays pending.

    Without a declared inventory the published case directories are the
    inventory, so a progress record never silently loses an attempt.
    """
    inventory = tuple(inventory) or _published_cases_8616(run)
    run_id = bundle_identifier_8616(run.name, "run")
    positions: list[InventoryPosition8616] = []
    for index, case_id in enumerate(inventory):
        history = _attempt_history_8616(run, case_id)
        final = [name for name, kind in history if kind not in _OBSERVATION_KINDS_8616]
        state = (
            InventoryState8616.RUNNING
            if case_id in running
            else (InventoryState8616.TERMINAL if final else InventoryState8616.PENDING)
        )
        positions.append(
            InventoryPosition8616(
                index, case_id, state, final[-1] if final else None, tuple(name for name, _kind in history)
            )
        )
    return ProgressRecord8616(SCHEMA_VERSION, run_id, tuple(inventory), tuple(positions))


def write_progress_8616(run: pathlib.Path, inventory: Sequence[str], running: Sequence[str] = ()) -> ProgressRecord8616:
    """Rebuild ``progress.json`` from published attempts and replace it atomically.

    Each writer stages under a name of its own that no other writer shares,
    so two writers in one process or one that died staging leave the record of
    the other intact.
    """
    progress = rebuild_progress_8616(run, inventory, running)
    descriptor, staged = tempfile.mkstemp(prefix=f".{PROGRESS_FILE_8616}.", dir=run)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            _synced_write_8616(handle, _json_bytes_8616(progress.to_json()))
        os.replace(staged, run / PROGRESS_FILE_8616)
    finally:
        # A write that failed leaves no partial staging file; after the rename the staged name is gone.
        pathlib.Path(staged).unlink(missing_ok=True)
    _sync_directory_8616(run)
    return progress


def _check_identity_8616(run_id: str, case_id: str, attempt_id: str, record: IdentifiedRecord8616) -> None:
    """Refuse a manifest whose identity differs from the directory it was read from."""
    if (record.run, record.case, record.attempt) != (run_id, case_id, attempt_id):
        raise BundleError8616(
            BundleErrorKind8616.INVALID_VALUE,
            MANIFEST_FILE_8616,
            f"record names {record.run}/{record.case}/{record.attempt} inside {run_id}/{case_id}/{attempt_id}",
        )


class IdentifiedRecord8616(Protocol):
    """Any attempt record that carries the identity of its attempt."""

    @property
    def run(self) -> str:
        """Return the run identifier the record belongs to."""
        ...

    @property
    def case(self) -> str:
        """Return the case identifier the record belongs to."""
        ...

    @property
    def attempt(self) -> str:
        """Return the attempt identifier the record belongs to."""
        ...


def _verify_artifacts_8616(path: pathlib.Path, prefix: str, manifest: ManifestRecord8616) -> None:
    """Refuse an unknown, missing, altered or required-but-absent artifact of one attempt."""
    listed = dict(manifest.artifacts)
    required_files: tuple[str, ...] = (
        (RESULT_FILE_8616,) if manifest.kind in _OBSERVATION_KINDS_8616 else (OBLIGATION_FILE_8616, RESULT_FILE_8616)
    )
    for required in required_files:
        if required not in listed:
            raise BundleError8616(
                BundleErrorKind8616.MISSING_FIELD, f"{prefix}{MANIFEST_FILE_8616}.artifacts", f"{required} is required"
            )
    for name, digest in manifest.artifacts:
        if name not in ATTEMPT_FILE_8616:
            raise BundleError8616(
                BundleErrorKind8616.INVALID_VALUE,
                f"{prefix}{MANIFEST_FILE_8616}.artifacts",
                f"{name!r} is not an attempt artifact",
            )
        artifact = path / name
        if not artifact.is_file():
            raise BundleError8616(BundleErrorKind8616.MISSING_FILE, f"{prefix}{name}", "listed artifact is missing")
        if _digest_bytes_8616(artifact.read_bytes()) != digest:
            raise BundleError8616(
                BundleErrorKind8616.DIGEST_MISMATCH, f"{prefix}{name}", "artifact content differs from its digest"
            )


def _load_8616(path: pathlib.Path, run_id: str, case_id: str, attempt_id: str) -> AttemptBundle8616:
    """Load and validate one attempt directory against its own manifest."""
    if not path.is_dir():
        raise BundleError8616(
            BundleErrorKind8616.MISSING_FILE, "attempt", f"{case_id}/{attempt_id} is not a published attempt"
        )
    manifest = ManifestRecord8616.from_json(
        _read_json_8616(path / MANIFEST_FILE_8616), f"{case_id}/{attempt_id}/{MANIFEST_FILE_8616}"
    )
    _check_identity_8616(run_id, case_id, attempt_id, manifest)
    prefix = f"{case_id}/{attempt_id}/"
    _verify_artifacts_8616(path, prefix, manifest)
    obligations = None
    if OBLIGATION_FILE_8616 in dict(manifest.artifacts):
        obligations = ObligationsRecord8616.from_json(
            _read_json_8616(path / OBLIGATION_FILE_8616), prefix + OBLIGATION_FILE_8616
        )
    result = ResultRecord8616.from_json(_read_json_8616(path / RESULT_FILE_8616), prefix + RESULT_FILE_8616)
    witness = None
    if WITNESS_FILE_8616 in dict(manifest.artifacts):
        witness = WitnessRecord8616.from_json(_read_json_8616(path / WITNESS_FILE_8616), prefix + WITNESS_FILE_8616)
        _check_identity_8616(run_id, case_id, attempt_id, witness)
    _check_identity_8616(run_id, case_id, attempt_id, result)
    if obligations is not None:
        _check_identity_8616(run_id, case_id, attempt_id, obligations)
    decoded = obligations is not None and any(
        item.status is ObligationStatus8616.COUNTEREXAMPLE for item in obligations.obligations
    )
    if decoded and witness is None and manifest.kind in {AttemptKind8616.CHECK, AttemptKind8616.REDUCE}:
        raise BundleError8616(
            BundleErrorKind8616.MISSING_FIELD, prefix + WITNESS_FILE_8616, "a decoded counterexample requires a witness"
        )
    query_smt2 = None
    if QUERY_FILE_8616 in dict(manifest.artifacts):
        try:
            query_smt2 = (path / QUERY_FILE_8616).read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise BundleError8616(
                BundleErrorKind8616.INVALID_VALUE, prefix + QUERY_FILE_8616, f"not UTF-8 text: {error}"
            ) from error
    return AttemptBundle8616(
        path, manifest, None if obligations is None else obligations.obligations, witness, result, query_smt2
    )


def load_attempt_8616(run: pathlib.Path, case_id: str, attempt_id: str) -> AttemptBundle8616:
    """Load one published attempt of a run directory."""
    case_id = bundle_identifier_8616(case_id, "case")
    attempt_id = attempt_identifier_8616(attempt_id, "attempt")
    return _load_8616(
        attempt_directory_8616(run, case_id, attempt_id), bundle_identifier_8616(run.name, "run"), case_id, attempt_id
    )


def load_attempt_path_8616(path: pathlib.Path) -> AttemptBundle8616:
    """Load one published attempt addressed as ``<run>/<case>/<attempt>``."""
    resolved = path.resolve()
    return _load_8616(
        resolved,
        bundle_identifier_8616(resolved.parent.parent.name, "run"),
        bundle_identifier_8616(resolved.parent.name, "case"),
        attempt_identifier_8616(resolved.name, "attempt"),
    )
