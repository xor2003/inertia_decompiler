"""Semantic replay bundle: wire values, record validation, publication and the entry contract.

Controls: every wire decoder rejects a bad width, value, schema, field or
identifier with one typed cause; a published attempt is complete or absent;
a loaded attempt is checked against its own digests; and a witness outside the
real entry contract is refused before anything is replayed.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
from typing import BinaryIO

import pytest
import z3

from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryStatus8616,
)
from tools.dev.semantic_replay import SCHEMA_VERSION
from tools.dev.semantic_replay import bundle as bundle_module
from tools.dev.semantic_replay.bundle import (
    AttemptKind8616,
    CauseRecord8616,
    InventoryState8616,
    ObligationRecord8616,
    ObligationsRecord8616,
    PremiseRecord8616,
    ProgressRecord8616,
    Provenance8616,
    QueryRecord8616,
    QueryStepWire8616,
    ReplayStatus8616,
    ResultRecord8616,
    ViewReference8616,
    WitnessRecord8616,
    attempt_directory_8616,
    load_attempt_8616,
    load_attempt_path_8616,
    next_attempt_id_8616,
    publish_attempt_8616,
    rebuild_progress_8616,
    region_digest_8616,
    write_progress_8616,
)
from tools.dev.semantic_replay.entry_contract import (
    ADC16_ENTRY_CONTRACT_8616,
    WitnessRejection8616,
    WitnessRejectionKind8616,
    complete_witness_8616,
    validate_witness_8616,
)
from tools.dev.semantic_replay.fixtures import ADC16_ADDRESS, ADC16_BYTES, lift_region_8616
from tools.dev.semantic_replay.reference import CReferenceStatus8616, c_reference_result_8616
from tools.dev.semantic_replay.replay import WitnessReplay8616, replay_exit_code_8616, replay_result_8616
from tools.dev.semantic_replay.wire import (
    BitVectorWire8616,
    BundleError8616,
    BundleErrorKind8616,
    MemoryCellWire8616,
    record_from_json_8616,
)

DIGEST = "0" * 64
PROVENANCE = Provenance8616("be63aa309", ("inertia/x.py",), (("z3", "4.13.0"),))


def _step(status: QueryStatus8616 = QueryStatus8616.NOT_RUN) -> QueryStepWire8616:
    return QueryStepWire8616(status, QueryCause8616.NOT_RUN if status is QueryStatus8616.NOT_RUN else QueryCause8616.DECIDED, "", 0.0)


def _query() -> QueryRecord8616:
    return QueryRecord8616(_step(), _step(), None, DIGEST, 10, None, "no solver ran", ())


def _view() -> ViewReference8616:
    return ViewReference8616("typed-ir", DIGEST, 3, "0x1000", "0x1002")


def _obligation(name: str = "identity", status: ObligationStatus8616 = ObligationStatus8616.PROVED) -> ObligationRecord8616:
    return ObligationRecord8616(
        name, status.value, status, ComparisonMethod8616.DIRECT_QUERY, None, ("ax",), _view(), _view(),
        (PremiseRecord8616("entry:ax", "free-input", "symbolic-entry-state", 16),), (), (), None, _query(), None, None, None,
    )


def _result(**changes: object) -> ResultRecord8616:
    base = ResultRecord8616(
        SCHEMA_VERSION, "run", "adc16", "a0001", "widening", "focused", None, (), ReplayStatus8616.NOT_REQUESTED, "", (), 0, True,
        ("bytes->typed-ir",), (("obligations", 1),), 0, (), (), (), (),
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def _witness(**changes: object) -> WitnessRecord8616:
    base = WitnessRecord8616(
        SCHEMA_VERSION, "run", "adc16", "a0001", "lost_carry", (("ax", BitVectorWire8616(16, 0xFFFF)),),
        (("ax", BitVectorWire8616(16, 0xFFFF)),), (), ObligationStatus8616.COUNTEREXAMPLE, "dx", "adc16", None, (), (), "contract",
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def _publish(run: pathlib.Path, *, obligations: ObligationsRecord8616 | None, witness: WitnessRecord8616 | None, result: ResultRecord8616, kind: AttemptKind8616 = AttemptKind8616.CHECK, parent_attempt: str | None = None) -> pathlib.Path:
    return publish_attempt_8616(run, "adc16", kind=kind, obligations=obligations, witness=witness, result=result, provenance=PROVENANCE, parent_attempt=parent_attempt)


def _published(tmp_path: pathlib.Path) -> pathlib.Path:
    run = tmp_path / "run"
    return _publish(run, obligations=ObligationsRecord8616(SCHEMA_VERSION, "", "adc16", "", (_obligation(),)), witness=None, result=_result())


def test_wire_values_round_trip_and_reject_defects() -> None:
    cell = MemoryCellWire8616("ss", BitVectorWire8616(16, 0x7F00), 2, bytes.fromhex("cdab"), 0xFFFF)
    assert MemoryCellWire8616.from_json(cell.to_json()) == cell
    assert BitVectorWire8616.from_json({"width": 1, "hex": "1"}) == BitVectorWire8616(1, 1)
    rejected = [
        ({"width": 3, "hex": "0"}, BundleErrorKind8616.INVALID_WIDTH),
        ({"width": 16, "hex": "10000"}, BundleErrorKind8616.INVALID_VALUE),
        ({"width": 16, "hex": "ffff", "extra": 1}, BundleErrorKind8616.UNKNOWN_FIELD),
        ({"width": 16}, BundleErrorKind8616.MISSING_FIELD),
        ("ffff", BundleErrorKind8616.INVALID_VALUE),
    ]
    for value, kind in rejected:
        with pytest.raises(BundleError8616) as caught:
            BitVectorWire8616.from_json(value)
        assert caught.value.kind is kind
    for value, kind in (
        ({"space": "fs", "offset": {"width": 16, "hex": "0"}, "width": 1, "bytes": "00", "known_mask": "00"}, BundleErrorKind8616.INVALID_VALUE),
        ({"space": "ds", "offset": {"width": 16, "hex": "0"}, "width": 4, "bytes": "00000000", "known_mask": "00000000"}, BundleErrorKind8616.INVALID_WIDTH),
        ({"space": "ds", "offset": {"width": 16, "hex": "0"}, "width": 2, "bytes": "00", "known_mask": "0000"}, BundleErrorKind8616.INVALID_VALUE),
    ):
        with pytest.raises(BundleError8616) as caught:
            MemoryCellWire8616.from_json(value)
        assert caught.value.kind is kind
    with pytest.raises(BundleError8616):
        BitVectorWire8616(16, 1 << 16)


def test_records_round_trip_and_reject_schema_field_and_value_defects() -> None:
    result = _result()
    assert ResultRecord8616.from_json(result.to_json()) == result
    wire = result.to_json()
    unknown_schema = BundleErrorKind8616.UNKNOWN_SCHEMA
    for changed, kind in (
        ({**wire, "schema": SCHEMA_VERSION + 1}, unknown_schema),
        ({**wire, "surprise": 1}, BundleErrorKind8616.UNKNOWN_FIELD),
        ({key: value for key, value in wire.items() if key != "stage"}, BundleErrorKind8616.MISSING_FIELD),
        ({**wire, "replay_status": "maybe"}, BundleErrorKind8616.INVALID_VALUE),
        ({**wire, "attempt": "1"}, BundleErrorKind8616.INVALID_IDENTIFIER),
        ({**wire, "counts": {"obligations": "one"}}, BundleErrorKind8616.INVALID_VALUE),
    ):
        with pytest.raises(BundleError8616) as caught:
            record_from_json_8616(ResultRecord8616, changed, "result.json")
        assert caught.value.kind is kind, changed
    with pytest.raises(BundleError8616) as caught:
        record_from_json_8616(WitnessRecord8616, {**_witness().to_json(), "inputs": {"ax": {"width": 12, "hex": "000"}}}, "witness.json")
    assert caught.value.kind is BundleErrorKind8616.INVALID_WIDTH
    with pytest.raises(BundleError8616) as caught:
        ProgressRecord8616.from_json({"schema": SCHEMA_VERSION, "run": "r", "inventory": ["adc16"], "positions": [{"position": 0, "case": "adc16", "state": "done", "selected": None, "history": []}]})
    assert caught.value.kind is BundleErrorKind8616.INVALID_VALUE


def test_publication_is_complete_or_absent_and_progress_is_rebuilt(tmp_path: pathlib.Path) -> None:
    path = _published(tmp_path)
    assert path == tmp_path / "run" / "adc16" / "a0001" and sorted(item.name for item in path.iterdir()) == ["manifest.json", "obligation.json", "result.json"]
    bundle = load_attempt_8616(tmp_path / "run", "adc16", "a0001")
    assert bundle.manifest.attempt == "a0001" and bundle.manifest.kind is AttemptKind8616.CHECK and bundle.obligations is not None
    assert bundle.obligations[0].status is ObligationStatus8616.PROVED and bundle.witness is None and bundle.query_smt2 is None
    assert load_attempt_path_8616(path) == bundle
    progress = ProgressRecord8616.from_json(json.loads((tmp_path / "run" / "progress.json").read_text()))
    assert progress.positions == (progress.positions[0],) and progress.positions[0].state is InventoryState8616.TERMINAL
    assert (progress.positions[0].selected, progress.positions[0].history) == ("a0001", ("a0001",))
    rebuilt = rebuild_progress_8616(tmp_path / "run", ("adc16", "later"))
    assert [item.state for item in rebuilt.positions] == [InventoryState8616.TERMINAL, InventoryState8616.PENDING]
    _publish(tmp_path / "run", obligations=None, witness=None, result=_result(), kind=AttemptKind8616.REPLAY)
    assert [item.kind for item in (load_attempt_8616(tmp_path / "run", "adc16", name).manifest for name in ("a0001", "a0002"))] == [AttemptKind8616.CHECK, AttemptKind8616.REPLAY]
    assert rebuild_progress_8616(tmp_path / "run", ("adc16",)).positions[0].selected == "a0001"


def test_an_interrupted_publication_leaves_no_attempt(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tools.dev.semantic_replay.bundle as bundle_module

    def fail_after_manifest(path: pathlib.Path, data: bytes) -> None:
        if path.name == "manifest.json":
            raise OSError("simulated process death")

    monkeypatch.setattr(bundle_module, "_write_file_8616", fail_after_manifest)
    run = tmp_path / "run"
    with pytest.raises(OSError, match="simulated"):
        _published(tmp_path)
    assert not (run / "adc16" / "a0001").exists()
    assert next_attempt_id_8616(run, "adc16") == "a0001"
    assert rebuild_progress_8616(run, ("adc16",)).positions[0].state is InventoryState8616.PENDING
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.MISSING_FILE


def test_loading_rejects_altered_missing_and_inconsistent_attempts(tmp_path: pathlib.Path) -> None:
    path = _published(tmp_path)
    run = tmp_path / "run"
    result_path = path / "result.json"
    saved = result_path.read_bytes()
    result_path.write_bytes(saved.replace(b'"widening"', b'"narrowing"'))
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.DIGEST_MISMATCH
    result_path.write_bytes(saved)
    (path / "obligation.json").unlink()
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.MISSING_FILE
    manifest = json.loads((path / "manifest.json").read_text())
    del manifest["artifacts"]["obligation.json"]
    (path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.MISSING_FIELD
    manifest["artifacts"]["notes.txt"] = DIGEST
    (path / "notes.txt").write_text("x")
    (path / "manifest.json").write_text(json.dumps({**manifest, "artifacts": {"result.json": manifest["artifacts"]["result.json"], "notes.txt": manifest["artifacts"]["notes.txt"], "obligation.json": DIGEST}}))
    (path / "obligation.json").write_text("{}")
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.INVALID_VALUE


def test_a_decoded_counterexample_requires_its_witness(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    _publish(run, obligations=ObligationsRecord8616(SCHEMA_VERSION, "", "adc16", "", (_obligation("lost_carry", ObligationStatus8616.COUNTEREXAMPLE),)), witness=None, result=_result())
    with pytest.raises(BundleError8616) as caught:
        load_attempt_8616(run, "adc16", "a0001")
    assert caught.value.kind is BundleErrorKind8616.MISSING_FIELD and "witness" in caught.value.detail


def test_identifiers_and_paths_cannot_escape_the_run(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    for case_id, attempt_id in (("../elsewhere", "a0001"), ("adc16", "a0001/.."), ("adc16", "A0001"), ("", "a0001"), ("adc16", ".staging-9-1")):
        with pytest.raises(BundleError8616) as caught:
            attempt_directory_8616(run, case_id, attempt_id)
        assert caught.value.kind is BundleErrorKind8616.INVALID_IDENTIFIER, (case_id, attempt_id)
    with pytest.raises(BundleError8616) as caught:
        publish_attempt_8616(tmp_path / "Bad Run", "adc16", kind=AttemptKind8616.CHECK, obligations=None, witness=None, result=_result(), provenance=PROVENANCE)
    assert caught.value.kind is BundleErrorKind8616.INVALID_IDENTIFIER
    path = _publish(run, obligations=None, witness=None, result=_result())
    with pytest.raises(BundleError8616) as caught:
        load_attempt_path_8616(path.parent)
    assert caught.value.kind is BundleErrorKind8616.INVALID_IDENTIFIER
    assert _publish(run, obligations=None, witness=None, result=_result()).name == "a0002"


def test_progress_writing_is_atomic_and_ignores_staging_directories(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tools.dev.semantic_replay.bundle as bundle_module

    run = tmp_path / "run"
    _published(tmp_path)
    (run / "adc16" / ".staging-a0002-777").mkdir()
    progress = write_progress_8616(run, ("adc16",), running=())
    assert progress.positions[0].history == ("a0001",)
    def fail_progress(handle: BinaryIO, data: bytes) -> None:
        """Fail the one staged write of the progress record."""
        raise OSError("simulated process death")

    monkeypatch.setattr(bundle_module, "_synced_write_8616", fail_progress)
    with pytest.raises(OSError, match="simulated"):
        write_progress_8616(run, ("adc16", "next"), running=("next",))
    monkeypatch.undo()
    # The record that stood is intact and the failed writer left no partial staging file behind.
    kept = ProgressRecord8616.from_json(json.loads((run / "progress.json").read_text()))
    assert kept.inventory == ("adc16",) and not [item for item in run.iterdir() if item.name.startswith(".progress")]
    # Two writers in one process stage under names of their own: neither reads or replaces the staging file of the other.
    names: list[str] = []
    real_replace = bundle_module.os.replace

    def record_replace(source: object, target: object) -> None:
        names.append(pathlib.Path(source).name)
        real_replace(source, target)

    monkeypatch.setattr(bundle_module.os, "replace", record_replace)
    write_progress_8616(run, ("adc16", "next"), running=("next",))
    write_progress_8616(run, ("adc16", "next"), running=("next",))
    assert len(set(names)) == 2 and all(name.startswith(".progress.json.") for name in names)
    running = write_progress_8616(run, ("adc16", "next"), running=("next",))
    assert [item.state for item in running.positions] == [InventoryState8616.TERMINAL, InventoryState8616.RUNNING]


def test_region_digest_follows_typed_content() -> None:
    source = lift_region_8616(ADC16_BYTES, ADC16_ADDRESS + 4)
    assert region_digest_8616(source) == region_digest_8616(tuple(source)) != region_digest_8616(source[:-1])


def test_entry_contract_rejects_what_the_owner_cannot_realize_and_records_completions() -> None:
    contract = ADC16_ENTRY_CONTRACT_8616
    rejected = (
        ({"ax": 1, "ip": 0}, WitnessRejectionKind8616.UNKNOWN_INPUT),
        ({"ax": 1, "sp": 0x100}, WitnessRejectionKind8616.FIXED_INPUT),
        ({"ax": 1 << 16}, WitnessRejectionKind8616.OUT_OF_RANGE),
        ({"ax": 1, "flags": 0x0002}, WitnessRejectionKind8616.UNREALIZABLE_FLAGS),
    )
    for witness, kind in rejected:
        with pytest.raises(WitnessRejection8616) as caught:
            validate_witness_8616(contract, witness)
        assert caught.value.kind is kind
    completed, recorded = complete_witness_8616(contract, {"ax": 5, "flags": 0x0FD5})
    assert completed == {"ax": 5, "flags": 0x0FD5, "bx": 0, "cx": 0, "dx": 0}
    assert recorded == ("completion:bx=0x0000", "completion:cx=0x0000", "completion:dx=0x0000")
    flags = z3.BitVec("entry_eflags", 16)
    (name, constraint), = contract.domain_constraints({"flags": flags})
    assert name == "entry-contract:flags_mask"
    assert z3.Solver().check(constraint, (flags & z3.BitVecVal(0x0002, 16)) != z3.BitVecVal(0, 16)) == z3.unsat
    assert z3.Solver().check(constraint, flags == z3.BitVecVal(contract.flags_mask, 16)) == z3.sat


def test_observation_results_keep_the_parent_evidence_and_map_exit_codes(tmp_path: pathlib.Path) -> None:
    path = _publish(tmp_path / "run", obligations=ObligationsRecord8616(SCHEMA_VERSION, "", "adc16", "", (_obligation("lost_carry", ObligationStatus8616.COUNTEREXAMPLE),)), witness=_witness(), result=_result(proof=CauseRecord8616(ObligationStatus8616.COUNTEREXAMPLE, "lost_carry", "dx", None, None, None, None, (), None), details=(("stage_note", "kept"),)), parent_attempt=None)
    parent = load_attempt_path_8616(path)
    replayed = replay_result_8616(parent, WitnessReplay8616(ReplayStatus8616.REPRODUCED, ReplayStatus8616.REPRODUCED, ReplayStatus8616.MISMATCH_WITH_MODEL, {"dx": 1}, "returned", 3, ""), milliseconds=1.5)
    assert replayed.proof == parent.result.proof and replayed.details[:1] == parent.result.details and replayed.controls_satisfied
    assert replayed.acceptance_exit == replay_exit_code_8616(WitnessReplay8616(ReplayStatus8616.REPRODUCED, ReplayStatus8616.REPRODUCED, ReplayStatus8616.MISMATCH_WITH_MODEL, {}, "returned", 3, "")) == 1
    unavailable = WitnessReplay8616(ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.UNAVAILABLE, {}, "not_run", 0, "")
    assert replay_exit_code_8616(unavailable) == 3 and not replay_result_8616(parent, unavailable, milliseconds=0.0).controls_satisfied
    assert replay_exit_code_8616(WitnessReplay8616(ReplayStatus8616.MISMATCH_WITH_MODEL, ReplayStatus8616.MISMATCH_WITH_MODEL, ReplayStatus8616.REPRODUCED, {}, "returned", 3, "")) == 1
    reference = c_reference_result_8616(parent, CReferenceStatus8616.AGREED, {"ax": 0}, "", milliseconds=0.2)
    assert reference.acceptance_exit == 0 and reference.details[-2] == ("c_reference", '{"ax": 0}')
    assert c_reference_result_8616(parent, CReferenceStatus8616.MISMATCH, {}, "", milliseconds=0.2).acceptance_exit == 3


@pytest.mark.parametrize("moment", ["before the existence check", "between the check and the rename"])
def test_a_concurrent_publisher_never_shares_an_attempt_identifier(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, moment: str) -> None:
    run = tmp_path / "run"
    assert _published(tmp_path).name == "a0001"
    obligations = ObligationsRecord8616(SCHEMA_VERSION, "", "adc16", "", (_obligation(),))
    rival = _result()
    if moment == "before the existence check":
        real_next = bundle_module.next_attempt_id_8616
        stale = real_next(run, "adc16")
        _publish(run, obligations=obligations, witness=None, result=rival)
        reads: list[str] = []

        def stale_once(run_directory: pathlib.Path, case_id: str) -> str:
            """Report the identifier chosen before the rival published, then the real one."""
            if not reads:
                reads.append("once")
                return stale
            return real_next(run_directory, case_id)

        monkeypatch.setattr(bundle_module, "next_attempt_id_8616", stale_once)
    else:
        real_rename = os.rename
        rival_published: list[str] = []

        def taken_late(source: pathlib.Path, target: pathlib.Path) -> None:
            """Let a rival publish under the chosen identifier just before the rename."""
            if not rival_published:
                rival_published.append("once")
                _publish(run, obligations=obligations, witness=None, result=rival)
            real_rename(source, target)

        monkeypatch.setattr(os, "rename", taken_late)

    published = _publish(run, obligations=obligations, witness=None, result=_result())
    assert published.name == "a0003"
    assert sorted(item.name for item in (run / "adc16").iterdir()) == ["a0001", "a0002", "a0003"]
    assert load_attempt_path_8616(run / "adc16" / "a0002").result == dataclasses.replace(rival, run="run", case="adc16", attempt="a0002")
    assert sorted(item.name for item in (run / "adc16").iterdir() if not item.name.startswith(".staging-")) == ["a0001", "a0002", "a0003"]
    assert [position.selected for position in rebuild_progress_8616(run, ("adc16",)).positions] == ["a0003"]


def test_an_always_taken_identifier_is_a_typed_publication_conflict(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = tmp_path / "run"
    _published(tmp_path)

    def always_taken(run_directory: pathlib.Path, case_id: str) -> str:
        """Keep reporting an identifier that a rival already occupies."""
        return "a0001"

    monkeypatch.setattr(bundle_module, "next_attempt_id_8616", always_taken)
    with pytest.raises(BundleError8616) as caught:
        _publish(run, obligations=ObligationsRecord8616(SCHEMA_VERSION, "", "adc16", "", (_obligation(),)), witness=None, result=_result())
    assert caught.value.kind is BundleErrorKind8616.PUBLISH_CONFLICT
    assert [item.name for item in (run / "adc16").iterdir()] == ["a0001"]
