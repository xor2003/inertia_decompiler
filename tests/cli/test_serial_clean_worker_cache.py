"""Tests for content-addressed serial clean-worker result reuse."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import inertia.cli.cache as cache_module
import inertia.cli.cli_core as cli_core
import inertia.cli.serial_worker_cache as worker_cache
from inertia.cli.direct_addr_failure_family import build_failure_family_snapshot
from inertia.semantics.segment_program_layout_codec import (
    segment_program_function_evidence_from_record_8616,
)


def _stable_tail_validation() -> dict[str, object]:
    return {
        "structuring": {"status": "stable", "mode": "unchanged", "changed": False},
        "postprocess": {"status": "stable", "mode": "unchanged", "changed": False},
    }


def _result_record(payload: str) -> dict[str, object]:
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {
        "schema": cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
        "status": "ok",
        "payload": payload,
        "partial_payload": None,
        "tail_validation": _stable_tail_validation(),
        "elapsed": 12.5,
        "failure_stage": None,
        "block_count": 4,
        "byte_count": 16,
        "skip_heavy_fallbacks": False,
        "same_family_retry_stops": 0,
        "fallback_family_labels": [],
        "failure_family_snapshot": build_failure_family_snapshot(
            status="ok",
            failure_stage=None,
            fallback_kind="direct_addr",
            tail_validation_verdict="passed",
            artifact_path="0x1000:sub_1000",
        ).to_record(),
        "validated_payload_hash": digest,
        "gcc_checked_payload_hash": digest,
        "segment_program_function_evidence": _segment_evidence_record(),
    }


def _segment_evidence_record() -> dict[str, object]:
    return {
        "schema": 1,
        "function_addr": 0x1000,
        "entry_requirements": [],
        "accesses": [],
        "local_clobbered_registers": [],
        "restored_registers": [],
        "control_transfers": [],
        "declared_call_consumptions": [],
        "summary": {
            "raw_fact_count": 0,
            "normalized_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "failure_count": 0,
        },
    }


def _cache_inputs(binary: Path, *, addr: int = 0x1000, evidence: str = "evidence") -> worker_cache.SerialWorkerCacheInputs8616:
    return worker_cache.SerialWorkerCacheInputs8616(
        binary_path=binary,
        requested_addr=addr,
        recovery_addr=addr,
        timeout=60,
        window=0x200,
        base_addr=0x1000,
        entry_point=0x1000,
        c_target="portable-flat",
        api_style="modern",
        pat_backend="hyperscan",
        blob=False,
        signature_catalog=None,
        evidence_sha256=hashlib.sha256(evidence.encode("utf-8")).hexdigest(),
        semantic_environment=(),
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )


def _redirect_cache(monkeypatch, cache_dir: Path) -> None:
    monkeypatch.setattr(cache_module, "DECOMPILATION_CACHE_DIR", cache_dir)
    monkeypatch.setattr(worker_cache, "DECOMPILATION_CACHE_DIR", cache_dir)


def test_serial_worker_cache_reuses_only_closed_acceptance(monkeypatch, tmp_path):
    _redirect_cache(monkeypatch, tmp_path / "cache")
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x00\x01")
    inputs = _cache_inputs(binary)
    miss = worker_cache.load_serial_worker_cache_8616(inputs, enabled=True)
    record = _result_record("int sub_1000(void) { return 0; }")

    assert miss.verdict is worker_cache.SerialWorkerCacheVerdict8616.MISS
    assert worker_cache.store_serial_worker_cache_8616(
        miss,
        record,
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )
    hit = worker_cache.load_serial_worker_cache_8616(inputs, enabled=True)
    assert hit.verdict is worker_cache.SerialWorkerCacheVerdict8616.HIT
    assert hit.record == record

    missing_evidence = dict(record)
    missing_evidence["segment_program_function_evidence"] = None
    missing_inputs = _cache_inputs(binary, addr=0x1008)
    missing_miss = worker_cache.load_serial_worker_cache_8616(missing_inputs, enabled=True)
    assert not worker_cache.store_serial_worker_cache_8616(
        missing_miss,
        missing_evidence,
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )

    mismatched_inputs = _cache_inputs(binary, addr=0x100C)
    mismatched_miss = worker_cache.load_serial_worker_cache_8616(mismatched_inputs, enabled=True)
    assert worker_cache.store_serial_worker_cache_8616(
        mismatched_miss,
        record,
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )
    assert worker_cache.load_serial_worker_cache_8616(
        mismatched_inputs,
        enabled=True,
    ).verdict is worker_cache.SerialWorkerCacheVerdict8616.REFUSED

    bad_record = dict(record)
    bad_record["payload"] = "int sub_1000(void) { return 1; }"
    bad_inputs = _cache_inputs(binary, addr=0x1010)
    bad_miss = worker_cache.load_serial_worker_cache_8616(bad_inputs, enabled=True)
    assert not worker_cache.store_serial_worker_cache_8616(
        bad_miss,
        bad_record,
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )

    missing_diagnostics = dict(record)
    missing_diagnostics.pop("failure_family_snapshot")
    missing_diagnostics_inputs = _cache_inputs(binary, addr=0x1014)
    missing_diagnostics_miss = worker_cache.load_serial_worker_cache_8616(
        missing_diagnostics_inputs,
        enabled=True,
    )
    assert not worker_cache.store_serial_worker_cache_8616(
        missing_diagnostics_miss,
        missing_diagnostics,
        result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
    )


def test_serial_worker_cache_key_tracks_evidence_and_semantic_environment(tmp_path):
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x00\x01")
    first = _cache_inputs(binary, evidence="first")
    second = _cache_inputs(binary, evidence="second")
    semantic = replace(first, semantic_environment=(("INERTIA_EXPERIMENT", "1"),))

    assert worker_cache.build_serial_worker_cache_key_8616(first) != worker_cache.build_serial_worker_cache_key_8616(second)
    assert worker_cache.build_serial_worker_cache_key_8616(first) != worker_cache.build_serial_worker_cache_key_8616(semantic)
    assert worker_cache.semantic_worker_environment_8616(
        {
            "INERTIA_EXPERIMENT": "1",
            "INERTIA_ALLOW_PARALLEL_MSC6_WORKERS": "1",
            "INERTIA_OTEL_SPANS": "1",
            "INERTIA_SERIAL_CLEAN_WORKER_RESULT": "/tmp/result.json",
        }
    ) == (("INERTIA_EXPERIMENT", "1"),)


def test_serial_worker_cache_prunes_only_its_namespace(monkeypatch, tmp_path):
    cache_dir = tmp_path / "cache"
    _redirect_cache(monkeypatch, cache_dir)
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x00\x01")
    record = _result_record("int sub(void) { return 0; }")
    unrelated = cache_dir / "other" / "keep.json"
    unrelated.parent.mkdir(parents=True)
    unrelated.write_text("{}", encoding="utf-8")

    for addr in (0x1000, 0x1010, 0x1020):
        miss = worker_cache.load_serial_worker_cache_8616(_cache_inputs(binary, addr=addr), enabled=True)
        assert worker_cache.store_serial_worker_cache_8616(
            miss,
            record,
            result_schema=cli_core._SERIAL_CLEAN_WORKER_RESULT_SCHEMA_8616,
            max_entries=2,
        )

    assert len(list((cache_dir / worker_cache.SERIAL_WORKER_CACHE_NAMESPACE_8616).glob("*.json"))) == 2
    assert unrelated.exists()


def test_clean_worker_parent_reuses_validated_result_without_second_process(monkeypatch, tmp_path):
    _redirect_cache(monkeypatch, tmp_path / "cache")
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x00\x01")
    args = SimpleNamespace(
        binary=binary,
        window=0x200,
        base_addr=0x1000,
        entry_point=0x1000,
        c_target="portable-flat",
        api_style="modern",
        pat_backend="hyperscan",
        blob=False,
        signature_catalog=None,
        trace_c_stages=False,
        declared_call_effects=(),
        real16_declared_input=None,
        dump_layers=False,
        dump_layer_dir=tmp_path / "layers",
        dump_layer_filter="",
    )
    code = b"\x90" * 16 + bytes.fromhex("558bec5dc3")
    project = SimpleNamespace(
        arch=SimpleNamespace(name="86_16"), entry=0x1000,
        loader=SimpleNamespace(memory=SimpleNamespace(load=lambda start, size: code[:size])),
    )
    metadata = SimpleNamespace(code_ranges={0x0FF0: (0x0FF0, 0x1005)}, absolute_addrs=True, code_labels={0x1000: "sub_1000"})
    context = SimpleNamespace(args=args, project=project, lst_metadata=metadata)
    item = cli_core.FunctionWorkItem(
        index=1,
        function_cfg=SimpleNamespace(),
        function=SimpleNamespace(addr=0x0FF0),
        recovery_addr=0x0FF0,
    )
    payload = "int sub_1000(void) { return 0; }"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    process_count = 0

    def fake_run(command, **kwargs):
        nonlocal process_count
        process_count += 1
        result_path = Path(kwargs["env"][cli_core._SERIAL_CLEAN_WORKER_RESULT_ENV_8616])
        monkeypatch.setenv(cli_core._SERIAL_CLEAN_WORKER_RESULT_ENV_8616, str(result_path))
        cli_core._write_serial_clean_worker_result_8616(
            cli_core.FunctionWorkResult(
                index=1,
                status="ok",
                payload=payload,
                debug_output="",
                function=None,
                function_cfg=None,
                tail_validation=_stable_tail_validation(),
                validated_payload_hash=digest,
                gcc_checked_payload_hash=digest,
                failure_family_snapshot=build_failure_family_snapshot(
                    status="ok",
                    failure_stage=None,
                    fallback_kind="direct_addr",
                    tail_validation_verdict="passed",
                    artifact_path="0x1000:sub_1000",
                ),
                segment_program_function_evidence=segment_program_function_evidence_from_record_8616(
                    _segment_evidence_record()
                ),
            )
        )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="child diagnostic\n")

    monkeypatch.setattr(cli_core, "run_captured_subprocess_tree", fake_run)
    monkeypatch.setattr(cli_core, "_ARCHITECTURE_GUARD_STATUS_8616", True)

    first = cli_core._run_serial_clean_process_work_item_8616(context, item, timeout=60)
    cached_only = cli_core._run_serial_clean_process_work_item_8616(
        context,
        item,
        timeout=60,
        cache_only=True,
    )
    missing_only = cli_core._run_serial_clean_process_work_item_8616(
        context,
        item,
        timeout=61,
        cache_only=True,
    )
    second = cli_core._run_serial_clean_process_work_item_8616(context, item, timeout=60)

    assert first.status == "ok"
    assert not first.from_cache
    assert cached_only is not None
    assert cached_only.from_cache
    assert missing_only is None
    assert second.status == "ok"
    assert second.from_cache
    assert second.payload == first.payload
    assert second.failure_family_snapshot == first.failure_family_snapshot
    assert "cache hit" in second.debug_output
    assert process_count == 1
    assert os.environ[cli_core._SERIAL_CLEAN_WORKER_RESULT_ENV_8616]


def test_serial_worker_cache_capacity_covers_large_whole_binary_sweeps() -> None:
    assert worker_cache.SERIAL_WORKER_CACHE_MAX_ENTRIES_8616 >= 4096


def test_canonical_clean_cache_preflight_refuses_miss_without_emitting(monkeypatch, capsys):
    canonical = cli_core.DirectAddrCanonicalization8616(
        requested_addr=0x10554,
        canonical_addr=0x10560,
        region=(0x10554, 0x10672),
        name="InitBars",
    )
    monkeypatch.setattr(
        cli_core,
        "_run_serial_clean_process_work_item_8616",
        lambda *_args, **_kwargs: None,
    )

    status = cli_core._run_canonicalized_direct_clean_worker_8616(
        SimpleNamespace(),
        SimpleNamespace(timeout=60),
        SimpleNamespace(),
        canonical,
        function_label="InitBars",
        cache_only=True,
    )

    captured = capsys.readouterr()
    assert status is None
    assert captured.out == ""
    assert captured.err == ""


def test_serial_clean_worker_bypasses_parent_owned_direct_lock(monkeypatch):
    lock_key = {"kind": "direct_addr_work", "addr": 0x102E0}
    monkeypatch.delenv(cli_core._SERIAL_CLEAN_WORKER_RESULT_ENV_8616, raising=False)

    assert cli_core._direct_addr_work_requires_parent_lock_8616(lock_key)

    monkeypatch.setenv(cli_core._SERIAL_CLEAN_WORKER_RESULT_ENV_8616, "/tmp/worker-result.json")

    assert not cli_core._direct_addr_work_requires_parent_lock_8616(lock_key)


@pytest.mark.parametrize(
    ("returncode", "diagnostics", "status", "stage", "skip"),
    [
        (None, "", "timeout", "clean_process_decompilation", True),
        (1, '[inertia-terminal] {"schema": 1, "status": "timeout"}\n', "timeout", "clean_process_decompilation", True),
        (0, '[inertia-terminal] {"schema": 1, "status": "timeout"}\n', "timeout", "clean_process_decompilation", True),
        (1, "worker timed out (unstructured prose)\n", "error", "clean_process_decompilation", False),
        (1, '[inertia-terminal] {"schema": 2, "status": "timeout"}\n', "error", "clean_process_protocol", False),
        (1, '[inertia-terminal] not-json\n', "error", "clean_process_protocol", False),
    ],
)
def test_clean_worker_terminal_failure_transport(
    monkeypatch, tmp_path, returncode, diagnostics, status, stage, skip
):
    """Child terminal records survive failed process transport without prose guessing."""
    from inertia.cli import failure_diagnostics as reports

    reports.reset_failure_diagnostics_for_tests_8616()
    _redirect_cache(monkeypatch, tmp_path / "cache")
    binary = tmp_path / "sample.exe"
    binary.write_bytes(b"MZ\x00\x01")
    args = SimpleNamespace(
        binary=binary, window=0x200, base_addr=0x1000, entry_point=0x1000,
        c_target="portable-flat", api_style="modern", pat_backend="hyperscan",
        blob=False, signature_catalog=None, trace_c_stages=False,
        declared_call_effects=(), dump_layers=False, dump_layer_dir=tmp_path / "layers",
        real16_declared_input=None,
        dump_layer_filter="",
    )
    context = SimpleNamespace(args=args, project=SimpleNamespace(), lst_metadata=None)
    item = cli_core.FunctionWorkItem(
        index=1, function_cfg=SimpleNamespace(), function=SimpleNamespace(addr=0x1000, name="target"),
        recovery_addr=0x1000,
    )
    monkeypatch.setattr(cli_core, "_canonicalize_direct_addr_from_sidecar_padding_8616", lambda *_: None)
    monkeypatch.setattr(
        cli_core, "run_captured_subprocess_tree",
        lambda command, **kwargs: subprocess.CompletedProcess(command, returncode, stdout="", stderr=diagnostics),
    )
    if returncode is None:
        def expire(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        monkeypatch.setattr(cli_core, "run_captured_subprocess_tree", expire)
    result = cli_core._run_serial_clean_process_work_item_8616(context, item, timeout=60)
    assert result is not None
    assert result.status == status
    assert result.failure_stage == stage
    assert result.skip_heavy_fallbacks is skip
    assert result.debug_output == diagnostics
    assert result.execution_origin is cli_core.FunctionWorkExecutionOrigin8616.CLEAN_PROCESS
    if status == "timeout":
        for _ in range(2):
            reports.merge_result_diagnostics_8616(result, function_addr=0x1000, function_name="target")
        failures = reports.build_failure_diagnostics_report_8616()["failures"]
        assert len(failures) == 1
        deadline = failures[0]["details"]["deadline"]
        assert deadline["source"] == ("parent_watchdog" if returncode is None else "worker_terminal")
        assert deadline["requested_seconds"] == 60
        assert deadline["outer_limit_seconds"] == 105
        assert failures[0]["function_name"] == "target"
    reports.reset_failure_diagnostics_for_tests_8616()
    assert not list((tmp_path / "cache").rglob("*.json"))


@pytest.mark.parametrize("skip", [False, True])
def test_known_nonoptimized_fallback_respects_terminal_skip(monkeypatch, skip):
    """A terminal work-item skip stops the early known-function recovery lane."""
    function = SimpleNamespace(addr=0x1000)
    item = cli_core.FunctionWorkItem(index=1, function=function, function_cfg=object())
    result = cli_core.FunctionWorkResult(
        index=1, status="timeout", payload="terminal child timeout", debug_output="",
        function=function, function_cfg=item.function_cfg, skip_heavy_fallbacks=skip,
    )
    calls = []

    def recover(*args, **kwargs):
        if skip:
            pytest.fail("terminal skip retried heavy known-function decompilation")
        calls.append((args, kwargs))
        return None

    monkeypatch.setattr(cli_core, "_try_decompile_non_optimized_known_function", recover)
    monkeypatch.setattr(cli_core, "_copy_function_project_tv_attrs_8616", lambda *_: None)
    outcome = cli_core._known_nonopt_fallback_8616(
        item=item, result=result, function=function, function_project=object(),
        function_lst_metadata=None,
        args=SimpleNamespace(timeout=60, api_style="modern", binary=Path("sample.exe")),
        project=object(), cod_metadata=None, fallback_tail_validation_by_index={},
        emitted_problem=False, emit_timeout_delay_line=lambda: None,
        decompiled_local=0, failed_local=0,
    )
    assert outcome == (None, None)
    assert len(calls) == (0 if skip else 1)


@pytest.mark.parametrize("skip", [False, True])
@pytest.mark.parametrize("sidecar", ["lst", "cod"])
@pytest.mark.parametrize("partial", [None, "int partial(void) { return 1; }"])
def test_emission_terminal_skip_blocks_preemission_retry(monkeypatch, skip, sidecar, partial, capsys, tmp_path):
    """Terminal skip survives the complete emission entry point even with sidecars."""
    project = SimpleNamespace(arch=SimpleNamespace(name="86_16"))
    function = SimpleNamespace(addr=0x1000, name="sub_1000", project=project)
    item = cli_core.FunctionWorkItem(index=1, function=function, function_cfg=object())
    result = cli_core.FunctionWorkResult(
        index=1, status="timeout", payload="terminal child timeout", debug_output="",
        function=function, function_cfg=item.function_cfg,
        skip_heavy_fallbacks=skip, partial_payload=partial,
        execution_origin=cli_core.FunctionWorkExecutionOrigin8616.CLEAN_PROCESS,
    )
    calls = []

    def retry(**kwargs):
        if skip:
            pytest.fail("terminal skip retried before emission fallback guards")
        calls.append(kwargs)
        return True

    monkeypatch.setattr(cli_core, "_try_emit_retry_recovered_candidate_8616", retry)
    def fallback(**kwargs):
        assert kwargs["result"].partial_payload == partial
        assert kwargs["result"].skip_heavy_fallbacks is skip
        return (0, 1)

    monkeypatch.setattr(cli_core, "_emit_function_result_fallback_lanes_8616", fallback)
    metadata = object()
    outcome = cli_core._emit_function_result(
        item, result, project=project,
        args=SimpleNamespace(addr=None, show_asm=False, timeout=60, output_c_dir=None, binary=tmp_path / "test.exe", alternate_source_c=False),
        lst_metadata=metadata if sidecar == "lst" else None,
        cod_metadata=metadata if sidecar == "cod" else None,
        synthetic_globals=None, precise_sidecar_regions=False,
        allow_heavy_fallbacks=False, interactive_stdout=False,
        use_serial_fork_per_function=False, fallback_tail_validation_by_index={},
    )
    assert outcome == ((0, 1) if skip else (1, 0))
    assert len(calls) == (0 if skip else 1)
    if partial is not None:
        assert capsys.readouterr().out.count(partial) == int(skip)


@pytest.mark.parametrize("skip", [False, True])
def test_validation_failed_retry_gate_respects_terminal_skip(skip):
    """Post-validation recovery shares the work item's explicit retry exclusion."""
    result = cli_core.FunctionWorkResult(
        index=1, status="ok", payload="int candidate(void) { return 0; }", debug_output="",
        function=None, function_cfg=None, skip_heavy_fallbacks=skip,
        execution_origin=cli_core.FunctionWorkExecutionOrigin8616.CLEAN_PROCESS,
    )
    assert cli_core._validation_failed_retry_gate_8616(
        SimpleNamespace(addr=None), SimpleNamespace(arch=SimpleNamespace(name="86_16")),
        result, object(), None,
    ) is (not skip)


def test_distinct_clean_worker_timeout_attempts_retain_separate_records() -> None:
    """Repeated emission of one timeout is distinct from a new attempt at that address."""
    from inertia.cli import failure_diagnostics as reports

    function = SimpleNamespace(addr=0x1000, name="target")
    item = cli_core.FunctionWorkItem(index=1, function=function, function_cfg=object())
    failed = cli_core.FunctionWorkResult(
        index=1, function=function, function_cfg=item.function_cfg, status="timeout",
        payload="deadline", debug_output="", failure_stage="decompilation",
        execution_origin=cli_core.FunctionWorkExecutionOrigin8616.CLEAN_PROCESS,
    )
    reports.reset_failure_diagnostics_for_tests_8616()
    try:
        for seconds in (15, 20):
            result = cli_core._attach_clean_worker_deadline_8616(
                failed, function.addr, seconds, seconds + 45, cli_core.CleanWorkerDeadlineSource8616.WORKER_RESULT,
            )
            assert cli_core._accept_with_diagnostics_8616(item, result, SimpleNamespace()) is result
            reports.merge_result_diagnostics_8616(result)
        failures = reports.build_failure_diagnostics_report_8616()["failures"]
        assert [entry["details"]["deadline"]["requested_seconds"] for entry in failures] == [15, 20]
        assert len({entry["record_id"] for entry in failures}) == 2
        assert all(entry["details"]["deadline"]["source"] == "worker_result" for entry in failures)
    finally:
        reports.reset_failure_diagnostics_for_tests_8616()
