"""Binary signature evidence is not source/debug assistance."""

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from inertia.cli.lst_extract import LSTMetadata
from inertia.cli.metadata_evidence import has_only_binary_signatures
from inertia.cli.work_items import recovery_evidence_line


def _signatures():
    return LSTMetadata(
        data_labels={}, code_labels={0x100: "runtime"},
        code_ranges={0x100: (0x100, 0x110)},
        signature_code_addrs=frozenset({0x100}), source_format="signature_catalog",
    )


def test_signature_only_evidence_is_reported_as_binary():
    metadata = _signatures()
    assert has_only_binary_signatures(metadata)
    message = recovery_evidence_line(Path("APP.EXE"), metadata)
    assert "pure binary recovery mode" in message
    assert "binary signatures" in message
    assert "sidecar-assisted" not in message


@pytest.mark.parametrize("fields", [
    {"data_labels": {4: "global"}},
    {"code_labels": {0x100: "runtime", 0x200: "application"}},
    {"code_ranges": {0x200: (0x200, 0x220)}},
    {"function_entry_addrs": frozenset({0x200})},
    {"cod_path": "APP.COD"},
    {"debug_source_files": ("APP.C",)},
    {"debug_line_map": {0x100: (0, 7)}},
    {"struct_names": ("state",)},
])
def test_source_evidence_is_never_reported_as_signature_only(fields):
    assert not has_only_binary_signatures(replace(_signatures(), **fields))


@pytest.mark.parametrize("metadata", [None, object(), LSTMetadata({}, {})])
def test_missing_or_unknown_record_does_not_prove_signature_only(metadata):
    assert not has_only_binary_signatures(metadata)


@pytest.mark.parametrize("local_hint", ["none", "lst", "cod"])
def test_clean_retry_requires_distinct_sidecar_evidence(local_hint):
    """A clean attempt already consumed the signature catalog, even on a failed sweep."""
    from inertia.cli import cli_core

    args = SimpleNamespace(addr=None)
    project = SimpleNamespace(arch=SimpleNamespace(name="86_16"))
    failed = cli_core.FunctionWorkResult(
        index=1, status="validation_failed", payload=None, debug_output="",
        function=None, function_cfg=None,
        execution_origin=cli_core.FunctionWorkExecutionOrigin8616.CLEAN_PROCESS,
    )
    metadata = _signatures()
    if local_hint == "lst":
        metadata = replace(metadata, function_entry_addrs=frozenset({0x120}))
    cod = object() if local_hint == "cod" else None
    expected = local_hint != "none"
    assert cli_core._retry_gate_allows_candidate_8616(failed, args, project, metadata, cod) is expected
    assert cli_core._validation_failed_retry_gate_8616(args, project, failed, metadata, cod) is expected


def test_signature_catalog_cannot_request_a_fresh_sidecar_cfg(monkeypatch):
    """Do not rebuild a truncated function from library labels alone."""
    from inertia.cli import cli_core

    def unexpected_project(*args, **kwargs):
        pytest.fail("signature-only retry requested fresh project recovery")

    monkeypatch.setattr(cli_core, "_build_project", unexpected_project)
    project = SimpleNamespace(arch=SimpleNamespace(name="86_16"), entry=0x1000)
    candidate = SimpleNamespace(addr=0x12CD, name="sub_12cd", project=project, info={})
    assert cli_core._fresh_sidecar_retry_work_item_8616(
        item=cli_core.FunctionWorkItem(index=1, function=candidate, function_cfg=object()),
        project=project,
        args=SimpleNamespace(addr=None, binary=Path("PROG.EXE"), c_target="msc-dos"),
        lst_metadata=_signatures(),
    ) is None
