"""Layer: IR tests.

Responsibility: pin the per-traversal invocation-domain verdict contract:
a verdict admitted inside the bounded traversal stays recallable after the
census work budget expires while its live evidence channels still
authenticate. Forced re-verification and never-admitted identities remain
work-gated, recursive revisits stay refused, and a positive whose coverage
or boot evidence no longer authenticates is withdrawn — never served as
stale authority. The portable contract tests build domains and coverage
from synthetic bytes; the CMP16S declared corpus integration stays under
its own skipif. This prerequisite does not establish generated-C,
same-toolchain rebuild or whole-program round-trip coverage.
"""
from __future__ import annotations

import dataclasses
import time
from pathlib import Path

import pytest

from inertia.cli.real16_declared_project import build_declared_project_8616
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.frontend_function_boundary import (
    exact_function_range_boundary_8616,
    mapped_entry_function_boundary_8616,
)
from inertia.ir.declared_entry_pipeline import (
    _declared_source_8616,
    _function_entry_for_head_8616,
)
from inertia.ir.function_ir_registry import publish_function_ir_artifact_8616
from inertia.ir.ir_boundary_cfg import prove_ir_boundary_coverage_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16InvocationDomain8616,
    Real16InvocationKind8616,
    prove_fresh_real16_declared_function_entry_domain_8616,
    real16_native_census_import_8616,
)
from inertia.ir.segment_call_preservation import (
    declared_entry_dependency_traversal_scope_8616,
    segment_call_dependency_traversal_scope_8616,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from tests.semantics.test_call_stack_coordinates import _BASE, _image, _world
from tools.dosunit.catalog.real16_declared_input import (
    read_declared_real16_input_8616,
)

_ROOT = Path(__file__).resolve().parents[2]
_BINARY = _ROOT / ".cache/devin-r86/cmp16-split/compare16-split-msc51-small-dbg/CMP16S.EXE"
_DECLARED = _ROOT / ".cache/devin-r88/cmp16-split-decompile/declared-compare16s-msc51-main.json"
_HEAD = 0x23F3
_CORPUS_MISSING = not (_BINARY.is_file() and _DECLARED.is_file())

pytestmark = pytest.mark.decompiler


def _synthetic_domain(**overrides: object) -> Real16InvocationDomain8616:
    """Construct one minimal unenrolled domain for admission mechanics.

    The domain never replays real derivation — every test supplies its own
    controlled verification callback through
    ``_consume_completion_8616`` — so the fields only need to satisfy the
    constructor. ``object()`` stands in for ``project``: construction
    identity keys only need a stable referent.
    """
    fields = {
        "coverage": None,
        "boot": None,
        "boot_recompute": None,
        "callsite_addr": 0x1000,
        "entry_segment": 0,
        "entry_offset": 0x1000,
        "stack_segment": 0,
        "stack_offset": 0,
        "load_segment": 0,
        "source_sha256": "",
        "minimum_selector": 0,
        "maximum_selector": 0,
        "kind": Real16InvocationKind8616.CALL_CHAINED,
        "path_block_addrs": (),
        "fetched_range_count": 0,
        "checked_store_count": 0,
        "assumptions": (),
        "call_preservations": (),
        "failure": None,
        "raw_fact_count": 0,
        "normalized_fact_count": 0,
        "classified_fact_count": 0,
        "materialized_count": 0,
        "failure_count": 0,
        "project": object(),
    }
    fields.update(overrides)
    return Real16InvocationDomain8616(**fields)


def test_admitted_verdict_recalls_after_deadline_without_work() -> None:
    """An admitted positive recalls post-expiry without running verify."""
    domain = _synthetic_domain()
    calls: list[int] = []

    def verify() -> bool:
        calls.append(1)
        return True

    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert domain._consume_completion_8616(verify)
        assert calls == [1]
        traversal.census_deadline = time.monotonic() - 1.0
        assert domain._consume_completion_8616(verify)
        # The enrolled verdict served the recall: verify never ran again.
        assert calls == [1]
        assert domain.complete


def test_unenrolled_identity_pairs_positive_and_budget_refusal() -> None:
    """Same candidate validity admits pre-expiry, refuses post-expiry.

    ``dataclasses.replace`` produces an unenrolled identity carrying
    identical field values, so a pre-expiry admission proves the candidate
    is not intrinsically malformed and the post-expiry refusal isolates the
    work gate: the verification callback is never invoked.
    """
    with segment_call_dependency_traversal_scope_8616() as traversal:
        pre_expiry = _synthetic_domain()
        calls: list[int] = []

        def verify() -> bool:
            calls.append(1)
            return True

        assert pre_expiry._consume_completion_8616(verify)
        assert calls == [1]

        post_expiry = _synthetic_domain()
        traversal.census_deadline = time.monotonic() - 1.0
        gated: list[int] = []

        def gated_verify() -> bool:
            gated.append(1)
            return True

        assert not post_expiry._consume_completion_8616(gated_verify)
        assert gated == []


def test_forced_reverification_stays_gated_after_deadline() -> None:
    """``force_current`` is derivation work and never bypasses expiry."""
    domain = _synthetic_domain()
    calls: list[int] = []

    def verify() -> bool:
        calls.append(1)
        return True

    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert domain._consume_completion_8616(verify)
        traversal.census_deadline = time.monotonic() - 1.0
        assert not domain._consume_completion_8616(verify, force_current=True)
        assert calls == [1]


def test_cached_refusal_recalls_without_replay() -> None:
    """A refused verdict is terminal: it never replays the callback."""
    domain = _synthetic_domain()
    calls: list[int] = []

    def refusing() -> bool:
        calls.append(1)
        return False

    def succeeding() -> bool:
        calls.append(1)
        return True

    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert not domain._consume_completion_8616(refusing)
        traversal.census_deadline = time.monotonic() - 1.0
        assert not domain._consume_completion_8616(succeeding)
        assert calls == [1]


def test_active_domain_recursion_still_refuses() -> None:
    """An in-progress revisit is cyclic evidence: verify never runs."""
    domain = _synthetic_domain()
    inner_calls: list[int] = []

    def inner_verify() -> bool:
        inner_calls.append(1)
        return True

    with segment_call_dependency_traversal_scope_8616():
        assert not domain._consume_completion_8616(
            lambda: domain._consume_completion_8616(inner_verify)
        )
        assert inner_calls == []


def _live_coverage() -> tuple[object, object]:
    """Build real boundary coverage over synthetic executable bytes."""
    code = _image("e80100c3", "c3")
    project, _function, _artifact, _summary = _world(code, _BASE)
    boundary = mapped_entry_function_boundary_8616(project, _BASE)
    assert boundary is not None
    artifact = build_x86_16_ir_function_artifact(project, boundary)
    publication = publish_function_ir_artifact_8616(project, artifact)
    assert publication.artifact is not None
    coverage = prove_ir_boundary_coverage_8616(project, boundary, publication.artifact)
    assert coverage.complete
    return project, coverage


def test_byte_mutation_withdraws_enrolled_verdict() -> None:
    """Executable-byte mutation after enrollment withdraws the positive.

    The enrolled verdict is recalled only while the live channels replay
    consumes still authenticate. Mutating the bound function's bytes flips
    the coverage census; the next admission must run real verification —
    and whatever verdict it returns is what gets enrolled.
    """
    project, coverage = _live_coverage()
    domain = _synthetic_domain(coverage=coverage, project=project)
    calls: list[int] = []
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert domain._consume_completion_8616(lambda: calls.append(1) or True)
        assert calls == [1]

        project.loader.memory.store(_BASE, b"\x90")
        assert not coverage.complete

        rechecks: list[int] = []

        def reverify() -> bool:
            rechecks.append(1)
            return False

        # The stale positive is not served: gated verification runs, and
        # its honest result replaces the withdrawn enrollment.
        assert not domain._consume_completion_8616(reverify)
        assert rechecks == [1]
        assert traversal.domain_verdicts.get(id(domain)) is False


def test_stale_positive_after_deadline_refuses_without_verify() -> None:
    """Post-expiry, a stale positive refuses without invoking verify."""
    project, coverage = _live_coverage()
    domain = _synthetic_domain(coverage=coverage, project=project)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert domain._consume_completion_8616(lambda: True)
        project.loader.memory.store(_BASE, b"\x90")
        traversal.census_deadline = time.monotonic() - 1.0
        calls: list[int] = []
        assert not domain._consume_completion_8616(lambda: calls.append(1) or True)
        assert calls == []
        assert id(domain) not in traversal.domain_verdicts


def _declared_scope(project: object, function_addr: int) -> object:
    """Prove one declared-function-entry invocation domain on real bytes.

    ``prove_fresh_...`` runs the admitted derivation and enrolls the
    produced domain's verdict inside the ambient traversal — the returned
    scope is already enrolled, not merely unverified.
    """
    source = _declared_source_8616(project, function_addr)
    assert source is not None
    admission = _function_entry_for_head_8616(source, function_addr)
    assert admission is not None
    spec = admission.spec
    boundary = exact_function_range_boundary_8616(
        project, spec.range_start, spec.range_end
    )
    assert boundary is not None
    artifact = real16_native_census_import_8616(project, boundary)
    assert artifact is not None
    link = DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    return prove_fresh_real16_declared_function_entry_domain_8616(
        project, link, spec.range_start,
        boot=source.boot, boot_recompute=source.boot_recompute,
        declared_services=source.declared_services,
        entry_call_preservations=(),
    )


def _declared_project() -> object:
    """Build the CMP16S declared project for the corpus integration tests."""
    apply_x86_16_bootstrap()
    declaration = read_declared_real16_input_8616(_DECLARED, _BINARY.read_bytes())
    return build_declared_project_8616(
        _BINARY, _DECLARED, force_blob=False,
        base_addr=declaration.boot.image.load_segment,
        entry_point=declaration.boot.entry.linear(),
    )


@pytest.mark.skipif(_CORPUS_MISSING, reason="frozen CMP16S declared corpus not staged")
def test_enrolled_domain_recall_survives_census_deadline() -> None:
    """A real admitted domain verdict recalls after work-budget expiry."""
    project = _declared_project()
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616() as ledger:
        scope = _declared_scope(project, _HEAD)
        assert scope is not None
        assert scope.complete
        ledger.census_deadline = time.monotonic() - 1.0
        # Established verdict recall performs no derivation work.
        assert scope.complete
        # Forced re-verification is still admission work and stays gated.
        assert not scope._consume_completion_8616(
            lambda: True, force_current=True
        )


@pytest.mark.skipif(_CORPUS_MISSING, reason="frozen CMP16S declared corpus not staged")
def test_unenrolled_domain_pairs_positive_and_deadline_refusal() -> None:
    """A valid unenrolled domain admits pre-expiry, refuses post-expiry.

    ``dataclasses.replace`` without field changes yields a fresh identity
    with identical replay inputs — a proven-valid candidate — so the
    post-expiry refusal can only be the work gate, never malformed-proof
    evidence.
    """
    project = _declared_project()
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616() as ledger:
        scope = _declared_scope(project, _HEAD)
        assert scope is not None
        sibling = dataclasses.replace(scope)
        # Identical field values: the candidate is provably valid.
        assert sibling.complete
        gated = dataclasses.replace(scope)
        ledger.census_deadline = time.monotonic() - 1.0
        assert not gated.complete


@pytest.mark.skipif(_CORPUS_MISSING, reason="frozen CMP16S declared corpus not staged")
def test_fresh_traversal_loses_every_enrolled_verdict() -> None:
    """Enrolled verdicts die with the traversal that admitted them."""
    project = _declared_project()
    with native_import_request_8616():
        with declared_entry_dependency_traversal_scope_8616():
            scope = _declared_scope(project, _HEAD)
            assert scope is not None
            assert scope.complete
        with declared_entry_dependency_traversal_scope_8616() as ledger:
            ledger.census_deadline = time.monotonic() - 1.0
            assert not scope.complete


@pytest.mark.skipif(_CORPUS_MISSING, reason="frozen CMP16S declared corpus not staged")
def test_declared_executable_mutation_revokes_expired_recall() -> None:
    """A declared proof cannot authorize changed code after budget expiry."""
    project = _declared_project()
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616() as ledger:
        scope = _declared_scope(project, _HEAD)
        assert scope is not None and scope.complete
        assert scope.coverage is None
        original = project.loader.memory.load(_HEAD, 1)
        try:
            project.loader.memory.store(_HEAD, bytes([original[0] ^ 1]))
            ledger.census_deadline = time.monotonic() - 1.0
            assert not scope.complete, "Changed executable bytes retained declared authority"
        finally:
            project.loader.memory.store(_HEAD, original)
