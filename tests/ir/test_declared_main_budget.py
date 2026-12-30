"""Layer: IR tests.

Responsibility: require the frozen bitfield main's complete entry preparation
under the production request limits. This prerequisite does not establish the
later generated-C, same-toolchain rebuild or whole-program round trip.
"""
from __future__ import annotations

import time

import pytest

from inertia.cli.real16_declared_project import build_declared_project_8616
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.ir.declared_entry_pipeline import (
    _declared_source_8616,
    _function_entry_for_head_8616,
    _prepare_native_entry_8616,
)
from inertia.ir.direct_evidence_deadline import direct_evidence_deadline_scope_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616
from tests.ir.declared_bitfield_corpus import BitfieldCorpus
from tests.ir.declared_bitfield_corpus import bitfield_corpus as bitfield_corpus
from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616

pytestmark = pytest.mark.decompiler


def test_frozen_bitfield_main_preparation_closes_in_production_budget(bitfield_corpus: BitfieldCorpus) -> None:
    """All main CALLs and full invocation must close in one unchanged request."""
    corpus = bitfield_corpus
    apply_x86_16_bootstrap()
    declaration = read_declared_real16_input_8616(corpus.declaration, corpus.binary.read_bytes())
    project = build_declared_project_8616(
        corpus.binary, corpus.declaration, force_blob=False,
        base_addr=declaration.boot.image.load_segment,
        entry_point=declaration.boot.entry.linear(),
    )
    deadline = time.monotonic() + 25.0
    # Production runs this operation under declared_entry_dependency_traversal_scope_8616
    # (128k census units / 25k selector-batch units); the generic 20k scope is not the
    # production budget for declared-entry preparation.
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616() as ledger:
        ledger.census_deadline = deadline
        with direct_evidence_deadline_scope_8616(project, deadline):
            source = _declared_source_8616(project, corpus.head)
            assert source is not None
            admission = _function_entry_for_head_8616(source, corpus.head)
            assert admission is not None
            prepared = _prepare_native_entry_8616(project, source, admission)
            assert prepared.source is source
            assert prepared.admission is admission
            assert prepared.view.failure is None
        assert ledger.census_work_units <= ledger.census_work_limit
