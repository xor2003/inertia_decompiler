"""Scoped projection store: a lookup is read-only, only the store path creates it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from inertia.ir import IRFunctionArtifact
from inertia.ir.ssa_function import build_x86_16_function_ssa
from inertia.semantics.call_outputs import materialize_call_outputs_8616
from inertia.semantics.call_stack_effect_pipeline import (
    CallSemanticProjection8616,
    _ir_artifact_digest_8616,
    _scoped_projection_store_8616,
    _store_projection_on_project_8616,
    _try_restore_projection_from_store_8616,
)
from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616

pytestmark = pytest.mark.decompiler

STORE_ATTRIBUTE = "_inertia_scoped_projection_store_8616"


def _source() -> IRFunctionArtifact:
    """Return one proven source artifact with a computable content digest."""
    return IRFunctionArtifact(0x1000, ())


def _projection(source: IRFunctionArtifact) -> CallSemanticProjection8616:
    """Return one Semantics-built projection for the source artifact."""
    effects = materialize_call_stack_effects_8616(source, {})
    outputs = materialize_call_outputs_8616(effects.function, {})
    return CallSemanticProjection8616(source, effects, outputs, build_x86_16_function_ssa(outputs.function))


def _project(**attributes: Any) -> Any:
    """Return a dynamic project boundary carrying the given attributes."""
    return SimpleNamespace(**attributes)


def test_lookup_miss_leaves_project_untouched() -> None:
    """A store miss attaches nothing and does not create the store."""
    project, boundary = _project(), _project()
    assert not hasattr(project, STORE_ATTRIBUTE)
    assert _try_restore_projection_from_store_8616(project, cast(Any, boundary), _source()) is False
    assert not hasattr(project, STORE_ATTRIBUTE)
    assert vars(boundary) == {}


def test_lookup_hit_restores_boundary_without_touching_project() -> None:
    """A digest-equal candidate restores the boundary attributes only."""
    source = _source()
    projection = _projection(source)
    key = (source.function_addr, _ir_artifact_digest_8616(source))
    project = _project(**{STORE_ATTRIBUTE: {key: projection}})
    before = dict(vars(project))
    boundary = _project()
    assert _try_restore_projection_from_store_8616(project, cast(Any, boundary), _source()) is True
    assert boundary._inertia_call_semantic_projection_8616 is projection
    assert boundary._inertia_vex_ir_function_ssa is projection.function_ssa
    assert vars(project) == before


def test_store_path_creates_the_project_store() -> None:
    """Only the store path creates the project-level dictionary."""
    source = _source()
    project = _project()
    _store_projection_on_project_8616(project, source, _projection(source))
    store = getattr(project, STORE_ATTRIBUTE)
    assert isinstance(store, dict) and len(store) == 1
    assert _scoped_projection_store_8616(project) is store
