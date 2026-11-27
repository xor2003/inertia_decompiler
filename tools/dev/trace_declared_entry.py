#!/usr/bin/env python3
"""Layer: development diagnostics.

Responsibility: run one direct-lane decompilation in this process with typed
tracing wrappers on the declared-entry, readiness and branch-condition owners,
and append bounded JSONL records to one evidence file. Function attempts in
the normal (worker) lane run in a fresh subprocess and cannot be traced this
way: pass ``--addr <function>`` so the function is decompiled in-process.

Usage:
    ./.venv/bin/python tools/dev/trace_declared_entry.py <decompile.py arguments>

Records go to ``$INERTIA_TRACE_DECLARED_ENTRY_FILE`` (default
``.cache/agent-tool-output/declared-entry-trace.jsonl``). The wrappers only
observe owner results; they never alter them. Heavy instrumentation perturbs
timings and can change which gate a run reaches first: confirm every finding
on an uninstrumented run.
"""

from __future__ import annotations

import contextlib
import json
import os
import runpy
import sys
import time
from collections.abc import Callable
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.environ.setdefault("PYTHONHASHSEED", "0")
os.environ.setdefault("PYTHON_JIT", "1")
os.environ.setdefault("INERTIA_DECOMPILE_VENV", "1")

DEFAULT_OUTPUT: Path = ROOT / ".cache/agent-tool-output/declared-entry-trace.jsonl"
_OUTPUT = Path(os.environ.get("INERTIA_TRACE_DECLARED_ENTRY_FILE") or DEFAULT_OUTPUT)
_TEXT_LIMIT = 420


def _bounded(value: object, limit: int = _TEXT_LIMIT) -> str:
    """Return a bounded textual projection of any owner result."""
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _field(owner: object, name: str, default: object = None) -> object:
    """Read one optional attribute of a traced object.

    Dynamic boundary: traced objects are third-party angr codegen nodes and
    frozen owner records whose fields vary by kind, so they are read by name
    with a default; this diagnostic never depends on an owned Inertia field.
    """
    return getattr(owner, name, default)


def _emit(event: str, **fields: object) -> None:
    """Append one evidence record; a closed file per record keeps multi-run appends safe."""
    _OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with _OUTPUT.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event": event, "pid": os.getpid(), **fields}, default=str) + "\n")


def _timed(
    event: str, label: str,
    describe: Callable[[tuple[object, ...], dict[str, object], object], dict[str, object]],
) -> Callable[..., object]:
    """Build a wrapper that records elapsed time and a typed projection of each result."""
    def decorate(original: Callable[..., object]) -> Callable[..., object]:
        def wrapped(*args: object, **kwargs: object) -> object:
            started = time.monotonic()
            result = original(*args, **kwargs)
            record: dict[str, object] = {"owner": label, "elapsed": round(time.monotonic() - started, 3)}
            try:
                record.update(describe(args, kwargs, result))
            except (AttributeError, TypeError, ValueError) as error:
                record["projection_error"] = _bounded(error)
            _emit(event, **record)
            return result
        return wrapped
    return decorate


def _obligation_kinds(invariant: object) -> list[str]:
    """Count the typed obligations of one selector invariant by kind and coordinate."""
    counts: dict[str, int] = {}
    for obligation in _field(invariant, "obligations", ()):
        kind = _field(_field(obligation, "kind", None), "value", str(obligation))
        key = f"{kind}@{_field(obligation, 'function_addr', None)}:{_field(obligation, 'instruction_addr', None)}"
        counts[key] = counts.get(key, 0) + 1
    return [f"{key}x{count}" for key, count in sorted(counts.items())]


def _invariant_fields(
    args: tuple[object, ...], kwargs: dict[str, object], result: object,
) -> dict[str, object]:
    link = args[2]
    spec = _field(_field(link, "admission", None), "spec", None)
    return {
        "head": _field(spec, "range_start", None),
        "deadline": kwargs.get("deadline_seconds"),
        "status": _field(_field(result, "status", None), "value", None),
        "units": _field(result, "work_units", None),
        "shared_units": _field(result, "shared_work_units", None),
        "obligations": _obligation_kinds(result)[:10],
    }


def _scope_fields(
    args: tuple[object, ...], kwargs: dict[str, object], result: object,
) -> dict[str, object]:
    """Project one entry-domain scope proof: head, result kind and record count."""
    records = kwargs.get("entry_call_preservations") or ()
    return {
        "head": args[2] if len(args) > 2 else None,
        "result": type(result).__name__ if result is not None else None,
        "records": len(records),
    }


def _derivation_fields(
    args: tuple[object, ...], kwargs: dict[str, object], result: object,
) -> dict[str, object]:
    record: dict[str, object] = {
        "head": _field(args[0], "callsite_addr", None),
        "result": None if result is None else "pair",
    }
    if result is not None:
        domain, derived = result
        record["domain"] = None if domain is None else type(domain).__name__
        record["failure"] = _bounded(_field(derived, "failure", None))
        record["refusal_site"] = _bounded(_field(derived, "refusal_site", None))
    return record


def _install_declared_entry_tracing() -> None:
    """Wrap the selector invariant, the entry-domain scope and the domain derivation."""
    import inertia.ir.declared_entry_pipeline as dep
    import inertia.ir.real16_invocation_domain as rid

    dep.prove_declared_selector_invariant_8616 = _timed("selector_invariant", "prove_declared_selector_invariant_8616", _invariant_fields)(
        dep.prove_declared_selector_invariant_8616)
    original_scope = dep.prove_fresh_real16_declared_function_entry_domain_8616

    def wrapped_scope(project: object, surface: object, callsite_addr: object, **kwargs: object) -> object:
        started = time.monotonic()
        result = original_scope(project, surface, callsite_addr, **kwargs)
        record: dict[str, object] = {
            "owner": "prove_fresh_real16_declared_function_entry_domain_8616",
            "elapsed": round(time.monotonic() - started, 3),
            "head": callsite_addr,
            "result": type(result).__name__ if result is not None else None,
            "records": len(kwargs.get("entry_call_preservations") or ()),
        }
        if result is None and type(surface).__name__ == "DeclaredFunctionEntryLink8616":
            try:
                record.update(_traversal_snapshot(surface))
            except (AttributeError, TypeError, ValueError) as error:
                record["projection_error"] = _bounded(error)
        _emit("entry_domain_scope", **record)
        return result

    dep.prove_fresh_real16_declared_function_entry_domain_8616 = wrapped_scope
    rid._derive_construction_target_8616 = _timed("domain_derivation", "_derive_construction_target_8616", _derivation_fields)(
        rid._derive_construction_target_8616)


def _traversal_snapshot(subject: object) -> dict[str, object]:
    """Project the shared census ledger an entry-domain derivation will be admitted against.

    These are the resource gates ``_consume_invocation_admission_8616``
    applies to a declared construction: the same (project, function,
    callsite) construction must not already be active, the census deadline
    and the shared work limit must not be exceeded, and closure slots and
    chain depth must remain. Dynamic boundary: the construction and the
    traversal are third-party-agnostic owner records read by attribute.
    """
    from inertia.ir.segment_call_preservation import (
        DeclaredInvocationConstructionKey8616,
        segment_call_dependency_traversal_scope_8616,
    )

    with segment_call_dependency_traversal_scope_8616() as traversal:
        identity = DeclaredInvocationConstructionKey8616(
            id(_field(subject, "project")), _field(_field(subject, "artifact"), "function_addr"),
            _field(subject, "callsite_addr"),
        )
        deadline = traversal.effective_census_deadline_8616
        units, limit = traversal.census_work_units, traversal.census_work_limit
        remaining, depth = traversal.remaining_domains, len(traversal.active_domains)
        reentrant = identity in traversal.active_domains
    return {
        "function": identity.function_addr,
        "units": units,
        "limit": limit,
        "remaining_domains": remaining,
        "depth": depth,
        "reentrant": reentrant,
        "deadline_left": None if deadline is None else round(deadline - time.monotonic(), 3),
        "ledger_exhausted": units > limit,
    }


def _install_census_limit_override(limit: int) -> None:
    """Open the declared-entry traversal scope with another census work limit (experiment only).

    The pipeline module resolves this scope by name at call time, so the
    substitution reaches ``prepare_declared_entry_pipeline_8616`` without a
    rebuild; the selector batch limit and the 50 s deadline are unchanged.
    """
    import inertia.ir.segment_call_preservation as scp

    @contextlib.contextmanager
    def scope() -> object:
        with scp.segment_call_dependency_traversal_scope_8616(
            census_work_limit=limit, selector_batch_work_limit=25000, inherit_existing_limits=True,
        ) as traversal:
            deadline = time.monotonic() + 50.0
            traversal.census_deadline = (
                deadline if traversal.census_deadline is None
                else min(deadline, traversal.census_deadline)
            )
            yield traversal

    import inertia.ir.declared_entry_pipeline as dep

    dep.declared_entry_dependency_traversal_scope_8616 = scope


def _install_readiness_tracing(limit: int = 4) -> None:
    """Record the registered IR authorities before the first Alias readiness assertions."""
    import inertia.structuring.decompiler_structuring_stage as stage
    from inertia.ir import function_ir_registry as raw_registry
    from inertia.ir import function_ssa_registry as ssa_registry
    from inertia.ir import vex_import
    from inertia.pipeline import function_readiness as owner

    original = stage._lower_prepared_structuring_stack_semantics_8616
    seen = [0]

    def describe_artifact(artifact: object) -> object:
        """Project an IR artifact's identity, size and source revision."""
        if artifact is None:
            return None
        return {
            "type": type(artifact).__name__,
            "addr": _field(artifact, "function_addr", None),
            "blocks": len(_field(artifact, "blocks", ()) or ()),
            "source_revision": _field(artifact, "source_revision", None),
        }

    def wrapped(project: object, codegen: object) -> object:
        index = seen[0]
        seen[0] += 1
        if index < limit:
            record: dict[str, object] = {"call": index}
            try:
                resolved = vex_import.codegen_function_8616(project, codegen)
                addr = None if resolved is None else resolved[1]
                record["addr"] = addr
                record["retained_on_codegen"] = type(
                    _field(codegen, "_inertia_declared_entry_pipeline_8616", None)
                ).__name__
                if isinstance(addr, int):
                    raw = raw_registry.registered_function_ir_artifact_8616(project, addr)
                    ssa = ssa_registry.registered_function_ssa_artifact_8616(project, addr)
                    record["raw_failure"] = _field(_field(raw, "failure", None), "value", None)
                    record["raw_artifact"] = describe_artifact(_field(raw, "artifact", None))
                    record["ssa_failure"] = _field(_field(ssa, "failure", None), "value", None)
                    record["ssa_artifact"] = describe_artifact(_field(ssa, "artifact", None))
                    intake = _field(project, "_inertia_declared_entry_intake_8616", None)
                    record["intake_keys"] = [hex(key) for key in intake] if isinstance(intake, dict) else type(intake).__name__
                    record["evidence_stages"] = [str(key) for key in owner.function_stage_evidence_map_8616(project, addr)]
            except (AttributeError, TypeError, ValueError) as error:
                record["projection_error"] = _bounded(error)
            _emit("readiness_authorities", **record)
        return original(project, codegen)

    stage._lower_prepared_structuring_stack_semantics_8616 = wrapped


def _shape(node: object, depth: int = 0) -> object:
    """Render the structural outline of a branch-condition candidate.

    Dynamic boundary: the candidate is a third-party angr codegen node.
    """
    import inertia.validation.validation_branch_conditions as vbc

    if node is None or depth > 4:
        return None if node is None else "..."
    kind = type(node).__name__
    if kind == "CBinaryOp":
        return {"op": node.op, "lhs": _shape(node.lhs, depth + 1), "rhs": _shape(node.rhs, depth + 1)}
    if kind == "CConstant":
        return {"const": node.value}
    if kind == "CMultiStatementExpression":
        layout = vbc.call_stack_context_layout_8616(node, value_use=vbc.CallStackValueUse8616.VALUE)
        return {"layout": None if layout is None else type(layout.call).__name__}
    if kind == "CFunctionCall":
        return {"call": vbc.structured_callsite_addr_8616(node)}
    return kind


def _install_branch_condition_tracing() -> None:
    """Record each call-return proof gate and each materialized-branch report."""
    import inertia.validation.tail_validation as tail_validation_module
    import inertia.validation.validation_branch_conditions as vbc

    def gate_fields(args: tuple[object, ...], kwargs: dict[str, object], result: object) -> dict[str, object]:
        fact = args[1]
        return {
            "jcc": _field(fact, "src_insn", None),
            "block": _field(fact, "block_addr", None),
            "op": _field(_field(fact, "op", None), "value", None),
            "producer": _field(fact, "producer_insn", None),
            "gate": _field(_field(result, "value", None), "value", result),
            "candidate": _bounded(_shape(args[2]), 300),
        }

    vbc._call_return_proof_gate_8616 = _timed("call_return_gate", "_call_return_proof_gate_8616", gate_fields)(
        vbc._call_return_proof_gate_8616)

    original = tail_validation_module.validate_materialized_branch_conditions_8616

    def wrapped(codegen: object, root: object, **kwargs: object) -> object:
        report = original(codegen, root, **kwargs)
        issues = tuple(_field(report, "issues", ()) or ())
        if issues:
            _emit("branch_report", issues=[_bounded(_field(issue, "token", issue)(), 300) for issue in issues][:10],
                  raw=_field(report, "raw_fact_count", None),
                  materialized=_field(report, "materialized_count", None))
        return report

    tail_validation_module.validate_materialized_branch_conditions_8616 = wrapped


def _install_call_context_tracing(limit: int = 4) -> None:
    """Record the owned call-context wrappers of the first few call-input validations."""
    from angr.analyses.decompiler.structured_codegen.c import CMultiStatementExpression

    import inertia.validation.validation_call_stack_inputs as vcsi
    from inertia.lowering import call_stack_input_contracts as cc
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

    original = vcsi._validate_call_inputs_8616
    seen = [0]

    def wrapper_record(node: object) -> dict[str, object]:
        """Project one statement-list expression: ownership, statements and layout arguments.

        Dynamic boundary: the node is a third-party angr codegen expression.
        """
        layout = cc.call_stack_context_layout_8616(node)
        return {
            "owned": cc.CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags,
            "statements": [_bounded(item.c_repr(), 160) for item in node.stmts.statements],
            "layout": None if layout is None else {
                "arguments": [_bounded(argument, 160) for argument in layout.original_arguments],
                "result_tmp": _field(layout.marker, "result_tmp_id", None),
            },
        }

    def wrapped(codegen: object, root: object, scoped_context: object = None, scoped_caller_scope: object = None) -> object:
        index = seen[0]
        seen[0] += 1
        if index < limit:
            for node in _iter_c_nodes_deep_8616(root):
                if isinstance(node, CMultiStatementExpression):
                    _emit("call_context_wrapper", walk=index, **wrapper_record(node))
        return original(codegen, root, scoped_context, scoped_caller_scope)

    vcsi._validate_call_inputs_8616 = wrapped


def main(argv: list[str] | None = None) -> int:
    """Install the tracing wrappers, then run ``decompile.py`` in this process."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    selected = {name.strip() for name in os.environ.get("INERTIA_TRACE_DECLARED_ENTRY_OWNERS", "all").split(",") if name.strip()}
    if not arguments:
        print(__doc__, file=sys.stderr)
        return 2
    if "all" in selected or "declared_entry" in selected:
        _install_declared_entry_tracing()
    override = os.environ.get("INERTIA_TRACE_CENSUS_WORK_LIMIT", "").strip()
    if override:
        _install_census_limit_override(int(override))
    if "all" in selected or "readiness" in selected:
        _install_readiness_tracing()
    if "all" in selected or "branch_conditions" in selected:
        _install_branch_condition_tracing()
    if "all" in selected or "call_contexts" in selected:
        _install_call_context_tracing()
    _emit("trace_start", arguments=arguments[:24], output=str(_OUTPUT))
    sys.argv = ["decompile.py", *arguments]
    runpy.run_path(str(ROOT / "decompile.py"), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
