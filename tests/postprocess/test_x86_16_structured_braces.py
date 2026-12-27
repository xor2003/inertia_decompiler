from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CConstant,
    CExpressionStatement,
    CFunctionCall,
    CIfElse,
    CStatement,
    CStatements,
)
from angr.sim_type import SimTypeShort

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.postprocess.optimization.structured_braces import (
    StructuredBraceNormalizationStats8616,
    normalize_multi_statement_braces_8616,
)


class _Codegen:
    cfunc: SimpleNamespace
    _inertia_structured_brace_normalization_stats_8616: StructuredBraceNormalizationStats8616

    def __init__(self) -> None:
        self._next_idx = 0
        self.project = SimpleNamespace(arch=Arch86_16())
        self.stmt_comments: dict[object, str] = {}
        self.expr_comments: dict[object, str] = {}
        self.const_formats: dict[int, dict[str, bool]] = {}
        self.braces_on_own_lines = True
        self.indent_delta = 4
        self.display_block_addrs = False
        self.display_vvar_ids = False
        self.cstyle_null_cmp = False
        self.max_str_len = 64

    def next_idx(self, _name: str) -> int:
        self._next_idx += 1
        return self._next_idx

    def next_node_idx(self) -> int:
        return self.next_idx("")

    def next_ident(self, name: str) -> str:
        return name


def _call_statement(name: str, codegen: _Codegen) -> CExpressionStatement:
    return CExpressionStatement(
        CFunctionCall(name, None, [], codegen=codegen),
        codegen=codegen,
    )


def _render(node: CStatement) -> str:
    return "".join(chunk for chunk, _owner in node.c_repr_chunks())


def test_nested_multi_statement_if_body_forces_explicit_braces() -> None:
    codegen = _Codegen()
    nested = CStatements(
        [_call_statement("first", codegen), _call_statement("second", codegen)],
        codegen=codegen,
    )
    body = CStatements([nested], codegen=codegen)
    condition = CConstant(1, SimTypeShort(False), codegen=codegen)
    branch = CIfElse(
        [(condition, body)],
        else_node=None,
        cstyle_ifs=True,
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=CStatements([branch], codegen=codegen))

    before = _render(branch)
    changed = normalize_multi_statement_braces_8616(codegen)
    after = _render(branch)

    assert changed is True
    assert "if (1)\n    first();\n    second();" in before
    assert "if (1)\n{\n    first();\n    second();\n}" in after
    assert branch.cstyle_ifs is False
    stats = codegen._inertia_structured_brace_normalization_stats_8616
    assert stats.raw_fact_count == 1
    assert stats.normalized_fact_count == 1
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0

    assert normalize_multi_statement_braces_8616(codegen) is False


def test_direct_multi_statement_if_body_forces_explicit_braces() -> None:
    codegen = _Codegen()
    body = CStatements(
        [_call_statement("first", codegen), _call_statement("second", codegen)],
        codegen=codegen,
    )
    condition = CConstant(1, SimTypeShort(False), codegen=codegen)
    branch = CIfElse(
        [(condition, body)],
        else_node=None,
        cstyle_ifs=True,
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=CStatements([branch], codegen=codegen))

    assert "if (1)\n{\n    first();\n    second();\n}" in _render(branch)
    assert normalize_multi_statement_braces_8616(codegen) is True
    assert branch.cstyle_ifs is False


def _condition(codegen, name):
    return CFunctionCall(name, None, [], codegen=codegen)


def _arm(codegen, name):
    return CStatements([_call_statement(name, codegen)], codegen=codegen)


def _guard_chain(codegen, count):
    node = _arm(codegen, "accept")
    for index in reversed(range(count)):
        node = CIfElse(
            [(_condition(codegen, "test"), node)],
            else_node=_arm(codegen, f"fail_{index}"),
            codegen=codegen,
        )
        node = CStatements([CStatements([], addr=index, codegen=codegen), node], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=CStatements([node], codegen=codegen))
    return node


def test_matched_if_arms_avoid_redundant_parser_depth_and_remain_idempotent():
    codegen = _Codegen()
    branch = _guard_chain(codegen, 24)
    outer = branch.statements[-1]
    anchor_body = outer.condition_and_nodes[0][1]
    assert normalize_multi_statement_braces_8616(codegen)
    assert outer.condition_and_nodes[0][1].statements == [anchor_body]
    result = _render(branch)
    assert result.count("if (test())") == result.count("else") == 24
    assert result.count("accept();") == 1
    assert all(result.count(f"fail_{i}();") == 1 for i in range(24))
    assert "{" not in result
    stats = codegen._inertia_structured_brace_normalization_stats_8616
    assert stats.closed
    assert stats.classified_fact_count == stats.materialized_count == 23
    assert not normalize_multi_statement_braces_8616(codegen)
    assert _render(branch) == result

def test_unmatched_inner_condition_keeps_the_outer_else_bound():
    codegen = _Codegen()
    inner = CIfElse([(_condition(codegen, "inner"), _arm(codegen, "first"))], codegen=codegen)
    branch = CIfElse(
        [(_condition(codegen, "outer"), CStatements([inner], codegen=codegen))],
        else_node=_arm(codegen, "second"),
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=CStatements([branch], codegen=codegen))
    assert normalize_multi_statement_braces_8616(codegen)
    assert branch.cstyle_ifs is False
    assert "if (outer())\n{\n    if (inner())" in _render(branch)
    assert "}\nelse\n{" in _render(branch)
    assert not normalize_multi_statement_braces_8616(codegen)

@pytest.mark.requires_kvm
def test_msc51_accepts_deep_guards_with_empty_block_anchors(monkeypatch):
    """Parse the same nested AST before and after normalization under MS C 5.1."""
    from inertia.cli.recompile_check import RecompileCheckOutcome, check_c_recompiles_8616
    from tools.compiler_toolchain.compiler_profile import (
        TAIL_COMPILER_CONTEXT_ENV,
        FrozenCompilerContext,
        load_compiler_profiles,
    )

    registry = Path(__file__).resolve().parents[2] / "examples/compiler_coverage/toolchains.json"
    profile = next(t for t in load_compiler_profiles(registry) if t.profile_id == "msc51-small")
    monkeypatch.setenv(TAIL_COMPILER_CONTEXT_ENV, FrozenCompilerContext.create(profile, registry).serialize())
    codegen = _Codegen()
    branch = _guard_chain(codegen, 24)
    declarations = ", ".join(f"fail_{i}(void)" for i in range(24))

    def compile_guards():
        source = f"int test(void), accept(void), {declarations};\nint main(void) {{\n{_render(branch)}\nreturn 255;\n}}"
        return check_c_recompiles_8616(source, target="msc-dos")

    baseline = compile_guards()
    assert baseline.outcome is RecompileCheckOutcome.FAILED
    assert "C1026" in baseline.stdout + baseline.stderr
    normalize_multi_statement_braces_8616(codegen)
    candidate = compile_guards()
    assert candidate.outcome is RecompileCheckOutcome.PASSED, (candidate.stdout, candidate.stderr)
