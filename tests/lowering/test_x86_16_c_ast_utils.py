from __future__ import annotations

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CDirtyExpression,
    CExpressionStatement,
    CIfElse,
    CMultiStatementExpression,
    CStatements,
    CSwitchCase,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

import inertia.lowering.c_ast_utils as c_ast_utils
import inertia.postprocess.decompiler_postprocess_utils as decompiler_postprocess_utils
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.c_ast_utils import (
    _c_ast_cycle_path_8616,
    _clone_c_ast_tree_8616,
    _iter_c_nodes_deep_8616,
    _iter_c_statement_nodes_8616,
    _replace_c_children_8616,
    _same_c_expression_8616,
)


class _DummyCodegen:
    def __init__(self) -> None:
        self._index = 0
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False

    def next_idx(self, _name: str) -> int:
        self._index += 1
        return self._index
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


@pytest.mark.parametrize("variable", [False, True])
def test_exact_leaf_child_slots_do_not_scan_display_metadata(variable):
    """Real leaf classes have explicit fields, excluding ident/collapsed metadata."""
    codegen = _DummyCodegen()
    if variable:
        node = CVariable(SimRegisterVariable(0, 2, name="ax"), codegen=codegen)
        expected = ("unified_variable", "variable", "variable_type", "vvar_id")
    else:
        node = CConstant(1, SimTypeShort(False), codegen=codegen)
        expected = ("reference_values", "value")
    assert type(node).__slots__ == expected
    assert c_ast_utils._structured_slot_names_8616(node) == expected


def test_constant_reference_children_survive_exact_leaf_schema():
    codegen = _DummyCodegen()
    child = CConstant(7, SimTypeShort(False), codegen=codegen)
    root = CConstant(1, SimTypeShort(False), reference_values={1: [child]}, codegen=codegen)
    assert tuple(_iter_c_nodes_deep_8616(root)) == (root, child)


def test_leaf_subclasses_and_same_name_extensions_keep_dynamic_children():
    """Exact leaf schemas must not cover extensions merely by name or inheritance."""
    class ExtendedConstant(CConstant):
        __slots__ = ("extra",)

    codegen = _DummyCodegen()
    child = CConstant(7, SimTypeShort(False), codegen=codegen)
    extended = ExtendedConstant(1, SimTypeShort(False), codegen=codegen)
    extended.extra = child
    assert tuple(_iter_c_nodes_deep_8616(extended)) == (extended, child)

    boundary_type = type("CConstant", (), {
        "__module__": "angr.analyses.decompiler.structured_codegen.synthetic",
    })
    boundary = boundary_type()
    boundary.extra = child
    assert tuple(_iter_c_nodes_deep_8616(boundary)) == (boundary, child)


@pytest.mark.parametrize("switch", (False, True))
def test_replace_c_children_preserves_conditional_pair_and_case_structure(switch: bool) -> None:
    """Typed boundary views must preserve replacement and idempotence behavior."""
    codegen = _DummyCodegen()
    original = CConstant(1, SimTypeShort(False), codegen=codegen)
    replacement = CConstant(2, SimTypeShort(False), codegen=codegen)
    body = CStatements([], codegen=codegen)
    new_body = CStatements([], codegen=codegen)
    root = (
        CSwitchCase(original, [(7, body)], None, codegen=codegen)
        if switch else CIfElse([(original, body)], codegen=codegen)
    )

    def replace(node: object) -> object:
        if node is original:
            return replacement
        return new_body if node is body else node

    assert _replace_c_children_8616(root, replace)
    if switch:
        assert root.switch is replacement
        assert root.cases == [(7, new_body)]
        assert root.default is None
    else:
        assert root.condition_and_nodes == [(replacement, new_body)]
        assert root.else_node is None
    assert not _replace_c_children_8616(root, replace)


def test_c_ast_cycle_path_reports_active_path_cycle() -> None:
    codegen = _DummyCodegen()
    constant = CConstant(1, SimTypeShort(False), codegen=codegen)
    outer = CBinaryOp("Or", constant, constant, codegen=codegen)
    inner = CBinaryOp("Or", outer, constant, codegen=codegen)
    outer.lhs = inner
    root = CStatements([outer], codegen=codegen)

    cycle = _c_ast_cycle_path_8616(root)

    assert cycle
    assert cycle[-1].endswith("(cycle-to=1)")


def test_clone_c_ast_tree_preserves_boundary_objects_without_sharing_nodes() -> None:
    codegen = _DummyCodegen()
    variable = SimRegisterVariable(0, 2, name="ax")
    source = CVariable(variable, variable_type=SimTypeShort(False), codegen=codegen)
    expression = CBinaryOp(
        "Or",
        source,
        CConstant(1, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )

    cloned = _clone_c_ast_tree_8616(expression)

    assert isinstance(cloned, CBinaryOp)
    assert cloned is not expression
    assert cloned.lhs is not expression.lhs
    assert cloned.lhs.variable is variable
    assert cloned.codegen is codegen
    assert _c_ast_cycle_path_8616(cloned) == ()


def test_statement_walk_does_not_descend_into_expression_trees() -> None:
    codegen = _DummyCodegen()
    constant = CConstant(1, SimTypeShort(False), codegen=codegen)
    expression = CBinaryOp("Or", constant, constant, codegen=codegen)
    statement = CExpressionStatement(expression, codegen=codegen)
    root = CStatements([statement], codegen=codegen)

    nodes = tuple(_iter_c_statement_nodes_8616(root))

    assert nodes == (root, statement)
    assert expression not in nodes


def test_deep_walk_visits_shared_nodes_once_and_refuses_cycles() -> None:
    codegen = _DummyCodegen()
    constant = CConstant(1, SimTypeShort(False), codegen=codegen)
    expression = CBinaryOp("Or", constant, constant, codegen=codegen)
    expression.lhs = expression
    root = CStatements([expression, expression], codegen=codegen)

    nodes = tuple(_iter_c_nodes_deep_8616(root))

    assert nodes == (root, expression, constant)


def test_deep_walk_bypasses_container_helper_for_direct_and_scalar_slots(
    monkeypatch,
) -> None:
    """Direct node and scalar slots must not enter recursive container logic."""
    codegen = _DummyCodegen()
    lhs = CConstant(1, SimTypeShort(False), codegen=codegen)
    rhs = CConstant(2, SimTypeShort(False), codegen=codegen)
    expression = CBinaryOp("Or", lhs, rhs, codegen=codegen)

    def refuse_container_walk(*_args, **_kwargs):
        raise AssertionError("direct and scalar slots must bypass container walk")

    monkeypatch.setattr(
        c_ast_utils,
        "_iter_c_node_children_8616",
        refuse_container_walk,
    )

    assert tuple(_iter_c_nodes_deep_8616(expression)) == (expression, rhs, lhs)


def test_replace_c_children_only_reads_declared_child_slots() -> None:
    """Replacement must not probe unrelated third-party node descriptors."""

    class _SyntheticStructuredNode:
        __module__ = "angr.analyses.decompiler.structured_codegen.synthetic"
        __slots__ = ("lhs", "rhs_read_count")

        def __init__(self, lhs: object) -> None:
            self.lhs = lhs
            self.rhs_read_count = 0

        @property
        def rhs(self) -> None:
            self.rhs_read_count += 1
            return None

    codegen = _DummyCodegen()
    original = CConstant(1, SimTypeShort(False), codegen=codegen)
    replacement = CConstant(2, SimTypeShort(False), codegen=codegen)
    root = _SyntheticStructuredNode(original)

    changed = _replace_c_children_8616(
        root,
        lambda node: replacement if node is original else node,
    )

    assert changed is True
    assert root.lhs is replacement
    assert root.rhs_read_count == 0


def test_replace_c_children_descends_into_multi_statement_expression() -> None:
    """Replacement must reach statements embedded in comma expressions."""
    codegen = _DummyCodegen()
    original = CConstant(1, SimTypeShort(False), codegen=codegen)
    replacement = CConstant(2, SimTypeShort(False), codegen=codegen)
    embedded = CExpressionStatement(original, codegen=codegen)
    root = CMultiStatementExpression(
        CStatements([embedded], codegen=codegen),
        CConstant(0, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )

    changed = _replace_c_children_8616(
        root,
        lambda node: replacement if node is original else node,
    )

    assert changed is True
    assert embedded.expr is replacement


@pytest.mark.parametrize("compare", [_same_c_expression_8616, decompiler_postprocess_utils._same_c_expression_8616])
@pytest.mark.parametrize("changed", [{}, {"offset": 3}, {"size": 1}, {"base": "sp"}, {"region": 0x2000}])
def test_expression_comparison_preserves_stack_storage_coordinates(changed, compare):
    codegen = _DummyCodegen()
    coordinates = {"offset": 2, "size": 2, "base": "bp", "region": 0x1000}
    lhs = CVariable(SimStackVariable(**coordinates), codegen=codegen)
    rhs = CVariable(SimStackVariable(**(coordinates | changed)), codegen=codegen)
    assert compare(lhs, rhs) is (not changed)


@pytest.mark.parametrize("attribute", ["reg_offset", "reg", "variable_offset"])
def test_dirty_expression_comparison_preserves_register_width_and_precedence(attribute):
    codegen = _DummyCodegen()
    original = {attribute: 4, "bits": 16, "size": 1, "varid": 9}
    lhs = CDirtyExpression(SimpleNamespace(**original), codegen=codegen)
    same = CDirtyExpression(SimpleNamespace(**(original | {"varid": 10})), codegen=codegen)
    different = CDirtyExpression(SimpleNamespace(**(original | {"bits": 8})), codegen=codegen)
    assert _same_c_expression_8616(lhs, same)
    assert not _same_c_expression_8616(lhs, different)


def test_unknown_dirty_expression_requires_payload_identity():
    codegen = _DummyCodegen()
    payload = object()
    lhs = CDirtyExpression(payload, codegen=codegen)
    same = CDirtyExpression(payload, codegen=codegen)
    different = CDirtyExpression(object(), codegen=codegen)
    assert _same_c_expression_8616(lhs, same)
    assert not _same_c_expression_8616(lhs, different)


def test_cycle_detection_does_not_confuse_shared_subtrees_with_cycles():
    codegen = _DummyCodegen()
    shared = CConstant(1, SimTypeShort(False), codegen=codegen)
    root = CBinaryOp("Or", shared, shared, codegen=codegen)
    assert not _c_ast_cycle_path_8616(root)
    assert not _c_ast_cycle_path_8616(root, max_nodes=0)


@pytest.mark.parametrize("base", [int, str, list])
def test_builtin_subclasses_keep_dynamic_codegen_boundary_and_children(base):
    """Only exact builtins are leaves; foreign extensions retain live metadata."""
    class Boundary(base):
        pass

    node = Boundary()
    child = CConstant(7, SimTypeShort(False), codegen=_DummyCodegen())
    node.child = child
    assert not c_ast_utils._structured_codegen_node_8616(node)
    Boundary.__module__ = "angr.analyses.decompiler.structured_codegen.synthetic"
    assert c_ast_utils._structured_codegen_node_8616(node)
    assert list(c_ast_utils._iter_c_nodes_deep_8616(node)) == [node, child]


def test_codegen_classifier_does_not_require_hashable_foreign_classes():
    """Node classification must not invoke a foreign metaclass's hashing."""
    class UnhashableType(type):
        __hash__ = None

    class Boundary(metaclass=UnhashableType):
        __module__ = "angr.analyses.decompiler.structured_codegen.synthetic"

    assert c_ast_utils._structured_codegen_node_8616(Boundary())


def test_deep_walk_reports_broken_child_with_original_cause():
    """A failed dynamic read cannot silently erase a subtree."""
    failure = RuntimeError("broken child")

    class CBinaryOp:
        __module__ = "angr.analyses.decompiler.structured_codegen.synthetic"
        lhs = None

        @property
        def rhs(self):
            raise failure

    with pytest.raises(c_ast_utils.CTraversalContractError8616) as caught:
        tuple(_iter_c_nodes_deep_8616(CBinaryOp()))
    assert caught.value.reason is c_ast_utils.CTraversalFailure8616.CHILD_READ
    assert caught.value.node_type == "CBinaryOp"
    assert caught.value.child_path == "rhs"
    assert caught.value.__cause__ is failure


def test_deep_walk_revisits_live_fields_and_preserves_shared_container_order():
    """Nested cyclic containers retain their node order on each fresh walk."""
    codegen = _DummyCodegen()
    first = CConstant(1, SimTypeShort(False), codegen=codegen)
    second = CConstant(2, SimTypeShort(False), codegen=codegen)
    values = [first, second]
    values.append(values)
    root = CBinaryOp("Or", first, second, codegen=codegen)
    root.lhs = values
    root.rhs = values
    assert tuple(_iter_c_nodes_deep_8616(root)) == (root, first, second)
    values.pop(0)
    assert tuple(_iter_c_nodes_deep_8616(root)) == (root, second)
