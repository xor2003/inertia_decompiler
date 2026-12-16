"""Check that changed non-test Python modules and definitions have explicit contracts.

Layer: Tooling/gates.
Responsibility: enforce changed-file docstring, type annotation, dot-access, and loud-exception ratchets.
"""

from __future__ import annotations

import argparse
import ast
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

type LineTrackedNode = (
    ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Assign | ast.AnnAssign | ast.AugAssign
)

_DYNAMIC_ATTR_BOUNDARY_TERMS = frozenset(("third-party", "angr", "codegen", "plugin", "compatibility"))
_BROAD_EXCEPTION_NAMES = frozenset(("Exception", "BaseException"))
_PROCESS_EXIT_CALL_NAMES = frozenset(("exit", "_exit", "quit"))


def _is_test_path(path: Path) -> bool:
    """Return whether a path belongs to the test tree."""

    parts = set(path.parts)
    if "scripts" in parts or path.parent.parts[-2:] == ("tools", "dev"):
        return False
    return path.name.startswith("test_") or "tests" in parts or path.match("angr_platforms/tests/*.py")


def _tracked_by_git(path: Path) -> bool:
    """Return whether a path is tracked in the current git repository."""

    result = subprocess.run(
        ["git", "ls-files", "--error-unmatch", str(path)],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode == 0


def _changed_lines_for_tracked_path(path: Path) -> set[int]:
    """Return added or modified line numbers in the working-tree diff for one file."""

    result = subprocess.run(
        ["git", "diff", "--unified=0", "--", str(path)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"git diff failed for {path}")
    changed: set[int] = set()
    for line in result.stdout.splitlines():
        if not line.startswith("@@"):
            continue
        marker = line.split("+", 1)[1].split(" ", 1)[0]
        start_text, _, count_text = marker.partition(",")
        start = int(start_text)
        count = int(count_text or "1")
        changed.update(range(start, start + count))
    return changed


def _changed_lines(path: Path) -> set[int]:
    """Return changed lines, treating untracked files as fully changed."""

    if not _tracked_by_git(path):
        line_count = len(path.read_text(encoding="utf-8").splitlines())
        return set(range(1, line_count + 1))
    return _changed_lines_for_tracked_path(path)


@dataclass(frozen=True)
class _ModuleReview:
    """One file's source and changed-line snapshot for a single gate visit."""

    path: Path
    changed: set[int]
    source: str
    tree: ast.Module
    nodes: tuple[ast.AST, ...]


def _module_review(path: Path, review: _ModuleReview | None) -> _ModuleReview:
    """Reuse only an explicitly supplied same-file snapshot, never global state."""
    if review is not None:
        if review.path != path:
            raise ValueError("module review belongs to a different path")
        return review
    changed = _changed_lines(path)
    source = path.read_text(encoding="utf-8") if changed else ""
    tree = ast.parse(source, filename=str(path)) if changed else ast.Module(body=[], type_ignores=[])
    return _ModuleReview(path, changed, source, tree, tuple(ast.walk(tree)))


def _arg_missing_annotation(arg: ast.arg) -> bool:
    """Return whether a function argument lacks an annotation."""

    if arg.arg in {"self", "cls"}:
        return False
    return arg.annotation is None


def _function_missing_annotations(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """Return missing annotation labels for a function definition."""

    missing: list[str] = []
    positional = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    for arg in positional:
        if _arg_missing_annotation(arg):
            missing.append(arg.arg)
    if node.args.vararg is not None and _arg_missing_annotation(node.args.vararg):
        missing.append(f"*{node.args.vararg.arg}")
    if node.args.kwarg is not None and _arg_missing_annotation(node.args.kwarg):
        missing.append(f"**{node.args.kwarg.arg}")
    if node.returns is None:
        missing.append("return")
    return missing


def _is_public_definition_name(name: str) -> bool:
    """Return whether a definition is part of the public owned contract."""

    return not name.startswith("_")


def _definition_touches_changed_lines(node: LineTrackedNode, changed: set[int]) -> bool:
    """Return whether a definition range intersects changed working-tree lines."""

    start = node.lineno
    end = node.end_lineno if node.end_lineno is not None else start
    return any(line in changed for line in range(start, end + 1))


def _line_range_touches_changed_lines(start: int, end: int | None, changed: set[int]) -> bool:
    """Return whether a source line range intersects changed working-tree lines."""

    last = end if end is not None else start
    return any(line in changed for line in range(start, last + 1))


def _changed_functions_missing_annotations(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed functions without full annotations."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    diagnostics: list[str] = []
    for node in review.nodes:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not _definition_touches_changed_lines(node, changed):
            continue
        missing = _function_missing_annotations(node)
        if missing:
            diagnostics.append(f"{path}:{node.lineno}: {node.name} missing annotations: {', '.join(missing)}")
    return diagnostics


def _changed_definitions_missing_docstrings(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed public definitions without docstrings."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    tree = review.tree
    diagnostics: list[str] = []
    public_defs: list[ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            public_defs.append(node)
        if isinstance(node, ast.ClassDef):
            public_defs.extend(
                stmt
                for stmt in node.body
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            )
    for node in public_defs:
        if _is_public_definition_name(node.name) and _definition_touches_changed_lines(node, changed):  # noqa: SIM102
            if not (ast.get_docstring(node) or "").strip():
                diagnostics.append(f"{path}:{node.lineno}: {node.name} missing docstring")
    return diagnostics


def _decorator_name(node: ast.AST) -> str | None:
    """Return the simple decorator name for class-contract checks."""

    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    return None


def _class_is_dataclass(node: ast.ClassDef) -> bool:
    """Return whether a class is decorated as a dataclass."""

    return any(_decorator_name(decorator) == "dataclass" for decorator in node.decorator_list)


def _class_is_enum(node: ast.ClassDef) -> bool:
    """Return whether a class inherits from an enum base."""

    return any(_decorator_name(base) in {"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"} for base in node.bases)


def _class_is_string_status_enum(node: ast.ClassDef) -> bool:
    """Return whether an enum class should use stable string member values."""

    return any(_decorator_name(base) in {"Enum", "StrEnum"} for base in node.bases)


def _assignment_target_names(node: ast.Assign) -> tuple[str, ...]:
    """Return simple names assigned by one class-level assignment."""

    names: list[str] = []
    for target in node.targets:
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            names.extend(item.id for item in target.elts if isinstance(item, ast.Name))
    return tuple(names)


def _changed_dataclass_fields_missing_annotations(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed dataclass fields written without annotations."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    diagnostics: list[str] = []
    for class_node in review.nodes:
        if not isinstance(class_node, ast.ClassDef) or not _class_is_dataclass(class_node):
            continue
        for stmt in class_node.body:
            if not isinstance(stmt, ast.Assign) or not _definition_touches_changed_lines(stmt, changed):
                continue
            for field_name in _assignment_target_names(stmt):
                if _is_public_definition_name(field_name):
                    diagnostics.append(f"{path}:{stmt.lineno}: {class_node.name}.{field_name} missing annotation")
    return diagnostics


def _changed_enum_members_missing_string_values(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed status enum members without string values."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    diagnostics: list[str] = []
    for class_node in review.nodes:
        if not isinstance(class_node, ast.ClassDef) or not _class_is_string_status_enum(class_node):
            continue
        for stmt in class_node.body:
            if not isinstance(stmt, ast.Assign) or not _definition_touches_changed_lines(stmt, changed):
                continue
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            for member_name in _assignment_target_names(stmt):
                if _is_public_definition_name(member_name):
                    diagnostics.append(
                        f"{path}:{stmt.lineno}: {class_node.name}.{member_name} must use an explicit string value"
                    )
    return diagnostics


def _is_explicit_type_alias(stmt: ast.Assign) -> bool:
    """Return whether the assignment declares a type alias through ``TypeAliasType``.

    Annotating such an assignment turns the alias into a plain variable for
    mypy, so the explicit call is its type annotation.
    """

    call = stmt.value
    if not isinstance(call, ast.Call):
        return False
    func = call.func
    return (isinstance(func, ast.Attribute) and func.attr == "TypeAliasType") or (
        isinstance(func, ast.Name) and func.id == "TypeAliasType"
    )


def _is_explicit_type_variable(stmt: ast.Assign) -> bool:
    """Recognize a named typing.TypeVar declaration that must be unannotated.

    Both ty and mypyc require a simple assignment. A factory on another
    object, a mismatched declared name or an unpacking is not a declaration.
    """
    match stmt:
        case ast.Assign(
            targets=[ast.Name(id=name)],
            value=ast.Call(
                func=ast.Attribute(value=ast.Name(id="typing"), attr="TypeVar"),
                args=[ast.Constant(value=declared_name), *_],
            ),
        ):
            return name == declared_name
        case _:
            return False


def _changed_public_assignments_missing_annotations(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed public module/class assignments without annotations."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    tree = review.tree
    diagnostics: list[str] = []
    scopes: list[tuple[str | None, list[ast.stmt]]] = [(None, tree.body)]
    scopes.extend(
        (class_node.name, class_node.body)
        for class_node in tree.body
        if isinstance(class_node, ast.ClassDef) and not _class_is_dataclass(class_node) and not _class_is_enum(class_node)
    )
    for scope_name, body in scopes:
        for stmt in body:
            if (
                not isinstance(stmt, ast.Assign)
                or _is_explicit_type_alias(stmt)
                or (scope_name is None and _is_explicit_type_variable(stmt))
                or not _definition_touches_changed_lines(stmt, changed)
            ):
                continue
            for target_name in _assignment_target_names(stmt):
                if not _is_public_definition_name(target_name):
                    continue
                qualified_name = f"{scope_name}.{target_name}" if scope_name is not None else target_name
                diagnostics.append(f"{path}:{stmt.lineno}: {qualified_name} missing annotation")
    return diagnostics


def _literal_dunder_all_names(value: ast.AST | None) -> tuple[str, ...] | None:
    """Return literal __all__ names, or None when the assignment is computed."""

    if not isinstance(value, (ast.Tuple, ast.List)):
        return None
    names: list[str] = []
    for element in value.elts:
        if not (isinstance(element, ast.Constant) and isinstance(element.value, str)):
            return None
        names.append(element.value)
    return tuple(names)


def _changed_computed_dunder_all(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed computed __all__ export contracts."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    tree = review.tree
    diagnostics: list[str] = []
    for stmt in tree.body:
        targets: Sequence[ast.expr]
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
            value: ast.AST | None = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            targets = (stmt.target,)
            value = stmt.value
        elif isinstance(stmt, ast.AugAssign):
            targets = (stmt.target,)
            value = None
        else:
            continue
        if not any(isinstance(target, ast.Name) and target.id == "__all__" for target in targets):
            continue
        if not _definition_touches_changed_lines(stmt, changed):
            continue
        if _literal_dunder_all_names(value) is None:
            diagnostics.append(f"{path}:{stmt.lineno}: __all__ must be a literal tuple/list of string exports")
    return diagnostics


def _dynamic_attr_access_has_reason(lines: list[str], line_no: int) -> bool:
    """Return whether an attached comment explains a dynamic attribute boundary."""

    nearby_comments: list[str] = []
    for line in lines[max(0, line_no - 2) : line_no]:
        _, separator, comment = line.partition("#")
        if separator:
            nearby_comments.append(comment.strip().lower())
    reason = " ".join(nearby_comments)
    return (
        "dynamic" in reason
        and "boundary" in reason
        and any(term in reason for term in _DYNAMIC_ATTR_BOUNDARY_TERMS)
    )


def _dynamic_attr_reason_in_text(text: str | None) -> bool:
    """Return whether owned documentation explains a dynamic attribute boundary."""

    reason = (text or "").lower()
    return (
        "dynamic" in reason
        and "boundary" in reason
        and any(term in reason for term in _DYNAMIC_ATTR_BOUNDARY_TERMS)
    )


def _enclosing_dynamic_attr_reason(
    tree: ast.Module, line_no: int, *, nodes: tuple[ast.AST, ...] | None = None,
) -> str | None:
    """Return the nearest enclosing docstring that explains dynamic attribute access."""

    owner: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None = None
    for node in ast.walk(tree) if nodes is None else nodes:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        end = node.end_lineno if node.end_lineno is not None else node.lineno
        if not (node.lineno <= line_no <= end):
            continue
        if owner is None or node.lineno >= owner.lineno:
            owner = node
    if owner is not None:
        docstring = ast.get_docstring(owner)
        if _dynamic_attr_reason_in_text(docstring):
            return docstring
    module_docstring = ast.get_docstring(tree)
    if _dynamic_attr_reason_in_text(module_docstring):
        return module_docstring
    return None


def _head_source(path: Path) -> str | None:
    """Return a tracked file's HEAD source, or none when no baseline exists."""

    result = subprocess.run(
        ["git", "show", f"HEAD:{path.as_posix()}"],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return result.stdout if result.returncode == 0 else None


def _static_setattr_key(node: ast.Call) -> tuple[str, str] | None:
    """Return a stable target/field key for fixed-name setattr calls."""

    if not (
        isinstance(node.func, ast.Name)
        and node.func.id == "setattr"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and isinstance(node.args[1].value, str)
        and node.args[1].value.isidentifier()
    ):
        return None
    return ast.unparse(node.args[0]), node.args[1].value


def _static_setattr_counts(
    source: str | None, *, tree: ast.Module | None = None, nodes: tuple[ast.AST, ...] | None = None,
) -> Counter[tuple[str, str]]:
    """Count fixed-name setattr slots in source for debt-ratchet comparison."""

    if source is None:
        return Counter()
    if tree is None:
        tree = ast.parse(source)
    return Counter(
        key
        for node in (ast.walk(tree) if nodes is None else nodes)
        if isinstance(node, ast.Call)
        for key in (_static_setattr_key(node),)
        if key is not None
    )


def _changed_dynamic_attribute_access_missing_reason(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed getattr/setattr calls without a dynamic-boundary reason."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    source = review.source
    lines = source.splitlines()
    tree = review.tree
    diagnostics: list[str] = []
    baseline_static_setattrs = _static_setattr_counts(_head_source(path))
    current_static_setattrs = _static_setattr_counts(source, tree=tree, nodes=review.nodes)
    for node in review.nodes:
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"getattr", "setattr"}
            and _line_range_touches_changed_lines(node.lineno, node.end_lineno, changed)
        ):
            continue
        static_key = _static_setattr_key(node)
        if static_key is not None:
            if current_static_setattrs[static_key] <= baseline_static_setattrs[static_key]:
                continue
            diagnostics.append(
                f"{path}:{node.lineno}: static setattr field {static_key[1]!r} must use dot access; "
                "dynamic-boundary exceptions require a runtime-computed field name"
            )
            continue
        if _dynamic_attr_access_has_reason(lines, node.lineno) or _enclosing_dynamic_attr_reason(tree, node.lineno, nodes=review.nodes):
            continue
        diagnostics.append(
            f"{path}:{node.lineno}: {node.func.id} requires nearby dynamic-boundary reason; "
            "use dot access for owned contracts"
        )
    return diagnostics


def _qualified_simple_name(node: ast.expr) -> str | None:
    """Return the last identifier of a plain or attribute-qualified expression."""

    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _broad_name_among(clauses: Iterable[ast.expr]) -> str | None:
    """Return the first broad base named by caught exception clauses."""

    for clause in clauses:
        name = _qualified_simple_name(clause)
        if name in _BROAD_EXCEPTION_NAMES:
            return name
    return None


def _caught_broad_exception_name(caught: ast.expr | None) -> str | None:
    """Return the broad base an except clause catches, or None when the catch is specific."""

    if caught is None:
        return "bare except"
    return _broad_name_among(caught.elts if isinstance(caught, ast.Tuple) else (caught,))


def _ends_process(stmt: ast.stmt) -> bool:
    """Return whether one statement is a call that exits the interpreter."""

    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
        return False
    return _qualified_simple_name(stmt.value.func) in _PROCESS_EXIT_CALL_NAMES


def _match_cannot_complete_normally(stmt: ast.Match) -> bool:
    """Return whether every match arm raises and an unguarded arm always applies."""

    always_applies = any(
        isinstance(choice.pattern, ast.MatchAs) and choice.pattern.pattern is None and choice.guard is None
        for choice in stmt.cases
    )
    return always_applies and all(_cannot_complete_normally(choice.body) for choice in stmt.cases)


def _cannot_complete_normally(stmts: list[ast.stmt]) -> bool:
    """Return whether a statement list always raises or exits instead of falling through."""

    for stmt in stmts:
        if isinstance(stmt, ast.Raise) or _ends_process(stmt):
            return True
        if isinstance(stmt, ast.If):
            if stmt.orelse and _cannot_complete_normally(stmt.body) and _cannot_complete_normally(stmt.orelse):
                return True
        elif isinstance(stmt, ast.With | ast.AsyncWith):
            if _cannot_complete_normally(stmt.body):
                return True
        elif isinstance(stmt, ast.Try):
            if stmt.finalbody and _cannot_complete_normally(stmt.finalbody):
                return True
        elif isinstance(stmt, ast.Match) and _match_cannot_complete_normally(stmt):
            return True
    return False


def _contextlib_suppress_names(tree: ast.Module) -> frozenset[str]:
    """Return the names bound to contextlib.suppress by the module's imports."""

    return frozenset(
        alias.asname or alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "contextlib"
        for alias in node.names
        if alias.name == "suppress"
    )


def _suppressed_broad_exception_name(node: ast.Call, suppress_names: frozenset[str]) -> str | None:
    """Return the broad base a contextlib.suppress call silences, or None."""

    func = node.func
    is_contextlib_suppress = (
        isinstance(func, ast.Attribute)
        and func.attr == "suppress"
        and isinstance(func.value, ast.Name)
        and func.value.id == "contextlib"
    ) or (isinstance(func, ast.Name) and func.id in suppress_names)
    if not is_contextlib_suppress:
        return None
    caught: list[ast.expr] = list(node.args)
    for argument in node.args:
        if isinstance(argument, ast.Tuple):
            caught.extend(argument.elts)
    return _broad_name_among(caught)


def _changed_broad_silent_handlers(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics for changed broad exception handlers that can complete silently."""

    review = _module_review(path, review)
    changed = review.changed
    if not changed:
        return []
    suppress_names = _contextlib_suppress_names(review.tree)
    diagnostics: list[str] = []
    for node in review.nodes:
        if isinstance(node, ast.ExceptHandler):
            if not _line_range_touches_changed_lines(node.lineno, node.end_lineno, changed):
                continue
            broad_name = _caught_broad_exception_name(node.type)
            if broad_name is None or _cannot_complete_normally(node.body):
                continue
            diagnostics.append(
                f"{path}:{node.lineno}: broad '{broad_name}' handler can complete silently; "
                "catch the specific exception type, or re-raise or wrap it with its cause"
            )
        elif isinstance(node, ast.Call) and _line_range_touches_changed_lines(node.lineno, node.end_lineno, changed):
            broad_name = _suppressed_broad_exception_name(node, suppress_names)
            if broad_name is not None:
                diagnostics.append(
                    f"{path}:{node.lineno}: suppress({broad_name}) silences every failure; "
                    "suppress only the specific exception type"
                )
    return diagnostics


def _changed_module_missing_docstring(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics when a changed module lacks a module docstring."""

    review = _module_review(path, review)
    if not review.changed:
        return []
    tree = review.tree
    if (ast.get_docstring(tree) or "").strip():
        return []
    return [f"{path}:1: module missing docstring"]


def _changed_module_docstring_missing_layer(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics when a changed module docstring lacks ownership."""

    review = _module_review(path, review)
    if not review.changed:
        return []
    tree = review.tree
    docstring = ast.get_docstring(tree) or ""
    if not docstring.strip() or "Layer:" in docstring:
        return []
    return [f"{path}:1: module docstring missing Layer: ownership"]


def _changed_module_docstring_missing_responsibility(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics when a changed module docstring lacks responsibility."""

    review = _module_review(path, review)
    if not review.changed:
        return []
    tree = review.tree
    docstring = ast.get_docstring(tree) or ""
    if not docstring.strip() or "Responsibility:" in docstring:
        return []
    return [f"{path}:1: module docstring missing Responsibility: ownership"]


def _module_has_future_annotations(tree: ast.Module) -> bool:
    """Return whether a module enables postponed annotation evaluation."""

    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )


def _changed_module_missing_future_annotations(path: Path, review: _ModuleReview | None = None) -> list[str]:
    """Return diagnostics when a changed module lacks postponed annotations."""

    review = _module_review(path, review)
    if not review.changed:
        return []
    tree = review.tree
    if _module_has_future_annotations(tree):
        return []
    return [f"{path}:1: module missing 'from __future__ import annotations'"]


def main(argv: list[str] | None = None) -> int:
    """Run the changed-definition contract ratchet."""

    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs="*")
    args = parser.parse_args(argv)
    diagnostics: list[str] = []
    loud_failures: list[str] = []
    for raw_path in args.files:
        path = Path(raw_path)
        if path.suffix != ".py" or _is_test_path(path) or not path.exists():
            continue
        review = _module_review(path, None)
        diagnostics.extend(_changed_module_missing_docstring(path, review))
        diagnostics.extend(_changed_module_docstring_missing_layer(path, review))
        diagnostics.extend(_changed_module_docstring_missing_responsibility(path, review))
        diagnostics.extend(_changed_module_missing_future_annotations(path, review))
        diagnostics.extend(_changed_functions_missing_annotations(path, review))
        diagnostics.extend(_changed_definitions_missing_docstrings(path, review))
        diagnostics.extend(_changed_dataclass_fields_missing_annotations(path, review))
        diagnostics.extend(_changed_enum_members_missing_string_values(path, review))
        diagnostics.extend(_changed_public_assignments_missing_annotations(path, review))
        diagnostics.extend(_changed_computed_dunder_all(path, review))
        diagnostics.extend(_changed_dynamic_attribute_access_missing_reason(path, review))
        loud_failures.extend(_changed_broad_silent_handlers(path, review))
    if diagnostics:
        print("changed non-test modules and definitions must be typed and documented:", file=sys.stderr)
        for diagnostic in diagnostics:
            print(diagnostic, file=sys.stderr)
    if loud_failures:
        print("changed non-test code must keep failures loud (AGENTS.md: Loud exceptions):", file=sys.stderr)
        for failure in loud_failures:
            print(failure, file=sys.stderr)
    return 1 if diagnostics or loud_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
