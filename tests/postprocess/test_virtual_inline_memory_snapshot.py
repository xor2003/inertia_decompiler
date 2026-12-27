"""Cleanup must retain a captured value when its underlying memory changes."""

import shutil
import subprocess

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CForLoop,
    CReturn,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimTemporaryVariable

from inertia.postprocess.decompiler_postprocess_simplify import _inline_single_assignment_virtual_expressions_8616
from tests.postprocess.test_x86_16_decompiler_postprocess_simplify import _codegen, _const

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("global_name", ["g_counter", "inertia_eax"])
def test_inline_preserves_memory_snapshot_across_write(tmp_path, global_name):
    """A side-effect-free global read is not an invariant value across writes."""
    compiler = shutil.which("gcc")
    if compiler is None:
        pytest.skip("host gcc is required to execute the cleaned C expression")
    codegen = _codegen([])
    codegen.display_block_addrs = False
    codegen.display_vvar_ids = False
    codegen.use_compound_assignments = False
    codegen.show_casts = False
    codegen.const_formats = {}
    word = SimTypeShort(False).with_arch(codegen.project.arch)
    state = CVariable(SimMemoryVariable(0x2000, 2, name=global_name), variable_type=word, codegen=codegen)
    temporary = CVariable(SimTemporaryVariable(1, 2), variable_type=word, codegen=codegen)
    temporary.variable.name = "tmp_1"
    captured = CAssignment(temporary, CBinaryOp("Add", state, _const(1, codegen), codegen=codegen), codegen=codegen)
    overwritten = CAssignment(state, _const(20, codegen), codegen=codegen)
    returned = CReturn(temporary, codegen=codegen)
    codegen.cfunc.statements.statements = [captured, overwritten, returned]

    _inline_single_assignment_virtual_expressions_8616(codegen)
    rendered = "".join(text for text, _ in codegen.cfunc.statements.c_repr_chunks())
    source = tmp_path / "snapshot.c"
    source.write_text(
        "unsigned short " + global_name + "=1;\n"
        "unsigned short run(void) { unsigned short tmp_1;\n" + rendered + "}\n"
        "int main(void) { return run()!=2; }\n"
    )
    executable = tmp_path / "snapshot"
    subprocess.run([compiler, str(source), "-o", str(executable)], check=True, capture_output=True, timeout=15)
    subprocess.run([str(executable)], check=True, capture_output=True, timeout=5)
    assert captured in codegen.cfunc.statements.statements
    assert returned.retval is temporary


def test_repeated_virtual_inlining_preserves_gp_word_capture_chain():
    """Each captured ESP step narrows the arithmetic to a 16-bit word."""
    codegen = _codegen([])
    word = SimTypeShort(False).with_arch(codegen.project.arch)
    esp = CVariable(SimMemoryVariable(0x2000, 2, name="inertia_esp"),
                    variable_type=word, codegen=codegen)
    statements = []
    captures = []
    previous = esp
    operations = ("Add", "Sub") * 20
    for index, operation in enumerate(operations, start=21):
        temporary = CVariable(SimTemporaryVariable(index, 2), variable_type=word, codegen=codegen)
        temporary.variable.name = f"tmp_{index}"
        capture = CAssignment(
            temporary,
            CBinaryOp(operation, previous, _const(2, codegen), codegen=codegen),
            codegen=codegen,
            tags={"inertia_gp_version_capture_8616": True},
        )
        statements.append(capture)
        captures.append(capture)
        if index < 60:
            statements.append(CAssignment(esp, _const(index, codegen), codegen=codegen))
        previous = temporary
    returned = CReturn(previous, codegen=codegen)
    statements.append(returned)
    root = codegen.cfunc.statements
    root.statements = statements

    for _ in range(3):
        _inline_single_assignment_virtual_expressions_8616(codegen)

    retained = [statement for statement in root.statements
                if statement.tags and statement.tags.get("inertia_gp_version_capture_8616") is True]
    assert [statement.lhs.variable for statement in retained] == [capture.lhs.variable for capture in captures]
    previous = esp
    for capture, operation in zip(retained, operations, strict=True):
        assert isinstance(capture.rhs, CBinaryOp)
        assert capture.rhs.op == operation
        assert capture.rhs.lhs is previous
        assert capture.rhs.rhs.value == 2
        assert capture.lhs.variable_type == word
        previous = capture.lhs
    assert returned.retval is previous


def test_inline_still_consumes_constant_virtual_value():
    """A literal has no mutable memory dependency and remains eligible."""
    codegen = _codegen([])
    word = SimTypeShort(False).with_arch(codegen.project.arch)
    temporary = CVariable(SimTemporaryVariable(1, 2), variable_type=word, codegen=codegen)
    temporary.variable.name = "tmp_1"
    returned = CReturn(temporary, codegen=codegen)
    codegen.cfunc.statements.statements = [CAssignment(temporary, _const(7, codegen), codegen=codegen), returned]
    assert _inline_single_assignment_virtual_expressions_8616(codegen)
    assert codegen.cfunc.statements.statements == [returned]
    assert returned.retval.value == 7


def test_inline_respects_loop_carried_updates(tmp_path):
    """A preheader constant reaches the exit only for a zero-trip loop."""
    compiler = shutil.which("gcc")
    if compiler is None:
        pytest.skip("host gcc is required to execute the cleaned loop")
    codegen = _codegen([])
    codegen.display_block_addrs = False
    codegen.display_vvar_ids = False
    codegen.use_compound_assignments = False
    codegen.show_casts = False
    codegen.const_formats = {}
    codegen.braces_on_own_lines = False
    codegen.indent_delta = 4
    word = SimTypeShort(False).with_arch(codegen.project.arch)
    limit = CVariable(SimMemoryVariable(0x2000, 2, name="limit"), variable_type=word, codegen=codegen)
    temporary = CVariable(SimTemporaryVariable(1, 2), variable_type=word, codegen=codegen)
    temporary.variable.name = "tmp_1"
    initial = CAssignment(temporary, _const(0, codegen), codegen=codegen)
    update = CAssignment(temporary, CBinaryOp("Add", temporary, _const(1, codegen), codegen=codegen), codegen=codegen)
    loop = CForLoop(
        None, CBinaryOp("CmpLT", temporary, limit, codegen=codegen), None,
        CStatements([update], codegen=codegen), codegen=codegen,
    )
    returned = CReturn(temporary, codegen=codegen)
    codegen.cfunc.statements.statements = [initial, loop, returned]
    _inline_single_assignment_virtual_expressions_8616(codegen)
    assert returned.retval is temporary
    assert codegen.cfunc.statements.statements == [initial, loop, returned]
    rendered = "".join(text for text, _ in codegen.cfunc.statements.c_repr_chunks())
    source = tmp_path / "accumulator.c"
    source.write_text(
        "unsigned short run(unsigned short limit) { unsigned short tmp_1;\n" + rendered + "}\n"
        "int main(void) { return run(0)!=0 || run(3)!=3; }\n"
    )
    executable = tmp_path / "accumulator"
    subprocess.run([compiler, str(source), "-o", str(executable)], check=True, capture_output=True, timeout=15)
    subprocess.run([str(executable)], check=True, capture_output=True, timeout=5)


def test_inline_retains_preheader_value_used_only_inside_loop_body():
    """A shared AST leaf is still a read when reached through another edge."""
    codegen = _codegen([])
    word = SimTypeShort(False).with_arch(codegen.project.arch)
    temporary = CVariable(SimTemporaryVariable(1, 2), variable_type=word, codegen=codegen)
    temporary.variable.name = "tmp_1"
    initial = CAssignment(temporary, _const(37, codegen), codegen=codegen)
    use = CReturn(temporary, codegen=codegen)
    loop = CForLoop(None, _const(1, codegen), None, CStatements([use], codegen=codegen), codegen=codegen)
    codegen.cfunc.statements.statements = [initial, loop]
    _inline_single_assignment_virtual_expressions_8616(codegen)
    assert initial in codegen.cfunc.statements.statements
    assert use.retval is temporary
