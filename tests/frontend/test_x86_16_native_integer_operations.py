"""Explicit AIL arithmetic types must survive hidden cosmetic C casts."""

from itertools import count
from types import SimpleNamespace

import pytest
from angr.ailment.expression import BinaryOp, Const
from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CConstant, CTypeCast
from angr.sim_type import SimTypeShort

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.native_integer_operations import (
    lower_native_integer_operation_8616,
    lower_native_widening_conversion_8616,
)
from inertia.lowering.semantic_cast import CSemanticCast8616

_DWORD_BITS = 32


def _conversion(from_bits=16, to_bits=32, signed=False, operand=None):
    """A wider conversion of native C arithmetic and the cast the native generator builds for it."""
    from angr.ailment.expression import Convert, Register
    from angr.analyses.decompiler.structured_codegen.c import CVariable
    from angr.sim_type import SimTypeInt, SimTypeShort
    from angr.sim_variable import SimRegisterVariable

    context = SimpleNamespace(
        project=SimpleNamespace(arch=Arch86_16()), next_ident=lambda name: name,
        next_node_idx=count().__next__, show_casts=False, cstyle_null_cmp=False, const_formats={},
        display_vvar_ids=False,
    )
    arch = context.project.arch
    word = SimTypeShort(False).with_arch(arch)
    # The native generator types a word sum as its word although C evaluates it in a wider integer.
    if operand is None:
        operand = CBinaryOp(
            "Add", CVariable(SimRegisterVariable(0, 2), variable_type=word, codegen=context),
            CVariable(SimRegisterVariable(2, 2), variable_type=word, codegen=context), codegen=context,
        )
    # int is 16 bits under this arch: the native cast of a word widened to a dword is a same-size cast.
    native = CTypeCast(word, SimTypeInt(False).with_arch(arch), operand, codegen=context, tags={"ins_addr": 0x1000})
    expression = Convert(0, from_bits, to_bits, signed, Register(1, 0, from_bits), ins_addr=0x1000)
    return expression, native


@pytest.mark.parametrize(("from_bits", "to_bits", "mask"), [(8, 16, 0xFF), (16, 32, 0xFFFF)])
def test_an_unsigned_wider_conversion_masks_arithmetic_to_its_own_bits(from_bits, to_bits, mask):
    expression, native = _conversion(from_bits, to_bits)
    result = lower_native_widening_conversion_8616(expression, native)
    assert isinstance(result, CTypeCast)
    assert (result.src_type, result.dst_type) == (native.src_type, native.dst_type)
    assert result.tags == native.tags
    # The mask is the idiom of the native generator: ordinary arithmetic that every later pass already reads.
    reduced = result.expr
    assert isinstance(reduced, CBinaryOp) and reduced.op == "And"
    assert reduced.lhs is native.expr
    assert isinstance(reduced.rhs, CConstant) and reduced.rhs.value == mask


def test_a_signed_wider_conversion_reduces_through_the_signed_type():
    expression, native = _conversion(signed=True)
    reduced = lower_native_widening_conversion_8616(expression, native).expr
    assert isinstance(reduced, CSemanticCast8616)
    assert (reduced.dst_type.size, reduced.dst_type.signed) == (16, True)
    assert reduced.dst_type.c_repr(name=None) == "int16_t"
    assert reduced.expr is native.expr


def test_the_reduction_survives_the_native_cast_cleanup():
    from angr.analyses.decompiler.structured_codegen.c import MakeTypecastsImplicit

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    apply_native_integer_constant_values_8616()
    expression, native = _conversion()
    result = lower_native_widening_conversion_8616(expression, native)
    # The native same-size cast goes; the reduction it hid stays.
    assert MakeTypecastsImplicit.collapse(result.dst_type, result) is result.expr
    assert MakeTypecastsImplicit.collapse(native.dst_type, native) is native.expr


def test_the_reduced_word_keeps_a_carry_out_of_the_wider_value(tmp_path):
    """0x8000 + 0x8000 wraps to 0 and carries; the wider value must not receive that carry."""
    import shutil
    import subprocess
    compiler = shutil.which("gcc")
    assert compiler is not None, "host gcc is required to execute the generated integer expression"
    expression, native = _conversion()
    reduction = lower_native_widening_conversion_8616(expression, native).expr
    assert isinstance(reduction, CBinaryOp) and reduction.op == "And"
    mask = hex(reduction.rhs.value)
    source = tmp_path / "words.c"
    source.write_text(
        "#include <stdio.h>\n"
        "unsigned short ir_low = 0x8000, ir_more = 0x8000, ir_high = 0x8000, ir_carry = 1;\n"
        "int main(void){printf(\"%lx\", ((unsigned long)((ir_high + ir_carry) & " + mask + ") << 16)"
        " | (unsigned long)((ir_low + ir_more) & " + mask + "));}\n"
    )
    executable = tmp_path / "words"
    subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)], check=True, capture_output=True, timeout=15)
    execution = subprocess.run([str(executable)], check=True, capture_output=True, text=True, timeout=5)
    assert int(execution.stdout, 16) == 0x80010000


def _operand_context():
    from angr.sim_type import SimTypeShort

    context = SimpleNamespace(
        project=SimpleNamespace(arch=Arch86_16()), next_ident=lambda name: name,
        next_node_idx=count().__next__, show_casts=False, cstyle_null_cmp=False, const_formats={},
    )
    return context, SimTypeShort(False).with_arch(context.project.arch)


@pytest.mark.parametrize("kind", ["variable", "constant", "word_mask", "load", "shift", "cast_variable"])
def test_an_operand_that_holds_its_value_is_left_alone(kind):
    from angr.analyses.decompiler.structured_codegen.c import CUnaryOp, CVariable
    from angr.sim_type import SimTypeInt
    from angr.sim_variable import SimRegisterVariable

    context, word = _operand_context()
    arch = context.project.arch
    variable = CVariable(SimRegisterVariable(0, 2), variable_type=word, codegen=context)
    operand = {
        "variable": variable,
        "constant": CConstant(0x8000, word, codegen=context),
        "word_mask": CBinaryOp("And", variable, CConstant(0xFFFF, word, codegen=context), codegen=context),
        "load": CUnaryOp("Deref", CBinaryOp("Add", variable, CConstant(4, word, codegen=context), codegen=context), codegen=context),
        "shift": CBinaryOp("Shr", variable, CConstant(1, word, codegen=context), codegen=context),
        "cast_variable": CTypeCast(word, SimTypeInt(False).with_arch(arch), variable, codegen=context),
    }[kind]
    expression, native = _conversion(operand=operand)
    assert lower_native_widening_conversion_8616(expression, native) is None


def test_arithmetic_below_a_cosmetic_cast_is_masked_too():
    from angr.analyses.decompiler.structured_codegen.c import CVariable
    from angr.sim_type import SimTypeInt, SimTypeShort
    from angr.sim_variable import SimRegisterVariable

    context, word = _operand_context()
    arch = context.project.arch
    inner = CBinaryOp(
        "Add", CVariable(SimRegisterVariable(0, 2), variable_type=word, codegen=context),
        CVariable(SimRegisterVariable(2, 2), variable_type=word, codegen=context), codegen=context,
    )
    # The native generator casts a signed sum to the unsigned type of the conversion before it widens.
    casted = CTypeCast(SimTypeShort(True).with_arch(arch), SimTypeInt(False).with_arch(arch), inner, codegen=context)
    expression, native = _conversion(operand=casted)
    result = lower_native_widening_conversion_8616(expression, native)
    assert isinstance(result.expr, CBinaryOp) and result.expr.op == "And"
    assert result.expr.lhs is casted


@pytest.mark.parametrize(("from_bits", "to_bits"), [(32, 16), (16, 16), (1, 16), (1, 8)])
def test_a_conversion_that_does_not_widen_or_has_no_c_width_source_is_left_alone(from_bits, to_bits):
    expression, native = _conversion(from_bits, to_bits)
    assert lower_native_widening_conversion_8616(expression, native) is None


def test_a_native_result_that_is_not_a_cast_is_left_alone():
    expression, native = _conversion()
    mask = CBinaryOp("And", native.expr, CConstant(0xFFFF, native.src_type, codegen=native.codegen), codegen=native.codegen)
    assert lower_native_widening_conversion_8616(expression, mask) is None


def test_live_codegen_hook_reduces_the_operand_of_a_wider_conversion():
    from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    expression, native = _conversion()
    context = native.codegen
    installed = CStructuredCodeGenerator._handle_Expr_Convert

    def native_generator(self, expression, **kwargs):
        return native

    # A double stands in for the native generator; the installed hook is restored whatever ran before.
    CStructuredCodeGenerator._handle_Expr_Convert = native_generator
    try:
        apply_native_integer_constant_values_8616()
        result = CStructuredCodeGenerator._handle_Expr_Convert(context, expression)
    finally:
        CStructuredCodeGenerator._handle_Expr_Convert = installed
        apply_native_integer_constant_values_8616()
    assert isinstance(result, CTypeCast)
    assert isinstance(result.expr, CBinaryOp) and result.expr.op == "And"
    assert result.expr.lhs is native.expr
    report = context._inertia_integer_constant_report_8616
    assert (report.raw_fact_count, report.normalized_fact_count, report.classified_fact_count, report.materialized_count, report.failure_count) == (1, 1, 1, 1, 0)


def _handled_by_the_live_hook(context, expression, native):
    """Run the installed widening conversion hook while a double stands in as the native generator."""
    from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    installed = CStructuredCodeGenerator._handle_Expr_Convert

    def native_generator(self, expression, **kwargs):
        return native

    # A double stands in for the native generator; the installed hook is restored whatever ran before.
    CStructuredCodeGenerator._handle_Expr_Convert = native_generator
    try:
        apply_native_integer_constant_values_8616()
        return CStructuredCodeGenerator._handle_Expr_Convert(context, expression)
    finally:
        CStructuredCodeGenerator._handle_Expr_Convert = installed
        apply_native_integer_constant_values_8616()


def _handled_path(container):
    """Return the chain of AIL nodes the generator handles the conversion below, outermost first."""
    from angr.ailment.expression import BinaryOp, Convert, Load, Register
    from angr.ailment.statement import Store

    expression = Convert(0, 16, 32, False, Register(1, 0, 16), ins_addr=0x1000)
    value = BinaryOp(0, "Or", (expression, Const(None, 32, 0x100)), bits=32)
    if container == "value":
        return [value, expression]
    # An address is the converted offset plus a displacement.
    address = BinaryOp(0, "Add", (expression, Const(None, 32, 1)), bits=32)
    if container == "load_address":
        return [Load(0, address, 1, "Iend_LE", ins_addr=0x1001), address, expression]
    store = Store(0, address, value, 1, "Iend_LE", ins_addr=0x1001)
    if container == "store_address":
        return [store, address, expression]
    assert container == "store_value"
    return [store, value, expression]


@pytest.mark.parametrize(
    ("container", "reduced"), [("load_address", False), ("store_address", False), ("store_value", True), ("value", True)],
)
def test_a_conversion_below_the_address_of_a_memory_access_keeps_its_native_shape(container, reduced):
    """The address is read by shape by the later lowerings; a stored or loaded value is reduced as before."""
    expression, native = _conversion()
    native.codegen._inertia_handle_path_8616 = _handled_path(container)
    result = _handled_by_the_live_hook(native.codegen, expression, native)
    assert (result is not native) is reduced


def test_the_offset_of_a_segmented_read_is_not_reduced():
    """`mov al, [bx+si+1]` (55 8b ec 8a 40 01 5d c3): the offset below the read is an address, not a value."""
    from angr.analyses.decompiler.structured_codegen import c as structured_c

    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
    from inertia.lowering.runtime_memory_helpers import SegmentedMemoryReadHelper8616, segmented_memory_read_helper_8616
    from tests.frontend.test_x86_16_smoketest import _project_from_bytes

    project = _project_from_bytes(bytes.fromhex("558bec8a40015dc3"))
    cfg = project.analyses.CFGFast(normalize=True)
    decompiler = project.analyses.Decompiler(cfg.functions[0x1000], cfg=cfg)
    reads = [
        node
        for node in _iter_c_nodes_deep_8616(decompiler.codegen.cfunc.statements)
        if isinstance(node, structured_c.CFunctionCall)
        and segmented_memory_read_helper_8616(node) is SegmentedMemoryReadHelper8616.SEG_U8
    ]
    assert len(reads) == 1
    # The native offset is a sum; a reduction would have wrapped it in the mask of its width.
    offset = reads[0].args[1]
    assert isinstance(offset, CBinaryOp) and offset.op == "Add"


def _operation(op="Shl", bits=32, signed=False, count_value=16, right_bits=8):
    context = SimpleNamespace(
        project=SimpleNamespace(arch=Arch86_16()), next_ident=lambda name: name,
        next_node_idx=count().__next__, show_casts=False, cstyle_null_cmp=False, const_formats={},
    )
    type_ = SimTypeShort(True).with_arch(context.project.arch)
    native = CBinaryOp(op, CConstant(-1, type_, codegen=context),
                       CConstant(count_value, type_, codegen=context), codegen=context)
    expression = BinaryOp(0, op, [Const(1, -1, bits), Const(2, count_value, right_bits)], signed, bits=bits)
    return expression, native


def test_word_byte_composition_keeps_required_casts_through_native_cleanup():
    from angr.ailment.expression import Register
    from angr.analyses.decompiler.structured_codegen.c import CVariable, MakeTypecastsImplicit
    from angr.sim_type import SimTypeChar
    from angr.sim_variable import SimStackVariable

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    apply_native_integer_constant_values_8616()
    expression, native = _operation(bits=16, count_value=8)
    byte_type = SimTypeChar(False).with_arch(native.codegen.project.arch)
    word_type = SimTypeShort(False).with_arch(native.codegen.project.arch)
    argument = CVariable(SimStackVariable(2, 2), variable_type=word_type, codegen=native.codegen)
    lane = CBinaryOp("Shr", argument, native.rhs, codegen=native.codegen)
    high_byte = CSemanticCast8616(None, byte_type, lane, codegen=native.codegen)
    native.lhs = high_byte
    expression = BinaryOp(0, "Shl", [Register(1, 8, 16), expression.operands[1]], False, bits=16)
    protected = lower_native_integer_operation_8616(expression, native)
    assert isinstance(protected, CSemanticCast8616)
    shifted = protected.expr
    widened = shifted.lhs
    low_byte = CSemanticCast8616(None, byte_type, argument, codegen=native.codegen)
    composed = CBinaryOp("Or", low_byte, protected, codegen=native.codegen)
    # Codegen cleanup and subsequent cleanup must not reinterpret owned casts
    # as optional promotions, even when the contextual result is already u16.
    for _ in range(2):
        assert MakeTypecastsImplicit().handle(composed) is composed
    assert composed.rhs is protected
    assert protected.expr is shifted
    assert shifted.lhs is widened
    assert widened.expr is high_byte
    assert widened.dst_type.size == 16
    assert widened.dst_type.signed is False


def test_required_conversion_survives_contextual_cast_collapse():
    from angr.analyses.decompiler.structured_codegen.c import MakeTypecastsImplicit

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    apply_native_integer_constant_values_8616()
    expression, native = _operation(bits=16, count_value=8)
    protected = lower_native_integer_operation_8616(expression, native)
    assert MakeTypecastsImplicit.collapse(protected.dst_type, protected) is protected


def test_ordinary_cosmetic_cast_still_collapses():
    from angr.analyses.decompiler.structured_codegen.c import CTypeCast, MakeTypecastsImplicit
    from angr.sim_type import SimTypeNum

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616

    apply_native_integer_constant_values_8616()
    _expression, native = _operation(bits=16, count_value=8)
    word = SimTypeNum(16, False).with_arch(native.codegen.project.arch)
    cosmetic = CTypeCast(word, word, native.rhs, codegen=native.codegen)
    assert MakeTypecastsImplicit.collapse(word, cosmetic) is native.rhs


@pytest.mark.parametrize("count_value", [0, 1, 16, 31])
def test_dword_shift_keeps_unsigned_semantic_conversion(count_value):
    expression, native = _operation(count_value=count_value)
    result = lower_native_integer_operation_8616(expression, native)
    assert isinstance(result, CBinaryOp)
    assert isinstance(result.lhs, CSemanticCast8616)
    assert result.lhs.dst_type.size == _DWORD_BITS
    assert result.lhs.dst_type.signed is False
    assert "uint32_t" in "".join(text for text, _node in result.c_repr_chunks())
    assert result.rhs is native.rhs


@pytest.mark.parametrize("op", ["Div", "Mod"])
@pytest.mark.parametrize("signed", [False, True])
def test_dword_division_keeps_both_operand_signedness(op, signed):
    expression, native = _operation(op, signed=signed, right_bits=32)
    result = lower_native_integer_operation_8616(expression, native)
    for operand in (result.lhs, result.rhs):
        assert isinstance(operand, CSemanticCast8616)
        assert operand.dst_type.size == _DWORD_BITS
        assert operand.dst_type.signed is signed


@pytest.mark.parametrize(("op", "bits", "count_value", "right_bits"), [
    ("Shl", 8, 1, 8), ("Shl", 32, 32, 8), ("Shl", 32, -1, 8),
    ("Div", 32, 2, 16), ("Add", 32, 2, 32),
])
def test_unknown_or_out_of_scope_arithmetic_is_not_reinterpreted(op, bits, count_value, right_bits):
    expression, native = _operation(op, bits=bits, count_value=count_value, right_bits=right_bits)
    assert lower_native_integer_operation_8616(expression, native) is None


@pytest.mark.parametrize("count_value", [0, 1, 8, 15])
def test_word_shift_widens_before_promotion_and_truncates_result(count_value):
    expression, native = _operation(bits=16, count_value=count_value)
    native.tags = {"ins_addr": 0x1000}
    result = lower_native_integer_operation_8616(expression, native)
    assert isinstance(result, CSemanticCast8616)
    assert result.dst_type.size == 16 and result.dst_type.signed is False
    shifted = result.expr
    assert isinstance(shifted, CBinaryOp)
    assert isinstance(shifted.lhs, CSemanticCast8616)
    assert shifted.lhs.dst_type.size == 16 and shifted.lhs.dst_type.signed is False
    assert shifted.lhs.expr is native.lhs
    assert shifted.rhs is native.rhs
    assert result.codegen is native.codegen
    assert result.tags == native.tags


@pytest.mark.parametrize("count_value", [-1, 16, 32])
def test_word_invalid_shift_count_refuses(count_value):
    expression, native = _operation(bits=16, count_value=count_value)
    assert lower_native_integer_operation_8616(expression, native) is None


def test_word_shift_requires_exact_scalar_left_width_and_literal_count():
    from angr.ailment.expression import Register
    expression, native = _operation(bits=16, count_value=8)
    expression = BinaryOp(0, "Shl", [Const(1, 255, 8), expression.operands[1]], False, bits=16)
    assert lower_native_integer_operation_8616(expression, native) is None
    expression, native = _operation(bits=16, count_value=8)
    expression = BinaryOp(0, "Shl", [expression.operands[0], Register(2, 8, 16)], False, bits=16)
    assert lower_native_integer_operation_8616(expression, native) is None
    expression, native = _operation(bits=16, count_value=8)
    expression = BinaryOp(0, "Shl", expression.operands, False, bits=16, floating_point=True)
    assert lower_native_integer_operation_8616(expression, native) is None


@pytest.mark.parametrize("value,count_value,expected", [(128, 8, 32768), (255, 8, 65280), (65535, 8, 65280), (65535, 15, 32768)])
def test_word_rendered_shift_keeps_native_low_word(tmp_path, value, count_value, expected):
    import shutil
    import subprocess
    compiler = shutil.which("gcc")
    assert compiler is not None, "host gcc is required to execute generated integer expression"
    expression, native = _operation(bits=16, count_value=count_value)
    native.lhs.value = value
    result = lower_native_integer_operation_8616(expression, native)
    assert isinstance(result, CSemanticCast8616)
    rendered = "".join(text for text, _node in result.c_repr_chunks())
    source = tmp_path / "word.c"
    source.write_text("#include <stdint.h>\n#include <stdio.h>\nint main(void){printf(\"%u\",(unsigned)(" + rendered + "));}\n")
    executable = tmp_path / "word"
    subprocess.run([compiler, "-fsanitize=undefined", "-fno-sanitize-recover=all", str(source), "-o", str(executable)], check=True, capture_output=True, timeout=15)
    execution = subprocess.run([str(executable)], check=True, capture_output=True, text=True, timeout=5)
    assert int(execution.stdout) == expected


def test_live_codegen_hook_protects_word_shift_after_byte_cast(monkeypatch):
    from angr.ailment.expression import Register
    from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
    from angr.sim_type import SimTypeNum

    from inertia.lowering.native_integer_constants import apply_native_integer_constant_values_8616
    expression, native = _operation(bits=16, count_value=8)
    expression = BinaryOp(0, "Shl", [Register(1, 32, 16), expression.operands[1]], False, bits=16)
    native.lhs = CSemanticCast8616(None, SimTypeNum(8, False), native.lhs, codegen=native.codegen)
    context = native.codegen
    context._variable_map = SimpleNamespace(variable=lambda expression: None)
    def original_codegen(self, expression, **kwargs):
        return native
    monkeypatch.setattr(CStructuredCodeGenerator, "_handle_Expr_BinaryOp", original_codegen)
    apply_native_integer_constant_values_8616()
    result = CStructuredCodeGenerator._handle_Expr_BinaryOp(context, expression)
    assert isinstance(result, CSemanticCast8616)
    assert result.dst_type.size == 16 and result.dst_type.signed is False
    assert isinstance(result.expr.lhs, CSemanticCast8616)
    assert result.expr.lhs.dst_type.size == 16 and result.expr.lhs.dst_type.signed is False
    assert result.expr.lhs.expr is native.lhs
    report = context._inertia_integer_constant_report_8616
    assert (report.raw_fact_count, report.normalized_fact_count, report.classified_fact_count, report.materialized_count, report.failure_count) == (1, 1, 1, 1, 0)


def test_word_shift_refuses_mismatched_native_operation():
    expression, native = _operation(bits=16, count_value=8)
    mismatched = CBinaryOp("Add", native.lhs, native.rhs, codegen=native.codegen)
    assert lower_native_integer_operation_8616(expression, mismatched) is None


def test_address_label_normalization_retains_required_unsigned_shift_casts():
    """Address analysis must not strip conversions from retained value terms."""
    from inertia.lowering.real_mode_linear import _normalize_address_label_terms_8616

    expression, native = _operation(bits=16, count_value=8)
    protected = lower_native_integer_operation_8616(expression, native)
    normalized, folded = _normalize_address_label_terms_8616(protected, native.codegen)
    assert folded == 0
    assert normalized is protected
    assert isinstance(normalized.expr.lhs, CSemanticCast8616)


def test_address_label_fold_keeps_conversion_around_resolved_offset():
    """Resolving a label must preserve its explicit truncation and metadata."""
    from angr.analyses.decompiler.structured_codegen.c import CUnaryOp, CVariable
    from angr.sim_type import SimTypeChar
    from angr.sim_variable import SimMemoryVariable

    from inertia.lowering.real_mode_linear import _normalize_address_label_terms_8616

    _expression, native = _operation(bits=16, count_value=8)
    context = native.codegen
    word = SimTypeShort(False).with_arch(context.project.arch)
    label = CVariable(SimMemoryVariable(0x180, 2), variable_type=word, codegen=context)
    reference = CUnaryOp("Reference", label, codegen=context)
    protected = CSemanticCast8616(None, SimTypeChar(False), reference, codegen=context, tags={"ins_addr": 0x1000})
    normalized, folded = _normalize_address_label_terms_8616(protected, context)
    assert folded == 1
    assert isinstance(normalized, CSemanticCast8616)
    assert normalized.dst_type == protected.dst_type
    assert normalized.expr.value == 0x180
    assert normalized.tags == protected.tags
    assert protected.expr is reference
