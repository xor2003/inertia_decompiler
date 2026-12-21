from __future__ import annotations

import pytest

from inertia.cli.c_text_cleanup import normalize_unresolved_c_text


def test_normalize_unresolved_c_text_strips_register_fragments_and_placeholders() -> None:
    rendered = """
short PercolateUp(void)
{
    unsigned short vvar_35;
    int <0x1000[is_1]|Stack bp-0x6, 1 B>;

    vvar_35{r8|2b} = 1;
    *((short **)((ss << 4) + (unsigned int)(short *)((char *)&<0x1000[is_1]|Stack bp-0x6, 1 B> + 1))) = 0;
}
"""
    normalized = normalize_unresolved_c_text(rendered)
    assert "vvar_35{r8|2b}" not in normalized
    assert "<0x1000[is_1]|Stack bp-0x6, 1 B>" not in normalized
    assert "stack_bp_m6_b1" in normalized


def test_normalize_unresolved_c_text_dedupes_duplicate_local_decls() -> None:
    rendered = """
short f(void)
{
    unsigned short ir_10;
    char ir_10;  // 4221
    return ir_10;
}
"""
    normalized = normalize_unresolved_c_text(rendered)
    decl_lines = [line.strip() for line in normalized.splitlines() if "ir_10;" in line and "return" not in line]
    assert decl_lines == ["char ir_10;  // 4221"]
    assert "char ir_10;  // 4221" in normalized


def test_normalize_unresolved_c_text_strips_false_noreturn_comment() -> None:
    rendered = "sub_1234(); /* do not return */\nreturn;\n"
    normalized = normalize_unresolved_c_text(rendered)
    assert "do not return" not in normalized
    assert "sub_1234();" in normalized


def test_normalize_unresolved_c_text_strips_callee_namespace_prefixes() -> None:
    rendered = "ax = ::0x1e22::sprintf();\nSleep();\n"
    normalized = normalize_unresolved_c_text(rendered)
    assert "::0x1e22::" not in normalized
    assert "sprintf();" in normalized


@pytest.mark.parametrize(
    ("rendered", "expected"),
    [
        ("tmp_12 = _INSERT(0, 0, (unsigned char)local_e);\n", "tmp_12 = (unsigned char)local_e;\n"),
        ("v = _INSERT(0, 0, (unsigned char)local_d) & 1;\n", "v = (unsigned char)local_d & 1;\n"),
        ("a = _INSERT(0, 0, x);\n", "a = x;\n"),
        ("b = _INSERT(y, 0, f(z));\n", "b = f(z);\n"),
        ("c = _INSERT(0, 4, x);\n", "c = _INSERT(0, 4, x);\n"),
        ("d = _INSERT(g(1, 2), 0, (char)v);\n", "d = (char)v;\n"),
        ("e = my_INSERT(1, 0, (char)v);\n", "e = my_INSERT(1, 0, (char)v);\n"),
        ("f = _INSERT(0, 0, _INSERT(0, 0, (char)v));\n", "f = (char)v;\n"),
    ],
)
def test_normalize_unresolved_c_text_keeps_parenthesized_insert_value(rendered, expected) -> None:
    """A zero-offset Insert keeps its value verbatim, including nested parentheses."""
    assert normalize_unresolved_c_text(rendered) == expected


def test_normalize_unresolved_c_text_does_not_guess_void_object_type() -> None:
    rendered = "extern void g_unknown;\nstatic void local_unknown;\n"
    normalized = normalize_unresolved_c_text(rendered)

    assert "extern void g_unknown;" in normalized
    assert "static void local_unknown;" in normalized
    assert "unsigned short g_unknown" not in normalized
    assert "unsigned short local_unknown" not in normalized


def test_numeric_call_cleanup_keeps_save_after_numbered_comment() -> None:
    """A declaration comment must not absorb the next executable statement."""
    rendered = """void save(void)
{
    unsigned short word;  // tmp #4

    ((unsigned char *)&word)[0] = 42;
    1169 (word);
}
"""
    assert normalize_unresolved_c_text(rendered) == rendered.replace("1169 (", "sub_1169(")


def test_numeric_call_cleanup_preserves_quoted_and_commented_examples() -> None:
    """Only code tokens are eligible for numeric call formatting."""
    rendered = r'''/* 45() */ log("example: \"67()\""); // 89()
123();'''
    assert normalize_unresolved_c_text(rendered) == rendered.replace("123()", "sub_123()")
