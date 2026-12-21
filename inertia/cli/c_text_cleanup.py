# cython: language_level=3, infer_types=True
"""Final C-text hygiene for unresolved output.

Layer: CLI/fallback/reporting.
Responsibility: perform final textual cleanup without recovering decompiler semantics.

This module is restricted to textual cleanup that does not recover program
semantics. Semantic recovery belongs in the X86_16 IR, alias, lowering,
structuring, or validated postprocess layers.
"""

from __future__ import annotations

import builtins
import re

import cython

_RAW_REGISTER_FRAGMENT_RE = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\{r\d+\|\d+b\}")
_CALLEE_NAMESPACE_RE = re.compile(r"::0x[0-9a-fA-F]+::(?P<name>[A-Za-z_]\w*)")
_PLACEHOLDER_RE = re.compile(r"<(?P<body>0x[^>\n]+)>")


@cython.ccall
def _placeholder_name(body: str, ordinal: cython.longlong) -> str:
    """Produce the deterministic identifier for a printer placeholder."""
    stack_match = re.search(
        r"Stack bp(?P<sign>[+-])0x(?P<offset>[0-9A-Fa-f]+),\s*(?P<size>\d+)\s*B",
        body,
    )
    if stack_match is not None:
        sign = "p" if stack_match.group("sign") == "+" else "m"
        offset = stack_match.group("offset").lower()
        size = stack_match.group("size")
        return f"stack_bp_{sign}{offset}_b{size}"
    return f"tmp_slot_{ordinal}"


def _sanitize_placeholder_names(c_text: str) -> str:
    """Reuse one identifier for repeated occurrences of a placeholder."""
    mapping: dict[str, str] = {}

    def _replace(match: re.Match[str]) -> str:
        """Name a token at its first occurrence and reuse that binding."""
        token = match.group(0)
        existing = mapping.get(token)
        if existing is not None:
            return existing
        name = _placeholder_name(match.group("body"), len(mapping) + 1)
        mapping[token] = name
        return name

    return _PLACEHOLDER_RE.sub(_replace, c_text)


_DECL_HEADER_RE_8616 = re.compile(
    r"^(?P<indent>\s*)(?P<ret>[A-Za-z_][\w\s\*\[\]]*?)\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^()]*)\)\s*(?P<suffix>[{;]?)\s*$"
)
_DECL_LOCAL_RE_8616 = re.compile(
    r"^(?P<indent>\s*)(?!(?:return|if|while|for|switch|goto|case|default)\b)(?P<type>[A-Za-z_][\w\s\*\[\]]*?)\s+(?P<name>[A-Za-z_]\w*)\s*;\s*(?P<comment>//.*)?$"
)


@cython.ccall
def _decl_body_bounds_8616(lines: list[str], index: cython.longlong) -> tuple[int | None, cython.longlong, cython.longlong]:
    """Locate the opening brace and closing line for a function starting at index."""
    brace_index = None
    scan_index = index
    while scan_index < len(lines):
        if "{" in lines[scan_index]:
            brace_index = scan_index
            break
        if ";" in lines[scan_index] and "{" not in lines[scan_index]:
            break
        scan_index += 1
    if brace_index is None:
        return None, index, scan_index

    body_start = brace_index + 1
    body_end = body_start
    brace_depth = lines[brace_index].count("{") - lines[brace_index].count("}")
    while body_end < len(lines) and brace_depth > 0:
        brace_depth += lines[body_end].count("{") - lines[body_end].count("}")
        body_end += 1
    return brace_index, body_start, body_end


def _duplicate_decl_lines_8616(lines: list[str], body_start: cython.longlong, body_end: cython.longlong) -> set[int]:
    """Collect line indices of duplicate local declarations inside one body."""
    decls_by_name: dict[str, list[tuple[cython.longlong, cython.bint]]] = {}
    for line_index in range(body_start, body_end):
        decl_match = _DECL_LOCAL_RE_8616.match(lines[line_index])
        if decl_match is None:
            continue
        name = decl_match.group("name")
        decls_by_name.setdefault(name, []).append((line_index, decl_match.group("comment") is not None))

    remove_lines: set[cython.longlong] = set()
    for decls in decls_by_name.values():
        if len(decls) < 2:
            continue
        best_index, _ = max(decls, key=lambda item: (item[1], item[0]))
        for line_index, _ in decls:
            if line_index != best_index:
                remove_lines.add(line_index)
    return remove_lines


@cython.ccall
def _dedupe_local_declarations(c_text: str) -> str:
    """Remove duplicate same-name local declarations inside each function body."""
    trailing_newline = c_text.endswith("\n")
    lines = c_text.splitlines()

    index = 0
    while index < len(lines):
        match = _DECL_HEADER_RE_8616.match(lines[index])
        if match is None:
            index += 1
            continue
        brace_index, body_start, body_end = _decl_body_bounds_8616(lines, index)
        if brace_index is None:
            index = body_end + 1
            continue

        remove_lines = _duplicate_decl_lines_8616(lines, body_start, body_end)
        if remove_lines:
            lines = [line for i, line in builtins.iter(enumerate(lines)) if i not in remove_lines]
            index = max(index - len([i for i in iter(remove_lines) if i < index]), 0)
            continue
        index = body_end

    normalized = "\n".join(lines)
    if trailing_newline:
        normalized += "\n"
    return normalized


def normalize_unresolved_c_text(c_text: str) -> str:
    """Normalize still-structured decompiler output without inventing semantics."""
    normalized = _CALLEE_NAMESPACE_RE.sub(lambda match: match.group("name"), c_text)
    normalized = _RAW_REGISTER_FRAGMENT_RE.sub(lambda match: match.group("name"), normalized)
    normalized = _normalize_concat_insert_artifacts(normalized)
    normalized = _normalize_numeric_call_targets(normalized)
    normalized = _sanitize_placeholder_names(normalized)
    normalized = _dedupe_local_declarations(normalized)
    normalized = re.sub(r"\s*/\*\s*do not return\s*\*/", "", normalized)
    return normalized


@cython.ccall
def _balanced_parentheses_end_8616(text: str, open_index: cython.longlong) -> cython.longlong:
    """Return the index past the parenthesis closing the one at ``open_index``, or -1."""
    depth: cython.longlong = 0
    index: cython.longlong
    for index in range(open_index, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
    return -1


@cython.ccall
def _zero_offset_insert_value_8616(arguments: str) -> str | None:
    """Return the value argument of one zero-offset Insert pseudo-call, or None.

    ``arguments`` is the text between the call's parentheses. Arguments are
    split at top-level commas, so a cast or nested call inside the value keeps
    its own parentheses and commas.
    """
    parts: list[str] = []
    depth: cython.longlong = 0
    start: cython.longlong = 0
    index: cython.longlong
    for index, char in enumerate(arguments):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(arguments[start:index])
            start = index + 1
    parts.append(arguments[start:])
    if len(parts) != 3 or parts[1].strip() != "0":
        return None
    return parts[2].strip()


@cython.ccall
def _zero_offset_insert_value_at_8616(
    c_text: str, found: cython.longlong,
) -> tuple[cython.longlong, str] | None:
    """Return the end index and value of the zero-offset Insert call at ``found``, or None.

    ``_INSERT`` must be a whole token there, and the call's arguments end at
    the parenthesis that balances the one after the name.
    """
    open_index: cython.longlong = found + len("_INSERT")
    end: cython.longlong
    value: str | None
    if found > 0 and (c_text[found - 1].isalnum() or c_text[found - 1] == "_"):
        return None
    while open_index < len(c_text) and c_text[open_index].isspace():
        open_index += 1
    if open_index >= len(c_text) or c_text[open_index] != "(":
        return None
    end = _balanced_parentheses_end_8616(c_text, open_index)
    if end < 0:
        return None
    value = _zero_offset_insert_value_8616(c_text[open_index + 1:end - 1])
    return None if value is None else (end, value)


def _normalize_zero_offset_inserts_8616(c_text: str) -> str:
    """Replace each whole-token ``_INSERT(base, 0, value)`` pseudo-call with ``value``."""
    pieces: list[str] = []
    position: cython.longlong = 0
    replacement: tuple[cython.longlong, str] | None
    found = c_text.find("_INSERT", position)
    while found >= 0:
        replacement = _zero_offset_insert_value_at_8616(c_text, found)
        if replacement is None:
            pieces.append(c_text[position:found + len("_INSERT")])
            position = found + len("_INSERT")
        else:
            pieces.append(c_text[position:found])
            pieces.append(_normalize_zero_offset_inserts_8616(replacement[1]))
            position = replacement[0]
        found = c_text.find("_INSERT", position)
    pieces.append(c_text[position:])
    return "".join(pieces)


@cython.ccall
def _normalize_concat_insert_artifacts(c_text: str) -> str:
    """Normalize printer fragments representing zero padding."""
    # Normalize textual CONCAT/_INSERT artifacts emitted by upstream IR printer.
    normalized = re.sub(r"\(\s*([A-Za-z_]\w*)\s+CONCAT\s+0\s*\)", r"\1", c_text)
    normalized = re.sub(r"(?<![A-Za-z_])([A-Za-z_]\w*)\s+CONCAT\s+0(?![A-Za-z_])", r"\1", normalized)
    normalized = re.sub(r"0\s+CONCAT\s+([A-Za-z_]\w*)", r"\1", normalized)
    normalized = _normalize_zero_offset_inserts_8616(normalized)
    return normalized


_NUMERIC_CALL_OR_LITERAL = re.compile(
    r'//[^\r\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\])*"|'
    r"'(?:\\.|[^'\\])*'|(?<![A-Za-z0-9_.])(?P<num>[0-9]+)[ \t]*\(",
    re.DOTALL,
)


def _format_numeric_call(match: re.Match[str]) -> str:
    """Keep comments and quoted tokens verbatim when formatting numeric callees."""
    number = match.group("num")
    return match.group(0) if number is None else f"sub_{number}("


def _normalize_numeric_call_targets(c_text: str) -> str:
    """Format numeric call targets without joining independent source lines."""
    return _NUMERIC_CALL_OR_LITERAL.sub(_format_numeric_call, c_text)
