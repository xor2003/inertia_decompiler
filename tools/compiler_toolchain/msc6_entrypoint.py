"""Bind a linked fixture's proven main address to the MS C executable harness.

Layer: Tooling/gates.
Responsibility: append only a CRT entry wrapper around an existing generated
function. The fixture builder supplies its same-build main label address;
neither function behavior nor argument values are recovered here. The wrapper
stands in for the startup code the original program ran before its main: it
mirrors the live segment registers into the runtime state the generated code
reads, then invokes the entry. When the rebuild carries an original data-group
image, the wrapper also refuses a misplaced copy with a reserved exit code.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pycparser import c_ast

from tools.compiler_toolchain.generated_c_contracts import _parse_generated_c
from tools.compiler_toolchain.msc6_data_group_image import DATA_GROUP_IMAGE_MISPLACED_SYMBOL

_INTEGER_TYPE_WORDS: frozenset[str] = frozenset({"signed", "unsigned", "char", "short", "int", "long"})
_PONTERLESS_SHIM_BUFFER_COMMENT = "premise-declared entry arguments; values from the authenticated declaration"
# Defined by the harness runtime support (msc6_runtime_support_source), which
# every fixture rebuild links as INERTIA.C.
_SEGMENT_STATE_PROTOTYPE = "void inertia_init_segments(void);"
_SEGMENT_STATE_INIT = "inertia_init_segments();"


def _segment_state_init_8616(guard_exit_code: int | None) -> str:
    """Return the wrapper's segment state initialization, with the image guard when requested."""

    if guard_exit_code is None:
        return _SEGMENT_STATE_INIT
    return f"{_SEGMENT_STATE_INIT} if ({DATA_GROUP_IMAGE_MISPLACED_SYMBOL}) return {guard_exit_code};"


def _segment_state_prototypes_8616(guard_exit_code: int | None) -> str:
    """Return the wrapper's runtime prototypes, including the image placement flag."""

    if guard_exit_code is None:
        return f"{_SEGMENT_STATE_PROTOTYPE}\n"
    return f"{_SEGMENT_STATE_PROTOTYPE}\nextern int {DATA_GROUP_IMAGE_MISPLACED_SYMBOL};\n"


class EntryBindingStatus(StrEnum):
    """Typed fixture-entry acceptance and refusal outcomes."""

    EXISTING = "existing"
    BOUND = "bound"
    REFUSED = "refused"


class EntryBindingKind(StrEnum):
    """How the accepted entry wrapper relates to the original program main.

    ``EXISTING_MAIN`` means the generated program already defines ``main``;
    ``RESULT_PROPAGATING`` wraps a bound symbol and returns its actual result;
    ``PREMISE_ADAPTER`` synthesizes declared arguments and returns the expected
    exit code, discarding the callee result. Only ``EXISTING_MAIN`` and a bound
    ``RESULT_PROPAGATING`` entry whose symbol is the authenticated original
    main can ever support full-program coverage.
    """

    EXISTING_MAIN = "existing_main"
    RESULT_PROPAGATING = "result_propagating"
    PREMISE_ADAPTER = "premise_adapter"
    REFUSED = "refused"


@dataclass(frozen=True, slots=True)
class EntryBinding:
    """Unchanged generated source plus an optional explicit fixture wrapper.

    ``segment_state_initialized`` records whether the wrapper mirrors the live
    segment registers into the runtime state before the entry runs. Only an
    appended wrapper does; a source that already defines ``main`` is kept
    byte-for-byte and leaves the runtime segment state at its static zero.
    """

    source: str
    status: EntryBindingStatus
    symbol: str | None = None
    detail: str | None = None
    kind: EntryBindingKind = EntryBindingKind.REFUSED
    defined_symbols: tuple[str, ...] = ()
    segment_state_initialized: bool = False


def _zero_argument_integer_function(function: c_ast.FuncDef) -> bool:
    """Require an integral result and no argument synthesis for the wrapper."""
    declaration = function.decl.type
    if not isinstance(declaration, c_ast.FuncDecl) or not isinstance(declaration.type, c_ast.TypeDecl):
        return False
    return_type = declaration.type.type
    if not isinstance(return_type, c_ast.IdentifierType) or not set(return_type.names) <= _INTEGER_TYPE_WORDS:
        return False
    if declaration.args is None:
        return True
    parameters = declaration.args.params
    if len(parameters) != 1 or not isinstance(parameters[0], c_ast.Typename):
        return False
    parameter_type = parameters[0].type
    return (
        isinstance(parameter_type, c_ast.TypeDecl)
        and isinstance(parameter_type.type, c_ast.IdentifierType)
        and parameter_type.type.names == ["void"]
    )


def _declared_entry_words(entry_premise: dict) -> list[int] | None:
    """Return the contiguous declared stack words at the entry SP, or None.

    The declaration's memory spans are sorted by address and must cover the
    entry stack contiguously in two-byte words; the first word is the near
    return address and every following word is one pushed entry argument.
    """
    spans = entry_premise.get("memory")
    if not isinstance(spans, list) or not spans:
        return None
    ordered: list[tuple[int, str]] = []
    for span in spans:
        if not isinstance(span, dict):
            return None
        address = span.get("address")
        data = span.get("data")
        if type(address) is not int or not isinstance(data, str) or len(data) % 4 != 0:
            return None
        ordered.append((address, data))
    ordered.sort()
    words: list[int] = []
    cursor: int | None = None
    for address, data in ordered:
        if cursor is not None and address != cursor:
            return None
        for index in range(0, len(data), 4):
            chunk = data[index : index + 4]
            try:
                words.append(int(chunk[2:4] + chunk[0:2], 16))
            except ValueError:
                return None
        cursor = address + len(data) // 2
    return words


def _premise_parameter_initializer(parameter: object, word_value: int) -> str | None:
    """Render one argument initializer from its declared stack word.

    Pointer parameters take the declared near value through the neutral
    ``void *`` conversion every C compiler admits; word-sized integer
    parameters take the word literally. Any other parameter shape refuses
    instead of guessing a representation.
    """
    if isinstance(parameter, c_ast.Decl) and isinstance(parameter.type, c_ast.PtrDecl):
        return f"((void *){word_value})"
    if isinstance(parameter, c_ast.Typename) and isinstance(parameter.type, c_ast.PtrDecl):
        return f"((void *){word_value})"
    names: list[str] = []
    if (isinstance(parameter, c_ast.Decl) and isinstance(parameter.type, c_ast.TypeDecl)) or (isinstance(parameter, c_ast.Typename) and isinstance(parameter.type, c_ast.TypeDecl)):
        identifier = parameter.type.type
        if isinstance(identifier, c_ast.IdentifierType):
            names = list(identifier.names)
    if names and set(names) <= _INTEGER_TYPE_WORDS:
        return f"{word_value}"
    return None


def _entry_parameters(function: c_ast.FuncDef) -> list[object] | None:
    """Return the declared parameter list, or None for an unpacked declaration."""
    declaration = function.decl.type
    if not isinstance(declaration, c_ast.FuncDecl):
        return None
    if declaration.args is None:
        return []
    return list(declaration.args.params)


def _entry_return_is_plain(function: c_ast.FuncDef) -> bool:
    """Return whether the entry returns void or a word-sized integer."""
    declaration = function.decl.type
    if not isinstance(declaration, c_ast.FuncDecl) or not isinstance(declaration.type, c_ast.TypeDecl):
        return False
    identifier = declaration.type.type
    if not isinstance(identifier, c_ast.IdentifierType):
        return False
    return identifier.names == ["void"] or set(identifier.names) <= _INTEGER_TYPE_WORDS


def bind_msc6_fixture_entrypoint(
    source: str,
    *,
    main_address: int | None,
    entry_premise: dict | None = None,
    expected_exit_code: int | None = None,
    data_group_guard_exit_code: int | None = None,
) -> EntryBinding:
    """Invoke the exact linked-main numeric symbol, refusing missing evidence.

    Parsing inspects declarations only; the original generated source is retained
    byte-for-byte. The address must come from the fixture's same-build labels,
    not the DOS startup address or a guess based on function contents.

    For parameterized entries the declared-premise lane supplies the entry
    premise: every argument initializer comes from the authenticated declared
    stack words and the wrapper returns the case's harvested exit expectation.
    Nothing about arguments or exit codes is guessed. ``data_group_guard_exit_code``
    adds a placement guard for a linked original data-group image to every
    appended wrapper; a source that already defines ``main`` is kept as is.
    """
    try:
        parsed = _parse_generated_c(source)
    except ValueError as error:
        return EntryBinding(source, EntryBindingStatus.REFUSED, detail=str(error))
    definitions = [node for node in parsed.ext if isinstance(node, c_ast.FuncDef)]
    if any(function.decl.name == "main" for function in definitions):
        return EntryBinding(
            source, EntryBindingStatus.EXISTING, symbol="main",
            kind=EntryBindingKind.EXISTING_MAIN,
            defined_symbols=tuple(node.decl.name for node in definitions),
        )
    if type(main_address) is not int or main_address < 0:
        return EntryBinding(source, EntryBindingStatus.REFUSED, detail="same-build main address unavailable")
    symbol = f"sub_{main_address:x}"
    matches = [function for function in definitions if function.decl.name == symbol]
    if len(matches) != 1:
        return EntryBinding(
            source, EntryBindingStatus.REFUSED, symbol, "expected exactly one entry definition",
            defined_symbols=tuple(node.decl.name for node in definitions),
        )
    entry = matches[0]
    defined_symbols = tuple(node.decl.name for node in definitions)
    if _zero_argument_integer_function(entry):
        wrapper = (
            "\n/* Fixture CRT entry; generated function body remains unchanged. */\n"
            f"{_segment_state_prototypes_8616(data_group_guard_exit_code)}"
            f"int main(void) {{ {_segment_state_init_8616(data_group_guard_exit_code)} return (int){symbol}(); }}\n"
        )
        return EntryBinding(
            source + wrapper, EntryBindingStatus.BOUND, symbol,
            kind=EntryBindingKind.RESULT_PROPAGATING,
            defined_symbols=defined_symbols,
            segment_state_initialized=True,
        )
    return _bind_premise_adapter_entry(
        source, symbol, entry, defined_symbols, entry_premise, expected_exit_code,
        data_group_guard_exit_code=data_group_guard_exit_code,
    )


def _bind_premise_adapter_entry(
    source: str,
    symbol: str,
    entry: c_ast.FuncDef,
    defined_symbols: tuple[str, ...],
    entry_premise: dict | None,
    expected_exit_code: int | None,
    *,
    data_group_guard_exit_code: int | None = None,
) -> EntryBinding:
    """Bind a parameterized entry from the authenticated declared entry words.

    Every argument initializer comes from one declared stack word behind the
    near return address and the wrapper returns the harvested exit expectation.
    A missing premise, a missing word, an unsupported parameter shape or a
    missing expectation refuses; nothing about arguments or exit codes is guessed.
    """
    if entry_premise is None:
        return EntryBinding(source, EntryBindingStatus.REFUSED, symbol, "expected one zero-argument integer entry definition")
    words = _declared_entry_words(entry_premise)
    parameters = _entry_parameters(entry)
    if words is None or parameters is None or len(words) < len(parameters) + 1:
        return EntryBinding(
            source, EntryBindingStatus.REFUSED, symbol,
            "declared premise lacks the contiguous entry argument words",
        )
    if not _entry_return_is_plain(entry):
        return EntryBinding(
            source, EntryBindingStatus.REFUSED, symbol,
            "premise entry synthesis supports void or word-integer returns only",
        )
    if type(expected_exit_code) is not int:
        return EntryBinding(
            source, EntryBindingStatus.REFUSED, symbol,
            "parameterized premise entry requires the harvested exit expectation",
        )
    initializers: list[str] = []
    for index, parameter in enumerate(parameters):
        if isinstance(parameter, c_ast.Typename) and isinstance(parameter.type, c_ast.TypeDecl) \
                and isinstance(parameter.type.type, c_ast.IdentifierType) \
                and parameter.type.type.names == ["void"]:
            continue
        if isinstance(parameter, c_ast.Decl) and parameter.name is None:
            return EntryBinding(source, EntryBindingStatus.REFUSED, symbol, "unnamed entry parameter")
        initializer = _premise_parameter_initializer(parameter, words[index + 1])
        if initializer is None:
            return EntryBinding(
                source, EntryBindingStatus.REFUSED, symbol,
                f"premise argument synthesis unsupported for parameter #{index + 1}",
            )
        initializers.append(initializer)
    call = f"{symbol}({', '.join(initializers)})"
    wrapper = (
        "\n/* Fixture CRT entry; generated function body remains unchanged. "
        "Arguments come from the authenticated declared entry stack words. */\n"
        f"{_segment_state_prototypes_8616(data_group_guard_exit_code)}"
        f"int main(void) {{ {_segment_state_init_8616(data_group_guard_exit_code)} (void){call}; return {expected_exit_code}; }}\n"
    )
    return EntryBinding(
        source + wrapper, EntryBindingStatus.BOUND, symbol,
        kind=EntryBindingKind.PREMISE_ADAPTER,
        defined_symbols=defined_symbols,
        segment_state_initialized=True,
    )
