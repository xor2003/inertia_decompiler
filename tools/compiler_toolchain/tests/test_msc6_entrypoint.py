"""Fixture entry wrappers require exact label and signature evidence."""

import pytest

from tools.compiler_toolchain.msc6_entrypoint import EntryBindingStatus, bind_msc6_fixture_entrypoint


def test_entry_wrapper_preserves_generated_source_and_calls_exact_entry():
    source = "unsigned short sub_1234(void) { return 255; }\n"
    result = bind_msc6_fixture_entrypoint(source, main_address=0x1234)
    assert result.status is EntryBindingStatus.BOUND
    assert result.source.startswith(source)
    assert "int main(void) { inertia_init_segments(); return (int)sub_1234(); }" in result.source
    again = bind_msc6_fixture_entrypoint(result.source, main_address=0x1234)
    assert again.status is EntryBindingStatus.EXISTING
    assert again.source == result.source


@pytest.mark.parametrize("premise", [None, {"memory": [{"address": 100, "data": "27010500"}]}])
def test_entry_wrapper_mirrors_the_segment_registers_before_the_entry(premise):
    """The CRT stand-in establishes the runtime segment state the generated code reads.

    Generated code addresses memory through the runtime objects
    ``inertia_cs``, ``inertia_ds``, ``inertia_es`` and ``inertia_ss``. Left at
    their static zero they address real-mode ``0000:0000`` instead of the
    program's own segments, so every wrapper initializes them first.
    """
    source = "int sub_1234(int argument) { return argument; }\nunsigned short sub_1235(void) { return 255; }\n"
    if premise is None:
        result = bind_msc6_fixture_entrypoint(source, main_address=0x1235)
    else:
        result = bind_msc6_fixture_entrypoint(
            source, main_address=0x1234, entry_premise=premise, expected_exit_code=255
        )
    assert result.status is EntryBindingStatus.BOUND
    wrapper = result.source[len(source):]
    assert "void inertia_init_segments(void);" in wrapper
    assert wrapper.index("inertia_init_segments();") < wrapper.index("sub_123" + ("5" if premise is None else "4") + "(")
    assert result.segment_state_initialized is True


@pytest.mark.parametrize("address", [None, 0x4321, -1])
def test_entry_wrapper_refuses_missing_or_wrong_address(address):
    source = "unsigned short sub_1234(void) { return 255; }\n"
    result = bind_msc6_fixture_entrypoint(source, main_address=address)
    assert result.status is EntryBindingStatus.REFUSED
    assert result.source == source


@pytest.mark.parametrize("definition", [
    "int sub_1234(int argument) { return argument; }",
    "void sub_1234(void) {}",
    "int *sub_1234(void) { return 0; }",
    "int sub_1234(void) {return 0;} int sub_1234(void) {return 1;}",
])
def test_entry_wrapper_never_guesses_arguments_or_return_contract(definition):
    result = bind_msc6_fixture_entrypoint(definition, main_address=0x1234)
    assert result.status is EntryBindingStatus.REFUSED
    assert result.source == definition


def test_premise_entry_synthesis_uses_declared_words_and_expected_exit():
    """Parameterized entries bind from authenticated declared stack words.

    The wrapper initializes every argument from the declared entry memory
    (return word first, then one word per argument) and returns the case's
    harvested exit expectation; nothing is guessed. Unsupported parameter
    shapes and missing premise words refuse.
    """
    from tools.compiler_toolchain.msc6_entrypoint import bind_msc6_fixture_entrypoint

    source = (
        "typedef unsigned char uint8_t;\n"
        "void sub_1234(unsigned char *dst, unsigned char value, int count)\n"
        "{\n"
        "    (void)dst; (void)value; (void)count;\n"
        "}\n"
    )
    premise = {
        "memory": [
            {"address": 100, "data": "2701"},
            {"address": 102, "data": "b60903000800"},
        ]
    }
    bound = bind_msc6_fixture_entrypoint(
        source, main_address=0x1234, entry_premise=premise, expected_exit_code=255
    )
    assert bound.status.value == "bound"
    assert "sub_1234(((void *)2486), 3, 8)" in bound.source
    assert "return 255;" in bound.source

    # Missing premise words refuse rather than guessing.
    short_premise = {"memory": [{"address": 100, "data": "2701"}]}
    refused = bind_msc6_fixture_entrypoint(
        source, main_address=0x1234, entry_premise=short_premise, expected_exit_code=255
    )
    assert refused.status.value == "refused"

    # No harvested exit expectation refuses the parameterized wrapper.
    no_exit = bind_msc6_fixture_entrypoint(
        source, main_address=0x1234, entry_premise=premise
    )
    assert no_exit.status.value == "refused"

    # Unsupported parameter shape (array) refuses.
    array_source = (
        "void sub_1234(int values[])\n"
        "{\n"
        "    (void)values;\n"
        "}\n"
    )
    array_refused = bind_msc6_fixture_entrypoint(
        array_source, main_address=0x1234, entry_premise=premise, expected_exit_code=255
    )
    assert array_refused.status.value == "refused"
