"""Check that DOS word probes expose unobserved arms and refuse incomplete observations."""

import pytest

from tools.dev.repro_word_function_dos import compare_words, render_driver


def test_shared_arm_can_pass_while_other_arms_fail():
    inputs = (0, 1, 2, 3, 4)
    expected = "0:10\r\n1:21\r\n2:22\r\n3:6\r\n4:65535\r\n"
    actual = "0:20\n1:21\n2:22\n3:23\n4:65535\n"
    assert compare_words(inputs, expected, actual) == ((0, 10, 20), (3, 6, 23))
    assert compare_words(inputs, expected, expected) == ()


@pytest.mark.parametrize("output", ["", "0:1", "1:3\n0:1", "0:1\n1:65536", "0:1\n1:-1", "0:1\n1:2\n2:3"])
def test_incomplete_or_foreign_output_never_matches(output):
    with pytest.raises(ValueError):
        compare_words((0, 1), output, output)


def test_driver_calls_explicit_symbol_without_rewriting_the_body():
    driver = render_driver("fold", (0, 65535), runtime=True)
    assert '#include "BODY.H"' in driver
    assert driver.index("inertia_init_segments();") < driver.index("fold(")
    assert "65535U" in driver
    assert "inertia_init_segments" not in render_driver("other", (1,), runtime=False)


@pytest.mark.parametrize("name, words", [("bad()", (2,)), ("fold", ()), ("fold", (-1,)), ("fold", (65536,))])
def test_invalid_probe_rejected_before_compilation(name, words):
    with pytest.raises(ValueError):
        render_driver(name, words, runtime=False)
