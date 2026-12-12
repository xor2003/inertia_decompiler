"""Generic helper annotations must bind the parameters they declare."""

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import ParamSpec, TypeVar, assert_type, get_args, get_overloads, get_type_hints

import cython

from inertia.cli import fork_timeout, telemetry
from inertia.cli.fork_timeout import run_with_timeout_in_fork
from inertia.cli.telemetry import trace_function
from inertia.frontend.x86_16 import regs
from inertia.frontend.x86_16.regs import _coerce_enum, reg16_t
from inertia.lowering import type_array_matching
from inertia.lowering.type_array_matching import _limit_sorted_mapping_8616


def _parameters(annotation: object) -> Iterator[object]:
    if isinstance(annotation, TypeVar | ParamSpec):
        yield annotation
    arguments = annotation if isinstance(annotation, list | tuple) else get_args(annotation)
    for argument in arguments:
        yield from _parameters(argument)


def test_annotations_use_declared_type_parameters() -> None:
    """Verify the actual TypeVar and ParamSpec identities, including Cython builds."""
    contracts = (
        (fork_timeout, run_with_timeout_in_fork, {fork_timeout.ResultT}),
        (regs, _coerce_enum, {regs.E}),
        (type_array_matching, _limit_sorted_mapping_8616,
         {type_array_matching.MappingKey, type_array_matching.MappingValue}),
        *((telemetry, function, {telemetry.P, telemetry.R})
          for function in (trace_function, *get_overloads(trace_function))),
    )
    for module, function, declared in contracts:
        # Compiled functions retain string annotations but omit the cython import.
        hints = get_type_hints(function, globalns={**vars(module), "cython": cython})
        referenced = {
            parameter
            for annotation in hints.values()
            for parameter in _parameters(annotation)
        }
        assert referenced == declared, function


@trace_function
def _direct(value: int) -> str:
    return str(value)


@trace_function(name="generic-contract")
def _configured(value: int) -> str:
    return str(value)


def _attributes(value: int) -> dict[str, object]:
    return {"value": value}


@trace_function(attr_factory=_attributes)
def _attributed(value: int) -> str:
    return str(value)


def test_generic_result_types() -> None:
    assert_type(_limit_sorted_mapping_8616({"one": 1}, 1), dict[str, int])
    assert_type(_direct(1), str)
    assert_type(_configured(1), str)
    assert_type(_attributed(1), str)
    assert_type(_coerce_enum(reg16_t, 0), reg16_t)
    assert _direct(1) == _configured(1) == _attributed(1) == "1"


def test_generic_type_inference() -> None:
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            sys.executable, "-m", "ty", "check", "--error-on-warning",
            "inertia/cli/fork_timeout.py", "inertia/cli/telemetry.py",
            "inertia/frontend/x86_16/regs.py",
            "inertia/lowering/type_array_matching.py", __file__,
        ],
        cwd=root, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
