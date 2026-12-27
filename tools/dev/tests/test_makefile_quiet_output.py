from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from collections import Counter
from itertools import pairwise
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]


def _recipe_arguments(line: str) -> list[str]:
    """Split Make dry-run commands without treating shell punctuation as filename text."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


@pytest.mark.parametrize(("owner", "test"), (
    ("tools/dosunit/ssa/vex_cache_identity.py", "tools/dosunit/tests/test_dosunit_vex_cache_identity.py"),
    ("tools/dosunit/ssa/ssa_selection.py", "tools/dosunit/tests/test_real16_selected_lowering.py"),
    ("tools/dosunit/catalog/binary_callee_control_target.py", "tools/dosunit/tests/test_binary_callee_control_target.py"),
    ("tools/dosunit/compare/flat32_loop_calls.py", "tools/dosunit/tests/test_flat32_loop_calls.py"),
))
def test_scoped_cache_linters_select_the_promoted_owner(owner: str, test: str) -> None:
    """Late inventory additions must not silently disappear from scoped checks."""
    result = subprocess.run(
        ["make", "-n", "ruff-files", "ty-files",
         f"PYTHON={sys.executable}", f"FILES={owner} {test}"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    )
    lines = result.stdout.replace("\\\n", " ").splitlines()

    for tool in ("ruff", "ty"):
        recipes = [line for line in lines if f"-m {tool} " in line]
        assert recipes and any(owner in _recipe_arguments(line) for line in recipes), result.stdout
    ruff = next(line for line in lines if "-m ruff " in line)
    assert test in _recipe_arguments(ruff)


def test_comparator_admission_includes_freshness_and_public_accounting() -> None:
    """Run source-integrity and status controls before spending time on the broad suite."""
    result = subprocess.run(
        ["make", "-n", "comparator-check-fast", f"PYTHON={sys.executable}"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True,
    )
    arguments = shlex.split(result.stdout)
    uncatalogued_leaf = "tools/dosunit/tests/test_real16_uncatalogued_calls.py::test_public_uncatalogued_direct_leaf"
    required = {
        uncatalogued_leaf,
        "tools/dosunit/tests/test_flat32_loop_calls.py",
        "tools/dosunit/tests/test_flat32_loop_calls_public.py",
        "tools/dosunit/tests/test_replay_capture_vectors.py",
        "tools/dosunit/tests/test_binary_callee_control_target.py",
        "tools/dosunit/tests/test_dosunit_ssa_source_identity_paths.py",
        "tools/dosunit/tests/test_real16_self_lowering_reuse.py",
        "tools/dosunit/tests/test_real16_public_accounting.py",
        "tools/dosunit/tests/test_real16_selected_lowering.py",
        "tools/dosunit/tests/test_flat32_proof_seal.py",
        "tools/dosunit/tests/test_dosunit_vex_cache_identity.py",
        "tools/dosunit/tests/test_dosunit_transitive_callees.py",
        "tools/dosunit/tests/test_dosunit_alarm_boundary.py",
    }
    assert required <= set(arguments), required - set(arguments)
    assert arguments.count(uncatalogued_leaf) == 1
    assert uncatalogued_leaf.split("::", 1)[0] not in arguments
    assert "tests/frontend/test_replay_capture_cohorts.py" not in arguments
    for test in ("test_flat32_loop_calls.py", "test_flat32_loop_calls_public.py", "test_replay_capture_vectors.py"):
        assert arguments.count(f"tools/dosunit/tests/{test}") == 1


@pytest.mark.parametrize("jobs", (1, 6))
@pytest.mark.parametrize("admitted", (False, True))
def test_fast_pipeline_requires_comparator_admission(
    tmp_path: Path, jobs: int, admitted: bool,
) -> None:
    """A failed cheap gate must prevent broad tests, including under parallel Make."""
    events = tmp_path / "events"
    overrides = tmp_path / "gates.mk"
    overrides.write_text(
        "decompiler-contracts:\n\t@echo contracts >> \"$(EVENTS)\"\n"
        "comparator-check-fast:\n\t@echo admission >> \"$(EVENTS)\"\n"
        f"\t@exit {0 if admitted else 1}\n",
        encoding="utf-8",
    )
    # Replace only the external broad runner; exercise the real Make dependency
    # and recipe ordering without executing the multi-minute test suites.
    runner = tmp_path / "flock"
    runner.write_text('#!/bin/sh\necho pipeline >> "$EVENTS"\n', encoding="utf-8")
    runner.chmod(0o755)
    environment = dict(os.environ, PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    for variable in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"):
        environment.pop(variable, None)
    environment["EVENTS"] = str(events)
    result = subprocess.run(
        [
            "make", f"-j{jobs}", "-f", "Makefile", "-f", str(overrides),
            "test-pipeline-fast", "PYTHON=true", f"TEST_PIPELINE_LOCK={tmp_path / 'lock'}",
        ],
        cwd=REPO_ROOT, env=environment, capture_output=True, text=True, check=False,
    )
    assert (result.returncode == 0) is admitted, result.stderr
    expected = ["contracts", "admission"] + (["pipeline"] if admitted else [])
    assert events.read_text(encoding="utf-8").splitlines() == expected


@pytest.mark.parametrize(
    ("target", "worker_flag"),
    (
        ("pytest", "-n"),
        ("pytest-files", "-n"),
        ("pytest-profile", "-n"),
        ("decompiler-contracts", "-n"),
        ("compiler-coverage-contracts", "-n"),
        ("comparator-check-fast", "-n"),
        ("pytest-all", "--workers"),
    ),
)
@pytest.mark.parametrize("workers", (None, "1", "6"))
def test_pytest_worker_default_and_override_are_independent_of_cpu_count(
    target: str, worker_flag: str, workers: str | None,
) -> None:
    """Check the default and explicit override without inheriting the outer gate."""
    environment = dict(os.environ)
    # Recursive Make exports command-line overrides through MAKEFLAGS. A gate
    # running with six workers must not turn this default probe into an override.
    for variable in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "PYTEST_WORKERS", "COMPARATOR_PYTEST_WORKERS"):
        environment.pop(variable, None)
    result = subprocess.run(
        [
            "make", "-n", target, f"PYTHON={sys.executable}",
            "CPU_COUNT=128", "PARALLEL_JOBS=41",
            "FILES=tools/dev/tests/test_makefile_quiet_output.py",
            "QA_PYTEST_TARGETS=tools/dev/tests/test_makefile_quiet_output.py",
            "PYTEST_PROFILE_TARGETS=tools/dev/tests/test_makefile_quiet_output.py",
            *([] if workers is None else [f"PYTEST_WORKERS={workers}"]),
        ],
        cwd=REPO_ROOT, env=environment, capture_output=True, text=True, check=True,
    )
    arguments = shlex.split(result.stdout)
    worker_values = [
        value for flag, value in pairwise(arguments)
        if flag == worker_flag and value.isdecimal()
    ]
    requested_workers = "3" if workers is None else workers
    contract_workers = "1" if requested_workers == "1" else "2"
    # The tiny contracts amortize startup better with at most two workers;
    # Wall-budgeted comparator proofs also cap their default pool at two.
    expected = [requested_workers]
    if target == "decompiler-contracts":
        expected = [contract_workers]
    elif target == "comparator-check-fast":
        expected = [contract_workers, contract_workers]
    assert worker_values == expected
    if target == "comparator-check-fast":
        assert "--maxfail=1" in arguments


@pytest.mark.parametrize("comparator_workers", (None, "1", "2", "6"))
def test_comparator_pool_override_does_not_reduce_following_test_pool(
    comparator_workers: str | None,
) -> None:
    """Keep wall-budgeted proofs bounded while allowing six later test workers."""
    environment = dict(os.environ)
    for variable in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "PYTEST_WORKERS", "COMPARATOR_PYTEST_WORKERS"):
        environment.pop(variable, None)
    result = subprocess.run(
        ["make", "-n", "comparator-check-fast", "pytest", f"PYTHON={sys.executable}",
         "PYTEST_WORKERS=6",
         *([] if comparator_workers is None else [f"COMPARATOR_PYTEST_WORKERS={comparator_workers}"]),
         "QA_PYTEST_TARGETS=tools/dev/tests/test_makefile_quiet_output.py"],
        cwd=REPO_ROOT, env=environment, capture_output=True, text=True, check=True,
    )
    workers = [value for flag, value in pairwise(shlex.split(result.stdout)) if flag == "-n" and value.isdecimal()]
    selected = comparator_workers or "2"
    assert workers == ["2", selected, "6"]


def test_ty_dev_keeps_promoted_dependency_context_once() -> None:
    """Skipped imports must retain the canonical promoted dependency contracts."""
    dependency = "inertia/alias/alias_model.py"
    command = [
        "make",
        "-n",
        "ty-dev",
        f"PYTHON={sys.executable}",
        f"QA_TYPED_FILES={dependency} {dependency}",
    ]
    result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, check=True)
    recipes = [line for line in result.stdout.splitlines() if " -m ty " in line]
    assert len(recipes) == 1
    files = [argument for argument in shlex.split(recipes[0]) if argument.endswith(".py")]
    assert files.count(dependency) == 1


@pytest.mark.parametrize("override", (False, True))
def test_ty_dev_checks_each_inventory_file_once_without_dropping_scope(override):
    """Repeated promotions or explicit overrides must not make ty reject its inputs."""
    first = "inertia/cli/discovery_candidate_ranges.py"
    second = "inertia/lowering/c_runtime_header.py"
    command = ["make", "-n", "ty-dev", f"PYTHON={sys.executable}"]
    if override:
        command.append(f"LINTERS_DEV_TY_FILES={first} {second} {first}")
    result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, check=True)
    recipes = [line for line in result.stdout.splitlines() if " -m ty " in line]
    assert len(recipes) == 1
    files = [argument for argument in shlex.split(recipes[0]) if argument.endswith(".py")]
    assert first in files
    assert {path: count for path, count in Counter(files).items() if count != 1} == {}
    if override:
        assert set(files) == {first, second}


@pytest.mark.parametrize("use_path", (False, True))
def test_ty_recipes_resolve_selected_python_environment(tmp_path: Path, use_path: bool) -> None:
    """Observe actual tool arguments after Make, the shell and PATH resolution."""
    interpreter = Path(sys.executable)
    python = interpreter.name if use_path else sys.executable
    env = dict(os.environ, PATH=f"{interpreter.parent}{os.pathsep}{os.environ.get('PATH', '')}")
    env.pop("VIRTUAL_ENV", None)
    env["PYTHONPATH"] = str(tmp_path)
    (tmp_path / "ty.py").write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "with Path(__file__).with_suffix('.jsonl').open('a', encoding='utf-8') as output:\n"
        "    print(json.dumps([sys.executable, *sys.argv[1:]]), file=output)\n",
        encoding="utf-8",
    )
    dce = "inertia/postprocess/optimization/dce.py"
    targets = ("ty", "ty-dev", "ty-all", "ty-files")
    subprocess.run(
        ["make", "-j1", *targets, f"PYTHON={python}", f"FILES={dce}"],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=True,
    )
    records = (tmp_path / "ty.jsonl").read_text(encoding="utf-8").splitlines()
    for target, record in zip(targets, records, strict=True):
        executable, command, *argv = json.loads(record)
        assert (executable, command) == (sys.executable, "check")
        assert "--error-on-warning" in argv
        assert argv.count("--python") == 1
        assert argv[argv.index("--python") + 1] == sys.executable
        if target != "ty-all":
            assert argv.count(dce) == 1


def test_makefile_quiets_inventory_expanded_tool_recipes() -> None:
    """Large file inventories stay hidden unless a developer requests them."""
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")

    assert "Q ?= @" in makefile
    assert "MAKEFLAGS += --no-print-directory" in makefile
    assert "RUFF_OUTPUT_FLAGS ?= --quiet --output-format concise" in makefile
    assert "TY_OUTPUT_FLAGS ?= --output-format concise --error-on-warning" in makefile
    assert "PYTEST_OUTPUT_FLAGS ?= --tb=short --no-header" in makefile
    assert "LIZARD_OUTPUT_FLAGS ?= --warnings_only" in makefile
    assert "\nruff:\n\t$(Q)$(PYTHON) -m ruff check $(RUFF_FIX) $(RUFF_OUTPUT_FLAGS)" in makefile
    assert "\nty:\n\t$(Q)$(PYTHON) -m ty check $(TY_OUTPUT_FLAGS)" in makefile
    assert "\nty-dev:\n\t$(Q)$(PYTHON) -m ty check $(TY_OUTPUT_FLAGS)" in makefile
    assert "\npytest:\n\t$(Q)INERTIA_TEST_DECOMPILE_TIMEOUT_SCALE=" in makefile
    assert "\nagent-context-check:\n\t$(Q)$(PYTHON) tools/dev/agent_context_check.py --compact" in makefile


def test_agents_document_bounded_gate_output() -> None:
    """Agents retain full diagnostics without loading successful broad logs."""
    instructions = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")

    assert "](reference/agent-execution.md)" in instructions
    section = instructions.split("## Tool output limits (mandatory)", 1)[1].split("\n## ", 1)[0]
    assert "20 lines and 2 KiB in total" in section
    assert ".cache/agent-tool-output/" in section
    assert "](reference/agent-execution.md#token-efficient-command-output)" in section
    execution = (REPO_ROOT / "reference/agent-execution.md").read_text(encoding="utf-8")
    assert "### Token-Efficient Command Output" in execution
    assert "report only the exit status, pass/fail/skip counts" in execution
    assert "Output reduction must never suppress diagnostics" in execution


@pytest.mark.parametrize("target", ["linters", "linters-dev", "linters-hard", "linters-dev-locked", "linters-files", "linters-all"])
def test_parallel_lint_gates(tmp_path: Path, target: str) -> None:
    """Prove overlap with a barrier and preserve failures from independent checks."""
    suffix = target.removeprefix("linters") if target in {"linters-files", "linters-all"} else ""
    ruff = f"ruff{suffix}"
    checker = f"ty{suffix}" if suffix or target == "linters" else "ty-dev"
    other = {"-files": "type-ratchet-files", "-all": "type-ratchet-changed"}.get(suffix, "unused-python-files")
    probe = tmp_path / "probe.mk"
    probe.write_text(
        f"{ruff} {checker}:\n"
        f"\t@touch {tmp_path}/$@\n"
        f"\t@timeout 3 sh -c 'until test -f {tmp_path}/{ruff} && test -f {tmp_path}/{checker}; "
        "do sleep 0.02; done'\n"
        f"\t@touch {tmp_path}/$@.overlap\n"
        f"\t@test $@ != {ruff}\n"
        f"{other}:\n\t@touch {tmp_path}/continued\n"
        f"vulture: ; @touch {tmp_path}/vulture\n"
        "mypyc lizard lizard-dev: ; @true\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        ["make", target, "LINT_JOBS=2", "RUFF_FIX=", f"MAKE=make -f {probe}"],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=15, check=False,
    )
    assert result.returncode == 2
    assert not (tmp_path / "vulture").exists()
    for marker in (f"{ruff}.overlap", f"{checker}.overlap", "continued"):
        assert (tmp_path / marker).exists(), result.stdout + result.stderr
