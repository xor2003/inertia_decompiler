"""Layer: Tooling.
Responsibility: compare explicit single-word functions in two DOS C translation units.

This diagnostic runs an ordered vector in each program with shared globals within
a vector. It does not establish other entry premises or grant coverage credit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tools.compiler_toolchain.compiler_profile import CompilerToolchain


def render_driver(symbol: str, inputs: tuple[int, ...], *, runtime: bool) -> str:
    """Wrap a complete translation unit and call a named function with unsigned words."""
    if not symbol.isascii() or not symbol.isidentifier() or symbol == "main":
        raise ValueError("Expected a C identifier other than main")
    if not inputs or any(type(i) is not int or not 0 <= i <= 65535 for i in inputs):
        raise ValueError("Expected one or more unsigned words")
    values = ",\n".join(f"{i}U" for i in inputs)
    init = "inertia_init_segments();" if runtime else ""
    return f"""#define main probe_saved_main
#include "BODY.H"
#undef main
extern int printf(const char *, ...);
static unsigned probe_words[] = {{
{values}
}};
int main(void) {{
    unsigned i, x, y;
    {init}
    for (i = 0; i < sizeof(probe_words)/sizeof(probe_words[0]); ++i) {{
        x = probe_words[i];
        y = (unsigned){symbol}(x);
        printf("%u:%u\\n", x, y);
    }}
    return 0;
}}
"""


def _values(inputs: tuple[int, ...], output: str) -> tuple[int, ...]:
    """Require one exact DOS response per input, preserving multiplicity and order."""
    rows = output.splitlines()
    if not inputs or len(rows) != len(inputs):
        raise ValueError("Incomplete or extra DOS observations")
    results = []
    for word, row in zip(inputs, rows, strict=True):
        left, _, right = row.partition(":")
        if left != str(word) or not right.isascii() or not right.isdecimal() or int(right) > 65535:
            raise ValueError(f"Invalid observation for input {word}: {row!r}")
        results.append(int(right))
    return tuple(results)


def compare_words(inputs: tuple[int, ...], original: str, rebuilt: str) -> tuple[tuple[int, int, int], ...]:
    """Return input, original and rebuilt word for every differing observation."""
    return tuple((word, a, b) for word, a, b in zip(
        inputs, _values(inputs, original), _values(inputs, rebuilt), strict=True,
    ) if a != b)


def _observe(
    folder: Path, source: Path, driver: str, compiler: CompilerToolchain, *, runtime: bool,
) -> str:
    """Use the coverage harness compiler and guest runner, retaining both logs."""
    from tools.compiler_toolchain import build_msc6_examples as harness
    from tools.compiler_toolchain.msc6_compat_headers import write_msc6_compat_headers

    folder.mkdir()
    write_msc6_compat_headers(folder)
    (folder / "BODY.H").write_bytes(source.read_bytes())
    unit = folder / "PROBE.C"
    unit.write_bytes(driver.replace("\n", "\r\n").encode("ascii"))
    runner = compiler.kvikdos_executable or harness.DEFAULT_KVIKDOS
    built, *logs = harness._compile_and_link(
        unit, folder, kvikdos=runner, msc6_root=compiler.toolchain_root, obj_name="PROBE.OBJ",
        exe_name="PROBE.EXE", map_name="PROBE.MAP", runtime_support=runtime,
        memory_model=compiler.memory_model, toolchain=compiler,
    )
    (folder / "build.log").write_text("\n".join(logs))
    if not built:
        raise RuntimeError(f"Probe build failed in {folder}")
    ok, code, stdout, stderr = harness._run_example(
        folder / "PROBE.EXE", folder, kvikdos=runner, toolchain=compiler,
    )
    (folder / "stdout.txt").write_text(stdout)
    (folder / "stderr.txt").write_text(stderr)
    if not ok or code != 0:
        raise RuntimeError(f"Probe execution failed in {folder} with exit {code}")
    return stdout


def main(argv: list[str] | None = None) -> int:
    """Compare a source function and its generated DOS counterpart in fresh directories."""
    from tools.compiler_toolchain.compiler_profile import resolve_case_toolchain

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("original_symbol")
    parser.add_argument("rebuilt", type=Path)
    parser.add_argument("rebuilt_symbol")
    parser.add_argument("inputs", nargs="+", type=int)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    words = tuple(args.inputs)
    original = render_driver(args.original_symbol, words, runtime=False)
    rebuilt = render_driver(args.rebuilt_symbol, words, runtime=True)
    compiler = resolve_case_toolchain(args.profile)
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=False)
    before = _observe(root / "original", args.original, original, compiler, runtime=False)
    after = _observe(root / "rebuilt", args.rebuilt, rebuilt, compiler, runtime=True)
    differences = compare_words(words, before, after)
    result = {
        "profile": args.profile, "inputs": words, "differences": differences,
        "symbols": [args.original_symbol, args.rebuilt_symbol],
        "source_sha256": [hashlib.sha256((root / side / "BODY.H").read_bytes()).hexdigest()
                          for side in ("original", "rebuilt")],
        "original": _values(words, before), "rebuilt": _values(words, after),
    }
    (root / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{len(differences)} of {len(words)} inputs differ. See {root / 'comparison.json'}")
    return int(bool(differences))


if __name__ == "__main__":
    raise SystemExit(main())
