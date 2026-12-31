"""Layer: compiler tooling.
Responsibility: select DS observations from an authenticated main snapshot by checked native replay.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntrySpec8616
    from inertia.ir.declared_call_path import CallPath8616

type Windows = tuple[tuple[int, int], ...]
type Replay = tuple[CallPath8616, set[tuple[int, int]]]


def _windows(addresses: Iterable[int]) -> Windows:
    """Coalesce adjacent captured bytes, preserving gaps and half-open ends."""
    result: list[tuple[int, int]] = []
    for address in sorted(set(addresses)):
        if result and result[-1][1] == address:
            result[-1] = (result[-1][0], address + 1)
        else:
            result.append((address, address + 1))
    return tuple(result)


def checked_windows(candidates: Windows, run: Callable[[Windows], Replay]) -> Windows:
    """Require the reduced input to reproduce every call, result and DS load span."""
    original, reads = run(candidates)
    if original.failure is not None:
        raise ValueError(f"DS observation replay refused: {original.failure.value}")
    eligible = {addr for start, end in candidates for addr in range(start, end)}
    selected = _windows(
        addr for start, size in reads for addr in range(start, start + size) if addr in eligible
    )
    replay, verified = run(selected)
    if replay.failure is not None:
        raise ValueError(f"reduced DS observation replay refused: {replay.failure.value}")
    if replay != original or verified != reads:
        raise ValueError("DS observation replay changed after reduction")
    return selected


def _replay(exe: Path, source: bytes, document: dict[str, object], head: int) -> Replay:
    """Build an independent project for each private declaration and observe successful DS reads."""
    from inertia.cli.project_loading import _build_project
    from inertia.ir.declared_call_path import replay_call_path_head_8616
    from inertia.ir.real16_path_memory8616 import observe_ds_reads_8616
    from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616

    with TemporaryDirectory() as folder:
        path = Path(folder) / "observed.json"
        path.write_text(json.dumps(document))
        boot = read_declared_real16_input_8616(path, source).boot
        project = _build_project(
            exe, real16_declared_input=path, force_blob=False, base_addr=boot.image.load_segment,
            entry_point=boot.entry.linear(),
        )
        with observe_ds_reads_8616() as reads:
            replay = replay_call_path_head_8616(project, head)
        return replay, reads


def observe_main_data(
    exe: Path, source: bytes, document: dict[str, object], main: DeclaredFunctionEntrySpec8616,
    callees: list[DeclaredFunctionEntrySpec8616], memory: bytes, module_size: int, ds: int,
) -> DeclaredFunctionEntrySpec8616:
    """Restrict candidates to captured DS bytes inside the loaded module, excluding code and existing spans."""
    from inertia.frontend.x86_16.declared_function_entry import DeclaredEntryMemory8616

    base = main.load_segment << 4
    first = ds << 4
    eligible = set(range(max(base, first), min(base + module_size, first + 65536, len(memory))))
    for entry in (main, *callees):
        eligible.difference_update(range(entry.range_start, entry.range_end))
    declared = cast("tuple[DeclaredEntryMemory8616, ...]", main.memory)
    for span in declared:
        if not isinstance(span.data, bytes):
            raise ValueError("invalid declared memory payload")
        eligible.difference_update(range(span.address, span.address + len(span.data)))

    def observed(windows: Windows) -> DeclaredFunctionEntrySpec8616:
        extra = tuple(DeclaredEntryMemory8616(start, memory[start:end]) for start, end in windows)
        return replace(main, memory=declared + extra)

    def run(windows: Windows) -> Replay:
        entries = [observed(windows).to_dict(), *(item.to_dict() for item in callees)]
        return _replay(exe, source, {**document, "function_entries": entries}, main.range_start)

    return observed(checked_windows(_windows(eligible), run))
