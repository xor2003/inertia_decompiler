"""Layer: Developer diagnostics.
Responsibility: replay native condition storage hypotheses across declared DOS functions.

Each query assumes all decoded full writes are represented. A positive answer
does not establish that a C carrier exists. This tool never admits a program.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
from time import monotonic
from typing import Any, TypedDict, cast

from capstone import CS_GRP_JUMP, CsInsn
from capstone.x86_const import X86_INS_CMP, X86_INS_JMP, X86_INS_TEST, X86_OP_REG

from inertia.alias.condition_register_definition import (
    resolve_condition_register_definition_8616,
    resolve_condition_register_storage_8616,
)
from inertia.alias.register_reaching_source import RegisterReachingSourceVerdict8616
from inertia.cli.real16_declared_project import build_declared_project_8616
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.frontend.x86_16.frontend_instruction_kinds import is_x86_16_call_mnemonic_8616
from inertia.semantics.caller_return_use_contracts import CallerReturnUseVerdict8616, CallsiteReturnUseKind8616
from inertia.semantics.callsite_register_instruction_facts import DecodedInstructionFactSurface8616
from inertia.semantics.callsite_register_provenance import (
    _call_instruction_preserves_register_8616,
    reset_call_preservation_memo_8616,
)
from inertia.semantics.callsite_summary import (
    caller_return_use_program_scope_8616,
    collect_caller_return_use_evidence_8616,
)
from inertia.semantics.register_source_block_inventory import (
    RegisterSourceBlockInventory8616,
    collect_register_source_block_inventory_8616,
)
from inertia.semantics.register_value_preservation import AxValueView8616, decoded_register_bit_effects_8616
from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616


class CallerUse(TypedDict):
    """Independent observation of the first caller use, possibly of another view."""

    target: int
    complete: bool
    excluded: bool
    verdict: CallerReturnUseVerdict8616
    kind: CallsiteReturnUseKind8616 | None
    witness: int | None
    view: AxValueView8616 | None


class Query(TypedDict):
    """One register use and the evidence for replaying its native storage."""

    producer: int
    branch: int
    register: str
    size: int
    writes: list[int]
    preserved_calls: list[int]
    native_storage: str
    replay_storage: str
    call_candidate: int | None
    caller_uses: list[CallerUse] | None


class Instruction(TypedDict):
    """Native identity and nonempty or unknown register-access masks."""

    block: int
    address: int
    encoding: str
    opcode: int
    effects: dict[str, tuple[int, int] | None]


def _instruction(block: int, row: DecodedInstructionFactSurface8616) -> Instruction:
    """Capture each Capstone row, preserving unavailable effects as null."""
    effects = {}
    for reg in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp"):
        masks = decoded_register_bit_effects_8616(row, reg)
        if masks != (0, 0):
            effects[reg] = masks
    decoded = cast(CsInsn, row.insn)
    return Instruction(block=block, address=row.address, encoding=bytes(decoded.bytes).hex(),
                       opcode=decoded.id, effects=effects)


class Report(TypedDict):
    """Source coordinates and all decoded instructions in one closed range."""

    start: int
    end: int
    complete: bool
    instructions: list[Instruction]
    queries: list[Query]


def _inputs(project: object, inv: RegisterSourceBlockInventory8616, reg: str, size: int) -> tuple[list[int], list[int]]:
    """Collect full writes and exact call preservation evidence once per view."""
    writes: list[int] = []
    preserved: list[int] = []
    for block in inv.blocks:
        for ins in cast(tuple[Any, ...], block.instructions):
            if is_x86_16_call_mnemonic_8616(ins.mnemonic):
                if _call_instruction_preserves_register_8616(project, ins, reg, inv):
                    preserved.append(ins.address)
                continue
            effects = decoded_register_bit_effects_8616(ins, reg)
            if effects is not None and effects[1] == (1 << (size * 8)) - 1:
                writes.append(ins.address)
    return sorted(writes), sorted(preserved)


def _storage(
    project: object, inv: RegisterSourceBlockInventory8616, producer: int, branch: int,
    reg: str, size: int, writes: frozenset[int],
) -> RegisterReachingSourceVerdict8616:
    """Check one explicit representation hypothesis against the unchanged decoded CFG."""
    return resolve_condition_register_storage_8616(
        inv, instruction_addr=producer, consumption_addr=branch, register=reg,
        size=size, materialized_writes=writes, storage_project=project,
    ).verdict


def _call_candidate(
    inv: RegisterSourceBlockInventory8616, producer: int, reg: str, size: int,
    native: RegisterReachingSourceVerdict8616, preserved: list[int],
) -> int | None:
    """Locate a unique call whose hypothetical result reaches a refused comparison.

    Ask the definition solver to treat only non-preserved calls as
    potential definitions. Any intervening write kills the candidate.
    Neither the result role nor its C representation is inferred here.
    """
    if native is RegisterReachingSourceVerdict8616.PROVEN:
        return None
    calls = frozenset(
        row.address for block in inv.blocks for row in cast(tuple[Any, ...], block.instructions)
        if is_x86_16_call_mnemonic_8616(row.mnemonic) and row.address not in preserved
    )
    if not calls:
        return None
    return resolve_condition_register_definition_8616(
        inv, instruction_addr=producer, register=reg, size=size, candidate_addrs=calls,
    ).instruction_addr


def inspect_range(
    project: object, start: int, end: int, *, omit_writes: frozenset[int] = frozenset(),
) -> Report:
    """Enumerate adjacent CMP/TEST branches and replay each direct register operand."""
    report = Report(start=start, end=end, complete=False, instructions=[], queries=[])
    boundary = exact_function_range_boundary_8616(project, start, end)
    if boundary is None:
        return report
    inv = collect_register_source_block_inventory_8616(boundary)
    if not inv.complete:
        return report
    report["complete"] = True
    cache: dict[tuple[str, int], tuple[list[int], list[int]]] = {}
    for block in inv.blocks:
        rows = cast(tuple[Any, ...], block.instructions)
        for row in rows:
            report["instructions"].append(_instruction(block.block_addr, row))
        for compare, branch in pairwise(rows):
            if (
                compare.insn.id not in {X86_INS_CMP, X86_INS_TEST}
                or branch.insn.id == X86_INS_JMP or not branch.insn.group(CS_GRP_JUMP)
            ):
                continue
            for operand in compare.insn.operands:
                if operand.type != X86_OP_REG:
                    continue
                reg, size = compare.insn.reg_name(operand.reg), operand.size
                if (reg, size) not in cache:
                    cache[reg, size] = _inputs(project, inv, reg, size)
                writes, preserved = cache[reg, size]
                native = _storage(project, inv, compare.address, branch.address, reg, size, frozenset(writes))
                replay = _storage(
                    project, inv, compare.address, branch.address, reg, size, frozenset(writes) - omit_writes,
                ) if omit_writes.intersection(writes) else native
                report["queries"].append(Query(
                    caller_uses=None,
                    producer=compare.address, branch=branch.address, register=reg, size=size,
                    call_candidate=_call_candidate(inv, compare.address, reg, size, native, preserved),
                    writes=writes, preserved_calls=preserved, native_storage=native.value, replay_storage=replay.value,
                ))
    return report


class Cell(TypedDict):
    """Immutable input identities and per-function diagnostic results."""

    binary_sha256: str
    declared_sha256: str
    functions: list[Report]
    verdicts: Counter[str]
    elapsed_seconds: float


class Batch(TypedDict):
    """All discovered pairs, including incomplete inputs and unresolved ranges."""

    cells: dict[str, Cell]
    incomplete: list[str]
    unknown_effects_by_opcode: Counter[int]
    refusals_by_register: Counter[str]
    call_candidates_by_register: Counter[str]


def attach_caller_uses(project: object, reports: list[Report]) -> None:
    """Join by caller and callsite, retaining missing and conflicting observations.

    None means unchecked. An empty list means no declared target supplied a
    fact. Neither witness coincidence nor a use of AX proves a DX return.
    """
    candidates = [
        (report["start"], query) for report in reports for query in report["queries"]
        if query["call_candidate"] is not None
    ]
    if not candidates:
        return
    ranges = tuple(sorted({(report["start"], report["end"]) for report in reports}))
    index: dict[tuple[int, int], list[CallerUse]] = {}
    with caller_return_use_program_scope_8616(project, ranges):
        for target, _ in ranges:
            evidence = collect_caller_return_use_evidence_8616(project, target, ranges)
            complete = evidence.fact_census_complete
            for fact in evidence.facts:
                index.setdefault((fact.caller_addr, fact.callsite_addr), []).append(CallerUse(
                    target=target, complete=complete, excluded=fact.excluded_recursive_passthrough,
                    verdict=fact.verdict, kind=fact.kind, witness=fact.witness_instruction_addr,
                    view=fact.observed_value_view,
                ))
    for caller, query in candidates:
        site = query["call_candidate"]
        if site is not None:
            query["caller_uses"] = index.get((caller, site), [])


def _scan(binary: Path, declared: Path, omit_writes: frozenset[int] = frozenset()) -> Cell:
    """Use production loader verification and rebuild every fact on this run."""
    started = monotonic()
    data = binary.read_bytes()
    declaration = read_declared_real16_input_8616(declared, data)
    boot = declaration.boot
    project = build_declared_project_8616(
        binary, declared, force_blob=False, base_addr=boot.image.load_segment << 4,
        entry_point=boot.entry.linear(),
    )
    reset_call_preservation_memo_8616()
    reports = [inspect_range(project, item.spec.range_start, item.spec.range_end, omit_writes=omit_writes)
               for item in declaration.function_entries]
    attach_caller_uses(project, reports)
    counts = Counter(q["native_storage"] for report in reports for q in report["queries"])
    return Cell(
        binary_sha256=sha256(data).hexdigest(), declared_sha256=sha256(declared.read_bytes()).hexdigest(),
        functions=reports, verdicts=counts, elapsed_seconds=monotonic() - started,
    )


def _record(batch: Batch, name: str, cell: Cell) -> None:
    """Aggregate observations without counting incomplete ranges as successes."""
    batch["cells"][name] = cell
    if not cell["functions"] or not all(r["complete"] for r in cell["functions"]):
        batch["incomplete"].append(name)
    for report in cell["functions"]:
        for row in report["instructions"]:
            if None in row["effects"].values():
                batch["unknown_effects_by_opcode"][row["opcode"]] += 1
        for query in report["queries"]:
            if query["native_storage"] != RegisterReachingSourceVerdict8616.PROVEN.value:
                batch["refusals_by_register"][query["register"]] += 1
            if query["call_candidate"] is not None:
                batch["call_candidates_by_register"][query["register"]] += 1


def _batch() -> Batch:
    """Allocate independent counters for a scan."""
    return Batch(
        cells={}, incomplete=[], unknown_effects_by_opcode=Counter(),
        refusals_by_register=Counter(), call_candidates_by_register=Counter(),
    )


def scan_matrix(root: Path) -> Batch:
    """Scan the union of build and declared directories in deterministic order."""
    batch = _batch()
    names = {p.name for base in ("build", "decl") for p in (root / base).iterdir() if p.is_dir()}
    for name in sorted(names):
        binaries = list((root / "build" / name / "case-000").glob("*.EXE"))
        declarations = list((root / "decl" / name).glob("declared-*.json"))
        if len(binaries) != 1 or len(declarations) != 1:
            batch["incomplete"].append(name)
            continue
        _record(batch, name, _scan(binaries[0], declarations[0]))
    return batch


def main() -> int:
    """Write an instruction census for one declared image or a matrix workspace."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("--matrix", type=Path)
    parser.add_argument("--declared", type=Path)
    parser.add_argument("--omit-write", action="append", default=[], type=lambda value: int(value, 0))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.matrix and not (args.binary or args.declared or args.omit_write):
        batch = scan_matrix(args.matrix)
    elif args.binary and args.declared and not args.matrix:
        batch = _batch()
        _record(batch, args.binary.name, _scan(args.binary, args.declared, frozenset(args.omit_write)))
    else:
        parser.error("provide either binary and --declared, or --matrix")
    result = {"scope": "native_full_write_hypothesis", "omit_writes": args.omit_write, **batch}
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"scanned={len(batch['cells'])} incomplete={len(batch['incomplete'])}")
    return 0 if batch["cells"] and not batch["incomplete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
