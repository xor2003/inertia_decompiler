#!/usr/bin/env python3
"""Exhaustively verify defined borrowed 80286 and 80386 real-mode cases.

Layer: Tooling/gates.
Responsibility: run deterministic, resumable, bounded-parallel corpus sweeps and
write compact evidence without treating undefined outcomes as passes.
"""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import gzip
import io
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Any, cast

from capstone import CS_ARCH_X86, CS_MODE_16, Cs
from capstone.x86 import X86_OP_MEM

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from inertia.frontend.x86_16.borrow_verification import BorrowCaseDisposition, classify_borrow_case  # noqa: E402
from inertia.frontend.x86_16.verification_80286 import (  # noqa: E402
    INPUT_PORT_MODEL,
    _load_moo_parser,
    load_moo_cases,
    opcode_name_for_path,
    verify_case,
)
from inertia.frontend.x86_16.verification_80286 import _make_project as _make_project_80286  # noqa: E402
from inertia.frontend.x86_16.verification_80386 import _make_project as _make_project_80386  # noqa: E402
from inertia.frontend.x86_16.verification_80386 import (  # noqa: E402
    verify_straightline_case_80386,
)

CORPUS_ROOTS = {
    "80286": REPO_ROOT / "borrow" / "80286" / "v1_real_mode",
    "80386": REPO_ROOT / "borrow" / "80386" / "v1_ex_real_mode",
}
MAX_FAILURE_EVIDENCE = 20
AUDIT_SCHEMA_VERSION: int = 6


class FailureGroup(StrEnum):
    """Observed geometry only. Never changes a comparison verdict."""

    OTHER = "other"
    SCALED_BASE = "suppressed_index_scaled_base_observed"


def failure_evidence(case: dict[str, Any]) -> dict[str, Any]:
    """Compare a no-index SIB address with the scaled-base hypothesis in recorded RAM."""
    raw = bytes(case["bytes"])
    evidence: dict[str, Any] = {"group": FailureGroup.OTHER, "bytes": raw.hex()}
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    insn = next(decoder.disasm(raw, 0, 1), None)
    if insn is None or insn.addr_size != 4 or insn.sib & 0x38 != 0x20 or insn.sib_scale <= 1:
        return evidence
    operands = [op.mem for op in insn.operands if op.type == X86_OP_MEM]
    if len(operands) != 1 or not operands[0].base or operands[0].index:
        return evidence
    mem = operands[0]
    base = insn.reg_name(mem.base)
    segment = insn.reg_name(mem.segment) if mem.segment else ("ss" if base in ("esp", "ebp") else "ds")
    regs = case["initial"]["regs"]
    if base not in regs or segment not in regs:
        return evidence
    offset = (regs[base] + mem.disp) & 0xFFFFFFFF
    scaled = (regs[base] * insn.sib_scale + mem.disp) & 0xFFFFFFFF
    if max(offset, scaled) > 0xFFFF:
        return evidence
    # MOO uses physical byte addresses. Keep the decoded offsets segment-relative.
    observed = {
        address - (regs[segment] << 4)
        for phase in ("initial", "final")
        for address, _ in case.get(phase, {}).get("ram", [])
    }
    if scaled in observed and offset not in observed:
        evidence.update(group=FailureGroup.SCALED_BASE, segment=segment, base=base,
                        scale=insn.sib_scale, offset=offset, scaled_base_offset=scaled)
    return evidence



def _moo_prefix(stream: io.Reader[bytes], limit: int) -> bytes:
    """Read whole top-level chunks through the requested TEST, leaving payload decoding upstream."""
    data = bytearray()
    remaining = limit
    while not data or remaining > 0:
        header = stream.read(8)
        if not header and data:
            break
        if len(header) != 8:
            raise ValueError("truncated MOO chunk header")
        if not data and header[:4] != b"MOO ":
            raise ValueError("invalid MOO header")
        size = int.from_bytes(header[4:], "little")
        payload = stream.read(size)
        if len(payload) != size:
            raise ValueError("truncated MOO chunk payload")
        data.extend(header)
        data.extend(payload)
        if header[:4] == b"TEST":
            remaining -= 1
    return bytes(data)


def _load_sample(path: Path, limit: int) -> tuple[str, list[dict[str, Any]]]:
    """Decode a bounded prefix with the same parser as full verification."""
    with gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb") as stream:
        data = _moo_prefix(stream, limit)
    return cast(tuple[str, list[dict[str, Any]]], _load_moo_parser().parse_moo_bytes(data))


def _verify_file(task: tuple[str, str, int | None, str]) -> dict[str, Any]:
    """Verify one opcode file and return compact deterministic accounting."""
    cpu, raw_path, limit, raw_resume_dir = task
    path = Path(raw_path)
    resume_path = Path(raw_resume_dir) / f"{cpu}-{opcode_name_for_path(path)}.json"
    source_mtime_ns = path.stat().st_mtime_ns
    if resume_path.exists():
        cached = json.loads(resume_path.read_text(encoding="utf-8"))
        if (
            cached.get("schema_version") == AUDIT_SCHEMA_VERSION
            and cached.get("source_mtime_ns") == source_mtime_ns
            and cached.get("limit_per_file") == limit
        ):
            return cached
    with contextlib.redirect_stdout(io.StringIO()):
        if limit is None:
            _cpu_name, cases = cast(tuple[str, list[dict[str, Any]]], load_moo_cases(path))
        else:
            _cpu_name, cases = _load_sample(path, limit)
    opcode = cast(str, opcode_name_for_path(path))
    counts = {disposition.value: 0 for disposition in BorrowCaseDisposition}
    passed = 0
    failed = 0
    modeled_inputs = 0
    groups: Counter[str] = Counter()
    failures: list[dict[str, Any]] = []
    project = _make_project_80286() if cpu == "80286" else _make_project_80386()
    for case in cases:
        classification = classify_borrow_case(cpu, opcode, case)
        counts[classification.disposition.value] += 1
        if classification.disposition is not BorrowCaseDisposition.HARDWARE_REQUIRED:
            continue
        result = (
            verify_case(case, opcode=opcode, project=project)
            if cpu == "80286"
            else verify_straightline_case_80386(case, opcode=opcode, project=project)
        )
        modeled_inputs += int(result.modeled_input)
        if result.passed:
            passed += 1
            continue
        failed += 1
        evidence = failure_evidence(case)
        groups[evidence["group"]] += 1
        if len(failures) < MAX_FAILURE_EVIDENCE:
            failures.append({**asdict(result), "evidence": evidence})
    accounted = sum(counts.values())
    if accounted != len(cases) or passed + failed != counts[BorrowCaseDisposition.HARDWARE_REQUIRED.value]:
        raise RuntimeError(f"incomplete accounting for {cpu} {opcode}")
    result = {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "input_port_model": INPUT_PORT_MODEL,
        "address_profile": "386EX" if cpu == "80386" else "80286",
        "modeled_input_cases": modeled_inputs,
        "source_mtime_ns": source_mtime_ns,
        "limit_per_file": limit,
        "cpu": cpu,
        "opcode": opcode,
        "path": str(path),
        "total": len(cases),
        **counts,
        "passed": passed,
        "failed": failed,
        "failure_groups": dict(groups),
        "failures": failures,
    }
    resume_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = resume_path.with_suffix(".tmp")
    temporary_path.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary_path, resume_path)
    return result


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu", choices=("80286", "80386", "all"), default="all")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--limit-per-file", type=int)
    parser.add_argument(
        "--opcode",
        action="append",
        dest="opcode_patterns",
        help="verify only opcode names matching this shell-style pattern; repeatable",
    )
    parser.add_argument("--output", type=Path, default=REPO_ROOT / ".cache" / "borrow-real-mode-verification.json")
    parser.add_argument(
        "--resume-dir",
        type=Path,
        default=REPO_ROOT / ".cache" / "borrow-real-mode-verification-files",
    )
    args = parser.parse_args()
    if args.limit_per_file is not None and args.limit_per_file < 1:
        parser.error("--limit-per-file must be positive")
    return args


def main() -> int:
    """Run selected corpora and write one deterministic aggregate report."""
    args = _parse_args()
    cpus = ("80286", "80386") if args.cpu == "all" else (args.cpu,)
    tasks = []
    for cpu in cpus:
        for path in sorted(CORPUS_ROOTS[cpu].glob("*.MOO.gz")):
            opcode = cast(str, opcode_name_for_path(path))
            if args.opcode_patterns and not any(fnmatch.fnmatchcase(opcode, pattern.upper()) for pattern in args.opcode_patterns):
                continue
            tasks.append((cpu, str(path), args.limit_per_file, str(args.resume_dir)))
    workers = max(1, min(args.workers, os.cpu_count() or 1))
    with ProcessPoolExecutor(max_workers=workers) as executor:
        files = list(executor.map(_verify_file, tasks, chunksize=1))
    files.sort(key=lambda item: (str(item["cpu"]), str(item["opcode"])))
    groups: Counter[str] = Counter()
    for item in files:
        groups.update(item["failure_groups"])
    summary: dict[str, Any] = {
        "suite": "borrow_real_mode_defined_cases",
        "workers": workers,
        "input_port_model": INPUT_PORT_MODEL,
        "limit_per_file": args.limit_per_file,
        "failure_groups": dict(groups),
        "files": files,
        "total_files": len(files),
    }
    for field in (
        "total",
        "modeled_input_cases",
        "pyvex_proven",
        "hardware_required",
        "undefined_excluded",
        "out_of_scope_excluded",
        "oracle_defect_excluded",
        "passed",
        "failed",
    ):
        summary[field] = sum(int(item[field]) for item in files)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in summary.items() if key != "files"}, sort_keys=True))
    return int(summary["failed"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
