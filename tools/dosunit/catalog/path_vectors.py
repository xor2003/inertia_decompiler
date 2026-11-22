"""Bounded entry-to-target Z3 path-vector generation for dosunit.

Layer: dosunit catalog generation.
Responsibility: explore bounded instruction paths from a function entry to
supported conditional-branch sites, carry symbolic register and flag producers
through the modeled instruction subset, solve the full prefix constraints with
Z3, and emit ``dosunit.vector.v1`` pre-state contracts for ``reachable-edge``
and ``signedness`` goals. Every emitted coverage record distinguishes the
solver model from original replay observation: nothing here is replay-proven.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_16, Cs

from tools.dosunit.architectures.ir_edges import BRANCH_MNEMONICS, read_mz_image
from tools.dosunit.catalog.generate import (
    _generation_document,
    _make_vector,
    _refusal_counts,
    _solve_entry_seed,
)
from tools.dosunit.catalog.solver_slice import REG8_PARENT
from tools.dosunit.contracts.model import DosUnitError, normalize_hex, parse_int

STRATEGY_REACHABLE_EDGE: str = "reachable-edge"
STRATEGY_SIGNEDNESS: str = "signedness"
SUPPORTED_STRATEGIES: tuple[str, ...] = (STRATEGY_REACHABLE_EDGE, STRATEGY_SIGNEDNESS)

DISCOVERY_SOURCE: str = "bounded_path_engine"

REG16_ORDER: tuple[str, ...] = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")
INPUT_REGS16: tuple[str, ...] = ("ax", "cx", "dx", "bx", "si", "di", "bp")
SEGMENT_REGS: set[str] = {"cs", "ds", "es", "ss"}
BINARY_OPS: set[str] = {"add", "sub", "and", "or", "xor", "cmp", "test"}
UNARY_OPS: set[str] = {"inc", "dec", "neg", "not"}
SHIFT_OPS: set[str] = {"shl", "shr", "sar"}
STRING_OPS: set[str] = {
    "movs", "movsb", "movsw", "stos", "stosb", "stosw", "lods", "lodsb", "lodsw",
    "scas", "scasb", "scasw", "cmps", "cmpsb", "cmpsw", "ins", "insb", "insw",
    "outs", "outsb", "outsw",
}
TERMINAL_MNEMONICS: set[str] = {"ret", "retf", "iret", "hlt"}
INTERRUPT_MNEMONICS: set[str] = {"int", "int3", "into"}
UNMODELED_CONTROL: set[str] = {"loop", "loope", "loopne", "jcxz", "ljmp"}
FLAG_NEUTRAL_OPS: set[str] = {"cld", "std", "cli", "sti", "nop", "fnop"}
CF_LITERAL_OPS: set[str] = {"clc", "stc", "cmc"}
WIDEN_OPS: set[str] = {"cbw", "cwde", "cwd", "cdq"}

MAX_FUNCTION_SCAN: int = 0x200
MAX_PATH_STEPS: int = 96
MAX_PATH_STATES: int = 256
MAX_PC_REVISITS: int = 2
SOLVER_TIMEOUT_MS: int = 1000

_CAPSTONE_REG = 1
_CAPSTONE_IMM = 2
_CAPSTONE_MEM = 3

_PATH_BRANCH_MNEMONICS: dict[str, str] = {
    **BRANCH_MNEMONICS,
    "jl": "slt", "jnge": "slt",
    "jge": "sge", "jnl": "sge",
    "jg": "sgt", "jnle": "sgt",
    "jle": "sle", "jng": "sle",
}
_ORDERED_BRANCH_OPS: frozenset[str] = frozenset({"lt", "ge", "gt", "le"})


class _StepRefusal(Exception):
    """Typed non-result for one path step; converted to a refusal record."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


@dataclass(frozen=True)
class _FlagProducer:
    """Symbolic flag-producing snapshot at the instruction that set flags.

    kind ``cmp`` carries left/right operand expressions (cmp/sub semantics) and
    every supported branch kind is derivable. ``test`` carries a single tested
    expression in ``left``; only ZF predicates are derivable unless ``cf`` is a
    known literal (and/or/xor/test clear CF). ``cf``-only producers arise from
    clc/stc/cmc when no ZF producer survives. The ``*_text`` fields retain
    diagnostic operand naming only; solving uses the expressions.
    """

    kind: str
    left: Any
    right: Any | None = None
    cf: bool | None = None
    subject: str = ""
    left_text: str = ""
    right_text: str = ""


@dataclass(frozen=True)
class _PathGoal:
    """One conditional-branch site reached under a concrete path prefix."""

    branch_ip: int
    taken_ip: int
    fallthrough_ip: int
    branch_kind: str
    producer: _FlagProducer
    constraints: tuple[Any, ...]
    texts: tuple[str, ...]


@dataclass
class _PathState:
    """Mutable symbolic state at one path position."""

    pc: int
    regs: dict[str, Any]
    producer: _FlagProducer | None
    constraints: tuple[Any, ...]
    texts: tuple[str, ...]
    stack: dict[int, Any]
    sp_base: Any | None
    sp_depth: int | None
    bp_depth: int | None
    visits: dict[int, int]
    steps: int

    def fork(self, pc: int) -> _PathState:
        """Copy this state for a successor program counter."""
        return _PathState(
            pc=pc,
            regs=dict(self.regs),
            producer=self.producer,
            constraints=self.constraints,
            texts=self.texts,
            stack=dict(self.stack),
            sp_base=self.sp_base,
            sp_depth=self.sp_depth,
            bp_depth=self.bp_depth,
            visits=dict(self.visits),
            steps=self.steps,
        )


def generate_path_vectors(
    *,
    functions_catalog: dict[str, Any],
    exe_path: Path | None,
    strategy: str,
    max_vectors_per_function: int,
    max_branches: int | None = None,
    max_blocks: int | None = None,
    max_loop_unroll: int | None = None,
    solver_timeout_ms: int = SOLVER_TIMEOUT_MS,
) -> dict[str, Any]:
    """Generate Z3-solved path-prefix input vectors for a functions catalog.

    ``strategy`` is ``reachable-edge`` (both outcomes of each supported machine
    conditional reached under a bounded entry-to-target prefix) or
    ``signedness`` (a reachable comparison site whose signed and unsigned
    interpretations diverge). Returns a ``dosunit.generation.v1`` document with
    the same shape as ``generate.generate_vectors``: solver-derived vectors,
    typed refusals for every obligation that cannot be discharged, and counters.
    """
    module = str(functions_catalog.get("module", "unknown.exe"))
    functions = list(functions_catalog.get("functions", []) or [])
    counters = _new_counters(functions)
    vectors: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []

    failure: str | None = None
    if strategy not in SUPPORTED_STRATEGIES:
        failure = f"unknown path-vector strategy: {strategy}"
    elif exe_path is None:
        failure = "exe_path is required for path solving"
    image: bytes | None = None
    z3: Any = None
    if failure is None:
        try:
            image = read_mz_image(exe_path)  # type: ignore[arg-type]
        except DosUnitError as ex:
            failure = str(ex)
    if failure is None:
        try:
            import z3 as z3_module  # type: ignore

            z3 = z3_module
        except ImportError:
            failure = "z3 is unavailable"

    if failure is not None:
        return _refuse_all_functions(
            functions=functions,
            counters=counters,
            message=failure,
            exe_path=exe_path,
            strategy=strategy,
        )

    assert image is not None and z3 is not None
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    seed = _solve_entry_seed()
    for function in functions:
        counters["functions_attempted"] += 1
        goals, function_refusals, explored = _explore_function(
            image=image,
            function=function,
            decoder=decoder,
            budget=_PathBudget(max_branches, max_blocks, max_loop_unroll),
            z3=z3,
        )
        if not goals and not function_refusals:
            function_refusals = [
                _refusal(function, "unsupported_ir", "no supported conditional branch target reached")
            ]
        refusals.extend(function_refusals)
        counters["goals_seen"] += len(goals)
        counters["branches_seen"] += len(goals)
        counters["path_states_explored"] += explored
        _solve_function_goals(
            goals=goals,
            function=function,
            module=module,
            strategy=strategy,
            seed=seed,
            max_vectors_per_function=max_vectors_per_function,
            solver_timeout_ms=solver_timeout_ms,
            counters=counters,
            vectors=vectors,
            refusals=refusals,
            z3=z3,
        )

    refusals = _dedup_refusals(refusals)
    counters["refusals_by_reason"] = _refusal_counts(refusals)
    return _generation_document(
        exe_path=exe_path, strategy=strategy, vectors=vectors, refusals=refusals, counters=counters
    )


def _refuse_all_functions(
    *,
    functions: list[dict[str, Any]],
    counters: dict[str, Any],
    message: str,
    exe_path: Path | None,
    strategy: str,
) -> dict[str, Any]:
    """Refuse every function with one typed reason and return the document."""
    refusals = [_refusal(function, "unsupported_ir", message) for function in functions]
    counters["refusals_by_reason"] = _refusal_counts(refusals)
    return _generation_document(
        exe_path=exe_path, strategy=strategy, vectors=[], refusals=refusals, counters=counters
    )


def _new_counters(functions: list[dict[str, Any]]) -> dict[str, Any]:
    """Start the counter record shared with the existing generation shape."""
    return {
        "functions_seen": len(functions),
        "functions_attempted": 0,
        "paths_attempted": 0,
        "paths_solved": 0,
        "vectors_emitted": 0,
        "branches_seen": 0,
        "branches_attempted": 0,
        "goals_seen": 0,
        "path_states_explored": 0,
        "refusals_by_reason": {},
        "solver_time_ms": 0,
    }


def _refusal(function: dict[str, Any], reason: str, message: str, label: str | None = None) -> dict[str, Any]:
    """Build one typed refusal record for this function and strategy lane."""
    detail: dict[str, Any] = {
        "function_id": function.get("id"),
        "strategy": "path",
        "message": message,
    }
    if label is not None:
        detail["label"] = label
    return {"status": "refused", "reason": reason, "detail": detail}


def _dedup_refusals(refusals: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first occurrence of each (function, reason, message, label)."""
    seen: set[tuple[Any, Any, Any, Any]] = set()
    result: list[dict[str, Any]] = []
    for item in refusals:
        detail = item.get("detail", {})
        key = (
            detail.get("function_id"),
            item.get("reason"),
            detail.get("message"),
            detail.get("label"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


@dataclass
class _PathBudget:
    """Track admitted machine branch sites and basic-block entries for one function."""

    max_branches: int | None
    max_blocks: int | None
    max_loop_unroll: int | None
    branches: set[int] = field(default_factory=set)
    blocks: set[int] = field(default_factory=set)

    def admit_branch(self, ip: int) -> bool:
        """Check the budget before interpreting a conditional transfer."""
        return self._admit(ip, self.branches, self.max_branches)

    def admit_block(self, ip: int) -> bool:
        """Check the budget before adding a branch successor to the worklist."""
        return self._admit(ip, self.blocks, self.max_blocks)

    @staticmethod
    def _admit(ip: int, sites: set[int], limit: int | None) -> bool:
        """Admit a repeated site or a new site within the limit."""
        if ip not in sites and limit is not None and len(sites) >= limit:
            return False
        sites.add(ip)
        return True


def _explore_function(
    *,
    image: bytes,
    function: dict[str, Any],
    decoder: Cs,
    budget: _PathBudget,
    z3: Any,  # noqa: ANN401
) -> tuple[list[_PathGoal], list[dict[str, Any]], int]:
    """Bounded breadth-first entry-to-target path exploration for one function."""
    refusals: list[dict[str, Any]] = []
    window = _function_window(image, function)
    if isinstance(window, dict):
        return [], [window], 0
    base, end = window
    inputs = {name: z3.BitVec(f"{name}_in", 16) for name in REG16_ORDER}
    start = _PathState(
        pc=base,
        regs=dict(inputs),
        producer=None,
        constraints=(),
        texts=(),
        stack={},
        sp_base=inputs["sp"],
        sp_depth=0,
        bp_depth=None,
        visits={},
        steps=0,
    )
    goals: list[_PathGoal] = []
    if not budget.admit_block(base):
        return [], [_refusal(function, "path_budget_exceeded", "block limit omits the entry")], 0
    worklist: deque[_PathState] = deque([start])
    revisits = MAX_PC_REVISITS if budget.max_loop_unroll is None else budget.max_loop_unroll + 1
    explored = 0
    while worklist:
        state = worklist.popleft()
        explored += 1
        if explored > MAX_PATH_STATES:
            refusals.append(
                _refusal(function, "path_budget_exceeded", "bounded path-state exploration budget exhausted")
            )
            break
        if state.steps >= MAX_PATH_STEPS:
            refusals.append(_refusal(function, "path_budget_exceeded", "path step bound reached"))
            continue
        if state.pc < base or state.pc >= end or state.pc >= len(image):
            continue
        seen = state.visits.get(state.pc, 0)
        if seen >= revisits:
            refusals.append(_refusal(function, "loop_bound_incomplete", "path cut at the per-site revisit bound"))
            continue
        state.visits[state.pc] = seen + 1
        insn = _decode_one(decoder, image, state.pc)
        if insn is None:
            refusals.append(_refusal(function, "unsupported_ir", f"undecodable bytes at linear {normalize_hex(state.pc)}"))
            continue
        successors = _bounded_successors(state, insn, function, goals, refusals, budget, z3)
        for successor in successors:
            successor.steps += 1
            worklist.append(successor)
    return goals, refusals, explored


def _bounded_successors(
    state: _PathState,
    insn: Any,  # noqa: ANN401
    function: dict[str, Any],
    goals: list[_PathGoal],
    refusals: list[dict[str, Any]],
    budget: _PathBudget,
    z3: Any,  # noqa: ANN401
) -> list[_PathState]:
    """Interpret an instruction and apply branch and block budgets to exploration."""
    mnemonic = str(insn.mnemonic).lower()
    conditional = mnemonic in _PATH_BRANCH_MNEMONICS
    if conditional and not budget.admit_branch(state.pc):
        refusals.append(_refusal(function, "path_budget_exceeded", "branch-site limit reached"))
        return []
    successors = _step(state, insn, function, goals, refusals, z3)
    if not conditional and mnemonic != "jmp":
        return successors
    admitted = [successor for successor in successors if budget.admit_block(successor.pc)]
    if len(admitted) != len(successors):
        refusals.append(_refusal(function, "path_budget_exceeded", "block-entry limit reached"))
    return admitted


def _function_window(image: bytes, function: dict[str, Any]) -> tuple[int, int] | dict[str, Any]:
    """Resolve the bounded decode window or return its typed refusal record."""
    entry = function.get("entry", {})
    if not isinstance(entry, dict):
        return _refusal(function, "unsupported_ir", "function entry is missing")
    try:
        segment_para = parse_int(entry.get("segment_para"), field="function.entry.segment_para")
        entry_ip = parse_int(entry.get("offset"), field="function.entry.offset")
    except DosUnitError as ex:
        return _refusal(function, "unsupported_ir", str(ex))
    base = (segment_para << 4) + entry_ip
    size = function.get("size")
    limit = int(size) if isinstance(size, int) and size > 0 else MAX_FUNCTION_SCAN
    limit = max(0, min(limit, MAX_FUNCTION_SCAN, len(image) - base))
    if base < 0 or base >= len(image) or limit <= 0:
        return _refusal(function, "unsupported_ir", "function entry is outside loaded image")
    return base, base + limit


def _decode_one(decoder: Cs, image: bytes, at: int) -> Any | None:  # noqa: ANN401
    """Decode exactly one instruction at a linear image offset."""
    if at < 0 or at >= len(image):
        return None
    for insn in decoder.disasm(image[at : at + 15], at, count=1):
        return insn
    return None


def _step(
    state: _PathState,
    insn: Any,  # noqa: ANN401
    function: dict[str, Any],
    goals: list[_PathGoal],
    refusals: list[dict[str, Any]],
    z3: Any,  # noqa: ANN401
) -> list[_PathState]:
    """Advance one state across a decoded instruction; record goals/refusals."""
    mnemonic = str(insn.mnemonic).lower()
    try:
        if mnemonic in _PATH_BRANCH_MNEMONICS:
            return _step_conditional(state, insn, mnemonic, function, goals, z3)
        if mnemonic == "jmp":
            return _step_jump(state, insn, function, refusals)
        if mnemonic in TERMINAL_MNEMONICS:
            return []
        if mnemonic in {"call", "lcall"}:
            raise _StepRefusal("call_unmodeled", "call on path is not summarized")
        if mnemonic in INTERRUPT_MNEMONICS:
            raise _StepRefusal("dos_interrupt_unmodeled", "interrupt on path is not summarized")
        if mnemonic in UNMODELED_CONTROL:
            raise _StepRefusal("unsupported_ir", f"control flow is not modeled: {mnemonic}")
        return [_step_data(state, insn, mnemonic, z3)]
    except _StepRefusal as refusal:
        refusals.append(_refusal(function, refusal.reason, refusal.message))
        return []


def _step_jump(
    state: _PathState,
    insn: Any,  # noqa: ANN401
    function: dict[str, Any],
    refusals: list[dict[str, Any]],
) -> list[_PathState]:
    """Follow a direct unconditional jump or refuse an indirect one."""
    if len(insn.operands) != 1 or insn.operands[0].type != _CAPSTONE_IMM:
        refusals.append(
            _refusal(function, "unbounded_indirect_control", "indirect jump is unsupported for path solving")
        )
        return []
    return [state.fork(int(insn.operands[0].imm))]


def _step_conditional(
    state: _PathState,
    insn: Any,  # noqa: ANN401
    mnemonic: str,
    function: dict[str, Any],
    goals: list[_PathGoal],
    z3: Any,  # noqa: ANN401
) -> list[_PathState]:
    """Record a conditional-branch goal and fork both constrained successors."""
    if len(insn.operands) != 1 or insn.operands[0].type != _CAPSTONE_IMM:
        raise _StepRefusal("unsupported_ir", "conditional branch target is not a direct immediate")
    producer = state.producer
    if producer is None:
        raise _StepRefusal("unsupported_ir", "conditional branch has no modeled flag producer")
    branch_kind = _PATH_BRANCH_MNEMONICS[mnemonic]
    predicate = _edge_predicate(producer, branch_kind, z3)
    if predicate is None:
        raise _StepRefusal(
            "unsupported_ir", f"branch kind {branch_kind} is not derivable from {producer.kind} producer"
        )
    edge_expr, predicate_text = predicate
    entry = function.get("entry", {})
    segment_para = parse_int(entry.get("segment_para"), field="function.entry.segment_para")
    function_base = segment_para << 4
    goals.append(
        _PathGoal(
            branch_ip=(int(insn.address) - function_base) & 0xFFFF,
            taken_ip=(int(insn.operands[0].imm) - function_base) & 0xFFFF,
            fallthrough_ip=(int(insn.address) + int(insn.size) - function_base) & 0xFFFF,
            branch_kind=branch_kind,
            producer=producer,
            constraints=state.constraints,
            texts=state.texts,
        )
    )
    taken = state.fork(int(insn.operands[0].imm))
    taken.constraints = (*state.constraints, edge_expr)
    taken.texts = (*state.texts, f"{predicate_text} @0x{int(insn.address) & 0xFFFF:04x}")
    fallthrough = state.fork(int(insn.address) + int(insn.size))
    fallthrough.constraints = (*state.constraints, z3.Not(edge_expr))
    fallthrough.texts = (*state.texts, f"not({predicate_text}) @0x{int(insn.address) & 0xFFFF:04x}")
    return [taken, fallthrough]


def _step_data(
    state: _PathState,
    insn: Any,  # noqa: ANN401
    mnemonic: str,
    z3: Any,  # noqa: ANN401
) -> _PathState:
    """Apply one modeled non-control instruction or raise a typed refusal."""
    successor = state.fork(int(insn.address) + int(insn.size))
    if mnemonic in FLAG_NEUTRAL_OPS:
        return successor
    handler = _DATA_HANDLERS.get(mnemonic)
    if handler is not None:
        handler(successor, insn, mnemonic, z3)
        return successor
    if _base_string_op(mnemonic) is not None:
        raise _StepRefusal("unbounded_memory", f"string operation has unbounded memory effect: {mnemonic}")
    raise _StepRefusal("unsupported_opcode", f"unsupported instruction on path: {mnemonic}")


def _base_string_op(mnemonic: str) -> str | None:
    """Return the string-op base mnemonic for plain or rep-prefixed forms."""
    parts = mnemonic.split()
    if len(parts) == 2 and parts[0].startswith(("rep", "lock")):
        parts = [parts[1]]
    if len(parts) == 1 and parts[0] in STRING_OPS:
        return parts[0]
    return None


def _check_operand_count(insn: Any, expected: int) -> None:  # noqa: ANN401
    """Refuse instructions whose operand count does not match the model."""
    if len(insn.operands) != expected:
        raise _StepRefusal("unsupported_ir", f"operand count {len(insn.operands)} != {expected}")


def _operand_text(insn: Any, op: Any) -> str:  # noqa: ANN401
    """Diagnostic-only operand naming; never used for recovery decisions."""
    if op.type == _CAPSTONE_REG:
        return insn.reg_name(op.reg)
    if op.type == _CAPSTONE_IMM:
        return normalize_hex(int(op.imm) & 0xFFFF, width=4)
    return "[mem]"


def _reg_name(insn: Any, op: Any) -> str:  # noqa: ANN401
    """Return the lowercase capstone register name for one operand."""
    return str(insn.reg_name(op.reg)).lower()


def _read_operand(state: _PathState, insn: Any, op: Any, z3: Any, width: int | None = None) -> Any:  # noqa: ANN401
    """Read one operand as a symbolic expression; refuse unmodeled forms."""
    if op.type == _CAPSTONE_MEM:
        raise _StepRefusal("unbounded_memory", "operand reads memory")
    if op.type == _CAPSTONE_IMM:
        bits = width or 16
        return z3.BitVecVal(int(op.imm) & ((1 << bits) - 1), bits)
    if op.type != _CAPSTONE_REG:
        raise _StepRefusal("unsupported_ir", "unsupported operand type")
    name = _reg_name(insn, op)
    if name in state.regs:
        expr = state.regs[name]
        if expr is None:
            raise _StepRefusal("stack_ambiguous", f"register {name} value is unproven")
        return expr
    if name in REG8_PARENT:
        parent, shift = REG8_PARENT[name]
        parent_expr = state.regs[parent]
        if parent_expr is None:
            raise _StepRefusal("stack_ambiguous", f"register {parent} value is unproven")
        return z3.Extract(shift + 7, shift, parent_expr)
    if name in SEGMENT_REGS:
        raise _StepRefusal("unsupported_opcode", f"segment register operand is not modeled: {name}")
    raise _StepRefusal("unsupported_ir", f"unsupported register operand: {name}")


def _operand_width(insn: Any, op: Any) -> int:  # noqa: ANN401
    """Return the machine width of one register or immediate operand."""
    if op.type == _CAPSTONE_REG:
        return 8 if _reg_name(insn, op) in REG8_PARENT else 16
    # Dynamic third-party Capstone boundary: operand size metadata may be absent.
    size = int(getattr(op, "size", 0) or 0)
    return size * 8 if size > 0 else 16


def _write_operand(state: _PathState, insn: Any, op: Any, expr: Any, z3: Any) -> None:  # noqa: ANN401
    """Write one register operand; memory and segment destinations refuse."""
    if op.type == _CAPSTONE_MEM:
        raise _StepRefusal("unbounded_memory", "operand writes memory")
    if op.type != _CAPSTONE_REG:
        raise _StepRefusal("unsupported_ir", "unsupported destination operand")
    name = _reg_name(insn, op)
    if name in state.regs:
        state.regs[name] = expr
        if name == "sp":
            state.sp_depth = None
        if name == "bp":
            state.bp_depth = None
        return
    if name in REG8_PARENT:
        parent, shift = REG8_PARENT[name]
        parent_expr = state.regs[parent]
        if parent_expr is None:
            raise _StepRefusal("stack_ambiguous", f"register {parent} value is unproven")
        if shift == 0:
            state.regs[parent] = z3.Concat(z3.Extract(15, 8, parent_expr), expr)
        else:
            state.regs[parent] = z3.Concat(expr, z3.Extract(7, 0, parent_expr))
        return
    if name in SEGMENT_REGS:
        raise _StepRefusal("unsupported_opcode", f"segment register write is not modeled: {name}")
    raise _StepRefusal("unsupported_ir", f"unsupported destination register: {name}")


def _step_mov(state: _PathState, insn: Any, _mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model mov reg, reg|imm including reg8 forms and sp/bp stack links."""
    _check_operand_count(insn, 2)
    dst, src = insn.operands
    if dst.type == _CAPSTONE_REG and _reg_name(insn, dst) == "sp" and src.type in {_CAPSTONE_REG, _CAPSTONE_IMM}:
        _move_to_sp(state, insn, src, z3)
        return
    is_mov_bp_sp = (
        dst.type == _CAPSTONE_REG
        and _reg_name(insn, dst) == "bp"
        and src.type == _CAPSTONE_REG
        and _reg_name(insn, src) == "sp"
    )
    if is_mov_bp_sp:
        value = _read_operand(state, insn, src, z3)
        state.regs["bp"] = value
        state.bp_depth = state.sp_depth
        return
    value = _read_operand(state, insn, src, z3, width=_operand_width(insn, dst))
    _write_operand(state, insn, dst, value, z3)


def _move_to_sp(state: _PathState, insn: Any, src: Any, z3: Any) -> None:  # noqa: ANN401
    """Track mov sp, X: preserve depth for bp, else rebase the stack model."""
    value = _read_operand(state, insn, src, z3)
    if src.type == _CAPSTONE_REG and _reg_name(insn, src) == "bp" and state.bp_depth is not None:
        state.regs["sp"] = value
        state.sp_depth = state.bp_depth
        return
    state.regs["sp"] = value
    state.sp_base = value
    state.sp_depth = 0
    state.stack.clear()


def _step_xchg(state: _PathState, insn: Any, _mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model xchg between two registers."""
    _check_operand_count(insn, 2)
    dst, src = insn.operands
    if dst.type != _CAPSTONE_REG or src.type != _CAPSTONE_REG:
        raise _StepRefusal("unbounded_memory", "xchg involves memory")
    left = _read_operand(state, insn, dst, z3)
    right = _read_operand(state, insn, src, z3)
    _write_operand(state, insn, dst, right, z3)
    _write_operand(state, insn, src, left, z3)


def _step_lea(state: _PathState, insn: Any, _mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model lea reg, [reg + reg + disp] as address arithmetic."""
    _check_operand_count(insn, 2)
    dst, src = insn.operands
    if dst.type != _CAPSTONE_REG or src.type != _CAPSTONE_MEM:
        raise _StepRefusal("unsupported_ir", "lea operands are not reg, [ea]")
    address = z3.BitVecVal(int(src.mem.disp) & 0xFFFF, 16)
    for reg_id in (src.mem.base, src.mem.index):
        if reg_id:
            name = str(insn.reg_name(reg_id)).lower()
            if name not in state.regs or state.regs[name] is None:
                raise _StepRefusal("unbounded_memory", f"lea base/index register is unproven: {name}")
            address = address + state.regs[name]
    _write_operand(state, insn, dst, address, z3)


def _step_binary(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model two-operand ALU/compare forms and their flag producers."""
    _check_operand_count(insn, 2)
    dst, src = insn.operands
    width = _operand_width(insn, dst)
    left = _read_operand(state, insn, dst, z3)
    right = _read_operand(state, insn, src, z3, width=width)
    left_text = _operand_text(insn, dst)
    right_text = _operand_text(insn, src)
    if mnemonic in {"add", "sub"} and dst.type == _CAPSTONE_REG and _reg_name(insn, dst) == "sp":
        _adjust_sp_depth(state, left, right, mnemonic, src, z3)
        return
    if mnemonic == "cmp":
        state.producer = _FlagProducer("cmp", left, right, left_text=left_text, right_text=right_text)
        return
    if mnemonic == "test":
        state.producer = _FlagProducer("test", left & right, cf=False, subject=f"({left_text} & {right_text})")
        return
    result = _alu_result(left, right, mnemonic, z3)
    _write_operand(state, insn, dst, result, z3)
    if mnemonic == "sub":
        state.producer = _FlagProducer("cmp", left, right, left_text=left_text, right_text=right_text)
    elif mnemonic in {"and", "or", "xor"}:
        state.producer = _FlagProducer(
            "test", result, cf=False, subject=f"{mnemonic}({left_text}, {right_text})"
        )
    else:
        state.producer = _FlagProducer(
            "test", result, subject=f"{mnemonic}({left_text}, {right_text})"
        )


def _adjust_sp_depth(state: _PathState, left: Any, right: Any, mnemonic: str, src: Any, z3: Any) -> None:  # noqa: ANN401
    """Track add/sub sp, imm as stack-depth changes; other forms lose depth."""
    if src.type != _CAPSTONE_IMM or state.sp_depth is None:
        result = _alu_result(left, right, mnemonic, z3)
        state.regs["sp"] = result
        state.sp_depth = None
        if mnemonic == "sub":
            state.producer = _FlagProducer("cmp", left, right)
        else:
            state.producer = _FlagProducer("test", result, subject="add(sp, imm)")
        return
    delta = int(src.imm) & 0xFFFF
    if mnemonic == "sub":
        state.sp_depth += delta
    else:
        state.sp_depth -= delta
    if state.sp_depth < 0:
        raise _StepRefusal("stack_ambiguous", "stack depth left the proven region")
    _sync_sp(state, z3)
    if mnemonic == "sub":
        state.producer = _FlagProducer("cmp", left, right)
    else:
        state.producer = _FlagProducer("test", state.regs["sp"], subject="add(sp, imm)")


def _alu_result(left: Any, right: Any, mnemonic: str, z3: Any) -> Any:  # noqa: ANN401
    """Compute the result expression for a modeled two-operand ALU form."""
    if mnemonic == "add":
        return left + right
    if mnemonic == "sub":
        return left - right
    if mnemonic == "and":
        return left & right
    if mnemonic == "or":
        return left | right
    if mnemonic == "xor":
        return left ^ right
    raise _StepRefusal("unsupported_opcode", f"unsupported ALU form: {mnemonic}")


def _step_unary(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model inc/dec/neg/not on registers and their flag producers."""
    _check_operand_count(insn, 1)
    operand = insn.operands[0]
    value = _read_operand(state, insn, operand, z3)
    text = _operand_text(insn, operand)
    one = z3.BitVecVal(1, value.size())
    if mnemonic == "inc":
        result = value + one
        _write_operand(state, insn, operand, result, z3)
        state.producer = _FlagProducer("test", result, subject=f"inc({text})")
        return
    if mnemonic == "dec":
        result = value - one
        _write_operand(state, insn, operand, result, z3)
        state.producer = _FlagProducer("test", result, subject=f"dec({text})")
        return
    if mnemonic == "neg":
        _write_operand(state, insn, operand, -value, z3)
        state.producer = _FlagProducer("test", value, subject=f"neg({text})")
        return
    _write_operand(state, insn, operand, ~value, z3)


def _step_shift(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model shift value effects; flag producers become unmodeled."""
    _check_operand_count(insn, 2)
    dst, src = insn.operands
    value = _read_operand(state, insn, dst, z3)
    if src.type == _CAPSTONE_IMM:
        amount: Any = z3.BitVecVal(int(src.imm) & 0x1F, value.size())
    else:
        name = _reg_name(insn, src) if src.type == _CAPSTONE_REG else ""
        if name != "cl":
            raise _StepRefusal("unsupported_ir", "shift count is not an immediate or cl")
        amount = z3.Extract(4, 0, _read_operand(state, insn, src, z3))
    _write_operand(state, insn, dst, _shift_expr(value, amount, mnemonic, z3), z3)
    state.producer = None


def _shift_expr(value: Any, amount: Any, mnemonic: str, z3: Any) -> Any:  # noqa: ANN401
    """Compute the shifted expression for a value and count operand."""
    if mnemonic == "shl":
        return value << amount
    if mnemonic == "shr":
        return z3.LShR(value, amount)
    if mnemonic == "sar":
        return value >> amount
    raise _StepRefusal("unsupported_opcode", f"unsupported shift form: {mnemonic}")


def _step_stack(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model push/pop/pushf/popf on the proven depth-slot stack."""
    if mnemonic in {"push", "pushf"}:
        if state.sp_depth is None:
            raise _StepRefusal("stack_ambiguous", "push with unproven stack depth")
        slot = state.sp_depth + 2
        if mnemonic == "pushf":
            state.stack[slot] = None
        else:
            _check_operand_count(insn, 1)
            operand = insn.operands[0]
            if operand.type == _CAPSTONE_REG and _reg_name(insn, operand) in SEGMENT_REGS:
                state.stack[slot] = None
            else:
                state.stack[slot] = _read_operand(state, insn, operand, z3)
        state.sp_depth = slot
        _sync_sp(state, z3)
        return
    value = _pop_slot(state)
    state.sp_depth = state.sp_depth - 2 if state.sp_depth is not None else None
    _sync_sp(state, z3)
    if mnemonic == "popf":
        state.producer = None
        return
    if value is None:
        raise _StepRefusal("stack_ambiguous", "pop reads an unmodeled stack slot")
    _check_operand_count(insn, 1)
    operand = insn.operands[0]
    if operand.type == _CAPSTONE_REG and _reg_name(insn, operand) in SEGMENT_REGS:
        raise _StepRefusal("unsupported_opcode", "pop into a segment register is not modeled")
    _write_operand(state, insn, operand, value, z3)


def _pop_slot(state: _PathState) -> Any | None:  # noqa: ANN401
    """Pop one proven stack slot or refuse when the slot is unproven."""
    if state.sp_depth is None or state.sp_depth not in state.stack:
        raise _StepRefusal("stack_ambiguous", "pop reads an unproven stack slot")
    return state.stack.pop(state.sp_depth)


def _sync_sp(state: _PathState, z3: Any) -> None:  # noqa: ANN401
    """Recompute the sp expression from the proven depth relative to its base."""
    if state.sp_base is None or state.sp_depth is None:
        return
    state.regs["sp"] = state.sp_base - z3.BitVecVal(state.sp_depth, 16)


def _step_leave(state: _PathState, insn: Any, _mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model leave as mov sp, bp; pop bp over the depth model."""
    if state.bp_depth is None:
        raise _StepRefusal("stack_ambiguous", "leave with unproven bp depth")
    state.sp_depth = state.bp_depth
    _sync_sp(state, z3)
    value = _pop_slot(state)
    state.sp_depth = state.sp_depth - 2 if state.sp_depth is not None else None
    _sync_sp(state, z3)
    if value is None:
        raise _StepRefusal("stack_ambiguous", "leave reads an unmodeled stack slot")
    state.regs["bp"] = value
    state.bp_depth = None


def _step_widen(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model cbw and cwd sign extension; flags are unchanged.

    Capstone names both operand sizes ``cwde``/``cdq``; a ``0x66`` prefix in
    16-bit mode is the real 32-bit form and must refuse rather than model.
    """
    if 0x66 in insn.prefix:
        raise _StepRefusal("unsupported_opcode", f"32-bit operand-size form is not modeled: {mnemonic}")
    ax = state.regs["ax"]
    if ax is None:
        raise _StepRefusal("stack_ambiguous", "ax value is unproven")
    if mnemonic in {"cbw", "cwde"}:  # capstone names 16-bit cbw as cwde
        state.regs["ax"] = z3.SignExt(8, z3.Extract(7, 0, ax))
    else:
        state.regs["dx"] = z3.If(z3.Extract(15, 15, ax) == 1, z3.BitVecVal(0xFFFF, 16), z3.BitVecVal(0, 16))


def _step_cf_literal(state: _PathState, insn: Any, mnemonic: str, z3: Any) -> None:  # noqa: ANN401
    """Model clc/stc/cmc as literal carry-flag updates on the producer."""
    _ = insn, z3
    if mnemonic == "clc":
        literal = False
    elif mnemonic == "stc":
        literal = True
    else:
        if state.producer is None or state.producer.cf is None:
            raise _StepRefusal("unsupported_ir", "cmc without a modeled carry producer")
        literal = not state.producer.cf
    if state.producer is None:
        state.producer = _FlagProducer("cf", literal, cf=literal)
    else:
        state.producer = replace(state.producer, cf=literal)


def _edge_predicate(producer: _FlagProducer, branch_kind: str, z3: Any) -> tuple[Any, str] | None:  # noqa: ANN401
    """Map a flag producer and branch kind to (z3 predicate, diagnostic text)."""
    if producer.kind == "cmp":
        left, right = producer.left, producer.right
        if producer.cf is not None and branch_kind.startswith("u"):
            return _cf_test_predicate(left == right, producer.cf, producer.subject, branch_kind, z3)
        ops = {
            "eq": (left == right, "=="),
            "ne": (left != right, "!="),
            "ult": (z3.ULT(left, right), "<u"),
            "uge": (z3.UGE(left, right), ">=u"),
            "ugt": (z3.UGT(left, right), ">u"),
            "ule": (z3.ULE(left, right), "<=u"),
            "slt": (left < right, "<s"),
            "sge": (left >= right, ">=s"),
            "sgt": (left > right, ">s"),
            "sle": (left <= right, "<=s"),
        }
        selected = ops.get(branch_kind)
        if selected is None:
            return None
        expr, symbol = selected
        return expr, f"{producer.left_text} {symbol} {producer.right_text}"
    return _edge_predicate_test_cf(producer, branch_kind, z3)


def _edge_predicate_test_cf(producer: _FlagProducer, branch_kind: str, z3: Any) -> tuple[Any, str] | None:  # noqa: ANN401
    """Derive branch predicates from a tested expression plus a known CF."""
    if producer.kind == "cf":
        return _cf_only_predicate(bool(producer.left), branch_kind, z3)
    if producer.kind != "test":
        return None
    zero = z3.BitVecVal(0, producer.left.size())
    is_zero = producer.left == zero
    if branch_kind == "eq":
        return is_zero, f"{producer.subject} == 0x0000"
    if branch_kind == "ne":
        return producer.left != zero, f"{producer.subject} != 0x0000"
    if producer.cf is None:
        return None
    return _cf_test_predicate(is_zero, producer.cf, producer.subject, branch_kind, z3)


def _cf_only_predicate(cf: bool, branch_kind: str, z3: Any) -> tuple[Any, str] | None:  # noqa: ANN401
    """Resolve cf-literal-only producers (clc/stc/cmc without a ZF producer)."""
    if branch_kind == "ult":
        return z3.BoolVal(cf), "cf == 1"
    if branch_kind == "uge":
        return z3.BoolVal(not cf), "cf == 0"
    return None


def _cf_test_predicate(is_zero: Any, cf: bool, subject: str, branch_kind: str, z3: Any) -> tuple[Any, str] | None:  # noqa: ANN401
    """Resolve CF-reading branch kinds against a tested expression and CF."""
    if branch_kind == "ult":
        return z3.BoolVal(cf), "cf == 1"
    if branch_kind == "uge":
        return z3.BoolVal(not cf), "cf == 0"
    if branch_kind == "ugt":
        return z3.And(z3.BoolVal(not cf), z3.Not(is_zero)), f"{subject} != 0x0000"
    if branch_kind == "ule":
        return z3.Or(z3.BoolVal(cf), is_zero), f"{subject} == 0x0000"
    return None


_DATA_HANDLERS: dict[str, Any] = {
    "mov": _step_mov,
    "xchg": _step_xchg,
    "lea": _step_lea,
    "inc": _step_unary,
    "dec": _step_unary,
    "neg": _step_unary,
    "not": _step_unary,
    "push": _step_stack,
    "pop": _step_stack,
    "pushf": _step_stack,
    "popf": _step_stack,
    "leave": _step_leave,
    "clc": _step_cf_literal,
    "stc": _step_cf_literal,
    "cmc": _step_cf_literal,
}
for _op in BINARY_OPS:
    _DATA_HANDLERS[_op] = _step_binary
for _op in SHIFT_OPS:
    _DATA_HANDLERS[_op] = _step_shift
for _op in WIDEN_OPS:
    _DATA_HANDLERS[_op] = _step_widen


@dataclass
class _SolveOutcome:
    """One solved or refused goal edge."""

    label: str
    status: str
    message: str = ""
    regs: dict[str, int] | None = None
    solver_time_ms: int = 0


def _solve_constraint(
    *,
    constraints: tuple[Any, ...],
    inputs: dict[str, Any],
    label: str,
    timeout_ms: int,
    z3: Any,  # noqa: ANN401
) -> _SolveOutcome:
    """Solve one constraint set; produce typed unreachable/timeout outcomes."""
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(z3.And(*constraints))
    started = time.monotonic()
    status = solver.check()
    elapsed = int((time.monotonic() - started) * 1000)
    if status == z3.unknown:
        return _SolveOutcome(label, "timeout", f"z3 returned unknown: {solver.reason_unknown()}", solver_time_ms=elapsed)
    if status != z3.sat:
        return _SolveOutcome(label, "unreachable", "path constraint is unsatisfiable", solver_time_ms=elapsed)
    model = solver.model()
    regs = {name: int(model.eval(inputs[name], model_completion=True).as_long()) & 0xFFFF for name in sorted(inputs)}
    return _SolveOutcome(label, "sat", regs=regs, solver_time_ms=elapsed)


def _solve_function_goals(
    *,
    goals: list[_PathGoal],
    function: dict[str, Any],
    module: str,
    strategy: str,
    seed: dict[str, str],
    max_vectors_per_function: int,
    solver_timeout_ms: int,
    counters: dict[str, Any],
    vectors: list[dict[str, Any]],
    refusals: list[dict[str, Any]],
    z3: Any,  # noqa: ANN401
) -> None:
    """Solve every goal obligation for one function under the vector cap."""
    inputs = {name: z3.BitVec(f"{name}_in", 16) for name in REG16_ORDER}
    sp_seed = int(str(seed["sp"]), 16)
    emitted = 0
    for goal in goals:
        edges = _goal_edges(goal, strategy, function, refusals, z3)
        for label, constraint, predicate_text, extra in edges:
            if emitted >= max_vectors_per_function:
                refusals.append(
                    _refusal(
                        function,
                        "obligation_omitted",
                        f"goal edge omitted under per-function vector cap: {label}",
                        label=label,
                    )
                )
                continue
            counters["paths_attempted"] += 1
            counters["branches_attempted"] += 1
            outcome = _solve_constraint(
                constraints=(*goal.constraints, constraint, inputs["sp"] == sp_seed),
                inputs=inputs,
                label=label,
                timeout_ms=solver_timeout_ms,
                z3=z3,
            )
            counters["solver_time_ms"] += outcome.solver_time_ms
            if outcome.status != "sat":
                refusals.append(_refusal(function, outcome.status, outcome.message, label=label))
                continue
            counters["paths_solved"] += 1
            vectors.append(
                _goal_vector(
                    module=module,
                    function=function,
                    seed=seed,
                    goal=goal,
                    label=label,
                    predicate_text=predicate_text,
                    regs=outcome.regs or {},
                    strategy=strategy,
                    extra=extra,
                )
            )
            emitted += 1
            counters["vectors_emitted"] += 1


def _goal_edges(
    goal: _PathGoal,
    strategy: str,
    function: dict[str, Any],
    refusals: list[dict[str, Any]],
    z3: Any,  # noqa: ANN401
) -> list[tuple[str, Any, str, dict[str, Any]]]:
    """Enumerate the (label, constraint, text, extra) obligations for one goal."""
    if strategy == STRATEGY_REACHABLE_EDGE:
        actual = _edge_predicate(goal.producer, goal.branch_kind, z3)
        if actual is None:
            refusals.append(
                _refusal(function, "unsupported_ir", f"no predicate for {goal.branch_kind} on {goal.producer.kind}")
            )
            return []
        expr, text = actual
        return [
            ("taken", expr, text, {}),
            ("fallthrough", z3.Not(expr), f"not({text})", {}),
        ]
    relation = goal.branch_kind[1:]
    if goal.producer.kind != "cmp" or goal.producer.cf is not None or relation not in _ORDERED_BRANCH_OPS:
        refusals.append(
            _refusal(
                function,
                "no_signed_divergence",
                f"branch kind {goal.branch_kind} on {goal.producer.kind} producer has no signed/unsigned distinction",
            )
        )
        return []
    unsigned = _edge_predicate(goal.producer, f"u{relation}", z3)
    signed = _edge_predicate(goal.producer, f"s{relation}", z3)
    assert unsigned is not None and signed is not None
    unsigned_expr, unsigned_text = unsigned
    signed_expr, signed_text = signed
    extra = {"unsigned_predicate": unsigned_text, "signed_predicate": signed_text}
    return [
        ("unsigned_only", z3.And(unsigned_expr, z3.Not(signed_expr)), f"{unsigned_text} and not({signed_text})", extra),
        ("signed_only", z3.And(z3.Not(unsigned_expr), signed_expr), f"not({unsigned_text}) and {signed_text}", extra),
    ]


def _goal_vector(
    *,
    module: str,
    function: dict[str, Any],
    seed: dict[str, str],
    goal: _PathGoal,
    label: str,
    predicate_text: str,
    regs: dict[str, int],
    strategy: str,
    extra: dict[str, Any],
) -> dict[str, Any]:
    """Emit one solver-derived vector with solver-vs-replay coverage metadata."""
    entry = function.get("entry", {})
    segment_para = parse_int(entry.get("segment_para", "0x0"), field="function.entry.segment_para")
    to_ip = goal.taken_ip if label == "taken" else goal.fallthrough_ip
    names = function.get("names") or [function.get("id")]
    coverage: dict[str, Any] = {
        "binary": "oracle",
        "kind": "reachable_edge" if strategy == STRATEGY_REACHABLE_EDGE else "signedness",
        "function_id": function.get("id"),
        "function": names[0],
        "from": {"cs": normalize_hex(segment_para, width=4), "ip": normalize_hex(goal.branch_ip, width=4)},
        "to": {"cs": normalize_hex(segment_para, width=4), "ip": normalize_hex(to_ip, width=4)},
        "predicate": predicate_text,
        "label": label,
        "discovery_source": DISCOVERY_SOURCE,
        "verification": "solver_model",
        "replayed": False,
        "prefix_constraints": len(goal.constraints),
    }
    coverage.update(extra)
    emitted_regs = {name: value for name, value in regs.items() if name in INPUT_REGS16}
    return _make_vector(
        module=module,
        function=function,
        seed=seed,
        regs=emitted_regs,
        source_origin="original_side_path_solver",
        assumptions=[
            "bounded entry-to-target path prefix over the modeled instruction subset",
            "unmodeled instructions, ambiguous stack and indirect control are typed refusals",
            "stack effects limited to proven push/pop depth slots",
            "coverage is solver-derived; original replay observation is pending",
            "expected output must be recorded from original x86 execution",
        ],
        constraints=[*goal.texts, f"path_label == {label}"],
        coverage=coverage,
    )
