"""Memory-effect admission at the symbolic terminal intake boundary.

Layer: dosunit symbolic program proof.
Responsibility: own the typed refusal vocabulary for the bounded terminal
comparison and audit every memory effect a lifted native region produces —
stores AND loads — at intake time, before any output term is materialized or
compared. Loads live inside register, temporary and store-value terms whether
or not a compared output reaches them, so the audit walks the complete
lowering state; discarded and dead reads are concrete fault obligations, not
optional evidence. Each ``loadle``/``loadbe`` address and each
``storele``/``storebe`` destination must be proved concrete under the
declared seed and admitted by the lane's declared readable/writable domain —
unproved coordinates and undeclared accesses are typed refusals, matching the
concrete replays' unmapped-access faults. The auditor also records which
proved reads reach the shared initial memory, so the comparison can verify
the concrete boot pair actually satisfies the declared initial-data relation
instead of assuming it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from enum import StrEnum

from tools.dosunit.compare import straightline_ssa as S


class TerminalRefusalKind(StrEnum):
    """Typed bounded-admission failures; each names a distinct missing proof."""

    BOOT_CONTRACT = "boot_contract_refused"
    UNSUPPORTED_ENVIRONMENT = "unsupported_environment_contract"
    LIFT = "native_lift_incomplete"
    DECODE = "native_decode_incomplete"
    INSTRUCTION_SCOPE = "instruction_scope_refused"
    ENVIRONMENT_EFFECT = "environment_effect_refused"
    CONDITIONAL_CONTROL = "conditional_control"
    INDIRECT_CONTROL = "indirect_control"
    CALL_BOUNDARY = "call_boundary"
    RETURN_NOT_TERMINAL = "return_not_terminal"
    LOOP_BOUNDARY = "loop_boundary"
    CONTROL_ESCAPE = "control_escape"
    FAULT_BOUNDARY = "fault_boundary"
    BLOCK_LIMIT = "block_limit"
    UNDECLARED_SERVICE = "undeclared_service"
    SERVICE_ENCODING = "service_encoding_mismatch"
    SERVICE_GUARD_UNPROVED = "service_guard_unproved"
    INTERRUPT_FRAME = "interrupt_frame_refused"
    STACK_ARGUMENT = "exit_argument_undeclared"
    UNPROVED_POINTER = "unproved_pointer"
    FAULT_GUARD_UNPROVED = "fault_guard_unproved"
    UNDECLARED_READ = "undeclared_read"
    UNDECLARED_WRITE = "undeclared_write"
    CODE_WRITE = "code_write_refused"
    UNSUPPORTED_IR = "unsupported_ir"
    STALE_EVIDENCE = "stale_native_bytes_or_identity"


class TerminalRefusal(Exception):
    """One typed admission failure; the trace dies with this reason."""

    def __init__(self, kind: TerminalRefusalKind, detail: str) -> None:
        """Bind the refusal to its kind and evidence detail."""
        super().__init__(f"{kind.value}:{detail}")
        self.kind = kind
        self.detail = detail


_CONST_BINOPS: dict[str, Callable[[int, int, int], int]] = {
    "add": lambda a, b, w: (a + b) & ((1 << w) - 1),
    "sub": lambda a, b, w: (a - b) & ((1 << w) - 1),
    "mul": lambda a, b, w: (a * b) & ((1 << w) - 1),
    "and": lambda a, b, w: a & b & ((1 << w) - 1),
    "or": lambda a, b, w: (a | b) & ((1 << w) - 1),
    "xor": lambda a, b, w: (a ^ b) & ((1 << w) - 1),
    "shl": lambda a, b, w: (a << b) & ((1 << w) - 1),
    "lshr": lambda a, b, w: (a >> b) & ((1 << w) - 1),
    "ashr": lambda a, b, w: (_const_sign_extend(a, w) >> b) & ((1 << w) - 1),
}

_UNSIGNED_COMPARISONS: dict[str, Callable[[int, int], bool]] = {
    "eq": lambda a, b: a == b,
    "ne": lambda a, b: a != b,
    "ult": lambda a, b: a < b,
    "ule": lambda a, b: a <= b,
    "ugt": lambda a, b: a > b,
    "uge": lambda a, b: a >= b,
}

_SIGNED_COMPARISONS: dict[str, Callable[[int, int], bool]] = {
    "slt": lambda a, b: a < b,
    "sle": lambda a, b: a <= b,
    "sgt": lambda a, b: a > b,
    "sge": lambda a, b: a >= b,
}

_COMPARISON_OPS: frozenset[str] = frozenset(
    (*_UNSIGNED_COMPARISONS, *_SIGNED_COMPARISONS)
)


def _const_sign_extend(value: int, bits: int) -> int:
    """Reinterpret a masked ``bits``-wide constant as signed."""
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _const_trunc_div(dividend: int, divisor: int) -> int:
    """Signed division truncated toward zero, matching ``sdiv`` semantics."""
    quotient = abs(dividend) // abs(divisor)
    return -quotient if (dividend < 0) != (divisor < 0) else quotient


def _const_division(expr: S.SsaExpr, width_mask: int) -> int | None:
    """Evaluate one defined division or remainder term.

    Undefined division is never totalized: a zero or unproved divisor makes
    the term unprovable and every caller treats that as a typed refusal or
    an already unreachable path.
    """
    left, right = (const_eval(arg) for arg in expr.args[:2])
    if left is None or right is None:
        return None
    if expr.op in {"udiv", "urem"}:
        if right == 0:
            return None
        quotient = left // right if expr.op == "udiv" else left % right
        return quotient & width_mask
    left_signed = _const_sign_extend(left, int(expr.args[0].width))
    right_signed = _const_sign_extend(right, int(expr.args[1].width))
    if right_signed == 0:
        return None
    quotient = _const_trunc_div(left_signed, right_signed)
    remainder = left_signed - quotient * right_signed
    return (quotient if expr.op == "sdiv" else remainder) & width_mask


def _const_comparison(expr: S.SsaExpr) -> int | None:
    """Evaluate one unsigned or signed comparison term to a truth bit."""
    left, right = (const_eval(arg) for arg in expr.args[:2])
    if left is None or right is None:
        return None
    if expr.op in _SIGNED_COMPARISONS:
        left = _const_sign_extend(left, int(expr.args[0].width))
        right = _const_sign_extend(right, int(expr.args[1].width))
        return int(_SIGNED_COMPARISONS[expr.op](left, right))
    return int(_UNSIGNED_COMPARISONS[expr.op](left, right))


def _const_unary(expr: S.SsaExpr, width_mask: int) -> int | None:
    """Evaluate one coercion or bitwise-not term over a proved child."""
    inner = const_eval(expr.args[0])
    if inner is None:
        return None
    if expr.op == "sext":
        return _const_sign_extend(inner, int(expr.args[0].width)) & width_mask
    if expr.op == "not":
        return (~inner) & width_mask
    return inner & width_mask


def _const_wide_product(expr: S.SsaExpr, mask: int) -> int | None:
    """Evaluate a widening product with the operand widths used by the SSA solver."""
    lhs, rhs = expr.args
    left, right = const_eval(lhs), const_eval(rhs)
    if left is None or right is None:
        return None
    if expr.op == "smull":
        left = _const_sign_extend(left, lhs.width)
        right = _const_sign_extend(right, rhs.width)
    return (left * right) & mask


def _const_binary(expr: S.SsaExpr, mask: int) -> int | None:
    """Fold the supported binary SSA operations on proved constants."""
    if expr.op in _CONST_BINOPS:
        left, right = (const_eval(arg) for arg in expr.args[:2])
        if left is None or right is None:
            return None
        return _CONST_BINOPS[expr.op](left, right, int(expr.width))
    if expr.op in {"udiv", "urem", "sdiv", "srem"}:
        return _const_division(expr, mask)
    if expr.op in {"umull", "smull"}:
        return _const_wide_product(expr, mask)
    if expr.op in _COMPARISON_OPS:
        return _const_comparison(expr)
    return None


def const_eval(expr: S.SsaExpr) -> int | None:
    """Evaluate a term built only of constants; symbolic stays unproved.

    Under the declared concrete register seed, frame addresses, selectors,
    fault guards and stack-argument coordinates are proved by this evaluator
    or refused as unproved — never guessed. Memory-derived terms return
    ``None``. Division operators are defined only for a proved nonzero
    divisor: a zero divisor is not totalized into a bogus value — the term is
    unprovable and every caller treats it as a typed refusal or an already
    unreachable path.
    """
    width_mask = (1 << int(expr.width)) - 1
    if expr.op == "const":
        return int(expr.value or 0) & width_mask
    if expr.op == "ite":
        guard = const_eval(expr.args[0])
        if guard is None:
            return None
        value = const_eval(expr.args[1] if guard else expr.args[2])
        return None if value is None else value & width_mask
    if expr.op in {"zext", "trunc", "sext", "not"}:
        return _const_unary(expr, width_mask)
    if expr.op == "concat":
        left, right = (const_eval(arg) for arg in expr.args[:2])
        return None if left is None or right is None else (left << expr.args[1].width) | right
    return _const_binary(expr, width_mask)


def overlay_bytes(
    layers: Iterable[Iterable[tuple[int, bytes]]], address: int, size: int
) -> bytes | None:
    """Compose the concrete initial bytes at ``[address, address+size)``.

    ``layers`` are chunk tables in priority order — the first layer covering
    a byte wins, mirroring the concrete replay's write order (later loader
    writes overlay earlier ones, so callers pass the last-written layer
    first). ``None`` means at least one byte has no declared initializer and
    is genuinely unconstrained in the boot contract.
    """
    if size <= 0:
        return b""
    out = bytearray(size)
    covered = [False] * size
    for chunks in layers:
        for start, data in chunks:
            lo = max(address, start)
            hi = min(address + size, start + len(data))
            for offset in range(lo, hi):
                index = offset - address
                if not covered[index]:
                    out[index] = data[offset - start]
                    covered[index] = True
    return bytes(out) if all(covered) else None


@dataclass(frozen=True, slots=True)
class MemoryWriteSite:
    """One proved native store destination and its width in bytes."""

    address: int
    size: int


def check_memory_writes(
    mem_version: S.SsaExpr, admit: Callable[[int, int], None], *,
    evaluate: Callable[[S.SsaExpr], int | None] = const_eval,
) -> tuple[MemoryWriteSite, ...]:
    """Audit every symbolic store on the final memory version.

    Each ``storele``/``storebe`` node's address must be proved concrete under
    the declared seed and admitted by ``admit`` — symbolic destinations,
    undeclared memory and code-range writes are typed refusals, matching the
    concrete replays' write gates. Return unique spans in address order.
    """
    spans: set[tuple[int, int]] = set()
    expr = mem_version
    while expr.op in {"storele", "storebe"}:
        address = evaluate(expr.args[1])
        size = expr.args[2].width // 8
        if address is None:
            raise TerminalRefusal(
                TerminalRefusalKind.UNPROVED_POINTER,
                "memory store destination is not proved concrete",
            )
        admit(address, size)
        spans.add((address, size))
        expr = expr.args[0]
    if expr.op != "mem_input":
        raise TerminalRefusal(
            TerminalRefusalKind.UNSUPPORTED_IR, "memory chain does not end at the shared input"
        )
    return tuple(MemoryWriteSite(address, size) for address, size in sorted(spans))


@dataclass(frozen=True, slots=True)
class InitialReadSite:
    """One proved read of shared initial memory.

    ``initialized`` is this lane's concrete initial bytes at the site —
    ``None`` when the boot contract leaves the range unconstrained. The
    comparison requires the other lane's concrete bytes to agree exactly;
    anything else falsifies the shared-initial-memory premise.
    """

    address: int
    size: int
    initialized: bytes | None


_STORE_ADDRESS_MODULUS = 1 << 32
"""Modulus of the SSA store-address domain.

``_z3_store`` resizes every store address to 32 bits and indexes bytes
with 32-bit ``BitVecVal`` offsets, so a store's byte positions are
``(base + index) mod _STORE_ADDRESS_MODULUS`` — not unbounded integer
arithmetic.
"""


def concrete_memory_bytes(
    mem_version: S.SsaExpr,
    address: int,
    size: int,
    initial_bytes: Callable[[int, int], bytes | None],
    *,
    evaluate: Callable[[S.SsaExpr], int | None] = const_eval,
) -> bytes | None:
    """Read a bounded, exact byte sequence from the current SSA memory.

    Newer stores take precedence byte by byte. A symbolic store that could
    touch an unresolved byte with unknown coverage or data leaves it
    unproved. Unwritten bytes must come from declared initial memory.
    """
    if not 0 < size <= 8 or not 0 <= address <= _STORE_ADDRESS_MODULUS - size:
        return None
    data = bytearray(size)
    covered = [False] * size
    expr = mem_version
    while expr.op in {"storele", "storebe"}:
        width_bytes = _store_data_bytes(expr)
        if width_bytes is None:
            return None
        if not all(covered):
            span = _concrete_span(expr, width_bytes, evaluate)
            if span is None:
                return None
            base, end = span
            if _store_reaches_unresolved(base, end, address, covered):
                value = evaluate(expr.args[2])
                if value is None:
                    return None
                _apply_store_bytes(expr, base, value, address, data, covered)
        expr = expr.args[0]
    if expr.op != "mem_input":
        return None
    return _resolve_uncovered(data, covered, address, initial_bytes)


def _store_data_bytes(expr: S.SsaExpr) -> int | None:
    """Return the store's byte width, or ``None`` when the term is malformed.

    ``_z3_store`` rejects non-byte-addressable data widths with
    ``DosUnitError``; a ``width % 8 != 0`` or zero-width store term
    cannot be produced by the admitted semantics, so the chain is
    malformed and the live bytes are unproved.
    """
    width = int(expr.args[2].width)
    if width <= 0 or width % 8 != 0:
        return None
    return width // 8


def _concrete_span(
    expr: S.SsaExpr, width_bytes: int, evaluate: Callable[[S.SsaExpr], int | None],
) -> tuple[int, int] | None:
    """Return ``(base, end)`` for a store's proved range, or ``None`` to refuse.

    The SSA store semantics truncate the address term to 32 bits
    (``_resize_z3`` unsigned), and every stored byte is addressed modulo
    ``_STORE_ADDRESS_MODULUS``; this helper applies the same truncation,
    then refuses — rather than splits — a range that would cross the
    modulus boundary, since the wrapped tail may hit queried bytes the
    plain half-open interval would miss. ``None`` also marks a symbolic
    (unproved) base.
    """
    base = evaluate(expr.args[1])
    if base is None:
        return None
    base %= _STORE_ADDRESS_MODULUS
    end = base + width_bytes
    if end > _STORE_ADDRESS_MODULUS:
        return None
    return base, end


def _store_reaches_unresolved(
    base: int, end: int, address: int, covered: list[bool]
) -> bool:
    """Return whether one non-wrapping store still touches an unresolved byte.

    The caller guarantees ``[base, end)`` does not wrap the 32-bit
    modulus boundary, so a plain half-open interval is exact. ``True``
    means at least one byte inside ``[address, address + len(covered))``
    is written by this store and not already covered by a newer store,
    so the store's data term must be proved concrete.
    """
    lo = max(base, address)
    hi = min(end, address + len(covered))
    return any(not covered[at - address] for at in range(lo, hi))


def _apply_store_bytes(
    expr: S.SsaExpr,
    base: int,
    value: int,
    address: int,
    data: bytearray,
    covered: list[bool],
) -> None:
    """Copy one proved store's still-unresolved bytes into ``data``.

    Newest stores win: only bytes inside the queried range that no newer
    store covered are written, in the store's declared endness.
    """
    width_bytes = expr.args[2].width // 8
    for index in range(width_bytes):
        offset = index if expr.op == "storele" else width_bytes - 1 - index
        at = base + offset
        if address <= at < address + len(covered) and not covered[at - address]:
            data[at - address] = (value >> (index * 8)) & 0xFF
            covered[at - address] = True


def _resolve_uncovered(
    data: bytearray,
    covered: list[bool],
    address: int,
    initial_bytes: Callable[[int, int], bytes | None],
) -> bytes | None:
    """Fill still-uncovered bytes from the declared initial state.

    ``None`` means at least one uncovered byte has no declared initializer,
    so the live vector bytes are unproved.
    """
    for index in range(len(covered)):
        if covered[index]:
            continue
        initial = initial_bytes(address + index, 1)
        if initial is None:
            return None
        data[index] = initial[0]
    return bytes(data)


class MemoryReadAuditor:
    """Audit every memory read a lowered region produces at effect intake.

    The shared input memory is symbolic, so a load always produces a term —
    the concrete program still faults when the address is unmapped. Walking
    the full lowering state after each block (temps, register versions, the
    memory chain and the lowered successor) catches live, intermediate and
    discarded reads identically: unproved addresses refuse as
    ``UNPROVED_POINTER``, unadmitted ranges refuse through the lane's
    ``admit`` callback, and proved reads reaching the initial memory are
    recorded as :class:`InitialReadSite` evidence for the cross-boot
    initial-data check.
    """

    def __init__(
        self,
        *,
        admit: Callable[[int, int], None],
        initial_bytes: Callable[[int, int], bytes | None],
    ) -> None:
        """Bind the lane's readable-domain admission and byte resolver."""
        self._admit = admit
        self._initial_bytes = initial_bytes
        # Keep each referent alive: integer IDs alone can be reused after a
        # block discards its temporary expressions, hiding a later read.
        self._seen: dict[int, S.SsaExpr] = {}
        self._sites: dict[tuple[int, int], bytes | None] = {}
        self._loads: dict[int, tuple[int, int]] = {}
        self._load_values: dict[int, int | None] = {}
        self._constants: dict[int, int] = {}

    def audit_state(self, state: S._IrsbLowerState, *extra: S.SsaExpr | None) -> None:
        """Audit every term the just-lowered block introduced into the state."""
        terms: tuple[S.SsaExpr | None, ...] = (
            *state.temp_defs.values(),
            *state.reg_versions.values(),
            state.mem_version,
            state.ip_expr,
            *extra,
        )
        for term in terms:
            if term is not None:
                self.audit_term(term)

    def audit_term(self, expr: S.SsaExpr) -> None:
        """Audit every load reachable from one lowered term, once each."""
        if id(expr) in self._seen:
            return
        self._seen[id(expr)] = expr
        for arg in expr.args:
            self.audit_term(arg)
        if expr.op in {"loadle", "loadbe"}:
            self._admit_load(expr)

    def _admit_load(self, expr: S.SsaExpr) -> None:
        """Require a proved concrete address inside the declared read domain."""
        address = self.constant(expr.args[1])
        if address is None:
            raise TerminalRefusal(
                TerminalRefusalKind.UNPROVED_POINTER,
                "memory load address is not proved concrete",
            )
        size = expr.width // 8
        self._admit(address, size)
        for start, length in self._initial_ranges(expr.args[0], address, size):
            self._sites.setdefault((start, length), self._initial_bytes(start, length))
        self._loads[id(expr)] = (address, size)

    def constant(self, expr: S.SsaExpr) -> int | None:
        """Evaluate an expression using only exact, previously audited loads."""
        if expr.op == "const":
            return const_eval(expr)
        values: dict[int, int | None] = {}
        pending = [(expr, False)]
        while pending:
            node, children_ready = pending.pop()
            key = id(node)
            if key in values:
                continue
            cached = self._constants.get(key)
            if cached is not None:
                values[key] = cached
                continue
            if children_ready or node.op in {"loadle", "loadbe", "storele", "storebe"} or not node.args:
                values[key] = self._remember_constant(node, values)
                continue
            pending.append((node, True))
            pending.extend((arg, False) for arg in reversed(node.args) if id(arg) not in values)
        return values[id(expr)]

    def _remember_constant(self, expr: S.SsaExpr, values: dict[int, int | None]) -> int | None:
        """Retain proofs for audited nodes kept alive for the entire trace."""
        value = self._fold_audited_node(expr, values)
        if value is not None and id(expr) in self._seen:
            self._constants[id(expr)] = value
        return value

    def _fold_audited_node(self, expr: S.SsaExpr, values: dict[int, int | None]) -> int | None:
        """Fold one SSA node while keeping evidence terms and memory versions intact."""
        if expr.op in {"loadle", "loadbe"}:
            location = self._loads.get(id(expr))
            return self._load_value(expr, location) if location is not None else None
        if expr.op in {"storele", "storebe"}:
            return None
        if not expr.args:
            return const_eval(expr)
        return const_eval(replace(expr, args=tuple(
            S.SsaExpr("input", arg.width, name="unproved") if (value := values[id(arg)]) is None
            else S.SsaExpr("const", arg.width, value=value)
            for arg in expr.args
        )))

    def _load_value(self, expr: S.SsaExpr, location: tuple[int, int]) -> int | None:
        """Derive one audited load from its immutable SSA memory version."""
        key = id(expr)
        if key not in self._load_values:
            self._load_values[key] = None
            address, size = location
            data = concrete_memory_bytes(
                expr.args[0], address, size, self._initial_bytes, evaluate=self.constant,
            )
            if data is not None:
                self._load_values[key] = int.from_bytes(data, "little" if expr.op == "loadle" else "big")
        return self._load_values[key]

    def _initial_ranges(
        self, mem_version: S.SsaExpr, address: int, size: int
    ) -> tuple[tuple[int, int], ...]:
        """Retain precisely the read lanes not overwritten by earlier stores.

        One overlapping store does not initialize a whole wider load. Walk
        the store chain and subtract its byte coverage, keeping every remaining
        lane bound to the boot pair's initial-data relation.
        """
        uncovered = [(address, address + size)]
        expr = mem_version
        while expr.op in {"storele", "storebe"}:
            store_address = self.constant(expr.args[1])
            if store_address is None:
                raise TerminalRefusal(
                    TerminalRefusalKind.UNPROVED_POINTER,
                    "cannot establish read initialization through a symbolic store",
                )
            store_size = expr.args[2].width // 8
            uncovered = _subtract_store_coverage(uncovered, store_address, store_size)
            if not uncovered:
                return ()
            expr = expr.args[0]
        if expr.op != "mem_input":
            raise TerminalRefusal(
                TerminalRefusalKind.UNSUPPORTED_IR,
                "read memory chain does not end at the shared input",
            )
        return tuple((start, end - start) for start, end in uncovered)

    def initial_sites(self) -> tuple[InitialReadSite, ...]:
        """Return the deduplicated proved initial-memory reads, sorted."""
        return tuple(
            InitialReadSite(address, size, initialized)
            for (address, size), initialized in sorted(self._sites.items())
        )


def _subtract_store_coverage(
    ranges: list[tuple[int, int]], address: int, size: int
) -> list[tuple[int, int]]:
    """Subtract one concrete store from disjoint half-open read intervals."""
    remaining: list[tuple[int, int]] = []
    store_end = address + size
    for start, end in ranges:
        if end <= address or store_end <= start:
            remaining.append((start, end))
            continue
        if start < address:
            remaining.append((start, address))
        if store_end < end:
            remaining.append((store_end, end))
    return remaining
