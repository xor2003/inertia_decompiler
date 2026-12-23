"""Paths through a typed region with branches: enumeration, pairing and coverage.

Layer: Tooling/development harness.
Responsibility: enumerate the paths the basic blocks of one typed region form
from its entry, encode each path with the validation owner under the branch
edges it took, and compare two path sets. Three questions are asked separately:
do both sides reach every exit under the same entry states, does the source
cover its whole entry domain, and do paired paths that visit the same blocks
through the same edges leave the same registers, events and exits. A path set
is bounded: a block may be visited at most ``visits`` times, so a loop is
checked up to that bound and its back edge is an exit that names the bound. A
different path structure is reported, never paired by guesswork.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import z3

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_encoding import (
    SymbolicEncodingRefusal8616,
    SymbolicEncodingRefusalKind8616,
    SymbolicStorage8616,
)
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
    SymbolicObservation8616,
    check_obligation_8616,
)
from inertia.validation.symbolic_region import (
    SymbolicExitKind8616,
    SymbolicRegionEncoder8616,
    SymbolicRegionResult8616,
    region_readers_8616,
)

from .entry_contract import InputKind8616, MemoryInput8616, RegisterInput8616, decode_input_8616
from .fixtures import EncodedViews8616, LiftedBlock8616, RegionSetup8616, regions_align_8616
from .reports import ObligationReport8616
from .solver import RetainingSolverSession8616, missing_premise_8616

__all__ = [
    "EncodedPath8616",
    "PathSet8616",
    "PathSetViews8616",
    "compare_path_sets_8616",
    "encode_paths_8616",
    "exit_key_8616",
]

_BRANCH_8616: str = "branch"
_JUMP_8616: str = "jump"
_RETURN_8616: str = "return"
_COVERAGE_BITS_8616: int = 1
_DEFAULT_PATH_LIMIT_8616: int = 128
_COMPLETE_8616: str = "coverage:complete"


@dataclass(frozen=True, )
class EncodedPath8616:
    """One path through a region: the blocks it visits, the edges it took, its encoder and its exit."""

    blocks: tuple[int, ...]
    edges: tuple[bool, ...]
    encoder: SymbolicRegionEncoder8616
    result: SymbolicRegionResult8616
    exit_kind: str
    exit_target: int | None

    @property
    def guard(self) -> z3.BoolRef | None:
        """Return the conjunction of the branch edges the path took."""
        return self.encoder.guard

    def shape(self) -> tuple[tuple[int, ...], tuple[bool, ...]]:
        """Return the identity two paths must share before their states are paired."""
        return self.blocks, self.edges


@dataclass(frozen=True, )
class PathSet8616:
    """Every path of one region up to its bound, with the first refusal and whether the enumeration was cut."""

    entry: int
    paths: tuple[EncodedPath8616, ...]
    refusal: SymbolicEncodingRefusal8616 | None
    truncated: bool
    visits: int

    def returning(self) -> tuple[EncodedPath8616, ...]:
        """Return the paths that leave through a return: their boundary state is an executed final state."""
        return tuple(path for path in self.paths if path.exit_kind == _RETURN_8616)

    def inside(self) -> z3.BoolRef | None:
        """Return the condition under which the entry takes one of the returning paths, or ``None`` when none returns."""
        guards = [path.guard for path in self.returning() if path.guard is not None]
        return z3.Or(*guards) if guards else None


def exit_key_8616(path: EncodedPath8616) -> tuple[str, int | None]:
    """Return the exit a path leaves through: its kind and, for a jump, the target address."""
    return path.exit_kind, path.exit_target


def _exit_name_8616(key: tuple[str, int | None]) -> str:
    """Return the observation name of one exit."""
    return f"coverage:{key[0]}:{'none' if key[1] is None else f'{key[1]:#x}'}"


def _path_name_8616(path: EncodedPath8616) -> str:
    """Return the obligation name of one path: its blocks and the edge it took out of each."""
    steps = []
    for index, address in enumerate(path.blocks):
        suffix = "" if index >= len(path.edges) else "/taken" if path.edges[index] else "/skipped"
        steps.append(f"{address:#x}{suffix}")
    return "path:" + ">".join(steps)


def encode_paths_8616(
    blocks: Mapping[int, LiftedBlock8616], views: EncodedViews8616, *, visits: int = 1, limit: int = _DEFAULT_PATH_LIMIT_8616,
) -> PathSet8616:
    """Enumerate and encode every path from the entry block, visiting each block at most ``visits`` times.

    The entry is the first block address of the region setup. Each path is
    encoded by a fresh encoder over the shared entry state, so every free
    input has the same term on every path. Control that leaves the region, by
    a jump, a return or an address outside the region, is the exit of the path.
    """
    if visits < 1 or limit < 1:
        raise ValueError("a path set needs a positive visit bound and a positive path limit")
    if not views.setup.entries:
        raise ValueError("a path set needs the block addresses of its region in the setup")
    entry = views.setup.entries[0]
    # A temporary any block of the region reads stays live at every block end.
    live = region_readers_8616(instruction for block in blocks.values() for instruction in block.instructions)
    work: list[tuple[tuple[int, ...], tuple[bool, ...], int]] = [((), (), entry)]
    paths: list[EncodedPath8616] = []
    refusal: SymbolicEncodingRefusal8616 | None = None
    truncated = False
    while work:
        visited, edges, pending = work.pop()
        encoder = views.new_encoder()
        replayed = _replay_8616(blocks, visited, edges, encoder, live)
        if replayed is not None:
            refusal = refusal or replayed
            continue
        extension = _extend_8616(blocks, visited, edges, pending, encoder, visits, live)
        if not isinstance(extension, _Extension8616):
            refusal = refusal or extension
            continue
        successors, completed = extension.successors, extension.completed
        work.extend(successors)
        if completed is None:
            continue
        paths.append(completed)
        if len(paths) >= limit:
            truncated = True
            break
    return PathSet8616(entry, tuple(paths), refusal, truncated, visits)


def _skipped_successor_8616(block: LiftedBlock8616, target: int) -> int:
    """Return where control continues when the typed condition does not hold.

    A block that ends in a conditional exit names two successors: the target
    of the typed condition and the other edge of the machine branch, which is
    not its fallthrough address. A block that leaves no other successor
    continues at its fallthrough address.
    """
    others = [address for address in block.successors if address != target]
    return others[0] if others else (target if block.successors else block.fallthrough)


@dataclass(frozen=True, )
class _Extension8616:
    """The result of following one path from its pending address until it branches or leaves."""

    successors: tuple[tuple[tuple[int, ...], tuple[bool, ...], int], ...]
    completed: EncodedPath8616 | None


def _extend_8616(
    blocks: Mapping[int, LiftedBlock8616], visited: tuple[int, ...], edges: tuple[bool, ...], pending: int, encoder: SymbolicRegionEncoder8616, visits: int,
    live: frozenset[int],
) -> _Extension8616 | SymbolicEncodingRefusal8616:
    """Follow one path until it stops at a conditional exit or leaves the region.

    Control leaves the region through a return, through a jump, or through an
    address the region does not hold or may not visit again: that last case is
    the back edge of a loop at its bound. The typed condition of a conditional
    exit holds on the edge to its target and fails on the other successor.
    ``live`` names every temporary a later block may read.
    """
    exit_kind, exit_target = _JUMP_8616, pending
    result = SymbolicRegionResult8616(0, None)
    successors: list[tuple[tuple[int, ...], tuple[bool, ...], int]] = []
    while True:
        address = exit_target if exit_target is not None else pending
        if address not in blocks or visited.count(address) >= visits:
            break
        result = encoder.encode(blocks[address].instructions, live_out=live)
        if result.refusal is not None:
            return result.refusal
        visited = (*visited, address)
        branch = encoder.branch
        if branch is not None:
            successors.append((visited, (*edges, True), branch.target))
            successors.append((visited, (*edges, False), _skipped_successor_8616(blocks[address], branch.target)))
            return _Extension8616(tuple(reversed(successors)), None)
        if encoder.exit.kind is SymbolicExitKind8616.RETURN:
            exit_kind, exit_target = _RETURN_8616, None
            break
        if encoder.exit.kind is SymbolicExitKind8616.JUMP:
            break
        # A jump that stayed inside the region continues at its target; any
        # other block continues at its fallthrough address.
        jumped = encoder.take_jump()
        exit_target = blocks[address].fallthrough if jumped is None else jumped
    return _Extension8616((), EncodedPath8616(visited, edges, encoder, result, exit_kind, exit_target))


def _replay_8616(
    blocks: Mapping[int, LiftedBlock8616], visited: tuple[int, ...], edges: tuple[bool, ...], encoder: SymbolicRegionEncoder8616,
    live: frozenset[int],
) -> SymbolicEncodingRefusal8616 | None:
    """Drive one fresh encoder through the blocks and edges of a path prefix; return its first refusal."""
    for position, edge in enumerate(edges):
        result = encoder.encode(blocks[visited[position]].instructions, live_out=live)
        if result.refusal is not None:
            return result.refusal
        encoder.take_branch(edge)
    return None


def _after_block_8616(
    blocks: Mapping[int, LiftedBlock8616], address: int, encoder: SymbolicRegionEncoder8616, edge: bool | None,
) -> tuple[str, int | None]:
    """Return how one encoded block of a named path hands control on, and where control goes next.

    ``edge`` is the edge the path takes out of the conditional exit the block
    stopped at, or ``None`` when the block ends another way.
    """
    branch = encoder.branch
    if branch is not None:
        if edge is None:
            raise ValueError("a block that stops at a conditional exit needs the edge the path takes")
        encoder.take_branch(edge)
        return _JUMP_8616, branch.target if edge else _skipped_successor_8616(blocks[address], branch.target)
    if encoder.exit.kind is SymbolicExitKind8616.RETURN:
        return _RETURN_8616, None
    if encoder.exit.kind is SymbolicExitKind8616.JUMP:
        return _JUMP_8616, encoder.exit.target
    # An inner jump continues at its target; any other block continues at its fallthrough address.
    jumped = encoder.take_jump()
    return _JUMP_8616, blocks[address].fallthrough if jumped is None else jumped


def encode_named_path_8616(
    blocks: Mapping[int, LiftedBlock8616], views: EncodedViews8616, visited: Sequence[int], edges: Sequence[bool],
) -> EncodedPath8616 | SymbolicEncodingRefusal8616:
    """Encode one named path of a region: the blocks it visits and the edge it takes out of each conditional exit.

    ``visited`` names the blocks in path order; ``edges`` names, in the same
    order, the edge out of every visited block that ends in a conditional
    exit. Every other block continues where control goes: at the target of
    an inner jump, or at the fallthrough address. The result is the state of
    this one path under the shared entry state: it claims nothing about the
    paths that were not named.

    Each block is encoded with the temporaries its own later instructions
    read. A lifted block numbers its temporaries from zero, so the readers
    of other blocks name other temporaries: taking them as live at the block
    end would keep a block's dead definitions alive under another block's
    numbers and refuse the path on one of them.
    """
    conditional = sum(str(blocks[address].instructions[-1].op) == "CJMP" for address in visited if address in blocks)
    if len(edges) != conditional:
        raise ValueError(f"the named path takes {len(edges)} edges for {conditional} conditional exits")
    encoder = views.new_encoder()
    taken = iter(edges)
    result = SymbolicRegionResult8616(0, None)
    for position, address in enumerate(visited):
        if address not in blocks:
            raise ValueError(f"the named path visits {address:#x}, which the region does not hold")
        result = encoder.encode(blocks[address].instructions)
        if result.refusal is not None:
            return result.refusal
        branch = encoder.branch
        if branch is not None and position + 1 == len(visited):
            return EncodedPath8616(tuple(visited), tuple(edges), encoder, result, _BRANCH_8616, branch.target)
        exit_kind, exit_target = _after_block_8616(blocks, address, encoder, None if branch is None else next(taken))
        if position + 1 == len(visited):
            break
        if encoder.exit.kind is not SymbolicExitKind8616.NONE:
            raise ValueError(f"the named path names {visited[position + 1]:#x} after it left through a {exit_kind}")
        if visited[position + 1] != exit_target:
            raise ValueError(f"the named path continues at {visited[position + 1]:#x} where control goes to {exit_target:#x}")
    return EncodedPath8616(tuple(visited), tuple(edges), encoder, result, exit_kind, exit_target)


def _reach_8616(paths: Sequence[EncodedPath8616], key: tuple[str, int | None] | None) -> z3.BoolRef:
    """Return the disjunction of the guards of the paths that leave through one exit, or through any exit."""
    guards = [z3.BoolVal(True) if path.guard is None else path.guard for path in paths if key is None or exit_key_8616(path) == key]
    return z3.simplify(z3.Or(*guards)) if guards else z3.BoolVal(False)


def _reach_block_8616(paths: Sequence[EncodedPath8616], address: int) -> z3.BoolRef:
    """Return the disjunction of the guards of the paths that visit one block."""
    guards = [z3.BoolVal(True) if path.guard is None else path.guard for path in paths if address in path.blocks]
    return z3.simplify(z3.Or(*guards)) if guards else z3.BoolVal(False)


def _coverage_observation_8616(reach: z3.BoolRef) -> SymbolicObservation8616:
    """Return one one-bit observation stating whether an exit is reached."""
    return SymbolicObservation8616(
        "coverage", z3.If(reach, z3.BitVecVal(1, _COVERAGE_BITS_8616), z3.BitVecVal(0, _COVERAGE_BITS_8616)), z3.BoolVal(True),
        known=z3.BitVecVal(1, _COVERAGE_BITS_8616),
    )


def _path_instructions_8616(blocks: Mapping[int, LiftedBlock8616], path: EncodedPath8616) -> tuple[IRInstr, ...]:
    """Return the typed instructions of one path in path order."""
    return tuple(item for address in path.blocks for item in blocks[address].instructions)


def _unpaired_8616(blocks: Mapping[int, LiftedBlock8616], path: EncodedPath8616, side: str) -> ObligationReport8616:
    """Return the unsupported obligation of one path without a counterpart of the same shape."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    refusal = SymbolicEncodingRefusal8616(
        SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "paths",
        f"the {side} path {_path_name_8616(path)} has no counterpart of the same shape",
    )
    instructions = _path_instructions_8616(blocks, path)
    return ObligationReport8616(
        _path_name_8616(path), None,
        ObligationResult8616(ObligationStatus8616.UNSUPPORTED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, refusal=refusal),
        instructions if side == "source" else (), instructions if side == "candidate" else (), (), (), None, (),
    )


def _pair_paths_8616(source: PathSet8616, candidate: PathSet8616) -> list[tuple[EncodedPath8616 | None, EncodedPath8616 | None]]:
    """Pair the paths of two sets by the blocks they visit and the edges they take."""
    by_shape: dict[tuple[tuple[int, ...], tuple[bool, ...]], list[EncodedPath8616]] = {}
    for path in candidate.paths:
        by_shape.setdefault(path.shape(), []).append(path)
    pairs: list[tuple[EncodedPath8616 | None, EncodedPath8616 | None]] = []
    for path in source.paths:
        matches = by_shape.get(path.shape(), [])
        pairs.append((path, matches.pop(0) if matches else None))
    paired = {id(candidate_path) for _source, candidate_path in pairs if candidate_path is not None}
    pairs.extend((None, path) for path in candidate.paths if id(path) not in paired)
    return pairs


def _union_inputs_8616(path_sets: Sequence[PathSet8616], setup: RegionSetup8616, entry: tuple[SymbolicStorage8616, ...]) -> list[tuple[str, z3.BitVecRef]]:
    """Return one name and one term for every free input any path of any set reads."""
    inputs: list[tuple[str, z3.BitVecRef]] = []
    seen: set[int] = set()
    for path_set in path_sets:
        for path in path_set.paths:
            views = EncodedViews8616.from_encoders(path.encoder, path.encoder, path.result, path.result, setup, entry)
            for name, term in views.inputs():
                if term.get_id() not in seen:
                    seen.add(term.get_id())
                    inputs.append((name, term))
    return inputs


def compare_path_sets_8616(
    source: PathSet8616, candidate: PathSet8616, blocks: Mapping[int, LiftedBlock8616], candidate_blocks: Mapping[int, LiftedBlock8616],
    setup: RegionSetup8616, entry: tuple[SymbolicStorage8616, ...], session: RetainingSolverSession8616,
    premises: Sequence[tuple[str, z3.BoolRef]] = (), pinned: Mapping[str, int] | None = None, premise_first: bool = False,
    within: z3.BoolRef | None = None,
) -> tuple[ObligationReport8616, ...]:
    """Compare two path sets: exit reachability, complete coverage and the state of paired paths.

    ``within`` narrows the entry domain to a condition a caller wants its
    witness to satisfy, such as taking a path that returns; it never widens it.

    Every report keeps exactly the queries its own decision ran. A refusal on
    either side ends the comparison as one unsupported obligation that names
    it; paths whose block sequence or edges have no counterpart are reported
    as an unsupported pairing, never compared with a guessed counterpart. The
    reachability of every block is compared as well, so a removed or an added
    path is a difference with a witness and not only a missing counterpart.
    With ``premise_first`` a paired path whose state reads a missing live
    input ends inconclusive before any solver query.
    """
    if source.refusal is not None or candidate.refusal is not None:
        not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
        return (
            ObligationReport8616(
                "paths", None,
                ObligationResult8616(
                    ObligationStatus8616.UNSUPPORTED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, refusal=source.refusal or candidate.refusal,
                ),
                (), (), (), (), None, (),
            ),
        )
    inputs = _union_inputs_8616((source, candidate), setup, entry)
    domain = [
        *premises, *([] if pinned is None else [(f"witness:{name}", term == pinned[name]) for name, term in inputs]),
        *([] if within is None else [("witness:returning-path", within)]),
    ]
    reports: list[ObligationReport8616] = []
    exits = sorted(
        {exit_key_8616(path) for path in (*source.paths, *candidate.paths)}, key=lambda key: (key[0], -1 if key[1] is None else key[1]),
    )
    for key in (*exits, None):
        name = _COMPLETE_8616 if key is None else _exit_name_8616(key)
        start = len(session.queries)
        result = check_obligation_8616(
            [_coverage_observation_8616(_reach_8616(source.paths, key))],
            [_coverage_observation_8616(z3.BoolVal(True) if key is None else _reach_8616(candidate.paths, key))],
            domain=domain, inputs=inputs, solver=session,
        )
        reports.append(ObligationReport8616(name, None, result, (), (), (name,), (), None, tuple(session.queries[start:])))
    for address in sorted(set(blocks) | set(candidate_blocks)):
        # A block the other side never reaches is a removed or an added path.
        name = f"reach:{address:#x}"
        start = len(session.queries)
        result = check_obligation_8616(
            [_coverage_observation_8616(_reach_block_8616(source.paths, address))],
            [_coverage_observation_8616(_reach_block_8616(candidate.paths, address))], domain=domain, inputs=inputs, solver=session,
        )
        reports.append(ObligationReport8616(name, None, result, (), (), (name,), (), None, tuple(session.queries[start:])))
    for source_path, candidate_path in _pair_paths_8616(source, candidate):
        if source_path is None and candidate_path is not None:
            reports.append(_unpaired_8616(candidate_blocks, candidate_path, "candidate"))
            continue
        if candidate_path is None and source_path is not None:
            reports.append(_unpaired_8616(blocks, source_path, "source"))
            continue
        if source_path is None or candidate_path is None:
            raise ValueError("a path pair needs one path on at least one side")
        views = EncodedViews8616.from_encoders(
            source_path.encoder, candidate_path.encoder, source_path.result, candidate_path.result, setup, entry,
            aligned=regions_align_8616(_path_instructions_8616(blocks, source_path), _path_instructions_8616(candidate_blocks, candidate_path)),
        )
        names = views.observation_names()
        start = len(session.queries)
        own = views.observations(source_path.encoder, names, source_path.guard)
        other = views.observations(candidate_path.encoder, names, candidate_path.guard)
        gaps = (*source_path.result.premise_gaps, *candidate_path.result.premise_gaps)
        early = missing_premise_8616(own, other, gaps, (None, None)) if premise_first else None
        result = early if early is not None else check_obligation_8616(own, other, domain=domain, inputs=inputs, solver=session, gaps=gaps)
        reports.append(
            ObligationReport8616(
                _path_name_8616(source_path), None, result, _path_instructions_8616(blocks, source_path),
                _path_instructions_8616(candidate_blocks, candidate_path), names, (), None, tuple(session.queries[start:]),
            )
        )
    return tuple(reports)


class PathSetViews8616:
    """Both path sets of one case under one entry state, with the interface the case pipeline reads."""

    def __init__(
        self, source: PathSet8616, candidate: PathSet8616, blocks: Mapping[int, LiftedBlock8616], candidate_blocks: Mapping[int, LiftedBlock8616],
        setup: RegionSetup8616, entry: tuple[SymbolicStorage8616, ...],
    ) -> None:
        """Keep both path sets, their blocks, the region setup, the shared entry state and the union of their free inputs."""
        if not source.paths or not candidate.paths:
            raise ValueError("a path set comparison needs at least one encoded path on each side")
        self.setup = setup
        self.entry = entry
        self.source = source
        self.candidate = candidate
        self.blocks = blocks
        self.candidate_blocks = candidate_blocks
        self._inputs = _union_inputs_8616((source, candidate), setup, entry)
        representative = EncodedViews8616.from_encoders(
            source.paths[0].encoder, candidate.paths[0].encoder, source.paths[0].result, candidate.paths[0].result, setup, entry,
        )
        self._registers = [item for item in representative.input_terms() if item[1] == InputKind8616.REGISTER.value]

    def compare(
        self, source: PathSet8616, candidate: PathSet8616, session: RetainingSolverSession8616, premises: Sequence[tuple[str, z3.BoolRef]] = (),
        pinned: Mapping[str, int] | None = None, premise_first: bool = False, within: z3.BoolRef | None = None,
    ) -> tuple[ObligationReport8616, ...]:
        """Compare two of the path sets of this case under the shared entry state."""
        return compare_path_sets_8616(source, candidate, self.blocks, self.candidate_blocks, self.setup, self.entry, session, premises, pinned, premise_first, within)

    def inputs(self) -> list[tuple[str, z3.BitVecRef]]:
        """Return every free input any path of either set reads."""
        return list(self._inputs)

    def input_terms(self) -> list[tuple[str, str, z3.BitVecRef]]:
        """Return each free input with its kind, in the order the shared entry state lists them."""
        seen = {term.get_id() for _name, _kind, term in self._registers}
        terms = list(self._registers)
        for name, term in self._inputs:
            if term.get_id() in seen:
                continue
            seen.add(term.get_id())
            decoded = decode_input_8616(name)
            if decoded is None:
                raise ValueError(f"free input {name!r} has no typed name")
            kind = InputKind8616.MEMORY if isinstance(decoded, MemoryInput8616) else InputKind8616.RESPONSE
            if isinstance(decoded, RegisterInput8616):
                raise ValueError(f"register input {name!r} is not an observed register of the region")
            terms.append((name, kind.value, term))
        return terms

    def active(self, witness: Mapping[str, int], premises: Sequence[tuple[str, z3.BoolRef]] = (), *, mutant: bool = False) -> SymbolicRegionEncoder8616:
        """Return the encoder of the path a witness takes on one side."""
        side = self.candidate if mutant else self.source
        for path in side.paths:
            solver = z3.Solver()
            for name, term in self._inputs:
                solver.add(term == witness[name])
            for _name, premise in premises:
                solver.add(premise)
            if path.guard is not None:
                solver.add(path.guard)
            if solver.check() == z3.sat:
                return path.encoder
        raise ValueError(f"the witness takes no path of the {'candidate' if mutant else 'source'} path set")
