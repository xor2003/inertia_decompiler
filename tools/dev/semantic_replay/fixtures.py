"""Typed fixtures: raw bytes through the existing lifter, typed mutants, observations.

Layer: Tooling/development harness.
Responsibility: build the typed views one case compares. Raw bytes go through
the existing frontend lifter and IR importer; a mutant is a typed edit of the
resulting ``IRInstr`` objects or a second byte sequence, both lifted by the same
owner. Expected effects live in the tests and are worked by hand: nothing here
derives an expectation from the lifter, the importer or the encoder. One view
exposes every register at the boundary and every ordered memory, call and exit
event of its path; an event the other side lacks stays an absent observation.
"""

from __future__ import annotations

import dataclasses
import io
from collections.abc import Iterator, Sequence

import angr
import z3

import inertia.frontend.x86_16.lift_86_16  # noqa: F401 - registers the project lifter before any lift
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.core import IRInstr, IRValue, MemSpace
from inertia.ir.vex_import import _block_to_ir
from inertia.validation.symbolic_encoding import (
    SymbolicStorage8616,
    symbolic_entry_state_8616,
    symbolic_storage_parent_8616,
)
from inertia.validation.symbolic_obligation import BOUNDARY_ORDER_8616, SymbolicObservation8616
from inertia.validation.symbolic_region import (
    SymbolicAccessEvent8616,
    SymbolicAccessKind8616,
    SymbolicCallContract8616,
    SymbolicCallEvent8616,
    SymbolicExitKind8616,
    SymbolicLane8616,
    SymbolicMemoryBinding8616,
    SymbolicMemoryCell8616,
    SymbolicMemoryRelation8616,
    SymbolicRegionEncoder8616,
    SymbolicRegionResult8616,
)
from tools.dev.semantic_replay.entry_contract import EntryContract8616

__all__ = [
    "ADC16_ADDRESS",
    "ADC16_BYTES",
    "ADC16_REGISTERS",
    "CALL_INPUT_8616",
    "C_ENTRY_FLAGS_MASK_8616",
    "MEMORY_INPUT_8616",
    "SPACE_INDEX_8616",
    "EncodedViews8616",
    "LiftedBlock8616",
    "RegionSetup8616",
    "concatenated_sum_lemma_8616",
    "lift_block_8616",
    "lift_loaded_block_8616",
    "lift_region_8616",
    "lost_carry_mutant_8616",
    "masked_entry_state_8616",
    "memory_bindings_8616",
    "padded_region_8616",
    "regions_align_8616",
]

# ``add ax, bx`` then ``adc dx, cx`` then ``ret``: the ADD/ADC carry pair.
ADC16_BYTES: bytes = bytes.fromhex("01d811cac3")
ADC16_ADDRESS: int = 0x1000
ADC16_REGISTERS: tuple[str, ...] = ("ax", "bx", "cx", "dx", "flags")
_CARRY_MASK_WIDTH_8616: int = 2
MEMORY_INPUT_8616: str = "mem:"
CALL_INPUT_8616: str = "call"
SPACE_INDEX_8616: dict[MemSpace, int] = {MemSpace.CS: 0, MemSpace.DS: 1, MemSpace.ES: 2, MemSpace.SS: 3}
_EXIT_INDEX_8616: dict[SymbolicExitKind8616, int] = {
    SymbolicExitKind8616.NONE: 0, SymbolicExitKind8616.JUMP: 1, SymbolicExitKind8616.RETURN: 2,
}
_SEGMENT_WINDOW_8616: int = 0x1000
_ALL_FLAGS_8616: int = 0xFFFF
# The direction flag of the flags register: a string instruction steps its pointers by +2 or -2 through it.
_DIRECTION_FLAG_8616: int = 1 << 10
# The entry premise of a C function of the MSC 5.1 runtime: the direction flag is clear on entry.
C_ENTRY_FLAGS_MASK_8616: int = _ALL_FLAGS_8616 & ~_DIRECTION_FLAG_8616
# Program positions of the event observations. The machine instruction comes first; inside
# it what the instruction did (a load, a store, a call), then the part of one event (its
# space, its offset and its data; a target, the stack and the arguments), then the byte of
# one access. The exit and the boundary registers follow every event.
_EVENT_KINDS_8616: dict[str, int] = {"load": 0, "store": 1, "call": 2}
_EVENT_PARTS_8616: int = 4
_EVENT_BYTES_8616: int = 4
_EVENT_WIDTH_8616: int = len(_EVENT_KINDS_8616) * _EVENT_PARTS_8616 * _EVENT_BYTES_8616
_EVENT_INSTRUCTIONS_8616: int = (BOUNDARY_ORDER_8616 - 1) // _EVENT_WIDTH_8616
_SPACE_8616, _OFFSET_8616, _DATA_8616 = 0, 1, 2
_TARGET_8616, _STACK_8616, _ARGUMENT_8616 = 0, 1, 2
_EXIT_ORDER_8616: int = BOUNDARY_ORDER_8616 - 1


def masked_entry_state_8616(
    entry: Sequence[SymbolicStorage8616], flags_mask: int = _ALL_FLAGS_8616,
) -> tuple[SymbolicStorage8616, ...]:
    """Return the entry state with every flag bit outside ``flags_mask`` proven zero.

    The entry contract of a replay states which flags a caller may set. The
    encoder is pure and runs before any solver sees that contract, so the
    premise reaches it through the entry value itself: a path whose addresses
    depend on a flag the contract clears is then exact under the contract.
    """
    if not 0 <= flags_mask <= _ALL_FLAGS_8616:
        raise ValueError(f"flags mask {flags_mask:#x} is not a 16-bit mask")
    if flags_mask == _ALL_FLAGS_8616:
        return tuple(entry)
    parent = symbolic_storage_parent_8616("flags")
    if parent is None:
        raise ValueError("the register layout owner gives no storage parent for the flags")
    masked: list[SymbolicStorage8616] = []
    for storage in entry:
        if storage.name != parent:
            masked.append(storage)
            continue
        bits = storage.value.size()
        low = z3.Extract(15, 0, storage.value) & z3.BitVecVal(flags_mask, 16)
        value = low if bits == 16 else z3.Concat(z3.Extract(bits - 1, 16, storage.value), low)
        masked.append(SymbolicStorage8616(parent, value, storage.known))
    return tuple(masked)


@dataclasses.dataclass(frozen=True, )
class RegionSetup8616:
    """What one typed region needs besides its instructions."""

    registers: tuple[str, ...] = ADC16_REGISTERS
    observed: tuple[str, ...] = ADC16_REGISTERS
    fixed: tuple[tuple[str, int], ...] = ()
    memory: tuple[SymbolicMemoryCell8616, ...] = ()
    bindings: tuple[SymbolicMemoryBinding8616, ...] = ()
    entries: tuple[int, ...] = ()
    contracts: tuple[SymbolicCallContract8616, ...] = ()
    #: The flag bits a caller may set at entry: the others are proven zero in the entry value.
    flags_mask: int = _ALL_FLAGS_8616


def memory_bindings_8616(contract: EntryContract8616, spaces: Sequence[MemSpace], code_segment: int | None = None) -> tuple[SymbolicMemoryBinding8616, ...]:
    """Derive the proven relations of the accessed spaces from the entry contract's segment values.

    Equal segment values share one backing. Segment values at least one window
    apart have disjoint 64 KiB windows. Any other pair overlaps in a way the
    contract does not decide: it gets no binding, so the encoder refuses as
    soon as one path accesses both of its spaces.
    """
    segments = dict(contract.segments)
    segments["cs"] = contract.return_target[0] if code_segment is None else code_segment
    bindings: list[SymbolicMemoryBinding8616] = []
    for first in sorted(spaces, key=lambda space: space.value):
        for second in sorted(spaces, key=lambda space: space.value):
            if first.value >= second.value or first.value not in segments or second.value not in segments:
                continue
            distance = abs(segments[first.value] - segments[second.value])
            if distance == 0:
                bindings.append(SymbolicMemoryBinding8616(first, second, SymbolicMemoryRelation8616.SHARED, f"{contract.name}:equal-segments"))
            elif distance >= _SEGMENT_WINDOW_8616:
                bindings.append(SymbolicMemoryBinding8616(first, second, SymbolicMemoryRelation8616.DISJOINT, f"{contract.name}:disjoint-windows"))
    return tuple(bindings)


@dataclasses.dataclass(frozen=True, )
class LiftedBlock8616:
    """One basic block lifted by the existing frontend: its typed instructions, successors and fallthrough address."""

    address: int
    instructions: tuple[IRInstr, ...]
    successors: tuple[int, ...]
    fallthrough: int


def lift_block_8616(code: bytes, address: int) -> LiftedBlock8616:
    """Lift one basic block of ``code`` at ``address`` through the existing frontend and importer."""
    project = angr.Project(
        io.BytesIO(code), auto_load_libs=False, simos="DOS",
        main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": ADC16_ADDRESS, "entry_point": ADC16_ADDRESS},
    )
    return lift_loaded_block_8616(project, address)


def lift_loaded_block_8616(project: angr.Project, address: int) -> LiftedBlock8616:
    """Lift one basic block at ``address`` of an already loaded project through the same frontend and importer."""
    vex_block = project.factory.block(address, opt_level=0)
    block, _transport, _evidence = _block_to_ir(vex_block)
    instructions = tuple(block.instrs)
    if any(item.addr is None for item in instructions):
        raise ValueError("the importer bound no source address for every instruction")
    if not instructions:
        raise ValueError("the importer bound no instructions")
    size = vex_block.size
    if not isinstance(size, int):
        raise TypeError(f"the frontend reported {size!r} as the size of the block at {address:#x}")
    return LiftedBlock8616(address, instructions, tuple(int(item) for item in block.successor_addrs), address + size)


def lift_region_8616(code: bytes, stop_address: int, address: int = ADC16_ADDRESS) -> tuple[IRInstr, ...]:
    """Lift raw bytes through the existing frontend and keep one straight-line region.

    The returned region holds every typed definition the importer bound for
    source addresses below ``stop_address``. A scalar region makes no claim
    about later instructions, so nothing from them is kept or reordered.
    """
    instructions = lift_block_8616(code, address).instructions
    bounds: list[tuple[IRInstr, int]] = []
    for item in instructions:
        assert item.addr is not None
        bounds.append((item, item.addr))
    region = tuple(item for item, item_addr in bounds if address <= item_addr < stop_address)
    if any(address <= item_addr < stop_address for _item, item_addr in bounds[len(region):]):
        raise ValueError("imported instructions are not ordered by source address")
    return region


def lost_carry_mutant_8616(instructions: tuple[IRInstr, ...], second_address: int) -> list[IRInstr]:
    """Clear the carry the second instruction adds: its ``1 & (flags >> 0)`` lane becomes ``0 & ...``.

    The edit keeps the producing operation and therefore the decoration later
    pinned reads earned, so the mutant stays a well-formed typed region.
    """
    for index, instruction in enumerate(instructions):
        if instruction.addr != second_address or instruction.op != "Iop_And16":
            continue
        mask, lane = instruction.args
        if isinstance(mask, IRValue) and mask.space is MemSpace.CONST and mask.const == 1 and mask.size == _CARRY_MASK_WIDTH_8616:
            return [*instructions[:index], dataclasses.replace(instruction, args=(IRValue(MemSpace.CONST, const=0, size=mask.size), lane)), *instructions[index + 1:]]
    raise ValueError(f"no carry lane ``1 & (flags >> 0)`` at {second_address:#x}")


def padded_region_8616(instructions: tuple[IRInstr, ...]) -> list[IRInstr]:
    """Append dead typed definitions that no observation depends on.

    The reduction must be able to remove the dead consumer first and then
    its producer, while the live region keeps its earliest typed cause.
    """
    producer = IRInstr("MOV", IRValue(MemSpace.TMP, name="pad0", size=2, source_tmp=9001), (IRValue(MemSpace.CONST, const=0x1234, size=2),), size=2, addr=0x2000)
    consumer = IRInstr("Iop_Add16", IRValue(MemSpace.TMP, name="pad1", size=2, source_tmp=9002), (IRValue(MemSpace.TMP, name="pad0", size=2, source_tmp=9001), IRValue(MemSpace.CONST, const=1, size=2)), size=2, addr=0x2002)
    return [*instructions, producer, consumer]


def _event_order_8616(instruction: int, kind: str, part: int, byte: int = 0) -> int:
    """Return the program position of one event observation; the exit and the boundary follow every event.

    ``instruction`` is the position of the machine instruction that produced the event,
    ``kind`` is ``load``, ``store`` or ``call``, ``part`` is the part of the
    event and ``byte`` the byte of one access inside it.
    """
    if instruction >= _EVENT_INSTRUCTIONS_8616:
        raise ValueError(f"the event of instruction {instruction} lies beyond the positions the obligation owner orders")
    return instruction * _EVENT_WIDTH_8616 + (_EVENT_KINDS_8616[kind] * _EVENT_PARTS_8616 + part) * _EVENT_BYTES_8616 + byte


def _present_8616(
    name: str, value: z3.BitVecRef, known: z3.BitVecRef, guard: z3.BoolRef | None, order: int = 0,
) -> SymbolicObservation8616:
    """Return one event observation at its program position: present where its path guard holds, with the bits its side proves."""
    full = z3.BitVecVal((1 << value.size()) - 1, value.size())
    return SymbolicObservation8616(
        name, value, z3.simplify(known == full), z3.BoolVal(True) if guard is None else guard, known=known, order=order,
    )


def _absent_8616(name: str, order: int = 0) -> SymbolicObservation8616:
    """Return one observation the side never produced, at the position the other side produced it."""
    return SymbolicObservation8616(name, None, z3.BoolVal(True), order=order)


def machine_instructions_8616(instructions: Sequence[IRInstr]) -> tuple[int | None, ...]:
    """Return the address of every machine instruction of a typed region in order: one entry per run of equal addresses."""
    addresses: list[int | None] = []
    for instruction in instructions:
        if not addresses or addresses[-1] != instruction.addr:
            addresses.append(instruction.addr)
    return tuple(addresses)


def regions_align_8616(source: Sequence[IRInstr], candidate: Sequence[IRInstr]) -> bool:
    """Return whether two typed regions hold the same machine instructions at the same addresses in the same order."""
    return machine_instructions_8616(source) == machine_instructions_8616(candidate)


def _ordered_events_8616(
    encoder: SymbolicRegionEncoder8616,
) -> Iterator[tuple[str, int, SymbolicAccessEvent8616 | SymbolicCallEvent8616]]:
    """Yield every event of one side with its kind and its number among the events of its kind at its machine instruction."""
    for kind, events in ((SymbolicAccessKind8616.STORE, encoder.stores()), (SymbolicAccessKind8616.LOAD, encoder.loads())):
        first_of: dict[int, int] = {}
        for event in events:
            yield kind.value, event.index - first_of.setdefault(event.instruction, event.index), event
    for event in encoder.calls():
        yield "call", 0, event


def _access_observations_8616(
    kind: SymbolicAccessKind8616, event: SymbolicAccessEvent8616, byte: int, index: int,
) -> dict[str, SymbolicObservation8616]:
    """Return the space, offset and data observations of one ordered byte of a memory access."""
    prefix = f"{kind.value}:{index}"
    position = _event_order_8616(event.instruction, kind.value, _SPACE_8616, byte)
    return {
        f"{prefix}:space": _present_8616(f"{prefix}:space", z3.BitVecVal(SPACE_INDEX_8616[event.space], 3), z3.BitVecVal(7, 3), event.guard, position),
        f"{prefix}:offset": _present_8616(f"{prefix}:offset", event.offset, event.offset_known, event.guard, position + _OFFSET_8616 * _EVENT_BYTES_8616),
        f"{prefix}:data": _present_8616(f"{prefix}:data", event.data, event.data_known, event.guard, position + _DATA_8616 * _EVENT_BYTES_8616),
    }


class EncodedViews8616:
    """Both encoded views of one case under one shared symbolic entry state."""

    def __init__(self, source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], registers: tuple[str, ...] = ADC16_REGISTERS, *, setup: RegionSetup8616 | None = None) -> None:
        """Encode both views from one entry state and keep each typed refusal."""
        self.setup = RegionSetup8616(registers=registers, observed=registers) if setup is None else setup
        self.entry = masked_entry_state_8616(
            symbolic_entry_state_8616(self.setup.registers, fixed=dict(self.setup.fixed)), self.setup.flags_mask,
        )
        self.aligned = regions_align_8616(source, candidate)
        self._site_names: dict[str, dict[tuple[int, int], int]] | None = None
        self.source_encoder = self.new_encoder()
        self.candidate_encoder = self.new_encoder()
        self.source: SymbolicRegionResult8616 = self.source_encoder.encode(source)
        self.candidate_result: SymbolicRegionResult8616 = self.candidate_encoder.encode(candidate)

    @classmethod
    def from_encoders(
        cls, source_encoder: SymbolicRegionEncoder8616, candidate_encoder: SymbolicRegionEncoder8616,
        source: SymbolicRegionResult8616, candidate_result: SymbolicRegionResult8616, setup: RegionSetup8616, entry: tuple[SymbolicStorage8616, ...],
        *, aligned: bool = False,
    ) -> EncodedViews8616:
        """Build the views of two encoders that were already driven along their paths.

        ``aligned`` states that both paths hold the same machine instructions
        in the same order; paths whose instructions do not pair keep the sequence
        of each side as event names.
        """
        views = cls.__new__(cls)
        views.setup = setup
        views.aligned = aligned
        views._site_names = None
        views.entry = entry
        views.source_encoder = source_encoder
        views.candidate_encoder = candidate_encoder
        views.source = source
        views.candidate_result = candidate_result
        return views

    def new_encoder(self) -> SymbolicRegionEncoder8616:
        """Return one fresh encoder over the shared entry state and region setup."""
        return SymbolicRegionEncoder8616(
            self.entry, memory=self.setup.memory, bindings=self.setup.bindings, entries=self.setup.entries, contracts=self.setup.contracts,
        )

    def observation_names(self) -> tuple[str, ...]:
        """Fix the observation contract once: registers at the boundary, then every event either side produced.

        The union keeps an event the candidate lost as an absent observation,
        so a dropped store, load, call or exit is a visible difference instead
        of an unsupported comparison. Aligned regions name an event by its
        site, the instruction that produced it and its number there, so an
        inserted or dropped event shifts no other. The contract order is the
        tie order, and every observation carries the program position that
        produced it.
        """
        written = {name for name, _bits in self.source_encoder.written_registers()} | {name for name, _bits in self.candidate_encoder.written_registers()}
        registers = (*self.setup.observed, *sorted(written - set(self.setup.observed)))
        return (*registers, *sorted(set(self._events_8616(self.source_encoder)) | set(self._events_8616(self.candidate_encoder))))

    def observations(self, encoder: SymbolicRegionEncoder8616, names: tuple[str, ...], guard: z3.BoolRef | None = None) -> list[SymbolicObservation8616]:
        """Return the fixed observations of one side in the contract order; an effect it did not produce is absent.

        ``guard`` is the condition under which the path that produced the
        observations is taken at all; without it every observation is present.
        Each observation carries its program position: an event the position of
        its instruction, the exit and the registers the boundary after every
        event. An event the side did not produce takes the position the other
        side produced it at.
        """
        events = self._event_values_8616(encoder)
        views: list[SymbolicObservation8616] = []
        for name in names:
            if name in events:
                views.append(self._placed_8616(events[name], encoder))
                continue
            if ":" in name and name.split(":", 1)[0] in {"store", "load", "call", "exit", "branch"}:
                views.append(_absent_8616(name, self._absent_order_8616(name)))
                continue
            lane = encoder.read_register(name)
            if lane is None:
                views.append(_absent_8616(name, BOUNDARY_ORDER_8616))
                continue
            if guard is None:
                views.append(SymbolicObservation8616(name, lane.value, lane.known == z3.BitVecVal((1 << lane.bits) - 1, lane.bits), known=lane.known, order=BOUNDARY_ORDER_8616))
            else:
                views.append(SymbolicObservation8616(name, lane.value, lane.known == z3.BitVecVal((1 << lane.bits) - 1, lane.bits), guard, known=lane.known, order=BOUNDARY_ORDER_8616))
        return views

    def _placed_8616(self, view: SymbolicObservation8616, encoder: SymbolicRegionEncoder8616) -> SymbolicObservation8616:
        """Return one produced observation at the position the other side shares with it.

        An access the other side did not perform is one missing fact: its
        labels share the position of the access on both sides and keep the
        contract order among themselves, which names its data.
        """
        if view.name.startswith("call:") or view.name in self._event_values_8616(self.candidate_encoder if encoder is self.source_encoder else self.source_encoder):
            return view
        return dataclasses.replace(view, order=self._event_values_8616(encoder)[f"{view.name.rsplit(':', 1)[0]}:space"].order)

    def _absent_order_8616(self, name: str) -> int:
        """Return the program position of an event observation the observed side did not produce.

        An access one side did not perform is one missing fact: its labels
        share the position of the access and keep the contract order among
        themselves, which names its data. A missing call is named by its target.
        """
        for encoder in (self.source_encoder, self.candidate_encoder):
            produced = self._event_values_8616(encoder)
            if name in produced:
                if name.startswith("call:"):
                    return produced[name].order
                return produced[f"{name.rsplit(':', 1)[0]}:space"].order
        raise ValueError(f"neither side produced the event observation {name!r}")

    def inputs(self) -> list[tuple[str, z3.BitVecRef]]:
        """Return every free entry input a witness decodes: registers, memory bytes and call responses."""
        return [(name, term) for name, _kind, term in self.input_terms()]

    def input_terms(self) -> list[tuple[str, str, z3.BitVecRef]]:
        """Return each free input with its kind: a register view, a memory byte or a call response."""
        storages = {storage.name: storage for storage in self.entry}
        terms: list[tuple[str, str, z3.BitVecRef]] = []
        for name in self.setup.observed:
            parent = symbolic_storage_parent_8616(name)
            if parent is None or parent not in storages:
                raise ValueError(f"the register layout owner gives no entry storage for observed register {name!r}")
            if name not in dict(self.setup.fixed):
                terms.append((name, "register", z3.Extract(15, 0, storages[parent].value)))
        seen = {item[2].get_id() for item in terms}
        for space, offset, term in (*self.source_encoder.memory_inputs(), *self.candidate_encoder.memory_inputs()):
            if term.get_id() not in seen:
                seen.add(term.get_id())
                terms.append((f"{MEMORY_INPUT_8616}{space.value}:{offset:04x}", "memory", term))
        for event in (*self.source_encoder.calls(), *self.candidate_encoder.calls()):
            for view, term in event.responses:
                if term.get_id() not in seen:
                    seen.add(term.get_id())
                    terms.append((f"{CALL_INPUT_8616}{event.index}:{view}", "response", term))
        return terms

    def _events_8616(self, encoder: SymbolicRegionEncoder8616) -> tuple[str, ...]:
        """Return the names of every event observation one side produced."""
        return tuple(self._event_values_8616(encoder))

    def _site_names_8616(self) -> dict[str, dict[tuple[int, int], int]]:
        """Return the name of every event site of both sides by kind; a site is a machine instruction and the number of the event there.

        The sites of each kind are numbered in program order over both sides.
        """
        if self._site_names is None:
            sites: dict[str, set[tuple[int, int]]] = {"store": set(), "load": set(), "call": set()}
            for encoder in (self.source_encoder, self.candidate_encoder):
                for kind, ordinal, event in _ordered_events_8616(encoder):
                    sites[kind].add((event.instruction, ordinal))
            self._site_names = {kind: {site: index for index, site in enumerate(sorted(found))} for kind, found in sites.items()}
        return self._site_names

    def _event_index_8616(self, kind: str, event: SymbolicAccessEvent8616 | SymbolicCallEvent8616, ordinal: int) -> int:
        """Return the number that names one event on both sides.

        Aligned regions name its site by its rank among the sites of its kind,
        so an inserted or dropped event shifts no other. Regions that do not
        align keep the sequence of each side: nothing pairs their instructions.
        """
        if not self.aligned:
            return event.index
        index = self._site_names_8616()[kind].get((event.instruction, ordinal))
        if index is None:
            raise ValueError(f"the {kind} of instruction {event.instruction} is not an event of either side")
        return index

    def _event_values_8616(self, encoder: SymbolicRegionEncoder8616) -> dict[str, SymbolicObservation8616]:
        """Return every event observation of one side by name, each at its program position."""
        values: dict[str, SymbolicObservation8616] = {}
        for kind, ordinal, event in _ordered_events_8616(encoder):
            if not isinstance(event, SymbolicCallEvent8616):
                values.update(_access_observations_8616(SymbolicAccessKind8616(kind), event, ordinal, self._event_index_8616(kind, event, ordinal)))
                continue
            prefix = f"call:{self._event_index_8616(kind, event, ordinal)}"
            argument_order = _event_order_8616(event.instruction, "call", _ARGUMENT_8616)
            values[f"{prefix}:target"] = _present_8616(f"{prefix}:target", z3.BitVecVal(event.target, 32), z3.BitVecVal(0xFFFFFFFF, 32), event.guard, _event_order_8616(event.instruction, "call", _TARGET_8616))
            values[f"{prefix}:sp"] = _present_8616(f"{prefix}:sp", event.stack.value, event.stack.known, event.guard, _event_order_8616(event.instruction, "call", _STACK_8616))
            for argument in event.arguments:
                name = f"{prefix}:arg:{argument.view}"
                values[name] = _present_8616(name, argument.value, argument.known, event.guard, argument_order)
                for byte_index, byte in enumerate(argument.pointee):
                    pointed = f"{name}:byte{byte_index}"
                    values[pointed] = _present_8616(pointed, byte.value, byte.known, event.guard, argument_order)
        exit_kind = encoder.exit
        values["exit:kind"] = _present_8616("exit:kind", z3.BitVecVal(_EXIT_INDEX_8616[exit_kind.kind], 3), z3.BitVecVal(7, 3), exit_kind.guard, _EXIT_ORDER_8616)
        if exit_kind.target is not None:
            values["exit:target"] = _present_8616("exit:target", z3.BitVecVal(exit_kind.target, 32), z3.BitVecVal(0xFFFFFFFF, 32), exit_kind.guard, _EXIT_ORDER_8616)
        branch = encoder.branch
        if branch is not None:
            values["branch:condition"] = _present_8616("branch:condition", z3.If(branch.condition, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1)), z3.BitVecVal(1, 1) if z3.is_true(branch.known) else z3.BitVecVal(0, 1), branch.guard, _EXIT_ORDER_8616)
            values["branch:target"] = _present_8616("branch:target", z3.BitVecVal(branch.target, 32), z3.BitVecVal(0xFFFFFFFF, 32), branch.guard, _EXIT_ORDER_8616)
        return values


def _source_lane_8616(views: EncodedViews8616, name: str) -> SymbolicLane8616:
    """Return one architectural lane of the source at the boundary; a missing lane is refused."""
    lane = views.source_encoder.read_register(name)
    if lane is None:
        raise ValueError(f"the source does not expose register {name!r} at the boundary")
    return lane


def concatenated_sum_lemma_8616(views: EncodedViews8616) -> z3.BoolRef:
    """Return the concatenated-sum identity the ADD/ADC pair must satisfy for all inputs.

    ``dx:ax`` after the pair equals ``dx:ax + cx:bx`` modulo 2^32. The
    identity says nothing about final flags or memory; those stay separate
    obligations.
    """
    low = dict(views.inputs())
    source_dx = _source_lane_8616(views, "dx").value
    source_ax = _source_lane_8616(views, "ax").value
    widened = z3.Concat(low["dx"], low["ax"]) + z3.Concat(low["cx"], low["bx"])
    return z3.Concat(source_dx, source_ax) == widened
