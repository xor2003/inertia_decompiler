"""Replay a decoded witness through the existing concrete execution owner and compare.

Layer: Tooling/development harness.
Responsibility: validate one decoded witness against the real entry contract,
turn it into a ``Real16Vector`` for the existing Unicorn real-mode replay, run
the raw fixture bytes in a fresh guest and compare the observed registers with
the symbolic prediction of each side. The oracle shares nothing with the
lifter, the importer or the encoder: agreement is evidence for the executed
state only and never a proof status. The outcome is published as a new
observation attempt that links to the attempt whose solver evidence stays
untouched.
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Mapping, Sequence

import z3

from inertia.validation.symbolic_encoding import SymbolicEncodingRefusal8616, SymbolicEncodingRefusalKind8616
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
)
from tools.dosunit.runtime.real16_replay import backend_available, replay
from tools.dosunit.runtime.real16_replay_model import (
    CallerFrame,
    FrameKind,
    LinearRange,
    Real16Image,
    Real16MemoryPatch,
    Real16ReplayResult,
    Real16Vector,
    SegOffset,
)

from .bundle import AttemptBundle8616, ReplayStatus8616, ResultRecord8616
from .entry_contract import (
    ADC16_ENTRY_CONTRACT_8616,
    EntryContract8616,
    MemoryInput8616,
    complete_witness_8616,
    decode_input_8616,
    owner_segments_8616,
    validate_witness_8616,
)
from .exit_codes import EXIT_DIFFERENCE, EXIT_INCOMPLETE
from .families import EXPECTED_FLAG_MASK_8616, ExpectedVector8616, at_return_8616

__all__ = [
    "WitnessReplay8616",
    "compare_witness_8616",
    "replay_exit_code_8616",
    "replay_image_8616",
    "replay_invariant_result_8616",
    "replay_result_8616",
    "replay_vector_8616",
    "replay_witness_8616",
]

# The guest image is padded so that the data area the contract calls free is mapped.
_IMAGE_SIZE_8616: int = 0x8000
_STOPPED_8616: frozenset[str] = frozenset({"budget_exhausted"})
_UNAVAILABLE_8616: frozenset[str] = frozenset({"unsupported", "unavailable"})


@dataclasses.dataclass(frozen=True, )
class WitnessReplay8616:
    """Typed outcome of replaying one witness against both symbolic sides."""

    status: ReplayStatus8616
    source_status: ReplayStatus8616
    candidate_status: ReplayStatus8616
    observed: dict[str, int]
    replay_status: str
    instructions: int
    detail: str


def replay_image_8616(code: bytes, load_segment: int, segments: Sequence[int] = ()) -> Real16Image:
    """Bind raw fixture bytes to one relocated image record of the existing replay owner.

    Every other segment the entry contract binds gets a zero backer of the
    same size, so a byte the witness patches through it is mapped where the
    fixture reads it.
    """
    base = load_segment * 16
    digest = hashlib.sha256(code).hexdigest()
    others = tuple((value * 16, bytes(_IMAGE_SIZE_8616)) for value in sorted(set(segments) - {load_segment}))
    return Real16Image(
        chunks=((base, code.ljust(_IMAGE_SIZE_8616, b"\x00")), *others), code_ranges=(LinearRange(base, len(code)),), load_segment=load_segment,
        image_size=_IMAGE_SIZE_8616, bss_size=0, file_sha256=digest, image_sha256=digest, reloc_sha256=digest,
    )


def memory_patches_8616(witness: Mapping[str, int], contract: EntryContract8616) -> tuple[Real16MemoryPatch, ...]:
    """Return one replay patch per free memory byte of the witness, at its segmented address."""
    segments = owner_segments_8616(contract)
    patches: list[Real16MemoryPatch] = []
    for name, value in sorted(witness.items()):
        decoded = decode_input_8616(name)
        if isinstance(decoded, MemoryInput8616):
            patches.append(Real16MemoryPatch(SegOffset(segments[decoded.space], decoded.offset), bytes([value])))
    return tuple(patches)


def replay_vector_8616(witness: Mapping[str, int], contract: EntryContract8616) -> Real16Vector:
    """Build the entry state of one witness from what the owner can realize.

    A segment register the contract fixes reaches the owner through the
    segments, never as a general register.
    """
    validate_witness_8616(contract, witness)
    segment, offset = contract.return_target
    bound = {space for space, _value in contract.segments}
    fixed = tuple((name, value) for name, value in contract.fixed_registers if name not in bound)
    return Real16Vector(
        registers=tuple((name, witness[name]) for name in contract.free_registers if name in witness) + fixed,
        segments=contract.segments,
        frame=CallerFrame(FrameKind(contract.frame_kind), SegOffset(segment, offset), sp_guard=True),
        flags_mask=contract.flags_mask,
        memory=(
            *memory_patches_8616(witness, contract),
            *(Real16MemoryPatch(SegOffset(segment, offset), data) for segment, offset, data in contract.fixed_memory),
        ),
    )


def replay_witness_8616(code: bytes, witness: Mapping[str, int], contract: EntryContract8616 = ADC16_ENTRY_CONTRACT_8616) -> Real16ReplayResult:
    """Execute raw bytes from one concrete witness in a fresh segmented guest."""
    segment = contract.return_target[0]
    return replay(replay_image_8616(code, segment, [value for _space, value in contract.segments]), SegOffset(segment, 0), replay_vector_8616(witness, contract))


def _observed_8616(result: Real16ReplayResult) -> dict[str, int]:
    """Return every register one replay observed, with the flags masked to the bits the owner sets.

    The stack pointer is a register of this state: a candidate that adjusts it
    differently differs on the raw bytes as well.
    """
    observed = dict(result.registers)
    if "flags" in observed:
        observed["flags"] &= result.flags_mask
    return observed


def _agrees_8616(observed: Mapping[str, int], predicted: Mapping[str, int], mask: int) -> ReplayStatus8616:
    """Compare only the observations the runner exposes; a differing value is a model mismatch."""
    compared = {name: value for name, value in predicted.items() if name in observed}
    if "flags" in compared:
        compared["flags"] &= mask
    return ReplayStatus8616.REPRODUCED if compared and all(observed[name] == value for name, value in compared.items()) else ReplayStatus8616.MISMATCH_WITH_MODEL


def compare_witness_8616(
    code: bytes, witness: Mapping[str, int], prediction: Mapping[str, Mapping[str, int]], contract: EntryContract8616 = ADC16_ENTRY_CONTRACT_8616,
) -> WitnessReplay8616:
    """Execute raw bytes from the entry witness once and compare both symbolic sides with it.

    The witness is validated against the contract first: a state the owner
    cannot realize is refused, never replayed with clipped values. The owner
    exposes registers, not the identity of the event that produced them: every
    register a prediction names is compared as the owner observes it at the
    return, ``sp`` included, and a difference that only an event identity shows
    is not one this replay can see.
    """
    validate_witness_8616(contract, witness)
    unavailable = WitnessReplay8616(ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.UNAVAILABLE, {}, "not_run", 0, "real-mode backend unavailable")
    if not backend_available():
        return unavailable
    result = replay_witness_8616(code, witness, contract)
    observed = _observed_8616(result)
    if result.status.value != "returned":
        status = ReplayStatus8616.RESOURCE_STOP if result.status.value in _STOPPED_8616 else ReplayStatus8616.UNAVAILABLE if result.status.value in _UNAVAILABLE_8616 else ReplayStatus8616.MISMATCH_WITH_MODEL
        return WitnessReplay8616(status, status, status, observed, result.status.value, result.instructions, result.detail)
    # A prediction is the state at the region boundary; the owner reports the state at the return it observes.
    source = _agrees_8616(observed, at_return_8616(prediction.get("source", {})), result.flags_mask)
    candidate = _agrees_8616(observed, at_return_8616(prediction.get("candidate", prediction.get("source", {}))), result.flags_mask)
    return WitnessReplay8616(source, source, candidate, observed, result.status.value, result.instructions, result.detail)


def replay_invariant_result_8616(code: bytes, vector: ExpectedVector8616, contract: EntryContract8616) -> ObligationResult8616:
    """Execute one hand-worked vector through the existing replay owner and compare the registers it observes.

    The outcome is one concrete execution of the raw bytes: it never becomes a
    proof over the entry domain. Flags are compared only on the bits the
    vectors work by hand, and only when the owner declares them defined. An
    unavailable owner or a guest that does not return is a typed inconclusive.
    """
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    pinned = tuple(sorted(vector.inputs.items()))

    def inconclusive(detail: str) -> ObligationResult8616:
        return ObligationResult8616(
            ObligationStatus8616.INCONCLUSIVE, ComparisonMethod8616.CONCRETE_REPLAY, not_run, not_run,
            refusal=SymbolicEncodingRefusal8616(SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT, "replay", detail),
        )

    if not backend_available():
        return inconclusive("real-mode backend unavailable")
    entry = {name: value for name, value in vector.inputs.items() if not name.startswith("call")}
    replay_inputs = [(name, 8 if isinstance(decode_input_8616(name), MemoryInput8616) else 16) for name in entry]
    witness, _completions = complete_witness_8616(contract, entry, replay_inputs)
    result = replay_witness_8616(code, witness, contract)
    if result.status.value != "returned":
        return inconclusive(f"guest {result.status.value}: {result.detail}")
    observed = dict(result.registers)
    mask = EXPECTED_FLAG_MASK_8616 & result.flags_mask

    def differs(name: str, expected: int) -> bool:
        bits = mask if name == "flags" else 0xFFFF
        return name not in observed or (observed[name] & bits) != (expected & bits)

    differences = tuple((name, expected) for name, expected in sorted(vector.after_return().items()) if differs(name, expected))
    if not differences:
        return ObligationResult8616(ObligationStatus8616.PROVED, ComparisonMethod8616.CONCRETE_REPLAY, not_run, not_run, witness=pinned)
    return ObligationResult8616(
        ObligationStatus8616.COUNTEREXAMPLE, ComparisonMethod8616.CONCRETE_REPLAY, not_run, not_run, differences[0][0], pinned,
        labeled_differences=tuple((name, z3.BitVecVal(expected & 0xFFFF, 16)) for name, expected in differences),
    )


def replay_exit_code_8616(outcome: WitnessReplay8616) -> int:
    """Map one replay outcome to the operator exit code: a reproduced mismatch stays 1."""
    if outcome.status in {ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.RESOURCE_STOP, ReplayStatus8616.ERROR}:
        return EXIT_INCOMPLETE
    return EXIT_DIFFERENCE


def replay_result_8616(parent: AttemptBundle8616, outcome: WitnessReplay8616, *, milliseconds: float) -> ResultRecord8616:
    """Return the result record of one replay observation derived from its parent attempt."""
    code = replay_exit_code_8616(outcome)
    return dataclasses.replace(
        parent.result, mode="replay", replay_status=outcome.status,
        replay_detail=f"source={outcome.source_status.value} candidate={outcome.candidate_status.value} guest={outcome.replay_status} {outcome.detail}".rstrip(),
        replay_observed=tuple(sorted(outcome.observed.items())), acceptance_exit=code, controls_satisfied=outcome.source_status is ReplayStatus8616.REPRODUCED,
        process_exit=code, timing=(("replay_ms", milliseconds),), cache_decisions=(),
        details=(
            *parent.result.details, ("observed_attempt", parent.manifest.attempt), ("oracle", "unicorn-real16"),
            ("instructions", str(outcome.instructions)),
        ),
    )
