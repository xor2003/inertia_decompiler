"""Layer: Tooling/gates.
Responsibility: freeze an explicit native call-closure request before sweep execution.

Selection uses admitted declarations and native discovery, never fixture names
or source bodies. Readiness does not claim unconditional case acceptance.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from inertia.cli.declared_function_discovery import (
    DeclaredDiscoveryStatus8616,
    discover_declared_function_closure_8616,
)
from inertia.cli.project_loading import _build_project
from tools.compiler_toolchain.compiler_profile import FrozenCompilerContext
from tools.compiler_toolchain.conditional_case_composition import FrozenCaseCompositionInput
from tools.compiler_toolchain.msc6_function_targets import BinaryFunctionTarget
from tools.dosunit.catalog.real16_declared_input import parse_declared_real16_input_8616

if TYPE_CHECKING:
    import angr


class ConditionalCaseRequestStatus(StrEnum):
    """Pre-execution request readiness or its explicit unsupported input."""

    READY = 'ready'
    NO_FUNCTION_ENTRY = 'no_function_entry'
    MULTIPLE_ROOTS = 'multiple_roots'
    INPUT_REFUSED = 'input_refused'
    INPUT_CHANGED = 'input_changed'
    CLOSURE_REFUSED = 'closure_refused'
    CONTEXT_REFUSED = 'context_refused'


@dataclass(frozen=True, slots=True)
class PreparedConditionalCaseRequest:
    """Actual project and frozen request, retaining both input-file identities."""

    project: angr.Project
    contract: FrozenCaseCompositionInput
    binary_path: Path
    declaration_path: Path
    declaration_sha256: str
    #: ``(caller, callsite)`` pairs whose CALL names its target in a register
    #: or in memory. The direct closure is closed; each site stays the
    #: obligation of the function that makes the call.
    open_indirect_callsites: tuple[tuple[int, int], ...] = ()

    def inputs_current(self) -> bool:
        """Reject changed source/declaration files before consuming child output."""
        try:
            return (hashlib.sha256(self.binary_path.read_bytes()).hexdigest() == self.contract.image_sha256
                    and hashlib.sha256(self.declaration_path.read_bytes()).hexdigest() == self.declaration_sha256)
        except OSError:
            return False


@dataclass(frozen=True, slots=True)
class ConditionalCaseRequest:
    """Atomic ready request or typed refusal without a partially usable contract."""

    status: ConditionalCaseRequestStatus
    prepared: PreparedConditionalCaseRequest | None = None
    detail: str = ''


def _addresses_8616(addresses: object) -> str:
    """Render function addresses for a refusal detail."""
    return '[' + ','.join(f'{address:#x}' for address in iter(addresses or ())) + ']'


def _callsites_8616(callsites: object) -> str:
    """Render (caller, callsite) pairs for a refusal detail."""
    return '[' + ','.join(
        f'{caller:#x}:{site:#x}' for caller, site in iter(callsites or ())
    ) + ']'


def prepare_conditional_case_request(
    *, binary_path: Path, declaration_path: Path,
    compiler_context: FrozenCompilerContext, observations: bytes,
) -> ConditionalCaseRequest:
    """Freeze exactly one explicit root and its closed native call descendants.

    A CALL whose target sits in a register or in memory has no static target.
    It does not refuse the request: the direct closure is closed, and the
    prepared request keeps every such site so the function lane that owns it
    proves the target per calling context or refuses.

    Re-read hashes after project loading and native intake callbacks. The
    existing loader independently authenticates source, load coordinates and
    declaration bytes; no inferred root or implicit environment is admitted.
    """
    if type(observations) is not bytes:
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.INPUT_REFUSED, detail='observations must be bytes')
    try:
        source = binary_path.read_bytes()
        document = declaration_path.read_bytes()
        declaration_hash = hashlib.sha256(document).hexdigest()
        declaration = parse_declared_real16_input_8616(json.loads(document), source, declaration_hash)
    except (OSError, ValueError) as error:
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.INPUT_REFUSED, detail=str(error))
    if not declaration.function_entries:
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.NO_FUNCTION_ENTRY)
    if len(declaration.function_entries) != 1 and not all(
        entry.spec.version == 1 for entry in declaration.function_entries
    ):
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.MULTIPLE_ROOTS)
    try:
        compiler_context.resolve()
    except (OSError, ValueError) as error:
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.CONTEXT_REFUSED, detail=str(error))
    boot = declaration.boot
    try:
        project = _build_project(binary_path, force_blob=False,
                                 base_addr=boot.image.load_segment, entry_point=boot.entry.linear(),
                                 real16_declared_input=declaration_path)
        discovery = discover_declared_function_closure_8616(project)
    except (OSError, ValueError) as error:
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.INPUT_REFUSED, detail=str(error))
    if discovery is None or discovery.status not in {
        DeclaredDiscoveryStatus8616.CLOSED, DeclaredDiscoveryStatus8616.CLOSED_WITH_INDIRECT_CALLS,
    }:
        return ConditionalCaseRequest(
            ConditionalCaseRequestStatus.CLOSURE_REFUSED,
            detail='declared closure discovery returned no result' if discovery is None
            else f'declared closure {discovery.status.value}: pending_heads='
                 f'{_addresses_8616(discovery.pending_heads)} unresolved_callsites='
                 f'{_callsites_8616(discovery.unresolved_callsites)}',
        )
    specs = tuple(declaration.function_entries)
    declared_addresses = tuple(sorted((s.spec.entry_segment << 4) + s.spec.entry_offset for s in specs))
    if discovery.roots != declared_addresses or any(
        address not in discovery.heads for address in declared_addresses
    ):
        missing = tuple(address for address in declared_addresses if address not in discovery.heads)
        return ConditionalCaseRequest(
            ConditionalCaseRequestStatus.CLOSURE_REFUSED,
            detail='declared closure heads disagree with the declaration: '
                   f'roots={_addresses_8616(discovery.roots)} declared='
                   f'{_addresses_8616(declared_addresses)} missing={_addresses_8616(missing)}',
        )
    selected = tuple(BinaryFunctionTarget(f'sub_{head:x}', head) for head in discovery.heads)
    first_spec = specs[0].spec
    entry_address = (first_spec.entry_segment << 4) + first_spec.entry_offset
    entry = next(target for target in selected if target.address == entry_address)
    declarations = tuple(
        (
            (item.spec.entry_segment << 4) + item.spec.entry_offset,
            json.dumps(item.spec.to_dict(), sort_keys=True, separators=(',', ':')),
        )
        for item in specs
    )
    contract = FrozenCaseCompositionInput(
        selected, entry, hashlib.sha256(source).hexdigest(),
        declarations,
        observations, compiler_context, boot.image.load_segment << 4,
    )
    prepared = PreparedConditionalCaseRequest(
        project, contract, binary_path.resolve(), declaration_path.resolve(), declaration_hash,
        tuple((caller, site) for caller, site in discovery.indirect_callsites),
    )
    if not prepared.inputs_current():
        return ConditionalCaseRequest(ConditionalCaseRequestStatus.INPUT_CHANGED)
    return ConditionalCaseRequest(ConditionalCaseRequestStatus.READY, prepared)
