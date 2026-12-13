"""Map optional Rizin discovery data into the active DOS image.

Layer: CLI.
Responsibility: project raw module offsets and cached discovery addresses
exactly once before ranking, naming or filtering any function.
"""

from dataclasses import replace
from typing import cast

from inertia.cli.rizin_discovery import _DOS_MZ_LOAD_BASE, RizinDiscoveryResult
from inertia.cli.rizin_evidence import (
    RizinCcFact,
    RizinEvidence,
    RizinFunctionFact,
    RizinStackVarFact,
    RizinStringFact,
    RizinSymbolFact,
    RizinXrefFact,
)
from inertia.frontend.x86_16.load_dos_mz import DOSMZ


def _project_facts(raw: RizinEvidence, base: int) -> RizinEvidence:
    """Relocate addresses while retaining sizes, stack displacements and counts."""
    return replace(
        raw,
        functions=tuple(replace(f, addr=base + f.addr) for f in cast(tuple[RizinFunctionFact, ...], raw.functions)),
        xrefs=tuple(replace(x, src=base + x.src, dst=base + x.dst) for x in cast(tuple[RizinXrefFact, ...], raw.xrefs)),
        strings=tuple(replace(s, vaddr=base + s.vaddr) for s in cast(tuple[RizinStringFact, ...], raw.strings)),
        symbols=tuple(replace(s, vaddr=base + s.vaddr) for s in cast(tuple[RizinSymbolFact, ...], raw.symbols)),
        stack_vars=tuple(replace(v, function_addr=base + v.function_addr)
                         for v in cast(tuple[RizinStackVarFact, ...], raw.stack_vars)),
        calling_conventions=tuple(replace(c, function_addr=base + c.function_addr)
                                  for c in cast(tuple[RizinCcFact, ...], raw.calling_conventions)),
    )


def project_mz_coordinates(
    image: object, evidence: RizinEvidence | None, discovery: RizinDiscoveryResult | None,
) -> tuple[RizinEvidence | None, RizinDiscoveryResult | None]:
    """Use the loader's paragraph without modifying the file-keyed discovery cache."""
    if not isinstance(image, DOSMZ):
        return evidence, discovery
    base = image.mz_load_segment << 4
    if evidence is not None:
        evidence = _project_facts(evidence, base)
    if discovery is not None and base != _DOS_MZ_LOAD_BASE:
        # Discovery already converts MZ module offsets into the default loader space.
        offsets = cast(tuple[int, ...], discovery.offsets)
        discovery = replace(discovery, offsets=tuple(addr - _DOS_MZ_LOAD_BASE + base for addr in offsets))
    return evidence, discovery
