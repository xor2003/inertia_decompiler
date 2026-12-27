"""Preserve exact code generator label bindings in validation snapshots.

Layer: Rewrite/Postprocess cleanup.
Responsibility: copy the label registry using the same object memo as the
statement tree. Consumes already-proven IR, alias, widening, typed, and structuring facts.
Do not recover new semantics, storage identity, types, call signatures, control flow,
or facts from rendered text, COD, source, or CLI/reporting evidence here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen.c import CFunction, CLabel

_BINDINGS = "_rollback_label_bindings_8616"


class _LabelRegistry8616(Protocol):
    """angr's direct-jump registry on a structured generator."""

    map_addr_to_label: dict[tuple[int, int | None], CLabel]


@dataclass(frozen=True)
class _LabelBindings8616:
    """A point-in-time label map bound to exactly one rollback tree."""

    root: CFunction
    labels: dict[tuple[int, int | None], CLabel]


def _copied_registry_8616(
    source: object, memo: Mapping[int, object],
) -> dict[tuple[int, int | None], CLabel] | None:
    """Rebind copied labels by identity and retain unrelated registrations."""
    try:
        labels = cast(_LabelRegistry8616, source).map_addr_to_label
    except AttributeError:
        # A detached angr fragment can lack a label registry entirely.
        return None
    copied = labels.copy()
    for key, original in labels.items():
        replacement = memo.get(id(original))
        if isinstance(replacement, CLabel):
            copied[key] = replacement
    return copied


def bind_validation_labels_8616(source: object, clone: object, memo: Mapping[int, object]) -> None:
    """Give an independent validation generator its own matching registry."""
    labels = _copied_registry_8616(source, memo)
    if labels is not None:
        cast(_LabelRegistry8616, clone).map_addr_to_label = labels


def retain_rollback_labels_8616(source: object, snapshot: CFunction, memo: Mapping[int, object]) -> None:
    """Keep a private copy while the live generator continues to be mutated."""
    labels = _copied_registry_8616(source, memo)
    if labels is not None:
        snapshot.tags = dict(snapshot.tags or {})
        snapshot.tags[_BINDINGS] = _LabelBindings8616(snapshot, labels)


def restore_rollback_labels_8616(codegen: object, snapshot: CFunction) -> None:
    """Restore only the registry that was captured with this exact tree."""
    if snapshot.tags:
        binding = snapshot.tags.pop(_BINDINGS, None)
        if isinstance(binding, _LabelBindings8616) and binding.root is snapshot:
            cast(_LabelRegistry8616, codegen).map_addr_to_label = binding.labels
