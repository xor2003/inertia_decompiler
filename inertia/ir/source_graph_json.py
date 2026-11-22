# cython: language_level=3, infer_types=True
"""Byte-exact JSON emission for already validated source-graph payloads.

Layer: IR.
Responsibility: preserve stdlib canonical JSON bytes while accelerating their
emission. The graph encoder owns input validation: payloads contain only its
scalar, list and dictionary records, not arbitrary JSON-serializable objects.
Schema, source digests and refusal policy remain owned by source_graph_binding.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import cast

import cython


@cython.ccall
def _load_encoder_8616() -> Callable[[object], bytes] | None:
    """Use angr's optional CPython codec without hiding a broken installation."""
    try:
        from msgspec.json import Encoder
    except ModuleNotFoundError as error:
        if error.name != "msgspec":
            raise
        return None
    # msgspec's C method lacks a precise callable return annotation.
    return cast(Callable[[object], bytes], Encoder(order="sorted").encode)


_encode_json = _load_encoder_8616()


@cython.ccall
def canonical_json_dumps_8616(payload: object) -> object:
    """Emit the validated graph exactly as compact, sorted stdlib JSON.

    UTF-8 text and DEL have different escaping in the accelerator. Accepted
    string subclasses and lone surrogates may also need stdlib handling.
    Retrying those boundaries preserves the old bytes and exception behavior;
    unrelated codec failures propagate. The graph's validators must run first,
    since the accelerator accepts other types outside this owner's domain.
    """
    if _encode_json is not None:
        try:
            raw = _encode_json(payload)
        except (TypeError, UnicodeEncodeError, RecursionError):
            # Subclasses, lone surrogates and recursion use stdlib's result,
            # including its own failure when the input cannot be serialized.
            pass
        else:
            if raw.isascii() and b"\x7f" not in raw:
                return raw.decode("ascii")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


_encode_json_presorted = None
if _load_encoder_8616() is not None:
    from msgspec.json import Encoder as _PresortedEncoder

    _encode_json_presorted = cast(
        Callable[[object], bytes], _PresortedEncoder().encode
    )


@cython.ccall
def canonical_json_dumps_presorted_8616(payload: object) -> object:
    """Emit identical bytes when every contained dict is already sorted.

    ``canonical_json_dumps_8616`` re-sorts every record in C on each call;
    owned payload builders now insert fields in sorted order, so the plain
    accelerator produces the same canonical bytes without re-sorting. The
    UTF-8/DEL escape fallback is preserved for byte and exception parity;
    callers without a sorted-insertion guarantee must keep the sorted
    variant.
    """
    if _encode_json_presorted is not None:
        try:
            raw = _encode_json_presorted(payload)
        except (TypeError, UnicodeEncodeError, RecursionError):
            pass
        else:
            if raw.isascii() and b"\x7f" not in raw:
                return raw.decode("ascii")
    return json.dumps(payload, separators=(",", ":"))
