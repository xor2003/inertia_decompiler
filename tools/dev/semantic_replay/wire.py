"""Typed wire values and record codecs of the semantic-replay bundle.

Layer: Tooling/development harness.
Responsibility: encode and validate the portable values stored in bundle
records: bit vectors with width and hexadecimal value, memory cells with
space, offset, width, bytes and known mask, bundle identifiers, digests and
the declared fields of each record. Every decoder rejects an invalid width, a
malformed value, an unknown wire value, a missing field and an unknown field
with one typed bundle error instead of repairing the record. A record names
types by validated wire values only: nothing here deserializes an executable
object.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Mapping, Sequence
from enum import StrEnum
from typing import ClassVar, Protocol, Self, runtime_checkable

from . import SCHEMA_VERSION

__all__ = [
    "ATTEMPTS_8616",
    "ATTEMPT_8616",
    "BIT_VECTORS_8616",
    "BIT_VECTOR_8616",
    "BOOLEAN_8616",
    "COUNTS_8616",
    "DIGESTS_8616",
    "DIGEST_8616",
    "IDENTIFIERS_8616",
    "IDENTIFIER_8616",
    "INTEGER_8616",
    "LOGICAL_SPACES_8616",
    "MEMORY_CELLS_8616",
    "MILLISECONDS_8616",
    "NUMBER_8616",
    "SCHEMA_8616",
    "STRINGS_8616",
    "TEXTS_8616",
    "TEXT_8616",
    "BitVectorWire8616",
    "BundleError8616",
    "BundleErrorKind8616",
    "Codec8616",
    "EnumCodec8616",
    "Field8616",
    "ListCodec8616",
    "MemoryCellWire8616",
    "OptionalCodec8616",
    "PairCodec8616",
    "Record8616",
    "RecordCodec8616",
    "ScalarCodec8616",
    "boolean_wire_8616",
    "bundle_identifier_8616",
    "digest_wire_8616",
    "enum_wire_8616",
    "integer_wire_8616",
    "mapping_wire_8616",
    "number_wire_8616",
    "record_from_json_8616",
    "record_to_json_8616",
    "required_wire_8616",
    "string_list_wire_8616",
    "string_mapping_wire_8616",
    "text_wire_8616",
]

LOGICAL_SPACES_8616: tuple[str, ...] = ("cs", "ds", "es", "ss")
_WIDTHS_8616: frozenset[int] = frozenset({1, 8, 16, 32})
_BYTE_WIDTHS_8616: frozenset[int] = frozenset({1, 2})
_IDENTIFIER_8616: re.Pattern[str] = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ATTEMPT_ID_8616: re.Pattern[str] = re.compile(r"a[0-9]{4}")
_DIGEST_8616: re.Pattern[str] = re.compile(r"[0-9a-f]{64}")
_HEXADECIMAL_8616: re.Pattern[str] = re.compile(r"[0-9a-f]+")


class BundleErrorKind8616(StrEnum):
    """Typed defect of one rejected bundle record."""

    UNKNOWN_SCHEMA = "unknown_schema"
    MISSING_FIELD = "missing_field"
    UNKNOWN_FIELD = "unknown_field"
    INVALID_WIDTH = "invalid_width"
    INVALID_VALUE = "invalid_value"
    INVALID_IDENTIFIER = "invalid_identifier"
    ESCAPING_PATH = "escaping_path"
    MISSING_FILE = "missing_file"
    DIGEST_MISMATCH = "digest_mismatch"
    PUBLISH_CONFLICT = "publish_conflict"


class BundleError8616(ValueError):
    """One rejected bundle record with the kind of defect and where it was found."""

    kind: BundleErrorKind8616
    location: str
    detail: str

    def __init__(self, kind: BundleErrorKind8616, location: str, detail: str) -> None:
        """Keep the typed kind, the record location and the defect text of one rejection."""
        super().__init__(f"{kind.value} at {location}: {detail}")
        self.kind = kind
        self.location = location
        self.detail = detail


def bundle_identifier_8616(value: object, location: str) -> str:
    """Return one lower-case run, case or fixture identifier, refusing anything else."""
    if not isinstance(value, str) or _IDENTIFIER_8616.fullmatch(value) is None:
        raise BundleError8616(BundleErrorKind8616.INVALID_IDENTIFIER, location, f"{value!r} is not a bundle identifier")
    return value


def attempt_identifier_8616(value: object, location: str) -> str:
    """Return one attempt identifier: the letter ``a`` and four digits."""
    if not isinstance(value, str) or _ATTEMPT_ID_8616.fullmatch(value) is None:
        raise BundleError8616(BundleErrorKind8616.INVALID_IDENTIFIER, location, f"{value!r} is not an attempt identifier")
    return value


def digest_wire_8616(value: object, location: str) -> str:
    """Return one lower-case SHA-256 digest, refusing a malformed one."""
    if not isinstance(value, str) or _DIGEST_8616.fullmatch(value) is None:
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a SHA-256 digest")
    return value


def enum_wire_8616(wire_type: type[StrEnum], value: object, location: str) -> StrEnum:
    """Decode one validated enum wire value; an unknown value is rejected, never defaulted."""
    if not isinstance(value, str):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a wire value")
    try:
        return wire_type(value)
    except ValueError as error:
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"unknown {wire_type.__name__} value {value!r}") from error


def mapping_wire_8616(value: object, allowed: Sequence[str], location: str) -> dict[str, object]:
    """Return one JSON object whose keys are known, rejecting a non-object or an unknown field."""
    if not isinstance(value, dict):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, "expected a JSON object")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise BundleError8616(BundleErrorKind8616.UNKNOWN_FIELD, location, f"unknown fields {unknown}")
    return value


def required_wire_8616(record: Mapping[str, object], key: str, location: str) -> object:
    """Return one required field of a record."""
    if key not in record:
        raise BundleError8616(BundleErrorKind8616.MISSING_FIELD, location, f"missing required field {key!r}")
    return record[key]


def text_wire_8616(value: object, location: str) -> str:
    """Return one JSON string."""
    if not isinstance(value, str):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a string")
    return value


def integer_wire_8616(value: object, location: str) -> int:
    """Return one JSON integer; a Boolean is not an integer."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not an integer")
    return value


def number_wire_8616(value: object, location: str) -> float:
    """Return one JSON number as a float."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a number")
    return float(value)


def boolean_wire_8616(value: object, location: str) -> bool:
    """Return one JSON Boolean."""
    if not isinstance(value, bool):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a Boolean")
    return value


def string_list_wire_8616(value: object, location: str) -> tuple[str, ...]:
    """Return one JSON array of strings in order."""
    if not isinstance(value, list):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not an array")
    return tuple(text_wire_8616(item, f"{location}[{index}]") for index, item in enumerate(value))


def string_mapping_wire_8616(value: object, location: str) -> dict[str, str]:
    """Return one JSON object whose values are all strings."""
    if not isinstance(value, dict) or not all(isinstance(item, str) for item in value.values()):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a string mapping")
    return dict(value)


def _byte_text_8616(value: object, digits: int, location: str) -> str:
    """Return one hexadecimal byte string of an exact digit count."""
    if not isinstance(value, str) or len(value) != digits or _HEXADECIMAL_8616.fullmatch(value) is None:
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not {digits} hexadecimal digits")
    return value


@dataclasses.dataclass(frozen=True, )
class BitVectorWire8616:
    """One bit vector stored as its width and its hexadecimal value."""

    width: int
    value: int

    def __post_init__(self) -> None:
        """Refuse an unsupported width or a value wider than the vector."""
        if self.width not in _WIDTHS_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_WIDTH, "bit_vector.width", f"{self.width} is not a supported width")
        if not 0 <= self.value < (1 << self.width):
            raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, "bit_vector.hex", f"{self.value:#x} does not fit {self.width} bits")

    @property
    def digits(self) -> int:
        """Return the number of hexadecimal digits that carry the whole width."""
        return (self.width + 3) // 4

    @property
    def hex_value(self) -> str:
        """Return the zero-padded hexadecimal value of the full width."""
        return f"{self.value:0{self.digits}x}"

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this vector."""
        return {"width": self.width, "hex": self.hex_value}

    @classmethod
    def from_json(cls, value: object, location: str = "bit_vector") -> Self:
        """Decode one wire object, rejecting a wrong width or a malformed value."""
        record = mapping_wire_8616(value, ("width", "hex"), location)
        width = required_wire_8616(record, "width", location)
        if not isinstance(width, int) or isinstance(width, bool) or width not in _WIDTHS_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_WIDTH, f"{location}.width", f"{width!r} is not a supported width")
        digits = (width + 3) // 4
        return cls(width, int(_byte_text_8616(required_wire_8616(record, "hex", location), digits, f"{location}.hex"), 16))


@dataclasses.dataclass(frozen=True, )
class MemoryCellWire8616:
    """One memory access as logical space, offset, byte width, bytes and known mask."""

    space: str
    offset: BitVectorWire8616
    width: int
    data: bytes
    known_mask: int

    def __post_init__(self) -> None:
        """Refuse an unknown space, an unsupported byte width or a wrong-size payload."""
        if self.space not in LOGICAL_SPACES_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, "memory.space", f"{self.space!r} is not a logical space")
        if self.width not in _BYTE_WIDTHS_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_WIDTH, "memory.width", f"{self.width} is not a supported byte width")
        if len(self.data) != self.width or not 0 <= self.known_mask < (1 << (8 * self.width)):
            raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, "memory", "bytes and known mask must match the byte width")

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this cell."""
        return {
            "space": self.space, "offset": self.offset.to_json(), "width": self.width,
            "bytes": self.data.hex(), "known_mask": f"{self.known_mask:0{2 * self.width}x}",
        }

    @classmethod
    def from_json(cls, value: object, location: str = "memory") -> Self:
        """Decode one wire object, rejecting a bad space, width, payload or mask."""
        record = mapping_wire_8616(value, ("space", "offset", "width", "bytes", "known_mask"), location)
        space = required_wire_8616(record, "space", location)
        if not isinstance(space, str) or space not in LOGICAL_SPACES_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, f"{location}.space", f"{space!r} is not a logical space")
        width = required_wire_8616(record, "width", location)
        if not isinstance(width, int) or isinstance(width, bool) or width not in _BYTE_WIDTHS_8616:
            raise BundleError8616(BundleErrorKind8616.INVALID_WIDTH, f"{location}.width", f"{width!r} is not a supported byte width")
        digits = 2 * width
        return cls(
            space, BitVectorWire8616.from_json(required_wire_8616(record, "offset", location), f"{location}.offset"), width,
            bytes.fromhex(_byte_text_8616(required_wire_8616(record, "bytes", location), digits, f"{location}.bytes")),
            int(_byte_text_8616(required_wire_8616(record, "known_mask", location), digits, f"{location}.known_mask"), 16),
        )


@runtime_checkable
class Record8616(Protocol):
    """Shape every bundle record satisfies: declared fields and its wire object."""

    FIELDS: ClassVar[tuple[Field8616, ...]]

    def to_json(self) -> dict[str, object]:
        """Return the wire object of this record."""
        ...


class Codec8616(Protocol):
    """One wire codec: how a typed value is written and how it is validated on read."""

    def encode(self, value: object) -> object:
        """Return the JSON value of one typed field value."""
        ...

    def decode(self, value: object, location: str) -> object:
        """Return the typed value of one JSON value or raise one typed bundle error."""
        ...


type Decoder8616 = Callable[[object, str], object]
type Encoder8616 = Callable[[object], object]


class ScalarCodec8616:
    """Codec of one scalar or homogeneous JSON value."""

    def __init__(self, encoder: Encoder8616, decoder: Decoder8616) -> None:
        """Bind the encoder and the validating decoder of one scalar kind."""
        self._encoder = encoder
        self._decoder = decoder

    def encode(self, value: object) -> object:
        """Return the JSON value of one typed field value."""
        return self._encoder(value)

    def decode(self, value: object, location: str) -> object:
        """Return the typed value of one JSON value or raise one typed bundle error."""
        return self._decoder(value, location)


class OptionalCodec8616:
    """Codec of a field that is JSON ``null`` when absent."""

    def __init__(self, codec: Codec8616) -> None:
        """Wrap the codec used when the field is present."""
        self._codec = codec

    def encode(self, value: object) -> object:
        """Return ``None`` for an absent field, else the wrapped encoding."""
        return None if value is None else self._codec.encode(value)

    def decode(self, value: object, location: str) -> object:
        """Return ``None`` for a JSON ``null``, else the wrapped decoding."""
        return None if value is None else self._codec.decode(value, location)


class ListCodec8616:
    """Codec of a JSON array of uniformly coded items."""

    def __init__(self, codec: Codec8616) -> None:
        """Wrap the codec of the items."""
        self._codec = codec

    def encode(self, value: object) -> list[object]:
        """Return a JSON array in item order."""
        return [self._codec.encode(item) for item in _items_wire_8616(value)]

    def decode(self, value: object, location: str) -> tuple[object, ...]:
        """Return a tuple in item order."""
        items = required_list_wire_8616(value, location)
        return tuple(self._codec.decode(item, f"{location}[{index}]") for index, item in enumerate(items))


class EnumCodec8616:
    """Codec of one validated enum wire value."""

    def __init__(self, wire_type: type[StrEnum]) -> None:
        """Bind the enum whose values are the accepted wire values."""
        self._wire_type = wire_type

    def encode(self, value: object) -> str:
        """Return the wire value of one enum member."""
        if not isinstance(value, StrEnum):
            raise TypeError(f"expected a {self._wire_type.__name__} member, got {value!r}")
        return str(value.value)

    def decode(self, value: object, location: str) -> StrEnum:
        """Return the enum member of one wire value."""
        return enum_wire_8616(self._wire_type, value, location)


class RecordCodec8616:
    """Codec of one nested record."""

    def __init__(self, record_type: type[Record8616]) -> None:
        """Bind the record type whose fields declare the JSON object."""
        self._record_type = record_type

    def encode(self, value: object) -> dict[str, object]:
        """Return the wire object of one record."""
        if not isinstance(value, Record8616):
            raise TypeError(f"expected a {self._record_type.__name__}, got {value!r}")
        return value.to_json()

    def decode(self, value: object, location: str) -> Record8616:
        """Decode one record of the bound type."""
        return record_from_json_8616(self._record_type, value, location)


class PairCodec8616:
    """Codec of sorted name-and-value pairs stored as one JSON object."""

    def __init__(self, value_decoder: Decoder8616) -> None:
        """Bind the validating decoder of the values."""
        self._value_decoder = value_decoder

    def encode(self, value: object) -> dict[str, object]:
        """Return a JSON object from sorted pairs."""
        return _object_of_pairs_8616(value, lambda item: item)

    def decode(self, value: object, location: str) -> tuple[tuple[str, object], ...]:
        """Return the sorted pairs of one JSON object."""
        items = required_object_wire_8616(value, location)
        return tuple(sorted((name, self._value_decoder(item, f"{location}.{name}")) for name, item in items.items()))


@dataclasses.dataclass(frozen=True, )
class Field8616:
    """One declared record field: its JSON key and its wire codec."""

    key: str
    codec: Codec8616


def _items_wire_8616(value: object) -> tuple[object, ...]:
    """Return the items of one typed tuple field."""
    if not isinstance(value, tuple):
        raise TypeError(f"expected a tuple field, got {value!r}")
    return value


def _object_of_pairs_8616(value: object, encode: Encoder8616) -> dict[str, object]:
    """Return one JSON object from typed name-and-value pairs, refusing any other shape."""
    out: dict[str, object] = {}
    for pair in _items_wire_8616(value):
        if not isinstance(pair, tuple) or len(pair) != 2 or not isinstance(pair[0], str):
            raise TypeError(f"expected name-and-value pairs, got {value!r}")
        out[pair[0]] = encode(pair[1])
    return out


def _integer_value_8616(value: object) -> int:
    """Return one typed integer field value."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"expected an integer field, got {value!r}")
    return value


def _number_value_8616(value: object) -> float:
    """Return one typed number field value."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise TypeError(f"expected a number field, got {value!r}")
    return float(value)


def _wire_object_8616(value: object) -> dict[str, object]:
    """Return the wire object of one value that owns ``to_json``."""
    if not isinstance(value, BitVectorWire8616) and not isinstance(value, MemoryCellWire8616):
        raise TypeError(f"expected a bit vector or a memory cell, got {value!r}")
    return value.to_json()


def required_list_wire_8616(value: object, location: str) -> list[object]:
    """Return one JSON array."""
    if not isinstance(value, list):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not an array")
    return value


def required_object_wire_8616(value: object, location: str) -> dict[str, object]:
    """Return one JSON object of not yet checked keys."""
    if not isinstance(value, dict):
        raise BundleError8616(BundleErrorKind8616.INVALID_VALUE, location, f"{value!r} is not a JSON object")
    return value


def _schema_wire_8616(value: object, location: str) -> int:
    """Return the supported schema number, rejecting any other version."""
    schema = integer_wire_8616(value, location)
    if schema != SCHEMA_VERSION:
        raise BundleError8616(BundleErrorKind8616.UNKNOWN_SCHEMA, location, f"schema {schema} is not supported")
    return schema


def _bit_vectors_wire_8616(value: object, location: str) -> tuple[tuple[str, BitVectorWire8616], ...]:
    """Return the sorted bit vectors of one JSON object."""
    items = required_object_wire_8616(value, location)
    return tuple(sorted((name, BitVectorWire8616.from_json(item, f"{location}.{name}")) for name, item in items.items()))


SCHEMA_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: value, _schema_wire_8616)
INTEGER_8616: ScalarCodec8616 = ScalarCodec8616(_integer_value_8616, integer_wire_8616)
NUMBER_8616: ScalarCodec8616 = ScalarCodec8616(_number_value_8616, number_wire_8616)
BOOLEAN_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: bool(value), boolean_wire_8616)
TEXT_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: str(value), text_wire_8616)
IDENTIFIER_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: str(value), bundle_identifier_8616)
ATTEMPT_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: str(value), attempt_identifier_8616)
DIGEST_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: str(value), digest_wire_8616)
IDENTIFIERS_8616: ListCodec8616 = ListCodec8616(IDENTIFIER_8616)
ATTEMPTS_8616: ListCodec8616 = ListCodec8616(ATTEMPT_8616)
TEXTS_8616: ListCodec8616 = ListCodec8616(TEXT_8616)
STRINGS_8616: PairCodec8616 = PairCodec8616(text_wire_8616)
DIGESTS_8616: PairCodec8616 = PairCodec8616(digest_wire_8616)
COUNTS_8616: PairCodec8616 = PairCodec8616(integer_wire_8616)
MILLISECONDS_8616: PairCodec8616 = PairCodec8616(number_wire_8616)
BIT_VECTOR_8616: ScalarCodec8616 = ScalarCodec8616(_wire_object_8616, BitVectorWire8616.from_json)
BIT_VECTORS_8616: ScalarCodec8616 = ScalarCodec8616(lambda value: _object_of_pairs_8616(value, _wire_object_8616), _bit_vectors_wire_8616)
MEMORY_CELLS_8616: ListCodec8616 = ListCodec8616(ScalarCodec8616(_wire_object_8616, MemoryCellWire8616.from_json))


def record_to_json_8616(record: Record8616) -> dict[str, object]:
    """Return the wire object of one record declared with ``FIELDS``."""
    values = dict(vars(record))
    return {field.key: field.codec.encode(values[field.key]) for field in type(record).FIELDS}


def record_from_json_8616[R: Record8616](record_type: type[R], value: object, location: str) -> R:
    """Decode one declared record, rejecting an unknown field, a missing field or a bad value."""
    fields = record_type.FIELDS
    record = mapping_wire_8616(value, tuple(field.key for field in fields), location)
    decoded: dict[str, object] = {}
    for field in fields:
        if field.key not in record:
            if not isinstance(field.codec, OptionalCodec8616):
                raise BundleError8616(BundleErrorKind8616.MISSING_FIELD, location, f"missing required field {field.key!r}")
            decoded[field.key] = None
            continue
        decoded[field.key] = field.codec.decode(record[field.key], f"{location}.{field.key}")
    return record_type(**decoded)  # type: ignore[arg-type]
