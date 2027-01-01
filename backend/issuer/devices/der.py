"""A small, strict DER reader for the Android attestation extension.

Only what KeyDescription parsing needs: tag/length/value splitting plus the
universal types INTEGER, ENUMERATED, BOOLEAN, OCTET STRING, NULL, SEQUENCE,
and SET. It rejects indefinite lengths, non-minimal length and tag encodings,
and trailing bytes, so malformed or ambiguous input never parses.
"""

from __future__ import annotations

from dataclasses import dataclass

UNIVERSAL, CONTEXT = 0, 2
INTEGER, OCTET_STRING, NULL, ENUMERATED, SEQUENCE, SET, BOOLEAN = 2, 4, 5, 10, 16, 17, 1

_MAX_LENGTH_BYTES = 4
_MAX_TAG_BYTES = 4


class DerError(ValueError):
    """The bytes are not valid DER for the expected structure."""


@dataclass(frozen=True)
class Tlv:
    tag_class: int
    constructed: bool
    number: int
    value: bytes

    def is_universal(self, number: int) -> bool:
        return self.tag_class == UNIVERSAL and self.number == number


def _read(data: bytes, offset: int) -> tuple[Tlv, int]:
    if offset >= len(data):
        raise DerError("Unexpected end of data.")
    first = data[offset]
    offset += 1
    tag_class, constructed, number = first >> 6, bool(first & 0x20), first & 0x1F

    if number == 0x1F:  # high-tag-number form
        number = 0
        for index in range(_MAX_TAG_BYTES + 1):
            if offset >= len(data) or index == _MAX_TAG_BYTES:
                raise DerError("Bad tag number.")
            byte = data[offset]
            offset += 1
            if index == 0 and byte == 0x80:
                raise DerError("Non-minimal tag number.")
            number = (number << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
        if number < 0x1F:
            raise DerError("Non-minimal tag number.")

    if offset >= len(data):
        raise DerError("Missing length.")
    length = data[offset]
    offset += 1
    if length == 0x80:
        raise DerError("Indefinite length is not DER.")
    if length & 0x80:
        count = length & 0x7F
        if count > _MAX_LENGTH_BYTES or offset + count > len(data):
            raise DerError("Bad length.")
        raw = data[offset : offset + count]
        offset += count
        if raw[0] == 0:
            raise DerError("Non-minimal length.")
        length = int.from_bytes(raw, "big")
        if length < 0x80:
            raise DerError("Non-minimal length.")
    end = offset + length
    if end > len(data):
        raise DerError("Value runs past the end of data.")
    return Tlv(tag_class, constructed, number, data[offset:end]), end


def parse_single(data: bytes) -> Tlv:
    tlv, end = _read(data, 0)
    if end != len(data):
        raise DerError("Trailing bytes after value.")
    return tlv


def parse_contents(data: bytes) -> list[Tlv]:
    items, offset = [], 0
    while offset < len(data):
        tlv, offset = _read(data, offset)
        items.append(tlv)
    return items


def expect(tlv: Tlv, number: int) -> Tlv:
    if not tlv.is_universal(number):
        raise DerError(f"Expected universal type {number}, got {tlv.number}.")
    if tlv.constructed != (number in (SEQUENCE, SET)):
        raise DerError("Wrong primitive/constructed form.")
    return tlv


def as_int(tlv: Tlv) -> int:
    if not (tlv.is_universal(INTEGER) or tlv.is_universal(ENUMERATED)):
        raise DerError("Expected INTEGER or ENUMERATED.")
    if not tlv.value:
        raise DerError("Empty integer.")
    if len(tlv.value) > 1 and (
        (tlv.value[0] == 0 and not tlv.value[1] & 0x80)
        or (tlv.value[0] == 0xFF and tlv.value[1] & 0x80)
    ):
        raise DerError("Non-minimal integer.")
    return int.from_bytes(tlv.value, "big", signed=True)


def as_bool(tlv: Tlv) -> bool:
    expect(tlv, BOOLEAN)
    if tlv.value not in (b"\x00", b"\xff"):
        raise DerError("DER BOOLEAN must be 0x00 or 0xFF.")
    return tlv.value == b"\xff"


def as_octets(tlv: Tlv) -> bytes:
    return expect(tlv, OCTET_STRING).value


def as_null(tlv: Tlv) -> None:
    if expect(tlv, NULL).value:
        raise DerError("NULL must be empty.")


def as_int_set(tlv: Tlv) -> set[int]:
    return {as_int(item) for item in parse_contents(expect(tlv, SET).value)}
