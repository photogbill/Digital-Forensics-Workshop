# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""A schema-less protobuf wire reader, plus a tiny typed layer on top.

DFW_android_ingestion.md §3 / FORENSICS_PLAN §9.2: Android usagestats,
notification history and persistent properties, Google app payloads and
iOS Biome are all protobuf. No dependency: the wire format is small and
documented (varint, 64-bit, length-delimited, 32-bit; groups are obsolete
but still recognised).

`fields(buf)` yields every (number, wire type, value) of one message.
`message(buf)` groups them into {number: [values]}. `guess(buf)` decodes a
message of unknown schema to nested dicts, deciding for each length-delimited
value whether it is a sub-message, text or bytes — and SAYS that it guessed
(each guessed node carries `_guess` with a confidence), because a guessed
structure must never be reported as a known one.
"""

from __future__ import annotations

import struct

VARINT, I64, LEN, SGROUP, EGROUP, I32 = 0, 1, 2, 3, 4, 5


class ProtobufError(ValueError):
    """The bytes are not a well-formed protobuf message."""


def varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        if i >= len(buf):
            raise ProtobufError("truncated varint")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7
        if shift > 70:
            raise ProtobufError("varint too long")


def zigzag(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def signed64(n: int) -> int:
    """A varint written from a negative int64 arrives as a huge unsigned."""
    return n - (1 << 64) if n >= 1 << 63 else n


def fields(buf: bytes):
    """Yield (field number, wire type, value) for one message, in order."""
    i, end = 0, len(buf)
    while i < end:
        key, i = varint(buf, i)
        num, wt = key >> 3, key & 7
        if num == 0:
            raise ProtobufError("field number 0")
        if wt == VARINT:
            val, i = varint(buf, i)
        elif wt == I64:
            if i + 8 > end:
                raise ProtobufError("truncated 64-bit field")
            val = buf[i:i + 8]
            i += 8
        elif wt == LEN:
            n, i = varint(buf, i)
            if i + n > end:
                raise ProtobufError("truncated length-delimited field")
            val = buf[i:i + n]
            i += n
        elif wt == I32:
            if i + 4 > end:
                raise ProtobufError("truncated 32-bit field")
            val = buf[i:i + 4]
            i += 4
        elif wt in (SGROUP, EGROUP):
            val = None
        else:
            raise ProtobufError(f"wire type {wt}")
        yield num, wt, val


def message(buf: bytes) -> dict:
    out: dict = {}
    for num, _wt, val in fields(buf):
        out.setdefault(num, []).append(val)
    return out


# typed accessors over `message()` output ----------------------------------

def get_int(msg: dict, num: int, default=None, *, signed=True):
    vals = msg.get(num)
    if not vals:
        return default
    v = vals[-1]
    if isinstance(v, (bytes, bytearray)):
        if len(v) == 8:
            return struct.unpack("<q" if signed else "<Q", v)[0]
        if len(v) == 4:
            return struct.unpack("<i" if signed else "<I", v)[0]
        return default
    return signed64(v) if signed else v


def get_str(msg: dict, num: int, default=None):
    vals = msg.get(num)
    if not vals or not isinstance(vals[-1], (bytes, bytearray)):
        return default
    return bytes(vals[-1]).decode("utf-8", "replace")


def get_msgs(msg: dict, num: int) -> list:
    return [message(v) for v in msg.get(num, [])
            if isinstance(v, (bytes, bytearray))]


def get_strs(msg: dict, num: int) -> list:
    return [bytes(v).decode("utf-8", "replace") for v in msg.get(num, [])
            if isinstance(v, (bytes, bytearray))]


def get_double(msg: dict, num: int, default=None):
    vals = msg.get(num)
    if not vals or not isinstance(vals[-1], (bytes, bytearray)):
        return default
    v = vals[-1]
    return struct.unpack("<d", v)[0] if len(v) == 8 else (
        struct.unpack("<f", v)[0] if len(v) == 4 else default)


# schema-less guessing ------------------------------------------------------

def _printable(b: bytes) -> bool:
    try:
        text = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(text) and sum(c.isprintable() or c in "\r\n\t"
                              for c in text) / len(text) > 0.95


def guess(buf: bytes, depth: int = 0, max_depth: int = 8) -> dict:
    """Decode without a schema. Each LEN value is tried as a sub-message
    first (only if it parses completely and is not plausibly text), then
    text, then bytes. Every node says it was guessed."""
    out: dict = {"_guess": "schema-less decode"}
    for num, wt, val in fields(buf):
        if wt == LEN:
            node = None
            if depth < max_depth and val and not _printable(val):
                try:
                    node = guess(val, depth + 1, max_depth)
                    node["_guess"] = "sub-message (parsed completely)"
                except ProtobufError:
                    node = None
            if node is None:
                node = (val.decode("utf-8") if _printable(val)
                        else {"bytes_hex": val.hex()[:256], "length": len(val)})
        elif wt == VARINT:
            node = signed64(val)
        elif wt == I64:
            node = {"i64": struct.unpack("<q", val)[0],
                    "double": struct.unpack("<d", val)[0]}
        elif wt == I32:
            node = {"i32": struct.unpack("<i", val)[0],
                    "float": struct.unpack("<f", val)[0]}
        else:
            node = {"group_marker": wt}
        out.setdefault(str(num), []).append(node)
    return out


# writing (tests and fixtures only — no writer of evidence) -------------------

def enc_varint(n: int) -> bytes:
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def enc_field(num: int, value) -> bytes:
    """Encode one field: int → varint, bytes/str → length-delimited."""
    if isinstance(value, bool):
        value = int(value)
    if isinstance(value, int):
        return enc_varint(num << 3 | VARINT) + enc_varint(value)
    if isinstance(value, str):
        value = value.encode("utf-8")
    return enc_varint(num << 3 | LEN) + enc_varint(len(value)) + bytes(value)
