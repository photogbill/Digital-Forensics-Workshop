# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Snappy block decompression, pure Python (the raw format, not framing).

Written from Google's published format description (format_description.txt):
a varint uncompressed length, then elements — literals (tag 00) and copies
with 1-, 2- or 4-byte offsets (tags 01, 10, 11). LevelDB compresses its
table blocks with it. Decompression only; malformed input raises
SnappyError rather than producing wrong bytes.
"""

from __future__ import annotations


class SnappyError(ValueError):
    """Not valid Snappy data."""


def _varint(buf, i):
    shift = result = 0
    while True:
        if i >= len(buf):
            raise SnappyError("truncated length")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7
        if shift > 35:
            raise SnappyError("length varint too long")


def decompress(buf: bytes) -> bytes:
    n, i = _varint(buf, 0)
    out = bytearray()
    end = len(buf)
    while i < end:
        tag = buf[i]
        i += 1
        kind = tag & 3
        if kind == 0:                                  # literal
            ln = tag >> 2
            if ln >= 60:
                extra = ln - 59
                if i + extra > end:
                    raise SnappyError("truncated literal length")
                ln = int.from_bytes(buf[i:i + extra], "little")
                i += extra
            ln += 1
            if i + ln > end:
                raise SnappyError("truncated literal")
            out += buf[i:i + ln]
            i += ln
            continue
        if kind == 1:
            if i >= end:
                raise SnappyError("truncated copy")
            ln = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | buf[i]
            i += 1
        elif kind == 2:
            if i + 2 > end:
                raise SnappyError("truncated copy")
            ln = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 2], "little")
            i += 2
        else:
            if i + 4 > end:
                raise SnappyError("truncated copy")
            ln = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 4], "little")
            i += 4
        if off == 0 or off > len(out):
            raise SnappyError(f"copy offset {off} outside output")
        start = len(out) - off
        for k in range(ln):                       # may overlap itself
            out.append(out[start + k])
    if len(out) != n:
        raise SnappyError(f"expected {n} bytes, produced {len(out)}")
    return bytes(out)


def compress_literal(data: bytes) -> bytes:
    """A valid Snappy stream of one literal per 60 bytes — for fixtures."""
    out = bytearray()
    n = len(data)
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            break
    for i in range(0, len(data), 60):
        chunk = data[i:i + 60]
        out.append((len(chunk) - 1) << 2)
        out += chunk
    return bytes(out)
