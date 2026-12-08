# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The text inside an iMessage `attributedBody` (NSArchiver typedstream).

From iOS 16 (and many messages before), `message.text` is often NULL and the
words exist only in `attributedBody`: an NSAttributedString archived with
NSArchiver's "typedstream" format (`streamtyped` header). The plain string is
the NSString/NSMutableString object in it: after the class name, a `+`
(0x2B, "C string follows") then a length — one byte below 0x80, or 0x81 then
a 2-byte little-endian length, or 0x82 then 4 bytes — then UTF-8.

Only the string is read; formatting runs, mentions and link previews are
not. If the shape is not found, the result is None and the caller says so —
never a guess.
"""

from __future__ import annotations

import struct

MARKERS = (b"NSString", b"NSMutableString")


def attributed_text(blob) -> str | None:
    if not blob or not isinstance(blob, (bytes, bytearray, memoryview)):
        return None
    b = bytes(blob)
    if b"streamtyped" not in b[:32]:
        return None
    for marker in MARKERS:
        i = b.find(marker)
        while i >= 0:
            text = _string_after(b, i + len(marker))
            if text is not None:
                return text
            i = b.find(marker, i + 1)
    return None


def _string_after(b: bytes, start: int) -> str | None:
    j = b.find(b"\x2b", start, start + 16)
    if j < 0:
        return None
    k = j + 1
    if k >= len(b):
        return None
    n = b[k]
    k += 1
    if n == 0x81:
        if k + 2 > len(b):
            return None
        n = struct.unpack_from("<H", b, k)[0]
        k += 2
    elif n == 0x82:
        if k + 4 > len(b):
            return None
        n = struct.unpack_from("<I", b, k)[0]
        k += 4
    elif n >= 0x80:
        return None
    raw = b[k:k + n]
    if len(raw) != n:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")
