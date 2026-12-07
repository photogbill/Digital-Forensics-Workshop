# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Android Binary XML (ABX) — decoded to the same tree plain XML gives.

Android 12+ writes `packages.xml`, `users/*.xml`, settings, runtime
permissions and more through `BinaryXmlSerializer` instead of text. The
format (AOSP `com.android.internal.util.BinaryXmlSerializer`, documented in
its source comments) is:

* magic `ABX\\0`;
* then tokens. Each token is one byte: the low nibble is the
  XmlPullParser event (START_DOCUMENT 0, END_DOCUMENT 1, START_TAG 2,
  END_TAG 3, TEXT 4, CDSECT 5, ENTITY_REF 6, IGNORABLE_WHITESPACE 7,
  PROCESSING_INSTRUCTION 8, COMMENT 9, DOCDECL 10, ATTRIBUTE 15) and the
  high nibble the data type (NULL 1, STRING 2, STRING_INTERNED 3,
  BYTES_HEX 4, BYTES_BASE64 5, INT 6, INT_HEX 7, LONG 8, LONG_HEX 9,
  FLOAT 10, DOUBLE 11, BOOLEAN_TRUE 12, BOOLEAN_FALSE 13);
* big-endian (`DataOutput`): strings are a u16 length + modified UTF-8;
  an interned string is a u16 index, or 0xFFFF followed by a new string
  that joins the table; bytes are a u16 length + raw bytes.

Attributes become strings exactly as the text serializer would write them
(int decimal, hex lower-case without `0x`, booleans `true`/`false`, bytes
hex or base64), so one set of parsers serves both forms. `parse_xml(data)`
takes either.
"""

from __future__ import annotations

import base64
import logging
import struct
import xml.etree.ElementTree as ET

log = logging.getLogger(__name__)

MAGIC = b"ABX\x00"

START_DOCUMENT, END_DOCUMENT, START_TAG, END_TAG, TEXT, CDSECT, ENTITY_REF, \
    IGNORABLE_WHITESPACE, PROCESSING_INSTRUCTION, COMMENT, DOCDECL = range(11)
ATTRIBUTE = 15

T_NULL, T_STRING, T_INTERNED, T_HEX, T_B64, T_INT, T_INT_HEX, T_LONG, \
    T_LONG_HEX, T_FLOAT, T_DOUBLE, T_TRUE, T_FALSE = range(1, 14)


class AbxError(ValueError):
    """Not decodable as ABX."""


class _Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.i = len(MAGIC)
        self.pool: list = []

    def take(self, n):
        if self.i + n > len(self.d):
            raise AbxError(f"truncated at offset {self.i}")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def utf(self):
        n = self.u16()
        raw = self.take(n)
        # modified UTF-8: NUL is C0 80; supplementary characters arrive as
        # surrogate pairs, re-joined through a UTF-16 round trip
        raw = raw.replace(b"\xc0\x80", b"\x00")
        try:
            return raw.decode("utf-8", "surrogatepass").encode(
                "utf-16", "surrogatepass").decode("utf-16")
        except UnicodeError:
            return raw.decode("utf-8", "replace")

    def interned(self):
        idx = self.u16()
        if idx == 0xFFFF:
            s = self.utf()
            self.pool.append(s)
            return s
        if idx >= len(self.pool):
            raise AbxError(f"interned index {idx} beyond table "
                           f"({len(self.pool)})")
        return self.pool[idx]

    def value(self, typ):
        if typ == T_NULL:
            return None
        if typ == T_STRING:
            return self.utf()
        if typ == T_INTERNED:
            return self.interned()
        if typ == T_HEX:
            return self.take(self.u16()).hex()
        if typ == T_B64:
            return base64.b64encode(self.take(self.u16())).decode("ascii")
        if typ == T_INT:
            return str(struct.unpack(">i", self.take(4))[0])
        if typ == T_INT_HEX:
            return format(struct.unpack(">I", self.take(4))[0], "x")
        if typ == T_LONG:
            return str(struct.unpack(">q", self.take(8))[0])
        if typ == T_LONG_HEX:
            return format(struct.unpack(">Q", self.take(8))[0], "x")
        if typ == T_FLOAT:
            return repr(struct.unpack(">f", self.take(4))[0])
        if typ == T_DOUBLE:
            return repr(struct.unpack(">d", self.take(8))[0])
        if typ == T_TRUE:
            return "true"
        if typ == T_FALSE:
            return "false"
        raise AbxError(f"unknown data type {typ} at offset {self.i}")


def is_abx(data: bytes) -> bool:
    return data[:4] == MAGIC


def decode(data: bytes) -> ET.Element:
    """ABX bytes → the root Element. Raises AbxError on malformed input."""
    if not is_abx(data):
        raise AbxError("no ABX magic")
    r = _Reader(data)
    root = None
    stack: list = []
    while r.i < len(r.d):
        tok = r.u8()
        cmd, typ = tok & 0x0F, tok >> 4
        if cmd == ATTRIBUTE:
            if not stack:
                raise AbxError("attribute outside an element")
            name = r.interned()
            stack[-1].set(name, "" if (v := r.value(typ)) is None else v)
        elif cmd == START_TAG:
            el = ET.Element(r.interned())
            if stack:
                stack[-1].append(el)
            elif root is None:
                root = el
            stack.append(el)
        elif cmd == END_TAG:
            name = r.interned()
            if not stack or stack[-1].tag != name:
                raise AbxError(f"end tag {name!r} does not close "
                               f"{stack[-1].tag if stack else None!r}")
            stack.pop()
        elif cmd in (TEXT, CDSECT, IGNORABLE_WHITESPACE, ENTITY_REF):
            text = r.value(typ) or ""
            if stack and cmd != IGNORABLE_WHITESPACE:
                el = stack[-1]
                if len(el):
                    el[-1].tail = (el[-1].tail or "") + text
                else:
                    el.text = (el.text or "") + text
        elif cmd in (COMMENT, PROCESSING_INSTRUCTION, DOCDECL):
            r.value(typ)
        elif cmd == START_DOCUMENT:
            r.value(typ)
        elif cmd == END_DOCUMENT:
            r.value(typ)
            break
        else:
            raise AbxError(f"unknown token {tok:#x} at offset {r.i - 1}")
    if root is None:
        raise AbxError("no root element")
    return root


def parse_xml(data: bytes) -> tuple[ET.Element, str]:
    """Either form → (root, "abx" | "xml"). Raises ValueError if neither."""
    if is_abx(data):
        return decode(data), "abx"
    try:
        return ET.fromstring(data), "xml"
    except ET.ParseError as exc:
        raise ValueError(f"neither ABX nor well-formed XML: {exc}") from exc


# a writer, for tests (mirrors BinaryXmlSerializer) --------------------------

class Writer:
    """Build ABX bytes. Test fixtures only — never touches evidence."""

    def __init__(self):
        self.out = bytearray(MAGIC)
        self.pool: dict = {}
        self.out.append(START_DOCUMENT | T_NULL << 4)

    def _utf(self, s):
        b = s.encode("utf-8")
        self.out += struct.pack(">H", len(b)) + b

    def _interned(self, s):
        if s in self.pool:
            self.out += struct.pack(">H", self.pool[s])
        else:
            self.pool[s] = len(self.pool)
            self.out += b"\xff\xff"
            self._utf(s)

    def start(self, tag):
        self.out.append(START_TAG | T_INTERNED << 4)
        self._interned(tag)
        return self

    def end(self, tag):
        self.out.append(END_TAG | T_INTERNED << 4)
        self._interned(tag)
        return self

    def attr(self, name, value):
        if isinstance(value, bool):
            self.out.append(ATTRIBUTE | (T_TRUE if value else T_FALSE) << 4)
            self._interned(name)
        elif isinstance(value, int) and -2**31 <= value < 2**31:
            self.out.append(ATTRIBUTE | T_INT << 4)
            self._interned(name)
            self.out += struct.pack(">i", value)
        elif isinstance(value, int):
            self.out.append(ATTRIBUTE | T_LONG << 4)
            self._interned(name)
            self.out += struct.pack(">q", value)
        elif isinstance(value, bytes):
            self.out.append(ATTRIBUTE | T_HEX << 4)
            self._interned(name)
            self.out += struct.pack(">H", len(value)) + value
        else:
            self.out.append(ATTRIBUTE | T_INTERNED << 4)
            self._interned(name)
            self._interned(str(value))
        return self

    def text(self, s):
        self.out.append(TEXT | T_STRING << 4)
        self._utf(s)
        return self

    def done(self) -> bytes:
        self.out.append(END_DOCUMENT | T_NULL << 4)
        return bytes(self.out)
