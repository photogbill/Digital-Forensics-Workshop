# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""LevelDB, read without the library — live, overwritten and deleted keys.

Chrome/WebView Local Storage and IndexedDB, and many apps (Discord, Teams,
Slack, Electron/WebView apps) keep data in LevelDB. Its files, from the
published format (leveldb/doc/log_format.md, table_format.md):

* **`*.log`** — the write-ahead log: 32 KiB blocks of records (crc, length,
  type FULL/FIRST/MIDDLE/LAST); each record a WriteBatch (sequence, count,
  then PUT key value / DELETE key).
* **`*.ldb` / `*.sst`** — sorted tables: data blocks (prefix-compressed
  entries + restart array + 5-byte trailer saying raw or Snappy), an index
  block, and a 48-byte footer with the magic 0xdb4775248b80fb57. Keys are
  INTERNAL keys: user key + 8 bytes (sequence << 8 | type; type 1 = value,
  0 = deletion).

`read_dir(files)` returns every record from every file — with its sequence
number, whether it is a value or a deletion, and which file it came from —
so an overwritten value and a deleted key are visible beside the live one.
Nothing is merged away: that is the point.
"""

from __future__ import annotations

import logging
import struct

from . import snappy

log = logging.getLogger(__name__)

MAGIC = 0xdb4775248b80fb57
BLOCK = 32768
FULL, FIRST, MIDDLE, LAST = 1, 2, 3, 4


class LevelDBError(ValueError):
    """Not readable as LevelDB."""


def _varint(buf, i):
    shift = result = 0
    while True:
        if i >= len(buf):
            raise LevelDBError("truncated varint")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7
        if shift > 63:
            raise LevelDBError("varint too long")


def _slice(buf, i):
    n, i = _varint(buf, i)
    if i + n > len(buf):
        raise LevelDBError("truncated slice")
    return buf[i:i + n], i + n


# -- the log -------------------------------------------------------------------

def log_records(data: bytes):
    """Yield (offset, payload) for every complete logical record."""
    pending, start = bytearray(), None
    for b0 in range(0, len(data), BLOCK):
        block = data[b0:b0 + BLOCK]
        i = 0
        while i + 7 <= len(block):
            length = struct.unpack_from("<H", block, i + 4)[0]
            rtype = block[i + 6]
            if rtype == 0 and length == 0:
                break                                 # zero padding
            payload = block[i + 7:i + 7 + length]
            if len(payload) < length:
                break
            off = b0 + i
            if rtype == FULL:
                yield off, bytes(payload)
                pending = bytearray()
            elif rtype == FIRST:
                pending, start = bytearray(payload), off
            elif rtype == MIDDLE:
                pending += payload
            elif rtype == LAST:
                pending += payload
                yield start, bytes(pending)
                pending = bytearray()
            i += 7 + length


def batch_entries(payload: bytes):
    """A WriteBatch → [(sequence, 'put'|'delete', key, value)]."""
    if len(payload) < 12:
        raise LevelDBError("short batch")
    seq, count = struct.unpack_from("<QI", payload, 0)
    i, out = 12, []
    for n in range(count):
        tag = payload[i]
        i += 1
        key, i = _slice(payload, i)
        if tag == 1:
            val, i = _slice(payload, i)
            out.append((seq + n, "put", key, val))
        elif tag == 0:
            out.append((seq + n, "delete", key, None))
        else:
            raise LevelDBError(f"batch tag {tag}")
    return out


def read_log(data: bytes, source: str = "") -> list:
    out = []
    for off, payload in log_records(data):
        try:
            for seq, op, key, val in batch_entries(payload):
                out.append({"seq": seq, "state": op, "key": key, "value": val,
                            "file": source, "offset": off, "from": "log"})
        except LevelDBError as exc:
            log.warning("%s @%d: %s", source, off, exc)
    return out


# -- tables --------------------------------------------------------------------

def _block_entries(block: bytes):
    if len(block) < 4:
        return
    nrest = struct.unpack_from("<I", block, len(block) - 4)[0]
    limit = len(block) - 4 - 4 * nrest
    if limit < 0:
        raise LevelDBError("bad restart count")
    i, last = 0, b""
    while i < limit:
        shared, i = _varint(block, i)
        unshared, i = _varint(block, i)
        vlen, i = _varint(block, i)
        key = last[:shared] + block[i:i + unshared]
        i += unshared
        val = block[i:i + vlen]
        i += vlen
        last = key
        yield key, val


def _read_block(data, handle):
    off, i = _varint(handle, 0)
    size, _ = _varint(handle, i)
    raw = data[off:off + size]
    trailer = data[off + size:off + size + 5]
    if len(raw) < size or len(trailer) < 5:
        raise LevelDBError("block outside the file")
    if trailer[0] == 1:
        return snappy.decompress(raw)
    if trailer[0] == 0:
        return raw
    raise LevelDBError(f"block compression {trailer[0]}")


def read_table(data: bytes, source: str = "") -> list:
    if len(data) < 48:
        raise LevelDBError("too short for a table")
    footer = data[-48:]
    if struct.unpack_from("<Q", footer, 40)[0] != MAGIC:
        raise LevelDBError("no table magic")
    _mi_off, i = _varint(footer, 0)
    _mi_size, i = _varint(footer, i)
    idx_off, j = _varint(footer, i)
    idx_size, _ = _varint(footer, j)
    index = _read_block(data, _enc(idx_off) + _enc(idx_size))
    out = []
    for _k, handle in _block_entries(index):
        try:
            block = _read_block(data, handle)
        except (LevelDBError, snappy.SnappyError) as exc:
            log.warning("%s: block unreadable: %s", source, exc)
            continue
        for ikey, val in _block_entries(block):
            if len(ikey) < 8:
                continue
            tagnum = struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]
            out.append({"seq": tagnum >> 8,
                        "state": "put" if tagnum & 0xFF == 1 else "delete",
                        "key": ikey[:-8], "value": val if tagnum & 0xFF == 1
                        else None, "file": source, "offset": None,
                        "from": "table"})
    return out


def _enc(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def read_dir(files: dict) -> list:
    """{name: bytes} of one LevelDB folder → every record, newest first,
    each marked `live` when it is the newest record for its key."""
    rows = []
    for name, data in files.items():
        try:
            if name.endswith(".log"):
                rows += read_log(data, name)
            elif name.endswith((".ldb", ".sst")):
                rows += read_table(data, name)
        except (LevelDBError, snappy.SnappyError) as exc:
            log.warning("%s: %s", name, exc)
    rows.sort(key=lambda r: r["seq"], reverse=True)
    seen = set()
    for r in rows:
        r["live"] = r["key"] not in seen and r["state"] == "put"
        r["superseded"] = r["key"] in seen
        seen.add(r["key"])
    return rows


# -- a writer, for fixtures -----------------------------------------------------

def write_log(entries, seq: int = 1) -> bytes:
    """One WriteBatch per entry, each a FULL record. Fixtures only."""
    out = bytearray()
    for op, key, val in entries:
        body = struct.pack("<QI", seq, 1)
        if op == "put":
            body += b"\x01" + _enc(len(key)) + key + _enc(len(val)) + val
        else:
            body += b"\x00" + _enc(len(key)) + key
        seq += 1
        out += struct.pack("<IHB", 0, len(body), FULL) + body
    return bytes(out)


def write_table(entries, seq: int = 100) -> bytes:
    """A one-data-block .ldb with a Snappy-compressed block. Fixtures only.
    `entries` = [(key, value or None for a deletion)], written in key order."""
    def block(items):
        body = bytearray()
        for k, v in items:
            body += _enc(0) + _enc(len(k)) + _enc(len(v)) + k + v
        body += struct.pack("<I", 0) + struct.pack("<I", 1)  # one restart @0
        return bytes(body)
    items = []
    for n, (k, v) in enumerate(sorted(entries, key=lambda e: e[0])):
        tag = (seq + n) << 8 | (1 if v is not None else 0)
        items.append((k + struct.pack("<Q", tag), v or b""))
    out = bytearray()
    data_block = snappy.compress_literal(block(items))
    data_handle = _enc(0) + _enc(len(data_block))
    out += data_block + b"\x01" + b"\x00" * 4
    meta = block([])
    meta_handle = _enc(len(out)) + _enc(len(meta))
    out += meta + b"\x00" * 5
    index = block([(items[-1][0], data_handle)])
    index_handle = _enc(len(out)) + _enc(len(index))
    out += index + b"\x00" * 5
    footer = (meta_handle + index_handle).ljust(40, b"\x00")
    out += footer + struct.pack("<Q", MAGIC)
    return bytes(out)
