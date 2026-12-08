# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""What is inside a compressed file — read-only, in memory, nothing written.

CLI `decompress-info FILE`: zstd (`.zst`), LZ4 frames (`.lz4`), lzop
(`.lzo`), and the standard library's gzip / bzip2 / xz, identified by magic
number (never by extension). Decodes under a cap and reports the format, the
sizes, the SHA-256 and MD5 of the CONTENTS and what the contents are (by
signature). For an examiner meeting `*.zst` app caches, `*.lz4` blobs or
logs rotated by lzop on a Linux box or a phone.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import logging
import lzma
import struct
import time

from .. import blocker, filetype
from ._err import DecompressError
from .lz4 import FRAME_MAGIC, lz4_frame
from .lzo import lzo1x
from .zstd import MAGIC as ZSTD_MAGIC, zstd_decompress

log = logging.getLogger(__name__)

LZOP_MAGIC = b"\x89LZO\x00\r\n\x1a\n"
DEFAULT_CAP = 1 << 30


def lzop(data: bytes, cap: int = DEFAULT_CAP) -> bytes:
    """An lzop file (header, then LZO1X blocks with optional Adler/CRC)."""
    if not data.startswith(LZOP_MAGIC):
        raise DecompressError("not an lzop file")
    try:
        i = 9
        version = struct.unpack_from(">H", data, i)[0]
        i += 6                                      # version, lib, needed
        i += 2 if version >= 0x0940 else 1          # method (+ level)
        flags = struct.unpack_from(">I", data, i)[0]
        i += 4
        if flags & 0x800:
            i += 4                                  # filter
        i += 8 + (4 if version >= 0x0940 else 0)    # mode, mtime (+ high)
        i += 1 + data[i] + 4                        # name, header checksum
        out = bytearray()
        while True:
            dl = struct.unpack_from(">I", data, i)[0]
            i += 4
            if dl == 0:
                return bytes(out)
            sl = struct.unpack_from(">I", data, i)[0]
            i += 4
            i += (4 if flags & 0x1 else 0) + (4 if flags & 0x100 else 0)
            if sl < dl:
                i += (4 if flags & 0x2 else 0) + (4 if flags & 0x200 else 0)
            block = data[i:i + sl]
            i += sl
            out += lzo1x(block, cap=dl) if sl < dl else block
            if len(out) > cap:
                raise DecompressError(f"lzop: output over the {cap}-byte cap")
    except (IndexError, struct.error) as exc:
        raise DecompressError(f"lzop: malformed ({exc})") from exc


def sniff(head: bytes) -> str | None:
    if len(head) >= 4:
        m = struct.unpack_from("<I", head, 0)[0]
        if m == ZSTD_MAGIC or m & 0xFFFFFFF0 == 0x184D2A50:
            return "zstd" if m == ZSTD_MAGIC else "skippable-frame"
        if m == FRAME_MAGIC:
            return "lz4"
    if head.startswith(LZOP_MAGIC):
        return "lzop"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    return None


def describe_file(path, cap: int = DEFAULT_CAP) -> dict:
    t0 = time.monotonic()
    with blocker.open_evidence(path) as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise DecompressError(f"{path}: over the {cap}-byte read cap")
    fmt = sniff(data[:16])
    out = {"path": str(path), "format": fmt, "compressed_bytes": len(data)}
    if fmt is None:
        out["error"] = "not a compressed format this reads (by magic number)"
        return out
    try:
        if fmt in ("zstd", "skippable-frame"):
            plain = zstd_decompress(data, cap=cap)
        elif fmt == "lz4":
            plain = lz4_frame(data, cap=cap)
        elif fmt == "lzop":
            plain = lzop(data, cap=cap)
        elif fmt == "gzip":
            plain = gzip.decompress(data)
        elif fmt == "bzip2":
            plain = bz2.decompress(data)
        else:
            plain = lzma.decompress(data)
    except (DecompressError, OSError, EOFError, lzma.LZMAError) as exc:
        out["error"] = str(exc)
        log.warning("decompress-info %s: %s", path, exc)
        return out
    res = filetype.identify(plain[:filetype.HEAD_BYTES], name="",
                            size=len(plain))
    out.update(content_bytes=len(plain),
               content_sha256=hashlib.sha256(plain).hexdigest(),
               content_md5=hashlib.md5(plain).hexdigest(),
               content_type=res.label, content_family=res.family,
               seconds=round(time.monotonic() - t0, 2),
               checks=("lz4 header/block/content xxHash32" if fmt == "lz4"
                       else "zstd content xxHash64 (when the frame has one)"
                       if fmt == "zstd" else "lzop blocks decoded"
                       if fmt == "lzop" else "standard library's own"))
    log.info("decompress-info %s: %s %d -> %d bytes in %.2fs", path, fmt,
             len(data), len(plain), out["seconds"])
    return out
