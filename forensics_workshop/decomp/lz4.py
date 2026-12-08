# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""LZ4 block and frame decoding (lz4 "Block format" and "Frame format"
specifications). Pure Python, decode only, with an output cap."""

from __future__ import annotations

import struct

from ._err import DecompressError
from .xxhash import xxh32

FRAME_MAGIC = 0x184D2204
SKIPPABLE = range(0x184D2A50, 0x184D2A60)
BLOCK_MAX = {4: 64 << 10, 5: 256 << 10, 6: 1 << 20, 7: 4 << 20}


def _lz4_block(src: bytes, cap: int = 1 << 30, prefix: bytes = b"") -> bytes:
    """One LZ4 block. `prefix` is earlier output a linked block may refer
    back into (frames with linked blocks); it is not returned."""
    out = bytearray(prefix)
    base = len(prefix)
    i, n = 0, len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise DecompressError("lz4: literal length runs off the end")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise DecompressError("lz4: literals run off the end")
        out += src[i:i + lit]
        i += lit
        if len(out) - base > cap:
            raise DecompressError(f"lz4: output over the {cap}-byte cap")
        if i >= n:
            break                               # the last sequence: no match
        if i + 2 > n:
            raise DecompressError("lz4: truncated match offset")
        off = src[i] | (src[i + 1] << 8)
        i += 2
        if off == 0 or off > len(out):
            raise DecompressError(f"lz4: bad match offset {off}")
        ml = token & 15
        if ml == 15:
            while True:
                if i >= n:
                    raise DecompressError("lz4: match length runs off the end")
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        start = len(out) - off
        if off >= ml:
            out += out[start:start + ml]
        else:                                   # overlapping: a repeat
            pat = bytes(out[start:])
            reps, rest = divmod(ml, off)
            out += pat * reps + pat[:rest]
        if len(out) - base > cap:
            raise DecompressError(f"lz4: output over the {cap}-byte cap")
    return bytes(out[base:])


def _lz4_frame(src: bytes, cap: int = 1 << 32, verify: bool = True) -> bytes:
    """Every frame in `src` (skippable frames skipped), concatenated."""
    out = bytearray()
    i = 0
    while i < len(src):
        if i + 4 > len(src):
            raise DecompressError("lz4: trailing bytes after the last frame")
        magic = struct.unpack_from("<I", src, i)[0]
        if magic in SKIPPABLE:
            size = struct.unpack_from("<I", src, i + 4)[0]
            i += 8 + size
            continue
        if magic != FRAME_MAGIC:
            raise DecompressError(f"lz4: not a frame (magic {magic:#x})")
        flg, bd = src[i + 4], src[i + 5]
        if flg >> 6 != 1:
            raise DecompressError("lz4: unsupported frame version")
        independent = bool(flg & 0x20)
        block_sum, has_size = bool(flg & 0x10), bool(flg & 0x08)
        content_sum, has_dict = bool(flg & 0x04), bool(flg & 0x01)
        j = i + 6
        size = None
        if has_size:
            size = struct.unpack_from("<Q", src, j)[0]
            j += 8
        if has_dict:
            j += 4                                # dictionary id: not supported
            raise DecompressError("lz4: frames with a dictionary are not read")
        if verify and (xxh32(src[i + 4:j]) >> 8) & 0xFF != src[j]:
            raise DecompressError("lz4: frame header checksum mismatch")
        j += 1
        bmax = BLOCK_MAX.get((bd >> 4) & 7, 4 << 20)
        frame = bytearray()
        while True:
            bsize = struct.unpack_from("<I", src, j)[0]
            j += 4
            if bsize == 0:
                break
            raw = bool(bsize & 0x80000000)
            bsize &= 0x7FFFFFFF
            data = src[j:j + bsize]
            if len(data) != bsize:
                raise DecompressError("lz4: truncated block")
            j += bsize
            if block_sum:
                if verify and struct.unpack_from("<I", src, j)[0] != xxh32(data):
                    raise DecompressError("lz4: block checksum mismatch")
                j += 4
            if raw:
                frame += data
            else:
                prefix = b"" if independent else bytes(frame[-65536:])
                frame += lz4_block(data, cap=bmax, prefix=prefix)
            if len(out) + len(frame) > cap:
                raise DecompressError(f"lz4: output over the {cap}-byte cap")
        if content_sum:
            if verify and struct.unpack_from("<I", src, j)[0] != xxh32(
                    bytes(frame)):
                raise DecompressError("lz4: content checksum mismatch")
            j += 4
        if size is not None and size != len(frame):
            raise DecompressError("lz4: content size mismatch")
        out += frame
        i = j
    return bytes(out)


def lz4_block(*args, **kwargs):
    """See `_lz4_block`; any slip on malformed input is a DecompressError."""
    try:
        return _lz4_block(*args, **kwargs)
    except DecompressError:
        raise
    except (IndexError, KeyError, TypeError, ValueError, struct.error,
            OverflowError, RecursionError) as exc:
        raise DecompressError(f"lz4_block: malformed input ({type(exc).__name__}: "
                              f"{exc})") from exc


def lz4_frame(*args, **kwargs):
    """See `_lz4_frame`; any slip on malformed input is a DecompressError."""
    try:
        return _lz4_frame(*args, **kwargs)
    except DecompressError:
        raise
    except (IndexError, KeyError, TypeError, ValueError, struct.error,
            OverflowError, RecursionError) as exc:
        raise DecompressError(f"lz4_frame: malformed input ({type(exc).__name__}: "
                              f"{exc})") from exc
