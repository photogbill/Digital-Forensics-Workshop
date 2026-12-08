# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Zstandard decoding (RFC 8878), pure Python, decode only.

Frames (single or concatenated, skippable frames skipped), raw / RLE /
compressed blocks, Huffman-coded literals (1 or 4 streams, FSE-compressed or
direct weights, treeless reuse), FSE-coded sequences (predefined, RLE, FSE
and repeat table modes), repeat offsets, and the xxHash64 content checksum.
Dictionaries are refused with a plain reason. Output is capped.

Speed: pure Python — fine for F2FS clusters (16–256 KB) and modest `.zst`
files; a multi-GB `tar.zst` will be slow (minutes), and is logged as such.
"""

from __future__ import annotations

import struct

from ._err import DecompressError
from .xxhash import xxh64

MAGIC = 0xFD2FB528
SKIPPABLE_MASK = 0xFFFFFFF0
SKIPPABLE = 0x184D2A50


class ZstdError(DecompressError):
    """Corrupt or unsupported zstd data."""


# -- bit readers ---------------------------------------------------------------

class _Forward:
    def __init__(self, data: bytes, pos_bits: int = 0):
        self.d, self.pos = data, pos_bits

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        b = self.pos >> 3
        chunk = self.d[b:b + 8]
        v = (int.from_bytes(chunk, "little") >> (self.pos & 7)) & ((1 << n) - 1)
        self.pos += n
        if self.pos > len(self.d) * 8:
            raise ZstdError("bitstream overrun")
        return v


class _Backward:
    """Reads a stream from its end towards its start, MSB-first, as zstd's
    FSE/Huffman streams are written. The last byte's highest set bit is a
    padding marker."""

    def __init__(self, data: bytes):
        if not data or data[-1] == 0:
            raise ZstdError("bitstream without its end marker")
        self.d = data
        self.pos = (len(data) - 1) * 8 + data[-1].bit_length() - 1

    def _bits(self, lo: int, n: int) -> int:
        if lo < 0:                                 # past the start: zeros
            return self._bits(0, n + lo) << (-lo) if n + lo > 0 else 0
        b = lo >> 3
        v = int.from_bytes(self.d[b:b + 9], "little") >> (lo & 7)
        return v & ((1 << n) - 1)

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        self.pos -= n
        return self._bits(self.pos, n)

    def peek(self, n: int) -> int:
        return self._bits(self.pos - n, n)

    def skip(self, n: int) -> None:
        self.pos -= n

    @property
    def overflow(self) -> bool:
        return self.pos < 0


# -- FSE -----------------------------------------------------------------------

def _read_ncount(data: bytes, max_symbol: int, max_log: int):
    """FSE table description → (normalized counts, accuracy log, bytes used)."""
    br = _Forward(data)
    log = br.read(4) + 5
    if log > max_log:
        raise ZstdError(f"FSE accuracy log {log} over {max_log}")
    remaining = (1 << log) + 1
    threshold = 1 << log
    nbits = log + 1
    counts = []
    prev0 = False
    while remaining > 1 and len(counts) <= max_symbol:
        if prev0:
            while True:
                rep = br.read(2)
                counts.extend([0] * rep)
                if rep != 3:
                    break
            if len(counts) > max_symbol:
                break
        mx = (2 * threshold - 1) - remaining
        low = br.read(nbits - 1)
        if low < mx:
            count = low
        else:
            count = low | (br.read(1) << (nbits - 1))
            if count >= threshold:
                count -= mx
        count -= 1
        remaining -= -count if count < 0 else count
        counts.append(count)
        prev0 = count == 0
        while remaining < threshold:
            nbits -= 1
            threshold >>= 1
    if remaining != 1 or len(counts) > max_symbol + 1:
        raise ZstdError("bad FSE table description")
    return counts, log, (br.pos + 7) >> 3


def _build_fse(counts, log):
    """Decoding table: list of (symbol, nbits, baseline)."""
    size = 1 << log
    sym = [0] * size
    high = size - 1
    nxt = [0] * len(counts)
    for s, c in enumerate(counts):
        if c == -1:
            sym[high] = s
            high -= 1
            nxt[s] = 1
        else:
            nxt[s] = c
    step = (size >> 1) + (size >> 3) + 3
    mask = size - 1
    pos = 0
    for s, c in enumerate(counts):
        for _ in range(max(c, 0)):
            sym[pos] = s
            pos = (pos + step) & mask
            while pos > high:
                pos = (pos + step) & mask
    if pos != 0:
        raise ZstdError("FSE table spread did not close")
    table = []
    for u in range(size):
        s = sym[u]
        n = nxt[s]
        nxt[s] += 1
        nb = log - (n.bit_length() - 1)
        table.append((s, nb, (n << nb) - size))
    return table, log


def _rle_table(symbol):
    return [(symbol, 0, 0)], 0


LL_DEFAULT = ([4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2,
               2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1], 6)
ML_DEFAULT = ([1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
               1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
               1, 1, -1, -1, -1, -1, -1, -1, -1], 6)
OF_DEFAULT = ([1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
               1, 1, -1, -1, -1, -1, -1], 5)
_PRE = {}

LL_BASE = list(range(16)) + [16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256,
                              512, 1024, 2048, 4096, 8192, 16384, 32768, 65536]
LL_BITS = [0] * 16 + [1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13,
                      14, 15, 16]
ML_BASE = [n + 3 for n in range(32)] + [35, 37, 39, 41, 43, 47, 51, 59, 67, 83,
                                        99, 131, 259, 515, 1027, 2051, 4099,
                                        8195, 16387, 32771, 65539]
ML_BITS = [0] * 32 + [1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13,
                      14, 15, 16]


def _predefined(name):
    if name not in _PRE:
        counts, log = {"ll": LL_DEFAULT, "ml": ML_DEFAULT,
                       "of": OF_DEFAULT}[name]
        _PRE[name] = _build_fse(counts, log)
    return _PRE[name]


# -- Huffman --------------------------------------------------------------------

def _huffman_table(data: bytes):
    """Huffman tree description → ((decode table, max bits), bytes used)."""
    h = data[0]
    if h < 128:
        if h == 0 or 1 + h > len(data):
            raise ZstdError("bad Huffman weights header")
        blob = data[1:1 + h]
        counts, log, used = _read_ncount(blob, 255, 6)
        table, log = _build_fse(counts, log)
        br = _Backward(blob[used:])
        s1, s2 = br.read(log), br.read(log)
        weights = []
        while True:
            sym, nb, base = table[s1]
            weights.append(sym)
            s1 = base + br.read(nb)
            if br.overflow:
                weights.append(table[s2][0])
                break
            sym, nb, base = table[s2]
            weights.append(sym)
            s2 = base + br.read(nb)
            if br.overflow:
                weights.append(table[s1][0])
                break
            if len(weights) > 255:
                raise ZstdError("too many Huffman weights")
        used_total = 1 + h
    else:
        n = h - 127
        nbytes = (n + 1) // 2
        if 1 + nbytes > len(data):
            raise ZstdError("truncated Huffman weights")
        weights = []
        for k in range(n):
            b = data[1 + k // 2]
            weights.append(b >> 4 if k % 2 == 0 else b & 15)
        used_total = 1 + nbytes
    total = sum(1 << (w - 1) for w in weights if w)
    if total == 0:
        raise ZstdError("empty Huffman weights")
    max_bits = total.bit_length()
    rest = (1 << max_bits) - total
    if rest & (rest - 1):
        raise ZstdError("Huffman weights do not complete a tree")
    weights.append(rest.bit_length())
    if max_bits > 11:
        raise ZstdError(f"Huffman depth {max_bits} over 11")
    size = 1 << max_bits
    table = [None] * size
    pos = 0
    for w in range(1, max_bits + 1):
        for s, ws in enumerate(weights):
            if ws == w:
                n = 1 << (w - 1)
                entry = (s, max_bits + 1 - w)
                table[pos:pos + n] = [entry] * n
                pos += n
    if pos != size:
        raise ZstdError("Huffman table incomplete")
    return (table, max_bits), used_total


def _huffman_stream(data: bytes, huf, count: int) -> bytes:
    table, mb = huf
    br = _Backward(data)
    out = bytearray()
    for _ in range(count):
        s, nb = table[br.peek(mb)]
        out.append(s)
        br.skip(nb)
    if br.pos != 0:
        raise ZstdError("Huffman stream not fully consumed")
    return bytes(out)


# -- blocks ----------------------------------------------------------------------

class _Frame:
    def __init__(self, cap):
        self.cap = cap
        self.out = bytearray()
        self.huf = None
        self.tables = {"ll": None, "of": None, "ml": None}
        self.reps = [1, 4, 8]

    def literals(self, b: bytes):
        kind = b[0] & 3
        fmt = (b[0] >> 2) & 3
        if kind in (0, 1):
            if fmt in (0, 2):
                size, hdr = b[0] >> 3, 1
            elif fmt == 1:
                size, hdr = (b[0] | (b[1] << 8)) >> 4, 2
            else:
                size, hdr = (b[0] | (b[1] << 8) | (b[2] << 16)) >> 4, 3
            if kind == 0:
                lit = b[hdr:hdr + size]
                if len(lit) != size:
                    raise ZstdError("truncated raw literals")
                return lit, hdr + size
            return bytes([b[hdr]]) * size, hdr + 1
        bits, hdr = {0: (10, 3), 1: (10, 3), 2: (14, 4), 3: (18, 5)}[fmt]
        v = int.from_bytes(b[:hdr], "little")
        regen = (v >> 4) & ((1 << bits) - 1)
        comp = (v >> (4 + bits)) & ((1 << bits) - 1)
        streams = 1 if fmt == 0 else 4
        body = b[hdr:hdr + comp]
        if len(body) != comp:
            raise ZstdError("truncated compressed literals")
        if kind == 2:
            self.huf, used = _huffman_table(body)
            body = body[used:]
        elif self.huf is None:
            raise ZstdError("treeless literals with no previous tree")
        if streams == 1:
            lit = _huffman_stream(body, self.huf, regen)
        else:
            s1, s2, s3 = struct.unpack_from("<HHH", body, 0)
            each = (regen + 3) // 4
            parts, o = [], 6
            for k, sz in enumerate((s1, s2, s3, len(body) - 6 - s1 - s2 - s3)):
                parts.append(_huffman_stream(body[o:o + sz], self.huf,
                                             each if k < 3 else regen - 3 * each))
                o += sz
            lit = b"".join(parts)
        return lit, hdr + comp

    def _table(self, name, mode, b, o, max_sym, max_log):
        if mode == 0:
            self.tables[name] = _predefined(name)
        elif mode == 1:
            self.tables[name] = _rle_table(b[o])
            o += 1
        elif mode == 2:
            counts, log, used = _read_ncount(b[o:], max_sym, max_log)
            self.tables[name] = _build_fse(counts, log)
            o += used
        elif self.tables[name] is None:
            raise ZstdError(f"repeat {name} table with none before it")
        return o

    def compressed(self, b: bytes):
        lit, o = self.literals(b)
        n0 = b[o]
        if n0 == 0:
            nseq, o = 0, o + 1
        elif n0 < 128:
            nseq, o = n0, o + 1
        elif n0 < 255:
            nseq, o = ((n0 - 128) << 8) + b[o + 1], o + 2
        else:
            nseq, o = b[o + 1] + (b[o + 2] << 8) + 0x7F00, o + 3
        if nseq == 0:
            self._emit(lit)
            return
        modes = b[o]
        o += 1
        if modes & 3:
            raise ZstdError("reserved sequence mode bits set")
        o = self._table("ll", modes >> 6, b, o, 35, 9)
        o = self._table("of", (modes >> 4) & 3, b, o, 31, 8)
        o = self._table("ml", (modes >> 2) & 3, b, o, 52, 9)
        br = _Backward(b[o:])
        (llt, lll), (oft, ofl), (mlt, mll) = (self.tables["ll"],
                                              self.tables["of"],
                                              self.tables["ml"])
        sll, sof, sml = br.read(lll), br.read(ofl), br.read(mll)
        out, reps, lp = self.out, self.reps, 0
        for k in range(nseq):
            llc, _a, _b = llt[sll]
            ofc, _c, _d = oft[sof]
            mlc, _e, _f = mlt[sml]
            if ofc > 31:
                raise ZstdError("offset code over 31")
            ofv = (1 << ofc) + br.read(ofc)
            ml = ML_BASE[mlc] + br.read(ML_BITS[mlc])
            ll = LL_BASE[llc] + br.read(LL_BITS[llc])
            if ofv > 3:
                off = ofv - 3
                reps[2], reps[1], reps[0] = reps[1], reps[0], off
            else:
                idx = ofv + (1 if ll == 0 else 0)
                if idx == 1:
                    off = reps[0]
                elif idx == 2:
                    off = reps[1]
                    reps[1], reps[0] = reps[0], off
                elif idx == 3:
                    off = reps[2]
                    reps[2], reps[1], reps[0] = reps[1], reps[0], off
                else:
                    off = reps[0] - 1
                    if off <= 0:
                        raise ZstdError("repeat offset underflow")
                    reps[2], reps[1], reps[0] = reps[1], reps[0], off
            if lp + ll > len(lit):
                raise ZstdError("sequence wants more literals than there are")
            out += lit[lp:lp + ll]
            lp += ll
            if off > len(out):
                raise ZstdError("match offset before the start of the frame")
            start = len(out) - off
            if off >= ml:
                out += out[start:start + ml]
            else:
                pat = bytes(out[start:])
                q, r = divmod(ml, off)
                out += pat * q + pat[:r]
            if len(out) > self.cap:
                raise ZstdError(f"output over the {self.cap}-byte cap")
            if k + 1 < nseq:
                _s, nb, base = llt[sll]
                sll = base + br.read(nb)
                _s, nb, base = mlt[sml]
                sml = base + br.read(nb)
                _s, nb, base = oft[sof]
                sof = base + br.read(nb)
        if br.pos != 0:
            raise ZstdError("sequence bitstream not fully consumed")
        self._emit(lit[lp:])

    def _emit(self, data):
        self.out += data
        if len(self.out) > self.cap:
            raise ZstdError(f"output over the {self.cap}-byte cap")


def _zstd_decompress(src: bytes, cap: int = 1 << 32,
                    verify: bool = True) -> bytes:
    """Every frame in `src`, concatenated (skippable frames skipped)."""
    src = bytes(src)
    out = bytearray()
    i = 0
    while i < len(src):
        if i + 4 > len(src):
            raise ZstdError("trailing bytes after the last frame")
        magic = struct.unpack_from("<I", src, i)[0]
        if magic & SKIPPABLE_MASK == SKIPPABLE:
            size = struct.unpack_from("<I", src, i + 4)[0]
            i += 8 + size
            continue
        if magic != MAGIC:
            raise ZstdError(f"not a zstd frame (magic {magic:#x})")
        fhd = src[i + 4]
        j = i + 5
        single = bool(fhd & 0x20)
        checksum = bool(fhd & 0x04)
        did = fhd & 3
        if fhd & 0x08:
            raise ZstdError("reserved frame-header bit set")
        if not single:
            j += 1                                 # window descriptor
        if did:
            dsize = (0, 1, 2, 4)[did]
            if int.from_bytes(src[j:j + dsize], "little"):
                raise ZstdError("frame needs a dictionary — not read here")
            j += dsize
        fcs_code = fhd >> 6
        fcs_size = (1 if single else 0, 2, 4, 8)[fcs_code]
        content = None
        if fcs_size:
            content = int.from_bytes(src[j:j + fcs_size], "little")
            if fcs_size == 2:
                content += 256
            j += fcs_size
        if content is not None and content > cap:
            raise ZstdError(f"frame declares {content} bytes, over the cap")
        fr = _Frame(cap - len(out))
        while True:
            if j + 3 > len(src):
                raise ZstdError("truncated block header")
            h = src[j] | (src[j + 1] << 8) | (src[j + 2] << 16)
            j += 3
            last, btype, bsize = h & 1, (h >> 1) & 3, h >> 3
            if btype == 0:
                data = src[j:j + bsize]
                if len(data) != bsize:
                    raise ZstdError("truncated raw block")
                fr._emit(data)
                j += bsize
            elif btype == 1:
                fr._emit(bytes([src[j]]) * bsize)
                j += 1
            elif btype == 2:
                data = src[j:j + bsize]
                if len(data) != bsize:
                    raise ZstdError("truncated compressed block")
                fr.compressed(data)
                j += bsize
            else:
                raise ZstdError("reserved block type")
            if last:
                break
        if content is not None and content != len(fr.out):
            raise ZstdError(f"frame size {len(fr.out)} != declared {content}")
        if checksum:
            want = struct.unpack_from("<I", src, j)[0]
            if verify and want != xxh64(bytes(fr.out)) & 0xFFFFFFFF:
                raise ZstdError("content checksum mismatch")
            j += 4
        out += fr.out
        i = j
    return bytes(out)


def zstd_decompress(*args, **kwargs):
    """See `_zstd_decompress`; any slip on malformed input is a DecompressError."""
    try:
        return _zstd_decompress(*args, **kwargs)
    except DecompressError:
        raise
    except (IndexError, KeyError, TypeError, ValueError, struct.error,
            OverflowError, RecursionError) as exc:
        raise DecompressError(f"zstd_decompress: malformed input ({type(exc).__name__}: "
                              f"{exc})") from exc
