# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""LZO1X and LZO-RLE decoding, following the Linux kernel's
`lzo1x_decompress_safe` (lib/lzo) state machine — the format F2FS writes
with `compress_algorithm=lzo` / `lzo-rle`. Pure Python, decode only, every
read and back-reference bounds-checked, output capped."""

from __future__ import annotations

import struct

from ._err import DecompressError

M2_MAX_OFFSET = 0x0800
MIN_ZERO_RUN = 4


def _lzo1x(src: bytes, cap: int = 1 << 30) -> bytes:
    src = bytes(src)
    n = len(src)
    out = bytearray()
    ip = 0

    def byte():
        nonlocal ip
        if ip >= n:
            raise DecompressError("lzo: input overrun")
        b = src[ip]
        ip += 1
        return b

    def le16():
        nonlocal ip
        if ip + 2 > n:
            raise DecompressError("lzo: input overrun")
        v = src[ip] | (src[ip + 1] << 8)
        ip += 2
        return v

    def zeros_then(base):
        """A run of zero bytes extends a length by 255 each, then a byte."""
        nonlocal ip
        z = 0
        while ip < n and src[ip] == 0:
            ip += 1
            z += 1
        return base + 255 * z + byte()

    def literals(t):
        nonlocal ip
        if ip + t > n:
            raise DecompressError("lzo: literal run overruns the input")
        out.extend(src[ip:ip + t])
        ip += t
        if len(out) > cap:
            raise DecompressError(f"lzo: output over the {cap}-byte cap")

    def match(m_pos, t):
        if m_pos < 0:
            raise DecompressError("lzo: back-reference before the start")
        for _ in range(t):
            out.append(out[m_pos])
            m_pos += 1
        if len(out) > cap:
            raise DecompressError(f"lzo: output over the {cap}-byte cap")

    version = 0
    if n >= 5 and src[0] == 17:
        version = src[1]
        ip = 2
    state = 0
    nxt = None
    if ip < n and src[ip] > 17:
        t = src[ip] - 17
        ip += 1
        if t < 4:
            nxt = t
        else:
            literals(t)
            state = 4
    while True:
        if nxt is not None:                    # match_next
            state = nxt
            literals(nxt)
            nxt = None
        t = byte()
        if t < 16:
            if state == 0:
                if t == 0:
                    t = zeros_then(15)
                literals(t + 3)
                state = 4
                continue
            if state != 4:
                nxt = t & 3
                m_pos = len(out) - 1 - (t >> 2) - (byte() << 2)
                match(m_pos, 2)
                continue
            nxt = t & 3
            m_pos = len(out) - (1 + M2_MAX_OFFSET) - (t >> 2) - (byte() << 2)
            match(m_pos, 3)
            continue
        if t >= 64:
            nxt = t & 3
            m_pos = len(out) - 1 - ((t >> 2) & 7) - (byte() << 3)
            match(m_pos, (t >> 5) + 1)
            continue
        if t >= 32:
            t = (t & 31) + 2
            if t == 2:
                t = zeros_then(31) + 2
            v = le16()
            m_pos = len(out) - 1 - (v >> 2)
            nxt = v & 3
            match(m_pos, t)
            continue
        # 16..31
        if ip + 2 > n:
            raise DecompressError("lzo: input overrun")
        v = src[ip] | (src[ip + 1] << 8)
        if (v & 0xFFFC) == 0 and (t & 0xF8) == 0x18 and version:
            if ip + 3 > n:
                raise DecompressError("lzo: input overrun")
            run = ((t & 7) | (src[ip + 2] << 3)) + MIN_ZERO_RUN
            out.extend(bytes(run))
            if len(out) > cap:
                raise DecompressError(f"lzo: output over the {cap}-byte cap")
            nxt = v & 3
            ip += 3
            continue
        m_pos = len(out) - ((t & 8) << 11)
        t = (t & 7) + 2
        if t == 2:
            t = zeros_then(7) + 2
            v = le16()
        else:
            ip += 2
        m_pos -= v >> 2
        nxt = v & 3
        if m_pos == len(out):
            return bytes(out)                   # end-of-stream marker
        m_pos -= 0x4000
        match(m_pos, t)


def lzo1x(*args, **kwargs):
    """See `_lzo1x`; any slip on malformed input is a DecompressError."""
    try:
        return _lzo1x(*args, **kwargs)
    except DecompressError:
        raise
    except (IndexError, KeyError, TypeError, ValueError, struct.error,
            OverflowError, RecursionError) as exc:
        raise DecompressError(f"lzo1x: malformed input ({type(exc).__name__}: "
                              f"{exc})") from exc
