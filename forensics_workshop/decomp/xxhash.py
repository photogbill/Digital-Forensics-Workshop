# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""xxHash32 / xxHash64 (the checksums LZ4 frames and zstd frames carry),
from the xxHash specification. Pure Python; used only to VERIFY."""

from __future__ import annotations

import struct

P32 = (2654435761, 2246822519, 3266489917, 668265263, 374761393)
P64 = (11400714785074694791, 14029467366897019727, 1609587929392839161,
       9650029242287828579, 2870177450012600261)
M32, M64 = 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF


def _rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def _rotl64(x, r):
    return ((x << r) | (x >> (64 - r))) & M64


def xxh32(data: bytes, seed: int = 0) -> int:
    n, i = len(data), 0
    if n >= 16:
        v = [(seed + P32[0] + P32[1]) & M32, (seed + P32[1]) & M32,
             seed & M32, (seed - P32[0]) & M32]
        limit = n - 16
        while i <= limit:
            for k in range(4):
                w = struct.unpack_from("<I", data, i)[0]
                v[k] = (_rotl32((v[k] + w * P32[1]) & M32, 13) * P32[0]) & M32
                i += 4
        h = (_rotl32(v[0], 1) + _rotl32(v[1], 7) + _rotl32(v[2], 12)
             + _rotl32(v[3], 18)) & M32
    else:
        h = (seed + P32[4]) & M32
    h = (h + n) & M32
    while i + 4 <= n:
        w = struct.unpack_from("<I", data, i)[0]
        h = (_rotl32((h + w * P32[2]) & M32, 17) * P32[3]) & M32
        i += 4
    while i < n:
        h = (_rotl32((h + data[i] * P32[4]) & M32, 11) * P32[0]) & M32
        i += 1
    h ^= h >> 15
    h = (h * P32[1]) & M32
    h ^= h >> 13
    h = (h * P32[2]) & M32
    h ^= h >> 16
    return h


def _round64(acc, w):
    acc = (acc + w * P64[1]) & M64
    return (_rotl64(acc, 31) * P64[0]) & M64


def _merge64(h, v):
    h ^= _round64(0, v)
    return (h * P64[0] + P64[3]) & M64


def xxh64(data: bytes, seed: int = 0) -> int:
    n, i = len(data), 0
    if n >= 32:
        v = [(seed + P64[0] + P64[1]) & M64, (seed + P64[1]) & M64,
             seed & M64, (seed - P64[0]) & M64]
        limit = n - 32
        while i <= limit:
            w = struct.unpack_from("<4Q", data, i)
            v = [_round64(v[k], w[k]) for k in range(4)]
            i += 32
        h = (_rotl64(v[0], 1) + _rotl64(v[1], 7) + _rotl64(v[2], 12)
             + _rotl64(v[3], 18)) & M64
        for k in range(4):
            h = _merge64(h, v[k])
    else:
        h = (seed + P64[4]) & M64
    h = (h + n) & M64
    while i + 8 <= n:
        w = struct.unpack_from("<Q", data, i)[0]
        h ^= _round64(0, w)
        h = (_rotl64(h, 27) * P64[0] + P64[3]) & M64
        i += 8
    if i + 4 <= n:
        w = struct.unpack_from("<I", data, i)[0]
        h ^= (w * P64[0]) & M64
        h = (_rotl64(h, 23) * P64[1] + P64[2]) & M64
        i += 4
    while i < n:
        h ^= (data[i] * P64[4]) & M64
        h = (_rotl64(h, 11) * P64[0]) & M64
        i += 1
    h ^= h >> 33
    h = (h * P64[1]) & M64
    h ^= h >> 29
    h = (h * P64[2]) & M64
    h ^= h >> 32
    return h
