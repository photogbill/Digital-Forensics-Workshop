"""The pure-Python decompressors (LZ4, LZO1X, zstd, xxHash) and the F2FS
compressed-cluster read that uses them. Quick; standard library only — the
encoder outputs are frozen in decomp_vectors.py."""

from __future__ import annotations

import random
import struct
import unittest

from _support import TempDirCase  # noqa: F401  (sets sys.path)

import decomp_vectors as DV
from forensics_workshop.containers import f2fs
from forensics_workshop.decomp import (DecompressError, lz4_block, lz4_frame,
                                       lzo1x, xxh32, xxh64, zstd_decompress)

P = DV.plaintext()
V = DV.VECTORS


class Vectors(unittest.TestCase):

    def test_reference_encoder_outputs_decode_exactly(self):
        self.assertEqual(lz4_block(V["lz4_block"]), P)
        self.assertEqual(lz4_frame(V["lz4_frame"]), P)   # both checksums checked
        self.assertEqual(lzo1x(V["lzo1x"]), P)
        for k in ("zstd_3", "zstd_19", "zstd_stream"):     # xxh64 checked
            self.assertEqual(zstd_decompress(V[k]), P, k)

    def test_xxhash_known_values(self):
        self.assertEqual(xxh32(b""), 0x02CC5D05)
        self.assertEqual(xxh64(b""), 0xEF46DB3751D8E999)

    def test_checksum_mismatch_is_refused(self):
        bad = bytearray(V["zstd_3"])
        bad[-1] ^= 0xFF                                    # the checksum
        with self.assertRaises(DecompressError):
            zstd_decompress(bytes(bad))
        self.assertEqual(zstd_decompress(bytes(bad), verify=False), P)

    def test_caps_stop_a_bomb(self):
        # one zstd RLE block declaring 1 MB from a single byte
        frame = (struct.pack("<I", 0xFD2FB528) + bytes([0x00, 0x50])
                 + struct.pack("<I", ((1 << 20) << 3) | (1 << 1) | 1)[:3]
                 + b"\x41")
        self.assertEqual(len(zstd_decompress(frame)), 1 << 20)
        with self.assertRaises(DecompressError):
            zstd_decompress(frame, cap=1000)
        with self.assertRaises(DecompressError):
            lz4_block(V["lz4_block"], cap=1000)
        with self.assertRaises(DecompressError):
            lzo1x(V["lzo1x"], cap=1000)

    def test_hostile_input_raises_only_decompress_error(self):
        rnd = random.Random(7)
        for fn, blob in ((lz4_block, V["lz4_block"]),
                         (lz4_frame, V["lz4_frame"]),
                         (lzo1x, V["lzo1x"]),
                         (zstd_decompress, V["zstd_3"])):
            for _ in range(150):
                d = bytearray(blob)
                if rnd.random() < 0.5:
                    d = d[:rnd.randrange(len(d) + 1)]
                for _ in range(rnd.randrange(1, 6)):
                    if d:
                        d[rnd.randrange(len(d))] = rnd.randrange(256)
                try:
                    fn(bytes(d), cap=1 << 22)
                except DecompressError:
                    pass


class _Fake(f2fs.F2fs):
    def __init__(self, blocks):
        self.blocks, self.problems = blocks, []

    def block(self, a):
        return self.blocks[a]


class F2fsCompressedClusters(unittest.TestCase):
    """A compressed file laid out as the kernel lays it out: per cluster,
    COMPRESS_ADDR then the blocks of `struct compress_data`; a plain cluster
    in between; a short last cluster. Hand-built (no compressing F2FS tool in
    the build kernel) — a kernel-written check is still owed."""

    def _file(self, algo_id, comp):
        cs, blocks, addrs, nxt = 4, {}, [], [100]

        def put(data):
            a = nxt[0]
            nxt[0] += 1
            blocks[a] = data.ljust(4096, b"\0")
            return a
        first = P[:16384]
        second = bytes(range(256)) * 64                       # 16 KB, plain
        third = P[:16384]
        addrs += [f2fs.COMPRESS_ADDR]
        payload = struct.pack("<II16x", len(comp), 0) + comp
        n = -(-len(payload) // 4096)
        addrs += [put(payload[i * 4096:(i + 1) * 4096]) for i in range(n)]
        addrs += [f2fs.NULL_ADDR] * (cs - 1 - n)
        addrs += [put(second[i * 4096:(i + 1) * 4096]) for i in range(cs)]
        addrs += [f2fs.COMPRESS_ADDR]
        addrs += [put(payload[i * 4096:(i + 1) * 4096]) for i in range(n)]
        addrs += [f2fs.NULL_ADDR] * (cs - 1 - n)
        size = 16384 * 2 + 9000                               # short last one
        want = first + second + third[:9000]
        ino = f2fs.Inode(
            nid=9, mode=0o100644, kind="file", advise=0, inline=0x20, uid=0,
            gid=0, links=1, size=size, flags=f2fs.COMPR_FL, times={},
            name=b"x", pino=3, addrs=addrs, nids=[0] * 5,
            compression={"algorithm": f2fs.COMPRESS_ALGOS[algo_id],
                         "algorithm_id": algo_id, "log_cluster_size": 2,
                         "cluster_blocks": 4, "compressed_blocks": 0,
                         "flag": 0})
        return _Fake(blocks), ino, want

    def test_lz4_zstd_lzo_clusters(self):
        for algo_id, key in ((1, "cluster_lz4"), (2, "cluster_zstd"),
                             (0, "cluster_lzo")):
            fs, ino, want = self._file(algo_id, V[key])
            self.assertEqual(fs.read_file(ino), want, key)

    def test_corrupt_cluster_is_a_plain_error(self):
        comp = bytearray(V["cluster_lz4"])
        comp[len(comp) // 2] ^= 0xFF
        fs, ino, _ = self._file(1, bytes(comp))
        try:
            fs.read_file(ino)
        except f2fs.F2fsError as exc:
            self.assertIn("lz4", str(exc))


class DecompressInfo(TempDirCase):

    def test_formats_by_magic_and_lzop_container(self):
        import gzip
        from forensics_workshop.decomp import inspect
        for name, blob in (("a.zst", V["zstd_19"]), ("b.lz4", V["lz4_frame"]),
                           ("c.gz", gzip.compress(P))):
            p = self.tmp / name
            p.write_bytes(blob)
            out = inspect.describe_file(p)
            self.assertEqual(out["content_bytes"], len(P), out)
        (self.tmp / "plain.txt").write_bytes(b"hello")
        self.assertIn("error", inspect.describe_file(self.tmp / "plain.txt"))
        lz = inspect.LZOP_MAGIC + struct.pack(">HHHBBI", 0x1040, 0x2080,
                                              0x0940, 1, 5, 0)
        lz += struct.pack(">III", 0, 0, 0) + b"\x00" + b"\0\0\0\0"
        lz += struct.pack(">II", 16384, len(V["cluster_lzo"]))
        lz += V["cluster_lzo"] + b"\0\0\0\0"
        self.assertEqual(inspect.lzop(lz), P[:16384])
