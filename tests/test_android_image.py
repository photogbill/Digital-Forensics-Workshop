"""DFW_android_ingestion.md A12 (front door): sparse images, super.img and
file-system identification, on images built by script. Quick."""

from __future__ import annotations

import struct

from _support import TempDirCase

from forensics_workshop.containers import android_image as AI


def _ext4_superblock(encrypt=True) -> bytes:
    sb = bytearray(1024)
    struct.pack_into("<I", sb, 0x18, 2)                 # 4 KiB blocks
    struct.pack_into("<II", sb, 0x2C, 1_700_000_000, 1_700_000_100)
    struct.pack_into("<HH", sb, 0x34, 12, 0)
    struct.pack_into("<H", sb, 0x38, AI.EXT4_MAGIC)
    struct.pack_into("<I", sb, 0x60, 0x2C2 | (0x10000 if encrypt else 0))
    sb[0x78:0x80] = b"userdata"
    sb[0x88:0x8D] = b"/data"
    return bytes(sb)


def _sparse(raw: bytes, bs=4096) -> bytes:
    """raw (block-aligned) as: one RAW chunk, one FILL chunk, one DONT_CARE."""
    nraw = len(raw) // bs
    hdr = struct.pack("<IHHHHIIII", AI.SPARSE_MAGIC, 1, 0, 28, 12, bs,
                      nraw + 2 + 3, 3, 0)
    c1 = struct.pack("<HHII", AI.CHUNK_RAW, 0, nraw, 12 + len(raw)) + raw
    c2 = struct.pack("<HHII", AI.CHUNK_FILL, 0, 2, 16) + b"\xab\xcd\xef\x01"
    c3 = struct.pack("<HHII", AI.CHUNK_DONT_CARE, 0, 3, 12)
    return hdr + c1 + c2 + c3


class AndroidImage(TempDirCase):

    def test_sparse_ext4_with_fbe(self):
        raw = bytes(1024) + _ext4_superblock() + bytes(4096 * 2 - 2048)
        p = self.tmp / "userdata.img"
        p.write_bytes(_sparse(raw))
        out = AI.describe(p)
        self.assertEqual(out["sparse"]["expanded_bytes"], 4096 * 7)
        self.assertEqual(out["sparse"]["kinds"]["fill"], 1)
        fs = out["filesystem"]
        self.assertEqual((fs["fs"], fs["volume_name"]), ("ext4", "userdata"))
        self.assertTrue(fs["file_based_encryption"])
        self.assertTrue(any("never by attack" in x for x in out["says"]))
        with open(p, "rb") as fh:
            view = AI.SparseView(fh, AI.sparse_map(fh))
            self.assertEqual(view.read(4096 * 2, 6), b"\xab\xcd\xef\x01\xab\xcd")
            self.assertEqual(view.read(4096 * 4, 8), bytes(8))

    def test_super_img_partitions(self):
        img = bytearray(64 * 1024)
        struct.pack_into("<II", img, 4096, AI.LP_GEOMETRY_MAGIC, 52)
        struct.pack_into("<III", img, 4096 + 40, 65536, 2, 4096)
        meta = 12288
        hsize, part_sz, ext_sz = 128, 52, 24
        tables = bytearray()
        name = b"system_a".ljust(36, b"\0")
        tables += name + struct.pack("<IIII", 1, 0, 1, 0)
        ext_off = len(tables)
        tables += struct.pack("<QIQI", 16, 0, 64, 0)      # 16 sectors @ 64
        struct.pack_into("<IHHI", img, meta, AI.LP_HEADER_MAGIC, 10, 0, hsize)
        struct.pack_into("<I", img, meta + 44, len(tables))
        struct.pack_into("<III", img, meta + 80, 0, 1, part_sz)
        struct.pack_into("<III", img, meta + 92, ext_off, 1, ext_sz)
        img[meta + hsize:meta + hsize + len(tables)] = tables
        img[64 * 512 + 1024:64 * 512 + 2048] = _ext4_superblock(False)
        p = self.tmp / "super.img"
        p.write_bytes(bytes(img))
        out = AI.describe(p)
        part = out["super"]["partitions"][0]
        self.assertEqual((part["name"], part["bytes"]), ("system_a", 8192))
        self.assertEqual(part["filesystem"]["fs"], "ext4")
        self.assertFalse(part["filesystem"]["file_based_encryption"])
