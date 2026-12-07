# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Android PHYSICAL images, identified and described — read-only.

DFW_android_ingestion.md A12, the front door. What a chip-off / JTAG / EDL /
TWRP dump arrives as, and what this module says about it:

* **Android sparse images** (`.img` with magic 0xED26FF3A): the chunk map
  (raw / fill / don't-care / CRC), the expanded size, and `SparseView` — a
  read-only random-access view of the EXPANDED bytes, so nothing has to be
  unsparsed to disk.
* **`super.img`** (dynamic partitions, Android 10+): the liblp geometry and
  metadata — every logical partition (system, vendor, product, …) with its
  extents, so each can be located.
* **What file system a partition holds**: ext4 (with its volume name, last
  mount/write times, mount count, and whether the `encrypt` feature —
  file-based encryption — is on) or F2FS (Samsung's usual `userdata`), and
  the FBE consequence said plainly: file names and contents of CE storage
  are encrypted and are decrypted only with keys supplied, never by attack.

NOT here yet — awaiting Bill's decision whether A12 continues or becomes
its own plan: the ext4 and F2FS readers that would walk a partition's
files (and ext4 journal / F2FS checkpoint history for deleted files).
"""

from __future__ import annotations

import logging
import bisect
import struct
from datetime import datetime, timezone

from .. import blocker

log = logging.getLogger(__name__)

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW, CHUNK_FILL, CHUNK_DONT_CARE, CHUNK_CRC32 = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4
LP_GEOMETRY_MAGIC = 0x616C4467
LP_HEADER_MAGIC = 0x414C5030
EXT4_MAGIC = 0xEF53
F2FS_MAGIC = 0xF2F52010
EXT4_INCOMPAT = {0x2: "filetype", 0x4: "recover (journal needs replay)",
                 0x40: "extents", 0x80: "64bit", 0x200: "flex_bg",
                 0x10000: "encrypt", 0x20000: "casefold"}


# -- sparse ------------------------------------------------------------------------

def sparse_map(fh) -> dict | None:
    """The chunk map of an Android sparse image, or None if it is not one."""
    fh.seek(0)
    head = fh.read(28)
    if len(head) < 28 or struct.unpack_from("<I", head, 0)[0] != SPARSE_MAGIC:
        return None
    (_m, major, minor, fhdr, chdr, blk, total_blks, total_chunks,
     _crc) = struct.unpack("<IHHHHIIII", head)
    pos, out_blk, chunks = fhdr, 0, []
    for _ in range(total_chunks):
        fh.seek(pos)
        c = fh.read(chdr)
        if len(c) < 12:
            break
        ctype, _res, nblk, total = struct.unpack_from("<HHII", c, 0)
        data_off = pos + chdr
        entry = {"type": ctype, "out_block": out_blk, "blocks": nblk,
                 "data": data_off}
        if ctype == CHUNK_FILL:
            fh.seek(data_off)
            entry["fill"] = fh.read(4)
        chunks.append(entry)
        out_blk += nblk if ctype != CHUNK_CRC32 else 0
        pos += total
    return {"version": f"{major}.{minor}", "block_size": blk,
            "blocks": total_blks, "expanded_bytes": total_blks * blk,
            "chunks": chunks,
            "kinds": {k: sum(1 for c in chunks if c["type"] == v)
                      for k, v in (("raw", CHUNK_RAW), ("fill", CHUNK_FILL),
                                   ("dont_care", CHUNK_DONT_CARE),
                                   ("crc", CHUNK_CRC32))}}


class SparseView:
    """Random-access reads of a sparse image's EXPANDED content. Read-only;
    don't-care blocks read as zeros (and are said to be so)."""

    def __init__(self, fh, smap: dict):
        self.fh, self.m = fh, smap
        self.bs = smap["block_size"]
        self.size = smap["expanded_bytes"]
        self._chunks = sorted((c for c in smap["chunks"]
                               if c["type"] != CHUNK_CRC32),
                              key=lambda c: c["out_block"])
        self._starts = [c["out_block"] for c in self._chunks]

    def read_at(self, offset: int, n: int) -> bytes:
        return self.read(offset, n)

    def read(self, offset: int, n: int) -> bytes:
        out = bytearray()
        end = min(offset + n, self.size)
        while offset < end:
            blk = offset // self.bs
            i = bisect.bisect_right(self._starts, blk) - 1
            c = self._chunks[i] if i >= 0 else None
            if c is None or not blk < c["out_block"] + c["blocks"]:
                break
            chunk_end = (c["out_block"] + c["blocks"]) * self.bs
            take = min(end, chunk_end) - offset
            within = offset - c["out_block"] * self.bs
            if c["type"] == CHUNK_RAW:
                self.fh.seek(c["data"] + within)
                out += self.fh.read(take)
            elif c["type"] == CHUNK_FILL:
                pat = c["fill"] * (take // 4 + 2)
                out += pat[within % 4:within % 4 + take]
            else:
                out += bytes(take)
            offset += take
        return bytes(out)


# -- super.img (liblp) -----------------------------------------------------------------

def lp_partitions(read) -> dict | None:
    """liblp metadata from `read(offset, n)`: logical partitions + extents."""
    geo = read(4096, 52)
    if len(geo) < 52 or struct.unpack_from("<I", geo, 0)[0] != LP_GEOMETRY_MAGIC:
        return None
    _magic, gsize, _csum = struct.unpack_from("<II", geo, 0)[0], \
        struct.unpack_from("<I", geo, 4)[0], geo[8:40]
    meta_max, slots, lbs = struct.unpack_from("<III", geo, 40)
    meta_off = 4096 + 4096 * 2            # reserved + primary + backup geometry
    hdr = read(meta_off, 256)
    if struct.unpack_from("<I", hdr, 0)[0] != LP_HEADER_MAGIC:
        return {"geometry": {"metadata_max": meta_max, "slots": slots,
                             "logical_block_size": lbs},
                "error": "metadata header not found at the expected offset"}
    hsize = struct.unpack_from("<I", hdr, 8)[0]
    tables_size = struct.unpack_from("<I", hdr, 44)[0]
    # table descriptors: partitions, extents, groups, block devices
    descs = [struct.unpack_from("<III", hdr, 80 + 12 * i) for i in range(4)]
    body = read(meta_off + hsize, tables_size)
    (p_off, p_n, p_sz), (e_off, e_n, e_sz) = descs[0], descs[1]
    extents = [struct.unpack_from("<QIQI", body, e_off + i * e_sz)
               for i in range(e_n)]
    parts = []
    for i in range(p_n):
        b = body[p_off + i * p_sz:p_off + (i + 1) * p_sz]
        name = b[:36].split(b"\0", 1)[0].decode("ascii", "replace")
        attrs, first, num, _group = struct.unpack_from("<IIII", b, 36)
        ex = [{"sectors": s, "target_sector": t, "type": "linear"
               if ty == 0 else "zero"} for s, ty, t, _src in
              extents[first:first + num]]
        parts.append({"name": name, "readonly": bool(attrs & 1),
                      "bytes": sum(e["sectors"] for e in ex) * 512,
                      "extents": ex})
    return {"geometry": {"metadata_max": meta_max, "slots": slots,
                         "logical_block_size": lbs}, "partitions": parts}


# -- file systems ------------------------------------------------------------------------

def _ts(v):
    return datetime.fromtimestamp(v, timezone.utc).isoformat() if v else None


def identify_fs(read, base: int = 0) -> dict:
    sb = read(base + 1024, 1024)
    if len(sb) >= 0x80 and struct.unpack_from("<H", sb, 0x38)[0] == EXT4_MAGIC:
        incompat = struct.unpack_from("<I", sb, 0x60)[0]
        feats = [n for bit, n in EXT4_INCOMPAT.items() if incompat & bit]
        return {"fs": "ext4", "volume_name": sb[0x78:0x88].split(b"\0")[0]
                .decode("utf-8", "replace"),
                "last_mount_utc": _ts(struct.unpack_from("<I", sb, 0x2C)[0]),
                "last_write_utc": _ts(struct.unpack_from("<I", sb, 0x30)[0]),
                "mount_count": struct.unpack_from("<H", sb, 0x34)[0],
                "last_mounted_on": sb[0x88:0xC8].split(b"\0")[0]
                .decode("utf-8", "replace"),
                "block_size": 1024 << struct.unpack_from("<I", sb, 0x18)[0],
                "features": feats,
                "file_based_encryption": "encrypt" in feats,
                "uuid": sb[0x68:0x78].hex()}
    if len(sb) >= 8 and struct.unpack_from("<I", sb, 0)[0] == F2FS_MAGIC:
        from .f2fs import FEATURES, _flags
        major, minor = struct.unpack_from("<HH", sb, 4)
        full = read(base + 1024, 3072)
        feat = struct.unpack_from("<I", full, 2180)[0] if len(full) >= 2184 \
            else None
        return {"fs": "f2fs", "f2fs_version": f"{major}.{minor}",
                "features": None if feat is None else _flags(feat, FEATURES),
                "file_based_encryption": None if feat is None
                else bool(feat & 0x1)}
    return {"fs": "unknown"}


# -- the description -------------------------------------------------------------------

def describe(path) -> dict:
    """Everything this module can say about one physical image file."""
    with blocker.open_evidence(path) as fh:
        fh.seek(0, 2)
        size = fh.tell()
        smap = sparse_map(fh)
        if smap:
            view = SparseView(fh, smap)
            read = view.read
        else:
            def read(off, n):
                fh.seek(off)
                return fh.read(n)
        out = {"path": str(path), "bytes": size,
               "sparse": None if not smap else {
                   k: smap[k] for k in ("version", "block_size", "blocks",
                                        "expanded_bytes", "kinds")}}
        lp = lp_partitions(read)
        if lp:
            out["super"] = lp
            for p in lp.get("partitions", []):
                if p["extents"] and p["extents"][0]["type"] == "linear":
                    p["filesystem"] = identify_fs(
                        read, p["extents"][0]["target_sector"] * 512)
        else:
            out["filesystem"] = identify_fs(read)
    fs = [out.get("filesystem")] + [p.get("filesystem") for p in
                                    (out.get("super") or {}).get(
                                        "partitions", [])]
    says = []
    if any(f and f.get("file_based_encryption") for f in fs):
        says.append("File-based encryption is ON: credential-encrypted "
                    "storage (app data, most user files) has encrypted names "
                    "and contents. It is decrypted only with keys supplied — "
                    "never by attack.")
    if any(f and f.get("fs") in ("f2fs", "ext4") for f in fs):
        says.append("ext4 / F2FS: readable here — `image-fs` lists the file "
                    "systems and `add-image-fs` puts one into a case so the "
                    "Android parsers run over it (A12).")
    out["says"] = says
    log.info("android image %s: sparse=%s super=%s fs=%s", path,
             bool(smap), bool(lp), out.get("filesystem"))
    return out
