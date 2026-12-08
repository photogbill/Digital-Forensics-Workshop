# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""F2FS, read-only, from the bytes — DFW_android_ingestion.md A12.

Samsung's usual `userdata` file system. Pure Python, standard library only;
reads through any object with `read_at(offset, n)`; writes nothing and never
mounts. Layout from the kernel's `include/linux/f2fs_fs.h` and fs/f2fs.

What it reads:

* **superblock** (both copies; the first valid one is used) and its feature
  flags (encrypt, extra_attr, flexible_inline_xattr, inode_crtime,
  compression, casefold, …).
* **both checkpoint packs** — the current one (higher version, both ends
  agreeing) is used; the other is reported: its version, flags, and how far
  behind it is. That is the checkpoint history.
* **the NAT** (node address table): nid → node block, honouring the
  checkpoint's NAT version bitmap (which of the two NAT copies is current)
  and the **NAT journal** in the hot-data summary (newest entries, not yet
  written to the NAT). The *other* NAT copy is the NAT history: where a
  node lived one checkpoint earlier.
* **inodes** (mode, owner, size, links, flags, advise, inline flags, times
  with nanoseconds, crtime when the fs has it, the name the inode itself
  keeps — `i_name`, useful for orphans) and file data through `i_addr`,
  two direct nodes, two indirect, one double indirect; inline data;
  **compressed files** (LZO, LZ4, zstd, LZO-RLE clusters) decompressed with
  the pure-Python decoders in `decomp/`.
* **directories**: dentry blocks and inline dentries; **slots marked free in
  the bitmap that still hold a dentry are returned as deleted names**.
* **file-based encryption**: an inode with the encrypt advise bit has
  ciphertext names (shown `~enc~<base64url>`) and contents (not decoded).
"""

from __future__ import annotations

import base64
import logging
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger(__name__)

PARSER_VERSION = "f2fs-1 (2026-12-07)"

MAGIC = 0xF2F52010
SB_OFF = 1024
BLK = 4096
NAT_ENTRY_SIZE = 9
NAT_PER_BLOCK = BLK // NAT_ENTRY_SIZE            # 455
ADDRS_PER_INODE = 923
ADDRS_PER_BLOCK = 1018
NIDS_PER_BLOCK = 1018
INLINE_XATTR_ADDRS = 50
NR_DENTRY = 214
DENTRY_BITMAP = 27
SLOT = 8
DENTRY_SIZE = 11
NULL_ADDR, NEW_ADDR, COMPRESS_ADDR = 0, 0xFFFFFFFF, 0xFFFFFFFE
SUM_ENTRIES = 512
SUM_JOURNAL = BLK - 5 - 7 * SUM_ENTRIES          # 507

FEATURES = {0x1: "encrypt", 0x2: "blkzoned", 0x4: "atomic_write",
            0x8: "extra_attr", 0x10: "project_quota", 0x20: "inode_checksum",
            0x40: "flexible_inline_xattr", 0x80: "quota_ino",
            0x100: "inode_crtime", 0x200: "lost_found", 0x400: "verity",
            0x800: "sb_checksum", 0x1000: "casefold", 0x2000: "compression",
            0x4000: "readonly"}
CP_FLAGS = {0x1: "umount", 0x2: "orphan_present", 0x4: "compact_sum",
            0x8: "error", 0x10: "fsck", 0x20: "fastboot", 0x40: "crc_recovery",
            0x80: "nat_bits", 0x100: "trimmed", 0x200: "nocrc_recovery",
            0x400: "large_nat_bitmap", 0x800: "quota_need_fsck",
            0x1000: "disabled", 0x2000: "disabled_quick", 0x4000: "resizefs"}
INLINE_XATTR, INLINE_DATA, INLINE_DENTRY = 0x1, 0x2, 0x4
EXTRA_ATTR = 0x20
ADVISE_ENCRYPT = 0x4
COMPR_FL = 0x4
COMPRESS_ALGOS = {0: "lzo", 1: "lz4", 2: "zstd", 3: "lzo-rle"}
S_IFMT = 0o170000
KINDS = {0o040000: "dir", 0o100000: "file", 0o120000: "link",
         0o020000: "chardev", 0o060000: "blockdev", 0o010000: "fifo",
         0o140000: "socket"}
FTYPES = {1: "file", 2: "dir", 3: "chardev", 4: "blockdev", 5: "fifo",
          6: "socket", 7: "link"}


class F2fsError(ValueError):
    """Not F2FS, or a structure this reader refuses to guess about."""


def _flags(v, table):
    out = [n for b, n in table.items() if v & b]
    rest = v & ~sum(table)
    if rest:
        out.append(f"unknown:0x{rest:x}")
    return out


def _time(sec: int, ns: int | None) -> dict:
    try:
        utc = (datetime.fromtimestamp(sec, tz=timezone.utc).isoformat()
               if sec else None)
    except (OverflowError, OSError, ValueError):
        utc = None
    return {"raw": sec, "ns": ns, "utc": utc, "epoch": "unix-s (+ ns)"}


def _test_bit(bitmap: bytes, nr: int) -> bool:
    """f2fs_test_bit: most-significant bit first within each byte."""
    i = nr >> 3
    return i < len(bitmap) and bool(bitmap[i] & (0x80 >> (nr & 7)))


def enc_name(raw: bytes) -> str:
    return "~enc~" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


@dataclass
class Inode:
    nid: int
    mode: int
    kind: str
    advise: int
    inline: int
    uid: int
    gid: int
    links: int
    size: int
    flags: int
    times: dict
    name: bytes
    pino: int
    addrs: list = field(repr=False, default_factory=list)
    nids: list = field(repr=False, default_factory=list)
    inline_area: bytes = field(repr=False, default=b"")
    block_addr: int = 0
    compression: dict | None = None

    @property
    def encrypted(self) -> bool:
        return bool(self.advise & ADVISE_ENCRYPT)

    def as_dict(self) -> dict:
        return {"nid": self.nid, "mode": oct(self.mode), "kind": self.kind,
                "uid": self.uid, "gid": self.gid, "links": self.links,
                "size": self.size, "flags": hex(self.flags),
                "inline": hex(self.inline), "encrypted": self.encrypted,
                "compressed": bool(self.flags & COMPR_FL),
                "compression": self.compression,
                "name_in_inode": self.name.decode("utf-8", "replace")
                if not self.encrypted else enc_name(self.name),
                "parent": self.pino, "times": self.times,
                "node_block": self.block_addr}


@dataclass
class Entry:
    path: str
    ino: int
    kind: str
    name_raw: bytes
    encrypted_name: bool = False
    deleted: bool = False
    parent_ino: int = 0


class F2fs:
    """One F2FS file system on a reader with `read_at(offset, n)`."""

    def __init__(self, reader, base: int = 0, label: str = ""):
        self.reader = reader
        self.base = base
        self.label = label
        self.problems: list = []
        sb = None
        for off in (SB_OFF, BLK + SB_OFF):
            cand = self._read(off, 3072)
            if len(cand) >= 3072 and struct.unpack_from("<I", cand, 0)[0] == MAGIC:
                sb = cand
                if off != SB_OFF:
                    self.problems.append("first superblock bad; used the "
                                         "second copy")
                break
        if sb is None:
            raise F2fsError("no F2FS superblock (magic 0xF2F52010).")
        self.sb = sb
        u32 = lambda o: struct.unpack_from("<I", sb, o)[0]     # noqa: E731
        if u32(16) != 12:
            raise F2fsError(f"block size 2^{u32(16)}: only 4096-byte blocks "
                            "are read here.")
        self.log_blocks_per_seg = u32(20)
        self.blocks_per_seg = 1 << self.log_blocks_per_seg
        self.cp_blkaddr, self.sit_blkaddr = u32(76), u32(80)
        self.nat_blkaddr, self.ssa_blkaddr = u32(84), u32(88)
        self.main_blkaddr = u32(92)
        self.root_ino, self.node_ino, self.meta_ino = u32(96), u32(100), u32(104)
        self.segment_count_nat = u32(60)
        self.cp_payload = u32(1664)
        self.features = u32(2180)
        self.block_count = struct.unpack_from("<Q", sb, 36)[0]
        self.cp, self.cp_other = self._checkpoints()
        self._nat_bitmap = self._bitmap()
        self._nat_journal = self._read_nat_journal()
        self._nat_cache: dict = {}
        log.info("f2fs %s: %d blocks, features %s, checkpoint v%d (%s), "
                 "%d NAT journal entries", label or "(fs)", self.block_count,
                 _flags(self.features, FEATURES), self.cp["version"],
                 ",".join(self.cp["flags"]), len(self._nat_journal))

    # -- raw --------------------------------------------------------------------
    def _read(self, off, n):
        return self.reader.read_at(self.base + off, n)

    def block(self, addr: int) -> bytes:
        return self._read(addr * BLK, BLK)

    # -- checkpoints --------------------------------------------------------------
    def _cp_pack(self, start: int) -> dict | None:
        head = self.block(start)
        if len(head) < BLK:
            return None
        ver = struct.unpack_from("<Q", head, 0)[0]
        total = struct.unpack_from("<I", head, 136)[0]
        if not 1 <= total <= self.blocks_per_seg:
            return None
        tail = self.block(start + total - 1)
        if struct.unpack_from("<Q", tail, 0)[0] != ver:
            return None
        flags = struct.unpack_from("<I", head, 132)[0]
        return {"start": start, "version": ver, "blocks": total,
                "flags_raw": flags, "flags": _flags(flags, CP_FLAGS),
                "start_sum": struct.unpack_from("<I", head, 140)[0],
                "valid_inodes": struct.unpack_from("<I", head, 148)[0],
                "valid_nodes": struct.unpack_from("<I", head, 144)[0],
                "elapsed_s": struct.unpack_from("<Q", head, 168)[0],
                "sit_bitmap_bytes": struct.unpack_from("<I", head, 156)[0],
                "nat_bitmap_bytes": struct.unpack_from("<I", head, 160)[0],
                "head": head}

    def _checkpoints(self):
        packs = [p for p in (self._cp_pack(self.cp_blkaddr),
                             self._cp_pack(self.cp_blkaddr +
                                           self.blocks_per_seg)) if p]
        if not packs:
            raise F2fsError("no valid checkpoint pack.")
        packs.sort(key=lambda p: p["version"], reverse=True)
        return packs[0], (packs[1] if len(packs) > 1 else None)

    def _bitmap(self, cp=None) -> bytes:
        cp = cp or self.cp
        head, n = cp["head"], cp["nat_bitmap_bytes"]
        if cp["flags_raw"] & 0x400:                  # large NAT bitmap
            return head[192 + 4:192 + 4 + n]
        if self.cp_payload > 0:
            return head[192:192 + n]
        o = 192 + cp["sit_bitmap_bytes"]
        return head[o:o + n]

    def _read_nat_journal(self, cp=None) -> dict:
        cp = cp or self.cp
        blk = self.block(cp["start"] + cp["start_sum"])
        j = blk[:SUM_JOURNAL] if cp["flags_raw"] & 0x4 else \
            blk[7 * SUM_ENTRIES:7 * SUM_ENTRIES + SUM_JOURNAL]
        n = struct.unpack_from("<H", j, 0)[0]
        out = {}
        for i in range(min(n, (SUM_JOURNAL - 2) // 13)):
            nid, _ver, ino, addr = struct.unpack_from("<IBII", j, 2 + 13 * i)
            out[nid] = (ino, addr)
        return out

    # -- NAT ----------------------------------------------------------------------
    def _nat_block_addrs(self, nid: int):
        """(current, other) block addresses of the NAT block holding nid."""
        bo = nid // NAT_PER_BLOCK
        seg = bo >> self.log_blocks_per_seg
        a = (self.nat_blkaddr + (seg << self.log_blocks_per_seg << 1)
             + (bo & (self.blocks_per_seg - 1)))
        b = a + self.blocks_per_seg
        return (b, a) if _test_bit(self._nat_bitmap, bo) else (a, b)

    def nat(self, nid: int) -> tuple:
        """(ino, block address) of a node — the NAT journal first."""
        if nid in self._nat_journal:
            return self._nat_journal[nid]
        bo = nid // NAT_PER_BLOCK
        if bo not in self._nat_cache:
            self._nat_cache[bo] = self.block(self._nat_block_addrs(nid)[0])
            if len(self._nat_cache) > 4096:
                self._nat_cache.pop(next(iter(self._nat_cache)))
        e = (nid % NAT_PER_BLOCK) * NAT_ENTRY_SIZE
        _v, ino, addr = struct.unpack_from("<BII", self._nat_cache[bo], e)
        return ino, addr

    def nat_history(self, max_nids: int | None = None) -> list:
        """Nodes whose address in the OTHER NAT copy differs from the current
        one — where they lived a checkpoint earlier. Each old block is
        checked: if it still holds a node for the same nid, it is an earlier
        version of that node (an inode's old size, times, name)."""
        out = []
        blocks = self.segment_count_nat // 2 * self.blocks_per_seg
        total = max_nids or blocks * NAT_PER_BLOCK
        for bo in range(min(blocks, -(-total // NAT_PER_BLOCK))):
            cur_a, old_a = self._nat_block_addrs(bo * NAT_PER_BLOCK)
            cur, old = self.block(cur_a), self.block(old_a)
            if cur == old:
                continue
            for k in range(NAT_PER_BLOCK):
                nid = bo * NAT_PER_BLOCK + k
                e = k * NAT_ENTRY_SIZE
                _cv, cino, caddr = struct.unpack_from("<BII", cur, e)
                _ov, oino, oaddr = struct.unpack_from("<BII", old, e)
                if (cino, caddr) == (oino, oaddr) or not oaddr:
                    continue
                if nid in self._nat_journal:
                    cino, caddr = self._nat_journal[nid]
                rec = {"nid": nid, "ino_now": cino, "addr_now": caddr,
                       "ino_before": oino, "addr_before": oaddr,
                       "earlier_node": None}
                nb = self.block(oaddr) if oaddr not in (NULL_ADDR, NEW_ADDR) \
                    else b""
                if len(nb) == BLK and struct.unpack_from("<I", nb, 4072)[0] \
                        == nid and nid == oino:
                    try:
                        rec["earlier_node"] = self.decode_inode(nid, nb,
                                                                oaddr).as_dict()
                    except Exception as exc:     # noqa: BLE001 - recorded
                        rec["earlier_node"] = {"error": str(exc)}
                out.append(rec)
        log.info("f2fs %s NAT history: %d nodes moved since the other copy",
                 self.label, len(out))
        return out

    # -- nodes / inodes --------------------------------------------------------------
    def node(self, nid: int) -> tuple:
        ino, addr = self.nat(nid)
        if addr in (NULL_ADDR, NEW_ADDR):
            raise F2fsError(f"node {nid} has no block (addr {addr:#x})")
        blk = self.block(addr)
        if struct.unpack_from("<I", blk, 4072)[0] != nid:
            raise F2fsError(f"node {nid}: block {addr} footer names "
                            f"{struct.unpack_from('<I', blk, 4072)[0]}")
        return blk, addr

    def decode_inode(self, nid: int, b: bytes, addr: int = 0) -> Inode:
        u16 = lambda o: struct.unpack_from("<H", b, o)[0]    # noqa: E731
        u32 = lambda o: struct.unpack_from("<I", b, o)[0]    # noqa: E731
        u64 = lambda o: struct.unpack_from("<Q", b, o)[0]    # noqa: E731
        mode, advise, inline = u16(0), b[2], b[3]
        extra = u16(360) if inline & EXTRA_ATTR else 0
        if extra % 4 or extra > 200:
            raise F2fsError(f"inode {nid}: implausible extra_isize {extra}")
        # as the kernel's do_read_inode(): with flexible_inline_xattr the
        # stored size applies whatever the flags; without it, an inline xattr
        # OR an inline dentry reserves the default 50 slots
        if self.features & 0x40:
            xattr_addrs = u16(362) if extra >= 4 else 0
        elif inline & (INLINE_XATTR | INLINE_DENTRY):
            xattr_addrs = INLINE_XATTR_ADDRS
        else:
            xattr_addrs = 0
        if xattr_addrs > 200:
            raise F2fsError(f"inode {nid}: implausible inline xattr size "
                            f"{xattr_addrs}")
        n_addrs = ADDRS_PER_INODE - extra // 4 - xattr_addrs
        start = 360 + extra
        addrs = list(struct.unpack_from(f"<{n_addrs}I", b, start))
        comp = None
        if u32(80) & COMPR_FL:
            if extra < 36:
                raise F2fsError(f"inode {nid}: compressed but no compression "
                                "fields (extra_isize {extra})")
            algo, logc = b[392], b[393]
            if not 2 <= logc <= 8:
                raise F2fsError(f"inode {nid}: implausible cluster log {logc}")
            comp = {"algorithm": COMPRESS_ALGOS.get(algo, f"unknown({algo})"),
                    "algorithm_id": algo, "log_cluster_size": logc,
                    "cluster_blocks": 1 << logc,
                    "compressed_blocks": struct.unpack_from("<Q", b, 384)[0],
                    "flag": u16(394)}
            # the kernel aligns a compressed inode's address count down to
            # whole clusters (addrs_per_inode)
            addrs = addrs[:len(addrs) - len(addrs) % (1 << logc)]
        times = {"atime": _time(u64(32), u32(56)),
                 "ctime": _time(u64(40), u32(60)),
                 "mtime": _time(u64(48), u32(64)),
                 "crtime": None}
        if extra >= 24 and self.features & 0x100:
            times["crtime"] = _time(u64(372), u32(380))
        nlen = min(u32(88), 255)
        return Inode(
            nid=nid, mode=mode, kind=KINDS.get(mode & S_IFMT, "unknown"),
            advise=advise, inline=inline, uid=u32(4), gid=u32(8),
            links=u32(12), size=u64(16), flags=u32(80), times=times,
            name=b[92:92 + nlen], pino=u32(84), addrs=addrs,
            nids=list(struct.unpack_from("<5I", b, 4052)),
            inline_area=b[start + 4:start + 4 * n_addrs], block_addr=addr,
            compression=comp)

    def inode(self, nid: int) -> Inode:
        b, addr = self.node(nid)
        return self.decode_inode(nid, b, addr)

    # -- data -------------------------------------------------------------------------
    def _addresses(self, ino: Inode, nblocks: int):
        """Data block addresses in file order, through the node tree."""
        out = list(ino.addrs[:nblocks])
        if len(out) >= nblocks:
            return out
        per = ADDRS_PER_BLOCK
        if ino.compression:                  # addrs_per_block, cluster-aligned
            per -= per % ino.compression["cluster_blocks"]

        def direct(nid):
            if not nid:
                return [NULL_ADDR] * per
            return list(struct.unpack_from(f"<{per}I", self.node(nid)[0], 0))

        def indirect(nid):
            if not nid:
                return [0] * NIDS_PER_BLOCK
            return list(struct.unpack_from(f"<{NIDS_PER_BLOCK}I",
                                           self.node(nid)[0], 0))

        d1, d2, i1, i2, dd = ino.nids
        for nid in (d1, d2):
            out += direct(nid)
            if len(out) >= nblocks:
                return out[:nblocks]
        for nid in (i1, i2):
            for sub in indirect(nid):
                out += direct(sub)
                if len(out) >= nblocks:
                    return out[:nblocks]
        for mid in indirect(dd):
            for sub in indirect(mid):
                out += direct(sub)
                if len(out) >= nblocks:
                    return out[:nblocks]
        return out[:nblocks]

    def iter_file(self, ino: Inode, chunk: int = 1 << 20, limit=None):
        size = ino.size if limit is None else min(ino.size, limit)
        if ino.inline & INLINE_DATA:
            yield ino.inline_area[:size]
            return
        if ino.compression:
            yield from self._iter_compressed(ino, size, chunk)
            return
        need = -(-size // BLK)
        buf, done = bytearray(), 0
        for a in self._addresses(ino, need):
            if a == COMPRESS_ADDR:
                raise F2fsError(f"inode {ino.nid}: compressed cluster")
            data = (b"\x00" * BLK if a in (NULL_ADDR, NEW_ADDR)
                    else self.block(a))
            take = min(BLK, size - done)
            buf += data[:take]
            done += take
            if len(buf) >= chunk:
                yield bytes(buf)
                buf.clear()
        if buf:
            yield bytes(buf)

    def _iter_compressed(self, ino: Inode, size: int, chunk: int):
        """A compressed file, cluster by cluster. A cluster whose first
        address is COMPRESS_ADDR holds `struct compress_data` (clen, chksum,
        4 reserved words, then the compressed bytes) across its valid
        blocks; any other cluster is plain blocks."""
        from ..decomp import DecompressError, lz4_block, lzo1x, \
            zstd_decompress
        c = ino.compression
        cs = c["cluster_blocks"]
        rlen = cs * BLK
        need = -(-size // BLK)
        need += (-need) % cs
        addrs = self._addresses(ino, need)
        buf, done = bytearray(), 0
        for k in range(0, need, cs):
            cl = addrs[k:k + cs]
            if cl and cl[0] == COMPRESS_ADDR:
                blocks = [a for a in cl[1:] if a not in (NULL_ADDR, NEW_ADDR,
                                                          COMPRESS_ADDR)]
                raw = b"".join(self.block(a) for a in blocks)
                clen = struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 24 \
                    else 0
                if not 0 < clen <= len(raw) - 24:
                    raise F2fsError(f"inode {ino.nid}: cluster {k // cs} has "
                                    f"a bad compressed length {clen}")
                cdata = raw[24:24 + clen]
                algo = c["algorithm_id"]
                try:
                    if algo == 1:
                        plain = lz4_block(cdata, cap=rlen)
                    elif algo in (0, 3):
                        plain = lzo1x(cdata, cap=rlen)
                    elif algo == 2:
                        plain = zstd_decompress(cdata, cap=rlen)
                    else:
                        raise F2fsError(f"inode {ino.nid}: compression "
                                        f"algorithm {algo} is unknown")
                except DecompressError as exc:
                    raise F2fsError(f"inode {ino.nid}: cluster {k // cs} "
                                    f"({c['algorithm']}): {exc}") from exc
                data = plain.ljust(rlen, b"\x00")
            else:
                data = b"".join(b"\x00" * BLK if a in (NULL_ADDR, NEW_ADDR)
                                else self.block(a) for a in cl)
            take = min(len(data), size - done)
            buf += data[:take]
            done += take
            if len(buf) >= chunk:
                yield bytes(buf)
                buf.clear()
            if done >= size:
                break
        if buf:
            yield bytes(buf)

    def read_file(self, ino: Inode, cap: int = 64 << 20) -> bytes:
        if ino.size > cap:
            raise F2fsError(f"inode {ino.nid}: {ino.size} bytes is over the "
                            f"{cap}-byte read cap")
        return b"".join(self.iter_file(ino))

    def readlink(self, ino: Inode) -> str:
        return b"".join(self.iter_file(ino, limit=4096)).decode("utf-8",
                                                                "replace")

    # -- directories --------------------------------------------------------------------
    @staticmethod
    def _dentries(bitmap: bytes, dentries: bytes, names: bytes, n: int):
        live, dead = [], []
        i = 0
        while i < n:
            o = i * DENTRY_SIZE
            _h, ino, nlen, ft = struct.unpack_from("<IIHB", dentries, o)
            slots = max(1, -(-nlen // SLOT))
            name = names[i * SLOT:i * SLOT + nlen]
            if _test_bit_le(bitmap, i):
                if ino and nlen:
                    live.append((ino, name, ft))
                i += slots
                continue
            # a free slot that still holds a whole dentry: a deleted name
            if ino and 0 < nlen <= 255 and i + slots <= n and 1 <= ft <= 7 \
                    and len(name) == nlen and all(
                        not _test_bit_le(bitmap, i + k) for k in range(slots)):
                dead.append((ino, name, ft))
                i += slots
                continue
            i += 1
        return live, dead

    def listdir(self, ino: Inode):
        if ino.inline & INLINE_DENTRY:
            area = ino.inline_area
            max_inline = len(area)
            n = max_inline * 8 // ((DENTRY_SIZE + SLOT) * 8 + 1)
            bm = -(-n // 8)
            reserved = max_inline - (bm + n * (DENTRY_SIZE + SLOT))
            d0 = bm + reserved
            live, dead = self._dentries(area[:bm], area[d0:d0 + n * DENTRY_SIZE],
                                        area[d0 + n * DENTRY_SIZE:], n)
            return live, dead
        live, dead = [], []
        data = b"".join(self.iter_file(ino))
        for o in range(0, len(data) - BLK + 1, BLK):
            blk = data[o:o + BLK]
            d0 = DENTRY_BITMAP + 3
            lv, dd = self._dentries(blk[:DENTRY_BITMAP],
                                    blk[d0:d0 + NR_DENTRY * DENTRY_SIZE],
                                    blk[d0 + NR_DENTRY * DENTRY_SIZE:],
                                    NR_DENTRY)
            live += lv
            dead += dd
        return live, dead

    def walk(self, *, deleted_names: bool = True, max_entries: int = 5_000_000):
        seen = {self.root_ino}
        stack = [("", self.root_ino)]
        count = 0
        while stack:
            path, dnid = stack.pop()
            try:
                d = self.inode(dnid)
                live, dead = self.listdir(d)
            except Exception as exc:          # noqa: BLE001 - recorded
                self.problems.append(f"{path or '/'}: {exc}")
                log.warning("f2fs %s: directory %s unreadable: %s", self.label,
                            path or "/", exc)
                continue
            for cino, raw, ft in live:
                if raw in (b".", b".."):
                    continue
                name = enc_name(raw) if d.encrypted else raw.decode(
                    "utf-8", "surrogateescape")
                p = f"{path}/{name}" if path else name
                kind = FTYPES.get(ft, "unknown")
                count += 1
                if count > max_entries:
                    self.problems.append(f"stopped at {max_entries} entries")
                    return
                yield Entry(p, cino, kind, raw, d.encrypted, False, dnid)
                if kind == "dir" and cino not in seen:
                    seen.add(cino)
                    stack.append((p, cino))
            if deleted_names:
                for cino, raw, ft in dead:
                    name = enc_name(raw) if d.encrypted else raw.decode(
                        "utf-8", "surrogateescape")
                    p = f"{path}/{name}" if path else name
                    yield Entry(p, cino, FTYPES.get(ft, "unknown"), raw,
                                d.encrypted, True, dnid)

    def lookup(self, path: str) -> Inode:
        ino = self.inode(self.root_ino)
        for part in [p for p in path.split("/") if p]:
            live, _ = self.listdir(ino)
            want = part.encode("utf-8", "surrogateescape")
            hit = [c for c, n, _t in live if n == want or (
                ino.encrypted and enc_name(n) == part)]
            if not hit:
                raise FileNotFoundError(path)
            ino = self.inode(hit[0])
        return ino

    def info(self) -> dict:
        sb = self.sb
        name = sb[124:124 + 1024].decode("utf-16-le", "replace").split("\x00")[0]
        other = self.cp_other
        return {"fs": "f2fs", "parser": PARSER_VERSION, "label": self.label,
                "version": "%d.%d" % struct.unpack_from("<HH", sb, 4),
                "volume_name": name, "uuid": sb[108:124].hex(),
                "blocks": self.block_count,
                "features": _flags(self.features, FEATURES),
                "file_based_encryption": bool(self.features & 0x1),
                "kernel_version": sb[1668:1668 + 256].split(b"\x00")[0]
                .decode("utf-8", "replace"),
                "checkpoint": {k: v for k, v in self.cp.items() if k != "head"},
                "other_checkpoint": None if not other else {
                    k: v for k, v in other.items() if k != "head"},
                "nat_journal_entries": len(self._nat_journal),
                "problems": self.problems}


def _test_bit_le(bitmap: bytes, nr: int) -> bool:
    """Dentry bitmaps use the kernel's little-endian test_bit_le."""
    i = nr >> 3
    return i < len(bitmap) and bool(bitmap[i] & (1 << (nr & 7)))
