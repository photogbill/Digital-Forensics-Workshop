# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""ext4, read-only, from the bytes — DFW_android_ingestion.md A12.

Also FORENSICS_PLAN §14 item 10 (the FTK-parity ext4 reader). Pure Python,
standard library only. Reads through any object with `read_at(offset, n)`
(an `image.ImageSource`, a `Region`, a sparse image's expanded view, a super
partition) — nothing is ever written, and no OS mount is involved.

What it reads (kernel.org "ext4 Data Structures and Algorithms"):

* **superblock + group descriptors** (32- and 64-byte, 64bit feature), in
  the flat table or the **meta_bg** layout (each meta-group's descriptor
  block in its own first group); **bigalloc** (cluster allocation) volumes
  read the same way, since extents and inode tables count blocks.
* **inodes**: mode, owner, size, links, flags, and all four times with
  their nanosecond/epoch `extra` fields — **creation time (crtime)**
  included; `dtime` (deletion time) kept.
* **file data**: extent trees (any depth; unwritten extents read as zeros),
  the old direct/indirect/double/triple block map, **inline data** (i_block
  + the `system.data` in-inode xattr), fast and slow symlinks.
* **directories**: linear and hashed (htree leaf blocks are read linearly —
  the index lives in fake entries a linear walk skips) and inline; **names
  still in directory slack** (after a live entry's real length) are
  returned as *deleted names*, with the inode they pointed at.
* **file-based encryption**: an inode with the encrypt flag has ciphertext
  names and contents; names are shown as `~enc~<base64url>` and contents
  are not decoded (decryption only with keys supplied, never by attack).
* **the jbd2 journal**: every descriptor block found anywhere in the
  journal (live and older transactions), each logged block mapped to the
  file-system block it is a copy of, with its transaction sequence; copies
  of inode-table blocks give **earlier versions of inodes — including
  inodes since deleted** (size, times, extents, before ext4 zeroed them).

Every timestamp keeps raw + decoded UTC + the epoch named (house rule).
"""

from __future__ import annotations

import base64
import logging
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger(__name__)

PARSER_VERSION = "ext4-1 (2026-12-07)"

SB_OFF = 1024
MAGIC = 0xEF53
ROOT_INO = 2
JOURNAL_INO = 8

COMPAT = {0x4: "has_journal", 0x8: "ext_attr", 0x10: "resize_inode",
          0x20: "dir_index", 0x200: "sparse_super2"}
INCOMPAT = {0x2: "filetype", 0x4: "recover", 0x8: "journal_dev",
            0x10: "meta_bg", 0x40: "extents", 0x80: "64bit", 0x100: "mmp",
            0x200: "flex_bg", 0x400: "ea_inode", 0x1000: "dirdata",
            0x2000: "csum_seed", 0x4000: "largedir", 0x8000: "inline_data",
            0x10000: "encrypt", 0x20000: "casefold"}
RO_COMPAT = {0x1: "sparse_super", 0x2: "large_file", 0x8: "huge_file",
             0x10: "gdt_csum", 0x20: "dir_nlink", 0x40: "extra_isize",
             0x100: "quota", 0x200: "bigalloc", 0x400: "metadata_csum",
             0x1000: "readonly", 0x2000: "project", 0x8000: "verity"}

FL_ENCRYPT = 0x800
FL_INDEX = 0x1000
FL_HUGE = 0x40000
FL_EXTENTS = 0x80000
FL_VERITY = 0x100000
FL_INLINE = 0x10000000
FL_CASEFOLD = 0x40000000

EXT_MAGIC = 0xF30A
JBD2_MAGIC = 0xC03B3998

S_IFMT = 0o170000
KINDS = {0o040000: "dir", 0o100000: "file", 0o120000: "link",
         0o020000: "chardev", 0o060000: "blockdev", 0o010000: "fifo",
         0o140000: "socket"}
DIRENT_TYPES = {1: "file", 2: "dir", 3: "chardev", 4: "blockdev", 5: "fifo",
                6: "socket", 7: "link"}


class Ext4Error(ValueError):
    """Not ext4, or a structure this reader refuses to guess about."""


def _flags(value: int, table: dict) -> list:
    out = [n for b, n in table.items() if value & b]
    rest = value & ~sum(table)
    if rest:
        out.append(f"unknown:0x{rest:x}")
    return out


def _utc(sec) -> str | None:
    if not sec:
        return None
    try:
        return datetime.fromtimestamp(sec, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _time(base: int, extra: int | None) -> dict:
    """ext4 time: signed 32-bit seconds; with `extra`, two epoch bits
    (adding 2^32 s each) and 30 bits of nanoseconds."""
    sec = base - (1 << 32) if base & 0x80000000 else base
    ns = 0
    if extra is not None:
        sec += (extra & 3) << 32
        ns = extra >> 2
    return {"raw": base, "extra": extra, "unix_s": sec, "ns": ns,
            "utc": _utc(sec), "epoch": "unix-s (+ ext4 extra: epoch bits, ns)"}


def enc_name(raw: bytes) -> str:
    return "~enc~" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


@dataclass
class Inode:
    ino: int
    mode: int
    kind: str
    uid: int
    gid: int
    size: int
    links: int
    flags: int
    blocks: int
    i_block: bytes
    times: dict
    deleted: bool
    raw: bytes = field(repr=False, default=b"")
    extra_isize: int = 0
    file_acl: int = 0
    generation: int = 0

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & FL_ENCRYPT)

    def as_dict(self) -> dict:
        return {"ino": self.ino, "mode": oct(self.mode), "kind": self.kind,
                "uid": self.uid, "gid": self.gid, "size": self.size,
                "links": self.links, "flags": hex(self.flags),
                "encrypted": self.encrypted, "inline": bool(
                    self.flags & FL_INLINE), "deleted": self.deleted,
                "times": self.times}


@dataclass
class Entry:
    path: str
    ino: int
    kind: str
    name_raw: bytes
    encrypted_name: bool = False
    deleted: bool = False          # a name recovered from directory slack
    parent_ino: int = 0


class Ext4:
    """One ext4 file system on a reader with `read_at(offset, n)`."""

    def __init__(self, reader, base: int = 0, label: str = ""):
        self.reader = reader
        self.base = base
        self.label = label
        self.problems: list = []
        sb = self._read(SB_OFF, 1024)
        if len(sb) < 1024 or struct.unpack_from("<H", sb, 56)[0] != MAGIC:
            raise Ext4Error("no ext4 superblock (magic 0xEF53) at 1024.")
        self.sb = sb
        u32 = lambda o: struct.unpack_from("<I", sb, o)[0]     # noqa: E731
        u16 = lambda o: struct.unpack_from("<H", sb, o)[0]     # noqa: E731
        self.block_size = 1024 << u32(24)
        self.blocks_per_group = u32(32)
        self.inodes_per_group = u32(40)
        self.inodes_count = u32(0)
        self.first_data_block = u32(20)
        self.rev = u32(76)
        self.inode_size = u16(88) if self.rev >= 1 else 128
        self.compat, self.incompat, self.ro_compat = u32(92), u32(96), u32(100)
        self.is64 = bool(self.incompat & 0x80)
        self.desc_size = (u16(254) or 32) if self.is64 else 32
        blocks = u32(4) | ((u32(336) << 32) if self.is64 else 0)
        self.blocks_count = blocks
        self.groups = -(-(blocks - self.first_data_block)
                        // max(1, self.blocks_per_group))
        self.meta_bg = bool(self.incompat & 0x10)
        self.first_meta_bg = u32(260)
        self.sparse_super = bool(self.ro_compat & 0x1)
        if self.incompat & 0x8:
            raise Ext4Error("this is an external journal device, not a file "
                            "system.")
        # bigalloc: allocation is in clusters, but extents, inode tables and
        # s_blocks_per_group are still counted in blocks — reading is the same
        self.cluster_size = (self.block_size << (u32(28) - u32(24))
                             if self.ro_compat & 0x200 else self.block_size)
        self._gd_blocks: dict = {}
        self._itable = {}
        self._journal_map = None
        log.info("ext4 %s: %d-byte blocks, %d groups, %d inodes of %d bytes, "
                 "features %s", label or "(fs)", self.block_size, self.groups,
                 self.inodes_count, self.inode_size,
                 self.info()["features"])

    # -- raw ------------------------------------------------------------------
    def _read(self, off: int, n: int) -> bytes:
        return self.reader.read_at(self.base + off, n)

    def block(self, n: int, count: int = 1) -> bytes:
        return self._read(n * self.block_size, count * self.block_size)

    def info(self) -> dict:
        sb, u32 = self.sb, (lambda o: struct.unpack_from("<I", self.sb, o)[0])
        name = sb[120:136].split(b"\x00")[0].decode("utf-8", "replace")
        last = sb[136:200].split(b"\x00")[0].decode("utf-8", "replace")
        return {"fs": "ext4", "parser": PARSER_VERSION, "label": self.label,
                "volume_name": name, "last_mounted_at": last,
                "uuid": sb[104:120].hex(), "block_size": self.block_size,
                "blocks": self.blocks_count, "groups": self.groups,
                "inodes": self.inodes_count, "inode_size": self.inode_size,
                "cluster_size": self.cluster_size, "meta_bg": self.meta_bg,
                "features": {"compat": _flags(self.compat, COMPAT),
                             "incompat": _flags(self.incompat, INCOMPAT),
                             "ro_compat": _flags(self.ro_compat, RO_COMPAT)},
                "file_based_encryption": bool(self.incompat & 0x10000),
                "needs_recovery": bool(self.incompat & 0x4),
                "times": {"last_mount": _time(u32(44), None),
                          "last_write": _time(u32(48), None),
                          "created": _time(u32(264), None),
                          "last_check": _time(u32(64), None)},
                "mount_count": struct.unpack_from("<H", sb, 52)[0],
                "state": {1: "clean", 2: "errors"}.get(
                    struct.unpack_from("<H", sb, 58)[0], "not clean"),
                "problems": self.problems}

    # -- inodes ---------------------------------------------------------------
    def _has_super(self, group: int) -> bool:
        """Does this group hold a superblock backup (and so, under meta_bg,
        push its descriptor block one block on)?"""
        if group <= 1 or not self.sparse_super:
            return True
        for p in (3, 5, 7):
            n = p
            while n < group:
                n *= p
            if n == group:
                return True
        return False

    def _descriptor(self, group: int) -> bytes:
        """One group descriptor — from the flat table after the superblock,
        or (meta_bg) from its meta-group's own descriptor block."""
        per = self.block_size // self.desc_size
        mg, idx = divmod(group, per)
        if self.meta_bg and mg >= self.first_meta_bg:
            first = mg * per
            blk = (self.first_data_block + first * self.blocks_per_group
                   + (1 if self._has_super(first) else 0))
        else:
            blk = self.first_data_block + 1 + mg
        if blk not in self._gd_blocks:
            self._gd_blocks[blk] = self.block(blk)
        return self._gd_blocks[blk][idx * self.desc_size:
                                    (idx + 1) * self.desc_size]

    def _inode_table(self, group: int) -> int:
        if group not in self._itable:
            d = self._descriptor(group)
            lo = struct.unpack_from("<I", d, 8)[0]
            hi = (struct.unpack_from("<I", d, 0x28)[0]
                  if self.desc_size >= 64 else 0)
            self._itable[group] = lo | (hi << 32)
        return self._itable[group]

    def inode_location(self, ino: int) -> int:
        if not 1 <= ino <= self.inodes_count:
            raise Ext4Error(f"inode {ino} out of range")
        g, i = divmod(ino - 1, self.inodes_per_group)
        return self._inode_table(g) * self.block_size + i * self.inode_size

    def decode_inode(self, ino: int, raw: bytes) -> Inode:
        u16 = lambda o: struct.unpack_from("<H", raw, o)[0]    # noqa: E731
        u32 = lambda o: struct.unpack_from("<I", raw, o)[0]    # noqa: E731
        mode = u16(0)
        extra = u16(128) if self.inode_size > 128 and len(raw) > 130 else 0
        has = lambda off: extra and 128 + extra >= off + 4    # noqa: E731
        times = {"atime": _time(u32(8), u32(140) if has(140) else None),
                 "ctime": _time(u32(12), u32(132) if has(132) else None),
                 "mtime": _time(u32(16), u32(136) if has(136) else None),
                 "crtime": (_time(u32(144), u32(148) if has(148) else None)
                            if has(144) else None),
                 "dtime": _time(u32(20), None)}
        flags = u32(32)
        blocks = u32(28) | (u16(116) << 32)
        links = u16(26)
        dtime = u32(20)
        return Inode(
            ino=ino, mode=mode, kind=KINDS.get(mode & S_IFMT, "unknown"),
            uid=u16(2) | (u16(120) << 16), gid=u16(24) | (u16(122) << 16),
            size=u32(4) | (u32(108) << 32), links=links, flags=flags,
            blocks=blocks, i_block=raw[40:100], times=times,
            deleted=bool(dtime) or (links == 0 and mode != 0),
            raw=raw, extra_isize=extra,
            file_acl=u32(104) | (u16(118) << 32), generation=u32(100))

    def inode(self, ino: int) -> Inode:
        return self.decode_inode(ino, self._read(self.inode_location(ino),
                                                 self.inode_size))

    # -- data -------------------------------------------------------------------
    def _extent_runs(self, node: bytes, depth_guard: int = 0) -> list:
        """[(logical, physical, count, unwritten)] from an extent node."""
        if len(node) < 12:
            return []
        magic, entries, _max, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != EXT_MAGIC:
            raise Ext4Error("bad extent header")
        if depth_guard > 8:
            raise Ext4Error("extent tree too deep")
        runs = []
        for i in range(entries):
            o = 12 + 12 * i
            if o + 12 > len(node):
                break
            if depth == 0:
                lblk, ln, hi, lo = struct.unpack_from("<IHHI", node, o)
                unwritten = ln > 32768
                runs.append((lblk, lo | (hi << 32),
                             ln - 32768 if unwritten else ln, unwritten))
            else:
                _lblk, lo, hi = struct.unpack_from("<IIH", node, o)
                runs += self._extent_runs(self.block(lo | (hi << 32)),
                                          depth_guard + 1)
        return runs

    def _map_runs(self, ino: Inode) -> list:
        """The old direct/indirect block map as runs."""
        per = self.block_size // 4
        ptrs = struct.unpack_from("<15I", ino.i_block, 0)
        need = -(-ino.size // self.block_size)
        out, lblk = [], 0

        def add(p):
            nonlocal lblk
            if p:
                out.append((lblk, p, 1, False))
            lblk += 1

        def walk(p, level):
            nonlocal lblk
            if lblk >= need:
                return
            if not p:
                lblk += per ** level
                return
            for q in struct.unpack_from(f"<{per}I", self.block(p), 0):
                if lblk >= need:
                    return
                if level == 1:
                    add(q)
                else:
                    walk(q, level - 1)

        for p in ptrs[:12]:
            if lblk >= need:
                break
            add(p)
        for level, p in ((1, ptrs[12]), (2, ptrs[13]), (3, ptrs[14])):
            walk(p, level)
        merged = []
        for r in out:
            if merged and merged[-1][0] + merged[-1][2] == r[0] and \
                    merged[-1][1] + merged[-1][2] == r[1]:
                lb, pb, c, u = merged[-1]
                merged[-1] = (lb, pb, c + 1, u)
            else:
                merged.append(r)
        return merged

    def runs(self, ino: Inode) -> list:
        if ino.flags & FL_INLINE:
            return []
        if ino.flags & FL_EXTENTS:
            return self._extent_runs(ino.i_block)
        return self._map_runs(ino)

    def _inline(self, ino: Inode) -> bytes:
        """Inline data: the 60 bytes of i_block, then `system.data`."""
        data = ino.i_block
        more = self.xattrs(ino).get(("system.", "data"), b"")
        return (data + more)[:ino.size] if ino.kind != "dir" else data + more

    def xattrs(self, ino: Inode) -> dict:
        """In-inode extended attributes {(prefix, name): value}."""
        out = {}
        start = 128 + ino.extra_isize
        raw = ino.raw
        if not ino.extra_isize or start + 4 > len(raw) or \
                struct.unpack_from("<I", raw, start)[0] != 0xEA020000:
            return out
        base = start + 4
        o = base
        prefixes = {1: "user.", 2: "system.posix_acl_access",
                    3: "system.posix_acl_default", 4: "trusted.",
                    6: "security.", 7: "system.", 8: "system.richacl"}
        while o + 16 <= len(raw):
            nlen, idx, voff, _vino, vsize, _h = struct.unpack_from(
                "<BBHIII", raw, o)
            if nlen == 0 and idx == 0 and voff == 0:
                break
            name = raw[o + 16:o + 16 + nlen].decode("utf-8", "replace")
            out[(prefixes.get(idx, f"[{idx}]"), name)] = \
                raw[base + voff:base + voff + vsize]
            o += (16 + nlen + 3) & ~3
        return out

    def iter_file(self, ino: Inode, chunk: int = 1 << 20, limit=None):
        """The file's bytes in order; holes and unwritten extents as zeros."""
        size = ino.size if limit is None else min(ino.size, limit)
        if ino.flags & FL_INLINE:
            yield self._inline(ino)[:size]
            return
        if ino.kind == "link" and ino.size < 60 and not (
                ino.flags & (FL_EXTENTS | FL_INLINE)):
            yield ino.i_block[:size]           # a fast symlink
            return
        bs, pos = self.block_size, 0
        for lblk, pblk, count, unwritten in sorted(self.runs(ino)):
            start = lblk * bs
            if start >= size:
                break
            if start > pos:                      # a hole
                gap = start - pos
                while gap > 0:
                    n = min(gap, chunk)
                    yield b"\x00" * n
                    gap -= n
                pos = start
            left = min(count * bs, size - start)
            off = 0
            while left > 0:
                n = min(left, chunk)
                yield (b"\x00" * n if unwritten
                       else self._read(pblk * bs + off, n))
                off += n
                left -= n
                pos += n
        while pos < size:                         # trailing hole
            n = min(size - pos, chunk)
            yield b"\x00" * n
            pos += n

    def read_file(self, ino: Inode, cap: int = 64 << 20) -> bytes:
        if ino.size > cap:
            raise Ext4Error(f"inode {ino.ino}: {ino.size} bytes is over the "
                            f"{cap}-byte read cap")
        return b"".join(self.iter_file(ino))

    def readlink(self, ino: Inode) -> str:
        return b"".join(self.iter_file(ino, limit=4096)).decode(
            "utf-8", "replace")

    # -- directories ---------------------------------------------------------
    def _dirents(self, buf: bytes, encrypted: bool, tail_ok=True):
        """(live, deleted) dirents in one directory block."""
        live, dead = [], []
        o, n = 0, len(buf)
        while o + 8 <= n:
            ino, rec, nlen, ftype = struct.unpack_from("<IHBB", buf, o)
            if rec < 8 or o + rec > n or rec % 4:
                self.problems.append("directory block with a bad rec_len")
                break
            if ino and nlen and 8 + nlen <= rec:
                live.append((ino, buf[o + 8:o + 8 + nlen], ftype))
            elif not ino and nlen and ftype != 0xDE and 8 + nlen <= rec:
                # the first entry of a block, deleted: its inode number is
                # zeroed but the name can survive
                dead.append((0, buf[o + 8:o + 8 + nlen], ftype))
            real = (8 + nlen + 3) & ~3 if ino else 0
            # slack after the real entry: deleted names may still be there
            s = o + max(real, 8 if ino else 0)
            while s + 8 <= o + rec:
                dino, drec, dnlen, dft = struct.unpack_from("<IHBB", buf, s)
                if dino and 0 < dnlen and s + 8 + dnlen <= o + rec and \
                        dino <= self.inodes_count and dft <= 7 and \
                        drec >= 8 + dnlen:
                    name = buf[s + 8:s + 8 + dnlen]
                    if encrypted or all(32 <= b < 127 or b >= 0x80
                                        for b in name):
                        dead.append((dino, name, dft))
                        s += (8 + dnlen + 3) & ~3
                        continue
                s += 4
            o += rec
        return live, dead

    def listdir(self, ino: Inode):
        """([(child_ino, name_bytes, type)], [deleted …]) of a directory."""
        enc = ino.encrypted
        if ino.flags & FL_INLINE:
            data = self._inline(ino)
            parent = struct.unpack_from("<I", data, 0)[0]
            live, dead = self._dirents(data[4:60], enc)
            if len(data) > 60:
                l2, d2 = self._dirents(data[60:], enc)
                live += l2
                dead += d2
            return [(parent, b"..", 2)] + live, dead
        live, dead = [], []
        bs = self.block_size
        data = b"".join(self.iter_file(ino))
        for o in range(0, len(data) - bs + 1, bs):
            lv, dd = self._dirents(data[o:o + bs], enc)
            live += lv
            dead += dd
        return live, dead

    def walk(self, *, deleted_names: bool = True, max_entries: int = 5_000_000):
        """Every path from the root, depth-first; deleted names as well."""
        seen = {ROOT_INO}
        stack = [("", ROOT_INO)]
        count = 0
        while stack:
            path, dino = stack.pop()
            try:
                d = self.inode(dino)
                live, dead = self.listdir(d)
            except Exception as exc:          # noqa: BLE001 - recorded
                self.problems.append(f"{path or '/'}: {exc}")
                log.warning("ext4 %s: directory %s unreadable: %s",
                            self.label, path or "/", exc)
                continue
            for cino, raw, ft in live:
                if raw in (b".", b".."):
                    continue
                name = enc_name(raw) if d.encrypted else raw.decode(
                    "utf-8", "surrogateescape")
                p = f"{path}/{name}" if path else name
                kind = DIRENT_TYPES.get(ft, "unknown")
                count += 1
                if count > max_entries:
                    self.problems.append(f"stopped at {max_entries} entries")
                    return
                yield Entry(p, cino, kind, raw, d.encrypted, False, dino)
                if kind == "dir" and cino not in seen:
                    seen.add(cino)
                    stack.append((p, cino))
            if deleted_names:
                for cino, raw, ft in dead:
                    name = enc_name(raw) if d.encrypted else raw.decode(
                        "utf-8", "surrogateescape")
                    p = f"{path}/{name}" if path else name
                    yield Entry(p, cino, DIRENT_TYPES.get(ft, "unknown"), raw,
                                d.encrypted, True, dino)

    def lookup(self, path: str) -> Inode:
        ino = self.inode(ROOT_INO)
        for part in [p for p in path.split("/") if p]:
            live, _ = self.listdir(ino)
            want = part.encode("utf-8", "surrogateescape")
            hit = [c for c, n, _t in live if n == want or (
                ino.encrypted and enc_name(n) == part)]
            if not hit:
                raise FileNotFoundError(path)
            ino = self.inode(hit[0])
        return ino

    # -- deleted inodes and the journal ------------------------------------------
    def deleted_inodes(self, limit: int = 100_000) -> list:
        """Inodes in use once and now freed (dtime set, or no links), scanned
        group by group. ext4 zeroes a freed inode's extent tree, so contents
        usually come only from the journal (see `journal_history`)."""
        out = []
        per_block = self.block_size // self.inode_size
        for g in range(self.groups):
            table = self._inode_table(g)
            for b in range(-(-self.inodes_per_group // per_block)):
                buf = self.block(table + b)
                for k in range(per_block):
                    idx = b * per_block + k
                    if idx >= self.inodes_per_group:
                        break
                    raw = buf[k * self.inode_size:(k + 1) * self.inode_size]
                    if len(raw) < 128 or not any(raw[:4]):
                        continue
                    ino = self.decode_inode(g * self.inodes_per_group + idx + 1,
                                            raw)
                    if ino.deleted and ino.mode:
                        out.append(ino)
                        if len(out) >= limit:
                            return out
        return out

    def _journal(self):
        """(journal inode, its runs, jbd2 superblock fields)."""
        if self._journal_map is None:
            jino = struct.unpack_from("<I", self.sb, 224)[0] or JOURNAL_INO
            if not self.compat & 0x4 or not jino:
                self._journal_map = (None, [], {})
                return self._journal_map
            j = self.inode(jino)
            runs = sorted(self.runs(j))
            first = self._jblock(runs, 0)
            hdr = struct.unpack_from(">III", first, 0)
            if hdr[0] != JBD2_MAGIC:
                self.problems.append("journal superblock magic missing")
                self._journal_map = (j, runs, {})
                return self._journal_map
            f = struct.unpack_from(">IIIIIIIII", first, 12)
            jsb = {"version": 2 if hdr[1] == 4 else 1, "block_size": f[0],
                   "max_len": f[1], "first": f[2], "sequence": f[3],
                   "start": f[4], "compat": f[6], "incompat": f[7]}
            self._journal_map = (j, runs, jsb)
        return self._journal_map

    def _jblock(self, runs, n):
        for lblk, pblk, count, _u in runs:
            if lblk <= n < lblk + count:
                return self.block(pblk + n - lblk)
        return b"\x00" * self.block_size

    def journal_history(self, *, max_tags: int = 2_000_000) -> dict:
        """Every logged block in the journal: which fs block it copies, in
        which transaction. Inode-table copies are decoded into inode versions."""
        j, runs, jsb = self._journal()
        out = {"present": j is not None, "superblock": jsb, "transactions": {},
               "logged_blocks": 0, "inode_versions": [], "problems": []}
        if not jsb:
            return out
        inc = jsb["incompat"]
        csum3, csum2, b64 = inc & 0x10, inc & 0x8, inc & 0x2
        if csum3:
            tag_size = 16
        else:
            tag_size = 12 + (2 if csum2 else 0) - (0 if b64 else 4)
        total, first = jsb["max_len"], jsb["first"] or 1
        bs = self.block_size
        itables = {}
        for g in range(self.groups):
            t = self._inode_table(g)
            itables[g] = (t, t + -(-self.inodes_per_group * self.inode_size
                                   // bs))
        tags = 0
        for jb in range(first, total):
            blk = self._jblock(runs, jb)
            magic, btype, seq = struct.unpack_from(">III", blk, 0)
            if magic != JBD2_MAGIC or btype != 1:
                continue
            o, n = 12, 0
            end = bs - (4 if (csum2 or csum3) else 0)
            while o + tag_size <= end:
                if csum3:
                    lo, flags, hi = struct.unpack_from(">III", blk, o)
                else:
                    lo = struct.unpack_from(">I", blk, o)[0]
                    flags = struct.unpack_from(">H", blk, o + 6)[0]
                    hi = struct.unpack_from(">I", blk, o + 8)[0] if b64 else 0
                fsblk = lo | ((hi << 32) if b64 else 0)
                n += 1
                data_jb = jb + n
                if data_jb >= total:
                    data_jb = first + (data_jb - total)
                tags += 1
                out["logged_blocks"] += 1
                out["transactions"].setdefault(seq, []).append(fsblk)
                for g, (a, b) in itables.items():
                    if a <= fsblk < b and not flags & 0x4:
                        copy = self._jblock(runs, data_jb)
                        if flags & 0x1:            # escaped
                            copy = struct.pack(">I", JBD2_MAGIC) + copy[4:]
                        per = bs // self.inode_size
                        for k in range(per):
                            idx = (fsblk - a) * per + k
                            if idx >= self.inodes_per_group:
                                break
                            raw = copy[k * self.inode_size:
                                       (k + 1) * self.inode_size]
                            if not any(raw[:4]):
                                continue
                            v = self.decode_inode(
                                g * self.inodes_per_group + idx + 1, raw)
                            out["inode_versions"].append(
                                {"seq": seq, "journal_block": data_jb,
                                 "fs_block": fsblk, "inode": v})
                        break
                o += tag_size + (0 if flags & 0x2 else 16)
                if flags & 0x8 or tags >= max_tags:
                    break
        out["transactions"] = {k: len(v) for k, v in
                               sorted(out["transactions"].items())}
        log.info("ext4 %s journal: %d transactions, %d logged blocks, %d "
                 "inode versions", self.label, len(out["transactions"]),
                 out["logged_blocks"], len(out["inode_versions"]))
        return out

    def recovered_inodes(self) -> list:
        """For each inode deleted now: its newest journal version that was
        still live (links > 0, no dtime) — size, times and extents as they
        were. Data read from those extents may since have been overwritten."""
        dead = {i.ino: i for i in self.deleted_inodes()}
        best = {}
        for v in self.journal_history()["inode_versions"]:
            ino = v["inode"]
            if ino.ino in dead and not ino.deleted and ino.mode:
                if ino.ino not in best or v["seq"] > best[ino.ino]["seq"]:
                    best[ino.ino] = v
        out = []
        for n, v in sorted(best.items()):
            ino = v["inode"]
            try:
                runs = self.runs(ino)
            except Ext4Error as exc:
                runs = []
                self.problems.append(f"recovered inode {n}: {exc}")
            out.append({"ino": n, "seq": v["seq"], "then": ino.as_dict(),
                        "now": dead[n].as_dict(), "runs": runs,
                        "note": "from the journal; the blocks may since have "
                                "been reused — check before relying on the "
                                "bytes"})
        return out
