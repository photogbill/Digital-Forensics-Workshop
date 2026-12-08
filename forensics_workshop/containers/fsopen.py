# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Find and open every ext4 / F2FS file system in an Android physical image.

DFW_android_ingestion.md A12. One entry point, `discover(reader)`, for what a
physical extraction arrives as:

* an **Android sparse image** (expanded on the fly by `SparseView`);
* a **`super.img`** — each logical partition (system, vendor, product…),
  its liblp extents stitched into one readable span by `ExtentReader`;
* a **whole disk with a partition table** (GPT from a full-chip / EDL dump)
  — each partition, with its GPT name (`userdata`, `metadata`, `efs`…);
* a **bare file system** (`userdata.img`, `system.img`).

Each is identified (ext4 / F2FS / other) and, for ext4 and F2FS, opened with
the readers in `ext4.py` / `f2fs.py`. Nothing is written; every read goes
through the reader passed in (an `image.ImageSource`, normally).

`mount_prefix` says where a file system's root sat on its machine, so its
files get the paths parsers expect: an Android partition by its name
(`userdata` → `data/`); a Linux disk's partitions by what their roots hold
(a root file system → `/`, a boot partition → `boot/`); anything else under
its own partition label. DFW is not only for phones — a Linux server's or
desktop's disk image is read the same way.
"""

from __future__ import annotations

import logging

from . import android_image as _ai
from .ext4 import Ext4, Ext4Error
from .f2fs import F2fs, F2fsError

log = logging.getLogger(__name__)

PARSER_VERSION = "fsopen-1 (2026-12-07)"

#: GPT / liblp partition name (without its A/B slot suffix) → where Android
#: mounts it. A system partition is system-as-root since Android 10: its root
#: already holds `system/`, so it maps to "".
MOUNTS = {"userdata": "data/", "data": "data/", "metadata": "metadata/",
          "cache": "cache/", "vendor": "vendor/", "product": "product/",
          "system_ext": "system_ext/", "odm": "odm/", "efs": "efs/",
          "persist": "mnt/vendor/persist/", "prism": "prism/",
          "optics": "optics/", "omr": "omr/", "carrier": "carrier/",
          "system": ""}


class FnReader:
    """`read_at` + `size` over a `read(offset, n)` function."""

    def __init__(self, read, size: int):
        self._read, self.size = read, size

    def read_at(self, offset: int, n: int) -> bytes:
        return self._read(offset, n)


class Window:
    """A byte window onto a reader (a GPT partition)."""

    def __init__(self, reader, offset: int, length: int):
        self.reader, self.offset = reader, offset
        self.size = max(0, min(length, reader.size - offset))

    def read_at(self, offset: int, n: int) -> bytes:
        end = min(offset + n, self.size)
        return b"" if offset >= end else self.reader.read_at(
            self.offset + offset, end - offset)


class ExtentReader:
    """A super.img logical partition: its liblp extents as one span.
    `zero` extents read as zeros."""

    def __init__(self, reader, extents: list):
        self.reader = reader
        self.map = []
        pos = 0
        for e in extents:
            n = e["sectors"] * 512
            self.map.append((pos, n, e["type"], e.get("target_sector", 0) * 512))
            pos += n
        self.size = pos

    def read_at(self, offset: int, n: int) -> bytes:
        out = bytearray()
        end = min(offset + n, self.size)
        for start, length, kind, phys in self.map:
            if offset >= end:
                break
            if start + length <= offset or start >= end:
                continue
            a, b = max(offset, start), min(end, start + length)
            out += (bytes(b - a) if kind != "linear"
                    else self.reader.read_at(phys + a - start, b - a))
            offset = b
        return bytes(out)


class _AsFile:
    """A reader as a seek/read file object (for the sparse header parser)."""

    def __init__(self, reader):
        self.r, self.pos = reader, 0

    def seek(self, pos, whence=0):
        self.pos = pos if whence == 0 else (self.pos + pos if whence == 1
                                            else self.r.size + pos)
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        n = self.r.size - self.pos if n is None or n < 0 else n
        data = self.r.read_at(self.pos, n)
        self.pos += len(data)
        return data


def base_name(name: str) -> str:
    n = (name or "").lower()
    return n[:-2] if n.endswith(("_a", "_b")) else n


def mount_prefix(name: str, fs=None) -> str:
    """Where this file system's root sat on its machine."""
    n = base_name(name)
    if n in MOUNTS:
        return MOUNTS[n]
    root = set()
    if fs is not None:                     # unnamed: look at its root
        try:
            root = {e.path for e in _top(fs)}
        except Exception:                  # noqa: BLE001 - best effort
            root = set()
    if {"system", "data", "app"} <= root or "user_de" in root:
        return "data/"                     # an Android userdata root
    if "system" in root and ("bin" in root or "etc" in root) and \
            "usr" not in root:
        return ""                          # Android system-as-root
    if "etc" in root and ("usr" in root or "bin" in root or "var" in root):
        return ""                          # a Linux root file system
    if "grub" in root or "grub2" in root or "efi" in root or any(
            p.startswith(("vmlinuz", "initrd", "initramfs")) for p in root):
        return "boot/"                     # a Linux /boot
    if "home" in root and len(root) <= 3:
        return "home/"
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in n)
    return f"{safe}/" if safe else ""


def _top(fs):
    for e in fs.walk(deleted_names=False, max_entries=500):
        if "/" not in e.path:
            yield e


def open_fs(reader, label: str = ""):
    """An Ext4 or F2fs reader for whatever is at offset 0, or None."""
    ident = _ai.identify_fs(reader.read_at)
    try:
        if ident.get("fs") == "ext4":
            return Ext4(reader, label=label)
        if ident.get("fs") == "f2fs":
            return F2fs(reader, label=label)
    except (Ext4Error, F2fsError) as exc:
        log.warning("%s: %s refused: %s", label, ident.get("fs"), exc)
        raise
    return None


def discover(reader, *, name_hint: str = "") -> list:
    """Every file system in the image: [{name, how, size, fs, ident,
    reader, mount, error}]. `fs` is an open Ext4/F2fs or None."""
    out = []
    how = []
    smap = _ai.sparse_map(_AsFile(reader))
    if smap:
        view = _ai.SparseView(_AsFile(reader), smap)
        reader = view
        how.append(f"sparse ({smap['expanded_bytes']:,} bytes expanded)")
        log.info("image is an Android sparse image: %d chunks",
                 len(smap["chunks"]))

    def add(name, r, via):
        rec = {"name": name, "how": " · ".join(how + [via]), "size": r.size,
               "ident": _ai.identify_fs(r.read_at), "fs": None, "reader": r,
               "mount": "", "error": None}
        if rec["ident"].get("fs") in ("ext4", "f2fs"):
            try:
                rec["fs"] = open_fs(r, label=name)
            except (Ext4Error, F2fsError) as exc:
                rec["error"] = str(exc)
        rec["mount"] = mount_prefix(name, rec["fs"])
        out.append(rec)
        log.info("found %s via %s: %s (%s bytes), mounts at %r", name,
                 rec["how"], rec["ident"].get("fs"), f"{r.size:,}",
                 rec["mount"])

    lp = _ai.lp_partitions(reader.read_at)
    if lp and lp.get("partitions"):
        for p in lp["partitions"]:
            if p["extents"]:
                add(p["name"], ExtentReader(reader, p["extents"]), "super.img")
        return out
    ident = _ai.identify_fs(reader.read_at)
    if ident.get("fs") in ("ext4", "f2fs"):
        add(name_hint or "image", reader, "whole image")
        return out
    from .. import partitions
    try:
        table = partitions.read_table(reader)
    except Exception as exc:               # noqa: BLE001 - reported
        log.warning("partition table unreadable: %s", exc)
        table = None
    if table is not None and table.scheme in ("gpt", "mbr"):
        for p in table.partitions:
            if p.kind != "partition" or not p.length:
                continue
            label = p.name or p.entry.replace(":", "")   # gpt3 / mbr1
            add(label, Window(reader, p.offset, p.length),
                f"{table.scheme} {p.entry}")
    return out
