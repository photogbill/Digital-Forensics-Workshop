# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""File systems inside an Android physical image, as case evidence.

DFW_android_ingestion.md A12. A raw-image evidence item (registered with
`add-image`, hashed with `image`) that holds ext4 / F2FS — a `userdata.img`,
a sparse image, a `super.img`, a full-chip dump with a GPT — gets its files
into the case **without mounting or extracting anything**:

* `add_image_fs` walks each chosen file system and writes one `files` row
  per file, directory and link, under the path the phone mounted it at
  (`userdata` → `data/…`), each file hashed (MD5/SHA-1/SHA-256) and typed by
  signature, exactly like a folder or archive ingest — so `files`, `dupes`,
  the hunts and **every Android parser** run over it unchanged (through
  `evtree.ImageFsTree`).
* Beside each row, `image_fs_entries` keeps what the file system said:
  inode / node id, owner, mode, flags, all times with nanoseconds,
  **creation time** and deletion time, and whether the node is **file-based
  encrypted** (its bytes are then ciphertext — hashed as found, typed as
  encrypted, never decoded without keys).
* **Deleted names** found in directory slack (ext4) or freed dentry slots
  (F2FS) are `image_fs_entries` rows only (`deleted = 1`, under
  `~deleted~/…`), never `files` rows — so no parser mistakes them for live
  files. ext4 **journal-recovered inodes** and F2FS **NAT history** and the
  other checkpoint go into `image_fs.info_json` and the custody record.
* Chain of custody: `image_fs.started` / `.completed` / `.failed`, with the
  manifest digest; parser versions recorded. Every step is logged.
"""

from __future__ import annotations

import json
import logging
import time
import uuid

from . import diskimage, filetype, hashing
from . import index as _index
from .containers import fsopen
from .containers.ext4 import PARSER_VERSION as EXT4_VERSION
from .containers.f2fs import PARSER_VERSION as F2FS_VERSION
from .errors import Cancelled, EvidenceError
from .extract import copy_stream_to_case
from .ingest import FILE_COLUMNS, manifest_digest
from .timeutil import utc_now

log = logging.getLogger(__name__)

PARSER_VERSION = "imagefs-1 (2026-12-07)"
BATCH = 500
ENTRY_COLUMNS = ("evidence_id", "relpath", "partition", "fs_path", "inode",
                 "kind", "size", "mode", "uid", "gid", "links", "flags",
                 "encrypted", "deleted", "times_json", "detail_json")
CTIME_NOTE = ("inode change time (ext4/F2FS), not creation — creation time, "
              "where the file system keeps one, is in image_fs_entries")
_open: dict = {}


def _ns(t) -> int | None:
    if not t or t.get("raw") in (None, 0):
        return None
    sec = t.get("unix_s", t.get("raw"))
    return sec * 1_000_000_000 + (t.get("ns") or 0)


def describe(path) -> list:
    """Every file system in an image file — no case needed. Read-only."""
    from .image import ImageSource
    with ImageSource.open(path) as src:
        found = fsopen.discover(src)
        return [{"name": f["name"], "how": f["how"], "size": f["size"],
                 "mount": f["mount"], "ident": f["ident"], "error": f["error"],
                 "info": f["fs"].info() if f["fs"] else None}
                for f in found]


def _source(case, evidence_id):
    key = (str(case.root), evidence_id)
    if key not in _open:
        src = diskimage.open_image(case, evidence_id)
        found = {f["name"]: f for f in fsopen.discover(src)}
        _open[key] = (src, found)
    return _open[key]


def close_readers() -> None:
    for src, _found in _open.values():
        src.close()
    _open.clear()


def add_image_fs(case, evidence_id: str, *, names=None, mount=None,
                 progress=None, should_cancel=None) -> dict:
    """Put the image's ext4/F2FS file systems (all, or `names`) into the case.
    `mount` overrides where a single chosen file system's root goes."""
    item = case.evidence_item(evidence_id)
    if item.kind != "raw-image":
        raise EvidenceError(f"{evidence_id} is a {item.kind}; add the image "
                            "with `add-image` first.")
    run_id = uuid.uuid4().hex[:12]
    t0 = time.monotonic()
    src, found = _source(case, evidence_id)
    chosen = [f for n, f in found.items() if f["fs"] is not None and
              (not names or n in names or fsopen.base_name(n) in names)]
    if not chosen:
        raise EvidenceError(
            "no readable ext4 / F2FS file system found"
            + (f" named {', '.join(names)}" if names else "") + ": "
            + "; ".join(f"{n}: {f['ident'].get('fs')}"
                        + (f" ({f['error']})" if f["error"] else "")
                        for n, f in found.items()))
    if mount is not None and len(chosen) != 1:
        raise EvidenceError("--mount needs exactly one file system chosen.")
    summary = {"run_id": run_id, "evidence_id": evidence_id,
               "parser": PARSER_VERSION,
               "readers": {"ext4": EXT4_VERSION, "f2fs": F2FS_VERSION},
               "started_at": utc_now(), "state": "running", "file_systems": []}
    case.custody.record("image_fs.started", actor=case.actor(),
                        target=evidence_id,
                        detail={"run_id": run_id, "parser_version":
                                PARSER_VERSION,
                                "file_systems": [f["name"] for f in chosen]})
    try:
        for f in chosen:
            m = mount if mount is not None else f["mount"]
            if m and not m.endswith("/"):
                m += "/"
            summary["file_systems"].append(
                _one_fs(case, evidence_id, f, m, run_id, progress,
                        should_cancel))
        summary["state"] = "completed"
    except Cancelled:
        summary["state"] = "cancelled"
    except BaseException as exc:
        summary["state"] = "failed"
        summary["error"] = f"{type(exc).__name__}: {exc}"
        log.exception("%s: image-fs failed", evidence_id)
        raise
    finally:
        summary["finished_at"] = utc_now()
        summary["seconds"] = round(time.monotonic() - t0, 1)
        hashes = {}
        if summary["state"] == "completed":
            hashes = {"manifest": manifest_digest(case, evidence_id)}
        case.custody.record(f"image_fs.{summary['state']}", actor=case.actor(),
                            target=evidence_id, hashes=hashes, detail=summary)
        log.info("%s: image-fs %s in %.1fs — %s", evidence_id,
                 summary["state"], summary["seconds"],
                 json.dumps(summary, default=str)[:2000])
    return summary


def _one_fs(case, evidence_id, f, m, run_id, progress, should_cancel) -> dict:
    fs, name = f["fs"], f["name"]
    is_ext4 = hasattr(fs, "journal_history")
    t0 = time.monotonic()
    stats = {"name": name, "fs": "ext4" if is_ext4 else "f2fs", "mount": m,
             "files": 0, "dirs": 0, "links": 0, "deleted_names": 0,
             "encrypted": 0, "bytes": 0, "errors": 0}
    files_rows, entry_rows, seen = [], [], set()
    last = 0.0

    def flush():
        if not files_rows and not entry_rows:
            return
        with _index.session(case.root) as conn:
            conn.executemany(
                f"INSERT OR REPLACE INTO files ({', '.join(FILE_COLUMNS)}) "
                f"VALUES ({', '.join('?' for _ in FILE_COLUMNS)})",
                [tuple(r[c] for c in FILE_COLUMNS) for r in files_rows])
            conn.executemany(
                f"INSERT OR REPLACE INTO image_fs_entries "
                f"({', '.join(ENTRY_COLUMNS)}) VALUES "
                f"({', '.join('?' for _ in ENTRY_COLUMNS)})",
                [tuple(r[c] for c in ENTRY_COLUMNS) for r in entry_rows])
        files_rows.clear()
        entry_rows.clear()

    def unique(rel):
        r, n = rel, 1
        while r.casefold() in seen:
            n += 1
            r = f"{rel}~dup{n}"
        seen.add(r.casefold())
        return r

    for e in fs.walk():
        if should_cancel is not None and should_cancel():
            raise Cancelled("image-fs cancelled")
        rel = unique(("~deleted~/" if e.deleted else "") + m + e.path)
        ent = dict.fromkeys(ENTRY_COLUMNS)
        ent.update(evidence_id=evidence_id, relpath=rel, partition=name,
                   fs_path=e.path, inode=e.ino, kind=e.kind,
                   deleted=int(e.deleted),
                   encrypted=int(e.encrypted_name))
        if e.deleted:
            stats["deleted_names"] += 1
            ent["detail_json"] = json.dumps(
                {"name_raw_hex": e.name_raw.hex(), "parent": e.parent_ino,
                 "note": "a name still in the directory after deletion; the "
                         "node it names may since have been reused"})
            entry_rows.append(ent)
            continue
        try:
            ino = fs.inode(e.ino)
        except Exception as exc:              # noqa: BLE001 - recorded
            ent["detail_json"] = json.dumps({"error": str(exc)})
            entry_rows.append(ent)
            stats["errors"] += 1
            continue
        kind = ino.kind if ino.kind in ("file", "dir", "link") else "file"
        enc = int(ino.encrypted or e.encrypted_name)
        stats["encrypted"] += int(ino.encrypted)
        ent.update(kind=ino.kind, size=ino.size, mode=oct(ino.mode),
                   uid=ino.uid, gid=ino.gid, links=ino.links,
                   flags=hex(ino.flags), encrypted=enc,
                   times_json=json.dumps(ino.times, default=str),
                   detail_json=json.dumps({k: v for k, v in ino.as_dict()
                                           .items() if k not in ("times",)},
                                          default=str))
        row = dict.fromkeys(FILE_COLUMNS)
        nm = rel.rsplit("/", 1)[-1]
        row.update(evidence_id=evidence_id, relpath=rel, kind=kind,
                   size=ino.size if kind == "file" else None,
                   mtime_ns=_ns(ino.times.get("mtime")),
                   atime_ns=_ns(ino.times.get("atime")),
                   ctime_ns=_ns(ino.times.get("ctime")),
                   ctime_meaning=CTIME_NOTE, hidden=int(nm.startswith(".")),
                   system=0, declared_ext=filetype.declared_extension(nm),
                   read_at=utc_now())
        if kind == "dir":
            stats["dirs"] += 1
        elif kind == "link":
            stats["links"] += 1
            try:
                row["link_target"] = fs.readlink(ino)
            except Exception as exc:          # noqa: BLE001
                row["error"] = f"link unreadable: {exc}"
        elif ino.kind != "file":
            row["kind"] = "file"
            row["size"] = 0
            row["not_read_reason"] = f"special file ({ino.kind})"
        else:
            stats["files"] += 1
            try:
                hasher = hashing.Hasher()
                head = bytearray()
                for chunk in fs.iter_file(ino):
                    hasher.update(chunk)
                    if len(head) < filetype.HEAD_BYTES:
                        head += chunk[:filetype.HEAD_BYTES - len(head)]
                h = hasher.result()
                res = filetype.identify(bytes(head), name=rel, size=h.size)
                row.update(md5=h.md5, sha1=h.sha1, sha256=h.sha256,
                           type_id=res.type_id, type_label=res.label,
                           type_family=res.family, type_basis=res.basis,
                           type_confidence=res.confidence,
                           type_note=res.note,
                           ext_mismatch=int(res.ext_mismatch),
                           head_entropy=res.head_entropy,
                           changed_during_read=int(h.size != ino.size))
                if ino.encrypted:
                    row["type_note"] = ("file-based encrypted: these are "
                                        "ciphertext bytes, hashed as found; "
                                        "not decoded without keys")
                stats["bytes"] += h.size
            except Exception as exc:          # noqa: BLE001 - recorded
                row["not_read_reason"] = str(exc)
                stats["errors"] += 1
                log.warning("%s: %s unreadable: %s", evidence_id, rel, exc)
        files_rows.append(row)
        entry_rows.append(ent)
        now = time.monotonic()
        if progress and now - last > 0.5:
            last = now
            progress(f"{name}: {stats['files']:,} files · {stats['bytes']:,} "
                     f"bytes — {rel}")
        if len(files_rows) >= BATCH:
            flush()
    flush()
    info = fs.info()
    extra = {}
    try:
        if is_ext4:
            rec = fs.recovered_inodes()
            extra["journal_recovered_inodes"] = len(rec)
            extra["journal_recovered"] = [
                {k: r[k] for k in ("ino", "seq", "then", "now", "note")}
                | {"runs": r["runs"][:16]} for r in rec[:500]]
        else:
            hist = fs.nat_history()
            extra["nat_moved_nodes"] = len(hist)
            extra["nat_history"] = hist[:500]
    except Exception as exc:                  # noqa: BLE001 - recorded
        extra["history_error"] = str(exc)
        log.warning("%s %s: history unreadable: %s", evidence_id, name, exc)
    stats.update({k: v for k, v in extra.items()
                  if not isinstance(v, list)})
    stats["problems"] = list(fs.problems)[:200]
    stats["seconds"] = round(time.monotonic() - t0, 1)
    with _index.session(case.root) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO image_fs (evidence_id, name, mount, how, "
            "fs, size, info_json, run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, name, m, f["how"], stats["fs"], f["size"],
             json.dumps(info | extra, default=str), run_id))
    log.info("%s %s (%s at %r): %s", evidence_id, name, stats["fs"], m,
             json.dumps(stats, default=str)[:1500])
    return stats


# -- reading back (evtree.ImageFsTree) -------------------------------------------

def _entry(case, evidence_id, relpath):
    with _index.session(case.root) as conn:
        r = conn.execute("SELECT partition, inode FROM image_fs_entries WHERE "
                         "evidence_id = ? AND relpath = ? AND deleted = 0",
                         (evidence_id, relpath)).fetchone()
    if r is None:
        raise EvidenceError(f"{relpath!r} is not a file of {evidence_id}'s "
                            "image file systems.")
    _src, found = _source(case, evidence_id)
    f = found.get(r["partition"])
    if f is None or f["fs"] is None:
        raise EvidenceError(f"{evidence_id}: file system {r['partition']!r} "
                            "not found in the image any more.")
    return f["fs"], f["fs"].inode(r["inode"])


def chunks(case, evidence_id, relpath, *, limit=None):
    fs, ino = _entry(case, evidence_id, relpath)
    yield from fs.iter_file(ino, limit=limit)


def read(case, evidence_id, relpath, cap: int = 64 << 20) -> bytes:
    fs, ino = _entry(case, evidence_id, relpath)
    if ino.size > cap:
        raise EvidenceError(f"{relpath}: over the {cap:,}-byte read cap.")
    return b"".join(fs.iter_file(ino))


def copy(case, evidence_id, relpath, dest):
    return copy_stream_to_case(case, chunks(case, evidence_id, relpath), dest)


def has_fs(case, evidence_id) -> bool:
    with _index.session(case.root) as conn:
        return conn.execute("SELECT 1 FROM image_fs WHERE evidence_id = ? "
                            "LIMIT 1", (evidence_id,)).fetchone() is not None
