# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""An archive as evidence: hash, manifest, verify, working copies.

DFW_android_ingestion.md A1. A phone extraction delivered as a ZIP or TAR is
evidence in its own right — **never extracted wholesale**:

* **The evidence hash is the container's** (MD5, SHA-1, SHA-256 in one
  sequential read), recorded when the archive is ingested; `verify` re-hashes
  it and refuses before the first hash, as for disk images.
* **The member manifest** is one `files` row per member, shaped like a folder
  ingest (path, size, type by signature, MD5/SHA-1/SHA-256 of the member's
  bytes), so `files`, `dupes`, `extract`, the hunts and the model hunts work
  on an archive as they do on a folder. Beside it, an `archive_members` row
  keeps what the container said: raw name, method, CRC — CHECKED against the
  bytes read — compressed size, offset, zone-less DOS time, precise extra-
  field times, POSIX mode, owner, and problems.
* **Members are read in container order** (by local-header offset), so the
  whole ingest is close to one sequential pass — the fastest way to read an
  external USB disk. Resumable: a member already hashed is skipped.
* **Hostile members never crash ingest**: unsafe names get a safe relpath
  and a recorded problem; duplicates get a `~dupN` relpath; a CRC mismatch,
  an unreadable method or an encrypted member is a row that says so.
* **Working copies** (`copy_member`) stream one member into the case,
  refused above an absolute cap or a suspicious compression ratio (a zip
  bomb) unless the caller raises the cap, and stopped if the member yields
  more bytes than it declared.
"""

from __future__ import annotations

import json
import logging
import re
import tarfile
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath

from . import blocker, filetype, hashing
from . import index as _index
from .containers import archive as _archive
from .errors import Cancelled, EvidenceError
from .extract import copy_stream_to_case, free_name, safe_relpath
from .ingest import FILE_COLUMNS, manifest_digest
from .timeutil import utc_now

log = logging.getLogger(__name__)

PARSER_VERSION = "archivecase-1 (2026-12-07)"
CHUNK = 1 << 20
BATCH = 500

#: Working copies above this many bytes are refused unless asked for.
COPY_CAP = 8 * 1024 ** 3
#: …and so is a member that expands more than this many times, above 64 MB.
RATIO_CAP = 200
RATIO_FLOOR = 64 * 1024 ** 2

CTIME_NOTE = "archive member: no creation time is kept by the container"
MEMBER_COLUMNS = ("evidence_id", "relpath", "name", "is_dir", "size",
                  "compressed", "method", "encrypted", "crc32", "crc_ok",
                  "offset", "dos_time_local", "precise_json", "posix_mode",
                  "owner_json", "made_by", "flags_json", "problems_json")


# --------------------------------------------------------------------------
# names


def safe_member_path(name: str) -> tuple[str, list]:
    """A relpath that cannot climb out, and why it differs from the name."""
    problems = []
    raw = name.replace("\x00", "")
    if raw != name:
        problems.append("NUL removed")
    raw = raw.replace("\\", "/")
    raw = re.sub(r"^[A-Za-z]:", "", raw)
    parts = [p for p in raw.split("/") if p not in ("", ".", "..")]
    if not parts:
        parts = ["(unnamed)"]
    safe = "/".join(parts)
    if safe != name.rstrip("/"):
        problems.append(f"stored name {name!r} made safe as {safe!r}")
    return safe, problems


def _precise_mtime_ns(precise: dict):
    """(mtime in ns, where it came from) — or (None, None) when the container
    kept only a zone-less DOS time."""
    ut = (precise.get("ut") or {}).get("mtime")
    if ut and isinstance(ut.get("raw"), int):
        return ut["raw"] * 1_000_000_000, "ZIP UT extra field (UTC)"
    nt = (precise.get("ntfs") or {}).get("mtime")
    if nt and nt.get("raw"):
        return (nt["raw"] - 116444736000000000) * 100, "ZIP NTFS extra (UTC)"
    if precise.get("tar_mtime_raw") is not None:
        return int(precise["tar_mtime_raw"] * 1_000_000_000), "TAR mtime (UTC)"
    return None, None


# --------------------------------------------------------------------------
# an encrypted ADB backup's password: held IN MEMORY for this process only,
# never written to the case, the custody log or any file

_PASSWORDS: dict = {}


def set_password(case, evidence_id: str, password: str) -> None:
    _PASSWORDS[(str(case.root), evidence_id)] = password


def _password(case, evidence_id):
    return _PASSWORDS.get((str(case.root), evidence_id))


# --------------------------------------------------------------------------
# ingest


@dataclass
class ArchiveSummary:
    evidence_id: str
    run_id: str
    state: str
    started_at: str
    finished_at: str = ""
    format: str = ""
    container_bytes: int = 0
    container_hashes: dict = field(default_factory=dict)
    members: int = 0
    files: int = 0
    dirs: int = 0
    links: int = 0
    bytes: int = 0
    resumed: int = 0
    not_read: int = 0
    crc_mismatches: int = 0
    errors: int = 0
    name_problems: int = 0
    ext_mismatches: int = 0
    manifest_sha256: str = ""
    timings: dict = field(default_factory=dict)
    error: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _require_archive(case, evidence_id):
    item = case.evidence_item(evidence_id)
    if item.kind != "archive":
        raise EvidenceError(f"{evidence_id} is a {item.kind}, not an archive.")
    return item


def _member_rows(evidence_id, members, fmt="zip"):
    """Pair each container member with a unique safe relpath. An ADB
    backup's `apps/<pkg>/<domain>/…` is mapped to where it lived on the
    phone (the stored name stays in archive_members)."""
    from .containers.abackup import domain_path
    seen: dict = {}
    out = []
    for m in members:
        name = m.name
        problems_pre = []
        if fmt == "ab":
            name, how = domain_path(m.name)
            if name != m.name:
                problems_pre.append(f"mapped from the backup: {how}")
        safe, problems = safe_member_path(name)
        problems = problems_pre + [p for p in problems
                                   if not (fmt == "ab" and "made safe" in p)]
        key = safe.casefold()
        if key in seen:
            seen[key] += 1
            stem = PurePosixPath(safe)
            safe = str(stem.with_name(f"{stem.stem}~dup{seen[key]}{stem.suffix}"))
            problems.append("duplicate (or case-colliding) name; kept as "
                            f"{safe!r}")
        else:
            seen[key] = 1
        out.append((safe, problems + list(m.problems), m))
    return out


def _hash_member(fh_iter, name):
    hasher = hashing.Hasher()
    head = bytearray()
    for chunk in fh_iter:
        hasher.update(chunk)
        if len(head) < filetype.HEAD_BYTES:
            head.extend(chunk[:filetype.HEAD_BYTES - len(head)])
    return hasher.result(), bytes(head)


def _iter_stream(stream):
    while True:
        block = stream.read(CHUNK)
        if not block:
            return
        yield block


def ingest_archive(case, evidence_id: str, *, progress=None,
                   should_cancel=None) -> ArchiveSummary:
    """Hash the container, then list and hash every member. Resumable."""
    item = _require_archive(case, evidence_id)
    summary = ArchiveSummary(evidence_id, uuid.uuid4().hex[:12], "running",
                             utc_now())
    blocker.check_layout(case.root, item.source)
    case.custody.record("archive.started", actor=case.actor(),
                        target=evidence_id,
                        detail={"run_id": summary.run_id,
                                "source": item.source,
                                "parser_version": PARSER_VERSION})
    t0 = time.monotonic()
    try:
        if progress:
            progress("hashing the container (one sequential read)")
        whole = hashing.hash_evidence(item.source, should_cancel=should_cancel)
        summary.container_hashes = whole.as_dict()
        summary.container_bytes = whole.size
        summary.timings["container_hash_s"] = round(time.monotonic() - t0, 2)
        log.info("%s: container hashed, %d bytes, sha256 %s, %.1fs",
                 evidence_id, whole.size, whole.sha256,
                 summary.timings["container_hash_s"])
        t1 = time.monotonic()
        sniff = _archive.sniff_format(item.source)
        summary.format = sniff["format"]
        fmt = sniff["format"]
        if fmt in ("zip", "ufdr"):
            listing = _archive.list_zip(item.source)
        elif fmt == "ab":
            listing = _archive.list_ab(item.source,
                                       _password(case, evidence_id))
        else:
            listing = _archive.list_tar(item.source)
        paired = _member_rows(evidence_id, listing["members"], fmt)
        summary.members = len(paired)
        summary.name_problems = sum(1 for _s, p, _m in paired if p)
        summary.timings["list_s"] = round(time.monotonic() - t1, 2)
        t2 = time.monotonic()
        _hash_members(case, evidence_id, item.source, fmt, paired,
                      summary, progress, should_cancel,
                      password=_password(case, evidence_id))
        if fmt == "ufdr":
            summary.timings["ufdr_claims"] = ufdr_claims(case, evidence_id)
        summary.timings["members_s"] = round(time.monotonic() - t2, 2)
        summary.state = "completed"
    except Cancelled:
        summary.state = "cancelled"
    except BaseException as exc:
        summary.state = "failed"
        summary.error = f"{type(exc).__name__}: {exc}"
        log.exception("%s: archive ingest failed", evidence_id)
        raise
    finally:
        summary.finished_at = utc_now()
        hashes = {}
        if summary.state == "completed":
            summary.manifest_sha256 = manifest_digest(case, evidence_id)
            hashes = dict(summary.container_hashes,
                          manifest=summary.manifest_sha256)
            hashes.pop("size", None)
        log.info("%s: archive ingest %s — %s", evidence_id, summary.state,
                 json.dumps(summary.as_dict(), default=str)[:2000])
        case.custody.record(f"archive.{summary.state}", actor=case.actor(),
                            target=evidence_id, hashes=hashes,
                            detail=summary.as_dict())
    return summary


def _hash_members(case, evidence_id, source, fmt, paired, summary, progress,
                  should_cancel, password=None):
    with _index.session(case.root) as conn:
        done = {r[0] for r in conn.execute(
            "SELECT relpath FROM files WHERE evidence_id = ? AND "
            "(sha256 IS NOT NULL OR not_read_reason IS NOT NULL OR kind != "
            "'file')", (evidence_id,))}
    files_rows, member_rows = [], []
    last = 0.0

    def flush():
        if not files_rows and not member_rows:
            return
        with _index.session(case.root) as conn:
            conn.executemany(
                f"INSERT OR REPLACE INTO files ({', '.join(FILE_COLUMNS)}) "
                f"VALUES ({', '.join('?' for _ in FILE_COLUMNS)})",
                [tuple(r[c] for c in FILE_COLUMNS) for r in files_rows])
            conn.executemany(
                f"INSERT OR REPLACE INTO archive_members "
                f"({', '.join(MEMBER_COLUMNS)}) VALUES "
                f"({', '.join('?' for _ in MEMBER_COLUMNS)})",
                [tuple(r[c] for c in MEMBER_COLUMNS) for r in member_rows])
        files_rows.clear()
        member_rows.clear()

    def rows_for(safe, problems, m):
        mt_ns, basis = _precise_mtime_ns(m.precise_times)
        kind = "dir" if m.is_dir else ("link" if m.problems and m.problems[0]
                                       .startswith(("symlink", "hardlink"))
                                       else "file")
        row = dict.fromkeys(FILE_COLUMNS)
        name = safe.rsplit("/", 1)[-1]
        row.update(evidence_id=evidence_id, relpath=safe, kind=kind,
                   size=m.size if kind == "file" else None, mtime_ns=mt_ns,
                   ctime_meaning=(f"{CTIME_NOTE}; mtime from {basis}" if basis
                                  else f"{CTIME_NOTE}; only a zone-less DOS "
                                  "time was kept (see archive_members)"),
                   hidden=int(name.startswith(".")), system=0,
                   declared_ext=filetype.declared_extension(name),
                   read_at=utc_now())
        if kind == "link":
            row["link_target"] = m.problems[0].split(" -> ", 1)[-1]
        mem = {"evidence_id": evidence_id, "relpath": safe, "name": m.name,
               "is_dir": int(m.is_dir), "size": m.size,
               "compressed": m.compressed, "method": m.method,
               "encrypted": m.encrypted, "crc32": m.crc32, "crc_ok": None,
               "offset": m.offset, "dos_time_local": m.dos_time_local,
               "precise_json": json.dumps(m.precise_times, default=str),
               "posix_mode": m.posix_mode,
               "owner_json": json.dumps(m.owner, default=str),
               "made_by": m.made_by, "flags_json": json.dumps(m.flags),
               "problems_json": json.dumps(problems)}
        return row, mem

    def finish(row, mem, hashes=None, head=b"", error=None, crc_ok=None):
        if hashes is not None:
            res = filetype.identify(head, name=row["relpath"],
                                    size=hashes.size)
            row.update(md5=hashes.md5, sha1=hashes.sha1, sha256=hashes.sha256,
                       type_id=res.type_id, type_label=res.label,
                       type_family=res.family, type_basis=res.basis,
                       type_confidence=res.confidence, type_note=res.note,
                       ext_mismatch=int(res.ext_mismatch),
                       head_entropy=res.head_entropy,
                       changed_during_read=int(hashes.size != row["size"]))
            summary.bytes += hashes.size
            summary.ext_mismatches += int(res.ext_mismatch)
        if error:
            row["error"] = error
            summary.errors += 1
        mem["crc_ok"] = crc_ok
        files_rows.append(row)
        member_rows.append(mem)

    def tick(safe):
        nonlocal last
        if should_cancel is not None and should_cancel():
            raise Cancelled("archive ingest cancelled")
        now = time.monotonic()
        if progress and now - last > 0.5:
            last = now
            progress(f"{summary.files:,} of {summary.members:,} members · "
                     f"{summary.bytes:,} bytes · {summary.crc_mismatches} CRC "
                     f"mismatches — {safe}")
        if len(files_rows) >= BATCH:
            flush()

    order = sorted(paired, key=lambda x: x[2].offset)
    try:
        with blocker.open_evidence(source) as fh:
            if fmt in ("zip", "ufdr"):
                zf = zipfile.ZipFile(fh, "r")
                by_offset = {zi.header_offset: zi for zi in zf.infolist()}
            else:
                zf = None
                by_offset = {}
            try:
                tar = None
                if fmt == "ab":
                    _hash_ab(case, evidence_id, source, paired, rows_for,
                             finish, tick, summary, done, password)
                    return
                if fmt not in ("zip", "ufdr"):
                    fh.seek(0)
                    tar = tarfile.open(fileobj=fh, mode="r:*")
                    tar_by_name = {t.name: t for t in tar.getmembers()}
                for safe, problems, m in order:
                    tick(safe)
                    row, mem = rows_for(safe, problems, m)
                    if row["kind"] == "dir":
                        summary.dirs += 1
                        finish(row, mem)
                        continue
                    if row["kind"] == "link":
                        summary.links += 1
                        finish(row, mem)
                        continue
                    summary.files += 1
                    if safe in done:
                        summary.resumed += 1
                        summary.bytes += m.size
                        continue
                    if not m.readable:
                        why = (f"encrypted member ({m.encrypted}); give the "
                               "password to read it" if m.encrypted else
                               f"compression method {m.method} is not "
                               "readable here; its compressed bytes are "
                               "still in the container hash")
                        row["not_read_reason"] = why
                        summary.not_read += 1
                        finish(row, mem)
                        continue
                    try:
                        if zf is not None:
                            zi = by_offset[m.offset]
                            with zf.open(zi) as stream:
                                hashes, head = _hash_member(
                                    _iter_stream(stream), safe)
                            finish(row, mem, hashes, head, crc_ok=1)
                        else:
                            stream = tar.extractfile(tar_by_name[m.name])
                            hashes, head = _hash_member(_iter_stream(stream),
                                                        safe)
                            finish(row, mem, hashes, head)
                    except zipfile.BadZipFile as exc:
                        summary.crc_mismatches += 1
                        log.warning("%s: %s: %s", evidence_id, m.name, exc)
                        finish(row, mem, error=f"container check failed: {exc}",
                               crc_ok=0)
                    except (OSError, EOFError, zipfile.LargeZipFile,
                            NotImplementedError, KeyError) as exc:
                        log.warning("%s: %s unreadable: %s", evidence_id,
                                    m.name, exc)
                        finish(row, mem, error=f"unreadable: {exc}")
            finally:
                if zf is not None:
                    zf.close()
                if tar is not None:
                    tar.close()
    finally:
        flush()


def _hash_ab(case, evidence_id, source, paired, rows_for, finish, tick,
             summary, done, password):
    """An ADB backup can only be read forwards: one pass hashes everything."""
    from .containers.abackup import AbStream
    by_name = {m.name: (safe, problems, m) for safe, problems, m in paired}
    stream = AbStream(source, password)
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            for ti in tf:
                safe, problems, m = by_name[ti.name]
                tick(safe)
                row, mem = rows_for(safe, problems, m)
                if not ti.isfile():
                    summary.dirs += int(ti.isdir())
                    finish(row, mem)
                    continue
                summary.files += 1
                if safe in done:
                    summary.resumed += 1
                    continue
                hashes, head = _hash_member(_iter_stream(tf.extractfile(ti)),
                                            safe)
                finish(row, mem, hashes, head)
    finally:
        stream.close()


def ufdr_claims(case, evidence_id: str) -> int:
    """A UFDR's report.xml is the VENDOR'S account of the phone. Counted and
    summarised (device facts, models by type) as parser `ufdr`, kept apart
    from what this engine parsed. Streamed — report.xml can be gigabytes."""
    import xml.etree.ElementTree as ET
    rel = "report.xml"
    try:
        member_record(case, evidence_id, rel)
    except EvidenceError:
        return 0
    parser = ET.XMLPullParser(events=("start", "end"))
    models, meta, depth_meta = {}, [], False
    for chunk in member_chunks(case, evidence_id, rel):
        parser.feed(chunk)
        for ev, el in parser.read_events():
            tag = el.tag.rsplit("}", 1)[-1]
            if ev == "start" and tag == "metadata":
                depth_meta = True
            elif ev == "end" and tag == "metadata":
                depth_meta = False
            elif ev == "end" and tag == "item" and depth_meta:
                meta.append({"name": el.get("name"), "value": (el.text or "")
                             .strip()[:300]})
            elif ev == "end" and tag == "model":
                t = el.get("type", "?")
                models[t] = models.get(t, 0) + 1
                el.clear()
    rows = [("vendor-claim", f"meta:{i}", m["name"] or "", m["value"])
            for i, m in enumerate(meta[:500])]
    rows += [("vendor-claim", f"models:{t}", f"{t} (count)", str(n))
             for t, n in sorted(models.items())]
    with _index.session(case.root) as conn:
        conn.execute("DELETE FROM artefacts WHERE evidence_id = ? AND parser "
                     "= 'ufdr'", (evidence_id,))
        conn.executemany(
            "INSERT INTO artefacts (run_id, evidence_id, source_relpath, "
            "parser, artefact, browser, browser_basis, profile, url, title, "
            "value, detail_json, provenance, row_ref) VALUES ('ufdr', ?, "
            "'report.xml', 'ufdr', ?, '', 'vendor report', '', '', ?, ?, "
            "?, 'vendor-claim', ?)",
            [(evidence_id, a, t, v, json.dumps(
                {"note": "the VENDOR'S claim from report.xml, not parsed by "
                         "this engine"}), ref) for a, ref, t, v in rows])
    case.custody.record("archive.ufdr_claims", actor=case.actor(),
                        target=evidence_id,
                        detail={"metadata_items": len(meta), "models": models})
    return len(rows)


# --------------------------------------------------------------------------
# verify


def verify_archive(case, evidence_id: str, *, progress=None,
                   should_cancel=None):
    """Re-hash the container against the hashes its ingest recorded."""
    from .verify import VerifySummary
    _require_archive(case, evidence_id)
    done = case.custody.last("archive.completed", evidence_id)
    if done is None:
        raise EvidenceError(f"{evidence_id} has never been hashed. Run "
                            "`archive` on it first; verification compares "
                            "against what that recorded.")
    item = case.evidence_item(evidence_id)
    recorded = done.get("hashes") or {}
    summary = VerifySummary(evidence_id, "running", started_at=utc_now())
    summary.manifest_digest_matches = (
        recorded.get("manifest") == manifest_digest(case, evidence_id))
    try:
        if progress:
            progress("re-hashing the container")
        try:
            now = hashing.hash_evidence(item.source, should_cancel=should_cancel)
        except FileNotFoundError:
            summary.missing = 1
            summary.missing_paths = [item.source]
            summary.state = "completed"
            return summary
        summary.checked = 1
        if (now.md5 == recorded.get("md5") and now.sha1 == recorded.get("sha1")
                and now.sha256 == recorded.get("sha256")):
            summary.matched = 1
        else:
            summary.mismatched = 1
            summary.mismatches.append({
                "relpath": "(whole archive)",
                "recorded_sha256": recorded.get("sha256"),
                "now_sha256": now.sha256,
                "recorded_size": (done.get("detail") or {}).get(
                    "container_bytes"),
                "now_size": now.size})
        summary.state = "completed"
    except Cancelled:
        summary.state = "cancelled"
    finally:
        summary.finished_at = utc_now()
        case.custody.record(f"verify.{summary.state}", actor=case.actor(),
                            target=evidence_id,
                            detail=dict(summary.as_dict(), kind="archive"))
    return summary


# --------------------------------------------------------------------------
# reading members

#: One open, read-only ZipFile per container, so the central directory of a
#: 6 GB extraction is parsed once per process, not once per member read.
_ZIP_CACHE: dict = {}


def _zip_for(source):
    entry = _ZIP_CACHE.get(source)
    if entry is None:
        fh = blocker.open_evidence(source)
        zf = zipfile.ZipFile(fh, "r")
        entry = (fh, zf, {zi.header_offset: zi for zi in zf.infolist()})
        _ZIP_CACHE[source] = entry
        log.info("opened %s for member reads (%d members)", source,
                 len(entry[2]))
    return entry


def close_readers() -> None:
    """Release every cached container handle (a host calls it on teardown)."""
    for fh, zf, _ in _ZIP_CACHE.values():
        zf.close()
        fh.close()
    _ZIP_CACHE.clear()


def member_record(case, evidence_id: str, relpath: str) -> dict:
    with _index.session(case.root) as conn:
        row = conn.execute("SELECT * FROM archive_members WHERE evidence_id = ?"
                           " AND relpath = ?", (evidence_id, relpath)).fetchone()
    if row is None:
        raise EvidenceError(f"{relpath!r} is not a member of {evidence_id} "
                            "(has the archive been ingested?).")
    return dict(row)


def member_chunks(case, evidence_id: str, relpath: str, *, limit=None):
    """The member's bytes in pieces, straight out of the container."""
    item = _require_archive(case, evidence_id)
    rec = member_record(case, evidence_id, relpath)
    if rec["encrypted"]:
        raise EvidenceError(f"{relpath}: encrypted member ({rec['encrypted']}).")
    left = rec["size"] if limit is None else min(limit, rec["size"])
    if _archive.sniff_format(item.source)["format"] in ("zip", "ufdr"):
        _fh, zf, by_offset = _zip_for(item.source)
        zi = by_offset.get(rec["offset"])
        if zi is None:
            raise EvidenceError(f"{relpath}: not found at its offset.")
        if zi.compress_type not in _archive.READABLE_METHODS:
            raise EvidenceError(f"{relpath}: method {rec['method']} "
                                "is not readable here.")
        with zf.open(zi) as stream:
            yield from _bounded(stream, left, rec["size"], relpath)
        return
    if _archive.sniff_format(item.source)["format"] == "ab":
        from .containers.abackup import AbStream
        ab = AbStream(item.source, _password(case, evidence_id))
        try:
            with tarfile.open(fileobj=ab, mode="r|") as tf:
                for ti in tf:
                    if ti.name == rec["name"]:
                        yield from _bounded(tf.extractfile(ti), left,
                                            rec["size"], relpath)
                        return
        finally:
            ab.close()
        raise EvidenceError(f"{relpath}: not found in the backup stream.")
    with blocker.open_evidence(item.source) as fh:
        with tarfile.open(fileobj=fh, mode="r:*") as tar:
            stream = tar.extractfile(tar.getmember(rec["name"]))
            if stream is None:
                raise EvidenceError(f"{relpath}: not a regular file.")
            yield from _bounded(stream, left, rec["size"], relpath)


def _bounded(stream, left, declared, relpath):
    given = 0
    while left > 0:
        block = stream.read(min(CHUNK, left))
        if not block:
            break
        given += len(block)
        if given > declared:
            raise EvidenceError(f"{relpath}: yields more bytes than its "
                                "declared size — refused (possible bomb).")
        left -= len(block)
        yield block


def read_member(case, evidence_id: str, relpath: str, cap: int = 64 << 20
                ) -> bytes:
    rec = member_record(case, evidence_id, relpath)
    if rec["size"] > cap:
        raise EvidenceError(f"{relpath}: {rec['size']:,} bytes is over the "
                            f"{cap:,}-byte read cap.")
    return b"".join(member_chunks(case, evidence_id, relpath))


def copy_member(case, evidence_id: str, relpath: str, dest, *,
                cap: int = COPY_CAP):
    """Stream one member into a NEW file in the case; returns Hashes."""
    rec = member_record(case, evidence_id, relpath)
    if rec["is_dir"]:
        raise EvidenceError(f"{relpath} is a directory.")
    size, comp = rec["size"] or 0, rec["compressed"] or 0
    if size > cap:
        raise EvidenceError(f"{relpath}: {size:,} bytes is over the working-"
                            f"copy cap of {cap:,}. Raise the cap to copy it.")
    if size > RATIO_FLOOR and comp and size / comp > RATIO_CAP:
        raise EvidenceError(f"{relpath}: expands {size / comp:.0f}× — over "
                            f"the {RATIO_CAP}× bomb guard. Raise the cap to "
                            "copy it deliberately.")
    t0 = time.monotonic()
    hashes = copy_stream_to_case(case, member_chunks(case, evidence_id, relpath),
                                 dest)
    log.info("%s: copied %s (%d bytes) in %.2fs", evidence_id, relpath,
             hashes.size, time.monotonic() - t0)
    return hashes


@dataclass(frozen=True)
class ExtractedMember:
    evidence_id: str
    relpath: str
    dest: str
    hashes: dict
    manifest_sha256: str | None
    matches_manifest: bool | None

    def as_dict(self) -> dict:
        return asdict(self)


def extract_member(case, evidence_id: str, relpath: str, *, reason: str,
                   folder: str = "files", record: bool = True,
                   cap: int = COPY_CAP) -> ExtractedMember:
    if not (reason or "").strip():
        raise EvidenceError("An extraction needs a reason; custody records why.")
    rel = safe_relpath(relpath)
    with _index.session(case.root) as conn:
        row = conn.execute("SELECT sha256 FROM files WHERE evidence_id = ? AND "
                           "relpath = ?", (evidence_id, rel.as_posix())
                           ).fetchone()
    expected = row["sha256"] if row else None
    dest = free_name(case.path("extracted", evidence_id,
                               *PurePosixPath(folder).parts, *rel.parts))
    hashes = copy_member(case, evidence_id, rel.as_posix(), dest, cap=cap)
    matches = None if expected is None else hashes.sha256 == expected
    out = ExtractedMember(evidence_id, rel.as_posix(), str(dest),
                          hashes.as_dict(), expected, matches)
    if record:
        case.custody.record(
            "file.extracted", actor=case.actor(),
            target=f"{evidence_id}:{rel.as_posix()}", hashes=hashes.as_dict(),
            detail={"dest": str(dest), "reason": reason,
                    "from_archive": True, "manifest_sha256": expected,
                    "matches_manifest": matches})
    return out


def list_members(case, evidence_id: str, *, problems_only=False,
                 search="", limit=200) -> list[dict]:
    where, params = ["evidence_id = ?"], [evidence_id]
    if problems_only:
        where.append("(problems_json != '[]' OR crc_ok = 0)")
    if search:
        where.append("relpath LIKE ?")
        params.append(f"%{search}%")
    with _index.session(case.root) as conn:
        return [dict(r) for r in conn.execute(
            f"SELECT * FROM archive_members WHERE {' AND '.join(where)} "
            f"ORDER BY relpath LIMIT ?", (*params, limit))]
