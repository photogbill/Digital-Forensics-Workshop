# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Real schemas out of an evidence archive, read-only — for writing parsers.

DFW_android_ingestion.md, A0 follow-up (2026-12-07). The real Samsung zip is
5.9 GB and the building shell cannot open the test drive, so parsers for the
databases A0 found but nothing parses yet (Samsung battery, Honeyboard,
Wellbeing, Secure Folder logs, the vault apps, app-op history...) cannot be
written from the real thing. This reads just those members, in memory, and
prints what a parser author needs: every table, its CREATE statement, its row
count and a few sample rows (values truncated), with the WAL's last committed
pages applied first — and the head of the matching XML / text / binary files.

* Evidence is opened only through `blocker.open_evidence`; the ZIP is opened
  once; members are read whole into memory under a size cap, CRC-checked by
  `zipfile`.
* The SQLite library is never used: `sqlite_recover.Db` reads the file
  format from the bytes. Nothing is written anywhere — not even a temp file.
* Every step is logged (member, size, timings, why a member was skipped).
"""

from __future__ import annotations

import logging
import re
import time
import zipfile

from .. import blocker, sqlite_recover
from ..containers import archive as _archive
from ..errors import EvidenceError

log = logging.getLogger(__name__)

PARSER_VERSION = "android-schemas-1 (2026-12-07)"

#: What the A0 listing of the real S21 zip showed is present but unparsed.
#: Regexes over member names relative to the Android root; any user.
DEFAULT_PATTERNS = (
    r"^data/data/com\.sec\.android\.sdhms/databases/[^/]+$",
    r"^data/data/com\.samsung\.android\.honeyboard/databases/[^/]+$",
    r"^data/data/com\.samsung\.android\.forest/databases/[^/]+$",
    r"^data/(data|user/\d+)/com\.samsung\.knox\.securefolder/databases/[^/]+$",
    r"^data/(data|user_de/\d+)/com\.samsung\.android\.messaging/databases/[^/]+$",
    r"^data/(data|user/\d+|user_de/\d+)/com\.samsung\.android\.providers\."
    r"contacts/databases/[^/]+$",
    r"^data/data/com\.sec\.android\.gallery3d/databases/[^/]+$",
    r"^data/(data|user/\d+)/com\.google\.android\.providers\.media\.module/"
    r"databases/external\.db(-wal)?$",
    r"^data/data/(com\.netqin\.ps|com\.kii\.safe|com\.enchantedcloud\.photovault"
    r"|com\.theronrogers\.vaultyfree|com\.hld\.anzenbokusucal)/"
    r"(databases/[^/]+|shared_prefs/[^/]+)$",
    r"^data/data/police\.scanner\.radio\.broadcastify\.citizen/databases/[^/]+$",
    r"^data/data/org\.torproject\.torbrowser/databases/[^/]+$",
    r"^data/data/com\.samsung\.android\.fmm/databases/[^/]+$",
    r"^data/semclipboard/[^/]+$",
    r"^data/system/appops/history/[^/]+$",
    r"^data/sec/[^/]+$",
)

SIDECARS = ("-wal", "-journal", "-shm")
DEFAULT_CAP = 256 << 20          # one member, into memory
HEAD_BYTES = 1536
VALUE_CHARS = 120


def _short(v):
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        return f"<blob {len(b)} bytes: {b[:24].hex()}{'…' if len(b) > 24 else ''}>"
    if isinstance(v, str) and len(v) > VALUE_CHARS:
        return v[:VALUE_CHARS] + f"… ({len(v)} chars)"
    return v


def _head(data: bytes) -> dict:
    """What a non-SQLite member looks like: ABX, text or binary."""
    if data[:4] == b"ABX\x00":
        try:
            import xml.etree.ElementTree as ET
            from . import abx
            text = ET.tostring(abx.decode(data), encoding="unicode")[:HEAD_BYTES]
            return {"kind": "abx", "text": text}
        except Exception as exc:                 # noqa: BLE001 - report
            log.warning("ABX decode failed: %s", exc)
            return {"kind": "abx (undecoded)", "hex": data[:64].hex()}
    sample = data[:HEAD_BYTES]
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in sample)
    if sample and printable / len(sample) > 0.9:
        return {"kind": "text", "text": sample.decode("utf-8", "replace")}
    return {"kind": "binary", "hex": data[:128].hex()}


def describe_sqlite(data: bytes, wal: bytes | None = None,
                    rows: int = 3) -> dict:
    """Tables, CREATE statements, row counts and sample rows, from bytes."""
    db = sqlite_recover.Db(data)
    applied = 0
    if wal:
        pages = sqlite_recover._wal_committed(db, wal)
        if pages:
            top = max(pages)
            buf = bytearray(data.ljust(top * db.page_size, b"\x00"))
            for n, pg in pages.items():
                buf[(n - 1) * db.page_size:n * db.page_size] = pg
            db = sqlite_recover.Db(bytes(buf))
            applied = len(pages)
    sql = {}
    for page in db.table_pages(1):
        for _r, vals, _o in db.leaf_cells(db.page(page), db._hdr_off(page)):
            if len(vals) >= 5 and vals[0] in ("table", "index", "view",
                                              "trigger"):
                sql[(vals[0], vals[1])] = vals[4]
    tables = []
    for name, info in sorted(sqlite_recover.schema(db).items()):
        count, sample = 0, []
        for n in db.table_pages(info["root"]):
            pg = db.page(n)
            for rowid, vals, _o in db.leaf_cells(pg, db._hdr_off(n)):
                count += 1
                if len(sample) < rows:
                    sample.append([rowid] + [_short(v) for v in vals])
        tables.append({"name": name,
                       "columns": [c["name"] for c in info["columns"]],
                       "create": sql.get(("table", name), ""),
                       "rows": count, "sample": sample})
    return {"page_size": db.page_size, "encoding": db.enc,
            "wal_pages_applied": applied, "tables": tables,
            "indexes": sorted(n for k, n in sql if k == "index"),
            "views": sorted(n for k, n in sql if k == "view")}


def survey_schemas(path, patterns=DEFAULT_PATTERNS, rows: int = 3,
                   cap: int = DEFAULT_CAP, root: str | None = None) -> dict:
    """Read every matching member once and describe it. Writes nothing."""
    t0 = time.monotonic()
    fmt = _archive.sniff_format(path)
    if fmt.get("format") != "zip":
        raise EvidenceError(
            f"archive-schemas reads ZIP archives; this is {fmt.get('format')}.")
    rx = [re.compile(p) for p in patterns]
    out = {"parser": PARSER_VERSION, "archive": str(path), "root": root,
           "patterns": list(patterns), "members": [], "skipped": []}
    with blocker.open_evidence(path) as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = {i.filename: i for i in zf.infolist()}
            if root is None:
                from . import catalogue
                root = catalogue.find_root(list(infos))["best"] or ""
                out["root"] = root
            log.info("archive-schemas: %d members, root %r, %d patterns",
                     len(infos), root, len(rx))

            def read(name):
                zi = infos[name]
                if zi.file_size > cap:
                    raise EvidenceError(
                        f"{zi.file_size} bytes is over the {cap}-byte cap")
                if zi.flag_bits & 0x1:
                    raise EvidenceError("encrypted member")
                if zi.compress_type not in _archive.READABLE_METHODS:
                    raise EvidenceError(
                        f"compression method {zi.compress_type} not readable")
                return zf.read(zi)          # CRC-checked

            for name in sorted(infos):
                if name.endswith("/") or not name.startswith(root):
                    continue
                rel = name[len(root):]
                if not any(r.search(rel) for r in rx):
                    continue
                if rel.endswith(SIDECARS) and (name[:-4] in infos or
                                               name[:-8] in infos):
                    continue                # read with its database
                t1 = time.monotonic()
                entry = {"member": rel, "size": infos[name].file_size}
                try:
                    data = read(name)
                except Exception as exc:     # noqa: BLE001 - recorded
                    entry["error"] = str(exc)
                    out["skipped"].append(entry)
                    log.warning("skip %s: %s", rel, exc)
                    continue
                if data[:16] == sqlite_recover.HEADER_MAGIC:
                    wal = None
                    if name + "-wal" in infos:
                        try:
                            wal = read(name + "-wal")
                            entry["wal_size"] = len(wal)
                        except Exception as exc:  # noqa: BLE001
                            entry["wal_error"] = str(exc)
                    entry["sidecars"] = [s for s in SIDECARS
                                         if name + s in infos]
                    try:
                        entry["sqlite"] = describe_sqlite(data, wal, rows)
                    except Exception as exc:  # noqa: BLE001 - recorded
                        entry["error"] = f"sqlite read failed: {exc}"
                        log.warning("sqlite %s: %s", rel, exc)
                else:
                    entry["head"] = _head(data)
                entry["seconds"] = round(time.monotonic() - t1, 3)
                log.info("described %s (%d bytes) in %.2fs", rel,
                         entry["size"], entry["seconds"])
                out["members"].append(entry)
    out["seconds"] = round(time.monotonic() - t0, 2)
    log.info("archive-schemas: %d described, %d skipped in %.1fs",
             len(out["members"]), len(out["skipped"]), out["seconds"])
    return out


def as_text(result: dict) -> str:
    L = ["=" * 78, f"ARCHIVE-SCHEMAS  {result['archive']}",
         f"parser {result['parser']}  -  read-only, nothing written, "
         "SQLite library not used", f"root {result['root']!r}   "
         f"{len(result['members'])} members described, "
         f"{len(result['skipped'])} skipped, {result.get('seconds')} s",
         "=" * 78]
    for m in result["members"]:
        L.append("")
        L.append(f"### {m['member']}   ({m['size']:,} bytes"
                 + (f", wal {m['wal_size']:,}" if m.get("wal_size") else "")
                 + (f", sidecars {m['sidecars']}" if m.get("sidecars") else "")
                 + ")")
        if m.get("error"):
            L.append(f"    ERROR: {m['error']}")
        s = m.get("sqlite")
        if s:
            L.append(f"    sqlite page {s['page_size']}, {s['encoding']}, "
                     f"WAL pages applied {s['wal_pages_applied']}")
            for t in s["tables"]:
                L.append(f"  - table {t['name']}  ({t['rows']} rows)")
                L.append(f"      {t['create']}")
                for r in t["sample"]:
                    L.append(f"      row {r}")
            if s["views"]:
                L.append(f"    views: {', '.join(s['views'])}")
            if s["indexes"]:
                L.append(f"    indexes: {len(s['indexes'])}")
        h = m.get("head")
        if h:
            L.append(f"    {h['kind']}:")
            body = h.get("text") or h.get("hex", "")
            L.extend("      " + line for line in body.splitlines()[:40])
    if result["skipped"]:
        L.append("")
        L.append("SKIPPED")
        for m in result["skipped"]:
            L.append(f"  {m['member']} ({m['size']:,} bytes): {m['error']}")
    return "\n".join(L)
