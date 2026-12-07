# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Where every Android parser's rows go, and the context they share.

Rows land in the case's existing `artefacts` table (parser `android`), the
one row shape DOMEX, browsers, iOS and Windows artefacts already use — so
the hunts, the Rows page, the contact graph and the report see Android rows
with no change. Each row carries, in `detail`:

* `user` — the Android user/profile it belongs to (0, 10, 95, 150 …);
* `provenance` (also its own column) — `db` live row, `wal` only in the
  write-ahead log, `wal-updated`, `rolled-back`, `recovered` (A8), `file`
  (a file's own content, e.g. XML), `fs` (file-system metadata), `cache`,
  `model`;
* the raw time, its epoch and the decoded UTC (`at_raw`/`at_epoch`/`at_utc`),
  plus a device-local rendering when the device's time zone is known.

`AndroidContext` holds what every parser needs: the evidence tree, the
Android root prefix inside it, the users, the device time zone.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime

from .. import blocker
from .. import index as _index
from ..timeutil import decode

log = logging.getLogger(__name__)

PARSER = "android"
SIDECARS = ("-wal", "-journal", "-shm")


@dataclass
class AndroidContext:
    case: object
    evidence_id: str
    tree: object
    root: str                       # prefix ending in "/" (or "")
    users: list = field(default_factory=lambda: ["0"])
    timezone: str = ""
    run_id: str = ""

    def full(self, rel: str) -> str:
        return self.root + rel

    def rel(self, full: str) -> str:
        return full[len(self.root):] if full.startswith(self.root) else full

    def exists(self, rel: str) -> bool:
        return self.tree.exists(self.full(rel))

    def under(self, rel_prefix: str) -> list:
        p = self.full(rel_prefix)
        return [n for n in self.tree.names() if n.startswith(p)]

    def find_named(self, basename: str) -> list:
        return [n for n in self.tree.names()
                if n.rsplit("/", 1)[-1] == basename]

    def read(self, rel: str, cap: int = 64 << 20) -> bytes:
        return self.tree.read(self.full(rel), cap=cap)

    def local(self, utc_iso: str | None) -> str | None:
        """The device's own wall-clock time for a UTC instant, if its zone
        is known and the zone database is present."""
        if not utc_iso or not self.timezone:
            return None
        try:
            from zoneinfo import ZoneInfo
            dt = datetime.fromisoformat(utc_iso.replace("Z", "+00:00"))
            return dt.astimezone(ZoneInfo(self.timezone)).isoformat()
        except Exception:                    # noqa: BLE001 - no tzdata, bad zone
            return None


def row(artefact, ref, *, at_raw=None, at_epoch="", url="", title="",
        value="", provenance="db", user=None, **detail) -> dict:
    return {"artefact": artefact, "row_ref": str(ref), "at_raw": at_raw,
            "at_epoch": at_epoch,
            "at_utc": decode(at_raw, at_epoch) if at_epoch else None,
            "url": url or "", "title": title or "", "value": value or "",
            "provenance": provenance, "user": user, "detail": detail}


def store_rows(ctx: AndroidContext, source_relpath: str, source_sha256: str,
               rows: list, *, kind: str) -> int:
    """Replace this source's rows of one kind with `rows`."""
    with _index.session(ctx.case.root) as conn:
        conn.execute("DELETE FROM artefacts WHERE evidence_id = ? AND parser = "
                     "? AND source_relpath = ? AND browser_basis = ?",
                     (ctx.evidence_id, PARSER, source_relpath,
                      f"android:{kind}"))
        conn.executemany(
            "INSERT INTO artefacts (run_id, evidence_id, source_relpath, "
            "source_sha256, parser, artefact, at_utc, at_raw, at_epoch, "
            "browser, browser_basis, profile, url, title, value, detail_json, "
            "provenance, row_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "?, ?, ?, ?, ?, ?)",
            [(ctx.run_id, ctx.evidence_id, source_relpath, source_sha256,
              PARSER, r["artefact"], r["at_utc"], r["at_raw"], r["at_epoch"],
              "", f"android:{kind}", "" if r["user"] is None else
              f"user {r['user']}", r["url"], r["title"], str(r["value"]),
              json.dumps(dict(r["detail"], user=r["user"],
                              local_time=ctx.local(r["at_utc"]),
                              device_timezone=ctx.timezone or None),
                         ensure_ascii=False, default=str),
              r["provenance"], r["row_ref"]) for r in rows])
    log.info("%s: stored %d %s rows from %s", ctx.evidence_id, len(rows), kind,
             source_relpath)
    return len(rows)


def open_working_copy(case, path) -> sqlite3.Connection:
    """Open a WORKING COPY inside the case, query-only. Never evidence."""
    target = blocker.assert_case_path(case.root, path)
    blocker.refuse_evidence_path(target, case.evidence_roots())
    conn = sqlite3.connect(target, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = 1")
    return conn


def copy_db(ctx: AndroidContext, rel: str, n: int, problems: list):
    """Copy a database and its -wal/-journal/-shm into the case twice:
    `merged` (opened with its log) and `main-only` (database alone), exactly
    as the browser and iOS parsers do. Returns (merged, main, sidecars,
    hashes) or None when the database could not be copied."""
    from ..extract import copy_within_case
    full = ctx.full(rel)
    name = rel.rsplit("/", 1)[-1]
    work = ctx.case.path("extracted", ctx.evidence_id, "android", ctx.run_id,
                         f"{n:04d}-{name}")
    merged = work / "merged" / name
    main = work / "main-only" / name
    try:
        hashes = {full: ctx.tree.copy(full, merged).as_dict()}
    except Exception as exc:                  # noqa: BLE001 - recorded
        problems.append(f"{rel}: could not copy ({exc})")
        log.warning("copy %s failed: %s", rel, exc)
        return None
    sidecars = []
    for suffix in SIDECARS:
        if ctx.tree.exists(full + suffix):
            try:
                hashes[full + suffix] = ctx.tree.copy(
                    full + suffix, merged.with_name(name + suffix)).as_dict()
                sidecars.append(suffix)
            except Exception as exc:          # noqa: BLE001 - recorded
                problems.append(f"{rel}{suffix}: could not copy ({exc})")
    copy_within_case(ctx.case, merged, main)
    log.info("working copy of %s (%s) in %s", rel, ",".join(sidecars) or
             "no sidecars", os.fspath(work))
    return merged, main, sidecars, hashes


def tables(conn) -> set:
    return {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}


def cols(conn, table: str) -> set:
    return {r[1] for r in conn.execute(f"PRAGMA table_info('{table}')")}
