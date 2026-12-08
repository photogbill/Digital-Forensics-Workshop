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
    #: the `artefacts.parser` value and working-copy folder — "android", or
    #: "ios" when the iOS full-file-system parsers reuse this machinery
    parser: str = PARSER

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


RESERVED = frozenset({"artefact", "ref", "at_raw", "at_epoch", "url", "title",
                      "value", "provenance", "user"})


def safe(d: dict) -> dict:
    """A record's own fields, renamed where they would collide with a row
    argument (`title` → `src_title`) — so `row(..., **safe(rec))` never
    raises."""
    return {(f"src_{k}" if k in RESERVED else k): v for k, v in d.items()}


def store_rows(ctx: AndroidContext, source_relpath: str, source_sha256: str,
               rows: list, *, kind: str) -> int:
    """Replace this source's rows of one kind with `rows`."""
    with _index.session(ctx.case.root) as conn:
        conn.execute("DELETE FROM artefacts WHERE evidence_id = ? AND parser = "
                     "? AND source_relpath = ? AND browser_basis = ?",
                     (ctx.evidence_id, ctx.parser, source_relpath,
                      f"{ctx.parser}:{kind}"))
        conn.executemany(
            "INSERT INTO artefacts (run_id, evidence_id, source_relpath, "
            "source_sha256, parser, artefact, at_utc, at_raw, at_epoch, "
            "browser, browser_basis, profile, url, title, value, detail_json, "
            "provenance, row_ref) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "?, ?, ?, ?, ?, ?)",
            [(ctx.run_id, ctx.evidence_id, source_relpath, source_sha256,
              ctx.parser, r["artefact"], r["at_utc"], r["at_raw"],
              r["at_epoch"], "", f"{ctx.parser}:{kind}",
              "" if r["user"] is None else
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
    work = ctx.case.path("extracted", ctx.evidence_id, ctx.parser, ctx.run_id,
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


# --------------------------------------------------------------------------
# one parse run: counters, problems, the found-not-parsed list


@dataclass
class Run:
    ctx: AndroidContext
    n: int = 0
    rows: dict = field(default_factory=dict)          # kind -> count
    by_provenance: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    not_parsed: list = field(default_factory=list)   # found, not parsed
    locked: list = field(default_factory=list)       # found, encrypted
    databases: list = field(default_factory=list)    # every DB parsed (A8)

    def next(self) -> int:
        self.n += 1
        return self.n

    def add(self, source_rel, sha, rows, kind, extra=None):
        if not rows:
            return 0
        n = store_rows(self.ctx, self.ctx.full(source_rel), sha or "", rows,
                       kind=kind)
        self.rows[kind] = self.rows.get(kind, 0) + n
        for r in rows:
            self.by_provenance[r["provenance"]] = \
                self.by_provenance.get(r["provenance"], 0) + 1
        self.sources.append({"source": source_rel, "kind": kind, "rows": n,
                             **(extra or {})})
        return n

    def summary(self) -> dict:
        return {"rows": dict(self.rows), "by_provenance": dict(self.by_provenance),
                "sources": self.sources, "problems": self.problems,
                "found_not_parsed": self.not_parsed, "locked": self.locked}


def parse_db(run: Run, rel: str, kind: str, parse, *, needs=(),
             optional: bool = False) -> int:
    """Copy one database (+ sidecars), check its schema signature, parse the
    merged and the main-only views, label each row's provenance, store.

    `parse(conn, ctx) -> rows`. `needs` = table names the schema must have;
    a database without them is reported as *schema not recognised* —
    unless `optional` (a table only some versions have: silently skipped)."""
    from ..artefacts.browser import label_provenance
    ctx = run.ctx
    got = copy_db(ctx, rel, run.next(), run.problems)
    if got is None:
        return 0
    merged, main, sidecars, hashes = got
    sha = hashes.get(ctx.full(rel), {}).get("sha256", "")
    try:
        conn = open_working_copy(ctx.case, merged)
        try:
            have = tables(conn)
            missing = [t for t in needs if t not in have]
            if missing and optional:
                return 0
            if missing:
                run.not_parsed.append({"source": rel, "why": "schema not "
                                       f"recognised (missing {missing})",
                                       "tables": sorted(have)[:40]})
                return 0
            rows = parse(conn, ctx)
        finally:
            conn.close()
        main_rows = None
        if {"-wal", "-journal"} & set(sidecars):
            mc = open_working_copy(ctx.case, main)
            try:
                main_rows = parse(mc, ctx)
            except sqlite3.Error as exc:
                run.problems.append(f"{rel} main-only view: {exc}")
            finally:
                mc.close()
    except sqlite3.DatabaseError as exc:
        msg = str(exc)
        if "file is not a database" in msg or "encrypted" in msg:
            run.locked.append({"source": rel, "why": "not readable as plain "
                               "SQLite — likely encrypted (SQLCipher)"})
        else:
            run.problems.append(f"{rel}: {msg}")
        return 0
    for r in rows:
        r.setdefault("provenance", "db")
    rows = label_provenance(rows, main_rows, sidecars)
    ctx.case.custody.record(
        f"artefacts.{ctx.parser}.source", actor=ctx.case.actor(),
        target=f"{ctx.evidence_id}:{ctx.full(rel)}", hashes=hashes,
        detail={"kind": kind, "rows": len(rows), "sidecars": sidecars,
                "run_id": ctx.run_id,
                "note": "hashes are of the working copies as made; SQLite "
                        "opened only the copies"})
    run.databases.append(rel)
    return run.add(rel, sha, rows, kind, {"sidecars": sidecars,
                                          "database": True})


def parse_file(run: Run, rel: str, kind: str, parse, cap: int = 64 << 20):
    """Read one small non-database file (XML, conf, protobuf) into memory and
    parse it; `parse(data, ctx) -> rows`. Problems are recorded, not raised."""
    ctx = run.ctx
    try:
        data = ctx.read(rel, cap=cap)
    except Exception as exc:                          # noqa: BLE001
        run.problems.append(f"{rel}: {exc}")
        return 0
    try:
        rows = parse(data, ctx)
    except Exception as exc:                          # noqa: BLE001
        run.problems.append(f"{rel}: not parsed ({type(exc).__name__}: {exc})")
        log.warning("%s: %s", rel, exc)
        return 0
    from ..hashing import hash_bytes
    sha = hash_bytes(data).sha256
    for r in rows:
        r.setdefault("provenance", "file")
    return run.add(rel, sha, rows, kind)


def candidates(ctx: AndroidContext, paths) -> list:
    """Each lead path (relative to root, `{u}` per user) that exists — and,
    where it does not, a file with the same name elsewhere (vendors move
    databases; the schema check then decides)."""
    out, seen = [], set()
    for lead in paths:
        users = ctx.users if "{u}" in lead else [None]
        for u in users:
            rel = lead.replace("{u}", u) if u else lead
            if ctx.exists(rel) and rel not in seen:
                seen.add(rel)
                out.append((rel, u))
    if not out:
        for lead in paths:
            base = lead.rsplit("/", 1)[-1]
            for full in ctx.find_named(base):
                rel = ctx.rel(full)
                if rel.startswith("mnt/pass_through/"):
                    continue    # a mount view of data/media (profile notes it)
                if rel not in seen:
                    seen.add(rel)
                    out.append((rel, user_of(rel)))
    return out


def user_of(rel: str):
    """The Android user a path belongs to, from its location."""
    parts = rel.split("/")
    for i, p in enumerate(parts[:-1]):
        if p in ("user", "user_de", "system_ce", "system_de", "misc_ce",
                 "misc_de", "media", "usagestats") and parts[i + 1].isdigit():
            return parts[i + 1]
        if p == "users" and parts[i + 1].isdigit():
            return parts[i + 1]
    if rel.startswith("data/data/"):
        return "0"
    return None
