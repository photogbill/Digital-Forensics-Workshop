# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Deleted-record recovery over an evidence item's databases (A8).

`recover_sqlite(case, E, …)` runs `sqlite_recover.recover` over every SQLite
file in a folder's or an archive's manifest (optionally only paths
containing a filter) — browser profiles, iOS backups' files, any app
database — reading each database and its -wal / -journal **from the
evidence, into memory** (never opened with the SQLite library). Rows go to
`artefacts` as parser `recover`, artefact `recovered-row`, each tagged with
how it was found. The Android parse run uses `rows_for()` for its own
databases and stores them as parser `android`.
"""

from __future__ import annotations

import json
import logging
import time
import uuid

from . import index as _index
from . import sqlite_recover
from .evtree import open_tree
from .hashing import hash_bytes
from .timeutil import utc_now

log = logging.getLogger(__name__)

DB_CAP = 512 << 20

PROVENANCE = {"freeblock": "recovered", "unallocated": "recovered",
              "freelist": "recovered", "wal": "wal-history",
              "main file (replaced by WAL)": "wal-history",
              "journal": "journal"}


def _text(values) -> str:
    return " | ".join(str(v) for v in values
                      if isinstance(v, str) and v and v != "(rowid lost)")[:500]


def rows_for(result: dict, source_rel: str) -> list:
    """sqlite_recover output → row dicts in the shared shape."""
    out = []
    every = [(r, "record") for r in result["records"]] + \
        [(r, "history") for r in result["wal_history"]]
    for i, (r, kind) in enumerate(every):
        cols = result["tables"].get(r.get("table") or "", [])
        named = {c: v for c, v in zip(cols, r["values"])}
        out.append({
            "artefact": "recovered-row",
            "row_ref": f"{r['source']}:{r.get('page')}:{r.get('offset')}:{i}",
            "at_raw": None, "at_epoch": "", "at_utc": None, "url": "",
            "title": f"{r.get('table') or '(table unknown)'} — "
                     f"{r.get('state') or 'deleted record'}",
            "value": _text(r["values"]),
            "provenance": PROVENANCE.get(r["source"], "recovered"),
            "user": None,
            "detail": {"table": r.get("table"), "columns": named or None,
                       "values": [v.hex() if isinstance(v, bytes) else v
                                  for v in r["values"]],
                       "rowid": r.get("rowid"), "page": r.get("page"),
                       "offset": r.get("offset"), "frame": r.get("frame"),
                       "commit": r.get("commit"), "found_in": r["source"],
                       "confidence": r.get("confidence"),
                       "database": source_rel,
                       "note": "a RECONSTRUCTION — shown apart from live "
                               "rows, never merged into them"}})
    return out


def read_db_set(tree, full: str) -> tuple:
    data = tree.read(full, cap=DB_CAP)
    wal = tree.read(full + "-wal", cap=DB_CAP) if tree.exists(full + "-wal") \
        else None
    jr = tree.read(full + "-journal", cap=DB_CAP) \
        if tree.exists(full + "-journal") else None
    return data, wal, jr


def recover_sqlite(case, evidence_id: str, *, path_filter: str = "",
                   progress=None) -> dict:
    tree = open_tree(case, evidence_id)
    run_id = uuid.uuid4().hex[:12]
    with _index.session(case.root) as conn:
        dbs = [r[0] for r in conn.execute(
            "SELECT relpath FROM files WHERE evidence_id = ? AND kind = 'file' "
            "AND type_id = 'sqlite' ORDER BY relpath", (evidence_id,))]
    dbs = [d for d in dbs if path_filter.lower() in d.lower()]
    case.custody.record("recover.sqlite.started", actor=case.actor(),
                        target=evidence_id, detail={"run_id": run_id,
                                                    "databases": len(dbs),
                                                    "filter": path_filter})
    summary = {"run_id": run_id, "databases": len(dbs), "rows": 0,
               "by_source": {}, "problems": [], "started_at": utc_now()}
    t0 = time.monotonic()
    for n, rel in enumerate(dbs, 1):
        if progress:
            progress(f"{n} of {len(dbs)} — {rel}")
        try:
            data, wal, jr = read_db_set(tree, rel)
            result = sqlite_recover.recover(data, wal, jr)
        except Exception as exc:                  # noqa: BLE001 - per DB
            summary["problems"].append(f"{rel}: {type(exc).__name__}: {exc}")
            continue
        rows = rows_for(result, rel)
        sha = hash_bytes(data).sha256
        with _index.session(case.root) as conn:
            conn.execute("DELETE FROM artefacts WHERE evidence_id = ? AND "
                         "parser = 'recover' AND source_relpath = ?",
                         (evidence_id, rel))
            conn.executemany(
                "INSERT INTO artefacts (run_id, evidence_id, source_relpath, "
                "source_sha256, parser, artefact, at_utc, at_raw, at_epoch, "
                "browser, browser_basis, profile, url, title, value, "
                "detail_json, provenance, row_ref) VALUES (?, ?, ?, ?, "
                "'recover', ?, NULL, NULL, '', '', 'sqlite recovery', '', '', "
                "?, ?, ?, ?, ?)",
                [(run_id, evidence_id, rel, sha, r["artefact"], r["title"],
                  r["value"], json.dumps(r["detail"], default=str),
                  r["provenance"], r["row_ref"]) for r in rows])
        summary["rows"] += len(rows)
        for r in rows:
            k = r["detail"]["found_in"]
            summary["by_source"][k] = summary["by_source"].get(k, 0) + 1
        if rows:
            case.custody.record("recover.sqlite.source", actor=case.actor(),
                                target=f"{evidence_id}:{rel}",
                                hashes={"database": sha},
                                detail={"rows": len(rows), "run_id": run_id,
                                        "wal": wal is not None,
                                        "journal": jr is not None})
    summary["seconds"] = round(time.monotonic() - t0, 2)
    case.custody.record("recover.sqlite.completed", actor=case.actor(),
                        target=evidence_id, detail=summary)
    log.info("%s: recovered %d rows from %d databases in %.1fs", evidence_id,
             summary["rows"], len(dbs), summary["seconds"])
    return summary
