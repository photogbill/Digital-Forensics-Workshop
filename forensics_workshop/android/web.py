# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Browsers and WebView on Android (DFW_android_ingestion.md A7).

* **Every Chromium/Firefox database** (History, Cookies, places.sqlite,
  formhistory, cookies.sqlite) — Chrome, Samsung Internet, Edge, Brave,
  Opera, Vivaldi, Firefox/Fenix and every app's embedded WebView — goes
  through the EXISTING browser parser (`artefacts/browser.py`), recognised
  by schema, named by the package that owns it. Those rows are parser
  `browser`, as on a PC, so the web pages show them unchanged.
* **Saved passwords** (`Login Data`): which sites, which usernames, when
  saved and last used — **never the passwords** (Keystore-bound; out of
  scope, and the column is not read).
* **Local Storage** (LevelDB): every key per origin, live, overwritten and
  deleted, with its sequence number and the file it came from.
* **IndexedDB** (LevelDB): records listed with printable text; the IDB key
  encoding is not decoded (said on each row).
* Chrome session/tab files (SNSS) are listed as found-not-parsed.
"""

from __future__ import annotations

import logging
import re

from .. import leveldb
from ..artefacts import browser as _browser
from .store import Run, cols, parse_db, row, safe

log = logging.getLogger(__name__)

LEVELDB_CAP = 64 << 20


def _login_data(conn, ctx):
    c = cols(conn, "logins")
    want = [x for x in ("origin_url", "action_url", "signon_realm",
                        "username_value", "date_created", "date_last_used",
                        "times_used", "blacklisted_by_user", "date_password_modified")
            if x in c]                      # password_value is NEVER selected
    rows = []
    for i, r in enumerate(dict(x) for x in conn.execute(
            f"SELECT {', '.join(want)} FROM logins")):
        rows.append(row("login-site", f"logins:{i}",
                        at_raw=r.get("date_created"), at_epoch="webkit_us",
                        url=r.get("origin_url") or "", title=r.get(
                            "signon_realm") or "",
                        value=r.get("username_value") or "", user="0",
                        password="not read (Keystore-bound; out of scope)",
                        **safe(r)))
    return rows


def _decode_ls_value(v: bytes) -> str:
    if not v:
        return ""
    if v[0] == 0:
        return v[1:].decode("utf-16-le", "replace")
    if v[0] == 1:
        return v[1:].decode("latin-1")
    return v.decode("utf-8", "replace")


def _printable(b: bytes, limit=400) -> str:
    if b is None:
        return ""
    runs = re.findall(rb"[\x20-\x7e]{4,}", b)
    return " | ".join(r.decode("ascii") for r in runs)[:limit]


def _leveldb_dirs(ctx):
    dirs: dict = {}
    for full in ctx.tree.names():
        rel = ctx.rel(full)
        m = re.match(r"^(.*?(?:/leveldb|\.leveldb))/[^/]+\.(log|ldb|sst)$", rel)
        if m:
            dirs.setdefault(m[1], []).append(full)
    return dirs


def _owner(rel):
    m = re.search(r"data/(?:data|user/\d+)/([^/]+)/", rel)
    return m[1] if m else ""


def _read_leveldb(run, folder, members):
    ctx = run.ctx
    files = {}
    for full in members:
        size = ctx.tree.size(full) or 0
        if size > LEVELDB_CAP:
            run.problems.append(f"{ctx.rel(full)}: {size:,} bytes — over the "
                                "LevelDB read cap, skipped")
            continue
        try:
            files[full.rsplit("/", 1)[-1]] = ctx.tree.read(full,
                                                          cap=LEVELDB_CAP)
        except Exception as exc:              # noqa: BLE001
            run.problems.append(f"{ctx.rel(full)}: {exc}")
    return leveldb.read_dir(files)


def _local_storage(run, folder, records):
    rows = []
    owner = _owner(folder)
    for i, r in enumerate(records):
        key = r["key"]
        origin, item = "", key
        if key.startswith(b"_"):
            origin, _, item = key[1:].partition(b"\x00")
            item = item[1:] if item[:1] in (b"\x00", b"\x01") else item
        elif key.startswith(b"META:"):
            origin, item = key[5:], b"(origin metadata)"
        prov = ("db" if r["live"] else "superseded" if r["state"] == "put"
                else "deleted-key")
        rows.append(row(
            "local-storage", f"{r['file']}:{r['seq']}:{i}",
            url=origin.decode("utf-8", "replace"),
            title=item.decode("utf-8", "replace"),
            value=_decode_ls_value(r["value"]) if r["value"] else "",
            provenance=prov, user="0", app=owner, seq=r["seq"],
            state=r["state"], leveldb_file=r["file"], came_from=r["from"],
            note="LevelDB keeps old and deleted keys until compaction; "
                 "`superseded`/`deleted-key` rows are those"))
    return rows


def _indexeddb(run, folder, records):
    owner = _owner(folder)
    return [row("app-data", f"{r['file']}:{r['seq']}:{i}",
                title=_printable(r["key"], 120) or r["key"][:40].hex(),
                value=_printable(r["value"]), provenance="db" if r["live"]
                else "superseded" if r["state"] == "put" else "deleted-key",
                user="0", app=owner, store="IndexedDB", seq=r["seq"],
                state=r["state"], leveldb_file=r["file"],
                note="IndexedDB key/value encoding not decoded — printable "
                     "text shown")
            for i, r in enumerate(records)]


def run_web(run: Run, progress=None) -> None:
    ctx = run.ctx
    if progress:
        progress("web: browser databases (by schema)")
    summary = _browser.extract_browser_artefacts(ctx.case, ctx.evidence_id,
                                                 progress=progress)
    n = summary.rows
    run.rows["browser (parser 'browser')"] = n
    for src in summary.sources:
        run.sources.append({"source": src["relpath"], "kind": "browser",
                            "rows": src["rows"], "browser": src["browser"]})
        if src.get("problems"):
            run.problems += [f"{src['relpath']}: {p}" for p in src["problems"]]
    if progress:
        progress("web: saved-password sites")
    for full in ctx.tree.names():
        rel = ctx.rel(full)
        if rel.rsplit("/", 1)[-1] == "Login Data":
            parse_db(run, rel, "logins", _login_data, needs=("logins",))
        elif re.search(r"/(Current|Last) (Session|Tabs)$|/Sessions/"
                       r"(Session|Tabs)_\d+$", rel):
            run.not_parsed.append({"source": rel, "why": "Chrome SNSS "
                                   "session/tab file — not parsed"})
    if progress:
        progress("web: Local Storage and IndexedDB (LevelDB)")
    for folder, members in sorted(_leveldb_dirs(ctx).items()):
        records = _read_leveldb(run, folder, members)
        if "Local Storage" in folder:
            rows = _local_storage(run, folder, records)
        elif "IndexedDB" in folder or folder.endswith(".indexeddb.leveldb"):
            rows = _indexeddb(run, folder, records)
        else:
            rows = _indexeddb(run, folder, records)
            for r in rows:
                r["detail"]["store"] = "LevelDB (app)"
        run.add(folder, "", rows, "leveldb", {"records": len(records)})
