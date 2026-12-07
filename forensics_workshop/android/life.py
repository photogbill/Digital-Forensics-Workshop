# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Pattern of life, location and media (DFW_android_ingestion.md A6,
§5.3–5.4).

* **Usage stats** — every daily/weekly/monthly/yearly file, in all three
  on-disk forms (XML before 9, proto v1 on 9, obfuscated v2 + `mappings` on
  10+). Event times are OFFSETS from the file's begin time (its name); each
  row keeps offset, base and the sum. Duplicate events across interval
  files are kept once.
* **Digital Wellbeing** (Google `app_usage`); Samsung's is listed by schema.
* **Recent tasks** and their **snapshots** (the last screen of each app —
  members a page can preview).
* **Battery** stores are listed as found-not-parsed (binary parcels).
* **MediaStore** (`external.db`): every indexed item with owner app, dates,
  GPS where kept, **trashed** items and their expiry, and whether the file
  is still present in this extraction (an indexed file that is not there
  was deleted or never extracted — said as such).
* **Photos on shared storage**: EXIF/GPS through DOMEX's reader, from the
  first bytes of each file only. GPS rows carry `geo` so they reach ATK's
  map, labelled as *reported by the file*.
* **Thumbnails** (incl. of photos since deleted), **Google Photos**,
  **Google Maps** (destinations, searches, saved places — by schema),
  the **Maps on-device Timeline** (present-but-encrypted is reported with
  its size, never as absent), clipboards (Gboard, Samsung).
"""

from __future__ import annotations

import logging
import re

from .. import domex
from ..timeutil import decode_relative, guess_epoch
from . import pbtypes
from .abx import parse_xml
from .store import (Run, candidates, cols, parse_db, parse_file, row, safe,
                    tables)

log = logging.getLogger(__name__)

PHOTO_EXT = (".jpg", ".jpeg", ".heic", ".dng", ".tif", ".tiff")
EXIF_HEAD = 256 * 1024
INTERVALS = ("daily", "weekly", "monthly", "yearly")


# -- usage stats ------------------------------------------------------------------

def _usagestats(run: Run, u: str) -> None:
    ctx = run.ctx
    # Android 10+ keeps usagestats in CE storage (data/system_ce/<u>/
    # usagestats/ — confirmed on the real Samsung zip, A0); older releases
    # in data/system/usagestats/<u>/. Both are read; rows are de-duplicated.
    seen = set()
    for udir in (f"data/system_ce/{u}/usagestats/",
                 f"data/system/usagestats/{u}/"):
        if not ctx.under(udir):
            continue
        log.info("usagestats user %s: reading %s", u, udir)
        _usagestats_dir(run, u, udir, seen)


def _usagestats_dir(run: Run, u: str, udir: str, seen: set) -> None:
    ctx = run.ctx
    mappings = None
    if ctx.exists(f"{udir}mappings"):
        try:
            mappings = pbtypes.usagestats_mappings(ctx.read(f"{udir}mappings"))
        except Exception as exc:              # noqa: BLE001
            run.problems.append(f"usagestats {u} mappings: {exc}")
    for interval in INTERVALS:
        for full in ctx.under(f"{udir}{interval}/"):
            rel = ctx.rel(full)
            name = rel.rsplit("/", 1)[-1]
            m = re.match(r"^(\d{10,13})", name)
            if not m:
                run.not_parsed.append({"source": rel, "why": "usagestats file "
                                       "whose name is not a begin time"})
                continue
            base = int(m[1])

            def parse(data, ctx, base=base, interval=interval, rel=rel):
                stats = pbtypes.usagestats_any(data, base, mappings)
                out = []
                for i, e in enumerate(stats["events"]):
                    e["time_ms"], _utc, how = decode_relative(
                        e["offset_ms"], base, "unix_ms")
                    e["time_arithmetic"] = how
                    key = (e["time_ms"], e["package"], e["class"], e["type_id"])
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append(row(
                        "usage-event", f"{interval}:{base}:{i}",
                        at_raw=e["time_ms"], at_epoch="unix_ms",
                        title=e["package"] or e["type"], value=e["type"],
                        user=u, interval=interval,
                        time_basis="file begin time (its name) + event offset",
                        **safe(e)))
                for i, p in enumerate(stats["packages"]):
                    last = p.get("last_time_active_offset_ms")
                    out.append(row(
                        "usage-summary", f"{interval}:{base}:pkg:{i}",
                        at_raw=None if last is None else base + last,
                        at_epoch="unix_ms" if last is not None else "",
                        title=p["package"], value=f"{interval}: "
                        f"{(p.get('total_time_active_ms') or 0) // 1000} s "
                        f"in foreground", user=u, interval=interval,
                        interval_begin_ms=base, **safe(p)))
                if stats.get("unresolved_tokens"):
                    run.problems.append(f"{rel}: {stats['unresolved_tokens']} "
                                        "package tokens had no mapping")
                return out
            parse_file(run, rel, "usagestats", parse)


# -- wellbeing, tasks, battery ------------------------------------------------------

def _wellbeing(conn, ctx):
    pk = {}
    if "packages" in tables(conn):
        pk = {r[0]: r[1] for r in conn.execute(
            "SELECT _id, package_name FROM packages")}
    c = cols(conn, "events")
    want = [x for x in ("_id", "timestamp", "type", "package_id",
                        "instance_id", "class_name") if x in c]
    return [row("wellbeing", f"wb:{r['_id']}", at_raw=r.get("timestamp"),
                at_epoch="unix_ms", title=pk.get(r.get("package_id"), ""),
                value=pbtypes.EVENT_TYPES.get(r.get("type"),
                                              f"type {r.get('type')}"),
                user="0", package=pk.get(r.get("package_id")), **safe(r))
            for r in (dict(x) for x in conn.execute(
                f"SELECT {', '.join(want)} FROM events"))]


def _recent_task(u):
    def parse(data, ctx):
        root, form = parse_xml(data)
        t = root if root.tag == "task" else root.find(".//task")
        if t is None:
            return []
        a = dict(t.attrib)
        moved = a.get("last_time_moved")
        try:
            moved = int(moved) if moved else None
        except ValueError:
            moved = None
        return [row("recent-task", f"task:{a.get('task_id')}",
                    at_raw=moved, at_epoch="unix_ms" if moved else "",
                    title=a.get("real_activity") or a.get("affinity") or "",
                    value=a.get("last_description") or "", user=u,
                    form=form, attributes=a)]
    return parse


def _snapshots(run: Run, u: str):
    ctx = run.ctx
    rows = []
    for full in ctx.under(f"data/system_ce/{u}/snapshots/"):
        rel = ctx.rel(full)
        name = rel.rsplit("/", 1)[-1]
        if not name.lower().endswith((".jpg", ".png", ".proto")):
            continue
        tid = name.split("_")[0].split(".")[0]
        rows.append(row("task-snapshot", f"snap:{rel}", title=f"task {tid}",
                        value=name, provenance="fs", user=u, member=full,
                        path=rel, task_id=tid, reduced="reduced" in name,
                        note="the app's last screen as the system saved it"))
    if rows:
        run.add(f"data/system_ce/{u}/snapshots/", "", rows, "tasks")


# -- MediaStore ----------------------------------------------------------------------

def _storage_to_member(ctx, path):
    """`/storage/emulated/0/DCIM/x.jpg` → `data/media/0/DCIM/x.jpg`."""
    if not path:
        return None
    m = re.match(r"^/(?:storage/emulated|data/media)/(\d+)/(.*)$", path)
    if m:
        rel = f"data/media/{m[1]}/{m[2]}"
    elif path.startswith("/sdcard/"):
        rel = "data/media/0/" + path[len("/sdcard/"):]
    else:
        rel = path.lstrip("/")
    return ctx.full(rel) if ctx.exists(rel) else None


def _mediastore(u):
    def parse(conn, ctx):
        c = cols(conn, "files")
        want = [x for x in (
            "_id", "_data", "_display_name", "_size", "mime_type",
            "date_added", "date_modified", "datetaken", "owner_package_name",
            "relative_path", "volume_name", "is_trashed", "date_expires",
            "is_pending", "is_favorite", "latitude", "longitude", "title",
            "bucket_display_name", "duration", "orientation",
            "generation_added", "generation_modified", "_hash",
            "is_download", "download_uri", "referer_uri") if x in c]
        rows = []
        for r in (dict(x) for x in conn.execute(
                f"SELECT {', '.join(want)} FROM files")):
            member = _storage_to_member(ctx, r.get("_data"))
            taken = r.get("datetaken")
            at_raw, epoch = (taken, "unix_ms") if taken else (
                r.get("date_added"), "unix_s" if r.get("date_added") else "")
            detail = dict(safe(r), member=member,
                          present_in_extraction=bool(member),
                          time_basis="datetaken (ms)" if taken else
                          "date_added (s)")
            lat, lon = r.get("latitude"), r.get("longitude")
            if lat and lon:
                detail["geo"] = {"lat": lat, "lon": lon,
                                 "source": "MediaStore (as indexed)"}
            if not member and r.get("_data"):
                detail["absence"] = ("indexed by MediaStore but not in this "
                                     "extraction: deleted since, or outside "
                                     "what was extracted")
            rows.append(row(
                "media-trash" if r.get("is_trashed") else "media",
                f"files:{r['_id']}", at_raw=at_raw, at_epoch=epoch,
                title=r.get("_display_name") or (r.get("_data") or "")
                .rsplit("/", 1)[-1], value=r.get("_data") or "", user=u,
                **detail))
        return rows
    return parse


def _photos_exif(run: Run, cap_files: int | None = None):
    ctx = run.ctx
    for u in ctx.users:
        rows = []
        for full in ctx.under(f"data/media/{u}/"):
            rel = ctx.rel(full)
            low = rel.lower()
            if not low.endswith(PHOTO_EXT) or "/.thumbnails/" in low:
                continue
            try:
                info = domex.read_exif(ctx.tree.head(full, EXIF_HEAD))
            except Exception as exc:          # noqa: BLE001
                run.problems.append(f"{rel}: EXIF unreadable ({exc})")
                continue
            if not info:
                continue
            geo = info.get("geo")
            if geo:
                geo = dict(geo, source="EXIF GPS (reported by the file)")
            rows.append(row("media", f"exif:{rel}",
                            title=rel.rsplit("/", 1)[-1],
                            value=f"{info.get('make', '')} "
                            f"{info.get('model', '')}".strip(),
                            provenance="file", user=u, member=full, path=rel,
                            exif=info, **({"geo": geo} if geo else {}),
                            camera_time_text=info.get("datetime_original")))
            if cap_files and len(rows) >= cap_files:
                break
        if rows:
            run.add(f"data/media/{u}/", "", rows, "exif")


def _thumbnails(run: Run):
    ctx = run.ctx
    rows = []
    for full in ctx.tree.names():
        rel = ctx.rel(full)
        if "/.thumbnails/" in rel or "/cache/thumbnails/" in rel.lower() \
                or rel.endswith(".thumbdata3") or "thumbcache" in rel.lower():
            rows.append(row("thumbnail", f"thumb:{rel}",
                            title=rel.rsplit("/", 1)[-1], value=rel,
                            provenance="cache", member=full, path=rel,
                            size=ctx.tree.size(full),
                            note="a thumbnail may outlive the photo it shows"))
    if rows:
        run.add("(thumbnails)", "", rows, "thumbnails")


# -- Google Photos, Maps, Timeline, clipboard -------------------------------------------

def _gphotos(conn, ctx):
    rows = []
    t = tables(conn)
    for table in ("local_media", "remote_media"):
        if table not in t:
            continue
        c = cols(conn, table)
        want = [x for x in ("_id", "filename", "utc_timestamp", "timezone_offset",
                            "capture_timestamp", "remote_url", "content_uri",
                            "media_key", "dedup_key", "is_deleted",
                            "trash_timestamp", "latitude", "longitude",
                            "bucket_id", "file_path") if x in c]
        for r in (dict(x) for x in conn.execute(
                f"SELECT {', '.join(want)} FROM {table}")):
            ts = r.get("utc_timestamp") or r.get("capture_timestamp")
            d = safe(r)
            if r.get("latitude") and r.get("longitude"):
                d["geo"] = {"lat": r["latitude"], "lon": r["longitude"],
                            "source": "Google Photos index"}
            rows.append(row("media-trash" if r.get("trash_timestamp")
                            else "media", f"{table}:{r.get('_id')}",
                            at_raw=ts, at_epoch="unix_ms" if ts else "",
                            title=r.get("filename") or "", value=table,
                            user="0", source_app="Google Photos",
                            cloud_only=table == "remote_media", **d))
    return rows


def _maps_db(rel):
    """Any Maps database: tables with a lat/lng pair become places; tables
    with a query/text and a time become searches; anything else is listed."""
    def parse(conn, ctx):
        rows = []
        for table in sorted(tables(conn)):
            c = cols(conn, table)
            lat = next((x for x in c if x.lower() in ("lat", "latitude",
                                                      "dest_lat")), None)
            lng = next((x for x in c if x.lower() in ("lng", "lon",
                                                      "longitude",
                                                      "dest_lng")), None)
            tcol = next((x for x in c if x.lower() in (
                "time", "timestamp", "date", "last_access_time",
                "creation_time")), None)
            qcol = next((x for x in c if x.lower() in (
                "query", "data1", "suggest_text_1", "search_query")), None)
            if not ((lat and lng) or (qcol and tcol)):
                continue
            for i, r in enumerate(dict(x) for x in conn.execute(
                    f'SELECT * FROM "{table}"')):
                t = r.get(tcol) if tcol else None
                d = {k: v for k, v in safe(r).items()
                     if not isinstance(v, bytes)}
                # Maps tables do not say their time unit: GUESS by magnitude
                # and say so on the row
                epoch, basis = guess_epoch(t) if t else (None, "")
                d["time_basis"] = basis
                if lat and lng and r.get(lat) is not None:
                    la, lo = float(r[lat]), float(r[lng])
                    if abs(la) > 90 or abs(lo) > 180:
                        la, lo = la / 1e6, lo / 1e6       # E6 integers
                    d["geo"] = {"lat": la, "lon": lo,
                                "source": f"Google Maps {table}"}
                    title = (r.get("dest_title") or r.get("title")
                             or r.get("name") or "")
                    rows.append(row("place", f"{table}:{i}", at_raw=t,
                                    at_epoch=epoch or "",
                                    title=title, value=r.get("dest_address")
                                    or "", user="0", table=table, **d))
                else:
                    rows.append(row("search", f"{table}:{i}", at_raw=t,
                                    at_epoch=epoch or "",
                                    title="Google Maps search",
                                    value=r.get(qcol) or "", user="0",
                                    table=table, **d))
        return rows
    return parse


def _timeline(run: Run):
    ctx = run.ctx
    hits = [n for n in ctx.under("data/data/com.google.android.apps.maps/")
            if re.search(r"timeline|semantic|odlh|location_history",
                         n, re.I)]
    if hits:
        size = sum(ctx.tree.size(n) or 0 for n in hits)
        run.locked.append({
            "source": "Google Maps on-device Timeline",
            "files": [ctx.rel(n) for n in hits[:20]], "file_count": len(hits),
            "bytes": size,
            "why": "present; stored encrypted on the device since the "
                   "2024-25 move from the cloud — NOT absent. Readable only "
                   "if the app's keys are available (not attempted)."})


def _clipboard(conn, ctx):
    c = cols(conn, "clips")
    want = [x for x in ("_id", "text", "timestamp", "html_text", "uri",
                        "item_type", "entity_type") if x in c]
    return [row("clipboard", f"clip:{r['_id']}", at_raw=r.get("timestamp"),
                at_epoch="unix_ms", title="Gboard clipboard",
                value=r.get("text") or "", user="0", **safe(r))
            for r in (dict(x) for x in conn.execute(
                f"SELECT {', '.join(want)} FROM clips"))]


def _semclipboard(run: Run):
    ctx = run.ctx
    rows = [row("clipboard", f"sem:{ctx.rel(n)}", title="Samsung clipboard",
                value=ctx.rel(n), provenance="fs", user="0", member=n,
                size=ctx.tree.size(n))
            for n in ctx.under("data/semclipboard/")]
    if rows:
        run.add("data/semclipboard/", "", rows, "clipboard")


def _unparsed_dirs(run: Run, items):
    for prefix, why in items:
        if run.ctx.under(prefix):
            run.not_parsed.append({"source": prefix, "why": why,
                                   "members": len(run.ctx.under(prefix))})


# -- the run --------------------------------------------------------------------------

def run_life(run: Run, progress=None) -> None:
    ctx = run.ctx

    def step(label):
        if progress:
            progress(f"life: {label}")

    for u in ctx.users:
        step(f"usage stats (user {u})")
        _usagestats(run, u)
    step("Digital Wellbeing")
    for rel, _u in candidates(ctx, [
            "data/data/com.google.android.apps.wellbeing/databases/app_usage"]):
        parse_db(run, rel, "wellbeing", _wellbeing, needs=("events",))
    step("recent tasks")
    for u in ctx.users:
        for full in ctx.under(f"data/system_ce/{u}/recent_tasks/"):
            if full.endswith(".xml"):
                parse_file(run, ctx.rel(full), "tasks", _recent_task(u))
        _snapshots(run, u)
    step("MediaStore")
    for rel, u in candidates(ctx, [
            "data/data/com.android.providers.media.module/databases/"
            "external.db",
            "data/data/com.google.android.providers.media.module/databases/"
            "external.db",
            "data/data/com.android.providers.media/databases/external.db",
            "data/user/{u}/com.android.providers.media.module/databases/"
            "external.db",
            # real Samsung zip (A0): the Secure Folder user has its own
            "data/user/{u}/com.google.android.providers.media.module/"
            "databases/external.db"]):
        parse_db(run, rel, "media", _mediastore(u or "0"), needs=("files",))
    step("photos: EXIF/GPS")
    _photos_exif(run)
    step("thumbnails")
    _thumbnails(run)
    step("Google Photos")
    for full in ctx.under("data/data/com.google.android.apps.photos/databases/"):
        rel = ctx.rel(full)
        if re.search(r"gphotos.*\.db$", rel):
            parse_db(run, rel, "photos", _gphotos, needs=())
    step("Google Maps")
    for full in ctx.under("data/data/com.google.android.apps.maps/databases/"):
        rel = ctx.rel(full)
        if not rel.endswith(("-wal", "-journal", "-shm")):
            parse_db(run, rel, "maps", _maps_db(rel))
    _timeline(run)
    step("clipboards")
    for rel, _u in candidates(ctx, [
            "data/data/com.google.android.inputmethod.latin/databases/"
            "gboard_clipboard.db"]):
        parse_db(run, rel, "clipboard", _clipboard, needs=("clips",))
    _semclipboard(run)
    _unparsed_dirs(run, (
        ("data/system/batterystats", "batterystats is a binary Parcel — not "
         "parsed (per-app battery activity)"),
        ("data/system/battery-history/", "battery history (binary) — not "
         "parsed"),
        ("data/data/com.samsung.android.forest/", "Samsung Digital Wellbeing "
         "— schema not yet seen; listed"),
        ("data/data/com.sec.android.gallery3d/", "Samsung Gallery (local.db, "
         ".Trash) — schema not yet seen; listed"),
        ("data/data/com.google.android.apps.adm/", "Google Find My Device — "
         "listed"),
        ("data/data/com.samsung.android.fmm/", "Samsung Find My Mobile — "
         "listed"),
        ("data/data/com.google.android.gms/databases/", "Google Play services "
         "(location caches and more) — listed, not parsed")))
