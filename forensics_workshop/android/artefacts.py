# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Run the Android parsers over an extraction, and list what they found.

`parse_android(case, E, groups=…)` builds the context from the stored
profile (running the profile first if there is none), then runs each group:

    system   packages, permissions, app ops, accounts, settings, SIM, Wi-Fi,
             Bluetooth, lock screen, admins, ADB keys, logs   (A4)
    comms    SMS/MMS/RCS, calls, contacts, voicemail, notifications (A5)
    life     usage stats, wellbeing, recent tasks, battery, media,
             Maps, location (A6)
    web      every Chromium/Firefox database by schema (A7)
    apps     the third-party registry (A9)
    recover  deleted-record recovery over every database parsed (A8)

Every run is recorded in custody (start and end, with counts) and its
summary — including the FOUND, NOT PARSED and LOCKED lists (plan §0 rule
10: nothing silently ignored) — is kept in the case as
`extracted/<E>/android/run-<id>.json`.
"""

from __future__ import annotations

import importlib
import json
import logging
import time

from .. import index as _index
from ..case import make_case_dirs, write_json_atomic
from ..errors import Cancelled
from ..timeutil import utc_now
from . import profile as _profile
from .store import Run

log = logging.getLogger(__name__)

#: group -> (module, function). Imported lazily so a group's absence (or
#: failure) never stops the others.
GROUPS = {
    "system": ("system", "run_system"),
    "comms": ("comms", "run_comms"),
    "life": ("life", "run_life"),
    "web": ("web", "run_web"),
    "apps": ("apps", "run_apps"),
    "recover": ("recover", "run_recover"),
}
DEFAULT_GROUPS = tuple(GROUPS)


def parse_android(case, evidence_id: str, *, groups=DEFAULT_GROUPS,
                  progress=None, should_cancel=None) -> dict:
    if _profile.load_profile(case, evidence_id) is None:
        if progress:
            progress("no profile yet — profiling first")
        _profile.build_profile(case, evidence_id, progress=progress)
    ctx = _profile.make_context(case, evidence_id)
    run = Run(ctx)
    started = utc_now()
    case.custody.record("artefacts.android.started", actor=case.actor(),
                        target=evidence_id,
                        detail={"run_id": ctx.run_id, "groups": list(groups),
                                "root": ctx.root, "users": ctx.users})
    timings, state, failed = {}, "running", {}
    try:
        for g in groups:
            if g not in GROUPS:
                run.problems.append(f"unknown group {g!r}")
                continue
            if should_cancel is not None and should_cancel():
                raise Cancelled("Android parsing cancelled")
            mod, fn = GROUPS[g]
            t0 = time.monotonic()
            try:
                module = importlib.import_module(f"{__package__}.{mod}")
            except Exception as exc:          # noqa: BLE001 - one group only
                failed[g] = f"could not load: {type(exc).__name__}: {exc}"
                log.warning("group %s unavailable: %s", g, exc)
                continue
            try:
                _call_group(g, module, run, progress)
            except Cancelled:
                raise
            except Exception as exc:          # noqa: BLE001 - one group only
                failed[g] = f"{type(exc).__name__}: {exc}"
                log.exception("group %s failed", g)
            timings[g] = round(time.monotonic() - t0, 2)
            log.info("group %s: %.1fs, rows so far %s", g, timings[g],
                     run.rows)
        state = "completed"
    except Cancelled:
        state = "cancelled"
    finally:
        summary = {"run_id": ctx.run_id, "evidence_id": evidence_id,
                   "state": state, "started_at": started,
                   "finished_at": utc_now(), "groups": list(groups),
                   "timings_s": timings, "groups_failed": failed,
                   **run.summary()}
        dest = make_case_dirs(case.root, "extracted", evidence_id,
                              "android") / f"run-{ctx.run_id}.json"
        digest = write_json_atomic(case.root, dest, summary)
        case.custody.record(f"artefacts.android.{state}", actor=case.actor(),
                            target=evidence_id, hashes={"summary": digest},
                            detail={k: summary[k] for k in (
                                "run_id", "rows", "by_provenance",
                                "timings_s", "groups_failed")} | {
                                "problems": len(run.problems),
                                "found_not_parsed": len(run.not_parsed),
                                "locked": len(run.locked)})
    return summary


def _call_group(group, module, run, progress) -> None:
    """Spelled out, so every group's entry point is visible to a reader (and
    to the reachability ratchet) — the modules are still imported lazily."""
    if group == "system":
        module.run_system(run, progress=progress)
    elif group == "comms":
        module.run_comms(run, progress=progress)
    elif group == "life":
        module.run_life(run, progress=progress)
    elif group == "web":
        module.run_web(run, progress=progress)
    elif group == "apps":
        module.run_apps(run, progress=progress)
    elif group == "recover":
        module.run_recover(run, progress=progress)


def last_run(case, evidence_id: str) -> dict | None:
    folder = case.path("extracted", evidence_id, "android")
    runs = sorted(folder.glob("run-*.json"), key=lambda p: p.stat().st_mtime) \
        if folder.is_dir() else []
    return json.loads(runs[-1].read_text(encoding="utf-8")) if runs else None


ARTEFACT_KINDS = (
    "device", "user-profile", "app", "app-uid", "app-user-state", "app-update",
    "runtime-permission", "app-op", "account", "setting", "sim",
    "wifi-network", "wifi-hotspot", "bluetooth-adapter", "bluetooth-device",
    "lock-setting", "device-admin", "adb-trusted-computer", "dropbox-entry",
    "tombstone", "anr", "bootstat", "samsung-log", "intrusion-log",
    "stalkerware-signal", "sms", "mms", "mms-part", "rcs-message",
    "conversation", "call", "contact", "voicemail", "notification",
    "usage-event", "usage-summary", "wellbeing", "recent-task",
    "task-snapshot", "battery", "media", "media-trash", "thumbnail", "place",
    "search", "location", "visit", "download", "cookie", "form-entry",
    "local-storage", "login-site", "app-data", "app-message",
    "app-contact", "app-call", "app-media", "clipboard", "note",
    "calendar-event", "alarm", "recovered-row")


def list_android(case, evidence_id: str, *, artefact: str = "",
                 kinds=(), parsers=("android",), user: str = "",
                 search: str = "", provenance: str = "", day: str = "",
                 geo_only: bool = False, limit: int = 200
                 ) -> tuple[list, int]:
    """Parsed rows of one phone extraction. `kinds` filters by several
    artefact kinds at once (a page tab); `parsers` adds the browser parser's
    rows or the recovery and UFDR rows; `day` = YYYY-MM-DD (UTC)."""
    where = ["evidence_id = ?",
             f"parser IN ({', '.join('?' for _ in parsers)})"]
    params: list = [evidence_id, *parsers]
    wanted = [artefact] if artefact else list(kinds)
    if wanted:
        where.append(f"artefact IN ({', '.join('?' for _ in wanted)})")
        params += wanted
    if user:
        where.append("profile = ?")
        params.append(f"user {user}")
    if provenance:
        where.append("provenance = ?")
        params.append(provenance)
    if day:
        where.append("at_utc LIKE ?")
        params.append(f"{day}%")
    if geo_only:
        where.append("detail_json LIKE ?")
        params.append('%"geo":%')
    if search:
        like = f"%{search}%"
        where.append("(title LIKE ? OR value LIKE ? OR url LIKE ? OR "
                     "detail_json LIKE ?)")
        params += [like] * 4
    w = " AND ".join(where)
    with _index.session(case.root) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM artefacts WHERE {w}",
                             params).fetchone()[0]
        rows = [dict(r) for r in conn.execute(
            f"SELECT * FROM artefacts WHERE {w} ORDER BY at_utc IS NULL, "
            f"at_utc, id LIMIT ?", (*params, limit))]
    return rows, total


def days(case, evidence_id: str, kinds=()) -> list:
    """The UTC dates that have rows (newest first) — the Activity day strip."""
    where, params = ["evidence_id = ?", "parser = 'android'",
                     "at_utc IS NOT NULL"], [evidence_id]
    if kinds:
        where.append(f"artefact IN ({', '.join('?' for _ in kinds)})")
        params += list(kinds)
    with _index.session(case.root) as conn:
        return [(r[0], r[1]) for r in conn.execute(
            f"SELECT substr(at_utc, 1, 10) AS d, COUNT(*) FROM artefacts "
            f"WHERE {' AND '.join(where)} GROUP BY d ORDER BY d DESC",
            params)]


def counts(case, evidence_id: str) -> dict:
    with _index.session(case.root) as conn:
        return {r[0]: r[1] for r in conn.execute(
            "SELECT artefact, COUNT(*) FROM artefacts WHERE evidence_id = ? "
            "AND parser = 'android' GROUP BY artefact ORDER BY 2 DESC",
            (evidence_id,))}
