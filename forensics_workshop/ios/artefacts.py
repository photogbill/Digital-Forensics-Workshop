# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Run the iOS full-file-system parsers over one evidence item and list the
rows. Mirrors android/artefacts.py: groups run independently (one failing
never stops the others), custody records start and finish, a run summary is
saved in the case, every step is logged."""

from __future__ import annotations

import logging
import time

from ..android.store import Run
from ..case import make_case_dirs, write_json_atomic
from ..errors import Cancelled
from ..timeutil import utc_now
from . import profile as _profile

log = logging.getLogger(__name__)

GROUPS = ("comms", "catalogue")


def parse_ios(case, evidence_id: str, *, groups=GROUPS, progress=None,
              should_cancel=None) -> dict:
    if _profile.load_profile(case, evidence_id) is None:
        if progress:
            progress("no iOS profile yet — profiling first")
        _profile.build_profile(case, evidence_id, progress=progress)
    ctx = _profile.make_context(case, evidence_id)
    run = Run(ctx)
    started = utc_now()
    case.custody.record("artefacts.ios.started", actor=case.actor(),
                        target=evidence_id,
                        detail={"run_id": ctx.run_id, "groups": list(groups),
                                "root": ctx.root, "ios": ctx.ios_version})
    timings, failed, state = {}, {}, "running"
    try:
        for g in groups:
            if should_cancel is not None and should_cancel():
                raise Cancelled("iOS parsing cancelled")
            t0 = time.monotonic()
            try:
                if g == "comms":
                    from . import comms
                    comms.run_comms(run, progress=progress)
                elif g == "catalogue":
                    from . import catalogue
                    catalogue.survey(run)
                else:
                    run.problems.append(f"unknown group {g!r}")
            except Cancelled:
                raise
            except Exception as exc:          # noqa: BLE001 - one group only
                failed[g] = f"{type(exc).__name__}: {exc}"
                log.exception("iOS group %s failed", g)
            timings[g] = round(time.monotonic() - t0, 2)
            log.info("iOS group %s: %.1fs, rows %s", g, timings[g], run.rows)
        state = "completed"
    except Cancelled:
        state = "cancelled"
    finally:
        summary = {"run_id": ctx.run_id, "evidence_id": evidence_id,
                   "state": state, "started_at": started,
                   "finished_at": utc_now(), "groups": list(groups),
                   "timings_s": timings, "groups_failed": failed,
                   **run.summary()}
        dest = make_case_dirs(case.root, "extracted", evidence_id, "ios") / \
            f"run-{ctx.run_id}.json"
        digest = write_json_atomic(case.root, dest, summary)
        case.custody.record(f"artefacts.ios.{state}", actor=case.actor(),
                            target=evidence_id, hashes={"summary": digest},
                            detail={k: summary[k] for k in (
                                "run_id", "rows", "by_provenance",
                                "timings_s", "groups_failed")} | {
                                "found_not_parsed": len(run.not_parsed),
                                "locked": len(run.locked)})
    return summary


def list_ios(case, evidence_id: str, **kw):
    from ..android.artefacts import list_android
    return list_android(case, evidence_id, parsers=("ios",), **kw)
