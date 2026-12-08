# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The command line — the engine's own surface, with no ATK and no Qt.

    python -m forensics_workshop capabilities
    python -m forensics_workshop case new    CASE --id ID --examiner NAME [--description TEXT]
    python -m forensics_workshop case show   CASE --examiner NAME
    python -m forensics_workshop add         CASE FOLDER --examiner NAME [--label TEXT]
    python -m forensics_workshop ingest      CASE E001 --examiner NAME
    python -m forensics_workshop verify      CASE E001 --examiner NAME
    python -m forensics_workshop files       CASE E001 --examiner NAME [--filter mismatch] [--search TEXT]
    python -m forensics_workshop dupes       CASE --examiner NAME [--evidence E001]
    python -m forensics_workshop extract     CASE E001 RELPATH --examiner NAME --reason TEXT
    python -m forensics_workshop browser     CASE E001 --examiner NAME [--all-sqlite]
    python -m forensics_workshop artefacts   CASE E001 --examiner NAME [--kind visit] [--search TEXT]
    python -m forensics_workshop custody     CASE --examiner NAME [--tail N]

  disk images (phase 2)
    python -m forensics_workshop add-image     CASE IMAGE --examiner NAME [--label TEXT]
    python -m forensics_workshop image         CASE E002 --examiner NAME
    python -m forensics_workshop volumes       CASE E002 --examiner NAME
    python -m forensics_workshop ntfs          CASE E002 --volume N --examiner NAME [--no-journal]
    python -m forensics_workshop entries       CASE E002 --volume N --examiner NAME [--filter deleted] [--search TEXT]
    python -m forensics_workshop entry         CASE E002 --volume N --record R --examiner NAME
    python -m forensics_workshop preview       CASE E002 --volume N --record R --examiner NAME [--stream S]
    python -m forensics_workshop recover       CASE E002 --volume N --record R --examiner NAME --reason TEXT [--stream S]
    python -m forensics_workshop usn           CASE E002 --volume N --examiner NAME [--reason FILE_DELETE] [--search TEXT]
    python -m forensics_workshop carve         CASE E002 --examiner NAME [--volume N [--unallocated]] [--types jpeg,png] [--every-byte]
    python -m forensics_workshop candidates    CASE E002 --examiner NAME [--type jpeg] [--status complete] [--run ID]
    python -m forensics_workshop carve-preview CASE E002 ID --examiner NAME
    python -m forensics_workshop carve-recover CASE E002 ID --examiner NAME --reason TEXT
    python -m forensics_workshop slack         CASE E002 --volume N --examiner NAME
    python -m forensics_workshop domex         CASE E002 --volume N --examiner NAME [--categories image,document,email] [--path Users] [--limit N]
    python -m forensics_workshop domex-list    CASE E002 --examiner NAME [--kind image] [--geo] [--search TEXT]
    python -m forensics_workshop auto          CASE E002 --examiner NAME [--steps image,ntfs,domex,slack] [--carve] [--path Users] [--force]
    python -m forensics_workshop hunt          CASE E002 --examiner NAME [--terms ransom,pier] [--watchlist +1555...] [--selectors email,phone] [--hashset bad.txt] [--no-high-value]
    python -m forensics_workshop findings      CASE --examiner NAME [--status proposed] [--kind pipeline-run] [--id ID]
    python -m forensics_workshop confirm       CASE FINDING_ID --examiner NAME [--note TEXT]
    python -m forensics_workshop reject        CASE FINDING_ID --examiner NAME [--note TEXT]
  voice comparison (FORENSICS_PLAN §13) — SpeechBrain ECAPA in its own process
    python -m forensics_workshop voice-enrol    CASE FILE... --examiner NAME --name "Caller A" [--profile ID] --model-dir DIR --python EXE --ffmpeg EXE [--device auto|cuda|cpu] [--evidence E001]
    python -m forensics_workshop voice-profiles CASE --examiner NAME
    python -m forensics_workshop voice-compare  CASE INPUT --examiner NAME --model-dir DIR --python EXE --ffmpeg EXE [--calibration NAME] [--prior 0.5] [--profile ID]... [--evidence E001] [--device auto]
    python -m forensics_workshop voice-runs     CASE --examiner NAME [--id RUN_ID]
    python -m forensics_workshop voice-calibrate REFERENCE_DIR --name NAME --out DIR --model-dir DIR --python EXE --ffmpeg EXE [--conditions TEXT] [--max-clips 8]
    python -m forensics_workshop voice-calibrations --model-dir DIR
  audio restoration (FORENSICS_PLAN §13.3-13.4) — analyse, recommend, run, export
    python -m forensics_workshop restore-analyse CASE INPUT --examiner NAME --ffmpeg EXE --python EXE --scratch DIR [--evidence E001] [--no-faint]
    python -m forensics_workshop restore-run     CASE RUN_ID --examiner NAME --ffmpeg EXE --python EXE --scratch DIR --models-root DIR [--option ID]... [--all] [--force] [--device auto] [--deepfilter EXE] [--rnnoise-model FILE]
    python -m forensics_workshop restore-list    CASE --examiner NAME [--id RUN_ID]
    python -m forensics_workshop restore-export  CASE RUN_ID FILE --examiner NAME
    python -m forensics_workshop hark            CASE RUN_ID --examiner NAME --python EXE --scratch DIR [--budget quick|thorough|overnight|day] [--ffmpeg EXE --phrases DIR] [--models-root DIR --deepfilter EXE --rnnoise-model FILE --gtcrn-weights FILE --clearervoice-weights FILE] [--resume HARK_ID] [--device auto]
    python -m forensics_workshop hark-list       CASE RUN_ID --examiner NAME [--id HARK_ID]
    python -m forensics_workshop hark-export     CASE RUN_ID HARK_ID --examiner NAME
    python -m forensics_workshop hark-stack      CASE --examiner NAME --model-dir DIR --python EXE --ffmpeg EXE [--device auto] [--list]
  phone extractions (DFW_android_ingestion.md)
    python -m forensics_workshop archive-info  ARCHIVE [--members] [--json] [--no-android]
    python -m forensics_workshop archive-schemas ARCHIVE [--match REGEX ...] [--rows N] [--json]
    python -m forensics_workshop image-fs IMAGE [--json]
    python -m forensics_workshop ios-profile CASE E001 --examiner NAME [--root PREFIX]   (iOS full file system)
    python -m forensics_workshop ios-parse CASE E001 --examiner NAME
    python -m forensics_workshop ios-artefacts CASE E001 --examiner NAME [--kind imessage]
    python -m forensics_workshop decompress-info FILE   (zstd / lz4 / lzop / gzip / bzip2 / xz: read-only)
    python -m forensics_workshop add-image-fs CASE E004 --examiner NAME [--fs userdata ...] [--mount data/]
    python -m forensics_workshop add-archive   CASE ARCHIVE --examiner NAME [--label TEXT]
    python -m forensics_workshop archive       CASE E003 --examiner NAME
    python -m forensics_workshop archive-members CASE E003 --examiner NAME [--problems] [--search TEXT]
    python -m forensics_workshop android       CASE E003 --examiner NAME [--root PREFIX]
    python -m forensics_workshop android-parse CASE E003 --examiner NAME [--groups system,comms,life,web,apps,recover]
    python -m forensics_workshop android-artefacts CASE E003 --examiner NAME [--kind sms] [--user 0] [--search TEXT] [--provenance wal]
    python -m forensics_workshop android-unparsed  CASE E003 --examiner NAME
    python -m forensics_workshop recover-sqlite CASE E001 --examiner NAME [--path TEXT]
    python -m forensics_workshop android-image IMAGE   (sparse / super.img / ext4 / F2FS: read-only description)
  drive acquisition (2026-10-29) — image a drive to E01 or RAW, verified
    python -m forensics_workshop drives
    python -m forensics_workshop corpus      CASE E001 --examiner NAME [--families image,video,document,text,email] [--deleted] [--path TEXT]
    python -m forensics_workshop acquire     SOURCE DEST --name NAME --examiner NAME [--case CASE] [--format e01|raw] [--compression fast|best|none] [--segment-mb 2000|0] [--case-number TEXT] [--evidence-number TEXT] [--description TEXT] [--notes TEXT] [--write-blocker TEXT] [--no-verify] [--retries 2] [--plan-only]
    python -m forensics_workshop volume      PATH
    python -m forensics_workshop usb-policy  status | on | off
    python -m forensics_workshop probe-write FOLDER --i-confirm-this-is-not-evidence

Why it exists at all: the plan's first rule is that this engine is usable
and testable standing alone, and a library nobody can drive without ATK is
not standing alone. It is also the SEED of the reachability guard
(`tests/test_reachability.py`) — every public operation in the engine must be
reachable from here or be listed, with a reason, as reachable by design.

`--examiner` is required on every command that opens a case, because
opening a case is itself a custody record and a custody record says who.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, blocker, capabilities as caps
from . import carve as _carve
from . import acquire as _acquire
from . import corpus as _corpus
from . import diskimage as _disk
from . import domex as _domex
from . import fatcase as _fat
from . import hunts as _hunts
from . import pipeline as _pipeline
from . import report as _report
from . import review as _review
from . import manifest as _manifest
from . import verify as _verify
from . import winartifacts as _win
from .android import catalogue as _android_cat
from .android import profile as _android_profile
from .android import artefacts as _android
from .artefacts import browser as _browser
from . import archivecase as _arcase
from . import recovercase as _recover
from .containers import android_image as _aimage
from .containers import archive as _archive
from .artefacts import mobile as _mobile
from .artefacts import query as _query
from .media import restore as _restore
from .media import hark as _hark
from .media import hark_stack as _hark_stack
from .media import voiceprint as _voice
from .case import Case
from .errors import ForensicsError
from .extract import extract_file
from .ingest import ingest_folder


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _progress(line: str) -> None:
    print(f"  {line}", file=sys.stderr)


def _open(args) -> Case:
    return Case.open(args.case, examiner=args.examiner)


def cmd_capabilities(args) -> int:
    for c in caps.capabilities():
        present = ("" if c.package_present is None else
                   f"  [{c.package}: {'present' if c.package_present else 'absent'}]")
        print(f"{c.status:15} phase {c.phase}  {c.label}{present}")
        if c.licence:
            print(f"{'':25}licence: {c.licence}")
        if c.note:
            print(f"{'':25}{c.note}")
    return 0


def cmd_case_new(args) -> int:
    case = Case.create(args.case, case_id=args.id, examiner=args.examiner,
                       description=args.description)
    _print(case.info.as_dict())
    return 0


def cmd_case_show(args) -> int:
    case = _open(args)
    evidence = []
    for item in case.evidence():
        last = _verify.last_verification(case, item.id)
        evidence.append(dict(item.as_dict(), last_verified=(
            None if last is None else
            {"at": last["at"], "all_matched": last["detail"]["all_matched"]})))
    _print({"info": case.info.as_dict(), "integrity": case.integrity(),
            "evidence": evidence, "chain": case.custody.verify().as_dict()})
    return 0 if not case.integrity() else 2


def cmd_add(args) -> int:
    case = _open(args)
    item = case.add_folder(args.folder, label=args.label)
    _print(item.as_dict())
    if item.volume.get("warning"):
        print(f"\nWARNING: {item.volume['warning']}", file=sys.stderr)
    print(f"\n{blocker.HARDWARE_NOTICE}", file=sys.stderr)
    return 0


def cmd_ingest(args) -> int:
    case = _open(args)
    summary = ingest_folder(case, args.evidence, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_verify(args) -> int:
    case = _open(args)
    summary = _verify.verify_evidence(case, args.evidence, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.all_matched else 1


def cmd_files(args) -> int:
    case = _open(args)
    rows, total = _manifest.list_files(case, args.evidence, filter=args.filter,
                                       search=args.search, limit=args.limit)
    for r in rows:
        flag = "!" if r.get("ext_mismatch") else " "
        print(f"{flag} {r.get('type_id') or '-':12} "
              f"{r.get('size') if r.get('size') is not None else '':>12}  "
              f"{r['relpath']}")
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_dupes(args) -> int:
    case = _open(args)
    _print([d.as_dict() for d in _manifest.duplicates(
        case, evidence_id=args.evidence or None)])
    return 0


def cmd_extract(args) -> int:
    case = _open(args)
    _print(extract_file(case, args.evidence, args.relpath,
                        reason=args.reason).as_dict())
    return 0


def cmd_browser(args) -> int:
    case = _open(args)
    summary = _browser.extract_browser_artefacts(
        case, args.evidence, all_sqlite=args.all_sqlite, progress=_progress)
    _print(summary.as_dict())
    return 0


def cmd_mobile(args) -> int:
    case = _open(args)
    summary = _mobile.analyse_evidence(case, args.evidence, progress=_progress)
    _print(summary.as_dict())
    return 0


def cmd_mobile_artefacts(args) -> int:
    case = _open(args)
    rows, total = _mobile.list_mobile(case, args.evidence, artefact=args.kind,
                                      search=args.search, limit=args.limit)
    for r in rows:
        print(f"{r['at_utc'] or '(no time)':28} {r['artefact']:10} "
              f"{r['provenance']:11} {r['browser']:16} "
              f"{r['url'] or r['title']} {r['value']}".rstrip())
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_artefacts(args) -> int:
    case = _open(args)
    rows, total = _browser.list_artefacts(case, args.evidence,
                                          artefact=args.kind,
                                          search=args.search, limit=args.limit)
    for r in rows:
        print(f"{r['at_utc'] or '(no time)':28} {r['artefact']:10} "
              f"{r['provenance']:11} {r['url'] or r['value']}")
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_rows(args) -> int:
    """Every parser's rows, one table (the Artifacts page's query)."""
    case = _open(args)
    if args.parsers:
        for name, n in _query.parsers(case, args.evidence):
            kinds = ", ".join(f"{k} {c}" for k, c in
                              _query.kinds(case, args.evidence, name))
            print(f"{name:10} {n:>8}  {kinds}")
        return 0
    rows, total = _query.list_rows(case, args.evidence, parser=args.parser,
                                   artefact=args.kind, geo_only=args.geo,
                                   search=args.search, time_from=args.since,
                                   time_to=args.until, limit=args.limit)
    for r in rows:
        g = _query.geo_of(r)
        where = f" @{g['lat']:.5f},{g['lon']:.5f}" if g else ""
        print(f"{r['at_utc'] or '(no time)':28} {r['parser']:9} "
              f"{r['artefact']:12} {(r['title'] or '')[:40]:40} "
              f"{r['value'] or ''}{where}".rstrip())
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_mail(args) -> int:
    """E-mail counted by source, with the total at the bottom."""
    case = _open(args)
    m = _query.mail_by_source(case, args.evidence)
    for g in m["sources"]:
        other = ", ".join(f"{n:,} {k}" for k, n in sorted(g["other"].items()))
        print(f"{g['evidence_id']:5} {g['kind']:28} {g['emails']:>9,} e-mails  "
              f"{g['source']}" + (f"   (+ {other})" if other else "")
              + (f"   [{g['from_deleted_file']:,} from a DELETED file]"
                 if g["from_deleted_file"] else ""))
    print("-" * 78)
    print(f"TOTAL {m['total_emails']:,} e-mails from {m['total_sources']:,} "
          f"source(s)" + (f"; {m['total_other']:,} other Outlook items "
                          "(contacts, calendar, tasks, notes) not counted as mail"
                          if m["total_other"] else ""))
    return 0


def cmd_custody(args) -> int:
    case = _open(args)
    for row in case.custody.rows()[-args.tail:]:
        print(f"{row['seq']:>6} {row['at']} {row['actor']['kind']:8} "
              f"{row['action']:32} {row['target']}")
    report = case.custody.verify()
    print(f"\nchain {'intact' if report.ok else 'BROKEN'} — {report.records} "
          "records")
    for problem in report.problems:
        print(f"  PROBLEM: {problem}")
    for note in report.notes:
        print(f"  note: {note}")
    return 0 if report.ok else 2


def cmd_add_image(args) -> int:
    case = _open(args)
    item = case.add_image(args.image, label=args.label)
    side = case.sidecar(item.id)
    _print(dict(item.as_dict(), image=side.get("image")))
    for note in (side.get("image") or {}).get("notes") or []:
        print(f"\nNOTE: {note}", file=sys.stderr)
    print(f"\n{blocker.HARDWARE_NOTICE}", file=sys.stderr)
    return 0


def cmd_image(args) -> int:
    case = _open(args)
    summary = _disk.ingest_image(case, args.evidence, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_volumes(args) -> int:
    case = _open(args)
    for v in _disk.list_volumes(case, args.evidence):
        fs = v["fs_label"] or v["fs_type"] or ""
        label = f" '{v['fs_volume_label']}'" if v["fs_volume_label"] else ""
        print(f"{v['volume']:>3} {v['entry']:8} {v['kind']:10} "
              f"offset {v['offset']:>15,}  {v['length']:>15,} bytes  "
              f"{v['type_label'] or '':28} {fs}{label}")
        for problem in v["problems"]:
            print(f"{'':4}PROBLEM: {problem}")
        if v["fs_note"]:
            print(f"{'':4}note: {v['fs_note']}")
    return 0


def cmd_ntfs(args) -> int:
    case = _open(args)
    summary = _disk.parse_ntfs(case, args.evidence, args.volume,
                               journal=not args.no_journal, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def _is_fat(case, evidence_id, volume) -> bool:
    """entries/entry/preview/recover serve NTFS and FAT/exFAT alike."""
    try:
        row = _disk.volume_row(case, evidence_id, volume)
    except ForensicsError:
        return False
    return row.get("fs_type") in _fat.FAT_TYPES


def cmd_fat(args) -> int:
    case = _open(args)
    summary = _fat.parse_fat(case, args.evidence, args.volume, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_windows(args) -> int:
    case = _open(args)
    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()] \
        or list(_win.DEFAULT_KINDS)
    workers = None if args.workers < 0 else args.workers
    if args.volume is None:
        summary = _win.analyse_folder(case, args.evidence, kinds=kinds,
                                      progress=_progress, workers=workers)
    else:
        summary = _win.analyse_volume(case, args.evidence, args.volume,
                                      kinds=kinds, progress=_progress,
                                      workers=workers)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def _fat_entries(case, args) -> int:
    filt = args.filter if args.filter in _fat.ENTRY_FILTERS else "all"
    rows, total = _fat.list_fat_entries(case, args.evidence, args.volume,
                                        filter=filt, search=args.search,
                                        limit=args.limit)
    for r in rows:
        state = "D" if r["deleted"] else " "
        state += "H" if r["past_end_marker"] else " "
        size = "" if r["is_dir"] else f"{r['size']:,}"
        when = r["modified_value"] or ""
        if r["modified_epoch"] in ("fat-local", "exfat-local") and when:
            when += " (local)"
        print(f"{state} {r['entry_id']:>8} {size:>14}  {when:30} {r['path']}"
              + (f"   [{r['recovery_basis']}]" if r["deleted"] else ""))
    print(f"\n{len(rows)} shown of {total}   (D deleted · H after the "
          "end-of-directory marker · FAT times are local, no zone)")
    return 0


def cmd_entries(args) -> int:
    case = _open(args)
    if _is_fat(case, args.evidence, args.volume):
        return _fat_entries(case, args)
    rows, total = _disk.list_entries(case, args.evidence, args.volume,
                                     filter=args.filter, search=args.search,
                                     limit=args.limit)
    for r in rows:
        state = " " if r["in_use"] else "D"
        flags = ("T" if r["indicators"] else " ") + ("A" if r["ads_count"] else " ")
        size = "" if r["size"] is None else f"{r['size']:,}"
        print(f"{state}{flags} {r['record']:>8} {size:>14}  "
              f"{r['si_modified_utc'] or '':27} {r['path']}"
              + ("" if r["path_status"] == "ok" else f"   [{r['path_status']}]"))
    print(f"\n{len(rows)} shown of {total}   (D deleted · T timestamp "
          "indicators · A alternate data streams)")
    return 0


def cmd_entry(args) -> int:
    case = _open(args)
    if _is_fat(case, args.evidence, args.volume):
        _print(_fat.fat_entry_detail(case, args.evidence, args.volume, args.record))
        return 0
    _print(_disk.entry_detail(case, args.evidence, args.volume, args.record))
    return 0


def cmd_preview(args) -> int:
    case = _open(args)
    if _is_fat(case, args.evidence, args.volume):
        return _show_preview(_fat.preview_fat_entry(
            case, args.evidence, args.volume, args.record, limit=args.bytes))
    out = _disk.preview_entry(case, args.evidence, args.volume, args.record,
                              args.stream, limit=args.bytes)
    return _show_preview(out)


def _show_preview(out: dict) -> int:
    data = out.pop("data", b"")
    hexdump, text = out.pop("hex", ""), out.pop("text", "")
    _print(out)
    if out.get("refused"):
        print(f"\nREFUSED: {out['refused']}", file=sys.stderr)
        return 1
    print(f"\n{hexdump}")
    if text:
        print(f"\ntext:\n{text[:2000]}")
    print(f"\n(preview only: {len(data):,} bytes read into memory, nothing written)")
    return 0


def cmd_recover(args) -> int:
    case = _open(args)
    if _is_fat(case, args.evidence, args.volume):
        _print(_fat.recover_fat_entry(case, args.evidence, args.volume,
                                      args.record, reason=args.reason).as_dict())
        return 0
    _print(_disk.recover_entry(case, args.evidence, args.volume, args.record,
                               args.stream, reason=args.reason).as_dict())
    return 0


def cmd_usn(args) -> int:
    case = _open(args)
    rows, total = _disk.list_journal(case, args.evidence, args.volume,
                                     search=args.search, reason=args.reason,
                                     limit=args.limit)
    for r in rows:
        print(f"{r['usn']:>12} {r['timestamp_utc'] or '':27} "
              f"{r['file_record']:>8}-{r['file_sequence']:<5} {r['name']:32} "
              f"{r['reason_names']}")
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_carve(args) -> int:
    case = _open(args)
    types = [t.strip() for t in args.types.split(",") if t.strip()] or None
    summary = _disk.carve_evidence(
        case, args.evidence, volume=args.volume, unallocated=args.unallocated,
        types=types, aligned=1 if args.every_byte else 512, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_candidates(args) -> int:
    case = _open(args)
    rows, total = _carve.list_candidates(case, args.evidence, run_id=args.run,
                                         type_id=args.type, status=args.status,
                                         limit=args.limit)
    for r in rows:
        nested = "  (inside another candidate)" if r["nested_in"] is not None else ""
        print(f"{r['id']:>7} {r['offset']:>15,} {r['length']:>13,}  "
              f"{r['type_id']:8} {r['basis']:9} {r['status']:9} "
              f"{r['note'][:60]}{nested}")
    print(f"\n{len(rows)} shown of {total} — every row is a CANDIDATE")
    return 0


def cmd_carve_preview(args) -> int:
    case = _open(args)
    return _show_preview(_disk.preview_candidate(case, args.evidence,
                                                 args.candidate, limit=args.bytes))


def cmd_carve_recover(args) -> int:
    case = _open(args)
    _print(_disk.recover_candidate(case, args.evidence, args.candidate,
                                   reason=args.reason).as_dict())
    return 0


def cmd_slack(args) -> int:
    case = _open(args)
    summary = _disk.scrape_slack(case, args.evidence, args.volume,
                                 progress=_progress)
    _print(summary.as_dict())
    rows, total = _disk.list_slack(case, args.evidence, args.volume, limit=20)
    for r in rows:
        print(f"{r['record']:>8} {r['nonzero']:>6}/{r['length']:<6} "
              f"{r['path'] or ''}  {(r['strings'] or '')[:60]!r}")
    if total:
        print(f"\n{len(rows)} shown of {total} slack regions holding data")
        first = rows[0]
        detail = _disk.slack_preview(case, args.evidence, args.volume,
                                     first["record"], first["stream"])
        print(f"\nlargest, record {first['record']}:\n{detail['hex'][:1200]}")
    return 0 if summary.state == "completed" else 1


def cmd_domex(args) -> int:
    case = _open(args)
    categories = [c.strip() for c in args.categories.split(",") if c.strip()] \
        or _domex.DEFAULT_CATEGORIES
    summary = _domex.analyse_volume(
        case, args.evidence, args.volume, categories=categories,
        path_prefix=args.path, limit=args.limit, max_file_mb=args.max_file_mb,
        progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_domex_list(args) -> int:
    case = _open(args)
    rows, total = _domex.list_domex(case, args.evidence, artefact=args.kind,
                                    geo_only=args.geo, search=args.search,
                                    limit=args.limit)
    for r in rows:
        print(f"{r['at_utc'] or '(no time)':28} {r['artefact']:9} "
              f"{r['title'][:40]:40} {r['value']}".rstrip())
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_auto(args) -> int:
    case = _open(args)
    steps = [s.strip() for s in args.steps.split(",") if s.strip()] \
        or _pipeline.DEFAULT_STEPS
    summary = _pipeline.run_pipeline(
        case, args.evidence, steps=steps, carve=args.carve, domex_path=args.path,
        domex_limit=args.limit, force=args.force, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


_MARK = {"proposed": "?", "confirmed": "✓", "rejected": "✗"}


def cmd_findings(args) -> int:
    case = _open(args)
    if args.id:
        f = _review.finding(case, args.id)
        if f is None:
            print(f"no finding {args.id}", file=sys.stderr)
            return 1
        _print(f.as_dict())
        return 0
    for f in _review.list_findings(case, status=args.status, kind=args.kind,
                                   evidence_id=args.evidence):
        print(f"{_MARK.get(f.status, '?')} {f.id} {f.source:14} {f.kind:13} "
              f"{f.title}")
    t = _review.counts(case)
    print(f"\nproposed {t['proposed']} · confirmed {t['confirmed']} · "
          f"rejected {t['rejected']}")
    return 0


def cmd_hunt(args) -> int:
    case = _open(args)
    terms = [t.strip() for t in args.terms.split(",") if t.strip()]
    watch = [t.strip() for t in args.watchlist.split(",") if t.strip()]
    kinds = [k.strip().lower() for k in args.selectors.split(",") if k.strip()] \
        or list(_hunts.SELECTOR_KINDS)
    hashset: list = []
    if args.hashset:
        with open(args.hashset, encoding="utf-8") as fh:
            hashset = fh.read().split()
    summary = _hunts.run_hunts(
        case, args.evidence, selectors=not args.no_selectors,
        selector_kinds=kinds, terms=terms, watchlist=watch, hashset=hashset,
        high_value=not args.no_high_value, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_confirm(args) -> int:
    case = _open(args)
    _print(_review.decide(case, args.finding, "confirmed", note=args.note))
    return 0


def cmd_reject(args) -> int:
    case = _open(args)
    _print(_review.decide(case, args.finding, "rejected", note=args.note))
    return 0


def cmd_report(args) -> int:
    case = _open(args)
    out = _report.generate(case, title=args.title, iocs_too=not args.no_iocs)
    _print(out)
    return 0


def _voice_kw(args) -> dict:
    return {"model_dir": args.model_dir, "python": args.python or None,
            "ffmpeg": args.ffmpeg or None, "device": args.device,
            "scratch": args.scratch or None}


def cmd_voice_enrol(args) -> int:
    case = _open(args)
    profile = _voice.enrol(case, args.files, name=args.name,
                           profile_id=args.profile, evidence_id=args.evidence,
                           progress=_progress, **_voice_kw(args))
    shown = {k: v for k, v in profile.items() if k != "embedding"}
    shown["samples"] = [{k: v for k, v in sample.items()
                         if k not in ("embedding", "segments")}
                        for sample in profile.get("samples") or []]
    _print(shown)
    return 0


def cmd_voice_profiles(args) -> int:
    rows = _voice.list_profiles(_open(args))
    for r in rows:
        print(f"{r['id']:34} {r['name'] or '-':24} samples {r['samples']:>2} "
              f"speech {r['net_speech_s']:7.1f} s"
              + (f"  [{r['error']}]" if r.get("error") else ""))
    print(f"\n{len(rows)} voice profile(s)")
    return 0


def cmd_corpus(args) -> int:
    fams = [f.strip() for f in args.families.split(",") if f.strip()] \
        or list(_corpus.HUNT_FAMILIES)
    items = _corpus.list_items(_open(args), args.evidence, families=fams,
                               include_deleted=args.deleted,
                               path_filter=args.path, limit=args.limit or None)
    for i in items:
        print(f"{i.family:9} {i.size:>12,}  {'DELETED ' if i.deleted else ''}"
              f"{i.path}  [{i.basis}]")
    print(f"\n{len(items)} item(s) a model hunt would look at")
    return 0


def cmd_drives(args) -> int:
    drives = _acquire.list_drives()
    for d in drives:
        print(d.label())
        extra = [f"model {d.model}" if d.model else "",
                 f"serial {d.serial}" if d.serial else "",
                 f"{d.sector_size}-byte sectors",
                 "removable" if d.removable else ""]
        print("    " + " · ".join(e for e in extra if e))
    if not drives:
        print("No drives could be listed here." + (
            "" if _acquire.is_elevated() else
            " (Some systems list drives only to an administrator.)"))
    if _acquire.is_windows() and not _acquire.is_elevated():
        print("\n" + _acquire.ELEVATION_SENTENCE)
    return 0


def cmd_acquire(args) -> int:
    case = (Case.open(args.case, examiner=args.examiner) if args.case
            else None)
    segment = int(args.segment_mb) * (1 << 20) if args.segment_mb else None
    plan = _acquire.check_plan(args.source, args.dest, args.name,
                               fmt=args.format, compression=args.compression,
                               segment_bytes=segment, case=case)
    if args.plan_only or not plan.ok:
        _print(plan.as_dict())
        return 0 if plan.ok else 2
    for warning in plan.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)
    result = _acquire.acquire(
        args.source, args.dest, args.name, examiner=args.examiner,
        fmt=args.format, compression=args.compression, segment_bytes=segment,
        case=case, case_number=args.case_number,
        evidence_number=args.evidence_number, description=args.description,
        notes=args.notes, write_blocker=args.write_blocker,
        verify=not args.no_verify, retries=args.retries, progress=_progress)
    _print(result.as_dict())
    return 0 if result.verified is not False else 1


def _print_voice(result: dict) -> None:
    shown = {k: v for k, v in result.items() if k != "embedding"}
    _print(shown)
    for m in result.get("matches") or []:
        what = m.get("shown") or f"raw {m['score']:.3f} (uncalibrated)"
        print(f"  {m['name']:24} {what:>28}  {m['band']}", file=sys.stderr)
    for f in result.get("flags") or []:
        print(f"  [{f['level']}] {f['text']}", file=sys.stderr)


def cmd_voice_compare(args) -> int:
    case = _open(args)
    _print_voice(_voice.compare(
        case, args.input, profiles=args.profile or None,
        calibration=args.calibration, prior=args.prior,
        evidence_id=args.evidence, progress=_progress, **_voice_kw(args)))
    return 0


def cmd_voice_runs(args) -> int:
    case = _open(args)
    if args.id:
        _print_voice(_voice.load_run(case, args.id))
        return 0
    rows = _voice.list_runs(case)
    for r in rows:
        print(f"{r['run_id']:34} {r['state']:10} {r['input'][:28]:28} "
              f"closest {r['closest'] or '-':20} {r['shown'] or ''}"
              + (f"  [{r['error']}]" if r.get("error") else ""))
    print(f"\n{len(rows)} voice comparison(s)")
    return 0


def cmd_voice_calibrate(args) -> int:
    _print(_voice.calibrate(args.reference, name=args.name, out_dir=args.out,
                            conditions=args.conditions,
                            max_clips=args.max_clips, progress=_progress,
                            **_voice_kw(args)))
    return 0


def cmd_voice_calibrations(args) -> int:
    _print(_voice.load_calibrations(args.model_dir))
    return 0


def _print_restore(report: dict) -> None:
    _print({k: v for k, v in report.items() if k not in ("options",)}
           | {"options": [{k: o[k] for k in ("id", "label", "tier", "score",
                                              "recommended")}
                          for o in report.get("options") or []]})
    for i in report.get("issues") or []:
        print(f"  [{i['severity']}] {i['label']}: {i['measured']}",
              file=sys.stderr)
    for o in report.get("options") or []:
        mark = "*" if o["recommended"] else " "
        print(f" {mark} {o['id']:16} {o['tier']:9} {o['label']}",
              file=sys.stderr)


def cmd_restore_analyse(args) -> int:
    case = _open(args)
    report = _restore.analyse(
        case, args.input, ffmpeg=args.ffmpeg, python=args.python or None,
        scratch=args.scratch, evidence_id=args.evidence,
        faint=not args.no_faint, progress=_progress)
    _print_restore(report)
    fa = (report.get("analysis") or {}).get("faint") or {}
    for e in fa.get("events") or []:
        print(f"  faint #{e['n']} {e['start_s']:.1f}-{e['end_s']:.1f} s "
              f"{e['f_lo']:.0f}-{e['f_hi']:.0f} Hz z {e['z']:.1f} "
              f"({e['broadband_snr_db']:+.0f} dB) {e.get('confidence', '')}",
              file=sys.stderr)
    return 0


def cmd_restore_run(args) -> int:
    case = _open(args)
    which = "all" if args.all else (args.option or "best")
    report = _restore.run(case, args.run_id, which, ffmpeg=args.ffmpeg,
                          python=args.python or None, scratch=args.scratch,
                          models_root=args.models_root, device=args.device,
                          force=args.force, deepfilter=args.deepfilter or None,
                          rnnoise_model=args.rnnoise_model or None,
                          progress=_progress)
    _print_restore(report)
    for r in report.get("results") or []:
        removed = (r.get("measured") or {}).get("removed") or {}
        print(f"  {r['option']:16} {r['tier']:9} "
              f"pauses {removed.get('during_pauses_db')} dB, speech "
              f"{removed.get('during_speech_db')} dB"
              + ("  SPEECH ONLY" if r.get("speech_only") else "")
              + (f"  ERROR {r['error']}" if r.get("error") else ""),
              file=sys.stderr)
    return 0


def cmd_restore_list(args) -> int:
    case = _open(args)
    if args.id:
        _print_restore(_restore.load_run(case, args.id))
        return 0
    rows = _restore.list_runs(case)
    for r in rows:
        print(f"{r['run_id']:34} {r['input'][:28]:28} issues {r['issues']:>2} "
              f"best {r['best'] or '-':16} ran {','.join(r['ran']) or '-'}"
              + (f"  [{r['error']}]" if r.get("error") else ""))
    print(f"\n{len(rows)} restoration run(s)")
    return 0


def cmd_restore_export(args) -> int:
    _print(_restore.export(_open(args), args.run_id, args.file))
    return 0


def _print_hark(result: dict) -> None:
    choice = result.get("choice") or {}
    _print({k: v for k, v in result.items()
            if k not in ("hunt", "calibrate", "extract", "score", "audit",
                         "verdict", "choice")}
           | {"segments": _hark.segment_rows(result),
              "scored": [{k: r[k] for k in ("id", "label", "tier", "estoi",
                                            "gain", "noise_left_db")}
                         for r in choice.get("rows") or []]})
    for line in result.get("verdict") or []:
        print(f"  {line}", file=sys.stderr)
    for f in result.get("flags") or []:
        print(f"  [{f['kind']}] {f['text']}", file=sys.stderr)


def cmd_hark(args) -> int:
    case = _open(args)
    try:
        rep = _restore.load_run(case, args.run_id)
        secs = float((rep.get("analysis") or {}).get("duration_s") or 0.0)
        print(f"  HARK {args.budget}: roughly "
              f"{_hark.estimate_minutes(args.budget, secs):g} min on a "
              "two-core CPU (a GPU is faster)", file=sys.stderr)
    except Exception:                                     # noqa: BLE001
        pass
    result = _hark.run(case, args.run_id, budget_name=args.budget,
                       python=args.python or None, scratch=args.scratch,
                       ffmpeg=args.ffmpeg or None,
                       phrases=args.phrases or None, device=args.device,
                       resume=args.resume,
                       models_root=args.models_root or None,
                       deepfilter=args.deepfilter or None,
                       rnnoise_model=args.rnnoise_model or None,
                       gtcrn_weights=args.gtcrn_weights or None,
                       clearervoice_weights=args.clearervoice_weights or None,
                       progress=_progress)
    _print_hark(result)
    return 0


def cmd_hark_list(args) -> int:
    case = _open(args)
    if args.id:
        _print_hark(_hark.load(case, args.run_id, args.id))
        return 0
    rows = _hark.list_harks(case, args.run_id)
    for r in rows:
        print(f"{r['hark_id']:34} {r['budget']:10} "
              f"{','.join(r['stages']) or '-':24} "
              f"{'finished' if r['finished'] else 'not finished'}")
    print(f"\n{len(rows)} HARK run(s)")
    return 0


def cmd_hark_export(args) -> int:
    _print(_hark.export_map(_open(args), args.run_id, args.hark_id))
    return 0


def cmd_hark_stack(args) -> int:
    case = _open(args)
    if args.list:
        for r in _hark_stack.list_stacks(case):
            print(f"{r['id']:34} {r.get('created_at', '')}  "
                  f"{len(r.get('recordings') or [])} recording(s), "
                  f"{len(r.get('voices') or [])} voice(s)")
        return 0
    result = _hark_stack.stack(case, model_dir=args.model_dir,
                               ffmpeg=args.ffmpeg, python=args.python or None,
                               device=args.device, progress=_progress)
    _print(result | {"members": _hark_stack.member_rows(result)})
    return 0


def _archive_text(result: dict, survey, members: bool) -> None:
    s = result["summary"]
    out = print
    out("=" * 78)
    out(f"ARCHIVE-INFO  {s['path']}")
    out(f"parser {s['parser']}  -  read-only listing, nothing extracted")
    out("=" * 78)
    out(f"format {s['format']}   container {s['container_bytes']:,} bytes   "
        f"zip64 {s['zip64']}")
    out(f"members {s['members']:,}  (files {s['files']:,}, directories "
        f"{s['directories']:,})")
    out(f"uncompressed {s['uncompressed_bytes']:,}   compressed "
        f"{s['compressed_bytes']:,}")
    for key in ("methods", "extra_fields", "made_by", "flags", "encrypted",
                "tail"):
        out(f"{key}: {json.dumps(s[key], default=str)}")
    out(f"bytes before first member: {s['bytes_before_first_member']}")
    out(f"comment: {s['comment']!r}")
    out(f"DOS time range (LOCAL, zone-less): {s['dos_time_range_local']}")
    out(f"unreadable members: {s['unreadable_count']}")
    for n in s["unreadable"][:50]:
        out(f"    {n}")
    out(f"name problems: {s['name_problem_count']}")
    for p in s["name_problems"][:100]:
        out(f"    {p['name']!r}: {'; '.join(p['problems'])}")
    out(f"extra-field problems: {len(s['extra_problems'])}")
    for p in s["extra_problems"][:50]:
        out(f"    {p['name']}: {'; '.join(p['problems'])}")
    out("largest files:")
    for size, name in s["largest"]:
        out(f"    {size:>15,}  {name}")
    if survey:
        out("")
        out("-" * 78)
        pkg = survey.get("package") or {}
        if pkg.get("is_package") or pkg.get("vendor"):
            out("DELIVERY PACKAGE")
            out("-" * 78)
            if pkg.get("vendor"):
                out(f"made by / holds: {', '.join(pkg['vendor'])}")
            for i in pkg.get("inner", []):
                out(f"  inner: {i['size']:>16,}  {i['name']}"
                    + (f"  [{i['encrypted']}]" if i["encrypted"] else ""))
            for line in pkg.get("advice", []):
                out(f"  >> {line}")
            out("-" * 78)
        out("ANDROID SURVEY (leads from plan §5 checked against this listing)")
        out("-" * 78)
        out(f"root: {survey['root']['best']!r}")
        for c in survey["root"]["candidates"]:
            out(f"    score {c['score']:>3}  {c['prefix']!r}  {c['markers']}")
        out(f"users: {json.dumps(survey['users'])}")
        if survey.get('non_users'):
            out(f"not users: {json.dumps(survey['non_users'])}")
        out(f"lock state: {json.dumps(survey['lock_state'])}")
        for name, props in survey["build_props"].items():
            out(f"build.prop {name}:")
            for k, v in props.items():
                out(f"    {k} = {v}")
        out("top level: " + json.dumps(survey["top_level"]))
        out("second level:")
        for k, v in survey["second_level"].items():
            out(f"    {v:>8,}  {k}")
        out("leads (Y = at the plan's path; ~ = same file name elsewhere):")
        for x in survey["leads"]:
            mark = "Y" if x["present"] else ("~" if x["same_name_elsewhere"]
                                             else "-")
            extra = (f"  ({x['members_under']} members)"
                     if x["lead"].endswith("/") and x["present"] else "")
            out(f"  {mark} {x['section']} {x['what']:<24} {x['lead']}{extra}")
            for e in x["same_name_elsewhere"]:
                out(f"        found at: {e}")
        out(f"app packages under data/data ({len(survey['app_packages'])}):")
        for k, v in survey["app_packages"].items():
            out(f"    {v:>7,}  {k}")
        out(f"databases ({len(survey['databases'])}):")
        for d in survey["databases"]:
            out(f"    {d}")
    if members:
        out("")
        out("-" * 78)
        out("MEMBERS  size | compressed | method | enc | crc32 | DOS local | "
            "precise times | mode | name")
        out("-" * 78)
        for m in result["members"]:
            pt = json.dumps(m.precise_times, default=str) if m.precise_times \
                else ""
            out(f"{m.size}|{m.compressed}|{m.method}|{m.encrypted}|{m.crc32}|"
                f"{m.dos_time_local}|{pt}|{m.posix_mode}|{m.name}")


def cmd_add_archive(args) -> int:
    case = _open(args)
    _print(case.add_archive(args.archive, label=args.label).as_dict())
    return 0


def _backup_password(case, args) -> None:
    """An encrypted ADB backup's password, from an environment variable the
    examiner names — never a command-line argument (it would sit in the
    process list) and never stored anywhere."""
    import os
    name = getattr(args, "password_env", "") or ""
    if name:
        value = os.environ.get(name)
        if value is None:
            raise ValueError(f"environment variable {name} is not set")
        _arcase.set_password(case, args.evidence, value)


def cmd_archive(args) -> int:
    import logging
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: "
                               "%(message)s")
    case = _open(args)
    _backup_password(case, args)
    summary = _arcase.ingest_archive(case, args.evidence, progress=_progress)
    _print(summary.as_dict())
    return 0 if summary.state == "completed" else 1


def cmd_archive_members(args) -> int:
    case = _open(args)
    rows = _arcase.list_members(case, args.evidence,
                                problems_only=args.problems,
                                search=args.search, limit=args.limit)
    for r in rows:
        crc = {1: "crc-ok", 0: "CRC-BAD", None: "unread"}[r["crc_ok"]]
        print(f"{r['size'] or 0:>13,} {r['method']:<9} {crc:<7} "
              f"{r['dos_time_local'] or '':19} {r['relpath']}"
              + (f"   !! {r['problems_json']}" if r["problems_json"] != "[]"
                 else ""))
    print(f"\n{len(rows)} shown")
    return 0


def _log_to_stderr() -> None:
    import logging
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: "
                               "%(message)s")


def cmd_android(args) -> int:
    _log_to_stderr()
    case = _open(args)
    prof = _android_profile.build_profile(
        case, args.evidence, root=args.root, progress=_progress)
    _print(prof)
    return 0


def cmd_android_parse(args) -> int:
    _log_to_stderr()
    case = _open(args)
    _backup_password(case, args)
    groups = [g.strip() for g in args.groups.split(",") if g.strip()]
    summary = _android.parse_android(case, args.evidence, groups=groups,
                                     progress=_progress)
    _print({k: summary[k] for k in ("run_id", "state", "rows",
                                    "by_provenance", "timings_s",
                                    "groups_failed")}
           | {"problems": summary["problems"][:50],
              "found_not_parsed": len(summary["found_not_parsed"]),
              "locked": summary["locked"]})
    return 0 if summary["state"] == "completed" else 1


def cmd_android_artefacts(args) -> int:
    case = _open(args)
    rows, total = _android.list_android(
        case, args.evidence, artefact=args.kind, user=args.user,
        search=args.search, provenance=args.provenance, day=args.day,
        limit=args.limit)
    for r in rows:
        print(f"{r['at_utc'] or '(no time)':28} {r['provenance']:11} "
              f"{r['profile'] or '':8} {r['artefact']:18} "
              f"{(r['title'] or '')[:34]:34} {(r['value'] or '')[:70]}"
              .rstrip())
    print(f"\n{len(rows)} shown of {total}")
    if not args.kind:
        print(json.dumps(_android.counts(case, args.evidence), indent=1))
    if args.days:
        for day, n in _android.days(case, args.evidence):
            print(f"{day}  {n:,}")
    return 0


def cmd_android_unparsed(args) -> int:
    case = _open(args)
    last = _android.last_run(case, args.evidence)
    if last is None:
        print("no Android parse run yet — run android-parse first")
        return 1
    _print({"run_id": last["run_id"],
            "found_not_parsed": last["found_not_parsed"],
            "locked": last["locked"], "problems": last["problems"]})
    return 0


def cmd_recover_sqlite(args) -> int:
    _log_to_stderr()
    case = _open(args)
    _print(_recover.recover_sqlite(case, args.evidence, path_filter=args.path,
                                   progress=_progress))
    return 0


def cmd_android_image(args) -> int:
    _log_to_stderr()
    _print(_aimage.describe(args.image))
    return 0


def cmd_archive_info(args) -> int:
    """A0: list an evidence archive and survey it, reading no member but
    build.prop. Writes nothing; redirect the output to keep it."""
    import logging
    import time
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: "
                               "%(message)s")
    t0 = time.monotonic()
    result = _archive.describe_archive(args.archive)
    survey = None
    if not args.no_android:
        reader = None
        if result["summary"]["format"] == "zip":
            def reader(name):
                return _archive.read_member(args.archive, name, cap=4 << 20)
        survey = _android_cat.survey((m.name for m in result["members"]),
                                     read=reader)
        survey["package"] = _android_cat.package_notes(result["members"],
                                                       read=reader)
    if args.json:
        _print({"summary": result["summary"], "android": survey,
                "members": ([m.as_dict() for m in result["members"]]
                            if args.members else None)})
    else:
        _archive_text(result, survey, args.members)
    _progress(f"archive-info done in {time.monotonic() - t0:.1f}s")
    return 0


def cmd_archive_schemas(args) -> int:
    """Real schemas of the unparsed databases in a phone ZIP, for writing
    parsers. Read-only: members into memory, SQLite read from the bytes."""
    import logging
    from .android import schemas as _schemas
    logging.basicConfig(stream=sys.stderr, level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: "
                               "%(message)s")
    result = _schemas.survey_schemas(
        args.archive, patterns=args.match or _schemas.DEFAULT_PATTERNS,
        rows=args.rows, cap=args.cap_mb << 20, root=args.root)
    if args.json:
        _print(result)
    else:
        print(_schemas.as_text(result))
    return 0 if result["members"] else 1


def cmd_image_fs(args) -> int:
    """A12: the ext4 / F2FS file systems in an Android image. Read-only."""
    _log_to_stderr()
    from . import imagefs
    found = imagefs.describe(args.image)
    if args.json:
        _print(found)
        return 0 if found else 1
    if not any(f["ident"].get("fs") in ("ext4", "f2fs") for f in found):
        # not an error: say what IS there, and what in DFW reads it
        from . import partitions
        from .image import ImageSource
        print("no ext4 / F2FS file system in this image. What is there:")
        try:
            with ImageSource.open(args.image) as src:
                table = partitions.read_table(src)
                for p in table.partitions:
                    if not p.length:
                        continue
                    g = partitions.detect_filesystem(src, p.offset, p.length)
                    print(f"  {p.entry:<10} {g.label:<28} {p.length:>16,} bytes"
                          + (f"  label {g.volume_label!r}"
                             if getattr(g, "volume_label", "") else ""))
        except Exception as exc:              # noqa: BLE001 - reported
            print(f"  (the image could not be read: {exc})")
            return 1
        print("NTFS, FAT and exFAT are read by `add-image` + `image` then "
              "`ntfs` / `fat` (ATK's Disk Image page: Hash image + read "
              "partitions, then Parse selected volume).")
        return 0
    for f in found:
        info = f["info"] or {}
        print(f"{f['name']:<20} {f['ident'].get('fs', '?'):<8} "
              f"{f['size']:>16,} bytes  mounts at {f['mount'] or '/'!r:<14} "
              f"via {f['how']}")
        if f["error"]:
            print(f"    refused: {f['error']}")
        if info:
            feats = info.get("features")
            print(f"    features: {feats}")
            print(f"    file-based encryption: "
                  f"{info.get('file_based_encryption')}")
            if info.get("checkpoint"):
                cp, oc = info["checkpoint"], info.get("other_checkpoint")
                print(f"    checkpoint v{cp['version']} {cp['flags']}; other "
                      f"pack: {oc['version'] if oc else 'none valid'}")
            if info.get("times"):
                print(f"    last mount {info['times']['last_mount']['utc']}, "
                      f"last write {info['times']['last_write']['utc']}, "
                      f"mounted at {info.get('last_mounted_at')!r}")
    return 0


def cmd_ios_profile(args) -> int:
    _log_to_stderr()
    from .ios import profile as _ios_profile
    case = _open(args)
    prof = _ios_profile.build_profile(case, args.evidence, root=args.root,
                                      progress=_progress)
    _print({k: v for k, v in prof.items() if k != "containers"}
           | {"containers": {k: sorted(v)[:40] for k, v in
                             prof["containers"].items()}})
    return 0


def cmd_ios_parse(args) -> int:
    _log_to_stderr()
    from .ios import artefacts as _ios
    case = _open(args)
    summary = _ios.parse_ios(case, args.evidence, progress=_progress)
    _print({k: summary[k] for k in ("run_id", "state", "rows",
                                    "by_provenance", "timings_s",
                                    "groups_failed")}
           | {"problems": summary["problems"][:50],
              "found_not_parsed": summary["found_not_parsed"],
              "locked": summary["locked"]})
    return 0 if summary["state"] == "completed" else 1


def cmd_ios_artefacts(args) -> int:
    from .ios import artefacts as _ios
    case = _open(args)
    rows, total = _ios.list_ios(case, args.evidence, artefact=args.kind,
                                search=args.search, limit=args.limit)
    for r in rows:
        print(f"{r['at_utc'] or '(no time)':28} {r['provenance']:11} "
              f"{r['artefact']:18} {(r['title'] or '')[:34]:34} "
              f"{(r['value'] or '')[:70]}".rstrip())
    print(f"\n{len(rows)} shown of {total}")
    return 0


def cmd_decompress_info(args) -> int:
    _log_to_stderr()
    from .decomp.inspect import describe_file
    out = describe_file(args.file, cap=args.cap_mb << 20)
    _print(out)
    return 0 if "error" not in out else 1


def cmd_add_image_fs(args) -> int:
    _log_to_stderr()
    from . import imagefs
    case = _open(args)
    summary = imagefs.add_image_fs(case, args.evidence, names=args.fs,
                                   mount=args.mount, progress=_progress)
    _print(summary)
    return 0 if summary["state"] == "completed" else 1


def cmd_volume(args) -> int:
    _print(blocker.volume_state(args.path).as_dict())
    return 0


def cmd_usb_policy(args) -> int:
    if args.action == "status":
        _print(blocker.usb_policy_state().as_dict())
        return 0
    change = blocker.apply_usb_policy(args.action == "on")
    _print(change.as_dict())
    return 0 if change.applied else 1


def cmd_probe_write(args) -> int:
    result = blocker.verify_write_refused(
        args.folder, confirm_not_evidence=args.i_confirm_this_is_not_evidence)
    _print(result.as_dict())
    return 0 if result.refused else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m forensics_workshop",
                                description=f"Digital Forensics Workshop "
                                            f"engine {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def with_case(name, fn, helptext, evidence=False):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("case")
        if evidence:
            sp.add_argument("evidence")
        sp.add_argument("--examiner", required=True)
        sp.set_defaults(fn=fn)
        return sp

    sub.add_parser("capabilities",
                   help="what is built, planned, deferred and excluded"
                   ).set_defaults(fn=cmd_capabilities)

    case = sub.add_parser("case", help="create or show a case")
    case_sub = case.add_subparsers(dest="case_command", required=True)
    new = case_sub.add_parser("new")
    new.add_argument("case")
    new.add_argument("--id", required=True)
    new.add_argument("--examiner", required=True)
    new.add_argument("--description", default="")
    new.set_defaults(fn=cmd_case_new)
    show = case_sub.add_parser("show")
    show.add_argument("case")
    show.add_argument("--examiner", required=True)
    show.set_defaults(fn=cmd_case_show)

    add = with_case("add", cmd_add, "register a folder as evidence")
    add.add_argument("folder")
    add.add_argument("--label", default="")
    with_case("ingest", cmd_ingest, "hash and index a folder", evidence=True)
    with_case("verify", cmd_verify, "re-hash and compare", evidence=True)
    files = with_case("files", cmd_files, "list the manifest", evidence=True)
    files.add_argument("--filter", default="all",
                       choices=sorted(_manifest.FILTERS))
    files.add_argument("--search", default="")
    files.add_argument("--limit", type=int, default=200)
    dupes = with_case("dupes", cmd_dupes, "files that exist more than once")
    dupes.add_argument("--evidence", default="")
    ext = with_case("extract", cmd_extract, "copy one file into the case",
                    evidence=True)
    ext.add_argument("relpath")
    ext.add_argument("--reason", required=True)
    br = with_case("browser", cmd_browser, "parse browser databases",
                   evidence=True)
    br.add_argument("--all-sqlite", action="store_true")
    with_case("mobile", cmd_mobile,
              "read an iOS backup: device, encryption, file map, artefacts",
              evidence=True)
    ma = with_case("mobile-artefacts", cmd_mobile_artefacts,
                   "list parsed mobile artefacts", evidence=True)
    ma.add_argument("--kind", default="", choices=["", *_mobile.ARTEFACT_KINDS])
    ma.add_argument("--search", default="")
    ma.add_argument("--limit", type=int, default=200)
    art = with_case("artefacts", cmd_artefacts, "list parsed artefacts",
                    evidence=True)
    art.add_argument("--kind", default="", choices=["", *_browser.ARTEFACT_KINDS])
    art.add_argument("--search", default="")
    art.add_argument("--limit", type=int, default=200)
    cus = with_case("custody", cmd_custody, "show and verify the custody log")
    cus.add_argument("--tail", type=int, default=40)

    ai = with_case("add-image", cmd_add_image,
                   "register a RAW/DD image (first segment of a split set)")
    ai.add_argument("image")
    ai.add_argument("--label", default="")
    with_case("image", cmd_image, "hash an image and read its partitions",
              evidence=True)
    with_case("volumes", cmd_volumes, "list an image's volumes and gaps",
              evidence=True)
    nt = with_case("ntfs", cmd_ntfs, "parse an NTFS volume's MFT and journal",
                   evidence=True)
    nt.add_argument("--volume", type=int, required=True)
    nt.add_argument("--no-journal", action="store_true")
    ft = with_case("fat", cmd_fat, "read every directory of a FAT/exFAT "
                   "volume, deleted entries included", evidence=True)
    ft.add_argument("--volume", type=int, required=True)
    wn = with_case("windows", cmd_windows, "read the registry, shortcuts, "
                   "Jump Lists, Prefetch, event logs and PST/OST mailboxes on a "
                   "parsed volume (--volume) or an ingested folder (no --volume)",
                   evidence=True)
    wn.add_argument("--volume", type=int, default=None)
    wn.add_argument("--workers", type=int, default=-1,
                    help="parsing processes (default: every core but two; 0 = "
                         "one core)")
    wn.add_argument("--kinds", default="",
                    help=f"comma-separated, from {', '.join(_win.KINDS)}")
    en = with_case("entries", cmd_entries, "list parsed entries (NTFS MFT "
                   "records, or FAT/exFAT directory entries)", evidence=True)
    en.add_argument("--volume", type=int, required=True)
    en.add_argument("--filter", default="all",
                    choices=sorted(set(_disk.ENTRY_FILTERS) | set(_fat.ENTRY_FILTERS)))
    en.add_argument("--search", default="")
    en.add_argument("--limit", type=int, default=200)
    ed = with_case("entry", cmd_entry, "everything one MFT record (or, on "
                   "FAT, one directory entry — its id from entries) says",
                   evidence=True)
    ed.add_argument("--volume", type=int, required=True)
    ed.add_argument("--record", type=int, required=True)
    pv = with_case("preview", cmd_preview,
                   "an entry's first bytes, identified — nothing written",
                   evidence=True)
    pv.add_argument("--volume", type=int, required=True)
    pv.add_argument("--record", type=int, required=True)
    pv.add_argument("--stream", default="")
    pv.add_argument("--bytes", type=int, default=_disk.PREVIEW_BYTES)
    rc = with_case("recover", cmd_recover,
                   "copy an entry's stream into the case", evidence=True)
    rc.add_argument("--volume", type=int, required=True)
    rc.add_argument("--record", type=int, required=True)
    rc.add_argument("--stream", default="")
    rc.add_argument("--reason", required=True)
    us = with_case("usn", cmd_usn, "list the change journal", evidence=True)
    us.add_argument("--volume", type=int, required=True)
    us.add_argument("--search", default="")
    us.add_argument("--reason", default="")
    us.add_argument("--limit", type=int, default=200)
    cv = with_case("carve", cmd_carve, "carve for files by signature",
                   evidence=True)
    cv.add_argument("--volume", type=int, default=None)
    cv.add_argument("--unallocated", action="store_true")
    cv.add_argument("--types", default="",
                    help=f"comma-separated, from: {', '.join(_carve.TYPES)}")
    cv.add_argument("--every-byte", action="store_true")
    cd = with_case("candidates", cmd_candidates, "list carve candidates",
                   evidence=True)
    cd.add_argument("--type", default="")
    cd.add_argument("--status", default="",
                    choices=["", "complete", "truncated", "capped"])
    cd.add_argument("--run", default="")
    cd.add_argument("--limit", type=int, default=200)
    cp = with_case("carve-preview", cmd_carve_preview,
                   "a candidate's bytes — nothing written", evidence=True)
    cp.add_argument("candidate", type=int)
    cp.add_argument("--bytes", type=int, default=_disk.PREVIEW_BYTES)
    cr = with_case("carve-recover", cmd_carve_recover,
                   "copy a candidate into the case", evidence=True)
    cr.add_argument("candidate", type=int)
    cr.add_argument("--reason", required=True)
    sl = with_case("slack", cmd_slack, "scrape file slack on an NTFS volume",
                   evidence=True)
    sl.add_argument("--volume", type=int, required=True)
    dx = with_case("domex", cmd_domex,
                   "mine documents, images (EXIF/GPS) and email on a volume",
                   evidence=True)
    dx.add_argument("--volume", type=int, required=True)
    dx.add_argument("--categories", default=",".join(_domex.DEFAULT_CATEGORIES),
                    help=f"comma-separated, from: {', '.join(_domex.CATEGORIES)}")
    dx.add_argument("--path", default="", help="only files under this path")
    dx.add_argument("--limit", type=int, default=0, help="0 = no limit")
    dx.add_argument("--max-file-mb", type=int, default=512)
    dl = with_case("domex-list", cmd_domex_list, "list mined DOMEX artefacts",
                   evidence=True)
    dl.add_argument("--kind", default="", choices=["", *_domex.ARTEFACT_KINDS])
    dl.add_argument("--geo", action="store_true", help="only geotagged rows")
    dl.add_argument("--search", default="")
    dl.add_argument("--limit", type=int, default=200)

    au = with_case("auto", cmd_auto,
                   "run the whole deterministic pipeline on a disk image",
                   evidence=True)
    au.add_argument("--steps", default=",".join(_pipeline.DEFAULT_STEPS),
                    help=f"comma-separated, from: {', '.join(_pipeline.STEPS)}")
    au.add_argument("--carve", action="store_true",
                    help="also carve each volume's unallocated space (slow)")
    au.add_argument("--path", default="", help="scope DOMEX to files under this path")
    au.add_argument("--limit", type=int, default=0, help="cap DOMEX rows (0 = no cap)")
    au.add_argument("--force", action="store_true",
                    help="redo steps whose output is already in the index")
    ht = with_case("hunt", cmd_hunt,
                   "deterministic hunts over the parsed rows → the review queue",
                   evidence=True)
    ht.add_argument("--terms", default="", help="comma-separated keywords")
    ht.add_argument("--watchlist", default="",
                    help="comma-separated watchlist values")
    ht.add_argument("--selectors", default="",
                    help="selector kinds, blank for all: "
                         + ",".join(_hunts.SELECTOR_KINDS))
    ht.add_argument("--no-selectors", action="store_true")
    ht.add_argument("--hashset", default="",
                    help="path to a file of known-bad SHA-256 hashes")
    ht.add_argument("--no-high-value", action="store_true")
    fn = with_case("findings", cmd_findings,
                   "the review queue: proposals awaiting an examiner")
    fn.add_argument("--evidence", default="")
    fn.add_argument("--status", default="",
                    choices=["", "proposed", "confirmed", "rejected"])
    fn.add_argument("--kind", default="")
    fn.add_argument("--id", default="", help="show one finding in full")
    cf = with_case("confirm", cmd_confirm, "admit a finding (a custodial act)")
    cf.add_argument("finding")
    cf.add_argument("--note", default="")
    rj = with_case("reject", cmd_reject, "reject a finding (a custodial act)")
    rj.add_argument("finding")
    rj.add_argument("--note", default="")
    rw = sub.add_parser("rows", help="every parser's rows in one table "
                        "(documents, pictures, browsers, phones, Windows "
                        "artefacts, mail)")
    rw.add_argument("case")
    rw.add_argument("--examiner", required=True)
    rw.add_argument("--evidence", default="")
    rw.add_argument("--parser", default="")
    rw.add_argument("--kind", default="")
    rw.add_argument("--geo", action="store_true",
                    help="only rows that state a GPS position")
    rw.add_argument("--search", default="")
    rw.add_argument("--since", default="", help="UTC, e.g. 2026-07-01")
    rw.add_argument("--until", default="", help="UTC, e.g. 2026-07-31~")
    rw.add_argument("--limit", type=int, default=200)
    rw.add_argument("--parsers", action="store_true",
                    help="list the parsers and kinds that have rows")
    rw.set_defaults(fn=cmd_rows)
    ml = sub.add_parser("mail", help="e-mail counted by source (each "
                        "mailbox file), with the total at the bottom")
    ml.add_argument("case")
    ml.add_argument("--examiner", required=True)
    ml.add_argument("--evidence", default="")
    ml.set_defaults(fn=cmd_mail)
    rp = with_case("report", cmd_report, "write the case report (confirmed "
                   "findings only) and the IOC export into the case")
    rp.add_argument("--title", default="")
    rp.add_argument("--no-iocs", action="store_true")


    def voice_runtime(sp):
        sp.add_argument("--model-dir", required=True,
                        help="the spkrec-ecapa-voxceleb folder")
        sp.add_argument("--python", default="",
                        help="a Python with torch and SpeechBrain "
                             "(ATK: envs\\atk_audio\\Scripts\\python.exe)")
        sp.add_argument("--ffmpeg", default="", help="FFmpeg")
        sp.add_argument("--device", default="auto",
                        choices=["auto", "cuda", "cpu"])
        sp.add_argument("--scratch", default="",
                        help="the worker's temp and cache folder (default: "
                             "tmp beside the model folder)")
    ve = with_case("voice-enrol", cmd_voice_enrol,
                   "make a voice profile from known recordings, or add to one")
    ve.add_argument("files", nargs="+")
    ve.add_argument("--name", default="")
    ve.add_argument("--profile", default="", help="add to this profile")
    ve.add_argument("--evidence", default="")
    voice_runtime(ve)
    with_case("voice-profiles", cmd_voice_profiles, "the case's voice profiles")
    vc = with_case("voice-compare", cmd_voice_compare,
                   "score a recording against the case's voice profiles "
                   "(a LEAD, filed into the review queue)")
    vc.add_argument("input")
    vc.add_argument("--calibration", default="",
                    help="a calibration's name; without one, raw scores only")
    vc.add_argument("--prior", type=float, default=_voice.DEFAULT_PRIOR)
    vc.add_argument("--profile", action="append", default=[])
    vc.add_argument("--evidence", default="")
    voice_runtime(vc)
    vr = with_case("voice-runs", cmd_voice_runs, "the case's voice comparisons")
    vr.add_argument("--id", default="")
    vk = sub.add_parser("voice-calibrate",
                        help="fit a calibration on a reference set (one "
                             "subfolder per speaker) and keep it beside the "
                             "model")
    vk.add_argument("reference")
    vk.add_argument("--name", required=True)
    vk.add_argument("--out", required=True,
                    help="a folder outside every case for the working files")
    vk.add_argument("--conditions", default="")
    vk.add_argument("--max-clips", type=int,
                    default=_voice.MAX_CLIPS_PER_SPEAKER)
    voice_runtime(vk)
    vk.set_defaults(fn=cmd_voice_calibrate)
    vl = sub.add_parser("voice-calibrations",
                        help="the calibrations kept beside a voice model")
    vl.add_argument("--model-dir", required=True)
    vl.set_defaults(fn=cmd_voice_calibrations)

    def restore_runtime(sp):
        sp.add_argument("--ffmpeg", required=True)
        sp.add_argument("--python", default="",
                        help="a Python with torch and SpeechBrain")
        sp.add_argument("--scratch", required=True,
                        help="the worker's temp and cache folder, outside "
                             "every case")
    ra = with_case("restore-analyse", cmd_restore_analyse,
                   "measure a recording and rank what could restore it")
    ra.add_argument("input")
    ra.add_argument("--evidence", default="")
    ra.add_argument("--no-faint", action="store_true",
                    help="skip the faint-sound search (salience map, clips, "
                         "repeats)")
    restore_runtime(ra)
    rr = with_case("restore-run", cmd_restore_run,
                   "run the best option of an analysis, chosen ones, or all")
    rr.add_argument("run_id")
    rr.add_argument("--option", action="append", default=[])
    rr.add_argument("--all", action="store_true")
    rr.add_argument("--force", action="store_true")
    rr.add_argument("--models-root", required=True,
                    help="the folder holding the SpeechBrain model folders")
    rr.add_argument("--device", default="auto",
                    choices=["auto", "cuda", "cpu"])
    rr.add_argument("--deepfilter", default="",
                    help="DeepFilterNet's deep-filter.exe (option dfn)")
    rr.add_argument("--rnnoise-model", default="",
                    help="the RNNoise model file, sh.rnnn (option rnnoise)")
    restore_runtime(rr)
    rl = with_case("restore-list", cmd_restore_list,
                   "the case's restoration runs")
    rl.add_argument("--id", default="")
    rx = with_case("restore-export", cmd_restore_export,
                   "copy one restoration output into the case's exports")
    rx.add_argument("run_id")
    rx.add_argument("file")

    hk = with_case("hark", cmd_hark,
                   "HARK: find voices by their pitch track, measure this "
                   "file's CEP, audit its restorations (changes nothing)")
    hk.add_argument("run_id", help="a Restore Audio analysis (restore-list)")
    hk.add_argument("--budget", default="quick", choices=list(_hark.BUDGETS))
    hk.add_argument("--python", default="", help="a Python with torch")
    hk.add_argument("--scratch", required=True,
                    help="the worker's temp and cache folder, outside every "
                         "case")
    hk.add_argument("--ffmpeg", default="",
                    help="FFmpeg, to copy clean phrases in for calibration")
    hk.add_argument("--phrases", default="",
                    help="a folder of clean speech (LibriSpeech test-clean)")
    hk.add_argument("--resume", default="",
                    help="a HARK id: keep its finished stages")
    hk.add_argument("--device", default="auto",
                    choices=["auto", "cuda", "cpu"])
    hk.add_argument("--models-root", default="",
                    help="SpeechBrain's models folder, to score the "
                         "restorations that use them on the probe")
    hk.add_argument("--deepfilter", default="",
                    help="deep-filter.exe, to score DeepFilterNet")
    hk.add_argument("--rnnoise-model", default="",
                    help="RNNoise's model file, to score RNNoise")
    hk.add_argument("--gtcrn-weights", default="",
                    help="GTCRN's published weights, for the denoiser that "
                         "trains on this file (Move 3)")
    hk.add_argument("--clearervoice-weights", default="",
                    help="ClearerVoice's MossFormer2_SS_16K weights, for the "
                         "target speaker (Move 7)")
    hl = with_case("hark-list", cmd_hark_list,
                   "a restoration run's HARK runs")
    hl.add_argument("run_id")
    hl.add_argument("--id", default="")
    hx = with_case("hark-export", cmd_hark_export,
                   "copy a HARK run's map into the case's exports")
    hx.add_argument("run_id")
    hx.add_argument("hark_id")
    hs = with_case("hark-stack", cmd_hark_stack,
                   "HARK M5: one voice stacked across every recording HARK "
                   "has run on in the case (a lead, never audio)")
    hs.add_argument("--model-dir", default="",
                    help="the voice model folder (spkrec-ecapa-voxceleb)")
    hs.add_argument("--python", default="", help="a Python with torch")
    hs.add_argument("--ffmpeg", default="")
    hs.add_argument("--device", default="auto",
                    choices=["auto", "cuda", "cpu"])
    hs.add_argument("--list", action="store_true",
                    help="list the case's earlier stacks")

    cp = with_case("corpus", cmd_corpus, "what a model hunt would look at: "
                   "images, video, documents, text, email", evidence=True)
    cp.add_argument("--families", default="",
                    help=f"comma-separated, from: {', '.join(_corpus.HUNT_FAMILIES)}")
    cp.add_argument("--deleted", action="store_true",
                    help="include deleted NTFS entries")
    cp.add_argument("--path", default="", help="part of a path")
    cp.add_argument("--limit", type=int, default=0)
    sub.add_parser("drives", help="the drives this machine shows (read-only "
                   "queries)").set_defaults(fn=cmd_drives)
    aq = sub.add_parser("acquire", help="image a drive to E01 or RAW, "
                        "hashed in one read and verified")
    aq.add_argument("source", help=r"\\.\PhysicalDrive1, PhysicalDrive1, E: "
                    "(one volume), or /dev/sdb")
    aq.add_argument("dest", help="an EMPTY folder on another drive, outside "
                    "every case")
    aq.add_argument("--name", required=True, help="the image's base name")
    aq.add_argument("--examiner", required=True)
    aq.add_argument("--case", default="",
                    help="record custody in this case and register the image")
    aq.add_argument("--format", default="e01", choices=list(_acquire.FORMATS))
    aq.add_argument("--compression", default="fast",
                    choices=list(_acquire.COMPRESSIONS))
    aq.add_argument("--segment-mb", type=int,
                    default=_acquire.DEFAULT_SEGMENT >> 20,
                    help="segment size in MiB; 0 for one file")
    aq.add_argument("--case-number", default="")
    aq.add_argument("--evidence-number", default="")
    aq.add_argument("--description", default="")
    aq.add_argument("--notes", default="")
    aq.add_argument("--write-blocker", default="",
                    help="the hardware write blocker used, in your words")
    aq.add_argument("--no-verify", action="store_true")
    aq.add_argument("--retries", type=int, default=_acquire.DEFAULT_RETRIES)
    aq.add_argument("--plan-only", action="store_true",
                    help="check everything and say what would happen")
    aq.set_defaults(fn=cmd_acquire)

    arc = sub.add_parser("archive-info", help="list a phone extraction ZIP/"
                         "TAR without extracting it, and survey it for "
                         "Android artefacts (read-only; writes nothing)")
    arc.add_argument("archive")
    arc.add_argument("--members", action="store_true",
                     help="also print every member, one per line")
    arc.add_argument("--json", action="store_true")
    arc.add_argument("--no-android", action="store_true",
                     help="skip the Android survey")
    arc.set_defaults(fn=cmd_archive_info)
    asc = sub.add_parser("archive-schemas", help="tables, CREATE statements, "
                         "row counts and sample rows of the not-yet-parsed "
                         "databases in a phone ZIP (read-only; writes nothing)")
    asc.add_argument("archive")
    asc.add_argument("--match", action="append",
                     help="regex over member names below the Android root "
                          "(repeatable; default: the A0 unparsed list)")
    asc.add_argument("--rows", type=int, default=3,
                     help="sample rows per table (default 3)")
    asc.add_argument("--cap-mb", type=int, default=256,
                     help="largest member read into memory, MB")
    asc.add_argument("--root", default=None,
                     help="Android root prefix (default: found by markers)")
    asc.add_argument("--json", action="store_true")
    asc.set_defaults(fn=cmd_archive_schemas)
    ifs = sub.add_parser("image-fs", help="the ext4 / F2FS file systems in an "
                         "Android image (sparse, super.img, GPT dump or bare) "
                         "— read-only")
    ifs.add_argument("image")
    ifs.add_argument("--json", action="store_true")
    ifs.set_defaults(fn=cmd_image_fs)
    ip = with_case("ios-profile", cmd_ios_profile, "an iOS full file system: "
                   "root, iOS version, device, app containers, lock state",
                   evidence=True)
    ip.add_argument("--root", default=None, help="override the iOS root")
    with_case("ios-parse", cmd_ios_parse, "parse an iOS full file system "
              "(Messages incl. attributedBody, calls, contacts, Safari; lists "
              "every other store found)", evidence=True)
    ia = with_case("ios-artefacts", cmd_ios_artefacts, "list parsed iOS "
                   "rows", evidence=True)
    ia.add_argument("--kind", default="")
    ia.add_argument("--search", default="")
    ia.add_argument("--limit", type=int, default=200)
    dci = sub.add_parser("decompress-info", help="what is inside a zstd / "
                         "lz4 / lzop / gzip / bzip2 / xz file: format, sizes, "
                         "content hashes and type (in memory; writes nothing)")
    dci.add_argument("file")
    dci.add_argument("--cap-mb", type=int, default=1024)
    dci.set_defaults(fn=cmd_decompress_info)
    aif = with_case("add-image-fs", cmd_add_image_fs, "put an Android "
                    "image's ext4/F2FS files into the case (hashed manifest, "
                    "deleted names, journal/NAT history) so the Android "
                    "parsers run over it", evidence=True)
    aif.add_argument("--fs", action="append",
                     help="file system / partition name (repeatable; "
                          "default: every ext4/F2FS found)")
    aif.add_argument("--mount", default=None,
                     help="where its root sat on the phone (default from "
                          "the partition name, e.g. userdata -> data/)")
    aim = sub.add_parser("android-image", help="describe an Android physical "
                         "image: sparse map, super.img partitions, ext4/F2FS, "
                         "file-based encryption (read-only)")
    aim.add_argument("image")
    aim.set_defaults(fn=cmd_android_image)
    aa = with_case("add-archive", cmd_add_archive, "register a phone "
                   "extraction ZIP/TAR as evidence (never extracted)")
    aa.add_argument("archive")
    aa.add_argument("--label", default="")
    arh = with_case("archive", cmd_archive, "hash an archive and index its "
                    "members", evidence=True)
    arh.add_argument("--password-env", default="", help="name of an "
                     "environment variable holding an encrypted ADB "
                     "backup's password")
    am = with_case("archive-members", cmd_archive_members,
                   "list an archive's members as the container stored them",
                   evidence=True)
    am.add_argument("--problems", action="store_true",
                    help="only members with a problem or a bad CRC")
    am.add_argument("--search", default="")
    am.add_argument("--limit", type=int, default=200)
    an = with_case("android", cmd_android, "profile an Android extraction "
                   "(folder or archive): root, level, AFU/BFU, users, device",
                   evidence=True)
    an.add_argument("--root", default=None,
                    help="override the Android root prefix inside the evidence")
    ap_ = with_case("android-parse", cmd_android_parse, "parse an Android "
                    "extraction's artefacts", evidence=True)
    ap_.add_argument("--groups", default=",".join(_android.DEFAULT_GROUPS))
    ap_.add_argument("--password-env", default="")
    aar = with_case("android-artefacts", cmd_android_artefacts,
                    "list parsed Android rows", evidence=True)
    aar.add_argument("--kind", default="",
                     choices=["", *_android.ARTEFACT_KINDS])
    aar.add_argument("--user", default="")
    aar.add_argument("--search", default="")
    aar.add_argument("--provenance", default="")
    aar.add_argument("--limit", type=int, default=200)
    aar.add_argument("--day", default="", help="YYYY-MM-DD (UTC)")
    aar.add_argument("--days", action="store_true",
                     help="also list the days that have rows")
    rs = with_case("recover-sqlite", cmd_recover_sqlite, "recover deleted "
                   "SQLite records (freeblocks, freelist, WAL history, "
                   "journal) from a folder's or archive's databases",
                   evidence=True)
    rs.add_argument("--path", default="", help="only databases whose path "
                    "contains this")
    with_case("android-unparsed", cmd_android_unparsed, "what was found but "
              "not parsed, and what is locked", evidence=True)

    vol = sub.add_parser("volume", help="is this volume read-only?")
    vol.add_argument("path")
    vol.set_defaults(fn=cmd_volume)
    usb = sub.add_parser("usb-policy", help="the USB WriteProtect policy")
    usb.add_argument("action", choices=["status", "on", "off"])
    usb.set_defaults(fn=cmd_usb_policy)
    probe = sub.add_parser("probe-write",
                           help="ATTEMPT a write to a TEST device")
    probe.add_argument("folder")
    probe.add_argument("--i-confirm-this-is-not-evidence", action="store_true")
    probe.set_defaults(fn=cmd_probe_write)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ForensicsError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    finally:
        # release any container held open for member reads
        _arcase.close_readers()
