# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Face-grouping exports — the engine's write path for ATK's Faces tab.

ATK's Digital Forensics pages write nothing themselves (their ratchet test
says so); every byte that lands in a case is written here, through
`blocker.assert_case_path`, into a NEW folder, never over a file.

    <case>/reports/faces-<UTC stamp>Z/
        result.json      the run as reviewed: clusters, decisions, skipped
        faces.csv        one row per face crop, with its crop's SHA-256
        index.html       contact sheets, the caveat, the provenance line
        crops/*.png      the aligned face crops the clusters were made from
        MANIFEST.sha256  every file above, hashed (sha256sum format)

and one custody record, `faces.exported`, carrying the manifest's own hash.

WHAT IS NOT EXPORTED, ON PURPOSE. The embeddings. A face embedding is a
biometric template — the thing a gallery is built from — and ATK's face
grouping has no gallery, no enrolment and no 1:N search. A saved result can
be reviewed, split, merged and re-exported; it cannot be searched against.

THE CAVEAT TRAVELS WITH EVERY FILE. `caveat` is ATK's `faces.CAVEAT`
(passed in: this engine never imports ATK); it is written into the HTML,
as the first lines of the CSV and as a field of result.json.
"""

from __future__ import annotations

import csv
import html
import io
import json
import os
import re
from pathlib import Path

from . import __version__
from . import blocker, hashing
from .timeutil import utc_now

REPORTS_DIR = "reports"
RESULT_FILE = "result.json"
MANIFEST_FILE = "MANIFEST.sha256"
SCHEMA = 1

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _write_new(case_root, target, data: bytes) -> dict:
    """THE ONE WRITE: a new file inside the case, never an existing one."""
    path = blocker.assert_case_path(case_root, target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    return hashing.hash_bytes(data).as_dict()


def _safe_name(text: str) -> str:
    """A crop's file name: letters, digits, dot, dash, underscore only."""
    return (_SAFE.sub("_", str(text or "")).strip("._") or "crop")[:96]


def _csv_cell(value):
    """A spreadsheet must not run a cell as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def _html(run: dict, caveat: str, provenance: str, title: str) -> str:
    e = html.escape
    clusters = run.get("clusters") or []
    groups = [c for c in clusters if len(c.get("faces") or []) > 1]
    alone = [c for c in clusters if len(c.get("faces") or []) == 1]
    colour = {"tight": "#54c98a", "loose": "#e6b34a", "single": "#94a3b8"}

    def block(c) -> str:
        faces = c.get("faces") or []
        imgs = "".join(
            f'<figure><img src="{e(f.get("crop", ""))}" alt="crop">'
            f'<figcaption>{e(Path(f.get("path", "")).name)}</figcaption></figure>'
            for f in faces if f.get("crop"))
        conf = c.get("confidence", "")
        return (f'<section style="border-left:6px solid {colour.get(conf, "#64748b")}">'
                f'<h3>{e(c.get("label", ""))} — {len(faces)} crop(s) in '
                f'{len({f.get("path") for f in faces})} image(s) — {e(conf)}</h3>'
                f'<div class="sheet">{imgs}</div></section>')

    body = "".join(block(c) for c in groups)
    single = "".join(block(c) for c in alone)
    skipped = run.get("skipped") or []
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>{e(title or 'Face groups')}</title><style>"
        "body{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}"
        ".caveat{border:2px solid #e6b34a;color:#fde68a;padding:12px;border-radius:6px}"
        "section{margin:16px 0;padding-left:12px}.sheet{display:flex;flex-wrap:wrap;gap:8px}"
        "figure{margin:0;width:120px;font-size:11px;color:#94a3b8;word-break:break-all}"
        "img{width:112px;height:112px;border-radius:4px}details{margin-top:16px}"
        ".prov{color:#94a3b8;font-size:12px}</style></head><body>"
        f"<h1>{e(title or 'Face groups')}</h1>"
        f"<p class='caveat'>{e(caveat)}</p>"
        f"<p class='prov'>{e(provenance)}</p>"
        f"<p>{len(groups)} group(s) · {len(alone)} appearing once · "
        f"{len(skipped)} face(s) skipped (too small or too uncertain) · "
        f"distance {e(str(run.get('distance', '')))}</p>"
        f"{body}<details><summary>Appearing once ({len(alone)})</summary>{single}</details>"
        f"<p class='caveat'>{e(caveat)}</p></body></html>")


def export_set(case, run: dict, crops: dict, *, caveat: str, provenance: str,
               title: str = "") -> dict:
    """Write one face-grouping set into `<case>/reports/faces-<stamp>Z/`.

    `run` is ATK's reviewed result WITHOUT embeddings (a `vector` key
    anywhere is refused, so a template cannot leave by accident); `crops`
    maps each face's `crop` name (``crops/<name>.png``) to its PNG bytes.
    Returns the folder, every file's hash and the manifest's hash.
    """
    if not caveat or not caveat.strip():
        raise ValueError("A face-grouping export always carries its caveat.")
    for c in run.get("clusters") or []:
        for f in c.get("faces") or []:
            if "vector" in f:
                raise ValueError("Embeddings are never exported (no gallery, "
                                 "no enrolment).")
    stamp = utc_now()[:19].replace("-", "").replace(":", "")
    folder = case.root / REPORTS_DIR / f"faces-{stamp}Z"
    blocker.assert_case_path(case.root, folder)
    if folder.exists():
        raise FileExistsError(f"{folder} already exists — exports never overwrite.")
    written: dict = {}

    for name, data in sorted((crops or {}).items()):
        rel = "crops/" + _safe_name(Path(str(name)).name)
        written[rel] = _write_new(case.root, folder / rel, bytes(data))

    doc = {"schema": SCHEMA, "caveat": caveat, "provenance": provenance,
           "exported_at": utc_now(), "engine": f"forensics_workshop {__version__}",
           "case_id": case.info.case_id, "examiner": case.actor().name,
           **{k: v for k, v in run.items() if k not in ("caveat", "provenance")}}
    written[RESULT_FILE] = _write_new(
        case.root, folder / RESULT_FILE,
        (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([_csv_cell("# " + caveat)])
    w.writerow([_csv_cell("# " + provenance)])
    w.writerow(["cluster", "confidence", "image", "face_index", "box_x", "box_y",
                "box_w", "box_h", "detector_score", "crop", "crop_sha256"])
    for c in run.get("clusters") or []:
        for f in c.get("faces") or []:
            box = list(f.get("box") or []) + ["", "", "", ""]
            crop = "crops/" + _safe_name(Path(str(f.get("crop", ""))).name) if f.get("crop") else ""
            w.writerow([_csv_cell(c.get("label", "")), c.get("confidence", ""),
                        _csv_cell(f.get("path", "")), f.get("index", ""),
                        *box[:4], f.get("score", ""), crop,
                        (written.get(crop) or {}).get("sha256", "")])
    written["faces.csv"] = _write_new(case.root, folder / "faces.csv",
                                      buf.getvalue().encode("utf-8-sig"))
    written["index.html"] = _write_new(
        case.root, folder / "index.html",
        _html(run, caveat, provenance, title).encode("utf-8"))

    manifest = "".join(f"{v['sha256']}  {k}\n" for k, v in sorted(written.items()))
    mhash = _write_new(case.root, folder / MANIFEST_FILE, manifest.encode("utf-8"))
    case.custody.record(
        "faces.exported", actor=case.actor(), target=os.fspath(folder),
        hashes={"sha256": mhash["sha256"]},
        detail={"files": len(written) + 1,
                "clusters": len(run.get("clusters") or []),
                "crops": len(crops or {}),
                "manifest": os.path.relpath(folder / MANIFEST_FILE, case.root),
                "embeddings_exported": False})
    return {"folder": os.fspath(folder), "files": written,
            "manifest_sha256": mhash["sha256"]}


def load_set(folder) -> dict:
    """Read a saved set back for review (read only) and check its manifest.

    Returns ``{"run": <result.json>, "folder", "crops": {name: bytes},
    "manifest_ok": bool, "mismatches": [names]}``. A file that does not
    match its manifest line is named, never silently used as good.
    """
    root = Path(folder)
    with open(root / RESULT_FILE, "rb") as fh:
        run = json.loads(fh.read().decode("utf-8"))
    expected = {}
    try:
        with open(root / MANIFEST_FILE, "rb") as fh:
            for line in fh.read().decode("utf-8").splitlines():
                digest, _, name = line.partition("  ")
                if name:
                    expected[name.strip()] = digest.strip()
    except OSError:
        expected = {}
    mismatches, crops = [], {}
    for name, digest in expected.items():
        try:
            with open(root / name, "rb") as fh:
                data = fh.read()
        except OSError:
            mismatches.append(name)
            continue
        if hashing.hash_bytes(data).sha256 != digest:
            mismatches.append(name)
        if name.startswith("crops/"):
            crops[name] = data
    return {"run": run, "folder": os.fspath(root), "crops": crops,
            "manifest_ok": bool(expected) and not mismatches,
            "mismatches": mismatches}


def capability_note() -> str:
    return ("Exports write into <case>/reports/faces-<stamp>Z/ with a SHA-256 "
            "manifest and a custody record; embeddings are never exported.")
