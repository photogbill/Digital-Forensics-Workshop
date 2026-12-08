# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""An iOS full file system: where its root is, what device, which apps.

* **Root.** Vendors wrap the tree differently (`filesystem1/`, `fs/`, a
  device-named folder, or nothing). Candidate prefixes are scored by markers
  (`private/var/mobile/Library/`, `System/Library/CoreServices/
  SystemVersion.plist`, the app container folders…); the best wins, the
  runner-up is kept, and the analyst can override. Both `private/var/` and
  a bare `var/` are recognised.
* **Device.** `SystemVersion.plist` (iOS version and build), Lockdown's
  `data_ark.plist` (device name, time zone where stored).
* **Apps.** iOS keeps each app's data in a random-UUID folder; the folder's
  `.com.apple.mobile_container_manager.metadata.plist` names the app
  (`MCMMetadataIdentifier`). Every Data, AppGroup and PluginKit container is
  mapped, so parsers ask for "com.apple.mobilesafari" and get its folder.
* **Lock state (a sign, not a verdict).** Credential-protected stores such
  as `sms.db` only come out of an unlocked (AFU) or fully decrypted
  extraction; their absence beside a populated tree suggests BFU / partial.

Saved to the case as JSON; every step logged.
"""

from __future__ import annotations

import logging
import plistlib
import re
import uuid
from collections import Counter, defaultdict

from ..case import make_case_dirs, write_json_atomic
from ..evtree import open_tree
from ..timeutil import utc_now

log = logging.getLogger(__name__)

PARSER_VERSION = "ios-profile-1 (2026-12-07)"
META = ".com.apple.mobile_container_manager.metadata.plist"
#: (marker relative to the root, with VAR standing for private/var or var)
MARKERS = (("VAR/mobile/Library/", 4),
           ("System/Library/CoreServices/SystemVersion.plist", 4),
           ("VAR/containers/Bundle/Application/", 3),
           ("VAR/mobile/Containers/Data/Application/", 3),
           ("VAR/root/Library/Lockdown/", 2),
           ("VAR/mobile/Library/SMS/", 2),
           ("VAR/Keychains/", 1),
           ("VAR/mobile/Media/DCIM/", 1))
CONTAINER_KINDS = (("Containers/Data/Application/", "data"),
                   ("Containers/Shared/AppGroup/", "group"),
                   ("Containers/Data/PluginKitPlugin/", "plugin"))
UUIDISH = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                     r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


def find_root(names) -> dict:
    """Score every prefix that could be the iOS root; best first."""
    scores: Counter = Counter()
    hits: dict = defaultdict(set)
    var_of: dict = {}
    for n in names:
        for marker, w in MARKERS:
            for var in ("private/var/", "var/"):
                m = marker.replace("VAR/", var)
                i = n.find(m)
                if i < 0 or (i and n[i - 1] != "/"):
                    continue
                if var == "var/" and n[max(0, i - 8):i] == "private/":
                    continue
                prefix = n[:i]
                if marker not in hits[prefix]:
                    hits[prefix].add(marker)
                    scores[prefix] += w
                if "VAR/" in marker:
                    var_of.setdefault(prefix, var)
                break
    ranked = [{"prefix": p, "score": s, "markers": sorted(hits[p]),
               "var": var_of.get(p, "private/var/")}
              for p, s in scores.most_common(5)]
    log.info("iOS root candidates: %s", [(r["prefix"], r["score"])
                                         for r in ranked])
    return {"best": ranked[0] if ranked else None, "candidates": ranked}


def _plist(tree, name, problems, cap=4 << 20):
    try:
        return plistlib.loads(tree.read(name, cap=cap))
    except Exception as exc:                      # noqa: BLE001 - recorded
        problems.append(f"{name}: {type(exc).__name__}: {exc}")
        return None


def _plain(v):
    if isinstance(v, bytes):
        return v.hex() if len(v) <= 64 else f"<{len(v)} bytes>"
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if hasattr(v, "isoformat"):
        return v.isoformat()
    return v


def containers(tree, root: str, var: str, problems: list) -> dict:
    """{kind: {bundle_or_group_id: [container path relative to root, …]}}"""
    out: dict = {k: {} for _p, k in CONTAINER_KINDS}
    base = f"{root}{var}mobile/"
    for n in tree.names():
        if not (n.startswith(base) and n.endswith("/" + META)):
            continue
        rest = n[len(base):]
        for p, kind in CONTAINER_KINDS:
            if rest.startswith(p):
                folder = rest[len(p):].split("/", 1)[0]
                if not UUIDISH.match(folder):
                    break
                meta = _plist(tree, n, problems, cap=1 << 20)
                ident = (meta or {}).get("MCMMetadataIdentifier") or \
                    f"(unnamed {folder})"
                out[kind].setdefault(ident, []).append(
                    f"{var}mobile/{p}{folder}/")
                break
    log.info("iOS containers: %s", {k: len(v) for k, v in out.items()})
    return out


def build_profile(case, evidence_id: str, *, root: str | None = None,
                  progress=None) -> dict:
    tree = open_tree(case, evidence_id)
    names = tree.names()
    problems: list = []
    found = find_root(names)
    if root is not None:
        chosen = {"prefix": root, "var": "private/var/" if any(
            n.startswith(root + "private/var/") for n in names) else "var/"}
    elif found["best"]:
        chosen = found["best"]
    else:
        raise_msg = ("no iOS file system found: no private/var/mobile, no "
                     "SystemVersion.plist, no app containers (an iTunes/"
                     "Finder backup is read by `mobile`, not here)")
        from ..errors import EvidenceError
        raise EvidenceError(raise_msg)
    pre, var = chosen["prefix"], chosen["var"]
    if progress:
        progress(f"iOS root {pre!r}")
    has = set(n[len(pre):] for n in names if n.startswith(pre))

    def exists(rel):
        return (pre + rel) in names_set
    names_set = set(names)
    sysver = _plist(tree, pre + "System/Library/CoreServices/"
                    "SystemVersion.plist", problems) \
        if exists("System/Library/CoreServices/SystemVersion.plist") else None
    ark = None
    for rel in (f"{var}root/Library/Lockdown/data_ark.plist",):
        if exists(rel):
            ark = _plist(tree, pre + rel, problems)
    device = {"product": (sysver or {}).get("ProductName"),
              "ios_version": (sysver or {}).get("ProductVersion"),
              "build": (sysver or {}).get("ProductBuildVersion"),
              "source": "SystemVersion.plist" if sysver else None}
    tz = ""
    for k, v in (ark or {}).items():
        lk = str(k).lower()
        if lk.endswith("devicename") and isinstance(v, str):
            device["device_name"] = v
        elif "timezone" in lk and isinstance(v, str) and "/" in v:
            tz = v
    conts = containers(tree, pre, var, problems)
    sms = exists(f"{var}mobile/Library/SMS/sms.db")
    populated = sum(1 for h in has if h.startswith(f"{var}mobile/"))
    lock = ("credential-protected stores present (sms.db) — unlocked/AFU or "
            "decrypted extraction" if sms else
            "sms.db absent although the tree is populated — BFU or partial "
            "extraction likely" if populated > 500 else
            "too little of private/var/mobile to say")
    level = ("full file system" if conts["data"] and populated
             else "partial / logical")
    vendor = []
    for n in names[:200000]:
        low = n.lower()
        if low.endswith((".ufd", ".ufdx")):
            vendor.append("Cellebrite UFED")
            break
    prof = {"parser": PARSER_VERSION, "made_at": utc_now(),
            "evidence_id": evidence_id, "tree_kind": tree.kind,
            "root": {"chosen": pre, "var": var, "override": root is not None,
                     **found},
            "device": device, "timezone": tz, "lock_state": lock,
            "extraction_level": level,
            "apps": {k: len(v) for k, v in conts.items()},
            "containers": conts, "vendor": vendor,
            "lockdown_keys": sorted(str(k) for k in (ark or {}))[:80],
            "problems": problems}
    dest = make_case_dirs(case.root, "extracted", evidence_id, "ios") / \
        "profile.json"
    digest = write_json_atomic(case.root, dest, _plain(prof))
    case.custody.record("ios.profile", actor=case.actor(), target=evidence_id,
                        hashes={"profile": digest},
                        detail={"root": pre, "device": device,
                                "apps": prof["apps"], "lock_state": lock,
                                "parser_version": PARSER_VERSION})
    log.info("%s iOS profile: %s %s, root %r, %s apps, %s", evidence_id,
             device.get("product"), device.get("ios_version"), pre,
             prof["apps"], lock)
    return prof


def load_profile(case, evidence_id: str) -> dict | None:
    import json
    p = case.path("extracted", evidence_id, "ios", "profile.json")
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def make_context(case, evidence_id: str):
    """An AndroidContext with parser 'ios' (the shared store), plus the iOS
    VAR prefix and the container map."""
    from ..android.store import AndroidContext
    prof = load_profile(case, evidence_id) or build_profile(case, evidence_id)
    ctx = AndroidContext(case, evidence_id, open_tree(case, evidence_id),
                         prof["root"]["chosen"], users=["mobile"],
                         timezone=prof.get("timezone") or "",
                         run_id=uuid.uuid4().hex[:12], parser="ios")
    ctx.var = prof["root"]["var"]
    ctx.containers = prof.get("containers") or {}
    ctx.ios_version = (prof.get("device") or {}).get("ios_version") or ""
    return ctx


def container_of(ctx, ident: str, kind: str = "data") -> list:
    """Container folders (relative to the root) of one app / group."""
    return list((ctx.containers.get(kind) or {}).get(ident, []))
