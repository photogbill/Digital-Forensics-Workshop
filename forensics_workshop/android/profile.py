# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The Android profile: what was handed over, and what the phone was.

DFW_android_ingestion.md A2. Runs over an ingested folder or archive and
says, before any artefact is parsed:

* **the Android root** inside the evidence — scored by marker files, with
  the runner-up recorded and an examiner override;
* **the extraction level** — full file system / shared storage only /
  app data only — and **AFU vs BFU** signs (credential-encrypted names);
* **the users and profiles** — owner, work profile, guest, Android 15
  Private Space, Samsung Secure Folder and Dual Messenger — named from
  `users/<N>.xml` (type and name, never assumed from the number);
* **the device**: maker, model, Android version and patch, build
  fingerprint, One UI version, device and Bluetooth names, time zone (with
  where it came from), encryption type, first/last file-system times, a
  factory-reset marker, root/tamper indicators;
* **what the extraction LACKS**, as plainly as what it has.

The profile is stored in the case (`extracted/<E>/android/profile.json`),
recorded in custody, and written as `device` and `user` rows.
"""

from __future__ import annotations

import logging
import time
import uuid

from .. import index as _index
from ..case import make_case_dirs, write_json_atomic
from ..evtree import open_tree
from ..timeutil import decode, utc_now
from . import catalogue, pbtypes, xmlprefs
from .abx import parse_xml
from .store import AndroidContext, row, safe, store_rows

log = logging.getLogger(__name__)

PARSER_VERSION = "android-profile-2 (2026-12-07, real-zip A0 fixes)"

ONE_UI_KEYS = ("ro.build.version.oneui", "ro.build.version.sem")


def make_context(case, evidence_id: str, *, root: str | None = None,
                 run_id: str = "") -> AndroidContext:
    """The shared context, using the stored profile when there is one."""
    tree = open_tree(case, evidence_id)
    saved = load_profile(case, evidence_id)
    if root is None:
        root = (saved or {}).get("root", {}).get("chosen")
    if root is None:
        root = catalogue.find_root(tree.names())["best"] or ""
    users = (saved or {}).get("user_ids") or ["0"]
    tz = ((saved or {}).get("device") or {}).get("timezone") or ""
    return AndroidContext(case, evidence_id, tree, root, users, tz,
                          run_id or uuid.uuid4().hex[:12])


def load_profile(case, evidence_id: str) -> dict | None:
    import json
    p = case.path("extracted", evidence_id, "android", "profile.json")
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _read_xml(ctx, rel, problems):
    if not ctx.exists(rel):
        return None, None
    try:
        root, form = parse_xml(ctx.read(rel, cap=32 << 20))
        return root, form
    except Exception as exc:                  # noqa: BLE001 - recorded
        problems.append(f"{rel}: unreadable ({exc})")
        return None, None


def _props(ctx, problems) -> dict:
    out, sources = {}, {}
    for rel in ("system/build.prop", "system/system/build.prop",
                "vendor/build.prop", "product/build.prop",
                "system_ext/build.prop", "system/system_ext/build.prop",
                "odm/build.prop", "odm/etc/build.prop",
                "vendor/odm/etc/build.prop", "default.prop"):
        if not ctx.exists(rel):
            continue
        try:
            text = ctx.read(rel, cap=4 << 20).decode("utf-8", "replace")
        except Exception as exc:              # noqa: BLE001
            problems.append(f"{rel}: {exc}")
            continue
        for line in text.splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip()
                if k not in out:            # first file wins; record where
                    out[k] = v
                    sources[k] = rel
    return out, sources


def _first(props, *keys):
    for k in keys:
        if props.get(k):
            return props[k], k
    return "", ""


def _user_kind(uid: str, utype: str, name: str, flags: int) -> str:
    t, n = (utype or "").lower(), (name or "").lower()
    if "private" in t:
        return "Private Space (Android 15)"
    if "secure folder" in n or "knox" in t or uid == "150":
        return ("Samsung Secure Folder" if "secure" in n or "knox" in t
                else "profile 150 (Samsung uses it for Secure Folder — "
                     "check the name)")
    if "dual" in n or uid == "95":
        return ("Samsung Dual Messenger" if "dual" in n else
                "profile 95 (Samsung uses it for Dual Messenger — check)")
    if "managed" in t or flags & 0x20:
        return "work profile (managed)"
    if "guest" in t or flags & 0x4:
        return "guest"
    if "clone" in t:
        return "clone profile (app cloning)"
    if "system" in t or uid == "0":
        return "owner / system user"
    if "full" in t:
        return "secondary user"
    return utype or "user"


def _users(ctx, problems, not_users=None) -> list:
    where: dict = {}
    for d in ("data/user/", "data/user_de/", "data/system_ce/",
              "data/system_de/", "data/misc_ce/", "data/media/",
              "data/system/users/"):
        for n in ctx.under(d):
            seg = ctx.rel(n)[len(d):].split("/", 1)[0]
            seg = seg[:-4] if seg.endswith(".xml") else seg
            if seg.isdigit():
                where.setdefault(seg, set()).add(d)
    listed, _ = _read_xml(ctx, "data/system/users/userlist.xml", problems)
    listed_ids = set()
    if listed is not None:
        for u in listed.iter("user"):
            if (u.get("id") or "").isdigit():
                listed_ids.add(u.get("id"))
    seen = set(listed_ids)
    for uid, dirs in where.items():
        # real Samsung zip (A0): data/system/users/1000/ holds only SDP keys —
        # a number seen ONLY as that folder, with no <N>.xml and not in
        # userlist.xml, is not an Android user. Reported, never dropped.
        if dirs == {"data/system/users/"} and uid not in listed_ids and \
                not ctx.exists(f"data/system/users/{uid}.xml"):
            why = ("Samsung SDP key folder, not an Android user"
                   if ctx.exists(f"data/system/users/{uid}/SdpUser{uid}.xml")
                   else "folder under data/system/users with no "
                        f"{uid}.xml and not in userlist.xml")
            log.info("user id %s skipped as a user: %s", uid, why)
            if not_users is not None:
                not_users.append({"id": uid, "why": why,
                                  "path": f"data/system/users/{uid}/"})
            continue
        seen.add(uid)
    out = []
    for uid in sorted(seen, key=int):
        info = {"id": uid, "name": "", "type": "", "flags": None,
                "created_ms": None, "last_logged_in_ms": None,
                "created_utc": None, "last_logged_in_utc": None,
                "source": ""}
        root, form = _read_xml(ctx, f"data/system/users/{uid}.xml", problems)
        if root is not None:
            info["source"] = f"data/system/users/{uid}.xml ({form})"
            info["type"] = root.get("type", "")
            try:
                info["flags"] = int(root.get("flags", "0"))
            except ValueError:
                info["flags"] = None
            name = root.find("name")
            info["name"] = (name.text or "") if name is not None else ""
            for k_in, k_ms, k_utc in (("created", "created_ms", "created_utc"),
                                      ("lastLoggedIn", "last_logged_in_ms",
                                       "last_logged_in_utc")):
                try:
                    v = int(root.get(k_in, "0"))
                except ValueError:
                    v = 0
                info[k_ms] = v or None
                info[k_utc] = decode(v, "unix_ms")
        dirs = sorted({d.rstrip("/") for d in (
            "data/user/", "data/user_de/", "data/system_ce/",
            "data/system_de/", "data/misc_ce/", "data/media/")
            if ctx.under(f"{d}{uid}/")})
        info["storage_present"] = dirs
        info["kind"] = _user_kind(uid, info["type"], info["name"],
                                  info["flags"] or 0)
        out.append(info)
    return out


def _mount_views(ctx) -> list:
    """Folders that are a second VIEW of storage already in the extraction,
    not separate evidence. Real Samsung zip (A0): `mnt/pass_through/<u>/
    emulated/<n>/` repeats `data/media/<n>/` file for file. Said on the page so
    a duplicate photo is not read as two acquisitions; parsers read data/media."""
    out = []
    n = len(ctx.under("mnt/pass_through/"))
    if n:
        out.append({"path": "mnt/pass_through/", "members": n,
                    "view_of": "data/media/",
                    "note": "FUSE pass-through mount view of shared storage; "
                            "files repeat data/media — parsers use data/media"})
        log.info("mount view: mnt/pass_through/ (%d members) repeats data/media",
                 n)
    return out


def _level(ctx) -> tuple[str, list]:
    has = {k: bool(ctx.under(p)) for k, p in (
        ("app_sandboxes", "data/data/"), ("system", "data/system/"),
        ("shared_storage", "data/media/"), ("sdcard", "sdcard/"),
        ("misc", "data/misc/"), ("system_partition", "system/"))}
    lacks = [k for k, v in has.items() if not v]
    if has["app_sandboxes"] and has["system"]:
        level = "full file system"
    elif has["shared_storage"] or has["sdcard"]:
        level = "logical / shared storage only"
    elif has["app_sandboxes"]:
        level = "app data only"
    else:
        level = "unrecognised"
    return level, lacks


def _fs_times(ctx) -> dict:
    with _index.session(ctx.case.root) as conn:
        r = conn.execute(
            "SELECT MIN(mtime_ns), MAX(mtime_ns), COUNT(mtime_ns) FROM files "
            "WHERE evidence_id = ? AND relpath LIKE ? AND mtime_ns > ?",
            (ctx.evidence_id, ctx.root + "%",
             946684800 * 10 ** 9)).fetchone()
        dos = conn.execute(
            "SELECT MIN(dos_time_local), MAX(dos_time_local) FROM "
            "archive_members WHERE evidence_id = ? AND relpath LIKE ? AND "
            "dos_time_local > '2000'", (ctx.evidence_id, ctx.root + "%")
        ).fetchone()
    out = {"note": "file-system times are the extraction tool's account of "
                   "the phone's files; they bracket activity, they do not "
                   "date it"}
    if r and r[2]:
        out.update(first_utc=decode(r[0], "unix_ns"),
                   last_utc=decode(r[1], "unix_ns"), with_precise_times=r[2])
    if dos and dos[0]:
        out.update(first_dos_local=dos[0], last_dos_local=dos[1],
                   dos_note="ZIP DOS times: zone-less local time of the "
                            "machine that made the ZIP, 2-second resolution")
    return out


def _root_signs(ctx) -> list:
    signs = []
    for p, what in (("data/adb/magisk/", "Magisk"), ("data/adb/ksu/",
                    "KernelSU"), ("data/adb/ap/", "APatch"),
                    ("data/adb/modules/", "root modules"),
                    ("data/misc/adb/adb_keys", "trusted ADB computer keys")):
        hits = ctx.under(p)
        if hits:
            signs.append({"sign": what, "path": p, "members": len(hits)})
    for n in ctx.tree.names():
        r = ctx.rel(n)
        if r in ("system/bin/su", "system/xbin/su", "sbin/su",
                 "system/app/Superuser.apk", "system/xbin/busybox"):
            signs.append({"sign": "su / superuser binary", "path": r})
    return signs


def build_profile(case, evidence_id: str, *, root: str | None = None,
                  progress=None) -> dict:
    t0 = time.monotonic()
    tree = open_tree(case, evidence_id)
    names = tree.names()
    found = catalogue.find_root(names)
    chosen = root if root is not None else (found["best"] or "")
    ctx = AndroidContext(case, evidence_id, tree, chosen,
                         run_id=uuid.uuid4().hex[:12])
    problems: list = []
    if progress:
        progress(f"Android root: {chosen!r}")
    rel_names = [ctx.rel(n) for n in names if n.startswith(chosen)]
    level, lacks = _level(ctx)
    lock = catalogue.lock_state(rel_names)
    not_users: list = []
    users = _users(ctx, problems, not_users)
    props, prop_src = _props(ctx, problems)

    tz, tz_src = "", ""
    if ctx.exists("data/property/persistent_properties"):
        try:
            pp = pbtypes.persistent_properties(
                ctx.read("data/property/persistent_properties", cap=4 << 20))
            if pp.get("persist.sys.timezone"):
                tz, tz_src = pp["persist.sys.timezone"], \
                    "data/property/persistent_properties"
        except Exception as exc:              # noqa: BLE001
            problems.append(f"persistent_properties: {exc}")
    if not tz and ctx.exists("data/property/persist.sys.timezone"):
        tz = ctx.read("data/property/persist.sys.timezone",
                      cap=4096).decode("utf-8", "replace").strip()
        tz_src = "data/property/persist.sys.timezone (pre-9 file)"
    if not tz and props.get("persist.sys.timezone"):
        tz, tz_src = props["persist.sys.timezone"], prop_src[
            "persist.sys.timezone"]

    settings = {}
    for kind in ("global", "secure", "system"):
        rel = f"data/system/users/0/settings_{kind}.xml"
        if ctx.exists(rel):
            try:
                rows, _ = xmlprefs.read_prefs(ctx.read(rel, cap=16 << 20))
                settings[kind] = xmlprefs.as_dict(rows)
            except Exception as exc:          # noqa: BLE001
                problems.append(f"{rel}: {exc}")
    sg, ss = settings.get("global", {}), settings.get("secure", {})

    crypto = props.get("ro.crypto.type", "")
    if not crypto:
        if ctx.under("data/misc/vold/user_keys/") or ctx.under("data/unencrypted/"):
            crypto = "file (FBE) — inferred from vold key folders"
        elif ctx.under("data/misc/vold/"):
            crypto = "unknown (vold present, no FBE key folders)"
    reset = {}
    for rel in ("data/misc/bootstat/factory_reset",
                "data/misc/bootstat/factory_reset_current_time"):
        if ctx.exists(rel):
            try:
                raw = ctx.read(rel, cap=64).decode("ascii", "replace").strip()
            except Exception:                 # noqa: BLE001
                raw = ""
            reset[rel] = {"content": raw,
                          "as_unix_s": decode(int(raw), "unix_s")
                          if raw.isdigit() else None}
    make, mk = _first(props, "ro.product.manufacturer",
                      "ro.product.system.manufacturer",
                      "ro.product.vendor.manufacturer")
    model, mdk = _first(props, "ro.product.model", "ro.product.vendor.model",
                        "ro.product.odm.model", "ro.product.product.model",
                        "ro.product.system.model")
    oneui, _ = _first(props, *ONE_UI_KEYS)
    device = {
        "manufacturer": make, "model": model,
        "device": props.get("ro.product.device", ""),
        "android_version": _first(props, "ro.build.version.release",
                                  "ro.system.build.version.release")[0],
        "sdk": props.get("ro.build.version.sdk", ""),
        "security_patch": props.get("ro.build.version.security_patch", ""),
        "fingerprint": _first(props, "ro.build.fingerprint",
                              "ro.system.build.fingerprint",
                              "ro.vendor.build.fingerprint")[0],
        "build_id": props.get("ro.build.display.id", ""),
        "build_date": props.get("ro.build.date", ""),
        "samsung_pda": props.get("ro.build.PDA", ""),
        "one_ui": _oneui(oneui),
        "csc": props.get("ro.csc.sales_code", ""),
        "serial": props.get("ro.serialno", ""),
        "device_name": sg.get("device_name", ""),
        "bluetooth_name": ss.get("bluetooth_name", ""),
        "android_id_legacy": ss.get("android_id", ""),
        "adb_enabled": sg.get("adb_enabled"),
        "development_settings": sg.get("development_settings_enabled"),
        "auto_time": sg.get("auto_time"),
        "auto_time_zone": sg.get("auto_time_zone"),
        "timezone": tz, "timezone_source": tz_src,
        "encryption": crypto,
        "property_sources": {"manufacturer": prop_src.get(mk, ""),
                             "model": prop_src.get(mdk, "")},
    }
    special = [u for u in users if any(w in u["kind"] for w in (
        "Private Space", "Secure Folder", "Dual Messenger", "work profile",
        "clone"))]
    profile = {
        "parser": PARSER_VERSION, "made_at": utc_now(),
        "evidence_id": evidence_id, "tree_kind": tree.kind,
        "root": {"chosen": chosen, "override": root is not None, **found},
        "extraction_level": level, "lacks": lacks, "lock_state": lock,
        "user_ids": [u["id"] for u in users] or ["0"], "users": users,
        "not_users": not_users,
        "mount_views": _mount_views(ctx),
        "headline_profiles": special, "device": device,
        "fs_times": None, "factory_reset": reset,
        "root_or_tamper": [], "problems": problems,
    }
    ctx.users = profile["user_ids"]
    ctx.timezone = tz
    profile["fs_times"] = _fs_times(ctx)
    profile["root_or_tamper"] = _root_signs(ctx)
    profile["missing_says"] = _missing(level, lacks, lock, tz)
    dest = make_case_dirs(case.root, "extracted", evidence_id,
                          "android") / "profile.json"
    digest = write_json_atomic(case.root, dest, profile)
    rows = [row("device", "device", title=f"{make} {model}".strip(),
                value=f"Android {device['android_version']} · patch "
                      f"{device['security_patch']}", provenance="file",
                **device)]
    for u in users:
        rows.append(row("user-profile", f"user:{u['id']}",
                        at_raw=u["created_ms"],
                        at_epoch="unix_ms" if u["created_ms"] else "",
                        title=f"user {u['id']}: {u['kind']}",
                        value=u["name"], provenance="file", user=u["id"],
                        **safe(u)))
    store_rows(ctx, chosen or "(root)", digest, rows, kind="profile")
    case.custody.record("android.profile", actor=case.actor(),
                        target=evidence_id, hashes={"profile": digest},
                        detail={"root": chosen, "level": level,
                                "users": profile["user_ids"],
                                "device": f"{make} {model}",
                                "timezone": tz, "problems": problems,
                                "parser_version": PARSER_VERSION,
                                "seconds": round(time.monotonic() - t0, 2)})
    log.info("%s: profile %s %s, level %s, users %s, tz %r, %.1fs",
             evidence_id, make, model, level, profile["user_ids"], tz,
             time.monotonic() - t0)
    return profile


def _oneui(raw: str) -> str:
    """`ro.build.version.oneui` = 50101 → One UI 5.1.1."""
    if raw.isdigit() and len(raw) >= 5:
        v = int(raw)
        return f"{v // 10000}.{v // 100 % 100}.{v % 100} (raw {raw})"
    return raw


def _missing(level, lacks, lock, tz) -> list:
    says = []
    if level != "full file system":
        says.append(f"This is a {level} extraction: app sandboxes and/or "
                    "system databases are not in it, so their artefacts "
                    "cannot be reported.")
    if "BFU" in lock.get("sign", ""):
        says.append("Credential-encrypted storage looks LOCKED (BFU): app "
                    "data under data/data is ciphertext with encrypted names. "
                    "It would need the device's own decryption — not done here.")
    if not tz:
        says.append("The device time zone was not found; local times are "
                    "not shown (UTC only).")
    for k in lacks:
        says.append(f"No {k.replace('_', ' ')} folder in this extraction.")
    return says
