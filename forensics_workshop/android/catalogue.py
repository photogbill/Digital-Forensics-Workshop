# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The Android artefact catalogue as data, and the A0 survey over a listing.

DFW_android_ingestion.md §5 lists where artefacts are *typically* found. Rule
12 of that plan: every path is a lead until a real image confirms it. This
module holds the leads (relative to the Android root, `{u}` = a user number)
and `survey()` checks them against an archive's member list — and, because
vendors and versions move files, also finds each lead's FILE NAME anywhere
in the archive, so a moved database is reported where it actually is.

The survey reads no member except `build.prop` files (small, text), through
the caller-supplied `read` function. It decides nothing about content: the
A2 profile does that properly.
"""

from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict

log = logging.getLogger(__name__)

#: Files whose presence marks a directory as an Android root, with a weight.
ROOT_MARKERS = (
    ("data/system/packages.xml", 5), ("data/system/packages.list", 3),
    ("data/system/users/userlist.xml", 3), ("data/data/", 4),
    ("data/user_de/0/", 3), ("data/media/0/", 2), ("sdcard/", 1),
    ("system/build.prop", 3), ("vendor/build.prop", 2), ("data/misc/", 2),
    ("data/system_ce/0/", 2), ("data/system_de/0/", 2),
)

#: (section, what, lead path relative to root). `{u}` = user number.
LEADS = (
    ("5.1", "build", "system/build.prop"),
    ("5.1", "build", "vendor/build.prop"),
    ("5.1", "build", "product/build.prop"),
    ("5.1", "build", "system/system/build.prop"),
    ("5.1", "packages", "data/system/packages.xml"),
    ("5.1", "packages", "data/system/packages.list"),
    ("5.1", "runtime permissions",
     "data/misc_de/{u}/apexdata/com.android.permission/runtime-permissions.xml"),
    ("5.1", "runtime permissions", "data/system/users/{u}/runtime-permissions.xml"),
    ("5.1", "app ops", "data/system/appops.xml"),
    ("5.1", "app ops", "data/system/appops_accesses.xml"),
    ("5.1", "accounts", "data/system_ce/{u}/accounts_ce.db"),
    ("5.1", "accounts", "data/system_de/{u}/accounts_de.db"),
    ("5.1", "accounts (old)", "data/system/users/{u}/accounts.db"),
    ("5.1", "users", "data/system/users/userlist.xml"),
    ("5.1", "users", "data/system/users/{u}.xml"),
    ("5.1", "settings", "data/system/users/{u}/settings_global.xml"),
    ("5.1", "settings", "data/system/users/{u}/settings_secure.xml"),
    ("5.1", "settings", "data/system/users/{u}/settings_system.xml"),
    ("5.1", "settings (db)",
     "data/data/com.android.providers.settings/databases/settings.db"),
    ("5.1", "telephony / SIM",
     "data/user_de/{u}/com.android.providers.telephony/databases/telephony.db"),
    ("5.1", "telephony / SIM (old)",
     "data/data/com.android.providers.telephony/databases/telephony.db"),
    ("5.1", "wifi", "data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"),
    ("5.1", "wifi", "data/misc/wifi/WifiConfigStore.xml"),
    ("5.1", "wifi", "data/misc/wifi/wpa_supplicant.conf"),
    ("5.1", "wifi", "data/vendor/wifi/wpa/wpa_supplicant.conf"),  # real zip (A0)
    ("5.1", "wifi hotspot",
     "data/misc/apexdata/com.android.wifi/WifiConfigStoreSoftAp.xml"),
    ("5.1", "wifi hotspot", "data/misc/wifi/softap.conf"),
    ("5.1", "bluetooth", "data/misc/bluedroid/bt_config.conf"),
    ("5.1", "bluetooth", "data/misc/bluetooth/bt_config.conf"),
    ("5.1", "lock settings", "data/system/locksettings.db"),
    ("5.1", "device policy", "data/system/device_policies.xml"),
    ("5.1", "adb keys", "data/misc/adb/adb_keys"),
    ("5.1", "bootstat", "data/misc/bootstat/"),
    ("5.1", "dropbox", "data/system/dropbox/"),
    ("5.1", "tombstones", "data/tombstones/"),
    ("5.1", "samsung logs", "data/log/"),
    ("5.1", "magisk", "data/adb/magisk/"),
    ("5.2", "sms/mms",
     "data/user_de/{u}/com.android.providers.telephony/databases/mmssms.db"),
    ("5.2", "sms/mms (old)",
     "data/data/com.android.providers.telephony/databases/mmssms.db"),
    ("5.2", "mms parts", "data/user_de/{u}/com.android.providers.telephony/app_parts/"),
    ("5.2", "mms parts (old)", "data/data/com.android.providers.telephony/app_parts/"),
    ("5.2", "google messages",
     "data/data/com.google.android.apps.messaging/databases/bugle_db"),
    ("5.2", "samsung messages", "data/data/com.samsung.android.messaging/databases/"),
    ("5.2", "samsung messages (DE)",
     "data/user_de/{u}/com.samsung.android.messaging/databases/"),
    ("5.2", "call log", "data/data/com.android.providers.contacts/databases/calllog.db"),
    ("5.2", "call log (samsung)",
     "data/data/com.samsung.android.providers.contacts/databases/calllog.db"),
    ("5.2", "call log (samsung)",
     "data/user/{u}/com.samsung.android.providers.contacts/databases/calllog.db"),
    ("5.2", "call log (DE shadow)",
     "data/user_de/{u}/com.android.providers.contacts/databases/calllog_shadow.db"),
    ("5.2", "call log (DE shadow, samsung)",
     "data/user_de/{u}/com.samsung.android.providers.contacts/databases/"
     "calllog_shadow.db"),
    ("5.2", "contacts", "data/data/com.android.providers.contacts/databases/contacts2.db"),
    ("5.2", "contacts (samsung)",
     "data/data/com.samsung.android.providers.contacts/databases/contacts2.db"),
    ("5.2", "contacts (samsung)",
     "data/user/{u}/com.samsung.android.providers.contacts/databases/contacts2.db"),
    ("5.2", "samsung call log",
     "data/data/com.sec.android.provider.logsprovider/databases/logs.db"),
    ("5.2", "notification history", "data/system_ce/{u}/notification_history/"),
    ("5.2", "call recordings", "data/media/{u}/Recordings/"),
    ("5.3", "usage stats", "data/system_ce/{u}/usagestats/"),  # Android 10+
    ("5.3", "usage stats (pre-10)", "data/system/usagestats/{u}/"),
    ("5.3", "digital wellbeing",
     "data/data/com.google.android.apps.wellbeing/databases/app_usage"),
    ("5.3", "samsung wellbeing", "data/data/com.samsung.android.forest/"),
    ("5.3", "recent tasks", "data/system_ce/{u}/recent_tasks/"),
    ("5.3", "task snapshots", "data/system_ce/{u}/snapshots/"),
    ("5.3", "battery stats", "data/system/batterystats.bin"),
    ("5.3", "battery history", "data/system/battery-history/"),
    ("5.3", "gboard clipboard",
     "data/data/com.google.android.inputmethod.latin/databases/gboard_clipboard.db"),
    ("5.3", "samsung clipboard", "data/semclipboard/"),
    ("5.4", "media store",
     "data/data/com.android.providers.media.module/databases/external.db"),
    ("5.4", "media store (google)",
     "data/data/com.google.android.providers.media.module/databases/external.db"),
    ("5.4", "media store (google, per user)",
     "data/user/{u}/com.google.android.providers.media.module/databases/external.db"),
    ("5.4", "media store (old)",
     "data/data/com.android.providers.media/databases/external.db"),
    ("5.4", "DCIM", "data/media/{u}/DCIM/"),
    ("5.4", "downloads", "data/media/{u}/Download/"),
    ("5.4", "samsung gallery",
     "data/data/com.sec.android.gallery3d/databases/local.db"),
    ("5.4", "google photos", "data/data/com.google.android.apps.photos/databases/"),
    ("5.4", "google maps", "data/data/com.google.android.apps.maps/databases/"),
    ("5.4", "find my device", "data/data/com.google.android.apps.adm/"),
    ("5.4", "samsung find my mobile", "data/data/com.samsung.android.fmm/"),
    ("5.5", "chrome", "data/data/com.android.chrome/app_chrome/Default/History"),
    ("5.5", "samsung internet",
     "data/data/com.sec.android.app.sbrowser/app_sbrowser/Default/History"),
    ("5.5", "whatsapp", "data/data/com.whatsapp/databases/msgstore.db"),
    ("5.5", "whatsapp contacts", "data/data/com.whatsapp/databases/wa.db"),
    ("5.5", "telegram", "data/data/org.telegram.messenger/files/cache4.db"),
    ("5.5", "signal", "data/data/org.thoughtcrime.securesms/databases/"),
    ("5.5", "messenger", "data/data/com.facebook.orca/databases/"),
    ("5.5", "instagram", "data/data/com.instagram.android/databases/"),
    ("5.5", "snapchat", "data/data/com.snapchat.android/databases/"),
    ("5.5", "gmail", "data/data/com.google.android.gm/databases/"),
    ("5.5", "samsung notes", "data/data/com.samsung.android.app.notes/"),
    ("5.5", "google keep", "data/data/com.google.android.keep/databases/"),
    ("5.5", "discord", "data/data/com.discord/"),
)

#: build.prop keys worth printing in the A0 listing.
BUILD_KEYS = ("ro.product.manufacturer", "ro.product.brand", "ro.product.model",
              "ro.product.device", "ro.product.name",
              "ro.product.system.manufacturer", "ro.product.vendor.model",
              "ro.build.version.release", "ro.build.version.sdk",
              "ro.build.version.security_patch", "ro.build.fingerprint",
              "ro.build.display.id", "ro.build.PDA", "ro.build.date",
              "ro.build.characteristics", "ro.crypto.type",
              "ro.build.version.oneui", "ro.build.version.sem",
              "ro.csc.sales_code", "ro.product.locale", "persist.sys.timezone",
              "ro.product.system.model", "ro.product.system.device",
              "ro.product.odm.model", "ro.product.product.model",
              "ro.product.system_ext.model", "ro.boot.hardware")

_USER_DIRS = ("data/user/", "data/user_de/", "data/system_ce/",
              "data/system_de/", "data/misc_ce/", "data/misc_de/",
              "data/media/", "data/system/users/")
_B64ISH = re.compile(r"^[A-Za-z0-9+_,\-]{24,}$")


def find_root(names) -> dict:
    """Score every prefix that could be the Android root; best first."""
    scores: Counter = Counter()
    hits: dict = defaultdict(list)
    for n in names:
        for marker, w in ROOT_MARKERS:
            i = n.find(marker)
            # the marker must start a path component
            while i >= 0:
                if i == 0 or n[i - 1] == "/":
                    prefix = n[:i]
                    if marker not in hits[prefix]:
                        hits[prefix].append(marker)
                        scores[prefix] += w
                    break
                i = n.find(marker, i + 1)
    ranked = [{"prefix": p, "score": s, "markers": hits[p]}
              for p, s in scores.most_common(5)]
    log.info("root candidates: %s", [(r["prefix"], r["score"]) for r in ranked])
    return {"best": ranked[0]["prefix"] if ranked else None,
            "candidates": ranked}


def _users(rel_names) -> dict:
    found: dict = defaultdict(set)
    for n in rel_names:
        for d in _USER_DIRS:
            if n.startswith(d):
                rest = n[len(d):].split("/", 1)[0]
                rest = rest[:-4] if rest.endswith(".xml") else rest
                if rest.isdigit():
                    found[rest].add(d.rstrip("/"))
    return {u: sorted(v) for u, v in sorted(found.items(), key=lambda x: int(x[0]))}


def split_users(found: dict, relset) -> tuple:
    """Separate real Android users from numbered folders that are not users.

    Seen on the real Samsung zip (A0): `data/system/users/1000/` holds only
    Samsung SDP (Sensitive Data Protection) key files — no `1000.xml`, no
    storage anywhere else. A number that appears ONLY as a folder under
    `data/system/users/`, with no `<N>.xml` beside it, is reported as a
    non-user folder (never dropped silently)."""
    users, non_users = {}, {}
    for u, dirs in found.items():
        if dirs == ["data/system/users"] and \
                f"data/system/users/{u}.xml" not in relset:
            sdp = f"data/system/users/{u}/SdpUser{u}.xml" in relset
            non_users[u] = ("Samsung SDP key folder (SdpUser%s.xml), not an "
                            "Android user" % u) if sdp else \
                "folder under data/system/users with no %s.xml" % u
            log.info("user id %s is not a user: %s", u, non_users[u])
        else:
            users[u] = dirs
    return users, non_users


def lock_state(rel_names) -> dict:
    """AFU/BFU signs: CE-storage package folder names that look like base64
    are credential-encrypted names (BFU); readable package names mean AFU or
    no FBE. A sign, not a verdict — A2 decides with more evidence."""
    pkgs = set()
    for n in rel_names:
        if n.startswith("data/data/"):
            seg = n[len("data/data/"):].split("/", 1)[0]
            if seg:
                pkgs.add(seg)
    # an image read by A12's ext4/F2FS readers names ciphertext `~enc~…`
    b64 = [p for p in pkgs if (_B64ISH.match(p) and "." not in p)
           or p.startswith("~enc~")]
    dotted = [p for p in pkgs if "." in p]
    sign = ("no data/data" if not pkgs else
            "looks BFU (encrypted names)" if len(b64) > len(dotted) else
            "looks AFU / decrypted (readable package names)")
    return {"data_data_folders": len(pkgs), "dotted_package_names": len(dotted),
            "base64_like_names": len(b64), "sign": sign,
            "examples_encrypted": sorted(b64)[:5]}


def survey(names, read=None) -> dict:
    """What the A0 listing must say about an Android extraction.

    `names` are archive member names; `read(name) -> bytes` reads one small
    member (used for build.prop only) or is None to read nothing."""
    names = list(names)
    root = find_root(names)
    prefix = root["best"] or ""
    rel = [n[len(prefix):] for n in names if n.startswith(prefix)]
    relset = set(rel)
    users, non_users = split_users(_users(rel), relset)
    user_ids = list(users) or ["0"]
    by_base: dict = defaultdict(list)
    for n in rel:
        base = n.rstrip("/").rsplit("/", 1)[-1]
        by_base[base].append(n)
    leads = []
    for section, what, lead in LEADS:
        for u in (user_ids if "{u}" in lead else [None]):
            path = lead.replace("{u}", u) if u else lead
            if path.endswith("/"):
                present = any(n.startswith(path) for n in rel)
                count = sum(1 for n in rel if n.startswith(path)) if present else 0
                elsewhere = []
            else:
                present = path in relset
                count = 1 if present else 0
                base = path.rsplit("/", 1)[-1]
                elsewhere = [] if present else by_base.get(base, [])[:5]
            if present or elsewhere or u in (None, "0"):
                leads.append({"section": section, "what": what, "lead": path,
                              "user": u, "present": present,
                              "members_under": count,
                              "same_name_elsewhere": elsewhere})
    dbs = sorted(n for n in rel if n.endswith((".db", ".sqlite", ".sqlite3"))
                 or n.endswith("/bugle_db") or n.endswith("/app_usage")
                 or n.rsplit("/", 1)[-1] in ("History", "Cookies", "Web Data",
                                             "Login Data", "Top Sites"))
    top = Counter(n.split("/", 1)[0] for n in rel if n)
    second = Counter("/".join(n.split("/", 2)[:2]) for n in rel
                     if n.count("/") >= 1)
    pkgs = Counter(n.split("/", 3)[2] for n in rel
                   if n.startswith("data/data/") and n.count("/") >= 3)
    builds = {}
    if read is not None:
        for n in names:
            if n.endswith("build.prop"):
                try:
                    text = read(n).decode("utf-8", "replace")
                except Exception as exc:   # noqa: BLE001 - report, never stop
                    builds[n] = {"error": str(exc)}
                    log.warning("build.prop %s unreadable: %s", n, exc)
                    continue
                props = {}
                for line in text.splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        k, v = line.split("=", 1)
                        if k.strip() in BUILD_KEYS:
                            props[k.strip()] = v.strip()
                builds[n] = props
    log.info("survey: root %r, users %s, %d leads present, %d databases",
             prefix, list(users), sum(1 for x in leads if x["present"]),
             len(dbs))
    return {"root": root, "users": users, "non_users": non_users,
            "lock_state": lock_state(rel),
            "top_level": dict(top.most_common()),
            "second_level": dict(second.most_common(60)),
            "app_packages": dict(pkgs.most_common()),
            "leads": leads, "databases": dbs, "build_props": builds}


# -- delivery packages: a zip that wraps the real extraction --------------------

INNER_EXT = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.zst", ".tar.bz2",
             ".tar.xz", ".ab", ".7z", ".rar", ".ufdr", ".e01", ".dd", ".img",
             ".bin", ".raw")
VENDOR_MARKERS = {".ufd": "Cellebrite UFED", ".ufdx": "Cellebrite UFED",
                  ".clbe": "Cellebrite (CLBE case)", ".ufdr": "Cellebrite reader"}
WRAP_MIN = 100 << 20


def package_notes(members, read=None) -> dict:
    """Is this archive a DELIVERY PACKAGE around the real extraction? Seen on
    every image downloaded 2026-12-07: a vendor zip (often password-
    protected) holding EXTRACTION_FFS.zip, or a zip holding <serial>_files_
    full.zip + a keystore dump + a .sha256. `members` are archive Members;
    `read(name)` reads one small member (for a .sha256) or None."""
    files = [m for m in members if not m.is_dir]
    inner, vendor, hashes = [], set(), {}
    for m in files:
        low = m.name.lower()
        for ext, who in VENDOR_MARKERS.items():
            if low.endswith(ext):
                vendor.add(who)
        if low.endswith(INNER_EXT) and m.size >= WRAP_MIN:
            inner.append({"name": m.name, "size": m.size,
                          "encrypted": m.encrypted, "method": m.method})
        if low.endswith(".sha256") and m.size <= 4096 and read is not None \
                and not m.encrypted:
            try:
                text = read(m.name).decode("ascii", "replace")
                hashes[m.name[:-7]] = text.split()[0] if text.split() else ""
            except Exception as exc:        # noqa: BLE001 - reported
                hashes[m.name[:-7]] = f"(unreadable: {exc})"
        if "keystore" in low:
            vendor.add("includes an Android keystore dump")
    enc = sorted({m.encrypted for m in files if m.encrypted})
    advice = []
    if inner:
        big = max(inner, key=lambda x: x["size"])
        how = ("extract it with 7-Zip using the case password (the package is "
               f"{'/'.join(enc)}-encrypted)" if big["encrypted"] else
               "extract it with 7-Zip or Windows")
        advice.append(f"The phone extraction is INSIDE this package: "
                      f"{big['name']} ({big['size']:,} bytes). {how[0].upper() + how[1:]}"
                      ", then point DFW at that file — it is the evidence; "
                      "this outer zip is only its wrapper.")
        if big["name"] in hashes:
            advice.append(f"The package includes its SHA-256: {hashes[big['name']]}"
                          " — DFW's hash of the extracted file must match it.")
    if enc and not inner:
        advice.append(f"Members are {'/'.join(enc)}-encrypted: listed, not "
                      "read, without the password.")
    return {"is_package": bool(inner), "inner": inner,
            "vendor": sorted(vendor), "encryption": enc, "sha256": hashes,
            "advice": advice}

