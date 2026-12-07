# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""System and device artefacts (DFW_android_ingestion.md A4, §5.1).

Apps (packages.xml/.list, per-user install state), runtime permissions, app
ops (LAST use of location/camera/mic per app), accounts, settings, SIM cards,
Wi-Fi networks (PSKs included — they are evidence), Bluetooth pairings, lock
screen TYPE (never cracked), device admins, trusted ADB computers, boot and
crash records, and a stalkerware-signal PROPOSAL from the combination of
accessibility, device admin and sensitive permissions.

Every parser takes text or ABX XML alike (`abx.parse_xml`). Times named:
packages.xml `ft/it/ut` are hex Unix milliseconds; app-ops `t`/`r` are Unix
milliseconds; bt_config `Timestamp` is Unix seconds.
"""

from __future__ import annotations

import configparser
import logging
import re

from ..timeutil import decode
from .abx import parse_xml
from .store import Run, candidates, parse_db, parse_file, row, safe, user_of
from . import xmlprefs

log = logging.getLogger(__name__)

#: AppOpsManager op codes worth naming (the rest keep their number).
APP_OPS = {0: "COARSE_LOCATION", 1: "FINE_LOCATION", 2: "GPS", 4:
           "READ_CONTACTS", 5: "WRITE_CONTACTS", 6: "READ_CALL_LOG", 8:
           "READ_CALENDAR", 10: "WIFI_SCAN", 13: "CALL_PHONE", 14: "READ_SMS",
           15: "WRITE_SMS", 16: "RECEIVE_SMS", 20: "SEND_SMS", 24:
           "SYSTEM_ALERT_WINDOW", 26: "CAMERA", 27: "RECORD_AUDIO", 29:
           "READ_CLIPBOARD", 41: "MONITOR_LOCATION", 42:
           "MONITOR_HIGH_POWER_LOCATION", 43: "GET_USAGE_STATS", 51:
           "READ_PHONE_STATE", 59: "READ_EXTERNAL_STORAGE", 62:
           "BODY_SENSORS", 66: "REQUEST_INSTALL_PACKAGES", 72: "ACCEPT_HANDOVER", 76:
           "ACTIVITY_RECOGNITION", 90: "READ_MEDIA_AUDIO"}

SENSITIVE_PERMS = ("READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG",
                   "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
                   "RECORD_AUDIO", "CAMERA", "READ_CONTACTS",
                   "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
                   "BIND_NOTIFICATION_LISTENER_SERVICE", "READ_PHONE_STATE",
                   "SYSTEM_ALERT_WINDOW", "PACKAGE_USAGE_STATS")


_NO_INSTALLER = "(none recorded — sideloaded or preinstalled)"


def _hexms(v):
    try:
        return int(v, 16) if v else None
    except ValueError:
        return None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# -- packages ---------------------------------------------------------------

def _packages_xml(data, ctx):
    root, form = parse_xml(data)
    rows = []
    for p in root.iter("package"):
        name = p.get("name", "")
        perms = [i.get("name", "").rsplit(".", 1)[-1] for i in p.iter("item")
                 if i.get("granted", "true") != "false"]
        it, ut = _hexms(p.get("it")), _hexms(p.get("ut"))
        ft = _hexms(p.get("ft"))
        installer = p.get("installer") or p.get("installInitiator") or ""
        rows.append(row(
            "app", f"package:{name}", at_raw=it, at_epoch="unix_ms" if it
            else "", title=name, value=f"version {p.get('version', '')} · "
            f"installer {installer or _NO_INSTALLER}", provenance="file",
            package=name, version=p.get("version"),
            code_path=p.get("codePath"), uid=_int(p.get("userId")
                                                  or p.get("sharedUserId")),
            installed_ms=it, updated_ms=ut, apk_file_time_ms=ft,
            updated_utc=decode(ut, "unix_ms") if ut else None,
            installer=installer,
            installer_initiator=p.get("installInitiator", ""),
            install_source=p.get("installOriginator", ""),
            system=bool(p.get("codePath", "").startswith(("/system",
                                                          "/product",
                                                          "/vendor"))),
            sensitive_permissions=[x for x in perms if x in SENSITIVE_PERMS],
            permissions_count=len(perms), form=form))
    for p in root.iter("updated-package"):
        rows.append(row("app-update", f"updated:{p.get('name')}",
                        title=p.get("name", ""), value="system app updated",
                        provenance="file", package=p.get("name")))
    return rows


def _packages_list(data, ctx):
    rows = []
    for line in data.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            rows.append(row("app-uid", f"list:{parts[0]}", title=parts[0],
                            value=f"uid {parts[1]}", provenance="file",
                            package=parts[0], uid=_int(parts[1]),
                            debuggable=parts[2] == "1", data_dir=parts[3],
                            seinfo=parts[4] if len(parts) > 4 else ""))
    return rows


def _restrictions(user):
    def parse(data, ctx):
        root, _ = parse_xml(data)
        rows = []
        for p in root.iter("pkg"):
            rows.append(row("app-user-state", f"u{user}:{p.get('name')}",
                            title=p.get("name", ""), provenance="file",
                            user=user,
                            value=", ".join(f"{k}={v}" for k, v in
                                            sorted(p.attrib.items())
                                            if k != "name"),
                            package=p.get("name"),
                            installed=p.get("inst", "true") != "false",
                            hidden=p.get("hidden") == "true",
                            stopped=p.get("stopped") == "true",
                            enabled=p.get("enabled"),
                            install_reason=p.get("install-reason")))
        return rows
    return parse


def _runtime_perms(user):
    def parse(data, ctx):
        root, _ = parse_xml(data)
        rows = []
        for owner in list(root.iter("pkg")) + list(root.iter("shared-user")):
            name = owner.get("name", "")
            for item in owner.iter("item"):
                perm = item.get("name", "")
                granted = item.get("granted", "true") != "false"
                rows.append(row(
                    "runtime-permission", f"u{user}:{name}:{perm}",
                    title=name, value=f"{perm.rsplit('.', 1)[-1]} "
                    f"{'GRANTED' if granted else 'denied'}", provenance="file",
                    user=user, package=name, permission=perm, granted=granted,
                    flags=item.get("flags"),
                    sensitive=perm.rsplit(".", 1)[-1] in SENSITIVE_PERMS))
        return rows
    return parse


def _appops(data, ctx):
    root, _ = parse_xml(data)
    rows = []
    for pkg in root.iter("pkg"):
        name = pkg.get("n", "")
        for op in pkg.iter("op"):
            code = _int(op.get("n"))
            label = APP_OPS.get(code, f"op {code}")
            states = list(op.iter("st")) or [op]
            for st in states:
                for attr, what in (("t", "last access"), ("r",
                                   "last rejected")):
                    t = _int(st.get(attr))
                    if not t:
                        continue
                    rows.append(row(
                        "app-op", f"{name}:{code}:{st.get('n', '')}:{attr}",
                        at_raw=t, at_epoch="unix_ms", title=name,
                        value=f"{label} — {what}", provenance="file",
                        package=name, op=code, op_name=label, what=what,
                        duration_ms=_int(st.get("d")),
                        proxy=st.get("pp") or st.get("pu"),
                        attribution=st.get("id") or op.get("id")))
    return rows


# -- accounts, settings, SIM ---------------------------------------------------

def _accounts(conn, ctx):
    from .store import cols
    c = cols(conn, "accounts")
    pick = [x for x in ("_id", "name", "type", "previous_name",
                        "last_password_entry_time_millis_epoch") if x in c]
    rows = []
    for r in conn.execute(f"SELECT {', '.join(pick)} FROM accounts"):
        r = dict(r)
        t = r.get("last_password_entry_time_millis_epoch")
        rows.append(row("account", f"accounts:{r.get('_id')}", at_raw=t,
                        at_epoch="unix_ms" if t else "", title=r.get("type"),
                        value=r.get("name"), **safe(r)))
    return rows


def _settings(user, which):
    def parse(data, ctx):
        prefs, form = xmlprefs.read_prefs(data)
        return [row("setting", f"u{user}:{which}:{p['key']}", title=f"{which}: "
                    f"{p['key']}", value="" if p["value"] is None else
                    str(p["value"]), user=user, provenance="file",
                    namespace=which, key=p["key"], package=p.get("package"),
                    form=form) for p in prefs]
    return parse


def _siminfo(conn, ctx):
    from .store import cols
    c = cols(conn, "siminfo")
    want = [x for x in ("_id", "icc_id", "sim_id", "display_name",
                        "carrier_name", "number", "mcc", "mnc", "mcc_string",
                        "mnc_string", "card_id", "imsi", "country_iso",
                        "subscription_type", "is_embedded") if x in c]
    return [row("sim", f"siminfo:{r['_id']}", title=r.get("carrier_name")
                or r.get("display_name"), value=f"ICCID {r.get('icc_id')} · "
                f"number {r.get('number') or '(not stored)'}", **safe(r))
            for r in (dict(x) for x in conn.execute(
                f"SELECT {', '.join(want)} FROM siminfo"))]


# -- Wi-Fi, Bluetooth ---------------------------------------------------------

def _named_children(el) -> dict:
    out = {}
    for c in el:
        n = c.get("name")
        if n is None:
            continue
        if c.tag in ("string",):
            out[n] = (c.text or "").strip('"')
        elif c.tag == "null":
            out[n] = None
        elif c.tag in ("string-array", "int-array", "long-array"):
            out[n] = [i.get("value") or i.text for i in c]
        elif c.tag == "byte-array":
            out[n] = c.text or ""
        else:
            out[n] = c.get("value")
    return out


def _wifi_store(data, ctx):
    root, form = parse_xml(data)
    rows = []
    for i, net in enumerate(root.iter("Network")):
        conf, status = {}, {}
        for part in net:
            if part.tag == "WifiConfiguration":
                conf = _named_children(part)
            elif part.tag == "NetworkStatus":
                status = _named_children(part)
        ssid = conf.get("SSID") or conf.get("ConfigKey") or "(no SSID)"
        rows.append(row(
            "wifi-network", f"net:{i}:{ssid}", title=ssid,
            value=f"key {conf.get('ConfigKey', '')}", provenance="file",
            ssid=ssid, psk=conf.get("PreSharedKey"),
            bssid=conf.get("BSSID") or conf.get("DefaultGwMacAddress"),
            creation_time_text=conf.get("CreationTime"),
            update_time_text=conf.get("UpdateTime"),
            creator=conf.get("CreatorName"), hidden=conf.get("HiddenSSID"),
            mac_randomization=conf.get("RandomizedMacAddress"),
            last_connect_uid=conf.get("LastConnectUid"),
            selection_status=status.get("SelectionStatus"),
            has_ever_connected=status.get("HasEverConnected"),
            all_fields={k: v for k, v in conf.items() if k != "PreSharedKey"},
            note="CreationTime/UpdateTime are text without a year or zone "
                 "on many versions — kept as written"))
    for ap in root.iter("SoftAp"):
        f = _named_children(ap)
        rows.append(row("wifi-hotspot", "softap", title=f.get("SSID") or
                        f.get("WifiSsid") or "(hotspot)", value="hotspot "
                        "configuration", provenance="file", **{
                            k: v for k, v in f.items()}))
    return rows


def _wpa_supplicant(data, ctx):
    rows = []
    for i, block in enumerate(re.findall(r"network=\{(.*?)\}", data.decode(
            "utf-8", "replace"), re.S)):
        kv = dict(re.findall(r"^\s*(\w+)=(.*)$", block, re.M))
        ssid = kv.get("ssid", "").strip('"')
        rows.append(row("wifi-network", f"wpa:{i}:{ssid}", title=ssid,
                        value=kv.get("key_mgmt", ""), provenance="file",
                        ssid=ssid, psk=kv.get("psk", "").strip('"') or None,
                        bssid=kv.get("bssid"), all_fields=kv))
    return rows


def _bt_config(data, ctx):
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string(data.decode("utf-8", "replace"))
    rows = []
    for sec in cp.sections():
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", sec, re.I):
            if sec == "Adapter":
                a = dict(cp[sec])
                rows.append(row("bluetooth-adapter", "adapter",
                                title=a.get("Name", ""),
                                value=a.get("Address", ""), provenance="file",
                                **{k: v for k, v in a.items()
                                   if "Key" not in k}))
            continue
        d = dict(cp[sec])
        ts = _int(d.get("Timestamp"))
        rows.append(row("bluetooth-device", sec, at_raw=ts,
                        at_epoch="unix_s" if ts else "", title=d.get("Name")
                        or d.get("Alias") or sec, value=sec, provenance="file",
                        address=sec, name=d.get("Name"),
                        device_class=d.get("DevClass"),
                        device_type=d.get("DevType"),
                        paired=bool(d.get("LinkKey") or d.get("LE_KEY_PENC")),
                        manufacturer=d.get("Manufacturer"),
                        services=d.get("Service"),
                        fields=sorted(d)))
    return rows


# -- lock screen, admins, ADB, logs --------------------------------------------

def _locksettings(conn, ctx):
    rows = []
    for r in conn.execute("SELECT name, user, value FROM locksettings"):
        name = r["name"]
        if any(s in name for s in ("salt", "hash", "credential", "key")):
            value = "(present — not shown, never cracked)"
        else:
            value = r["value"]
        rows.append(row("lock-setting", f"{r['user']}:{name}", title=name,
                        value=value, user=str(r["user"]), name=name,
                        meaning=_lock_meaning(name, r["value"])))
    return rows


def _lock_meaning(name, value):
    if name == "lockscreen.password_type" and str(value).isdigit():
        v = int(value)
        return {0: "none/unspecified", 0x10000: "pattern", 0x20000: "PIN",
                0x30000: "PIN (complex)", 0x40000: "password (alphabetic)",
                0x50000: "password (alphanumeric)", 0x60000:
                "password (complex)", 0x8000: "biometric weak"}.get(
                    v, f"quality {v:#x}")
    if name == "lockscreen.disabled":
        return "lock screen disabled" if value == "1" else "lock screen on"
    return ""


def _device_policies(data, ctx):
    root, _ = parse_xml(data)
    return [row("device-admin", f"admin:{a.get('name')}", title=a.get(
        "name", ""), value="active device administrator", provenance="file",
        component=a.get("name"))
        for a in root.iter("admin")]


def _adb_keys(data, ctx):
    rows = []
    for i, line in enumerate(data.decode("utf-8", "replace").splitlines()):
        parts = line.strip().split(None, 1)
        if parts:
            rows.append(row("adb-trusted-computer", f"adbkey:{i}",
                            title=parts[1] if len(parts) > 1 else "(no name)",
                            value="computer trusted for USB debugging",
                            provenance="file", key_prefix=parts[0][:24],
                            computer=parts[1] if len(parts) > 1 else ""))
    return rows


_DROPBOX = re.compile(r"^(?P<tag>.+)@(?P<ms>\d{10,13})\.(?P<ext>\w+(\.\w+)?)$")


def _file_events(run, prefix, kind, artefact):
    """Boot/crash records whose NAMES carry their time (dropbox), or whose
    presence is the fact (tombstones, ANRs, Samsung logs)."""
    ctx = run.ctx
    rows = []
    for full in ctx.under(prefix):
        rel = ctx.rel(full)
        name = rel.rsplit("/", 1)[-1]
        m = _DROPBOX.match(name)
        ms = int(m["ms"]) if m else None
        rows.append(row(artefact, rel, at_raw=ms, at_epoch="unix_ms" if ms
                        else "", title=m["tag"] if m else name,
                        value=rel, provenance="fs", path=rel,
                        size=ctx.tree.size(full),
                        time_basis="time in the file name" if m else
                        "no time in the name; see the file's own times"))
    if rows:
        run.add(prefix, "", rows, kind)


# -- the stalkerware signal ---------------------------------------------------

def stalkerware_signals(run) -> list:
    """A PROPOSAL, never a verdict: apps holding accessibility (a screen
    reader for others), device admin AND sensitive permissions, sideloaded.
    No IOC list ships (licence check pending, plan §0 rule 7)."""
    from .. import index as _index
    import json
    ctx = run.ctx
    with _index.session(ctx.case.root) as conn:
        q = conn.execute(
            "SELECT artefact, value, detail_json FROM artefacts WHERE "
            "evidence_id = ? AND parser = 'android' AND artefact IN ('app', "
            "'setting', 'device-admin')", (ctx.evidence_id,)).fetchall()
    apps, access, admins = {}, "", set()
    for art, value, dj in q:
        d = json.loads(dj)
        if art == "app":
            apps[d.get("package")] = d
        elif art == "setting" and d.get("key") == \
                "enabled_accessibility_services":
            access += ":" + (value or "")
        elif art == "device-admin":
            admins.add((d.get("component") or "").split("/")[0])
    out = []
    for pkg, d in apps.items():
        if not pkg or d.get("system"):
            continue
        reasons = []
        if pkg in access:
            reasons.append("has an enabled accessibility service")
        if pkg in admins:
            reasons.append("is a device administrator")
        sens = d.get("sensitive_permissions") or []
        if len(sens) >= 3:
            reasons.append(f"holds {len(sens)} sensitive permissions "
                           f"({', '.join(sens[:6])})")
        if not d.get("installer") or "vending" not in d.get("installer", ""):
            if reasons:
                reasons.append("not installed from Google Play")
        if len(reasons) >= 2:
            out.append(row("stalkerware-signal", f"signal:{pkg}", title=pkg,
                           value="; ".join(reasons), provenance="model",
                           package=pkg, reasons=reasons,
                           note="a PROPOSAL from a combination of signals; "
                                "legitimate apps (password managers, parental "
                                "controls the owner chose) can match"))
    return out


# -- the run ---------------------------------------------------------------------

def run_system(run: Run, progress=None) -> None:
    ctx = run.ctx

    def step(label):
        if progress:
            progress(f"system: {label}")

    step("apps")
    for rel, _u in candidates(ctx, ["data/system/packages.xml"]):
        parse_file(run, rel, "apps", _packages_xml)
    for rel, _u in candidates(ctx, ["data/system/packages.list"]):
        parse_file(run, rel, "apps", _packages_list)
    for rel, u in candidates(ctx, ["data/system/users/{u}/"
                                   "package-restrictions.xml"]):
        parse_file(run, rel, "apps", _restrictions(u))
    step("permissions and app ops")
    for rel, u in candidates(ctx, [
            "data/misc_de/{u}/apexdata/com.android.permission/"
            "runtime-permissions.xml",
            "data/system/users/{u}/runtime-permissions.xml"]):
        parse_file(run, rel, "permissions", _runtime_perms(u))
    for rel, _u in candidates(ctx, ["data/system/appops.xml",
                                    "data/system/appops_accesses.xml"]):
        parse_file(run, rel, "appops", _appops)
    step("accounts")
    for rel, u in candidates(ctx, ["data/system_ce/{u}/accounts_ce.db",
                                   "data/system_de/{u}/accounts_de.db",
                                   "data/system/users/{u}/accounts.db"]):
        parse_db(run, rel, "accounts",
                 lambda c, x, u=u: [dict(r, user=u) for r in _accounts(c, x)],
                 needs=("accounts",))
    step("settings")
    for which in ("global", "secure", "system"):
        for rel, u in candidates(ctx, [f"data/system/users/{{u}}/"
                                       f"settings_{which}.xml"]):
            parse_file(run, rel, "settings", _settings(u, which))
    step("SIM cards")
    for rel, _u in candidates(ctx, [
            "data/user_de/{u}/com.android.providers.telephony/databases/"
            "telephony.db",
            "data/data/com.android.providers.telephony/databases/"
            "telephony.db"]):
        parse_db(run, rel, "sim", _siminfo, needs=("siminfo",))
    step("Wi-Fi")
    for rel, _u in candidates(ctx, [
            "data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
            "data/misc/wifi/WifiConfigStore.xml",
            "data/misc/apexdata/com.android.wifi/WifiConfigStoreSoftAp.xml",
            "data/misc/wifi/softap.conf"]):
        if rel.endswith(".xml"):
            parse_file(run, rel, "wifi", _wifi_store)
        else:
            run.not_parsed.append({"source": rel, "why": "binary softap.conf "
                                   "(Android 7) not parsed"})
    for rel in ctx.find_named("WifiConfigStore.xml"):
        r = ctx.rel(rel)
        if user_of(r) and not any(s["source"] == r for s in run.sources):
            parse_file(run, r, "wifi", _wifi_store)   # per-user CE store
    for rel, _u in candidates(ctx, ["data/misc/wifi/wpa_supplicant.conf"]):
        parse_file(run, rel, "wifi", _wpa_supplicant)
    step("Bluetooth")
    for rel, _u in candidates(ctx, ["data/misc/bluedroid/bt_config.conf",
                                    "data/misc/bluetooth/bt_config.conf"]):
        parse_file(run, rel, "bluetooth", _bt_config)
    if ctx.under("data/misc/bluetooth/logs/"):
        run.not_parsed.append({"source": "data/misc/bluetooth/logs/",
                               "why": "btsnoop HCI logs present — not parsed "
                                      "yet (open them in Wireshark)"})
    step("lock screen, admins, ADB")
    for rel, _u in candidates(ctx, ["data/system/locksettings.db"]):
        parse_db(run, rel, "lockscreen", _locksettings,
                 needs=("locksettings",))
    for rel, _u in candidates(ctx, ["data/system/device_policies.xml"]):
        parse_file(run, rel, "admins", _device_policies)
    for rel, _u in candidates(ctx, ["data/misc/adb/adb_keys"]):
        parse_file(run, rel, "adb", _adb_keys)
    step("boot and crash records")
    _file_events(run, "data/system/dropbox/", "logs", "dropbox-entry")
    _file_events(run, "data/tombstones/", "logs", "tombstone")
    _file_events(run, "data/anr/", "logs", "anr")
    _file_events(run, "data/misc/bootstat/", "logs", "bootstat")
    _file_events(run, "data/log/", "logs", "samsung-log")
    _file_events(run, "data/misc/intrusion-detection/", "logs",
                 "intrusion-log")
    step("stalkerware signals")
    signals = stalkerware_signals(run)
    if signals:
        run.add("data/system/packages.xml", "", signals, "signals")
