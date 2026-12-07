# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Typed decoders for the Android protobufs this engine relies on.

Field numbers are from the AOSP .proto files (frameworks/base/core/proto/
android/server/usagestatsservice.proto, usagestatsservice_v2.proto,
notificationhistory.proto, system/core/init persistent_properties.proto).

* **Usage stats.** Android 9 writes `IntervalStatsProto` with a string pool;
  Android 10+ writes `IntervalStatsObfuscatedProto` whose package/class
  names are TOKENS resolved through `usagestats/<user>/mappings`
  (`ObfuscatedPackagesProto`). In both, an event's `time_ms` is an OFFSET
  from the interval's begin time — which is the file's own NAME (ms since
  1970). Before Android 9 the same data is XML (`<usagestats>`), also
  relative. So every event row keeps the raw offset, the file's base, and
  the decoded absolute time with the arithmetic named.
* **Notification history** (Android 11+): `NotificationHistoryProto`, with
  absolute `posted_time_ms`; string-pool indexes are 1-based.
* **Persistent properties** (`data/property/persistent_properties`, Android
  9+): `PersistentProperties { repeated PropEntry { name=1; value=2 } }` —
  where `persist.sys.timezone` lives.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .. import protobuf as pb

#: UsageEvents.Event types.
EVENT_TYPES = {
    0: "none", 1: "activity-resumed (foreground)",
    2: "activity-paused (background)", 3: "end-of-day",
    4: "continue-previous-day", 5: "configuration-change",
    6: "system-interaction", 7: "user-interaction", 8: "shortcut-invocation",
    9: "chooser-action", 10: "notification-seen",
    11: "standby-bucket-changed", 12: "notification-interruption",
    13: "slice-pinned-priv", 14: "slice-pinned", 15: "screen-interactive",
    16: "screen-non-interactive", 17: "keyguard-shown (locked)",
    18: "keyguard-hidden (unlocked)", 19: "foreground-service-start",
    20: "foreground-service-stop", 21: "continuing-foreground-service",
    22: "rollover-foreground-service", 23: "activity-stopped",
    24: "activity-destroyed", 25: "flush-to-disk", 26: "device-shutdown",
    27: "device-startup", 28: "user-unlocked", 29: "user-stopped",
    30: "locus-id-set", 31: "app-component-used",
}


def persistent_properties(data: bytes) -> dict:
    msg = pb.message(data)
    out = {}
    for entry in pb.get_msgs(msg, 1):
        name = pb.get_str(entry, 1)
        if name:
            out[name] = pb.get_str(entry, 2, "")
    return out


def usagestats_mappings(data: bytes) -> dict:
    """ObfuscatedPackagesProto → {package_token: [package, string1, …]}."""
    msg = pb.message(data)
    out = {}
    for m in pb.get_msgs(msg, 2):
        tok = pb.get_int(m, 1)
        if tok is not None:
            out[tok] = pb.get_strs(m, 2)
    return out


def _event(kind, offset, base_ms, pkg, cls, etype, **extra):
    return {"package": pkg or "", "class": cls or "", "type_id": etype,
            "type": EVENT_TYPES.get(etype, f"type-{etype}"),
            "offset_ms": offset, "base_ms": base_ms,
            "time_ms": None if offset is None or base_ms is None
            else base_ms + offset, "format": kind, **extra}


def usagestats_v2(data: bytes, base_ms: int, mappings: dict) -> dict:
    """IntervalStatsObfuscatedProto (Android 10+)."""
    msg = pb.message(data)
    events, packages, unresolved = [], [], 0

    def name(ptok, tok=None):
        nonlocal unresolved
        strs = mappings.get(ptok)
        if not strs:
            unresolved += 1
            return f"(token {ptok})" if tok is None else f"(token {ptok}/{tok})"
        if tok is None:
            return strs[0]
        return strs[tok] if 0 <= tok < len(strs) else f"(token {ptok}/{tok})"

    for e in pb.get_msgs(msg, 22):
        ptok = pb.get_int(e, 1)
        ctok = pb.get_int(e, 2)
        events.append(_event(
            "usagestats-v2", pb.get_int(e, 3), base_ms,
            name(ptok) if ptok else "", name(ptok, ctok) if ptok and ctok
            else "", pb.get_int(e, 5, 0), flags=pb.get_int(e, 4),
            standby_bucket=pb.get_int(e, 8),
            notification_channel=name(ptok, pb.get_int(e, 9))
            if ptok and pb.get_int(e, 9) else "",
            instance_id=pb.get_int(e, 10)))
    for u in pb.get_msgs(msg, 20):
        ptok = pb.get_int(u, 1)
        packages.append({"package": name(ptok) if ptok else "",
                         "last_time_active_offset_ms": pb.get_int(u, 3),
                         "total_time_active_ms": pb.get_int(u, 4),
                         "app_launch_count": pb.get_int(u, 6),
                         "last_time_visible_offset_ms": pb.get_int(u, 10),
                         "total_time_visible_ms": pb.get_int(u, 11)})
    return {"end_offset_ms": pb.get_int(msg, 1), "events": events,
            "packages": packages, "unresolved_tokens": unresolved,
            "interactive": _count(msg, 10), "keyguard_shown": _count(msg, 12),
            "keyguard_hidden": _count(msg, 13)}


def _count(msg, num):
    sub = pb.get_msgs(msg, num)
    if not sub:
        return None
    return {"count": pb.get_int(sub[0], 1), "time_ms": pb.get_int(sub[0], 2)}


def usagestats_v1(data: bytes, base_ms: int) -> dict:
    """IntervalStatsProto (Android 9): a 1-based string pool."""
    msg = pb.message(data)
    pool_msgs = pb.get_msgs(msg, 2)
    pool = pb.get_strs(pool_msgs[0], 2) if pool_msgs else []

    def s(m, direct, index):
        v = pb.get_str(m, direct)
        if v:
            return v
        i = pb.get_int(m, index)
        return pool[i - 1] if i and 0 < i <= len(pool) else ""

    events = [_event("usagestats-v1", pb.get_int(e, 5), base_ms, s(e, 1, 2),
                     s(e, 3, 4), pb.get_int(e, 7, 0), flags=pb.get_int(e, 6),
                     standby_bucket=pb.get_int(e, 11),
                     notification_channel=s(e, 12, 13))
              for e in pb.get_msgs(msg, 22)]
    packages = [{"package": s(u, 1, 2),
                 "last_time_active_offset_ms": pb.get_int(u, 3),
                 "total_time_active_ms": pb.get_int(u, 4),
                 "app_launch_count": pb.get_int(u, 6)}
                for u in pb.get_msgs(msg, 20)]
    return {"end_offset_ms": pb.get_int(msg, 1), "events": events,
            "packages": packages, "unresolved_tokens": 0,
            "interactive": _count(msg, 10), "keyguard_shown": _count(msg, 12),
            "keyguard_hidden": _count(msg, 13)}


def usagestats_xml(data: bytes, base_ms: int) -> dict:
    """Before Android 9: `<usagestats>` XML with relative times."""
    root = ET.fromstring(data)
    events = []
    for e in root.iter("event"):
        try:
            off = int(e.get("time", ""))
        except ValueError:
            off = None
        try:
            et = int(e.get("type", "0"))
        except ValueError:
            et = 0
        events.append(_event("usagestats-xml", off, base_ms,
                             e.get("package", ""), e.get("class", ""), et))
    packages = [{"package": p.get("package", ""),
                 "last_time_active_offset_ms": _int(p.get("lastTimeActive")),
                 "total_time_active_ms": _int(p.get("timeActive"))}
                for p in root.iter("package")]
    return {"end_offset_ms": _int(root.get("endTime")), "events": events,
            "packages": packages, "unresolved_tokens": 0}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def usagestats_any(data: bytes, base_ms: int, mappings: dict | None) -> dict:
    """Pick the form: XML text, obfuscated v2 (when mappings exist), v1."""
    if data.lstrip()[:1] == b"<":
        return usagestats_xml(data, base_ms)
    if mappings:
        return usagestats_v2(data, base_ms, mappings)
    out = usagestats_v1(data, base_ms)
    return out


def notification_history(data: bytes) -> list:
    msg = pb.message(data)
    pools = pb.get_msgs(msg, 1)
    pool = pb.get_strs(pools[0], 2) if pools else []

    def s(m, direct, index):
        v = pb.get_str(m, direct)
        if v:
            return v
        i = pb.get_int(m, index)
        return pool[i - 1] if i and 0 < i <= len(pool) else ""

    out = []
    for n in pb.get_msgs(msg, 3):
        out.append({"package": s(n, 1, 2), "channel_name": s(n, 3, 4),
                    "channel_id": s(n, 5, 6), "uid": pb.get_int(n, 7),
                    "user_id": pb.get_int(n, 8),
                    "posted_time_ms": pb.get_int(n, 9),
                    "title": pb.get_str(n, 10, ""),
                    "text": pb.get_str(n, 11, ""),
                    "conversation_id": s(n, 13, 14)})
    return out
