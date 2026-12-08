# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""iOS communications from a full file system: Messages, calls, contacts,
Safari. (DFW_ios_ffs_ingestion.md I2.)

* **Messages** (`sms.db`): iMessage, SMS and RCS in one table. Text comes
  from `text`, or — iOS 16+, and many messages before — from the
  `attributedBody` typedstream when `text` is NULL (the row says which).
  Each message keeps its chat (one-to-one or group, with the group's name),
  the other party, direction, service, sent / delivered / read times,
  tapback reactions, replies (thread originator), **edited and unsent**
  marks (iOS 16+), and its attachments (file name, type, size, where the
  file is in the extraction).
* **Calls** (`CallHistory.storedata`), **contacts** (`AddressBook.sqlitedb`)
  and **Safari** (`History.db`, in Safari's app container on iOS 13+) reuse
  the backup parsers in `artefacts/mobile.py` — the same databases, read
  from their real paths instead of Manifest.db hashes.

Times: Apple "absolute time" — seconds since 2001-01-01, or nanoseconds in
`sms.db` since iOS 11; the unit is chosen per value and recorded.
"""

from __future__ import annotations

import logging

from ..android.store import cols, parse_db, row, tables
from ..artefacts import mobile as M
from .profile import container_of
from .typedstream import attributed_text

log = logging.getLogger(__name__)

TAPBACKS = {2000: "loved", 2001: "liked", 2002: "disliked", 2003: "laughed",
            2004: "emphasized", 2005: "questioned", 2006: "emoji reaction",
            3000: "removed love", 3001: "removed like", 3002: "removed dislike",
            3003: "removed laugh", 3004: "removed emphasis",
            3005: "removed question", 3006: "removed emoji reaction"}
SERVICE_KIND = {"imessage": "imessage", "sms": "sms", "rcs": "rcs-message"}


def cocoa_epoch(raw) -> str:
    """seconds vs nanoseconds since 2001, decided by magnitude."""
    if not isinstance(raw, (int, float)) or raw == 0:
        return ""
    return "cocoa_ns" if abs(raw) > 1e12 else "cocoa_s"


def _attachment_path(ctx, filename: str | None) -> str:
    """`~/Library/SMS/Attachments/…` → its path inside the extraction."""
    if not filename:
        return ""
    f = filename
    if f.startswith("~/"):
        f = f"{ctx.var}mobile/" + f[2:]
    elif f.startswith("/var/"):
        f = ctx.var + f[len("/var/"):]
    elif f.startswith("/private/var/"):
        f = ctx.var + f[len("/private/var/"):]
    return f if ctx.exists(f) else f + "  (not in this extraction)"


def _messages(conn, ctx):
    mc = cols(conn, "message")
    have = tables(conn)
    pick = [c for c in ("ROWID", "guid", "text", "attributedBody", "handle_id",
                        "service", "date", "date_read", "date_delivered",
                        "is_from_me", "is_read", "is_sent", "is_delivered",
                        "cache_has_attachments", "associated_message_type",
                        "associated_message_guid", "thread_originator_guid",
                        "date_edited", "date_retracted", "item_type",
                        "group_title", "balloon_bundle_id", "subject",
                        "message_summary_info", "is_audio_message")
            if c in mc]
    handles = {}
    if "handle" in have:
        for h in conn.execute("SELECT ROWID, id, service FROM handle"):
            handles[h[0]] = (h[1], h[2])
    chats = {}
    if {"chat", "chat_message_join"} <= have:
        cc = cols(conn, "chat")
        name = "display_name" if "display_name" in cc else "NULL"
        for c in conn.execute(
                f"SELECT j.message_id, c.ROWID, c.chat_identifier, {name}, "
                "c.guid FROM chat_message_join j JOIN chat c "
                "ON c.ROWID = j.chat_id"):
            chats[c[0]] = {"chat_id": c[1], "chat": c[2], "chat_name": c[3],
                           "chat_guid": c[4]}
    atts = {}
    if {"attachment", "message_attachment_join"} <= have:
        ac = cols(conn, "attachment")
        sel = [c for c in ("filename", "mime_type", "transfer_name",
                           "total_bytes", "created_date", "uti", "is_sticker")
               if c in ac]
        for a in conn.execute(
                "SELECT j.message_id, " + ", ".join(f"a.{c}" for c in sel) +
                " FROM message_attachment_join j JOIN attachment a "
                "ON a.ROWID = j.attachment_id"):
            d = dict(zip(sel, a[1:]))
            d["in_extraction"] = _attachment_path(ctx, d.get("filename"))
            atts.setdefault(a[0], []).append(d)
    out = []
    from_body = 0
    for m in conn.execute(f"SELECT {', '.join(pick)} FROM message"):
        m = dict(zip(pick, m))
        text, basis = m.get("text"), "text"
        if not text and m.get("attributedBody"):
            text = attributed_text(m["attributedBody"])
            basis = "attributedBody" if text else "attributedBody (unread)"
            from_body += bool(text)
        addr, hsvc = handles.get(m.get("handle_id"), ("", ""))
        chat = chats.get(m["ROWID"], {})
        svc = (m.get("service") or hsvc or "").lower()
        kind = SERVICE_KIND.get(svc, "imessage" if "imessage" in svc else
                                "sms" if "sms" in svc else "message")
        assoc = m.get("associated_message_type") or 0
        raw = m.get("date")
        ep = cocoa_epoch(raw)
        detail = {
            "from_me": bool(m.get("is_from_me")), "service": m.get("service"),
            "address": addr, "text_basis": basis, "guid": m.get("guid"),
            **chat,
            "group_chat": bool(chat.get("chat_name")) or (
                chat.get("chat", "").startswith("chat")),
            "read": bool(m.get("is_read")), "subject": m.get("subject"),
            "reply_to": m.get("thread_originator_guid"),
            "app": m.get("balloon_bundle_id"),
            "audio_message": bool(m.get("is_audio_message")),
            "attachments": atts.get(m["ROWID"], [])}
        for k in ("date_read", "date_delivered", "date_edited",
                  "date_retracted"):
            v = m.get(k)
            if v:
                from ..timeutil import decode
                detail[k + "_utc"] = decode(v, cocoa_epoch(v))
                detail[k + "_raw"] = v
        if m.get("date_edited"):
            detail["edited"] = True
        if m.get("date_retracted"):
            detail["unsent"] = True
        if m.get("message_summary_info"):
            detail["edit_history"] = "present (message_summary_info)"
        if assoc:
            detail["reaction"] = TAPBACKS.get(assoc, f"type {assoc}")
            detail["reaction_to"] = m.get("associated_message_guid")
        who = ("me → " if detail["from_me"] else "") + (
            chat.get("chat_name") or addr or chat.get("chat") or "(unknown)")
        value = text or ""
        if assoc and not value:
            value = f"[{detail['reaction']}]"
        if detail.get("unsent") and not value:
            value = "[unsent message]"
        if not value and detail["attachments"]:
            value = "[attachment: " + ", ".join(
                (a.get("transfer_name") or a.get("filename") or "?")
                for a in detail["attachments"]) + "]"
        out.append(row(kind, f"message:{m['ROWID']}", at_raw=raw, at_epoch=ep,
                       title=who, value=value, user="mobile", **detail))
        for k, a in enumerate(detail["attachments"]):
            ar = a.get("created_date")
            out.append(row("message-attachment", f"attachment:{m['ROWID']}:{k}",
                           at_raw=ar, at_epoch=cocoa_epoch(ar), title=who,
                           value=a.get("transfer_name") or a.get("filename")
                           or "", user="mobile", message=f"message:{m['ROWID']}",
                           **{f"att_{x}": y for x, y in a.items()}))
    log.info("sms.db: %d rows, %d texts recovered from attributedBody",
             len(out), from_body)
    return out


def _adapt(parser):
    """A backup parser (mobile.py row shape) as a store parser."""
    def parse(conn, ctx):
        problems: list = []
        rows = []
        for r in parser(conn, problems):
            d = dict(r.get("detail") or {}, source=r.get("source"))
            rows.append(row(r["artefact"], r["row_ref"], at_raw=r["at_raw"],
                            at_epoch=r["at_epoch"] or "", url=r.get("url"),
                            title=r.get("title"), value=r.get("value"),
                            user="mobile", **d))
        if problems:
            log.info("%s: %s", parser.__name__, problems)
        return rows
    return parse


def run_comms(run, progress=None) -> None:
    ctx = run.ctx
    v = ctx.var
    if progress:
        progress("iOS: Messages")
    parse_db(run, f"{v}mobile/Library/SMS/sms.db", "messages", _messages,
             needs=("message",))
    if progress:
        progress("iOS: calls")
    for rel in (f"{v}mobile/Library/CallHistoryDB/CallHistory.storedata",):
        if ctx.exists(rel):
            parse_db(run, rel, "calls", _adapt(M.parse_calls),
                     needs=("ZCALLRECORD",))
    if ctx.exists(f"{v}mobile/Library/CallHistory/call_history.db"):
        parse_db(run, f"{v}mobile/Library/CallHistory/call_history.db",
                 "calls", _adapt(M.parse_calls_legacy), needs=("call",))
    if progress:
        progress("iOS: contacts")
    if ctx.exists(f"{v}mobile/Library/AddressBook/AddressBook.sqlitedb"):
        parse_db(run, f"{v}mobile/Library/AddressBook/AddressBook.sqlitedb",
                 "contacts", _adapt(M.parse_contacts), needs=("ABPerson",))
    if progress:
        progress("iOS: Safari")
    safari = [f"{c}Library/Safari/History.db"
              for c in container_of(ctx, "com.apple.mobilesafari")]
    safari.append(f"{v}mobile/Library/Safari/History.db")
    for rel in safari:
        if ctx.exists(rel):
            parse_db(run, rel, "web", _adapt(M.parse_safari),
                     needs=("history_items", "history_visits"))
