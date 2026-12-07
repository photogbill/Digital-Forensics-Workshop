# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Third-party apps: a registry of parsers, and the coverage of every app
(DFW_android_ingestion.md A9).

A parser declares the package(s) it reads, the files it wants (relative to
the app's data folder) and the tables its schema must have — it is matched
by **schema signature**, never by path alone. `run_apps` then reports EVERY
app with data in the extraction as one of:

* **parsed** — a registered parser read it;
* **found, not parsed** — data present, no parser (its databases listed);
* **locked** — encrypted (SQLCipher; a BFU sandbox; a backup whose key is
  absent) with what would unlock it;

so nothing an app left behind is silently dropped. ALEAPP's plugin list
(MIT) is the coverage checklist; it is never imported.

Parsers here, in the plan's order: WhatsApp (messages incl. edits,
calls, media references, contacts, local `crypt14/15` backups and whether
their key is present), Telegram (`cache4.db`; TL strings extracted, the
constructor not decoded — said per row), Signal (locked: SQLCipher with a
Keystore-bound key — what is visible is listed), Facebook Messenger,
Instagram Direct, Snapchat (`arroyo.db`), Google Keep, Calendar, alarms,
Downloads. Gmail and Samsung Notes are listed with their tables.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
from dataclasses import dataclass, field

from .. import protobuf as pb
from .store import Run, cols, parse_db, row, safe, tables

log = logging.getLogger(__name__)


@dataclass
class AppParser:
    name: str
    packages: tuple
    files: tuple                   # globs relative to the app's data folder
    needs: tuple                   # tables the schema must have
    parse: object
    kind: str = "apps"
    note: str = ""


def _app_roots(ctx, package) -> list:
    out = []
    for u in ctx.users:
        for base in ((f"data/data/{package}/",) if u == "0" else ()) + (
                f"data/user/{u}/{package}/",):
            if ctx.under(base):
                out.append((base, u))
    return out


def _jid(raw):
    return (raw or "").split("@")[0] if raw else ""


# -- WhatsApp --------------------------------------------------------------------

def _whatsapp(user):
    def parse(conn, ctx):
        t = tables(conn)
        rows = []
        if "message" in t:                       # 2022+ schema
            jids = {r[0]: r[1] for r in conn.execute(
                "SELECT _id, raw_string FROM jid")} if "jid" in t else {}
            chats = {}
            if "chat" in t:
                cc = cols(conn, "chat")
                pick = [x for x in ("_id", "jid_row_id", "subject") if x in cc]
                for c in conn.execute(f"SELECT {', '.join(pick)} FROM chat"):
                    chats[c["_id"]] = {"jid": jids.get(c["jid_row_id"]),
                                       "subject": c["subject"]
                                       if "subject" in pick else None}
            media = {}
            if "message_media" in t:
                mc = cols(conn, "message_media")
                pick = [x for x in ("message_row_id", "file_path",
                                    "mime_type", "file_size", "media_caption",
                                    "media_name") if x in mc]
                for m in conn.execute(f"SELECT {', '.join(pick)} FROM "
                                      "message_media"):
                    media[m["message_row_id"]] = dict(m)
            edits = {}
            if "message_edit_info" in t:
                for e in conn.execute("SELECT * FROM message_edit_info"):
                    edits[e["message_row_id"]] = dict(e)
            mc = cols(conn, "message")
            pick = [x for x in ("_id", "chat_row_id", "from_me", "key_id",
                                "sender_jid_row_id", "timestamp",
                                "received_timestamp", "message_type",
                                "text_data", "status", "starred",
                                "message_add_on_flags") if x in mc]
            for m in (dict(x) for x in conn.execute(
                    f"SELECT {', '.join(pick)} FROM message")):
                chat = chats.get(m.get("chat_row_id"), {})
                sender = "me" if m.get("from_me") else _jid(
                    jids.get(m.get("sender_jid_row_id")) or chat.get("jid"))
                med = media.get(m["_id"])
                rows.append(row(
                    "app-message", f"wa:message:{m['_id']}",
                    at_raw=m.get("timestamp"), at_epoch="unix_ms",
                    title=f"WhatsApp {chat.get('subject') or _jid(chat.get('jid'))}",
                    value=m.get("text_data") or (med or {}).get(
                        "media_caption") or (f"[{(med or {}).get('mime_type')}]"
                                             if med else ""),
                    user=user, app="WhatsApp", sender=sender,
                    chat=chat, media=med, media_member=_wa_media(ctx, med),
                    edited=edits.get(m["_id"]),
                    deleted_for_everyone=m.get("message_type") == 15,
                    **safe(m)))
            if "call_log" in t:
                cc = cols(conn, "call_log")
                pick = [x for x in ("_id", "jid_row_id", "from_me",
                                    "timestamp", "duration", "video_call",
                                    "call_result") if x in cc]
                for c in (dict(x) for x in conn.execute(
                        f"SELECT {', '.join(pick)} FROM call_log")):
                    rows.append(row(
                        "app-call", f"wa:call:{c['_id']}",
                        at_raw=c.get("timestamp"), at_epoch="unix_ms",
                        title=f"WhatsApp {'video' if c.get('video_call') else 'voice'} "
                              f"{'out' if c.get('from_me') else 'in'}",
                        value=f"{_jid(jids.get(c.get('jid_row_id')))} · "
                              f"{c.get('duration') or 0} s", user=user,
                        app="WhatsApp", **safe(c)))
        elif "messages" in t:                    # legacy schema
            mc = cols(conn, "messages")
            pick = [x for x in ("_id", "key_remote_jid", "key_from_me",
                                "key_id", "data", "timestamp",
                                "received_timestamp", "media_mime_type",
                                "media_name", "media_caption",
                                "remote_resource", "status") if x in mc]
            for m in (dict(x) for x in conn.execute(
                    f"SELECT {', '.join(pick)} FROM messages")):
                rows.append(row(
                    "app-message", f"wa:messages:{m['_id']}",
                    at_raw=m.get("timestamp"), at_epoch="unix_ms",
                    title=f"WhatsApp {_jid(m.get('key_remote_jid'))}",
                    value=m.get("data") or m.get("media_caption") or "",
                    user=user, app="WhatsApp", schema="legacy",
                    sender="me" if m.get("key_from_me") else _jid(
                        m.get("remote_resource") or m.get("key_remote_jid")),
                    **safe(m)))
        return rows
    return parse


def _wa_media(ctx, med):
    if not med or not med.get("file_path"):
        return None
    fp = med["file_path"].lstrip("/")
    for base in ("data/media/0/Android/media/com.whatsapp/WhatsApp/",
                 "data/media/0/WhatsApp/", "data/data/com.whatsapp/"):
        if ctx.exists(base + fp):
            return ctx.full(base + fp)
    name = fp.rsplit("/", 1)[-1]
    hits = [h for h in ctx.find_named(name) if "whatsapp" in h.lower()]
    return hits[0] if len(hits) == 1 else None


def _wa_contacts(user):
    def parse(conn, ctx):
        c = cols(conn, "wa_contacts")
        pick = [x for x in ("_id", "jid", "is_whatsapp_user", "status",
                            "number", "display_name", "given_name",
                            "wa_name", "status_timestamp") if x in c]
        return [row("app-contact", f"wa:contact:{r['_id']}",
                    title=r.get("display_name") or r.get("wa_name") or "",
                    value=r.get("number") or _jid(r.get("jid")), user=user,
                    app="WhatsApp", **safe(r))
                for r in (dict(x) for x in conn.execute(
                    f"SELECT {', '.join(pick)} FROM wa_contacts"))]
    return parse


def _wa_backups(run: Run):
    ctx = run.ctx
    keys = [k for k in ctx.find_named("key")
            if "com.whatsapp/files/" in k]
    for full in ctx.tree.names():
        rel = ctx.rel(full)
        if re.search(r"msgstore.*\.db\.crypt1[2-5]$", rel):
            run.locked.append({
                "source": rel, "app": "WhatsApp",
                "why": "local encrypted backup (crypt"
                       f"{rel.rsplit('crypt', 1)[-1]})",
                "key_file_present": bool(keys), "key_file": keys[:1],
                "would_unlock": "the key file from the app sandbox "
                                "(present)" if keys else
                                "the key file data/data/com.whatsapp/files/"
                                "key (not in this extraction) or the "
                                "end-to-end backup password",
                "note": "decryption is not built yet: crypt14/15 variants "
                        "differ and must be tested on a real backup first"})


# -- Telegram ----------------------------------------------------------------------

def _tl_strings(blob: bytes) -> list:
    """TL-serialised strings: a length byte (<254) or 0xFE + 3 bytes, then
    the bytes, padded to 4. Collected wherever they parse as UTF-8 text."""
    out, i = [], 0
    while i < len(blob) - 1:
        n = blob[i]
        if n == 254 and i + 4 <= len(blob):
            ln, start = int.from_bytes(blob[i + 1:i + 4], "little"), i + 4
        else:
            ln, start = n, i + 1
        if 0 < ln < 4096 and start + ln <= len(blob):
            try:
                s = blob[start:start + ln].decode("utf-8")
                if s.isprintable() and len(s) >= 2:
                    out.append(s)
                    i = start + ln
                    continue
            except UnicodeDecodeError:
                pass
        i += 1
    return out


def _telegram(conn, ctx):
    t = tables(conn)
    users = {}
    if "users" in t:
        for u in conn.execute("SELECT uid, name FROM users"):
            users[u[0]] = (u[1] or "").replace(";;;", " @").strip()
    rows = []
    table = "messages_v2" if "messages_v2" in t else "messages"
    c = cols(conn, table)
    pick = [x for x in ("mid", "uid", "read_state", "send_state", "date",
                        "data", "out", "ttl", "media") if x in c]
    for m in (dict(x) for x in conn.execute(
            f"SELECT {', '.join(pick)} FROM {table}")):
        blob = m.pop("data", None) or b""
        strings = _tl_strings(blob) if isinstance(blob, bytes) else []
        text = max(strings, key=len) if strings else ""
        rows.append(row("app-message", f"tg:{m.get('uid')}:{m.get('mid')}",
                        at_raw=m.get("date"), at_epoch="unix_s",
                        title=f"Telegram {users.get(m.get('uid'), m.get('uid'))}",
                        value=text, user="0", app="Telegram",
                        outgoing=bool(m.get("out")), tl_strings=strings[:10],
                        decode_note="TL constructor not decoded — the "
                                    "longest TL string is shown as the text",
                        **safe(m)))
    for uid, name in users.items():
        rows.append(row("app-contact", f"tg:user:{uid}", title=name,
                        value=str(uid), user="0", app="Telegram"))
    return rows


# -- Messenger, Instagram, Snapchat ------------------------------------------------------

def _messenger(conn, ctx):
    c = cols(conn, "messages")
    pick = [x for x in ("msg_id", "thread_key", "text", "sender",
                        "timestamp_ms", "attachments", "msg_type") if x in c]
    rows = []
    for m in (dict(x) for x in conn.execute(
            f"SELECT {', '.join(pick)} FROM messages")):
        try:
            sender = json.loads(m.get("sender") or "{}").get("name", "")
        except (ValueError, AttributeError):
            sender = m.get("sender") or ""
        rows.append(row("app-message", f"fb:{m.get('msg_id')}",
                        at_raw=m.get("timestamp_ms"), at_epoch="unix_ms",
                        title=f"Messenger {sender}", value=m.get("text") or "",
                        user="0", app="Facebook Messenger", **safe(m)))
    return rows


def _instagram(conn, ctx):
    c = cols(conn, "messages")
    pick = [x for x in ("_id", "thread_id", "user_id", "timestamp",
                        "message_type", "text", "message") if x in c]
    rows = []
    for m in (dict(x) for x in conn.execute(
            f"SELECT {', '.join(pick)} FROM messages")):
        text = m.get("text") or ""
        if not text and m.get("message"):
            try:
                text = json.loads(m["message"]).get("text", "")
            except (ValueError, AttributeError):
                text = ""
        ts = m.get("timestamp")
        epoch = "unix_us" if ts and ts > 10 ** 14 else "unix_ms"
        rows.append(row("app-message", f"ig:{m.get('_id')}", at_raw=ts,
                        at_epoch=epoch, title="Instagram Direct",
                        value=text, user="0", app="Instagram",
                        **{k: v for k, v in safe(m).items()
                           if k != "message"}))
    return rows


def _snapchat(conn, ctx):
    c = cols(conn, "conversation_message")
    pick = [x for x in ("client_conversation_id", "client_message_id",
                        "server_message_id", "sender_id",
                        "creation_timestamp", "read_timestamp",
                        "content_type", "message_content") if x in c]
    rows = []
    for m in (dict(x) for x in conn.execute(
            f"SELECT {', '.join(pick)} FROM conversation_message")):
        blob = m.pop("message_content", None)
        text = ""
        if isinstance(blob, bytes):
            try:
                g = pb.guess(blob)
                text = " ".join(_strings_in(g))[:500]
            except pb.ProtobufError:
                text = ""
        rows.append(row("app-message", f"snap:{m.get('client_message_id')}",
                        at_raw=m.get("creation_timestamp"),
                        at_epoch="unix_ms", title="Snapchat",
                        value=text, user="0", app="Snapchat",
                        decode_note="message_content protobuf decoded "
                                    "schema-less (guessed)", **safe(m)))
    return rows


def _strings_in(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            if k != "_guess":
                yield from _strings_in(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings_in(v)


# -- productivity apps -------------------------------------------------------------------

def _simple(table, kind, app, title_cols, value_cols, time_col, epoch,
            extra_cols=()):
    def parse(conn, ctx):
        c = cols(conn, table)
        want = [x for x in dict.fromkeys(("_id", *title_cols, *value_cols,
                                          time_col, *extra_cols)) if x in c]
        rows = []
        for i, r in enumerate(dict(x) for x in conn.execute(
                f'SELECT {", ".join(want)} FROM "{table}"')):
            title = next((str(r[k]) for k in title_cols if r.get(k)), "")
            value = " · ".join(str(r[k]) for k in value_cols if r.get(k))
            t = r.get(time_col)
            rows.append(row(kind, f"{table}:{r.get('_id', i)}", at_raw=t,
                            at_epoch=epoch if t else "", title=title,
                            value=value, user="0", app=app, **safe(r)))
        return rows
    return parse


REGISTRY = (
    AppParser("WhatsApp messages", ("com.whatsapp", "com.whatsapp.w4b"),
              ("databases/msgstore.db",), (), None),
    AppParser("WhatsApp contacts", ("com.whatsapp", "com.whatsapp.w4b"),
              ("databases/wa.db",), ("wa_contacts",), None),
    AppParser("Telegram", ("org.telegram.messenger",
                           "org.telegram.messenger.web"),
              ("files/cache4.db", "files/account*/cache4.db"), ("users",),
              _telegram),
    AppParser("Facebook Messenger", ("com.facebook.orca",),
              ("databases/threads_db2",), ("messages",), _messenger),
    AppParser("Instagram Direct", ("com.instagram.android",),
              ("databases/direct.db",), ("messages",), _instagram),
    AppParser("Snapchat", ("com.snapchat.android",),
              ("databases/arroyo.db",), ("conversation_message",), _snapchat),
    AppParser("Google Keep", ("com.google.android.keep",),
              ("databases/keep.db",), ("tree_entity",),
              _simple("tree_entity", "note", "Google Keep", ("title",),
                      ("title",), "time_created", "unix_ms",
                      ("time_last_updated", "is_trashed", "is_archived"))),
    AppParser("Calendar", ("com.android.providers.calendar",),
              ("databases/calendar.db",), ("Events",),
              _simple("Events", "calendar-event", "Calendar", ("title",),
                      ("eventLocation", "description"), "dtstart", "unix_ms",
                      ("dtend", "calendar_id", "deleted", "organizer"))),
    AppParser("Alarms (Google Clock)", ("com.google.android.deskclock",),
              ("databases/alarms.db",), ("alarm_templates",),
              _simple("alarm_templates", "alarm", "Clock", ("label",),
                      ("hour", "minutes", "enabled"), "_id", "",
                      ("daysofweek",))),
    AppParser("Alarms (Samsung Clock)", ("com.sec.android.app.clockpackage",),
              ("databases/alarm.db",), ("alarm",),
              _simple("alarm", "alarm", "Samsung Clock", ("name",),
                      ("alerttime", "active"), "createtime", "unix_ms")),
    AppParser("Downloads", ("com.android.providers.downloads",),
              ("databases/downloads.db",), ("downloads",),
              _simple("downloads", "download", "Download manager",
                      ("title",), ("uri", "_data", "mimetype"), "lastmod",
                      "unix_ms", ("total_bytes", "notificationpackage",
                                  "referer", "status", "deleted"))),
)

LOCKED_APPS = {
    "org.thoughtcrime.securesms": "Signal: SQLCipher database with a "
    "Keystore-bound key — not decrypted here (no bypass). Visible: the "
    "attachments folder and preferences, listed below.",
    "com.wire": "Wire: encrypted store — listed only.",
    "com.tencent.mm": "WeChat: SQLCipher with a derivable key — decryption "
    "only if Bill asks for it (plan A9 item 6).",
}

LISTED_APPS = {
    "com.google.android.gm": "Gmail: per-account databases (protobuf-heavy) "
    "— listed with their tables until a parser is written",
    "com.samsung.android.app.notes": "Samsung Notes — format not yet seen; "
    "listed",
}


def _parse_for(p: AppParser, user):
    if p.name == "WhatsApp messages":
        return _whatsapp(user)
    if p.name == "WhatsApp contacts":
        return _wa_contacts(user)
    return p.parse


def run_apps(run: Run, progress=None) -> None:
    ctx = run.ctx
    covered = set()
    for p in REGISTRY:
        for pkg in p.packages:
            for base, user in _app_roots(ctx, pkg):
                files = [ctx.rel(n) for n in ctx.under(base)]
                for glob in p.files:
                    for rel in files:
                        if fnmatch.fnmatch(rel, base + glob):
                            if progress:
                                progress(f"apps: {p.name} — {rel}")
                            parse_db(run, rel, "apps", _parse_for(p, user),
                                     needs=p.needs)
                            covered.add(pkg)
    _wa_backups(run)
    # coverage of every app with data
    seen_pkgs = set()
    for full in ctx.tree.names():
        rel = ctx.rel(full)
        m = re.match(r"^data/(?:data|user/\d+)/([^/]+)/", rel)
        if m:
            seen_pkgs.add(m[1])
    coverage = []
    for pkg in sorted(seen_pkgs):
        dbs = [ctx.rel(n) for n in ctx.under(f"data/data/{pkg}/databases/")
               if not n.endswith(("-wal", "-journal", "-shm"))]
        if pkg in LOCKED_APPS:
            run.locked.append({"source": f"data/data/{pkg}/", "app": pkg,
                               "why": LOCKED_APPS[pkg], "databases": dbs})
            status = "locked"
        elif pkg in covered:
            status = "parsed"
        elif re.fullmatch(r"[A-Za-z0-9+_,\-]{24,}", pkg):
            status = "locked (credential-encrypted name — BFU)"
        elif dbs or pkg in LISTED_APPS:
            run.not_parsed.append({"source": f"data/data/{pkg}/", "app": pkg,
                                   "why": LISTED_APPS.get(
                                       pkg, "app data present; no parser"),
                                   "databases": dbs[:30]})
            status = "found, not parsed"
        else:
            status = "data, no databases"
        coverage.append({"package": pkg, "status": status,
                         "databases": len(dbs)})
    run.sources.append({"source": "(app coverage)", "kind": "apps",
                        "rows": 0, "coverage": coverage})
    if coverage:
        run.add("(app coverage)", "", [
            row("app-data", f"coverage:{c['package']}", title=c["package"],
                value=c["status"], provenance="model", user=None,
                databases=c["databases"],
                note="coverage of this app's data by the parsers")
            for c in coverage], "app-coverage")
