# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Communications (DFW_android_ingestion.md A5, §5.2).

SMS and MMS (`mmssms.db` — parts and their attachment files linked to the
archive member they came from), Google Messages incl. RCS (`bugle_db`),
Samsung Messages (recognised by schema), call logs (AOSP `calllog.db`, the
old `contacts2.db` `calls`, Samsung `logs.db`), contacts (with the deletion
markers the provider keeps), voicemail, call recordings, and notification
history — often the only trace of messages from apps that cannot be opened.

Epochs: SMS `date`/`date_sent` Unix ms; **MMS `pdu.date` Unix SECONDS**;
call `date` Unix ms with `duration` in seconds; bugle timestamps Unix ms.
"""

from __future__ import annotations

import logging
import re

from . import pbtypes
from .store import Run, candidates, cols, parse_db, row, safe, tables

log = logging.getLogger(__name__)

SMS_TYPES = {1: "received", 2: "sent", 3: "draft", 4: "outbox", 5: "failed",
             6: "queued"}
MMS_BOX = {1: "received", 2: "sent", 3: "draft", 4: "outbox"}
ADDR_TYPES = {137: "from", 151: "to", 130: "bcc", 129: "cc"}
CALL_TYPES = {1: "incoming", 2: "outgoing", 3: "missed", 4: "voicemail",
              5: "rejected", 6: "blocked", 7: "answered elsewhere"}


def _pick(conn, table, *names):
    have = cols(conn, table)
    return [n for n in names if n in have]


# -- SMS / MMS ------------------------------------------------------------------

def _mmssms(user):
    def parse(conn, ctx):
        rows = []
        t = tables(conn)
        if "sms" in t:
            c = _pick(conn, "sms", "_id", "thread_id", "address", "person",
                      "date", "date_sent", "read", "seen", "status", "type",
                      "subject", "body", "service_center", "sub_id",
                      "creator", "locked", "error_code", "deletable",
                      "hidden", "reserved")
            for r in conn.execute(f"SELECT {', '.join(c)} FROM sms"):
                r = dict(r)
                direction = SMS_TYPES.get(r.get("type"), str(r.get("type")))
                rows.append(row(
                    "sms", f"sms:{r['_id']}", at_raw=r.get("date"),
                    at_epoch="unix_ms", title=f"{direction} "
                    f"{r.get('address') or ''}", value=r.get("body") or "",
                    user=user, direction=direction,
                    sent_utc_raw=r.get("date_sent"), **safe(r)))
        if "threads" in t:
            c = _pick(conn, "threads", "_id", "date", "message_count",
                      "recipient_ids", "snippet", "read", "archived",
                      "has_attachment")
            for r in conn.execute(f"SELECT {', '.join(c)} FROM threads"):
                r = dict(r)
                rows.append(row("conversation", f"thread:{r['_id']}",
                                at_raw=r.get("date"), at_epoch="unix_ms",
                                title=f"thread {r['_id']}",
                                value=r.get("snippet") or "", user=user,
                                source_app="SMS/MMS provider", **safe(r)))
        if "pdu" in t:
            addrs: dict = {}
            if "addr" in t:
                for a in conn.execute("SELECT msg_id, address, type FROM addr"):
                    addrs.setdefault(a["msg_id"], []).append(
                        {"address": a["address"],
                         "role": ADDR_TYPES.get(a["type"], a["type"])})
            parts: dict = {}
            if "part" in t:
                pc = _pick(conn, "part", "_id", "mid", "seq", "ct", "name",
                           "fn", "cl", "_data", "text")
                for p in conn.execute(f"SELECT {', '.join(pc)} FROM part"):
                    parts.setdefault(p["mid"], []).append(dict(p))
            c = _pick(conn, "pdu", "_id", "thread_id", "date", "date_sent",
                      "msg_box", "read", "sub", "m_id", "m_type", "ct_t",
                      "sub_id", "creator", "locked")
            for r in conn.execute(f"SELECT {', '.join(c)} FROM pdu"):
                r = dict(r)
                mid = r["_id"]
                text = " ".join(p.get("text") or "" for p in parts.get(mid, [])
                                if (p.get("ct") or "").startswith("text/"))
                box = MMS_BOX.get(r.get("msg_box"), str(r.get("msg_box")))
                who = [a["address"] for a in addrs.get(mid, [])
                       if a["role"] == ("from" if box == "received" else "to")]
                rows.append(row(
                    "mms", f"pdu:{mid}", at_raw=r.get("date"),
                    at_epoch="unix_s", title=f"{box} {', '.join(who)}",
                    value=text or (r.get("sub") or ""), user=user,
                    direction=box, addresses=addrs.get(mid, []),
                    part_count=len(parts.get(mid, [])), **safe(r)))
                for p in parts.get(mid, []):
                    if (p.get("ct") or "") in ("application/smil",
                                               "text/plain"):
                        continue
                    member = _part_member(ctx, p.get("_data"))
                    rows.append(row(
                        "mms-part", f"part:{p['_id']}", at_raw=r.get("date"),
                        at_epoch="unix_s", title=p.get("ct") or "",
                        value=p.get("name") or p.get("fn") or p.get("cl")
                        or "", user=user, message_ref=f"pdu:{mid}",
                        attachment_member=member,
                        attachment_present=bool(member),
                        device_path=p.get("_data"), **{k: v for k, v in
                                                        p.items() if k not in
                                                        ("_data", "text")}))
        return rows
    return parse


def _part_member(ctx, device_path):
    """`/data/user_de/0/…/app_parts/PART_1` → the member in this evidence."""
    if not device_path:
        return None
    rel = device_path.lstrip("/")
    rel = re.sub(r"^data/user/0/", "data/data/", rel)
    for cand in (rel, re.sub(r"^data/data/", "data/user_de/0/", rel)):
        if ctx.exists(cand):
            return ctx.full(cand)
    base = device_path.rsplit("/", 1)[-1]
    hits = [h for h in ctx.find_named(base) if "app_parts" in h]
    return hits[0] if len(hits) == 1 else None


# -- Google Messages (bugle_db) ------------------------------------------------

def _bugle(user):
    def parse(conn, ctx):
        t = tables(conn)
        people = {}
        if "participants" in t:
            pc = _pick(conn, "participants", "_id", "normalized_destination",
                       "display_destination", "full_name", "first_name")
            for p in conn.execute(f"SELECT {', '.join(pc)} FROM participants"):
                people[p["_id"]] = dict(p)
        parts: dict = {}
        if "parts" in t:
            pc = _pick(conn, "parts", "_id", "message_id", "text",
                       "content_type", "uri", "file_size_bytes", "width",
                       "height")
            for p in conn.execute(f"SELECT {', '.join(pc)} FROM parts"):
                parts.setdefault(p["message_id"], []).append(dict(p))
        rows = []
        if "conversations" in t:
            cc = _pick(conn, "conversations", "_id", "name", "snippet_text",
                       "sort_timestamp", "archive_status", "participant_count",
                       "conv_type", "rcs_group_id")
            for c in conn.execute(f"SELECT {', '.join(cc)} FROM conversations"):
                c = dict(c)
                rows.append(row("conversation", f"bugle-conv:{c['_id']}",
                                at_raw=c.get("sort_timestamp"),
                                at_epoch="unix_ms", title=c.get("name") or "",
                                value=c.get("snippet_text") or "", user=user,
                                source_app="Google Messages", **safe(c)))
        mc = _pick(conn, "messages", "_id", "conversation_id", "sender_id",
                   "received_timestamp", "sent_timestamp", "message_status",
                   "message_protocol", "seen", "read", "rcs_message_id",
                   "expired_timestamp")
        for m in conn.execute(f"SELECT {', '.join(mc)} FROM messages"):
            m = dict(m)
            who = people.get(m.get("sender_id"), {})
            ps = parts.get(m["_id"], [])
            text = " ".join(p.get("text") or "" for p in ps
                            if (p.get("content_type") or "").startswith("text"))
            proto = m.get("message_protocol")
            kind = {0: "sms", 1: "mms"}.get(proto, "rcs-message")
            ts = m.get("received_timestamp") or m.get("sent_timestamp")
            rows.append(row(
                kind, f"bugle:{m['_id']}", at_raw=ts, at_epoch="unix_ms",
                title=who.get("full_name") or who.get("display_destination")
                or "", value=text, user=user, source_app="Google Messages",
                sender=who, protocol=proto,
                attachments=[{k: p.get(k) for k in ("content_type", "uri",
                                                    "file_size_bytes")}
                             for p in ps if not (p.get("content_type") or "")
                             .startswith("text")], **safe(m)))
        return rows
    return parse


# -- calls ---------------------------------------------------------------------

def _calls(user, table="calls", source="AOSP call log"):
    def parse(conn, ctx):
        c = _pick(conn, table, "_id", "number", "date", "duration", "type",
                  "name", "numbertype", "numberlabel", "countryiso",
                  "geocoded_location", "is_read", "new", "presentation",
                  "subscription_id", "phone_account_address", "features",
                  "voicemail_uri", "transcription", "data_usage", "logtype",
                  "m_subject", "m_content", "call_out_duration")
        rows = []
        for r in conn.execute(f"SELECT {', '.join(c)} FROM {table}"):
            r = dict(r)
            kind = CALL_TYPES.get(r.get("type"), f"type {r.get('type')}")
            rows.append(row(
                "voicemail" if r.get("type") == 4 else "call",
                f"{table}:{r['_id']}", at_raw=r.get("date"),
                at_epoch="unix_ms", title=f"{kind} {r.get('number') or ''}",
                value=f"{r.get('duration') or 0} s"
                + (f" · {r['name']}" if r.get("name") else ""), user=user,
                direction=kind, source_app=source, duration_s=r.get("duration"),
                **safe(r)))
        return rows
    return parse


# -- contacts ----------------------------------------------------------------------

def _contacts(user):
    def parse(conn, ctx):
        t = tables(conn)
        mimes = {m["_id"]: m["mimetype"] for m in conn.execute(
            "SELECT _id, mimetype FROM mimetypes")} if "mimetypes" in t else {}
        accounts = {}
        if "accounts" in t:
            ac = _pick(conn, "accounts", "_id", "account_name", "account_type")
            accounts = {a["_id"]: dict(a) for a in conn.execute(
                f"SELECT {', '.join(ac)} FROM accounts")}
        data: dict = {}
        if "data" in t:
            for d in conn.execute("SELECT raw_contact_id, mimetype_id, data1, "
                                  "data2, data3 FROM data"):
                kind = mimes.get(d["mimetype_id"], "").rsplit("/", 1)[-1]
                data.setdefault(d["raw_contact_id"], {}).setdefault(
                    kind, []).append(d["data1"])
        rc = _pick(conn, "raw_contacts", "_id", "account_id", "deleted",
                   "display_name", "times_contacted", "last_time_contacted",
                   "starred", "contact_id", "sourceid", "dirty")
        rows = []
        for r in conn.execute(f"SELECT {', '.join(rc)} FROM raw_contacts"):
            r = dict(r)
            d = data.get(r["_id"], {})
            acct = accounts.get(r.get("account_id"), {})
            last = r.get("last_time_contacted")
            rows.append(row(
                "contact", f"raw_contact:{r['_id']}", at_raw=last or None,
                at_epoch="unix_ms" if last else "",
                title=r.get("display_name") or "(no name)",
                value=", ".join((d.get("phone_v2") or []) +
                                (d.get("email_v2") or [])),
                user=user, phones=d.get("phone_v2", []),
                emails=d.get("email_v2", []),
                organisation=d.get("organization", []),
                notes=d.get("note", []), account=acct,
                marked_deleted=bool(r.get("deleted")), **safe(r)))
        if "deleted_contacts" in t:
            for r in conn.execute("SELECT contact_id, "
                                  "contact_deleted_timestamp FROM "
                                  "deleted_contacts"):
                rows.append(row("contact", f"deleted:{r[0]}", at_raw=r[1],
                                at_epoch="unix_ms",
                                title=f"contact {r[0]} DELETED",
                                value="deletion marker kept by the provider",
                                user=user, marked_deleted=True,
                                contact_id=r[0]))
        return rows
    return parse


# -- notification history -----------------------------------------------------------

def _notifications(user):
    def parse(data, ctx):
        out = []
        for i, n in enumerate(pbtypes.notification_history(data)):
            out.append(row("notification", f"n:{i}",
                           at_raw=n["posted_time_ms"], at_epoch="unix_ms",
                           title=f"{n['package']}: {n['title']}",
                           value=n["text"], user=user, **safe(n)))
        return out
    return parse


# -- media-side comms evidence --------------------------------------------------------

def _recordings(run: Run):
    ctx = run.ctx
    rows = []
    for u in ctx.users:
        for sub in ("Recordings/Call/", "Call/", "Recordings/Voice Recorder/",
                    "Sounds/", "Music/Recordings/"):
            for full in ctx.under(f"data/media/{u}/{sub}"):
                rel = ctx.rel(full)
                rows.append(row(
                    "voicemail" if "Call" not in sub else "call",
                    f"recording:{rel}", title=rel.rsplit("/", 1)[-1],
                    value="call recording" if "Call" in sub
                    else "voice recording", provenance="fs", user=u,
                    path=rel, member=full, size=ctx.tree.size(full),
                    recording=True,
                    note="send to the audio tools: transcript, voice "
                         "comparison"))
    if rows:
        run.add("data/media/", "", rows, "recordings")


# -- the run --------------------------------------------------------------------------

def run_comms(run: Run, progress=None) -> None:
    ctx = run.ctx

    def step(label):
        if progress:
            progress(f"comms: {label}")

    step("SMS/MMS")
    for rel, u in candidates(ctx, [
            "data/user_de/{u}/com.android.providers.telephony/databases/"
            "mmssms.db",
            "data/data/com.android.providers.telephony/databases/mmssms.db"]):
        parse_db(run, rel, "messages", _mmssms(u or "0"), needs=("sms",))
    step("Google Messages / RCS")
    for rel, u in candidates(ctx, [
            "data/data/com.google.android.apps.messaging/databases/bugle_db",
            "data/user/{u}/com.google.android.apps.messaging/databases/"
            "bugle_db"]):
        parse_db(run, rel, "messages", _bugle(u or "0"),
                 needs=("messages",))
    step("Samsung Messages")
    sm_dirs = ["data/data/com.samsung.android.messaging/databases/"] + [
        f"data/user_de/{u}/com.samsung.android.messaging/databases/"
        for u in ctx.users]                  # message_content.db (real zip)
    for full in [f for d in sm_dirs for f in ctx.under(d)]:
        rel = ctx.rel(full)
        if rel.endswith(("-wal", "-journal", "-shm")):
            continue
        # recognised by schema: an SMS-provider-shaped DB is parsed as one;
        # anything else is listed, with its tables, as found-not-parsed
        parse_db(run, rel, "messages", _mmssms("0"), needs=("sms",))
    step("calls")
    for rel, u in candidates(ctx, [
            "data/data/com.android.providers.contacts/databases/calllog.db",
            "data/user/{u}/com.android.providers.contacts/databases/"
            "calllog.db",
            # Samsung moves the provider (real S21 zip, A0)
            "data/data/com.samsung.android.providers.contacts/databases/"
            "calllog.db",
            "data/user/{u}/com.samsung.android.providers.contacts/databases/"
            "calllog.db"]):
        parse_db(run, rel, "calls", _calls(u or "0"), needs=("calls",))
    # the device-encrypted shadow copy, readable before first unlock
    for rel, u in candidates(ctx, [
            "data/user_de/{u}/com.android.providers.contacts/databases/"
            "calllog_shadow.db",
            "data/user_de/{u}/com.samsung.android.providers.contacts/"
            "databases/calllog_shadow.db"]):
        parse_db(run, rel, "calls", _calls(u or "0", "calls",
                                           "call log DE shadow"),
                 needs=("calls",))
    for rel, u in candidates(ctx, [
            "data/data/com.sec.android.provider.logsprovider/databases/"
            "logs.db"]):
        parse_db(run, rel, "calls", _calls(u or "0", "logs",
                                           "Samsung logs provider"),
                 needs=("logs",))
    step("contacts")
    for rel, u in candidates(ctx, [
            "data/data/com.android.providers.contacts/databases/contacts2.db",
            "data/user/{u}/com.android.providers.contacts/databases/"
            "contacts2.db",
            "data/data/com.samsung.android.providers.contacts/databases/"
            "contacts2.db",
            "data/user/{u}/com.samsung.android.providers.contacts/databases/"
            "contacts2.db"]):
        parse_db(run, rel, "contacts", _contacts(u or "0"),
                 needs=("raw_contacts",))
        # Android < 7 kept calls inside contacts2.db
        parse_db(run, rel, "calls", _calls(u or "0", "calls",
                                           "contacts2.db (pre-7)"),
                 needs=("calls",), optional=True)
    for full in (ctx.under("data/data/com.android.providers.contacts/files/")
                 + ctx.under("data/data/com.samsung.android.providers."
                             "contacts/files/")):
        if "voicemail" in full.lower():
            run.add(ctx.rel(full), "", [row(
                "voicemail", f"file:{ctx.rel(full)}", title="voicemail audio",
                value=ctx.rel(full), provenance="fs", user="0",
                member=full, size=ctx.tree.size(full))], "voicemail")
    _recordings(run)
    step("notification history")
    from .store import parse_file
    for u in ctx.users:
        for full in ctx.under(f"data/system_ce/{u}/notification_history/"
                              "history/"):
            parse_file(run, ctx.rel(full), "notifications", _notifications(u))
