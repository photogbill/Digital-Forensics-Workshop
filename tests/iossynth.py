"""A synthetic iOS FULL FILE SYSTEM (iOS 17-shaped), built by script — never
real evidence. Shapes from the published literature; the real Dexter King
extraction will correct them (DFW_ios_ffs_ingestion.md I0)."""

from __future__ import annotations

import plistlib
import zipfile

from androidsynth import sqlite_bytes

PREFIX = "filesystem1/"
SAFARI_UUID = "6A2B6E1C-1D2E-4F3A-9B8C-7D6E5F4A3B2C"
NOTES_UUID = "11111111-2222-3333-4444-555555555555"
T = 726_000_000                      # seconds since 2001 (≈ 2024-01)


def typedstream(text: str) -> bytes:
    """An NSAttributedString archive as iOS writes into attributedBody."""
    raw = text.encode("utf-8")
    n = (bytes([len(raw)]) if len(raw) < 0x80 else
         b"\x81" + len(raw).to_bytes(2, "little"))
    return (b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84"
            b"\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92"
            b"\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + n + raw +
            b"\x86\x84\x02iI\x01\x05\x92\x84\x84\x84\x0cNSDictionary\x00")


def files() -> dict:
    f = {}
    f["System/Library/CoreServices/SystemVersion.plist"] = plistlib.dumps(
        {"ProductName": "iPhone OS", "ProductVersion": "17.6.1",
         "ProductBuildVersion": "21G93"})
    f["private/var/root/Library/Lockdown/data_ark.plist"] = plistlib.dumps(
        {"-DeviceName": "Dexter's iPhone",
         "com.apple.international-TimeZone": "America/New_York"},
        fmt=plistlib.FMT_BINARY)
    long_text = "meet at the dock at 9, bring the case " * 5      # > 127 bytes
    f["private/var/mobile/Library/SMS/sms.db"] = sqlite_bytes(
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, "
        "text TEXT, attributedBody BLOB, handle_id INTEGER, service TEXT, "
        "date INTEGER, date_read INTEGER, date_delivered INTEGER, "
        "is_from_me INTEGER, is_read INTEGER, cache_has_attachments INTEGER, "
        "associated_message_type INTEGER, associated_message_guid TEXT, "
        "date_edited INTEGER, date_retracted INTEGER);"
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, "
        "service TEXT);"
        "CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, guid TEXT, "
        "chat_identifier TEXT, display_name TEXT);"
        "CREATE TABLE chat_message_join (chat_id INTEGER, message_id "
        "INTEGER);"
        "CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, "
        "mime_type TEXT, transfer_name TEXT, total_bytes INTEGER, "
        "created_date INTEGER);"
        "CREATE TABLE message_attachment_join (message_id INTEGER, "
        "attachment_id INTEGER);",
        {"handle": [(1, "+15551234567", "iMessage"), (2, "+15559876543",
                                                      "SMS")],
         "chat": [(1, "iMessage;-;+15551234567", "+15551234567", ""),
                  (2, "iMessage;+;chat123", "chat123", "Dock crew")],
         "message": [
             (1, "G1", "plain text", None, 1, "iMessage", T * 10**9, 0, 0, 0,
              1, 0, 0, None, 0, 0),
             (2, "G2", None, typedstream("only in the blob"), 1, "iMessage",
              (T + 60) * 10**9, 0, 0, 1, 1, 0, 0, None, 0, 0),
             (3, "G3", None, typedstream(long_text), 2, "SMS",
              (T + 120) * 10**9, 0, 0, 0, 0, 0, 0, None, 0, 0),
             (4, "G4", None, None, 1, "iMessage", (T + 180) * 10**9, 0, 0, 1,
              1, 0, 2000, "G1", 0, 0),
             (5, "G5", None, None, 1, "iMessage", (T + 240) * 10**9, 0, 0, 1,
              1, 0, 0, None, 0, (T + 250) * 10**9),
             (6, "G6", None, None, 1, "iMessage", (T + 300) * 10**9, 0, 0, 0,
              1, 1, 0, None, 0, 0)],
         "chat_message_join": [(1, 1), (1, 2), (2, 3), (1, 4), (1, 5),
                               (1, 6)],
         "attachment": [(1, "~/Library/SMS/Attachments/ab/12/IMG_0001.HEIC",
                         "image/heic", "IMG_0001.HEIC", 1234,
                         T + 300)],
         "message_attachment_join": [(6, 1)]})
    f["private/var/mobile/Library/SMS/Attachments/ab/12/IMG_0001.HEIC"] = \
        b"\x00\x00\x00\x18ftypheic"
    f["private/var/mobile/Library/CallHistoryDB/CallHistory.storedata"] = \
        sqlite_bytes(
            "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZDATE REAL, "
            "ZDURATION REAL, ZORIGINATED INTEGER, ZANSWERED INTEGER, "
            "ZADDRESS TEXT, ZSERVICE_PROVIDER TEXT);",
            {"ZCALLRECORD": [(1, T + 30.5, 61.0, 1, 1, "+15551234567",
                              "com.apple.Telephony")]})
    f["private/var/mobile/Library/AddressBook/AddressBook.sqlitedb"] = \
        sqlite_bytes(
            "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, "
            "Last TEXT, Organization TEXT, Note TEXT, CreationDate INTEGER, "
            "ModificationDate INTEGER);"
            "CREATE TABLE ABMultiValue (record_id INTEGER, value TEXT);",
            {"ABPerson": [(1, "Kevin", "Mallory", None, None, T, T)],
             "ABMultiValue": [(1, "+15551234567")]})
    sc = f"private/var/mobile/Containers/Data/Application/{SAFARI_UUID}/"
    f[sc + ".com.apple.mobile_container_manager.metadata.plist"] = \
        plistlib.dumps({"MCMMetadataIdentifier": "com.apple.mobilesafari"},
                       fmt=plistlib.FMT_BINARY)
    f[sc + "Library/Safari/History.db"] = sqlite_bytes(
        "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, "
        "visit_count INTEGER);"
        "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item "
        "INTEGER, visit_time REAL, title TEXT);",
        {"history_items": [(1, "https://example.org/tides", 2)],
         "history_visits": [(1, 1, T + 90.0, "Tide tables")]})
    ng = f"private/var/mobile/Containers/Shared/AppGroup/{NOTES_UUID}/"
    f[ng + ".com.apple.mobile_container_manager.metadata.plist"] = \
        plistlib.dumps({"MCMMetadataIdentifier": "group.com.apple.notes"})
    f[ng + "NoteStore.sqlite"] = sqlite_bytes("CREATE TABLE ZICNOTEDATA "
                                              "(Z_PK INTEGER);")
    f["private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db"] = \
        sqlite_bytes("CREATE TABLE ZOBJECT (Z_PK INTEGER);")
    f["private/var/Keychains/keychain-2.db"] = sqlite_bytes(
        "CREATE TABLE genp (rowid INTEGER PRIMARY KEY, data BLOB);")
    for i in range(3):
        f[f"private/var/mobile/Library/Preferences/p{i}.plist"] = \
            plistlib.dumps({"i": i})
    return f


def build_zip(path, prefix: str = PREFIX):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files().items():
            zf.writestr(prefix + name, data)
        zf.writestr("EXTRACTION_FFS.ufd", b"[General]\n")
    return path
