"""A synthetic Android extraction, built by script (never real evidence).

`files()` returns {relpath under the Android root: bytes}; `build_zip()`
wraps them under a vendor-style prefix, `build_folder()` writes them out.
Each phase of DFW_android_ingestion.md adds the fixtures it parses, so one
builder serves every Android test. SQLite fixtures are made with the
standard library in a temporary folder and read back as bytes.
"""

from __future__ import annotations

import sqlite3
import tempfile
import zipfile
from pathlib import Path

from forensics_workshop import protobuf as pb
from forensics_workshop.android import abx

PREFIX = "Samsung Galaxy/Dump/"


def _scratch() -> Path:
    """The engine repo's own scratch folder (never C:\\ or the profile)."""
    d = Path(__file__).resolve().parent.parent / "test_tmp"
    d.mkdir(exist_ok=True)
    return d
T0 = 1_700_000_000_000            # 2023-11-14T22:13:20Z, in ms


def _settings(pairs: dict) -> bytes:
    w = abx.Writer().start("settings").attr("version", 213)
    for i, (k, v) in enumerate(pairs.items(), 1):
        w.start("setting").attr("id", i).attr("name", k).attr("value", v)
        w.attr("package", "android").end("setting")
    return w.end("settings").done()


def _user(uid, name, utype, flags, created=T0 - 86_400_000):
    w = abx.Writer().start("user").attr("id", uid).attr("flags", flags)
    w.attr("type", utype).attr("created", created)
    w.attr("lastLoggedIn", T0)
    w.start("name").text(name).end("name")
    return w.end("user").done()


def sqlite_bytes(script: str, rows: dict | None = None) -> bytes:
    """Run `script` (DDL) and insert `rows` {table: [tuple, …]} in a fresh
    database; return its bytes (rollback journal mode, no sidecars)."""
    with tempfile.TemporaryDirectory(dir=_scratch()) as d:
        p = Path(d) / "x.db"
        conn = sqlite3.connect(p)
        conn.executescript(script)
        for table, values in (rows or {}).items():
            for v in values:
                conn.execute(f"INSERT INTO {table} VALUES "
                             f"({', '.join('?' for _ in v)})", v)
        conn.commit()
        conn.close()
        return p.read_bytes()


def sqlite_wal(script: str, rows: dict, wal_rows: dict) -> tuple:
    """A database whose `wal_rows` exist ONLY in its write-ahead log.
    Returns (db bytes, wal bytes)."""
    with tempfile.TemporaryDirectory(dir=_scratch()) as d:
        p = Path(d) / "x.db"
        conn = sqlite3.connect(p)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.executescript(script)
        for table, values in rows.items():
            for v in values:
                conn.execute(f"INSERT INTO {table} VALUES "
                             f"({', '.join('?' for _ in v)})", v)
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for table, values in wal_rows.items():
            for v in values:
                conn.execute(f"INSERT INTO {table} VALUES "
                             f"({', '.join('?' for _ in v)})", v)
        conn.commit()
        db, wal = p.read_bytes(), Path(str(p) + "-wal").read_bytes()
        conn.close()
        return db, wal


def files() -> dict:
    f: dict = {}
    f["system/build.prop"] = (
        b"ro.product.system.manufacturer=samsung\n"
        b"ro.build.version.release=13\nro.build.version.sdk=33\n"
        b"ro.build.version.security_patch=2023-10-01\n"
        b"ro.build.fingerprint=samsung/r9qxxx/r9q:13/TP1A/G990BXXU5DWJ1:user/"
        b"release-keys\nro.build.version.oneui=50101\n")
    f["vendor/build.prop"] = (b"ro.product.vendor.manufacturer=samsung\n"
                              b"ro.product.vendor.model=SM-G990B\n"
                              b"ro.product.model=SM-G990B\n"
                              b"ro.product.manufacturer=samsung\n")
    f["data/system/users/userlist.xml"] = (
        abx.Writer().start("users").attr("nextSerialNumber", 151)
        .start("user").attr("id", 0).end("user")
        .start("user").attr("id", 150).end("user").end("users").done())
    f["data/system/users/0.xml"] = _user(0, "Owner",
                                         "android.os.usertype.full.SYSTEM",
                                         0xC13)
    f["data/system/users/150.xml"] = _user(
        150, "Secure Folder", "android.os.usertype.profile.MANAGED", 0x1030)
    # real S21 zip (A0): Samsung SDP keys in a numbered folder that is NOT a user
    f["data/system/users/1000/SdpUser1000.xml"] = b"<sdp/>"
    f["data/system/users/1000/SDPK_sym"] = b"\x00" * 16
    f["data/system/users/0/settings_global.xml"] = _settings(
        {"device_name": "Galaxy S21 FE", "adb_enabled": "1",
         "auto_time": "1"})
    f["data/system/users/0/settings_secure.xml"] = _settings(
        {"bluetooth_name": "Bill's S21", "android_id": "a1b2c3d4e5f60718"})
    f["data/property/persistent_properties"] = pb.enc_field(
        1, pb.enc_field(1, "persist.sys.timezone")
        + pb.enc_field(2, "America/New_York"))
    f["data/misc/vold/user_keys/ce/0/current/encrypted_key"] = b"\x00" * 32
    f["data/misc/bootstat/factory_reset"] = b"1690000000"
    f["data/adb/magisk/magisk64"] = b"\x7fELF"
    f["data/data/com.whatsapp/shared_prefs/prefs.xml"] = (
        b"<map><string name='push_name'>Bill</string></map>")
    f["data/media/0/DCIM/Camera/20231114_120000.jpg"] = b"\xff\xd8\xff\xe0"
    f["data/user_de/150/com.android.settings/x"] = b"x"
    f.update(system_files())
    f.update(comms_files())
    f.update(life_files())
    f.update(web_files())
    f.update(recover_files())
    f.update(app_files())
    return f


def _tl_string(s: str) -> bytes:
    b = s.encode("utf-8")
    out = bytes([len(b)]) + b
    return out + b"\x00" * (-len(out) % 4)


def app_files() -> dict:
    """A9 fixtures."""
    f: dict = {}
    wa = "data/data/com.whatsapp/"
    f[wa + "databases/msgstore.db"] = sqlite_bytes(
        "CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, "
        "raw_string TEXT);"
        "CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, "
        "subject TEXT);"
        "CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, "
        "from_me INTEGER, key_id TEXT, sender_jid_row_id INTEGER, timestamp "
        "INTEGER, message_type INTEGER, text_data TEXT);"
        "CREATE TABLE message_media (message_row_id INTEGER, file_path TEXT, "
        "mime_type TEXT, file_size INTEGER, media_caption TEXT);"
        "CREATE TABLE call_log (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, "
        "from_me INTEGER, timestamp INTEGER, duration INTEGER, video_call "
        "INTEGER);",
        {"jid": [(1, "15555550111", "s.whatsapp.net",
                  "15555550111@s.whatsapp.net")],
         "chat": [(1, 1, None)],
         "message": [(1, 1, 0, "K1", 0, T0, 0, "bring the boat"),
                     (2, 1, 1, "K2", 0, T0 + 10, 1, None)],
         "message_media": [(2, "Media/WhatsApp Images/IMG-1.jpg",
                            "image/jpeg", 4, "the dock")],
         "call_log": [(1, 1, 1, T0 - 50_000, 42, 1)]})
    f["data/media/0/Android/media/com.whatsapp/WhatsApp/Media/"
      "WhatsApp Images/IMG-1.jpg"] = b"\xff\xd8\xff\xe0"
    f[wa + "databases/wa.db"] = sqlite_bytes(
        "CREATE TABLE wa_contacts (_id INTEGER PRIMARY KEY, jid TEXT, number "
        "TEXT, display_name TEXT);",
        {"wa_contacts": [(1, "15555550111@s.whatsapp.net", "+15555550111",
                          "Alice")]})
    f[wa + "files/key"] = b"\x00" * 158
    f["data/media/0/Android/media/com.whatsapp/WhatsApp/Databases/"
      "msgstore.db.crypt15"] = b"\x00" * 64
    f["data/data/org.telegram.messenger/files/cache4.db"] = sqlite_bytes(
        "CREATE TABLE users (uid INTEGER PRIMARY KEY, name TEXT, status "
        "INTEGER, data BLOB);"
        "CREATE TABLE messages_v2 (mid INTEGER, uid INTEGER, read_state "
        "INTEGER, send_state INTEGER, date INTEGER, data BLOB, out INTEGER);",
        {"users": [(777, "Eve;;;eve_x", 0, b"")],
         "messages_v2": [(1, 777, 1, 0, T0 // 1000,
                          b"\x1f\x2e\x3a\x4d" + _tl_string("drop at pier 9"),
                          0)]})
    f["data/data/org.thoughtcrime.securesms/databases/signal.db"] = \
        b"\x8f" * 4096
    return f


def recover_files() -> dict:
    """A8 fixture: a notes database with three deleted rows and a WAL that
    edited one note."""
    import os
    import sqlite3 as sq
    with tempfile.TemporaryDirectory(dir=_scratch()) as tmp:
        p = Path(tmp) / "notes.db"
        c = sq.connect(p)
        c.execute("PRAGMA secure_delete=OFF")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("CREATE TABLE notes (_id INTEGER PRIMARY KEY, title TEXT, "
                  "created INTEGER, body TEXT)")
        for i in range(1, 20):
            c.execute("INSERT INTO notes VALUES (?, ?, ?, ?)",
                      (i, f"note {i}", T0 + i, f"body of note number {i}"))
        c.commit()
        c.execute("DELETE FROM notes WHERE _id IN (4, 5, 6)")
        c.commit()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("UPDATE notes SET body = 'rewritten' WHERE _id = 2")
        c.commit()
        db, wal = p.read_bytes(), Path(str(p) + "-wal").read_bytes()
        c.close()
    base = "data/data/com.example.notes/databases/notes.db"
    return {base: db, base + "-wal": wal}


def web_files() -> dict:
    """A7 fixtures: Chrome History, Login Data, Local Storage (LevelDB)."""
    from forensics_workshop import leveldb
    f: dict = {}
    base = "data/data/com.android.chrome/app_chrome/Default/"
    f[base + "History"] = sqlite_bytes(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
        "visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, "
        "hidden INTEGER);"
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, "
        "visit_time INTEGER, from_visit INTEGER, transition INTEGER, "
        "visit_duration INTEGER);",
        {"urls": [(1, "https://tides.example/harbor", "Harbor tides", 1, 1,
                   13345000000000000, 0)],
         "visits": [(1, 1, 13345000000000000, 0, 1, 0)]})
    f[base + "Login Data"] = sqlite_bytes(
        "CREATE TABLE logins (origin_url TEXT, signon_realm TEXT, "
        "username_value TEXT, password_value BLOB, date_created INTEGER, "
        "times_used INTEGER);",
        {"logins": [("https://mail.example/", "https://mail.example/",
                     "bill", b"\x01secret", 13345000000000000, 4)]})
    ls = base + "Local Storage/leveldb/"
    f[ls + "000003.log"] = leveldb.write_log([
        ("put", b"_https://chat.example\x00\x01draft",
         b"\x01see you at 6"),
        ("put", b"_https://chat.example\x00\x01draft",
         b"\x01see you at 7"),
        ("delete", b"_https://chat.example\x00\x01secret", b"")])
    f[ls + "000005.ldb"] = leveldb.write_table([
        (b"_https://chat.example\x00\x01secret", b"\x01burn this")], seq=0)
    f["data/data/com.android.chrome/app_chrome/Default/Current Session"] = \
        b"SNSS\x01\x00\x00\x00"
    return f


def _jpeg_with_gps(lat=40.7, lon=-74.0) -> bytes:
    """A minimal JPEG with an EXIF APP1 holding Make and a GPS IFD."""
    import struct
    def rat(v):
        d = int(abs(v)); m = int((abs(v) - d) * 60)
        s_ = round(((abs(v) - d) * 60 - m) * 60 * 100)
        return struct.pack(">IIIIII", d, 1, m, 1, s_, 100)
    # TIFF big-endian: IFD0 with Make + GPS pointer; GPS IFD with 4 entries
    make = b"samsung\x00"
    ifd0_off = 8
    ifd0_n = 2
    ifd0_size = 2 + ifd0_n * 12 + 4
    make_off = ifd0_off + ifd0_size
    gps_off = make_off + len(make)
    gps_n = 4
    gps_size = 2 + gps_n * 12 + 4
    lat_off = gps_off + gps_size
    lon_off = lat_off + 24
    t = b"MM\x00*" + struct.pack(">I", ifd0_off)
    t += struct.pack(">H", ifd0_n)
    t += struct.pack(">HHII", 0x010F, 2, len(make), make_off)
    t += struct.pack(">HHII", 0x8825, 4, 1, gps_off)
    t += struct.pack(">I", 0) + make
    t += struct.pack(">H", gps_n)
    t += struct.pack(">HHI", 1, 2, 2) + (b"N\x00" if lat >= 0 else b"S\x00") + b"\x00\x00"
    t += struct.pack(">HHII", 2, 5, 3, lat_off)
    t += struct.pack(">HHI", 3, 2, 2) + (b"E\x00" if lon >= 0 else b"W\x00") + b"\x00\x00"
    t += struct.pack(">HHII", 4, 5, 3, lon_off)
    t += struct.pack(">I", 0) + rat(lat) + rat(lon)
    app1 = b"Exif\x00\x00" + t
    return (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
            + b"\xff\xd9")


def life_files() -> dict:
    """A6 fixtures."""
    f: dict = {}
    mapping = pb.enc_field(2, pb.enc_field(1, 1) + pb.enc_field(
        2, "com.whatsapp") + pb.enc_field(2, "com.whatsapp.HomeActivity"))
    f["data/system_ce/0/usagestats/mappings"] = mapping
    ev1 = (pb.enc_field(1, 1) + pb.enc_field(2, 1) + pb.enc_field(3, 1000)
           + pb.enc_field(5, 1))
    ev2 = pb.enc_field(3, 2000) + pb.enc_field(5, 18)      # unlocked
    f["data/system_ce/0/usagestats/daily/1700000000000"] = (
        pb.enc_field(1, 86_400_000) + pb.enc_field(22, ev1)
        + pb.enc_field(22, ev2))
    f["data/system_ce/0/recent_tasks/12_task.xml"] = (
        b"<task task_id='12' real_activity='com.whatsapp/.HomeActivity' "
        b"last_time_moved='1700000003000'/>")
    f["data/system_ce/0/snapshots/12.jpg"] = b"\xff\xd8\xff\xe0snap"
    f["data/data/com.android.providers.media.module/databases/external.db"] = \
        sqlite_bytes(
            "CREATE TABLE files (_id INTEGER PRIMARY KEY, _data TEXT, "
            "_display_name TEXT, _size INTEGER, mime_type TEXT, date_added "
            "INTEGER, datetaken INTEGER, owner_package_name TEXT, is_trashed "
            "INTEGER, date_expires INTEGER);",
            {"files": [
                (1, "/storage/emulated/0/DCIM/Camera/20231114_120000.jpg",
                 "20231114_120000.jpg", 4, "image/jpeg", T0 // 1000, T0,
                 "com.sec.android.app.camera", 0, None),
                (2, "/storage/emulated/0/DCIM/Camera/.trashed-1700600000-gone.jpg",
                 "gone.jpg", 900, "image/jpeg", T0 // 1000, T0 - 5000,
                 "com.sec.android.app.camera", 1, T0 // 1000 + 2_592_000)]})
    f["data/media/0/DCIM/Camera/IMG_GPS.jpg"] = _jpeg_with_gps()
    f["data/media/0/DCIM/.thumbnails/1.jpg"] = b"\xff\xd8thumb"
    f["data/data/com.google.android.apps.maps/databases/da_destination_history"] = \
        sqlite_bytes(
            "CREATE TABLE destination_history (time INTEGER, dest_lat INTEGER,"
            " dest_lng INTEGER, dest_title TEXT, dest_address TEXT);",
            {"destination_history": [(T0, 40712776, -74005974, "City Hall",
                                      "New York, NY")]})
    f["data/data/com.google.android.apps.maps/files/odlh/timeline.bin"] = \
        b"\x8a" * 64
    f["data/data/com.google.android.inputmethod.latin/databases/"
      "gboard_clipboard.db"] = sqlite_bytes(
        "CREATE TABLE clips (_id INTEGER PRIMARY KEY, text TEXT, "
        "timestamp INTEGER);",
        {"clips": [(1, "4471 Harbor Rd", T0 + 9000)]})
    f["data/system/batterystats.bin"] = b"\x00" * 16
    return f


TELEPHONY = "data/user_de/0/com.android.providers.telephony/"
CONTACTS = "data/data/com.android.providers.contacts/databases/"


def comms_files() -> dict:
    """A5 fixtures."""
    f: dict = {}
    sms = ("CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, "
           "address TEXT, date INTEGER, date_sent INTEGER, read INTEGER, "
           "type INTEGER, body TEXT);"
           "CREATE TABLE threads (_id INTEGER PRIMARY KEY, date INTEGER, "
           "message_count INTEGER, snippet TEXT);"
           "CREATE TABLE pdu (_id INTEGER PRIMARY KEY, thread_id INTEGER, "
           "date INTEGER, msg_box INTEGER, sub TEXT);"
           "CREATE TABLE part (_id INTEGER PRIMARY KEY, mid INTEGER, "
           "seq INTEGER, ct TEXT, name TEXT, _data TEXT, text TEXT);"
           "CREATE TABLE addr (_id INTEGER PRIMARY KEY, msg_id INTEGER, "
           "address TEXT, type INTEGER);")
    db, wal = sqlite_wal(sms, {
        "sms": [(1, 1, "+15555550111", T0, T0 - 1000, 1, 1,
                 "Meet at the pier at 6")],
        "threads": [(1, T0, 2, "Meet at the pier at 6")],
        "pdu": [(7, 1, T0 // 1000, 1, "photo")],
        "part": [(1, 7, 0, "image/jpeg", "IMG_1.jpg",
                  "/data/user_de/0/com.android.providers.telephony/app_parts/"
                  "PART_1700000000000", None),
                 (2, 7, 1, "text/plain", None, None, "look at this")],
        "addr": [(1, 7, "+15555550111", 137)]},
        {"sms": [(2, 1, "+15555550111", T0 + 60_000, 0, 0, 2,
                  "on my way (only in the WAL)")]})
    f[TELEPHONY + "databases/mmssms.db"] = db
    f[TELEPHONY + "databases/mmssms.db-wal"] = wal
    f[TELEPHONY + "app_parts/PART_1700000000000"] = b"\xff\xd8\xff\xe0JFIF"
    f[CONTACTS + "calllog.db"] = sqlite_bytes(
        "CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date "
        "INTEGER, duration INTEGER, type INTEGER, name TEXT);",
        {"calls": [(1, "+15555550111", T0 - 3_600_000, 95, 1, "Alice"),
                   (2, "+15555550122", T0 - 7_200_000, 0, 3, None)]})
    f[CONTACTS + "contacts2.db"] = sqlite_bytes(
        "CREATE TABLE mimetypes (_id INTEGER PRIMARY KEY, mimetype TEXT);"
        "CREATE TABLE accounts (_id INTEGER PRIMARY KEY, account_name TEXT, "
        "account_type TEXT);"
        "CREATE TABLE raw_contacts (_id INTEGER PRIMARY KEY, account_id "
        "INTEGER, deleted INTEGER, display_name TEXT, "
        "last_time_contacted INTEGER);"
        "CREATE TABLE data (_id INTEGER PRIMARY KEY, raw_contact_id INTEGER, "
        "mimetype_id INTEGER, data1 TEXT, data2 TEXT, data3 TEXT);"
        "CREATE TABLE deleted_contacts (contact_id INTEGER, "
        "contact_deleted_timestamp INTEGER);",
        {"mimetypes": [(1, "vnd.android.cursor.item/phone_v2"),
                       (2, "vnd.android.cursor.item/email_v2")],
         "accounts": [(1, "bill@example.com", "com.google")],
         "raw_contacts": [(1, 1, 0, "Alice", T0), (2, 1, 1, "Mallory", 0)],
         "data": [(1, 1, 1, "+15555550111", None, None),
                  (2, 1, 2, "alice@example.com", None, None)],
         "deleted_contacts": [(9, T0 - 100)]})
    f["data/data/com.google.android.apps.messaging/databases/bugle_db"] = \
        sqlite_bytes(
            "CREATE TABLE participants (_id INTEGER PRIMARY KEY, "
            "normalized_destination TEXT, full_name TEXT);"
            "CREATE TABLE conversations (_id INTEGER PRIMARY KEY, name TEXT, "
            "snippet_text TEXT, sort_timestamp INTEGER);"
            "CREATE TABLE messages (_id INTEGER PRIMARY KEY, conversation_id "
            "INTEGER, sender_id INTEGER, received_timestamp INTEGER, "
            "sent_timestamp INTEGER, message_protocol INTEGER);"
            "CREATE TABLE parts (_id INTEGER PRIMARY KEY, message_id INTEGER, "
            "text TEXT, content_type TEXT, uri TEXT);",
            {"participants": [(1, "+15555550133", "Bob")],
             "conversations": [(1, "Bob", "rcs hello", T0)],
             "messages": [(1, 1, 1, T0, T0, 2)],
             "parts": [(1, 1, "rcs hello", "text/plain", None)]})
    pool = pb.enc_field(1, 1) + pb.enc_field(2, "org.thoughtcrime.securesms")
    note = (pb.enc_field(2, 1) + pb.enc_field(9, T0 + 5000)
            + pb.enc_field(10, "Signal") + pb.enc_field(11, "Eve: the code is 4471"))
    f["data/system_ce/0/notification_history/history/1700000000000"] = (
        pb.enc_field(1, pool) + pb.enc_field(3, note))
    f["data/media/0/Recordings/Call/Call with Alice_231114_120000.m4a"] = \
        b"\x00\x00\x00\x18ftypM4A "
    return f


def system_files() -> dict:
    """A4 fixtures."""
    f: dict = {}
    f["data/system/packages.xml"] = (
        b"<?xml version='1.0'?><packages>"
        b"<package name='com.whatsapp' codePath='/data/app/com.whatsapp-1' "
        b"it='18bcf2a5000' ut='18bcf2a5000' version='231' userId='10123' "
        b"installer='com.android.vending'><perms>"
        b"<item name='android.permission.READ_CONTACTS' granted='true'/>"
        b"</perms></package>"
        b"<package name='com.spy.helper' codePath='/data/app/com.spy-1' "
        b"it='18bcf2a5000' version='1' userId='10200'><perms>"
        b"<item name='android.permission.READ_SMS' granted='true'/>"
        b"<item name='android.permission.RECORD_AUDIO' granted='true'/>"
        b"<item name='android.permission.ACCESS_FINE_LOCATION' granted='true'/>"
        b"</perms></package>"
        b"<package name='com.android.phone' codePath='/system/priv-app/Phone'"
        b" version='33'/></packages>")
    f["data/system/packages.list"] = (b"com.whatsapp 10123 0 "
                                      b"/data/user/0/com.whatsapp default\n")
    f["data/system/users/0/settings_secure.xml"] = _settings(
        {"bluetooth_name": "Bill's S21", "android_id": "a1b2c3d4e5f60718",
         "enabled_accessibility_services":
             "com.spy.helper/.AccessService"})
    f["data/system/device_policies.xml"] = (
        b"<policies><admin name='com.spy.helper/.Admin'/></policies>")
    f["data/system/appops.xml"] = (
        b"<app-ops v='1'><uid n='10123'><pkg n='com.whatsapp'>"
        b"<op n='26'><st n='0' t='1700000100000' d='5000'/></op>"
        b"<op n='1' t='1700000200000'/></pkg></uid></app-ops>")
    f["data/system_de/0/accounts_de.db"] = sqlite_bytes(
        "CREATE TABLE accounts (_id INTEGER PRIMARY KEY, name TEXT, type TEXT,"
        " previous_name TEXT, last_password_entry_time_millis_epoch INTEGER);",
        {"accounts": [(1, "bill@example.com", "com.google", None, T0)]})
    f["data/user_de/0/com.android.providers.telephony/databases/"
      "telephony.db"] = sqlite_bytes(
        "CREATE TABLE siminfo (_id INTEGER PRIMARY KEY, icc_id TEXT, "
        "display_name TEXT, carrier_name TEXT, number TEXT, mcc INTEGER, "
        "mnc INTEGER, card_id TEXT);",
        {"siminfo": [(1, "8901260123456789012", "T-Mobile", "T-Mobile",
                      "+15555550100", 310, 260, "8901260123456789012")]})
    f["data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"] = (
        b"<WifiConfigStoreData><NetworkList><Network><WifiConfiguration>"
        b"<string name='ConfigKey'>&quot;HomeNet&quot;WPA_PSK</string>"
        b"<string name='SSID'>&quot;HomeNet&quot;</string>"
        b"<string name='PreSharedKey'>&quot;hunter22&quot;</string>"
        b"<string name='CreationTime'>time=11-14 12:00:00.000</string>"
        b"</WifiConfiguration><NetworkStatus><string name='SelectionStatus'>"
        b"NETWORK_SELECTION_ENABLED</string></NetworkStatus></Network>"
        b"</NetworkList></WifiConfigStoreData>")
    f["data/misc/bluedroid/bt_config.conf"] = (
        b"[Adapter]\nAddress = 11:22:33:44:55:66\nName = Bill's S21\n\n"
        b"[aa:bb:cc:dd:ee:ff]\nName = Car Audio\nTimestamp = 1700000000\n"
        b"DevClass = 2098208\nLinkKey = 00112233445566778899aabbccddeeff\n")
    f["data/system/locksettings.db"] = sqlite_bytes(
        "CREATE TABLE locksettings (_id INTEGER PRIMARY KEY, name TEXT, user "
        "INTEGER, value TEXT);",
        {"locksettings": [(1, "lockscreen.password_type", 0, "131072"),
                          (2, "lockscreen.password_salt", 0, "-12345")]})
    f["data/misc/adb/adb_keys"] = b"QAAAAKe3xyz= bill@WORKSTATION\n"
    f["data/system/dropbox/SYSTEM_BOOT@1700000000000.txt"] = b"boot"
    f["data/tombstones/tombstone_00"] = b"crash"
    return f


def build_zip(path: Path, extra: dict | None = None,
              prefix: str = PREFIX) -> Path:
    data = files()
    data.update(extra or {})
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, blob in sorted(data.items()):
            zf.writestr(prefix + rel, blob)
    return path


def build_folder(path: Path, extra: dict | None = None) -> Path:
    data = files()
    data.update(extra or {})
    for rel, blob in data.items():
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
    return path
