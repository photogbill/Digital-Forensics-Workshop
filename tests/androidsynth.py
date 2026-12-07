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
    with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent.parent
                                     / "test_tmp") as d:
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
