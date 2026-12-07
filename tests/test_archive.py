"""DFW_android_ingestion.md A0: the read-only archive listing and the Android
survey, on ZIPs built by script (never real evidence). Quick by design."""

from __future__ import annotations

import struct
import unittest
import zipfile

from _support import TempDirCase

from forensics_workshop.android import catalogue
from forensics_workshop.containers import archive
from forensics_workshop.errors import EvidenceError

ROOT = "Samsung Galaxy/Dump/"
BUILD = (b"ro.product.manufacturer=samsung\nro.product.model=SM-TEST\n"
         b"ro.build.version.release=14\n# ro.product.model=commented\n")


def _ut(sec: int) -> bytes:
    return struct.pack("<HHBi", 0x5455, 5, 1, sec)


def build_zip(path, *, hostile=False):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        def put(name, data=b"x", extra=b""):
            zi = zipfile.ZipInfo(name, date_time=(2023, 5, 1, 12, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = 0o100660 << 16
            zi.extra = extra
            with zf.open(zi, "w", force_zip64=True) as fh:
                fh.write(data)
        put(ROOT + "system/build.prop", BUILD, _ut(1682942400))
        put(ROOT + "data/system/packages.xml", b"ABX\x00")
        put(ROOT + "data/system/users/userlist.xml", b"<users/>")
        put(ROOT + "data/user_de/0/com.android.providers.telephony/"
            "databases/mmssms.db", b"SQLite format 3\x00")
        put(ROOT + "data/data/com.whatsapp/databases/msgstore.db")
        put(ROOT + "data/data/com.whatsapp/databases/wa.db")
        put(ROOT + "data/media/0/DCIM/a.jpg")
        put(ROOT + "data/system_ce/150/x")
        # a moved contacts DB: same file name, not the plan's path
        put(ROOT + "data/data/com.samsung.android.providers.contacts/"
            "databases/contacts2.db")
        put(ROOT + "data/deflate64.bin", b"y" * 100)
        if hostile:
            put("../escape.txt")
            put("C:/windows.txt")
            put(ROOT + "Case.txt")
            put(ROOT + "case.txt")


def patch_method(path, name: bytes, method: int):
    """Mark one member as deflate64 in its central-directory record."""
    raw = bytearray(path.read_bytes())
    i = raw.find(b"PK\x01\x02")
    while i >= 0:
        nlen = struct.unpack_from("<H", raw, i + 28)[0]
        if raw[i + 46:i + 46 + nlen].endswith(name):
            struct.pack_into("<H", raw, i + 10, method)
        i = raw.find(b"PK\x01\x02", i + 4)
    path.write_bytes(bytes(raw))


class ArchiveInfo(TempDirCase):

    def test_listing_times_methods_and_survey(self):
        z = self.tmp / "ev.zip"
        build_zip(z)
        patch_method(z, b"deflate64.bin", 9)
        res = archive.describe_archive(z)
        s = res["summary"]
        self.assertEqual(s["format"], "zip")
        # a small test ZIP needs no ZIP64 central records; the real one does
        self.assertIn("zip64", s)
        self.assertEqual(s["methods"].get("deflate64"), 1)
        self.assertEqual(s["unreadable_count"], 1)
        bp = next(m for m in res["members"] if m.name.endswith("build.prop"))
        self.assertEqual(bp.precise_times["ut"]["mtime"]["utc"],
                         "2023-05-01T12:00:00+00:00")
        self.assertEqual(bp.dos_time_local, "2023-05-01 12:00:00")
        self.assertEqual(bp.posix_mode, "100660")
        sv = catalogue.survey(
            (m.name for m in res["members"]),
            read=lambda n: archive.read_member(z, n))
        self.assertEqual(sv["root"]["best"], ROOT)
        self.assertIn("150", sv["users"])
        self.assertEqual(sv["build_props"][ROOT + "system/build.prop"]
                         ["ro.product.model"], "SM-TEST")
        leads = {x["lead"]: x for x in sv["leads"]}
        self.assertTrue(leads["data/data/com.whatsapp/databases/msgstore.db"]
                        ["present"])
        moved = leads["data/data/com.android.providers.contacts/databases/"
                      "contacts2.db"]
        self.assertFalse(moved["present"])
        self.assertTrue(moved["same_name_elsewhere"])
        self.assertIn("AFU", sv["lock_state"]["sign"])
        with self.assertRaises(EvidenceError):
            archive.read_member(z, ROOT + "data/deflate64.bin")

    def test_hostile_names_are_recorded_not_fatal(self):
        z = self.tmp / "bad.zip"
        build_zip(z, hostile=True)
        s = archive.describe_archive(z)["summary"]
        reasons = {p["name"]: " ".join(p["problems"])
                   for p in s["name_problems"]}
        self.assertIn("traversal", reasons["../escape.txt"])
        self.assertIn("drive letter", reasons["C:/windows.txt"])
        self.assertIn("case", reasons[ROOT + "case.txt"])

    def test_crc_mismatch_is_caught(self):
        z = self.tmp / "crc.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("a.txt", b"hello world")
        raw = bytearray(z.read_bytes())
        raw[raw.find(b"hello")] = ord("j")
        z.write_bytes(bytes(raw))
        with self.assertRaises(zipfile.BadZipFile):
            archive.read_member(z, "a.txt")

    def test_not_an_archive_is_refused_plainly(self):
        f = self.tmp / "x.bin"
        f.write_bytes(b"\x28\xb5\x2f\xfd" + bytes(600))
        with self.assertRaises(EvidenceError) as cm:
            archive.describe_archive(f)
        self.assertIn("zstd", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
