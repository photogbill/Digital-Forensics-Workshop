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


# --------------------------------------------------------------------------
# A1: the archive as evidence

from _support import EXAMINER  # noqa: E402
from forensics_workshop import archivecase, manifest, verify  # noqa: E402
from forensics_workshop.case import Case  # noqa: E402
from forensics_workshop.extract import extract_file  # noqa: E402


class SurveyRealLayout(TempDirCase):

    def test_samsung_s21_layout_from_the_real_listing(self):
        """Shapes taken from the real Samsung Galaxy.zip listing (A0)."""
        names = ["Dump/" + n for n in (
            "data/system/packages.xml", "data/system/users/userlist.xml",
            "data/system/users/0.xml", "data/system/users/150.xml",
            "data/system/users/1000/SdpUser1000.xml", "data/data/a.b/x",
            "data/user_de/0/x", "data/user_de/150/x", "data/media/0/x",
            "data/system_ce/0/usagestats/mappings",
            "data/data/com.samsung.android.providers.contacts/databases/"
            "calllog.db",
            "data/user_de/150/com.samsung.android.providers.contacts/"
            "databases/calllog_shadow.db")]
        sv = catalogue.survey(names)
        self.assertEqual(sv["root"]["best"], "Dump/")
        self.assertEqual(sorted(sv["users"]), ["0", "150"])
        self.assertIn("SDP", sv["non_users"]["1000"])
        got = {(x["what"], x["lead"]) for x in sv["leads"] if x["present"]}
        self.assertIn(("usage stats", "data/system_ce/0/usagestats/"), got)
        self.assertIn(("call log (samsung)", "data/data/com.samsung.android."
                       "providers.contacts/databases/calllog.db"), got)
        self.assertIn(("call log (DE shadow, samsung)", "data/user_de/150/com."
                       "samsung.android.providers.contacts/databases/"
                       "calllog_shadow.db"), got)


class ArchiveSchemas(TempDirCase):

    def test_schemas_from_bytes_with_wal_and_heads(self):
        """archive-schemas: tables + counts + samples, WAL applied, XML head,
        over-cap member skipped and recorded. Nothing written."""
        import androidsynth
        from forensics_workshop.android import schemas
        db, wal = androidsynth.sqlite_wal(
            "CREATE TABLE usage(id INTEGER PRIMARY KEY, pkg TEXT, t INTEGER);",
            {"usage": [(1, "com.a", 100)]}, {"usage": [(2, "com.b", 200)]})
        z = self.tmp / "s.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            for n in ("data/system/packages.xml", "data/data/x/y",
                      "data/system/users/userlist.xml", "system/build.prop"):
                zf.writestr("Dump/" + n, b"x")
            base = "Dump/data/data/com.sec.android.sdhms/databases/"
            zf.writestr(base + "sec_batterystats", db)
            zf.writestr(base + "sec_batterystats-wal", wal)
            zf.writestr("Dump/data/system/appops/history/900000.xml",
                        b"<history><ops beg='0' end='900000'/></history>")
            zf.writestr("Dump/data/semclipboard/clips.info", b"\x00" * 2048)
        r = schemas.survey_schemas(z, cap=1 << 20)
        self.assertEqual(r["root"], "Dump/")
        got = {m["member"]: m for m in r["members"]}
        bat = got["data/data/com.sec.android.sdhms/databases/sec_batterystats"]
        t = bat["sqlite"]["tables"][0]
        self.assertEqual((t["name"], t["rows"]), ("usage", 2))  # WAL row seen
        self.assertIn("CREATE TABLE usage", t["create"])
        self.assertGreater(bat["sqlite"]["wal_pages_applied"], 0)
        self.assertNotIn("data/data/com.sec.android.sdhms/databases/"
                         "sec_batterystats-wal", got)
        self.assertEqual(got["data/system/appops/history/900000.xml"]["head"]
                         ["kind"], "text")
        self.assertEqual(got["data/semclipboard/clips.info"]["head"]["kind"],
                         "binary")
        self.assertIn("ARCHIVE-SCHEMAS", schemas.as_text(r))
        small = schemas.survey_schemas(z, cap=64)
        self.assertTrue(small["skipped"])


class DeliveryPackage(TempDirCase):

    def test_wrapper_names_the_inner_extraction_and_its_hash(self):
        """The shapes of the images downloaded 2026-12-07: a zip holding
        <serial>_files_full.zip + .sha256 + keystore, and a Cellebrite UFED
        package (ZipCrypto) holding EXTRACTION_FFS.zip."""
        M = archive.Member
        big = 40 << 30

        def m(name, size, enc=""):
            return M(name, False, size, size, "stored", 0, True, enc, "0", 0,
                     "")
        a = catalogue.package_notes(
            [m("R5_files_full.zip", big), m("R5_files_full.zip.sha256", 64),
             m("R5_android_keystore.zip", 65536)],
            read=lambda n: b"abc123  R5_files_full.zip\n")
        self.assertTrue(a["is_package"])
        self.assertIn("abc123", " ".join(a["advice"]))
        self.assertIn("includes an Android keystore dump", a["vendor"])
        b = catalogue.package_notes(
            [m("Anne/x/EXTRACTION_FFS 01/EXTRACTION_FFS.zip", big, "zipcrypto"),
             m("Anne/x/EXTRACTION_FFS 01/EXTRACTION_FFS.ufd", 1367, "zipcrypto"),
             m("Anne/CLBE/case.clbe", 4 << 20, "zipcrypto")])
        self.assertIn("Cellebrite UFED", b["vendor"])
        self.assertIn("case password", b["advice"][0])
        self.assertFalse(catalogue.package_notes(
            [m("Dump/data/system/packages.xml", 900)])["is_package"])


class ArchiveEvidence(TempDirCase):

    def setUp(self):
        super().setUp()
        self.ev = self.tmp / "evidence"
        self.ev.mkdir()
        self.zip = self.ev / "phone.zip"
        build_zip(self.zip, hostile=True)
        self.case = Case.create(self.tmp / "case", case_id="A1",
                                examiner=EXAMINER, description="suite")
        self.item = self.case.add_archive(self.zip, label="phone")

    def tearDown(self):
        archivecase.close_readers()
        super().tearDown()

    def test_register_ingest_list_extract_verify(self):
        before = sorted(p.name for p in self.ev.iterdir())
        with self.assertRaises(Exception):
            verify.verify_evidence(self.case, self.item.id)   # never hashed
        s = archivecase.ingest_archive(self.case, self.item.id)
        self.assertEqual(s.state, "completed")
        self.assertEqual(s.crc_mismatches, 0)
        self.assertGreaterEqual(s.name_problems, 3)
        files = manifest.counts(self.case, self.item.id)
        self.assertTrue(files)
        mem = archivecase.list_members(self.case, self.item.id, search="escape")
        self.assertEqual(mem[0]["relpath"], "escape.txt")
        self.assertIn("..", mem[0]["name"])
        dup = archivecase.list_members(self.case, self.item.id, search="~dup")
        self.assertTrue(dup, "case-colliding name kept under a ~dup path")
        got = extract_file(self.case, self.item.id,
                           ROOT + "system/build.prop", reason="test")
        self.assertTrue(got.matches_manifest)
        self.assertTrue(got.dest.startswith(str(self.case.root)))
        ok = verify.verify_evidence(self.case, self.item.id)
        self.assertEqual((ok.matched, ok.mismatched), (1, 0))
        self.assertTrue(ok.manifest_digest_matches)
        # resumable: a second ingest re-reads nothing
        again = archivecase.ingest_archive(self.case, self.item.id)
        self.assertEqual(again.resumed, again.files)
        # a flipped byte in the container is caught
        raw = bytearray(self.zip.read_bytes())
        raw[len(raw) // 2] ^= 0xFF
        self.zip.write_bytes(bytes(raw))
        bad = verify.verify_evidence(self.case, self.item.id)
        self.assertEqual(bad.mismatched, 1)
        # nothing was written beside the evidence
        self.assertEqual(sorted(p.name for p in self.ev.iterdir()), before)

    def test_zstd_is_refused_at_registration(self):
        f = self.ev / "dump.tar.zst"
        f.write_bytes(b"\x28\xb5\x2f\xfd" + bytes(600))
        with self.assertRaises(EvidenceError):
            self.case.add_archive(f)

    def test_bomb_guard_on_working_copies(self):
        z = self.ev / "bomb.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", bytes(80 * 1024 * 1024))
        item = self.case.add_archive(z)
        archivecase.ingest_archive(self.case, item.id)
        with self.assertRaises(EvidenceError) as cm:
            archivecase.extract_member(self.case, item.id, "zeros.bin",
                                       reason="test")
        self.assertIn("bomb", str(cm.exception))
