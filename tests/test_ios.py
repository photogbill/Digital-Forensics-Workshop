"""DFW_ios_ffs_ingestion.md I1–I2: an iOS FULL FILE SYSTEM (not a backup) —
root, profile, app containers, Messages (attributedBody, groups, tapbacks,
unsent, attachments), calls, contacts, Safari from its container, and the
found-not-parsed / locked list. Synthetic, quick."""

from __future__ import annotations

import unittest

from _support import EXAMINER, TempDirCase

import iossynth
from forensics_workshop import archivecase
from forensics_workshop.case import Case
from forensics_workshop.ios import artefacts, profile, typedstream


class Typedstream(unittest.TestCase):

    def test_short_and_long_strings(self):
        self.assertEqual(typedstream.attributed_text(
            iossynth.typedstream("hi there")), "hi there")
        long = "x" * 300
        self.assertEqual(typedstream.attributed_text(
            iossynth.typedstream(long)), long)
        self.assertIsNone(typedstream.attributed_text(b"not an archive"))
        self.assertIsNone(typedstream.attributed_text(None))


class IosFfs(TempDirCase):

    def setUp(self):
        super().setUp()
        self.case = Case.create(self.tmp / "case", case_id="IOS",
                                examiner=EXAMINER, description="suite")
        z = iossynth.build_zip(self.tmp / "iphone.zip")
        self.eid = self.case.add_archive(z).id
        archivecase.ingest_archive(self.case, self.eid)

    def tearDown(self):
        archivecase.close_readers()
        super().tearDown()

    def test_profile_and_parse(self):
        prof = profile.build_profile(self.case, self.eid)
        self.assertEqual(prof["root"]["chosen"], "filesystem1/")
        self.assertEqual(prof["device"]["ios_version"], "17.6.1")
        self.assertEqual(prof["device"]["device_name"], "Dexter's iPhone")
        self.assertEqual(prof["timezone"], "America/New_York")
        self.assertIn("com.apple.mobilesafari", prof["containers"]["data"])
        self.assertIn("group.com.apple.notes", prof["containers"]["group"])
        self.assertIn("AFU", prof["lock_state"])
        self.assertIn("Cellebrite UFED", prof["vendor"])

        out = artefacts.parse_ios(self.case, self.eid)
        self.assertEqual(out["state"], "completed", out["groups_failed"])
        rows, _ = artefacts.list_ios(self.case, self.eid, limit=500)
        by = {}
        for r in rows:
            by.setdefault(r["artefact"], []).append(r)
        msgs = {r["row_ref"]: r for r in by["imessage"] + by["sms"]}
        self.assertEqual(msgs["message:1"]["value"], "plain text")
        self.assertEqual(msgs["message:2"]["value"], "only in the blob")
        self.assertIn("attributedBody",
                      msgs["message:2"]["detail_json"])
        self.assertTrue(msgs["message:3"]["value"].startswith("meet at the"))
        self.assertEqual(msgs["message:3"]["artefact"], "sms")
        self.assertIn("Dock crew", msgs["message:3"]["title"])
        self.assertEqual(msgs["message:4"]["value"], "[loved]")
        self.assertEqual(msgs["message:5"]["value"], "[unsent message]")
        self.assertIn("IMG_0001.HEIC", msgs["message:6"]["value"])
        self.assertTrue(msgs["message:1"]["at_utc"].startswith("2024-01"))
        att = by["message-attachment"][0]
        self.assertIn("Attachments/ab/12/IMG_0001.HEIC", att["detail_json"])
        self.assertNotIn("not in this extraction", att["detail_json"])
        self.assertEqual(by["call"][0]["value"], "+15551234567")
        self.assertEqual(by["contact"][0]["value"], "Kevin Mallory")
        self.assertEqual(by["web-visit"][0]["url"], "https://example.org/tides")
        listed = {x["what"] for x in out["found_not_parsed"]}
        self.assertTrue(any("KnowledgeC" in w for w in listed))
        self.assertTrue(any(w == "Notes" for w in listed))
        self.assertTrue(any("Keychain" in x["what"] for x in out["locked"]))

    def test_a_backup_is_not_mistaken_for_a_file_system(self):
        import zipfile
        from forensics_workshop.errors import EvidenceError
        z = self.tmp / "backup.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("abc/Manifest.db", b"x")
            zf.writestr("abc/Info.plist", b"x")
        eid = self.case.add_archive(z).id
        archivecase.ingest_archive(self.case, eid)
        with self.assertRaises(EvidenceError):
            profile.build_profile(self.case, eid)
