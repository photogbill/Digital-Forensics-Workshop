"""DFW_android_ingestion.md A2+: Android parsers on a synthetic extraction
(tests/androidsynth.py), delivered both as a ZIP and as a folder. Quick."""

from __future__ import annotations

import json

from _support import EXAMINER, TempDirCase

import androidsynth
from forensics_workshop import archivecase
from forensics_workshop import index as _index
from forensics_workshop.android import profile
from forensics_workshop.case import Case
from forensics_workshop.ingest import ingest_folder


class AndroidCase(TempDirCase):
    """The synthetic extraction as an ingested ZIP (E001)."""

    extra: dict = {}

    def setUp(self):
        super().setUp()
        ev = self.tmp / "evidence"
        ev.mkdir()
        self.zip = androidsynth.build_zip(ev / "phone.zip", self.extra)
        self.case = Case.create(self.tmp / "case", case_id="AND",
                                examiner=EXAMINER, description="suite")
        self.eid = self.case.add_archive(self.zip).id
        archivecase.ingest_archive(self.case, self.eid)

    def tearDown(self):
        archivecase.close_readers()
        super().tearDown()

    def rows(self, artefact=None, kind=None):
        q = "SELECT * FROM artefacts WHERE evidence_id = ? AND parser = 'android'"
        p = [self.eid]
        if artefact:
            q += " AND artefact = ?"
            p.append(artefact)
        if kind:
            q += " AND browser_basis = ?"
            p.append(f"android:{kind}")
        with _index.session(self.case.root) as conn:
            out = [dict(r) for r in conn.execute(q, p)]
        for r in out:
            r["detail"] = json.loads(r["detail_json"])
        return out


class Profile(AndroidCase):

    def test_profile_from_a_zip(self):
        prof = profile.build_profile(self.case, self.eid)
        self.assertEqual(prof["root"]["chosen"], androidsynth.PREFIX)
        self.assertEqual(prof["extraction_level"], "full file system")
        self.assertIn("AFU", prof["lock_state"]["sign"])
        d = prof["device"]
        self.assertEqual((d["manufacturer"], d["model"]), ("samsung",
                                                           "SM-G990B"))
        self.assertEqual(d["android_version"], "13")
        self.assertTrue(d["one_ui"].startswith("5.1.1"))
        self.assertEqual(d["timezone"], "America/New_York")
        self.assertEqual(d["device_name"], "Galaxy S21 FE")
        self.assertIn("FBE", d["encryption"])
        kinds = {u["id"]: u["kind"] for u in prof["users"]}
        self.assertEqual(kinds["150"], "Samsung Secure Folder")
        self.assertTrue(prof["headline_profiles"])
        self.assertTrue(prof["factory_reset"])
        self.assertTrue(any(s["sign"] == "Magisk"
                            for s in prof["root_or_tamper"]))
        self.assertEqual(len(self.rows("user-profile")), 2)
        self.assertIsNotNone(profile.load_profile(self.case, self.eid))

    def test_profile_from_a_folder(self):
        folder = androidsynth.build_folder(self.tmp / "unzipped")
        eid = self.case.add_folder(folder).id
        ingest_folder(self.case, eid)
        prof = profile.build_profile(self.case, eid)
        self.assertEqual(prof["root"]["chosen"], "")
        self.assertEqual(prof["device"]["model"], "SM-G990B")
