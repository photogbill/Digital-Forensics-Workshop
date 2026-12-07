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
        # A0 real-zip fix: an SDP key folder is reported, not counted as a user
        self.assertNotIn("1000", prof["user_ids"])
        self.assertEqual([x["id"] for x in prof["not_users"]], ["1000"])


class System(AndroidCase):

    def test_system_group(self):
        from forensics_workshop.android import artefacts
        out = artefacts.parse_android(self.case, self.eid, groups=["system"])
        self.assertEqual(out["state"], "completed", out["groups_failed"])
        self.assertFalse(out["groups_failed"])
        apps = {r["title"]: r for r in self.rows("app")}
        self.assertEqual(apps["com.whatsapp"]["detail"]["installer"],
                         "com.android.vending")
        self.assertEqual(apps["com.whatsapp"]["at_utc"][:10], "2023-11-14")
        self.assertTrue(apps["com.android.phone"]["detail"]["system"])
        ops = self.rows("app-op")
        self.assertTrue(any("CAMERA" in r["value"] for r in ops))
        self.assertEqual(self.rows("account")[0]["value"], "bill@example.com")
        self.assertEqual(self.rows("sim")[0]["detail"]["icc_id"],
                         "8901260123456789012")
        wifi = self.rows("wifi-network")[0]
        self.assertEqual((wifi["title"], wifi["detail"]["psk"]),
                         ("HomeNet", "hunter22"))
        bt = self.rows("bluetooth-device")[0]
        self.assertEqual(bt["title"], "Car Audio")
        self.assertTrue(bt["detail"]["paired"])
        lock = {r["title"]: r for r in self.rows("lock-setting")}
        self.assertEqual(lock["lockscreen.password_type"]["detail"]["meaning"],
                         "PIN")
        self.assertIn("never cracked",
                      lock["lockscreen.password_salt"]["value"])
        self.assertEqual(self.rows("adb-trusted-computer")[0]["title"],
                         "bill@WORKSTATION")
        boot = self.rows("dropbox-entry")[0]
        self.assertTrue(boot["at_utc"].startswith("2023-11-14"))
        sig = self.rows("stalkerware-signal")
        self.assertEqual([r["title"] for r in sig], ["com.spy.helper"])
        self.assertEqual(sig[0]["provenance"], "model")
        settings = {r["title"]: r for r in self.rows("setting")}
        self.assertIn("global: device_name", settings)


class Comms(AndroidCase):

    def test_comms_group(self):
        from forensics_workshop.android import artefacts
        out = artefacts.parse_android(self.case, self.eid,
                                      groups=["system", "comms"])
        self.assertFalse(out["groups_failed"], out["groups_failed"])
        sms = {r["row_ref"]: r for r in self.rows("sms")}
        self.assertEqual(sms["sms:1"]["provenance"], "db")
        self.assertEqual(sms["sms:2"]["provenance"], "wal",
                         "an SMS only in the WAL is tagged wal")
        self.assertEqual(sms["sms:1"]["value"], "Meet at the pier at 6")
        mms = self.rows("mms")[0]
        self.assertEqual(mms["at_utc"][:19], "2023-11-14T22:13:20")  # seconds
        self.assertEqual(mms["value"], "look at this")
        part = self.rows("mms-part")[0]
        self.assertTrue(part["detail"]["attachment_present"])
        self.assertTrue(part["detail"]["attachment_member"].endswith(
            "PART_1700000000000"))
        calls = {r["row_ref"]: r for r in self.rows("call")
                 if r["row_ref"].startswith("calls:")}
        self.assertEqual(calls["calls:2"]["detail"]["direction"], "missed")
        people = {r["title"]: r for r in self.rows("contact")}
        self.assertEqual(people["Alice"]["detail"]["phones"], ["+15555550111"])
        self.assertTrue(people["Mallory"]["detail"]["marked_deleted"])
        self.assertIn("contact 9 DELETED", people)
        rcs = self.rows("rcs-message")[0]
        self.assertEqual((rcs["title"], rcs["value"]), ("Bob", "rcs hello"))
        n = self.rows("notification")[0]
        self.assertIn("4471", n["value"])
        self.assertTrue(any(r["detail"].get("recording")
                            for r in self.rows("call")))


class Life(AndroidCase):

    def test_life_group(self):
        from forensics_workshop.android import artefacts
        out = artefacts.parse_android(self.case, self.eid, groups=["life"])
        self.assertFalse(out["groups_failed"], out["groups_failed"])
        ev = {r["value"]: r for r in self.rows("usage-event")}
        fg = ev["activity-resumed (foreground)"]
        self.assertEqual(fg["title"], "com.whatsapp")
        self.assertEqual(fg["at_raw"], 1_700_000_001_000)
        self.assertIn("offset", fg["detail"]["time_basis"])
        self.assertIn("keyguard-hidden (unlocked)", ev)
        task = self.rows("recent-task")[0]
        self.assertEqual(task["title"], "com.whatsapp/.HomeActivity")
        self.assertTrue(self.rows("task-snapshot"))
        media = {r["title"]: r for r in self.rows("media")}
        self.assertTrue(media["20231114_120000.jpg"]["detail"]
                        ["present_in_extraction"])
        trash = self.rows("media-trash")[0]
        self.assertIn("not in this extraction", trash["detail"]["absence"])
        gps = media["IMG_GPS.jpg"]["detail"]["geo"]
        self.assertAlmostEqual(gps["lat"], 40.7, places=2)
        self.assertAlmostEqual(gps["lon"], -74.0, places=2)
        place = self.rows("place")[0]
        self.assertEqual(place["title"], "City Hall")
        self.assertAlmostEqual(place["detail"]["geo"]["lat"], 40.712776)
        self.assertTrue(self.rows("thumbnail"))
        self.assertEqual(self.rows("clipboard")[0]["value"], "4471 Harbor Rd")
        self.assertTrue(any("Timeline" in x["source"] for x in out["locked"]))
        self.assertTrue(any("batterystats" in x["source"]
                            for x in out["found_not_parsed"]))


class Web(AndroidCase):

    def test_web_group(self):
        from forensics_workshop import leveldb, snappy
        from forensics_workshop.android import artefacts
        # snappy copy elements (literal "abcd" + copy offset 4 len 4)
        self.assertEqual(snappy.decompress(b"\x08\x0cabcd\x01\x04"),
                         b"abcdabcd")
        with self.assertRaises(snappy.SnappyError):
            snappy.decompress(b"\x08\x0cabcd\x01\x09")
        out = artefacts.parse_android(self.case, self.eid, groups=["web"])
        self.assertFalse(out["groups_failed"], out["groups_failed"])
        with __import__("forensics_workshop").index.session(
                self.case.root) as conn:
            visits = [dict(r) for r in conn.execute(
                "SELECT * FROM artefacts WHERE parser = 'browser' AND "
                "artefact = 'visit'")]
        self.assertEqual(visits[0]["url"], "https://tides.example/harbor")
        self.assertEqual(visits[0]["browser"], "Google Chrome (Android)")
        login = self.rows("login-site")[0]
        self.assertEqual(login["value"], "bill")
        self.assertNotIn("secret", login["detail_json"])
        ls = self.rows("local-storage")
        by = {(r["title"], r["provenance"]): r for r in ls}
        self.assertEqual(by[("draft", "db")]["value"], "see you at 7")
        self.assertEqual(by[("draft", "superseded")]["value"], "see you at 6")
        self.assertIn(("secret", "deleted-key"), by)
        old = [r for r in ls if r["value"] == "burn this"]
        self.assertEqual(old[0]["provenance"], "superseded",
                         "the value from before the delete is still shown")
        self.assertTrue(any("SNSS" in x["why"]
                            for x in out["found_not_parsed"]))


class Recover(AndroidCase):

    def test_recover_group_and_verb(self):
        from forensics_workshop import recovercase
        from forensics_workshop.android import artefacts
        out = artefacts.parse_android(self.case, self.eid, groups=["recover"])
        self.assertFalse(out["groups_failed"], out["groups_failed"])
        rec = self.rows("recovered-row")
        deleted = [r for r in rec if r["provenance"] == "recovered"
                   and "body of note number" in r["value"]]
        bodies = sorted(r["detail"]["columns"]["body"] for r in deleted)
        self.assertEqual(bodies, ["body of note number 4",
                                  "body of note number 5",
                                  "body of note number 6"])
        hist = [r for r in rec if r["provenance"] == "wal-history"]
        self.assertTrue(any(r["detail"]["columns"]["body"] ==
                            "body of note number 2" for r in hist),
                        "the pre-edit text of note 2 is recovered")
        # the generic verb (browser profiles, iOS backups, any folder)
        s = recovercase.recover_sqlite(self.case, self.eid, path_filter="notes")
        self.assertGreaterEqual(s["rows"], 4)


class Apps(AndroidCase):

    def test_apps_group(self):
        from forensics_workshop.android import artefacts
        out = artefacts.parse_android(self.case, self.eid, groups=["apps"])
        self.assertFalse(out["groups_failed"], out["groups_failed"])
        msgs = {r["row_ref"]: r for r in self.rows("app-message")}
        wa1 = msgs["wa:message:1"]
        self.assertEqual((wa1["value"], wa1["detail"]["sender"]),
                         ("bring the boat", "15555550111"))
        wa2 = msgs["wa:message:2"]
        self.assertEqual(wa2["value"], "the dock")
        self.assertTrue(wa2["detail"]["media_member"].endswith("IMG-1.jpg"))
        self.assertIn("video", self.rows("app-call")[0]["title"])
        contacts = {r["title"] for r in self.rows("app-contact")}
        self.assertIn("Alice", contacts)
        tg = [r for r in msgs.values() if r["detail"].get("app") == "Telegram"]
        self.assertEqual(tg[0]["value"], "drop at pier 9")
        self.assertIn("Eve", tg[0]["title"])
        locked = {x["source"]: x for x in out["locked"]}
        crypt = [x for k, x in locked.items() if k.endswith("crypt15")][0]
        self.assertTrue(crypt["key_file_present"])
        self.assertTrue(any("Signal" in x["why"] for x in out["locked"]))
        cov = {r["title"]: r["value"] for r in self.rows("app-data")
               if r["row_ref"].startswith("coverage:")}
        self.assertEqual(cov["com.whatsapp"], "parsed")
        self.assertEqual(cov["com.example.notes"], "found, not parsed")
        self.assertEqual(cov["org.thoughtcrime.securesms"], "locked")
