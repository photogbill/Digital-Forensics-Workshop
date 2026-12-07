"""DFW_android_ingestion.md A3: ABX, XML prefs, protobuf, typed Android
protobufs, epochs. Fixtures built in the test — quick."""

from __future__ import annotations

import unittest
import xml.etree.ElementTree as ET

import _support  # noqa: F401  (path setup)

from forensics_workshop import protobuf as pb
from forensics_workshop import timeutil
from forensics_workshop.android import abx, pbtypes, xmlprefs


def _abx_packages():
    w = abx.Writer()
    w.start("packages").start("package").attr("name", "com.whatsapp")
    w.attr("ft", 0x18a1b2c3d4e).attr("userId", 10123).attr("isOrphaned", True)
    w.attr("sig", b"\x01\x02").end("package")
    w.start("package").attr("name", "com.whatsapp.w4b").end("package")
    w.end("packages")
    return w.done()


class Abx(unittest.TestCase):

    def test_decodes_to_the_plain_xml_tree(self):
        root, form = abx.parse_xml(_abx_packages())
        self.assertEqual(form, "abx")
        pkgs = root.findall("package")
        self.assertEqual([p.get("name") for p in pkgs],
                         ["com.whatsapp", "com.whatsapp.w4b"])
        self.assertEqual(pkgs[0].get("ft"), str(0x18a1b2c3d4e))
        self.assertEqual(pkgs[0].get("userId"), "10123")
        self.assertEqual(pkgs[0].get("isOrphaned"), "true")
        self.assertEqual(pkgs[0].get("sig"), "0102")
        plain = ET.tostring(root)
        again, form2 = abx.parse_xml(plain)
        self.assertEqual(form2, "xml")
        self.assertEqual(ET.tostring(again), plain)

    def test_truncation_is_an_error_not_a_crash(self):
        with self.assertRaises(abx.AbxError):
            abx.decode(_abx_packages()[:20])

    def test_prefs_and_settings(self):
        prefs = (b"<?xml version='1.0'?><map><string name='acct'>a@b.c"
                 b"</string><long name='last' value='1700000000000'/>"
                 b"<set name='s'><string>x</string></set></map>")
        rows, _ = xmlprefs.read_prefs(prefs)
        d = xmlprefs.as_dict(rows)
        self.assertEqual(d["acct"], "a@b.c")
        self.assertEqual(d["s"], ["x"])
        w = abx.Writer().start("settings").attr("version", 213)
        w.start("setting").attr("id", 1).attr("name", "device_name")
        w.attr("value", "Bill's S21").attr("package", "android").end("setting")
        rows, form = xmlprefs.read_prefs(w.end("settings").done())
        self.assertEqual(form, "abx")
        self.assertEqual(xmlprefs.as_dict(rows)["device_name"], "Bill's S21")


class Protobuf(unittest.TestCase):

    def test_wire_and_guess(self):
        inner = pb.enc_field(1, "hello") + pb.enc_field(2, -5)
        buf = pb.enc_field(1, 150) + pb.enc_field(2, inner)
        m = pb.message(buf)
        self.assertEqual(pb.get_int(m, 1), 150)
        sub = pb.get_msgs(m, 2)[0]
        self.assertEqual(pb.get_str(sub, 1), "hello")
        self.assertEqual(pb.get_int(sub, 2), -5)
        g = pb.guess(buf)
        self.assertIn("_guess", g)
        self.assertEqual(g["2"][0]["1"], ["hello"])
        with self.assertRaises(pb.ProtobufError):
            list(pb.fields(buf[:-2]))

    def test_usagestats_v2_with_mappings(self):
        mapping = pb.enc_field(2, pb.enc_field(1, 3) + pb.enc_field(
            2, "com.whatsapp") + pb.enc_field(2, "com.whatsapp.Main"))
        maps = pbtypes.usagestats_mappings(mapping)
        ev = (pb.enc_field(1, 3) + pb.enc_field(2, 1) + pb.enc_field(3, 5000)
              + pb.enc_field(5, 1))
        data = pb.enc_field(1, 86_400_000) + pb.enc_field(22, ev)
        out = pbtypes.usagestats_any(data, 1_700_000_000_000, maps)
        e = out["events"][0]
        self.assertEqual(e["package"], "com.whatsapp")
        self.assertEqual(e["class"], "com.whatsapp.Main")
        self.assertEqual(e["time_ms"], 1_700_000_005_000)
        self.assertIn("foreground", e["type"])

    def test_notification_history_and_properties(self):
        pool = pb.enc_field(1, 1) + pb.enc_field(2, "com.whatsapp")
        n = (pb.enc_field(2, 1) + pb.enc_field(9, 1_700_000_000_123)
             + pb.enc_field(10, "Alice") + pb.enc_field(11, "meet at 6"))
        rows = pbtypes.notification_history(pb.enc_field(1, pool)
                                            + pb.enc_field(3, n))
        self.assertEqual(rows[0]["package"], "com.whatsapp")
        self.assertEqual(rows[0]["text"], "meet at 6")
        props = pb.enc_field(1, pb.enc_field(1, "persist.sys.timezone")
                             + pb.enc_field(2, "America/New_York"))
        self.assertEqual(pbtypes.persistent_properties(props)
                         ["persist.sys.timezone"], "America/New_York")


class Epochs(unittest.TestCase):

    def test_android_zoo(self):
        self.assertEqual(timeutil.decode(1_700_000_000_000_000, "unix_us"),
                         "2023-11-14T22:13:20.000000Z")
        self.assertEqual(timeutil.decode(638_000_000_000_000_000,
                                         "dotnet_ticks")[:4], "2022")
        raw, utc, how = timeutil.decode_relative(5000, 1_700_000_000_000,
                                                 "unix_ms")
        self.assertEqual(raw, 1_700_000_005_000)
        self.assertIn("offset", how)
        self.assertEqual(timeutil.guess_epoch(1_700_000_000_000)[0], "unix_ms")
        self.assertIn("GUESSED", timeutil.guess_epoch(1_700_000_000)[1])


if __name__ == "__main__":
    unittest.main()
