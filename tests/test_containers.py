"""DFW_android_ingestion.md A10: more containers — TAR.gz, ADB backups
(plain and AES-256), Cellebrite UFDR, split ZIPs and closed vendor formats.
Built by script; quick."""

from __future__ import annotations

import io
import os
import tarfile
import unittest
import zipfile
import zlib

from _support import EXAMINER, TempDirCase

import androidsynth
from forensics_workshop import archivecase
from forensics_workshop import index as _index
from forensics_workshop.android import artefacts, crypto
from forensics_workshop.case import Case
from forensics_workshop.errors import EvidenceError


def _tar_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 1_700_000_000
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _ab_files():
    msg = androidsynth.app_files()["data/data/com.whatsapp/databases/msgstore.db"]
    return {"apps/com.whatsapp/_manifest": b"1\n231\n",
            "apps/com.whatsapp/db/msgstore.db": msg,
            "apps/com.whatsapp/sp/prefs.xml": b"<map/>"}


def build_ab(path, password=None):
    payload = zlib.compress(_tar_bytes(_ab_files()))
    if password is None:
        path.write_bytes(b"ANDROID BACKUP\n5\n1\nnone\n" + payload)
        return path
    from cryptography.hazmat.primitives.ciphers import (Cipher, algorithms,
                                                        modes)
    us, cs, uiv = os.urandom(64), os.urandom(64), os.urandom(16)
    mk, miv, rounds = os.urandom(32), os.urandom(16), 1000
    uk = crypto.pbkdf2_sha1(password.encode(), us, rounds)

    def enc(key, iv, data):
        n = 16 - len(data) % 16
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return e.update(data + bytes([n]) * n) + e.finalize()
    blob = bytes([16]) + miv + bytes([32]) + mk + bytes([32]) + bytes(32)
    head = (b"ANDROID BACKUP\n5\n1\nAES-256\n" + us.hex().upper().encode()
            + b"\n" + cs.hex().upper().encode() + b"\n" + str(rounds).encode()
            + b"\n" + uiv.hex().upper().encode() + b"\n"
            + enc(uk, uiv, blob).hex().upper().encode() + b"\n")
    path.write_bytes(head + enc(mk, miv, payload))
    return path


class Containers(TempDirCase):

    def setUp(self):
        super().setUp()
        self.ev = self.tmp / "evidence"
        self.ev.mkdir()
        self.case = Case.create(self.tmp / "case", case_id="A10",
                                examiner=EXAMINER, description="suite")

    def tearDown(self):
        archivecase.close_readers()
        super().tearDown()

    def _wa_rows(self, eid):
        with _index.session(self.case.root) as conn:
            return [r[0] for r in conn.execute(
                "SELECT value FROM artefacts WHERE evidence_id = ? AND "
                "artefact = 'app-message'", (eid,))]

    def test_tar_gz(self):
        p = self.ev / "dump.tar.gz"
        with tarfile.open(p, "w:gz") as tf:
            for rel, data in list(androidsynth.files().items())[:15]:
                ti = tarfile.TarInfo("fs/" + rel)
                ti.size = len(data)
                ti.mtime = 1_700_000_000
                tf.addfile(ti, io.BytesIO(data))
        eid = self.case.add_archive(p).id
        s = archivecase.ingest_archive(self.case, eid)
        self.assertEqual((s.state, s.format), ("completed", "tar.gz?"))
        self.assertEqual(s.files, 15)

    def test_adb_backup_plain(self):
        eid = self.case.add_archive(build_ab(self.ev / "b.ab")).id
        s = archivecase.ingest_archive(self.case, eid)
        self.assertEqual(s.state, "completed")
        mem = archivecase.list_members(self.case, eid, search="msgstore")
        self.assertEqual(mem[0]["relpath"],
                         "data/data/com.whatsapp/databases/msgstore.db")
        self.assertEqual(mem[0]["name"], "apps/com.whatsapp/db/msgstore.db")
        artefacts.parse_android(self.case, eid, groups=["apps"])
        self.assertIn("bring the boat", self._wa_rows(eid))

    @unittest.skipUnless(crypto.available(), "no crypto library installed")
    def test_adb_backup_encrypted(self):
        eid = self.case.add_archive(build_ab(self.ev / "e.ab", "s3cret")).id
        with self.assertRaises(EvidenceError):
            archivecase.ingest_archive(self.case, eid)      # no password
        archivecase.set_password(self.case, eid, "wrong")
        with self.assertRaises(ValueError):
            archivecase.ingest_archive(self.case, eid)
        archivecase.set_password(self.case, eid, "s3cret")
        self.assertEqual(archivecase.ingest_archive(self.case, eid).state,
                         "completed")
        artefacts.parse_android(self.case, eid, groups=["apps"])
        self.assertIn("bring the boat", self._wa_rows(eid))
        sidecar = (self.case.root / "evidence" / f"{eid}.json").read_text()
        custody = (self.case.root / "custody.jsonl").read_text()
        self.assertNotIn("s3cret", sidecar + custody)

    def test_ufdr_claims_kept_apart(self):
        p = self.ev / "report.ufdr"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("report.xml", (
                "<project><metadata section='Extraction'><item name='Device'>"
                "SM-G990B</item></metadata><decodedData><modelType type="
                "'Chat'><model type='Chat'/><model type='Chat'/></modelType>"
                "</decodedData></project>"))
            zf.writestr("files/Image/a.jpg", b"\xff\xd8")
        eid = self.case.add_archive(p).id
        s = archivecase.ingest_archive(self.case, eid)
        self.assertEqual(s.format, "ufdr")
        with _index.session(self.case.root) as conn:
            claims = {r[0]: r[1] for r in conn.execute(
                "SELECT title, value FROM artefacts WHERE parser = 'ufdr'")}
        self.assertEqual(claims["Device"], "SM-G990B")
        self.assertEqual(claims["Chat (count)"], "2")

    def test_split_zip_and_closed_formats_are_refused_with_instructions(self):
        z = androidsynth.build_zip(self.ev / "big.zip")
        (self.ev / "big.z01").write_bytes(b"PK\x07\x08")
        with self.assertRaises(EvidenceError) as cm:
            self.case.add_archive(z)
        self.assertIn("zip -s 0", str(cm.exception))
        o = self.ev / "phone.ofb"
        o.write_bytes(b"\x00" * 600)
        with self.assertRaises(EvidenceError) as cm:
            self.case.add_archive(o)
        self.assertIn("Oxygen", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
