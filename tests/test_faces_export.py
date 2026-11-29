"""Face-grouping exports (faces_export.py, ATK's Faces tab): a new folder
inside the case, the caveat in every file, a manifest that verifies, one
custody record, and never an embedding."""

from __future__ import annotations

import json
import unittest

import _support  # noqa: F401
from _support import EXAMINER, TempDirCase

from forensics_workshop import faces_export
from forensics_workshop.case import Case

CAVEAT = "A cluster is a PROPOSAL, not an identification."


def _run():
    return {"distance": 0.6, "images": 2, "faces": 3,
            "clusters": [
                {"label": "Person A", "confidence": "tight", "faces": [
                    {"path": "a.jpg", "index": 0, "box": [1, 2, 60, 60], "score": 0.9,
                     "crop": "crops/a_0.png"},
                    {"path": "b.jpg", "index": 0, "box": [3, 4, 70, 70], "score": 0.8,
                     "crop": "crops/b_0.png"}]},
                {"label": "Person B", "confidence": "single", "faces": [
                    {"path": "=cmd.jpg", "index": 1, "box": [5, 6, 50, 50], "score": 0.7,
                     "crop": "crops/c_1.png"}]}],
            "skipped": [{"path": "a.jpg", "why": "only 20px across"}]}


class FacesExport(TempDirCase):
    def setUp(self):
        super().setUp()
        self.case = Case.create(self.tmp / "case", case_id="FACE-1",
                                examiner=EXAMINER, description="faces")
        self.crops = {"crops/a_0.png": b"\x89PNGa", "crops/b_0.png": b"\x89PNGb",
                      "crops/c_1.png": b"\x89PNGc"}

    def test_writes_a_new_folder_with_a_manifest_that_verifies(self):
        out = faces_export.export_set(self.case, _run(), self.crops, caveat=CAVEAT,
                                      provenance="ATK Faces test")
        loaded = faces_export.load_set(out["folder"])
        self.assertTrue(loaded["manifest_ok"], loaded["mismatches"])
        self.assertEqual(len(loaded["crops"]), 3)
        self.assertEqual(loaded["run"]["caveat"], CAVEAT)
        html = (self.case.root / "reports" / out["folder"].split("reports")[-1].strip("\\/")
                / "index.html").read_text(encoding="utf-8")
        self.assertIn("PROPOSAL", html)
        csv_text = (self.case.root / "reports").glob("faces-*/faces.csv")
        text = next(csv_text).read_text(encoding="utf-8-sig")
        import csv as _csv
        first = next(_csv.reader(text.splitlines()))
        self.assertEqual(first[0], "# " + CAVEAT)
        self.assertIn("'=cmd.jpg", text, "a formula-looking cell is defused")
        actions = [r["action"] for r in self.case.custody.rows()]
        self.assertIn("faces.exported", actions)

    def test_a_changed_file_is_named(self):
        out = faces_export.export_set(self.case, _run(), self.crops, caveat=CAVEAT,
                                      provenance="p")
        from pathlib import Path
        crop = Path(out["folder"]) / "crops" / "a_0.png"
        crop.write_bytes(b"tampered")
        loaded = faces_export.load_set(out["folder"])
        self.assertFalse(loaded["manifest_ok"])
        self.assertIn("crops/a_0.png", loaded["mismatches"])

    def test_refuses_embeddings_and_a_missing_caveat(self):
        run = _run()
        run["clusters"][0]["faces"][0]["vector"] = [0.1, 0.2]
        with self.assertRaises(ValueError):
            faces_export.export_set(self.case, run, self.crops, caveat=CAVEAT, provenance="p")
        with self.assertRaises(ValueError):
            faces_export.export_set(self.case, _run(), self.crops, caveat=" ", provenance="p")


if __name__ == "__main__":
    unittest.main()
