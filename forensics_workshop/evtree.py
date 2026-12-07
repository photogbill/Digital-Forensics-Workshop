# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""One way to read an evidence item's files, whatever holds them.

DFW_android_ingestion.md §2: an Android extraction may arrive as a folder
(already unzipped) or an archive (never unzipped). Parsers — Android, the
browser parser routed by schema — read through a `Tree`, so they do not care
which. A tree reads from the MANIFEST (the `files` table), so the evidence
must have been ingested (`ingest` for a folder, `archive` for an archive).

Every method is read-only on evidence. `copy` writes a working copy INTO THE
CASE through `extract`'s guarded writers, and returns its hashes.
"""

from __future__ import annotations

import logging
from pathlib import Path

from . import blocker
from . import index as _index
from .errors import EvidenceError
from .extract import copy_evidence_to_case, safe_relpath

log = logging.getLogger(__name__)


class Tree:
    """Base: the manifest view shared by both kinds."""

    kind = ""

    def __init__(self, case, evidence_id: str):
        self.case = case
        self.evidence_id = evidence_id
        self.item = case.evidence_item(evidence_id)
        self._sizes = None

    def _load(self):
        if self._sizes is None:
            with _index.session(self.case.root) as conn:
                self._sizes = {r[0]: r[1] for r in conn.execute(
                    "SELECT relpath, size FROM files WHERE evidence_id = ? "
                    "AND kind = 'file'", (self.evidence_id,))}
            if not self._sizes:
                raise EvidenceError(
                    f"{self.evidence_id} has no manifest yet: run `ingest` "
                    "(folder) or `archive` (archive) on it first.")
            log.info("%s: tree of %d files", self.evidence_id, len(self._sizes))
        return self._sizes

    def names(self) -> list:
        return sorted(self._load())

    def exists(self, relpath: str) -> bool:
        return relpath in self._load()

    def size(self, relpath: str):
        return self._load().get(relpath)

    def sha256(self, relpath: str):
        with _index.session(self.case.root) as conn:
            r = conn.execute("SELECT sha256 FROM files WHERE evidence_id = ? "
                             "AND relpath = ?", (self.evidence_id, relpath)
                             ).fetchone()
        return r[0] if r else None


class FolderTree(Tree):
    kind = "folder"

    def _path(self, relpath):
        p = Path(self.item.source).joinpath(*safe_relpath(relpath).parts)
        if not blocker.is_inside(p, self.item.source):
            raise EvidenceError(f"{relpath!r} resolves outside "
                                f"{self.evidence_id}.")
        return p

    def read(self, relpath: str, cap: int = 64 << 20) -> bytes:
        with blocker.open_evidence(self._path(relpath)) as fh:
            data = fh.read(cap + 1)
        if len(data) > cap:
            raise EvidenceError(f"{relpath}: over the {cap:,}-byte read cap.")
        return data

    def copy(self, relpath: str, dest):
        return copy_evidence_to_case(self.case, self._path(relpath), dest)

    def head(self, relpath: str, n: int) -> bytes:
        """The first `n` bytes only (EXIF, magic numbers)."""
        with blocker.open_evidence(self._path(relpath)) as fh:
            return fh.read(n)


class ArchiveTree(Tree):
    kind = "archive"

    def read(self, relpath: str, cap: int = 64 << 20) -> bytes:
        from .archivecase import read_member
        return read_member(self.case, self.evidence_id, relpath, cap=cap)

    def copy(self, relpath: str, dest):
        from .archivecase import copy_member
        return copy_member(self.case, self.evidence_id, relpath, dest)

    def head(self, relpath: str, n: int) -> bytes:
        """The first `n` bytes only — the rest of the member is not inflated."""
        from .archivecase import member_chunks
        return b"".join(member_chunks(self.case, self.evidence_id, relpath,
                                      limit=n))


class ImageFsTree(Tree):
    """The ext4 / F2FS file systems of an Android physical image (A12),
    read through `imagefs` — nothing mounted, nothing extracted."""
    kind = "image-fs"

    def read(self, relpath: str, cap: int = 64 << 20) -> bytes:
        from . import imagefs
        return imagefs.read(self.case, self.evidence_id, relpath, cap=cap)

    def copy(self, relpath: str, dest):
        from . import imagefs
        return imagefs.copy(self.case, self.evidence_id, relpath, dest)

    def head(self, relpath: str, n: int) -> bytes:
        from . import imagefs
        return b"".join(imagefs.chunks(self.case, self.evidence_id, relpath,
                                       limit=n))[:n]


def open_tree(case, evidence_id: str) -> Tree:
    item = case.evidence_item(evidence_id)
    if item.kind == "logical-folder":
        return FolderTree(case, evidence_id)
    if item.kind == "archive":
        return ArchiveTree(case, evidence_id)
    if item.kind == "raw-image":
        from . import imagefs
        if imagefs.has_fs(case, evidence_id):
            return ImageFsTree(case, evidence_id)
        raise EvidenceError(
            f"{evidence_id} is a disk image with no file systems in the case "
            "yet: for an Android image run `add-image-fs` on it first (a "
            "Windows disk's files come through its volume parsers).")
    raise EvidenceError(f"{evidence_id} is a {item.kind}; a file tree is read "
                        "from a folder, an archive or an Android image's "
                        "file systems.")
