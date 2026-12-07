# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""A8 for Android: deleted-record recovery over every database the other
groups parsed in this run AND every other SQLite file in the extraction. Rows are parser `android`, artefact `recovered-row`, with
provenance `recovered` (freeblock / unallocated / freelist), `wal-history`
(a version only the WAL — or the main-file page it replaced — still holds)
or `journal`."""

from __future__ import annotations

import logging

from .. import index as _index
from .. import sqlite_recover
from ..hashing import hash_bytes
from ..recovercase import read_db_set, rows_for
from .store import Run

log = logging.getLogger(__name__)


def run_recover(run: Run, progress=None) -> None:
    ctx = run.ctx
    # every database the parsers read, then every other SQLite file under the
    # root — deleted rows in an app nobody parses still matter
    with _index.session(ctx.case.root) as conn:
        every = [ctx.rel(r[0]) for r in conn.execute(
            "SELECT relpath FROM files WHERE evidence_id = ? AND kind = "
            "'file' AND type_id = 'sqlite' AND relpath LIKE ?",
            (ctx.evidence_id, ctx.root + "%"))]
    dbs = list(dict.fromkeys(list(run.databases) + every))
    for n, rel in enumerate(dbs, 1):
        if progress:
            progress(f"recover: {n} of {len(dbs)} — {rel}")
        try:
            data, wal, jr = read_db_set(ctx.tree, ctx.full(rel))
            result = sqlite_recover.recover(data, wal, jr)
        except Exception as exc:                      # noqa: BLE001
            run.problems.append(f"recover {rel}: {type(exc).__name__}: {exc}")
            continue
        rows = rows_for(result, rel)
        from .store import user_of
        for r in rows:
            r["user"] = user_of(rel)
        run.add(rel, hash_bytes(data).sha256, rows, "recovered",
                {"freelist_pages": result["freelist_pages"]})
