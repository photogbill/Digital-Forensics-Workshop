# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""SQLite deleted-record recovery, from the bytes alone.

FORENSICS_PLAN §9.7 item 5 / DFW_android_ingestion.md A8 — "the deleted
texts". Shared by the Android, browser and iOS parsers. It never opens a
database with the SQLite library (which could checkpoint or repair it); it
reads the file format (sqlite.org/fileformat2.html) directly:

* **The schema** from page 1 (`sqlite_master`), each table's columns from
  its CREATE statement, and every b-tree page that belongs to each table.
* **Live rows** are NOT returned — the parsers have those. What is returned:
  - **freeblocks and unallocated space** inside each table's pages: deleted
    cells whose bytes are still there (their first bytes are usually
    overwritten by the freeblock header, so records are found by CARVING:
    a record header whose serial types fit the table's columns);
  - **freelist pages**: whole pages released by deletes — parsed as leaf
    pages where their header survives, carved otherwise;
  - **the WAL, frame by frame**: every committed (and uncommitted) version of
    every page, in order — "what this row said before it was edited or
    deleted". A row version that differs from the live row, or whose rowid
    is no longer live, is reported with its frame and commit number;
  - **a rollback journal**: the pages as they were BEFORE the interrupted or
    last transaction.
* Every record says where it came from (`source`, page, offset, frame) and
  how sure the match is (`confidence`: `structural` when a cell parsed
  through its own header, `carved` when found by schema fit). Recovered rows
  are reconstructions and are never merged into live results.
"""

from __future__ import annotations

import logging
import re
import struct

log = logging.getLogger(__name__)

HEADER_MAGIC = b"SQLite format 3\x00"
WAL_MAGICS = (0x377F0682, 0x377F0683)
JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
LEAF_TABLE, INTERIOR_TABLE, LEAF_INDEX, INTERIOR_INDEX = 0x0D, 0x05, 0x0A, 0x02


class RecoverError(ValueError):
    """Not an SQLite database this reader can walk."""


# -- primitives ------------------------------------------------------------------

def varint(buf, i):
    """SQLite's big-endian varint (1–9 bytes). Returns (value, next)."""
    v = 0
    for k in range(8):
        if i + k >= len(buf):
            raise RecoverError("truncated varint")
        b = buf[i + k]
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            return v, i + k + 1
    if i + 8 >= len(buf):
        raise RecoverError("truncated varint")
    return (v << 8) | buf[i + 8], i + 9


def serial_size(t: int) -> int:
    if t in (0, 8, 9, 10, 11):
        return 0
    if 1 <= t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    raise RecoverError(f"serial type {t}")


def _value(t, b, enc):
    if t == 0:
        return None
    if 1 <= t <= 6:
        return int.from_bytes(b, "big", signed=True)
    if t == 7:
        return struct.unpack(">d", b)[0]
    if t == 8:
        return 0
    if t == 9:
        return 1
    if t >= 12 and t % 2 == 0:
        return bytes(b)
    if t >= 13:
        return bytes(b).decode(enc, "replace")
    raise RecoverError(f"serial type {t}")


def decode_record(buf, i, end, enc="utf-8"):
    """(values, serial types, bytes used) of the record at `i`, or raise."""
    hsize, j = varint(buf, i)
    if hsize < 2 or i + hsize > end:
        raise RecoverError("bad header size")
    types = []
    while j < i + hsize:
        t, j = varint(buf, j)
        if t in (10, 11):
            raise RecoverError("reserved serial type")
        types.append(t)
    if j != i + hsize:
        raise RecoverError("header overran")
    k = i + hsize
    vals = []
    for t in types:
        n = serial_size(t)
        if k + n > end:
            raise RecoverError("body overran")
        vals.append(_value(t, buf[k:k + n], enc))
        k += n
    return vals, types, k - i


# -- the file ---------------------------------------------------------------------

class Db:
    def __init__(self, data: bytes):
        if data[:16] != HEADER_MAGIC:
            raise RecoverError("no SQLite header")
        ps = struct.unpack_from(">H", data, 16)[0]
        self.page_size = 65536 if ps == 1 else ps
        self.reserved = data[20]
        self.usable = self.page_size - self.reserved
        self.enc = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}.get(
            struct.unpack_from(">I", data, 56)[0], "utf-8")
        self.freelist_trunk, self.freelist_count = struct.unpack_from(
            ">II", data, 32)
        self.data = data
        self.pages = len(data) // self.page_size

    def page(self, n, data=None):
        d = self.data if data is None else data
        off = (n - 1) * self.page_size
        return d[off:off + self.page_size]

    def _hdr_off(self, n):
        return 100 if n == 1 else 0

    # -- b-tree walk ----------------------------------------------------------
    def table_pages(self, root):
        """Every page of one table's b-tree (interior and leaf)."""
        out, stack, seen = [], [root], set()
        while stack:
            n = stack.pop()
            if n in seen or not 1 <= n <= self.pages:
                continue
            seen.add(n)
            out.append(n)
            pg, h = self.page(n), self._hdr_off(n)
            kind = pg[h]
            if kind == INTERIOR_TABLE:
                count = struct.unpack_from(">H", pg, h + 3)[0]
                stack.append(struct.unpack_from(">I", pg, h + 8)[0])
                for c in range(count):
                    p = struct.unpack_from(">H", pg, h + 12 + 2 * c)[0]
                    stack.append(struct.unpack_from(">I", pg, p)[0])
        return out

    def leaf_cells(self, pg, h, enc=None):
        """(rowid, values, offset) for every cell on a table leaf page,
        following overflow chains."""
        enc = enc or self.enc
        if pg[h] != LEAF_TABLE:
            return
        count = struct.unpack_from(">H", pg, h + 3)[0]
        for c in range(count):
            p = struct.unpack_from(">H", pg, h + 8 + 2 * c)[0]
            try:
                plen, q = varint(pg, p)
                rowid, q = varint(pg, q)
                payload = self._payload(pg, q, plen)
                vals, _t, _n = decode_record(payload, 0, len(payload), enc)
                yield rowid, vals, p
            except (RecoverError, struct.error, IndexError):
                continue

    def _payload(self, pg, q, plen):
        u = self.usable
        x = u - 35
        if plen <= x:
            return pg[q:q + plen]
        m = ((u - 12) * 32 // 255) - 23
        k = m + (plen - m) % (u - 4)
        local = k if k <= x else m
        out = bytearray(pg[q:q + local])
        nxt = struct.unpack_from(">I", pg, q + local)[0]
        guard = 0
        while nxt and len(out) < plen and guard < 100000:
            guard += 1
            if not 1 <= nxt <= self.pages:
                break
            op = self.page(nxt)
            nxt = struct.unpack_from(">I", op, 0)[0]
            out += op[4:4 + min(u - 4, plen - len(out))]
        return bytes(out)

    def freelist_pages(self):
        out, trunk, guard = [], self.freelist_trunk, 0
        while trunk and guard < 1_000_000 and 1 <= trunk <= self.pages:
            guard += 1
            pg = self.page(trunk)
            nxt, n = struct.unpack_from(">II", pg, 0)
            out.append(trunk)
            for k in range(min(n, (self.usable - 8) // 4)):
                out.append(struct.unpack_from(">I", pg, 8 + 4 * k)[0])
            trunk = nxt
        return out


# -- schema -------------------------------------------------------------------------

def _columns(sql: str) -> list:
    m = re.search(r"\((.*)\)", sql or "", re.S)
    if not m:
        return []
    body, depth, cur, parts = m[1], 0, "", []
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    cols = []
    for p in parts:
        p = p.strip()
        word = p.split(None, 1)[0].strip('"`[]') if p else ""
        if not word or word.upper() in ("PRIMARY", "UNIQUE", "CHECK",
                                        "FOREIGN", "CONSTRAINT"):
            continue
        decl = p.split(None, 1)[1] if len(p.split(None, 1)) > 1 else ""
        cols.append({"name": word, "decl": decl.upper(),
                     "rowid_alias": bool(re.match(
                         r"INTEGER\s+PRIMARY\s+KEY", decl.upper()))})
    return cols


def schema(db: Db) -> dict:
    """{table: {"root": page, "columns": [...]}} from sqlite_master."""
    out = {}
    for page in db.table_pages(1):
        pg = db.page(page)
        for _rowid, vals, _off in db.leaf_cells(pg, db._hdr_off(page)):
            if len(vals) >= 5 and vals[0] == "table" and isinstance(vals[3],
                                                                    int):
                if str(vals[1]).startswith("sqlite_"):
                    continue
                out[vals[1]] = {"root": vals[3], "columns": _columns(vals[4])}
    return out


# -- carving ------------------------------------------------------------------------

def _fits(vals, types, cols) -> bool:
    if len(types) != len(cols):
        return False
    texty = 0
    for v, t, c in zip(vals, types, cols):
        d = c["decl"]
        if c["rowid_alias"]:
            if t != 0:
                return False
            continue
        if "INT" in d and t not in (0, 1, 2, 3, 4, 5, 6, 8, 9):
            return False
        if ("CHAR" in d or "TEXT" in d or "CLOB" in d) and not (
                t == 0 or t >= 13 and t % 2 == 1):
            return False
        if "BLOB" in d and not (t == 0 or t >= 12):
            return False
        if t >= 13 and t % 2 == 1:
            texty += 1
    return bool(texty) or any(t != 0 for t in types)


def carve(region: bytes, base: int, tables: dict, enc: str, min_cols=2):
    """Find records in a region whose shape fits a table. Each hit claims its
    bytes, so overlapping false hits are suppressed."""
    out, i = [], 0
    while i < len(region) - 2:
        hit = None
        try:
            vals, types, used = decode_record(region, i, len(region), enc)
        except (RecoverError, IndexError):
            vals = None
        if vals is not None:
            for name, t in tables.items():
                if len(t["columns"]) >= min_cols and _fits(vals, types,
                                                           t["columns"]):
                    hit = (name, vals, used)
                    break
        if hit:
            name, vals, used = hit
            out.append({"table": name, "values": vals, "offset": base + i,
                        "confidence": "carved"})
            i += used
        else:
            i += 1
    return out


_INT_TYPES = (0, 1, 2, 3, 4, 5, 6, 8, 9)


def carve_headless(region: bytes, base: int, name: str, cols: list, enc: str,
                   starts=range(0, 8)):
    """A deleted cell's first 4 bytes are overwritten by the freeblock header
    (payload length, rowid, the record-header size and the first serial
    type, for small cells). Rebuild the header from the schema: read the
    surviving serial types for columns 2..n, try the first column's possible
    types (the rowid alias is always NULL; an INTEGER column one of the
    integer types), and accept only a record whose every value fits."""
    if len(cols) < 2:
        return []
    first = cols[0]
    if first["rowid_alias"]:
        t1s = (0,)
    elif "INT" in first["decl"]:
        t1s = _INT_TYPES
    else:
        return []                     # a lost TEXT length cannot be rebuilt
    out = []
    for s0 in starts:
        try:
            j, rest = s0, []
            for _ in range(len(cols) - 1):
                t, j = varint(region, j)
                if t in (10, 11):
                    raise RecoverError("reserved")
                rest.append(t)
        except (RecoverError, IndexError):
            continue
        for t1 in t1s:
            types = [t1] + rest
            k, vals, ok = j, [], True
            for t in types:
                n = serial_size(t)
                if k + n > len(region):
                    ok = False
                    break
                vals.append(_value(t, region[k:k + n], enc))
                k += n
            if ok and _fits(vals, types, cols):
                if first["rowid_alias"]:
                    vals[0] = "(rowid lost)"
                elif t1:
                    vals[0] = f"{vals[0]} (first column rebuilt)"
                out.append({"table": name, "values": vals,
                            "offset": base + s0, "end": k, "confidence":
                            "carved (header rebuilt from schema)"})
                return out
    return out


def carve_freeblock(region, base, name, table, enc):
    """Walk a (possibly coalesced) freeblock cell by cell. When SQLite frees
    a cell it writes a 4-byte freeblock header over the cell's start, and
    adjacent freeblocks are merged — so EVERY cell inside has lost its first
    bytes. Each is rebuilt from the schema in turn; an intact record found
    on the way is taken as it is."""
    out, cur = [], 0
    cols = table["columns"]
    while cur < len(region) - 4:
        hit = carve_headless(region[cur:], base + cur, name, cols, enc)
        if hit:
            used = hit[0].pop("end")
            out.append(hit[0])
            cur += max(used, 1)
            continue
        try:
            vals, types, used = decode_record(region, cur, len(region), enc)
            if _fits(vals, types, cols):
                out.append({"table": name, "values": vals,
                            "offset": base + cur, "confidence": "carved"})
                cur += used
                continue
        except (RecoverError, IndexError):
            pass
        cur += 1
    return out


def _free_regions(pg, h, usable):
    """(offset, bytes) of each freeblock and of the unallocated gap."""
    kind = pg[h]
    if kind not in (LEAF_TABLE, INTERIOR_TABLE, LEAF_INDEX, INTERIOR_INDEX):
        return [(0, pg[:usable], False)]   # not a b-tree page any more
    hdr = 8 if kind in (LEAF_TABLE, LEAF_INDEX) else 12
    count = struct.unpack_from(">H", pg, h + 3)[0]
    content = struct.unpack_from(">H", pg, h + 5)[0] or 65536
    gap_start = h + hdr + 2 * count
    regions = []
    if content > gap_start:
        regions.append((gap_start, pg[gap_start:content], False))
    fb, guard = struct.unpack_from(">H", pg, h + 1)[0], 0
    while fb and guard < 1000 and fb + 4 <= usable:
        guard += 1
        nxt, size = struct.unpack_from(">HH", pg, fb)
        # the 4 header bytes are the freeblock's own; the rest is old cell
        regions.append((fb + 4, pg[fb + 4:fb + size], True))
        if nxt and nxt <= fb:
            break
        fb = nxt
    return regions


# -- the three sources ---------------------------------------------------------------

def recover(data: bytes, wal: bytes | None = None,
            journal: bytes | None = None) -> dict:
    """Everything recoverable from one database and its sidecars."""
    db = Db(data)
    sch = schema(db)
    overlay = _wal_committed(db, wal) if wal else {}
    owner, live = {}, {}
    for name, t in sch.items():
        for p in db.table_pages(t["root"]):
            owner[p] = name
            pg = overlay.get(p) or db.page(p)
            for rowid, vals, _o in db.leaf_cells(pg, db._hdr_off(p)):
                live[(name, rowid)] = vals
    # pages that exist only in the WAL (the table grew there)
    for p, pg in overlay.items():
        if p not in owner and pg[100 if p == 1 else 0] == LEAF_TABLE:
            for rowid, vals, _o in db.leaf_cells(pg, 100 if p == 1 else 0):
                tname = _match(vals, sch)
                if tname:
                    owner[p] = tname
                    live[(tname, rowid)] = vals
    found = []
    # 1) freeblocks + unallocated space in each table's own pages
    for p, name in owner.items():
        pg = db.page(p)
        for off, region, is_fb in _free_regions(pg, db._hdr_off(p),
                                                db.usable):
            if is_fb:
                hits = carve_freeblock(region, off, name, sch[name], db.enc)
            else:
                hits = carve(region, off, {name: sch[name]}, db.enc)
            for r in hits:
                found.append(dict(r, source="freeblock" if is_fb
                                  else "unallocated", page=p))
    # 2) freelist pages
    for p in db.freelist_pages():
        if not 1 <= p <= db.pages:
            continue
        pg = db.page(p)
        structural = list(db.leaf_cells(pg, 0)) if pg[0] == LEAF_TABLE else []
        if structural:
            for rowid, vals, off in structural:
                tname = _match(vals, sch)
                found.append({"table": tname, "values": vals, "rowid": rowid,
                              "offset": off, "page": p, "source": "freelist",
                              "confidence": "structural"})
        else:
            for r in carve(pg[:db.usable], 0, sch, db.enc):
                found.append(dict(r, source="freelist", page=p))
    # 3) WAL history — and the main-file pages the WAL replaced
    history = []
    if wal:
        history = wal_history(db, wal, sch, owner, live)
        for p in overlay:
            if p > db.pages:
                continue
            for rowid, vals, off in db.leaf_cells(db.page(p), db._hdr_off(p)):
                tname = owner.get(p) or _match(vals, sch)
                now = live.get((tname, rowid))
                if now != vals:
                    history.append({
                        "table": tname, "rowid": rowid, "values": vals,
                        "page": p, "offset": off, "frame": None,
                        "commit": 0, "source": "main file (replaced by WAL)",
                        "state": "deleted since" if now is None
                        else "earlier version (edited since)",
                        "confidence": "structural"})
    # 4) rollback journal
    if journal:
        found += journal_pages(db, journal, sch, owner, live)
    log.info("recovered %d records + %d WAL versions from %d tables",
             len(found), len(history), len(sch))
    return {"tables": {k: [c["name"] for c in v["columns"]]
                       for k, v in sch.items()},
            "records": found, "wal_history": history,
            "freelist_pages": db.freelist_count, "page_size": db.page_size}


def _match(vals, sch):
    for name, t in sch.items():
        if len(t["columns"]) == len(vals):
            return name
    return None


def _wal_committed(db: Db, wal: bytes) -> dict:
    """{page: bytes} — the last COMMITTED version of each page in the WAL."""
    if len(wal) < 32:
        return {}
    magic, _v, psize, _c, salt1, salt2 = struct.unpack_from(">IIIIII", wal, 0)
    if magic not in WAL_MAGICS or psize != db.page_size:
        return {}
    pos, pending, done = 32, {}, {}
    while pos + 24 + psize <= len(wal):
        pno, dbsize, s1, s2 = struct.unpack_from(">IIII", wal, pos)
        if (s1, s2) != (salt1, salt2):
            break
        pending[pno] = wal[pos + 24:pos + 24 + psize]
        pos += 24 + psize
        if dbsize:
            done.update(pending)
            pending = {}
    return done


def wal_history(db: Db, wal: bytes, sch, owner, live) -> list:
    if len(wal) < 32:
        return []
    magic, _ver, psize, ckpt, salt1, salt2 = struct.unpack_from(">IIIIII",
                                                                wal, 0)
    if magic not in WAL_MAGICS or psize != db.page_size:
        return []
    out, frame, commit = [], 0, 0
    pos = 32
    pending = []
    while pos + 24 + psize <= len(wal):
        pno, dbsize, s1, s2 = struct.unpack_from(">IIII", wal, pos)
        if (s1, s2) != (salt1, salt2):
            break                                     # stale frames follow
        frame += 1
        page = wal[pos + 24:pos + 24 + psize]
        pos += 24 + psize
        name = owner.get(pno)
        h = 100 if pno == 1 else 0
        for rowid, vals, off in db.leaf_cells(page, h):
            if name is None:
                name2 = _match(vals, sch)
            else:
                name2 = name
            now = live.get((name2, rowid))
            if now == vals:
                continue                              # same as the live row
            pending.append({"table": name2, "rowid": rowid, "values": vals,
                            "page": pno, "frame": frame, "offset": off,
                            "source": "wal",
                            "state": "deleted since" if now is None
                            else "earlier version (edited since)",
                            "confidence": "structural"})
        if dbsize:                                    # a commit frame
            commit += 1
            for p in pending:
                p["commit"] = commit
            out += pending
            pending = []
    for p in pending:
        p["commit"] = None
        p["state"] += " — UNCOMMITTED frame"
    out += pending
    # one entry per distinct (table,rowid,values)
    seen, uniq = set(), []
    for r in out:
        key = (r["table"], r["rowid"], repr(r["values"]))
        if key not in seen:
            seen.add(key)
            uniq.append(r)
    return uniq


def journal_pages(db: Db, journal: bytes, sch, owner, live) -> list:
    if journal[:8] != JOURNAL_MAGIC or len(journal) < 28:
        return []
    _n, _nonce, _init, sector, psize = struct.unpack_from(">IIIII",
                                                          journal, 8)
    psize = psize or db.page_size
    pos = sector or 512
    out = []
    while pos + 4 + psize + 4 <= len(journal):
        pno = struct.unpack_from(">I", journal, pos)[0]
        page = journal[pos + 4:pos + 4 + psize]
        pos += 4 + psize + 4
        name = owner.get(pno)
        for rowid, vals, off in db.leaf_cells(page, 100 if pno == 1 else 0):
            tname = name or _match(vals, sch)
            if live.get((tname, rowid)) == vals:
                continue
            out.append({"table": tname, "rowid": rowid, "values": vals,
                        "page": pno, "offset": off, "source": "journal",
                        "state": "before the journalled transaction",
                        "confidence": "structural"})
    return out
