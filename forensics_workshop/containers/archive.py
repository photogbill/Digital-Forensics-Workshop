# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Read-only look inside an evidence archive — ZIP first, TAR shaped in.

DFW_android_ingestion.md phase A0 (and the reader A1 keeps). A phone
extraction usually arrives as a ZIP of the file system (Belkasoft, Magnet,
Cellebrite file-system output, GrayKey, most CTFs) — or a TAR, an ADB backup
or a vendor package. **It is never extracted wholesale.** This module lists
what is inside by reading the archive's own index (the ZIP central directory,
the TAR headers) through `blocker.open_evidence`, and reads a single member
into memory only when asked, with a size cap.

What a member row records, beyond name and size:

* **Times as the container keeps them.** ZIP DOS times are LOCAL, 2-second,
  and carry no zone — kept raw and flagged zone-less. The precise extra fields
  are decoded when present: `UT` 0x5455 (Unix seconds, UTC), NTFS 0x000a
  (FILETIMEs, UTC), Info-ZIP Unix 0x7875 (owner) and 0x5855 (old Unix times).
* **Method, flags and encryption** — stored/deflate/deflate64/bzip2/lzma…,
  the data-descriptor and UTF-8 flags, ZipCrypto vs WinZip AES (0x9901).
* **POSIX mode** when the archive was made on Unix (`create_system == 3`).
* **Name problems** (hostile or careless archives): absolute paths, `..`,
  drive letters, backslashes, NUL bytes, over-long names, duplicates and
  case collisions. Recorded, never fatal.

Nothing here writes anything: there is no writer in `blocker.WRITERS` for
this module, and the ratchet keeps it that way.
"""

from __future__ import annotations

import logging
import os
import re
import struct
import tarfile
import time
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from .. import blocker
from ..errors import EvidenceError

log = logging.getLogger(__name__)

PARSER_VERSION = "archive-0.1 (2026-12-07)"

#: ZIP compression methods by number (APPNOTE 4.4.5). Python reads 0, 8, 12
#: and 14; deflate64 (9) is the one common method it cannot.
ZIP_METHODS = {0: "stored", 1: "shrunk", 6: "imploded", 8: "deflate",
               9: "deflate64", 12: "bzip2", 14: "lzma", 93: "zstd",
               95: "xz", 96: "jpeg", 97: "wavpack", 98: "ppmd", 99: "aes"}
READABLE_METHODS = frozenset({0, 8, 12, 14})

#: Extra-field header ids worth naming (APPNOTE 4.5 + Info-ZIP extra.fld).
EXTRA_IDS = {0x0001: "zip64", 0x000A: "ntfs-times", 0x0017: "strong-encryption",
             0x5455: "ut-times", 0x5855: "unix-old", 0x7855: "unix-uid-gid",
             0x7875: "unix-owner", 0x9901: "winzip-aes",
             0x6375: "unicode-comment", 0x7075: "unicode-path",
             0xCAFE: "jar-marker", 0xD935: "android-align"}

#: `ZipInfo.create_system` — who made the member.
CREATE_SYSTEMS = {0: "msdos", 3: "unix", 7: "macintosh", 10: "ntfs",
                  11: "vfat", 19: "osx"}

MAX_NAME = 1024              # longer than any real Android path
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

#: How many bytes `read_member` will put in memory without being told more.
DEFAULT_READ_CAP = 8 * 1024 * 1024


# --------------------------------------------------------------------------
# what was handed over


def _is_zip(path) -> bool:
    with blocker.open_evidence(path) as fh:
        return zipfile.is_zipfile(fh)


def sniff_format(path) -> dict:
    """Name the container from its first bytes (and its last, for ZIP).

    Returns {"format": ..., "detail": ..., "readable": bool}. Formats this
    engine does not read are still named, with what to do instead."""
    if not os.path.isfile(path):
        raise EvidenceError(f"{path} is not a file (is the drive plugged in?).")
    with blocker.open_evidence(path) as fh:
        head = fh.read(512)
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
    out = {"format": "unknown", "detail": "", "readable": False, "size": size}
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        out.update(format="zip", readable=True)
    elif head.startswith(b"ANDROID BACKUP\n"):
        enc = head.split(b"\n")[3:4]
        out.update(format="ab", readable=True,
                   detail="Android ADB backup"
                   + (" — ENCRYPTED (AES-256): needs its backup password"
                      if enc and enc[0] == b"AES-256" else ""))
    elif len(head) >= 262 and head[257:262] == b"ustar":
        out.update(format="tar", readable=True)
    elif head[:2] == b"\x1f\x8b":
        out.update(format="tar.gz?", readable=True,
                   detail="gzip stream — a TAR inside it is read")
    elif head[:3] == b"BZh":
        out.update(format="tar.bz2?", readable=True)
    elif head[:6] == b"\xfd7zXZ\x00":
        out.update(format="tar.xz?", readable=True)
    elif head[:4] == b"\x28\xb5\x2f\xfd":
        out.update(format="zstd", detail="zstd is not in the standard "
                   "library: decompress it with the zstd tool to a .tar "
                   "beside the evidence, and register that")
    elif head[:6] == b"7z\xbc\xaf\x27\x1c":
        out.update(format="7z", detail="7-Zip is not read here: export the "
                   "extraction as ZIP or TAR from the tool that made it")
    elif _is_zip(path):
        # data in front of the first member (a self-extractor, or hidden
        # bytes) — the central directory still finds it
        out.update(format="zip", readable=True,
                   detail="ZIP with data before the first member")
    lower = os.fspath(path).lower()
    if lower.endswith((".ofb",)):
        out.update(format="oxygen-ofb", readable=False,
                   detail="Oxygen Forensic backup — a closed format, not "
                   "readable here: export the extraction from Oxygen as a "
                   "file-system ZIP or TAR and register that")
    elif lower.endswith((".xry",)):
        out.update(format="xry", readable=False,
                   detail="MSAB XRY image — a closed format, not readable "
                   "here: export it from XRY as a file-system ZIP/TAR")
    if out["format"] == "zip":
        z01 = os.path.splitext(os.fspath(path))[0] + ".z01"
        if os.path.exists(z01):
            out.update(format="zip-split", readable=False,
                       detail="a SPLIT ZIP (.z01, .z02 … beside it). Join it "
                       "first into one .zip beside the evidence — 7-Zip: "
                       "open the .zip and 'Extract' is NOT needed; use "
                       "`zip -s 0 in.zip --out joined.zip` — then register "
                       "the joined file")
        else:
            try:
                with blocker.open_evidence(path) as zfh, \
                        zipfile.ZipFile(zfh) as zf:
                    names = set(zf.namelist()[:200000])
                if "report.xml" in names:
                    out.update(format="ufdr", readable=True,
                               detail="Cellebrite UFDR/reader package: the "
                               "file tree is read; report.xml is kept as the "
                               "VENDOR'S claims, apart from ours")
            except (zipfile.BadZipFile, OSError):
                pass
    log.info("sniff %s: %s (%d bytes) %s", path, out["format"], size,
             out["detail"])
    return out


# --------------------------------------------------------------------------
# extra fields and times


def _dos_time(dt) -> str:
    """A DOS time is local wall-clock time with no zone — say so."""
    try:
        return datetime(*dt).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return f"invalid {dt!r}"


def _unix(sec) -> str | None:
    try:
        return (UNIX_EPOCH + timedelta(seconds=sec)).isoformat()
    except (OverflowError, ValueError):
        return None


def _filetime(ft) -> str | None:
    if not ft:
        return None
    try:
        return (FILETIME_EPOCH + timedelta(microseconds=ft // 10)).isoformat()
    except (OverflowError, ValueError):
        return None


def parse_extra(extra: bytes) -> tuple[dict, list]:
    """Decode the extra-field block of one central-directory record.

    Returns (fields, problems): fields maps a name to its decoded content
    (unknown ids as `0xNNNN`: length); problems lists anything malformed."""
    fields: dict = {}
    problems: list = []
    i = 0
    while i + 4 <= len(extra):
        hid, ln = struct.unpack_from("<HH", extra, i)
        body = extra[i + 4:i + 4 + ln]
        i += 4 + ln
        if len(body) < ln:
            problems.append(f"extra field 0x{hid:04x} truncated")
            break
        name = EXTRA_IDS.get(hid, f"0x{hid:04x}")
        try:
            if hid == 0x5455 and body:
                flags = body[0]
                vals, j = {}, 1
                for bit, key in ((1, "mtime"), (2, "atime"), (4, "ctime")):
                    # the central directory carries only mtime even when the
                    # flags say more; read what is actually there
                    if flags & bit and j + 4 <= len(body):
                        raw = struct.unpack_from("<i", body, j)[0]
                        vals[key] = {"raw": raw, "utc": _unix(raw),
                                     "epoch": "unix-s"}
                        j += 4
                fields[name] = vals
            elif hid == 0x000A and len(body) >= 4:
                j, vals = 4, {}
                while j + 4 <= len(body):
                    tag, tl = struct.unpack_from("<HH", body, j)
                    if tag == 1 and tl >= 24:
                        m, a, c = struct.unpack_from("<QQQ", body, j + 4)
                        vals = {k: {"raw": v, "utc": _filetime(v),
                                    "epoch": "filetime"}
                                for k, v in (("mtime", m), ("atime", a),
                                             ("ctime", c))}
                    j += 4 + tl
                fields[name] = vals
            elif hid == 0x7875 and len(body) >= 3:
                usz = body[1]
                uid = int.from_bytes(body[2:2 + usz], "little")
                gsz = body[2 + usz]
                gid = int.from_bytes(body[3 + usz:3 + usz + gsz], "little")
                fields[name] = {"uid": uid, "gid": gid}
            elif hid == 0x5855 and len(body) >= 8:
                a, m = struct.unpack_from("<ii", body, 0)
                fields[name] = {"atime": _unix(a), "mtime": _unix(m)}
            elif hid == 0x9901 and len(body) >= 7:
                ver, vendor, strength, method = struct.unpack_from(
                    "<H2sBH", body, 0)
                fields[name] = {"version": ver, "bits": {1: 128, 2: 192,
                                3: 256}.get(strength, strength),
                                "real_method": ZIP_METHODS.get(method, method)}
            elif hid == 0x0001:
                fields[name] = {"bytes": ln}
            else:
                fields[name] = {"bytes": ln}
        except (struct.error, IndexError) as exc:
            problems.append(f"extra field 0x{hid:04x} unreadable: {exc}")
    if i < len(extra):
        problems.append(f"{len(extra) - i} stray bytes after the extra fields")
    return fields, problems


# --------------------------------------------------------------------------
# names


_DRIVE = re.compile(r"^[A-Za-z]:")


def name_problems(names) -> list:
    """Every hostile or careless member name, one dict each. Never raises.

    A name that would escape a destination folder, collide with another on
    Windows, or carry bytes Windows cannot hold is recorded here so that A1's
    working-copy writer refuses it by reason, and the page says why."""
    out = []
    seen: dict = {}
    folded: dict = {}
    for n in names:
        reasons = []
        if "\x00" in n:
            reasons.append("NUL byte in name")
        if n.startswith(("/", "\\")):
            reasons.append("absolute path")
        if _DRIVE.match(n):
            reasons.append("drive letter")
        if "\\" in n:
            reasons.append("backslash in name")
        parts = re.split(r"[/\\]", n)
        if ".." in parts:
            reasons.append("'..' component (path traversal)")
        if len(n) > MAX_NAME:
            reasons.append(f"name longer than {MAX_NAME} characters")
        if n in seen:
            reasons.append("duplicate name")
        seen[n] = True
        key = n.rstrip("/").casefold()
        if key in folded and folded[key] != n:
            reasons.append(f"differs only by case from {folded[key]!r} "
                           "(collides on Windows)")
        folded.setdefault(key, n)
        if reasons:
            out.append({"name": n, "problems": reasons})
    return out


# --------------------------------------------------------------------------
# members


@dataclass
class Member:
    name: str
    is_dir: bool
    size: int
    compressed: int
    method: str
    method_id: int
    readable: bool
    encrypted: str            # "" | "zipcrypto" | "aes-256" …
    crc32: str
    offset: int               # local header offset in the container
    dos_time_local: str       # zone-less, 2-second resolution
    precise_times: dict = field(default_factory=dict)
    posix_mode: str = ""
    owner: dict = field(default_factory=dict)
    made_by: str = ""
    flags: list = field(default_factory=list)
    extra_ids: list = field(default_factory=list)
    problems: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _zip_member(zi: zipfile.ZipInfo) -> Member:
    fields, problems = parse_extra(zi.extra or b"")
    enc = ""
    if zi.flag_bits & 0x1:
        enc = ("aes-%d" % fields["winzip-aes"]["bits"]
               if "winzip-aes" in fields else "zipcrypto")
    flags = []
    if zi.flag_bits & 0x8:
        flags.append("data-descriptor")
    if zi.flag_bits & 0x800:
        flags.append("utf-8-name")
    if zi.flag_bits & 0x40:
        flags.append("strong-encryption")
    precise = {}
    if "ut-times" in fields:
        precise["ut"] = fields["ut-times"]
    if "ntfs-times" in fields:
        precise["ntfs"] = fields["ntfs-times"]
    if "unix-old" in fields:
        precise["unix-old"] = fields["unix-old"]
    mode = ""
    if zi.create_system == 3 and zi.external_attr >> 16:
        mode = f"{zi.external_attr >> 16:o}"
    method = zi.compress_type
    return Member(
        name=zi.filename, is_dir=zi.is_dir(), size=zi.file_size,
        compressed=zi.compress_size,
        method=ZIP_METHODS.get(method, f"method-{method}"), method_id=method,
        readable=method in READABLE_METHODS and not enc,
        encrypted=enc, crc32=f"{zi.CRC:08x}", offset=zi.header_offset,
        dos_time_local=_dos_time(zi.date_time), precise_times=precise,
        posix_mode=mode, owner=fields.get("unix-owner", {}),
        made_by=CREATE_SYSTEMS.get(zi.create_system,
                                   f"system-{zi.create_system}"),
        flags=flags, extra_ids=sorted(fields), problems=problems)


def _zip_tail(fh, size: int) -> dict:
    """The end-of-central-directory facts zipfile does not expose."""
    span = min(size, 65536 + 22 + 56 + 20)
    fh.seek(size - span)
    tail = fh.read(span)
    eocd = tail.rfind(b"PK\x05\x06")
    out = {"zip64_end_record": b"PK\x06\x06" in tail,
           "zip64_locator": b"PK\x06\x07" in tail,
           "eocd_found": eocd >= 0, "comment_bytes": 0,
           "bytes_after_eocd": 0}
    if eocd >= 0 and eocd + 22 <= len(tail):
        clen = struct.unpack_from("<H", tail, eocd + 20)[0]
        out["comment_bytes"] = clen
        out["bytes_after_eocd"] = len(tail) - (eocd + 22 + clen)
    return out


def list_zip(path) -> dict:
    """Every member of a ZIP, from its central directory. Reads no member."""
    t0 = time.monotonic()
    with blocker.open_evidence(path) as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        tail = _zip_tail(fh, size)
        fh.seek(0)
        try:
            zf = zipfile.ZipFile(fh, "r")
        except zipfile.BadZipFile as exc:
            raise EvidenceError(f"{path}: not a readable ZIP ({exc}).") from exc
        with zf:
            infos = zf.infolist()
            log.info("central directory: %d entries in %.2fs", len(infos),
                     time.monotonic() - t0)
            members = [_zip_member(zi) for zi in infos]
            comment = zf.comment
    first = min((m.offset for m in members), default=0)
    log.info("listed %d members in %.2fs", len(members),
             time.monotonic() - t0)
    return {"format": "zip", "container_bytes": size, "members": members,
            "tail": tail, "comment": comment.decode("utf-8", "replace"),
            "bytes_before_first_member": first,
            "parser": PARSER_VERSION}


def list_tar(path) -> dict:
    """Every member of a TAR (plain or gz/bz2/xz), one sequential pass."""
    t0 = time.monotonic()
    members = []
    with blocker.open_evidence(path) as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(0)
        with tarfile.open(fileobj=fh, mode="r|*") as tf:
            for ti in tf:
                precise = {k: {"raw": ti.pax_headers[k], "epoch": "unix-s"}
                           for k in ("mtime", "atime", "ctime")
                           if k in ti.pax_headers}
                kind = ("dir" if ti.isdir() else "symlink" if ti.issym()
                        else "hardlink" if ti.islnk() else "file"
                        if ti.isfile() else "special")
                probs = [] if kind in ("dir", "file") else [
                    f"{kind} -> {ti.linkname}"]
                members.append(Member(
                    name=ti.name, is_dir=ti.isdir(), size=ti.size,
                    compressed=ti.size, method="tar", method_id=-1,
                    readable=ti.isfile(), encrypted="", crc32="",
                    offset=ti.offset_data, dos_time_local="",
                    precise_times={"tar_mtime_utc": _unix(ti.mtime),
                                   "tar_mtime_raw": ti.mtime, **precise},
                    posix_mode=f"{ti.mode:o}",
                    owner={"uid": ti.uid, "gid": ti.gid,
                           "uname": ti.uname, "gname": ti.gname},
                    made_by="tar", extra_ids=sorted(ti.pax_headers),
                    problems=probs))
    log.info("listed %d tar members in %.2fs", len(members),
             time.monotonic() - t0)
    return {"format": "tar", "container_bytes": size, "members": members,
            "tail": {}, "comment": "", "bytes_before_first_member": 0,
            "parser": PARSER_VERSION}


def list_ab(path, password: str | None = None) -> dict:
    """Every member of an ADB backup's TAR, in one forward pass."""
    from .abackup import AbStream
    t0 = time.monotonic()
    members = []
    stream = AbStream(path, password)
    header = {k: v for k, v in stream.header.items()
              if k in ("version", "compressed", "encryption")}
    with tarfile.open(fileobj=stream, mode="r|") as tf:
        for ti in tf:
            members.append(Member(
                name=ti.name, is_dir=ti.isdir(), size=ti.size,
                compressed=ti.size, method="adb-backup", method_id=-2,
                readable=ti.isfile(), encrypted="", crc32="",
                offset=len(members), dos_time_local="",
                precise_times={"tar_mtime_utc": _unix(ti.mtime),
                               "tar_mtime_raw": ti.mtime},
                posix_mode=f"{ti.mode:o}", owner={"uid": ti.uid,
                                                  "gid": ti.gid},
                made_by="adb backup", extra_ids=[], problems=[]))
    stream.close()
    log.info("listed %d ADB-backup members in %.2fs", len(members),
             time.monotonic() - t0)
    return {"format": "ab", "container_bytes": os.path.getsize(path),
            "members": members, "tail": {}, "comment": "",
            "bytes_before_first_member": 0, "parser": PARSER_VERSION,
            "ab_header": header}


def read_member(path, name: str, cap: int = DEFAULT_READ_CAP) -> bytes:
    """One ZIP member's bytes, into memory, CRC-checked by zipfile.

    Refused: a member bigger than `cap`, an encrypted member, a method the
    standard library cannot inflate. Writes nothing anywhere."""
    with blocker.open_evidence(path) as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            zi = zf.getinfo(name)
            if zi.file_size > cap:
                raise EvidenceError(f"{name}: {zi.file_size} bytes is over "
                                    f"the {cap}-byte read cap.")
            if zi.flag_bits & 0x1:
                raise EvidenceError(f"{name}: encrypted member.")
            if zi.compress_type not in READABLE_METHODS:
                raise EvidenceError(
                    f"{name}: compression method "
                    f"{ZIP_METHODS.get(zi.compress_type, zi.compress_type)} "
                    "is not readable here.")
            data = zf.read(zi)   # raises BadZipFile on a CRC mismatch
    log.info("read member %s (%d bytes)", name, len(data))
    return data


# --------------------------------------------------------------------------
# the A0 summary


def describe_archive(path) -> dict:
    """List a container and summarise its features. The A0 entry point."""
    sniff = sniff_format(path)
    fmt = sniff["format"]
    if fmt in ("zip", "ufdr"):
        listing = list_zip(path)
    elif fmt == "ab":
        listing = list_ab(path)
    elif fmt.startswith("tar"):
        listing = list_tar(path)
    else:
        why = sniff["detail"] or "not a container this engine reads"
        raise EvidenceError(f"{path}: {fmt} — {why}")
    members = listing["members"]
    files = [m for m in members if not m.is_dir]
    methods = Counter(m.method for m in files)
    extras = Counter(e for m in members for e in m.extra_ids)
    made_by = Counter(m.made_by for m in members)
    flags = Counter(f for m in members for f in m.flags)
    encrypted = Counter(m.encrypted for m in files if m.encrypted)
    unreadable = [m.name for m in files if not m.readable]
    names = name_problems(m.name for m in members)
    extra_problems = [{"name": m.name, "problems": m.problems}
                      for m in members if m.problems]
    dos = [m.dos_time_local for m in files if m.dos_time_local]
    summary = {
        "path": os.fspath(path), "format": fmt, "sniff": sniff,
        "parser": PARSER_VERSION,
        "container_bytes": listing["container_bytes"],
        "members": len(members), "files": len(files),
        "directories": len(members) - len(files),
        "uncompressed_bytes": sum(m.size for m in files),
        "compressed_bytes": sum(m.compressed for m in files),
        "largest": sorted(((m.size, m.name) for m in files), reverse=True)[:15],
        "methods": dict(methods), "extra_fields": dict(extras),
        "made_by": dict(made_by), "flags": dict(flags),
        "encrypted": dict(encrypted), "unreadable": unreadable[:200],
        "unreadable_count": len(unreadable),
        "zip64": bool(listing["tail"].get("zip64_end_record")
                      or extras.get("zip64")),
        "tail": listing["tail"], "comment": listing["comment"],
        "bytes_before_first_member": listing["bytes_before_first_member"],
        "dos_time_range_local": [min(dos), max(dos)] if dos else [],
        "name_problems": names[:500], "name_problem_count": len(names),
        "extra_problems": extra_problems[:200],
    }
    log.info("summary: %d members, methods %s, extras %s, %d name problems",
             len(members), dict(methods), dict(extras), len(names))
    return {"summary": summary, "members": members}
