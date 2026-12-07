# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Android ADB backups (`adb backup` → `.ab`), read as a stream.

Format (AOSP `BackupManagerService`, documented in its source): text lines

    ANDROID BACKUP
    <version>            1–5
    <compressed>         1 = zlib-deflated
    <encryption>         none | AES-256
    [AES-256 only:] user-password salt (hex), master-key checksum salt (hex),
                    PBKDF2 rounds, user IV (hex), encrypted master-key blob (hex)

then the payload: (AES-256-CBC under the master key) → (zlib) → a TAR whose
members are `apps/<package>/<domain>/<path>` (domains: `a` apk, `db`
databases, `f` files, `sp` shared_prefs, `r` the app's root, `c` cache,
`nb` no_backup, `ef` external files, `k` key/value, `_manifest`).

`AbStream` is a read-only, forward-only file object over the decoded TAR —
nothing is written anywhere; a second read starts the decode again.
`domain_path()` maps a backup member to where it lived on the phone, so the
Android parsers find `data/data/<pkg>/databases/…` exactly as in a file-
system extraction (the stored name is kept beside it).
"""

from __future__ import annotations

import io
import zlib

from .. import blocker
from ..errors import EvidenceError

MAGIC = b"ANDROID BACKUP\n"
DOMAINS = {"db": "databases", "f": "files", "sp": "shared_prefs", "r": "",
           "c": "cache", "nb": "no_backup", "a": "(apk)", "k": "(key-value)",
           "ef": "(external)", "obb": "(obb)"}


def parse_header(fh) -> dict:
    head = fh.read(4096)
    if not head.startswith(MAGIC):
        raise EvidenceError("not an Android backup")
    lines, pos = [], len(MAGIC)
    want = 3
    while len(lines) < want:
        nl = head.find(b"\n", pos)
        if nl < 0:
            raise EvidenceError("truncated backup header")
        lines.append(head[pos:nl].decode("ascii", "replace"))
        pos = nl + 1
        if len(lines) == 3 and lines[2] == "AES-256":
            want = 8
    h = {"version": int(lines[0]), "compressed": lines[1] == "1",
         "encryption": lines[2], "payload_offset": pos}
    if h["encryption"] == "AES-256":
        h.update(user_salt=bytes.fromhex(lines[3]),
                 checksum_salt=bytes.fromhex(lines[4]),
                 rounds=int(lines[5]), user_iv=bytes.fromhex(lines[6]),
                 master_blob=bytes.fromhex(lines[7]))
    elif h["encryption"] != "none":
        raise EvidenceError(f"unknown backup encryption {h['encryption']!r}")
    return h


def _master_key(h: dict, password: str):
    from ..android import crypto
    ukey = crypto.pbkdf2_sha1(password.encode("utf-8"), h["user_salt"],
                              h["rounds"])
    c = crypto.aes_cbc(ukey, h["user_iv"])
    blob = crypto.unpad(c.update(h["master_blob"]) + c.finalize())
    i = 0
    n = blob[i]
    iv = blob[i + 1:i + 1 + n]
    i += 1 + n
    n = blob[i]
    key = blob[i + 1:i + 1 + n]
    return key, iv


class AbStream(io.RawIOBase):
    """The decoded TAR inside an ADB backup, forward-only."""

    def __init__(self, path, password: str | None = None):
        self._fh = blocker.open_evidence(path)
        self.header = parse_header(self._fh)
        self._fh.seek(self.header["payload_offset"])
        self._cipher = None
        if self.header["encryption"] == "AES-256":
            if not password:
                self._fh.close()
                raise EvidenceError("this ADB backup is encrypted (AES-256): "
                                    "give its backup password")
            key, iv = _master_key(self.header, password)
            from ..android import crypto
            self._cipher = crypto.aes_cbc(key, iv)
        self._z = zlib.decompressobj() if self.header["compressed"] else None
        self._buf = b""
        self._eof = False
        self._pending_pad = b""

    def readable(self):
        return True

    def _more(self):
        raw = self._fh.read(1 << 20)
        if not raw:
            tail = b""
            if self._cipher is not None:
                from ..android import crypto
                last = self._pending_pad + self._cipher.finalize()
                tail = crypto.unpad(last) if last else b""
                self._pending_pad = b""
            if self._z is not None:
                tail = self._z.decompress(tail) + self._z.flush()
            self._buf += tail
            self._eof = True
            return
        if self._cipher is not None:
            dec = self._pending_pad + self._cipher.update(raw)
            # keep the last block back until the end: it carries the padding
            dec, self._pending_pad = dec[:-16], dec[-16:]
            raw = dec
        if self._z is not None:
            raw = self._z.decompress(raw)
        self._buf += raw

    def readinto(self, b):
        while len(self._buf) < len(b) and not self._eof:
            self._more()
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n

    def close(self):
        try:
            self._fh.close()
        finally:
            super().close()


def domain_path(name: str) -> tuple[str, str]:
    """`apps/com.whatsapp/db/msgstore.db` → (`data/data/com.whatsapp/
    databases/msgstore.db`, how). Unknown shapes are kept as stored."""
    parts = name.split("/")
    if len(parts) >= 3 and parts[0] == "apps":
        pkg, dom, rest = parts[1], parts[2], "/".join(parts[3:])
        if dom == "_manifest":
            return f"adb-backup/{pkg}/_manifest", "backup manifest"
        if dom == "ef":
            return (f"data/media/0/Android/data/{pkg}/{rest}",
                    "ADB backup domain ef → external files")
        if dom == "a":
            return f"data/app/{pkg}/{rest}", "ADB backup domain a → apk"
        mapped = DOMAINS.get(dom)
        if mapped is not None and not mapped.startswith("("):
            sub = f"{mapped}/{rest}" if mapped else rest
            return (f"data/data/{pkg}/{sub}".rstrip("/"),
                    f"ADB backup domain {dom} → {mapped or 'app root'}")
        return f"adb-backup/{pkg}/{dom}/{rest}", f"ADB backup domain {dom}"
    return name, "as stored"
