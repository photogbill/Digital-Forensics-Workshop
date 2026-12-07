# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The ONLY module that touches the optional crypto library.

FORENSICS_PLAN §9.1 / DFW_android_ingestion.md §0 rule 7: `cryptography`
(Apache-2.0/BSD) or `pycryptodome` (BSD/public domain) — both pass the
licence rule — imported lazily, inside functions, only on a decryption path
(an encrypted ADB backup today; WhatsApp crypt backups and AES ZIP members
when those are built). Without either library the engine still imports and
runs, and every caller reports *decryption unavailable — install the
`crypto` extra* instead of failing. Key derivation uses the standard
library (`hashlib.pbkdf2_hmac`).
"""

from __future__ import annotations

import hashlib


class CryptoUnavailable(RuntimeError):
    """No permitted crypto library is installed."""


def available() -> str | None:
    """The library that would be used, or None."""
    try:
        import cryptography  # noqa: F401
        return "cryptography"
    except ImportError:
        pass
    try:
        import Crypto  # noqa: F401
        return "pycryptodome"
    except ImportError:
        return None


def pbkdf2_sha1(password: bytes, salt: bytes, rounds: int, n: int = 32):
    return hashlib.pbkdf2_hmac("sha1", password, salt, rounds, n)


class _Cbc:
    """Incremental AES-CBC decryption, whichever library is present."""

    def __init__(self, key: bytes, iv: bytes):
        lib = available()
        if lib == "cryptography":
            from cryptography.hazmat.primitives.ciphers import (Cipher,
                                                                algorithms,
                                                                modes)
            self._d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
            self._kind = "c"
        elif lib == "pycryptodome":
            from Crypto.Cipher import AES
            self._d = AES.new(key, AES.MODE_CBC, iv)
            self._kind = "p"
            self._buf = b""
        else:
            raise CryptoUnavailable(
                "decryption needs the optional crypto library — install the "
                "engine's `crypto` extra (cryptography)")

    def update(self, data: bytes) -> bytes:
        if self._kind == "c":
            return self._d.update(data)
        self._buf += data
        n = len(self._buf) // 16 * 16
        out, self._buf = self._d.decrypt(self._buf[:n]), self._buf[n:]
        return out

    def finalize(self) -> bytes:
        if self._kind == "c":
            return self._d.finalize()
        return b""


def aes_cbc(key: bytes, iv: bytes) -> _Cbc:
    return _Cbc(key, iv)


def unpad(data: bytes) -> bytes:
    n = data[-1] if data else 0
    if not 1 <= n <= 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding — wrong password?")
    return data[:-n]
