# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Timestamps: stored raw, decoded beside, never replaced.

Every timestamp this engine reads is a MEASURED value in some epoch and some
unit — WebKit microseconds since 1601, PRTime microseconds since 1970, POSIX
nanoseconds from `stat`. A decoding mistake is the commonest error a
forensic parser makes, and the most damaging, because the decoded value
looks exactly as authoritative as a correct one.

So the rule is structural: **the raw value is kept, and the decoded value
is stored beside it with the name of the epoch that produced it.** A wrong
epoch can then be corrected from the record rather than from the evidence.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

UTC = timezone.utc
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=UTC)   # Apple "Mac absolute time"
DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=UTC)     # .NET DateTime ticks
GPS_EPOCH = datetime(1980, 1, 6, tzinfo=UTC)     # GPS time (no leap seconds)

#: name -> (epoch, the unit one raw integer counts)
EPOCHS = {
    "webkit_us": (WEBKIT_EPOCH, "microseconds"),   # Chromium, Edge, Brave
    "prtime_us": (UNIX_EPOCH, "microseconds"),     # Firefox places/forms
    "unix_s": (UNIX_EPOCH, "seconds"),
    "unix_ms": (UNIX_EPOCH, "milliseconds"),
    "unix_ns": (UNIX_EPOCH, "nanoseconds"),        # os.stat *_ns
    "filetime": (WEBKIT_EPOCH, "hundred-nanoseconds"),  # NTFS, USN, Win32
    "cocoa_s": (COCOA_EPOCH, "seconds"),           # Core Data, AddressBook, Safari
    "cocoa_ns": (COCOA_EPOCH, "nanoseconds"),      # iOS 11+ sms.db date
    # DFW_android_ingestion.md §3 — the Android end of the zoo
    "unix_us": (UNIX_EPOCH, "microseconds"),       # Google µs since 1970
    "java_ms": (UNIX_EPOCH, "milliseconds"),       # java.util.Date / Android
    "dotnet_ticks": (DOTNET_EPOCH, "hundred-nanoseconds"),  # Xamarin apps
    # GPS week+seconds folded to seconds; GPS runs ahead of UTC by the leap
    # seconds since 1980 (18 s since 2017) — NOT corrected here, and named
    "gps_s": (GPS_EPOCH, "seconds"),
}


def iso(dt: datetime) -> str:
    """UTC, microsecond precision, `Z` suffix. One format everywhere."""
    return (dt.astimezone(UTC).isoformat(timespec="microseconds")
            .replace("+00:00", "Z"))


def utc_now() -> str:
    return iso(datetime.now(UTC))


def local_offset() -> str:
    """The examiner machine's UTC offset right now, e.g. `-04:00`.

    Recorded on a case at creation because every "local time" an examiner
    later reads from the case is only interpretable against it.
    """
    offset = datetime.now().astimezone().utcoffset() or timedelta(0)
    minutes = int(offset.total_seconds() // 60)
    sign = "-" if minutes < 0 else "+"
    minutes = abs(minutes)
    return f"{sign}{minutes // 60:02d}:{minutes % 60:02d}"


def decode(raw, epoch: str) -> str | None:
    """Decode one raw timestamp, or None when there is nothing to decode.

    None is returned for NULL, for zero (every format here uses 0 as
    "never set", and decoding it would print 1601 or 1970 as though it had
    happened), for a value that is not an integer, and for a value outside
    the range a `datetime` can hold. It is never guessed at.
    """
    if epoch not in EPOCHS:
        raise ValueError(f"unknown epoch {epoch!r}; known: {sorted(EPOCHS)}")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if value == 0:
        return None
    base, unit = EPOCHS[epoch]
    try:
        if unit == "microseconds":
            delta = timedelta(microseconds=value)
        elif unit == "milliseconds":
            delta = timedelta(milliseconds=value)
        elif unit == "nanoseconds":
            delta = timedelta(microseconds=value // 1000)
        elif unit == "hundred-nanoseconds":
            delta = timedelta(microseconds=value // 10)
        else:
            delta = timedelta(seconds=value)
        return iso(base + delta)
    except (OverflowError, ValueError):
        return None


def filetime_fraction(raw) -> int | None:
    """The sub-second part of a FILETIME, in 100-nanosecond ticks (0–9 999 999).

    NTFS keeps 100 ns resolution. A timestamp whose fraction is exactly zero
    was either written by something that works in whole seconds (FAT, a ZIP
    entry, a tool that set it by hand) or lands on a second by chance — one
    in ten million. It is a measurement, recorded so a report can say which
    timestamps are whole seconds; what that means is the examiner's call.
    """
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return value % 10_000_000


def from_ns(ns) -> str | None:
    """A `stat` nanosecond value, decoded. Zero is a real value here."""
    if ns is None:
        return None
    try:
        return iso(UNIX_EPOCH + timedelta(microseconds=int(ns) // 1000))
    except (OverflowError, ValueError, TypeError):
        return None


def infer_unix_unit(raw) -> str | None:
    """For a column whose unit changed between versions of the software
    that wrote it. Returns `unix_s` or `unix_ms`, or None.

    This is an INFERENCE and every caller records it as one: the value is
    read as milliseconds when it is too large to be a plausible count of
    seconds (beyond the year 5138), and as seconds otherwise.
    """
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return "unix_ms" if value > 100_000_000_000 else "unix_s"


def infer_cocoa_unit(raw) -> str | None:
    """iOS `sms.db` stored `date` in seconds since 2001 until iOS 11, then
    switched to nanoseconds. Returns `cocoa_s` or `cocoa_ns`, or None.

    An INFERENCE, recorded as one: a seconds count in this century is ~10^8–10^9,
    a nanoseconds count ~10^17, so anything past the year-5000-ish seconds
    ceiling is read as nanoseconds. Callers keep the raw value beside it.
    """
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return "cocoa_ns" if value > 100_000_000_000 else "cocoa_s"


def decode_relative(offset, base_raw, base_epoch: str) -> tuple:
    """A time stored as an OFFSET from a base the file names elsewhere
    (Android usagestats: event offset in ms + the file's begin time).

    Returns (absolute raw in the base's epoch, decoded UTC, how) — `how`
    names the arithmetic so the record shows it was derived."""
    if offset is None or base_raw is None:
        return None, None, "no offset or no base"
    try:
        absolute = int(base_raw) + int(offset)
    except (TypeError, ValueError):
        return None, None, "not integers"
    return absolute, decode(absolute, base_epoch), \
        f"{base_epoch}: base {base_raw} + offset {offset}"


def guess_epoch(raw) -> tuple:
    """A GUESS at the epoch of an unlabelled integer, by magnitude, for
    values that decode to 2000-2040. Returns (epoch or None, label). The
    label always says it is a guess — a parser that knows the epoch never
    calls this."""
    try:
        v = int(raw)
    except (TypeError, ValueError):
        return None, "not an integer"
    lo, hi = 946684800, 2208988800          # 2000-01-01 … 2040-01-01, seconds
    for name, scale in (("unix_s", 1), ("unix_ms", 10 ** 3),
                        ("unix_us", 10 ** 6), ("unix_ns", 10 ** 9)):
        if lo * scale <= v < hi * scale:
            return name, f"GUESSED {name} by magnitude"
    webkit_off = 11644473600
    if (lo + webkit_off) * 10 ** 6 <= v < (hi + webkit_off) * 10 ** 6:
        return "webkit_us", "GUESSED webkit_us by magnitude"
    return None, "no plausible epoch"
