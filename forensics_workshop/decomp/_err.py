# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""The one error every decoder raises on corrupt or hostile input."""


class DecompressError(ValueError):
    """Corrupt, truncated or hostile compressed data (or over the cap)."""
