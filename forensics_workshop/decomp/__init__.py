# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Pure-Python decompressors the standard library lacks: LZ4, LZO1X / LZO-RLE
and Zstandard. Decode only — never encode — written from the published
formats (lz4 block/frame spec, the Linux kernel's lzo1x_decompress_safe,
RFC 8878 for zstd), so the core stays standard-library only (FORENSICS_PLAN
§1.1). Used by the F2FS reader (compressed files), and for `.lz4` / `.zst`
containers (`tar.zst` phone extractions, A10).

Every decoder takes an output cap: input from evidence may be hostile, and a
decompression bomb must stop with an error, not fill memory.
"""

from ._err import DecompressError                   # noqa: F401
from .lz4 import lz4_block, lz4_frame               # noqa: F401
from .lzo import lzo1x                              # noqa: F401
from .xxhash import xxh32, xxh64                    # noqa: F401
from .zstd import zstd_decompress                   # noqa: F401
