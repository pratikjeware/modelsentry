"""Resource limits that bound every scan (AGENTS.md A.6: bound all external input)."""

from dataclasses import dataclass

GIB = 1024**3


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """Upper bounds applied while scanning one file.

    Reaching any limit stops that part of the scan and produces an MS-SCAN-001
    finding, so an incomplete scan never looks clean.

    Attributes:
        max_stream_bytes: Bytes read from any single stream (a file, a zip or tar
            member, or a decompressed stream). Bounds decompression bombs.
        max_opcodes: Pickle opcodes analysed per stream.
        max_members: Zip or tar members inspected per archive.
        max_streams: Concatenated pickle streams analysed per file (legacy PyTorch
            files contain five).
        max_depth: Nesting depth of containers and embedded pickles.

    Example:
        >>> ScanLimits().max_depth
        4
    """

    max_stream_bytes: int = 4 * GIB
    max_opcodes: int = 10_000_000
    max_members: int = 10_000
    max_streams: int = 64
    max_depth: int = 4
