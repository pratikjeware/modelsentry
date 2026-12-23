"""Resource limits that bound every scan (AGENTS.md A.6: bound all external input)."""

from dataclasses import dataclass

MIB = 1024**2
GIB = 1024**3


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """Upper bounds applied while scanning one file.

    Reaching any ``max_*`` limit stops that part of the scan and produces an MS-SCAN-001
    finding, so an incomplete scan never looks clean.

    Attributes:
        max_stream_bytes: Bytes read from any single stream (a file, a zip or tar
            member, or a decompressed stream). Bounds decompression bombs.
        max_opcodes: Pickle opcodes, GGUF metadata values or ONNX protobuf fields
            analysed per stream.
        max_members: Zip or tar members, or HDF5 objects, inspected per file.
        max_streams: Concatenated pickle streams analysed per file (legacy PyTorch
            files contain five).
        max_depth: Nesting depth of containers and embedded pickles.
        signature_window_bytes: Leading bytes of each stream matched against the YARA
            rules. Not a completeness limit: the format analyzers read past it, so a
            larger stream is not reported.

    Example:
        >>> ScanLimits().max_depth
        4
    """

    max_stream_bytes: int = 4 * GIB
    max_opcodes: int = 10_000_000
    max_members: int = 10_000
    max_streams: int = 64
    max_depth: int = 4
    signature_window_bytes: int = 32 * MIB
