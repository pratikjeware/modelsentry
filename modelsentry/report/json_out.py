"""JSON output for ``modelsentry scan --format json``.

The document is stable and versioned (``schema_version``) so CI pipelines can
consume it; SARIF and CycloneDX outputs follow in milestone M5.
"""

import json
from collections.abc import Sequence
from dataclasses import asdict

from modelsentry import __version__
from modelsentry.findings import ScanResult

SCHEMA_VERSION = 1


def scan_json(results: Sequence[ScanResult]) -> str:
    """Serialise scan results.

    Args:
        results: Results in scan order.

    Returns:
        Pretty-printed JSON ending with a newline.

    Example:
        >>> import json
        >>> json.loads(scan_json([]))["schema_version"]
        1
    """
    document = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "modelsentry", "version": __version__},
        "results": [
            {
                "path": result.path,
                "format": result.artifact_format,
                "max_severity": result.max_severity,
                "findings": [asdict(finding) for finding in result.findings],
            }
            for result in results
        ],
    }
    return json.dumps(document, indent=2) + "\n"
