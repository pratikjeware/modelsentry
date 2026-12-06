"""Helpers shared by the scanner tests."""

import io

from modelsentry.findings import Finding
from modelsentry.models.limits import ScanLimits
from modelsentry.models.pickle_scan import StreamContext, scan_pickles
from modelsentry.models.policy import PicklePolicy, default_policy
from modelsentry.models.streams import BoundedReader

POLICY = default_policy()


def context(
    policy: PicklePolicy | None = None, limits: ScanLimits | None = None, depth: int = 0
) -> StreamContext:
    """A stream context for an in-memory test stream."""
    return StreamContext("test.pkl", None, policy or POLICY, limits or ScanLimits(), depth)


def scan_bytes(
    data: bytes,
    *,
    policy: PicklePolicy | None = None,
    limits: ScanLimits | None = None,
    probe: bool = False,
) -> list[Finding] | None:
    """Scan ``data`` as a (possibly multi-stream) pickle."""
    ctx = context(policy, limits)
    reader = BoundedReader(io.BytesIO(data), ctx.limits.max_stream_bytes, "test size")
    return scan_pickles(reader, ctx, probe=probe)


def findings_of(
    data: bytes, *, policy: PicklePolicy | None = None, limits: ScanLimits | None = None
) -> list[Finding]:
    """Scan ``data`` in normal mode, where the result is never ``None``."""
    result = scan_bytes(data, policy=policy, limits=limits)
    assert result is not None
    return result


def rule_ids(findings: list[Finding]) -> list[str]:
    """Rule IDs in order."""
    return [finding.rule_id for finding in findings]


def globals_of(findings: list[Finding]) -> set[str]:
    """Every ``global`` named in finding evidence."""
    return {f.evidence["global"] for f in findings if "global" in f.evidence}
