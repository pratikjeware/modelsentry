"""Bar charts for ``analysis.ipynb`` as SVG text.

The notebook needs one kind of chart, so it does without a plotting library and its large
dependency tree (ADR 0018).
"""

from collections.abc import Mapping
from xml.sax.saxutils import escape

_WIDTH = 720
_LABELS = 220
_BARS = 420
_ROW = 30
_TOP = 44
_BAR_HEIGHT = 18
_RADIUS = 4
_FILL, _TEXT, _AXIS = "#257de0", "#1a1a1a", "#e7e7e7"
_MAX_LABEL = 34


def bars(title: str, counts: Mapping[str, int]) -> str:
    """Draw one horizontal bar per entry, in the given order, with its number at the end.

    Args:
        title: What is counted.
        counts: Label to number.

    Example:
        >>> bars("Models", {"a<b": 2}).count("a&lt;b")
        2
    """
    largest = max(counts.values(), default=0) or 1
    rows = [
        _bar(_TOP + index * _ROW, label, number, number / largest)
        for index, (label, number) in enumerate(counts.items())
    ]
    height = _TOP + _ROW * len(counts) + 6
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{_WIDTH}" height="{height}" '
        f'viewBox="0 0 {_WIDTH} {height}" role="img" font-family="sans-serif" font-size="13" '
        f'fill="{_TEXT}"><rect width="100%" height="100%" fill="#ffffff"/>'
        f'<text x="8" y="24" font-size="15">{escape(title)}</text>{"".join(rows)}'
        f'<path d="M{_LABELS} {_TOP - 6}V{height - 6}" stroke="{_AXIS}"/></svg>'
    )


def _bar(y: int, label: str, number: int, share: float) -> str:
    width = share * _BARS
    radius = min(_RADIUS, width)
    # Rounded at the end of the data, square at the baseline.
    shape = (
        f"M{_LABELS} {y}h{width - radius:.1f}q{radius:.1f} 0 {radius:.1f} {radius:.1f}"
        f"v{_BAR_HEIGHT - 2 * radius:.1f}q0 {radius:.1f} -{radius:.1f} {radius:.1f}H{_LABELS}z"
    )
    middle = y + _BAR_HEIGHT - 5
    short = label if len(label) <= _MAX_LABEL else f"{label[: _MAX_LABEL - 1]}…"
    return (
        f'<g><title>{escape(label)}: {number:,}</title><path d="{shape}" fill="{_FILL}"/>'
        f'<text x="{_LABELS - 8}" y="{middle}" text-anchor="end">{escape(short)}</text>'
        f'<text x="{_LABELS + width + 6:.1f}" y="{middle}">{number:,}</text></g>'
    )
