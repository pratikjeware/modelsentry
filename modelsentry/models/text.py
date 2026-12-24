"""Make strings taken from scanned files safe and short enough for a finding."""

_MAX_LENGTH = 120


def shorten(text: str, limit: int = _MAX_LENGTH) -> str:
    r"""Escape control characters and cut ``text`` to ``limit`` characters.

    Args:
        text: Untrusted text.
        limit: Maximum length of the result.

    Example:
        >>> shorten("a\x1b[2Jb")
        'a\\x1b[2Jb'
        >>> shorten("abcdef", limit=4)
        'abc…'
    """
    clipped = text[: limit + 1]
    printable = "".join(c if c.isprintable() else repr(c)[1:-1] for c in clipped)
    return printable if len(printable) <= limit else printable[: limit - 1] + "…"


def printable(text: str) -> str:
    r"""Escape what cannot be encoded: file names that are not UTF-8 contain surrogates.

    Example:
        >>> printable("a\udcff.pkl")
        'a\\udcff.pkl'
    """
    return text.encode("utf-8", "backslashreplace").decode("utf-8")
