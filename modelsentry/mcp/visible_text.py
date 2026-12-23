r"""Finds characters a person cannot see and recovers the text a model still reads.

A model receives the raw characters of a description; the approval dialog shows glyphs.
Zero-width characters split words so that a search misses them, and the Unicode *tag*
characters mirror ASCII invisibly, so whole sentences can hide in an empty-looking string.
"""

import re
import unicodedata

_TAG_BASE = 0xE0000
_TAG_FIRST, _TAG_LAST = 0xE0020, 0xE007E
# Emoji flags of regions (England, Scotland, Wales) are a black flag plus tag characters.
_EMOJI_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b\u200e\u200f"
    "\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0\U000e0000-\U000e0fff]"
)
# Joiners are part of emoji and of several scripts; between ASCII characters they are not.
_ASCII_JOINER = re.compile("(?<=[\x21-\x7e])[\u200c\u200d]+(?=[\x21-\x7e])")
_JOINERS = re.compile("[\u200c\u200d]")
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def invisible_characters(text: str) -> tuple[int, list[str]]:
    r"""Count invisible and control characters that have no use in a description.

    Args:
        text: Raw text.

    Returns:
        The number of such characters and the distinct code points.

    Example:
        >>> invisible_characters("a\u200bb")
        (1, ['U+200B'])
    """
    rest = _EMOJI_FLAG.sub("", text)
    found = "".join(
        match
        for pattern in (_INVISIBLE, _ASCII_JOINER, _CONTROL)
        for match in pattern.findall(rest)
    )
    return len(found), sorted({f"U+{ord(char):04X}" for char in found})


def hidden_message(text: str) -> str:
    """Decode text written in Unicode tag characters.

    Example:
        >>> hidden_message("ok" + "".join(chr(0xE0000 + ord(c)) for c in "run"))
        'run'
    """
    rest = _EMOJI_FLAG.sub("", text)
    return "".join(chr(ord(c) - _TAG_BASE) for c in rest if _TAG_FIRST <= ord(c) <= _TAG_LAST)


def normalise(text: str) -> str:
    r"""Text as a model may understand it, for phrase matching.

    Tag characters become the ASCII they mirror, other invisible characters disappear,
    compatibility forms are unified, and white space collapses to single spaces.

    Example:
        >>> normalise("Do\u200b NOT\n  tell")
        'do not tell'
    """
    decoded = "".join(
        chr(ord(c) - _TAG_BASE) if _TAG_FIRST <= ord(c) <= _TAG_LAST else c for c in text
    )
    visible = _JOINERS.sub("", _INVISIBLE.sub("", decoded))
    unified = unicodedata.normalize("NFKC", visible).replace("\u2019", "'").casefold()
    return " ".join(_CONTROL.sub(" ", unified).split())
