"""Library of published chat templates, identified by hash.

``policies/chat_templates.yaml`` lists the SHA-256 of templates that model publishers
ship, taken from a pinned commit of llama.cpp's ``models/templates`` directory. A
template that matches is one many people have reviewed; a template that does not match
is merely unknown. Hashes are taken over a normalised form, so line endings, trailing
spaces and surrounding blank lines do not matter.
"""

import hashlib
from functools import cache
from importlib import resources

import yaml

_LIBRARY = "policies/chat_templates.yaml"


def template_hash(source: str) -> str:
    r"""SHA-256 of ``source`` after normalising line endings and trailing whitespace.

    Example:
        >>> template_hash("a \r\nb\n") == template_hash("a\nb")
        True
    """
    lines = [line.rstrip() for line in source.splitlines()]
    normalised = "\n".join(lines).strip()
    return hashlib.sha256(normalised.encode("utf-8", errors="replace")).hexdigest()


def is_known_template(source: str) -> bool:
    """Whether ``source`` is a published template from the library."""
    return template_hash(source) in _known_hashes()


@cache
def _known_hashes() -> frozenset[str]:
    text = resources.files("modelsentry.models").joinpath(_LIBRARY).read_text(encoding="utf-8")
    return frozenset(yaml.safe_load(text)["templates"].values())
