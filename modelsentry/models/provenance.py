"""What identifies a model file besides its content: hash, size and declared licence.

The licence comes from the model card, the ``README.md`` next to the file. The Hugging Face
Hub keeps it there in a YAML block (keys ``license`` and ``license_name``, checked on
2026-12-24 in ``docs/hub/model-cards.md`` of ``huggingface/hub-docs``). It is a claim of the
publisher and is not verified.
"""

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path

import yaml

from modelsentry.models.errors import ProvenanceError
from modelsentry.models.limits import MIB

MAX_CARD_BYTES = MIB
_CARD = "README.md"
_FENCE = "---"
_OTHER = "other"

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Provenance:
    """Facts about one file.

    Attributes:
        sha256: Hash of the content, in hexadecimal.
        size: Size in bytes.
        licenses: Declared licences as written in the model card; empty if there are none.
    """

    sha256: str
    size: int
    licenses: tuple[str, ...] = ()


def describe(path: Path) -> Provenance:
    """Hash a file and look up its declared licence.

    Args:
        path: A model file.

    Raises:
        ProvenanceError: The file cannot be read.
    """
    if not path.is_file():
        msg = f"{path} is not a regular file"
        raise ProvenanceError(msg)
    try:
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
            size = handle.tell()
    except OSError as exc:
        msg = f"cannot read {path}: {exc.strerror}"
        raise ProvenanceError(msg) from exc
    return Provenance(digest, size, _card_licenses(path.parent / _CARD))


def _card_licenses(card: Path) -> tuple[str, ...]:
    if not card.is_file() or card.is_symlink():
        return ()
    try:
        with card.open("rb") as handle:
            text = handle.read(MAX_CARD_BYTES).decode("utf-8", errors="replace")
    except OSError as exc:
        logger.warning("no licence read from %s: %s", card, exc.strerror)
        return ()
    try:
        return parse_licenses(text)
    except (yaml.YAMLError, RecursionError, ValueError):
        logger.warning("no licence read from %s: its YAML block is not valid", card)
        return ()


def parse_licenses(card: str) -> tuple[str, ...]:
    r"""The licences a model card declares.

    Args:
        card: Text of the ``README.md``.

    Raises:
        yaml.YAMLError: The YAML block is malformed.

    Example:
        >>> parse_licenses("---\nlicense: apache-2.0\n---\n# My model")
        ('apache-2.0',)
        >>> parse_licenses("---\nlicense: other\nlicense_name: my-terms\n---\n")
        ('my-terms',)
    """
    lines = card.splitlines()
    if not lines or lines[0].strip() != _FENCE:
        return ()
    end = next((i for i, line in enumerate(lines[1:], 1) if line.strip() == _FENCE), None)
    metadata = yaml.safe_load("\n".join(lines[1:end])) if end else None
    if not isinstance(metadata, dict):
        return ()
    declared = metadata.get("license")
    name = metadata.get("license_name")
    if declared == _OTHER and isinstance(name, str) and name:
        declared = name
    values = declared if isinstance(declared, list) else [declared]
    return tuple(dict.fromkeys(v for v in values if isinstance(v, str) and v))
