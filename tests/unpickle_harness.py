"""Recording unpickler used **only by tests** to validate corpus pickles.

It proves that each generated pickle is a well-formed stream that would call the
callable its label claims, *without ever resolving a dangerous global*: every
global outside a tiny allowlist of inert built-ins is replaced by a
:class:`Recorder` that logs the call and returns a placeholder. It follows the
"Restricting Globals" pattern from the :mod:`pickle` documentation.

The harness only ever sees pickles that this repository generated itself, never
scanned or downloaded input. Production code must never unpickle anything; that is
enforced by ``tests/test_safety_gates.py`` and the Semgrep rules in CI.
"""

import codecs
import collections
import io
import pickle
from dataclasses import dataclass, field

# Inert callables legitimate pickles reference; the real object is returned so a
# benign pickle round-trips to an equal Python object.
SAFE_GLOBALS: dict[tuple[str, str], object] = {
    ("collections", "OrderedDict"): collections.OrderedDict,
    ("builtins", "set"): set,
    ("builtins", "frozenset"): frozenset,
    ("__builtin__", "set"): set,
    ("__builtin__", "frozenset"): frozenset,
    ("_codecs", "encode"): codecs.encode,
}


@dataclass(frozen=True)
class Call:
    """A recorded call of a replaced global (or of a placeholder it returned)."""

    target: str
    args: tuple[object, ...]


@dataclass
class Recording:
    """Everything a pickle tried to do while being loaded through the harness."""

    globals: list[str] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    persistent_ids: list[object] = field(default_factory=list)

    def called_with(self, needle: str) -> list[Call]:
        """Calls whose arguments contain ``needle`` in any str or bytes argument."""
        return [call for call in self.calls if _contains(call.args, needle)]


class Recorder:
    """Stand-in for a global: calling it records the call instead of running code."""

    def __init__(self, target: str, recording: Recording) -> None:
        """Create a recorder for ``target`` that logs into ``recording``."""
        self.target = target
        self._recording = recording

    def __call__(self, *args: object) -> "Recorder":
        """Record the call and return a placeholder for its result."""
        self._recording.calls.append(Call(self.target, args))
        return Recorder(f"{self.target}(...)", self._recording)

    def __setstate__(self, state: object) -> None:
        """Accept BUILD state without acting on it."""


class RecordingUnpickler(pickle.Unpickler):
    """Unpickler that replaces non-allowlisted globals with :class:`Recorder`."""

    def __init__(self, data: bytes, recording: Recording) -> None:
        """Prepare to load ``data``, logging into ``recording``."""
        super().__init__(io.BytesIO(data))
        self._recording = recording

    def find_class(self, module: str, name: str) -> object:
        """Return an inert allowlisted object or a recorder; never import anything."""
        self._recording.globals.append(f"{module}.{name}")
        return SAFE_GLOBALS.get((module, name)) or Recorder(f"{module}.{name}", self._recording)

    def persistent_load(self, pid: object) -> object:
        """Record a persistent ID (PyTorch storages) and return a placeholder."""
        self._recording.persistent_ids.append(pid)
        return Recorder("persistent", self._recording)


def record(data: bytes) -> tuple[object, Recording]:
    """Load ``data`` through the harness and return the result and recording."""
    recording = Recording()
    result = RecordingUnpickler(data, recording).load()
    return result, recording


def _contains(value: object, needle: str) -> bool:
    if isinstance(value, str):
        return needle in value
    if isinstance(value, bytes):
        return needle.encode() in value
    if isinstance(value, list | tuple):
        return any(_contains(item, needle) for item in value)
    return False
