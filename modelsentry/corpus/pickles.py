"""Builders for raw pickle streams, both defanged-malicious and benign.

Malicious streams are assembled opcode by opcode with
:class:`~modelsentry.corpus.pickle_asm.PickleAssembler`. Benign streams are produced
with :func:`pickle.dumps` on plain built-in data, which is exactly how legitimate
tools create them; ``pickle.dumps`` only serialises and never executes anything.
"""

import pickle
from collections import OrderedDict
from enum import StrEnum

from modelsentry.corpus.payloads import CANARY_SHELL, PAYLOADS_BY_SLUG, Payload
from modelsentry.corpus.pickle_asm import PickleAssembler

_MEMO_PADDING = "modelsentry corpus padding"


class Encoding(StrEnum):
    """How the dangerous global is encoded in a malicious pickle."""

    GLOBAL_P0 = "global-p0"
    """Protocol 0 text ``GLOBAL`` opcode."""
    GLOBAL_P2 = "global-p2"
    """Protocol 2 binary stream with ``GLOBAL``."""
    STACK_GLOBAL_P4 = "stack-global-p4"
    """Protocol 4 ``STACK_GLOBAL`` with the strings pushed immediately before it."""
    MEMO_STACK_GLOBAL_P4 = "memo-stack-global-p4"
    """Protocol 4 ``STACK_GLOBAL`` fed from memo slots stored earlier in the stream."""


def direct_call(payload: Payload, encoding: Encoding) -> bytes:
    r"""Build a pickle whose only effect is ``payload.module.name(*payload.args)``.

    Args:
        payload: The defanged callable and arguments.
        encoding: How the global import is expressed.

    Returns:
        The pickle bytes.

    Example:
        >>> from modelsentry.corpus.payloads import PAYLOADS_BY_SLUG
        >>> direct_call(PAYLOADS_BY_SLUG["os-system"], Encoding.GLOBAL_P0)[:11]
        b'cos\nsystem\n'
    """
    match encoding:
        case Encoding.GLOBAL_P0:
            asm = PickleAssembler(0).global_(payload.module, payload.name)
        case Encoding.GLOBAL_P2:
            asm = PickleAssembler(2).global_(payload.module, payload.name)
        case Encoding.STACK_GLOBAL_P4:
            asm = PickleAssembler(4).global_(payload.module, payload.name)
        case Encoding.MEMO_STACK_GLOBAL_P4:
            asm = _memo_indirect_global(payload.module, payload.name)
    return asm.value(payload.args).reduce().stop()


def _memo_indirect_global(module: str, name: str) -> PickleAssembler:
    """Store module and name in the memo, push filler, then fetch them back.

    A scanner that only looks at the two opcodes before ``STACK_GLOBAL`` sees two
    ``BINGET`` operations and no strings; it must simulate the memo to resolve the
    import (README section 6.1).
    """
    asm = PickleAssembler(4)
    asm.str_(module)
    module_slot = asm.put()
    asm.pop().str_(_MEMO_PADDING)
    asm.put()
    asm.pop().str_(name)
    name_slot = asm.put()
    asm.pop()
    return asm.get(module_slot).get(name_slot).stack_global()


def legacy_builtin_alias() -> bytes:
    """Build ``__builtin__.exec(...)``, the Python 2 module name Python 3 still maps.

    ``pickle`` translates ``__builtin__`` to ``builtins`` when ``fix_imports`` is true
    (the default), so denylists keyed only on ``builtins`` miss this sample.
    """
    exec_payload = PAYLOADS_BY_SLUG["builtins-exec"]
    return (
        PickleAssembler(2).global_("__builtin__", "exec").value(exec_payload.args).reduce().stop()
    )


def getattr_import_chain(import_module: str, import_name: str) -> bytes:
    """Build ``getattr(<import_module.import_name>('os'), 'system')(canary)``.

    The dangerous module ``os`` only ever appears as a *string argument*, never as a
    pickle global, which defeats scanners that only inspect imported globals.

    Args:
        import_module: Module of the import helper (``builtins`` or ``importlib``).
        import_name: Import helper (``__import__`` or ``import_module``).
    """
    asm = PickleAssembler(2).global_("builtins", "getattr").mark()
    asm.global_(import_module, import_name).value(("os",)).reduce()
    asm.str_("system").tuple_from_mark().reduce()
    return asm.value((CANARY_SHELL,)).reduce().stop()


def nested_pickle(inner: bytes, module: str) -> bytes:
    """Build a pickle that calls ``<module>.loads(inner)`` on an embedded pickle.

    Args:
        inner: The embedded (malicious) pickle stream.
        module: ``pickle`` or ``_pickle``.
    """
    return PickleAssembler(4).global_(module, "loads").value((inner,)).reduce().stop()


def injected_state_dict(payload: Payload) -> bytes:
    """Build a model-like dict whose ``_metadata`` value is a malicious REDUCE.

    This mimics the common real-world pattern of a legitimate-looking state dict
    with one poisoned entry.
    """
    asm = PickleAssembler(2)
    asm.empty_dict().mark()
    asm.str_("layer.weight").value([0, 1, 2, 3])
    asm.str_("layer.bias").value([0])
    asm.str_("_metadata").global_(payload.module, payload.name).value(payload.args).reduce()
    return asm.setitems().stop()


BENIGN_OBJECTS: dict[str, object] = {
    "flat-dict": {"learning_rate": 0.001, "epochs": 3, "name": "tiny-model"},
    "nested-config": {"model": {"hidden": [64, 32], "activation": "relu"}, "seed": 1234},
    "token-list": ["<s>", "</s>", "hello", "world", "modelsentry"],
    "weights-floats": [[0.25, -0.5, 1.0], [0.0, 0.125, -2.0]],
    "vocab-map": {f"token{i}": i for i in range(32)},
    "mixed-tuple": (1, 2.5, "three", None, True, (4, 5)),
    "ordered-dict": OrderedDict([("encoder.weight", [1.0, 2.0]), ("encoder.bias", [0.5])]),
    "byte-buffer": {"blob": b"\x00\x01\x02modelsentry", "shape": (13,)},
    # Set members are integers: a set of strings is pickled in hash order, which
    # changes with PYTHONHASHSEED and would break byte-identical corpus builds.
    "sets": {"labels": frozenset({7, 11}), "ids": {1, 2, 3}},
}
"""Plain built-in objects whose pickles reference only harmless globals."""


def benign_pickle(key: str, protocol: int) -> bytes:
    """Serialise one of :data:`BENIGN_OBJECTS` with ``pickle.dumps``.

    Args:
        key: Key in :data:`BENIGN_OBJECTS`.
        protocol: Pickle protocol to use.
    """
    return pickle.dumps(BENIGN_OBJECTS[key], protocol=protocol)
