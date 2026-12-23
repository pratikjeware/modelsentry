"""Names the Keras analyzer trusts or refuses (``policies/keras.yaml``)."""

from dataclasses import dataclass
from functools import cache
from importlib import resources

import yaml


@dataclass(frozen=True, slots=True)
class KerasPolicy:
    """Built-in and dangerous names of the Keras serialization formats.

    Attributes:
        builtin_classes: Class names that ship with Keras 3 or tf-keras. Legacy configs
            carry only the class name, so this is what tells a built-in from a custom
            object.
        trusted_packages: Top-level packages whose classes are not custom objects.
        non_modeling_functions: Keras functions that a model has no reason to call and
            that read, download, load or unlock something.
        tensorflow_io_symbols: TensorFlow symbols that touch files, reachable through a
            legacy ``TFOpLambda`` layer.
    """

    builtin_classes: frozenset[str]
    trusted_packages: frozenset[str]
    non_modeling_functions: frozenset[str]
    tensorflow_io_symbols: frozenset[str]


@cache
def keras_policy() -> KerasPolicy:
    """The built-in policy.

    Example:
        >>> "Dense" in keras_policy().builtin_classes
        True
    """
    source = resources.files("modelsentry.models").joinpath("policies/keras.yaml")
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    return KerasPolicy(**{key: frozenset(names) for key, names in data.items()})
