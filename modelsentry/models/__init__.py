"""Analyzers for model artifacts.

:mod:`.scanner` detects the format (:mod:`.sniff`), opens containers and runs the
matching analyzer: :mod:`.pickle_scan` with the import policy (:mod:`.policy`),
:mod:`.keras_scan`, :mod:`.gguf_scan` with :mod:`.jinja_scan`, :mod:`.onnx_scan` and
:mod:`.safetensors_scan`. :mod:`.external` cross-checks pickles with other scanners.
"""
