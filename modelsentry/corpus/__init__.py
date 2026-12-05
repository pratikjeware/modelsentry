"""Safe, labelled sample corpus for evaluating ModelSentry's detectors.

The corpus is *generated*, never downloaded or committed: every artifact is built
byte by byte from code in this package, so its exact contents are reviewable and
reproducible. Malicious samples are **defanged**: their payload only runs
``touch modelsentry_canary`` (relative path), prints ``modelsentry-canary`` or opens a
URL on the localhost discard port. Nothing in this package ever deserialises,
renders or executes an artifact. See ``docs/decisions/0002-generated-corpus.md``.
"""
