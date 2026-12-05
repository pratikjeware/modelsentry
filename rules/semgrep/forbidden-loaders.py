"""Semgrep rule fixtures: each ``ruleid`` line must match, each ``ok`` line must not.

Run with ``semgrep --test rules/semgrep`` (see docs/development.md). This file is
never imported or executed; it is input for Semgrep's rule test runner.
"""

import marshal
import pickle

import jinja2
import joblib
import numpy as np
import torch
from tensorflow import keras


def cases(data: bytes, path: str, template: str) -> None:
    # ruleid: modelsentry-no-pickle-load
    pickle.loads(data)
    # ruleid: modelsentry-no-pickle-load
    pickle.Unpickler(path).load()
    # ok: modelsentry-no-pickle-load
    pickle.dumps(data)
    # ruleid: modelsentry-no-framework-load
    torch.load(path)
    # ruleid: modelsentry-no-framework-load
    joblib.load(path)
    # ruleid: modelsentry-no-framework-load
    keras.models.load_model(path)
    # ruleid: modelsentry-no-framework-load
    np.load(path, allow_pickle=True)
    # ok: modelsentry-no-framework-load
    np.load(path, allow_pickle=False)
    # ruleid: modelsentry-no-framework-load
    marshal.loads(data)
    # ruleid: modelsentry-no-template-render
    jinja2.Environment().from_string(template).render()
    # ok: modelsentry-no-template-render
    jinja2.Environment().parse(template)
    # ruleid: modelsentry-no-dynamic-code
    eval(template)
