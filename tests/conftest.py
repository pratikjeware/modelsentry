"""Shared fixtures."""

from pathlib import Path

import pytest

from modelsentry.corpus.build import build_corpus
from modelsentry.corpus.catalogue import all_samples
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample


@pytest.fixture(scope="session")
def built_corpus(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A freshly built corpus directory shared by read-only tests."""
    out = tmp_path_factory.mktemp("corpus")
    build_corpus(all_samples(), out, force=True)
    return out


def samples_of(artifact_format: ArtifactFormat, label: Label | None = None) -> list[Sample]:
    """Catalogue samples of one format (and optionally one label)."""
    return [
        sample
        for sample in all_samples()
        if sample.artifact_format is artifact_format and (label is None or sample.label is label)
    ]
