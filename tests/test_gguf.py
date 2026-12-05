"""Tests for the GGUF writer and the chat-template samples."""

from pathlib import Path

import gguf
import jinja2
import pytest

from modelsentry.corpus import templates
from modelsentry.corpus.gguf import GGUF_ALIGNMENT, gguf_file
from modelsentry.corpus.samples import ArtifactFormat, Label, Sample
from tests.conftest import samples_of


def _read_fields(tmp_path: Path, data: bytes) -> dict[str, object]:
    path = tmp_path / "model.gguf"
    path.write_bytes(data)
    reader = gguf.GGUFReader(path)
    return {name: field.contents() for name, field in reader.fields.items()}


def test_reference_reader_parses_every_value_type(tmp_path: Path) -> None:
    metadata: dict[str, str | int | list[str]] = {
        "general.architecture": "llama",
        "general.alignment": 32,
        "tokenizer.ggml.tokens": ["<s>", "é"],
    }
    data = gguf_file(metadata)
    assert len(data) % GGUF_ALIGNMENT == 0
    fields = _read_fields(tmp_path, data)
    assert fields["GGUF.version"] == 3
    assert fields["GGUF.tensor_count"] == 0
    assert {key: fields[key] for key in metadata} == metadata


@pytest.mark.parametrize("sample", samples_of(ArtifactFormat.GGUF), ids=lambda s: s.sample_id)
def test_corpus_gguf_templates(tmp_path: Path, sample: Sample) -> None:
    fields = _read_fields(tmp_path, sample.build())
    template_keys = [key for key in fields if key.startswith("tokenizer.chat_template")]
    found_dunder = False
    for key in template_keys:
        template = fields[key]
        assert isinstance(template, str)
        # Parse (never render) to prove the template is syntactically valid Jinja.
        jinja2.Environment(autoescape=True).parse(template)
        found_dunder = found_dunder or "__" in template
    assert found_dunder is (sample.label is Label.MALICIOUS)


def test_ssti_gadgets_use_defanged_canary_only() -> None:
    for gadget in templates.SSTI_TEMPLATES.values():
        assert "rm " not in gadget
        assert "curl" not in gadget
        if "popen" in gadget:
            assert "touch modelsentry_canary" in gadget


def test_benign_corpus_includes_no_template_sample() -> None:
    names = [sample.slug for sample in samples_of(ArtifactFormat.GGUF, Label.BENIGN)]
    assert "no-template" in names
