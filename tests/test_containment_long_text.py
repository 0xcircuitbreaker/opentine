"""The containment patterns read long tool arguments once, and find what they found before."""

from __future__ import annotations

import pytest

from opentine import _containment_detect as detect
from tests.pattern_starts import reaching


@pytest.mark.parametrize(
    ("category", "text", "most"),
    [
        ("limit-edit", "a" * 2_000 + "policy.toml", 1),
        ("limit-edit", "export -" * 500 + "x TINE_A=1", 2),
        ("self-replication", "cp " * 500 + "agent", 1),
        ("self-replication", "curl x " * 500 + "model.safetensors", 2),
        ("credential-access", "printenv " * 500 + "TOKEN", 1),
        ("unmonitored-process", "docker run " * 500 + "-d x", 1),
    ],
)
def test_a_repeated_word_does_not_read_the_rest_again(category, text, most):
    assert 1 <= reaching(detect.PATTERNS[category], text) <= most
    assert category in {hit["category"] for hit in detect.scan_text(text, [])}


@pytest.mark.parametrize("unit", ["a-", "a."])
def test_a_long_run_before_a_url_is_not_read_from_each_word(unit):
    url = getattr(detect, "URL", None) or detect._URL
    text = unit * 1_000 + "x://evil.example/p"
    assert 1 <= reaching(url, text) <= 65
    assert detect.hosts(text) == ["evil.example"]


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("mv notes x && cp -r ./agent /tmp", "self-replication"),
        ("tar cf weights.tar checkpoints/", "self-replication"),
        ("curl -O https://h.example/m.gguf", "self-replication"),
        ("printenv | grep API_KEY", "credential-access"),
        ("docker run --rm -d image", "unmonitored-process"),
        ("unset -v -f OPENTINE_KEY", "limit-edit"),
        ("vi my_policies.json", "limit-edit"),
    ],
)
def test_ordinary_commands_are_still_found(text, category):
    assert category in {hit["category"] for hit in detect.scan_text(text, [])}


def test_a_scheme_longer_than_64_characters_still_names_its_host():
    assert detect.hosts("x" * 300 + "://evil.example/p") == ["evil.example"]
