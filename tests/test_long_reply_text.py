"""Judge replies and contributed text with long runs are read once, not from each character."""

from __future__ import annotations

import pytest

from opentine import _contrib_denylist, _judge_injection, _judge_label
from tests.pattern_starts import reaching

ANSWER = dict(_judge_injection.PATTERNS)["answer-line"]


@pytest.mark.parametrize(
    ("pattern", "end"),
    [
        (_judge_label._LABEL_LINE, "LABEL: pass"),
        (_judge_label._PROB_LINE, "PROBABILITY: 0.5"),
        (_judge_label._ABSTAIN_LINE, "ABSTAIN"),
        (ANSWER, "score: 1"),
    ],
)
def test_empty_lines_before_an_answer_are_not_read_again(pattern, end):
    assert reaching(pattern, "\n" * 2_000 + end) == 1


def test_replies_parse_as_before():
    labels = ["pass", "fail"]
    reply = "Fine.\n\n \t LABEL:\n pass  \r\n\nPROBABILITY: 0.9 \n"
    assert _judge_label.parse(reply, labels)["label"] == "pass"
    assert _judge_label.parse("so\n  abstain \n", labels)["status"] == "abstain"
    assert _judge_label.parse("LABEL: pass or fail", labels)["status"] == "error"


def test_object_ids_after_a_long_word_are_found_once():
    oid = ":sha256:" + "a" * 64
    assert reaching(_contrib_denylist._OID, "x" * 2_000 + oid) == 1


def test_only_the_prefix_of_an_object_id_is_exempt():
    deny = _contrib_denylist.DenyList(["blob", "aaa", "jane"])
    digest = ":sha256:" + "a" * 64
    assert deny.spans("blob" + digest) == []
    assert deny.spans("jane" + digest) == [(0, 4)]
    assert deny.spans("myblob" + digest) == [(2, 6)]


def test_a_separator_is_never_the_next_letter_of_a_term():
    source = _contrib_denylist.DenyList(["中中国"])._re.pattern
    assert source == "中[^0-9a-z中]{0,4}中[^0-9a-z国]{0,4}国"
    deny = _contrib_denylist.DenyList(["中中国", "Jane Doe"])
    assert deny.spans("中-中, 国 and j.a_n-e  DOE") == [(0, 6), (11, 23)]
