import json

import pytest

from pqc_agents.models import Evidence, Finding, Risk, Severity
from pqc_agents.orchestrator.explain import MAX_NOTE, explain, make_model


def finding(fid="f1", risk=Risk.HARVEST_NOW):
    return Finding(id=fid, rule="r", title="t", risk=risk, severity=Severity.HIGH, why="w", recommendation="r",
                   evidence=[Evidence(file="A.java", line=3, snippet="x")])


def test_without_a_model_there_are_no_notes_and_no_warning():
    assert explain([finding()], None) == ({}, None)


def test_notes_are_kept_only_for_findings_that_exist():
    reply = json.dumps({"notes": [{"finding_id": "f1", "note": "look  here"}, {"finding_id": "made-up", "note": "x"}]})
    assert explain([finding()], lambda _: f"Sure!\n{reply}") == ({"f1": "look here"}, None)


def test_long_notes_are_cut():
    reply = json.dumps({"notes": [{"finding_id": "f1", "note": "a" * 5000}]})
    assert len(explain([finding()], lambda _: reply)[0]["f1"]) == MAX_NOTE


@pytest.mark.parametrize("reply", ["", "no json", "{}", '{"notes": "x"}', "} {"])
def test_an_unreadable_reply_gives_a_warning(reply):
    notes, warning = explain([finding()], lambda _: reply)
    assert notes == {} and "could not be read" in warning


def test_a_model_that_is_down_does_not_stop_the_run():
    def down(_):
        raise ConnectionError("refused")

    notes, warning = explain([finding()], down)
    assert notes == {} and "ConnectionError" in warning


def test_harmless_inventory_is_not_sent_to_the_model():
    def never(_):
        raise AssertionError("should not be called")

    assert explain([finding(risk=Risk.OK)], never) == ({}, None)


def test_model_names():
    assert make_model("none") is None
    for bad in ("ollama", "gpt:4"):
        with pytest.raises(ValueError):
            make_model(bad)
