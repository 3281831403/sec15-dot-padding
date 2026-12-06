"""Public smoke tests for the DNS over TLS padding policy."""

from __future__ import annotations

import pytest

from dotpad import (
    STAGES,
    apply_policy,
    block_for,
    canonical_name,
    classify,
    parse_stream,
    plan_stream,
    plan_target,
    process_stream,
)

LOG = (
    "id=1,name=Example.COM.,rtype=A,len=100,client=c1|"
    "id=3,name=example.com,rtype=AAAA,len=100,client=c2|"
    "id=4,name=deep.example.com,rtype=HTTPS,len=300,client=c1"
)


def test_stream_records_are_canonicalised() -> None:
    queries = parse_stream(LOG)
    assert [query["name"] for query in queries] == [
        "example.com",
        "example.com",
        "deep.example.com",
    ]
    assert [query["len"] for query in queries] == [100, 100, 300]
    assert [query["rtype"] for query in queries] == ["A", "AAAA", "HTTPS"]
    assert [query["client"] for query in queries] == ["c1", "c2", "c1"]
    with pytest.raises(ValueError):
        parse_stream(LOG.replace("Example.COM.", "Example.COM.."))


def test_block_boundaries_are_closed() -> None:
    assert block_for(62) == 64
    assert block_for(126) == 128
    assert block_for(466) == 468
    assert block_for(510) == 512
    assert block_for(1022) == 1024
    assert block_for(1023) == 1404


def test_bulk_questions_reach_the_bulk_block() -> None:
    queries = parse_stream(LOG)
    assert classify(queries[0]) == {"bulk": False, "labels": 2, "deep": False}
    assert classify(queries[2]) == {"bulk": True, "labels": 3, "deep": True}
    planned = plan_stream(queries, {})
    assert planned["targets"] == (128, 128, 468)
    assert planned["total"] == 724
    assert plan_target(queries[0], {}) == {"target": 128, "source": "block", "reason": ""}


def test_stream_walk_publishes_its_totals() -> None:
    outcome = process_stream(LOG, {}, {})
    assert outcome["state"] == "accepted"
    assert outcome["stage"] == "emit"
    assert outcome["stages"] == list(STAGES)
    assert outcome["targets"] == (128, 128, 468)
    assert outcome["total"] == 724
    assert outcome["next_state"] == {
        "allocated": 724,
        "history": {
            "example.com/A": 128,
            "example.com/AAAA": 128,
            "deep.example.com/HTTPS": 468,
        },
        "count": 3,
    }


def test_refusal_stops_at_its_stage_and_rolls_back() -> None:
    state = {"allocated": 5, "history": {}, "count": 1}
    denied = process_stream(LOG, {"cap": 26}, state)
    assert denied["state"] == "rejected"
    assert denied["stage"] == "policy"
    assert denied["reason"] == "cap_exceeded"
    assert denied["stages"] == ["parse", "classify", "pad", "policy"]
    assert denied["targets"] == ()
    assert denied["next_state"] == state
    tight = process_stream(LOG.split("|")[0], {"cap": 26}, {})
    assert tight["state"] == "accepted"
    assert tight["total"] == 128
    assert apply_policy(parse_stream(LOG), (128, 128, 468), {"cap": 512}, 0) == {
        "state": "ok",
        "reason": "",
        "total": 724,
    }
    assert canonical_name("a-B.Example.CO") == "a-b.example.co"