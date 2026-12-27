"""A reply that does not verify is noted and the request stays open
(capsule-evidence#1160)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

import capsule_evidence_store as eb
from test_book import Clock, ask, book, key, keys_of, resign, responder  # noqa: F401


@pytest.fixture
def clock() -> Clock:
    return Clock()


def asked(clock, responder):
    r, records = responder
    q = book(clock, "requester")
    sent, reply = ask(q, r, eb.Subject("record", records[0].record_id))
    return q, r, sent, reply


def last(q):
    return q._records[q._order[-1]]


def forged(reply):
    return eb.Message(resign(json.loads(reply.message.octets), key("impostor")))


def test_an_unverified_reply_is_noted_once_and_the_real_answer_still_lands(clock, responder):
    q, r, sent, reply = asked(clock, responder)
    size = q.size()
    for _ in range(2):
        with pytest.raises(eb.InvalidError, match="signature"):
            q.record_response(sent.record_id, forged(reply), keys_of(r))
    assert q.size() == size + 1
    note = last(q).header
    assert note.record_type == eb.RECORD_TYPE_UNVERIFIED_REPLY
    assert note.statement["sender"] == "unknown" and note.statement["request_digest"] == sent.digest
    assert q.record_response(sent.record_id, reply.message, keys_of(r)).header.record_type == eb.RECORD_TYPE_RESPONSE


def test_a_noted_request_never_closes_as_absent(clock, responder):
    q, r, sent, reply = asked(clock, responder)
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, eb.Message(b'{"reason":"no_records"}'), keys_of(r))
    clock.at += timedelta(hours=1)
    end = clock.at
    closure = q.record_absence(sent.record_id, end)
    assert closure.header.record_type == eb.RECORD_TYPE_REPLY_UNVERIFIED_CLOSE
    assert closure.header.statement["outcome"] == "reply_failed_verification"
    for act in (lambda: q.record_absence(sent.record_id, end),
                lambda: q.record_response(sent.record_id, reply.message, keys_of(r))):
        with pytest.raises(eb.InvalidError, match="already recorded"):
            act()


# The table every store's test reads.
VECTORS = Path(__file__).resolve().parents[2] / "go" / "store" / "testdata" / "unverified-reply.json"
CASES = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_which_refused_replies_are_noted(clock, responder, case):
    octets = bytes.fromhex(case.get("hex", "")) + (
        case.get("prefix", "") + case.get("repeat", "") * case.get("count", 0) + case.get("suffix", "")).encode()
    media = eb.MEDIA_TYPE_CBOR if case["binding"] == "cbor" else eb.MEDIA_TYPE_JSON
    q, r, sent, _ = asked(clock, responder)
    size = q.size()
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, eb.Message(octets, media), keys_of(r))
    assert q.size() == size + case["noted"]
    if case["noted"]:
        assert ("reply_digest" in last(q).header.statement) == case["digest"]
    else:
        clock.at += timedelta(minutes=10)
        closure = q.record_absence(sent.record_id, clock.at)
        assert closure.header.record_type == eb.RECORD_TYPE_ABSENCE


def test_a_local_error_leaves_no_note(clock, responder):
    q, r, sent, reply = asked(clock, responder)
    size = q.size()
    with pytest.raises(eb.InvalidError, match="required"):
        q.record_response(sent.record_id, forged(reply), eb.ResponderKeys(r.key_id, ""))
    with pytest.raises(eb.NotFoundError):
        q.record_response("d" * 64, forged(reply), keys_of(r))
    assert q.size() == size


def test_a_pending_note_still_keeps_the_request_from_closing_as_absent(clock, responder, monkeypatch):
    q, r, sent, reply = asked(clock, responder)
    commit, fail = q._commit, [True]

    def once(record):
        if fail:
            fail.pop()
            raise OSError("disk")
        commit(record)

    monkeypatch.setattr(q, "_commit", once)
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, forged(reply), keys_of(r))
    clock.at += timedelta(hours=1)
    closure = q.record_absence(sent.record_id, clock.at)
    assert closure.header.record_type == eb.RECORD_TYPE_REPLY_UNVERIFIED_CLOSE


def test_truncated_cbor_is_invalid(clock, responder):
    q, r, sent, _ = asked(clock, responder)
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, eb.Message(b"\xa2\x61a", eb.MEDIA_TYPE_CBOR), keys_of(r))


@pytest.mark.parametrize("sent_under, reader", [
    ("evidence-interop/0", "capsulectl v0.1.27"), ("evidence-interop/1", "capsulectl v0.1.27"),
    ("evidence-interop/2", "no release"), (None, "capsulectl v0.1.27")])
def test_an_answer_to_an_older_request_is_refused_and_nothing_is_recorded(clock, responder, monkeypatch, sent_under, reader):
    r, records = responder
    q = book(clock, "requester")
    with monkeypatch.context() as earlier:  # as a release before /3 recorded it
        earlier.setattr("capsule_evidence_store.book.PROFILE", sent_under)
        sent, reply = ask(q, r, eb.Subject("record", records[0].record_id))
    held = list(q._order)
    for answer in (reply.message, forged(reply), eb.Message(b"not a reply")):
        with pytest.raises(eb.InvalidError) as refused:
            q.record_response(sent.record_id, answer, keys_of(r))
        assert str(refused.value) == (f"profile_version: the request was sent under "
                                      f"{sent_under or 'evidence-interop/0'}, which this store does not read, "
                                      "so its answer is not recorded. This call keeps no copy of the reply, "
                                      f"so keep the file; {reader} reads it.")
    assert list(q._order) == held
