"""A reply that does not verify is noted and the request stays open
(capsule-evidence#1160)."""

from __future__ import annotations

import json
from datetime import timedelta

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


@pytest.mark.parametrize("octets,noted,digested", [
    (b" " * (eb.MAX_REPLY_BYTES + 1), True, False),
    (b"[" * (eb.MAX_REPLY_DEPTH + 1), True, False),
    (b'{"artifact_digest":"x","reason":"y"}', True, True),
    (b'{"reason":1}', True, True),
    (b'{"reason":1,"reason":2}', True, True),
    (b'{"reason":' + b"9" * 4301 + b"}", True, True),
    (b'{"reason":NaN}', False, False),
    (b'{"status":"busy"}', False, False),
    (b"<html>", False, False),
])
def test_which_refused_replies_are_noted(clock, responder, octets, noted, digested):
    q, r, sent, _ = asked(clock, responder)
    size = q.size()
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, eb.Message(octets), keys_of(r))
    assert q.size() == size + noted
    if noted:
        assert ("reply_digest" in last(q).header.statement) == digested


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


def test_a_repeated_member_in_cbor_is_noted(clock, responder):
    q, r, sent, _ = asked(clock, responder)
    size = q.size()
    with pytest.raises(eb.InvalidError):
        q.record_response(sent.record_id, eb.Message(b"\xa2\x66reason\x01\x66reason\x02", eb.MEDIA_TYPE_CBOR),
                          keys_of(r))
    assert q.size() == size + 1
