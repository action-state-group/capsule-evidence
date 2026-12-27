# SPDX-License-Identifier: Apache-2.0
"""One log has one format, set when it starts (profile P-75): a book continues the format its log
has, and only a book on a log in the new one answers evidence requests."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import cbor2
import pytest
from cll.checkpoint import runner as cll_runner

import capsule_evidence_store as eb
from agent_action_capsule import evidence_request as er
from agent_action_capsule.canonical import jcs
from capsule_evidence_store import shelf
from capsule_evidence_store import _cll
from capsule_evidence_store._cll import LOG_FORMAT_NEW, LOG_FORMAT_OLDER, CLLSubstrate, format_of, read_checkpoint
from capsule_evidence_store.signer import Ed25519Signer, EvidenceSigner
from capsule_evidence_store.store import FileStore, MemoryStore

KEY = Ed25519Signer(hashlib.sha256(b"book").digest())
LOG_KEY = Ed25519Signer(hashlib.sha256(b"log").digest())
START = datetime(2026, 12, 23, tzinfo=timezone.utc)
FORMATS = [LOG_FORMAT_OLDER, LOG_FORMAT_NEW]


class Crash(Exception):
    pass


def ticking():
    now = [START]

    def tick():
        now[0] += timedelta(seconds=1)
        return now[0]
    return tick


def open_book(store, log_format=None):
    if log_format is None:
        return eb.Book("b", "op", signer=KEY, log_id="log", log_key=LOG_KEY, store=store, now=ticking())
    return eb.Book("b", "op", signer=KEY, substrate=CLLSubstrate("log", LOG_KEY, log_format), store=store, now=ticking())


def grow(book, checkpoints=2):
    for _ in range(checkpoints):
        record = book.append(eb.Entry("observation", eb.OBSERVED_EVENT, counterparty_ref="alice"))
        book.checkpoint()
    return record


def claims(statement):
    return cbor2.loads(cbor2.loads(statement).value[2])


def ask(book, record, **coverage):
    request = eb.EvidenceRequest(eb.Subject("record", record.record_id), eb.Coverage(**(coverage or {"min_freshness": 1})))
    return book.respond(eb.Message(eb.encode_request(request)), eb.RespondOptions(
        authenticated_requester="alice", policy=eb.SharePolicy(history_segments="peers")))[0]


@pytest.mark.parametrize("log_format", FORMATS)
def test_a_stored_log_is_continued_in_its_own_format(tmp_path, log_format):
    grow(open_book(FileStore(tmp_path), log_format))
    book = open_book(FileStore(tmp_path))
    assert book._substrate.log_format == log_format
    grow(book, 1)
    third = read_checkpoint(FileStore(tmp_path).checkpoints()[-1])
    assert third.prev_size > 0 and isinstance(claims(third.statement)["commitment"], bytes)
    assert format_of(third, book._order) == log_format


@pytest.mark.parametrize("log_format", FORMATS)
def test_the_first_checkpoint_shows_the_format_of_a_store_that_kept_none(log_format):
    old = MemoryStore()
    grow(open_book(old, log_format))
    old._log_format = None
    assert open_book(old)._substrate.log_format == log_format


def test_a_store_with_records_and_neither_format_nor_checkpoint_is_older():
    old = MemoryStore()
    open_book(old, LOG_FORMAT_OLDER).append(eb.Entry("observation", eb.OBSERVED_EVENT))
    old._log_format = None
    assert open_book(old)._substrate.log_format == LOG_FORMAT_OLDER


def test_a_crash_after_the_first_record_keeps_the_new_format(tmp_path, monkeypatch):
    book = open_book(FileStore(tmp_path))

    def crash(*_):
        raise Crash
    monkeypatch.setattr(book._substrate, "append", crash)
    with pytest.raises(Exception, match="stored but not yet committed"):
        book.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    book = open_book(FileStore(tmp_path))
    assert book.size() == 1 and book._substrate.log_format == LOG_FORMAT_NEW


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b"{}", b'{"log_format":1}', b'{"log_format":"other"}'])
def test_a_kept_format_that_cannot_be_read_is_an_error(tmp_path, raw):
    grow(open_book(FileStore(tmp_path)))
    (tmp_path / "log.json").write_bytes(raw)
    with pytest.raises(eb.CorruptError):
        open_book(FileStore(tmp_path))


def test_a_kept_format_that_the_checkpoints_contradict_is_refused(tmp_path):
    grow(open_book(FileStore(tmp_path)))
    (tmp_path / "log.json").write_text(json.dumps({"log_format": LOG_FORMAT_OLDER}))
    with pytest.raises(eb.CorruptError):
        open_book(FileStore(tmp_path))


@pytest.mark.parametrize("log_format", FORMATS)
def test_a_shelf_log_is_continued_in_its_own_format(tmp_path, log_format):
    path = str(tmp_path / "shelf.db")
    shelf.cllsqlite.init(path, "log")
    first = shelf.SqliteSubstrate(shelf.cllsqlite.open(path, "log"), "log", LOG_KEY, log_format=log_format)
    ids = [hashlib.sha256(bytes([i])).hexdigest() for i in range(3)]
    first.append(ids[0], START)
    first.checkpoint(START)
    first.close()
    for other in FORMATS:
        again = shelf.SqliteSubstrate(shelf.cllsqlite.open(path, "log"), "log", LOG_KEY, log_format=other)
        assert again.log_format == log_format
        again.append(ids[1 + FORMATS.index(other)], START)
        cp = again.checkpoint(START + timedelta(minutes=1 + FORMATS.index(other)))
        assert format_of(cp, ids) == log_format
        again.close()


def test_only_a_book_on_a_new_log_answers(tmp_path):
    new = open_book(MemoryStore())
    record = grow(new)
    assert ask(new, record).envelope is not None
    older = open_book(MemoryStore(), LOG_FORMAT_OLDER)
    record = grow(older)
    pin = older._checkpoints[-1].anchor_digest
    for coverage in ({"min_freshness": 1}, {"expected_pin": pin}):
        reply = ask(older, record, **coverage)
        assert reply.refusal.reason == "request_malformed"
        detail = eb.parse_reply(reply.message).detail
        assert "older log format" in detail and "a new, empty log" in detail


def test_a_shelf_log_with_a_stored_record_and_no_leaf_starts_in_the_new_format(tmp_path):
    """A crash after the first record is stored and before it is appended."""
    store = MemoryStore()
    open_book(store).append(eb.Entry("observation", eb.OBSERVED_EVENT, counterparty_ref="alice"))
    store._log_format = None  # the shelf's store keeps none
    path = str(tmp_path / "shelf.db")
    shelf.cllsqlite.init(path, "log")
    log = shelf.SqliteSubstrate(shelf.cllsqlite.open(path, "log"), "log", LOG_KEY)
    book = eb.Book("b", "op", signer=KEY, substrate=log, store=store, now=ticking())
    record = grow(book, 1)
    assert log.log_format == LOG_FORMAT_NEW and format_of(book._checkpoints[-1], book._order) == LOG_FORMAT_NEW
    assert ask(book, record).envelope is not None


def test_a_book_on_an_older_log_lists_no_profile():
    older = open_book(MemoryStore(), LOG_FORMAT_OLDER)
    grow(older)
    for member, unnamed in (("", True), ('"profile":"evidence-interop/1",', False), ('"profile":"evidence-interop/3",', False)):
        octets = b'{"coverage":{"min_freshness":1},%s"subject":{"checkpoints":null}}' % member.encode()
        reply = eb.parse_reply(older.respond(eb.Message(octets, eb.MEDIA_TYPE_JSON), eb.RespondOptions())[0].message)
        assert reply.refusal.reason == "request_malformed"
        assert "older log format" in reply.detail and "profiles supported" not in reply.detail
        assert ("names no profile" in reply.detail) == unnamed


@pytest.mark.parametrize("log_format", [LOG_FORMAT_NEW, LOG_FORMAT_OLDER])
@pytest.mark.parametrize("media_type", [eb.MEDIA_TYPE_JSON, eb.MEDIA_TYPE_CBOR])
@pytest.mark.parametrize("member", [{}, {"profile": ""}], ids=["absent", "empty"])
def test_an_empty_profile_is_not_told_it_names_none(log_format, media_type, member):
    """An absent profile keeps its own detail; an empty one is an unsupported identifier (§3.3 step 4)."""
    book = open_book(MemoryStore(), log_format)
    grow(book)
    value = {"subject": {"checkpoints": None}, "coverage": {"min_freshness": 1}, **member}
    message = eb.Message(eb.request.encode(media_type, value), media_type)
    reply = eb.parse_reply(book.respond(message, eb.RespondOptions())[0].message)
    assert reply.refusal.reason == "request_malformed"
    assert ("names no profile" in reply.detail) == (not member)
    assert ("profiles supported" in reply.detail) == (log_format == LOG_FORMAT_NEW)


def exchanged(responder_format, change=None, **asked):
    """What a requester records for its record request to a book on such a log, made to answer."""
    responder = open_book(MemoryStore(), responder_format)
    record = responder.append(eb.Entry("observation", eb.OBSERVED_EVENT, counterparty_ref="alice", payloads=[b"\x00raw"]))
    responder.checkpoint()
    requester = open_book(MemoryStore())
    subject = eb.Subject("record", record.record_id)
    sent = requester.request(eb.EvidenceRequest(subject, eb.Coverage(min_freshness=1), **asked))
    plain = eb.Message(eb.encode_request(eb.EvidenceRequest(subject, eb.Coverage(min_freshness=1))))
    substrate, kept = responder._substrate, responder._substrate._format
    substrate._format = LOG_FORMAT_NEW  # a responder that answers although its log is older
    reply = responder.respond(plain if asked else eb.Message(sent.octets), eb.RespondOptions(
        authenticated_requester="alice", policy=eb.SharePolicy(history_segments="peers")))[0]
    substrate._format = kept
    message = change(sent, reply.envelope, responder._store.records()[0].header) if asked else reply.message
    return requester.record_response(sent.record_id, message, eb.ResponderKeys(
        responder.key_id, responder.checkpoints()[-1].key_id)).header.statement


def test_a_record_answer_over_an_older_log_fails():
    """The proof and the checkpoint are the older log's own, and valid there."""
    assert exchanged(LOG_FORMAT_NEW)["outcome"] == eb.OUTCOME_ARTIFACT
    statement = exchanged(LOG_FORMAT_OLDER)
    assert statement["outcome"] == eb.OUTCOME_ARTIFACT_FAILED and statement["failure"].startswith("anchor_inclusion")


@pytest.mark.parametrize("payload,outcome", [(b"\x00raw", eb.OUTCOME_ARTIFACT), (b"other", eb.OUTCOME_ARTIFACT_FAILED)])
@pytest.mark.parametrize("short", [0, 1])
def test_a_record_payload_answer_is_checked_against_the_record(payload, outcome, short):
    """The payload is no JSON object; a size its checkpoint does not commit fails."""
    def answer(sent, plain, header):
        size = read_checkpoint(dict(plain.verification)["cll-checkpoint"]).tree_size + short
        return eb.Message(er.sign_envelope(
            sent.octets, plain.subject, plain.anchor_digest, payload, signer=EvidenceSigner(KEY), issued_at=plain.issued_at,
            derivation=er.DERIVATION_RECORD_PAYLOAD, freshness=size,
            verification=[("record-preimage", plain.artifact), ("record-header", header), *plain.verification]).encode())
    statement = exchanged(LOG_FORMAT_NEW, answer, derivation=er.DERIVATION_RECORD_PAYLOAD)
    assert statement["outcome"] == (eb.OUTCOME_ARTIFACT_FAILED if short else outcome), statement
    assert "not_checked" not in statement


@pytest.mark.parametrize("derivation", [None, eb.DERIVATION_HISTORY_CARD, eb.DERIVATION_HISTORY_CARD_2])
@pytest.mark.parametrize("log_format", FORMATS)
def test_a_history_answer_over_an_older_log_fails(log_format, derivation, monkeypatch):
    """An older log whose checkpoints an earlier release wrote: signed and chained, in the older claim form."""
    responder, requester = open_book(MemoryStore(), log_format), open_book(MemoryStore())
    with monkeypatch.context() as earlier:
        if log_format == LOG_FORMAT_OLDER:
            _as_an_earlier_release(earlier)
        grow(responder)
    sent = requester.request(eb.EvidenceRequest(eb.Subject("checkpoints"), eb.Coverage(min_freshness=1), derivation=derivation))
    responder._substrate._format = LOG_FORMAT_NEW  # a responder that answers although its log is older
    reply = responder.respond(eb.Message(sent.octets), eb.RespondOptions())[0]
    statement = requester.record_response(sent.record_id, reply.message, eb.ResponderKeys(
        responder.key_id, responder.checkpoints()[-1].key_id)).header.statement
    if log_format == LOG_FORMAT_NEW:
        assert statement["outcome"] == eb.OUTCOME_ARTIFACT, statement
    else:
        assert statement["outcome"] == eb.OUTCOME_ARTIFACT_FAILED and any(
            why in statement["failure"] for why in ("not in the form of CLL -04", "fails checkpoint_invalid")), statement


def test_a_book_on_an_older_log_says_why_it_attaches_no_card():
    older = open_book(MemoryStore(), LOG_FORMAT_OLDER)
    grow(older)
    with pytest.raises(eb.InvalidError, match="older log format.*start a new, empty log"):
        eb.staple(older, eb.DERIVATION_HISTORY_CARD_2)


@pytest.mark.parametrize("signed,carried,ok", [
    (None, None, True), ("a" * 64, "a" * 64, True), (None, "a" * 64, False), ("a" * 64, None, False), ("a" * 64, "b" * 64, False)])
def test_a_refusals_policy_digest_is_signed(signed, carried, ok):
    """Under the profile the signature covers a policy_digest the refusal carries (profile §6.3)."""
    book = open_book(MemoryStore())
    sent = book.request(eb.EvidenceRequest(eb.Subject("checkpoints"), eb.Coverage(min_freshness=1)))
    refusal = {"request_digest": hashlib.sha256(sent.octets).hexdigest(), "reason": "policy_declined",
               "issued_at": "2026-12-23T00:00:00Z", "key_id": KEY.public_key().hex()}
    body = {k: refusal[k] for k in ("request_digest", "reason", "issued_at")} | ({"policy_digest": signed} if signed else {})
    refusal |= {"sig": KEY.sign(jcs(body)).hex()} | ({"policy_digest": carried} if carried else {})
    message, keys = eb.Message(jcs(refusal), eb.MEDIA_TYPE_JSON), eb.ResponderKeys(refusal["key_id"], refusal["key_id"])
    if ok:
        assert book.record_response(sent.record_id, message, keys).header.statement["outcome"] == eb.OUTCOME_REFUSAL
    else:
        with pytest.raises(eb.InvalidError, match="signature"):
            book.record_response(sent.record_id, message, keys)


def _as_an_earlier_release(monkeypatch):
    """Checkpoints written while this holds have the draft -01 claims."""
    memory, runner = _cll.encode_checkpoint_claims, cll_runner.checkpoint_to_cose

    def older(write):
        return lambda *args, **kwargs: write(*args, **{**kwargs, "legacy": True})

    monkeypatch.setattr(_cll, "encode_checkpoint_claims", older(memory))
    monkeypatch.setattr(cll_runner, "checkpoint_to_cose", older(runner))


def test_an_older_log_moves_to_the_current_form_over_the_same_leaves(monkeypatch):
    ids = [hashlib.sha256(bytes([n])).hexdigest() for n in range(2)]
    log = CLLSubstrate("log", LOG_KEY, LOG_FORMAT_OLDER)
    log.append(ids[0])
    with monkeypatch.context() as earlier:
        _as_an_earlier_release(earlier)
        first = log.checkpoint(START)
    assert first.form == "-01"
    log.append(ids[1])
    second = log.checkpoint(START)
    assert second.form == "-04" and second.prev_size == first.tree_size
    assert log.log_format == LOG_FORMAT_OLDER


def test_a_durable_older_log_moves_to_the_current_form_on_reopening(tmp_path, monkeypatch):
    path = str(tmp_path / "log.db")
    shelf.cllsqlite.init(path, "log")
    ids = [hashlib.sha256(bytes([n])).hexdigest() for n in range(2)]

    def reopen():
        return shelf.SqliteSubstrate(shelf.cllsqlite.open(path, "log"), "log", LOG_KEY,
                                     log_format=LOG_FORMAT_OLDER)

    with monkeypatch.context() as earlier:
        _as_an_earlier_release(earlier)
        log = reopen()
        log.append(ids[0], START)
        assert log.checkpoint(START).form == "-01"
    log = reopen()
    assert log.log_format == LOG_FORMAT_OLDER
    log.append(ids[1], START)
    assert log.checkpoint(START).form == "-04"
