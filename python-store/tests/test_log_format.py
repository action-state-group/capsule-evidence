# SPDX-License-Identifier: Apache-2.0
"""One log has one format, set when it starts (profile P-75): a book continues the format its log
has, and only a book on a log in the new one answers evidence requests."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import cbor2
import pytest

import capsule_evidence_store as eb
from capsule_evidence_store import shelf
from capsule_evidence_store._cll import LOG_FORMAT_NEW, LOG_FORMAT_OLDER, CLLSubstrate, format_of, read_checkpoint
from capsule_evidence_store.signer import Ed25519Signer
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
        assert "older log format" in detail and "a new log" in detail
