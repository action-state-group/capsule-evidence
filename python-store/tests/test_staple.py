"""evidencebook#275: a staple, checked against the vectors Go writes
(testdata/staple) and built from a Python book."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

import capsule_evidence_store as eb
from capsule_evidence_store.staple import DERIVATION_STANDARD_HISTORY, Staple, check_staple, staple

from legacy_staple import legacy_staple
from test_book import Clock, book

VECTORS = Path(__file__).resolve().parents[2] / "go" / "store" / "testdata" / "staple" / "staples.json"


#: Vectors broken only in a standard card's content (evidencebook's checker refuses them).
CARD_LEVEL = {"a card with more than the standard card"}


def ACCEPT(token: str, card: bytes) -> eb.CardVerdict:
    return eb.CardVerdict(eb.CARD_ACCEPT, ())


def _vectors() -> list[dict]:
    return json.loads(VECTORS.read_text())


@pytest.mark.parametrize("v", _vectors(), ids=lambda v: v["name"])
def test_check_staple_agrees_with_go(v: dict) -> None:
    s = Staple(eb.Message(v["request"].encode()), eb.Reply(eb.Message(v["reply"].encode())))
    # A standard_history card is the host's checker's to judge: the store refuses a
    # vector for its envelope, request, anchor, nonce or history card, and passes
    # one broken only in a standard card's content to a checker that accepts.
    if not v["pass"] and v["name"] not in CARD_LEVEL:
        with pytest.raises(eb.InvalidError):
            check_staple(s, v["holder"], ACCEPT)
        return
    got = check_staple(s, v["holder"], ACCEPT)
    if v["pass"]:
        assert (got.nonce, got.anchor) == (v["nonce"], v["anchor"])
    if got.derivation == DERIVATION_STANDARD_HISTORY:
        with pytest.raises(eb.CardNotCheckedError):  # no checker, no pass
            check_staple(s, v["holder"])
        with pytest.raises(eb.CardRefusedError):
            check_staple(s, v["holder"], lambda token, card: eb.CardVerdict(eb.CARD_REFUSE))


def test_a_python_books_history_card_1_staple_still_checks() -> None:
    b = book(Clock(), "stapler")
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    b.checkpoint()  # a Python checkpoint seals the book's index roots
    size = b.size()
    first, second = legacy_staple(b, eb.DERIVATION_HISTORY_CARD), legacy_staple(b, eb.DERIVATION_HISTORY_CARD)
    assert b.size() == size  # a public card grows no record
    a, c = check_staple(first, b.key_id), check_staple(second, b.key_id)
    assert a.derivation == eb.DERIVATION_HISTORY_CARD and a.anchor == b.checkpoints()[-1].anchor_digest
    assert a.nonce != c.nonce
    with pytest.raises(eb.InvalidError):
        check_staple(first, "00" * 32)


@pytest.mark.parametrize("derivation", ["", "served_summary/1", "exchange_corroboration/1", eb.DERIVATION_HISTORY_CARD,
                                        DERIVATION_STANDARD_HISTORY])
def test_staple_is_capped_at_the_standard_card(derivation: str) -> None:
    b = book(Clock(), "capped")
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    with pytest.raises(eb.InvalidError):
        staple(b, derivation)


def test_the_holders_staple_is_not_counted_by_the_limiter() -> None:
    b = book(Clock(), "limited", responder=eb.ResponderPolicy(refusal_policy=eb.REFUSAL_POLICY_SPECIFIC, limiter=eb.WindowLimiter(1, timedelta(hours=1))))
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    pin = b.checkpoint().anchor_digest
    stranger = eb.Message(eb.encode_request(eb.EvidenceRequest(eb.Subject("checkpoints"), eb.Coverage(expected_pin=pin),
                                                               derivation=eb.DERIVATION_HISTORY_CARD)))
    assert b.respond(stranger)[0].envelope is not None
    assert b.respond(stranger)[0].refusal is not None  # the strangers' bucket is spent
    for _ in range(2):
        check_staple(staple(b, eb.DERIVATION_HISTORY_CARD_2), b.key_id)


def test_an_empty_pin_is_refused() -> None:
    v = next(v for v in _vectors() if v["name"] == "history_card/1")
    request = json.loads(v["request"])
    request["coverage"]["expected_pin"] = ""
    with pytest.raises(eb.InvalidError, match="expected_pin is not a digest"):
        check_staple(Staple(eb.Message(json.dumps(request).encode()), eb.Reply(eb.Message(v["reply"].encode()))),
                     v["holder"])


def test_issued_cadence_history_cards_still_check() -> None:
    # history_card/1 staples a cadence issued (none builds one now), as Go and
    # Rust read them.
    issued = json.loads((VECTORS.parent / "cadence-history-card-1.json").read_text())
    assert len(issued) == 3
    for v in issued:
        s = Staple(eb.Message(v["request"].encode()), eb.Reply(eb.Message(v["reply"].encode())))
        got = check_staple(s, v["holder"])
        assert (got.derivation, got.anchor) == (eb.DERIVATION_HISTORY_CARD, v["anchor"])
        history = json.loads(got.artifact)["history"]
        assert len(history) == v["ticks"] and history[0]["consistency_from_previous"] is None
        assert all(item["consistency_from_previous"] for item in history[1:])
        with pytest.raises(eb.InvalidError):
            check_staple(s, "00" * 32)
