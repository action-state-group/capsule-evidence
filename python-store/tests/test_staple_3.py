"""standard_history/3 staples (evidencebook#579), checked against the vectors Go
writes (testdata/staple-3). A book builds no /3 card, so there is no builder."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import capsule_evidence_store as eb
from capsule_evidence_store.staple import DERIVATION_STANDARD_HISTORY_3, Staple, check_staple, staple

from test_book import Clock, book

#: Vectors broken only in a /3 card's content.
CARD_LEVEL = {
    "a /1 card under a /3 request",
    "a /3 card under a /1 request, as a reader of /1 only reads it",
    "a card with more than the /3 card",
    "a card without its coverage start",
    "a /3 card with the card's members and a malformed value",
    "a card that names /1",
}


def ACCEPT(token: str, card: bytes) -> eb.CardVerdict:
    return eb.CardVerdict(eb.CARD_ACCEPT, ())


STAPLES = json.loads((Path(__file__).resolve().parents[2] / "go" / "store" / "testdata" / "staple-3" / "staples.json").read_text())


@pytest.mark.parametrize("v", STAPLES, ids=lambda v: v["name"])
def test_check_staple_agrees_with_go(v: dict) -> None:
    s = Staple(eb.Message(v["request"].encode()), eb.Reply(eb.Message(v["reply"].encode())))
    # The card's form is the host's checker's to judge (evidencebook owns it): the
    # store refuses what is wrong with the holder, request, anchor or nonce.
    if not v["pass"] and v["name"] not in CARD_LEVEL:
        with pytest.raises(eb.InvalidError):
            check_staple(s, v["holder"], ACCEPT)
        return
    got = check_staple(s, v["holder"], ACCEPT)
    if v["pass"]:
        assert got.derivation == DERIVATION_STANDARD_HISTORY_3
        assert (got.nonce, got.anchor) == (v["nonce"], v["anchor"])
    with pytest.raises(eb.CardNotCheckedError):  # no checker, no pass
        check_staple(s, v["holder"])
    with pytest.raises(eb.CardRefusedError):
        check_staple(s, v["holder"], lambda token, card: eb.CardVerdict(eb.CARD_REFUSE))


def test_a_book_builds_no_standard_history_3_staple() -> None:
    with pytest.raises(eb.InvalidError):
        staple(book(Clock(), "sh3"), DERIVATION_STANDARD_HISTORY_3)
