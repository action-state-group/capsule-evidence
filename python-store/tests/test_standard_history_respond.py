"""evidencebook#328: a Python book answers ``standard_history/1`` as Go does,
against the vectors Go writes (testdata/standard-history-respond/vectors.json):
the same recipe (keys, clock, records) gives the same reply octets."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import capsule_evidence_store as eb
from capsule_evidence_store.staple import check_staple

from legacy_staple import legacy_staple

VECTORS = Path(__file__).resolve().parents[2] / "go" / "store" / "testdata" / "standard-history-respond" / "vectors.json"
V = json.loads(VECTORS.read_text())
EPISTEMIC = {"producer_claim": eb.PRODUCER_CLAIM, "observed_event": eb.OBSERVED_EVENT}


CARDS = json.loads((VECTORS.parent / "cards.json").read_text())


def _fixed_card(scenario: str) -> eb.CardDerivation:
    """The one card a scenario serves, as the host that derives it (evidencebook,
    which owns the card's meaning) made it: the store carries and signs those bytes."""
    card = CARDS[scenario].encode()
    return eb.CardDerivation(derive=lambda _input: card)


def _book(scenario: str, source: bool = True, derivation: eb.CardDerivation | None = None, **kwargs: Any) -> eb.Book:
    at = [datetime.fromisoformat(V["start"].replace("Z", "+00:00"))]

    def now() -> datetime:
        at[0] += timedelta(seconds=1)
        return at[0]

    b = eb.Book(V["book_id"], V["operator"], signer=eb.Ed25519Signer(bytes.fromhex(V["signer_seed"])),
                log_id=V["log_id"], log_key=eb.Ed25519Signer(bytes.fromhex(V["log_seed"])), now=now,
                responder=eb.ResponderPolicy(refusal_policy=eb.REFUSAL_POLICY_SPECIFIC),
                card_derivations={eb.DERIVATION_STANDARD_HISTORY: derivation or _fixed_card(scenario)} if source else None, **kwargs)
    for e in V["entries"]:
        b.append(eb.Entry(e["record_type"], EPISTEMIC[e["epistemic_type"]],
                          counterparty_ref=e.get("counterparty_ref", ""), statement=e.get("statement")))
    return b


@pytest.mark.parametrize("scenario", V["scenarios"], ids=lambda s: s["name"])
def test_python_answers_as_go_does(scenario: dict[str, Any]) -> None:
    b = _book(scenario["name"], scenario["source"])
    pin = b.checkpoint().anchor_digest
    assert pin == scenario["pin"]
    for case in scenario["cases"]:
        request = eb.Message(case["request"].encode())
        reply, _ = b.respond(request, eb.RespondOptions(authenticated_requester=case.get("requester", "")))
        assert reply.message.octets.decode() == case["reply"], case["name"]
        if case["outcome"] == "artifact":
            assert reply.envelope is not None and reply.envelope.artifact.decode() == case["artifact"]
        else:
            assert reply.refusal is not None and reply.refusal.reason == case["outcome"]


def test_a_stranger_never_reaches_the_hosts_derivation() -> None:
    read: list[list[str]] = []

    def derive(input: eb.DeriveInput) -> bytes:
        read.append([r.header.record_type for r in input.records])
        return CARDS["person"].encode()

    b = _book("person", derivation=eb.CardDerivation(derive=derive))
    pin = b.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_STANDARD_HISTORY)))
    reply, sealed = b.respond(request)
    assert reply.refusal is not None and reply.refusal.reason == "not_authorized" and sealed is None
    assert read == []
    reply, sealed = b.respond(request, eb.RespondOptions(authenticated_requester="mallory"))
    assert reply.envelope is not None and sealed is not None
    # The host reads the servable records the anchor covers, and none of the responder's bookkeeping.
    assert len(read) == 1 and read[0].count("deal_terms") == 3 and "evidence_request_answered" not in read[0]


def test_the_card_does_not_depend_on_who_asks() -> None:
    seen: list[eb.DeriveInput] = []

    def derive(inp: eb.DeriveInput) -> bytes:
        seen.append(inp)
        return CARDS["person"].encode()

    b = _book("person", derivation=eb.CardDerivation(derive))
    pin = b.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_STANDARD_HISTORY)))
    cards = {b.respond(request, eb.RespondOptions(authenticated_requester=who,
                                                 policy=eb.SharePolicy(history_segments=tier)))[0].envelope.artifact
             for who in ("carol", "mallory") for tier in ("off", "counterparties", "prospective", "peers")}
    assert len(cards) == 1
    # What the host is given is the same for every asker and tier.
    assert len(seen) == 8 and all(i == seen[0] for i in seen)


@pytest.mark.parametrize("card", [b"nope", b"[]", b'{"b":1, "a":2}', b'{"a":1}x'])
def test_a_card_that_is_not_one_jcs_object_is_never_sealed(card: bytes) -> None:
    b = _book("person", derivation=eb.CardDerivation(derive=lambda _input: card))
    pin = b.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_STANDARD_HISTORY)))
    before = len(b.records())
    with pytest.raises(eb.InvalidError):
        b.respond(request, eb.RespondOptions(authenticated_requester="carol"))
    assert len(b.records()) == before, "nothing is sealed for a card that is refused"


def test_a_host_error_seals_nothing() -> None:
    def derive(_input: eb.DeriveInput) -> bytes:
        raise RuntimeError("host failed")

    b = _book("person", derivation=eb.CardDerivation(derive))
    pin = b.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_STANDARD_HISTORY)))
    before = len(b.records())
    with pytest.raises(RuntimeError):
        b.respond(request, eb.RespondOptions(authenticated_requester="carol"))
    assert len(b.records()) == before


def test_a_book_that_serves_the_standard_card_staples_none() -> None:
    b = _book("node")  # it has a card derivation, so only the cap refuses
    size = b.size()
    with pytest.raises(eb.InvalidError):
        eb.staple(b, eb.DERIVATION_STANDARD_HISTORY)
    assert b.size() == size


def test_a_python_books_standard_card_staple_still_checks() -> None:
    b = _book("node")
    s = legacy_staple(b, eb.DERIVATION_STANDARD_HISTORY)
    assert b.records()[-1].header.record_type == "evidence_request_answered"  # sealed, as Go seals it
    # Without a checker a standard_history card never passes; the host's accept does.
    with pytest.raises(eb.CardNotCheckedError):
        check_staple(s, b.key_id)
    got = check_staple(s, b.key_id, lambda token, card: eb.CardVerdict(eb.CARD_ACCEPT, ()))
    assert got.derivation == eb.DERIVATION_STANDARD_HISTORY
    card = json.loads(got.artifact)
    assert card["holder_kind"] == "node" and card["controller_class"] == "node_declared"
