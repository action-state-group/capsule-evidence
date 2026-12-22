"""The neutral derive and checker seams (capsule-evidence#848): a host-registered
card derivation and a staple checker; the store keeps the gate, anchor and seal."""

from __future__ import annotations

import threading
from typing import Any

import pytest

import capsule_evidence_store as eb
from capsule_evidence_store.book import profile_time_ns
from capsule_evidence_store.staple import check_staple

from legacy_staple import legacy_staple

from test_standard_history_respond import CARDS, EPISTEMIC, V, _book


def _registered(derive) -> eb.Book:
    """The recipe book of the shared vectors, serving the card through a registration."""
    return _book("person", derivation=eb.CardDerivation(derive))


def _like_source(seen: list | None = None):
    def derive(inp: eb.DeriveInput) -> bytes:
        if seen is not None:
            seen.append(inp)
        return CARDS["person"].encode()
    return derive


def _ask(b: eb.Book, requester: str, pin: str):
    scenario = next(s for s in V["scenarios"] if s["name"] == "person")
    case = next(c for c in scenario["cases"] if c["name"] == "counterparty")
    assert pin == scenario["pin"]
    reply, _ = b.respond(eb.Message(case["request"].encode()), eb.RespondOptions(authenticated_requester=requester))
    return reply, case


@pytest.mark.parametrize("scenario", [s for s in V["scenarios"] if s["source"]], ids=lambda s: s["name"])
def test_a_registered_card_is_served_byte_for_byte_as_the_vectors_say(scenario: dict[str, Any]) -> None:
    seen: list[eb.DeriveInput] = []

    def derive(inp: eb.DeriveInput) -> bytes:
        seen.append(inp)
        return CARDS[scenario["name"]].encode()

    b = _book(scenario["name"], derivation=eb.CardDerivation(derive))
    assert b.checkpoint().anchor_digest == scenario["pin"]
    for case in scenario["cases"]:
        reply, _ = b.respond(eb.Message(case["request"].encode()), eb.RespondOptions(authenticated_requester=case.get("requester", "")))
        assert reply.message.octets.decode() == case["reply"], case["name"]
    assert seen and all(i.anchor == scenario["pin"] for i in seen)
    first = seen[0]
    cps = b.checkpoints()
    assert first.first_checkpoint_time == profile_time_ns(cps[0].issued_at_ns)
    assert first.anchor_time == profile_time_ns(cps[-1].issued_at_ns)
    kinds = [r.header.record_type for r in first.records]
    assert kinds.count("deal_terms") == 3 and kinds.count("observation") == 1


def test_the_host_is_given_the_first_and_the_anchoring_checkpoint_times() -> None:
    seen: list[eb.DeriveInput] = []
    b = _registered(_like_source(seen))
    b.checkpoint()
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    pin = b.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_STANDARD_HISTORY)))
    b.respond(request, eb.RespondOptions(authenticated_requester="carol"))
    cps = b.checkpoints()
    assert len(cps) >= 2 and cps[0].issued_at_ns != cps[-1].issued_at_ns
    assert seen[0].first_checkpoint_time == profile_time_ns(cps[0].issued_at_ns)
    assert seen[0].anchor_time == profile_time_ns(cps[-1].issued_at_ns)
    assert seen[0].first_checkpoint_time != seen[0].anchor_time


def test_a_stranger_never_reaches_a_registered_derive() -> None:
    seen: list[eb.DeriveInput] = []
    b = _registered(_like_source(seen))
    reply, case = _ask(b, "", b.checkpoint().anchor_digest)
    assert reply.refusal is not None
    assert seen == []


def test_append_completes_while_a_registered_derive_blocks() -> None:
    entered, release = threading.Event(), threading.Event()
    inner = _like_source()

    def derive(inp: eb.DeriveInput) -> bytes:
        entered.set()
        assert release.wait(5)
        return inner(inp)

    b = _registered(derive)
    pin = b.checkpoint().anchor_digest
    out: list[Any] = []
    t = threading.Thread(target=lambda: out.append(_ask(b, "carol", pin)))
    t.start()
    assert entered.wait(5)
    done = threading.Event()

    def append() -> None:
        b.append(eb.Entry("observation", EPISTEMIC["observed_event"]))
        done.set()

    w = threading.Thread(target=append)
    w.start()
    assert done.wait(5), "the book's lock was held while the host derived"
    release.set()
    t.join(5)
    w.join(5)
    assert out and out[0][0].envelope is not None


def test_an_older_pin_gives_the_host_only_what_that_anchor_covers() -> None:
    seen: list[eb.DeriveInput] = []
    b = _registered(_like_source(seen))
    pin = b.checkpoint().anchor_digest
    b.append(eb.Entry("observation", EPISTEMIC["observed_event"]))
    assert b.checkpoint().anchor_digest != pin
    reply, _ = _ask(b, "carol", pin)
    assert reply.envelope is not None
    assert seen[-1].anchor == pin
    assert [r.header.record_type for r in seen[-1].records].count("observation") == 1


@pytest.mark.parametrize("card", [b"nope", b"[]", b'{"b":1, "a":2}', b'{"a":1}x', "text", None, b'{"a":NaN}'])
def test_bytes_that_are_not_one_jcs_object_are_never_served(card: bytes) -> None:
    b = _registered(lambda inp: card)
    with pytest.raises(eb.InvalidError):
        _ask(b, "carol", b.checkpoint().anchor_digest)


def test_a_registration_needs_its_function_and_a_known_token() -> None:
    with pytest.raises(eb.InvalidError):
        eb.CardDerivation(None).validate()  # type: ignore[arg-type]
    for token in (eb.DERIVATION_STANDARD_HISTORY_3, "other/1"):
        with pytest.raises(eb.InvalidError):
            eb.Book("b", "op", signer=eb.Ed25519Signer(b"\x01" * 32), card_derivations={token: eb.CardDerivation(lambda i: b"{}")})
    with pytest.raises(eb.InvalidError):
        eb.Book("b", "op", signer=eb.Ed25519Signer(b"\x01" * 32),
                card_derivations={eb.DERIVATION_STANDARD_HISTORY: eb.CardDerivation(None)})  # type: ignore[arg-type]


def test_a_book_without_a_registration_stays_unsupported() -> None:
    b = _book("person", False)
    reply, _ = _ask(b, "carol", b.checkpoint().anchor_digest)
    assert reply.refusal is not None and reply.refusal.reason == "derivation_unsupported"


def _staple() -> tuple[eb.Book, Any]:
    b = _book("node")
    return b, legacy_staple(b, eb.DERIVATION_STANDARD_HISTORY)


def test_a_checker_that_accepts_passes_with_its_rows_and_cannot_alter_the_card() -> None:
    b, s = _staple()
    rows = (eb.PropertyRow("p", "PASS"),)
    seen: list[tuple[str, bytes]] = []

    def checker(token: str, card: bytes) -> eb.CardVerdict:
        seen.append((token, card))
        return eb.CardVerdict(eb.CARD_ACCEPT, rows)

    got = check_staple(s, b.key_id, checker)
    assert got.properties == rows and seen[0][0] == eb.DERIVATION_STANDARD_HISTORY
    assert got.artifact == seen[0][1]
    with pytest.raises(eb.CardNotCheckedError):  # no checker given: never a pass
        check_staple(s, b.key_id)


@pytest.mark.parametrize("verdict,error", [
    (eb.CardVerdict(eb.CARD_REFUSE, (eb.PropertyRow("p", "FAIL"),)), eb.CardRefusedError),
    (eb.CardVerdict(eb.CARD_NOT_CHECKED), eb.CardNotCheckedError),
    (eb.CardVerdict("maybe"), eb.CardCheckFailedError),
    (eb.CardVerdict(""), eb.CardCheckFailedError),
    (None, eb.CardCheckFailedError),
    (eb.CardVerdict(eb.CARD_ACCEPT, "oops"), eb.CardCheckFailedError),  # type: ignore[arg-type]
    (eb.CardVerdict(eb.CARD_ACCEPT, ("row",)), eb.CardCheckFailedError),  # type: ignore[arg-type]
    (eb.CardVerdict(eb.CARD_ACCEPT, (eb.PropertyRow(None, "PASS"),)), eb.CardCheckFailedError),  # type: ignore[arg-type]
    (eb.CardVerdict(eb.CARD_ACCEPT, (eb.PropertyRow("p", {"x": 1}),)), eb.CardCheckFailedError),  # type: ignore[arg-type]
    (eb.CardVerdict(1), eb.CardCheckFailedError),  # type: ignore[arg-type]
    ("accept", eb.CardCheckFailedError),
])
def test_only_accept_passes(verdict: Any, error: type) -> None:
    b, s = _staple()
    with pytest.raises(error) as info:
        check_staple(s, b.key_id, lambda token, card: verdict)
    if error is eb.CardRefusedError:
        assert isinstance(info.value, eb.InvalidError)
        assert info.value.properties == (eb.PropertyRow("p", "FAIL"),)


def test_a_raising_checker_and_an_explicit_none_never_pass() -> None:
    b, s = _staple()

    def boom(token: str, card: bytes) -> eb.CardVerdict:
        raise RuntimeError("boom")

    with pytest.raises(eb.CardCheckFailedError):
        check_staple(s, b.key_id, boom)
    with pytest.raises(eb.CardNotCheckedError):
        check_staple(s, b.key_id, None)


def test_the_envelope_is_checked_before_the_checker_is_called() -> None:
    b, s = _staple()
    called: list[int] = []
    with pytest.raises(eb.InvalidError):
        check_staple(s, "0" * 64, lambda t, c: called.append(1) or eb.CardVerdict(eb.CARD_ACCEPT))
    assert called == []


def test_a_malformed_signed_card_is_the_checkers_to_judge() -> None:
    from test_staple_3 import STAPLES

    v = next(v for v in STAPLES if v["name"] == "a /3 card with the card's members and a malformed value")
    s = eb.Staple(eb.Message(v["request"].encode()), eb.Reply(eb.Message(v["reply"].encode())))
    with pytest.raises(eb.CardNotCheckedError):  # no checker: never a pass
        check_staple(s, v["holder"])
    tokens: list[str] = []

    def refuse(token: str, card: bytes) -> eb.CardVerdict:
        tokens.append(token)
        return eb.CardVerdict(eb.CARD_REFUSE)

    with pytest.raises(eb.CardRefusedError):
        check_staple(s, v["holder"], refuse)
    assert tokens == [eb.DERIVATION_STANDARD_HISTORY_3]
    with pytest.raises(eb.CardNotCheckedError):
        check_staple(s, v["holder"], lambda t, c: eb.CardVerdict(eb.CARD_NOT_CHECKED))
