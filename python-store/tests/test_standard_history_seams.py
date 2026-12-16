"""The neutral derive and checker seams (capsule-evidence#848): a host-registered
card derivation and a staple checker, beside the older source and built-in check."""

from __future__ import annotations

import threading
from typing import Any

import pytest

import capsule_evidence_store as eb
from capsule_evidence_store import book as book_module
from capsule_evidence_store.staple import check_staple, staple

from test_standard_history_respond import EPISTEMIC, V, _book, _host_inputs


def _registered(derive) -> eb.Book:
    """The recipe book of the shared vectors, serving the card through a registration."""
    return _book("person", False, card_derivations={eb.DERIVATION_STANDARD_HISTORY: eb.CardDerivation(derive)})


def _like_source(seen: list | None = None):
    def derive(inp: eb.DeriveInput) -> bytes:
        if seen is not None:
            seen.append(inp)
        policy, deals = _host_inputs(None, list(inp.records))  # type: ignore[arg-type]
        return book_module.derive_standard_history(
            "person", anchor=inp.anchor, anchor_time=inp.anchor_time,
            first_checkpoint_time=inp.first_checkpoint_time, policy=policy, deals=deals)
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
    kind = scenario["holder_kind"]

    def derive(inp: eb.DeriveInput) -> bytes:
        seen.append(inp)
        policy, deals = _host_inputs(None, list(inp.records))  # type: ignore[arg-type]
        return book_module.derive_standard_history(
            kind, anchor=inp.anchor, anchor_time=inp.anchor_time,
            first_checkpoint_time=inp.first_checkpoint_time, policy=policy, deals=deals)

    b = _book(kind, False, card_derivations={eb.DERIVATION_STANDARD_HISTORY: eb.CardDerivation(derive)})
    assert b.checkpoint().anchor_digest == scenario["pin"]
    for case in scenario["cases"]:
        reply, _ = b.respond(eb.Message(case["request"].encode()), eb.RespondOptions(authenticated_requester=case.get("requester", "")))
        assert reply.message.octets.decode() == case["reply"], case["name"]
    assert seen and all(i.anchor == scenario["pin"] for i in seen)
    first = seen[0]
    assert first.anchor_time >= first.first_checkpoint_time
    kinds = [r.header.record_type for r in first.records]
    assert kinds.count("deal_terms") == 3 and kinds.count("observation") == 1


def test_a_registration_wins_over_the_source(monkeypatch: pytest.MonkeyPatch) -> None:
    import test_standard_history_respond as host

    def unused(anchor: Any, records: Any) -> Any:
        raise AssertionError("the source's inputs were read")

    monkeypatch.setattr(host, "_host_inputs", unused)  # what _book hands the source
    b = _book("person", True, card_derivations={eb.DERIVATION_STANDARD_HISTORY: eb.CardDerivation(_like_source())})
    reply, _ = _ask(b, "carol", b.checkpoint().anchor_digest)
    assert reply.envelope is not None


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


def test_a_book_without_either_source_stays_unsupported() -> None:
    b = _book("person", False)
    reply, _ = _ask(b, "carol", b.checkpoint().anchor_digest)
    assert reply.refusal is not None and reply.refusal.reason == "derivation_unsupported"


def _staple() -> tuple[eb.Book, Any]:
    b = _book("node", True)
    return b, staple(b, eb.DERIVATION_STANDARD_HISTORY)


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
    assert check_staple(s, b.key_id).properties == ()  # the built-in check, unchanged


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
    with pytest.raises(eb.InvalidError):  # the built-in check refuses it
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
