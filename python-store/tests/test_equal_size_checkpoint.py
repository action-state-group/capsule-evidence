"""A listed checkpoint of the same size as the one before it (#1111).

A producer with no new entries meets its cadence with a checkpoint whose
``log_size`` equals its ``prev_size`` (CLL -02, Required Constraints 1; ER -03
§8.1.2 check 4 refuses only a smaller body of evidence). The book never issues
one, so these are signed here with its log key. The shared vector, read by the
Rust tests too, is ``rust/capsule-emit-store/tests/fixtures/equal-size-checkpoint.json``."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
import pytest

import capsule_evidence_store as eb
from capsule_evidence_store import _cll
from capsule_evidence_store import book as book_module
from capsule_evidence_store.book import _extends, check_history_card_2
from capsule_evidence_store.signer import sign1

from test_book import Clock, book, keys_of

VECTOR = json.loads((Path(__file__).resolve().parents[2] / "rust" / "capsule-emit-store" / "tests"
                     / "fixtures" / "equal-size-checkpoint.json").read_text())


def signed(log, prev, size: int, peaks: list[bytes], at) -> "eb.Checkpoint":
    record = _cll.CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id=log.log_id, mmr_size=size, root=_cll.core.root_from_peaks(peaks).hex(),
        prev_size=prev.tree_size, prev_root=prev.root, key_id=_cll.key_id(log._key),
        timestamp=_cll.rfc3339_nano(_cll.truncate_ms(at)), signature="")
    claims = _cll.encode_checkpoint_claims(
        record, peaks, prev_peak_hashes=list(prev.peaks),
        consistency_proof=None, legacy=getattr(log, "log_format", _cll.LOG_FORMAT_NEW) == _cll.LOG_FORMAT_OLDER)
    protected = {1: _cll._COSE_ALG_EDDSA, 3: _cll.CLL_CHECKPOINT_CONTENT_TYPE, 4: log._key.public_key(),
                 15: {1: log.log_id, 2: log.log_id}}
    return _cll.read_checkpoint(sign1(log._key, protected, cbor2.dumps(claims, canonical=True)))


def with_an_equal_checkpoint():
    """A book whose third checkpoint has the second's size and root."""
    clock = Clock()
    b = book(clock, "equal", responder=eb.ResponderPolicy(
        refusal_policy=eb.REFUSAL_POLICY_SPECIFIC, history_window=8))
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    b.checkpoint()
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    second = b.checkpoint()
    log = b._substrate
    # Issued before ``second`` by a clock that stepped back: still listed.
    same = signed(log, second, second.tree_size, list(second.peaks), clock() - timedelta(seconds=1))
    assert same.tree_size == second.tree_size and same.statement != second.statement
    log._latest = same
    b._checkpoints.append(same)
    return b


@pytest.mark.parametrize("subject,derivation", [
    (eb.Subject("checkpoints"), eb.DERIVATION_HISTORY_CARD),
    (eb.Subject("checkpoints"), eb.DERIVATION_HISTORY_CARD_2),
    (eb.Subject("checkpoint_range", (0, 2)), None),
    # Ends at position 1, so consistency_to_anchor spans the equal step.
    (eb.Subject("checkpoint_range", (0, 1)), None),
])
def test_it_is_answered_and_the_requester_accepts_the_answer(subject, derivation) -> None:
    r = with_an_equal_checkpoint()
    q = book(Clock(), "requester")
    pin = r.checkpoints()[-1].anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        subject, eb.Coverage(expected_pin=pin), derivation=derivation)))
    reply, _ = r.respond(request)
    assert reply.envelope is not None, reply.refusal
    artifact = json.loads(reply.envelope.artifact)
    if subject.form == "checkpoint_range" and subject.content == (0, 1):
        assert artifact["consistency_to_anchor"]
    else:
        assert len(artifact["history"]) == 3 and artifact["history"][2]["consistency_from_previous"]
    sent = q.request_sent(request)
    statement = q.record_response(sent.record_id, reply.message, keys_of(r)).header.statement
    assert statement["outcome"] == "artifact", statement


@pytest.mark.parametrize("broken", [None, "00"])
def test_the_equal_step_needs_its_proof(broken) -> None:
    r = with_an_equal_checkpoint()
    pin = r.checkpoints()[-1].anchor_digest
    reply, _ = r.respond(eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("checkpoints"), eb.Coverage(expected_pin=pin), derivation=eb.DERIVATION_HISTORY_CARD_2))))
    card = json.loads(reply.envelope.artifact)
    card["history"][2]["consistency_from_previous"] = broken
    with pytest.raises(eb.InvalidError, match="proof_invalid"):
        check_history_card_2(json.dumps(card, separators=(",", ":")).encode(), pin)


def test_the_shared_vector() -> None:
    first, second, same = (_cll.read_checkpoint(bytes.fromhex(c)) for c in VECTOR["checkpoints"])
    assert same.tree_size == second.tree_size and same.statement != second.statement
    assert _extends(first, second) and _extends(second, same)
    later = [_cll.read_checkpoint(bytes.fromhex(c)) for c in VECTOR["later_equal"]]
    assert _extends(same, later[0]) and _extends(later[0], same)
    # Another commitment at the same size, and a smaller one.
    assert not _extends(second, _cll.read_checkpoint(bytes.fromhex(VECTOR["forked"])))
    assert not _extends(same, _cll.read_checkpoint(bytes.fromhex(VECTOR["shrunk"])))
    # The same statement listed twice is not a second checkpoint.
    assert not _extends(second, second)


@pytest.mark.parametrize("derivation", [None, eb.DERIVATION_HISTORY_CARD, eb.DERIVATION_HISTORY_CARD_2])
def test_a_shrinking_checkpoint_is_not_listed(derivation) -> None:
    r = with_an_equal_checkpoint()
    log = r._substrate
    first = r._checkpoints[0]
    r._checkpoints.insert(2, signed(log, first, first.tree_size, list(first.peaks), Clock()()))
    r.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    pin = r.checkpoint().anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("checkpoints"), eb.Coverage(expected_pin=pin), derivation=derivation)))
    with pytest.raises(eb.CorruptError, match="does not extend"):
        r.respond(request)


@pytest.mark.parametrize("derivation", [None, eb.DERIVATION_HISTORY_CARD, eb.DERIVATION_HISTORY_CARD_2])
def test_a_builder_never_lists_one_signed_checkpoint_twice(derivation) -> None:
    # B1, B2, B1: each step is a good one, so only the whole list shows the repeat.
    r = with_an_equal_checkpoint()
    log = r._substrate
    one = r._checkpoints[-1]
    two = signed(log, one, one.tree_size, list(one.peaks), Clock()())
    anchor = signed(log, one, one.tree_size, list(one.peaks), Clock()() + timedelta(seconds=9))
    assert _extends(one, two) and _extends(two, one) and _extends(one, anchor)
    r._checkpoints += [two, one, anchor]
    log._latest = anchor
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("checkpoints"), eb.Coverage(expected_pin=anchor.anchor_digest), derivation=derivation)))
    with pytest.raises(eb.CorruptError, match="a second time"):
        r.respond(request)


def test_a_plain_list_does_not_repeat_a_checkpoint() -> None:
    r = with_an_equal_checkpoint()
    r._checkpoints.insert(2, r._checkpoints[1])
    pin = r.checkpoints()[-1].anchor_digest
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("checkpoints"), eb.Coverage(expected_pin=pin))))
    with pytest.raises(eb.CorruptError, match="does not extend"):
        r.respond(request)


def relabelled(cp) -> "eb.Checkpoint":
    """The same signed checkpoint under another unprotected header, holding a
    tag a plain CBOR decoder cannot build (a date past year 9999)."""
    message = cbor2.loads(cp.statement)
    protected, unprotected, payload, signature = message.value
    tagged = {**unprotected, 99: cbor2.CBORTag(1, 253402300800)}
    return _cll.read_checkpoint(cbor2.dumps(cbor2.CBORTag(18, [protected, tagged, payload, signature])))


def test_the_unprotected_header_is_not_part_of_what_is_signed() -> None:
    r = with_an_equal_checkpoint()
    one = r._checkpoints[-1]
    copy = relabelled(one)
    assert copy.statement != one.statement
    assert _cll.signed_octets(copy.statement) == _cll.signed_octets(one.statement)


def test_a_range_is_not_anchored_at_a_copy_of_one_of_its_checkpoints() -> None:
    r = with_an_equal_checkpoint()
    log = r._substrate
    one = r._checkpoints[-1]
    two = signed(log, one, one.tree_size, list(one.peaks), Clock()())
    copy = relabelled(one)
    r._checkpoints += [two, copy]
    log._latest = copy
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("checkpoint_range", (0, 3)), eb.Coverage(expected_pin=copy.anchor_digest))))
    with pytest.raises(eb.CorruptError, match="a second time"):
        r.respond(request)


@pytest.mark.parametrize("subject,derivation", [
    (eb.Subject("checkpoints"), None),
    (eb.Subject("checkpoints"), eb.DERIVATION_HISTORY_CARD),
    (eb.Subject("checkpoint_range", (0, 5)), None),  # ends at the anchor
    # Ends before the anchor, which repeats an entry.
    (eb.Subject("checkpoint_range", (0, 3)), None),
])
def test_a_requester_refuses_a_repeat(monkeypatch, subject, derivation) -> None:
    r = with_an_equal_checkpoint()
    log = r._substrate
    one = r._checkpoints[-1]
    two = signed(log, one, one.tree_size, list(one.peaks), Clock()())
    anchor = relabelled(one) if subject.content == (0, 3) else signed(
        log, one, one.tree_size, list(one.peaks), Clock()() + timedelta(seconds=9))
    r._checkpoints += [two, anchor] if subject.content == (0, 3) else [two, one, anchor]
    log._latest = anchor
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        subject, eb.Coverage(expected_pin=anchor.anchor_digest), derivation=derivation)))
    # A responder that does not check what it lists.
    monkeypatch.setattr(book_module, "_require_listed_once", lambda listed: None)
    reply, _ = r.respond(request)
    assert reply.envelope is not None, reply.refusal
    q = book(Clock(), "requester")
    sent = q.request_sent(request)
    statement = q.record_response(sent.record_id, reply.message, keys_of(r)).header.statement
    assert statement["outcome"] != "artifact", statement


def test_a_history_card_2_reader_refuses_a_repeat_anywhere() -> None:
    """The shared case: B1, B2, B1 again. The proof between two checkpoints of
    one size links them in either order, so only the whole list shows it."""
    case = json.loads((Path(__file__).resolve().parents[2] / "rust" / "capsule-emit-store" / "tests"
                       / "fixtures" / "history-card-2-repeat.json").read_text())
    card = json.loads(case["card"])
    card["history"][2]["consistency_from_previous"] = None  # a later check's fault too
    for text in (case["card"], json.dumps(card, separators=(",", ":"))):
        with pytest.raises(eb.InvalidError, match=case["finding"]):
            check_history_card_2(text.encode(), case["anchor"])


def test_a_history_card_2_reader_reads_no_entry_past_an_early_finding() -> None:
    # The first entry twice, then one nothing has verified: a checker that looks
    # at every earlier entry stops at the second.
    case = json.loads((Path(__file__).resolve().parents[2] / "rust" / "capsule-emit-store" / "tests"
                       / "fixtures" / "history-card-2-repeat.json").read_text())
    card = json.loads(case["card"])
    one = card["history"][0]
    card["history"] = [dict(one, position=0), dict(one, position=1), dict(one, position=2, checkpoint="00")]
    with pytest.raises(eb.InvalidError):
        check_history_card_2(json.dumps(card, separators=(",", ":")).encode(), case["anchor"])
