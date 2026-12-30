"""``answer()``: serve one record of a seal() ledger to an asker the app allows."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import warnings
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from agent_action_capsule import evidence_request as er

import capsule_evidence as ce
from capsule_evidence import answer, answering, answering_public_key
from capsule_evidence.artifact._sql import SqlArtifactStore
from capsule_evidence.cli import main
from capsule_evidence.signing import LocalKeypairSigner
from capsule_evidence.sql_ledger import SqlLedger


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "capsule-ledger"
    ids = [
        ce.seal({"order": n}, action="cancel", operator="o", developer="d", ledger=path).capsule_id
        for n in ("A-1", "A-2")
    ]
    return path, ids


def _request(digest):
    return json.dumps(
        {"subject": {"record": digest}, "coverage": {"min_freshness": 1}, "nonce": secrets.token_urlsafe(16)}
    ).encode()


def _everything(path):
    db = sqlite3.connect(path / "ledger.db")
    try:
        return list(db.iterdump()), sorted(p.name for p in path.parent.iterdir())
    finally:
        db.close()


def _checkpoints(path):
    db = sqlite3.connect(path / "ledger.db")
    try:
        return db.execute("select state from cll_meta").fetchall()
    finally:
        db.close()


@pytest.mark.default_algorithm
def test_the_asker_gets_that_record_only_and_checks_it(ledger, tmp_path, capsys):
    path, (first, second) = ledger
    request = _request(first)
    reply = er.parse_reply(answer(request, ledger=path, allow=lambda d: d == first))
    reply.verify_for(request, answering_public_key(path))
    bundle = json.loads(reply.artifact)
    assert [r["capsule_id"] for r in bundle["records"]] == [first]
    assert second not in reply.artifact.decode()
    out = tmp_path / "got.json"
    out.write_bytes(reply.artifact)
    public = next(tmp_path.glob("*.pub.pem"))
    main(["verify", "--bundle", str(out), "--public-key-file", str(public)])
    text = capsys.readouterr().out
    assert "every signature checks" in text
    stamped = bundle["checkpoint"]["timestamp"]
    assert f"under a checkpoint signed {stamped} (can be rounded down to the minute); " in text
    assert "INVALID" not in text
    assert "EARLIER FORM" not in text
    rows = [line.strip() for line in text.splitlines()]
    assert any(r.startswith("PASS") and "checkpoint is signed" in r for r in rows), text
    assert any(r.startswith("PASS") and "at the position it claims" in r for r in rows), text


def test_not_allowed_and_not_there_are_the_same_refusal_and_write_nothing(ledger):
    path, (first, _) = ledger
    answering_public_key(path)
    before = _checkpoints(path)

    def refusal(digest):
        value = json.loads(answer(_request(digest), ledger=path, allow=lambda d: False))
        return {k: v for k, v in value.items() if k not in ("sig", "issued_at", "request_digest")}

    assert refusal(first) == refusal("a" * 64)
    assert refusal(first)["reason"] == "no_such_subject"
    missing = json.loads(answer(_request("a" * 64), ledger=path, allow=lambda d: True))
    assert missing["reason"] == "no_such_subject"
    assert _checkpoints(path) == before


def test_one_checkpoint_is_cut_and_reused(ledger):
    path, (first, _) = ledger
    answer(_request(first), ledger=path, allow=lambda d: True)
    once = _checkpoints(path)
    answer(_request(first), ledger=path, allow=lambda d: True)
    assert _checkpoints(path) == once


def test_a_changed_record_is_never_served(ledger):
    path, (first, _) = ledger
    db = sqlite3.connect(path / "ledger.db")
    body = db.execute("select capsule_bytes from capsule_store_capsules where capsule_id=?", (first,)).fetchone()[0]
    db.execute(
        "update capsule_store_capsules set capsule_bytes=? where capsule_id=?",
        (bytes(body).replace(b'"o"', b'"p"'), first),
    )
    db.commit()
    db.close()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        value = json.loads(answer(_request(first), ledger=path, allow=lambda d: True))
    assert value["reason"] == "no_such_subject"


def test_a_malformed_request_is_refused_and_allow_is_required(ledger):
    path, _ = ledger
    assert json.loads(answer(b"{", ledger=path, allow=lambda d: True))["reason"] == "request_malformed"
    with pytest.raises(TypeError):
        answer(b"{}", ledger=path)


def test_concurrent_requests_cut_one_checkpoint(ledger):
    path, (first, _) = ledger
    before = _checkpoints(path)
    answering_public_key(path)
    with ThreadPoolExecutor(8) as pool:
        replies = list(pool.map(lambda _: answer(_request(first), ledger=path, allow=lambda d: True), range(8)))
    assert all(isinstance(er.parse_reply(r), er.Envelope) for r in replies)
    db = sqlite3.connect(path / "ledger.db")
    try:
        # One stamp entry: the two seals, then the one checkpoint.
        assert db.execute("select count(*) from cll_entries").fetchone()[0] == 3
    finally:
        db.close()
    assert _checkpoints(path) != before


def test_both_refusals_do_the_same_work_and_write_nothing(ledger, monkeypatch):
    path, (first, _) = ledger
    answering_public_key(path)
    calls = []
    for owner, name in ((SqlLedger, "get"), (SqlLedger, "publish_checkpoint"), (SqlArtifactStore, "_read")):
        real = getattr(owner, name)
        label = f"{owner.__name__}.{name}"
        monkeypatch.setattr(owner, name, lambda *a, _n=label, _r=real, **k: (calls.append(_n), _r(*a, **k))[1])

    def work(digest, verdict):
        calls.clear()
        before = _everything(path)
        reply = er.parse_reply(answer(_request(digest), ledger=path, allow=lambda d: calls.append("allow") or verdict))
        assert reply.reason == "no_such_subject" and reply.detail is None
        assert _everything(path) == before
        return list(calls)

    not_for_you = work(first, False)
    assert not_for_you == ["allow"]
    assert work("a" * 64, True) == work("a" * 64, False) == not_for_you


def test_allow_is_asked_about_the_record_named(ledger):
    path, (first, _) = ledger
    seen = []
    answer(_request(first), ledger=path, allow=lambda d: seen.append(d) or False)
    assert seen == [first]


def test_a_refused_stranger_never_causes_a_write_even_before_the_key_exists(ledger):
    path, (first, _) = ledger
    before = _everything(path)
    for digest, verdict in ((first, False), ("a" * 64, True)):
        reply = er.parse_reply(answer(_request(digest), ledger=path, allow=lambda d, v=verdict: v))
        assert er.verify_refusal_offline(reply)
    assert _everything(path) == before
    request = _request(first)
    served = er.parse_reply(answer(request, ledger=path, allow=lambda d: True))
    served.verify_for(request, answering_public_key(path))


@pytest.mark.parametrize(
    "coverage", [{"min_freshness": 99}, {"min_freshness": "2999-01-01T00:00:00Z"}, {"expected_pin": "b" * 64}]
)
def test_coverage_that_cannot_be_met_writes_no_checkpoint(ledger, coverage):
    path, (first, _) = ledger
    answering_public_key(path)
    before = _everything(path)
    request = json.dumps({"subject": {"record": first}, "coverage": coverage, "nonce": secrets.token_urlsafe(16)})
    reply = er.parse_reply(answer(request.encode(), ledger=path, allow=lambda d: True))
    assert reply.reason == "coverage_unsatisfiable"
    assert _everything(path) == before


def test_the_reply_names_the_checkpoint_its_record_is_proven_under(ledger, monkeypatch):
    path, (first, _) = ledger
    real = answering._Store.anchors

    def anchors_then_more(store):
        found = real(store)
        ce.seal({"order": "A-3"}, action="cancel", operator="o", developer="d", ledger=path)
        ce.push(path, witness=True)
        return found

    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.setattr(answering._Store, "anchors", anchors_then_more)
    reply = er.parse_reply(answer(_request(first), ledger=path, allow=lambda d: True))
    cose = json.loads(reply.artifact)["checkpoint"]["cose"]
    octets = base64.urlsafe_b64decode(cose + "=" * (-len(cose) % 4))
    assert reply.anchor_digest == hashlib.sha256(octets).hexdigest()


def test_every_spelling_of_a_ledger_has_one_answering_key(ledger, tmp_path, monkeypatch):
    path, _ = ledger
    key = answering_public_key(path)
    (tmp_path / "link").symlink_to(path)
    assert answering_public_key(tmp_path / "link") == key
    monkeypatch.chdir(path)
    assert answering_public_key(".") == key


def test_a_refusal_creates_no_signing_key(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "custom-ledger"
    signer = LocalKeypairSigner(tmp_path / "own.pem")
    first = ce.seal({"o": 1}, action="x", operator="o", developer="d", ledger=path, signer=signer).capsule_id
    answering_public_key(path)
    before = _everything(path)
    request = json.dumps({"subject": {"record": first}, "coverage": {"min_freshness": 99}, "nonce": "n" * 22})
    assert er.parse_reply(answer(request.encode(), ledger=path, allow=lambda d: True)).reason
    assert _everything(path) == before


@pytest.mark.parametrize("requester, served", [("partner", True), ("someone else", False), (None, False)])
def test_the_pages_route_serves_only_the_noted_requester(ledger, monkeypatch, requester, served):
    path, (first, second) = ledger
    page = (Path(__file__).parents[2] / "docs" / "answer-a-request.md").read_text()
    route = next(block for block in re.findall(r"```python\n(.*?)```", page, re.S) if "allow=" in block)
    monkeypatch.chdir(path.parent)
    for record in (first, second, "0" * 64):  # noted, not noted, never issued
        scope = {"request_bytes": _request(record), "partner_of": {first: "partner"}, "requester": requester}
        exec(route.replace('"capsule-ledger"', repr(str(path))), scope)
        assert hasattr(er.parse_reply(scope["reply"]), "artifact") == (
            served and record == first
        )


@pytest.mark.parametrize("url", ["postgres://u:secret@host/db#orders", "mysql://u:secret@host/db#orders"])
def test_a_database_ledger_is_refused_before_any_file_is_touched(tmp_path, monkeypatch, url):
    monkeypatch.chdir(tmp_path)
    for call in (lambda: answering_public_key(url), lambda: answer(_request("0" * 64), ledger=url, allow=bool)):
        with pytest.raises(ValueError, match="answering_key_path=") as raised:
            call()
        assert not any(part in str(raised.value) for part in ("secret", "host", "orders"))
    assert list(tmp_path.iterdir()) == []


def test_an_allow_that_raises_refuses_like_any_other_no(ledger, caplog):
    path, (first, _) = ledger
    answering_public_key(path)
    before = _everything(path)

    def allow(digest):
        raise KeyError("never issued")

    for record in (first, "0" * 64):
        reply = er.parse_reply(answer(_request(record), ledger=path, allow=allow))
        assert reply.reason == er.parse_reply(answer(_request(record), ledger=path, allow=lambda d: False)).reason
    assert "allow raised" in caplog.text and "never issued" in caplog.text
    assert _everything(path) == before


@pytest.mark.parametrize(
    ("variable", "scheme"),
    [("CAPSULE_STORAGE_TEST_MYSQL", "mysql://root"), ("CAPSULE_STORAGE_TEST_POSTGRES", "postgres://postgres")],
)
def test_a_server_ledger_answers_with_the_key_it_is_given(tmp_path, monkeypatch, variable, scheme):
    if not os.environ.get(variable):
        pytest.skip(f"set {variable}")
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    LocalKeypairSigner(tmp_path / "signing.pem")
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(tmp_path / "signing.pem"))
    url = f"{scheme}@{os.environ[variable]}/capsule_storage_test#t{secrets.token_hex(16)}"
    SqlLedger.open(*url.split("#")).close()
    record = ce.seal({"order": "A-1"}, action="cancel", operator="o", developer="d", ledger=url).capsule_id
    key = tmp_path / "answering.pem"
    public = answering_public_key(url, answering_key_path=key)

    def ask(digest):
        return er.parse_reply(answer(_request(digest), ledger=url, allow=bool, answering_key_path=key))

    served = ask(record)
    assert isinstance(served, er.Envelope), served
    assert served.responder == public
    def written():
        with SqlLedger.open(*url.split("#"), create=False) as sql:
            return sql.count(), sql.checkpoint_state(), sorted(p.name for p in tmp_path.iterdir())

    # A record past the last checkpoint: a refusal of it must not cut one.
    late = ce.seal({"order": "A-2"}, action="cancel", operator="o", developer="d", ledger=url).capsule_id
    before = written()
    refused = ask("0" * 64)
    assert isinstance(refused, er.Refusal) and refused.key_id == public
    # A record held and not allowed is refused as one not held is.
    denied = er.parse_reply(answer(_request(late), ledger=url, allow=lambda d: False, answering_key_path=key))
    assert (denied.reason, denied.detail, denied.key_id) == (refused.reason, refused.detail, refused.key_id)
    assert written() == before


@pytest.mark.parametrize("url", ["postgres://u:hunter2@127.0.0.1:1/db#orders", "mysql://u:hunter2@127.0.0.1:1/db#orders"])
def test_an_unreachable_database_is_not_echoed(tmp_path, monkeypatch, caplog, url):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(Exception) as raised:
        answer(_request("0" * 64), ledger=url, allow=bool, answering_key_path=tmp_path / "answering.pem")
    assert "hunter2" not in f"{raised.value} {caplog.text}"
    assert list(tmp_path.iterdir()) == []
