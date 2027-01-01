"""A SCRAPI record an earlier release stored holds the checkpoint digest's hash
as ``entry_hash``; the service logs the hash of the signed statement. Each
reader rejects the old form with its own reason and never counts it; a new
record is written from the receipt and the statement; nothing is sent twice."""

import hashlib
import io
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
from cll.checkpoint import Grade, StampVerdict
from test_sql_ledger import place  # noqa: F401
from test_sql_ledger_witness import BINDINGS, _backfills, _seal, at, start  # noqa: F401
from test_witness_bindings import (  # noqa: F401
    _clean_witness_state,
    _dir,
    _pushed,
    _row,
    _ScrapiHandler,
    servers,
)

import capsule_evidence.witness as witness
import capsule_evidence.witness_bindings as wb
from capsule_evidence import evidence_bundle, record_proof, status


def _old(checkpoint, record):
    return replace(record, entry_hash=hashlib.sha256(bytes.fromhex(checkpoint.digest())).hexdigest(),
                   leaf_index=0, tree_size=0)


class _Counted(_ScrapiHandler):
    posts: list = []

    def do_POST(self):
        self.posts.append(1)
        super().do_POST()


@pytest.fixture
def old_ledger(tmp_path, servers, monkeypatch):  # noqa: F811
    """A file ledger whose one SCRAPI record is in the old form."""
    register = witness._register_with

    def as_before(cose, url, checkpoint, **kwargs):
        return _old(checkpoint, register(cose, url, checkpoint, **kwargs))

    posts: list = []
    url = "scrapi+" + servers(_Counted, pending={}, posts=posts)
    with monkeypatch.context() as patched:
        patched.setattr(witness, "_register_with", as_before)
        ledger, _cp, _state = _pushed(tmp_path, [url])
    return ledger, url, posts


def test_a_new_record_names_what_the_service_logged(tmp_path, servers):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    _ledger, _cp, state = _pushed(tmp_path, [url])
    record = state.effective_witnesses[url]
    assert record.entry_hash == hashlib.sha256(bytes.fromhex(state.checkpoint_cose_hex)).hexdigest()


@pytest.mark.parametrize("listed", [True, False])
def test_each_reader_rejects_an_old_record(old_ledger, monkeypatch, tmp_path, listed):
    ledger, url, posts = old_ledger
    directory = _dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM)) if listed else None
    state = witness.checkpoint_witness_states(ledger)[-1]
    (record,) = state.receipts

    # The plurality check: its own reason once the receipt verifies.
    result = wb.verify_witnesses(
        state.checkpoint, [record], checkpoint_cose_hex=state.checkpoint_cose_hex,
        directory=_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM)),
    )
    assert result.counted == 0 and result.receipts[0].reason == wb._OLD_SCRAPI_ENTRY_HASH_REASON

    # The stamp verdict, the state's grade and the receipt grades.
    for key in (TEST_TS_PUBLIC_KEY_PEM, None):
        assert witness.stamp_verdict(state.checkpoint, record, ts_pubkey_pem=key) == (
            StampVerdict.INVALID, [wb._OLD_SCRAPI_ENTRY_HASH_REASON])
        assert state.grade(ts_pubkey_pem=key) is Grade.SELF_ATTESTED
        assert set(state.receipt_grades(ts_pubkey_pem=key).values()) <= {None}

    # What status lists and a bundle or a record proof carries.
    assert witness.verified_witnesses(state, directory) == {}
    entries = [json.loads(line) for line in open(ledger, encoding="utf-8")]
    def carried(items):
        return [w for e in items if "checkpoint" in e for w in e["checkpoint"].get("witnesses", [])]

    assert carried(entries) and carried(record_proof._without_old_scrapi_records(entries)) == []

    # Status: not counted, and not waiting to be sent.
    report = status.compute_status(ledger, ts_url=url, offline=True, witness_directory=directory)
    assert report["checkpoints_awaiting_stamp"] == 1 and report["witness_backlog"] == {url: 0}
    assert report["old_scrapi_records"] == 1
    out = io.StringIO()
    status.render_status(report, out=out)
    assert wb._OLD_SCRAPI_ENTRY_HASH_REASON in out.getvalue()


def test_another_witness_does_not_hide_an_old_record(old_ledger):
    ledger, url, _posts = old_ledger
    state = witness.checkpoint_witness_states(ledger)[-1]
    other = replace(state.receipts[0], ts_url="https://other.example", entry_hash="ab" * 32)
    with open(ledger, "a", encoding="utf-8") as out:
        out.write(json.dumps(witness._backfill_entry(state.checkpoint, other)) + "\n")
    report = status.compute_status(ledger, ts_url=url, offline=True)
    assert report["old_scrapi_records"] == 1
    # A second old record at another URL is a second record.
    with open(ledger, "a", encoding="utf-8") as out:
        second = replace(state.receipts[0], ts_url="scrapi+http://second.example")
        out.write(json.dumps(witness._backfill_entry(state.checkpoint, second)) + "\n")
    assert status.compute_status(ledger, ts_url=url, offline=True)["old_scrapi_records"] == 2


def test_a_mesh_ledger_export_carries_no_old_record(old_ledger):
    ledger, url, _posts = old_ledger
    state = witness.checkpoint_witness_states(ledger)[-1]
    (record,) = state.receipts
    new = wb._rewrite_scrapi_record(record, bytes.fromhex(state.checkpoint_cose_hex))
    checkpoint = state.checkpoint
    signed = {n: getattr(checkpoint, n) for n in ("log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp")}
    for stored, carried in ((record, 0), (new, 1)):
        cp = replace(checkpoint, witnesses=[stored])
        mesh = SimpleNamespace(_checkpoints=[(cp, None)])
        assert len(evidence_bundle.MeshLedgerLog.checkpoint_witnesses(mesh, signed)) == carried


@pytest.mark.parametrize("listed", [True, False])
def test_an_old_record_is_not_sent_again(old_ledger, monkeypatch, tmp_path, listed):
    ledger, url, posts = old_ledger
    if listed:
        path = tmp_path / "witnesses.json"
        path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
        monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    assert len(posts) == 1
    assert witness.retry_pending_witness_stamps(ledger, ts_url=url, enabled=True) == {url: 0}
    assert len(posts) == 1


def test_a_new_record_is_written_from_the_receipt_and_the_statement(old_ledger):
    ledger, url, posts = old_ledger
    state = witness.checkpoint_witness_states(ledger)[-1]
    (record,) = state.receipts
    new = wb._rewrite_scrapi_record(record, bytes.fromhex(state.checkpoint_cose_hex))
    assert new.receipt_b64 == record.receipt_b64 and (new.leaf_index, new.tree_size) == (0, 1)
    result = wb.verify_witnesses(
        state.checkpoint, [new], checkpoint_cose_hex=state.checkpoint_cose_hex,
        directory=_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM)),
    )
    assert result.counted == 1, result.receipts


def test_a_row_queued_before_the_change_is_delivered_after_it(at, start):  # noqa: F811
    # What an earlier release leaves queued is the checkpoint, which carries no entry_hash.
    url = start("scrapi")
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 1}
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 0}


def test_a_sql_ledger_does_not_send_an_old_record_again(at, start, monkeypatch):  # noqa: F811
    posts: list = []
    url = start("scrapi", handler=_Counted, posts=posts)
    register = wb.register_scrapi

    def as_before(cose, target, **kwargs):
        record = register(cose, target, **kwargs)
        return _old(witness.checkpoint_witness_states(at.writer)[-1].checkpoint, record)

    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    state = witness.checkpoint_witness_states(at.writer)[-1]
    with monkeypatch.context() as patched:
        patched.setattr(wb, "register_scrapi", as_before)
        old = wb.register_scrapi(bytes.fromhex(state.checkpoint_cose_hex), url)
    from capsule_evidence.sql_ledger_write import record_for

    with at.open() as ledger:
        ledger.append(record_for(witness._backfill_entry(state.checkpoint, old)))
    sent = len(posts)
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 0}
    assert len(posts) == sent


@pytest.mark.parametrize("listed", [True, False])
def test_a_repair_stores_the_new_record_in_a_file_ledger(old_ledger, monkeypatch, tmp_path, listed):
    ledger, url, posts = old_ledger
    if listed:
        path = tmp_path / "witnesses.json"
        path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
        monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    assert wb.rewrite_scrapi_record(ledger) == 1
    assert wb.rewrite_scrapi_record(ledger) == 0

    state = witness.checkpoint_witness_states(ledger)[-1]
    new = state.effective_witnesses[url]
    assert new.entry_hash == hashlib.sha256(bytes.fromhex(state.checkpoint_cose_hex)).hexdigest()
    directory = _dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM)) if listed else None
    report = status.compute_status(ledger, ts_url=url, offline=True, witness_directory=directory)
    assert report["old_scrapi_records"] == 0 and report["witness_backlog"] == {url: 0}
    assert report["checkpoints_awaiting_stamp"] == 0

    signed = {n: getattr(state.checkpoint, n)
              for n in ("log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp")}
    assert evidence_bundle.checkpoint_witnesses(ledger, None, signed) == [new.to_dict()]
    entries = [json.loads(line) for line in open(ledger, encoding="utf-8")]
    carried = [w for e in record_proof._without_old_scrapi_records(entries) if "checkpoint" in e
               for w in e["checkpoint"].get("witnesses", [])]
    assert carried == [new.to_dict()]

    assert witness.retry_pending_witness_stamps(ledger, ts_url=url, enabled=True) == {url: 0}
    assert len(posts) == 1


def test_a_repair_stores_nothing_the_directory_rejects(old_ledger, monkeypatch, tmp_path):
    ledger, url, _posts = old_ledger
    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    monkeypatch.setattr(witness, "_under_directory", lambda *a, **k: {})
    with pytest.warns(RuntimeWarning, match="does not verify"):
        assert wb.rewrite_scrapi_record(ledger) == 0


def test_an_unreadable_answer_is_named_and_the_next_checkpoint_is_sent(tmp_path, servers, monkeypatch):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    ledger, _cp, state = _pushed(tmp_path, [url])
    lines = [line for line in open(ledger, encoding="utf-8")]
    stamp = json.loads(next(line for line in lines if '"checkpoint_cose"' in line))
    stamp["checkpoint"]["witnesses"] = []
    second = json.loads(json.dumps(stamp))
    second["capsule_id"] = "cd" * 32
    with open(ledger, "w", encoding="utf-8") as out:
        out.writelines(line for line in lines if '"checkpoint_cose"' not in line)
        out.write(json.dumps(stamp) + "\n" + json.dumps(second) + "\n")
    sent = []

    def unreadable(cose, target, checkpoint, **kwargs):
        sent.append(1)
        raise wb._UnreadableScrapiProof("no readable inclusion proof")

    monkeypatch.setattr(witness, "_register_with", unreadable)
    with pytest.warns(RuntimeWarning, match="no readable inclusion proof"):
        witness.retry_pending_witness_stamps(ledger, ts_url=url, enabled=True)
    assert len(sent) == 2


def test_a_repair_stores_the_new_record_in_a_sql_ledger(at, start, monkeypatch):  # noqa: F811
    posts: list = []
    url = start("scrapi", handler=_Counted, posts=posts)
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    state = witness.checkpoint_witness_states(at.writer)[-1]
    from capsule_evidence.sql_ledger_write import record_for

    old = _old(state.checkpoint, wb.register_scrapi(bytes.fromhex(state.checkpoint_cose_hex), url))
    with at.open() as ledger:
        ledger.append(record_for(witness._backfill_entry(state.checkpoint, old)))
    sent = len(posts)
    assert wb.rewrite_scrapi_record(at.writer) == 1
    assert wb.rewrite_scrapi_record(at.writer) == 0
    new = witness.checkpoint_witness_states(at.writer)[-1].effective_witnesses[url]
    assert new.entry_hash == hashlib.sha256(bytes.fromhex(state.checkpoint_cose_hex)).hexdigest()
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 0}
    assert len(posts) == sent


def test_a_record_the_directory_rejects_neither_blocks_a_repair_nor_wins_it(old_ledger, monkeypatch, tmp_path):
    ledger, url, _posts = old_ledger
    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    state = witness.checkpoint_witness_states(ledger)[-1]
    bad = replace(wb._rewrite_scrapi_record(state.receipts[0], bytes.fromhex(state.checkpoint_cose_hex)),
                  receipt_b64="AAAA")

    def append(record):
        with open(ledger, "a", encoding="utf-8") as out:
            out.write(json.dumps(witness._backfill_entry(state.checkpoint, record)) + "\n")

    append(bad)
    assert wb.rewrite_scrapi_record(ledger) == 1
    append(replace(bad, receipt_b64="AAAB"))
    (good,) = witness.verified_witnesses(witness.checkpoint_witness_states(ledger)[-1]).values()
    entries = [json.loads(line) for line in open(ledger, encoding="utf-8")]
    carried = [w for e in record_proof._without_old_scrapi_records(entries) if "checkpoint" in e
               for w in e["checkpoint"].get("witnesses", [])]
    assert carried == [good.to_dict()]


def test_an_empty_answer_is_an_unreadable_one(monkeypatch):
    monkeypatch.setattr(wb, "_http", lambda *a, **k: (201, {}, b""))
    with pytest.raises(wb._UnreadableScrapiProof):
        wb.register_scrapi(b"statement", "scrapi+http://witness.example")


@pytest.mark.parametrize(("answers", "sent"), [("bbbbb", 3), ("bbgbb", 5)])
def test_a_run_of_unreadable_answers_ends_a_drain(monkeypatch, answers, sent):
    from capsule_evidence import sql_ledger_witness

    states = [SimpleNamespace(checkpoint=SimpleNamespace(mmr_size=n), checkpoint_cose_hex="00", receipts=())
              for n in range(len(answers))]
    asked = []

    def answer(cose, url, checkpoint, **kwargs):
        asked.append(1)
        if answers[checkpoint.mmr_size] == "b":
            raise wb._UnreadableScrapiProof("no readable inclusion proof")
        return object()

    monkeypatch.setattr(witness, "_register_with", answer)
    monkeypatch.setattr(sql_ledger_witness, "_chain", lambda ledger, locator: states)
    monkeypatch.setattr(sql_ledger_witness, "_verified", lambda *a: True)
    monkeypatch.setattr(witness, "_backfill_entry", lambda *a: {})
    monkeypatch.setattr("capsule_evidence.sql_ledger_write.record_for", lambda e: e)
    ledger = SimpleNamespace(keys=(), append=lambda r: SimpleNamespace(inserted=1))
    with pytest.warns(RuntimeWarning, match="stops after 3 unreadable answers in a row"):
        sql_ledger_witness._deliver(ledger, "x", ["scrapi+http://w"], None, None)
    assert len(asked) == sent


def test_a_record_proof_keeps_the_new_record_whatever_follows_it(old_ledger):
    ledger, url, _posts = old_ledger
    assert wb.rewrite_scrapi_record(ledger) == 1
    state = witness.checkpoint_witness_states(ledger)[-1]
    new = state.effective_witnesses[url]
    with open(ledger, "a", encoding="utf-8") as out:
        out.write(json.dumps(witness._backfill_entry(state.checkpoint, _old(state.checkpoint, new))) + "\n")
    entries = [json.loads(line) for line in open(ledger, encoding="utf-8")]

    def carried(items):
        return [w for e in record_proof._without_old_scrapi_records(items) if "checkpoint" in e
                for w in e["checkpoint"].get("witnesses", [])]

    assert carried(entries) == [new.to_dict()]
    # A stamp the readers skip loses its old record and does not stop the proof.
    unreadable = [{**e, "checkpoint_cose": None} if "checkpoint" in e else e for e in entries]
    assert carried(unreadable) == []
