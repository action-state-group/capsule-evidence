"""A record proof carries the receipts ``status`` lists: those delivered after
the checkpoint was stamped too, and none the witness directory's key rejects,
which it names (capsule-evidence#1700)."""

import json
import warnings
from dataclasses import replace

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
from test_sql_ledger import place  # noqa: F401
from test_sql_ledger_witness import _seal, at, start  # noqa: F401
from test_witness_bindings import (  # noqa: F401
    _clean_witness_state,
    _dir,
    _row,
    _ScrapiHandler,
    servers,
)

import capsule_evidence.witness as witness
from capsule_evidence import seal
from capsule_evidence.record_proof import record_proof, verify_record_proof_detailed


def _carried(proof):
    return [w.to_dict() for w in proof.checkpoint.witnesses]


def _down(*_args, **_kwargs):
    raise OSError("witness down")


def test_a_file_proof_carries_a_receipt_delivered_later_and_names_a_rejected_one(tmp_path, servers, monkeypatch):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    ledger = str(tmp_path / "ledger.jsonl")
    first = seal(None, action="a", operator="acme", anchor=False, ledger=ledger, witness=False)
    with monkeypatch.context() as patched:
        patched.setattr(witness, "_register_with", _down)
        witness.push(ledger, ts_url=[url], witness=True)
    assert _carried(record_proof(ledger, first.capsule_id)) == []

    assert witness.retry_pending_witness_stamps(ledger, ts_url=url, enabled=True) == {url: 1}
    state = witness.checkpoint_witness_states(ledger)[-1]
    later = state.effective_witnesses[url]
    proof = record_proof(ledger, first.capsule_id)
    assert _carried(proof) == [later.to_dict()]
    assert verify_record_proof_detailed(proof)[:2] == (True, [])

    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        assert _carried(record_proof(ledger, first.capsule_id)) == [later.to_dict()]
    # The same ledger, its one receipt now rejected by the directory's key.
    lines = open(ledger, encoding="utf-8").read()
    with open(ledger, "w", encoding="utf-8") as out:
        out.write(lines.replace(json.dumps(later.receipt_b64), json.dumps("AAAA")))
    assert replace(later, receipt_b64="AAAA").to_dict()["receipt_b64"] in open(ledger, encoding="utf-8").read()
    with pytest.warns(RuntimeWarning, match=f"leaves out the receipt of witness .*{url.split('//')[1]}"):
        assert _carried(record_proof(ledger, first.capsule_id)) == []


def test_a_sql_proof_carries_a_receipt_delivered_later(at, start, monkeypatch):  # noqa: F811
    url = start("scrapi")
    first = _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 1}
    later = witness.checkpoint_witness_states(at.writer)[-1].effective_witnesses[url]
    assert _carried(record_proof(at.writer, first.capsule_id)) == [later.to_dict()]


def test_a_rejected_receipt_in_the_stamp_is_left_out_and_named_only_for_its_proof(tmp_path, servers, monkeypatch):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    ledger = str(tmp_path / "ledger.jsonl")
    first = seal(None, action="a", operator="acme", anchor=False, ledger=ledger, witness=False)
    witness.push(ledger, ts_url=[url], witness=True)
    (carried,) = _carried(record_proof(ledger, first.capsule_id))
    second = seal(None, action="b", operator="acme", anchor=False, ledger=ledger, witness=False)
    witness.push(ledger, ts_url=[url], witness=True)
    latest = witness.checkpoint_witness_states(ledger)[-1].effective_witnesses[url]
    third = seal(None, action="c", operator="acme", anchor=False, ledger=ledger, witness=False)
    witness.push(ledger, ts_url=[url], witness=True)

    # Nothing is sent after this, so no retry can replace the broken receipt.
    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("s", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(path))
    lines = open(ledger, encoding="utf-8").read()
    with open(ledger, "w", encoding="utf-8") as out:
        out.write(lines.replace(json.dumps(latest.receipt_b64), json.dumps("AAAA")))

    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        assert _carried(record_proof(ledger, first.capsule_id)) == [carried]
    with pytest.warns(RuntimeWarning, match="leaves out the receipt of witness"):
        assert _carried(record_proof(ledger, second.capsule_id)) == []
    # The second checkpoint is the third's predecessor, which its proof carries too.
    with pytest.warns(RuntimeWarning, match="leaves out the receipt of witness"):
        proof = record_proof(ledger, third.capsule_id)
    assert proof.prior_checkpoint.witnesses == []


def test_a_stamp_the_other_readers_skip_gives_no_receipt(tmp_path, servers):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    ledger = str(tmp_path / "ledger.jsonl")
    first = seal(None, action="a", operator="acme", anchor=False, ledger=ledger, witness=False)
    witness.push(ledger, ts_url=[url], witness=True)
    assert _carried(record_proof(ledger, first.capsule_id))
    entries = [json.loads(line) for line in open(ledger, encoding="utf-8")]
    with open(ledger, "w", encoding="utf-8") as out:
        for entry in entries:
            if "checkpoint" in entry:
                entry["checkpoint_cose"] = None
            out.write(json.dumps(entry) + "\n")
    assert witness.checkpoint_witness_states(ledger) == []
    assert _carried(record_proof(ledger, first.capsule_id)) == []
