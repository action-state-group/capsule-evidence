"""A record proof with a SCRAPI receipt verifies as it did before the receipt
carried its own positions, on a file and a SQL ledger.

Known fault, action-state-group/checkpointed-local-log#537: with the witness's
key pinned it does not verify. cll's check takes ``entry_hash`` as the receipt's
leaf, and a SCRAPI leaf is the signed statement's hash. The assertion below
records today's result; the fix for #537 turns it into a pass."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
from test_sql_ledger import place  # noqa: F401
from test_sql_ledger_witness import _seal, at, start  # noqa: F401
from test_witness_bindings import (  # noqa: F401
    _clean_witness_state,
    _ScrapiHandler,
    servers,
)

import capsule_evidence.witness as witness
import capsule_evidence.witness_bindings as wb
from capsule_evidence import seal
from capsule_evidence.record_proof import record_proof, verify_record_proof


@pytest.fixture(params=["as-written-now", "zero-positions"])
def form(request, monkeypatch):
    """A new record, or one as earlier releases stored it."""
    if request.param == "zero-positions":
        register = wb.register_scrapi
        monkeypatch.setattr(
            wb, "register_scrapi", lambda *a, **k: replace(register(*a, **k), leaf_index=0, tree_size=0)
        )
    return SimpleNamespace(tree_size=0 if request.param == "zero-positions" else 1)


def _check(proof, url, form):
    (record,) = proof.checkpoint.witnesses
    assert record.tree_size == form.tree_size
    ok, messages = verify_record_proof(proof)
    assert ok, messages
    ok, messages = verify_record_proof(proof, trust_anchor={url: TEST_TS_PUBLIC_KEY_PEM})
    assert not ok and any("signature did not verify" in m for m in messages), messages


def test_a_file_ledger_proof(tmp_path, servers, form):  # noqa: F811
    url = "scrapi+" + servers(_ScrapiHandler, pending={})
    ledger = str(tmp_path / "ledger.jsonl")
    first = seal(None, action="a", operator="acme", anchor=False, ledger=ledger, witness=False)
    witness.push(ledger, ts_url=[url], witness=True)
    _check(record_proof(ledger, first.capsule_id), url, form)


def test_a_sql_ledger_proof(at, start, form):  # noqa: F811
    url = start("scrapi")
    first = _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign)
    _check(record_proof(at.writer, first.capsule_id), url, form)
