# SPDX-License-Identifier: Apache-2.0
"""Every reader of this package accepts the checkpoints its writers sign, in the
earlier claims form (draft -01), says it was that form, and still refuses one
whose signature does not verify.

The ledger is the ``witnessed`` one of ``test_legacy_ledger_cll.py``: written by
``seal()``, so its stamps carry the statements the writers really make.
"""
from __future__ import annotations

from dataclasses import replace

import pytest
from test_evidence_bundle import _build, _mesh_ledger
from test_legacy_ledger_cll import _lines, witness_url, witnessed  # noqa: F401

from capsule_evidence.checkpoint_keys import is_earlier_form, verify_statement
from capsule_evidence.evidence_bundle import MeshLedgerLog
from capsule_evidence.ledger_migrate import stamp_log_ids
from capsule_evidence.legacy_ledger import LegacyLedger, check_checkpoints
from capsule_evidence.record_proof import record_proof, verify_record_proof
from capsule_evidence.sql_ledger import CorruptLedgerError, _covered, _stamp_agrees


def _broken(statement: bytes) -> bytes:
    """``statement`` with the last byte of its signature changed."""
    return statement[:-1] + bytes([statement[-1] ^ 1])


def _stamp(path):
    return [line for line in _lines(path) if line.get("kind") == "checkpoint_stamp"][-1]


def test_verify_statement_accepts_the_earlier_form_and_says_so(witnessed):  # noqa: F811
    statement = bytes.fromhex(_stamp(witnessed[0])["checkpoint_cose"])
    checked = verify_statement(statement)
    assert checked.ok and is_earlier_form(checked)
    refused = verify_statement(_broken(statement))
    assert not refused.ok and not is_earlier_form(refused)


def test_check_checkpoints_counts_the_earlier_form(witnessed):  # noqa: F811
    leaves = LegacyLedger(witnessed[0]).leaves()
    check = check_checkpoints(leaves)
    assert (check.error, check.invalid, check.earlier_form) == (None, 0, 2)
    leaves.statements[:] = [_broken(s) if s else s for s in leaves.statements]
    check = check_checkpoints(leaves)
    assert (check.covered, check.invalid, check.earlier_form) == (None, 2, 0)


def test_the_sql_ledger_reads_an_earlier_form_checkpoint(witnessed):  # noqa: F811
    path = witnessed[0]
    state = LegacyLedger(path).load_cll()
    assert _covered(state) == state.indexed_seq
    broken = type(state.checkpoint)(**{**vars(state.checkpoint), "bytes": _broken(state.checkpoint.bytes)})
    with pytest.raises(CorruptLedgerError):
        _covered(type(state)(**{**vars(state), "checkpoint": broken}))


def test_a_stamp_in_the_earlier_form_agrees_with_its_statement(witnessed):  # noqa: F811
    from capsule_evidence.checkpoint import CheckpointRecord

    stamp = _stamp(witnessed[0])
    checkpoint = CheckpointRecord.from_dict(stamp["checkpoint"])
    statement = bytes.fromhex(stamp["checkpoint_cose"])
    assert _stamp_agrees(checkpoint, statement)
    assert not _stamp_agrees(checkpoint, _broken(statement))


def test_the_migration_reads_the_log_id_of_an_earlier_form_stamp(witnessed):  # noqa: F811
    stamp = _stamp(witnessed[0])
    statement = bytes.fromhex(stamp["checkpoint_cose"])
    unsigned = {"kind": stamp["kind"], "checkpoint_cose": stamp["checkpoint_cose"]}
    assert stamp_log_ids(unsigned, ()) == {verify_statement(statement).decoded.log_id}
    assert stamp_log_ids({**unsigned, "checkpoint_cose": _broken(statement).hex()}, ()) == set()


def test_the_bundle_producer_reads_an_earlier_form_statement(tmp_path):
    directory, key, capsules = _mesh_ledger(tmp_path, cose=False)  # the node key signs, as the writer does
    log = MeshLedgerLog(directory, signing_key=key)
    assert is_earlier_form(verify_statement(log.load_cll().checkpoint.bytes))
    assert _build(MeshLedgerLog(directory, signing_key=key), root=capsules[0]["capsule_id"], interval_from=None)


def test_a_record_proof_reads_an_earlier_form_checkpoint_and_says_so(witnessed):  # noqa: F811
    path, _, capsules = witnessed
    proof = record_proof(path, capsules[0]["capsule_id"])
    ok, messages = verify_record_proof(proof)
    assert ok, messages
    assert any("earlier form of draft -01" in message for message in messages), messages
    ok, messages = verify_record_proof(replace(proof, checkpoint_cose=_broken(proof.checkpoint_cose)))
    assert not ok, messages
