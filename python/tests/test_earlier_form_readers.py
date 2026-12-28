# SPDX-License-Identifier: Apache-2.0
"""Every reader of this package accepts the checkpoints its writers sign, in the
earlier claims form (draft -01), says it was that form, and still refuses one
whose signature does not verify.

The ledger is the ``witnessed`` one of ``test_legacy_ledger_cll.py``: written by
``seal()``, so its stamps carry the statements the writers really make.
"""
from __future__ import annotations

import base64
import json
from dataclasses import replace

import pytest
from _stub_receipt import build_stub_receipt_b64, checkpoint_dict_from_cose, checkpoint_entry_hash
from test_evidence_bundle import _build, _mesh_ledger
from test_evidence_file import build_bundle
from test_evidence_file_witnesses import WITNESS, _directory
from test_legacy_ledger_cll import _lines, witness_url, witnessed  # noqa: F401

from capsule_evidence import push, seal
from capsule_evidence.checkpoint_keys import is_earlier_form, verify_statement
from capsule_evidence.cli import main
from capsule_evidence.evidence_bundle import MeshLedgerLog
from capsule_evidence.evidence_file import CHECKPOINT_EARLIER_FORM, EARLIER_FORM_NOTICE
from capsule_evidence.ledger_migrate import stamp_log_ids
from capsule_evidence.legacy_ledger import LegacyLedger, check_checkpoints
from capsule_evidence.record_proof import record_proof, verify_record_proof
from capsule_evidence.sql_ledger import CorruptLedgerError, _covered, _stamp_agrees
from capsule_evidence.verification_comment import build_verification_comment


@pytest.fixture
def older_writer(monkeypatch):
    """Checkpoint writers sign the draft -01 claims, as an earlier release did.
    Name it before ``witnessed``, so that ledger is written with it."""
    import cll.checkpoint
    import cll.checkpoint.cose_wire

    current = cll.checkpoint.cose_wire.checkpoint_to_cose

    def earlier(*args, **kwargs):
        return current(*args, **{**kwargs, "legacy": True})

    monkeypatch.setattr(cll.checkpoint.cose_wire, "checkpoint_to_cose", earlier)
    monkeypatch.setattr(cll.checkpoint, "checkpoint_to_cose", earlier)


def _broken(statement: bytes) -> bytes:
    """``statement`` with the last byte of its signature changed."""
    return statement[:-1] + bytes([statement[-1] ^ 1])


def _stamp(path):
    return [line for line in _lines(path) if line.get("kind") == "checkpoint_stamp"][-1]


def test_verify_statement_accepts_the_earlier_form_and_says_so(older_writer, witnessed):  # noqa: F811
    statement = bytes.fromhex(_stamp(witnessed[0])["checkpoint_cose"])
    checked = verify_statement(statement)
    assert checked.ok and is_earlier_form(checked)
    refused = verify_statement(_broken(statement))
    assert not refused.ok and not is_earlier_form(refused)


def test_check_checkpoints_counts_the_earlier_form(older_writer, witnessed):  # noqa: F811
    leaves = LegacyLedger(witnessed[0]).leaves()
    check = check_checkpoints(leaves)
    assert (check.error, check.invalid, check.earlier_form) == (None, 0, 2)
    leaves.statements[:] = [_broken(s) if s else s for s in leaves.statements]
    check = check_checkpoints(leaves)
    assert (check.covered, check.invalid, check.earlier_form) == (None, 2, 0)


def test_the_sql_ledger_reads_an_earlier_form_checkpoint(older_writer, witnessed):  # noqa: F811
    path = witnessed[0]
    state = LegacyLedger(path).load_cll()
    assert _covered(state) == state.indexed_seq
    broken = type(state.checkpoint)(**{**vars(state.checkpoint), "bytes": _broken(state.checkpoint.bytes)})
    with pytest.raises(CorruptLedgerError):
        _covered(type(state)(**{**vars(state), "checkpoint": broken}))


def test_a_stamp_in_the_earlier_form_agrees_with_its_statement(older_writer, witnessed):  # noqa: F811
    from capsule_evidence.checkpoint import CheckpointRecord

    stamp = _stamp(witnessed[0])
    checkpoint = CheckpointRecord.from_dict(stamp["checkpoint"])
    statement = bytes.fromhex(stamp["checkpoint_cose"])
    assert _stamp_agrees(checkpoint, statement)
    assert not _stamp_agrees(checkpoint, _broken(statement))


def test_the_migration_reads_the_log_id_of_an_earlier_form_stamp(older_writer, witnessed):  # noqa: F811
    stamp = _stamp(witnessed[0])
    statement = bytes.fromhex(stamp["checkpoint_cose"])
    unsigned = {"kind": stamp["kind"], "checkpoint_cose": stamp["checkpoint_cose"]}
    assert stamp_log_ids(unsigned, ()) == {verify_statement(statement).decoded.log_id}
    assert stamp_log_ids({**unsigned, "checkpoint_cose": _broken(statement).hex()}, ()) == set()


def test_the_bundle_producer_reads_an_earlier_form_statement(older_writer, tmp_path):
    directory, key, capsules = _mesh_ledger(tmp_path, cose=False)  # the node key signs, as the writer does
    log = MeshLedgerLog(directory, signing_key=key)
    assert is_earlier_form(verify_statement(log.load_cll().checkpoint.bytes))
    assert _build(MeshLedgerLog(directory, signing_key=key), root=capsules[0]["capsule_id"], interval_from=None)


def test_a_record_proof_reads_an_earlier_form_checkpoint_and_says_so(older_writer, witnessed):  # noqa: F811
    path, _, capsules = witnessed
    proof = record_proof(path, capsules[0]["capsule_id"])
    ok, messages = verify_record_proof(proof)
    assert ok, messages
    assert any("earlier form of draft -01" in message for message in messages), messages
    ok, messages = verify_record_proof(replace(proof, checkpoint_cose=_broken(proof.checkpoint_cose)))
    assert not ok, messages


# --- verify --bundle: what a reader is told (capsule-evidence#1391) ---

RESTS = "This rests on a checkpoint in an earlier form, so it is not independently verified."


def _verify(tmp_path, capsys, bundle, *args):
    path = tmp_path / "file.json"
    path.write_text(json.dumps(bundle))
    code = main(["verify", "--bundle", str(path), *args])
    return code, capsys.readouterr().out


def _rows(out: str, mark: str) -> list[str]:
    return [line.split(mark, 1)[1].strip() for line in out.splitlines() if line.startswith(f"  {mark} ")]


def test_verify_bundle_does_not_call_an_earlier_form_file_independently_verified(tmp_path, capsys):
    code, out = _verify(tmp_path, capsys, build_bundle(tmp_path, legacy=True))
    assert code == 0
    assert out.splitlines()[0].strip() == EARLIER_FORM_NOTICE
    assert _rows(out, "EARLIER FORM") == [
        "The checkpoint is signed, and the file's copy of it matches what was signed. "
        "It is in the earlier form of draft -01.",
        f"Under that checkpoint the records are one unbroken stretch of the log. {RESTS}",
        f"Under that checkpoint each record is in the log at the position it claims. {RESTS}",
    ]
    # What does not rest on the checkpoint still passes, and the finding's code is not repeated.
    assert len(_rows(out, "PASS")) + len(_rows(out, "\u2013")) == 3
    assert CHECKPOINT_EARLIER_FORM not in out
    assert out.splitlines()[-1] == "VALID. Not independently verified: coverage, place in the log."


def test_a_sealed_ledger_reads_as_plain_passes(witness_url, tmp_path, capsys, monkeypatch):  # noqa: F811
    """What a user runs: seal(), push(), ``bundle`` and ``verify --bundle``."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger = tmp_path / "capsule-ledger"
    for i in range(3):
        seal({"i": i}, action="a", operator="acme", anchor=False, ledger=ledger, witness_url=witness_url)
    push(ledger)
    out_path = tmp_path / "sealed.json"
    assert main(["bundle", str(ledger), "--all", "--out", str(out_path)]) == 0
    capsys.readouterr()
    assert main(["verify", "--bundle", str(out_path)]) == 0
    out = capsys.readouterr().out
    assert "The records are one unbroken stretch of the log under the signed checkpoint." in _rows(out, "PASS")
    assert "Each record is proven to be in the log at the position it claims." in _rows(out, "PASS")
    assert "earlier form" not in out.lower() and "independently" not in out


def test_a_current_form_file_reads_as_before(tmp_path, capsys):
    code, out = _verify(tmp_path, capsys, build_bundle(tmp_path))
    assert code == 0 and out.splitlines()[-1] == "VALID"
    assert "earlier form" not in out.lower() and "independently" not in out


def test_the_json_result_keeps_its_fields_for_an_earlier_form_file(tmp_path, capsys):
    results = {}
    for legacy in (False, True):
        directory = tmp_path / str(legacy)
        directory.mkdir()
        code, out = _verify(directory, capsys, build_bundle(directory, legacy=legacy), "--json")
        assert code == 0
        results[legacy] = json.loads(out)
    now, earlier = results[False], results[True]
    assert earlier.keys() == now.keys() | {"not_independently_verified"}
    assert earlier["not_independently_verified"] == ["interval_coverage", "per_record_membership", "checkpoint"]
    assert earlier["verdict"] == "VALID" and earlier["proven"] is True
    assert [(c["name"], c["status"]) for c in earlier["checks"]] == [(c["name"], c["status"]) for c in now["checks"]]
    labelled = {c["name"]: c["plain"] for c in earlier["checks"] if CHECKPOINT_EARLIER_FORM in c["findings"]}
    assert labelled.keys() == {"checkpoint", "interval_coverage", "per_record_membership"}
    assert all(labelled[name].endswith(RESTS) for name in ("interval_coverage", "per_record_membership"))


def test_an_incomplete_or_changed_earlier_form_file_keeps_its_verdict(tmp_path, capsys):
    unsigned = tmp_path / "unsigned"
    unsigned.mkdir()
    code, out = _verify(unsigned, capsys, build_bundle(unsigned, legacy=True, unsigned_index=0))
    assert code == 2 and "INCOMPLETE" in out.splitlines() and "VALID. Not" not in out
    assert out.splitlines()[0].strip() == EARLIER_FORM_NOTICE

    changed = tmp_path / "changed"
    changed.mkdir()
    bundle = build_bundle(changed, legacy=True)
    bundle["records"][0]["timestamp"] = "2020-01-01T00:00:00Z"
    code, out = _verify(changed, capsys, bundle)
    assert code == 1 and "INVALID" in out.splitlines() and "VALID. Not" not in out


def test_a_witness_receipt_over_an_earlier_form_checkpoint_says_so(tmp_path, capsys):
    bundle = build_bundle(tmp_path, legacy=True)
    cose = bundle["checkpoint"]["cose"]
    entry_hash = checkpoint_entry_hash(
        checkpoint_dict_from_cose(base64.urlsafe_b64decode(cose + "=" * (-len(cose) % 4)))
    )
    bundle["checkpoint"]["witnesses"] = [
        {
            "ts_url": WITNESS,
            "entry_hash": entry_hash,
            "receipt_b64": build_stub_receipt_b64(entry_hash),
            "leaf_index": "0",
            "tree_size": "1",
        }
    ]
    directory = tmp_path / "witnesses.json"
    directory.write_text(json.dumps(_directory()))
    code, out = _verify(tmp_path, capsys, bundle, "--witness-directory", str(directory))
    assert code == 0
    assert _rows(out, "EARLIER FORM")[-1] == (
        "A witness's receipt shows that checkpoint was registered with it, under a key this verifier knows. " + RESTS
    )
    assert f"{WITNESS}: ok" in out and CHECKPOINT_EARLIER_FORM not in out
    assert out.splitlines()[-1] == (
        "VALID. Not independently verified: coverage, place in the log, witness receipt."
    )


@pytest.mark.parametrize("legacy", [False, True])
def test_the_verification_comment_says_when_its_log_proof_is_in_the_earlier_form(tmp_path, legacy):
    bundle = build_bundle(tmp_path, legacy=legacy)
    md = build_verification_comment(bundle["records"], bundle=bundle, base_url="https://verify.example.com/")
    assert ("in an earlier form: not independently verified (VALID" in md) is legacy
    assert "this link carries a log proof under the log's signed checkpoint" in md
