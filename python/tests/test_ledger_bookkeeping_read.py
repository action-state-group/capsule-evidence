# SPDX-License-Identifier: Apache-2.0
"""Item 11: checkpoint readers read the bookkeeping ``entry`` records, not the capsules."""

from __future__ import annotations

from capsule_evidence import seal, signing, witness
from capsule_evidence import sql_ledger_read as reader
from capsule_evidence.artifact.sqlite import SqliteArtifactStore
from capsule_evidence.sql_ledger import SqlLedger


def _seal(path, n):
    return seal({"n": n}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path)


def _ledger_with_checkpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    with SqlLedger.open(path):
        pass
    signer = signing.LocalKeypairSigner(tmp_path / "key.pem")
    for i in range(6):
        _seal(path, i)
    with SqlLedger.open(path) as ledger:
        ledger.publish_checkpoint(signer, force=True)
    for i in range(6, 9):
        _seal(path, i)
    with SqlLedger.open(path) as ledger:
        ledger.publish_checkpoint(signer, force=True)
    return path


def test_bookkeeping_read_matches_the_full_scan(tmp_path, monkeypatch):
    led = _ledger_with_checkpoints(tmp_path, monkeypatch)
    full = [e for e, _ in reader.read_classified(led)[0]]
    full_states = witness.checkpoint_witness_states(str(led), entries=full)
    narrow = witness.checkpoint_witness_states(str(led), entries=reader.read_bookkeeping(led))
    assert len(full_states) == 2
    assert [s.entry_digest for s in narrow] == [s.entry_digest for s in full_states]
    # Exactly the stamps, in log order, from the full read.
    stamps = [e for e in full if e.get("kind") == "checkpoint_stamp"]
    assert [e for e in reader.read_bookkeeping(led) if e.get("kind") == "checkpoint_stamp"] == stamps


def test_bookkeeping_read_does_not_read_the_capsules(tmp_path, monkeypatch):
    led = _ledger_with_checkpoints(tmp_path, monkeypatch)
    gets: list[str] = []
    real = SqliteArtifactStore.get

    def counting(self, capsule_id):
        gets.append(capsule_id)
        return real(self, capsule_id)

    monkeypatch.setattr(SqliteArtifactStore, "get", counting)
    reader.read_bookkeeping(led)
    narrow = len(gets)
    gets.clear()
    reader.read_classified(led)
    assert narrow == 2 and len(gets) == 11  # 2 stamps, against all 11 positions (9 capsules, 2 stamps)
