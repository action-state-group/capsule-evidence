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


def test_proof_leaves_equal_the_full_read_and_read_only_entry_records(tmp_path, monkeypatch):
    from capsule_evidence.legacy_ledger import stamp_statement

    led = _ledger_with_checkpoints(tmp_path, monkeypatch)
    log = reader.ProofLog(led)
    try:
        gets: list[str] = []
        real = SqliteArtifactStore.get

        def counting(self, capsule_id):
            gets.append(capsule_id)
            return real(self, capsule_id)

        monkeypatch.setattr(SqliteArtifactStore, "get", counting)
        leaves = log.leaves()
        narrow = len(gets)
        # The reference: every position's record read, as the reader did before.
        values, listed, statements = [], [], []
        for entry in log.scan_entries(0, 100):
            values.append(entry.value)
            record, line = log._stored(entry.value.hex())
            if record is not None and reader._is_stamp(record, line, log._ledger.keys):
                statements.append(stamp_statement(line))
            listed.append(reader._is_listed(record, entry.value.hex(), line))
        assert (leaves.values, leaves.records) == (values, listed)
        assert leaves.statements[: len(statements)] == statements
        assert narrow == 2 and len(gets) == 2 + 11  # the 2 stamps, against all 11 positions
    finally:
        log.close()


def test_a_signed_padding_record_is_not_listed_as_a_record(tmp_path, monkeypatch):
    from capsule_evidence.ledger import append_to_ledger
    from capsule_evidence.signing import LocalKeypairSigner, sign_producer_envelope
    from capsule_evidence.store_backed_ledger import padding_record_with_nonce

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    _seal(path, 0)
    padding = padding_record_with_nonce("ab" * 32)
    padding["signature"], padding["key_id"] = sign_producer_envelope(
        LocalKeypairSigner(tmp_path / "pad.pem", algorithm="EdDSA"), padding["capsule_id"]
    )
    append_to_ledger(padding, path)  # stored as a ``capsule`` record: padding signed by a producer
    _seal(path, 1)
    log = reader.ProofLog(path)
    try:
        listed = log.leaves().records
        reference = []
        for entry in log.scan_entries(0, 100):
            record, line = log._stored(entry.value.hex())
            reference.append(reader._is_listed(record, entry.value.hex(), line))
        assert listed == reference == [True, False, True]
    finally:
        log.close()
