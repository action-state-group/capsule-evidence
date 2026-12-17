"""The recovery the continuity-refusal warning prints for a SQL ledger (#944): export it, copy its public keys,
import it into a new ledger. It must work for a ledger created directly as SQL and for one that was imported, keep
every record, give the new ledger a new public log_id, and need no ambient signing key."""

from __future__ import annotations

import pytest

from capsule_evidence import cli, seal
from capsule_evidence.ledger import read_ledger
from capsule_evidence.signing import LocalKeypairSigner
from capsule_evidence.sql_ledger import SqlLedger


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("CAPSULE_SIGNING_KEY_PATH", "CAPSULE_WITNESS_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CAPSULE_WITNESS", "off")


def _seal(ledger, n, key):
    """Sealed with an ML-DSA key, the kind a ledger's own public key file must carry for a verifier."""
    signer = LocalKeypairSigner(key, algorithm="ML-DSA-65")
    seal({"n": n}, action="a", operator="acme", developer="d@v1", anchor=False, ledger=str(ledger), signer=signer)


def _recover(old, new, tmp_path):
    """The three steps of the warning's text, as written."""
    out = tmp_path / "out.jsonl"
    assert cli.main(["ledger", "export", "--jsonl", str(old), "-o", str(out)]) == 0
    blocks = []
    for key_file in (old / "imported.pub.pem", old.with_name(old.name + ".signing_key.pub.pem")):
        if key_file.is_file():
            blocks.append(key_file.read_text())
    assert blocks, "an ML-DSA ledger has public keys to carry"
    (tmp_path / "out.jsonl.signing_key.pub.pem").write_text("".join(blocks))
    assert cli.main(["ledger", "import", "--sql", str(out), str(new)]) == 0


def _log_id(path):
    with SqlLedger.open(str(path)) as ledger:
        return ledger.checkpoint_log_id


def test_a_native_sql_ledger_moves_to_a_new_log_id_keeping_every_record(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    key = tmp_path / "old.signing_key.pem"
    for n in range(3):
        _seal(old, n, key)
    _recover(old, new, tmp_path)
    assert [e["capsule_id"] for e in read_ledger(new)] == [e["capsule_id"] for e in read_ledger(old)]
    assert _log_id(new) != _log_id(old)
    assert cli.main(["verify", "--store", str(new)]) == 0


def test_a_previously_imported_ledger_keeps_the_records_sealed_since_and_the_historical_keys(tmp_path):
    flat = tmp_path / "flat.jsonl"
    flat_key = tmp_path / "flat.jsonl.signing_key.pem"
    for n in range(2):
        _seal(flat, n, flat_key)
    old, new = tmp_path / "old", tmp_path / "new"
    assert cli.main(["ledger", "import", "--sql", str(flat), str(old)]) == 0
    assert (old / "imported.pub.pem").is_file()
    for n in range(2, 4):
        _seal(old, n, tmp_path / "old.signing_key.pem")  # sealed after the import, under the carried key
    _recover(old, new, tmp_path)
    assert [e["capsule_id"] for e in read_ledger(new)] == [e["capsule_id"] for e in read_ledger(old)]
    assert len(read_ledger(new)) == 4 and _log_id(new) != _log_id(old)
    assert cli.main(["verify", "--store", str(new)]) == 0
