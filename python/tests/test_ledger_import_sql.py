# SPDX-License-Identifier: Apache-2.0
"""``ledger import --sql``: an older ledger copied into a SQL ledger in one transaction."""
from __future__ import annotations

import hashlib
import json

import pytest

from capsule_evidence import ledger_migrate as migrate
from capsule_evidence import sql_ledger_read as reader
from capsule_evidence.artifact.record import InvalidError
from capsule_evidence.cli import main
from capsule_evidence.sql_ledger import SqlLedger


def _line(i: int, **extra) -> dict:
    return {"capsule_id": hashlib.sha256(str(i).encode()).hexdigest(), "n": i, **extra}


def _flat(path, lines) -> None:
    path.write_text("".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines))


def _lines(locator) -> list[bytes]:
    with reader.open_for_read(locator) as ledger:
        return [row.raw for row in reader.read_rows(ledger)]


def test_import_keeps_ids_order_and_bytes(tmp_path):
    source = tmp_path / "old.jsonl"
    lines = [_line(0), _line(1, kind="disclosure"), _line(2)]
    _flat(source, lines)
    report = migrate.import_to_sql(source, tmp_path / "new")
    assert sum(report.imported.values()) == 3 and not report.already
    assert [json.loads(raw) for raw in _lines(tmp_path / "new")] == lines
    assert source.read_text().count("\n") == 3  # the source is unchanged


def test_import_differential_against_the_flat_reader(tmp_path):
    from capsule_evidence.legacy_ledger import LegacyLedger

    source = tmp_path / "old.jsonl"
    _flat(source, [_line(i) for i in range(5)])
    migrate.import_to_sql(source, tmp_path / "new")
    old_ids = [e.value.hex() for e in LegacyLedger(source).entries()]
    assert [json.loads(raw)["capsule_id"] for raw in _lines(tmp_path / "new")] == old_ids


def test_rerun_is_a_no_op_and_other_content_is_refused(tmp_path):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), _line(1)])
    migrate.import_to_sql(source, tmp_path / "new")
    again = migrate.import_to_sql(source, tmp_path / "new")
    assert again.already
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.count() == 2
    other = tmp_path / "other.jsonl"
    _flat(other, [_line(7), _line(8)])
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(other, tmp_path / "new")
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.count() == 2


def test_a_bad_line_writes_nothing(tmp_path):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), {"capsule_id": "nope"}])
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(source, tmp_path / "new")
    assert not (tmp_path / "new").exists()


def test_the_imported_ledger_starts_a_new_chain(tmp_path):
    from capsule_evidence import signing

    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), _line(1)])
    migrate.import_to_sql(source, tmp_path / "new")
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.checkpoint_state().checkpoint is None
        checkpoint = ledger.publish_checkpoint(signing.LocalKeypairSigner(tmp_path / "key.pem"), force=True)
        assert checkpoint is not None and checkpoint.prev_size == 0


def test_cli_import_sql(tmp_path, capsys):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0)])
    assert main(["ledger", "import", "--sql", str(source), str(tmp_path / "new")]) == 0
    out = capsys.readouterr().out
    assert "imported 1 line(s)" in out and "new checkpoint chain" in out
    assert main(["ledger", "import", "--sql", str(source), str(tmp_path / "new")]) == 0
    assert "already imported" in capsys.readouterr().out


def test_a_record_over_the_limit_is_listed_by_position_and_nothing_is_imported(tmp_path, monkeypatch):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), _line(1, pad="x" * 600), _line(2), _line(3, pad="y" * 700)])
    monkeypatch.setattr(migrate, "MAX_RECORD_BYTES_CEILING", 500)
    with pytest.raises(migrate.ImportRefused, match=r"line\(s\) 2, 4") as refused:
        migrate.import_to_sql(source, tmp_path / "new")
    assert refused.value.lines == [2, 4]
    assert not (tmp_path / "new").exists()
    assert main(["ledger", "import", "--sql", str(source), str(tmp_path / "new")]) == 1


def test_a_stores_correlation_fields_become_declared_index_paths(tmp_path):
    from capsule_evidence import ledger_store, read_ledger, seal

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    for operator in ("acme", "acme", "other"):
        seal(None, action=f"act-{operator}-{len(list(store.iterdir()))}", operator=operator, anchor=False,
             witness_url="https://witness.invalid", ledger=store)
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["operator"]}))
    migrate.import_to_sql(store, tmp_path / "new")
    expected = sorted(r["capsule_id"] for r in read_ledger(store) if r.get("operator") == "acme")
    assert len(expected) == 2
    with SqlLedger.open(str(tmp_path / "new"), None, create=False) as ledger:
        assert sorted(ledger._store().find(where={"operator": "acme"}).ids) == expected
    # A rerun declares the same set again and is still a no-op.
    assert migrate.import_to_sql(store, tmp_path / "new").already


@pytest.mark.default_algorithm
def test_an_ml_dsa_signed_store_imports_in_a_new_process_with_its_public_key_beside_it(tmp_path):
    """A default seal signs with ML-DSA, whose public key is kept beside the
    ledger. A process that did not seal resolves each signature from that file."""
    import subprocess
    import sys

    from capsule_evidence import ledger_store, read_ledger, seal

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    seal(None, action="act", operator="acme", anchor=False, witness_url="https://witness.invalid", ledger=store)
    done = subprocess.run(
        [sys.executable, "-m", "capsule_evidence.cli", "ledger", "import", "--sql", str(store), str(tmp_path / "new")],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    assert [r["capsule_id"] for r in read_ledger(tmp_path / "new")] == [r["capsule_id"] for r in read_ledger(store)]


def test_a_destination_with_the_same_ids_in_another_order_is_refused_past_a_thousand_lines(tmp_path):
    source = tmp_path / "old.jsonl"
    lines = [_line(i) for i in range(1001)]
    _flat(source, lines)
    migrate.import_to_sql(source, tmp_path / "new")
    reversed_source = tmp_path / "reversed.jsonl"
    _flat(reversed_source, list(reversed(lines)))
    with pytest.raises(migrate.ImportRefused, match="already holds other entries"):
        migrate.import_to_sql(reversed_source, tmp_path / "new")
    assert migrate.import_to_sql(source, tmp_path / "new").already
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.count() == 1001


def test_a_database_url_with_credentials_is_not_echoed_by_a_refusal(tmp_path, capsys):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0)])
    url = "mysql://alice:hunter2@127.0.0.1:1/db#orders"
    assert main(["ledger", "import", "--sql", str(source), url]) == 1
    seen = capsys.readouterr()
    assert "hunter2" not in seen.out + seen.err


def test_a_destination_holding_only_a_prefix_of_the_source_is_refused_unchanged(tmp_path):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), _line(1)])
    prefix = tmp_path / "prefix.jsonl"
    _flat(prefix, [_line(0)])
    migrate.import_to_sql(prefix, tmp_path / "new")
    with pytest.raises(migrate.ImportRefused, match="already holds other entries"):
        migrate.import_to_sql(source, tmp_path / "new")
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.count() == 1


def test_a_refused_import_leaves_the_destination_index_alone(tmp_path):
    from capsule_evidence import ledger_store

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    other = tmp_path / "other.jsonl"
    _flat(other, [_line(7)])
    migrate.import_to_sql(other, tmp_path / "new")
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["x.y"]}))
    ledger_store.append_line(store, json.dumps(_line(8), separators=(",", ":")))
    with pytest.raises(migrate.ImportRefused):
        migrate.import_to_sql(store, tmp_path / "new")
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.ids_where({"developer": "nobody"}) == []  # the default paths still answer
        with pytest.raises(InvalidError):
            ledger.ids_where({"x.y": "v"})  # the refused import's path was not declared


def test_more_correlation_fields_than_the_index_holds_are_refused_before_anything_is_written(tmp_path):
    from capsule_evidence import ledger_store

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    ledger_store.append_line(store, json.dumps(_line(1), separators=(",", ":")))
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": [f"f{i}" for i in range(40)]}))
    with pytest.raises(migrate.ImportRefused, match="cannot be indexed"):
        migrate.import_to_sql(store, tmp_path / "new")
    assert not (tmp_path / "new").exists() or not any((tmp_path / "new").iterdir())


def test_a_line_the_store_cannot_hold_is_refused_with_its_position(tmp_path):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0), {"capsule_id": "AB" * 32, "n": 1}])
    with pytest.raises(migrate.ImportRefused, match=r"line\(s\) 2"):
        migrate.import_to_sql(source, tmp_path / "new")


def test_a_signed_padding_does_not_hide_a_held_capsule_in_the_report(tmp_path):
    source = tmp_path / "old.jsonl"
    bad = {"capsule_id": "cd" * 32, "signature": "00", "key_id": "00", "n": 1}
    padding = {"capsule_id": "ef" * 32, "record_type": "padding", "epistemic_type": "producer_claim"}
    badly_signed = {**padding, "capsule_id": "01" * 32, "signature": "00", "key_id": "00"}
    _flat(source, [padding, bad, badly_signed])
    report = migrate.import_to_sql(source, tmp_path / "new")
    assert report.held_as_entry == 2  # unsigned padding is expected; the bad capsule and the badly signed padding are not


def test_a_rerun_keeps_the_declared_index_paths(tmp_path):
    from capsule_evidence import ledger_store

    store = tmp_path / "old-store"
    ledger_store.create_store(store, lines=[])
    ledger_store.append_line(store, json.dumps(_line(1, x="v"), separators=(",", ":")))
    (store / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["x"]}))
    migrate.import_to_sql(store, tmp_path / "new")
    assert migrate.import_to_sql(store, tmp_path / "new").already
    with SqlLedger.open(tmp_path / "new") as ledger:
        assert ledger.ids_where({"x": "v"}) == []  # declared (an undeclared path raises), nothing indexed yet


def test_the_import_copies_the_producer_key_after_the_ledger_is_published(tmp_path):
    source = tmp_path / "old.jsonl"
    _flat(source, [_line(0)])
    (tmp_path / "old.jsonl.signing_key.pem").write_text("key")
    report = migrate.import_to_sql(source, tmp_path / "new")
    assert (tmp_path / "new.signing_key.pem").read_text() == "key" and report.key_copied
    assert (tmp_path / "old.jsonl.signing_key.pem").read_text() == "key"
    # A rerun never replaces it; a different key already there is reported.
    (tmp_path / "new.signing_key.pem").write_text("other")
    again = migrate.import_to_sql(source, tmp_path / "new")
    assert again.key_copied is None and again.key_differs
    assert (tmp_path / "new.signing_key.pem").read_text() == "other"
