"""``ledger import`` continues an older ledger store's checkpoint chain only when the destination can prove it
continues it, and otherwise starts a new chain or refuses (#637)."""

from __future__ import annotations

import copy
import io
import json
import os
import time

import pytest
from cll.checkpoint import leaf_count
from test_checkpoint_signer import _clean_witness_state, stub_ts  # noqa: F401  (fixtures)

from capsule_evidence import ledger as ledger_mod
from capsule_evidence import ledger_migrate as migrate
from capsule_evidence import ledger_store, seal, signing, witness
from capsule_evidence.checkpoint_keys import verify_statement
from capsule_evidence.keys import ledger_public_keys
from capsule_evidence.sql_ledger import SqlLedger
from capsule_evidence.sql_ledger_read import is_sql_ledger


def _stamps(path):
    return [e for e in ledger_mod.read_ledger_entries(path) if e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND]


def _wait_for_stamps(path, count):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and len(_stamps(path)) < count:
        time.sleep(0.05)
    assert len(_stamps(path)) >= count, "the stamps did not appear"


def _stamped_store(tmp_path, stub_ts, monkeypatch, name="capsule-ledger", n=2):  # noqa: F811
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    url, _received = stub_ts
    store = tmp_path / name
    ledger_store.create_store(store, lines=[])
    for i in range(n):
        seal(None, action=f"a{i}", operator="acme", anchor=False, ledger=store, witness_url=url)
    _wait_for_stamps(store, 1)
    witness._join_pending_at_exit()  # no background checkpoint thread may still hold the writer lock
    return store, url


def _lines(path):
    buffer = io.BytesIO()
    migrate.export_ledger(path, buffer)
    lines = [json.loads(line) for line in buffer.getvalue().splitlines()]
    return lines, [line["capsule_id"] for line in lines]


def _plan(store, lines, ids, key_id=None):
    keys = ledger_public_keys(store, strict=True)
    return migrate.plan_chain(lines, ids, keys, migrate.public_log_id_of(store), key_id)


def _later_stamp(stamp, **changes):
    """A stamp that cannot be continued (it has no COSE statement), filed after ``stamp``."""
    later = copy.deepcopy(stamp)
    later.pop("checkpoint_cose", None)
    later["capsule_id"] = "cd" * 32
    later["checkpoint"].update(changes)
    return later


# -- the chain continues in place -------------------------------------------------


def test_a_store_continues_its_chain_in_place_and_the_first_new_checkpoint_chains_from_it(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, url = _stamped_store(tmp_path, stub_ts, monkeypatch, n=5)
    old = _stamps(store)
    last = old[-1]["checkpoint"]
    report = migrate.import_to_sql(store, store)
    assert is_sql_ledger(store) and report.continued_at is not None
    assert report.continued_size == last["mmr_size"] and report.chain_key_id == last["key_id"]
    # The committed state is the old stamp's: its statement, over the MMR of the first leaves.
    with SqlLedger.open(str(store)) as ledger:
        state = ledger.checkpoint_state()
        assert state.checkpoint.size == last["mmr_size"] and state.indexed_seq == leaf_count(last["mmr_size"])
        assert ledger.checkpoint_log_id == last["log_id"]
    # A first real submission: the next records are checkpointed under the same log_id, chained from the old stamp.
    for i in range(2):
        seal(None, action=f"after{i}", operator="acme", anchor=False, ledger=store, witness_url=url)
    _wait_for_stamps(store, len(old) + 1)
    new = _stamps(store)[len(old)]["checkpoint"]
    assert new["log_id"] == last["log_id"] and new["key_id"] == last["key_id"]
    assert new["prev_size"] == last["mmr_size"] and new["prev_root"] == last["root"]
    statement = verify_statement(bytes.fromhex(_stamps(store)[len(old)]["checkpoint_cose"]), ledger_public_keys(store))
    assert statement.ok and statement.decoded.prev_size == last["mmr_size"]
    # The old stamps stay as history: every stamp of the chain is one chain to a witness.
    from capsule_evidence import sql_ledger_witness as sw

    with SqlLedger.open(str(store)) as ledger:
        chain = sw._chain(ledger, str(store))
    assert [s.checkpoint.mmr_size for s in chain][-1] == new["mmr_size"]
    assert last["mmr_size"] in [s.checkpoint.mmr_size for s in chain]


def test_a_rerun_of_a_continued_import_is_a_no_op_and_a_changed_backup_is_refused(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, url = _stamped_store(tmp_path, stub_ts, monkeypatch)
    first = migrate.import_to_sql(store, store)
    again = migrate.import_to_sql(store, store)  # the answer to the first run was lost
    assert again.already and again.continued_at == first.continued_at
    # New records since do not make a rerun fail: the ledger has moved on past what the import made.
    seal(None, action="later", operator="acme", anchor=False, ledger=store, witness_url=url)
    assert migrate.import_to_sql(store, store).already
    # A backup that is no longer the ledger the published one was made from is refused, not called a no-op.
    backup = store.with_name(store.name + ".pre-sql")
    ledger_store.append_line(backup, json.dumps({"capsule_id": "ef" * 32, "n": 1}, separators=(",", ":")))
    with pytest.raises(migrate.ImportRefused, match="already holds other entries"):
        migrate.import_to_sql(store, store)


def test_a_rerun_compares_the_checkpoint_state_it_would_have_made(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    migrate.import_to_sql(store, store)
    with SqlLedger.open(str(store)) as ledger:
        state = ledger.checkpoint_state()
        assert ledger.has_checkpoint_state(state)
        assert not ledger.has_checkpoint_state(None)  # a new chain would have been empty
    other = tmp_path / "other"
    flat = tmp_path / "old.jsonl"
    flat.write_text(json.dumps({"capsule_id": "ab" * 32, "n": 1}) + "\n")
    migrate.import_to_sql(flat, other)
    with SqlLedger.open(str(other)) as ledger:
        assert ledger.has_checkpoint_state(None) and not ledger.has_checkpoint_state(state)


def test_a_lost_commit_answer_in_a_new_directory_reruns_to_the_same_ledger(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    new = tmp_path / "copy"
    first = migrate.import_to_sql(store, new)
    assert first.continued_at is None  # a new directory is a new public log_id: a new chain
    assert migrate.import_to_sql(store, new).already
    with SqlLedger.open(str(new)) as ledger:
        assert ledger.has_checkpoint_state(None)


def test_a_kill_after_the_commit_and_between_the_renames_finishes_with_the_chain(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    last = _stamps(store)[-1]["checkpoint"]

    def stop(name):
        if name == "moved":
            raise KeyboardInterrupt(name)

    monkeypatch.setattr(migrate, "_step", stop)
    with pytest.raises(KeyboardInterrupt):
        migrate.import_to_sql(store, store)
    monkeypatch.setattr(migrate, "_step", lambda name: None)
    report = migrate.import_to_sql(store, store)  # the same command finishes it, from the backup
    assert report.resumed and report.continued_size == last["mmr_size"]
    with SqlLedger.open(str(store)) as ledger:
        assert ledger.checkpoint_state().checkpoint.size == last["mmr_size"]


# -- a new chain -----------------------------------------------------------------


def test_a_store_imported_to_a_new_directory_starts_a_new_chain_and_sends_no_old_stamp(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, url = _stamped_store(tmp_path, stub_ts, monkeypatch)
    old_log_id = _stamps(store)[0]["checkpoint"]["log_id"]
    new = tmp_path / "capsule-ledger-store"
    report = migrate.import_to_sql(store, new)
    assert report.continued_at is None
    for i in range(2):
        seal(None, action=f"after{i}", operator="acme", anchor=False, ledger=new, witness_url=url)
    _wait_for_stamps(new, 2)
    first_new = [s for s in _stamps(new) if s["checkpoint"]["log_id"] != old_log_id][0]["checkpoint"]
    assert first_new["prev_size"] == 0  # no old predecessor
    from capsule_evidence import sql_ledger_witness as sw

    with SqlLedger.open(str(new)) as ledger:
        assert ledger.checkpoint_log_id != old_log_id
        chain = sw._chain(ledger, str(new))
    assert chain and all(s.checkpoint.log_id == ledger.checkpoint_log_id for s in chain)  # no old stamp is sent


def test_a_store_with_no_stamp_converts_with_a_new_chain(tmp_path):
    store = tmp_path / "capsule-ledger"
    ledger_store.create_store(store, lines=[])
    seal(None, action="a", operator="acme", anchor=False, ledger=store, witness=False)
    assert migrate.import_to_sql(store, store).continued_at is None


# -- when the chain cannot be proved ----------------------------------------------


def test_a_later_stamp_with_an_inline_receipt_refuses_the_continuation(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    stamp = _stamps(store)[-1]
    assert _plan(store, lines, ids).state is not None
    later = _later_stamp(stamp)
    assert later["checkpoint"]["witnesses"]
    refused = _plan(store, [*lines, later], [*ids, later["capsule_id"]])
    assert refused.state is None and "receipt" in refused.refused


def test_a_later_stamp_with_a_backfilled_receipt_refuses_the_continuation(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    later = _later_stamp(_stamps(store)[-1])
    later["checkpoint"]["witnesses"] = []
    backfill = {
        "kind": ledger_mod.WITNESS_BACKFILL_KIND,
        "capsule_id": "01" * 32,
        "checkpoint_entry_digest": later["capsule_id"],
        "witness": {},
    }
    # Without the backfill the later stamp has no receipt and the chain continues from the earlier one.
    clean = _plan(store, [*lines, later], [*ids, later["capsule_id"]])
    assert clean.state is not None
    refused = _plan(store, [*lines, later, backfill], [*ids, later["capsule_id"], backfill["capsule_id"]])
    assert refused.state is None and "receipt" in refused.refused


def test_a_receipt_with_no_stamp_that_proves_the_chain_refuses_it(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    broken = [dict(line, checkpoint_cose="00") if line.get("kind") == "checkpoint_stamp" else line for line in lines]
    refused = _plan(store, broken, ids)
    assert refused.state is None and "receipts" in refused.refused
    plain = copy.deepcopy(broken)
    for line in plain:
        if line.get("kind") == "checkpoint_stamp":
            line["checkpoint"]["witnesses"] = []
    # No receipt anywhere, but a stamp of this very log_id the destination cannot prove: a new chain under the
    # same log_id could fork one a witness holds.
    refused = _plan(store, plain, ids)
    assert refused.state is None and "fork" in refused.refused


def test_a_valid_statement_beside_a_different_json_checkpoint_is_not_continued(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    tampered = copy.deepcopy(lines)
    for line in tampered:
        if line.get("kind") == "checkpoint_stamp":
            line["checkpoint"]["timestamp"] = "2001-01-01T00:00:00Z"
    refused = _plan(store, tampered, ids)
    assert refused.state is None and refused.refused


def test_a_stamp_under_another_key_is_not_continued(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    refused = _plan(store, lines, ids, key_id="ab" * 32)
    assert refused.state is None and refused.refused


def test_entries_that_do_not_rebuild_the_signed_root_are_not_continued(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    wrong = [("ee" * 32) if i == 0 else v for i, v in enumerate(ids)]
    assert _plan(store, lines, wrong).state is None


def test_an_in_place_import_under_another_signing_key_is_refused_and_leaves_the_store(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    other = tmp_path / "other-key.pem"
    signing.LocalKeypairSigner(other)
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(other))
    with pytest.raises(migrate.ImportRefused, match="new directory"):
        migrate.import_to_sql(store, store)
    assert (store / "manifest.json").is_file() and not store.with_name(store.name + ".pre-sql").exists()
    assert not migrate.converts_in_place(store)
    monkeypatch.delenv("CAPSULE_SIGNING_KEY_PATH")
    assert migrate.converts_in_place(store)


def test_a_backup_whose_chain_cannot_continue_is_not_resumed(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    backup = store.with_name(store.name + ".pre-sql")
    store.rename(backup)
    other = tmp_path / "other-key.pem"
    signing.LocalKeypairSigner(other)
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(other))
    with pytest.raises(migrate.ImportRefused, match="new directory"):
        migrate.import_to_sql(store, store)
    assert not store.exists()
    assert os.path.isdir(backup)


def test_a_stamp_whose_json_log_id_was_damaged_is_still_a_stamp_of_the_chain(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, ids = _lines(store)
    damaged = copy.deepcopy(lines)
    for line in damaged:
        if line.get("kind") == "checkpoint_stamp":
            line["checkpoint"]["log_id"] = "ab" * 32  # the signed statement still names this log
    plan = _plan(store, damaged, ids)
    assert plan.state is None and plan.refused, "never a silent new chain over a stamp the statement says is ours"


def test_a_flat_ledger_never_plans_a_chain(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    flat = tmp_path / "flat.jsonl"
    with open(flat, "wb") as handle:
        migrate.export_ledger(store, handle)
    seen = []
    real = migrate.plan_chain

    def spy(lines, *args, **kwargs):
        seen.append(len(lines))
        return real(lines, *args, **kwargs)

    monkeypatch.setattr(migrate, "plan_chain", spy)
    report = migrate.import_to_sql(flat, tmp_path / "from-flat")
    assert report.continued_at is None and seen == [0], "a flat file's stamps are history, never a chain to continue"


def test_planning_an_import_writes_no_public_key_file(tmp_path, monkeypatch):
    from capsule_evidence.signing import SIGNING_KEY_PATH_ENV_VAR, LocalKeypairSigner

    key = tmp_path / "k.pem"
    LocalKeypairSigner(key, algorithm="ML-DSA-65")
    for candidate in tmp_path.iterdir():
        if candidate.name.endswith(".pub.pem"):
            candidate.unlink()
    before = sorted(p.name for p in tmp_path.iterdir())
    monkeypatch.setenv(SIGNING_KEY_PATH_ENV_VAR, str(key))
    assert migrate._known_key_id(None)  # reads the key id
    assert sorted(p.name for p in tmp_path.iterdir()) == before, "no public key file was recreated"


def test_a_flat_ledger_is_refused_a_destination_whose_log_id_is_one_of_its_stamps(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, _ids = _lines(store)
    dest = tmp_path / "collides"
    for line in lines:
        if line.get("kind") == "checkpoint_stamp":
            line["checkpoint"]["log_id"] = migrate.public_log_id_of(dest)
    flat = tmp_path / "flat.jsonl"
    flat.write_text("".join(json.dumps(line) + "\n" for line in lines))
    with pytest.raises(migrate.ImportRefused, match="fork the chain"):
        migrate.import_to_sql(flat, dest)
    assert not dest.exists(), "nothing was created"


def test_a_flat_stamp_whose_json_is_damaged_but_whose_statement_names_the_destination_is_refused(
    tmp_path, stub_ts, monkeypatch  # noqa: F811
):
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch)
    lines, _ids = _lines(store)
    dest = tmp_path / "collides"
    # Re-file the stamps' statements under the destination's id by moving the destination to the stamps' path.
    old_id = _stamps(store)[0]["checkpoint"]["log_id"]
    for line in lines:
        if line.get("kind") == "checkpoint_stamp":
            line["checkpoint"]["log_id"] = "ab" * 32  # damaged JSON; the statement still names the old log
    flat = tmp_path / "flat.jsonl"
    flat.write_text("".join(json.dumps(line) + "\n" for line in lines))
    monkeypatch.setattr(migrate, "public_log_id_of", lambda _path: old_id)
    with pytest.raises(migrate.ImportRefused, match="fork the chain"):
        migrate.import_to_sql(flat, dest)
