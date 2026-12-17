# SPDX-License-Identifier: Apache-2.0
"""The first real witness submission after an import (#637): a store whose chain continues sends its next
checkpoint to a witness that already holds the old stamps, and the witness takes it as the chain's next one."""

from __future__ import annotations

import json

from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
from test_checkpoint_signer import _clean_witness_state, stub_ts  # noqa: F401  (fixtures)
from test_ledger_import_chain import _stamped_store, _stamps, _wait_for_stamps
from test_sql_ledger_witness import _Continuity
from test_witness_bindings import _dir, _row, servers  # noqa: F401  (fixture)

from capsule_evidence import ledger as ledger_mod
from capsule_evidence import ledger_migrate as migrate
from capsule_evidence import seal, sql_ledger_witness, witness
from capsule_evidence.ledger import WITNESS_BACKFILL_KIND


def _trusted_witness(servers, monkeypatch, tmp_path, held, accepted):  # noqa: F811
    """A continuity witness that already holds ``held`` (mmr_size, root), trusted through the directory;
    ``accepted`` is the list of checkpoints it takes, starting with ``held``."""
    accepted.append(held)
    url = servers(_Continuity, accepted=accepted, entries=[])
    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("w", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv(sql_ledger_witness.DIRECTORY_ENV, str(path))
    monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
    return url


def test_the_first_submission_after_a_continued_import_chains_from_the_stamp_the_witness_holds(
    tmp_path, stub_ts, servers, monkeypatch  # noqa: F811
):
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch, n=5)
    last = _stamps(store)[-1]["checkpoint"]
    held = (last["mmr_size"], last["root"])
    assert migrate.import_to_sql(store, store).continued_at is not None

    accepted: list = []
    url = _trusted_witness(servers, monkeypatch, tmp_path, held, accepted)
    old_stamps = len(_stamps(store))
    for i in range(2):
        seal(None, action=f"after{i}", operator="acme", anchor=False, ledger=store)
    witness._join_pending_at_exit()
    _wait_for_stamps(store, old_stamps + 1)
    new = _stamps(store)[old_stamps]
    assert new["checkpoint"]["prev_size"] == last["mmr_size"] and new["checkpoint"]["prev_root"] == last["root"]
    backfills = [e for e in ledger_mod.read_ledger_entries(store) if e.get("kind") == WITNESS_BACKFILL_KIND]
    assert [b["witness"]["ts_url"] for b in backfills] == [url], "one verified receipt, for the new checkpoint only"
    assert [size for size, _root in accepted] == [last["mmr_size"], new["checkpoint"]["mmr_size"]], (
        "the witness took exactly one new checkpoint, after the one it held"
    )


def test_the_first_submission_after_a_new_chain_import_starts_from_nothing_and_resends_no_old_stamp(
    tmp_path, stub_ts, servers, monkeypatch  # noqa: F811
):
    store, _ = _stamped_store(tmp_path, stub_ts, monkeypatch, n=5)
    new = tmp_path / "capsule-ledger-new"
    assert migrate.import_to_sql(store, new).continued_at is None

    accepted: list = []
    refusals: list = []
    url = servers(_Continuity, accepted=accepted, refusals=refusals, entries=[])
    path = tmp_path / "witnesses.json"
    path.write_text(json.dumps(_dir(_row("w", url, TEST_TS_PUBLIC_KEY_PEM))))
    monkeypatch.setenv(sql_ledger_witness.DIRECTORY_ENV, str(path))
    monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
    for i in range(2):
        seal(None, action=f"after{i}", operator="acme", anchor=False, ledger=new)
    witness._join_pending_at_exit()
    fresh = [s for s in _stamps(new) if s["checkpoint"]["prev_size"] == 0 and s["checkpoint"]["log_id"] not in {
        o["checkpoint"]["log_id"] for o in _stamps(store)
    }]
    assert len(fresh) == 1, "a first checkpoint with no predecessor, under a new log_id"
    first = fresh[0]["checkpoint"]
    assert accepted == [(first["mmr_size"], first["root"])], "the witness took only it"
    assert refusals == [], "no old stamp was sent and refused"
    backfills = [e for e in ledger_mod.read_ledger_entries(new) if e.get("kind") == WITNESS_BACKFILL_KIND]
    assert [(b["witness"]["ts_url"], b["checkpoint_entry_digest"]) for b in backfills] == [
        (url, fresh[0]["capsule_id"])
    ], "one receipt, stored for the new checkpoint"
