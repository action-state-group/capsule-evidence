# SPDX-License-Identifier: Apache-2.0
"""put and purge of the JSONL artifact store are durable on return (#384)."""

import os
import stat

import pytest

from capsule_evidence.artifact import conformance, jsonl

VECTORS = conformance.load_vectors()
TRUSTED = bytes.fromhex(VECTORS["keys"]["trusted"])


@pytest.fixture
def synced(monkeypatch):
    """Records what was synced ("file" or "dir") and fails the named kind once."""
    real = jsonl._fsync
    state = {"calls": [], "fail": None}

    def fsync(fd):
        kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        state["calls"].append(kind)
        if state["fail"] == kind:
            state["fail"] = None
            raise OSError("sync failed")
        real(fd)

    monkeypatch.setattr(jsonl, "_fsync", fsync)
    return state


def open_store(tmp_path):
    record = conformance._record(VECTORS, "empty")
    store = jsonl.JsonlArtifactStore(tmp_path / "a.jsonl", "ns", [TRUSTED])
    return store, record


def lines(tmp_path):
    return (tmp_path / "a.jsonl").read_bytes().splitlines()


def test_init_syncs_the_directory_new_file_or_not(tmp_path, synced):
    store, _ = open_store(tmp_path)
    store.init()
    store.init()
    assert synced["calls"] == ["dir", "dir"]


def test_a_failed_init_sync_is_returned_and_a_retry_syncs(tmp_path, synced):
    store, _ = open_store(tmp_path)
    synced["fail"] = "dir"
    with pytest.raises(OSError, match="sync failed"):
        store.init()
    store.init()
    assert synced["calls"] == ["dir", "dir"]


def test_put_syncs_the_file_also_for_a_record_it_holds(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    synced["calls"].clear()
    store.put(record)
    store.put(record)
    assert synced["calls"] == ["file", "file"]


def test_a_put_whose_sync_fails_leaves_nothing_and_can_be_retried(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    synced["fail"] = "file"
    with pytest.raises(OSError, match="sync failed"):
        store.put(record)
    assert lines(tmp_path) == []
    store.put(record)
    assert len(lines(tmp_path)) == 1
    assert store.get(record.capsule_id).capsule_id == record.capsule_id


def test_a_record_that_cannot_be_taken_back_is_still_compared_and_synced(tmp_path, synced, monkeypatch):
    store, record = open_store(tmp_path)
    store.init()
    synced["fail"] = "file"
    monkeypatch.setattr(os, "ftruncate", _refuse)
    with pytest.raises(OSError, match="sync failed"):
        store.put(record)
    synced["calls"].clear()
    store.put(record)
    assert synced["calls"] == ["file"]
    assert len(lines(tmp_path)) == 1


def _refuse(*_):
    raise OSError("cannot truncate")


def test_purge_syncs_the_rewrite_then_the_directory(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    store.put(record)
    synced["calls"].clear()
    store.purge(record.capsule_id)
    assert synced["calls"] == ["file", "dir"]


def test_a_purge_whose_rewrite_sync_fails_changes_nothing(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    store.put(record)
    before = lines(tmp_path)
    synced["fail"] = "file"
    with pytest.raises(OSError, match="sync failed"):
        store.purge(record.capsule_id)
    assert lines(tmp_path) == before
    assert os.listdir(tmp_path) == ["a.jsonl"]


def test_a_purge_whose_directory_sync_fails_still_reads_the_new_file(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    store.put(record)
    synced["fail"] = "dir"
    with pytest.raises(OSError, match="sync failed"):
        store.purge(record.capsule_id)
    assert store.get(record.capsule_id).capsule_id == record.capsule_id
    store.purge(record.capsule_id)
