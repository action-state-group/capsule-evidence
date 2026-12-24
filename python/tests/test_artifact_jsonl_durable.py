# SPDX-License-Identifier: Apache-2.0
"""put and purge of the JSONL artifact store are durable on return (#384)."""

import dataclasses
import os
import stat

import pytest

from capsule_evidence.artifact import conformance, jsonl
from capsule_evidence.artifact.record import ConflictError

VECTORS = conformance.load_vectors()
TRUSTED = bytes.fromhex(VECTORS["keys"]["trusted"])
pytestmark = pytest.mark.skipif(os.name == "nt", reason="Windows syncs no directory")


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


def open_store(tmp_path, name="basic"):
    record = conformance._record(VECTORS, name)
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
    with pytest.raises(ConflictError):
        store.put(dataclasses.replace(record, artifacts=type(record.artifacts)()))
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
    after = conformance._record(VECTORS, "empty")
    store.init()
    store.put(record)
    store.put(after)
    synced["fail"] = "dir"
    with pytest.raises(OSError, match="sync failed"):
        store.purge(record.capsule_id)
    # The line shrank: the record after it reads at its new offset.
    assert store.get(after.capsule_id).capsule_id == after.capsule_id
    synced["calls"].clear()
    store.put(after)
    assert synced["calls"] == ["file", "dir"]


def test_a_put_after_a_failed_directory_sync_syncs_the_directory(tmp_path, synced):
    store, record = open_store(tmp_path)
    synced["fail"] = "dir"
    with pytest.raises(OSError, match="sync failed"):
        store.init()
    synced["calls"].clear()
    store.put(record)
    store.put(record)
    assert synced["calls"] == ["file", "dir", "file"]


def test_a_held_record_in_a_read_only_file_is_confirmed(tmp_path, synced):
    store, record = open_store(tmp_path)
    store.init()
    store.put(record)
    os.chmod(tmp_path / "a.jsonl", 0o444)
    store.put(record)


def test_purge_and_the_sync_follow_a_symlink_before_dot_dot(tmp_path, monkeypatch):
    (tmp_path / "real" / "sub").mkdir(parents=True)
    os.symlink(tmp_path / "real" / "sub", tmp_path / "link")
    record = conformance._record(VECTORS, "basic")
    path = os.path.join(tmp_path, "link", "..", "a.jsonl")  # real/a.jsonl
    store = jsonl.JsonlArtifactStore(path, "ns", [TRUSTED])
    directories = []
    real_fsync = jsonl._fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directories.append(os.fstat(fd).st_ino)
        real_fsync(fd)

    monkeypatch.setattr(jsonl, "_fsync", fsync)
    store.init()
    store.put(record)
    # link/.. read as tmp_path would now put the rewrite where it cannot be.
    os.chmod(tmp_path, 0o555)
    try:
        store.purge(record.capsule_id)
    finally:
        os.chmod(tmp_path, 0o755)
    assert set(directories) == {os.stat(tmp_path / "real").st_ino}
    assert sorted(os.listdir(tmp_path / "real")) == ["a.jsonl", "sub"]
    assert sorted(os.listdir(tmp_path)) == ["link", "real"]
