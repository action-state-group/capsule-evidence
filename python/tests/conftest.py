# SPDX-License-Identifier: Apache-2.0
"""Suite-wide test setup.

Most tests exercise flat-ledger behaviour, which stays supported for existing
ledgers, by sealing into a fresh ``ledger.jsonl``. Since capsule-evidence#358 no
new flat ledger is created and writing one warns, so this lets the suite
create them; ``tests/test_ledger_layout.py`` turns it off to test the rule
itself, and checks the warning explicitly.
"""
from __future__ import annotations

import socketserver

import pytest

from capsule_evidence import ledger_layout, signing

# A test's HTTP server notices shutdown() at its next poll, 0.5 s apart by
# default: a fixed wait at the end of every test that runs one.
socketserver.BaseServer.serve_forever.__defaults__ = (0.01,)


@pytest.fixture(autouse=True)
def _flat_ledgers_for_the_suite(monkeypatch):
    monkeypatch.setattr(ledger_layout, "_allow_new_flat", True)
    monkeypatch.setattr(ledger_layout, "_warn_flat_writes", False)
    monkeypatch.setattr(ledger_layout, "_refuse_old_writes", False)
    monkeypatch.setenv("_CAPSULE_TEST_OLD_LEDGER_WRITES", "1")


@pytest.fixture(autouse=True)
def _ed25519_keys_for_the_suite(request, monkeypatch):
    """Most tests exercise existing Ed25519 keys, which keep working unchanged.
    A new key is ML-DSA-65; tests marked ``default_algorithm`` keep that."""
    if request.node.get_closest_marker("default_algorithm") is None:
        monkeypatch.setattr(signing, "DEFAULT_ALGORITHM", "EdDSA")


@pytest.fixture(autouse=True)
def _old_store_default(request, tmp_path):
    """A test marked ``old_store_default("name", ...)`` runs with CLL ledger stores
    at ``tmp_path/name`` (``capsule-ledger`` without names): the default before
    the SQL ledger became it. The test is about that store or what is written on it."""
    marker = request.node.get_closest_marker("old_store_default")
    if marker is not None:
        from capsule_evidence import ledger_store

        for name in marker.args or ("capsule-ledger",):
            ledger_store.create_store(tmp_path / name, lines=[])


def pytest_configure(config):
    config.addinivalue_line("markers", "default_algorithm: seal with the shipped default algorithm")
    config.addinivalue_line("markers", "old_store_default: the default ledger is a CLL store, as before the SQL ledger")
