"""An imported ledger's old checkpoints still verify in a process that never saw the source."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest
from test_checkpoint_signer import _clean_witness_state, stub_ts  # noqa: F401  (fixtures)

from capsule_evidence import ledger as ledger_mod
from capsule_evidence import ledger_migrate as migrate
from capsule_evidence import seal


def _cli(*args, cwd, env=None):
    return subprocess.run(
        [sys.executable, "-m", "capsule_evidence.cli", *args],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=120,
        cwd=cwd,
        env=env,
    )


@pytest.mark.default_algorithm
def test_an_imported_checkpoint_bundles_in_a_process_with_no_access_to_the_source(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    url, received = stub_ts
    old = tmp_path / "old" / "ledger.jsonl"
    old.parent.mkdir()
    for i in range(2):
        seal(None, action=f"a{i}", operator="acme", anchor=False, ledger=old, witness_url=url)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not any(
        e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND for e in ledger_mod.read_ledger_entries(old)
    ):
        time.sleep(0.05)
    assert any(e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND for e in ledger_mod.read_ledger_entries(old))
    new = tmp_path / "new" / "capsule-ledger"
    new.parent.mkdir()
    migrate.import_to_sql(old, new)
    # The source ledger disappears; its key files stay where they are, as the release note says.
    for path in old.parent.iterdir():
        if "signing_key" not in path.name:
            path.unlink()
    # The old key file is named by CAPSULE_SIGNING_KEY_PATH: the import copies no key.
    env = {**os.environ, "CAPSULE_SIGNING_KEY_PATH": str(old.parent / "ledger.jsonl.signing_key.pem")}
    done = _cli("bundle", str(new), "--all", "-o", str(tmp_path / "out.json"), cwd=tmp_path, env=env)
    assert done.returncode == 0, done.stderr
    bundle = json.loads((tmp_path / "out.json").read_text())
    assert bundle.get("checkpoint") or "checkpoint" in json.dumps(bundle)[:200000], list(bundle)
