# SPDX-License-Identifier: Apache-2.0
"""The shipped examples write no unregistered verdict_class.

``examples/quickstart_demo.py`` and ``examples/amaury-receipt-pack/generate.py``
used to seal their "outcome confirmed" record with ``verdict="confirmed"``,
which the verdict_class registry does not list; the confirmation is
``executed`` with ``effect.status == "confirmed"``. The receipt-pack generator
rewrites the committed ``sample_ledger.jsonl`` beside itself, so it runs from a
temporary copy and the committed sample is checked separately.
"""
from __future__ import annotations

import json
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from agent_action_capsule.registries import load_registries

from capsule_evidence.ledger import read_ledger

EXAMPLES = Path(__file__).parent.parent.parent / "examples"
PACK = EXAMPLES / "amaury-receipt-pack"


def _verdicts(capsules):
    return [(c.get("disposition") or {}).get("verdict_class") for c in capsules]


def _assert_registered(capsules):
    registered = load_registries()["verdict_class"]
    bad = {v for v in _verdicts(capsules) if v is not None and v not in registered}
    assert not bad, f"unregistered verdict_class in an example: {bad}"


def _confirmation(capsules):
    confirmed = [c for c in capsules if (c.get("effect") or {}).get("status") == "confirmed"]
    assert confirmed, "the example has no confirmation record"
    for c in confirmed:
        assert c["disposition"].get("verdict_class") == "executed"


def test_quickstart_demo_writes_registered_verdict_classes(tmp_path, monkeypatch, capsys):
    # the script builds its ledger under tempfile.mkdtemp() and ends in sys.exit(main())
    monkeypatch.setattr("tempfile.mkdtemp", lambda *a, **k: str(tmp_path))
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(EXAMPLES / "quickstart_demo.py"), run_name="__main__")
    assert exited.value.code == 0
    capsules = read_ledger(tmp_path / "capsule-ledger")
    assert capsules
    _assert_registered(capsules)
    # The quickstart's confirmation states no decision, so none is recorded.
    confirmed = [c for c in capsules if (c.get("effect") or {}).get("status") == "confirmed"]
    assert confirmed and all("disposition" not in c for c in confirmed)
    capsys.readouterr()


def test_receipt_pack_generator_writes_registered_verdict_classes(tmp_path, monkeypatch, capsys):
    script = tmp_path / "generate.py"
    shutil.copy(PACK / "generate.py", script)
    # the generator seals into its own mkdtemp() store; keep that under tmp_path too
    monkeypatch.setattr("tempfile.mkdtemp", lambda *a, **k: str(tmp_path / "store"))
    runpy.run_path(str(script), run_name="__main__")
    sample = tmp_path / "sample_ledger.jsonl"
    capsules = [json.loads(line) for line in sample.read_text().splitlines() if line.strip()]
    assert capsules
    _assert_registered(capsules)
    _confirmation(capsules)
    capsys.readouterr()


def test_committed_receipt_pack_sample_has_no_confirmed_verdict_class():
    capsules = [json.loads(line) for line in (PACK / "sample_ledger.jsonl").read_text().splitlines() if line.strip()]
    assert capsules
    _assert_registered(capsules)
    _confirmation(capsules)


def test_committed_receipt_pack_sample_verifies_with_its_shipped_key():
    out = subprocess.run(
        [sys.executable, "-m", "capsule_evidence.cli", "verify", "--store", str(PACK / "sample_ledger.jsonl"),
         "--public-key-file", str(PACK / "sample_signing_key.pub.pem")],
        capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    assert "\n2/2 VALID" in out.stdout
