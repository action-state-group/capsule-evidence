# SPDX-License-Identifier: Apache-2.0
"""scripts/workflow_step_check.py on files made here with public test keys."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from nostr_helpers import KEY, OTHER_KEY, signed

_SPEC = importlib.util.spec_from_file_location(
    "workflow_step_check", Path(__file__).resolve().parent.parent / "scripts" / "workflow_step_check.py")
checker = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(checker)

CHECKER = OTHER_KEY.public_key_xonly.format().hex()
RELEASE = '{"artifact":"agent","version":"1"}'


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _fixture(release: str = RELEASE, approved: str = RELEASE, verdict: str = "approve") -> dict:
    approval = json.loads(signed(json.dumps({"approves_release_sha256": _sha(approved)}), key=KEY))
    bound = json.dumps({"approval_event_id": approval["id"], "release_sha256": _sha(release)},
                       sort_keys=True, separators=(",", ":"))
    said = json.dumps({"artifact_hash": _sha(bound), "verdict": verdict})
    return {"approval_event": approval, "proposed_release_canonical": release,
            "receipt": {"event": json.loads(signed(said, key=OTHER_KEY))}}


def test_all_four_steps_hold():
    assert checker.check(_fixture(), CHECKER)[:2] == ("RELEASE", 4)


@pytest.mark.parametrize("change, step", [
    (lambda f: f["approval_event"].update(content="{}"), 1),
    (lambda f: f.update(proposed_release_canonical=RELEASE + " "), 2),
    (lambda f: f["receipt"]["event"].update(created_at=1), 3),
    (lambda f: f["receipt"].update(event=_fixture(approved="other", release="other")["receipt"]["event"]), 4),
    (lambda f: f.pop("receipt"), 3),
])
def test_the_first_failing_step_holds(change, step):
    fixture = _fixture()
    change(fixture)
    assert checker.check(fixture, CHECKER)[:2] == ("HOLD", step)


def test_a_receipt_by_another_key_holds():
    assert checker.check(_fixture(), "0" * 64)[:2] == ("HOLD", 3)


def test_a_rejecting_verdict_holds():
    assert checker.check(_fixture(verdict="reject"), CHECKER)[:2] == ("HOLD", 4)


def test_the_command_reports_each_file_and_what_it_did_not_check(tmp_path, capsys):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_fixture()))
    assert checker.main(["--checker-key", CHECKER, str(good), str(tmp_path / "absent.json")]) == 2
    out = capsys.readouterr().out
    assert "good.json: RELEASE at step 4" in out
    assert "absent.json: not read" in out
    assert "Not checked:" in out


def test_a_repeated_key_is_never_read_as_one_answer(tmp_path, capsys):
    fixture = _fixture()
    said = fixture["receipt"]["event"]["content"].replace('"verdict":', '"verdict": "reject", "verdict":')
    fixture["receipt"]["event"] = json.loads(signed(said, key=OTHER_KEY))
    assert checker.check(fixture, CHECKER)[:2] == ("HOLD", 4)
    twice = tmp_path / "twice.json"
    twice.write_text('{"approval_event": 1, "approval_event": 2}')
    assert checker.main(["--checker-key", CHECKER, str(twice)]) == 2
    assert "twice.json: not read" in capsys.readouterr().out
