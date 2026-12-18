# SPDX-License-Identifier: Apache-2.0
"""The README's request and respond example runs unchanged (capsule-evidence#983)."""
from __future__ import annotations

import re
from pathlib import Path

import capsule_evidence_store as eb

README = Path(__file__).resolve().parent.parent / "README.md"


def test_the_request_and_respond_example_runs_as_written(tmp_path, monkeypatch):
    text = README.read_text(encoding="utf-8")
    section = text[text.index("## Asking, receiving and responding"):]
    block = re.search(r"```python\n(.*?)```", section, re.S).group(1)
    monkeypatch.chdir(tmp_path)
    scope: dict = {}
    exec(compile(block, str(README), "exec"), scope)
    # The responder answered an authenticated request, and the requester sealed
    # its request and the verified response (an artifact, not a refusal).
    assert scope["answered"] is not None
    kinds = [r.header.record_type for r in scope["requester"].records()]
    assert kinds == ["evidence_request", "evidence_response"]
    response = scope["requester"].records()[-1]
    assert response.header.statement["outcome"] == eb.OUTCOME_ARTIFACT
    assert scope["requester"].reply_octets(scope["requester"].records()[-1].record_id) == scope["reply_octets"]
