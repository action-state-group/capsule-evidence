"""The failure object ``verify`` adds to a non-zero run (capsule-evidence#1155),
taken off the text so a test can assert what the run said before it."""

import json


def text_before(code: int, out: str) -> str:
    """``out`` without its failure object. A non-zero ``--json`` run carries the
    fields inside its one document, which is returned as it is."""
    if not code:
        return out
    if out.startswith("{\n"):
        assert json.loads(out)["spec_version"] == "capsule-cli-result/v1"
        return out
    lines = out.splitlines(keepends=True)
    assert json.loads(lines[-1])["spec_version"] == "capsule-cli-result/v1", out
    return "".join(lines[:-1])
