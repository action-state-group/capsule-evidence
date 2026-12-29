#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Our own check of the block/buzz#4179 workflow-step fixture (examples/buzz-workflow-step-v0).

Per file, in this order, stopping at the first that fails:

1. the approval event's NIP-01 id and BIP-340 signature;
2. the approval's ``approves_release_sha256`` is the SHA-256 of the proposed release's bytes;
3. the receipt event's id and signature, signed by the checker key given;
4. the receipt's ``artifact_hash`` is the SHA-256 of ``{approval_event_id, release_sha256}``.

RELEASE only when all four hold and the receipt's verdict is ``approve``; otherwise HOLD.
What is not checked is listed with every result.

    python workflow_step_check.py --checker-key <64 hex> FILE [FILE ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from capsule_evidence_buzz.nip01 import NostrEventError, verify_event

NOT_CHECKED = (
    "who holds the approver key (the file carries it and nothing pins it)",
    "who holds the checker key (the one you give is taken as theirs)",
    "the receipt's pq_companion_signature (ML-DSA-65)",
    "the receipt's proof_payload beyond the signed event content",
)


def _object(pairs: list) -> dict:
    """A repeated key is refused: a reader that keeps one of the two could keep the other's answer."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key is repeated")
    return found


def _read(text: str | bytes) -> object:
    return json.loads(text, object_pairs_hook=_object)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _signed(event: object) -> dict:
    return verify_event(json.dumps(event, ensure_ascii=False))


def check(fixture: dict, checker_key: str) -> tuple[str, int, str]:
    """``(RELEASE or HOLD, the step it stopped at, why)``; step 4 is the last."""
    step = 1
    try:
        approval = _signed(fixture["approval_event"])
        step = 2
        release = _sha256(fixture["proposed_release_canonical"])
        named = _read(approval["content"]).get("approves_release_sha256")
        if named != release:
            return "HOLD", step, "the approval names another release"
        step = 3
        receipt = _signed(fixture["receipt"]["event"])
        if receipt["pubkey"] != checker_key:
            return "HOLD", step, "the receipt is not signed by the checker key given"
        step = 4
        said = _read(receipt["content"])
        bound = json.dumps({"approval_event_id": approval["id"], "release_sha256": release},
                           sort_keys=True, separators=(",", ":"))
        if said.get("artifact_hash") != _sha256(bound):
            return "HOLD", step, "the receipt is not bound to this approval and release"
        verdict = said.get("verdict")
    except NostrEventError as exc:
        return "HOLD", step, f"the event does not verify: {exc}"
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        return "HOLD", step, f"the file is not in the fixture's form ({type(exc).__name__})"
    return ("RELEASE" if verdict == "approve" else "HOLD"), step, f"the receipt's verdict is {verdict!r}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--checker-key", required=True, help="the checker's public key, 64 lowercase hex")
    parser.add_argument("files", nargs="+")
    args = parser.parse_args(argv)
    status = 0
    for path in args.files:
        try:
            fixture = _read(Path(path).read_bytes())
        except (OSError, ValueError) as exc:
            print(f"{Path(path).name}: not read ({type(exc).__name__})")
            status = 2
            continue
        decision, step, why = check(fixture, args.checker_key)
        print(f"{Path(path).name}: {decision} at step {step}: {why}")
    print("Not checked: " + "; ".join(NOT_CHECKED) + ".")
    return status


if __name__ == "__main__":
    sys.exit(main())
