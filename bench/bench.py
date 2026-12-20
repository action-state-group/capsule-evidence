# SPDX-License-Identifier: Apache-2.0
"""The Python side of bench/ (bench/README.md): bench.py DIR OP SECONDS."""
from __future__ import annotations

import base64
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_action_capsule.bundle import decode_fragment, verify_bundle
from agent_action_capsule.canonical import json_digest, loads_bounded
from agent_action_capsule.disclosure_envelope import (
    DisclosureEnvelopeResult,
    build_disclosure_envelope,
    verify_disclosure_envelope,
)
from capsule_evidence_store.subject_bundle import VerifiedBundle, read_bundle

from capsule_evidence.produce import Input, SealInput, new_ed25519_signing_identity, seal, verify_capsule
from capsule_evidence.produce.verify import decode_payload

# What is timed for one item of the book, and what describes its result.
One = Callable[[Any], Any]
Answer = Callable[[Any], str]


def verdict(ok: bool) -> str:
    return "VALID" if ok else "INVALID"


def store_answer(result: VerifiedBundle) -> str:
    try:
        result.fully_verified()
    except ValueError:
        return f"INVALID {result.digest}"
    return f"VALID {result.digest}"


def envelope_answer(result: DisclosureEnvelopeResult) -> str:
    capsule = result.capsule_result
    findings = sorted(f"{f.member}={f.code}" for f in result.disclosure_findings)
    return " ".join([verdict(result.ok), verdict(capsule.ok), str(capsule.capsule_id), *findings])


def prepare(book: Path, op: str) -> tuple[list[Any], One, Answer] | None:
    """The items of the book ``op`` takes, and the operation. A verifier's
    answer starts with its verdict."""

    def lines(name: str) -> list[bytes]:
        return (book / name).read_bytes().removesuffix(b"\n").split(b"\n")

    if op == "seal":
        identity = new_ed25519_signing_identity(bytes([1]) * 32)
        capsule = Input(action_id="bench/1", action_type="fyi", operator="bench-org", developer="bench-agent@v1",
                        timestamp="2026-01-02T03:04:05Z")
        return ([decode_payload(line) for line in lines("payloads.jsonl")],
                lambda payload: seal(SealInput(capsule=capsule, identity=identity, payload=payload)),
                lambda sealed: sealed.capsule_id)
    if op == "verify_records":
        return lines("records.jsonl"), verify_capsule, lambda result: f"{verdict(result.ok)} {result.capsule_id}"
    if op == "verify_bundle":
        return ([(book / "bundle.json").read_bytes()],
                lambda data: verify_bundle(decode_fragment(base64.urlsafe_b64encode(data).rstrip(b"=").decode()),
                                           strict=True),
                lambda result: result.verdict)
    if op == "verify_store_bundle":
        return [(book / "bundle.json").read_bytes()], read_bundle, store_answer
    if op == "disclose":
        return ([loads_bounded(line) for line in lines("envelopes.jsonl")],
                lambda given: build_disclosure_envelope(given["capsule"], given["disclosures"]), json_digest)
    if op == "verify_disclosures":
        return lines("envelopes.jsonl"), lambda line: verify_disclosure_envelope(loads_bounded(line)), envelope_answer
    return None


def main() -> None:
    prepared = prepare(Path(sys.argv[1]), sys.argv[2])
    if prepared is None:
        print('{"unsupported": true}')
        return
    items, one, answer = prepared
    seconds = float(sys.argv[3])
    answers = [answer(one(item)) for item in items]  # also the warm-up
    samples: list[int] = []
    began = time.perf_counter()
    while len(samples) < 10 or time.perf_counter() - began < seconds:
        start = time.perf_counter_ns()
        for item in items:
            one(item)
        samples.append(time.perf_counter_ns() - start)
    print(json.dumps({"samples_ns": samples, "answers": answers}))


if __name__ == "__main__":
    main()
