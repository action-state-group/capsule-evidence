# SPDX-License-Identifier: Apache-2.0
"""Check both lookups of the demo, from the real sources, and verify the ledger.

Usage: demo_check.py LEDGER JAEGER_URL CAPSULE_EVIDENCE

Nothing here comes from ids the agent printed. It reads the spans Jaeger's
query API returns and the capsules read back from the ledger, and checks:

- span to capsule: each effect span's ``receipt.digest`` resolves, through
  ``capsule-evidence ledger show``, to a capsule in the ledger; the capsule is for
  that span (its action matches ``action.verb`` and its otel block names the
  span's id), so two spans cannot carry each other's reference;
- capsule to trace: the trace id in that capsule, read back from the ledger,
  makes Jaeger return the same trace, with the same spans;
- ``capsule-evidence verify --store LEDGER --require-signature`` exits 0.

It also swaps the two spans' references and requires the first check to fail,
so a check that cannot tell the capsules apart cannot pass.
"""
from __future__ import annotations

import json
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from checks import require  # noqa: E402

from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.otel import OTEL_BLOCK_KEY  # noqa: E402

EFFECTS = {"claims.decide": "decide_claim", "payments.pay": "pay_claim"}


def get(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.load(response)["data"]


def tags(span: dict[str, Any]) -> dict[str, Any]:
    return {t["key"]: t["value"] for t in span["tags"]}


def capsule_for(ledger: Path, digest: str) -> dict[str, Any]:
    records = [r for r in read_ledger(ledger) if r["capsule_id"] == digest]
    require(len(records) == 1, f"the ledger holds exactly one capsule with id {digest}")
    return records[0]


def check_span_to_capsule(ledger: Path, ce: str, trace: dict[str, Any], swap: bool = False) -> dict[str, dict[str, Any]]:
    """Check each effect span of *trace* against its capsule; return the capsules by span name."""
    spans = {s["operationName"]: s for s in trace["spans"]}
    require(set(spans) == {"claims.decide", "policy.lookup", "payments.pay"}, f"the trace's spans: {sorted(spans)}")
    require("receipt.digest" not in tags(spans["policy.lookup"]), "policy.lookup names no capsule")
    digests = {name: tags(spans[name]).get("receipt.digest") for name in EFFECTS}
    require(all(digests.values()), f"each effect span carries receipt.digest: {digests}")
    if swap:
        digests = {"claims.decide": digests["payments.pay"], "payments.pay": digests["claims.decide"]}
    found: dict[str, dict[str, Any]] = {}
    for name, verb in EFFECTS.items():
        digest = digests[name]
        shown = subprocess.run([ce, "ledger", "show", str(ledger), digest], capture_output=True, text=True)
        require(shown.returncode == 0 and digest in shown.stdout, f"{name}: ledger show {digest[:16]} opens the capsule")
        record = capsule_for(ledger, digest)
        block = record["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
        # What a presenter copies from the screen: the trace and span ids `ledger show` prints.
        otel_line = next((ln for ln in shown.stdout.splitlines() if OTEL_BLOCK_KEY in ln), "")
        require(f"'trace_id': '{block['trace_id']}'" in otel_line and f"'span_id': '{block['span_id']}'" in otel_line,
                f"{name}: ledger show prints the capsule's trace_id and span_id on its {OTEL_BLOCK_KEY} line")
        action = record["action_id"].split("/")[0]  # what `ledger show` prints as `action`
        require(action == verb, f"{name}: the capsule's action is {verb}, got {action}")
        require(block["span_id"] == spans[name]["spanID"], f"{name}: the capsule names this span's id")
        require(tags(spans[name])["action.verb"] == verb, f"{name}: action.verb is {verb}")
        found[name] = record
    return found


def main(argv: list[str]) -> int:
    if len(argv) == 4:
        ledger, jaeger, ce = Path(argv[1]), argv[2], argv[3]
    else:
        raise SystemExit(__doc__)
    ids = {r["capsule_id"] for r in read_ledger(ledger)}
    traces = get(f"{jaeger}/api/traces?service=claims-agent&limit=20")
    mine = [
        t for t in traces
        if any(tags(s).get("receipt.digest") in ids for s in t["spans"] if s["operationName"] in EFFECTS)
    ]
    require(len(mine) == 1, f"exactly one Jaeger trace has spans that name this ledger's capsules, got {len(mine)}")
    trace = mine[0]

    # Span to capsule.
    capsules = check_span_to_capsule(ledger, ce, trace)
    print("span to capsule: ok  (receipt.digest of claims.decide and payments.pay each opens its own capsule)")
    try:
        check_span_to_capsule(ledger, ce, trace, swap=True)
    except SystemExit:
        print("span to capsule: swapping the two references fails, as it must")
    else:
        raise SystemExit("check failed: swapped references were accepted")

    # Capsule to trace: the id read back from the capsule, not the span.
    for name, record in capsules.items():
        block = record["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
        back = get(f"{jaeger}/api/traces/{urllib.parse.quote(block['trace_id'])}")
        require(len(back) == 1 and back[0]["traceID"] == trace["traceID"], f"{name}: the capsule's trace id finds the same trace")
        ids = lambda t: {s["spanID"] for s in t["spans"]}  # noqa: E731
        require(ids(back[0]) == ids(trace), f"{name}: the same spans")
    print("capsule to trace: ok  (the trace id in each capsule returns the same trace from Jaeger)")

    verified = subprocess.run([ce, "verify", "--store", str(ledger), "--require-signature"], capture_output=True, text=True)
    sys.stdout.write(verified.stdout)
    sys.stderr.write(verified.stderr)
    require(verified.returncode == 0, f"capsule-evidence verify --require-signature exited {verified.returncode}")
    print("verify: ok  (the whole demo ledger verifies, signatures required)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
