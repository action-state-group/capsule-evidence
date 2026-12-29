# SPDX-License-Identifier: Apache-2.0
"""The OpenTelemetry demo: one claims-agent run, spans in Jaeger, capsules in a ledger.

Run it through ``sh examples/otel/demo.sh``, which starts Jaeger and sets the
environment this script reads. The agent decides claim C-1042 and pays it. Each
of the decision and the payment is sealed as a capsule inside its own open span,
and the span is stamped with ``receipt.digest`` (the capsule's id), so the span
names its capsule. The capsule's ``org.agentactioncapsule.otel`` block carries
the span's ids in clear (``clear_trace_context=True``), so the capsule names its
trace in a form Jaeger's trace search accepts.

capsule-evidence digests those ids by default, because a trace id in a long-lived,
shareable record is an identifier a deployment may not want to publish. Clear
ids are a per-deployment opt-in; this demo makes it so the lookup from a
capsule to its trace can be shown.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent import CLAIM_ID, DEVELOPER, OPERATOR, ClaimDecision, make_provider, run_agent  # noqa: E402
from checks import check_record, require  # noqa: E402
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # noqa: E402
from opentelemetry.sdk.trace.export import BatchSpanProcessor  # noqa: E402

from capsule_evidence import seal  # noqa: E402
from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.otel import OTEL_BLOCK_KEY, build_otel_block, stamp_capsule_reference  # noqa: E402


def otel_block(span: Any, name: str) -> dict[str, Any]:
    """The correlation block for a live span, with the ids in clear."""
    ctx = span.get_span_context()
    parent = span.parent.span_id if span.parent is not None else None
    return build_otel_block(
        name,
        trace_id=f"{ctx.trace_id:032x}",
        span_id=f"{ctx.span_id:016x}",
        parent_span_id=f"{parent:016x}" if parent is not None else None,
        clear_trace_context=True,
    )


def wait_for_trace(jaeger: str, trace_id: str, spans: int, timeout: float = 30.0) -> None:
    """Wait until Jaeger's query API returns this run's trace with all its spans."""
    deadline = time.monotonic() + timeout
    seen = 0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{jaeger}/api/traces/{trace_id}", timeout=5) as response:
                data = json.load(response)["data"]
            seen = sum(len(t["spans"]) for t in data)
            if seen >= spans:
                return
        except (urllib.error.URLError, OSError, KeyError, ValueError):
            pass
        time.sleep(0.5)
    raise SystemExit(f"demo: Jaeger at {jaeger} has {seen} of {spans} spans of trace {trace_id} after {timeout:.0f}s")


def main() -> int:
    ledger = Path(os.environ["DEMO_LEDGER"])
    otlp = os.environ["DEMO_OTLP_ENDPOINT"]
    jaeger = os.environ["DEMO_JAEGER_URL"]
    if ledger.exists():
        raise SystemExit(f"demo: {ledger} already exists; a run starts a fresh ledger (sh examples/otel/demo.sh reset)")
    common = {"operator": OPERATOR, "developer": DEVELOPER, "ledger": ledger}
    # Spans leave only for the Jaeger this run names, whatever OTEL_* says in your shell.
    exporter = OTLPSpanExporter(endpoint=otlp)
    provider = make_provider(BatchSpanProcessor(exporter))
    tracer = provider.get_tracer("claims-agent")
    sealed: dict[str, Any] = {}

    def stamp(span: Any, capsule_id: str, verb: str) -> None:
        # receipt.digest = the capsule's id; no `decision`, the claims agent has no guard verdict.
        stamp_capsule_reference(span, capsule_id, action_verb=verb)

    def on_decide(span: Any, decision: ClaimDecision) -> None:
        capsule = seal(
            decision,
            action="decide_claim",
            extra_compute={OTEL_BLOCK_KEY: otel_block(span, "claims.decide")},
            **common,
        )
        stamp(span, capsule.capsule_id, "decide_claim")
        sealed["decide_claim"] = capsule.capsule_id

    def on_pay(span: Any, decision: ClaimDecision, payment: dict[str, str]) -> None:
        capsule = seal(
            {"claim_id": decision.claim_id, "amount": f"{decision.payout:.2f}", "currency": "USD"},
            action="pay_claim",
            agent_output=payment,
            effect={"type": "pay_claim", "status": "confirmed",
                    "irreversibility_class": "one_way_consequential"},
            extra_compute={OTEL_BLOCK_KEY: otel_block(span, "payments.pay")},
            **common,
        )
        stamp(span, capsule.capsule_id, "pay_claim")
        sealed["pay_claim"] = capsule.capsule_id

    # No model decides here, so the demo's decision span is not tagged as a model call.
    run = run_agent(tracer, CLAIM_ID, on_decide=on_decide, on_pay=on_pay, decide_attributes={})
    provider.shutdown()  # flushes the batch to Jaeger
    require(set(sealed) == {"decide_claim", "pay_claim"}, "the agent decided and paid")
    records = {r["capsule_id"]: r for r in read_ledger(ledger)}
    require(set(sealed.values()) <= set(records), "both capsules are in the ledger")
    for capsule_id, record in records.items():
        check_record(record, f"record {capsule_id[:16]}", ledger)
    wait_for_trace(jaeger, run.trace_id, spans=3)
    print(f"claim {run.decision.claim_id}: {run.decision.decision}, payout {run.decision.payout}, "
          f"payment {run.payment['payment_id'] if run.payment else 'none'}")
    print(f"sealed {len(records)} capsules into {ledger}; 3 spans are in Jaeger")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
