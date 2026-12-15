# SPDX-License-Identifier: Apache-2.0
"""Option 1: seal from the spans, with CapsuleOTelSpanExporter.

The same claims agent runs on claim C-1042, unchanged. The only addition is
one span exporter on the agent's TracerProvider: for each ended span it
classifies the span by its own attributes and seals one record for each span
that classifies as an effect. Reads (``policy.lookup``) are not sealed.

Run: sh examples/otel/run.sh 1
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import CLAIM_ID, DEVELOPER, OPERATOR, make_provider, run_agent  # noqa: E402
from agent_action_capsule.canonical import json_digest  # noqa: E402
from checks import check_record, expected_effect_spans, require, sha256_hex  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402

from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.otel import OTEL_BLOCK_KEY, CapsuleOTelSpanExporter  # noqa: E402


def main() -> int:
    ledger = Path(tempfile.mkdtemp(prefix="capsule-1-")) / "ledger"
    memory = InMemorySpanExporter()  # only to check the records against the spans
    provider = make_provider(
        SimpleSpanProcessor(CapsuleOTelSpanExporter(operator=OPERATOR, developer=DEVELOPER, ledger=str(ledger))),
        SimpleSpanProcessor(memory),
    )
    run = run_agent(provider.get_tracer("claims-agent"), CLAIM_ID)
    provider.shutdown()
    require(run.payment is not None, "the agent paid the claim")
    print(f"1. agent ran: {run.decision.decision} {run.decision.claim_id} payout {run.decision.payout}, "
          f"payment {run.payment['payment_id']}")

    spans = memory.get_finished_spans()
    records = read_ledger(ledger)
    expected, why = expected_effect_spans()
    print(f"2. the exporter sealed {len(records)} records from {len(spans)} spans: "
          f"policy.lookup is a read, not sealed; {why}")
    require(len(records) == len(expected), f"{len(expected)} records, got {[r['action_id'] for r in records]}")

    by_span_digest = {sha256_hex(f"{s.get_span_context().span_id:016x}"): s for s in spans}
    sealed_spans: list[str] = []
    for record in records:
        check_record(record, record["capsule_id"][:16], ledger)
        require("effect" not in record, f"{record['capsule_id'][:16]}: the record carries no effect member")
        block = record["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
        require(block["trace_id"] == sha256_hex(run.trace_id), "the record carries this run's trace id digest")
        span = by_span_digest.get(block["span_id"])
        require(span is not None, "the record's span id digest names a span of this run")
        sealed_spans.append(span.name)
        # The record commits whether the span ended in error, as the digest of
        # {"status": "ERROR"} or {"status": "OK"} (OK and UNSET both "OK").
        # This run's spans end with status UNSET.
        require(span.status.status_code.name != "ERROR", f"{span.name} did not end in error")
        output_digest = record["model_attestation"]["compute_attestation"]["agent_output_digest"]
        require(output_digest == json_digest({"status": "OK"}), f"{span.name}: the record commits status OK")
    require(sorted(sealed_spans) == expected, f"sealed spans {sealed_spans}, expected {expected}")
    print(f"3. checked {len(records)} record(s): each is well formed, unchanged since sealing and signed by "
          f"the key it names; each matches its span ({', '.join(expected)}) by span id digest and carries "
          "this run's trace id digest; each commits that its span did not end in error")
    print(f"ledger: {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
