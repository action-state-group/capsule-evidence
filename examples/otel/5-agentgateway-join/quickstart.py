# SPDX-License-Identifier: Apache-2.0
"""Option 5: join gateway records to model calls by trace id.

The same claims agent runs on claim C-1042. Its payment tool call goes through
an MCP gateway, agentgateway, whose ``mcpGuardrails`` processor is
capsule-evidence's ExtMcp service: it seals a ``planned`` record when the gateway
shows it the call and a chained outcome record when the response comes back.
The call carries the agent's W3C ``traceparent`` (from the open
``payments.pay`` span) as a request header, so both records carry the trace.
Afterwards the join reads the ledger and the agent's trace export and looks,
in the same trace, for a model call that started earlier.

No gateway binary runs here: the quickstart makes the two calls agentgateway
makes for every ``tools/call`` (``CheckRequest``, then ``CheckResponse``),
with the same messages, on the ExtMcp service's own class.

Run: sh examples/otel/run.sh 5
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import CLAIM_ID, DEVELOPER, OPERATOR, ClaimDecision, make_provider, run_agent  # noqa: E402
from agent_action_capsule.canonical import json_digest  # noqa: E402
from checks import check_record, require, sha256_hex  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402
from otlp_file import write_otlp_jsonl  # noqa: E402

from capsule_evidence.adapters import ext_mcp_pb2  # noqa: E402
from capsule_evidence.adapters.agentgateway import CapsuleEmitServicer  # noqa: E402
from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.otel import OTEL_BLOCK_KEY  # noqa: E402
from capsule_evidence.verify import verify_input_digest  # noqa: E402

#: The MCP tool name the payments tool is published under at the gateway.
TOOL = "pay_claim"
#: The backend the gateway routes the call to (fictitious).
BACKEND = "payments-mcp"


class Gateway:
    """The two ExtMcp calls agentgateway makes for one ``tools/call``, around
    the call to the payments tool: ``CheckRequest`` before the tool runs,
    ``CheckResponse`` after it answers. The agent's trace context travels in
    the request headers; the gateway passes on only the headers its
    ``requestHeaders.allowed`` list names, here ``traceparent``."""

    def __init__(self, ledger: Path) -> None:
        self.service = CapsuleEmitServicer(operator=OPERATOR, developer=DEVELOPER, ledger=str(ledger))
        self.arguments: dict[str, str] = {}
        self.result: dict[str, Any] = {}

    def pay(self, span: Any, decision: ClaimDecision, tool: Callable[[ClaimDecision], dict[str, str]]) -> dict[str, str]:
        ctx = span.get_span_context()
        traceparent = f"00-{ctx.trace_id:032x}-{ctx.span_id:016x}-{int(ctx.trace_flags):02x}"
        self.arguments = {"claim_id": decision.claim_id, "amount": f"{decision.payout:.2f}", "currency": "USD"}
        self.service.CheckRequest(
            ext_mcp_pb2.McpRequest(
                method="tools/call",
                service_names=[BACKEND],
                mcp_request=json.dumps({"name": TOOL, "arguments": self.arguments}).encode(),
                headers=[ext_mcp_pb2.McpHeader(key="traceparent", value=traceparent.encode())],
            ),
            None,
        )
        payment = tool(decision)
        self.result = {"content": [{"type": "text", "text": json.dumps(payment)}]}
        self.service.CheckResponse(
            ext_mcp_pb2.McpResponse(
                method="tools/call", service_names=[BACKEND], mcp_response=json.dumps(self.result).encode()
            ),
            None,
        )
        return payment


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="capsule-5-"))
    ledger = work / "ledger"
    gateway = Gateway(ledger)
    memory = InMemorySpanExporter()  # the agent's trace export, written to a file below
    provider = make_provider(SimpleSpanProcessor(memory))
    run = run_agent(
        provider.get_tracer("claims-agent"),
        CLAIM_ID,
        pay_through=gateway.pay,
    )
    provider.shutdown()
    require(run.payment is not None, "the agent paid the claim")
    print(f"1. agent ran: {run.decision.decision} {run.decision.claim_id} payout {run.decision.payout}; "
          f"the payment went through the gateway (simulated: its two ExtMcp calls, in process) as tools/call {TOOL}")

    spans = memory.get_finished_spans()
    pay_span = next(s for s in spans if s.name == "payments.pay")
    pay_span_id = f"{pay_span.get_span_context().span_id:016x}"
    records = read_ledger(ledger)
    require(len(records) == 2, f"a planned and an outcome record, got {[r['action_id'] for r in records]}")
    planned, outcome = records
    for record in records:
        check_record(record, record["capsule_id"][:16], ledger)
        block = record["model_attestation"]["compute_attestation"].get(OTEL_BLOCK_KEY)
        require(block is not None, f"{record['capsule_id'][:16]}: the record carries the trace context")
        require(block["trace_id"] == sha256_hex(run.trace_id), "the record carries this run's trace id digest")
        require(block["span_id"] == sha256_hex(pay_span_id), "the record names the payments.pay span by digest")
    require((planned["effect"]["type"], planned["effect"]["status"]) == (TOOL, "planned"),
            f"the first record is the plan for {TOOL}: {planned['effect']}")
    require((outcome["effect"]["type"], outcome["effect"]["status"]) == (TOOL, "confirmed"),
            f"the second record is the outcome for {TOOL}: {outcome['effect']}")
    for record in records:
        require(record["action_id"].startswith(f"{TOOL}/"), f"the record names the tool: {record['action_id']}")
        require(verify_input_digest(record, gateway.arguments).ok, "the record seals the call's arguments")
    require(outcome["model_attestation"]["compute_attestation"]["agent_output_digest"] == json_digest(gateway.result),
            "the outcome record seals the tool's result")
    chain = outcome.get("chain") or {}
    require(chain.get("parent_capsule_id") == planned["capsule_id"] and chain.get("relation") == "confirms",
            f"the outcome record is chained to its plan: {chain}")
    pairing = outcome["model_attestation"]["compute_attestation"].get("ext.agentgateway.pairing")
    require(pairing == {"status": "paired"}, f"the pairing was unambiguous: {pairing}")
    print("2. the ExtMcp service sealed a planned record and its chained outcome record; checked both: each is "
          "well formed, unchanged since sealing and signed by the key it names, and carries this run's "
          "trace id digest and the payments.pay span id digest")

    traces = write_otlp_jsonl(spans, work / "claims-agent-traces.jsonl")
    joined = subprocess.run(
        [sys.executable, "-m", "capsule_evidence.adapters.agentgateway_join",
         "--ledger", str(ledger), "--traces", str(traces), "--json"],
        capture_output=True, text=True, env=os.environ.copy(), check=False,
    )
    require(joined.returncode == 0, f"the join ran: exit {joined.returncode}: {joined.stderr.strip()}")
    rows = json.loads(joined.stdout)["rows"]
    require(len(rows) == 1, f"one row for the one tools/call, got {rows}")
    row = rows[0]
    require(row["capsule_id"] == planned["capsule_id"] and row["outcome_capsule_id"] == outcome["capsule_id"],
            f"the row is this call, with its outcome folded in: {row}")
    require(row["state"] == "matched" and row["earlier_model_calls"] == 1,
            f"exactly one earlier model call in the same trace: {row}")
    require(row["basis"] == "span", f"compared with the start of the span the record names: {row}")
    require(row["trace_source"] == "request_headers", f"the trace context came from the request headers: {row}")
    print(f"3. the join over the ledger and {traces.name}: {row['tool']} is {row['state']}, "
          f"with {row['earlier_model_calls']} earlier model call (claims.decide) in the same trace "
          f"(compared by {row['basis']}, trace context from {row['trace_source']})")
    print(f"ledger: {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
