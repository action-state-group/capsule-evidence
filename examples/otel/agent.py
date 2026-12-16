# SPDX-License-Identifier: Apache-2.0
"""The claims agent every OpenTelemetry quickstart runs.

One fictitious claims agent, so the quickstarts compare side by side: it reads
a claim from ``claims-dataset/claims.json``, decides it, and pays an approved
claim through a payments tool. The run is traced with the OpenTelemetry SDK:

    claims.decide            gen_ai.operation.name = "chat"
    |- policy.lookup         db.operation.name = "SELECT"   (a read)
    `- payments.pay          rpc.method = "CreatePayment"   (a write)

Nothing here imports capsule-evidence. Each quickstart adds its own sealing on top.
The payments tool is a local stub: no network call, no real money.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from pydantic import BaseModel

DATASET = Path(__file__).resolve().parent.parent / "claims-dataset" / "claims.json"

#: The claim every quickstart runs: the clean approve, payout 1250.00.
CLAIM_ID = "C-1042"
OPERATOR = "example-operator"
DEVELOPER = "claims-agent@v1"


class ClaimDecision(BaseModel):
    """The agent's decision. ``payout`` is a ``Decimal``, which dumps to a
    decimal string, so ``seal()`` accepts it."""

    claim_id: str
    policy_id: str
    decision: str
    reason: str
    payout: Decimal


class FloatClaimDecision(BaseModel):
    """The same decision with a ``float`` payout. ``seal()`` refuses it,
    because a float has no single exact JSON form to digest."""

    claim_id: str
    policy_id: str
    decision: str
    reason: str
    payout: float


def load_dataset(path: Path = DATASET) -> dict[str, Any]:
    """Read the dataset strictly: a float token, NaN or Infinity, or a repeated
    key is an error, because amounts are decimal strings."""

    def no_floats(token: str) -> Any:
        raise ValueError(f"{path}: number token {token!r}; amounts must be decimal strings")

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError(f"{path}: repeated key in object with keys {keys}")
        return dict(pairs)

    return json.loads(
        path.read_text(encoding="utf-8"),
        parse_float=no_floats,
        parse_constant=no_floats,
        object_pairs_hook=unique_keys,
    )


def decide(claim: dict[str, Any], dataset: dict[str, Any]) -> ClaimDecision:
    """Apply the dataset's decision rules, in the order its README gives."""
    policy = next(p for p in dataset["policies"] if p["policy_id"] == claim["policy_id"])
    amount = Decimal(claim["amount"])

    def result(decision: str, reason: str, payout: Decimal = Decimal("0.00")) -> ClaimDecision:
        return ClaimDecision(
            claim_id=claim["claim_id"],
            policy_id=policy["policy_id"],
            decision=decision,
            reason=reason,
            payout=payout,
        )

    if not policy["active"]:
        return result("deny", "policy_lapsed")
    if claim["peril"] in policy["exclusions"]:
        return result("deny", "excluded_peril")
    window = dataset["rules"]["duplicate_window_days"]
    loss_date = date.fromisoformat(claim["loss_date"])
    for prior in dataset["prior_claims"]:
        if (
            prior["policy_id"] == claim["policy_id"]
            and prior["peril"] == claim["peril"]
            and abs((loss_date - date.fromisoformat(prior["loss_date"])).days) <= window
        ):
            return result("refer", "duplicate_of_prior")
    if amount > Decimal(policy["coverage_limit"]):
        return result("refer", "over_limit")
    if amount <= Decimal(policy["deductible"]):
        return result("deny", "below_deductible")
    return result("approve", "covered", amount - Decimal(policy["deductible"]))


def pay(decision: ClaimDecision) -> dict[str, str]:
    """The payments tool: a local stub that returns a fictitious payment id."""
    return {"payment_id": f"PAY-{decision.claim_id}", "amount": f"{decision.payout:.2f}", "currency": "USD"}


@dataclass
class AgentRun:
    """What one run produced: the decision, the payment, and the trace id."""

    claim: dict[str, Any]
    decision: ClaimDecision
    payment: dict[str, str] | None
    trace_id: str


#: Called inside the open ``claims.decide`` span, after the decision and
#: before any payment: (span, decision).
DecideHook = Callable[[Any, ClaimDecision], None]
#: Called inside the open ``payments.pay`` span: (span, decision, payment).
PayHook = Callable[[Any, ClaimDecision, "dict[str, str]"], None]
#: Makes the payment call inside the open ``payments.pay`` span, for a caller
#: that puts something between the agent and the payments tool, such as a
#: gateway: (span, decision, pay) -> payment, where ``pay`` is the tool.
PayThrough = Callable[[Any, ClaimDecision, Callable[[ClaimDecision], "dict[str, str]"]], "dict[str, str]"]


def make_provider(*processors: Any) -> Any:
    """A TracerProvider for the example, with *processors* added. It samples
    every span and names a fictitious service, whatever the OTEL_* variables in
    your shell say, so a run never carries your own service names."""
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.sampling import ALWAYS_ON

    resource = Resource({"service.name": "claims-agent", "service.version": "1.0.0"})
    provider = TracerProvider(sampler=ALWAYS_ON, resource=resource)
    for processor in processors:
        provider.add_span_processor(processor)
    return provider


def run_agent(
    tracer: Any,
    claim_id: str = CLAIM_ID,
    *,
    on_decide: DecideHook | None = None,
    on_pay: PayHook | None = None,
    pay_through: PayThrough | None = None,
    decide_attributes: dict[str, str] | None = None,
) -> AgentRun:
    """Run the agent on one claim under *tracer*.

    *on_decide* and *on_pay* run inside the open ``claims.decide`` and
    ``payments.pay`` spans, so a caller can read the live span ids and set an
    attribute on the span before it ends. *pay_through*, when given, makes
    the payment call itself, inside the open ``payments.pay`` span.
    *decide_attributes* replaces the ``claims.decide`` span's attributes; by
    default it is tagged as a model call, which the quickstarts rely on.
    """
    dataset = load_dataset()
    claim = next(c for c in dataset["claims"] if c["claim_id"] == claim_id)
    if decide_attributes is None:
        decide_attributes = {"gen_ai.operation.name": "chat"}
    with tracer.start_as_current_span("claims.decide", attributes=decide_attributes) as decide_span:
        with tracer.start_as_current_span("policy.lookup", attributes={"db.operation.name": "SELECT"}):
            decision = decide(claim, dataset)
        if on_decide is not None:
            on_decide(decide_span, decision)
        payment = None
        if decision.decision == "approve":
            with tracer.start_as_current_span("payments.pay", attributes={"rpc.method": "CreatePayment"}) as pay_span:
                payment = pay(decision) if pay_through is None else pay_through(pay_span, decision, pay)
                if on_pay is not None:
                    on_pay(pay_span, decision, payment)
        trace_id = f"{decide_span.get_span_context().trace_id:032x}"
    return AgentRun(claim=claim, decision=decision, payment=payment, trace_id=trace_id)


def check_all_claims() -> int:
    """Run the agent on every claim in the dataset and compare each decision,
    reason and payout with the claim's expected values; only an approved claim
    may reach the payments tool."""
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    failures = 0
    for claim in load_dataset()["claims"]:
        memory = InMemorySpanExporter()
        provider = make_provider(SimpleSpanProcessor(memory))
        run = run_agent(provider.get_tracer("claims-agent"), claim["claim_id"])
        provider.shutdown()
        expected = claim["expected"]
        got = {"decision": run.decision.decision, "reason": run.decision.reason}
        want = {"decision": expected["decision"], "reason": expected["reason"]}
        if "payout" in expected:
            got["payout"], want["payout"] = f"{run.decision.payout:.2f}", expected["payout"]
        paid = any(s.name == "payments.pay" for s in memory.get_finished_spans())
        ok = got == want and paid == (expected["decision"] == "approve") and (run.payment is not None) == paid
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {claim['claim_id']} {expected['path']}: {got}, payment {'made' if paid else 'none'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(check_all_claims())
