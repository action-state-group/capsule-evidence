# SPDX-License-Identifier: Apache-2.0
"""Option N: seal the decision natively with seal(), correlated to the trace.

The claims agent decides claim C-1042 inside an OpenTelemetry span and pays it
through the payments tool. This quickstart:

1. shows seal() refusing a Pydantic model with a float payout, and the Decimal fix;
2. seals the decision inside the open ``claims.decide`` span, with the
   ``org.agentactioncapsule.otel`` block (trace and span ids as SHA-256
   digests) and the capsule id set back on the span;
3. seals the payment the same way inside the open ``payments.pay`` span;
4. composes the action's account: seal(who(...), can(...), did(...), audit(...));
5. checks every record it sealed, as the ledger holds it.

Run: sh otel/run.sh N
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import CLAIM_ID, DEVELOPER, OPERATOR, ClaimDecision, FloatClaimDecision, make_provider, run_agent  # noqa: E402
from agent_action_capsule.canonical import FloatInDigestError  # noqa: E402
from checks import check_record, require, sha256_hex  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402

from capsule_emit import audit, can, did, seal, who  # noqa: E402
from capsule_emit.ledger import read_ledger  # noqa: E402
from capsule_emit.otel import OTEL_BLOCK_KEY, REVERSE_JOIN_ATTRIBUTE, build_otel_block, stamp_reverse_join  # noqa: E402
from capsule_emit.verify import VerifyReason, verify_input_digest  # noqa: E402


def otel_block(span: Any, name: str) -> dict[str, Any]:
    """The correlation block for a live span: ids digested (the default)."""
    ctx = span.get_span_context()
    parent = span.parent.span_id if span.parent is not None else None
    return build_otel_block(
        name,
        trace_id=f"{ctx.trace_id:032x}",
        span_id=f"{ctx.span_id:016x}",
        parent_span_id=f"{parent:016x}" if parent is not None else None,
    )


def main() -> int:
    ledger = Path(tempfile.mkdtemp(prefix="capsule-n-")) / "ledger"
    common = {"operator": OPERATOR, "developer": DEVELOPER, "ledger": ledger}
    memory = InMemorySpanExporter()  # only to check the ended spans afterwards
    provider = make_provider(SimpleSpanProcessor(memory))
    tracer = provider.get_tracer("claims-agent")
    sealed: dict[str, Any] = {}

    def on_decide(span: Any, decision: ClaimDecision) -> None:
        # 1. The float refusal, then the Decimal fix.
        as_float = FloatClaimDecision(**{**decision.model_dump(), "payout": float(decision.payout)})
        try:
            seal(as_float, action="decide_claim", **common)
        except FloatInDigestError as exc:
            require("payout" in str(exc), f"the float refusal names the field: {exc}")
            print(f"1. float payout refused, as expected:\n   {exc}")
        else:
            raise SystemExit("check failed: seal() accepted a float payout")
        # 2. The decision record, correlated to this span.
        capsule = seal(
            decision,
            action="decide_claim",
            extra_compute={OTEL_BLOCK_KEY: otel_block(span, "claims.decide")},
            **common,
        )
        stamp_reverse_join(span, capsule.capsule_id)
        sealed["decision"] = capsule
        print(f"2. Decimal payout sealed: decision {decision.decision} {decision.claim_id} "
              f"payout {decision.payout} -> capsule {capsule.capsule_id[:16]}...")

    def on_pay(span: Any, decision: ClaimDecision, payment: dict[str, str]) -> None:
        # 3. The payment effect over the tool's response, correlated to its own span.
        capsule = seal(
            {"claim_id": decision.claim_id, "amount": f"{decision.payout:.2f}", "currency": "USD"},
            action="pay_claim",
            agent_output=payment,
            effect={"type": "pay_claim", "status": "confirmed"},
            extra_compute={OTEL_BLOCK_KEY: otel_block(span, "payments.pay")},
            **common,
        )
        stamp_reverse_join(span, capsule.capsule_id)
        sealed["payment"] = capsule
        print(f"3. payment {payment['payment_id']} {payment['amount']} {payment['currency']} sealed "
              f"-> capsule {capsule.capsule_id[:16]}...")

    run = run_agent(tracer, CLAIM_ID, on_decide=on_decide, on_pay=on_pay)
    provider.shutdown()
    require(set(sealed) == {"decision", "payment"}, "the agent decided and paid")
    decision_id, payment_id = sealed["decision"].capsule_id, sealed["payment"].capsule_id

    # 4. The action's account: who acted, under what authority, what it did, what checked it.
    expected = run.claim["expected"]
    # The payout as the decision carries it, unrounded, compared as an exact string.
    got = {"decision": run.decision.decision, "reason": run.decision.reason, "payout": str(run.decision.payout)}
    want = {"decision": expected["decision"], "reason": expected["reason"], "payout": expected["payout"]}
    composition = seal(
        who({"agent": DEVELOPER, "operator": OPERATOR}),
        can({"authority": "approve and pay claims within the policy coverage limit",
             "policy_id": run.claim["policy_id"]}),
        did(sealed["decision"]),
        audit({"check": "the decision matches the dataset's expected decision, reason and payout",
               "expected": want, "got": got, "result": "pass" if got == want else "fail"}),
        **common,
    )
    print(f"4. who/can/did/audit composition -> capsule {composition.capsule_id[:16]}...")
    require(got == want, f"the agent's decision {got} matches the dataset's {want}")

    # 5. Check what was sealed, from the ledger.
    records = {r["capsule_id"]: r for r in read_ledger(ledger)}
    for capsule_id, record in records.items():
        check_record(record, f"record {capsule_id[:16]}")
    decision_record, payment_record = records[decision_id], records[payment_id]
    digest = verify_input_digest(decision_record, run.decision)
    require(digest.reason is VerifyReason.VERIFIED, f"the decision digest matches the decision: {digest}")
    spans = {span.name: span for span in memory.get_finished_spans()}
    for name, record in (("claims.decide", decision_record), ("payments.pay", payment_record)):
        span = spans[name]
        block = record["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
        require(block["trace_id"] == sha256_hex(run.trace_id), f"{name}: trace id digest")
        require(block["span_id"] == sha256_hex(f"{span.get_span_context().span_id:016x}"), f"{name}: span id digest")
        require(span.attributes.get(REVERSE_JOIN_ATTRIBUTE) == record["capsule_id"], f"{name}: the span names its record")
    require(REVERSE_JOIN_ATTRIBUTE not in spans["policy.lookup"].attributes, "policy.lookup names no record")
    effect = payment_record["effect"]
    require((effect["type"], effect["status"]) == ("pay_claim", "confirmed"), f"payment effect {effect}")
    members = records[composition.capsule_id]["model_attestation"]["compute_attestation"]["composed_members"]
    require([m["slot"] for m in members] == ["who", "can", "did", "audit"], f"composition slots {members}")
    require(members[2]["digest"] == decision_id, "the did slot cites the decision record")
    require(all(m["digest"] in records for m in members), "every composition member is in the ledger")
    print(f"5. checked all {len(records)} records in the ledger: each is well formed, unchanged since "
          "sealing and signed by the key it names; the decision digest matches the decision; decision "
          "and payment each carry the digest of their own span id and of the same trace id, and each "
          "span names its record; the composition cites all four members, the decision in its did slot")
    print(f"ledger: {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
