# Agent Action Capsule — Sample Receipt Pack

Prepared for SCITT interop exploration (Vienna 2026).

## Contents

| File | Description |
|------|-------------|
| `sample_ledger.jsonl` | 4 sample capsules (executed, blocked/refusal, gate\_checks, chained) |
| `generate.py` | Script that reproduces all 4 capsules from scratch |
| `sample_signing_key.pub.pem` | Public key of the sample's two signed records |
| `receipts/README-receipts.md` | Anchor endpoint, receipt structure, pyscitt verify walkthrough |

## Capsule summary

| # | Action | Verdict | Notes |
|---|--------|---------|-------|
| 1 | `approve_purchase` | `executed` | Standard consequential action; effect dispatched |
| 2 | `transfer_funds` | `blocked` | Policy refusal; constraint `transfer_limit_eur_check` → `fail` |
| 3 | `generate_report` | `executed` | Two gate constraints passing (`value_grounded`, `invoice_reconciles`) |
| 4 | `confirm_purchase` | `executed` | Effect confirmed; chained to capsule #1 via `chain.relation = "confirms"` |

All capsules are emitted with `anchor=False`; no network calls are made by
the generator. Capsule IDs are SHA-256 content-addresses over the canonical
capsule JSON (§5.1 of the individual I-D).

## Verify locally

In this directory:

```bash
pip install capsule-evidence
capsule-evidence verify --store sample_ledger.jsonl --public-key-file sample_signing_key.pub.pem
```

The records name their ML-DSA signing key only by its thumbprint, so the public
key is shipped beside them; without `--public-key-file` the two signed records
are `INVALID` (`envelope_key_unresolved`). Output with capsule-evidence 0.25.0:

```text
  VALID  [contemporaneous; provenance not declared]
  checks_ok  [contemporaneous; provenance not declared]  unsigned_capsule, not verified evidence
  checks_ok  [contemporaneous; provenance not declared]  unsigned_capsule, not verified evidence
  VALID  [contemporaneous; provenance not declared]

2/2 VALID
2 record(s) not held as capsule, none verified evidence (2 unsigned_capsule)
by provenance mode:
  contemporaneous: 2/2 VALID
by declared provenance:
  not declared: 2/2 VALID
2 record(s) carry no producer signature (producer_signature_unclaimed)
key thumbprint 9989fe1753ba2758715b7c654a030775b727f78234b1a2791b9bbbb5f8089431: signature verifies against the key you supplied — this shows the bytes are unaltered since signing, not who signed them
ledger: INCOMPLETE: no signed checkpoint; deletion and reordering were not checked; 4 record(s) are not covered
```

The two records without a producer signature pass their checks (`checks_ok`) but
are not counted. The last line says this exported file carries no checkpoint.

`agent-action-capsule verify --store sample_ledger.jsonl` is a second,
independent check of the record contents. It checks neither signatures nor
checkpoints.

The private key is never in this repository: `generate.py` makes one for each run
in a temporary directory, writes only the public half here and deletes the
directory.

## Reproduce from scratch

```bash
git clone https://github.com/action-state-group/capsule-evidence
cd capsule-evidence
pip install -e "./python[dev]"
cd examples/amaury-receipt-pack
python3 generate.py
capsule-evidence verify --store sample_ledger.jsonl --public-key-file sample_signing_key.pub.pem
```

## Anchor endpoint (RFC9162\_SHA256 receipts)

Submit any capsule to the live transparency log:

```
POST https://anchor.agentactioncapsule.org/anchor
Content-Type: application/json

{"payload": "<base64url of capsule JSON>"}
```

The response contains an RFC9162\_SHA256 COSE receipt. See
`receipts/README-receipts.md` for the full request/response structure and
pyscitt verification steps.

## Two-TS interop goal

The same capsule should verify under:

1. **Our anchor** (`anchor.agentactioncapsule.org`) — RFC9162\_SHA256 VDS,
   capsule-anchor implementation
2. **A CCF-backed transparency service** — pyscitt / microsoft/CCF

Both are conforming SCITT Transparency Services per RFC 9943
(draft-ietf-scitt-architecture). The capsule payload is VDS-agnostic: the
same JSON bytes anchor to any conforming TS without modification. The
`scitt-cose` verifier (`pip install scitt-cose`) can verify the receipt
independently of the producing stack.

## Chain structure

```
capsule #1 (approve_purchase / executed)
    └─ [confirms] capsule #4 (confirm_purchase / executed, effect confirmed)
```

Capsules #2 and #3 are standalone roots (no chain parent).

## Specification

Individual I-D: <https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/>
