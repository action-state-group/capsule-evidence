# AGENTS.md

`capsule-evidence` gives an AI agent a tamper-evident, independently-**witnessed**
record of what it did — so "did your agent really do that, and was it
authorized?" has a checkable answer, not just your word.

## Install

    pip install capsule-evidence

## Canonical first snippet

    from capsule_evidence import seal
    capsule = seal(payload)   # payload: a JSON value, string keys, no floats

A float raises `FloatInDigestError` and a non-string key `NonStringKeyError`;
`seal(None)` seals without an input digest.

Check what it wrote with `capsule-evidence verify --store ./capsule-ledger`
(or `--bundle FILE` for an evidence bundle); verify needs one of the two.

`capsule.capsule_id` is the content address; `capsule.signature` is a
self-attested signature, ML-DSA-65 for a new key (signing is always on, no
opt-out). Every call also appends to the local ledger directory
`./capsule-ledger/` (choose another with
`ledger=` or `CAPSULE_LEDGER`). Checkpoints of that ledger (digests, and for an ML-DSA key at a `/checkpoints` witness the public key; never
capsule content) are sent to a witness once you name one with `witness_url=` or
`CAPSULE_WITNESS_URL`; with none named, no checkpoint leaves the machine.
That send is asynchronous and best effort: `seal()` returns without knowing
that a witness accepted it. Pass `require_witness=True` to make the call fail
unless a witness receipt is obtained (under `CAPSULE_WITNESS=stub`, a test
mode, the receipt is made locally and confirms nothing). `witness=False` / `CAPSULE_WITNESS=off` stops all network
traffic, the legacy anchor included, except that an explicit `witness=True`
overrides the variable.

## Composing one action's whole story

When one action's account needs more than one part — who authorized it,
what happened, who checked — bind them into a single capsule with slot
wrappers, passed into `seal()`:

    from capsule_evidence import seal, received, who, can, did, audit

    capsule = seal(
        who(delegation_record),                  # identity/pedigree evidence
        can(received(mandate_jws, type="...")),   # the authority/mandate — theirs, carried
        did(action_payload),                      # the action itself
    )

Each slot wrapper takes either a payload you author here (minted as its own
member capsule) or an already-sealed/carried `Capsule` (referenced as-is —
this is what makes `can(received(...))` byte-identical to calling
`received(...)` on its own). There is no other composition verb.

## Do NOT

- **Don't put raw floats in a digested payload.** They can't be reproducibly
  digested and are refused: `agent_action_capsule.canonical.FloatInDigestError`.
  Convert to a string/decimal representation first.
- **Don't pass bare `bytes`/`bytearray`/`memoryview` straight to `seal()` or
  to `who()`/`can()`/`did()`/`audit()`.** It always raises `TypeError` —
  undeclared foreign bytes are ambiguous (yours, or someone else's
  already-signed artifact?). Use `received(bytes, type="...")` for an
  already-signed foreign artifact, standalone or nested:
  `seal(received(bytes, type="..."))` or `can(received(bytes, type="..."))`.
- **Don't disable witnessing unless the integration is genuinely
  local-only.** Witnessing is enabled by default but does nothing until you
  name a witness (then checkpoints are built and registered with it); turn it
  off with `witness=False` / `CAPSULE_WITNESS=off`
  only for a real zero-network-egress case. (The older per-capsule `anchor=` /
  `CAPSULE_ANCHOR` channel is a separate, already-off-by-default legacy path
  — leave it alone unless you specifically need it.)

## Go

Requires Go 1.27 or newer.

```bash
go get github.com/action-state-group/capsule-evidence/go
```

Create a signing identity with `emit.GenerateSigningIdentity()` (ML-DSA-65) or
`emit.NewEd25519SigningIdentity(privateKey)`. `emit.Seal` computes digests,
builds a format-4 Capsule, and signs its Producer Envelope; it does not write to
a ledger or contact a witness. Verify the Capsule with
`emit.VerifyCapsule(result.Payload)` (use its returned `CapsuleID` when
verifying received bytes) and its Producer Envelope with
`emit.VerifyEnvelopeWithKeys(capsuleID, result.Envelope, trustedKey)`; a
supplied key resolves an ML-DSA thumbprint only, so compare the returned
`PublicKey` against a trusted key.

```go
package example

import (
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
)

func sealAction(identity emit.SigningIdentity) (emit.Result, error) {
	return emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "order-1",
			ActionType: emit.ActionTypeDecide,
			Operator:   "example-org",
			Developer:  "example-agent@1.0.0",
			Timestamp:  time.Now(),
			Disposition: &emit.Disposition{
				Decision:     emit.DecisionAccept,
				Approver:     emit.ApproverPolicy,
				VerdictClass: emit.VerdictExecuted,
			},
		},
		Payload:  map[string]any{"vendor": "example-supply", "total": "1240.19"},
		Identity: identity,
	})
}
```

`emit.DigestJSON` and `emit.Seal` refuse a JSON number with a fraction or
exponent (`1.0` included), a native non-integer value, and any integer outside
`±(2^53 - 1)` (a native whole-number `float64(1)` digests as the integer `1`):
pass fractional quantities as strings or integers in their smallest unit when
you own the data, or decode with `json.Decoder.UseNumber` and pass the value
through `emit.CanonicalizeForDigest` at an adapter boundary.

See [go/README.md](go/README.md) for verification, ML-DSA key resolution,
composition, artifact storage, and CLL integration.

## Depth

See `README.md` for the full model: may/did verdicts, chaining, the
checkpoint/witness trust ladder, and verification.
