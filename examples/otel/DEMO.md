# Demo: from a span to its capsule and back

A runbook to read top to bottom. It takes about ten minutes and ends with the
audience having seen both lookups with real values: from a span in a trace
viewer to the signed capsule that records the action, and from that capsule
back to the trace.

You need a Mac (or Linux) with Docker running and Python 3.10 or later. The
script uses the newest `python3.x` it finds; to choose one, put
`PYTHON=python3.12` in front of `sh examples/otel/demo.sh`.

## 1. The scenario

A claims agent decides claim C-1042 and pays it: it approves the claim, the
payout is 1250.00 USD, and it calls a payments tool. Everything is fictitious,
the decision is a fixed rule (no model), and the payment is a local stub with
no money behind it. The agent is already instrumented with OpenTelemetry, so
the run is a trace of three spans: `claims.decide`, with `policy.lookup` and
`payments.pay` nested inside it. At the two consequential actions, the decision and the
payment, the agent also seals a capsule: a signed record of the decision and of the payment call.

## 2. Run it

From a clone of this repository, in the repository root:

```sh
sh examples/otel/demo.sh
```

It starts Jaeger in Docker (the all-in-one image, by digest), installs the
latest capsule-evidence release into `examples/otel/.demo/`, runs the agent once, and prints
the Jaeger URL and the commands for the next steps. The first run takes a
minute or two: Docker first downloads the Jaeger image and prints
`Unable to find image ... locally` and its download progress, which is expected. Leave the terminal open: the next steps use its commands.

## 3. Open the trace in Jaeger

Open <http://127.0.0.1:16686/search?service=claims-agent>, press **Find
Traces**, and open the one trace. Point at the three spans: `claims.decide`,
with `policy.lookup` and `payments.pay` nested inside it.

This is what the agent's telemetry shows: names, timing, who called whom. It
does not say who is accountable, and it is the operator's to sample, redact
or change.

What you should see after clicking `payments.pay` and opening **Tags** (from
one run; your ids will differ):

![Jaeger: the payments.pay span with its receipt.digest tag](demo-screenshots/jaeger-span.png)

## 4. Jaeger to capsule

Click `payments.pay`, then **Tags**. Two tags came from capsule-evidence's
`stamp_capsule_reference`:

- `action.verb`: `pay_claim`
- `receipt.digest`: a 64-character hex string. It is the id of the capsule
  that records this payment.

Select the whole `receipt.digest` value and copy it. In the terminal, open that
capsule (the command is printed by the demo, with this placeholder):

```sh
examples/otel/.demo/venv/bin/capsule-evidence ledger show examples/otel/.demo/ledger <receipt.digest>
```

`ledger show` prints the capsule whose id you pasted: the action
(`pay_claim`), the effect (`confirmed`), the digests of the payment's input
and of the payments tool's response, and the `org.agentactioncapsule.otel` block, whose `span_name` is
`payments.pay` and whose `span_id` is the span you clicked (its
`parent_span_id` is the id of the `claims.decide` span). The heading's `#logged @ leaf 2` is the
capsule's position in the ledger's log: it was the second entry written. The
same works for `claims.decide`: its `receipt.digest` opens the decision
capsule.

The same run's `ledger show` output, for the `receipt.digest` above:

![ledger show output for that capsule](demo-screenshots/ledger-show.png)

Then verify:

```sh
examples/otel/.demo/venv/bin/capsule-evidence verify --store examples/otel/.demo/ledger --require-signature
```

`verify` takes a whole ledger, not one capsule, so this checks every capsule
in the demo ledger: each is well formed, its id is the digest of its content,
and its signature verifies. With `--require-signature` an unsigned record
fails. It prints one `VALID` line per capsule, without ids, then `2/2 VALID`;
the capsule you opened is one of the two. The last line,
`ledger: INCOMPLETE: no signed checkpoint`, is expected. This short run makes no
signed checkpoint, so `verify` checked each capsule but can't tell whether one
was deleted or reordered. In those lines, `contemporaneous`
means the record is not marked as added after the fact, and `provenance not
declared` means the record names no capture component.

## 5. Capsule to Jaeger

Now start from a capsule and find its trace. List the capsules:

```sh
examples/otel/.demo/venv/bin/capsule-evidence ledger view examples/otel/.demo/ledger
```

Take any capsule id from the list (the row whose effect column reads
`pay_claim:applied` is the payment; `ledger show` prints that same effect as
`confirmed`. The row with an empty effect column is the decision: the list
shows no action name, and `ledger show` on it prints `action decide_claim`),
and open it with `ledger show` as before. In the
`org.agentactioncapsule.otel` line, copy the `trace_id` (32 hex characters).
In Jaeger, paste it into the **Lookup by Trace ID** box in the top bar and press
Enter: it opens the same trace you started from.

That capsule's `trace_id` in the box, in the same run:

![Jaeger: the trace found from the capsule's trace_id](demo-screenshots/jaeger-from-capsule.png)

capsule-evidence digests trace and span ids by default: a capsule stores
`SHA-256(trace_id)`, which Jaeger cannot search. This demo stores the ids and
the span name in clear, a per-deployment opt-in made with
`clear_trace_context=True`. Turn it on only where everyone who will receive the
capsules may also look up those traces, or where the traces hold no end-user
data.

## 6. What the capsule proves, and what it does not

What the span alone does not give you, and the capsule does:

- The capsule commits to what went in and out by digest: the decision
  capsule's `agent_input_digest` is the digest of the decision and its payout,
  and the payment capsule's `agent_output_digest` is the digest of the payments
  tool's response, as `ledger show` prints them. Someone holding the decision or
  the response can recompute its digest and compare; this demo does not run
  that step.
- The record is signed, and its id is the digest of its content, so an edit by
  anyone without the signing key shows. The span carries no such check.
- The capsule does not depend on telemetry: it is made where the action runs,
  before any sampling or redaction, so what Jaeger keeps does not change it.
  Each names the other and copies none of its content: the span carries the
  capsule's id, and the capsule carries the span's ids.

What it does not show:

- That the decision caused the payment. The shared trace groups them; nothing
  in either capsule says one led to the other.
- An outside authority. Who may approve and pay is the agent's own statement
  here.
- That the signer did not later replace a record with a new, validly signed
  one: with local checkpoints and no witness, only the signer's own ledger
  holds the first version.
- When it happened, beyond the signer's own clock: the demo keeps its
  checkpoints local, with no witness.
- What a model saw, where an agent uses one, and that the payment really
  happened at the bank: the payments tool here is a stub.

## 7. Reset and run again

```sh
sh examples/otel/demo.sh reset
sh examples/otel/demo.sh
```

`reset` removes the Jaeger container and `examples/otel/.demo/`. Every run starts a
fresh Jaeger and a fresh ledger, so the trace you see is the run you just made.
Stopping the demo with Ctrl-C and running it again is safe for the same
reason.

To check both lookups with a script instead of by eye, run
`sh examples/otel/demo.sh check`. It reads the span from Jaeger's API and the capsules
from the ledger, resolves each span's `receipt.digest` to its own capsule, finds
the trace from the trace id in each capsule, and runs the `verify` above. CI runs
the same on every pull request that changes the demo, the package or the Collector.

## Notes for the presenter

- Jaeger is on `127.0.0.1` only. The script turns capsule-evidence's witness off,
  ignores any `OTEL_*` variables in your shell, sends spans to the Jaeger it
  starts, and keeps `127.0.0.1` out of any proxy your shell sets.
- If port 16686 or 4318 is busy, stop what holds it; the demo does not touch
  containers it did not start.
- This page is the whole story. The numbered folders under `examples/otel/` are the six
  ways to add capsules to an agent that already uses OpenTelemetry; the
  [README](README.md) compares them.
