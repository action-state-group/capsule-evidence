# Option 1: seal from the spans, with `CapsuleOTelSpanExporter`

The same claims agent decides claim C-1042 from the
[claims dataset](../../claims-dataset/) and pays it. The agent code does not
change: you add one span exporter to the agent's `TracerProvider`, and it seals
records as spans end.

## Run

```sh
sh otel/run.sh 1
```

From the repository root, with Python 3.10 or later and network access to PyPI
(a fresh virtual environment with the latest capsule-emit release, removed
afterwards). The code is [`quickstart.py`](quickstart.py).

## What the run does

1. Runs the agent with `CapsuleOTelSpanExporter` on its `TracerProvider`.
   The agent makes three spans: `claims.decide`, `policy.lookup` and
   `payments.pay`.
2. The exporter classifies each ended span by its own attributes and seals
   one record per span that classifies as an effect. `policy.lookup` is a read
   (`db.operation.name = SELECT`) and is not sealed. `payments.pay` is a write
   (`rpc.method = CreatePayment`). `claims.decide` carries no read or write
   signal, so the classifier's fail-safe default seals it as an effect too:
   two records.
3. Reads both records back and checks that each is well formed, unchanged
   since sealing and signed by the key it names, matches its span by span id
   digest, and carries the run's trace id digest.

## What the record proves

Once a reader has run the same checks on a record:

- The record is unchanged since it was signed, by the holder of the key it
  names. Which person or system holds that key is outside the record.
- It carries the exporter's report of one ended span of this trace (by
  digest): its allow-listed attributes, with ids digested by default, and
  whether the span ended in error. Anything not on the allow-list never enters
  the record. The signature shows only that the holder of the key named in
  the record signed this report; it shows neither who holds that key nor that
  the span really ran. This run checks each report against the spans it
  captured separately in memory.

## What it does not prove

- **Not that the payment happened.** The effect status comes from the span
  status alone: any status other than `ERROR` becomes `confirmed`, including
  `UNSET`, which is what these spans end with. Nothing asks the payments
  system.
- **Not what was decided.** The span `claims.decide` is labelled as a chat
  call, but the record shows only that a span with that label ended in the
  trace. The decision, its payout and the tool the model chose are not in any
  span attribute the exporter seals. Option N seals the decision.
- **Not the right kind for a decision.** `claims.decide` is sealed as an
  effect only by the fail-safe default; a decision is not an effect.
- **Not a link back from the span.** The exporter sees only ended spans, which
  cannot be changed, so it never sets `aac.capsule_id` on them. Option N shows
  how the application sets it while the span is still open.
- **Not when.** The record's timestamp is the signer's own clock; these
  examples keep every checkpoint local (`CAPSULE_WITNESS=off`), so no witness
  vouches for it.
