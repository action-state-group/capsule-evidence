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
   (`rpc.method = CreatePayment`) and is sealed. `claims.decide` is a model
   call (`gen_ai.operation.name = chat`), and what happens to it depends on
   the capsule-emit version:
   - capsule-emit `main` classifies a model call that names no tool as an
     observation and does not seal it
     ([capsule-emit#516](https://github.com/action-state-group/capsule-emit/issues/516)):
     one record.
   - The latest release, 0.18.0, has no such rule, so its fail-safe default
     seals `claims.decide` as an effect: two records.

   The run prints which rule the installed version has and expects its
   result.
3. Reads the records back and checks that each is well formed, unchanged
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

- **Not that the payment happened.** The record's `effect.status` is
  `confirmed` for any span that did not end in `ERROR`, including `UNSET`,
  which is what these spans end with. It comes from the span status alone,
  and nothing asks the payments system.
  [capsule-emit#545](https://github.com/action-state-group/capsule-emit/issues/545)
  tracks bringing these records in line with the Collector's (option 4),
  which carry no `effect` member.
- **Not what was decided.** On `main` no record describes `claims.decide`. On
  the release its record shows only that a span labelled as a chat call ended
  in the trace. The decision, its payout and the tool the model chose are not in any
  span attribute the exporter seals. Option N seals the decision.
- **Not the right kind for a decision.** On the release, `claims.decide` is
  sealed as an effect only by the fail-safe default; a decision is not an
  effect. On `main` it is not sealed at all.
- **Not a link back from the span.** The exporter sees only ended spans, which
  cannot be changed, so it never sets a reference to a record on them. Option
  N shows how the application sets one while the span is still open: the
  profile's `receipt.digest`, `action.verb` and `decision`, or `aac.capsule_id`
  only on its fallback path for a capsule-emit release without
  `stamp_capsule_reference`.
- **Not when.** The record's timestamp is the signer's own clock; these
  examples keep every checkpoint local (`CAPSULE_WITNESS=off`), so no witness
  vouches for it.
