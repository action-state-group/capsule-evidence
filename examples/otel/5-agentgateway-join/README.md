# Option 5: join gateway records to model calls by trace id

The same claims agent decides claim C-1042 from the
[claims dataset](../../claims-dataset/) and pays it, but the payment tool call
goes through an MCP gateway, [agentgateway](https://agentgateway.dev), whose
`mcpGuardrails` processor is capsule-emit's ExtMcp service. The service seals
a `planned` record when the gateway shows it the call and an outcome record,
chained to it, when the response comes back. The agent propagates W3C trace
context, so both records carry the trace. Afterwards, the join reads the
records and the trace export your OpenTelemetry pipeline already writes, and
looks in the same trace for a model call that started earlier.

**Not in a capsule-emit release yet.** The join module
(`capsule_emit.adapters.agentgateway_join`) and the trace context in the
gateway records are on capsule-emit `main` only. This quickstart installs
capsule-emit from its source at one commit of `main`.

## Run

```sh
sh otel/run.sh 5
```

From the repository root, with Python 3.10 or later, git, and network access
to GitHub and PyPI. `run.sh` fetches capsule-emit's source at the current
commit of `main` (or the commit in `CAPSULE_EMIT_MAIN_SHA`), installs
capsule-emit with its `agentgateway` extra from it in a fresh virtual
environment, and removes both afterwards. The code is
[`quickstart.py`](quickstart.py).

No gateway binary runs here. For every `tools/call`, agentgateway makes two
gRPC calls to the ExtMcp service: `CheckRequest` before the tool runs and
`CheckResponse` after it answers. The quickstart makes the same two calls,
with the same messages, on the service's own class (`CapsuleEmitServicer`),
around the payments tool. To run the service for a real gateway, see
capsule-emit's [agentgateway guide](https://github.com/action-state-group/capsule-emit/blob/main/docs/adapters/agentgateway.md).

## What the run does

1. Runs the agent. Inside the open `payments.pay` span, the payment goes
   through the gateway as `tools/call pay_claim`, with the agent's
   `traceparent` in the request headers: `CheckRequest` seals the `planned`
   record, the payments tool runs, and `CheckResponse` seals the outcome
   record, chained to the plan. A gateway passes on only the headers its
   `requestHeaders.allowed` list names, here `traceparent`.
2. Checks both records: each is well formed, unchanged since sealing and
   signed by the key it names, names the tool, seals the call's arguments by
   digest, and carries the run's trace id digest and the `payments.pay` span
   id digest; the outcome seals the tool's result by digest and is chained to
   the plan.
3. Writes the agent's spans as OTLP/JSON Lines (the form a Collector `file`
   exporter writes) and runs the join over the ledger and that file, as you
   would over your own:

   ```sh
   python -m capsule_emit.adapters.agentgateway_join \
       --ledger ./capsule-ledger --traces traces.jsonl --json
   ```

   It requires exactly one row, for this call with its outcome folded in, in
   state `matched` with one earlier model call (`claims.decide`, a `chat`
   span), compared with the start of the span the record names (`basis:
   span`) and with the trace context taken from the request headers. To run
   the join yourself, install capsule-emit from the same source commit in a
   virtual environment of your own (`run.sh` removes its own):
   `pip install "capsule-emit[agentgateway] @ git+https://github.com/action-state-group/capsule-emit@<commit>#subdirectory=python"`,
   with the commit `run.sh` printed.

## What the records prove

Once a reader has run the same checks:

- Each record is unchanged since it was signed, by the holder of the key it
  names. The signature proves the key named in the record signed that id,
  and nothing more until you pin the producer's key through a channel you
  already trust.
- The `planned` record says the call was planned, and the outcome record is
  chained to it, which the service does only when the pairing is unambiguous
  (`ext.agentgateway.pairing: paired`). That the plan was sealed before the
  tool ran is how the service works (and how this run calls it), not
  something the records show.
- Both carry the trace the agent propagated, as digests of its trace and span
  ids.
- **A `matched` join row shows only that the provided export holds exactly
  one model call earlier in the same trace.** A model call here is a
  generation call: a span whose `gen_ai.operation.name` is `chat`,
  `text_completion` or `generate_content`.

## What they do not prove

- **Not that the model call caused the payment.** The trace context is a
  reference for review, never proof that a model call caused an effect. One
  trace can hold several model and tool calls, so a match groups calls in a
  trace; it does not pair one model call with one tool call.
- **Not that the trace context is genuine.** The `traceparent` is whatever
  the caller sent; nothing checks it, so any caller can put a call in any
  trace, and the join groups by that claim.
- **Not what was decided.** The join counts model calls; the decision, its
  payout and the reason are in no record here. Option N seals the decision.
- **Not that the payment happened.** The outcome is the outcome at the
  gateway boundary, not the state of the world. Integrity is not
  completeness: the records do not prove the tool ran, or that every call was
  recorded.
- **Not that no decision preceded a call.** For a call the join shows as
  `unmatched`, an export can miss spans, so this does not say that no decision
  preceded the call.
- **Not that the gateway sealed them.** Here no gateway ran. In a deployment,
  provenance assumes the caller is the gateway; nothing on the wire proves it.
- **Not when.** The records' timestamps are the signer's own clock; these
  examples keep every checkpoint local (`CAPSULE_WITNESS=off`), so no witness
  vouches for them.
