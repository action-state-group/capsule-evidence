# OpenAI Agents SDK adapter — `OpenAIAgentsCapsuleProcessor` / `OpenAIAgentsCapsuleHooks`

Your Agents SDK traces and `RunHooks` tell *you* what your agent did. A capsule
turns each tool call into a record built for **someone who doesn't already trust
you** — your customer, their CISO, an auditor, the other side of a deal —
including the calls that raised, and with each record saying what its own
observation surface could not see.

That's the difference between a log and a record. A log is for you. A record is
for the person who has to believe you. Traces answer "what happened?" for the
team that owns the trace; they don't answer "can a stranger confirm this months
later?", because the party that ran the agent also holds and can rewrite the
trace. A capsule is content-addressed and checkable against the capsule format
([`draft-mih-scitt-agent-action-capsule`](https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/), an individual
IETF Internet-Draft, not a WG document) by anyone holding the file. Altering a
record's content changes its id; an accepted external checkpoint, below, gives
an outside party a reference to check those ids against.

## What you get, in three claims

1. **The commitment and its outcome are both in the record — and each record
   says what its surface could not see.** Two listeners, both on the SDK's own
   extension points. The `TracingProcessor` seals a `planned` record when the
   function-tool span starts and chains the outcome when it ends: a clean span
   seals `confirmed` ([the exceptions](#the-chain)); a `SpanError` seals `errored` with effect `dispatched`:
   the call went out; whether it took effect is not known. The `RunHooks` listener seals
   `planned` from `on_tool_start`, with the arguments, and chains `on_tool_end`.
   Neither is a superset of the other, and each record carries the gap: the
   processor's `planned` commits to the tool identity, not the arguments
   (`args_observable: false` — the SDK assigns the span's input after the span
   starts), and the hooks say `openai_outcome_unknown` where the SDK does not tell a
   raise from a return ([when](#why-there-are-two-and-what-each-one-cannot-see)). Pairing is by `span_id` or
   `tool_call_id`, never arrival order, so it stays correct when one model turn
   fans several tool calls out concurrently.
2. **Each record is addressed by the digest of its own canonical content, and
   signed.** The digest is self-consistency: anyone holding the file recomputes
   it, so a changed field changes the id and the link from the outcome to its
   record stops resolving. The producer signature proves the key named in the
   record signed that id — and nothing more until you pin the producer's key
   through a channel you already trust: the signature and key id sit outside
   the digest, so a ledger re-signed under a fresh key passes offline `verify`
   and still matches its checkpoint. What an outside party can check the key
   holder against is an accepted external checkpoint — see
   [Network behavior](#network-behavior).
3. **You re-check it offline.** `capsule-evidence verify --store <ledger>`
   recomputes every digest and outcome link and checks every producer signature it
   finds — no account, no service, no network. It runs the format's reference
   payload verifier plus the producer-envelope check; a record carrying no
   signature at all is not failed by default — `capsule-evidence verify` counts such
   records in a one-line summary after the tally, and, from 0.8.3, `--require-signature`
   fails them (`INVALID`, exit 1) for ledgers whose producer always signs ([#185](https://github.com/action-state-group/capsule-evidence/issues/185)), and the one check outside it
   is the ledger's checkpoint against the transparency service — see
   [Network behavior](#network-behavior).

## The 10-minute proof

The adapter ships a runnable demo — no API key, no provider call, witness off, anchor pointed at a local stub, four real `Runner.run` turns
against `agents.testing.ScriptedModel`, the SDK's own shipped deterministic test
double, so the runner, the tool executor, the tracing pipeline and the lifecycle
hooks are the real thing — every record verified offline:

```shell
git clone https://github.com/action-state-group/capsule-evidence
cd capsule-evidence
python -m venv .venv && . .venv/bin/activate
pip install "capsule-evidence[openai-agents]"   # openai-agents 0.22 or newer; Python 3.10+
python examples/openai-agents-listener/demo.py
```

With sensitive data off (`trace_include_sensitive_data=False`), use openai-agents 0.30 or
newer with the processor. Before it, the outcome of every call that ran without raising reads
"cannot tell whether the call went out".

You'll watch it seal `planned → confirmed` for two concurrent `get_price`
calls paired by `span_id`; `planned → dispatched` for a `submit_order` that raises,
seen by the processor; the same for the *same* raising tool seen by the hooks; and a run with sensitive data off,
where the payload is absent and recorded as absent (`payload_withheld: true`),
never passed off as empty. Ten records, every one `VALID` under the offline composed check (digest recompute and producer signature),
then a fail-closed `capsule-evidence evidence` render. The demo seals to a
throwaway ledger and checks it for you. In your own app the wiring is one line
per surface — `set_trace_processors([OpenAIAgentsCapsuleProcessor(operator=..., developer=...)])`
as the demo does (`add_trace_processor` keeps the SDK's default exporter
shipping traces to OpenAI's backend), or
`Runner.run(agent, ..., hooks=OpenAIAgentsCapsuleHooks(operator=..., developer=...))`
— with which to choose, and why, under [Reference](#reference) below. With
tracing disabled (`RunConfig(tracing_disabled=True)` or
`OPENAI_AGENTS_DISABLE_TRACING=1`) the processor surface is silent and the
hooks are the surface that still seals.

## Network behavior

By default the listeners run an async **checkpoint/witness** stream: after every
100 records, or at the next seal once 900 seconds have passed (there is no
background timer), they post a *checkpoint* — size, root hash, timestamp;
**never capsule content** — to a witness, and print a notice before the first
attempt. There is no default witness: `CAPSULE_WITNESS_URL` names the one(s) you
choose (a public one is `witness.agentactioncapsule.org`). With none set,
nothing is posted and the notice says so. Each
checkpoint the witness accepts gives an outside party a reference to check the
ledger against — as far as that party trusts the witness to be independent of
the key holder — and that comparison is the one check outside offline `verify`.
Records sealed after the last accepted checkpoint are not yet committed outside
your environment, and dropping records from the end of the ledger is invisible
to offline `verify` until the next checkpoint lands. There is no final
checkpoint at exit: the exit hook only waits for one already in flight, so a run
that seals fewer than 100 records, all within 900 seconds, posts none.
Multi-witness bundling, which the default does not do for you, is what raises
the bar against a dishonest witness. For a first local run with **zero egress**,
set `CAPSULE_WITNESS=off` (the demo does) — offline `verify` checks the same
things either way; what you turn off is the outside reference. The `operator`
and `developer` you pass to
a listener seal into the hash-chained record permanently — use a role/version
tag, not personal data. Inputs and outputs are sealed as digests: data
minimization, not confidentiality — a digest of a low-entropy value can be
recovered by enumeration.

## What it does *not* do (so you can trust the part it does)

- **Integrity, not completeness.** `verify` establishes that the records you have are internally
  consistent and, where a signature is present, signed by the key it names. It does **not** prove the tools actually
  ran, or that every call was recorded — a record nobody wrote leaves no trace.
  The processor seals the SDK's function-tool spans; the hooks see what the
  SDK routes through `on_tool_start`/`on_tool_end`. A *local* MCP server's
  tools are wrapped as ordinary `FunctionTool`s before the run loop sees them,
  so they reach both surfaces like a `@function_tool` does (confirmed on
  openai-agents 0.22.2). Hosted tools — web search,
  file search, code interpreter, hosted MCP — run on the provider's side and
  reach neither surface, and a raw HTTP request an agent makes on the side is
  never sealed. Closing that is a separate
  consistency check against an independent log.
- **Neither surface sees everything, and the two are not merged.** The
  processor's `planned` record has no arguments; with tracing off, the
  hooks cannot tell a raise from a return where your code can replace the error text; with
  `trace_include_sensitive_data` off the processor sees no payload at all. Run both and you
  get both properties, as two separate chains per call; see [Why there are two](#why-there-are-two-and-what-each-one-cannot-see).
- **It records; it never changes the call.** Tool guardrails and the approval
  flow are the SDK's; these listeners write nothing back — see
  [Observation only](#observation-only). Deny belongs to your gate layer.
- **Tamper-evidence, not tamper-proof.** The digest catches an altered field;
  the signature catches an altered record only once you know which key to
  expect. Neither, by itself, stops the holder from re-sealing the entire chain
  offline — an accepted witness checkpoint is the outside reference for that,
  and why the witness defaults on.
- **Kinds of `verify` — don't conflate them.** Two checks live inside
  `capsule-evidence verify` — the digest recompute and the producer signature — and
  both run offline. Checking the ledger's checkpoint against the transparency
  service is outside it, and that comparison is the outside check described
  under Network behavior.
  Never quote a green `capsule-evidence verify` as witness verification, and never
  read a valid signature as a name: it proves the key in the record signed it,
  not who holds the key — a ledger re-signed under a fresh key passes it, so does one with the signatures stripped, unless you pass `--require-signature`
  (0.8.3).
- It is **not** observability, tracing, or a dashboard, and it carries no score,
  ranking, or reputation — it's the record and the math over it. (If you found
  this via an "integrations" or "tracing processors" listing: this sits *next
  to* your traces as the evidence layer, it doesn't replace them.)

---

## Reference

`capsule-evidence[openai-agents]` ships two listeners for the
[OpenAI Agents SDK](https://openai.github.io/openai-agents-python/). Both seal a
planned → outcome chain around every tool call; both are registered through the
SDK's own documented extension points, with no fork and no monkeypatching.

## The tracing processor

`OpenAIAgentsCapsuleProcessor` is a subclass of the SDK's
[`TracingProcessor`](https://openai.github.io/openai-agents-python/tracing/)
(`agents.tracing.TracingProcessor`). It is registered with
`add_trace_processor()` — which keeps the SDK's own exporter — or with
`set_trace_processors()`, which replaces the processor list:

```python
from agents import Agent, Runner
from agents.tracing import add_trace_processor
from capsule_evidence.adapters.openai_agents_listener import OpenAIAgentsCapsuleProcessor

processor = OpenAIAgentsCapsuleProcessor(operator="acme-co", developer="my-agent@v1")
add_trace_processor(processor)

# agent = Agent(name="purchasing", model="gpt-5", tools=[...])
# result = await Runner.run(agent, "price the ACME lot")   # your model and tools here
```

The processor implements `on_trace_start`, `on_trace_end`, `on_span_start`,
`on_span_end`, `shutdown` and `force_flush`. It consumes `FunctionSpanData`
spans — the SDK's function-tool spans — and ignores agent, turn, task,
generation and response spans. Registration is global, so no per-run wiring is
needed.

## The lifecycle hooks

`OpenAIAgentsCapsuleHooks` is a subclass of `agents.lifecycle.RunHooksBase`
(the class behind `RunHooks`), passed per run:

```python
from capsule_evidence.adapters.openai_agents_listener import OpenAIAgentsCapsuleHooks

hooks = OpenAIAgentsCapsuleHooks(operator="acme-co", developer="my-agent@v1")
# result = await Runner.run(agent, "price the ACME lot", hooks=hooks)   # per run
```

Only `on_tool_start` and `on_tool_end` are overridden; every other
`RunHooksBase` method keeps its inherited no-op body, so a future SDK release
that adds hooks does not break this class.

## The chain

| Moment | Capsule |
|---|---|
| before the tool runs | `effect.status="planned"` — the commitment record |
| clean return | `effect.status="confirmed"`, `confirms`-chained to the planned capsule |
| tool errored | `verdict_class="errored"`, `effect.status="dispatched"`, chained — the call went out; whether it took effect is not known. A span error does not say, so the listener never writes `failed` |
| the approval was rejected | `verdict_class="blocked"`, effect stays `"planned"`, chained, marked `openai_approval_rejected` — the call was rejected before it ran. The SDK reports this for a call that a standing rejection covers: `state.reject(item, always_reject=True)` turns down later calls of that tool |
| a tool input guardrail turned the call down | `verdict_class="blocked"`, effect stays `"planned"`, chained, marked `openai_input_guardrail` with the guardrail's name — the call was turned down before it ran (openai-agents 0.29 or newer) |
| the span closed with no output and no error, and nothing says that the tool started | `effect.status="dispatched"`, chained, marked `openai_span_no_output` — this listener cannot tell whether the call went out |
| more calls were open at once than `max_pending` | the oldest one's outcome is `dispatched`, marked `openai_call_state_lost`, since a refusal of it may have been forgotten — this listener cannot tell whether the call went out |

The last four rows are the processor's; the hooks fire only for a call that starts.

The rejection mark reads the SDK's fixed text, "was manually rejected by user." (seen on
0.22 to 0.30). If a later SDK words it differently, such a call reads `errored`, `dispatched`.

**A call that waits for approval.** When a run pauses for approval, the SDK closes the
span without an output or an error, exactly as for a tool that returned nothing. From
openai-agents 0.30 on, the SDK also says when a tool starts, so a tool that returned nothing
still reads `confirmed`, and only a call that did not start is marked
`openai_span_no_output`. Before 0.30, every tool that returns nothing gets this mark, and so
does every call when sensitive data is off.

An approved call runs in a second span, with its own `planned` record and outcome. From
openai-agents 0.27 on, the outcomes of one call carry the same `openai_tool_call_id`, and
`capsule-evidence ledger view` names the later one under the table. A rejection given when a
paused run resumes gets no span (seen on 0.22 to 0.30), so this listener cannot see it. Record it
where your code gives it:

```python
for item in result.interruptions:
    if not allowed(item):
        state.reject(item)
        processor.emit_refused(
            item.qualified_name, item.arguments, approver="policy",
            reason="over the limit", call_id=item.call_id,
        )
```

State who refused: `approver="policy"` when a rule in your code did, `approver="human"` for a
person's no. The record then also has `human_disposed: true`. There is no default.

The record has decision `reject`, verdict `blocked` and effect `planned`: the application states that it refused the
call before it ran; the listener did not observe it. The record says so itself
(`refusal_stated_by: "application"`). If a later record with the same call id shows the call
running after all, `ledger view` says both. `ledger view` names a later record of the same call for
OpenAI Agents and ADK only; for other frameworks a refusal and a later run of the same call are not
tied together.

From openai-agents 0.27 on it is chained to the record of the paused call. That needs the same
processor object that recorded the pause; it keeps the last `max_pending` (256) open calls, and it
does not choose when it may have seen the id for more than one call. It counts the ids in a table of
fixed size, so in a process that has seen very many calls a new id can be taken for a repeated one.
In all these cases the record stands alone, with the same `openai_tool_call_id`.

The reason is sealed by digest. **`emit_refused` raises when the record cannot be sealed**; catch
that if the run must go on. Call it only for a rejection you give yourself: later calls that
`always_reject=True` turns down are recorded by the processor. `emit_refused` is on every emitter class, and on the
`core` of every listener.

Before openai-agents 0.29 the SDK does not mark a call that a tool input guardrail turned
down with a message. It reads as `confirmed`, with that message as the output.

Pairing is on an exact identity, never on arrival order: `span.span_id` for the
processor, `ToolContext.tool_call_id` for the hooks. That matters because a
single model turn can emit several tool calls and the SDK runs them
concurrently — all of their span-start events arrive before any of their
span-end events.

## Why there are two, and what each one cannot see

This is the part worth reading before choosing. The two surfaces observe
genuinely different things, and neither is a superset of the other. What
follows was measured against the released `openai-agents==0.22.0` wheel by
running a real `Runner.run` with both a probe processor and probe hooks
registered, not inferred from documentation.

**The processor cannot commit to the arguments.** The SDK assigns
`FunctionSpanData.input` *inside* the `with function_span(...)` block — that is,
after the span has already started and therefore after `on_span_start` has
already fired. At the only moment when a planned capsule can honestly be
sealed (before the tool runs), the arguments are not on the span yet. The
processor's planned capsule therefore commits to the tool identity, not to its
arguments, and carries `args_observable: false` saying exactly that.

Both the input and output assignments are also guarded by
`RunConfig.trace_include_sensitive_data`. That flag defaults to the
`OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA` environment variable (default
true), and when it is off the span carries no payload at all. The capsule then
records `payload_withheld: true`. An absent payload is recorded as absent — it
is never allowed to pass for an empty one.

**The hooks have no error callback.** `RunHooksBase` has no `on_tool_error`. When a
`@function_tool` raises, the SDK turns the exception into a text and passes that to
`on_tool_end` as the result. The hook tells it from a real result like this:

| The tool's `failure_error_function` | tracing on | tracing off |
|---|---|---|
| the SDK's default | the error is on the tool's span: `errored`, `dispatched` | the SDK's own text: `errored`, `dispatched` |
| `None` | the exception ends the run; the `planned` record stands alone | the same |
| your own, or the default with a `RunConfig.tool_error_formatter` or a tool output guardrail, which can replace its text | the error is on the tool's span: `errored`, `dispatched` | **not known: every call of the tool, also a successful one, is `dispatched`, marked `openai_outcome_unknown`** |

In the last row, with tracing off and without a `failure_error_function` of your own, a result that is still the
SDK's default text reads `errored`.

**A timeout leaves no error on the span.** With `timeout_behavior="raise_exception"` it does: the
exception ends the run, the processor writes `errored`, `dispatched`, and the hooks' `planned`
record stands alone, because the SDK does not call `on_tool_end`. With the default,
`"error_as_result"`, the SDK passes on a text here too. Its default
text ("Tool ... timed out after ... seconds.") reads `errored`, `dispatched` on both surfaces.
For any other text, the hooks go by the time: a call that took as long as the tool's timeout
is `dispatched`, marked `openai_outcome_unknown`, even if it finished; a faster one did not
time out. The processor cannot see that a tool has a timeout. Alone, it writes `confirmed` for a
timeout whose text is yours (from a `timeout_error_function` or a tool output guardrail), and, on openai-agents 0.30 or newer, for any
timeout with sensitive data off. **So where tools have a timeout, run the hooks beside the
processor**, in the same process: the hooks then tell the processor of a timeout that comes as a
text, and the outcomes of both say the same. A processor record that got this from the hooks reads
`errored`, `dispatched` for the SDK's timeout text, and otherwise `executed`, `dispatched` with
`openai_outcome_unknown` and an `outcome_note` that says why it is not `confirmed`.

With both on, each call leaves two `planned` records and two outcomes: two views of one call.
[One call, two views](#one-call-two-views) says how to count it once.

**The two default texts are matches on the SDK's words**, seen in openai-agents 0.22, 0.25, 0.29
and 0.30. For the error text the adapter asks the SDK's own `default_tool_error_function`, so new
words there are recognised. If a later SDK words the timeout text differently, a timed-out call
reads `dispatched` with the mark in the hooks, and `confirmed` in the processor alone. A tool that
itself returns exactly one of these texts reads `errored`; for the error text, only with tracing off.

| | `OpenAIAgentsCapsuleHooks` | `OpenAIAgentsCapsuleProcessor` |
|---|---|---|
| arguments on the *planned* capsule | yes, before execution | no — not yet assigned |
| arguments at all | yes, ungated | only if sensitive data is on |
| outcome payload | yes | only if sensitive data is on |
| errored vs. returned | yes; with tracing off, not where your code can replace the error text | yes — `span.error`; not every timeout |
| pairing key | `tool_call_id` | `span_id` |
| registration | `Runner.run(hooks=...)` | `set_trace_processors([...])` (or `add_trace_processor`, which keeps the default exporter) |

### One call, two views

Running both is supported and gives you both properties, at the cost of two separate chains per
tool call. The records are not merged. Each carries `openai_surface` (`hooks` or `processor`) and
`openai_span_id`, the id of the call's span, which both surfaces see. Another call has another id,
also one with the same tool and arguments at the same time.

- `capsule-evidence ledger view` marks the processor's records of a call that the hooks recorded
  too with "same call as" and the id of the hooks' `planned` record. Count such a call once. Each row
  keeps its own state. Where the two differ, a line under the table names both records and what
  each says; the view does not pick one.
- When the two write to different ledgers, join the records by `openai_span_id`.
- **Not joined:** records written before 0.30.0, which have no such id; records of a run with
  tracing off, where there is no span and only the hooks write; and calls whose span ids your
  application sets itself and repeats. To count those, **use the hooks' records**: the SDK calls the
  hooks only when a tool starts, while the processor also records a call that was refused before it.

One thing passes between the two while they run, in one process only and with tracing on: through
the call's open span, the hooks tell the processor of a call they could not confirm, so that it does
not write `confirmed` for it. Binding a second listener to the
same ledger path emits a `RuntimeWarning` so the duplication is a decision
rather than a later surprise.

## Observation only

The SDK has in-path denial surfaces — tool guardrails, and the tool-approval
flow reachable from `ToolContext`. **This adapter touches none of them.** It
reads events and writes nothing back to the SDK; the span and context objects
are unchanged after both callbacks. Every capsule that a callback writes is stamped
`observation_mode="event_stream"` so no reader attributes an enforcement
decision to it. A record of `emit_refused` has no such stamp: it is your application's statement. Deny belongs to a gate layer, not to the evidence layer.

## A listener failure cannot fail your run

`TracingProcessor`'s own contract asks processors to handle errors internally,
and the hooks are awaited on the tool path where an exception would abort the
turn. Every sealing path of the callbacks is individually guarded: a failure warns
(`RuntimeWarning`) and is skipped, and can never turn a working tool call into
a failed one. The tool's own exception, where one escapes, propagates
unchanged — the listener contributes no exception of its own.

Float arguments are canonicalized to RFC 8785 decimal strings by the shared
adapter funnel, so a `{"qty": 2.5}` argument seals and chains rather than
failing closed. A payload with no canonical form at all (`NaN`, `Infinity`)
fails closed at the digest layer: it warns, seals nothing for that record, and
leaves the run unaffected.

## When an outcome cannot be confirmed

A `confirmed` effect requires a `response_digest`, which is derived from the
observed output or, failing that, from the capsule this one chains to. If a
tool returns no payload *and* the record has no parent — for instance after the
pending-call table has evicted a very old entry — there is nothing to derive one
from. The outcome is then sealed with `effect.status="dispatched"` (it went out,
the outcome is unconfirmed) and carries `outcome_unconfirmable: true`, rather
than claiming a `confirmed` that nothing supports or dropping the record
entirely.

## What is and is not claimed

Inputs and outputs are **digested, never stored**: the ledger carries
`agent_input_digest` and `agent_output_digest` and no raw values.

Each capsule is **sealed** and verifies offline — content digests and chain
links over what the listener recorded. `verify()` checks structure and
consistency: it proves the record's integrity, not that the tools executed, and
not that a third party has countersigned anything. Capsules are self-attested
(`assurance.attestation_mode = "self_attested"`) unless a stronger mode is
configured. When anchoring is enabled without `anchor_wait`, a row reports that
a statement was **submitted** to the transparency service — a confirmed
registration is a separate outcome, and `anchor_wait` is what makes
`EmitResult.anchored` reflect one. None of this replaces review.

## Configuration

Both listeners accept the shared adapter configuration — `operator`,
`developer`, `ledger`, `anchor`, `anchor_url`, `anchor_wait`, `model`,
`max_results` — plus `max_pending` (the bound on remembered planned-capsule ids,
default 256). The core is exposed as `listener.core`, with `listener.last` and
`listener.results` passthroughs.

## Testing without the SDK

Sealing logic lives in `OpenAIAgentsListenerCore`, whose `open_call` /
`close_call` take plain values keyed by an opaque call key. The full behavior is
exercised without the SDK installed; the tests that drive a real `Runner.run`
are `importorskip`'d.

## Version

Everything above was read from, or measured against, the released
`openai-agents` wheel rather than documentation: the `[openai-agents]` extra
declares `openai-agents>=0.22`, and **0.22.0** is the version the span-ordering
behavior, the `trace_include_sensitive_data` gating, the absent `on_tool_error`,
and the `SpanError` failure path were each verified against. The 10-minute proof above was re-run on **0.22.2**
with the released `capsule-evidence` 0.8.1 wheel.

> **Dependency note.** `openai-agents` and the `[mcp]` extra both allow mcp 2.x,
> so the two extras install together.
