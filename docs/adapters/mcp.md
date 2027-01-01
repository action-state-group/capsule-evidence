# MCP adapter — `MCPCapsuleEmitter`

> **`@emitter.tool(constraints=[...])` stops a call from 0.29.0 on.** Up to 0.28.0 the
> checks ran after the tool, so a limit set there did not stop a payment: see the
> [security notice](https://github.com/action-state-group/capsule-evidence/security/advisories/GHSA-7crv-35cq-q5gm).
> How it works now: [Checks before the call](#checks-before-the-call).

Your MCP server's logs tell *you* what your tools did. A capsule turns each
tool call into a record built for **someone who doesn't already trust you** —
your customer, their CISO, an auditor, the other side of a deal — sealed at the
tool's definition so no call site can forget it, and carrying a digest of the
tool manifest as the model saw it.

That's the difference between a log and a record. A log is for you. A record is
for the person who has to believe you. Logs answer "what happened?" for the
team that owns the log; they don't answer "can a stranger confirm this months
later?", because the party that ran the agent also holds and can rewrite the
log. A capsule is content-addressed and checkable against the capsule format
([`draft-mih-scitt-agent-action-capsule`](https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/), an individual
IETF Internet-Draft, not a WG document) by anyone holding the file. Altering a
record's content changes its id; an accepted external checkpoint, below, gives
an outside party a reference to check those ids against.

## What you get, in three claims

1. **One record per tool call, sealed at the tool.** `@emitter.tool("write_order")`
   on the definition — `def` or `async def`, the decorator directly on the
   function — seals a record for every call that *returns*, from anywhere,
   with the arguments and the return value digested automatically: verdict `executed`,
   effect `dispatched` — the tool ran; nothing in that record claims the
   outcome landed. Confirming an effect is a second, explicit
   `seal(..., confirms=..., effect={"status": "confirmed", "irreversibility_class": "two_way"})` from wherever you
   observe it, and a refusal is an explicit `emit_capsule(..., verdict="blocked")` —
   the adapter never infers either. `emitter.capture_toolset(tools)` seals a
   digest of the manifest your server passes it into every later record
   (`ext.mcp.toolset_digest`), so a change to a tool's description shows up as
   a boundary between adjacent records — provided the server re-captures, and
   provided the relying party holds the manifest the client actually received
   to compare against. Against a server that rewrites descriptions and never
   re-captures, the digest says nothing; it is a boundary marker, not a
   detector.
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

The adapter ships a runnable demo — no LLM, no MCP client, no network with
`--no-anchor`, plain Python calls through the decorator the way MCP dispatch
would make them — every record verified offline:

```shell
git clone https://github.com/action-state-group/capsule-evidence
cd capsule-evidence
python3 -m venv .venv && . .venv/bin/activate
pip install capsule-evidence
python examples/mcp-capsule/demo.py --no-anchor
```

Neither the demo nor the adapter needs the MCP SDK, so this runs on Python 3.9
or later. `capsule-evidence[mcp]` only installs the SDK alongside, for a server
that does not have it yet; the SDK needs Python 3.10 or later.

You'll watch it decorate a tool and seal a record per call, capture the tool
manifest so each record carries `ext.mcp.toolset_digest`, then swap a tool's
description after the fact and watch the digest change land as a boundary
between adjacent records (the tool-description-swap attack described in published MCP security
guidance). Every record is `VALID` under the offline composed check (digest recompute and producer signature), and the demo prints the `capsule-evidence verify --store` line to run yourself. In your own
server the wiring is one constructor and one decorator per consequential tool,
under [Reference](#reference) below.

## Network behavior

By default the emitter runs an async **checkpoint/witness** stream: after every
100 records, or at the next seal once 900 seconds have passed (there is no
background timer), it posts a *checkpoint* — size, root hash, timestamp; **never
capsule content** — to a witness, and prints a notice before the first attempt.
There is no default witness: `CAPSULE_WITNESS_URL` names the one(s) you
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
and `developer` you pass to the emitter seal into the hash-chained record
permanently — use a
role/version tag, not personal data. Inputs and outputs are sealed as digests:
data minimization, not confidentiality — a digest of a low-entropy value can be
recovered by enumeration. With `constraints=[...]`, each check's name and the reason a
failed check gives are sealed in plain text. The bundled checks seal a fixed text
without the amount or the vendor. Your own check seals the reason it returns: if that
names an input value, give the check a `recorded_reason`, the fixed text to seal
instead.

## What it does *not* do (so you can trust the part it does)

- **Integrity, not completeness.** `verify` establishes that the records you have are internally
  consistent and, where a signature is present, signed by the key it names. It does **not** prove the tools actually
  ran, or that every call was recorded — a record nobody wrote leaves no trace.
  The decorator seals the tools you decorate; a tool you leave undecorated, or
  a raw HTTP request the server makes on the side, is never sealed. Closing
  that is a separate consistency check against an independent log.
- **Dispatched is not confirmed.** The decorator's record says the tool ran.
  Whether the world-effect landed is a second record you seal from where you
  can see it — see [Notes](#notes).
- **No model in the record unless you pass it.** MCP wraps the tool, not the
  LLM, so the adapter cannot see which model decided; `model=` is explicit.
- **A tool that raises is recorded as `errored`, with effect `dispatched`.** The call went
  out; whether it took effect is not known. The output is the exception's type only, since its
  message can hold input values, and the caller gets the same exception. A cancelled async
  call is recorded the same way. The adapter sees an exception and no report of the
  tool's own, so it never writes `failed`. A call whose arguments do not fit the tool
  never reaches it and leaves no record. When the record cannot be sealed, you get a warning
  and the tool's own exception. With `constraints` the checks that passed are in the record; a
  call that `seal_reads=False` leaves out stays out.
- **The input is recorded as it was before the tool ran.** With or without `constraints`,
  the adapter copies dicts, lists, tuples and
  Pydantic models before the call, so a tool that changes one in place does not change the
  record. An argument that cannot be copied, or any other object such as a set, is recorded
  as the tool left it.
- **Without `constraints` it records and does not change the call.** The decorator
  returns what the tool returned and re-raises what it raised. One exception: when an
  argument or the result holds a NaN, an infinity, or an integer beyond ±(2^53 − 1), it
  raises `FloatInDigestError` or `UnsafeIntegerError` after the tool has run, so do not
  take these for a call that did not happen. With `constraints` a
  failed check stops the call ([Checks before the call](#checks-before-the-call)).
- **Tamper-evidence, not tamper-proof.** The digest catches an altered field;
  the signature catches an altered record only once you know which key to
  expect. Neither, by itself, stops the holder from re-sealing the entire
  chain offline — an accepted witness checkpoint is the outside reference for
  that, and why the witness defaults on.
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
  this via an "integrations" listing: this sits *next to* your traces as the
  evidence layer, it doesn't replace them.)

---

## Reference

`MCPCapsuleEmitter` is the **primary** adapter. It works with MCP tool endpoints —
and with any plain Python callable, no MCP SDK required.

```python
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter

emitter = MCPCapsuleEmitter(operator="acme-co", developer="po-agent@v1")
```

Both placements below capture the call **input** (args/kwargs) and **output**
(return value) automatically — they only differ in *where the wiring lives*.

## Where to put the call

### Option A — decorate the tool definition (recommended)

Put `@emitter.tool(...)` on the function where it's **defined**. Every call to that
tool — from anywhere — emits a capsule. This is the cleanest: the sealing lives
with the tool, so no call site can forget it.

```python
@emitter.tool("write_order")
def write_order(vendor: str, total: float) -> dict:
    ...
```

Use this when **you own the tool definition** and want *every* invocation sealed.

### Option B — wrap a single call site (ad-hoc)

Call `emitter.emit_capsule(...)` right after a call. The tool definition is
untouched; only *this* call site seals. Use this when you **don't own the tool**
(it's imported/third-party), or you only want to seal **some** calls (e.g. only the
ones that move money, not read-only lookups).

```python
def write_order(vendor: str, total: float) -> dict:   # a tool you do not own
    return {"ok": True}

result = write_order(vendor="Frobozz", total=1240.19)
cap = emitter.emit_capsule(
    "write_order",
    tool_input={"vendor": "Frobozz", "total": 1240.19},
    tool_output=result,
)
```

**The difference in one line:** Option A seals *the tool* (every call, automatic
I/O capture); Option B seals *one call* (you choose which, you pass the I/O). Same
capsule either way.

### Checks before the call

```python
from capsule_evidence.constraints.apache import AmountUnderCap

@emitter.tool(constraints=[AmountUnderCap(5000)], on_block=lambda action, gate: None)
def pay(amount: int) -> dict:
    return {"paid": amount}
```

The checks run first, on the call's named arguments. When every one passes, the tool
runs and the call is sealed as `executed`, with each check in `gate_checks`. If that
record cannot be sealed, the error is raised although the tool has run. When the tool
raises or is cancelled, the call is sealed as `errored`, also with its checks; you get the
tool's own exception, and a record that cannot be sealed is only a warning.

When one fails or raises, the tool is not called:

1. The refusal is sealed: verdict `blocked`, `decision` `reject`, effect `planned`, and
   every check with its result in `gate_checks`. If it cannot be sealed, that is a
   warning, and the call stays stopped.
2. `on_block(action, gate_result)` is called, when you gave one. It is a notice: it
   cannot let the call through.
3. `GateBlockedError` is raised.

What to know when you write or choose a check:

- **A check sees the arguments by name**, with defaults filled in and the members of a
  `**` parameter by name. It does not look inside an argument. `AmountUnderCap` reads
  the argument named `amount`, and refuses a call that has none.
- **There is no result yet**, so a check gets `None` as the output. To check a result,
  call `capsule_evidence.gate.gate_and_emit(..., ran=True)` after the tool. It records
  that the action ran and which checks failed; it stops nothing.
- **The checks also run for a tool with `action_type="fyi"` under `seal_reads=False`.**
  A refusal is recorded; a call that passes is not, as for any other read.

To check at a place of your own, use `gate_and_emit(..., ran=False)` before you act. A
failed check is sealed the same way, and `GateBlockedError` is raised if you give no
`on_block`. With `on_block` the function returns, or raises the error that kept the
record from being sealed; your code has to stop in both cases.

## Add it yourself

For most agents it's genuinely two lines — the import + constructor once, and one
decorator per consequential tool:

```python
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter          # 1
emitter = MCPCapsuleEmitter(operator="acme-co", developer="po-agent@v1")  # 2

@emitter.tool("write_order")                                         # 3 (per tool)
def write_order(vendor: str, total: float) -> dict:
    ...
```

Decorate only the tools that **do something consequential** (writes, payments,
external effects) — not every read.

## Or tell your coding agent

Paste this into Claude Code (or any coding agent) in your repo:

> Add `capsule-evidence` to this MCP server. `pip install capsule-evidence`, create one
> `MCPCapsuleEmitter(operator="<our-org>", developer="<this-agent>@<version>")` at
> module load, and decorate every **state-changing** tool with `@emitter.tool("<action_name>")`
> (leave read-only tools alone). Don't change tool signatures or behavior. Show me
> the diff before applying.

## Notes

- `tool_input`/`tool_output` are digest-committed automatically (see
  [anatomy](../anatomy.md)).
- **What the record says about the call: the tool name and the digest of the arguments as the tool
  function received them.**
  - The tool name is the part of `action_id` before the **last** `/`. The part after it is a UUID, which
    has no slash, so a name with slashes (`files/read`) comes out whole. It is the name you gave
    `@emitter.tool`, or else the function's; keep it the same as the name the server registers.
    `effect.type` is the same name unless you passed `effect_type`.
  - The digest is `model_attestation.compute_attestation.agent_input_digest`, the SHA-256 of the
    arguments' canonical JSON, in hex. A float is digested as its decimal string (`1240.19` as
    `"1240.19"`), as `capsulectl hook` does.
  - The digest equals one over the arguments the caller sent only if the server filled in, converted and
    dropped nothing. An MCP server fills in defaults, converts (`"12"` to `12` for an `int`) and drops
    arguments the tool does not declare before the function runs.
  - **A caller has no sure way to match its own call to the record.** Different digests do not prove two
    different calls, for the reason above. Equal ones do not prove the same call: two calls of the same
    tool with the same arguments share the digest. An agent host can also record the tool under a name
    of its own, such as `orders__submit` in
    [this goose run](../../examples/goose-hooks-capsule/TRANSCRIPT.md).
  - A record written by `capsulectl hook` has the name and the digest as `tool` and `input_digest` in its
    payload, the digest with the prefix `jcs-sha256:`. That record's own `agent_input_digest` covers the
    whole payload, so do not compare with it.
- **The JSON-RPC request id is not recorded.** It belongs to the transport, and no draft defines it
  as a record member. It counts only within one session. The Python SDK's `call_tool()` does not
  return it, and a record made by `capsulectl hook` has the agent host's own call id instead, so it
  matched nothing there. Up to 0.32.0 a tool with a `Context` parameter recorded it as `mcp_request_id`.
- **No `subject_digest` is written.** It is the SHA-256 of the canonical JSON of `{action_type, tool,
  arguments, requested_at}`, and a `tools/call` does not carry the caller's `requested_at`. If the
  caller gave you the whole action, compute the digest over it and seal the call yourself (Option B)
  with `emit_capsule("write_order", ..., effect={"type": "write_order", "status": "dispatched"},
  extra_compute={"subject_digest": digest})`. Never fill in your own time: the digest would not match
  the caller's.
- **Naming the grant behind a call.** With Option B, `emit_capsule(..., decision="accept",
  approver="policy", disposition_authority="grant-1")` writes a reference to the grant a policy acted
  under, such as a token's id, into `disposition.authority` as given. Every reader of the record sees
  it, so never pass the token itself or a person's name. State `decision` and `approver` with it: left
  out, the record says `accept`, `policy` and `executed` beside the grant. The draft defines this
  member for a decision no human made. When a person approved the call, state `approver="human"` and
  give no grant reference.
- `model=` is **not** auto-captured here — MCP wraps the *tool*, not the LLM, so the
  adapter can't see which model decided. Pass it explicitly via `emit_capsule(...,
  model={...})` (Option B) if you want it sealed.
- The decorator auto-adds `effect={"type": action, "status": "dispatched"}` and the class
  you gave the tool in `irreversibility_classes` ([all adapters](README.md)). **There is no
  auto-confirmed capsule** — recording that an effect *actually happened* requires a second
  explicit `seal(..., confirms=..., effect={..., "status": "confirmed",
  "irreversibility_class": ...})`. The
  *dispatched → confirmed* chain is the boundary/gate layer, not the adapter layer.
- For a refusal or a custom verdict, use Option B and pass `verdict=`/`effect=` explicitly.
- `emitter.capture_toolset(tools)` seals a digest of the tool manifest **as presented to the
  model** into every subsequent capsule (`ext.mcp.toolset_digest`) — so a server that swaps a
  tool's description after gaining trust shows up as a visible digest change in the chain,
  not silence. See [`ext.mcp` — tool-manifest digest](../extensions/mcp-toolset-digest.md).

**Since 0.5.0:** the top-level producer verb is `seal()` (the former `emit()` was
renamed). `MCPCapsuleEmitter`, `@emitter.tool(...)`, and `emit_capsule(...)` are
unchanged — only the standalone confirm-chain call is now `seal()`.
