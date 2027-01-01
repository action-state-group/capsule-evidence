# MCP capsule quickstart

> Any MCP tool call → a sealed, anchored, independently verifiable record.
> One decorator. Five minutes. Zero config.

```
wrap a tool call
       ↓
   seal it (input + output digests, timestamp, operator — committed to SHA-256 capsule_id)
       ↓
  anchor it (fire-and-forget POST to the public transparency log)
       ↓
   verify it (any party, offline or with inclusion proof)
```

The MCP protocol is unchanged. `capsule-evidence` is the **record layer** you compose
into your server — your tool's behavior, signature, and return value stay exactly
the same.

---

## 1. Install

```bash
pip install capsule-evidence              # decorator works with any callable — no MCP SDK needed
pip install "capsule-evidence[mcp]"       # also installs the mcp package (FastMCP integration)
```

## 2. Run the demo

```bash
# Fully offline — no network, no keys:
python examples/mcp-capsule/demo.py --no-anchor

# Anchored to the public transparency log (default):
python examples/mcp-capsule/demo.py
```

Expected output with `--no-anchor` (ids and digests shortened; ids differ on each run):

```
=== capsule-evidence + MCP demo ===
wrap any MCP tool → verifiable record trail, in one decorator

Tool manifest captured — ext.mcp.toolset_digest=c6598bb133c22bc7…

  PO-2026-0047: effect.status='dispatched'  capsule_id=3a7f1c…
  PO-2026-0048: effect.status='dispatched'  capsule_id=8d2b4e…
  PO-2026-0049: effect.status='dispatched'  capsule_id=c1f9a3…

Simulating a post-trust tool-description swap (NSA CSI attack shape)…
  post-swap capsule: ext.mcp.toolset_digest=ab7c6c4f3ec25a6b… (was c6598bb133c22bc7…)
  ✓ digest changed — the swap boundary is visible between adjacent capsules

Latest capsule:
  action_id       : submit_order/b90d4d08-…
  action_type     : decide  ← 'decide'=consequential action; 'fyi'=observation-only
  runtime         : mcp     ← auto-set by adapter
  effect.status   : dispatched
  capsule_id      : 10fbe5…
  anchored        : False  ← True only once a receipt confirms it
  anchor_status   : skipped  ← 'submitted' means dispatched, not yet confirmed

  The call, as the tool function received it:
    tool name        : submit_order
    arguments digest : b22b485f41d8…

  Input/output committed by digest (raw values stay LOCAL):
    agent_input_digest  : b22b485f41d8…
    agent_output_digest : 0f1541705730…

  ext.mcp — tool-manifest digest (namespaced payload extension):
    toolset_digest : ab7c6c4f3ec25a6b…
    digest_alg     : SHA-256
    manifest_ref   : {'type': 'MCPToolManifest', 'digest_alg': 'SHA-256', 'digest': 'ab7c6c4f3ec25a6b…'}

  ✓ verify(capsule).ok — tamper any byte and this fails

CLI verify (offline — from the ledger bytes, no network needed):
  $ capsule-evidence verify --store /tmp/…/mcp-capsule-ledger
  VALID  [contemporaneous; provenance not declared]
    VALID  [contemporaneous; provenance not declared]
    VALID  [contemporaneous; provenance not declared]
    VALID  [contemporaneous; provenance not declared]
  
  4/4 VALID
  by provenance mode:
    contemporaneous: 4/4 VALID
  by declared provenance:
    not declared: 4/4 VALID
  key thumbprint 600848fa12e6b6ba7f53c7b4769d02e5de25584270ee97c03d85f1cfcd9372c9: signature verifies against a key supplied with the record — this shows the bytes are unaltered since signing, not who signed them
  ledger: INCOMPLETE: no signed checkpoint; deletion and reordering were not checked; 4 record(s) are not covered

✓ Done. Copy this pattern into your MCP server.
```

For a second, independent check of the record contents, run
`agent-action-capsule verify --store` on the same ledger. It checks neither
signatures nor checkpoints.

See [`docs/extensions/mcp-toolset-digest.md`](../../docs/extensions/mcp-toolset-digest.md)
for what `ext.mcp` commits to and why — it closes the gap the NSA CSI
*"MCP: Security Design Considerations"* (May 2026) documents: a capsule proves what
the agent did, not which tool descriptions the model was shown.

## 3. Add it to your server

Two lines to set up; one decorator per consequential tool:

```python
from capsule_evidence.adapters.mcp import MCPCapsuleEmitter

emitter = MCPCapsuleEmitter(
    operator="your-org",        # stable identifier for your tenant
    developer="your-agent@v1",  # agent name + version
    # anchor is off by default; pass anchor=True and an endpoint
    # (anchor_url=... or AAC_ANCHOR_URL) to submit digests to a log
)
```

### Option A — decorate the tool definition (recommended)

Use this when **you own the tool definition** and want every invocation sealed:

```python
from mcp.server.fastmcp import FastMCP

app = FastMCP("my-agent")

@app.tool()          # MCP protocol layer — outermost, introspects the wrapped fn
@emitter.tool()      # record layer — innermost, seals every call automatically
async def send_payment(amount: float, recipient: str) -> dict:
    # your tool implementation — unchanged
    return {"tx_id": "TX-001", "status": "dispatched"}
```

`functools.wraps` preserves the signature so FastMCP's schema generator still sees
`amount` and `recipient`, not `*args, **kwargs`.

**Decorator order is required:** `@app.tool()` on top, `@emitter.tool()` directly on
the function. Reversing the order breaks FastMCP's schema introspection.

### Option B — wrap a single call site

Use this when **you don't own the tool** (imported / third-party), or you only want
to seal specific calls:

```python
result = transfer(amount=100, recipient="alice@example.com")
emitter.emit_capsule(
    "transfer",
    tool_input={"amount": 100, "recipient": "alice@example.com"},
    tool_output=result,
)
```

Same capsule either way. Option A seals every call automatically; Option B gives
you per-call control.

### Name inference

`@emitter.tool()` with no arguments infers the action name from `fn.__name__`.
You can override it: `@emitter.tool("my_action")`.

### Async tools

Both sync and `async def` functions work. The wrapper is automatically async for
async tools so the MCP SDK sees the right type:

```python
@app.tool()
@emitter.tool()
async def fetch_report(report_id: str) -> dict:
    ...
```

## 4. What gets sealed

Every capsule commits the following — all by SHA-256 digest:

| Field | What | Where |
|---|---|---|
| `agent_input_digest` | SHA-256(canonical JSON of tool arguments) | `compute_attestation` |
| `agent_output_digest` | SHA-256(canonical JSON of return value) | `compute_attestation` |
| `operator` | your org identifier | capsule payload |
| `developer` | your agent name + version | capsule payload |
| `timestamp` | UTC seal time | capsule payload |
| `runtime` | `"mcp"` — set automatically | `compute_attestation` |
| `ext.mcp.toolset_digest` | SHA-256(canonical tool manifest shown to the model) — after `capture_toolset()` | `compute_attestation` |
| `capsule_id` | SHA-256 of the entire payload | top-level |

**Raw values stay local.** Only digests leave the process. The capsule can be
shared, anchored, or audited without exposing tool inputs or outputs.

## 5. Anchoring (opt-in)

Anchoring is off by default. With `anchor=True` and an endpoint, every
`@emitter.tool()` call fires a background POST with only the `capsule_id` hex
string to the SCITT transparency log — your tool call is never blocked. There
is no default endpoint; the demo names the public log
(`https://anchor.agentactioncapsule.org/v1/digest`).

**Set the endpoint:**

```bash
export AAC_ANCHOR_URL=https://your-private-anchor.example.com
```

```python
emitter = MCPCapsuleEmitter(..., anchor_url="https://your-anchor.example.com")
```

**Disable anchoring** (offline / sandbox / CI):

```python
emitter = MCPCapsuleEmitter(..., anchor=False)
# or at the call site:
python examples/mcp-capsule/demo.py --no-anchor
```

**Resilience:** if the anchor POST fails, a warning is issued and the tool call
proceeds normally. The record layer never crashes the tool.

## 6. Verify a capsule

**Offline — from the ledger bytes, no network needed:**

```bash
capsule-evidence verify --store ./capsule-ledger
# second check: contents only, no signatures or checkpoints
agent-action-capsule verify --store ./capsule-ledger
```

Exit 0 means nothing that was checked failed. Change a capsule's contents and both fail.

**Inclusion in a transparency log.** The anchoring of section 5 sends only the
id and keeps no receipt. To hold one, register a record yourself. This sends its
`capsule_id`, in a signed statement, to the log you name (the public one here),
and writes the five files the check reads. `ledger` is the path the demo prints:

```python
import json
import cbor2
from agent_action_capsule.anchor import submit_anchor
from capsule_evidence import read_ledger
from capsule_evidence.keys import ledger_public_keys

ledger = "./capsule-ledger"
record = read_ledger(ledger)[-1]
[key] = ledger_public_keys(ledger)
logged = submit_anchor(record["capsule_id"], ts_url="https://ts.agentactioncapsule.org")
files = {
    "statement.cose": logged.transparent_statement,
    "issuer_pub.pem": logged.issuer_pubkey_pem,
    "log_pub.pem": logged.log_pubkey_pem,
    "capsule.json": json.dumps(record).encode(),
    "producer.cosekey": cbor2.dumps({1: 7, 3: -49, -1: key}),  # public COSE_Key, ML-DSA-65
}
for name, data in files.items():
    with open(name, "wb") as f:
        f.write(data)
```

```bash
agent-action-capsule verify --transparent statement.cose \
    --issuer-key issuer_pub.pem --log-key log_pub.pem \
    --capsule capsule.json --producer-key producer.cosekey
```

A new ledger signs with ML-DSA-65, whose public key a record does not carry. With
an Ed25519 key, leave out the `[key]` line, the `producer.cosekey` entry and
`--producer-key`.

When `attestation_tier` reads `anchored`, the log holds this
statement and the statement registers this capsule, independently of the
producer. Read that line, not only the exit code: without `--capsule` the
command can exit 0 with `self_attested`.

**In-process:**

```python
from capsule_evidence.verification import verify_capsule as verify

result = verify(emitter.last.capsule)
assert result.ok
```

## 7. Read-only tools

Read-only tools (lookups, queries) don't need a capsule. Mark them explicitly so
the intent is recorded:

```python
@emitter.tool(action_type="fyi")   # observation-only
def get_balance(account: str) -> float:
    ...
```

Or skip sealing reads entirely with `seal_reads=False`:

```python
emitter = MCPCapsuleEmitter(..., seal_reads=False)
# fyi tools → no capsule; unknown/decide tools → still sealed (fail-safe)
```

## 8. Tell your coding agent

Paste this prompt into Claude Code (or any coding agent) in your MCP server repo:

> Add `capsule-evidence` to this MCP server. `pip install capsule-evidence`, create one
> `MCPCapsuleEmitter(operator="<our-org>", developer="<this-agent>@<version>")` at
> module load, and decorate every **state-changing** tool with `@emitter.tool()`
> (leave read-only tools alone). Don't change tool signatures or behavior. Show me
> the diff before applying.

## 9. About the record format

Each capsule conforms to
[`draft-mih-scitt-agent-action-capsule`](https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/),
an individual submission to the IETF SCITT Working Group. The format is
independently verifiable — any party can check a capsule without trusting the
producer.

The verifier ([`agent-action-capsule`](https://github.com/action-state-group/agent-action-capsule))
is a separate package on purpose: **you don't need `capsule-evidence` to verify**.
The capsule spec repo also ships frozen conformance vectors for interoperability
testing.

---

## Reference

| | |
|---|---|
| Constructor | `MCPCapsuleEmitter(operator, developer, ledger=None, anchor=None, anchor_url=None, model=None, action_type=None, host_provenance=False, seal_reads=True, emit_manifest_artifact=True, manifest_artifact_dir=None)` |
| Decorator | `@emitter.tool(action=None, *, effect_type=None, verdict="executed", action_type=None, model=None)` |
| Direct emit | `emitter.emit_capsule(action, tool_input, tool_output, *, verdict, effect, ...)` |
| Toolset digest | `emitter.capture_toolset(tools)` — see [`docs/extensions/mcp-toolset-digest.md`](../../docs/extensions/mcp-toolset-digest.md) |
| Env var | `AAC_ANCHOR_URL` — the anchor endpoint (no default) |
| Last capsule | `emitter.last` — the most recent `EmitResult` |
| All capsules | `emitter.results` — list of all `EmitResult`s this session |

Full adapter reference: [`docs/adapters/mcp.md`](../../docs/adapters/mcp.md)
