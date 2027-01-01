# Start here

**capsule-evidence records your agent's actions as verifiable capsules; `seal()` is the one call you make.**

**Arrived from a witness?** If you followed a link from a checkpoint or a receipt and want to
understand what you're looking at before you write any code, start with
[you've reached a witness](https://agentactioncapsule.org/docs/witness-landing.html) instead —
it explains what a checkpoint proves (and doesn't) in about five minutes. Come back here when
you're ready to seal your own first capsule. Quick links: [quickstart](https://agentactioncapsule.org/docs/quickstart.html) ·
[verify a capsule](https://agentactioncapsule.org/docs/verify-a-capsule.html) ·
[translation (dev/auditor/spec)](https://agentactioncapsule.org/docs/translation.html).

## 1. What it is

`capsule-evidence` turns each consequential thing your AI agent does into a **capsule** — a hashed, signed, content-addressed record that anyone can verify offline, without trusting you.

## 2. The one call

**You already log what your agent does. Move that log to the effect boundary — the moment an action takes effect — and call `seal()` instead of `log()`.** Same habit you already have, one extra benefit: every call appends one entry to a local, append-only ledger and, once you name a witness, its checkpoint is witnessed — together a **witnessed, verifiable ledger** of what your agent did, checkable by anyone. If you know git: `seal()` is `git commit` for your agent's actions.

```python
from capsule_evidence import seal

capsule = seal(
    {"vendor": "Frobozz Supply", "total": "1240.19"},   # payload: any JSON-serializable value
    action="write_order",
    operator="acme-co",                  # the accountable tenant
    developer="po-agent@v1",             # the agent identity + version
    verdict="executed",                  # executed | denied | blocked
    effect={"type": "write_order", "status": "dispatched"},
)

print(capsule.capsule_id)   # sealed locally; witnessing is best effort
print("signed" if capsule.signature else "not signed")
```

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install capsule-evidence
```

To see record, ask, verify and show on one order between two agents, ending on a local page, run [examples/five_minute](../examples/five_minute/).

For a report over your own agent's log, [actionstate's start page](https://github.com/action-state-group/actionstate/blob/main/examples/terms-pack-report/START.md) goes from a Claude Code session's tool-call log to a page that opens in a browser.

To share one checkable record from your own app, follow [examples/share-one-action](../examples/share-one-action/).

## 3. Or zero code changes

Don't want to write `seal()` at each call site? Add **one adapter listener per framework** and every tool call is sealed automatically:

| Your stack | One-liner |
|---|---|
| **LangChain / LangGraph** | `agent.invoke(..., config={"callbacks": [LangChainCapsuleListener(operator="acme-co", developer="my-agent@v1")]})` — see [adapters/langchain.md](adapters/langchain.md) |
| **CrewAI** | wrap your tool object with `CrewAICapsuleEmitter(...)` — see [adapters/crewai.md](adapters/crewai.md) |
| **MCP / any callable** | decorate the tool with `MCPCapsuleEmitter(...).tool("write_order")` — see [adapters/mcp.md](adapters/mcp.md) |
| **Others** | Hermes, Google ADK, Dapr, Goose, agentgateway — see [adapters/](adapters/) |

All adapters are thin shells over one shared base and seal the same capsule you'd get from calling `seal()` yourself.

## 4. When to call it

At **each consequential action** — the moments where "did your agent really do that, and was it authorized?" has a real answer at stake. → [what counts as consequential](whats-consequential.md).

## 5. What's underneath: the Checkpointed Local Log (CLL)

You never touch this to *use* `seal()` — but it's what makes the ledger verifiable, and it's worth 30 seconds. Under every `seal()` is a **Checkpointed Local Log (CLL)**: an append-only Merkle log on your own disk. `seal()` appends a leaf; on a cadence the library folds the whole history into one ~200-byte **checkpoint** and, once you name a witness, sends it to a **witness** — an independent service that stamps it with the time it saw it. What that stamp shows, and what it doesn't, is spelled out [below](#what-a-witness-stamp-shows). Your payloads never leave; the checkpoint does, and for an ML-DSA key sent to a `/checkpoints` witness, the public key that checks it.

**What one `seal()` actually does — and doesn't:**
- **Now, at the call:** canonicalizes and digests your payload (the raw value stays on your machine), **self-signs** the capsule with your producer key — a *self-attested* signature, you vouching for your own record — and **appends it as a leaf** to your local CLL. `cap.seq` is that leaf's position; it's in the log immediately, before any checkpoint.
- **Later, on cadence** (every ~100 records or ~15 min, or right away if you `push()`): the whole log is committed into one ~200-byte **checkpoint**, sent to the witness you named, which **stamps** it — and your leaf inherits that stamp through its inclusion proof.

`seal()` doesn't fetch a witnessed receipt for the payload the moment you call it — it signs it and drops it in the MMR; the *independent* confirmation arrives with the next checkpoint, if you named a witness. (The per-record `signature` is self-attested and immediate; the *witness* stamp is what comes later, via CLL.)

If you know git, you already know the shape:

| git | capsule-evidence |
|---|---|
| `git commit` | `seal(payload)` — record one action |
| your commit history | your **CLL** — the append-only log under every `seal()` |
| a signed tag | a **checkpoint** — one signed value over the whole history so far |
| `git push` | **witnessing** — an independent party vouches your history existed |

The git picture goes only so far: pushing does not stop a force-push, and witnessing does not stop a deletion by itself. An unwitnessed log is yours alone; a witnessed one lets a stranger check that your history existed by a given time.

### What a witness stamp shows

The witness's receipt says which kind it is: `observed-only` (the witness only saw the checkpoint) or `mmr-verified` (the witness also checked that it extends the one before).

- **Shows:** this checkpoint, and the records it commits to in their order, existed by the time on the witness's receipt. With an `mmr-verified` receipt the witness also checked that the checkpoint extends one it saw before, so the records that earlier checkpoint committed were not deleted or reordered between the two checkpoints.
- **Does not show:** with an `observed-only` receipt, that no record was deleted or reordered before the checkpoint, or that a later checkpoint still contains the records. Even with `mmr-verified`, records added and removed between two checkpoints are not covered, and the witness is trusted to be honest. Neither receipt shows that a record's content is true, or that every reader was shown the same history.
- **What catches a deleted or reordered record:** comparing the ledger with a signed checkpoint the reader trusts independently of the producer, such as one the reader kept earlier, or one held by a witness that checks each new checkpoint against the one before; that shows a deletion or a move only among the records that checkpoint covers, not records after it. Checking records one at a time does not. See [which check catches a deleted or reordered record](why-anchoring.md#which-check-catches-a-deleted-or-reordered-record) and the trust-tier part of [checkpoint.md](checkpoint.md).

## 6. Grow into depth, only when needed

You never rewrite anything to add these — they're the same `seal()` surface, reached for when you need them:

- **Chain records into trails** — link a confirmation to its parent (*approved → executed → confirmed*):
  ```python
  confirmation = seal(payload, confirms=parent_capsule_id)
  ```
- **Compose from slots** — bind several members into one capsule that references them by slot and asserts nothing new:
  ```python
  from capsule_evidence import seal, who, can, did, audit
  capsule = seal(who(agent_id), can(mandate), did(action), audit(check))
  ```
  Composition *is* nesting the slot verbs `who`/`can`/`did`/`audit` inside `seal()` — there is no separate `compose()` call. Each member can be a fresh payload **or a receipt you already sealed along the way** — an existing receipt is *referenced* (its digest is cited in its slot), never re-sealed:
  ```python
  mandate = seal(payload_a)                     # sealed earlier in the run
  action  = seal(payload_b)                     # sealed earlier in the run
  account = seal(can(mandate), did(action))     # composes them BY REFERENCE (digests, in slots)
  ```
- **Bring in something already signed** — an artifact someone else (or another system) already signed goes in **as-transmitted, never re-signed** — its bytes committed exactly, its own digest still identifying it:
  ```python
  from capsule_evidence import received
  effect = received(mandate_bytes, type="machine-mandate")
  ```
  `received(...)` is also legal nested inside `seal()` — `seal(received(bytes, type=...))` and the standalone call produce the identical capsule.
- **Force a checkpoint** — push a signed checkpoint of your log to the witness now, instead of waiting for the cadence:
  ```python
  from capsule_evidence import push
  push()
  ```
- **Witness / anchor knobs** — witnessing is enabled by default, and once you name a witness, checkpoints are built and registered with the witness(es) you name (`CAPSULE_WITNESS_URL` or `witness_url=`; a public one is `witness.agentactioncapsule.org`, `POST /checkpoints`); there is no default witness; turn it off with one flag (`seal(payload, witness=False)`, or `CAPSULE_WITNESS=off` everywhere). The legacy per-capsule anchor channel is off by default (`anchor=True` to opt back in).

## 7. Read & verify

With no ledger chosen, `seal()` writes the ledger directory `./capsule-ledger/`, with its signing key beside it as `capsule-ledger.signing_key.pem`. Pass `ledger="some-dir"` or set `CAPSULE_LEDGER` to choose another one. View it:

```bash
capsule-evidence ledger view ./capsule-ledger
```

Check the whole ledger:

```bash
capsule-evidence verify --store ./capsule-ledger
```

In it, each record is `VALID` only if its `capsule_id` recomputes from the carried content AND, when a `signature`/`key_id` envelope is present, that envelope verifies. A record with no envelope at all (e.g. a `capsule_evidence.surface.log()` entry, which is never signed) is not verified evidence: by default it passes with `checks_ok`, marked `unsigned_capsule, not verified evidence`, is left out of the `VALID` tally and is counted on its own line; `N record(s) carry no producer signature (producer_signature_unclaimed)` is also printed. For a ledger whose producer always signs, pass `--require-signature` to make that same condition fail closed (`INVALID`, exit 1) instead of warning.

After the records, `capsule-evidence verify --store` prints one `ledger:` line comparing the ledger with the signed checkpoints it holds. It exits 1 when a record was changed, removed or reordered under a checkpoint, when records a checkpoint covers are missing, or when a checkpoint's signature does not verify. A checkpoint whose signature cannot be checked here is not a failure: it is reported as not checked. A ledger with no signed checkpoint reads `INCOMPLETE: no signed checkpoint; deletion and reordering were not checked` and exits 0. Records after the newest checkpoint are counted as not covered. A passing line does not show that nothing is missing: whoever can delete records can delete a checkpoint too.

Anyone can also check the records' contents independently, from the bytes alone (no keys, network or clock), with the separate spec package. This second check verifies neither signatures nor checkpoints (`draft-mih-scitt-agent-action-capsule` §6, Class 1 verification, leaves signatures to the substrate layer):

```bash
pip install agent-action-capsule
agent-action-capsule verify --store ./capsule-ledger
```

The verifier is independent of `capsule-evidence` on purpose: *any* tool can produce a capsule; *any* party can verify one. `agent-action-capsule` reads a ledger directory from 0.12.0, which capsule-evidence requires.

`capsule-evidence verify --bundle FILE` checks an evidence bundle, or a disclosure file written by `capsule-evidence disclose --out`: the signed disclosure record, each record's proof, and each disclosed payload against its committed digest (exit 0 `VALID`, 1 `INVALID`). `--json` and `--public-key-file` apply to a disclosure; `--require-signature` and `--witness-directory` are refused.

When a bundle's checkpoint is in the earlier form of draft -01, as the ones earlier releases signed are, the rows that rest on it read `EARLIER FORM`, and the last line of a `VALID` bundle names what is not independently verified; the verdict and the exit code are what they would be without it. In `--json`, `proven: true` says that every entry of `checks` passed, not that each was independently verified: one whose `findings` hold `checkpoint_earlier_form` was not. The result names those checks in `not_independently_verified`, a member present only when there is one; `capsulectl verify --bundle` does the same. Witness receipts are apart, in `witnesses`.

**Already have a `ledger.jsonl` or a ledger store?** It keeps being read (`ledger view`, `verify --store` and every other reader take it) but takes no new record; a new ledger is a SQL ledger. Move an older one once, with anything writing to it stopped: `capsule-evidence ledger import --sql ledger.jsonl capsule-ledger` copies a flat file into the default directory (the file is unchanged), and an existing store converts where it is (`capsule-evidence ledger import --sql capsule-ledger capsule-ledger`; one that holds a checkpoint stamp goes to a new name, after which you seal with `ledger=` or `CAPSULE_LEDGER`). See [Moving an older ledger](ledger.md#moving-an-older-ledger).

---

## Coming from an older version?

- **`emit()` → `seal()`.** The top-level producer verb was renamed. `emit()` remains importable for one release as a raising stub that points you at `seal()`.
- **`compose()` / `carry()` are retired as public verbs.** There is no `compose()`/`carry()` call. "Composition" is now nesting the slot verbs `who`/`can`/`did`/`audit` inside `seal(...)`; bringing in a foreign signed artifact is `received(bytes, type=...)` (nested in `seal()` or standalone).
- **Anchor is now legacy and off by default.** The per-capsule anchor channel is an explicit, non-default opt-in (`anchor=True` / `CAPSULE_ANCHOR=legacy-on`), kept as a rollback path.
- **Checkpoint/witness is the only push.** Once you name a witness, every sealed ledger is folded into a per-ledger Merkle Mountain Range and, at the cadence, a signed checkpoint is registered with the witness(es) you name (`CAPSULE_WITNESS_URL` or `witness_url=`), for example the public `witness.agentactioncapsule.org` at its `POST /checkpoints` route. There is no default witness; this is the only egress channel the library opens on its own as of 0.5.0, and only once a witness is named.
