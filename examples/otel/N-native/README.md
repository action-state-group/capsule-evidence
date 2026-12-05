# Option N: seal the decision natively, with trace correlation

The claims agent decides claim C-1042 from the [claims dataset](../../claims-dataset/)
(approve, payout 1250.00) and pays it through a payments tool. Your code calls
`seal()` at the moment of the decision, inside the agent's OpenTelemetry span.

## Run

```sh
sh otel/run.sh N
```

From the repository root. It needs Python 3.10 or later and network access to
PyPI: it makes a fresh virtual environment, installs the latest capsule-emit
release, runs [`quickstart.py`](quickstart.py) and removes the environment. The
records stay in the temporary ledger folder it prints.

## What the run does

1. **The float refusal and the `Decimal` fix.** The decision is a Pydantic v2
   model. With `payout: float`, `seal()` refuses it and names the field; with
   `payout: Decimal`, the model dumps the payout as the string `"1250.00"`
   and seals.
2. **The decision record.** Inside the open `claims.decide` span it seals the
   decision with an `org.agentactioncapsule.otel` block, built with
   `build_otel_block` from the live span: the trace id, span id and parent
   span id as SHA-256 digests. It then points the span back to the record
   with `stamp_capsule_reference`, which sets the AAC
   [telemetry-binding profile](https://github.com/action-state-group/agent-action-capsule/blob/main/docs/telemetry-binding-profile.md)'s
   attributes `receipt.digest` (the capsule id) and `action.verb`
   (`decide_claim`). It sets no `decision`: the profile's `decision` is a
   verdict from the app's own guard, and the claims agent has no guard. The
   agent's `approve` is a business outcome, not a guard verdict, so it is
   never mapped onto `decision`. On a capsule-emit release without
   `stamp_capsule_reference` (python/v0.18.0 and older) it falls back to
   `stamp_reverse_join`, which sets only the provisional `aac.capsule_id`.
3. **The payment record.** Inside the open `payments.pay` span it seals the
   payment as a confirmed effect over the tool's response, with its own block,
   and points the span back to it with `receipt.digest` and `action.verb`
   (`pay_claim`), or `aac.capsule_id` on the fallback path. Like the decision
   span, it carries no `decision`.
   The payments tool is a local stub: no money moves.
4. **The action's account.** `seal(who(...), can(...), did(...), audit(...))`
   seals one composition record that cites four member records by digest: who
   acted (the agent and operator), under what authority (approve and pay
   within the stated limit), what it did (the decision record), and what
   checked it (the decision, reason and payout compared with the dataset's).
5. **Checks.** It reads every record back from the ledger and checks that each
   is well formed, unchanged since sealing (its id is the digest of its
   content) and signed by the key it names; that the decision digest matches
   the decision; that the decision and payment records each carry the digest
   of their own span id and of the run's trace id, and each span names its
   record and its action verb, with no `decision` (on the fallback path, only
   `aac.capsule_id`); and that the
   composition's four members are all in the ledger. Any failed check stops
   the run with an error.

## What the record proves

Once a reader has run the same checks on a record:

- The record is unchanged since it was signed, and the holder of the key it
  names signed it. Which person or system holds that key is outside the
  record.
- The sealed decision is exactly this decision, with this payout: anyone who
  has the decision can recompute its digest and compare.
- The decision record and the payment record name the same trace, by digest,
  and each names its own span: someone holding your trace export can find the
  spans for each record by taking the SHA-256 of the export's hex trace and
  span ids, and each span names its record.
- The composition binds its who, can, did and audit members into one account;
  changing any member changes its digest and breaks the reference.

## What it does not prove

- **Not cause.** A shared trace groups the decision and the payment; it does
  not prove the decision caused the payment. A trace id is whatever the
  process that started the trace chose.
- **Not an outside authority.** The `can` member is the agent's own statement
  of its authority, signed with the same key. The composition records what was
  claimed; it does not issue or check a grant. A grant someone else signed
  enters with `received()`. Likewise the `audit` member is this run's own
  check, signed with the same key; it is not an independent audit.
- **Not when.** The record's timestamp is the signer's own clock. These
  examples keep every checkpoint local (`CAPSULE_WITNESS=off` in `run.sh`), so
  no witness vouches for the time or the order. To have checkpoints witnessed
  in your own code, leave `CAPSULE_WITNESS` unset and set `CAPSULE_WITNESS_URL`
  to the witness you choose.
- **Not a full telemetry event.** The profile lists `receipt.digest`,
  `action.verb` and `decision` as required, so both spans, which have no
  `decision`, carry partial references: each still finds its record, but
  neither is a conforming profile event. An app whose own guard returns a
  verdict for this action passes that verdict as
  `stamp_capsule_reference(..., decision=...)`, as one of `ALLOW`, `DENY`,
  `MODIFY`, `STEP_UP` or `DEFER` (any other value raises `ValueError`), and
  then checks for it instead of its absence. On the fallback path,
  `aac.capsule_id` is only a lookup aid with a provisional name, not a profile
  event at all.
- **Not what the model saw.** Only the digest of the sealed decision enters
  the record; no prompt, completion or tool argument text does.

The block is built by hand with `build_otel_block` today. When capsule-emit
can take the trace context from `seal()` directly
([capsule-emit#518](https://github.com/action-state-group/capsule-emit/issues/518)),
this quickstart will use that instead.
