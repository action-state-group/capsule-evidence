# Reading your ledger

**Goal:** see everything your agent did, in one table.

Every `seal()` (and `received()`) appends one line to a local
ledger (the directory `./capsule-ledger/` by default) — your running, append-only trail. You don't have
to manage it; it just accumulates.

## View it

After running the first two tutorials, you have a couple of capsules. Look at them:

```console
$ capsule-evidence ledger view ./capsule-ledger

capsule ledger: ./capsule-ledger  (2 record(s))

  capsule_id      actor                                       verdict       effect                              chain    verify
-------------------------------------------------------------------------------------------------------------------------------
  4910e7fd1826cf  po-agent@v1                                               write_order:dispatched_unconfirmed              ✓
  68b063d202a18d  agent [↑ dispatched:4910e7fd] (confirmed)                 write_order:applied                 confirms→4910e7fd…  ✓
```

The verdict column is blank because tutorial 2 states no decision.

Read it left to right: a short id, who's accountable (and, for a confirm, which
capsule it points back at), the verdict, the effect, the **chain** link, and whether
it verifies. You can see the confirm capsule's `actor` column names the dispatch it
confirms. That's your *attempted → confirmed* trail, at a glance. The first row
reads `dispatched_unconfirmed`, as the verifier does, even after the second
confirms it: a record keeps what it said when it was sealed. Only a confirmed
effect reads `applied`. This output is from `main`; the 0.21.0 release on PyPI prints `applied` for a
dispatched effect too.

Under the table, `ledger view` adds a line where one record alone would mislead, such as a call
that the application says it refused and that a later record shows running. `ledger view` names a
later record of the same call for OpenAI Agents and ADK only; for other frameworks a refusal and a
later run of the same call are not tied together.

## Get the raw data

Need it for a script, a dashboard, or to pipe somewhere? Ask for JSON:

```console
$ capsule-evidence ledger view ./capsule-ledger --json
[
  { "capsule_id": "4910e7fd…", "action_type": "fyi", "effect": { "status": "dispatched", ... }, ... },
  { "capsule_id": "68b063d2…", "effect": { "status": "confirmed", ... }, "chain": { "relation": "confirms", ... }, ... }
]
```

## Verify the whole ledger at once

The same ledger is what the verifier checks — one command covers every capsule
in it:

```console
$ capsule-evidence verify --store ./capsule-ledger
$ agent-action-capsule verify --store ./capsule-ledger
```

The second command is an independent check of record contents; it checks neither
signatures nor checkpoints.

Want the full detail on one capsule instead of a table row? `capsule-evidence ledger
show` takes the ledger path and a `capsule_id` (a prefix of ≥8 chars is enough):

```console
$ capsule-evidence ledger show ./capsule-ledger 4910e7fd
── capsule 4910e7fd1826cf3f14e7494e141e44b796793032a771399456e4297ec3fdd676 ──  #logged @ leaf 1

  format_version                   4
  operator                         acme-co
  developer                        po-agent@v1
  action                           write_order
  ...
```

> **Coming soon:** a chain tree view — group a whole *attempted → approved →
> confirmed* sequence under one heading, instead of reading the `chain` column by
> eye. For now, the table above, `ledger show`, and `--json` cover reading and
> scripting.

## You just

Turned a pile of capsules into a readable trail — and a JSON feed you can build on.

**Next:** [Declaring rules →](04-declaring-constraints.md)
