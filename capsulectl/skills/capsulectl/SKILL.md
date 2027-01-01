---
name: capsulectl
description: Call the capsulectl verb surface to record, ask for, verify and show Agent Action Capsules — never to reason about business meaning or invent a workflow beyond the verbs listed below.
---

# capsulectl

This skill may call verbs, request evidence, verify a bundle, or open a result — nothing else. It never reasons about business meaning, and never invents a workflow beyond the verb surface below.

## Guardrails

**May:**

- call only the verbs listed in this file
- request evidence
- verify a bundle
- open a result

**Must never:**

- create or modify a scope file, Evidence Contract, or licence
- invent a relationship between a requirement and an evidence source
- modify, summarize, reinterpret, or restate the output of `verify`
- describe self-attested evidence as witnessed, countersigned, or independently verified
- transmit data off-machine without first showing exactly what will be transmitted

**Approval points:**

- Stop and ask a human before the first witness registration from a new key.
- Stop and ask a human before any publish operation.
- Stop and ask a human whenever a command fails because of a licence, plugin, or authorization requirement.

**Evidence policy:**

Every consequential action taken by this skill must produce an evidence record. If evidence generation fails, report `evidence unavailable`, stop before the next consequential action, and do not infer that the underlying action failed to occur.

## The four verbs

Agent work uses four verbs: **record** what was done, **ask** for evidence or
answer a request, **verify** what you get, and **show** a record.
This skill has commands for record, ask, verify and show; the rows below map
each to its command.

| Verb | Command | Args | When | Emits | How |
|---|---|---|---|---|---|
| record | `publish` | `--profile NAME --request FILE` | Seal a capsule-seal-request/v1, persist its artifacts, and append it to the CLL in one step — the primary way the skill records that it took an action with a real, durable effect. It is a publish operation under Approval points: ask a human before each run. | (publish's own result IS the capsule; no wrapper) | primary action (running it *is* the record) |
| record | `cll append` | `--profile NAME --capsule FILE` | Add an already-sealed, already-verified Capsule (one with no missing original bindings) to the log as a new entry. | (the appended Capsule itself is the record; no wrapper capsule) | primary action (running it *is* the record) |
| record | `cll checkpoint create` | `--profile NAME` | Sign a checkpoint over the log's current tip, once a record you will bundle or disclose has been appended. It sends nothing. | (a signed checkpoint in the log; no capsule) | primary action (running it *is* the record) |
| record | `record action` | `--profile NAME --name ACTION [--payload FILE] -- COMMAND [ARG...]`<br>`--profile NAME --name ACTION --approval FILE -- COMMAND [ARG...]` | Run a consequential action behind the profile's check plugin: the installed check answers allow, refuse or ask_human, its answer is sealed, and COMMAND runs only on allow. refuse (exit 8) runs nothing; ask_human (exit 7) runs nothing until a person answers with `record answer`, and then only the same command with --approval. With no check plugin installed the command runs and the record says no check ran. | (the check's answer, and the action's record that cites it; both sealed by the verb, plus a claim when a person's approval is used) | primary action (running it *is* the record) |
| record | `record answer` | `--profile NAME --check FILE (--allow \| --refuse) --reason TEXT --out FILE` | A person (never the agent) answers a held ask_human check: seals the answer and writes the record file the agent passes as --approval. | (the person's answer, sealed by the verb) | primary action (running it *is* the record) |
| ask | `request` | `--profile NAME --request FILE --responder NAME --output FILE`<br>`--profile NAME --for ID --response FILE --responder-key HEX --responder-checkpoint-key HEX` | On a --log store profile: write and record the request you will send a party, then check the answer that came back under the two keys you already hold for them. It sends nothing; sending the request follows "Before you send" in references/capsule-cli.md. | (the request's record, and the answer's; both signed by the store) | primary action (running it *is* the record) |
| ask | `respond` | `--profile NAME --request FILE --requester HEX --output FILE`<br>`--profile NAME --request FILE --request-head FILE --target-uri URI --output FILE` | On a --log store profile: answer a request you received. --requester is only the identity you authenticated on the channel it came over, never one read from the request; or give --request-head and the command verifies the signature itself. It writes a file and sends nothing: before sending, show a person what the reply discloses and get their yes. | (the answer's record, signed by the store) | primary action (running it *is* the record) |
| ask | `commitment find` | `--file FILE --node-key HEX --offline` | Before asking a party for evidence, check the commitment file the operator or the party gave you, which says how to ask it. --node-key is the key you already hold for that party, never one read from the commitment; go on only when the verdict is VERIFIED. Keep --offline: without it the command sends a request to the party. Even with --offline it can write on this machine: the first time it verifies an unwitnessed party it saves a checkpoint for each of that party's streams. Read the result's `pin` lines: VERIFIED alone does not say the log still extends a saved checkpoint. | (no capsule — a local check; the saved checkpoint is the command's own) | not consequential — no capsule |
| ask | `mailbox ask` | `--commitment FILE --node-key HEX --request FILE` | Ask the party for evidence: publish the request file's exact bytes to the relays its commitment names. It sends: follow "Before you send" in references/capsule-cli.md first. | (the command seals none; the `record action` around it records the send) | run it behind `record action` |
| ask | `mailbox poll` | `--commitment FILE --node-key HEX --request FILE --request-event ID --output FILE` | Collect the answer to a request you published, from the relays the yes for that request covered. Go on only when this run's result says status answered and outcome envelope, and use the file it names; if it lists other_replies, stop and show the person. | (no capsule — reading the answer is local inspection) | not consequential — no capsule |
| ask | `mailbox inbox` | `--mailbox-key FILE --nostr-relay URL --out-dir DIR` | When you are the party being asked, read the requests addressed to your mailbox; it sends the relay your mailbox public key ("Before you send"). Each answer is produced by whatever keeps your log: `respond` on a --log store profile, or that log plugin's own command. | (no capsule — reading requests is local inspection) | not consequential — no capsule |
| ask | `mailbox reply` | `--mailbox-key FILE --event FILE --reply FILE` | Send a signed answer or refusal your log's keeper wrote, back to the relay the request came from. It sends: follow "Before you send" first. | (the command seals none; the `record action` around it records the send) | run it behind `record action` |
| ask | `countersign request` | `--profile NAME --service URL --bundle FILE --window LABEL --out FILE` | Ask a countersigning service the operator named to sign over a bundle `bundle` wrote that has no disclosures member. It sends: follow "Before you send" first. | (the command seals none; the `record action` around it records the send) | run it behind `record action` |
| verify | `verify` | `--profile NAME --capsule FILE`<br>`--bundle FILE`<br>`--history FILE --counterparty-key HEX --checkpoint-key HEX`<br>`--history FILE --holder-key HEX` | Confirm a Capsule's identity, signature, trust and bound artifacts before treating it as authentic — including a record another verb in this same run just fetched with `get --raw`, or a bare capsule another implementation sealed (its shape is read from the file and named in the output). With --history the file's `history` or `profile` member picks the keys: a stapled card (history_card/1, history_card/2 or evidence-commitment/1; the ask round makes one) takes --counterparty-key and --checkpoint-key; a History its holder gave you, such as personal_history_basic/1, takes --holder-key. Take every key from the party by another channel, never from the file being checked. | (no capsule — checking is local validation, not a consequential action) | not consequential — no capsule |
| verify | `countersign verify` | `--profile NAME --directory FILE BUNDLE` | Check every countersignature on a bundle, against a countersigner directory the operator trusts, before saying anyone countersigned it; read the named signer's own result, since a bundle with no countersignature also exits 0. | (no capsule — checking a bundle is local validation) | not consequential — no capsule |
| show | `cll list` | `--profile NAME`<br>`--profile NAME --after N --through N --limit N` | Read the profile's checkpointed log in sequence order — to find an entry, to page through a range, or to confirm an append landed. | (no capsule — reading the log is local inspection, not a consequential action) | not consequential — no capsule |
| show | `get` | `--profile NAME --capsule-id ID`<br>`--profile NAME --capsule-id ID --raw --output FILE` | Read an existing artifact SDK record by capsule_id — plain for inspection, --raw when the exact bytes must be handed to verify. | (no capsule — reading a record is local inspection, not a consequential action) | not consequential — no capsule |
| show | `bundle` | `--profile NAME --root CAPSULE_ID --out FILE` | Build an Evidence Bundle that carries no originals, for a countersignature or a check by someone else, on a profile whose log capsulectl keeps. Needs a checkpoint that covers the record. On a --log store profile see "Disclose" in references/capsule-cli.md: some record headers still travel, and the store records that it wrote the bundle. | (no capsule — writing a local file from the log; a --log store profile records it) | not consequential — no capsule |
| show | `disclose` | `--profile NAME --root CAPSULE_ID --out FILE` | Build an Evidence Bundle that carries originals, to hand to someone else. It holds the whole log up to the latest checkpoint, with the originals of the root only unless --closure-depth is given (see "Disclose" in references/capsule-cli.md): have a person review the written file and say yes to sending it before it leaves the machine. Needs a checkpoint that covers the record. | (a disclosure Capsule appended to the log, sealed by the verb) | primary action (running it *is* the record) |

**Read the JSON.** Run `export CAPSULECTL_JSON=1` before the first command. It
matters when your tool runs a command in a terminal: a `capsulectl` that prints
plain lines there prints its JSON object instead, and an older one ignores the
variable. Output that is piped or captured is the same with or without it. A
command that prints text unless given `--json` still needs `--json`.

**Signing keys.** `--signing-key-file`, `--checkpoint-signing-key-file` and
`key show-public` read the hex seed `key generate` writes, or an existing
unencrypted PEM Ed25519 private key (PKCS#8, as `openssl genpkey -algorithm
ed25519` writes it). A file a profile signs with must be readable only by its
owner (`chmod 600`).

**Record from a program.** A program or agent that does not run
`capsulectl` can use the local seal and verify HTTP endpoint, capsule-evidence's
[examples/seal-server](https://github.com/action-state-group/capsule-evidence/tree/main/examples/seal-server):
save its `seal_server.py`, `pip install capsule-evidence fastapi uvicorn`, then
`CAPSULE_WITNESS=off python seal_server.py` (127.0.0.1:8042, no
authentication; without that variable a configured witness receives
checkpoint digests). Only `action` is required; numbers in `input` and
`output` must be integers or decimal strings; `CAPSULE_SEAL_PORT` and
`CAPSULE_LEDGER` change the port and the ledger directory (by default it is
made where the server starts, beside its private signing key,
`capsule-ledger.signing_key.pem`: never share or commit that file). `POST /seal` with JSON `action`,
`operator`, `developer`, `input` and `output` returns a `capsule_id`; add
`confirms` (the first id) and `effect_status` `confirmed` to record the
outcome. For example `{"action":"pay_invoice","operator":"acme",
"developer":"billing-agent","input":{"invoice":"INV-1","amount":4200}}`.
`GET /verify?id=CAPSULE_ID` (or its first 8 or more characters; the first
match answers) returns `ok` and its `findings`. `ok: true` means the record
is well formed and matches its id; it does not check the signature or the
record's place in the ledger. `verdict` in that answer is the one sealed
in the record; a dispatch and a confirmed outcome both read `executed`, so
it does not say the outcome was confirmed. The `/seal` answer's `anchored`
and `anchor_status` describe an older, opt-in per-record channel; by
default nothing is sent over it, and they read `false` and `skipped`. Where that channel is
on, `submitted` means sent with the result not yet known, not a failure,
and `anchored: true` means it confirmed. Neither says whether a checkpoint
was witnessed. The server's
[README](https://github.com/action-state-group/capsule-evidence/blob/main/examples/seal-server/README.md#record-and-verify)
has the field details. `GET /health` says the server is up, and
Ctrl-C stops it. These records go to the
server's own ledger, not to a `capsulectl` profile's log.

**Ask.** [references/capsule-cli.md](references/capsule-cli.md#ask) walks one
round: what leaves the machine, the request file, the send, the answer and
how to check it. The ask, `bundle` and `disclose` steps need a profile
whose log `capsulectl` keeps, not a plugin's.

**Plugins.** `capsulectl plugin ls` lists the installed ones. A plugin adds
its own commands and ships its own skill: read that skill before you call
them. Check is such an extension. Run a consequential action through
`record action`: it runs the installed check if there is one and records the answer and the action.

**Expert verbs.** `plugin ls` is a verb of this file too, but is not taught here: read
[references/expert.md](references/expert.md), which keeps its instructions, before you call it.
The guardrails above bind it as they bind the four.

## Capsule emission

**Capsules are for consequential actions only** (see Evidence policy
under Guardrails, above). A capsule is never manufactured for `verify`
or any other local validation — reading, checking, validating or opening
something is not a consequential action, and this skill produces no capsule
for it. The How column above says which mechanism applies to each verb:

- **primary action** — the verb's entire job already is creating or persisting
  its own record: a capsule, or for `cll checkpoint create` the checkpoint (`publish`, `cll append`, `cll checkpoint create`, `record action`, `record answer`, `request`, `respond`, `disclose`).
  Running it satisfies the invariant by itself; nothing wraps it.
- **behind `record action`** — `mailbox ask`, `mailbox reply`, `countersign request`: each sends something off the machine and
  seals nothing itself, so run it as `capsulectl record action --profile NAME
  --name ACTION --payload FILE -- capsulectl <command> ...`, after
  "Before you send" in [references/capsule-cli.md](references/capsule-cli.md#before-you-send).
- **not consequential** — `commitment find`, `mailbox poll`, `mailbox inbox`, `verify`, `countersign verify`, `cll list`, `get`, `bundle`: each runs, and that is the end of it —
  **no wrapper seal, no synthetic evidence record.**

The expert verbs follow the same policy; [references/expert.md](references/expert.md)
says how each one does.

See [references/capsule-cli.md](references/capsule-cli.md) for the `publish`/
`cll append` request shape and the Chain/Relation fields, and for the bare
`capsulectl seal` command this skill does not use (it exists for a skill
whose verb surface actually needs it — this one does not).

## Exercise this skill

[scripts/run-scripted-demo.sh](scripts/run-scripted-demo.sh) runs the record,
verify and show commands and the expert verbs against a throwaway sqlite
profile in a temp directory, checking that each consequential action leaves a
capsule that verifies and that a read leaves none. It runs no ask command,
`countersign verify` or `record answer`: those need another party, a relay,
a service or a person. It never touches a real profile or a real CLL. It is a
contributor check, run after any change to the verb surface or the emission
mechanism: it builds `capsulectl` from a source checkout, so it needs Go
and this repository, and it builds the two plugins it runs from a checkout of
the actionstate repository: set `CAPSULE_CLI_DIR` to its `deal/go`. Using the skill needs neither: install a release binary
and this skill from the same tag (the repository README, "Agent skill").

## Reference

- [Expert verbs](references/expert.md) — the verbs this skill may call
  but does not teach, each with its instructions.
- [Capsule CLI contract](references/capsule-cli.md) — the full command
  reference this skill is built against.
- [skills/SKILL-SPEC.md](https://github.com/action-state-group/capsule-evidence/blob/main/capsulectl/skills/SKILL-SPEC.md) — the spec format this skill's
  `spec.yaml` is written against, and the regeneration contract that
  keeps this file and `AGENTS.md` byte-identical to what it renders.
