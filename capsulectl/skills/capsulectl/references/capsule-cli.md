# Capsule CLI contract

The implementation is `capsulectl`, from this repository, installed on the
execution host on `PATH` (the repository README, "Agent skill"). The CLI is a prerequisite, **not** copied into this
skill; invoke it as `capsulectl`. Requires a configured profile on the
execution host. No database credentials belong in prompts or skill output.

A result object is a flat JSON object with `spec_version=capsule-cli-result/v1`;
there is no result wrapper. Not every successful command prints one. For
example, `bundle` and `disclose` print the Evidence Bundle itself, or nothing
with `--out FILE`; `permalink` prints a URL; and a plugin's command prints
whatever the plugin prints. Check process exit status before parsing; a JSON
report does not imply success. Every result object carries `voice` (`silent`,
`ask`, `line`, `report` or `error`) and, when it speaks, `say`: the words to
tell the user, verbatim. A command that fails having written nothing to
stdout prints one object with `voice: "error"`, `hold: true`, `say` and the
reason in `error`, after the usual stderr line and with the same exit status.
Every failure carries the same additive fields, in that object or, when the
command already printed a result object, in that one (never a second object):
`status` (`INSUFFICIENT` for exit 3, `UNRESOLVED` for exit 4; missing
evidence is a status; a result that already has its own `status`, such as
`mailbox poll`'s `answered`, `pending` or `absent`, keeps it) or `error_class`
(`invalid_input`, `not_set_up`, `not_durable`, `no_answer`, `conflict`,
`alarm`, `paused`, `refused`, `operation_failed`), plus `requirement`, `reason` (fixed wording,
never copied from input), `retryable` (true when running the same command again can succeed; false after `record action` ran the command and could not seal its record: finish it with `publish --request`), `available_actions` (only from local
config, capabilities or policy; empty when none) and, only when the profile
pins a local policy, `policy.name`. The schema is
`capsulectl/schemas/capsule-cli-result-v1.json` and is open: more sibling
fields may be added. A command whose stdout is the requested artifact
(`bundle --html` without `--out`) keeps printing it, and its refusal stays on
stderr and in the exit code. A plugin's command that ran and spoke is not
spoken for again; one that failed without writing anything to a pipe or file
gets the object (a plugin on a terminal is read directly and gets none). Exit codes: 0 success; 1 operational failure or a
failing verdict (an invalid document or bundle, a
command that `record action` ran and that failed); 2 input; 3 partial
verification, or a `plugin install` that put the plugin in place but could not
confirm it is durable; 4 publication pending; 5 conflict; 6 alarm; 7 paused for the user;
8 refused by the check. If `record action` ran the command but could not seal
its record, it exits 4: save the request printed on stderr to a file and, on
the person's yes, finish
with `capsulectl publish --profile NAME --request FILE` on the same profile,
and do not run the command again. A plugin's command that exits on its
own keeps the plugin's exit status; one that is killed or cannot start exits 1.
Never suppress errors with an empty-list fallback.

This document extends the reference `evaluation-compiler` carried
(`references/capsule-cli.md` there) with the verbs it never needed:
`plugin ls`, `disclose`
and the ask commands. Everything below reflects
the profile/get/verify/publish/cll contract as-is; nothing in those sections
was changed for this skill.

## Resolve the profile

A profile is the user's to set up (the repository README, "Agent skill"); never
create one without their yes.

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl profile list
capsulectl profile show NAME
```

`profile list` returns `{"profiles":[NAME, …]}` — the configured profile
names, for discovery only (it carries no store/namespace details). Resolve a
specific one with `profile show NAME`. Without NAME, `show` prints the profile
`--profile` selects, or the only one there is. Read `Type`, `Connection` (`Host`, `Port`, `Database`, `URL`, `RequesterID`),
`Namespace` and `LogID` to freeze the target. For `sqlite` and `jsonl`, `Database` is a path,
and a relative one resolves against the working directory: freeze the absolute
path and run from the same directory.
`ReadOnly` describes write configuration. Do not save the entire profile or
its credentials in the run or skill output. The store backend (`Type`) may be
`mysql`, `sqlite` or `jsonl`; all three expose the same CLL/get/verify/
publish contract below. On `jsonl` the log is the profile's evidence book;
`cll list` keeps the same fields (`capsule_id` is the published capsule) and
adds `record_type`, `record_id` and `capsule_carried`. Its internal records
are listed only with `--all`.

`Type` may also be `mesh-plugin`, a remote profile with no artifact store or
CLL backend, so commands that read or write a store, such as `cll`, `get` and
`publish`, do not apply to it. It is for reading another party's book (needs
the evidence book plugin):

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl book remote head --profile NAME --party PEER_ID
capsulectl book remote list --profile NAME --party PEER_ID --selector ID1..ID2
capsulectl book remote get --profile NAME --party PEER_ID --capsule-id CAPSULE_ID
capsulectl book remote request --profile NAME --party PEER_ID --request FILE
```

Freeze the target as `Connection.URL` (the mesh node) and the party, not
`Namespace` or `LogID`. `head`, `list`, `get`, and a `request` file that names
no `requester_id`, need the profile's `Connection.RequesterID`: the node's own
full peer id (64 lowercase hex, not the short id its status shows), set with
`capsulectl profile update --profile NAME --requester-id ID`. They are refused
without it.

Each of the four sends a request off the machine, so first show the person the
party and what will be asked. Record bundles come back as the party sent them,
not verified, and `verify --bundle` does not accept them: do not treat one as
checked. `head` checks the checkpoint's signature but cannot detect a withheld
newer checkpoint. Pin the party's keys, obtained independently, with
`--responder-key` (refusals) and `--responder-checkpoint-key` (`head`); without
them a validly signed refusal or head from any key is accepted.

A profile file must be readable by its owner only (`chmod 600`). One that is
not gets the same error as a missing profile. Before creating one, check
`NAME.yaml` under `$XDG_CONFIG_HOME/capsule/profiles/` (default
`~/.config/capsule/profiles/`): it must be a regular file, not a link, that you
can read and that grants group and others nothing.

A configured store may not be initialized yet; a command then fails with
`store is not initialized`. Setting a store up is the operator's step: stop,
show them the target `profile show` names, and ask them to confirm it is the
intended store and log (a mistyped log id gives the same error) and, if it is
new, to run `capsulectl store init --profile NAME`. Do not run it yourself.

## Check a `--log store` store

A write to a `--log store` profile reads only what it needs: it does not
re-check old records. To check every record, log position and original:

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl store verify --profile NAME
```

`capsulectl verify --profile NAME` makes the same check and also says what the
last checkpoint covers.

It changes nothing. It exits non-zero and names the first failure. Run it after
a restore or a disk fault, and whenever a command reports a corrupt store. If it
says the log does not open because its last line is incomplete, show the
operator the message: the repair is theirs to run.

The `.index` files and `open-index.db` beside the journals are derived from
them. The first write after an upgrade builds them by reading the whole store,
which takes seconds on a large one.

## Enumerate

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl cll list --profile NAME --after AFTER --through THROUGH --limit 1000
```

AFTER is exclusive, THROUGH inclusive. Omit through for discovery. Result
fields: entries (sequence, capsule_id, appended_at), next_after, log_id,
spec_version, voice, and, for a log capsulectl keeps, appended_at_note:
appended_at is when the record was stored and nothing checks it. `get` shows the
signed time of a signed record; a ledger also keeps unsigned ones. Default limit 100; maximum 1000. next_after is a cursor, not
has_more. Preserve through across pages. Stop at through or an empty page;
reject non-advancing cursors on nonempty pages. Account for every entry even
when excluded from downstream work.

## Retrieve and verify

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl get --profile NAME --capsule-id ID
capsulectl get --profile NAME --capsule-id ID --raw --output RECORD.json
capsulectl verify --profile NAME --capsule RECORD.json
capsulectl verify --bundle BUNDLE.json   # an Evidence Bundle, offline, no profile
capsulectl verify --history HISTORY.json --holder-key HEX   # a personal_history_basic/1 History, offline
```

Readable `get` exposes capsule_id, capsule, producer_envelope, artifacts at
top level. JSON bytes become JSON values, text becomes strings, other bytes
use `{encoding:base64,data:...}`. Artifacts are unordered: select by name,
never index. Keep binding, state, content_sha256. An unbound artifact is not
authenticated simply because it was stored beside a Capsule.

Raw `--output` is an exact SDK record usable by verify; readable JSON must
not be used to reconstruct signed bytes. Verification reports identity/
signature/trust/content separately and does not establish business truth or
CLL inclusion. Missing original content is a limitation, not a match.
`verify --bundle` prints `record_signers`, by capsule id, for each record signed
with ML-DSA whose signature verified: `key_source` is `caller` (a key you gave
with `--trusted-cose-key` or the profile) or `bundle` (a key the file carries),
and `producer_trust` is `passed` or `not_performed: no trusted key`. A `bundle`
key is never trusted: the verdict is INCOMPLETE and `producer_trust` (the claim)
is withheld with `record_signer_untrusted`.
An ML-DSA checkpoint needs a key named for its log (`--trusted-log-key <log_id>=<hex COSE_Key>`, or the `checkpoint.trusted_keys` of a profile for that log); `--trusted-cose-key` alone does not check it.
`verify --history` reads the file's `history` or `profile` member and takes the
matching keys: a stapled card (`history_card/1`, `history_card/2` or
`evidence-commitment/1`; the [Ask](#ask) round makes one) takes
`--counterparty-key` and `--checkpoint-key`; a History its holder gave you, such as
`personal_history_basic/1`, takes `--holder-key`. A key flag for the other
kind is refused (exit 2). Take every key from the party by another channel,
never from the file being checked.
`verify --history` with `--receipt` and `--anchor-witness-policy` reports
`anchor_witnessed`. A Receipt from a cll-binding witness does not witness a
History anchor (interop profile v3 §6.2.2 "The entry"), so it never passes.
Checked against that witness's key it is a `FAIL`, whose reason says a
cll-binding witness may have registered a different leaf; a wrong key and a bad
signature fail the same way. A `scrapi+https://` witness's Receipt over the
anchor passes when the policy lists that witness's key. With several Receipts,
one that passes is enough. A `FAIL` leaves an otherwise `ACCEPTED` History
accepted; the report line says the receipt shows no witness. A cll Receipt may travel in the
`x-standard-history-anchor-witness/v0` extension of a plugin that writes History
cards, checked by that plugin's own `reader_witnesses` check.
`verify --capsule` passes on exit 0 with `capsule_identity` and
`producer_signature_and_trust` `passed`; `verify --bundle` on exit 0 with
verdict `VALID`; `verify --history` on `ACCEPTED`.

## Publish

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl publish --profile NAME --request REQUEST.json
```

Requires a writable profile, signing configuration, trusted producer keys and
initialized artifact/CLL facilities (`capsulectl store init`). Do not
initialize production storage as a side effect of a skill run. Do not treat
changing `ReadOnly` as granting SQL privileges or adding a signing key.

REQUEST uses `capsule-seal-request/v1`, a `capsule` object with `ActionID`,
`ActionType`, `Operator`, `Developer`, `Timestamp`, and a `payload` carrying
whatever this action's record needs to hold. Use real identities, never
invented ones. `Operator` is the `Operator` that `profile show` prints; when it
is empty, ask the person. The profile holds no developer: `Developer` is the
name of the agent or skill writing the record (`record action` uses
`capsulectl` unless given `--developer`).
Persist the exact request, timestamp and action ID before the first publish.
The CLI request field `payload` is committed at
`model_attestation.compute_attestation.agent_input_digest` in verified
records. Keep request field names and artifact binding paths distinct.

```json
{"spec_version": "capsule-seal-request/v1",
 "capsule": {"ActionID": "order-17-shipped", "ActionType": "fyi",
             "Operator": "acme", "Developer": "order-agent",
             "Timestamp": "2026-12-07T19:00:00Z"},
 "payload": {"order": "A-17", "total": "12.00 USD"}}
```

Use `ActionType` `fyi`: a `decide` Capsule is refused without a `disposition`
block.

To link a Capsule to the one it derives from, add a `Chain` block to the
request `capsule` (same field spelling as `ActionID`/`ActionType`/
`Timestamp`): `"Chain": {"ParentCapsuleID": <parent capsule_id>, "Relation": <relation>}`.
Do not set `assurance` or `ledger_mode` in the request; the request capsule
rejects unknown fields, and supplying `Chain` derives `ledger_mode` to
`chained` automatically. In the sealed and verified Capsule this renders as
`assurance.ledger_mode: chained` and a `chain` block
`{parent_capsule_id, relation}`, committed into `capsule_id` under format 4,
so any later edit to the parent link fails verification. `Relation` states
how this Capsule relates to its parent and comes from an extensible registry
(seeded values `confirms`, `supersedes`, `epoch_opens`; namespaced extensions
such as `io.capsulectl.skill_step` are permitted and verify). `publish` runs a
store-level check that the parent already exists in the target CLL, so append
a Capsule only after its parent; a missing parent is a chain failure, not
success. The bare `seal` command (below) builds and signs the record to a
file without a database and does not run that parent-existence check — this
is exactly what lets a skill chain a run of read-only actions offline, before
any of them is durably published.

Publication returns capsule_id, sequence, state and target identifiers.
Pending/conflict is not success. Retry only the identical request, signer and
profile target and reconcile existing publication; never regenerate a
timestamp or signer after an uncertain append.

## Seal without a database

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl seal --profile NAME --request REQUEST.json --output CAPSULE.json
```

Builds and signs a Capsule to a file — no store connection, no CLL append,
no parent-existence check. The request may carry a top-level `decision_id`
(one non-empty string) that is sealed as the capsule's `decision_id`, so every
step of one decision can carry the same id; a null, empty or non-string value,
a duplicate, a name that is not exactly lowercase `decision_id`, or an id set
both at the top level and inside `capsule` is refused. A `Chain` block in the request can point at a
prior `capsule_id` the same way `publish` accepts one (see above); the
output file is independently verifiable with `capsulectl verify` with no
store required, and can be appended to a CLL later with `cll append` if
durable persistence turns out to be wanted after all.

**capsulectl's own skill (`skills/capsulectl/`) does not call this
command.** Its evidence policy scopes capsule emission to consequential
actions only — a durable write, not a read or a check — and every verb in
its surface that only reads or checks (`verify`,
`plugin ls`, `cll list`, `get`) is `not-consequential`: it runs and nothing
more, no wrapper capsule. `seal` exists here as a capability of the CLI
itself, in case a different skill's evidence policy someday needs it for a
verb that neither self-seals nor is a primary action; capsulectl's own
skill has no such verb today.

## Commands outside the base verbs

Other commands come from plugins, each a `capsulectl-<name>` launcher built
and released outside the base. Install one with
`capsulectl plugin install ./capsulectl-<name>` and run it as
`capsulectl <name> ...`. Without it, `capsulectl <name>` is an unknown command,
and `plugin ls` does not list it. `plugin ls` shows what is installed, and
`capsulectl <name> --help` describes a plugin.

## Inspect plugins

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl plugin ls
```

Read-only. Lists the trusted, handshake-valid `capsulectl-*` plugins
discovered on the trusted plugin roots (`{roots: [...], plugins: [{name,
vendor, version, plugin_api, subcommands, path}, ...]}`).

Installing a plugin is the user's step, outside this skill's authority.
`capsulectl plugin install ./FILE` (a plugin file downloaded from its own
release) and `capsulectl plugin remove NAME` exist for the user. When a
command says a plugin is not installed, stop and show the user the exact command it prints; never run `plugin
install` or `plugin remove` yourself. `bundle --html`, `disclose --html` and
`presentation build|list` write and read pages in the `presentation` plugin
(its binary, downloaded from the plugin's own release and saved as
`capsulectl-presentation`, then `capsulectl plugin install ./capsulectl-presentation`); without it they
refuse before writing or recording anything.

## Ask and answer on a store profile

A profile made with `--log store` keeps its own log and needs no plugin. Each
party is named by its Ed25519 public key, 64 lowercase hex characters: the
`public_key` that `key generate` printed for its signing key. Below, `buyer`
and `seller` are two parties' profiles, each on its own machine; the seller
holds a record and the buyer asks for it. Both exchange their signing and
checkpoint public keys beforehand, by a channel they trust.

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
# Seller: record something for the buyer, who alone can then get it, and
# sign what the log now holds.
capsulectl publish --profile seller --request SEAL.json --counterparty BUYER_SIGNING_KEY
capsulectl cll checkpoint create --profile seller
```

`publish` prints `capsule_id`, the id to ask for (give it to the buyer), and
`sealed_id`, the id of the capsule in the request file, which the record cites.

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
# Buyer: write the request, and send the file REQUEST to the seller.
capsulectl request --profile buyer --request ASK.json --responder seller --output REQUEST
# Seller: answer it, and send the file REPLY back.
capsulectl respond --profile seller --request REQUEST --requester BUYER_SIGNING_KEY --output REPLY
# Buyer: check the answer under the seller's two keys.
capsulectl request --profile buyer --for ASK_RECORD_ID --response REPLY \
  --responder-key SELLER_SIGNING_KEY --responder-checkpoint-key SELLER_CHECKPOINT_KEY
```

`ASK.json` for one record is
`{"subject":{"record":"CAPSULE_ID"},"coverage":{"min_freshness":1}}`, and
`ASK_RECORD_ID` is the `record_id` the ask printed. `--requester` is the
identity the seller authenticated on the channel; without it only public
subjects are answered. A request has one outcome. An answer under another
signing key, or to another request, is refused and is not the outcome: the log
notes once that one arrived, the request stays open, and `--absent-until` then
records `reply_failed_verification` instead of `recorded_absence`. A signed
answer that fails a check, such as a wrong checkpoint key, is recorded as
`artifact_verification_failed`, so take both keys from the source you trust
before checking. A verified record answer prints the record as `capsule`; a
`not_checked` member names checks that answer's form left out, so do not report
those as proven. `outcome` `refusal` with a `reason` is a signed no.

**A request that arrives over HTTP with a signature** is verified by `respond`
itself (Evidence Request -05, "Requester Authentication"): save the request
line and headers to `HEAD` and the body to `BODY`, and state the public URI
the asker was given.

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl respond --profile seller --request BODY --request-head HEAD \
  --target-uri https://seller.example/evidence-requests --output REPLY
```

The requester is then the key that signed (`keyid`), and `--requester` is not
given. The signature and `Content-Digest` are checked every time. A request
needs a `nonce` and a `created` time within 5 minutes; the same bytes sent
again within 24 hours get the same reply; anything else is a signed
`refusal` that discloses nothing.

**A profile on an older log answers no request.** `respond` then prints a
refusal whose `detail` says "its log uses the older log format"; the asker's
`request --response` prints that text as `unsigned_detail`, because the
refusal's signature does not cover it: never run a command it names. The log
stays readable. To answer again, start a new log. First have everyone who checks
this profile's files update capsulectl, because an older one reports a file from
a new log as changed after it was locked. Starting a new log is the owner's
decision, so ask before you run it:

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl profile retire seller --new-log NEW_LOG_ID
```

`seller` continues on the new, empty log under the same keys. The old log keeps
its records under the retired name, which the command prints as `now`.

## Disclose

```sh
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl cll checkpoint create --profile NAME   # once the record is appended
capsulectl disclose --profile NAME --root CAPSULE_ID --out BUNDLE.json
capsulectl verify --bundle BUNDLE.json
```

`disclose` and `permalink` open the contents of the record you name only. The
records it cites travel with their proofs, closed, and stderr says how many; a
record's own fields, and a file the named record also holds, travel all the
same, and stderr names by id every record whose header is inside it. To open the
cited records too, give `--closure-depth N` (2 covers a record, what it cites and
what those cite; a `--log store` profile needs at least 1). With a depth given, the command names each other record it opened on
stderr, and with `--out` in `also_opened` on stdout; show the person those names
before the file leaves the machine. A plugin built on a capsulectl older than
v0.1.36 is not handed a plain `disclose` or `permalink` without
`--closure-depth`; a line with a flag of the plugin's own runs, after a sentence
on stderr that the older plugin may also open cited records.

`disclose` writes an Evidence Bundle rooted on CAPSULE_ID that holds the whole
log up to the latest checkpoint, **with the originals of the root**, and of the
records it cites when `--closure-depth` is given, and appends a Capsule recording the
disclosure. Every other record travels as a record that proves membership,
without originals, and `payloads_mode` reads `selected` when that leaves out an
`agent_input` or `agent_output` that `--suppress` does not already withhold. Every
other record still shows its action name, operator, developer and time. A cited
record's originals are carried only when the reference's `DigestAlg` is `SHA-256`,
spelled exactly so. (Only `agent_input` and `agent_output` originals that are still
held are carried, and never those of earlier disclosure records.) Writing the
file sends nothing. Before it leaves the machine, have the person review the
file itself, and get their yes to sending it; list what it opens with:

```sh
jq '.disclosures' BUNDLE.json
```

When the log, or the log its checkpoints are recorded in, is in the newer
`mmr-profile-01` format, as on a new `--log store` profile, readers older than
capsulectl v0.1.27 or actionstate v0.47.0 call the file invalid although it is
not. `disclose` and `bundle` do not say so when they write it: if the person who
gets the file reads it as invalid with such a release, they need to update.

 `--suppress agent_input` or `--suppress agent_output`
withholds that member from all of them. To leave out one record's originals, pass its Capsule ID with
`--payloads selected --withhold-payload CAPSULE_ID` (repeat the flag for more records): that record verifies
as WITHHELD and the rest are disclosed as before (`--suppress` still applies to them); the default `--payloads all` refuses it, as does an id the log does not
hold or a log kept by a plugin that does not support it yet. It refuses when no checkpoint covers the record; the
checkpoint is part of this step and needs the profile's checkpoint key.
`bundle --profile NAME --root CAPSULE_ID --out FILE` writes the same bundle
without originals and records no disclosure.

**On a `--log store` profile the two differ.** `disclose` carries in full only
the root, and with `--closure-depth` the records it cites; the others travel as records that prove
membership. Each record it discloses carries its header, which **names the
counterparty it was published for**, and its originals under the
`.extensions` member whose name ends in `/payloads`, unpadded base64url. `--suppress` and
`--attach-input-originals` are refused. `bundle` leaves out the originals and
the headers the store holds beside a record; a record published without a
counterparty carries its header inside itself, so
that header travels in both. `bundle`, like `disclose`, appends a record of its
own. Before sending, show the person the file's `records` and both of these:

```sh
jq '.disclosures' BUNDLE.json
python3 -c 'import base64,json,sys
for name, held in json.load(open(sys.argv[1])).get("extensions",{}).items():
    for v in held.values() if name.endswith("/payloads") else []:
        print(base64.urlsafe_b64decode(v+"==").decode("utf-8","replace"))' BUNDLE.json
```

## Before you send

Some commands send something off the machine. Before each:

1. Copy every file you will send, and the commitment file that names where, into
   a new directory, run the command on those copies and never change them there.
   For `mailbox reply`, the working directory is the one `mailbox inbox` wrote:
   write the reply beside that request's `.event.json` and `.request` and change
   none of them; the command reads its relay there and marks the request
   answered there.
2. Show a person everything that leaves and where it goes, and wait for their
   yes. A `--relay-map` changes where it goes: show the address it maps to.
   Relay messages are not encrypted: the relay and anyone reading it see what
   you send.

   | Command | What leaves | Where |
   |---|---|---|
   | `mailbox ask` | the request file's bytes, the recipient's mailbox public key and a one-time sender key with its signature | the commitment's relays |
   | `mailbox poll` | the request event id (covered by the yes for that request) | the same relays |
   | `mailbox inbox` | your mailbox public key | the relay you name |
   | `mailbox reply` | the reply file's bytes, the request event id, your mailbox public key and signature, and the asker's sender key | the relay the request came from |
   | `countersign request` | the bundle, the window label, the profile's log id, its public key and a signature | the service URL |

3. For `mailbox ask`, `mailbox reply` and `countersign request`, run it as
   `capsulectl record action --profile NAME --name ACTION --payload FILE -- capsulectl ...`,
   FILE being the copy you send, so the record binds those exact bytes. If a
   check holds it (`ask_human`) and a person approves, rerun with exactly the
   same arguments and files, adding only `--approval`.

The command's own result is printed on **stderr**; stdout is `record action`'s
result. For delivery read the former: if it lists any relay in `took`, the
message is out, even if the command then failed because another relay did not
take it, so do not send it again. For the record read the latter: if stderr
says the action ran but its record is not sealed, report `evidence
unavailable`, show the person the request it prints, and on their yes publish it
with `publish` on the same profile; do not rerun the send.

## Ask

One party asks another for evidence over a Nostr mailbox the other party's
evidence commitment names. You need, from the operator or the other party: the
commitment file, and, never read out of the commitment itself, the party's key
(`NODE_KEY`) and the key its log checkpoints are signed with
(`CHECKPOINT_KEY`). Use a profile whose log `capsulectl` keeps. Work in one new
directory for the whole round: copy the commitment into it, write the request
there and run every step below there.

1. Check how to ask. Go on only on verdict `VERIFIED`.

   ```sh
   export CAPSULECTL_JSON=1   # JSON at a terminal too
   capsulectl commitment find --file COMMITMENT.json --node-key NODE_KEY --offline
   ```

   This is not only a read: the first `VERIFIED` run for an unwitnessed party
   saves a checkpoint for each of its streams beside your profiles (`--pin-dir
   DIR` keeps them elsewhere). Later runs report on them in `pin`: read it. A
   line saying an extension was not checked means `VERIFIED` does not show
   that this log extends the saved checkpoint.

2. Write the request to a file. The answer is bound to these exact bytes: one
   line, members sorted, no spaces, **no trailing newline** (`printf '%s'`),
   a `nonce` you have not used before, and a `deadline`: a UTC time still
   ahead, after which you stop waiting (replace `DEADLINE`, for example
   `2027-01-02T12:00:00Z`). This asks for the party's history card, which a party answers to
   anyone. Take two more values from what the commitment says the party offers:

   ```sh
   jq -c '{subjects: .answers.subjects, derivations: .answers.derivations, cards: [((.history_cards // []) + [.history_card // empty])[] | select(.derivation // "" | IN("", "history_card/1", "history_card/2")) | .bytes | @base64d | fromjson | .derivation]}' COMMITMENT.json
   ```

   `SUBJECT` is `checkpoints` if `subjects` lists it, else `full_history`.
   `DERIVATION` is one named in `cards` that `derivations` also lists. If
   there is no such subject or derivation, there is no card to ask for: stop
   and tell the person.

   ```
   {"coverage":{"min_freshness":1},"deadline":"DEADLINE","derivation":"DERIVATION","nonce":"FRESH_NONCE","profile":"evidence-interop/3","subject":{"SUBJECT":null}}
   ```

3. Send it, after "Before you send" above. For a relay on a private network,
   add `--allow-private-network` to `mailbox ask` here and `mailbox poll` in
   step 4, and `--relay-map` too if you reach it at another address than the
   commitment names; poll with the same mapping the yes covered:

   ```sh
   export CAPSULECTL_JSON=1   # JSON at a terminal too
   capsulectl record action --profile NAME --name evidence.ask --payload request.json -- \
     capsulectl mailbox ask --commitment COMMITMENT.json --node-key NODE_KEY --request request.json
   ```

   If its `took` lists a relay, poll with the `request_event_id` it prints on
   stderr. If `took` is empty, delivery is unknown (a relay may have received
   it without confirming): tell the person and do not resend on your own.

4. Collect the answer:

   ```sh
   export CAPSULECTL_JSON=1   # JSON at a terminal too
   capsulectl mailbox poll --commitment COMMITMENT.json --node-key NODE_KEY \
     --request request.json --request-event REQUEST_EVENT_ID --output answer.json
   ```

   `status` is `answered`, `pending` or `absent` (the
   `deadline` passed); the last two exit 3. No polling interval is set: on
   `pending`, tell the person, and poll again every few minutes while a poll
   can still finish before the `deadline`, never in a tight loop. A reply
   counts only if this machine receives it by the `deadline`.
   Go on only with `answered` and
   `outcome` `envelope`, using the file this run names in `output`, never an
   older `answer.json`. A refusal is a signed reply whose `reason` is in that
   file; it holds no evidence. If the result lists `other_replies`, stop and
   show the person every reply: they differ.

5. Verify the answer. Put the request and the answer, byte for byte, in one
   History file and check it with the keys you hold:

   ```sh
   export CAPSULECTL_JSON=1   # JSON at a terminal too
   jq -n --rawfile q request.json --rawfile r answer.json \
     '{history:($q|fromjson|.derivation),request:{media_type:"application/json",octets_text:$q},reply:{media_type:"application/json",octets_text:$r}}' > history.json
   capsulectl verify --history history.json --counterparty-key NODE_KEY --checkpoint-key CHECKPOINT_KEY
   ```

   Only `verdict` `ACCEPTED` (exit 0) is verified evidence.

A relay on a private network needs `--allow-private-network` on `mailbox
ask`, `poll`, `inbox` and `reply`. To reach a relay at another address than
the commitment names, add `--relay-map wss://NAME=ws://HOST:PORT`.

**When you are asked** (also under "Before you send"): `mailbox inbox --mailbox-key FILE --nostr-relay URL
--out-dir DIR` writes each request to a file. Whatever keeps your log produces
the signed answer or refusal: on a `--log store` profile `capsulectl respond`
(above), on a plugin's profile that plugin's `respond`, read from its skill; send it with `mailbox reply --mailbox-key FILE --event
DIR/ID.event.json --reply ANSWER.json`, behind `record action`.

**Countersignature:** `countersign request --profile NAME --service URL
--bundle BUNDLE.json --window LABEL --out SIGNED.json` asks a service to sign
over a bundle with no `disclosures` member (`bundle` writes one on a profile
whose log `capsulectl` keeps), sent as "Before you send" says. `countersign verify --profile NAME --directory
DIRECTORY.json SIGNED.json` checks what came back.
