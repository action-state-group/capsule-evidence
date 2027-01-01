# Changelog

All notable changes to `capsule-evidence` (until 0.22.0 published as `capsule-emit`) are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

### Fixed, breaking (python): a SCRAPI witness record names the entry the service logged

A SCRAPI record's `entry_hash` is now SHA-256 of the signed statement, the entry the service logs (it was the checkpoint digest's hash). A record an earlier release stored is no longer counted and is not carried in a bundle or a record proof; it says so by its own reason, and neither the checkpoint nor the log is invalid because of it. It is not sent again.

- **Breaking:** `register_scrapi` no longer takes `entry_hash`.
- `witness_bindings.rewrite_scrapi_record(ledger_path)` repairs a file or SQL ledger: for each such record it stores a new one made from the kept receipt and the signed statement, and sends nothing.

### Fixed: a SCRAPI witness record carries the Receipt's own positions

`register_scrapi` wrote `leaf_index: 0` and `tree_size: 0` whatever the Receipt said. It now writes the positions of the Receipt's first inclusion proof, and refuses an answer that carries no readable RFC 9162 proof. Sending a ledger's backlog warns with the witness and the reason, and goes on to the later checkpoints (it stops after three such answers in a row). A record written before this keeps its zeros, which differ from its proof's.

### Fixed (capsulectl): a SCRAPI receipt is checked against the statement as registered

The check hashed the checkpoint statement as held, while the service registers it with its unprotected header emptied, so a valid receipt for a checkpoint carrying anything in that header was refused. ([#1194](https://github.com/action-state-group/capsule-evidence/issues/1194))

### Added (rust): a `scrapi+http(s)://` witness entry registers checkpoints with a SCRAPI Transparency Service

`capsule-emit` (Rust) now sends a checkpoint to a SCRAPI service (`POST /entries`) when a witness-list entry is `scrapi+https://host` or `scrapi+http://host`, the same selector the Python package takes; every other entry still goes to a `/checkpoints` witness unchanged. The receipt binds to its checkpoint by SHA-256 of the checkpoint's COSE statement (the leaf a SCRAPI service registers), not by the digest a `/checkpoints` receipt carries, so a SCRAPI receipt is kept in `witness-backfill.jsonl` and read back after a restart; `effective_witnesses_with_cose` is the form that takes the COSE. A store-backed log keys a SCRAPI entry's witness rows `scrapi:https://host`, because `+` is not a CLL identifier character. The Rust crate (0.0.16) requires `checkpointed-local-log` 0.6.2, which carries the `ScrapiClient` it uses. Tested against a local SCRAPI stub only; no real service is contacted.
([#513](https://github.com/action-state-group/capsule-emit/issues/513))

### Changed (Python): the caller says whether an action can be undone

- **Break:** `seal()` refuses an `effect` without `irreversibility_class`: only the caller knows whether its action can be undone. Give `two_way`, `one_way_recoverable`, `one_way_consequential` or `one_way_terminal`, or `None` if you do not know. With `None` the record does not state a class. Records already written verify as before.

  Before: `seal(..., effect={"type": "write_order", "status": "dispatched"})`

  After: `seal(..., effect={"type": "write_order", "status": "dispatched", "irreversibility_class": "two_way"})`
- **Break:** `builder.build_capsule` refuses an effect without `irreversibility_class`, unless you pass `irreversibility_not_stated=True`. It also refuses a `ConstraintRecord` without `blocking=True` or `blocking=False`, which says whether a failed check stops the action.

  Before: `ConstraintRecord(id="spend_cap", result="fail")`

  After: `ConstraintRecord(id="spend_cap", result="fail", blocking=True)`
- The framework adapters, `gate.gate_and_emit`, the `bilateral` calls and the MCP server's `capsule_record` still seal when no class is given: the record does not state one, and a warning names the action once per process. Give an adapter its tools' classes with `irreversibility_classes`; `None` there means you do not know, without a warning.
- `approval.seal_approval` carries the `irreversibility_class` of the action it approves, when that record states one.
- `produce.Effect` takes `irreversibility_class=None` if you do not know the class; the Capsule is then sealed without it.

### Changed (python): an adapter records a refused call as rejected

- **Breaking:** a record with the verdict `blocked` or `denied` whose caller states no decision says `decision: "reject"`. It said `"accept"`. This covers every adapter built on `CapsuleEmitterBase`, `emit_refused` included. The one exception is the Microsoft Agent Framework adapter: a middleware that ends a call may have served it from a cache, so those records stay as they were. A decision the caller states is written as given. Records already written do not change, so a reader that counts refusals still looks at the verdict for older ones (#1563).
- **Breaking:** `emit_refused` needs `approver`; there is no default. Pass `"policy"` when a rule refused, as the record said until now, and `"human"` for a person's no: the record then also has `human_disposed: true`, and `list_pending()` does not list it as open (#1563).

### Changed (Rust, TypeScript): the effect states its class, or that it is not known

- **Break:** Rust `capsule::seal` and `capsule::seal_body` write the effect's `irreversibility_class`. `CapsuleInput` has a new field for it, `effect_irreversibility_class`, and an empty one is refused: only the caller knows whether its action can be undone. These calls sealed records without the member before; records already written verify as before.

  Before: `CapsuleInput { effect_type: "write_order".into(), .. }`

  After: `CapsuleInput { effect_type: "write_order".into(), effect_irreversibility_class: Some("one_way_recoverable".into()), .. }`
- **Break:** Rust `capsule::finish_seal` and the `seal_local_record` calls refuse an `effect` member without a non-empty `irreversibility_class`.
- **Break:** the same Rust calls, and every TypeScript call that builds a Capsule from an `effect` (`build`, `received`, `carry`, `buildComposition`, `seal`) when it is made without type checking, refuse an effect status other than `planned`, `dispatched`, `confirmed`, `failed` or `reverted`. Rust `produce::build`, Go and Python refuse it already.
- A caller that does not know the class says so: `None` in Rust's `CapsuleInput`, null in a local record's or finished body's `effect`, `null` in TypeScript. The record is then sealed without `irreversibility_class`, which a reader takes as "not stated". Leaving the member out is refused.
- **Break:** Rust `produce::Effect::irreversibility_class` is an `Option<String>`. `None` says that you do not know the class; the Capsule is then sealed without it. An empty class, also one left out through `Effect::default()`, is still refused.

  Before: `Effect { irreversibility_class: "two_way".into(), .. }`

  After: `Effect { irreversibility_class: Some("two_way".into()), .. }`

### Changed (python): a record says only what was stated

- **Breaking:** `seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost` refuse an `extra_compute` member named for one they write, such as `action_digest` or `role`, instead of letting it replace theirs (#1457).
- **Breaking:** `build_capsule()` writes no `disposition` block for an `fyi` record given none. Before, it wrote `decision: "accept"`, `approver: "policy"`, `verdict_class: "executed"`, which nobody had stated. A caller who means that states a `disposition`, or passes `default_disposition=True` (#1563).
- **Breaking:** `seal()` refuses an `approver` without a `decision`, also beside a `verdict`. Before, it recorded `decision: "accept"`. State the decision: `seal(payload, decision="accept", approver="human")` (#1600).
- **Breaking:** a `log()` entry has no `disposition` block. Before, it carried `decision: "accept"` and `approver: "policy"`, though `log()` takes neither. Code that reads `disposition` from its own entries must expect none (#1563).
- **Breaking:** the MCP adapter no longer records the JSON-RPC request id: a tool with a `Context` parameter gets no `mcp_request_id`. The id counts only within one session, the Python SDK's `call_tool()` does not return it and a `capsulectl hook` record has the agent host's own call id instead, so it matched neither; no draft defines it as a record member. A program that reads `mcp_request_id` finds it only in records written up to 0.32.0, which stay valid. `mcp_client_id`, `mcp_client_name` and `mcp_client_version` stay. The adapter's page now says what the record holds: the tool name and the digest of the arguments as the tool received them, equal to what was sent only if the server filled in, converted and dropped nothing. It also says why there is no `subject_digest` (#1666).
- `emit_capsule()` of the adapters built on `CapsuleEmitterBase` takes `disposition_authority`, a reference to the grant a policy acted under, and writes it into `disposition.authority` as `seal()` does. When `decision`, `approver` and `verdict` are all passed as `None` it is refused, with the same message as in `seal()` (#1666).

Records already written do not change and still verify. If you use the everyday rules: on the everyday rule set 0.4.0, the changed-account check does not compare with a record without a decision, such as one written with `build_capsule()` and none of these arguments ([actionstate#4166](https://github.com/action-state-group/actionstate/issues/4166)).

### Fixed (`capsule-evidence-store`, Python): receipt times less than a microsecond apart order as Go orders them

- The `received_at` of a held record or a held stamp proof and the `noted_at` of evidence were cut to the microsecond, so two times the store holds in order could compare equal, and a caller that picks the first record could pick another one than in Go. They are still `datetime` values and print as before. One with nanoseconds now compares by all nine stored digits, also after `astimezone`; it is later than a plain `datetime` of the same microsecond, and not equal to it. Arithmetic and `replace` give a time without the nanoseconds. Such a value is a subclass of `datetime`: code that asks for the exact type (`type(t) is datetime`) needs `isinstance`. A store written by Python alone has no such times. (#1630)

### Changed (share-one-action): the recorded line can name the operator

- The recorded line takes an optional `operator=`, the organisation accountable for the app; the setup text says the name goes into the record and to whoever receives it. Nothing is derived when it is left out, and `python -m one_action check` then says `operator: not given` ([#1564](https://github.com/action-state-group/capsule-evidence/issues/1564)).

### Changed: GOVERNANCE.md says the specification is fixed first

A change to how a capsule, a log entry or a checkpoint is built or checked follows the specification; where the code and the specification disagree, the specification is fixed first, in its own repository.

- The anti-slop floor: a count below the baseline is a notice and no longer fails a run, a `//line` directive is refused, and both sides of `--base` are linted with the head's settings.

### Fixed (otelcollector): `otelcol-capsule --version` names the build

- `otelcol-capsule --version` prints the module version the binary was built from, or `dev-<commit>` for a build from a checkout, instead of always `dev`.

### Changed (otelcollector): release set 14

- The OpenTelemetry Collector module takes release set 14: capsule-evidence Go v0.19.0, agent-action-capsule Go v0.39.0 and
  checkpointed-local-log Go v0.18.0. The records it writes keep their content and form, and the record verifier of either
  version reads the records of the other.

### Added (examples): one MCP tool call in Go, from the caller's record to a refusal and retention

`examples/mcp-tool-call-go/` runs one MCP `tools/call` offline with one command: `capsulectl hook` records it on the caller's side, and the other side's evidence book answers three evidence requests over the MCP carriage, with the record's payload, with a signed `policy_declined` and, after the payload was erased under a lapsed retention commitment (the record and its digests stay), with a signed `retention_expired`. The requester verifies each answer offline and records a fourth request, built and recorded but not delivered (a simulated loss), as an absence. The README says what the two sides join on (the tool name and the digest of the arguments) and that the hook record carries no `subject_digest`: that digest covers the caller's `requested_at`, which the tool side does not receive. It also says that a host such as goose records the tool under a name of its own, so the name to compare is the one that was sent. ([#1667](https://github.com/action-state-group/capsule-evidence/issues/1667))

### Added (go/store): a bundle can open its root alone

- `go/store`: `BundleRequest.DiscloseRootOnly` carries the cited records with
  their proofs and keeps their headers and payloads closed, opening the root
  alone. What travels inside a record's capsule still travels (its `Members`,
  and a caller-sealed record's header, listed in `InlineHeaders`, or refused
  with `RefuseInlineHeaders`), as does a payload the root also commits to.

## capsulectl 0.1.35 — 2027-01-01

**If you have a plugin built on the host package (`cli.NewPluginCommand`):** where its `cli.ErrorPhase` returns `before`, a refused request now says that nothing was recorded, changed or sent. Return `other` for a command that may have done any of it before it refuses, before you build with this version (first entry). For the `capsulectl-deal` plugin that is [actionstate#4682](https://github.com/action-state-group/actionstate/issues/4682).

It is built on `capsule-evidence/go` v0.21.1, as 0.1.34 was.

### Changed (capsulectl): a refused request says what was wrong in it, and that nothing was done where that is certain

- The `say` of a request capsulectl refuses was "That step didn't finish. I'll check what happened before I try it again." and "Something in the request was not right.", also when nothing had been done. It now opens with "I didn't do that, and nothing was recorded, changed or sent." where the refusal came before any work:
  - a command or option it does not know, an option without its value or with a malformed one, or a wrong number of arguments;
  - no `--profile`, or one that does not exist, for a command that works on a profile's log;
  - `seal` without `--request` or `--output`, `publish` without `--request`, or a request file that either cannot read;
  - `cll append` without `--capsule`, `cll checkpoint create` without a signing key, `mailbox key new` without `--output`;
  - an `--output` file that is there already, for `mailbox key new`, `http ask` and `http poll`.

  Every other refused request opens with "I couldn't do that the way it was asked. I'll check whether any part of it was done before I try again.", unless a plugin says that the step did happen (`after`, below). ([#1122](https://github.com/action-state-group/capsule-evidence/issues/1122))
- It then names the cause where it has words for it: the option left out, the file that could not be read or is there already, the profile that does not exist, or the missing signing key. Otherwise the second sentence stays "Something in the request was not right." A file is named without its folders. A command or option it does not know, and a file or profile name over 24 characters, are not repeated, since a key may have been pasted there; the `error` member is as before.
- A plugin's command that `cli.ErrorPhase` calls `before` says for a refused request that nothing was recorded, changed or sent; a plugin returns `other` for a command that may have done any of it before it refuses. `after` keeps its opening: the step happened and its record may be incomplete. Failures that are no refused request keep their words, and so do the members, the other texts and the exit codes of the result.
- A wording pack can hold the new `say.error.input.*` lines; for a pack without them the built-in ones are spoken.

### Changed (capsulectl, Dapr): no irreversibility class that is not known

- `capsulectl hook` and `capsulectl import atif` no longer write `irreversibility_class`: neither a hook nor an ATIF file says whether an action can be undone. They wrote `one_way_consequential` for every tool before. Records already written stay valid, and importing the same file again still adds nothing.
- The Dapr adapter leaves `irreversibility_class` out unless you set `Config.IrreversibilityClass`. `DefaultIrreversibilityClass` is now `emit.IrreversibilityNotStated`; it was `one_way_consequential`.
- The Dapr adapter takes `capsule-evidence/go` v0.21.1; it took v0.19.0.

### Added (capsulectl): name an ML-DSA log key for `verify --bundle`

`verify --bundle` had no way to take the public key of an ML-DSA checkpoint, so a
bundle with one, which the current Python package writes with a new key, was INCOMPLETE.
`--trusted-log-key <log_id>=<hex COSE_Key>` names the key for a log, and the
error prints the whole command, unless the log id or an argument is not safe to paste:
then it names the log and the option is added by hand. Get the key from the sender, not
from the file. A profile's `checkpoint.trusted_keys` also takes
an ML-DSA COSE_Key, for that profile's log. `--trusted-cose-key` stays for record
signers. The JSON result has a new member, `checkpoint_key: "same_as_record_signer"`, when
a key you gave verifies both the checkpoint and a record: the verdict can be `VALID`, but
the log vouches for itself, so a program that wants an independent log looks for it.
([#1677](https://github.com/action-state-group/capsule-evidence/issues/1677),
[#1681](https://github.com/action-state-group/capsule-evidence/issues/1681)).

### Fixed (capsulectl): the "Next:" lines at a terminal name a step you can take, as you would type it

- `profile update` names no next step. It named `store init`, also for a profile whose store was made already. (#1685)
- `store init` names no next step. It named `publish`, which needs a request file you may not have. (#1686)
- A "Next:" line, and the lines `profile create --interactive` prints to paste, name the program as you ran it, such as `./capsulectl`. They named `capsulectl`, which the shell doesn't find when it is not on your `PATH`. (#1686)

JSON output does not change.

## go 0.22.0 — 2027-01-01

### Added (go/store): a held record that is no longer as it was received can be put back from its original

A `ReceiveProfile` that also has `Heals` (`HealingProfile`) names the held row that a record given again is the original of, and `Shelf.Receive` puts the record back in that row, with the new `RecordOutcome.Replaced`. The time it was first received and the mark of an answered offer stay, evidence kept before stays, and every held proof that reaches it is checked again once the records before its end are held without a gap. Only the very row the profile judged is replaced, and never one that is as it was received; if the held rows changed meanwhile, or another holds the same record, no record is changed and this one is refused (`ErrRefused`); a stamp proof given in the same call is still taken on its own. A profile without `Heals` sees no change. Go only. ([actionstate#4583](https://github.com/action-state-group/actionstate/issues/4583))

### Fixed (`go/store`): a tick number above 2^63-1 is a tick that was never cut, not a database error

- The `Cadence` calls that take a tick number (`BookEvidence`, `Handover`, `Get`, `StandardHistoryAnchor` and the others) return `ErrNotFound` for it. `Shelf.StampTime` and `StampTimeByKey` give no time and no error, and `StampHost.MemberProofs` no proofs for an `afterTick` like it. All of them returned `uint64 values with high bit set are not supported`. (#1688)

## go 0.21.1, python-store 0.0.18 — 2027-01-01

### Changed (go/store, python-store): the stores compare the checkpoint's `log_id` with the log's own in every case

Reading a Bundle refuses one whose checkpoint states a `log_id` other than the certificate's, also when the checkpoint is unsigned or no given key covers it. The refusal is the one a signed checkpoint already gave. A checkpoint that states no `log_id` is read as before. The Rust store on `main` does the same; no release of the crate has it yet.

### Fixed (`go/store`): a number that is no finished stamp is no longer answered as one

- `Shelf.StampTime` and `StampTimeByKey` give no time for a tree tick, which a status time `{"stamp": n}` can name by mistake. They gave the witnessed time of its checkpoint.
- `Cadence.BookEvidence` refuses a named tick that is not a finished stamp, as `Handover` does: `ErrInvalid`, or `ErrNotFound` for a tick not cut. It returned empty evidence for a tree tick, and every fact for a number past the newest tick. `n` of 0 is unchanged. (#1662)

### Fixed (go/store): a store in a folder with `#`, `?` or `%` in its path

The first migration of a shelf failed with `no such table: shelf_meta` when the path held a `#`, and `OpenSQLiteIndex` opened or created another file than the one named. Both now escape the path. ([#1687](https://github.com/action-state-group/capsule-evidence/issues/1687))

## capsulectl 0.1.34 — 2027-01-01

Also in this release, entered under 0.31.0 and the `capsule-evidence` 0.0.24 heading below: the changes to `capsulectl` there made after 0.1.33. Two of them change what a script sees: `verify` says when a pass leaves something open, and a PR capsule cites what it digests with `acted_on`, so new PR capsules get new ids. For `capsulectl verify --bundle` the next entry replaces the one there on the deal line: the line, the verdict and the exit code are now as it says.

It is built on `capsule-evidence/go` v0.21.1. What that version fixed in the store changes no answer of a `capsulectl` command.

### Changed, breaking (capsulectl): `verify --bundle` answers for the whole file; a part no one checked is no longer a pass ([actionstate#4118](https://github.com/action-state-group/actionstate/issues/4118))

Before: a file with parts `capsulectl` does not read, such as a deal file, printed `"verdict":"VALID"` and exited 0, and only listed those parts as `uninterpreted`. After:

- With the `capsulectl-deal` plugin installed, a deal file is handed to `deal verify --bundle`. When the plugin reports every part checked, the result is a pass, exit 0; its failure is the command's.
- A part no one checked gives `"verdict":"INCOMPLETE"`, the line "Checked in part: ... not checked." and **exit 11**. That is the case without the plugin, with a plugin from before actionstate 0.54.0 (the line says to update it), and for an extension no plugin reads.
- Keys a file declares (`producer-key/v1`, `record-keys/v1`) and carried contents (`*/payloads`) that match their digest and are named by a record count as checked, so an ordinary bundle still exits 0. Carried contents that do not match are "not checked".
- **`not_read` is absent when every part was checked.** Before, a bundle with `producer-key/v1` always had it. A script that reads the list should take a missing one as empty.
- A History card is handed to the `capsulectl-deal` plugin too: a changed card is `"verdict":"INVALID"` and exits 1, an unchanged one is checked in part and exits 11.
- The plugin is asked only when it reads every part that is left, carried contents aside. A deal file that also has a part it does not know exits 11 without running it.

- **Not only deal files.** A bundle with a part nothing checks now exits 11 too: a contract report (`contract-report/v1`: nothing recomputes its figures) and a subject statement of a kind `capsulectl` does not evaluate (`*/subject`), or whose bundle it cannot verify on its own. A program that calls `verify --bundle` should read `verdict` (`INCOMPLETE`) and `not_read` (the kinds), not the exit code alone.

- A subject bundle's statement that it holds every record about its subject (`evidencebook/subject`) is now checked: when it does not agree with the records the file carries, the file is `"verdict":"INVALID"` and **exits 1**, with its own line. At the holder-commitment level the records are compared with the holder's own index.

A failed check still exits 1. A plugin's own `verify` verb is unchanged.

### Fixed: `verify` says in its first line when a witness check failed

When a plugin reports a witness proof that does not verify (`witnessed.status` `failed`), the line now adds "But the witness's proof for it doesn't check, so only its signer vouches for when it was recorded." The verdict and exit code are unchanged. ([#1648](https://github.com/action-state-group/capsule-evidence/issues/1648))

### Deprecated: `capsulectl emit`

- `capsulectl emit` still runs and writes the same output, but it is out of the help and prints one line on standard error. Use `capsulectl seal --request <file> --output <file>`. `emit` will be removed after January 31, 2027.

### Fixed: `cli.PlainForm` no longer keeps commands alive

The form registered for a command is now held by the command, so a process that builds many command trees, such as a plugin's test run, frees them. The exported names and what a person reads are unchanged.

### Added (capsulectl): a loosened plugin folder is closed once the person has agreed

When your home folder, or a folder in it that leads to the plugins, becomes writable by other accounts again, a plugin command can now remove that access and go on. It does so only if you said yes once for that folder: `capsulectl plugin folders --allow DIR`. After a no (`--deny DIR`), the command stops, and `doctor`, `plugin install` and the checkpoint cadence leave the folder alone too. If you haven't answered yet, the command changes nothing, stops and asks you. ([#1631](https://github.com/action-state-group/capsule-evidence/issues/1631))

### Changed (capsulectl): the library is capsule-evidence/go v0.21.0

`capsulectl` took v0.19.0 before. What a user sees:

- **Break:** `capsulectl seal`, `emit` and `publish` refuse a request with verdict `errored` and no effect. The message says which effect to write.
- **Break:** `capsulectl store init` refuses a SQLite or MySQL store that lost some of its artifact tables, and names them. It made them again, empty, before. Restore the store from a backup. A store that has only the two record tables is still upgraded: that is the layout from before the index tables, and no row changes.
- `capsulectl` does not report a retained original as verified when its capsule marks it as a salted pair and it is not one, or carries a mark this version does not know.
- `capsulectl request --response` records a signed refusal whose unsigned `detail` is not text as the refusal it is, prints it without the detail, and says so on stderr. The reply was refused as unreadable before.

### Changed (capsulectl): `disclose` and `permalink` name the other records whose contents they open

Both open the contents of the records the one asked for cites, two steps deep by default, and said nothing about it. They now name each such record on stderr, and `disclose --out` also lists them in `also_opened` in its JSON answer. The help of both commands and the skill's reference say so. What the bundle holds and the default depth are unchanged. ([#1617](https://github.com/action-state-group/capsule-evidence/issues/1617))

### Changed (capsulectl): `ExtensionReader` returns typed structs instead of `map[string]any` (#1531)

In `capsulectl/bundlecheck` and `capsulectl/cli` (re-exported from `capsulectl/internal/bundlecore`), `ExtensionReader.Witnesses`, `ExtensionReader.Read`, `ExtensionReader.Finish`, and `ExtensionContext.Receipts` now use typed structs (`ExtensionEntry`, `ExtensionField`, `ReaderReceipt`, and `WitnessReceipt`) with typed field constructors (`StringField`, `BoolField`, `IntField`, `StringsField`, `JSONField`, and `NewWitnessReceipt`) instead of `map[string]any` and `[]map[string]any`. This is a breaking API change: callers implementing `ExtensionReader` or reading `ExtensionContext.Receipts` must change. Reader `Fields` in the returned report map hold `encoding/json` (`UseNumber`) decoded values (`string`, `bool`, `json.Number`, `[]any`, `map[string]any`, or `nil`); JSON report output is unchanged for maps and scalar values, while structs passed through `JSONField` print with their members in sorted key order rather than struct declaration order.

### Changed

- `capsulectl/cli`: ATIF import, hook records, doctor, profile retire,
  presentation loading, failure results and the HTTP ask manifest build and read their JSON as Go types. Printed and
  recorded bytes are unchanged, and no exported signature changed.

### Changed

- `capsulectl/cli`: `countersign request`, bundling and `disclose` read
  record headers, capsules and disclosure records as Go types. Verdicts and
  written, sealed and sent bytes are unchanged, and no exported signature changed.

### Changed

- `capsulectl/cli`: the check answer's and claim's payloads and the store
  verify result are Go types; their JSON bytes are unchanged. (#1565)

### Changed

- `capsulectl/cli`: the plugin member of `doctor`'s report is a Go type; its
  JSON bytes are unchanged. (#1565)

### Changed (capsulectl): four small things in every run

- `profile show` without a name prints the profile `--profile` selects, or the only one there is; with several and none selected it names them. ([#1646](https://github.com/action-state-group/capsule-evidence/issues/1646))
- `cli.PlainForm` optionally takes the failure fields a plugin's plain form already says in words, so they are not printed twice. ([#1643](https://github.com/action-state-group/capsule-evidence/issues/1643))
- A pinned wording pack that lacks a key now speaks every sentence it holds, with the built-in sentence for each key it lacks; before, the whole built-in pack was used. `doctor` no longer warns about missing keys. ([#1637](https://github.com/action-state-group/capsule-evidence/issues/1637))
- `bundle` and `disclose` no longer print that older readers will call the file invalid, and the `reader_notice` member is gone. A release older than capsulectl v0.1.27 or actionstate v0.47.0 still calls a file from a log in the newer `mmr-profile-01` format invalid although it is not: update it. `cli.OlderReaderNotice` is deprecated. ([#1586](https://github.com/action-state-group/capsule-evidence/issues/1586))

## 0.32.0 — 2026-12-30

**Break:** a `seal()` call that names `action_type="decide"` and gives no `decision`, `approver` or `verdict` now raises `ValueError`. Give one of the three.

For a user of `capsule-evidence` 0.31.0. This version also holds two changes entered under the `capsule-evidence` 0.0.24 heading below: an `errored` record with no effect, or a `planned` or `confirmed` one, is refused; and a person's rejection is not pending.

This version and `capsule-evidence-store` 0.0.17 take `agent-action-capsule` up to 0.31.x (0.31.0 and 0.0.16: below 0.31).

### Changed: `capsule-evidence verify --bundle` says a checkpoint's signing time can be rounded

The line that names the time now reads "under a checkpoint signed TIME (can be rounded down to the minute)": a cadence stamp is coarsened to the minute, so the time can be earlier than the last record the checkpoint covers. ([actionstate#4325](https://github.com/action-state-group/actionstate/issues/4325))

### Changed: `seal()` states no decision you did not

- A `seal()` call with no `decision`, `approver` or `verdict`, a confirmation included, now writes no `disposition` block and gets `action_type` `fyi`. Such a record no longer carries a verdict, so code that reads `disposition` from its own records must expect the block to be absent. With `disposition_authority` alone the call is refused. A call with a `verdict` and no `decision` still records `decision: "accept"`, `approver: "policy"` for now, until the specification has words for it.

If you use the everyday rules: on the everyday rule set 0.4.0, the changed-account check does not compare with a record without a decision. It compares with the last accepted record for that target that names an account; if there is none, a changed account is not flagged. A caller who wants a record compared with states the decision.

### Changed: holds
**Break:** a new approval on an ended or expired hold, and a negative result, are refused; a hold past its time still counts against the limit.

- Holds are reserved and closed under one lock on the ledger, also across programs that share it.
- A new approval on a hold that has ended, or is past its `expires_at`, is refused. A hold past its time says "the hold expired at <time>; make a new one"; one that ended another way says "hold status: <status>".
- A hold past its time keeps counting against the limit until its result is recorded or someone releases it, so for some users the limit is tighter than before. A refused reserve names each such hold and how to release it.
- A result recorded on a hold already recorded as expired is accepted, marked as arriving after the expiry, and counted.
- A hold's recorded result is zero or more; a negative amount is refused.
- A refused reserve leaves no hold behind, so there is nothing to release, expire or reconcile.
- `release` takes `released_by`, recorded on the release.
- A signer must not write to the same ledger while it signs; such a call is refused.

### Changed: records that declare `digest_alg`
- Breaking: in Python, verification and id computation now refuse a record that declares `digest_alg`, also when it says `SHA-256`; earlier releases computed a SHA-256 id for it. A SHA-256 record leaves the member out. TypeScript already refused such a record. A record with a SHA-384 id is accepted by the Go verifier only.

### Changed: refused holds mark the failed check as blocking

- A refused hold reserve or call records its failed constraint with `blocking: true`. Records written before have no `blocking` member and read as they did.

### Added (Python adapters): say once which tools can be undone

- Every adapter built on `CapsuleEmitterBase`, and the agentgateway server, take `irreversibility_classes`, a class per effect type, such as `{"update_draft": "two_way", "send_payment": "one_way_consequential"}`. Each record of that type states it as the effect's `irreversibility_class`. Where an adapter writes no effect for a finished call (`LangChainCapsuleEmitter`, CrewAI's `wrap`, MCP's `capture`, ADK without `effects`), a named tool gets one with status `dispatched`. A tool that is not named is recorded as before. See `docs/adapters/README.md`.

### Added (Python): say whether an action can be undone

- `gate.gate_and_emit`, `bilateral.seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost`, and the MCP server's `capsule_record` tool take `irreversibility_class`, such as `"two_way"` or `"one_way_consequential"`, and write it to the record's effect. Left out, the record is the same as before.

- `capsule-evidence verify --store` says when a ledger with no records has a signing or public key file of its name beside it: "empty or not found, but FILE is beside it: records may have been sealed here before and lost. Restore the ledger from a copy, or ask its owner before sealing a new one here", in the line and in the failure object's `error`, so a lost ledger is not read as a first run (actionstate#4277).

## capsule-evidence 0.0.25, capsule-evidence-store 0.0.11 — 2026-12-30

### Changed

- **Break:** Rust `capsule::seal` and `capsule::seal_body` write the effect's `irreversibility_class`. `CapsuleInput` has a new field for it, `effect_irreversibility_class`, and an empty one is refused: only the caller knows whether its action can be undone. These calls sealed records without the member before; records already written verify as before.

  Before: `CapsuleInput { effect_type: "write_order".into(), .. }`

  After: `CapsuleInput { effect_type: "write_order".into(), effect_irreversibility_class: "one_way_recoverable".into(), .. }`
- **Break:** Rust `capsule::finish_seal` and the `seal_local_record` calls refuse an `effect` member without a non-empty `irreversibility_class`.
- **Break:** the same Rust calls, and every TypeScript call that builds a Capsule from an `effect` (`build`, `received`, `carry`, `buildComposition`, `seal`) when it is made without type checking, refuse an effect status other than `planned`, `dispatched`, `confirmed`, `failed` or `reverted`. Rust `produce::build`, Go and Python refuse it already.

### Added (rust): book entries carry Capsule members

- **Breaking:** book entries carry further Capsule members, as Go's `Entry.Members` does ([actionstate#857](https://github.com/action-state-group/actionstate/issues/857)). `BookEntry` gains `members`, so a struct literal must name it (or end with `..BookEntry::new(..)`). The Capsule's id and signature cover the members, the header does not; `seal::seal_record_with_members` seals them and `SealedRecord::verify` reads them back. `Shelf::seal_sent` refuses an entry that sets them.

### Changed: records that declare `digest_alg` (Rust)
- Breaking: `capsule-evidence` and `capsule-evidence-store` now refuse a record that declares `digest_alg`, also when it says `SHA-256`; a SHA-256 record leaves the member out. Each crate's `JcsError` gains the variant `UnsupportedDigestAlg`.

## ts 0.6.0 — 2026-12-30

The TypeScript changes are in the entries under the `capsule-evidence` 0.0.25 heading above (an effect's status) and the 0.0.24 heading below (an `errored` record).

## go 0.21.0 — 2026-12-29

The Go module at this tag also holds changes entered below: `Build` refuses an `errored` record with no effect, or with a `planned` or `confirmed` one; the store records a signed refusal whose unsigned `detail` cannot be read, and names it under `unread`; and `pad_bucket` does not pad a log of book facts.

For users of the Python `seal()` change entered above: on the everyday rule set 0.4.0, the changed-account check does not compare with a record without a decision. It compares with the last accepted record for that target that names an account; if there is none, a changed account is not flagged. A caller who wants a record compared with states the decision.

### Added (Go): say that the irreversibility class is not known

- `emit.IrreversibilityNotStated`: set `Effect.IrreversibilityClass` to it if you do not know whether the action can be undone. The Capsule is then sealed without `irreversibility_class`. An empty class is still refused.

### Fixed (go): the ACP and UCP adapters give the same failure detail for the same input

Schema failures and unknown property names are now listed in a fixed order. No check status changes. ([#1554](https://github.com/action-state-group/capsule-evidence/issues/1554))

### Changed (go): the record-proofs readers read a decoded file member by member

No answer or byte changes. `go/store/proofs` drops nine anti-slop findings. ([#1566](https://github.com/action-state-group/capsule-evidence/issues/1566))

### Docs (go): what `WithCNSA2` gives

`WithCNSA2` makes the `kid` SHA-384. Capsule ids and other digests stay SHA-256, so a record signed with it is not a CNSA 2.0 profile record. No behaviour changes.

## capsule-evidence 0.0.24, capsule-evidence-store 0.0.10, capsule-evidence-artifact 0.0.11 — 2026-12-29

### Changed

- **Break:** a record with verdict `errored` and no effect, or a `planned` or `confirmed` effect (draft -07 5.5.2 pairs `errored` with `dispatched_unconfirmed`, which neither derives), is now refused, in Python (`seal`, `build_capsule`, `produce.build`), Go (`Build`), TypeScript (`build`) and Rust (`produce::build`). Nothing is filled in. `seal` also refuses an errored effect with no `status`. An `errored` record may state `dispatched`, `failed` or `reverted`. Records already written read as before.

  Before: `seal(payload, verdict="errored")`

  After: `seal(payload, verdict="errored", effect={"status": "dispatched"})`

  The other calls take the action's own `type` and irreversibility class with `status="dispatched"` and `effect_attestation="runtime_claimed"`; each refusal message shows the call.
- Rust: `assurance.effect_mode` of an `errored` record sealed by `seal_local_record_with_options` (and the calls that pass `verdict_class` to it) now follows the effect member, `dispatched_unconfirmed` for a `dispatched` one; it was always `not_applicable`. Only new `errored` records change; records already written verify unchanged.

### Changed (examples): the share-one-action guide covers five places where a first run stopped or guessed

It now says what an app with no sign-in of its own does, when a command or chat records nothing, what a refused ask reads, and which witness directory the viewer needs for a witnessed record. The guide and the starter install 0.31.0 or later and say that the public log ID of a new ledger is random. ([#1564](https://github.com/action-state-group/capsule-evidence/issues/1564))

### Docs: `pad_bucket` does not pad a log of book facts

The descriptions of `cadence.pad_bucket` (`PadBucket`) now say that it pads only the ticks of a shelf that is not yet a log of book facts. A stamp is never padded, so on a shelf whose cadence log records book facts the setting does nothing. No behaviour changes.

### Fixed: `GetCapsule` refuses a padding record

`cli.GetCapsule` and `cli.GetCapsuleWithKeys` returned whatever the artifact store held under an id, including a padding record, which is not a Capsule. They now return an error for one.

### Fixed: a bundle over a log with a padding record verifies

`cli.AssembleBundle` over a log that held a stored padding record failed with `record_identity_invalid`. The bundle now carries such a leaf in `completeness_certificate.non_record_leaves`. A bundle over a log without one is unchanged.

### Fixed: the capsulectl skill exports the JSON switch

The skill now says `export CAPSULECTL_JSON=1`: a variable set without `export` does not reach capsulectl.

### Changed (capsulectl): a PR capsule cites what it digests with `acted_on`

`pr-capsule-request.sh` now writes the registered `citation_purpose` `acted_on` on every reference. `diff_digest`, `ci_result_digest`, `review_digest` and `prompt_digest` are the PR profile's own roles, read from each entry's position and type (`capsulectl/docs/PR-CAPSULE-PROFILE.md`). New capsules get new `capsule_id`s; earlier ones keep their ids, and position and type give their roles too. The new `pr-capsule-check.sh` rejects a references list that does not decode into roles, and the producer runs it on every request it writes. The change is StevenMih's, from capsule-cli#225.

### Changed: `bundle` and `disclose` say which files they wrote

Each file written with `--out` or `--html` is named by one line on stderr, `Wrote PATH.`, at a terminal and captured alike. Stdout and exit codes are unchanged; the plain form at a terminal keeps only its next step.

### Changed: the deal line of `verify --bundle` says the carried contents were not checked

For a deal file with `evidencebook/payloads`, the line now begins "Not checked: the contents this file carries. If one of them was replaced, this tool does not notice." The verdict and the exit code are unchanged.

### Fixed: a person's rejection is not pending

- `list_pending` no longer lists a record in which a person rejected the action; a block by policy stays listed (#210).
- A requester records a signed refusal whose unsigned `detail` cannot be read, and the record names it under `unread` (#1220).

### Changed (rust): agent-action-capsule 0.26, evidence-request 0.15 and checkpointed-local-log 0.19

The three Rust crates take `agent-action-capsule` 0.26.0, `evidence-request` 0.15.0 and `checkpointed-local-log` 0.19.0, so an application that passes types of these crates to them must take the same versions. A record that declares `digest_alg` has no valid signature in these crates, and a backfilled record fails verification when `source_asserted_at` is not a date-time (one without a UTC offset is still accepted) or `imported_at` is not an RFC 3339 date-time ([#1452](https://github.com/action-state-group/capsule-evidence/issues/1452)). A checkpoint of an older book, in the draft -01 claims form, is still read and verifies. A repeated member name is still refused, but the error text is now `repeated object member name`. A checkpoint whose log id is empty gets no signed COSE statement: the log library signs none without an issuer. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

## 0.31.0 — 2026-12-29

### Added: `answer()` on a database ledger

- `answer()` and `answering_public_key()` take `answering_key_path=`, so a `mysql://` or `postgres://` ledger can answer an Evidence Request (#1393).
- The five-minute example's README links the published store (#726).

### Changed (go): a marked `agent_input_digest` commits no record header

A capsule that marks `agent_input_commitment` no longer binds a header by that digest, and a disclosed value under such a record is not read as its header. A record that carries its header inline reads as before.

### Changed (go, capsulectl, ts): take agent-action-capsule go v0.40.0 and ts 0.29.0

The releases whose verifiers follow the commitment mark. The Go module and capsulectl require `agent-action-capsule/go` v0.40.0, and the npm package pins `@action-state-group/agent-action-capsule` 0.29.0.

### Changed (python): require agent-action-capsule 0.30.0

The first release whose verifiers read the commitment mark: an older one reports a bare value under a marked digest as matching.

### Changed: agent-action-capsule 0.30 is allowed

- `capsule-evidence-store` accepts `agent-action-capsule>=0.29.0,<0.31`; `capsule-evidence` requires `>=0.30.0,<0.31`.

### Docs (capsulectl): how to check the hosted countersigner's countersignature

- The README names the list countersign.actionstate.ai publishes for `countersign verify --directory` (#1080, part 2).

### Fixed (capsulectl): refusals that name what to do

- a command run without its input file names the flag or argument (#1529); `doctor --install-check` shows why a plugin was refused (#1314); a check plugin that changed since it was pinned says to pin it again (#1104); a countersign request the service did not accept says why (#1080); disclosing warns about a citation spelled other than SHA-256, which is not followed (#1211).

### Fixed (python): the disclosure file check reads the commitment mark

`verify_disclosure` and `capsule-evidence verify` on a disclosure file compared a disclosed input or output with its digest whatever the record's commitment mark said. A field marked `salted-pair/1` now matches only as its `{"salt", "value"}` pair, and a field under a mark this release does not know is not compared and fails with `disclosure_unchecked`.

### Fixed: a refusal, a check and a few pages

- `ledger view` ties a refusal to a later record of the same call for Dapr Agents and Inspect too (#1490).
- The six-repository diagram in the README is centred (part of #1045).
- The store contract says the MySQL store does not support MariaDB (#1444).
- `adapters/buzz` has our own check of the block/buzz#4179 workflow-step fixture (#1203).
- CI verifies a Python-built bundle with the Go verifier (#1085), and the tests name the leaf format they verify (#1320).

### Added (python, go, ts): a withheld field is committed as a salted pair, marked in the record

- A digest-committed field can be withheld safely: `emit.SealInput.SaltInput`/`SaltOutput` (Go) and `salt_digests=True` or `produce.SealInput.salt_input`/`salt_output` (Python) commit the digest of a `{"salt", "value"}` pair under a new salt per field, mark it `agent_input_commitment`/`agent_output_commitment: "salted-pair/1"`, and return the pair, which the capsule does not hold. `verify_input_digest` takes the pair for a marked field and nothing else.
- A retained original of a marked digest must be the salted pair (Go, Python and TypeScript artifact readers); a mark a reader does not know is not reported verified. `salt_digests` refuses a composition that would mint its own members: seal each member first and keep its pair.
- `seal()`, `log()` and `received()` (Python) refuse an `extra_compute` or `model` member named for a digest or commitment the builder writes, instead of letting it replace what was sealed ([#1457](https://github.com/action-state-group/capsule-evidence/issues/1457)).

Records written with `salt_digests=True` before this release are a third form of their own: the salt is inside the record as `digest_salt`, there is no mark, and the digest is not the JSON-DIGEST of the value, so no verifier checks a shown value against it.

With this release, a Python program that already passes `salt_digests=True` writes the pair form. A reader shows the value inside a marked pair from the `agent-action-capsule` release that carries [agent-action-capsule#1240](https://github.com/action-state-group/agent-action-capsule/pull/1240); a reader built on an earlier one shows the whole `{"salt", "value"}` pair.

### Changed (adapters): the Dapr adapter's libraries

`adapters/dapr` takes `capsule-evidence/go` v0.19.0 and, through it, `agent-action-capsule/go` v0.39.0 (v0.40.0 with the commitment mark). Its two committed examples export and verify with the same output as before. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

### Fixed: what a witness is sent, and four stops in the share-one-action starter

The public log page and the READMEs now say that for an ML-DSA key the witness is sent the public key, and that the public witness serves it by key id. Nothing about what is sent has changed. The starter's page fetches `guide/` in one command, covers an app with no current user, and says why the signature row shows `–`.

([#1425](https://github.com/action-state-group/capsule-evidence/issues/1425))

### Added: an anti-slop floor on the Go code (CI)

- CI: anti-slop-go runs on the Go code against a baseline that may only fall, and a check fails when code that moved to another repository comes back.

### Changed (python): a shorter first-use notice when no witness is configured

It says the same things in fewer words. ([#1259](https://github.com/action-state-group/capsule-evidence/issues/1259))

### Changed (python, capsulectl): a pass that leaves something open says so (#1492, #1497)

- `verify --bundle --json` and `capsulectl verify --bundle` name, in a new member `not_independently_verified`, the checks that pass but rest on a checkpoint in the earlier form. The member is present only when there is one. `verdict`, `proven`, `status`, `findings` and the exit code are unchanged.
- `verify --store` says, on the line of an `errored` record that states no effect, that whether the action took effect is not known. `verify --bundle --json` adds `errored_effect_unknown` to that record's `messages`. Verdicts and exit codes are unchanged.

### Fixed (artifact stores, Go, Python, Rust, TypeScript): `init` refuses a SQLite or MySQL store that lost a table

`init` made a missing table again, empty, and answered no error, so lost content was not noticed. It now refuses (`invalid`), naming the missing tables, unless the store has no artifact table, all of them, or only the two record tables of the layout before the index tables, which it upgrades without touching rows. PostgreSQL already refused. A Python or Rust SQLite or MySQL ledger opened to provision (`create`, the default) refuses such a store, naming the missing tables. The order `find` returns records put inside one transaction is now said to be undefined. ([#1415](https://github.com/action-state-group/capsule-evidence/issues/1415))

### Fixed (python): a refused float's path names one field

`{"a.b": 1.5}` and `{"a": {"b": 1.5}}` were both reported as `a.b`, and an empty key as an empty path. A key that is empty or holds `.`, `[` or `]` is now bracket-quoted (`["a.b"]`). ([#1285](https://github.com/action-state-group/capsule-evidence/issues/1285))

### Fixed (python-store): the checkpoint of an empty log is read, as the Go store does

`read_checkpoint` refused a signed checkpoint with `log_size` 0 and a zero-length commitment. It now reads it, in either claims form. Neither store signs one before its first record, so only a checkpoint of another program's log was affected. ([#1433](https://github.com/action-state-group/capsule-evidence/issues/1433))

### Fixed (share one action): a chat with its own sign-in can answer (#1519)

- The starter page again lets a chat that signs its user in inside its own process answer by repeating the request: the pasted edit returns before the action, and a test shows the action does not run.
- While `exchange start` waits, the pasted edit refuses to act in a process that lacks the set-up, so a repeated request cannot run the action a second time.
- The page says the app keeps its own sign-in and agent IDs, and that the record replaces nothing.

### Fixed (capsulectl): the guided set-up names one next step (#1480)

- At a terminal, `profile create --interactive` no longer adds "Next: capsulectl store init" after the lines it printed to paste.

### Changed (go): `httpsig` bare items use `BareValue`; `Member.Param` and `SerializeBare` changed (#1535)

In `github.com/action-state-group/capsule-evidence/go/httpsig`, `Member.Param`, `SerializeBare`, `Param.Val`, and `Item.Val` now use the typed `BareValue` struct (`BareKind`, `IntValue`/`StringValue`/`TokenValue`/`BytesValue`/`BoolValue`, and `Kind`/`As*` accessors) instead of `any`. This is a breaking API change: callers of `Member.Param`, `SerializeBare`, `Param.Val`, or `Item.Val` must change to construct and read `BareValue`. `Sign`, `Verify`, `ContentDigest`, and `TargetURI` are unchanged.

### Changed (python): a refused ADK call says that nothing went out (#1485)

- `emit_blocked` and `emit_denied` of the ADK listener now write effect `planned`, typed by the tool's declared effect type or its name, as the other listeners do. Older records keep what they say.

### Fixed: small documentation and help gaps (#1078, #978, #1438, #939)

- `capsulectl verify --history` help states that a `{history, request, reply}` file's messages are `{media_type, octets_text}` objects, and that a printed staple is given unchanged.
- The changelog's `ledger import` sentences say when a checkpoint chain continues or is refused, and name the library in the 0.19.0 note.

### Changed: a new ledger signs checkpoints under a random `log_id` of its own

A directory ledger signed its checkpoints under the SHA-256 of its folder path, and a server ledger under its name, so two ledgers could share one `log_id`, and a witness refused the second (`log_key_mismatch`), and the name of a server ledger was published. A new ledger now takes a random `log_id`, stored in its database; a directory opened at another path takes a new one. A ledger that already exists, and one an import continued a chain into, keeps the `log_id` it had. A database user with table-level grants must be given `SELECT` on the new `capsule_ledger_id` table; on MySQL, a server ledger that has never published refuses to sign until then. To see which one a ledger uses, see [ledgers](../docs/ledger.md#the-checkpoint-log_id). ([#1507](https://github.com/action-state-group/capsule-evidence/issues/1507), [#1520](https://github.com/action-state-group/capsule-evidence/issues/1520))

### Fixed (artifact/jsonl, Go): a contended derived index is left in place, and a damaged one is rebuilt without taking memory from it

`NewIndexed` deleted the shared index on any failed scan, SQLite contention included. Its transactions now take the write lock as they begin, and the file is replaced, one replacer at a time (`<index>.lock`), only when it is damaged: SQLite reports it so, a row does not scan, or an entry is not its record's line. Lengths read from the index no longer size an allocation before they are checked against the file. ([#1244](https://github.com/action-state-group/capsule-evidence/issues/1244))

## capsulectl 0.1.33 — 2026-12-28

For a user of capsulectl 0.1.32: at a terminal, commands now print a few plain lines, with the next command where there is one. What a program reads is unchanged.

### Changed (capsulectl): a terminal gets plain lines, a program gets JSON (#1503)

- Captured output (a pipe, `$( )`, a file) is the same JSON as before, byte for byte, and exit codes are the same.
- At a terminal, `verify --bundle` says in words that no witness receipt was found in the checkpoint's receipt list. The JSON keeps the code `witness_receipt_absent`.
- A program that runs commands inside a terminal gets the JSON, errors included, with `--result-json` or `CAPSULECTL_JSON=1`. The shipped skill and scripts set it.
- A plugin prints plain lines once it is built against capsulectl 0.1.33; until then it prints what it printed before. A plugin registers its own lines with `cli.PlainForm`.

## capsulectl 0.1.32 — 2026-12-28

For a user of capsulectl 0.1.31: the guided set-up now ends with the lines that make a first record and verify it, `verify --profile` checks the log it makes, and an existing PEM key can be used where it is. **This release also takes the new record and log libraries: some records that passed before now fail** (below).

### Changed (capsulectl): agent-action-capsule 0.29 (Go 0.39) and checkpointed-local-log 0.18

The checks of a Capsule are the library's, and its new release follows the Capsule draft -08 in five more rules; [its changelog](https://github.com/action-state-group/agent-action-capsule/blob/main/CHANGELOG.md) lists what passed before and now fails. Such a failure says that the record does not have the form the draft asks for, not that somebody changed it. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

- A record that declares `digest_alg` has no valid signature here, also when it says `SHA-256`. ([#1452](https://github.com/action-state-group/capsule-evidence/issues/1452))
- A book or bundle from an older release, whose checkpoint is in the draft -01 claims form, is still read. `verify --bundle` then reports `checkpoint_earlier_form` and one sentence that says so; `verify` on the book itself passes and does not mention the form. On its own that finding does not lower the verdict; with any other finding, the verdict is what it was.
- `import atif`: a time with second 60 is taken only at the end of a month in UTC; any other is refused, and nothing of the file is imported.
- A backfilled record is refused before it is sealed when its `source_asserted_at` or `imported_at` is not an RFC 3339 date-time. A `source_asserted_at` without a time zone is still taken, exactly as the source gave it: do not add one the source did not state.

### Changed (capsulectl): the guided set-up names the next step (#1480)

- `profile create --interactive` ends with the lines to paste, for the log chosen, from `store init` to a record that verifies. They add one test record to your log.
- `publish --help` and the error for a missing `--request` name `store init`, what the file looks like and `profile create --help`.
- The example in `profile create --help` has no comment line, so it pastes into zsh without an error.

### Changed (capsulectl): `verify --profile` reads a `--log store` profile (#1247)

It checks every record, log position and original, as `store verify` does, and says whether the last checkpoint covers them. Before, it refused and pointed to `bundle` and `verify --bundle`.

### Added (capsulectl): signing keys from a PEM file (#1486)

- `--signing-key-file`, `--checkpoint-signing-key-file` and `key show-public` also read an unencrypted PKCS#8 Ed25519 PEM key, so an existing key is used where it is. An encrypted or non-Ed25519 key is refused with the reason.

## 0.30.0 — 2026-12-28

`capsule-evidence` 0.30.0 and `capsule-evidence-store` 0.0.15, for Python.

**Upgrade from 0.29.1 if you have `agent-action-capsule` 0.29.0, which a fresh install of 0.29.1 gets.** With that pair, `seal()` and `build_capsule()` write these records without an error, and the record then fails verification:

| Record | Verification reports |
| --- | --- |
| Verdict `errored` with an effect that is `planned` or `confirmed` | `verdict_effect_conflict` |
| A `references[]` entry whose digest is not in the form its `digest_alg` fixes, for one of the draft's own artifact types: `SHA-256` not 64 lower-case hex characters, `SHA-384` not 96 | `reference_malformed` |
| A backfilled record whose `source_ref` has such a digest | `provenance_mode_source_ref_malformed` |
| A backfilled record whose `imported_at` equals its `source_asserted_at` | `provenance_time_laundering_shape` |

0.30.0 refuses each of them with an `InvariantError`, and does not sign or write that record. With `seal(who(...), can(...), did(...))` the members made from raw payloads are records of their own: they are written before the composition, and stay when the composition is refused. The framework adapters in this package do not write these records; it takes a direct call with such values.

**If you have such a record,** keep it: do not edit or delete it. The failure says that its form is wrong, not that somebody changed it. Seal a new record of the same action with the right values, and cite the old one with `confirms=<its capsule_id>, relation="follows"`:

- **`errored`:** if the call went out, or if you do not know, use effect status `dispatched`. If it did not go out, it is not `errored`; say what stopped it, for example `blocked`. If you have the confirmed result, the verdict is not `errored`.
- **A digest:** give it in the form its `digest_alg` fixes.
- **Equal times:** `imported_at` is when you imported the record, not the time the source states.

The new record verifies. The old one stays in the log and keeps failing: `capsule-evidence verify --store` still counts it, and `ledger view` shows the new record as following it.

**A cap, so that this does not happen again.** Both packages now ask for `agent-action-capsule` 0.29.x and nothing newer. A stricter release of that library reaches you only with a release of `capsule-evidence` that was tested with it.

**Breaking in this release:** what the adapters record for a call that raised, was refused or did not run (the first two entries), and which records `seal()` refuses (the entry on `agent-action-capsule` 0.29). Records already written stay as they are.

### Changed (python): the OpenAI Agents hooks no longer write `confirmed` for a tool that raised

`OpenAIAgentsCapsuleHooks` recorded a tool that raised, or that ran into its timeout, as `executed` with effect `confirmed`. Except where the next two paragraphs say otherwise, it now records it as `errored` with effect `dispatched`: the call went out; whether it took effect is not known. **Records already written by the hooks can say `confirmed` for a tool that raised or timed out**; their `verdict_note` says that they record a return, not a success. New records do not carry `verdict_note`.

**With tracing disabled, every call that returns from a tool with its own `failure_error_function` now reads `dispatched`**, marked `openai_outcome_unknown`: the SDK gives the hook that function's text in place of the exception, so the listener cannot tell a raise from a result. The call went out; whether it took effect is not known. With the SDK's default error text a raise is recognised and reads `errored`, `dispatched`, and a result keeps `confirmed`; with `failure_error_function=None` the exception reaches the caller. With tracing disabled the same mark is used for a tool with the default error text where the application can replace that text: with a `RunConfig.tool_error_formatter`, or a tool output guardrail on the tool.

With the default `timeout_behavior`, **a call that took as long as its tool's `timeout`** and did not return the SDK's default timeout text gets the same mark from the hooks, even if it finished.

`OpenAIAgentsCapsuleProcessor` records the SDK's default timeout text as `errored` with effect `dispatched`; before, `confirmed`. It cannot see other timeouts by itself. With the hooks in the same process it takes from them what they could not confirm, so the two outcomes of a call no longer disagree on a timeout. With `timeout_behavior="raise_exception"` nothing changes: the processor records `errored`, `dispatched`, and the hooks' `planned` record stands alone, because the SDK does not call the hook. Where tools have a timeout, run both (#1479).

### Changed (python): a call that raised is recorded as `dispatched`, and four adapters no longer lose it

**Breaking for a reader that looks for `failed`.** When a tool raises, the adapters for LangChain, CrewAI, Agno, OpenAI Agents, Microsoft Agent Framework, Strands, LlamaIndex, LiteLLM, NeMo Guardrails and Inspect, and ADK's `emit_errored`, now write the effect status `dispatched`: the call went out; whether it took effect is not known. 0.28.0 and 0.29.x wrote `failed` for an exception, which says that the outcome is known. Records already written keep what they say. The verdict stays `errored` and the derived effect mode stays `dispatched_unconfirmed`. Only the agentgateway adapter still writes `failed`, for a result with `isError: true`, the tool's own report. An error object there is now `dispatched`; agentgateway v1.5.0 and v1.8.1 send none to the adapter.

**A tool that raises now leaves a record** (#1464) with the MCP decorator (also used for Goose), the Dapr Agents decorator, the CrewAI tool wrapper and `LangChainCapsuleEmitter`. Before, it left none. The record has verdict `errored`, effect `dispatched`, the input as it was before the call, the checks that passed when `constraints` are used, and only the exception's type as output. A cancelled async call is recorded the same way; with LangChain only from langchain-core 1.7.5, because an older one does not tell its callbacks of a cancelled call, and `LangChainCapsuleEmitter` then leaves no record. The caller gets the same exception; a record that cannot be sealed is a warning. A read that `seal_reads=False` leaves out stays out, and `KeyboardInterrupt` and `SystemExit` are not recorded.

**The CrewAI tool wrapper** awaits an async tool and records its result; before, it recorded the coroutine at the call. A call with both positional and keyword arguments records all of them by name; before, the positional ones were left out. Other calls keep their recorded input. The Agno listener records a cancelled call too.

**A call that never reached the tool is not recorded as one that went out.**

- Arguments that do not fit the tool leave no record in the four adapters above. For a builtin without a signature, such as `max`, Python does not show that; its call is recorded as `errored`. The LangChain listener keeps only the `planned` record for arguments that LangChain refused.
- The LlamaIndex and Strands listeners keep only the `planned` record for a tool that does not exist. Before, a second record said `errored`.
- The OpenAI Agents listener records a call whose approval was rejected as `blocked` with effect `planned`, marked `openai_approval_rejected`; the SDK reports it for later calls under a standing rejection (`always_reject=True`). Before, it wrote `errored` with effect `failed`; records already written still say so.

**The OpenAI Agents processor no longer writes `confirmed` for a call that did not run.** Records already written by it can say `confirmed` for a call that waited for approval, or that was refused.

- A span that closed with no output and no error is now `dispatched`, marked `openai_span_no_output`: the listener cannot tell whether the call went out. With openai-agents 0.30 or newer a tool that ran and returned nothing stays `confirmed`. **With an older version such a tool now reads `dispatched`**, and so does every call when sensitive data is off.
- A call that a tool input guardrail turned down is `blocked` with effect `planned`, marked `openai_input_guardrail` (openai-agents 0.29 or newer).
- Outcomes carry the model's call id as `openai_tool_call_id` (openai-agents 0.27 or newer), and `capsule-evidence ledger view` points from a record that could not tell to a later one with the same call id, operator, developer and tool.

**Four more adapters no longer count a call that did not run as done.** Records already written by them can say so.

- ADK: a call that waits for a confirmation keeps the verdict `executed` and now has the effect `dispatched`, marked `adk_outcome: "awaiting_confirmation"`; before, nothing told it from a call that was done. A refused one gets a second record, `blocked` with effect `planned`. After a yes, the tool's result is recorded; before, it was left out.
- Microsoft Agent Framework: a call that came back without a result, because another middleware skipped the tool, is `dispatched`, marked `agent_framework_no_result`; before, `confirmed`.
- Agno: a call that came back without a result is `dispatched`, marked `agno_no_result`, when another hook stands between the listener and the tool and may have skipped it; before, `confirmed`. With the listener's hook last, a tool that returned nothing stays `confirmed`.
- agentgateway: a result body that is empty or cannot be read is `dispatched`, marked `ext.agentgateway.result_unreadable`; before, `confirmed`.

`capsule-evidence ledger view` explains `dispatched_unconfirmed` in a line under the table when a row shows it.

### Changed (python, go, capsulectl, ts): agent-action-capsule 0.29 (npm 0.28, Go 0.39) and the next checkpointed-local-log

**Read first: some records that passed before now fail.** The checks of a Capsule are the library's, and its new release follows the Capsule draft -08 in five more rules. [Its changelog](https://github.com/action-state-group/agent-action-capsule/blob/main/CHANGELOG.md) lists what passed before and now fails. A failure of this kind says that the record does not have the form the draft asks for, not that somebody changed it. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

- **A record that declares `digest_alg` has no valid signature in these packages**, also when it says `SHA-256`: they implement the default SHA-256 Capsule, which carries no such member. This holds for `ledger view`, for the check of a disclosure's own record and for `capsulectl`. ([#1452](https://github.com/action-state-group/capsule-evidence/issues/1452))
- **capsulectl:** a book or bundle from an older release, whose checkpoint is in the draft -01 claims form, is still read. `verify --bundle` then reports `checkpoint_earlier_form` and one sentence that says so; `verify` on the book itself passes and does not mention the form. On its own that finding does not lower the verdict; with any other finding, the verdict is what it was.
- **`capsulectl import atif`:** a time with second 60 is taken only at the end of a month in UTC (`2026-12-31T23:59:60Z`), the only place where a leap second can be. Any other one is refused, and as before nothing of the file is imported.
- **Python, Go and capsulectl builders:** a backfilled record is refused before it is sealed when its `source_asserted_at` or `imported_at` is not an RFC 3339 date-time (in Python an `InvariantError`). A `source_asserted_at` without a time zone is still taken, exactly as the source gave it: do not add one the source did not state.
- **Python `seal()` and `build_capsule()`** raise `InvariantError`, and do not write the record, for every record the library's Class 1 check fails. New among them: a verdict that its effect contradicts (`errored` with an effect that was only planned, for example), a malformed `references[]` entry, a malformed `source_ref`, and a backfilled record whose `imported_at` equals its `source_asserted_at`. A `SHA-256` digest of one of the draft's own artifact types must be 64 lower-case hex characters.
- **Python, the library's next release:** it also refuses, when the record is built, an `errored` verdict without an effect, an effect status the draft does not list when the application states the `effect_attestation` itself (without one it is refused already), `failed` as a verdict class, and a constraint name that is not in the draft's form. With 0.29.0 these records are still written.
- **Python, `time_rung="witnessed"`:** the entry that corroborates the source's time now needs a digest in the form its `digest_alg` fixes, whatever its type. With a digest in another form the record is sealed as `self_attested`, with a warning, as it already was when the entry was missing. For one of the draft's own artifact types, a `SHA-256` or `SHA-384` digest in another form is malformed, so the record is refused.
- **TypeScript:** `verifyCapsule` moves from the library's 0.14.0 to 0.28.0 and so takes every Class 1 rule added in between.

**Older records of a failed run.** Before 0.28.0, the CrewAI and LangChain listeners recorded a crew or a chain that failed as `errored` with no effect. Such a record stays valid. `agent-action-capsule verify` 0.29.0 reports it with `errored_effect_unknown`, and `ledger view` now shows `dispatched_unconfirmed`: whether the run took effect, in whole or in part, is not known. Do not read it as "nothing happened". An application that seals `errored` itself must state the effect; the draft requires it.

### Changed (python): a `planned` agentgateway record with no outcome says that it is not known whether the call went out

The agentgateway hook writes `planned` before the gateway forwards a call. When the upstream is lost, the call comes back as a JSON-RPC error, or the client gives up, the gateway tells the hook nothing more, and the record read as a call that did not go out. It may have gone out, and may have taken effect. A call that a later processor refused never went out, and leaves the same record. So a new `planned` record says in itself, under `planned_note`, that unless an outcome is chained to it, it is not known whether the call went out. `capsule-evidence ledger view` prints the same under the table for each such record, **also for records written before this version**, and names an unpaired outcome that may belong to the call (#1475).

### Changed (python): one OpenAI Agents call that the hooks and the processor both recorded reads as one action

With `OpenAIAgentsCapsuleHooks` and `OpenAIAgentsCapsuleProcessor` both on, each tool call leaves two `planned` records and two outcomes (one outcome where the tool has `timeout_behavior="raise_exception"` and runs into its timeout), and nothing said that they are one call. Every record now carries `openai_surface` (`hooks` or `processor`) and, with tracing on, `openai_span_id`, the id of the call's span, which is the same for both. `capsule-evidence ledger view` marks the processor's records of such a call with "same call as" and says to count the call once. Each row keeps its own state; where the two differ, a line names both records and what each says. Records written before this version have no such id and are not joined; count those by the hooks' records (#1482).

### Added (python): `emit_refused` records a tool call that the application refused

Some frameworks do not tell a listener that the application refused a call: when a rejection is given as a paused run resumes, the OpenAI Agents SDK (0.22 to 0.30) reports it to neither a trace processor nor a hook. `emit_refused(action, tool_input, reason=..., call_id=...)` is now on every emitter class and on the `core` of every listener. The record has verdict `blocked` and effect `planned`: the application states that it refused the call before it ran; the listener did not observe it, and the record says so. `OpenAIAgentsCapsuleProcessor.emit_refused` chains it to the record of the paused call (openai-agents 0.27 or newer, on the processor that recorded the pause; the page says when it cannot). `ledger view` names a later record of the same call for OpenAI Agents and ADK only; for other frameworks a refusal and a later run of the same call are not tied together. ADK's `emit_blocked` and `emit_denied` write the same records as before (#1476).

### Changed (python, python-store): `checkpointed-local-log` 0.24 is allowed

`capsule-evidence` and `capsule-evidence-store` accept `checkpointed-local-log` up to 0.24.x. The new release refuses more than 0.23 did; nothing in these packages changes for it. pip installs it only together with `agent-action-capsule` 0.29.0 or newer, because 0.28.0 itself asks for a version below 0.24. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

### Added: a starter to share one checkable action from your own app

[`examples/share-one-action`](examples/share-one-action/) connects a server, a command or a chat, records one test action and shares one record that another party can check without seeing the app's log.

([#1425](https://github.com/action-state-group/capsule-evidence/issues/1425))

## capsulectl 0.1.31 — 2026-12-28

0.1.30 was tagged but not published; its changes are in 0.1.31.

For a user of capsulectl 0.1.29: a log `capsulectl` keeps itself (`--log cll`) is now checkpointed in the draft -04 claims form (read that entry before updating a log that an older reader checks), and the way from the first screen to a first record is shorter.

### Changed (capsulectl): the way from the first screen to a first record (#1471)

- `profile create --interactive` with no `--type` and no `--mysql-*` flag now makes a local directory (`jsonl`) profile and asks for no database. It asks who keeps the log when a log ID is given, and Ctrl-C ends it.
- `profile create --help` describes the command, shows a first record as typed, lists the `--type` values and says what each flag sets; the first screen points to it.
- A failed command at a terminal prints its one line and no JSON error object. A program that reads stdout through a pipe or a file gets the object as before.

### Changed (capsulectl): `--log cll` signs checkpoints in the draft -04 claims form

A log `capsulectl` keeps itself now gets its checkpoints in the claims form of `draft-mih-scitt-checkpointed-local-log-04`, also when it already holds draft -01 ones; its leaves stay as they are, and nothing already signed changes. A reader built on a `checkpointed-local-log` older than Python 0.18, Go 0.10, Rust 0.12 or TypeScript 0.11 reads the new checkpoint as `malformed`, and `capsulectl` 0.1.18 and older call such a file invalid: update it. Do not move such a log back to an earlier `capsulectl`, which signs -01 after -04. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

### Fixed (capsulectl): the guided set-up ends in a profile that can record (#1471)

- `profile create --interactive` for a local directory asks for a signing key file: name one, or press Enter and new keys are made beside the profile (mode 0600, never over an existing file). The checkpoint key is made the same way.
- A wrong answer is asked again, and the earlier answers are kept. The records directory is saved by its full path.
- The example in `profile create --help` goes on to show and verify, and says to keep the `.seed` files private.

## 0.29.1 — 2026-12-28

For a user of `capsule-evidence` 0.29.0. Three faults fixed in the Python framework adapters; nothing else changed, and no other package is released with it.

- **Recorded input:** a tool that changes its argument no longer changes the recorded input.
- **Google ADK:** a call that a guard refused has the refusal's record only, no `executed` one. The event tap needs the call's `function_call_id` for this.
- **MCP with `constraints`:** an iterator inside a Pydantic model reaches the tool unread.

You have to change your code only with ADK: wire `before_tool_callback` or `guard` beside `after_tool_callback`, after any callback of yours that changes the arguments. With `after_tool_callback` alone the recorded input stays as before; the event tap needs nothing.

Records already written keep what they say. If you used a guard with ADK, an `executed` record with the same `adk_function_call_id` as a `blocked` or `denied` one may be the refusal recorded twice. The ids alone do not prove it: check such a pair against your own logs before you conclude that the tool did not run.

### Fixed (python): a tool that changes its argument no longer changes the recorded input

The adapters below took the tool's input for the record after the tool had run. When a tool changed an argument in place, such as adding a line to an order, the record's input digest was of the changed argument. It is now of the argument as it was before the call ([#1466](https://github.com/action-state-group/capsule-evidence/issues/1466)). Calls whose tool leaves its arguments alone keep the same digest.

- **MCP** without `constraints` (with them it was right since 0.29.0), **Dapr Agents**, the **CrewAI** tool wrapper and **`LangChainCapsuleEmitter`**: nothing to change in your code.
- **Google ADK:** wire `before_tool_callback=emitter.before_tool_callback` or `emitter.guard(...)` beside `after_tool_callback`, after any callback of yours that changes the arguments; the event tap needs nothing. With `after_tool_callback` alone the record is as before.
- **What is copied:** dicts, lists, tuples and Pydantic models. An argument that cannot be copied, or another object such as a set, is taken as the tool left it, as before, and the record can still fail then. The tool runs either way.
- **An iterator in a Pydantic model** (a field such as `items: Iterable[int]`) reaches the tool unread. In 0.29.0, `constraints` on an MCP tool used it up, and the tool found it empty.

### Fixed (python): a call the ADK guard refused is not also recorded as executed

ADK hands a refusal to the after-callback and the event stream as if it were the tool's answer. With either wired beside `emitter.guard(...)`, `emit_blocked` or `emit_denied`, the refused call got its `blocked` or `denied` record and an `executed` one. It now gets the refusal's record only, except on the event tap for a call without a `function_call_id`, which the tap cannot recognise: use the callbacks there ([#1470](https://github.com/action-state-group/capsule-evidence/issues/1470)). If your own code approves a refused call later under the same id, run it past `guard` or `before_tool_callback` again, so that the run is recorded.

## go 0.19.0 — 2026-12-28

**Breaking: the store signs every checkpoint in the draft -04 form, also on a log in the older format.** The entry "checkpoints are signed in the draft -04 claims form" under 0.29.0 below is in this version too: read it before you update. After this version, do not go back past v0.18.0 on the same log. Nothing was removed from the API, and the module requires the same versions as v0.18.0.

## 0.29.0 — 2026-12-28

For a user of `capsule-evidence` 0.28.0. Two changes can break a program:

- **A limit set with `@emitter.tool(constraints=[...])` now stops the call.** Up to 0.28.0 the tool ran first ([security notice](https://github.com/action-state-group/capsule-evidence/security/advisories/GHSA-7crv-35cq-q5gm)). With `on_block` the caller now gets `GateBlockedError` too, and a check that needs the tool's result has to move. `AmountUnderCap` refuses a call without an `amount`; before, it let it pass.
- **Every checkpoint is signed in the draft -04 form, also on an older log.** `capsule-evidence` 0.24.0 and older cannot read such a checkpoint and calls the log or the exported file `INVALID`: "a record was changed, removed or reordered", "the checkpoint does not match its signature". The log is intact; the reader is too old. Update every reader to 0.25.0 or newer first. After this version, do not go back past 0.28.0 on the same log.

Two smaller points for a tool with `constraints`:

- `agent_input_digest` is over the arguments as they were passed in. Before, it was over what the tool had left of them. To check it later, keep the original arguments, not an object the tool has changed.
- A call that gives one name twice, such as `pay(5, amount=9999)` for `def pay(amount, /, **more)`, raises `TypeError` and does not reach the tool, the record or `on_block`. Rename the extra keyword, and keep the name `amount` for the value the tool really pays.

Some digests differ from the ones 0.28.0 wrote for the same value: of a payload with a tuple, a date or an object, and salted ones. With the shelf package, take `capsule-evidence-store` 0.0.14: 0.0.13 does not install beside this version.

`agent-action-capsule` 0.28 or newer is still enough. An entry that also names Go or Rust covers changes to those packages, which are released under their own tags.

### Changed (python): a failed check on an MCP tool stops the call

**Breaking.** The checks given as `@emitter.tool(constraints=[...])` of the MCP adapter now run before the tool. When one fails or raises, the tool is not called. Up to 0.28.0 the tool ran first and the checks followed, so a limit set there did not stop a payment ([security notice](https://github.com/action-state-group/capsule-evidence/security/advisories/GHSA-7crv-35cq-q5gm), [#1463](https://github.com/action-state-group/capsule-evidence/issues/1463)).

- **The record:** a stopped call is sealed as `blocked`, `decision` `reject`, effect `planned`, with the failed check in `gate_checks`. It is sealed before `on_block` runs and before `GateBlockedError` is raised. If it cannot be sealed, that is a warning, and the call stays stopped.
- **With `on_block`:** the caller now gets `GateBlockedError` too, after the callback. Before, it got the tool's result; now there is none. Code that relied on `on_block` to go on has to catch the error.
- **Checks that need the tool's result:** a check gets `None` as the output. Move such a check to `gate_and_emit(..., ran=True)` after the tool.
- **Reads:** the checks also run for a tool with `action_type="fyi"` under `seal_reads=False`, which skipped them. A refusal is recorded; a call that passes is not.
- **Arguments:** a check also sees the members of a `**` parameter by name.
- **`AmountUnderCap`** refuses inputs without an `amount`, in `gate_and_emit` too. Before, it read a missing amount as 0 and passed, also when the amount was nested in another input. A tool that takes its amount nested or under another name now needs its own check.

### Changed (python, go/store, python-store, rust/capsule-emit-store, rust/capsule-emit): checkpoints are signed in the draft -04 claims form

**Read first.** A checkpoint written by this release reads `malformed` in `capsule-evidence` 0.24.0 and older, and in anything on a `checkpointed-local-log` older than Python 0.18, Go 0.10, Rust 0.12 or TypeScript 0.11. That is not a sign of tampering and the log is intact: the reader is older than the checkpoint. Update it to `capsule-evidence` 0.25.0 or newer. `pip show capsule-evidence checkpointed-local-log` says which versions a Python reader has.

Every checkpoint these writers cut is now in the claims form of `draft-mih-scitt-checkpointed-local-log-04`, also on a log in the older format, whose leaves stay as they are. On such a file, a current verifier shows coverage and each record's place in the log as plain passes instead of `EARLIER FORM`. Checkpoints already signed in the draft -01 form stay readable. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

**Behaviour change for Evidence Requests.** A requester now accepts a checkpoint-history answer from a log in the older format when every checkpoint in it is in the -04 form. A history that still holds a -01 checkpoint fails as before, an answer about one record of such a log fails as before, and these stores still refuse to answer from such a log.

**Do not go back past the previous release** (Python 0.28.0, python-store 0.0.13, crates `capsule-evidence` 0.0.22 and `capsule-evidence-store` 0.0.8). An older writer goes back to the -01 form, and the file store of `capsule-evidence-store` 0.0.7 refuses to open an older-format log whose latest checkpoint is in the -04 form.

`capsulectl --log cll` still signs the -01 form.

<!-- changelog: python/CHANGELOG.md -->
### Fixed (python): every committed digest is plain JCS of the value

A payload holding a value JSON has no type for (a tuple, a date, an object) and a salted digest (`salt_digests=True`) now hash the RFC 8785 bytes of the value, as an unsalted digest of a plain payload does. Before, the first hashed `json.dumps` text, which differs for non-ASCII strings, and the second dropped nulls and empty containers. Digests already sealed do not change. A salted digest over a value with nulls or empty containers differs from the one earlier versions wrote; recompute an old one with the version that wrote it. A value with an integer beyond 2^53 or a broken surrogate is refused, also beside a value JSON has no type for.

The MCP toolset manifest file now holds the bytes `toolset_digest` is over. It differs only for a tool schema with nulls or empty containers, where the old file did not hash to the digest; the digest itself does not change, and the old file is replaced on the next capture of that toolset. A confirmed effect whose only salted digest is `response_digest` now stores `digest_salt`; records already sealed that way cannot be recomputed.

## go 0.18.0 — 2026-12-28

Nothing was removed, and the module requires the same versions as v0.17.0. The entry "a log that has a draft -04 checkpoint keeps that form" under 0.28.0 below is in this version too.

### Fixed (go): the MySQL artifact store reads the row to settle a duplicate index record

On an index-record insert, error 1062 was taken as "already indexed" when its message held `capsule_store_index_records_id` anywhere: in the name of another key, or in the duplicated value. The store now reads the row instead of the message: the same row is already indexed, a different one under the same capsule is an error, and with no row the duplicate is returned. ([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))

### Added (go/store): helpers that read a checkpoint in either claims form

`VerifyCheckpointSignature` and `ParseSignedCheckpoint` accept the draft -01 form as well as the draft -04 one. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

## 0.28.0 — 2026-12-28

For a user of `capsule-evidence` 0.27.0:

- **If you call `gate_and_emit` before you act, pass `ran=False` from this version on.** Left out, the action is taken to have run. An emitter of your own must accept two more arguments.
- The MCP adapter's gate checks after the tool has run, and its records now say so.
- A CrewAI crew or LangChain chain that failed is recorded as failed, with its effect; so is an ADK tool call recorded with `emit_errored`.
- `build_capsule` writes one `spec_version` and, with `tool_name`, the relation `follows` in place of `sequence`. A script that looks for `sequence` looks for both.
- `status` counts records that fail `verify` apart.
- With the shelf package, take `capsule-evidence-store` 0.0.13: 0.0.12 does not install beside this version.

`agent-action-capsule` 0.28 or newer is still enough. An entry that also names Go or Rust covers changes to those packages, which are released under their own tags.

### Fixed (python): a failed gate check is recorded with what happened to the call

`@emitter.tool(constraints=[...])` of the MCP adapter checks after the tool has run. It does not prevent the call; it records which checks failed. A limit set there does not stop a payment. The record of a call whose check failed now says that the call ran: verdict `executed`, effect `dispatched`, decision `reject`, and the failed check in `gate_checks`. It is sealed before `on_block` is called, and also before `GateBlockedError` is raised. If sealing itself fails, `on_block` still runs and the sealing error is raised after it; without `on_block` it is a warning and `GateBlockedError` is raised. So neither of them proves that a record was written.

`gate_and_emit` takes `ran`. **If you call it before acting, pass `ran=False`**: a failed check is then sealed as `blocked` with effect `planned`, and a passed one as a plan, not as `executed`. Left out, the action is taken to have run, and the first failed check warns once per process. An emitter of your own must accept two more keyword arguments of `emit_capsule`: `decision` for a failed check, and `action_type`, with `verdict=None`, for a passed check with `ran=False`.

The bundled checks no longer seal the amount or the vendor they refused: `gate_checks` holds a fixed text, and the reason the caller gets keeps the value. A check that raised is sealed with the exception's type only. **Your own check still has the reason it returns sealed in plain text, unless it declares `recorded_reason`.** `GateBlockedError` now reads "Gate check failed for", because the action may have run.

`ledger view`, the `evidence` comment and the permalink summary show both facts of such a record: `executed, policy refused`. A failed effect reads `failed`; it read `rejected`.

**Records already sealed keep what they say.** One of an earlier version that reads `blocked` with effect `planned` from this gate may be of a call that ran, and by itself it does not show which. Its `gate_checks` may hold the refused amount or vendor in plain text. With no `on_block`, earlier versions wrote no record of such a call. ([#1451](https://github.com/action-state-group/capsule-evidence/pull/1451))

### Fixed (python): a failed CrewAI crew or LangChain chain is recorded with its effect

Both listeners sealed the failure of a whole run as `errored` with no `effect`. The draft does not allow a producer to write that. The record now carries an effect with status `failed`, as the listeners' tool-error records do. Correction, 2026-12-28: this entry said that the draft reads such a record as "nothing was dispatched" and that `agent-action-capsule` 0.29.0 fails it. The draft forbids that reading: whether the run took effect is not known, and 0.29.0 passes the record with the note `errored_effect_unknown`. ([#1446](https://github.com/action-state-group/capsule-evidence/issues/1446))

### Fixed (python): an ADK tool call that raised is recorded as `errored`

`ADKCapsuleEmitter.emit_errored` sealed a tool that raised as `executed` with no effect, so the record read like a successful call. It now seals `errored` with an effect of status `failed`: the effect declared for the tool, or else one typed by the tool's name. Records already sealed keep the old form: an `executed` ADK record with no effect may be of a tool that raised, and by itself it does not show which. A tool error seen only on the event stream is still recorded as `executed`: the event does not say whether the tool raised. The page's `on_tool_error_callback` example is corrected too: it returned a value, which made ADK treat the failure as recovered, and it also recorded tool names the model had made up. ([#1447](https://github.com/action-state-group/capsule-evidence/issues/1447))

### Changed (Python): `status` counts a record that fails `verify` apart

`receipts sealed` counts the records held as capsule that pass `verify`'s checks. The others are reported on their own line, and as `failed_verify` in `--json`. They also no longer count in `records_awaiting_checkpoint` and in the counts by mode and by provenance, so these can go down after the upgrade with no new checkpoint.

### Changed (Python): `build_capsule` follows draft -08 in three places

- `spec_version` is always `draft-mih-scitt-agent-action-capsule-05`; another value is warned about and ignored.
- `time_rung: "witnessed"` without a `corroborates_source_time` reference is built as `self_attested`, with a warning.
- With `tool_name` set, the default chain relation is `follows`, not the legacy `sequence`.

Nothing is newly refused. ([#1436](https://github.com/action-state-group/capsule-evidence/issues/1436))

### Changed (go/store, python, python-store, rust): a log that has a draft -04 checkpoint keeps that form

A log in the older format is still written in the -01 form, as before, until it holds a checkpoint in the -04 form; from then on it is written in -04, and its leaves stay as they are. The writers of this release never move a log there themselves. A named log of `capsule-emit`'s file ledger no longer chains from a checkpoint with no log id. ([#1400](https://github.com/action-state-group/capsule-evidence/issues/1400))

### Changed (Python): each witness line of `status` follows the grade

A witness line says `confirmed` when that witness's receipt covers the latest checkpoint under a key you supplied, as the grade does, and `NOT confirmed` with the reason otherwise. `status` fetches no witness key; `--offline` and `CAPSULE_WITNESS=off` skip only the witness identity read, so the lines `not re-checked` and `valid under its own key only` are gone.

### Changed (Python): `build_capsule` refuses a backfill time that does not verify

With `agent-action-capsule` 0.29.0 or newer, `capsule_evidence.builder.build_capsule` raises `InvariantError`, naming the member, for a backfilled record whose `source_asserted_at` or `imported_at` is not an RFC 3339 date-time: a date alone, a space for the `T`, or an `imported_at` without an offset. Before, such a record was sealed and then failed verification. A `source_asserted_at` without an offset is still sealed as the source gave it. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))

### Changed (examples): the tax audit example reads a record by its id

`examples/nanda-tax-audit`'s auditor looked each transaction up by reading the whole ledger again, so an audit took longer with every record. It now reads and verifies the one record with `SqlLedger.get`; a run of the demo that took minutes takes seconds. The example needs `capsule-evidence` 0.24.0 or newer. ([#1408](https://github.com/action-state-group/capsule-evidence/issues/1408))

### Fixed (Python, Rust): the SQL artifact stores no longer hide errors or lose index records

- SQLite `put` read any constraint violation, a trigger's or a `CHECK`'s included, as an existing record and answered not found. The error now reaches the caller.
- A constraint on `capsule_store_index_records` that refused a record was ignored: `reindex` succeeded and left the record out. Only the (namespace, capsule_id) conflict is skipped now.
- On MySQL under `READ COMMITTED`, concurrent `init_index` or `reindex` could fail with error 1062, or succeed and leave a record unfindable. The declaration row is now created and locked before the index changes.
- `purge` retries a deadlock, as `put` does.
- SQLite's index backfill skips a row whose `record_class` is not text, which `get` reports as corrupt.

([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))

### Fixed (python): `permalink --public-key-file` puts the ML-DSA key in the bundle

- `capsule-evidence permalink FILE.json --public-key-file KEY.pem` now puts the ML-DSA public key in the
  bundle and its link, so the signature can be checked from the file. Without the key it says so in one
  line (#1388).
- A key file that is named but cannot be read or holds no key is now an error, without `--check` too: exit 1 and no link.

### Fixed (python): a server ledger that was never created is no longer called corrupt

Sealing to, or reading, a PostgreSQL or MySQL ledger name nobody had created failed with `cannot open the … ledger: CorruptError`. The `OpenError` now says that the database has no ledger of that name that this user can see, and to check the URL and the name or create the ledger once with `SqlLedger.open(url, name)`. A write still creates no ledger. A ledger that lost its tables, metadata or entries still says `CorruptError`, as does a PostgreSQL URL that names several hosts or a service, where the check could reach another server. ([#1394](https://github.com/action-state-group/capsule-evidence/issues/1394))

## capsulectl 0.1.29 — 2026-12-28

For a user of capsulectl 0.1.28: `--help` opens with four verbs, `ask` and `show` are commands, a plugin can add `check`, and `verify --profile` exits 3, not 1, for a record it could not check. The binary now builds on capsule-evidence `go/v0.16.0`; the fixes in go 0.17.0, below, are not in this release, the store fixes of #1414 and #1185 among them.

**If you use plugins:** A plugin built for capsulectl 0.1.28, one that declares that `core_version`, does not match this release. One that is already installed still runs, with a one-line warning; `plugin install` refuses one unless `--allow-version-mismatch` is given. Update the plugins when their release for 0.1.29 is out.

Also in this release, described under 0.27.0 and go 0.16.0 below:

- `plugin install --release` says what failed, with new exit codes: a failed download of the Sigstore trusted root exits 1, not 8, and a start-up check that times out exits 1, not 2; a plugin now gets 15 seconds to start, not 3 ([#1366](https://github.com/action-state-group/capsule-evidence/pull/1366))
- `bundle` and `disclose` say why an unlisted ML-DSA signature stops them ([#1362](https://github.com/action-state-group/capsule-evidence/pull/1362))
- `presentation build` and `list` name a launcher they left out, for a presentation plugin rebuilt on this release ([#1371](https://github.com/action-state-group/capsule-evidence/pull/1371))
- a step the rules refused says the rules did not allow it, not "Something went wrong on this device", and a failed `verify` gives the built-in wording behind its verdict as its reason ([#1377](https://github.com/action-state-group/capsule-evidence/pull/1377))
- `verify` of a bundle with no history reports the signed time "as of" that time, not "since" ([#1378](https://github.com/action-state-group/capsule-evidence/pull/1378))
- `verify --bundle` on a deal file says what it did not check ([#1403](https://github.com/action-state-group/capsule-evidence/pull/1403))
- the unused z1 fragment codec is removed from the Go API ([#1390](https://github.com/action-state-group/capsule-evidence/pull/1390))
- an answer to an older-version request is not recorded as failed ([#1367](https://github.com/action-state-group/capsule-evidence/pull/1367))

### Added (capsulectl): `capsulectl/bundlecheck`, the import for checking an Evidence Bundle from a program

A Go program that needs only the bundle check no longer has to import `capsulectl/cli`, and with it the command-line program, the database drivers and the signing services. `bundlecheck` exports `DecodeBundleJSON`, `AssessBundleWithKeys`, `PageGateWithKeys`, `ReportRowsShown`, `UnmetClaims`, `SafeError`, `Hint`, `ErrInput`, `ErrBundleInvalid`, `DefaultBundleURL` and the `ExtensionReader` types. `cli` keeps every name it exported, as the same values and types. The check itself moved to `capsulectl/internal/bundlecore`, so there is one copy; `capsulectl verify` prints what it printed before. ([#1382](https://github.com/action-state-group/capsule-evidence/issues/1382))
It also pins `capsule-evidence/go` v0.16.0.

### Changed (capsulectl): `--help` opens with the four verbs; `ask` and `show` are commands

`capsulectl --help` is now one short screen: a first line that says what the tool is for, then record, ask, verify and show, each with the command to run first, then what to set up before you record, ask or show. `capsulectl <verb> --help` lists a verb's commands, and `capsulectl help all` lists every command under its group, installed plugins included (what `--help` used to print). `capsulectl ask` and `capsulectl show` are new and take no argument: they list their verb's commands. In the grouped list `bundle` is under Show, `commitment` and `mailbox` under Ask, `cll checkpoint` under Record, and `key`, `profile`, `store`, `plugin` and `doctor` under a new Set up heading. No command is removed or renamed. `ask` and `show` are now core names: a plugin of either name can no longer be installed or run, and must be renamed. A script that looks for a command in the output of `capsulectl --help` should call `capsulectl help all`. ([actionstate#3840](https://github.com/action-state-group/actionstate/issues/3840))

### Added (capsulectl): a plugin can declare the `check` verb

A plugin's handshake may carry `"verbs": ["check"]` (`PluginMetadata.Verbs`). When one installed plugin does, `capsulectl check` runs that plugin's `check` and the first screen of `--help` shows it; when more than one does, `capsulectl check` is refused and names them. ([actionstate#3840](https://github.com/action-state-group/actionstate/issues/3840))
A launcher named `capsulectl-check` keeps `capsulectl check` for itself, and a `verbs` member that is not an array of strings refuses the plugin's handshake.

### Changed (capsulectl, breaking): `verify --profile` exits 3, not 1, for a record it could not check

A record signed under an ML-DSA key the profile does not list was reported in `failed` with exit 1, like a changed record. It is now in `could_not_check`, and the command exits 3 when nothing failed. The `check`, `reason` and the "Not checked: …" line are the same. Any real failure beside it still exits 1 under its own line.

Who sees a change: a script that reads exit 1, or `failed`, for such a record now gets exit 3 and `could_not_check`. Logs without ML-DSA signatures are not affected. ([#1349](https://github.com/action-state-group/capsule-evidence/issues/1349))

## go 0.17.0 — 2026-12-28

**Upgrade the three modules together.** `go get -u ./...` does. Do not combine `capsule-evidence/go` v0.13.1, v0.14.0, v0.15.0 or v0.16.0 with `checkpointed-local-log/go` v0.17.0 or newer, or with `agent-action-capsule/go` v0.38.0 or newer, which requires it: the program builds, and the store then refuses intact older books as corrupt. This release requires both and reads those books.

**What passed before and now fails or reads differently:**

- A lone surrogate escape, or text that is not valid UTF-8, is refused in a bundle that is built or verified, a record header received, a witness receipt and a field opening. Both were read as U+FFFD. A book that already holds a record with a lone surrogate escape still opens.
- `RecordWindowChain` refuses a chain whose carried receipt holds a lone surrogate escape, which it sealed as U+FFFD, or a repeated member name, of which it sealed only the last value. A book that already holds such a record still opens.
- `sqlledger.RecordFromLine` refuses a line whose `key_id` is not the envelope's when its Ed25519 envelope does not verify, and holds it as an `entry` when it does. It used to drop the `key_id`.
- `VerifyBundle` still verifies a bundle whose checkpoint is in the earlier form of draft -01, with the same claims, and now adds `checkpoint_earlier_form` to its `Findings`, once for each claim that rests on the checkpoint. A program that treats any finding as a failure should allow this one.
- A SQL artifact store returns the database's own error for a failed constraint or trigger, where `Put` returned `artifact.ErrNotFound` or nothing.
- `artifacttest.Run`, the conformance suite for an artifact store of your own, also runs `Purge`, `InitIndex` and `Reindex` concurrently. A store that passed it before may fail: concurrent purges of one record must all succeed, and so must concurrent `InitIndex` calls for the same paths.

No exported name is removed or changed.

### Fixed (go/store, python-store): older books open with checkpointed-local-log/go v0.17

- **Do not combine `capsule-evidence/go` v0.13.1, v0.14.0, v0.15.0 or v0.16.0 with `checkpointed-local-log/go` v0.17.0 or newer, or with `agent-action-capsule/go` v0.38.0 or newer, which requires it.** The program builds, and the Go store then refuses every book that holds a checkpoint in the earlier form of draft -01, such as one written by `capsule-evidence/go` v0.8.0 or v0.11.0: `evidencebook: corrupt: checkpoint signature: This checkpoint is in the earlier form of draft -01 ...`. The book is intact. `capsule-evidence/go` v0.8.0 to v0.13.0 do not build with that log library.
- `capsule-evidence/go` now requires `agent-action-capsule/go` v0.38.0 and `checkpointed-local-log/go` v0.17.0. The Go store reads a checkpoint in either form, in a book, on a shelf and under a witness receipt, and still refuses one whose signature, claims or consistency proof fail. Books written by v0.8.0, v0.11.0, v0.14.0 and v0.15.0 are test fixtures.
- **What was refused and now passes:** both stores read a checkpoint whose log is named by any non-empty text. `draft-mih-scitt-checkpointed-local-log-06` says a verifier must not refuse a checkpoint for the characters in its `iss` and `sub`. A log that either store writes is still named by a CLL identifier. The Go store also reads a checkpoint whose unprotected header, which no signature covers and no check reads, is nested up to 16 levels, two more than before, as the Python store does.

([#1431](https://github.com/action-state-group/capsule-evidence/issues/1431))

### Fixed (go): a mismatched `key_id` is kept, and lone surrogates are refused at the boundaries

- `sqlledger.RecordFromLine` no longer drops a `key_id` that is not the envelope's: the line is held as an
  `entry`, as written, as the Python writer holds it, when its Ed25519 envelope verifies, and is refused
  otherwise (#1243).
- The store refuses a lone surrogate escape, which it read as U+FFFD, in a bundle it builds or verifies, a
  record header received, a witness receipt and a field opening. A book that already holds such a record
  still opens (#1185).

### Fixed (go): `RecordWindowChain` refuses a lone surrogate escape and a repeated member name

A window chain whose carried receipt holds a lone UTF-16 surrogate escape such as `"\ud800"` was sealed with U+FFFD in its place; it is now refused, as is a receipt with a repeated member name, of which only the last value was sealed. A book that already holds such a record still opens. ([#1185](https://github.com/action-state-group/capsule-evidence/issues/1185))

### Fixed (go): an artifact index lists a record that already holds a lone surrogate escape

The stores' writes refuse a lone surrogate escape, but a store may already hold one, and `Get` reads it as U+FFFD. `InitIndex`, `Reindex` and the indexed JSONL store left that record out of `Find` without saying so; they now list it under the values `Get` reads. A SQL store whose index was already built over such a record needs `Reindex` to list it. ([#1185](https://github.com/action-state-group/capsule-evidence/issues/1185))

### Fixed (go): SQL artifact store duplicate detection, purge retries, READ COMMITTED index races, and SQLite backfill

Fixed the Go half of [#1414](https://github.com/action-state-group/capsule-evidence/issues/1414) across the Go SQL artifact stores (`go/artifact/sqlite`, `go/artifact/mysql`, `go/artifact/postgres`, and `go/artifact/internal/index`):

- **SQLite duplicate detection:** `Put` now detects duplicate capsule rows via `ON CONFLICT (namespace,capsule_id) DO NOTHING` and the affected-row count instead of matching every `SQLITE_CONSTRAINT` error, so trigger aborts, trigger `UNIQUE` violations on other tables, and `CHECK`/`NOT NULL`/`FOREIGN KEY` failures are returned as the database reported them instead of falling into the duplicate-read path (`artifact.ErrNotFound` or a false `nil`).
- **Purge transaction options and retry:** `Purge` now runs with the backend's `WriteTxOpts` and `Retry` loop, matching `Put`. PostgreSQL `Purge` explicitly opens at `READ COMMITTED` regardless of the connection pool's default isolation level, and MySQL (`1213`) and PostgreSQL (`40001`, `40P01`) `Purge` retry transient deadlocks and serialization failures.
- **MySQL concurrent `InitIndex` and `Reindex` under `READ COMMITTED`:** `Reindex` now locks and updates an existing `capsule_store_index_paths` row (or inserts one when absent) before deleting rows from `capsule_store_index` and `capsule_store_index_records`, and `InitIndex`/`Reindex` retry duplicate-key (`1062`) races on `capsule_store_index_paths`. Same-path `InitIndex` callers all succeed, different-path `InitIndex` callers see `artifact.ErrConflict`, and concurrent `Reindex` calls serialize without leaving records missing from the winning index.
- **Targeted `capsule_store_index_records` conflict handling:** `Admit` and `backfill` ignore only the `(namespace, capsule_id)` unique conflict on `capsule_store_index_records` (SQLite `ON CONFLICT (namespace,capsule_id) DO NOTHING`, MySQL plain `INSERT` ignoring only `1062` on `capsule_store_index_records_id`, PostgreSQL `ON CONFLICT (namespace,capsule_id) DO NOTHING RETURNING seq`), so `CHECK` constraints, triggers, and unrelated unique keys fail instead of silently dropping records.
- **SQLite index backfill with non-text `record_class`:** `backfill` now inspects `record_class` dynamically on SQLite and leaves out rows whose stored `record_class` is not text, matching how it skips rows with unreadable Capsule bytes while `Get` continues to fail closed with `artifact.ErrCorrupt`.

([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))

## 0.27.0 — 2026-12-27

For a user of `capsule-evidence` 0.26.0: `answer()` is new; `verify --bundle` now says `EARLIER FORM` and `VALID. Not independently verified: coverage, place in the log.` where it printed `PASS` and `VALID` for a checkpoint in the earlier form, and a check that ran and failed is `status: INVALID` with no `error_class`; `agent-action-capsule` must be 0.28 or later and `checkpointed-local-log` 0.23. Entries that name Go, Rust, the store or capsulectl are changes to those packages in the same commit.

### Added (python): `answer()` serves one record of your ledger to an asker your app allows

Call it from the route your app already has; `allow(record_digest)` decides who may see what. See `docs/answer-a-request.md`. ([#1383](https://github.com/action-state-group/capsule-evidence/issues/1383))

### Changed (python): `bundle --record` of the newest record is checkable without `--interval-from`

A scoped `bundle` with `--closure-depth` 0 or unset now adds the range proof itself when one can be built and carries no record beyond the selection (no range can cover a checkpoint stamp or a repeated leaf). Otherwise it writes what it wrote before and names, where a wider range can be built, the `--interval-from` that would add one, and how many other records that discloses. ([#1396](https://github.com/action-state-group/capsule-evidence/issues/1396))

### Fixed (python): `verify --bundle` says when coverage and place in the log are not independently verified

A bundle whose checkpoint is in the earlier form of draft -01, as the ones this package signs still are, read as proven. Its rows now read `EARLIER FORM`, and the last line is `VALID. Not independently verified: coverage, place in the log.` in place of `VALID`; a script that compares that line should read the exit code (still 0) or `--json`, whose fields, statuses and verdict are unchanged. The comment `capsule-evidence evidence` writes for a pull request and the five-minute example say it too. ([#1391](https://github.com/action-state-group/capsule-evidence/issues/1391))

### Fixed (python): `verify --bundle` says why a check failed

The closing result carries a sentence for a changed file, a missing or wrong key, and an unreadable file, with the finding codes; a check that ran is `status: INVALID`, not a fault. ([#1389](https://github.com/action-state-group/capsule-evidence/issues/1389)) A script that told these apart by `error_class: operation_failed` reads the exit code and `status` instead.

### Fixed (python): what a first-time user is told

- `bundle` on a log with no checkpoint says how to cut one. ([#1286](https://github.com/action-state-group/capsule-evidence/issues/1286))
- A signed checkpoint that was not checked is no longer reported as absent. ([#1384](https://github.com/action-state-group/capsule-evidence/issues/1384))
- A damaged ledger error names the record. ([#1385](https://github.com/action-state-group/capsule-evidence/issues/1385))
- The witnessing notice names the log id, the key id and, for ML-DSA, the public key. ([#1386](https://github.com/action-state-group/capsule-evidence/issues/1386))
- The adapters take `witness=False`. ([#1387](https://github.com/action-state-group/capsule-evidence/issues/1387))

### Changed (capsulectl): a failed `plugin install --release` says what failed and whether to run it again

The message now names the step (the download, the attestation check, the Sigstore trusted root, a plugin's start-up check, writing the files) and the cause, such as a timeout or a server's status. After a failed download, or a start-up check that timed out, it says that it is safe to run the same command again; after anything else, that the answer stays the same until the named cause changes. A fault while writing the files is no longer reported as "operation failed ... (sensitive details suppressed)". A failed install still changes no plugin, except when an old file cannot be put back, or a new one removed: then the message says that the install stopped halfway, and names the folder of the old files or the new file.

**If a script runs `plugin install --release` and tests for exit code 8 or 2, update it:** two failures now exit 1. A Sigstore trusted root that could not be downloaded no longer reads as a refusal: exit 1 in place of 8, with `error_class` `no_answer` and `retryable` true. A plugin that gives no answer in time at its start-up check no longer reads as invalid input: exit 1 in place of 2, with `error_class` `operation_failed` and `retryable` true. ([#1275](https://github.com/action-state-group/capsule-evidence/issues/1275))

### Fixed (capsulectl): a plugin that starts slowly on a busy computer is no longer refused

`capsulectl` gave a plugin 3 seconds to answer its start-up check and then refused it, also when nothing was wrong with it. It now waits up to 15 seconds. A plugin that never answers is still stopped. A command that needs it, `plugin install` included, then fails with a message that says that the plugin gave no answer in time, that the computer may be busy and to try again, and with `retryable` true; the message no longer says `signal: killed`. `plugin ls` still succeeds and lists the plugin under `refused` with that reason.

The plugins of one folder are now asked at the same time, in `plugin ls` and when a history card is verified, so several that hang cost one wait. `plugin ls` starts each plugin once, no longer twice. ([#1279](https://github.com/action-state-group/capsule-evidence/issues/1279))

### Fixed (capsulectl): the help says that an answer under another key is noted

The help of `request --responder-key` and the capsulectl skill said such an answer is not recorded. Since 0.1.28 the log notes once that one arrived; the request stays open, as before. ([#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

### Fixed (python-store): older-format checkpoints are read, and an older-version answer is not recorded as failed

- A checkpoint in the draft -01 claims form, which a log in the older format writes, is read by
  checkpointed-local-log's named read where the installed release has one. A release that refuses
  that form by default no longer makes the store refuse its own older-format checkpoints
  ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356)).
- `record_response` refuses, before the reply is read, an answer to a request recorded under a
  version other than `evidence-interop/3` (a request naming none is `evidence-interop/0`) and
  writes nothing, so a valid older answer is no longer recorded as failed
  ([#1245](https://github.com/action-state-group/capsule-evidence/issues/1245)). Answers already
  recorded as failed stay; the record keeps the reply's octets. A refused call keeps no copy, so
  keep the file.

### Fixed (capsulectl): `bundle` and `disclose` say why an unlisted ML-DSA signature stops them

For a record signed under an ML-DSA key the profile does not list, both printed only "operation failed". They now say the signature's key was not resolved and name the command that adds it, and exit 3 (not checked) instead of 1. Nothing is written or recorded, as before. ([#1358](https://github.com/action-state-group/capsule-evidence/issues/1358))

### Fixed (Python and Rust store): an empty `profile`

A request whose `profile` is the empty string is no longer told that it names no profile. It gets the detail any unsupported identifier gets; on a book on an older log, only the older-log detail. Only the unsigned `detail` text changes. (#1313)

### Changed (otelcollector): release set 11

- The OpenTelemetry Collector module takes release set 11: capsule-evidence Go v0.13.0, agent-action-capsule Go v0.34.0 and
  checkpointed-local-log Go v0.11.0.

### Changed (Rust): the crates require the published log and Capsule crates

`capsule-evidence`, `capsule-evidence-artifact` and `capsule-evidence-store` require `agent-action-capsule` 0.23.0. `capsule-evidence` and `capsule-evidence-store` also require `checkpointed-local-log` 0.14.1, and `capsule-evidence-store` requires `evidence-request` 0.13.0. A program that uses types of these crates with ours needs the same versions. The workspace took them from Git commits before, so the crates could not be released. ([#1219](https://github.com/action-state-group/capsule-evidence/issues/1219))

In `capsule-evidence-store`'s bundle check, a record whose ML-DSA signature verifies only under a public key the bundle carries (`record-keys/v1`) is named in `findings` as `producer_signature_unchecked:<capsule_id>` and `record_signer_untrusted:<capsule_id>`, as in Go: the signature is good, and nothing says whose key it is. A bundle whose record signature fails under such a key is now refused with no key given too; before, the signature was only unchecked. ([#1293](https://github.com/action-state-group/capsule-evidence/issues/1293))

### Changed (python-store, breaking): some checkpoints accepted before are now refused

`capsule-evidence-store` now checks each checkpoint with checkpointed-local-log's verifier beside its own reader. Some checkpoints another program wrote, accepted before, are now refused, and the error names the fault; the README lists them under "Checkpoints the store refuses". Checkpoints written by these packages and by `capsulectl` still read, in both log formats.

### Changed: the README leads with `capsulectl`

The quickstart now starts with installing `capsulectl`, recording one action and verifying it; the Python quickstart follows under its own heading. ([#1247](https://github.com/action-state-group/capsule-evidence/issues/1247))

### Fixed (capsulectl): `presentation build` names a plugin launcher it left out

A launcher that failed its start-up check (too slow on a busy computer, or broken) was left out of the page without a word. `DiscoverPresentations` now returns it as a refusal with reason `launcher_refused`, which `presentation build` and `list` print under `plugins_refused`. The page builder is the presentation plugin, so this reaches users with a plugin built on a capsulectl that has the change. ([#1369](https://github.com/action-state-group/capsule-evidence/issues/1369))

### Changed (capsulectl): a refusal by a rule says so, not "Something went wrong on this device"

A step the rules refused gives `The rules did not allow it.` as its reason and says `The rules did not allow that step, so I did not do it.`; a person's refusal and a checker that gave no answer have their own sentences. A failed `verify` gives the line it says as its reason too, and a changed store is called this log. A pinned wording pack without the new keys speaks as before. ([#1090](https://github.com/action-state-group/capsule-evidence/issues/1090))

### Changed (capsulectl): an empty-history file says "as of", not "since"

`verify` of an empty-history file with a signed checkpoint now says `This file shows no history as of <date>.`: a checkpoint cannot show that nothing happened after that time. ([#862](https://github.com/action-state-group/capsule-evidence/issues/862))

### Changed: agent-action-capsule 0.28 and checkpointed-local-log 0.23 (Python packages)

- `capsule-evidence` and `capsule-evidence-store` require `agent-action-capsule` 0.28 and
  `capsule-evidence` requires `checkpointed-local-log` 0.23. That release no longer verifies the draft -01 checkpoint claims
  form by default; agent-action-capsule 0.28 reads it by the named read
  ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356)).
- `capsule-evidence`'s own readers (the SQL and JSONL ledgers, `verify --store`, record proofs, the
  bundle producer and the ledger migration) read a checkpoint in the earlier form, which its writers
  still sign, by the named read. `verify --store` and record proofs say when it is that form.
- `capsule-evidence-store` no longer caps `agent-action-capsule` from above, as `capsule-evidence`
  does not ([#1380](https://github.com/action-state-group/capsule-evidence/issues/1380)).

### Removed (capsulectl): `EncodeFragmentZ1`, `DecodeFragmentAny`, and `FragmentMaxInflated`

Removed the unused `z1.` compressed URL-fragment codec (`capsulectl/cli/fragment_codec.go`), including its three exported identifiers `EncodeFragmentZ1`, `DecodeFragmentAny`, and `FragmentMaxInflated` (reversing the file comment that kept it for a possible future viewer; last commit holding the code: `d5f95cf5dc0a83f22520af226c17a151015f1dbf`). `permalink` and `aacbundle.DecodeFragment` are unchanged.

### Changed: the README links the route from your own agent's log to a report

The quickstart points to actionstate's start page, which goes from a Claude Code session log to a report that opens in a browser. ([#1247](https://github.com/action-state-group/capsule-evidence/issues/1247))

### Changed (capsulectl): `verify --bundle` on a deal file says first what it did not check

A deal file holds records in its `x-deal-v1` part that `verify` does not read, and the line began "Checked: unchanged since it was locked." It now reads, for example: "Not checked: 4 parts of this file that this tool does not read (x-deal-v1, …). For a deal file, run capsulectl deal verify --bundle keep.json, which checks the deal's records (needs capsulectl from actionstate 0.47.0 or newer). Checked: the 4 records this file lists are unchanged since locked." A failed or incomplete check keeps its sentence first and adds the same words. Files with no `x-deal-v1` part read as before. The result also gains `not_read`, additive to `capsule-cli-result/v1`: one `{"kind", "command"}` entry per extension that was not read, `command` only where one reads it (`deal verify` reads the deal part, its sealed report and the other party's half, not the carried payloads) (naming the `--bundle` path, or `<file>` for an assessed value), and no field when everything was read. Verdict and exit code are unchanged. ([#1395](https://github.com/action-state-group/capsule-evidence/issues/1395))

## go 0.16.0 — 2026-12-27

No API is removed or changed. One change in behaviour: `go/store`'s `RecordResponse` now refuses an answer to a request recorded under a version other than `evidence-interop/3`, and writes nothing, where it used to record it as failed. Four error messages start in lower case, and the anchor refusals say more, so a program that matches error texts should check them. `go/store` also opens a store and checks a bundle with less repeated work (#1345, #1346, #1347).

### Fixed (go/store and Rust store): an answer to an older-version request is not recorded as failed

A book can hold a request it sent under `evidence-interop/0`, `/1` or `/2` (a request naming no profile is `/0`). Recording its answer checked it as `/3` and recorded `artifact_verification_failed`, the request's one outcome, for good. `RecordResponse` and `record_response` now refuse it by the version's name before the reply is read, and nothing is recorded; keep the reply file, the call keeps no copy. capsulectl v0.1.27 reads answers under `/0` and `/1`; no release reads `/2`. Outcomes already recorded as failed stay as they are, with the reply's octets, so a release that reads that version can still check them. ([#1245](https://github.com/action-state-group/capsule-evidence/issues/1245))

### Changed: four error messages start in lower case

The Go, Python and Rust producers now say `producer envelope signer must use …`, `producer envelope signer does not match public key`, `producer envelope verification failed: …` and `capsule ID must be 64 lowercase hexadecimal characters` (each where that port has the message); the OpenTelemetry Collector exporter's copy changes with them. No record, vector or signed value changes. `staticcheck` now runs with its default checks in `go/` and `go/otelcollector/`. ([#1354](https://github.com/action-state-group/capsule-evidence/issues/1354))

### Changed (go/store, Rust and Python stores): the anchor refusal says what an authenticated anchor takes

A bundle diff refused with "anchor is not authenticated" now adds that it takes a verified checkpoint and passing interval coverage, and that a producer's selection of records is not enough. A subject bundle, which refuses a selection earlier on interval coverage, adds that its checkpoint did not verify. The Go and Rust doc comments of `AnchorAuthenticated` say the same. No behaviour changes. ([#862](https://github.com/action-state-group/capsule-evidence/issues/862))

## go 0.15.0 — 2026-12-26

`go/` requires agent-action-capsule `go/v0.37.0`. It has two breaking changes: the Go package `go/standardhistory` is gone, so a program that imports it stops building until it imports `github.com/action-state-group/actionstate/deal/go/standardhistory`, which has the same exported names; and an Evidence Result whose reconcile claim states a sufficiency its own tallies do not give now fails validation. An empty `profile` is also refused like any unsupported identifier wherever a request is read.

### Fixed (go/store): an empty `profile`

A request whose `profile` is the empty string is no longer told that it names no profile. It gets the detail any unsupported identifier gets; on a book on an older log, only the older-log detail. Only the unsigned `detail` text changes. (#1313)

### Added (Go): keys for a store per counterparty

Go store: `DeriveCounterpartyKeys` derives a record key (Ed25519, and the seed of an ML-DSA one), a checkpoint key, a log id and an operator name for one counterparty from a kept 32-byte secret and a random 16-byte index, with HKDF-SHA256, so that a store per counterparty shares no value with the others; the one secret to back up is the root, and each store's index must be kept too (actionstate#3567). Vectors: `go/store/testdata/counterparty-keys/`. No record format changes.

### Added (Go): a set of stores, one per counterparty

`CounterpartySet` keeps one shelf per counterparty under one directory, each opened under its own derived keys and operator name, and runs through them one by one (actionstate#3567). No record format changes.

### Added (Go): the file of a counterparty store

`Counterparty.ShelfPath` names the SQLite file a store of a `CounterpartySet` is opened on, for a host that keeps its own tables in it (actionstate#3567).

### Fixed (go/store): a recovered panic no longer leaves a transaction open

A panic inside an index or stamp-host transaction, for example in the `RecordSource` given to `SQLiteIndex.Rebuild`, left the transaction open and holding its database connection when the caller recovered; later queries on the index then waited until their context ended. The transaction is now rolled back. ([#1296](https://github.com/action-state-group/capsule-evidence/issues/1296))

### Fixed (go/store): `BookEvidence` reports a row error instead of returning partial evidence

`Cadence.BookEvidence` did not check the error that ended its read of a book's shelf facts, so a failed read returned evidence with some or all facts missing and no error. It now returns that error. ([#1289](https://github.com/action-state-group/capsule-evidence/issues/1289))

## capsulectl 0.1.28 — 2026-12-27

**This version asks and answers Evidence Requests under `evidence-interop/3` only, and a profile whose log an earlier version started stops answering them.** That log uses the older log format. Its records stay readable and verifiable. A `--log store` log that holds no entry yet starts in the new format by itself. Update in this order:

1. Whoever checks your files updates to capsulectl v0.1.27 or later. v0.1.26 and earlier wrongly report a file from a new log as changed after it was locked.
2. Update capsulectl and the actionstate plugins together. actionstate 0.47.0 and earlier write requests of an earlier profile, which this version refuses; the actionstate release after 0.47.0 writes `evidence-interop/3`.
3. If `respond` refuses with "its log uses the older log format", start a new log to answer again. For a profile whose log capsulectl or the standard-history plugin keeps, `capsulectl profile retire NAME --new-log LOG_ID` continues NAME on a new, empty log under the same keys, and the old log stays readable under the retired name. A store that a plugin writes itself, such as a deal profile, is started anew with that plugin; the command's refusal names the steps. To ask or answer under an earlier profile, keep v0.1.27.

**A profile that answers the new requests (`--log store`) writes its log in the new format, `mmr-profile-01`.** capsulectl v0.1.26 or earlier and actionstate v0.45.0 or earlier call a file from such a log invalid. The file is not invalid: update to capsulectl v0.1.27 or actionstate v0.47.0 or later to read it. An earlier capsulectl cannot sign a checkpoint over such a log, so update every program that shares the log first. Your existing logs keep their format, and a new plain log (`--log cll`) starts in the older one.

**`verify --bundle` now checks an ML-DSA record signature under a public key that the bundle carries, and does not trust that key.** Before, such a signature was left unchecked unless you gave the key. Without a trusted key of your own for the signer, a signature that fails is now INVALID (exit 1), and a good one is INCOMPLETE, with `producer_trust` withheld.

New: `verify ucp-checkout` checks a UCP checkout before payment, and a release publishes `THIRD_PARTY_LICENSES.txt`.

This version requires capsule-evidence `go/v0.15.0` (0.1.27 required `go/v0.12.0`). Its other changes are the capsulectl, Go and store entries under go 0.15.0 above and go 0.14.0, 0.26.0 and go 0.13.0 below.

If you installed a wording pack made for capsulectl 0.1.27: until you update the pack, capsulectl 0.1.28 answers in its own standard sentences instead of the pack's, and `doctor` reports one problem. Every check gives the same result.

### Changed (capsulectl): agent-action-capsule `go/v0.37.0`

`capsulectl` requires agent-action-capsule `go/v0.37.0`. It has two breaking changes: the Go package `go/standardhistory` is gone, so a program that imports it stops building until it imports `github.com/action-state-group/actionstate/deal/go/standardhistory`, which has the same exported names; and an Evidence Result whose reconcile claim states a sufficiency its own tallies do not give now fails validation. An empty `profile` is also refused like any unsupported identifier wherever a request is read.

### Fixed (capsulectl): `verify` no longer says more than it checked

`verify --profile` said "unchanged since it was locked" without comparing the checkpoint with the entries. It now recomputes the checkpoint's root from the entries it covers: a mismatch, an unusable checkpoint and a failure only after the last checkpoint are failed checks with their own lines, and a checkpoint signer the profile does not trust is a check not made (exit 3). With no checkpoint, or with entries after the last one, the line says they are not locked. The `checkpoint` member says which. The report, and `cll list` for a log capsulectl keeps, carry `appended_at_note`: the stored time is not checked. An accepted History whose `--receipt` fails now says the receipt shows no witness; the verdict is unchanged. ([#1146](https://github.com/action-state-group/capsule-evidence/issues/1146), [#1156](https://github.com/action-state-group/capsule-evidence/issues/1156), [#1324](https://github.com/action-state-group/capsule-evidence/issues/1324), [#1332](https://github.com/action-state-group/capsule-evidence/issues/1332))

### Fixed (capsulectl): `verify --profile` names an untrusted signer and a record beside an unusable checkpoint

A record signed by a producer the profile does not trust printed "Changed" words. The line now says the signer is not trusted, and whether the record matched the log's store or nothing shows it was changed. An unusable checkpoint beside a record that does not match the store now says both.

### Fixed (capsulectl): `verify --bundle` does not call an unallowed receipt algorithm a changed file

A Bundle that fails only because a witness receipt uses an algorithm the format does not allow said "This file was changed after it was locked." It now says the receipt is of a kind the format does not allow. The verdict, the finding `witness_receipt_invalid` and the exit code are unchanged. ([#1323](https://github.com/action-state-group/capsule-evidence/issues/1323))

### Fixed (capsulectl): `verify --profile` does not call a record changed when its ML-DSA signature was not checked

A record signed under an ML-DSA key the profile does not list read "Changed". The line now says the record was not checked. Findings and the exit code are unchanged. ([#1340](https://github.com/action-state-group/capsule-evidence/issues/1340))

### Changed (capsulectl): a new plain log stays in the older format

A log that capsulectl keeps itself (`--log cll`, SQLite and MySQL included) starts in the older leaf format (`cll-02`), as in every release so far. Released actionstate plugins and capsulectl v0.1.26 or earlier read files from such a log. A log that already has an `mmr-profile-01` leaf keeps it.

A profile that answers the new requests (`--log store`) writes its log in the new format. capsulectl v0.1.26 or earlier and actionstate v0.45.0 or earlier call such a file invalid. The file is not invalid: update to capsulectl v0.1.27 or actionstate v0.47.0 or later to read it.

`bundle` and `disclose` now say this on stderr when they write such a file, and with `--out` also on stdout, as `reader_notice` in a result object. For a file from an older-format log nothing is printed, as before.

### Changed (capsulectl): a request or a History of another profile version is refused with what to do

`capsulectl http ask` and the mailbox commands said only "profile is not supported". They now name the request's profile and the ones supported, and say to update capsulectl for a later version or to write the request again for an earlier one. `capsulectl request` says to leave `profile` out. For a History, a stapled card or a commitment made under an older version, `verify --history` and `commitment find` now also name the last release that reads it, capsulectl v0.1.27. ([#1234](https://github.com/action-state-group/capsule-evidence/issues/1234))

`capsulectl` requires a released capsule-evidence/go, not a commit, and its release check refuses a tag while `go.mod` requires a commit.

### Fixed (capsulectl): a wait that ended after a reply failed verification is no longer reported as no reply

When a reply does not verify and the waiting window then ends, `request --absent-until` writes a record that says `reply_failed_verification`. It now prints that outcome instead of `recorded_absence`. ([#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

### Changed (capsulectl): a refusal for the profile version says who has to update

`respond` and `request --for … --response …` named only the versions that the refusing side supports. When the versions differ, both now also print `next`: which side has to update capsulectl and its plugins before asking again. The signed answer and the exit code are unchanged. ([#1308](https://github.com/action-state-group/capsule-evidence/issues/1308))

## go 0.14.0 — 2026-12-25

`go/v0.14.0` is commit 85bc6af6. Its changes since go 0.13.1 are among the Go and store entries under 0.26.0 below. The one to read before you update: `go/store` asks and answers Evidence Requests under `evidence-interop/3` only, and a book on an older log answers none until it starts a new log.

## 0.26.0 — 2026-12-25

For a user of `capsule-evidence` 0.25.0: `BilateralHandshake` now requires `verify_fn` (breaking); `verify --bundle` no longer trusts an ML-DSA public key the bundle carries; `checkpointed-local-log` must be 0.19.1 or later, below 0.22; a `1.0` or `1e0` read from JSON text is no longer sealed (breaking). Entries that name Go, Rust, the store or capsulectl are changes to those packages in the same commit.

### Changed (go, capsulectl): an ML-DSA key carried by a bundle is never trusted

- Go and `capsulectl` require agent-action-capsule `go/v0.36.0`, which checks an
  ML-DSA record signature under a public key the bundle carries
  (`record-keys/v1`). Such a key is never trusted. `capsulectl verify --bundle`
  with no trusted key, or only others, is INCOMPLETE: `producer_trust` is
  withheld. `record_signers` gives each verified ML-DSA record's `key_source`
  (`caller` or `bundle`) and `producer_trust`. `go/store` `VerifyBundle` and `VerifyBundleWithKeys` accept
  as before and name the record in `Findings` (`producer_signature_unchecked:`,
  as without the block, and `record_signer_untrusted:`).

### Changed, breaking (capsulectl): a new log gets the `mmr-profile-01` leaf

**Taken back before a capsulectl release:** capsulectl 0.1.28 starts a new plain log in `cll-02` (see "a new plain log stays in the older format" there). The rest of this entry holds for a log that has the `mmr-profile-01` leaf.

`capsulectl cll checkpoint create` now writes the `mmr-profile-01` leaf to a new log. A log that already has a `cll-02` leaf keeps it, and `cll verify --proof` accepts a proof from either.

A bundle from a new log is read by agent-action-capsule Go go/v0.34.1, Python 0.26.0, npm 0.24.0 and Rust 0.23.0 or later; earlier readers refuse it.

Update every program that reads or writes a shared log together: an earlier capsulectl cannot open a new log (MySQL, PostgreSQL), read or write it (JSONL), or checkpoint it (SQLite).

An earlier capsulectl (checked with v0.1.27) on such a log prints only `capsulectl: operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)`: on a JSONL log from every command that reads or writes it, on a SQLite log from `cll checkpoint create` when there is something new to checkpoint. On SQLite it can still append records (the newer capsulectl signs them at its next checkpoint), and with nothing pending it reports the existing checkpoint.

### Fixed (python): a refused float names its field, and `BilateralHandshake` says what to pass

`seal()` now names the path of a refused float (`a float at 'lines[1].price'`) and says to send a decimal string. `BilateralHandshake()` without `verify_fn` still raises `TypeError`, now saying what a verifier is. ([#1280](https://github.com/action-state-group/capsule-evidence/issues/1280))

### Changed (python, breaking): `BilateralHandshake` requires `verify_fn`

It defaulted to `no_op_verifier`, which accepts every signature, so code that forgot to pass a verifier recorded bilateral handshakes whose signatures nothing had checked. Pass your verifier; tests can pass `no_op_verifier` explicitly. Reported by thisjody. ([#28](https://github.com/action-state-group/capsule-evidence/issues/28))

### Changed (python): an ML-DSA key carried by a bundle is never trusted

- `verify --bundle` never trusts an ML-DSA public key the bundle itself carries
  (`record-keys/v1`, read by agent-action-capsule's main). A record whose
  signature verifies only under it counts as not checked: INCOMPLETE, or a
  failure under `--require-signature`. `permalink --check` and `bundle` never
  call such a file VALID, and `capsule_evidence_store.subject_bundle.read_bundle`
  names the record in its findings (`record_signer_untrusted:`).

### Changed (python, python-store, buzz adapter): `checkpointed-local-log` 0.20 is allowed

`capsule-evidence` and `capsule-evidence-store` require `checkpointed-local-log>=0.19.1,<0.21` (was `>=0.18.0,<0.20`). 0.20.0 writes a new SHA-256 log with the `mmr-profile-01` leaf unless the writer names one, so the witness log and the Buzz manifest log now name `cll-02`, the leaf they already wrote and read. An evidence book names its own: a log that has entries keeps its leaf, and a new one starts with `mmr-profile-01`.

### Changed (python, python-store): `checkpointed-local-log` 0.21 is allowed

`capsule-evidence` and `capsule-evidence-store` require `checkpointed-local-log>=0.19.1,<0.22` (was `<0.21`), so they install beside 0.21. No code changed.

### Changed (go/store, python-store, rust/capsule-evidence-store): Evidence Requests are answered under `evidence-interop/3`; a book on an older log refuses them

The stores ask, answer and verify under `evidence-interop/3` alone (agent-action-capsule#1023). Its checkpoint and inclusion proof are those of `draft-mih-scitt-checkpointed-local-log-04`, and the answer no longer carries a separate consistency proof item (`cll-consistency-proof`).

**An existing book stops answering.** A log keeps the format it was started in, so a book whose log was started before this release refuses every Evidence Request until its owner starts a new log. The refusal's `detail` says why and what to do: "this book cannot answer evidence-interop/3: its log uses the older log format. Its owner can start a new, empty log (with capsulectl: `capsulectl profile retire NAME --new-log LOG_ID`), and the old log stays readable". Without capsulectl, open a book with a new log id on a new store. The old log can still be read, verified and written to.

**Update the verifiers first.** Whoever checks a book's answers and files must update before that book starts a new log: an earlier verifier reports a file from a new log as changed after it was locked, which is wrong. With capsulectl, v0.1.27 is the first version that checks such files.

**An earlier version cannot write to a new log.** It would add entries in the older format and damage the log, so it is made to refuse: a new log in SQLite or in a JSONL journal carries checkpointed-local-log's mark for its format (checkpointed-local-log#401), and the node store of a new log on Rust's `CllSubstrate` is a directory, which an earlier version cannot open as the file it expects. The mark is written with the log's first checkpoint: until then, let no earlier version write to the new log, or it starts it in the older format. In Python the mark needs checkpointed-local-log 0.19.1, which the released package requires. The errors of an earlier version are `log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it` (SQLite), `unsupported JSONL schema version` and `Is a directory`. An entry an earlier version put into a new SQLite log before it was refused stays pending, and the next checkpoint of a current version takes it in. Older logs are written as before, by every version.

A cadence log started with this release is in the newer format too, so its chain (`Cadence.Chain`) names the leaf format in `cadence.leaf` (`parent.leaf` in a `parent-log-witness/v1` extension). A chain on an older cadence log has no such member, as before.

Requests recorded under an earlier profile still load, so their outcomes can be recorded and their nonces stay used. In Go, `ErrOlderLog` is returned for a manifest or a history card on an older log, and `ProfileIDv1` and `KindCLLConsistencyProof` are gone. In Python `PROFILE_V1` and `KIND_CLL_CONSISTENCY_PROOF` are gone and `refusal_conforming` takes no profile. In Rust `PROFILE_V1` and `Refusal::reason_is_registered_under` are gone, `LogFormat` and `OLDER_LOG_DETAIL` are new, and `answer::answer` and `answer::build` return `AnswerError::OlderLog` on an older log. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))

### Changed (go): `judged_from` is a known citation purpose

The Go module requires agent-action-capsule `go/v0.35.0` (`go/v0.36.0` since the carried-key change above) and checkpointed-local-log `go/v0.13.0`. With them the emitter knows the registered `citation_purpose` value `judged_from` and no longer reports it as unregistered.

### Changed (capsulectl): Evidence Requests use `evidence-interop/3`; `profile retire NAME --new-log LOG_ID` starts a new log

capsulectl asks, answers and verifies under `evidence-interop/3` alone. **A profile you already have stops answering Evidence Requests** when you update, because its log uses the older log format; `respond` prints the refusal's `detail`, which names the command below. The asker's `request --response` prints that text as `unsigned_detail`, because the refusal's signature does not cover it. Its records stay readable and can be verified.

**Update capsulectl and the actionstate plugins together.** A plugin keeps its own logs, so an older plugin goes on as before and answers no `evidence-interop/3` request; it also refuses to make a page from a file of a new log, and calls the file changed. A log the core already keeps (`--log cll`) stays in the older format, which every released version reads, and its pages stay right; a new one starts in the older format too. Update a plugin before you start a new log with it: an older one starts it in the older format.

**Update the verifiers first.** Whoever checks your files needs capsulectl v0.1.27 or later before you start a new log. v0.1.26 and earlier report a file from a new log as changed after it was locked, even when nobody changed it.

**Keep using this version for a new log.** An earlier capsulectl or plugin refuses to sign a checkpoint over a new log and changes nothing that is signed; this holds from the log's first checkpoint on, so sign one with this version (`cll checkpoint create`) before anything earlier touches the log. The earlier one says only `operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)`. Entries it added stay pending until this version's next checkpoint. Your existing profiles keep their older logs, which every version reads and writes.

`capsulectl profile retire NAME --new-log LOG_ID` retires the profile and continues NAME on a new, empty log under the same keys. The old log stays readable under the retired name. It refuses a log id already used and a read-only profile, and does not go with `--move-data`. A store that a plugin writes itself (a deal profile) is started anew with that plugin; the refusal names the steps. The new store is created before anything else changes. When a plugin keeps the log, the plugin creates it last; if that fails, the error names the `store init` command that finishes the job.

A history file, a staple or a `history_card/2` in a commitment made under an earlier profile is refused by that profile's name, never as a changed file or a missing history; a plugin tells it from other input errors with `cli.ErrOlderProfile`. A personal history outcome file with an unknown member is refused. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))

### Changed (go/store, python-store, rust/capsule-evidence-store): a reply that does not verify is noted and the request stays open

An envelope or refusal that is not authenticated for its request, or a reply over the carrier limits, is still refused and is never an outcome. The requester's book now notes it once (`unverified_reply`: sender unknown, the reply's digest when it was read, no octets), and the genuine answer can still be recorded. When a noted request's window runs out, the absence call records `reply_failed_verification` in place of `recorded_absence`, so the book never says that nothing came back. A reply that does not decode cleanly (an HTML error page, a cut-off envelope), or that carries neither `artifact_digest` nor `reason`, is a transport condition and leaves no note. ([#1160](https://github.com/action-state-group/capsule-evidence/issues/1160))

### Changed (Go, Rust): a refused float names its field and what to do

A float in a digest-bearing value is still refused. The error now names the field's path (`float at $.score: ...`), from agent-action-capsule 0.35.1, and says to send a decimal value as a string. An unsafe integer's error names its path too. ([#1204](https://github.com/action-state-group/capsule-evidence/issues/1204))

### Added (go/store): a manifest can list `record_payload/1`

`ManifestOptions.RecordPayload` lists the `record_payload/1` derivation in a book's manifest. Set it on a host that opens payloads (`RespondOptions.OpenPayloads`): the book cannot know that on its own. `MCPOptions.OpenPayloads` and `A2AOptions.OpenPayloads` open payloads over those two carriages, and a server whose manifest lists the derivation without them is refused. The derivation, the kinds of its material and its test vectors now come from agent-action-capsule. ([#1019](https://github.com/action-state-group/capsule-evidence/issues/1019))

### Changed (go/store): a manifest that lists `http` names its request URL

`ManifestOptions.RequestURL` is the absolute `http` or `https` URL a requester sends its requests to. `evidence-interop/3` requires it in a manifest that lists `http`, so `Book.Manifest`, `Book.MCP` and `Book.A2A` refuse options that list `BindingHTTP` without it. **To migrate:** set it to the address your host is reached at. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))

### capsulectl `verify ucp-checkout`: a buyer's check before payment (actionstate#3142)

`capsulectl verify ucp-checkout` checks a UCP checkout that is waiting for payment against the
seller's business profile and the records already fetched, offline, and answers `valid` (exit 0),
`not_valid` (exit 9) or `could_not_tell` (exit 10). `capsule-adapt` exits 0 also when records or
keys are missing; this command does not. In Go: `ucp.Judge`.

### Fixed (capsulectl): a SCRAPI receipt is checked against the statement as registered

The check hashed the checkpoint statement as held, while the service registers it with its unprotected header emptied, so a valid receipt for a checkpoint carrying anything in that header was refused. ([#1194](https://github.com/action-state-group/capsule-evidence/issues/1194))

### Fixed (go): sync JSONL artifact store writes before `Init`, `Put`, and `Purge` return

`go/artifact/jsonl.Store` now calls `(*os.File).Sync` before returning on durable mutations, matching the Python, Rust, and TypeScript JSONL stores: `Init` syncs the newly created file on creation and syncs the resolved parent directory on every call; `Put` syncs the JSONL file on both new appends and idempotent retries (opening read-only outside Windows so confirming an already-held record works on a read-only file) and syncs the resolved parent directory while the store's directory-synced flag is unset (reopened store or after a failed directory sync); write or sync failures truncate and sync the rollback (or, on a sync failure where truncation also fails, index the line including `Find` lookup); `Purge` closes the source handle before rename, flushes and syncs the temporary file before `os.Rename`, resets the directory-synced flag, and syncs the resolved parent directory after the rename. On macOS, `(*os.File).Sync` uses `F_FULLFSYNC` (falling back to `fsync` on `ENOTSUP`). On Windows, directory sync is skipped because `FlushFileBuffers` cannot flush a read-only directory handle, so a power loss on Windows can still undo a newly created file or a purge's rename. `go/store.OpenOriginalsFile`, `OpenOriginalsFileWithOptions`, and `OpenOriginalsFileIndexed` return the JSONL store unwrapped to avoid syncing twice (`SyncedFile` remains for other implementations). The derived index in `indexed.go` is not separately synced: `Put` and `Purge` sync `s.path` before updating or replacing the index (on a reopened store, `catchUp` runs on the first lookup before any sync of `s.path`), `catchUp` checks file size and the SHA-256 of the last covered line via `coveredBy` and rebuilds when the index is missing, the file shrank or rewrote that tail, or `scanNew` fails (a SQLite error from `entryLocked`'s lookup query is returned as-is without rebuilding), and `Get` still verifies every read record fail-closed. ([#384](https://github.com/action-state-group/capsule-evidence/issues/384))

### Added (capsulectl): releases publish a third-party license file

A capsulectl release now also publishes `THIRD_PARTY_LICENSES.txt`, listed in `SHA256SUMS`: the license and notice texts of the Go standard library, every linked module and vendored schema. The release fails when a linked module has no license text. ([#1195](https://github.com/action-state-group/capsule-evidence/issues/1195))

### Fixed (examples): the A2A payment example runs again, and no longer claims to anchor

`examples/a2a-ap2/run_example.py` called `wait_receipt`, which `seal()`'s result does not have, and crashed. Its README said both capsules were anchored to a live transparency log; nothing is sent by default. CI now runs the example. ([#1269](https://github.com/action-state-group/capsule-evidence/issues/1269))

### Fixed (examples): the amaury receipt pack verifies again

The sample ledger's signed records use ML-DSA, whose public key a record does not carry, so the documented command reported `0/2 VALID`. `generate.py` now signs with a key made for the run and writes its public half beside the sample, and the README passes it with `--public-key-file`. ([#1267](https://github.com/action-state-group/capsule-evidence/issues/1267))

### Changed (docs, examples): one verify command comes first

Every place that told a reader how to verify now gives `capsule-evidence verify --store` first. `agent-action-capsule verify --store` stays as a second check, and says beside it that it checks neither signatures nor checkpoints. ([#1266](https://github.com/action-state-group/capsule-evidence/issues/1266))

### Fixed (docs): the capsulectl path for a new developer

The README's `capsulectl` block now runs as pasted and ends in a verified bundle. `capsulectl/README.md` is new and covers install, record, ask, show and verify; every example folder has a README; `examples/five_minute` is linked from the README and start-here; the Rust README's dependency lines no longer type this crate's release version. ([#1247](https://github.com/action-state-group/capsule-evidence/issues/1247))

### Fixed (docs): AGENTS.md states seal()'s payload limits and what witnessing confirms

`AGENTS.md` now says which payloads `seal()` refuses, imports `received` in the composition example, and says that a witness send is best effort unless `require_witness=True` is passed. ([#1225](https://github.com/action-state-group/capsule-evidence/issues/1225))

### Changed (Go, Rust, Python store): the plain bundle check refuses a failed record signature

`VerifyBundle` (Go) and `verify_bundle` (Rust), and the Python store's `read_bundle`, now refuse a bundle in which a record's producer signature fails, as `VerifyBundleWithKeys` and `verify_bundle_with_keys` do. Before, they read such a bundle and could report it fully verified. This is a stricter contract for every caller of the plain call, those built on it included (bundle answers, held, subject and foreign bundles, window reports, standard history, bundle comparison). An unsigned record, or one whose key the bundle does not carry (ML-DSA without caller keys), is still not judged. ([#862](https://github.com/action-state-group/capsule-evidence/issues/862))

### Changed: the store's bundle check names unsigned and unchecked records

`VerifyBundle` (Go), `verify_bundle` (Rust) and `read_bundle` (Python store) accept a record with no signature, or one whose key nothing resolves, and reported nothing. `findings` now holds `producer_signature_unclaimed:<capsule_id>` or `producer_signature_unchecked:<capsule_id>` for each. The verdict does not change. ([#1209](https://github.com/action-state-group/capsule-evidence/issues/1209))

### Fixed (go): hand-parsed COSE structures reject duplicate CBOR map keys and indefinite lengths

`AttachCardReceipt`, checkpoint statement deduplication in `go/store`, and proof-file COSE inspection in `go/store/proofs` previously decoded COSE_Sign1 envelopes with the default CBOR decoder, which accepted duplicate map keys and indefinite-length items. Checkpoint statement extraction now validates the unprotected header through `checkpoint.EntryStatement`, and all three paths decode with strict CBOR modes (`DupMapKeyEnforcedAPF` and `IndefLengthForbidden`) matching the checker and log libraries. A checkpoint whose statement cannot be read this way is stored under its own octets, not dropped as a repeat of the one held under its ID.

### Fixed (go): `Build`, `Sign` and the stores' writes refuse a lone surrogate escape

`Build`, `Sign`, `BuildComposition`, the artifact stores' `Put` and `Book.AppendCapsule` read a lone UTF-16 surrogate escape such as `"\ud800"` as U+FFFD, so two different inputs sealed to the same bytes. They now refuse it. Reading is unchanged: a store or book that already holds one still opens. Bundle extensions, witness receipts and window reports are not yet covered (#1185). ([#989](https://github.com/action-state-group/capsule-evidence/issues/989), [#1185](https://github.com/action-state-group/capsule-evidence/issues/1185))

### Fixed (go): a compute_attestation member name may hold a hyphen

`Build` refused `x-judgment-v1`. A hyphen is now allowed between characters of a name's segment; a leading, trailing or doubled one is still refused, and top-level extension names are unchanged. ([#1188](https://github.com/action-state-group/capsule-evidence/issues/1188))

### Fixed: the JSONL artifact store's `put` and `purge` are durable on return (Python, Rust, TypeScript)

`put` syncs the file before it returns, also when it already holds the record, and the file's directory if this store has not yet done so; `init` syncs the directory; `purge` syncs the rewritten file before the atomic rename and the directory after it. On macOS the sync is `F_FULLFSYNC`; where the filesystem lacks it, Python falls back to `fsync` and Rust returns the error, and Node falls back on any error. Windows has no directory sync: there a power loss can still undo a new file or a purge's rename. A failed sync is raised to the caller. A `put` whose file sync fails takes its line back; if that fails too, the line is kept and a retry is compared against it. There is no option: a caller that synced the file itself can stop doing so, except on Windows. (#384; the Go half is separate.)

### Fixed (Collector): the release-set check runs again (#1177)

`go/otelcollector` builds against the released `capsule-evidence/go` v0.11.0 and `agent-action-capsule/go` v0.32.0, the versions release set 10 names, in place of a `replace` line that pointed at this checkout. While that line was there, `scripts/check-release-set.sh` exited before comparing anything; the script no longer has that exit.

### Added (CI): a change guard for pull requests from `harden/` branches

A pull request from a `harden/` branch promises to change no wire format, no pinned vector and no exported API. The new Change guard workflow runs the default branch's copy of `.github/guard/guard.sh` on it and fails on a change to a pinned vector or to existing test data, a removed test, an added lint suppression, a changed `go.mod` line or a removed or changed exported Go identifier or wire shape. A guarded pull request against another branch fails. It lists changes to workflows, scripts and module files for review. A pull request with nothing found may merge; one with items for review needs an approval of its head commit; one with a failure needs a maintainer's. The job also waits for every other check on the commit, and a review starts it again. `.github/guard/README.md` describes it. Other pull requests pass without running it, unless their head commit is also a guarded one's.

### Added: `verify` says what failed in a form an agent can read

When `capsule-evidence verify` exits non-zero it now prints one `capsule-cli-result/v1` failure object on stdout, as `capsulectl` does: the last line, or, with `--json`, added to the JSON it already prints. Exit codes and the text are unchanged. It is `retryable`, naming the same command, only for a ledger that cannot be opened or is locked. A script that expected an empty stdout on failure now finds the object there. ([#1155](https://github.com/action-state-group/capsule-evidence/issues/1155))

### Changed (python, python-store): `checkpointed-local-log` 0.19 is allowed

`capsule-evidence` and `capsule-evidence-store` require `checkpointed-local-log>=0.18.0,<0.20` (was `<0.19`), so they install beside 0.19. No code changed.

### Added (Rust): stored ML-DSA-65 and ML-DSA-87 checkpoints read under trusted keys, and capsule-emit signs checkpoints with ML-DSA

The Rust crates read a stored checkpoint with the keyless verifier, which accepts only Ed25519: an ML-DSA statement's `kid` is the key's COSE Key Thumbprint (RFC 9679), not the key. Callers now name the keys they trust per log id, and an ML-DSA checkpoint is read only under one of them; an Ed25519 checkpoint is read under its own `kid` as before.

- `capsule-evidence`: `CheckpointCadenceConfig.trusted_keys` (new field) and `SqlLedger::with_trusted_checkpoint_keys`. Reopening a store-backed log, witness rows, catch-up, registration and the SQL ledger's coverage, publish and stamp checks read ML-DSA checkpoints under those keys and the signers' own. An ML-DSA stamp counts as bookkeeping only when a trusted key verifies both its statement and its record, as in the Python ledger.
- `capsule-evidence`: `CheckpointSigner::sign` returns `Vec<u8>` and the trait gains `algorithm()` and `public_key()` (both defaulted for Ed25519); `MlDsaSigningKey` implements it and checkpointed-local-log's own `CheckpointSigner` (which `SqlLedger::publish_checkpoint` takes), with the SHA-256 thumbprint as its checkpoint key id even for a CNSA 2.0 key. Reopening a log re-signs its last checkpoint with the signer whose key signed it, Ed25519 or ML-DSA. `CheckpointRecord::verify_signature_with_keys` (and the store's `Checkpoint::verify_signature_with_keys`) checks a record of any of the three algorithms. A breaking change for a custom signer.
- `capsule-evidence-store`: `ShelfConfig.trusted_checkpoint_keys` and `Coverage.checkpoint_keys` (new fields, breaking for struct literals), and keyed forms of the public readers (`verify_set_inclusion_with_keys`, `derived_inputs_with_keys`, `check_staple_with_keys`, `check_history_card_2_with_keys`, `checkpoint_from_statement`, `shelf::verify_stamp_proof_with_keys`, `shelf::verify_handover_with_keys`, `shelf::verify_handover_times_with_keys`). Derived set inclusion, history_card/1 and history_card/2 cards, the served summary's witness check, and every shelf reader (checkpoints, cadence receipts, history, chains, stamp proofs, handovers) read ML-DSA checkpoints under them; a -19 Ed25519 history_card/2 now passes as a -8 one does; a history_card/2 card is checked by evidence-request's keyed check ([agent-action-capsule#1068](https://github.com/action-state-group/agent-action-capsule/issues/1068)).
- `capsule-evidence-store`: `substrate::Signer::sign` returns `Vec<u8>` and the trait gains `algorithm()` and `public_key()` (defaulted for Ed25519), so a host that cuts its own checkpoints can sign them with ML-DSA; the shelf's `checkpoint_key` stays Ed25519. Producer envelopes and the profile's reply envelopes stay Ed25519 and refuse another signer. A breaking change for a custom signer.
- Every writer keeps the -01 claims form the AAC interop profiles read (`checkpoint_to_cose_legacy`, `cut_checkpoint_legacy`, and the shelf's runner with `with_legacy_claims`).
- All four crates move to checkpointed-local-log 0.13.0, whose signer is algorithm-generic, with agent-action-capsule 0.22.0 and evidence-request 0.12.0 on the same line.

A checkpoint written by checkpointed-local-log's Go ML-DSA signer is a fixture, with its generator. ([#1065](https://github.com/action-state-group/capsule-evidence/issues/1065), [#1070](https://github.com/action-state-group/capsule-evidence/issues/1070))

### Added (release): final notice releases under the old package names (#538, #1072)

The old names froze at PyPI `capsule-emit` 0.22.0, npm `@action-state-group/capsule-emit` 0.3.2 and crates `capsule-emit` 0.0.18 and `capsule-emit-artifact` 0.0.6, each still described as the old product. `python-capsule-emit/` (0.22.1), `ts-capsule-emit/` (0.3.3) and the workspace `rust-capsule-emit/` (`capsule-emit` 0.0.19, `capsule-emit-artifact` 0.0.7) are final releases that depend on, and re-export, the renamed packages, so old pins and imports keep working and the registry pages say where the package moved. They release on the new tags `python-moved/v*`, `ts-moved/v*`, `crates/moved-capsule-emit-v*` and `crates/moved-capsule-emit-artifact-v*` through the existing publish workflows (`RELEASING.md`).

### Added (rust): ML-DSA in the Rust produce API, settlement legs, the legacy ledger and offline verification

`capsule-evidence`'s `produce::SigningIdentity` signs with any Producer Envelope algorithm, as Go's: `generate()` makes a new ML-DSA-65 identity (the default) and returns its key, `from_ml_dsa` takes an `MlDsaSigningKey` (ML-DSA-87 under CNSA 2.0 included), and `from_signer` binds any `cose::ProducerSigner`, such as a KMS or HSM client, refusing one whose algorithm, key and `kid` do not agree. `from_ed25519` and `new` are unchanged and Ed25519 envelopes stay byte for byte. `SigningIdentity::public_key()` now returns `Vec<u8>` (it was `[u8; 32]`); `alg()` and `key_id()` are new. `produce::verify_envelope_with_keys` takes the raw public keys an ML-DSA envelope needs, as Go's `VerifyEnvelopeWithKeys`.

`settlement::seal_leg` and `seal_leg_with_blocks` take any `ProducerSigner`. `LegacyLedger::new` takes raw ML-DSA-65 and ML-DSA-87 keys beside Ed25519 ones and reopens and reads ML-DSA lines under them; a line whose ML-DSA signer is none of them is `UntrustedSigner`, and `LegacyLedger::pad_to_bucket` takes any signer but refuses an ML-DSA one it does not trust, so the ledger stays reopenable. `verify::verify_offline_with_key` checks a statement under an Ed25519, ML-DSA-65 or ML-DSA-87 key; `verify_offline` is unchanged. Checkpoint signing stays Ed25519 until the checkpointed-local-log crate signs ML-DSA, and Evidence Request replies stay Ed25519 by that profile. ([#1062](https://github.com/action-state-group/capsule-evidence/issues/1062))

`capsule-evidence-artifact` refuses an artifact named `producer_public_key` on an `unsigned_capsule` record as `invalid`, as Go's stores do, and adds `check_config_with_keys`, which takes trusted keys of any producer algorithm. ([#1063](https://github.com/action-state-group/capsule-evidence/issues/1063))

### Added (rust): ML-DSA-65 and ML-DSA-87 producer signing, and -8/-49/-50 verification, in the Rust crates

`capsule-evidence` signs Producer Envelopes and signed statements with any `cose::ProducerSigner` (also behind `&`, `Box`, `Arc` or `Rc`): an Ed25519 `SigningKey`, as before and byte for byte, or the new `mldsa::MlDsaSigningKey` (aws-lc-rs; `generate()` is ML-DSA-65, the default for a new key, `generate_87()` and `with_cnsa2()` for ML-DSA-87 under CNSA 2.0, `from_seed` and `seed` for the 32-byte FIPS 204 seed Go and Python read). An ML-DSA envelope carries alg -49 or -50 and the key's COSE Key Thumbprint as `kid` and `key_id`, as AAC -07 and the Go and Python signers write it. `attach_producer_envelope`, `seal_local_record`, `seal_local_record_with_members`, `seal_local_record_with_options` and `Ledger::pad_to_bucket` now take any signer, so existing `&SigningKey` calls compile unchanged; each gains a `Sign` error variant (`EnvelopeError::Sign`, `SealError::Sign`, `LedgerError::Sign`), and `sign_producer_envelope_with` and `build_signed_statement_with` are the fallible forms of the two Ed25519 builders.

Verification goes through agent-action-capsule's verifier: `cose::verify_producer_envelope_with_keys` checks -8, -49 and -50 and tells a key it was not given (`Unresolved`) from a signature that fails (`Invalid`), as AAC's `vectors/pq-mldsa` grade a record; `verify_signed_statement_with_key` checks a statement under a key of its own alg; `verify_producer_envelope` keeps every Ed25519 result. The ledger checks an ML-DSA line's envelope and statement under the same key on append and on reopen: a store-backed ledger keeps the key as the record's `producer_public_key` and reopens without keys, a flat ledger reopens with `Ledger::open_with_keys` (`Ledger::open_stores_with_keys` for keys of later appends), and a line no key resolves is the new `LedgerError::KeyUnresolved`, never accepted unchecked. The keyless reading kept for pre-envelope capsules now applies only to a capsule with no envelope and a non-ML-DSA statement: a line whose envelope lacks its `key_id`, or whose envelope's protected alg is not -8, -49 or -50, is refused on append and reopen, and `verify_producer_envelope_with_keys` reports such an envelope as invalid. `LedgerError` and `cose::VerifyError` gain variants (`KeyUnresolved`, `Sign`; `KeyMismatch`), which an exhaustive `match` outside the crate must add.

`capsule-evidence-artifact` stores take raw ML-DSA-65 and ML-DSA-87 public keys in their trusted lists through the same constructors, alone or beside Ed25519 keys, and the new `verify_with_keys` is the free-function form. A stored `producer_public_key` is the only key a record is checked under; one that is duplicated, bound, or beside an Ed25519 envelope is `invalid`. `verify`, `verify_with`, `check_config`, `check_config_with` and `StoreOptions` are unchanged. ([#1061](https://github.com/action-state-group/capsule-evidence/issues/1061))

### Added (rust): `verify_capsule` takes ML-DSA-65 and ML-DSA-87 public keys

The `verify_capsule` binary's public key file may now be an ML-DSA-65 or ML-DSA-87 SPKI PEM (RFC 9881) as well as an Ed25519 one, so a statement signed with either ML-DSA algorithm verifies offline, and a flat ledger directory holding that producer's ML-DSA lines opens under the same key. Ed25519 output is unchanged. `keys::load_public_key_pem` and `keys::ml_dsa_public_key_pem` read and write the keys. ([#1066](https://github.com/action-state-group/capsule-evidence/issues/1066))

### Fixed (capsule-evidence): `verify --store` says in one line when a SQL ledger is damaged or unreadable

On a SQL ledger with a changed stored record or a database that is not one, `capsule-evidence verify --store` printed a Python traceback. It now prints one line on stderr and exits 1: `verify: <path>: ledger is damaged: <reason>`; `verify: <path>: ledger cannot be read: <reason>` for a database the process cannot open; and `verify: <path>: a record cannot be checked: <reason>` for a purged ML-DSA record whose public key is not at hand (give it with `--public-key-file`). A missing ledger prints the line it did before. ([#1058](https://github.com/action-state-group/capsule-evidence/issues/1058))

### Changed (adapters): the Dapr and Buzz adapters carry capsule-evidence names

The Buzz adapter's distribution is `capsule-evidence-buzz`, imported as `capsule_evidence_buzz`, with the commands `capsule-evidence-buzz-export` and `capsule-evidence-buzz-log`. The Dapr adapter's command is `cmd/capsule-evidence-dapr`. Both were named `capsule-emit-*` before, and no release was made under those names. ([#926](https://github.com/action-state-group/capsule-evidence/issues/926))

### Fixed (store): a listed checkpoint may have the size of the one before it, in Python and Rust

A producer with no new entries meets its cadence with a checkpoint whose `log_size` equals its `prev_size` (CLL -02). History cards and checkpoint ranges now list such a checkpoint, with a consistency proof, and accept it when reading. It must name the checkpoint before it in `prev_size` and commit to the same entries, and be a different signed checkpoint. No time is compared. Builders never list one signed checkpoint twice, and readers of `history_card/1`, checkpoint ranges and plain lists refuse a repeat. A plain checkpoint list is now refused by its builder when a step does not extend the one before it. A smaller one, or one of the same size over other entries, stays refused. ([#1111](https://github.com/action-state-group/capsule-evidence/issues/1111))

### Fixed (store): a shelf keeps each of two checkpoints of one root and size, in Python and Rust

A producer with no new entries signs another checkpoint of the same size (CLL -02). The shelf stored only the first, so after a reload later checkpoints moved to other positions. It now keeps each one whose signed content (protected header and claims) differs; existing shelves are not rewritten. Go does the same. ([#1119](https://github.com/action-state-group/capsule-evidence/issues/1119))

### Fixed (store): the Python and Rust `history_card/2` readers refuse a repeated checkpoint anywhere

A `history_card/2` that listed one signed checkpoint twice, with another between them, was accepted. It is now refused as `checkpoint_not_successor`, as ER -05 §8.1.2 check 4 says. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))

### Fixed: TypeScript refuses a byte order mark, as Go, Python and Rust do

`decodePayload`, `verifyCapsule` and a record's bound content no longer read JSON bytes that start with a byte order mark. The new [JSON reading rules](docs/json-rules.md) page states this and the nesting limit. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))

### Changed: Python no longer seals `1.0` read from JSON text

A number that `decode_payload` or `decode_strict_json` read with a fraction or an exponent (`1.0`, `1e0`) is now refused by `digest_json` and `produce.seal`, as Go, Rust and TypeScript refuse it; before, a whole one digested as the integer. A native `1.0` value still digests as `1`, and records already sealed keep verifying. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))

### Fixed: the Rust artifact crate reads JSON nested 128 levels

`decode_strict_json` of `capsule-evidence-artifact`, which reads a record and its bound content, refused the 128th level, one short of the other packages. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))

## capsulectl 0.1.27 — 2026-12-24

**Update capsulectl on every machine that checks files you receive, before anyone sends you one from a newer log.** v0.1.26 and earlier wrongly report such a file as changed after it was locked.

**`disclose` and `permalink` hand over less than before.** A script that expects the originals of every record in the log now finds those of the root and the records it cites only. A record counts as cited when it is the `chain` parent, or when `References` names it as an `agent-action-capsule` with `DigestAlg` spelled exactly `SHA-256`; what a cited record cites counts too, to `--closure-depth`. A record reachable only through references spelled `sha256` now goes out without its originals, so change the spelling before you update.

Installing plugins of actionstate 0.45.0 on this version needs `--allow-version-mismatch`; plugins already installed keep running, with a warning.

### Added (capsulectl): `verify --bundle` reads files from logs in the newer format

**Update capsulectl on every machine that checks files you receive, before anyone sends you one from a newer log.** A later capsulectl will start logs in a newer format (`mmr-profile-01`). This version checks files from those logs, and files whose parent log uses that format.

**What an older version says is wrong.** capsulectl v0.1.26 and earlier report such a file as `INVALID`, "This file was changed after it was locked", even when nobody changed it. If you see that, update capsulectl and check the file again before you conclude anything about it. If this version or a later one still says it, the file does not match what was locked.

**What stays the same.** Logs this version starts are in the older format, so older versions can still check files from them. `cll verify --proof` checks proofs from older logs only. Evidence Requests are asked and answered under `evidence-interop/0` to `/2`.

**Do not write to a newer log with this version.** If a later capsulectl started a log, keep using that later version for it.

For a file that uses the newer format, `checked_against.bundle_draft` names `draft-mih-zhang-agent-disclosure-bundle-05`, the draft that defines it. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))

### Changed (capsulectl): `disclose` and `permalink` carry originals for the root and what it cites only

They carried the `agent_input`/`agent_output` originals of every record in the checkpointed log, so showing one record handed over unrelated ones. Now `disclosures` holds the root and the records in its citation closure (to `--closure-depth`); every other record still proves its place in the log, without originals, and `completeness.payloads_mode` reads `selected` when that leaves a member out. `--payloads all` needs the originals of the closure only. A `--log store` profile already did this. ([#1079](https://github.com/action-state-group/capsule-evidence/issues/1079))

### Added (capsulectl): `capsulectl import atif` records the actions in a finished ATIF v2 file

`capsulectl import atif --file FILE.atif.jsonl --profile NAME` seals one record in the profile's log for each action in a finished run's file that changes something. Every record says it was made from a harness log after the run, not observed live, and cites the file by SHA-256 with the action's `trajectory_id` and `action_id`. Outcomes are read from the file, and a missing result is never recorded as success. Plain reads are skipped and counted, arguments and output are recorded as digests, and importing a file again adds nothing. `--check` compares a file with the records that cite it. Events files, ATIF v1, other major versions and damaged files are refused with no record written. Guide: `docs/adapters/atif.md`. ([#1024](https://github.com/action-state-group/capsule-evidence/issues/1024))

### Fixed (capsulectl): `plugin install --release` no longer needs GitHub's API

The commit a release tag points at is now read from the repository's git refs on github.com, the host the release files come from. api.github.com allows an address 60 unsigned requests an hour, so an install from a shared address could stop with `answered 403`. An annotated tag still resolves to its commit, and a tag that is not listed still refuses the install.

### Fixed (capsulectl): `commitment find` cancels in-flight HTTPS requests with the command context

`commitment find` previously built its HTTPS carrier and live-check requests with `http.NewRequest`, ignoring the caller's context. It now builds them with `http.NewRequestWithContext` using the command's context while preserving the client's 20 s timeout, public-address dial check, and no-redirect policy.

A cancelled run now reports no verdict, and pins no node it had not finished judging: a fetch it cut off says nothing about the carrier or the node.

### Fixed: the vulnerability scan uses the toolchain go.mod names

`capsulectl/scripts/govulncheck.sh` now sets `GOTOOLCHAIN` to the `toolchain` line of the module it scans and fails when a different Go runs. Before, a newer Go installed on the machine scanned its own standard library instead of the one a release is built with.

## go 0.13.0 — 2026-12-24

A witness check says what the receipt asserts about continuity, and the module builds with Go 1.27.5 and `golang.org/x/net` 0.64.0.

### Added (go/store): `WitnessCheck.Continuity`

What a verified receipt asserts about the checkpoint (`cll-continuity`): checked, first checkpoint, or nothing. It is nothing for a receipt that does not verify, for one without the signed label, and through a host, where the witness never checked the holder's log. No verdict changes. It reads the assertion only; whether the witness applies a Consistency Registration Policy stays with the caller. Needs agent-action-capsule `go/witness` at ceeb4412453b.

### Fixed (go, capsulectl): CI and the `capsulectl` release build use Go 1.27.5 and `golang.org/x/net` 0.64.0, and CI scans for reachable vulnerabilities

Each `go.mod` that a workflow takes its Go version from now has a `toolchain go1.27.5` line, so CI and the `capsulectl` release build use that release of Go and its standard-library security fixes. Before, the workflows took the `go` line's version: 1.27.0 for the Go module and 1.27.3 for `capsulectl`. The `go` line is unchanged: a consumer of the Go module still needs Go 1.27.0 or later. `golang.org/x/net` moves to 0.64.0 in the Go module and in `capsulectl`, with the `golang.org/x` modules it requires. A new workflow runs `govulncheck` over the Go module, `capsulectl` and the Collector component on pull requests, on `main` and nightly. It fails when a known vulnerability is reachable, or when the `go.mod` files name different toolchains.

## capsulectl 0.1.26 — 2026-12-23

**Security.** In v0.1.25 and earlier, a server could make `capsulectl http ask --origin` or `capsulectl commitment find` use many seconds of CPU by answering with a specially made address. This version is built with the fixed libraries (GO-2026-7051). Upgrade if you use either command with servers you do not control.

capsulectl is built with Go 1.27.5 and golang.org/x/net 0.64.0, which carry security fixes the 0.1.25 build lacks, and each release is scanned for reachable vulnerabilities before it is built. Building it with `go install` needs Go 1.27.3 or later. ([#1169](https://github.com/action-state-group/capsule-evidence/pull/1169))

Installing plugins of actionstate 0.44.0 on this version needs `--allow-version-mismatch`; plugins already installed keep running, with a warning. actionstate 0.45.0 will be built for it.

### Added (capsulectl): install released plugins by name

`capsulectl plugin install NAME... --release TAG` (or `--all`) downloads plugins from their release, verifies each against its Sigstore build attestation without `gh`, and installs them with their presentation files. Nothing is replaced until every download has passed, and a failure puts the old files back, or, where one cannot be put back, says where the previous files are kept; a run killed during the install can leave old and new files mixed, so run it again. A presentation file a plugin names and the release does not ship is listed as `missing_presentation_files` (with `missing_presentation_note` where the plugin can write it). `--signer-repo` with `--signer-workflow` accepts releases of another repository's workflow. The Sigstore verifier makes capsulectl about 8.8 MB larger. `plugin install` and `plugin remove` now take a lock on the plugin folder. A profile lock that stays held is now reported with how long the run waited. ([#1157](https://github.com/action-state-group/capsule-evidence/issues/1157), [#1077](https://github.com/action-state-group/capsule-evidence/issues/1077))

### Changed (capsulectl): a wrong release tag or plugin name is said in plain words

When nothing can be installed because of the tag or the name, `plugin install --release` says which: `There are no plugins to install under that release tag.` (`requirement` `no_plugins_under_tag`), `That release has no such plugin for this device.` (`no_such_plugin`) or, with `--all`, `That release has no plugins for this device.` (`no_plugins_for_device`). ([#1157](https://github.com/action-state-group/capsule-evidence/issues/1157))

### Fixed (capsulectl): two runs changing a profile no longer lose a change

`profile update` and `profile retire` now take one lock over the profiles directory, so a change made by another run at the same time, a removed trusted key included, is not written over. A run that waits more than 5 seconds for it is refused. `profile update --interactive` does not hold it while it asks: it refuses to save if the profile changed meanwhile. Plugins that change a profile take the same lock (`cli.LockProfiles`). ([#1154](https://github.com/action-state-group/capsule-evidence/issues/1154))

### Fixed (capsulectl): Ctrl-C lets a running plugin finish

An interrupted plugin is no longer killed at once. It gets the interrupt or terminate signal (a terminal's Ctrl-C reaches it directly, and the launcher sends it again only if the plugin still runs 5 seconds later) and is killed if it is still running 10 seconds after the launcher was interrupted. A plugin that then exits 0 with its output passed on is a success, and a command interrupted before its plugin started no longer says the plugin could not be started. ([#1027](https://github.com/action-state-group/capsule-evidence/issues/1027))

### Changed (capsulectl): `store init --help` names the one profile write

The help said `store init` writes nothing to the profile. With `--record-key ml-dsa-65` the plugin that keeps the log may add the new record key to the profile's `trusted_cose_keys`; the help now says so.

## capsulectl 0.1.25 — 2026-12-23

### Added (capsulectl): `verify --bundle` reads a packed report page

A report page may carry its bundle packed (`<script type="application/x-aac-bundle-deflate">`, base64 of the raw DEFLATE of the bundle JSON). `verify --bundle` now reads it and gives the same verdict and bundle digest as for the unpacked page. A packed block that is damaged, truncated, followed by other data, is not UTF-8 (or starts with a byte order mark), or inflates to over 64 MiB is refused. A page that is cut short inside a script, comment or tag, or whose markup cannot be read to its end, is now refused, even if its bundle is complete; earlier versions verified it. The page is now read as a browser reads it: a second bundle element is refused however its tag is written. ([#1144](https://github.com/action-state-group/capsule-evidence/issues/1144))

### Added (capsulectl): `capsulectl hook` records a goose agent's tool calls

`capsulectl hook --host-file FILE --profile NAME` reads one hook message, as the host file describes it, and records it in the profile's log: `planned` before a tool call, `confirmed` or `failed` after it, chained when exactly one open call fits. Arguments and results are recorded as digests, plain reads are skipped, and events whose recording failed are counted in the next record. The goose plugin that runs it, with its host file, is `examples/goose-hooks-capsule/capsule-hooks`; by default a failed recorder never stops a tool call. It records nothing, without a warning, with a provider that runs its own tools (such as Claude Code through `claude-acp`), and on goose 1.59.2 nothing for a call declined in the approval prompt. Guide: `docs/adapters/goose-hooks.md`. ([#771](https://github.com/action-state-group/capsule-evidence/issues/771))

## capsulectl 0.1.24 — 2026-12-23

capsulectl now requires the go module 0.12.0, so a disclosure pack that lists `standard_history/6` is read.

### Changed (capsulectl): a `--log store` write no longer costs in proportion to the store's size

A `--log store` profile's journals gain derived, deletable indexes, built by the first write after the upgrade by reading the whole store once. A normal write no longer re-checks old records; the new `capsulectl store verify` checks every record, log position and original, changes nothing and names the first failure. ([#1105](https://github.com/action-state-group/capsule-evidence/issues/1105))

### Fixed (capsulectl): `go install ...@vX.Y.Z` reports the version it installed

A capsulectl installed with `go install` reported `0.1.0-dev`, so `plugin install` did not check plugin versions against it. It now reports the module's version; a checkout build is unchanged. ([#1110](https://github.com/action-state-group/capsule-evidence/issues/1110))

### Fixed (capsulectl): a history card refused as `checkpoint_not_successor` is reported under checkpoint consistency

capsulectl's history check had no words for the finding and reported the card's form. ([#1116](https://github.com/action-state-group/capsule-evidence/issues/1116))

### Changed (capsulectl): the refusal for a folder others can write says to ask first

For a folder outside `~/.local/lib/capsulectl` and `~/.config/capsule`, the plugin-discovery refusal now says the person should be asked before its permissions change, and addresses the `chmod` to them; the refusal for a folder another user owns says to ask first too. ([#1130](https://github.com/action-state-group/capsule-evidence/issues/1130))

### Added (capsulectl): `verify --history` checks a `standard_history/6` answer

A served `standard_history/6` answer is checked as a `/5` one is: the core verifies its envelope and hands the card to the checker a plugin declares for `standard_history/6`. Before this, a `/6` answer was `not_evaluable` (exit 1). Now, with no such checker, an answer whose envelope passes is `NOT_ACCEPTED` with the card not checked (exit 3), never accepted; a failed envelope check still exits 1. ([actionstate#2748](https://github.com/action-state-group/actionstate/issues/2748))

### Fixed (capsulectl): `verify --history` refuses a history_card/2 that lists one checkpoint twice

capsulectl now requires agent-action-capsule go 0.33.0, so a served or stapled `history_card/2` with a repeated signed checkpoint fails checkpoint consistency (`checkpoint_not_successor`), as the store readers do; two different checkpoints of one size are taken only when the later one names the earlier. The same release refuses a witness directory or Rekor receipt whose text holds invalid UTF-8. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))

## go 0.12.0 — 2026-12-23

A write to an indexed JSONL evidence store no longer costs in proportion to the store's size, and the history card readers agree with agent-action-capsule d876d296 on checkpoints of one size and on repeats.

### Added (go/store): indexed journals, so that a write does not cost in proportion to the store's size

`OpenIndexedFileStore`, `OpenCLLIndexed`, `OpenOriginalsFileIndexed` and `artifact/jsonl.NewIndexed` keep a derived, deletable index beside each journal; the journals are unchanged. A book opened on them appends and looks up one record without reading its history, which it loads and checks the first time it answers from it. A normal open no longer re-checks old records; the new `Verify` checks them all and changes nothing. The first open of an existing store builds the indexes by reading it once: about 8 seconds for 17,000 records on a laptop, so it is not a hang. The `capsulectl` release that adopts this follows. ([#1105](https://github.com/action-state-group/capsule-evidence/issues/1105))

### Fixed (Go): doctor asks the checkpoint form the node advertises

When a disclosure pack answers `checkpoint_range` to a stranger and not `checkpoints`, `Book.Doctor`'s probe now asks `checkpoint_range` [0, 0] and verifies the range, instead of reporting the probe off. ([#1115](https://github.com/action-state-group/capsule-evidence/issues/1115))

### Changed (Go): history cards and checkpoint lists take two checkpoints of one size

A producer with no new entries signs another checkpoint of the same size and root (CLL -02, Required Constraints 1). `go/store` builders now list both, the second with the consistency proof from that size to itself, and never list one signed checkpoint twice; readers accept the step when the second names the first's size and root as the ones before it and signs other content, with no time order required. The readers of history_card/1, checkpoint ranges and plain lists refuse one signed checkpoint listed twice. ([#1111](https://github.com/action-state-group/capsule-evidence/issues/1111))

### Fixed (Go): a shelf keeps both of two checkpoints of one size

The file, indexed and SQLite stores kept one checkpoint per `root:size`, so the second was lost. They now deduplicate by what the checkpoint signs. A SQLite shelf keeps its schema and rows; a further checkpoint of a `root:size` is filed as `root:size:<sha256 of its signed content>`. ([#1119](https://github.com/action-state-group/capsule-evidence/issues/1119))

### Changed (Go): a history_card/2 that lists one checkpoint twice is refused

`CheckHistoryCard2` and the Go readers that use it report `checkpoint_not_successor` for a signed checkpoint listed twice anywhere in the history, or an equal-size entry that does not follow the one before it, as agent-action-capsule d876d296749972f776cef42d2cc18812fd171521 states check 4. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))

### Added (Go, Rust): a disclosure pack may list standard_history/6

A `disclosure-pack/0` member may list `standard_history/6` in the identified and counterparty tiers, alone or beside `standard_history/5`. Either one, listed in identified, turns the holder's Standard History switch on when the member is read back; a policy check compares the exact token, and the store's own member still lists only `/5`, so no default policy digest changes. `DisclosurePolicyFromPack` recovers settings, not the revision listed: writing them back for a book that answers `/5` lists `/5`. An older store (Go or Rust) refuses a member that lists `/6`, naming the token ([#930](https://github.com/action-state-group/capsule-evidence/issues/930))

## python-store 0.0.8 and capsule-evidence-store 0.0.5 — 2026-12-22

### Removed (python store, rust store): the `history_card/1` and `standard_history/1` staple builders; a book staples only `history_card/2` ([actionstate#692](https://github.com/action-state-group/actionstate/issues/692))

- Python store: `staple` accepts only `history_card/2`. Removed `Cadence.history_card`.
- Rust store: removed `staple::staple_history_card`, `staple::staple_standard_history` and the shelf's `Cadence::history_card`; `staple::staple_history_card_2` stays.

## capsulectl 0.1.23 — 2026-12-22

On a `--log store` profile, the core answers an evidence request with no plugin, including a signed HTTP request. No stored data needs migrating, and `--log cll` profiles work as before. Three things to note when upgrading. `request` and `respond` are now core commands, so a plugin can no longer be named either of them. A plugin built against this release gets the go module 0.11.0, which removes the `history_card/1` and `standard_history/1` staple builders (see `go 0.11.0` below). And `commitment publish` without `--derivation` now takes the stapled card's derivation, so a `history_card/2` staple no longer needs the flag.

### Added (capsulectl): a profile whose log the core keeps can answer an evidence request, with no plugin

`profile create --log store` keeps the profile's log as an evidence store (`go/store`). On such a profile the new `capsulectl respond` answers a received request with a signed artifact or refusal and records it for an authenticated requester, `publish --counterparty` names the other party to a record so that they can ask for it, `commitment publish` makes its own history card, and `capsulectl request` records an evidence request and, with `--response`, checks the answer against the responder's keys and prints the verified record; with `--absent-until`, it records that no answer arrived in time. `--log cll` profiles are unchanged; `respond` on one is refused with the command that makes a store profile. ([#1087](https://github.com/action-state-group/capsule-evidence/issues/1087))

The README now has the "Agent skill" section the skill points at (install, keys, profile), the release notes check only the downloaded files (`sha256sum -c --ignore-missing`), and the command reference no longer names a presentation file the release does not ship.

`respond --request-head HEAD --target-uri URI` verifies a signed HTTP request itself (Evidence Request -04) and takes the signing key as the requester.

capsulectl now requires the go module 0.11.0. The card `commitment publish` makes on a `--log store` profile is `history_card/2`, the only derivation a store staples since that release. Left out, `--derivation` is the stapled card's derivation, on a `--staple` card too (it was `history_card/1`).

### Added (examples): two organizations record, ask, verify and show with capsulectl alone

`examples/two-organizations/` runs a booking between two organizations, each with its own keys: each records it, asks the other for its record over HTTP, verifies the answer and checks that both recorded the same booking. No payment, wallet or plugin. It moves here from [cross-org-agents-hello-world](https://github.com/action-state-group/cross-org-agents-hello-world) without its x402 hops. ([#1017](https://github.com/action-state-group/capsule-evidence/issues/1017))

## go 0.11.0 — 2026-12-22

### Removed (go store, python store, rust store): the `history_card/1` and `standard_history/1` staple builders; a book staples only `history_card/2` ([actionstate#692](https://github.com/action-state-group/actionstate/issues/692))

Offer staples carry `history_card/2` only. Nothing changes for reading or answering: the staple checkers still pass the `history_card/1`, `standard_history/1` and `/3` staples already issued, and a book still answers an evidence request for `history_card/1` and `standard_history/1`. This is a breaking change for a host that still builds a /1 staple.

- Go store: `Book.Staple` accepts only `history_card/2`; any other derivation is `ErrInvalid`. Removed `Cadence.HistoryCard` (use `Cadence.HistoryCard2`) and `Book.StapleForDeal`: only a `standard_history/1` staple recorded a deal, so it had nothing left to do. `Book.StandardCardDeals` stays and reads the deals already recorded; nothing records a new one.

### Added (go): `httpsig`, the HTTP Message Signature that authenticates an evidence requester

`github.com/action-state-group/capsule-evidence/go/httpsig` signs and verifies a request under Evidence Request -04's requester authentication (RFC 9421 label `sig1`, Ed25519, `@method`, `@target-uri` and a SHA-256 `Content-Digest`), with the Structured Field parser the UCP adapter already used, now exported from here. `Verify` checks the signature and the digest; the time window and replay are the caller's. ([#1087](https://github.com/action-state-group/capsule-evidence/issues/1087))

### Added (go): `capsule-adapt`, the foreign-evidence adapter command, and the vector tests of five Agent Action Capsule packages

`go run ./cmd/capsule-adapt adapt <acp|ucp|x402> [-policy trust-policy.json] [-explain] <file | ->` (and `-declare`) checks a foreign object under the adapter's native method and prints the per-property results as JSON, as `cmd/evidencebook` did in the evidencebook repository, now in the `go/` module next to the adapters in `go/store/adapter`. The binary's exit status is unchanged: 0 when no property fails, 1 when one does, 2 on a usage or input error (`go run` reports 2 as 1). `docs/store/ADAPTERS.md` shows the new command with fixture paths relative to `go/`. The vector tests of `evidenceplan`, `inferencehistory`, `personalhistorybasic`, `personalhistoryoutcome` and `witness` (they check the upstream `agent-action-capsule` packages, not the store) moved in with their testdata to `go/vectors/<package>/` and `go/vectors/testdata/`, keeping their relative `../testdata` paths. ([#537](https://github.com/action-state-group/capsule-evidence/issues/537), [evidencebook#1294](https://github.com/action-state-group/evidencebook/issues/1294))

## python-moved-store 0.0.4 — 2026-12-22

### Added (release): final notice release of PyPI `capsule-emit-store` under its old name (#538)

`capsule-emit-store` froze at 0.0.3, still described as the old product and requiring the old `capsule-emit`. `python-capsule-emit-store/` (0.0.4) depends on `capsule-evidence-store` and forwards `capsule_emit_store` imports to `capsule_evidence_store` with a `DeprecationWarning`. It releases on the new tag prefix `python-moved-store/v*` through `publish-python-store.yml` (`RELEASING.md`), after the PyPI trusted publisher for `capsule-emit-store` is back.

## capsulectl 0.1.22 — 2026-12-21

### Added (capsulectl): `cli.FailureResult`, the `capsule-cli-result/v1` failure object as an exported function for Go surfaces

`FailureResult(err)` returns the failure object capsulectl prints for a command that failed without printing a result of its own: `spec_version`, `error` (what `SafeError` gives; omitted when it is empty, as for a plugin's own silent exit), `status` or `error_class`, `requirement`, `reason`, `retryable` and `available_actions`, so an MCP tool result or an HTTP error body in another Go module returns the same object as the CLI. The CLI's narration keys (`voice`, `say`, `ask`, `attach`, `hold`, `wording`) and `policy` are not part of it, and `may_proceed` is never set; a caller with a pinned local policy adds `policy` itself. The doc comment says what `error` and `available_actions` disclose and how to redact them. The CLI now builds its failure object through it, with the same output. ([#1046](https://github.com/action-state-group/capsule-evidence/issues/1046))

## rust crates — 2026-12-21

capsule-evidence-store 0.0.4.

### Removed (rust store): the `standard_history/1` derivation and the built-in staple card check; a card is derived and checked only by what the host registers ([#1624](https://github.com/action-state-group/evidencebook/issues/1624))

The Rust store follows the Go and Python stores ([#963](https://github.com/action-state-group/capsule-evidence/pull/963)): evidencebook's `evidencebook-deal` owns the derivation and the card checks, and registers them through the seams [#893](https://github.com/action-state-group/capsule-evidence/pull/893) added. This is a breaking change for a host still on the old API; move to the seams first.

- Removed the `standard_history` module (`derive_card`, `controller_class`, `Policy`, `Window`, `AsOf`, `StandardHistoryError`, `StandardHistorySource`, `InputsFn`) and the `Responder::standard_history` field. A responder serves `standard_history/1` only through `Responder::card_derivation`; without one it is `derivation_unsupported`. `HeldRecord` now lives in `respond` (still `respond::HeldRecord`). `answer::DERIVATION_STANDARD_HISTORY` is a plain string.
- `staple::check_staple` no longer checks a `standard_history/1` or `/3` card's members: it returns `Result<StapleCheck, CardCheckError>` and, after the staple's own checks, `CardCheckError::NoCardChecker` for such a card. `check_staple_with` with a `CardChecker` is the way; a card the checker does not check is `CardCheckError::CardNotChecked`, so a signed `/3` card with a malformed `window.months` is read by the store and never passes unless a registered `CardChecker` checks it. `StapleCheck::card_form_checked` is removed (the store no longer checks card members, so the flag has nothing to report).
- The reply vectors (`go/store/testdata/standard-history-respond/vectors.json`) and the staple vectors are unchanged byte for byte; the tests serve the fixed cards of `cards.json` from a registered function that asserts the anchor, the two profile times and the covered records it is handed, and `docs/store/PORT-PARITY.tsv` marks the seven Rust rows for the seven seam entries `ported`.

## capsulectl 0.1.21 — 2026-12-21

### Added (capsulectl): every failure prints one `capsule-cli-result/v1` object with a status or error class

A failed capsulectl command now carries `status` (`INSUFFICIENT` or `UNRESOLVED`: missing evidence; `UNKNOWN` is kept for a producer that can tell the evidence does not exist, and capsulectl never sets it) or `error_class` (a fault), plus `requirement`, `reason`, `retryable` and `available_actions`, and `policy.name` only when the profile pins a local policy, in the one object it prints. A command that already printed its result carries them in that object; a plugin that failed without a word gets the object too. A producer that already reports its own status (`mailbox poll`: `answered`, `pending`, `absent`) keeps it; the failure fields do not overwrite it. `error`, the exit codes and the secret masking in `error` are unchanged. The open schema is `capsulectl/schemas/capsule-cli-result-v1.json`. A new test checks that instruction-shaped text in a response, record, bundle or driver error never reaches these fields. ([#1039](https://github.com/action-state-group/capsule-evidence/issues/1039), [#1038](https://github.com/action-state-group/capsule-evidence/issues/1038))

### Changed (capsulectl): a failure that names a local command offers it in `available_actions`

When a `capsulectl` failure's `error` names a local command, the `capsule-cli-result/v1` failure object now lists it in `available_actions` as `{"action": "<command>"}`, where the command is `profile list`, `plugin ls`, `store init` or `help`. Only the commands the message itself names are offered, and a failure that names none keeps the empty list. The `error` text, `error_class` and exit codes are unchanged. ([#1042](https://github.com/action-state-group/capsule-evidence/issues/1042))

### Added (CI): a check that every capsulectl command's failure prints one valid `capsule-cli-result/v1` object

A new capsulectl test reads every runnable command from the CLI's own command tree, tries two failing inputs on each (an unknown flag, which every command refuses, and a missing profile), and requires every failed run to print exactly one object that validates as a failure against `capsulectl/schemas/capsule-cli-result-v1.json`, whose sha256 it pins. It also covers each source of the object: the core fallback, a command's own report (`verify` on an edited bundle), a plugin that fails silently, one that speaks for itself, and a command that prints its own result object. It runs in the existing capsulectl test job on every pull request that touches `capsulectl/`. ([evidencebook#2426](https://github.com/action-state-group/evidencebook/issues/2426))

### Added (capsulectl): `cli.HTTPAsk`, the `http ask` client as an exported function for plugins, with the caller's read limit and the local-network opt-in as options

`HTTPAsk(ctx, request, HTTPEndpoint{Origin | RequestURL}, HTTPAskOptions{MaxReplyBytes, AllowPrivateNetwork})` sends one Evidence Request over the HTTP API (the request octets are JSON) (Evidence Request -04, "HTTP API" and "Carriage Rules") and returns the outcome: answered with the reply bytes, pending (including a deferred 202 with its `Location`), or an invalid reply whose bytes are kept. It keeps every check of `http ask`, which now calls it: https only, no private destination (a direct connection is checked after name resolution; a configured proxy applies its own policy), the manifest's `request_url` held to the same rules, no redirects, bounded reads, and a 200 with the request's media type kept apart from "not a reply". `MaxReplyBytes` bounds the manifest and the reply (a body of exactly the limit is read, one byte over is refused; zero is `MaxInput`), so a caller whose store reads less, such as `store.MaxReplyBytes`, passes its own. `AllowPrivateNetwork` applies to this call only, not to the process-wide `--allow-private-network` switch. What `http ask` checks and prints is unchanged. ([#1021](https://github.com/action-state-group/capsule-evidence/issues/1021))

### Added (tooling): `bench/` times seal, verify and disclose in Go, Python, Rust and TypeScript on the same books

`bench/run.py` waits for an idle machine, keeps every sample, and stops unless the languages answered for every record, found everything valid and gave the same answers. It is not a CI check.

### Fixed (CI): the evidencebook canary builds the book plugin from evidencebook's `report/go` module

evidencebook moved `capsulectl-book` and its `internal/book` package from `capsulectl/` into the `evidencebook/report/go` module ([evidencebook#1293](https://github.com/action-state-group/evidencebook/issues/1293)), so `scripts/evidencebook-canary.sh` failed with `capsulectl/cmd/capsulectl-book: directory not found` on every pull request that triggered it. It now builds the plugin and runs the `HistoryCheck` tests from `report/go`, with that module's pins on evidencebook's root module and `internal/plugin` replaced by the working tree. Its three checks are unchanged and pass against evidencebook main at 68c7a26a. ([#1023](https://github.com/action-state-group/capsule-evidence/issues/1023))

### Added (capsulectl): `store init --record-key ml-dsa-65|ed25519` hands the record key choice to the plugin that keeps the log

A plugin backend that implements the new optional `RecordKeyInitializer` receives the name through `InitWithRecordKey`; without the flag `Init` runs as before. A backend that lacks the interface, a profile whose log the core keeps, and a value outside the two names are each refused before anything is created, so a requested key is never dropped silently. The default key is unchanged. The book plugin does not accept the flag yet ([evidencebook#1355](https://github.com/action-state-group/evidencebook/issues/1355)). ([#1028](https://github.com/action-state-group/capsule-evidence/issues/1028))

### Fixed (capsulectl): `profile update --help` no longer lists `--name`

`profile update` selects the profile with `--profile NAME` and does not read `--name`, but its help listed `--name` as "New profile name". The flag is now hidden on `update` (it is still accepted and ignored, as before) and stays on `profile create`, where it names the new profile. ([#1013](https://github.com/action-state-group/capsule-evidence/issues/1013))

## go 0.10.0 — 2026-12-19

### Added (go/store): `record_payload/1`, a record's payload by Evidence Request, opened per record, with a reply verifier that needs no book

`Book.Respond` answers the `record_payload/1` derivation over a `record` subject ([agent-action-capsule#1032](https://github.com/action-state-group/agent-action-capsule/issues/1032), Evidence Request -05, [not yet posted at the IETF](https://github.com/action-state-group/agent-action-capsule/blob/main/spec/draft-mih-agent-evidence-request-05.md)): the artifact is the one payload the record's header commits, exactly as held, so its digest is that payload commitment; the material is the record's capsule preimage, its header when the preimage only commits it, the anchor checkpoint, the inclusion proof and, when the checkpoint follows an earlier one, the consistency proof. Only the holder's opening answers it: `RespondOptions.OpenPayloads` names the record ids, open to every requester, authenticated or not. Opening a record overrides nothing else: a record the book never serves and a private record are still refused, and the budgets and the refusal policy still apply. An id outside the set is refused the same way whether or not the record exists: `not_authorized` under the specific refusal policy, `policy_declined` under the uniform one. Refusals follow the order of Evidence Request draft -05 ([agent-action-capsule#1033](https://github.com/action-state-group/agent-action-capsule/pull/1033)): a withheld payload, or a preimage or header the book will not disclose, is `not_authorized`; a record that binds no single header or payload is `no_such_subject`; a payload deleted or partial (whatever a legal hold says), or with no intact copy in the artifact store, is `retention_expired` under a lapsed retention commitment, otherwise `no_such_subject` (all `policy_declined` under the uniform policy); it is never answered with missing bytes. A reply over `MaxReplyBytes` once encoded is refused `capacity_exceeded`. Requests must name profile `evidence-interop/1`; under any other, or none, the derivation is `derivation_unsupported`. **Provisional:** this profile and the material kinds `record-preimage` and `record-header` will be replaced when the next evidence-interop revision names them ([#1019](https://github.com/action-state-group/capsule-evidence/issues/1019)), so `record_payload/1` is not yet advertised in the manifest. The plain `record` answer is unchanged.

`VerifyRecordPayloadReply` checks a reply from the request bytes sent, the responder's two keys, the pinned checkpoint and the record header the auditor already holds, and returns the payload or the holder's signed refusal; a reply that fails verification is `ErrReplyUnverified`, never a refusal. Shared vectors are in `go/store/testdata/record_payload`. ([#1014](https://github.com/action-state-group/capsule-evidence/issues/1014))

## rust crates — 2026-12-20

capsule-evidence 0.0.19, capsule-evidence-artifact 0.0.7 and capsule-evidence-store 0.0.3.

capsule-evidence 0.0.19 and capsule-evidence-artifact 0.0.7 also carry the Rust SQL ledger on SQLite, PostgreSQL and MySQL ([#931](https://github.com/action-state-group/capsule-evidence/pull/931), [#941](https://github.com/action-state-group/capsule-evidence/pull/941)); each crate's `CHANGELOG.md` lists its pull requests.

### Changed (rust): the Rust crates depend on agent-action-capsule 0.18.0 and checkpointed-local-log 0.9

`capsule-evidence`, `capsule-evidence-artifact`, `capsule-evidence-store` and the unpublished interop crate move from agent-action-capsule 0.17.0 to 0.18.0, and checkpointed-local-log to 0.9 in the crates that ship with it. A new `bundle_mldsa` test pins that a bundle whose checkpoint carries no `cose` is not reported fully verified by `verify_bundle` or `verify_bundle_with_keys`. ([#1030](https://github.com/action-state-group/capsule-evidence/issues/1030))

## capsulectl 0.1.20 — 2026-12-18

### Added (capsulectl): `seal` accepts `decision_id`, and `verify --history` explains an `anchor_witnessed` FAIL

A capsule-seal-request/v1 request may carry a top-level `decision_id`, which capsulectl (now on `capsule-evidence/go` v0.9.0) seals as the capsule's `decision_id`. A `null`, empty or non-string value, a duplicate, a case variant of the name, or the id set on both the request and the capsule is refused instead of dropped. ([#988](https://github.com/action-state-group/capsule-evidence/issues/988))

`verify --history` now gives an `anchor_witnessed` FAIL a `reason`: "No accepted witness key verifies this Receipt over the anchor. A cll-binding witness may have registered a different leaf." It names no cause (a wrong key, a bad signature and a different leaf fail the same way), the result stays FAIL, and a Receipt that is not a Receipt keeps its own detail. The capsulectl reference says a cll-binding witness's Receipt does not witness a History anchor. ([#996](https://github.com/action-state-group/capsule-evidence/issues/996))

### Fixed (capsulectl): `seal --help` and the reference describe `decision_id`, and `verify` names the real command when the profile has no trusted key

`capsulectl seal --help` (and `emit --help`) and the capsulectl skill's reference now say that a `capsule-seal-request/v1` request may carry a top-level `decision_id`, one non-empty string sealed as the capsule's `decision_id`, and what is refused. When a profile lists no trusted Ed25519 key, `verify --capsule` no longer tells you to use a `--trusted-key` flag it does not have: it says to get the producer's public key from the producer, not from the file, and pin it with `capsulectl profile update --profile NAME --trusted-key PUBLIC_KEY_HEX`. ([#1011](https://github.com/action-state-group/capsule-evidence/issues/1011))

## python-store 0.0.7 — 2026-12-18

### Fixed (python-store): `read_checkpoint` reads the unsigned unprotected header as sent, as checkpointed-local-log Go v0.10.0 does

A `crit`, a repeated `kid` or a text `iv` in the unprotected header no longer refuses a checkpoint: nothing in that header is signed or read, and only the map key rule (integer or text keys at any depth) applies there. A protected `iv` or `partial iv` on its own is now refused, as Go does. ([#1005](https://github.com/action-state-group/capsule-evidence/issues/1005))

### Added (CI): a check that every `changelog.d` fragment a release ships is folded into `CHANGELOG.md`

`scripts/check_changelog_fold.py` reads the fragments in the trees of the release tags and fails when the first line of one (its `###` heading) is not a line of `CHANGELOG.md`. `scripts/check.sh` runs it, and the Changelog fold workflow runs it on pull requests, on `main` and nightly, so a release that leaves a fragment unfolded can no longer go unnoticed. RELEASING.md step 1 names it. ([#1003](https://github.com/action-state-group/capsule-evidence/issues/1003))

## 0.25.0 — 2026-12-18

### Changed (python, python-store): require checkpointed-local-log 0.18 and agent-action-capsule 0.25.0; the store keeps writing the -01 checkpoint form and also reads -04 ([#977](https://github.com/action-state-group/capsule-evidence/issues/977))

No action needed: the stores still write the -01 checkpoint form, checkpoints already written stay readable, and the shelf vectors are unchanged. New: `capsule-evidence-store` also reads the -04 form.

`capsule-evidence` requires `checkpointed-local-log>=0.18.0,<0.19` and `agent-action-capsule>=0.25.0`. The checkpoint forms are those of `draft-mih-scitt-checkpointed-local-log-01` and `-04`: -01 writes a checkpoint's `commitment` as a CBOR array of peaks, and -04 as the peaks concatenated, tallest first, which checkpointed-local-log 0.18 writes by default. -01 is the only form that agent-action-capsule's evidence-request checks (such as `history_card/2`) read, so the store, its shelf runner, the SQL ledger, evidence bundles and witness statements keep writing it (`legacy=True`); Rust on checkpointed-local-log 0.8 reads it too (`sql_ledger_interop`). The store reads both forms and refuses a statement that mixes them. The differential test against Go (`python-store/interop/checkpoint_parity.py`) adds -04 cases and pins three more cases where Go v0.10.0 accepts an unsigned unprotected header that RFC 9052 refuses.

### Changed (go, capsulectl): require agent-action-capsule go v0.32.0 and checkpointed-local-log go v0.10.0; the Go store and `capsulectl` keep writing -01 checkpoints ([#995](https://github.com/action-state-group/capsule-evidence/issues/995))

No action needed: the checkpoints the Go store and `capsulectl` write are still the -01 form, and the shelf vectors are unchanged.

`go/go.mod`, `capsulectl/go.mod` and `go/otelcollector/go.mod` require agent-action-capsule go v0.32.0, whose verifier checks `decision_id` as a string, so the frozen vector `neg-decision-id-not-string` passes again. checkpointed-local-log go v0.10.0 writes the -04 form by default and reads both (so the Go store reads -04 checkpoints too); the Go store and the logs `capsulectl` checkpoints itself (`capsulectl cll checkpoint create`, witness re-anchoring) sign with `SignCheckpointLegacy`, the -01 form that agent-action-capsule's evidence-request checks read, so a log keeps passing them.

### Added (python): `seal()` takes `decision_id`, one opaque id a multi-step decision's capsules carry at the top level, with or without an effect

`seal(payload, decision_id="purchase-7f3a")` (also `received()` and `produce.Input.decision_id`) writes the id as the capsule's top-level `decision_id`, committed to `capsule_id` and signed, so every step of one purchase can carry one correlation id even when a step has no effect. `capsule-evidence bundle --correlation <id>` already selected it; a test now covers no-effect and effect steps. A non-string or empty id raises instead of being dropped; on the slot form it lands on the composition only. It only groups records and is never a user, account or session id; `effect.external_ref` keeps its per-effect meaning. The Go producer is tracked separately. ([#985](https://github.com/action-state-group/capsule-evidence/issues/985))

### Fixed (python): `capsule-evidence status` counts a receipt as witnessed under the key in `CAPSULE_WITNESS_DIRECTORY`, as it does under `--witness-directory`

`status` listed receipts that verify under the directory the environment variable names but graded only under `--witness-directory`, so a receipt the witness had issued read `witnessed none confirmed` and `awaiting witness 1` unless the flag was passed, contrary to the README. The flag still wins when both are given; an explicit `trust_anchor` is never replaced by the environment's directory; a malformed directory in the variable stops `status` with the same error the flag gives. The output now says what to set (`--witness-directory FILE` or `CAPSULE_WITNESS_DIRECTORY`) whenever receipts are sealed and no keys are supplied, including before the first checkpoint, and `compute_status` reports `witness_keys`. The README's `status` and witness lines match. ([#982](https://github.com/action-state-group/capsule-evidence/issues/982))

### Fixed (python-store): the README's request and respond example runs as written

It used an undefined seed, digest and anchor and a Coverage without a pin or freshness bound. The example now builds a responder and a requester book, shows where the digest and anchor come from and that a Coverage takes exactly one of `expected_pin` or `min_freshness`, and a test runs the README block unchanged. ([#983](https://github.com/action-state-group/capsule-evidence/issues/983))

### Added (go): `Input.DecisionID` writes an opaque top-level `decision_id`, with or without an effect

`Input.DecisionID` (a `*string`) makes `Build`, `BuildComposition` and `Seal` write the id as the capsule's top-level `decision_id`, committed to `capsule_id`, so every step of one purchase can carry one correlation id even when a step has no effect. An empty string is refused rather than dropped, and an `Extension` named `decision_id` follows the same non-empty-string rule and cannot repeat the field. It only groups records and is never a user, account or session id; `Effect.ExternalRef` keeps its per-effect meaning. On a composition it names the composition only. Matches the Python producer. ([#986](https://github.com/action-state-group/capsule-evidence/issues/986))

### Changed (capsulectl): require capsule-evidence go v0.9.0

`capsulectl` requires `github.com/action-state-group/capsule-evidence/go` v0.9.0 (it was v0.8.1), whose store writes checkpoints in the -01 form while checkpointed-local-log go v0.10.0 is in the same build. No action needed.

### Added (capsulectl): `disclose --withhold-payload CAPSULE_ID` leaves one record's originals out of a disclosure bundle

A repeatable flag, used with `--payloads selected` (`disclose` defaults to `all`, which refuses it), names records whose `agent_input` and `agent_output` originals are not carried; each verifies as WITHHELD and the other records are disclosed as before. An id that is not a 64-hex Capsule ID, or not a checkpointed record of the log, is refused before anything is written or recorded. For a log kept by a plugin, `LogBundleRequest.Withhold` hands the ids to the plugin, and the command is refused unless the log implements `LogWithholder`; a `BundleExtension` runs with the flag only if it declares `Withholds`. ([#991](https://github.com/action-state-group/capsule-evidence/issues/991))

### Changed (go/store): the UCP evidence-link reader reads the protocol-neutral record names of extension version 2026-12-16 ([#940](https://github.com/action-state-group/capsule-evidence/issues/940))

The reader accepts `commerce.terms`, `commerce.deal` and `commerce.order_entry`, and the `2026-12-16` deal shape: exactly one protocol reference (`ucp.checkout`, its digest equal to `response_digest`), the terms capsule, at most one approval proof (`ap2.checkout_mandate`, checked against the supplied mandate string), no `effect.request_digest`, every reference `SHA-256` and, as for every `2026-12-16` record, cited `acted_on`. A deal with no approval proof is valid and reported as "no approval proof", never as approved.

A record's own signed names choose the rules that read it, whatever version the merchant's profile entry now names: `ucp.*` records keep the `2026-12-06` rules, so a deal begun under `2026-12-06` and a later order entry read the same under a `2026-12-16` profile. A record whose names and shape disagree, and a deal whose terms, deal and entry records mix the two sets of names, match neither version: the record's role report and the order's `ucp.evidence_link.chain` fail; the chain also fails for any deal that fails its role report. Without a retained profile only the sealed-terms comparison is `NOT_CHECKED`; the terms capsule's shape is still checked.

The member form admits the optional `proofs` URL on the deal and on each record, and the profile config admits `history_card` and `evidence_requests`, each validated and not fetched. The UCP adapter's extension test data is replaced by agent-action-capsule's `schemas/examples/ucp-extension` and `vectors/ucp-extension` at 9964193cd73773c709a6353ee01f4d5cf8ba7e37, including the `2026-12-06` deal. See `docs/store/ADAPTERS.md`.

### Added (go/store): the UCP adapter verifies the AP2 mandate signature when the platform key is supplied, and `go/store/proofs` builds and reads the proof file of AAC section 13 ([#952](https://github.com/action-state-group/capsule-evidence/issues/952), [#953](https://github.com/action-state-group/capsule-evidence/issues/953))

- **Mandate signature.** `ucp.platform_keys` (a JWK Set or `keys[]` array in the trust policy's key sets, apart from the merchant's `ucp.keys`) lets the adapter verify the AP2 `checkout_mandate` compact JWS (`ES256`, `ES384` or `ES512`) under the key its header's `kid` names. `ucp.evidence_link.mandate_signature` is `PASS` or `FAIL` instead of always `NOT_CHECKED`; without the key set it keeps `NOT_CHECKED` with its earlier reason, and an SD-JWT is still not read. UCP describes the checkout mandate as an SD-JWT with key binding, which this check does not read (`NOT_CHECKED`): `PASS` applies only to a mandate that is a plain compact JWS. A passing signature shows the key the policy lists as the platform's under that `kid` signed those octets, not who the buyer is.
- **Proof file.** `go/store/proofs` writes and reads the `record-proofs/1` file of agent-action-capsule's `docs/interop/ucp-extension.md` section 13: witness stamps and countersignatures (the interop-profile-v2 section 11.1.4 acceptance receipt, not the bundle countersign). `Builder` adds an entry later without changing the earlier ones; `Verifier.Check` reports each entry as verified, does not verify or not checked against the record, with the section 13.4 outcomes (no proof file, could not fetch it, not usable, entries). It applies the public-file restrictions the shared witness checker does not, and fetches nothing. The tests run agent-action-capsule's proof vectors (pinned in `go/store/proofs/testdata/aac`). New page: `docs/store/PROOFS.md`.
- **Strict base64url in the UCP adapter.** The adapter's base64url decoder no longer skips carriage returns and newlines (Go's own strict decoder does), so a header, signature or key with a line break inside it is now rejected, in the merchant authorization and key paths as well as the new mandate check.

### Fixed (capsulectl): a failed or pending `scrapi+https://` witness delivery now says why

`cll checkpoint publish` and `cll checkpoint status` for a SCRAPI witness print a `reason` and a `detail` naming the witness host, the status class (a 404 means the endpoint is probably not a SCRAPI Transparency Service, a 5xx a service that is down or failing, a refused connection a witness that could not be reached) and what to do; `publish` ends with the same sentence instead of the generic "operation failed" line, with the same exit codes (1 failed, 4 pending). A `status` for a checkpoint with no delivery to the profile's current witness says so. The response body, token, keys and the endpoint's path are never printed, and the plain `https://` binding's output is unchanged. ([#956](https://github.com/action-state-group/capsule-evidence/issues/956))

### Fixed (capsulectl): a witness delivery failed for good now shows its cause in one line

A delivery that failed for good, such as a receipt that fails verification, showed only "not delivered: the delivery failed; it is not retried." (no status, no reason), and with the plain https witness `cll checkpoint status` and `publish` printed `state: failed` with no reason at all. The stored row already kept the error; the text now quotes it after a fixed label, as one line of printable ASCII capped at 160 bytes (a receipt's text is untrusted), and both bindings show it. A delivery the witness answered with an error still shows its HTTP status. ([#964](https://github.com/action-state-group/capsule-evidence/issues/964); the marks capsulectl searches for in the stored error text, a separate and older gap, are tracked in [#965](https://github.com/action-state-group/capsule-evidence/issues/965).)

### Fixed (capsulectl): a witness delivery's marks are kept in a structured field, not searched for in the error text, and adding one never cuts the stored cause

`capsulectl` read how a witness delivery went (the HTTP status the witness answered with, not reached, timed out and when, re-armed, sent again, re-anchored or not and why, the witness's last accepted checkpoint) by searching the free text of `LastError` for fixed phrases. That text also holds a receipt's verification error, so a receipt whose error quoted a phrase could make a failed delivery read as a network failure, a retry, or re-anchored (so `cll checkpoint publish` ended without a receipt and without an error). Adding a mark to a long cause also replaced the cause with the HTTP 409 text.

The marks now live in `WitnessState.Marks` ([checkpointed-local-log#360](https://github.com/action-state-group/checkpointed-local-log/issues/360)), which the submitter's own classification of the request fills in; a receipt error is never read for them, and `LastError` is stored as the runner gave it, up to 4096 bytes. Rows stored before the field (no `Marks.Version`) are still read from their text, as before, and are written in the new form the first time they are updated; a re-anchored mark that only text could have forged is not carried over. Those older rows keep the old exposure until then. `capsulectl/go.mod` requires checkpointed-local-log go v0.10.0, the release that adds the field. ([#965](https://github.com/action-state-group/capsule-evidence/issues/965))

### Fixed (capsulectl): a plain `https://` witness that fails now says what happened

On the plain https binding (the public witness the docs name), `cll checkpoint publish` and `status` printed only `state: pending` with the fixed pending line when an attempt was not reached, timed out or was refused, and the generic "operation failed" line for a checkpoint cut for another endpoint. They now say what the last attempt got (not reached or no valid reply, timed out, or the HTTP status), whether it is tried again, and, for a checkpoint with no delivery to the profile's witness, that it has none. Response bodies, tokens and endpoint paths stay out of the text, as on the `scrapi+https://` binding. ([#975](https://github.com/action-state-group/capsule-evidence/issues/975))

### Added (docs): design note on why a cll-binding witness Receipt cannot pass History `anchor_witnessed`

`docs/design/history-anchor-witnessed.md` traces the spec text (interop profile v1 §6.2.2), the producer and the reader for `anchor_witnessed`, and recommends keeping the check, documenting that a cll-binding witness does not witness a History anchor, and giving the public witness a registration whose leaf is the anchor. ([#993](https://github.com/action-state-group/capsule-evidence/issues/993))

### Fixed (docs): the History `anchor_witnessed` design note names this repository as the home of `capsulectl`

`docs/design/history-anchor-witnessed.md` said `capsulectl` lives in capsule-emit; it is this repository's `capsulectl/` (capsule-emit is an older name for the same repository). The hand-off now names capsule-evidence for the verifier text and documentation. ([#993](https://github.com/action-state-group/capsule-evidence/issues/993))

## 0.24.0 — 2026-12-17

### Fixed (python): a Receipt with COSE alg -19 from the public witness verifies, pinned by a real capture

The public witness has signed Receipts under COSE alg -19 (Ed25519, RFC 9864) instead of -8 since its 2026-12-17 deploy, so with `agent-action-capsule` 0.23.0 every checkpoint it accepted read as "does not verify under the directory's key" and nothing showed as witnessed. The check is agent-action-capsule's `witness.verify_receipt`, which accepts -19 beside -8 from 0.24.0 on; this package's floor for it is raised in the release that carries this change. New `python/tests/test_witness_receipt_alg19.py` verifies a real -19 Receipt captured from the live witness (`python/tests/fixtures/witness_receipt_alg19.json`) under the key `witnesses.json` lists, still verifies an alg -8 Receipt, and refuses the -19 Receipt under another key; it fails on agent-action-capsule 0.23.0. ([#980](https://github.com/action-state-group/capsule-evidence/issues/980))

### Changed (python): a new ledger is a SQL ledger; older ledgers take no new records and move with `ledger import --sql` (#637)

**After upgrading, `seal()` to an existing `./capsule-ledger` or `ledger.jsonl` raises `FlatLedgerWriteRefused` until you move that ledger.** Stop anything writing to it, then copy it into a new SQL ledger and point `seal()` at the copy: `capsule-evidence ledger import --sql ledger.jsonl capsule-ledger` for a flat file (a new `./capsule-ledger` is the default again), or, for an existing store, `capsule-evidence ledger import --sql capsule-ledger capsule-ledger-store` (a store that holds checkpoint stamps keeps its checkpoint chain, and a witness's receipts, with `capsule-evidence ledger import --sql capsule-ledger capsule-ledger`, which converts it in place, so you keep sealing to `./capsule-ledger` and change nothing else; a copy to a new directory starts a new chain, while a database destination whose `#name` is the old stamps' `log_id` continues it), then, after a copy, `seal(ledger="./capsule-ledger-store")` or set `CAPSULE_LEDGER=./capsule-ledger-store` in every process that seals: the default does not switch by itself, because the old `./capsule-ledger` is still there, and a process without `CAPSULE_LEDGER` is refused again (do not import a second time). The error prints the exact command for your path. The source is left as it is and stays readable.

A ledger that does not exist yet is created as a SQL ledger (a log and an artifact store in one SQLite database, written in one transaction). A flat `ledger.jsonl` or a CLL ledger store is still read by every reader, but takes no new record of any kind. `ledger import` always writes a SQL ledger (`--cll-store` keeps the old copy into an older store). The destination is made by the import and a failed import removes it. The import copies the old ledger's public (verification) keys into the new directory (`imported.pub.pem`) and, after the ledger is published, its producer key beside it (never replacing a key already there), so the copy verifies and signs as before even after the old ledger is deleted; an unreadable key file refuses the import. A database destination has no directory: keep the old `.signing_key.pub.pem` file and pass it to `verify` and `bundle` with `--public-key-file`, or old checkpoints are reported as INVALID, and the database ledger needs its own `signer=`, `signing_key_path=` or `CAPSULE_SIGNING_KEY_PATH`. A store with no checkpoint stamp also converts in place: `capsule-evidence ledger import --sql DIR DIR` builds the SQL ledger in a hidden sibling directory, then renames `DIR` to `DIR.pre-sql` and the built ledger to `DIR` (keeping the old ledger in `DIR.pre-sql`, its producer key where it was), holding the old writer lock throughout; a process killed between the two renames is finished by running the same command again (until then a new ledger is refused at that path). A store that holds checkpoint stamps converts in place too and continues its chain: it keeps the old `log_id` and checkpoint key, and the next checkpoint follows the newest stamp whose statement verifies and whose root the log rebuilds (#637). The import is refused when a later stamp already has a witness receipt, or when the store holds stamps under the same `log_id` and none of them can be continued, receipt or not, because a new chain there could fork one a witness holds. A copy to a new directory, or a flat ledger, starts a new checkpoint chain (a database destination whose `log_id` is the old one continues a store's chain, and refuses a flat ledger whose stamps carry it), and no old stamp is sent to a witness again; a continued chain sends each configured trusted witness, as backlog, the stamps the ledger holds no verified receipt from that witness for. A SQL ledger sends nothing to a witness URL with no key in CAPSULE_WITNESS_DIRECTORY: it sends a checkpoint only to a witness whose key is in the `witnesses.json` file that `CAPSULE_WITNESS_DIRECTORY` names.

### Changed (python): a SQL ledger's checkpoints, proofs, pending approvals and holds sum read only the records they need (#646)

A new SQL ledger declares the index paths `chain.parent_capsule_id`, `developer`, `disposition.verdict_class` and `effect.status`. For a SQL ledger the checkpoint and witness readers and a record proof's leaf read take the `checkpoint_stamp` and `checkpoint_witness_backfill` entries from a class-filtered read; `list_pending` reads the open-item and planned capsules, their closers and the records up the `supersedes` path; the holds engine's exposure sum reads the subject's records and the reserves they name. The index only narrows: the log still decides membership, order and the upper bound, every `entry` record is still read, and a ledger without the declared paths (another writer's) is read in full. Results equal the full scan's (differential tests) and read-count tests pin the saving. `status` still reads every capsule, because its counts by mode and provenance depend on each capsule's body.

### Changed (python): `ledger import` into a SQL_ASCII PostgreSQL database names the encoding (#937); a witness's continuity refusal says what it can mean and how to move a SQL ledger to a new `log_id` (#944)

An imported SQL_ASCII PostgreSQL message and the witness continuity warning are text changes only: no ledger, record or checkpoint format changes.

### Added (python): `bundle --correlation ID` scopes a bundle to the records whose whole `action_id`, `decision_id`, `effect.external_ref` or `chain.parent_capsule_id` is ID (#943); `bundle` carries padding leaves in a range (#945).

Both are read-side changes: no ledger, bundle or record format changes.

### Changed (python): `ledger view` and `ledger show` print a record whose fields were retyped, with its failure line

A changed ledger line whose `effect`, `disposition`, `chain`, `model_attestation`, `action_id`, `operator` or `developer` holds another type no longer stops either command with `AttributeError`; the record is printed with the same "this record fails verification" line as any other changed record. ([#835](https://github.com/action-state-group/capsule-evidence/issues/835))

### Changed (python): the PostgreSQL SQL ledger takes the log's session from `PostgresStore.session()`; the package declares its licence as an SPDX expression

The ledger no longer reads a private attribute of the log's store, and `python/pyproject.toml` uses `license = "Apache-2.0"` with `setuptools>=77.0.3`, as `python-store` does. ([#712](https://github.com/action-state-group/capsule-evidence/issues/712), [#550](https://github.com/action-state-group/capsule-evidence/issues/550))

### Fixed (python): `disclose` twice within one second no longer fails; the claims-order finding comes from agent-action-capsule

A disclosure record's `timestamp` now keeps microseconds (trailing zeros dropped, so the form is still one the TypeScript checkpoint verifier accepts), where it was whole seconds. The record's id is a content address that leaves out the signature, and the default ML-DSA signature differs on every run, so two `capsule-evidence disclose` runs of the same selection in one second produced the same id with different lines and the second failed with "already holds a different line", writing nothing to `--out` (so `disclose --out /dev/stdout | verify --bundle /dev/stdin` failed too). Each run is now its own recorded disclosure. ([#901](https://github.com/action-state-group/capsule-evidence/issues/901))

`verify --bundle` no longer carries its own copy of the check for a checkpoint refused only for the order of its signed claims. It takes agent-action-capsule's `checkpoint_claims_not_deterministic` finding, and checkpointed-local-log's detail of whether the order matches a known writer's order (an order match, not proof of which software wrote it). The sentences a reader sees are unchanged. The agent-action-capsule floor is now 0.23.0. ([#895](https://github.com/action-state-group/capsule-evidence/issues/895))

### Fixed (python): `verify --store` names a checkpoint refused only for its claims' order

A ledger whose checkpoint statement has a valid signature but claims that are not in deterministic CBOR order (checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order) was reported as "ledger does not match its signed checkpoint: a record was changed, removed or reordered". It now reads "a checkpoint statement's claims are not in deterministic CBOR order, as the format requires; its signature holds, but the statement was not compared with the ledger's entries". The ledger is still INVALID. A bad signature, a changed record or a root that does not rebuild keeps its old message and takes precedence over this one. ([checkpointed-local-log#307](https://github.com/action-state-group/checkpointed-local-log/issues/307))

### Fixed (python): `seal()` carries `external_ref` and the other Effect Record keys, and refuses an effect key it does not carry

`seal(payload, effect={...})` used to read only `type`, `status` and `request_digest` and drop every other key without a word, so a caller had no way to set the `external_ref` join key. It now also carries `external_ref`, `irreversibility_class` and `effect_attestation` (each a string) into the capsule's Effect Record. Any other key raises `ValueError` naming it, before anything is signed or appended, and `ADKCapsuleEmitter` checks its configured `effects` the same way at construction. `response_digest` stays derived by `seal()` for a `confirmed` effect (salted when `salt_digests` is on), so it is refused like any unknown key. The `autonomy` key the `seal()` docstring listed was never read; it is refused now too. The A2A boundary-seal example passed a `task_id` effect key that was always dropped; it no longer does, and its capsule output is unchanged. ([#967](https://github.com/action-state-group/capsule-evidence/issues/967))

### Changed (python): checkpointed-local-log 0.16 and agent-action-capsule's bundle extra

Requires `checkpointed-local-log>=0.16.0,<0.17` (was `>=0.13.0,<0.14`) and asks for agent-action-capsule's `bundle` extra, which its bundle module needs; no code changed.

### Changed (python): helpers write only registered `verdict_class` values (#298)

Three helpers wrote a `disposition.verdict_class` that agent-action-capsule's registry does not define. New records change as follows; records already sealed are not touched, and readers still accept the old values.

- `seal_adjudication` leaves `verdict_class` absent (was `assessed`). `action_type` stays `decide`.
- `log()` leaves `verdict_class` absent (was `logged`).
- `seal_bilateral` writes `executed` (was `confirmed`). `effect.status` stays `confirmed`, which is where that value belongs.

The terminal ledger table, the verification comment's evidence table and the permalink summary label a capsule with no `verdict_class` by record type: an adjudication shows the verdict it records (for example `contradicted:<owner_id>`), and a log entry shows `logged` (a display label, never written to the capsule). Only other capsules fall back to `disposition.decision`, so neither shows `accept`.

`seal_ghost` still writes `countersign_refused` until draft-mih-agent-bilateral-attestation registers it; a test fails once it is registered, so the exception is removed then. The docs, `examples/quickstart_demo.py` and `examples/amaury-receipt-pack` no longer show `verdict="confirmed"` (the receipt pack's `sample_ledger.jsonl` is regenerated).

New tests run agent-action-capsule's registry-conformance check over one record from each of `seal`, `log`, `seal_adjudication`, the four `bilateral` helpers and `seal_approval` (adapters, `gate_and_emit`, holds and settlement are not covered); `effect.type` is report-only there.

### Fixed (python): a witness backlog no longer counts an unverified receipt as delivered (#642)

For a file ledger too, when `CAPSULE_WITNESS_DIRECTORY` holds a key for a witness's URL, a checkpoint's receipt (or a `checkpoint_witness_backfill` line) settles that witness's backlog only if it verifies; otherwise the checkpoint is sent again. Without a directory or a key for the URL the ledger writer is still trusted (`docs/checkpoint.md`).

### Fixed (python): the witness path imports `cll.checkpoint`, not the deprecated alias (#725)

`capsule_evidence.witness`, `status` and `witness_bindings` import `cll.checkpoint` directly, so callers see no `DeprecationWarning` from `push()` or the witness path. `capsule_evidence.checkpoint` stays for outside callers.

### Changed (python): the SQL ledger uses checkpointed-local-log's public identity API (#712, part)

The SQLite and MySQL ledgers compare databases with `database_identity` from `cll.log.<backend>` and check the log's id, and no longer read CLL's private `_connection`.

### Fixed (examples): the A2A task-evidence reference derives the evidence ID under RFC 8785, and its positive vector's `taskBinding` is checked against the returned Task

`examples/a2a-task-evidence` hashed the Task Evidence payload with Python's sorted-key `json.dumps(ensure_ascii=True)`, which is not RFC 8785: non-ASCII text, a number written `1.0`, or member names above U+FFFF gave a different evidence ID than a JCS binding. It now uses RFC 8785, the CPB `jcs` canonicalization the profile declares. New `test_canonicalization.py` pins seven cases from an outside cross-binding vector set ([a2aproject/A2A#2576](https://github.com/a2aproject/A2A/issues/2576)); its digests are computed from `vectors/canonicalization_payload.json`, a fixed copy of the earlier positive payload, so regenerating the vector does not move them.

The positive vector's `taskBinding: PASS` held by construction: the server let the SDK pick the response Artifact's id while the sealed payload recorded `response`, and the demo and tests took the observed ids from the bundle under check. The server now sets the Artifact id it commits, `run_demo.py`, `make_tamper_vector.py` and `test_flow.py` build the observed context from the returned Task (`verifier.observe_task`), with the authority and the authorized signer key taken from the verifier's own configuration, not from the bundle, and both vectors are regenerated. A test fails when the returned response Artifact id differs from the committed one. ([#878](https://github.com/action-state-group/capsule-evidence/issues/878))

### Added (capsulectl): `docs/EXTENSION-SEAM.md` names the two places a plugin of your own plugs in, with vectors and tests

A plugin that reads evidence and decides or reports on it plugs in at one of two points that already exist: a check plugin (`check-plugin/v0`) before an action, and a `capsulectl-<name>` plugin (`cli-plugin/v1`) after the work whose result `publish` seals, chained to the record it is about. The new document says what each receives and returns and how the core records it. `capsulectl/schemas/extension-seam-vectors` holds the sealed-answer and request vectors; a new test runs an out-of-tree launcher through the second point and verifies what it published. No contract changes. ([#598](https://github.com/action-state-group/capsule-evidence/issues/598))

### Removed (go store, python store, capsulectl): the agent-action-capsule `standardhistory` import and the old Standard History API; a standard_history card is derived and checked only by what the host registers ([#848](https://github.com/action-state-group/capsule-evidence/issues/848) part 2, [#962](https://github.com/action-state-group/capsule-evidence/issues/962))

Part 1 ([#849](https://github.com/action-state-group/capsule-evidence/pull/849)) added the neutral seams; evidencebook owns `standardhistory`, so the stores and capsulectl no longer import it. This is a breaking change for a host still on the old API; move to the seams first.

- Go store: removed `StandardHistorySource` and `Config.StandardHistory`, `DeriveStandardHistory`, `DisclosurePolicy.StandardPolicy`, `CheckStandardHistoryMaterial` with `StandardHistoryMaterial` and `DealMapping`, and the `AsOf` field of `StandardHistoryAnchor` (its `Anchor`, `AnchorTime` and `FirstCheckpointTime` stay). A book serves `standard_history/1` only through a registered `CardDerivation`. `CheckStaple` has no checker, so it never passes a `standard_history/1` or `/3` card (`ErrNoCardChecker`); `CheckStapleWith` is the way. `VerifyHandedMaterial` stays. `DerivationStandardHistory` and `DerivationStandardHistory3` are plain strings.
- Python store: removed `StandardHistorySource`, `Book(standard_history=)` and `derive_standard_history`; `check_staple` without a checker raises `CardNotCheckedError` for a `standard_history/1` or `/3` card instead of running a built-in check.
- capsulectl: `verify --history` has no built-in check of a `standard_history/1`, `/3`, `/4` or `/5` card. A card whose token no plugin declares is not checked: NOT_ACCEPTED with nothing failed, exit 3, as the checker contract says. A declared checker decides as before.

The shared reply vectors (`go/store/testdata/standard-history-respond/vectors.json`) and staple vectors are unchanged byte for byte; the store's tests serve fixed cards from a registered function, kept in `cards.json` beside the vectors. Fixes [#962](https://github.com/action-state-group/capsule-evidence/issues/962).

### Added (adapters): `adapters/dapr` and `adapters/buzz`, the Dapr workflow-history adapter (Go) and the Buzz event adapter (Python), folded in with their history

The standalone `capsule-emit-dapr` and `capsule-emit-buzz` repositories now live as folders, each with its own check script and a path-filtered CI workflow (`adapter-dapr`, `adapter-buzz`). The Go module is `github.com/action-state-group/capsule-evidence/adapters/dapr`; the Python package keeps the name `capsule-emit-buzz`. The Dapr adapter emits format 4 (draft -05) through `emit.Build` and binds `effect.response_digest` to a JSON digest of the workflow's result, where the standalone repository emitted format 2 (draft -02) and used the signature-chain head; a completed workflow with no result in its history is `dispatched`. Capsule IDs it produced before differ from the ones it produces now. No release has been made from the folders. New pages: `docs/adapters/dapr-go.md` and `docs/adapters/buzz.md`, linked from `docs/adapters/README.md`. ([#856](https://github.com/action-state-group/capsule-evidence/issues/856))

### Changed (capsulectl): carry the capsule-cli changes made after the copy (through capsule-cli cea2a075); a ledger record whose producer key was purged reads as could not check, not failed

capsulectl carries the capsule-cli `cli/` changes after f34d7ab3: the `verdict_counts` read and envelope-FAIL rule (fb893435), `ask` over HTTP and its signed ask and poll (7b84300b, 035853c4), the empty-history Bundle and unverified-checkpoint gate (d94cb088), an unmatched countersign signer never reported independent (b435d528), a ledger profile resolving stored ML-DSA keys so an unlisted signer is could not check (44e189a1, capsule-cli#809) and the untrusted-signer wording (930e75f7). A ledger record whose stored producer key was purged or never kept, read with no key supplied or none that matches, now reads as could not check (exit 3) with its own sentence instead of failed; a wrong stored key stays failed. capsulectl pins `capsule-evidence/go` at the commit with `artifact.ErrKeyUnresolvable` until a `go/v*` tag carries it. ([#880](https://github.com/action-state-group/capsule-evidence/issues/880), [#909](https://github.com/action-state-group/capsule-evidence/issues/909))

### Changed (capsulectl): a plugin declares `ledger_offline` itself, in place of a list of names in the core

The handshake (`cli-plugin/v1`) gains an optional boolean member `ledger_offline`: the plugin's own word that it never reads or writes a profile's log, so a read-only ledger profile does not stop it. The core no longer carries a list of plugin names (`contract`, `discover`, `judge`, `calibration`, `map`, `settlement`), and its help groups no longer name them. A plugin without the member is refused on a ledger profile, and the refusal now says to install the plugin's current release. A plugin built on the host package sets `PluginMetadata.LedgerOffline`. `docs/PLUGINS.md` and the skill's plugin reference are updated.

Upgrade: when you upgrade capsulectl, also install the current release of `contract`, `discover`, `judge`, `calibration`, `map` and `settlement` if you use them (`capsulectl plugin install`). An older installed copy is refused on a ledger profile until you do. In `--help`, a discovered `settlement` plugin is listed under Expert (it was under Verify) and `result` under Expert (it was under Record). ([#903](https://github.com/action-state-group/capsule-evidence/issues/903))

### Changed (go/artifact): a purged producer key with only another signer's key supplied is `artifact.ErrKeyUnresolvable`

A store opened with `artifact.ResolveStoredKeys()` now reports `artifact.ErrKeyUnresolvable` ("no key to check this signature with") from `Get` of an ML-DSA record whose stored `producer_public_key` was purged when the caller supplies no key or only keys that do not match the signature's kid, as AAC's Key discovery requires ("unresolved, a failure distinct from an invalid signature"). It still matches `artifact.ErrInvalid`. A wrong stored key, an altered capsule and a matching key whose signature fails stay `artifact.ErrInvalid` alone. ([#919](https://github.com/action-state-group/capsule-evidence/issues/919))

### Changed (docs): the OpenTelemetry options page quotes the quickstarts in `examples/otel/`, and its checker reads them there

`docs/otel/README.md` quoted the quickstarts from the `capsule-examples` repository at a pinned commit and told Option N readers to run from a `capsule-examples` checkout. Every quoted quickstart block now comes from `examples/otel/` of this repository at one pinned commit, and every quickstart run command is `sh examples/otel/run.sh <option>` from the repository root. `scripts/check_otel_docs.py` checks the page against `examples/otel/` and rejects a quote of `capsule-examples` anywhere on the page. ([#922](https://github.com/action-state-group/capsule-evidence/issues/922))

### Fixed (capsulectl): `http poll --wait` and `--not-before` help now name both limits

The help said `--wait` never reads before the Retry-After time and then takes the final read after the window closes, and did not say that any status other than 204 ends the run. The code cuts a Retry-After or `--not-before` past the window to one second after it, and stops at `--max-retries` with the window still open, leaving the final read to the caller. Only the flag help changes; the behavior was already right. ([#927](https://github.com/action-state-group/capsule-evidence/issues/927))

### Changed (capsulectl): a call starts only the plugins its command needs

capsulectl no longer starts every installed plugin's metadata handshake on every run. When it builds its command tree, a core command (`profile`, `seal`, `verify`, `--version` and the rest) starts none (`verify --history` still looks for its checker plugin when it runs); `capsulectl <plugin> ...` starts that plugin alone; a command a plugin owns (`bundle`, `store init`, a checkpoint cadence, narration wording, `doctor --install-check`) starts the profile's owner alone. `--help`, `help`, completion, an unknown command, `plugin ls` and `doctor` still list every plugin. A missing or broken plugin now fails only the command that uses it. `cli.NewCommand()` still builds the tree with every plugin; `cli.NewCommandFor(args)` builds the one a process started with `args` needs, and `cmd/capsulectl` uses it. ([#934](https://github.com/action-state-group/capsule-evidence/issues/934))

### Changed (python-store): admit agent-action-capsule 0.24

`capsule-evidence-store` now accepts `agent-action-capsule>=0.21.0,<0.25`, so the Shelf storage interlock, which installs agent-action-capsule from its main head (0.24.0), resolves again. The store's tests pass against AAC 0.24.0. ([#936](https://github.com/action-state-group/capsule-evidence/issues/936))

### Added (CI): a light evidencebook check on pull requests that change capsulectl or the stores ([#968](https://github.com/action-state-group/capsule-evidence/issues/968))

The `evidencebook canary` workflow (`scripts/evidencebook-canary.sh`) builds capsulectl and evidencebook's `capsulectl-book` plugin from the pull request head and runs `capsulectl verify --history` on a `standard_history/1` card: not checked without the plugin (exit 3), accepted with it, refused under another holder's key. A change that breaks that route, or that stops evidencebook compiling against the stores, now fails here, not in evidencebook's CI after the merge.

### Fixed (examples): the boundary-seal `SHA256SUMS` records the current `agent_card.json`, and a test keeps it matching

`examples/a2a-ap2/boundary-seal/SHA256SUMS` still listed the hash `agent_card.json` had before the package rename changed its `documentationUrl`, so `sha256sum -c SHA256SUMS` failed on that line. The line now records the file's current hash. `test_sha256sums.py`, which the example's existing test run picks up, fails when any listed file stops matching, a listed file is missing, or one of the six files the manifest lists today loses its line. ([#971](https://github.com/action-state-group/capsule-evidence/issues/971))

### Added (examples): the OpenTelemetry quickstarts and the claims dataset move here from capsule-examples

`examples/otel/` holds the six OpenTelemetry quickstarts (N, 1, 2, 3, 4 and 5), their shared claims agent and checks, and the Jaeger demo; `examples/claims-dataset/` holds the fictitious claims they read. They use the `capsule-evidence` package (`capsule_evidence` imports, `capsule-evidence` command), run through `sh examples/otel/run.sh`, and run in CI on Python 3.10 and 3.13 against the latest release and this checkout (option 4, which builds from the checkout, against the checkout only). The history of both folders comes with them. ([capsule-examples#18](https://github.com/action-state-group/capsule-examples/issues/18))

### Changed (docs): the OpenTelemetry agent guide is regenerated from evidencebook's otel-capsules skill

The skill's maintained copy is `skills/otel-capsules/SKILL.md` in evidencebook (evidencebook-skills is archived), so `scripts/check_otel_docs.py` now pins evidencebook at 38ccbf2 and `docs/otel/agent-guide.md` is regenerated from it. The guide now links the quickstarts in `examples/otel/`. ([capsule-examples#18](https://github.com/action-state-group/capsule-examples/issues/18))

### Changed (capsulectl): require the released capsule-evidence/go v0.8.1

`capsulectl/go.mod` now requires `github.com/action-state-group/capsule-evidence/go v0.8.1` (tag `go/v0.8.1`, commit 7a1e3ae5) instead of a pseudo-version of it, so the capsulectl tag builds against a released library ([evidencebook#1950](https://github.com/action-state-group/evidencebook/issues/1950)).

### Changed (go, capsulectl): require agent-action-capsule go v0.31.0 and checkpointed-local-log go v0.9.0

The `go` and `capsulectl` modules now require agent-action-capsule/go v0.31.0 and checkpointed-local-log/go v0.9.0 (alg -19 receipts, `inference-service-history/3`). `capsulectl verify` reads an empty-history Bundle whose `checkpoint` is not an object (a string or `null`) as `INVALID` (exit 1, `checkpoint_authentication_invalid`) instead of `INCOMPLETE`, as agent-action-capsule's changelog states; a `/3` history's `detail.witness` also carries `no_receipt`, `revision` and `witness_named`. ([evidencebook#1950](https://github.com/action-state-group/evidencebook/issues/1950))

## 0.23.0 — 2026-12-14

### Changed (python, ts, breaking): the releases under the `capsule-evidence` name

PyPI `capsule-evidence` 0.23.0 (import `capsule_evidence`) and npm `@action-state-group/capsule-evidence` 0.4.0 (the name's first automated release; 0.3.2 was uploaded by hand from the rename commit to create the package) continue `capsule-emit` 0.22.0 and `@action-state-group/capsule-emit` 0.3.2, which are the last releases under the old names and say so. Change the dependency name and the import (`capsule_emit` -> `capsule_evidence`, the console scripts `capsule-emit`, `capsule-emit-server` and `capsule-emit-agentgateway` -> `capsule-evidence`, `capsule-evidence-server` and `capsule-evidence-agentgateway`); the library behavior, the wire formats and the on-disk ledger layout are unchanged, so existing ledgers, signed records and pinned vectors keep working. The Go module is `github.com/action-state-group/capsule-evidence/go`; the old path's last release, `go/v0.7.1`, carries a deprecation notice. The crates `capsule-evidence`, `capsule-evidence-artifact` and `capsule-evidence-store` are published separately.

## 0.22.0 — 2026-12-14

### Changed (ts, breaking for custom stores): artifact `Store` gains `namespace` and `init()`

npm `@action-state-group/capsule-emit` 0.3.2: a custom artifact `Store` written against 0.3.1 (`put`, `get`, `purge`) must now also provide `namespace: string` and `init(): Promise<void>`. The release also carries the artifact-store changes of main since 0.3.1.

### Changed (python, ts): `capsule-emit` becomes `capsule-evidence`

This is the last line released under the old names. The Python distribution `capsule-emit` (0.22.0) and the npm package `@action-state-group/capsule-emit` (0.3.2) are renamed `capsule-evidence` and `@action-state-group/capsule-evidence`, with the Python import `capsule_emit` becoming `capsule_evidence` and the console scripts `capsule-emit`, `capsule-emit-server` and `capsule-emit-agentgateway` becoming `capsule-evidence`, `capsule-evidence-server` and `capsule-evidence-agentgateway`. The first release under the new names follows this one; the old names get no releases after it. This release carries the changes listed below it unchanged. ([#538](https://github.com/action-state-group/capsule-evidence/issues/538))


### Added (go/store, rust/capsule-emit-store): bundle verification takes public keys

Go `store.VerifyBundleWithKeys(data, publicKeys...)` and Rust `bundle::verify_bundle_with_keys(data, &[public_key])` verify an Evidence Bundle whose checkpoint is signed with ML-DSA, as capsule-emit writes by default: the checkpoint names its key only by thumbprint and the bundle carries no public key, so `VerifyBundle` could not authenticate it. Unlike `VerifyBundle` it also runs the strict verifier's record signature check, so a record whose producer signature fails is refused (a record the keys cannot resolve is not judged). Every key (32 bytes Ed25519, 1952 ML-DSA-65, 2592 ML-DSA-87) is accepted, on the caller's word, as a checkpoint key for the log the bundle names, and an ML-DSA key is also a candidate for the composed members; an authenticated anchor here means signed by a key you gave, not by whoever runs the log, and a key the caller supplies resolves a signature without saying whose key it is. The call applies the bundle limits before it reads the keys and returns `VerifyBundle`'s error unchanged first, and with no key it is `VerifyBundle`. A producer-selected bundle (`capsule-emit bundle --record`) leaves its interval coverage "withheld", so its anchor is not reported authenticated. Tested on a bundle capsule-emit wrote under its default (`go/store/testdata/mldsa_default_bundle.json`): with the key the checkpoint is signed by that key, with another key or another log it is not, and a flipped record signature byte is refused.
([#841](https://github.com/action-state-group/capsule-evidence/issues/841))

### Changed (python-store): the checkpoint reader follows checkpointed-local-log Go v0.6.0

The shelf's checkpoint reader (`capsule_emit_store` `read_checkpoint`) now agrees with Go's on the cases the Go release changed (the Shelf storage interlock compares them): a `cadence` claim no longer refuses a checkpoint (it is OPTIONAL in draft -03 and the draft names no refusal), `alg` -19 (Ed25519, RFC 9864, which -03 §4.1 requires a verifier to verify) is read as -8 is, and a `log_size` of 2^50 or more is refused. The marks for cases Go now reads as the spec does are gone from the parity table, and the one new case where Go refuses what the spec accepts (an unprotected header map length not in its shortest form) is pinned beside its sibling. Rust crates now pin agent-action-capsule 0.17.0 (0.15.0 requires checkpointed-local-log ^0.6.0, 0.17.0 ^0.8.0).

### Added (go/store, python-store): neutral derive and checker seams for Standard History cards

A host registers a derive function for `standard_history/1` (Go `Config.CardDerivations` with `CardDerivation{Derive, Compare}`, Python `Book(card_derivations=...)`); the store keeps the gate, anchor, reply envelope and seal and checks only that the bytes are one JCS object. `CheckStapleWith` (Go) and `check_staple(..., checker)` (Python) take a card checker whose answer is accept, refuse or not checked, and only accept passes. Go also gains plain as-of fields on `StandardHistoryAnchor` and `VerifyHandedMaterial`, the bundle verification behind `CheckStandardHistoryMaterial` in plain values. Everything is additive: `StandardHistorySource`, `CheckStaple` and the AAC import stay until the host switches (part 2).
([#848](https://github.com/action-state-group/capsule-evidence/issues/848))

### Changed (python, go, breaking): ML-DSA-65 is the default signing algorithm for new keys

A new signing key (`LocalKeypairSigner` for a missing key file, `produce.generate_signing_identity`) is ML-DSA-65. An existing key file keeps its algorithm, so an Ed25519 key keeps signing Ed25519. ML-DSA checkpoints are now cut and sent to a witness with `Checkpoint-Key`.

capsule-emit writes the public key beside the signing key (`<key>.pub.pem`, public keys only, one per key across `rotate()`), and, for a key file that is not the ledger's own, also beside the ledger's key file, so its ledger readers pick it up either way. A key found there resolves a signature; it does not say who signed.

**Go:** `GenerateSigningIdentity` makes a new ML-DSA-65 signing identity and returns its private key; `Sign` and `Seal` still sign with whatever identity the caller passes, so an Ed25519 identity keeps working.

**Output changes:** `verify` and `bundle` print the key thumbprint and what the signature shows, and a signatures row checked by a key that travels with its record, an Ed25519 key included, shows "–" with the line "signature verifies against a key supplied with the record" instead of a plain pass; the verdict and exit code are unchanged ([#776](https://github.com/action-state-group/capsule-evidence/issues/776)). `evidence` leaves the viewer link out for ML-DSA records and says why; the Evidence Request profile requires Ed25519 for its replies and refusals.

**Breaking for library callers:** an ML-DSA record names its key by thumbprint, so `verify_capsule_signature*`, `verify_store_signed`, `verify_record_proof`, `verify_disclosure` and `verify_envelope` need `keys=` (for a ledger, `capsule_emit.keys.ledger_public_keys(path)`), and a counterparty needs the `.pub.pem`. Records written with the new default do not open in a counterparty's capsule-emit 0.20.0 or older (docs/ledger.md) or in capsule-viewer ([#1066](https://github.com/action-state-group/capsule-viewer/issues/1066)).
([#655](https://github.com/action-state-group/capsule-evidence/issues/655))

### Fixed (go/store, rust/capsule-emit-store, breaking): `policy_check` reads `MISMATCH` only where the carriage authenticated a signed asker

A request the asker signed but sent without transport authentication is answered as a stranger's, so an honest refusal of something only a signed tier is answered (`policy_declined`, `not_authorized`, `no_such_subject`) read as a broken promise. A verdict that depends on a signed tier (the pack does not answer the ask to a stranger) is now `NOT_CHECKED` unless `PolicyEvidence.CarriageAuthenticated` (Rust `PolicyLogEvidence.carriage_authenticated`) says the carriage authenticated the request as the asker; with it, a real broken promise still reads `MISMATCH`, and says it rests on the asker's own statement. A counterparty-only answer refused with `not_authorized` now also needs a record naming the asker in the log that answered, as `policy_declined` already did. `derivation_unsupported`, which a responder sends from registration alone, and refusals of what a stranger is answered keep their verdicts. Breaking for a caller that read `MISMATCH` without setting the carriage evidence: Rust `policy_check` without `PolicyLogEvidence` now reads `NOT_CHECKED` for these; set `carriage_authenticated` only when the transport did authenticate the asker. The shared vectors (`go/store/testdata/disclosure-pack/check-cases.json`) cover both directions for each reason.
([#829](https://github.com/action-state-group/capsule-evidence/issues/829))

### Fixed (python): `ledger view` heads a changed record truthfully, and `ledger show` says it fails verification

A ledger whose only record was changed after sealing was headed `(0 record(s))` over a table that listed it. When a listed record is held apart, `ledger view` (and `--chains`) now heads `(N record(s) listed, M held as capsule)`; otherwise the heading stays `(N record(s))`. `ledger show <id>` prints `✗ changed after sealing: this record fails verification` (`✗ this record fails verification` for another cause) before any field of a record that fails verification, and the class line alone for a record held apart. The exit codes are unchanged. `examples/dapr-agents-capsule/README.md` now describes the three-capsule run `demo.py` makes, with no printed link.
([#830](https://github.com/action-state-group/capsule-evidence/issues/830))

### Added (python): `verify_settlements` takes `keys` for ML-DSA legs

`capsule_emit.settlement.verify_settlements(..., keys=[cosekey.Key, ...])` passes candidate keys to agent-action-capsule's settlement check, so an ML-DSA leg verifies instead of reading `envelope_key_unresolved`; a key policy names such a key by `cosekey.thumbprint(key, "sha256").hex()`. It needs agent-action-capsule 0.21.0 or later, and raises `RuntimeError` naming that version with an earlier one; a call without `keys` is unchanged.
([#801](https://github.com/action-state-group/capsule-evidence/issues/801))

### Breaking (python): `verify --bundle` refuses a checkpoint with claims out of order, and says why

A checkpoint whose signature holds but whose claims are not in deterministic CBOR order is refused with its own finding, `checkpoint_claims_not_deterministic`, instead of reading as a bad signature: "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. Nothing here shows the content was changed after signing." The sentence naming checkpointed-local-log appears only for the order that writer used; any other order gets the line without it. Such a file is INVALID with every `checkpointed-local-log` version, including those that accepted it before. capsule-emit decides this itself until `checkpointed-local-log` names the refusal ([checkpointed-local-log#299](https://github.com/action-state-group/checkpointed-local-log/issues/299)), when this local check goes away.
([#828](https://github.com/action-state-group/capsule-evidence/pull/828), [checkpointed-local-log#299](https://github.com/action-state-group/checkpointed-local-log/issues/299))

### Changed (python, breaking): `verify_disclosure` returns only failures in `errors`

`errors` from `verify_disclosure` holds only what made the check fail; it no longer carries notices, so a caller that logged or counted them calls the new `verify_disclosure_detailed(d)`, which returns `(ok, errors, notices)`. `verify_record_proof_detailed` does the same for one record proof; `verify_record_proof` is unchanged. `capsule-emit verify --bundle` on a disclosure file prints `FAIL` lines, then `NOTICE` lines, and its `--json` gains `notices`; exit codes are unchanged. Telling the two apart is checkpointed-local-log 0.12's, which capsule-emit now requires.
([#743](https://github.com/action-state-group/capsule-evidence/issues/743))

### Fixed (go/store, rust/capsule-emit-store): `policy_check` reads a broken promise to a counterparty as `MISMATCH` again where the asker can show it

A `policy_declined` of an answer only a counterparty gets is a `MISMATCH` when the asker shows a record naming it in the log that answered (`PolicyEvidence.Included`; Rust `PolicyLogEvidence` with `policy_check_with_log`) and that the carriage authenticated the request as it (`CarriageAuthenticated`), and no budget could explain the refusal. Without those it stays `NOT_CHECKED`, and the reason says which was not shown. Unlike the inclusion proof, a `MISMATCH` under this rule rests on the asker's own statement that its carriage authenticated the request: no third party can check that, so a result shown to anyone else says so.
([#823](https://github.com/action-state-group/capsule-evidence/issues/823))

### Fixed (go/store): the MCP and A2A manifest lists `standard_history/1` only when it is answered

The manifest ignored a carriage's `SharePolicy` switch and was built once, so it could list a card that was refused. It is now built per call from the policy in force: the disclosure policy the book holds, else the carriage's. `Book.Manifest` follows a held policy too. A host serving an A2A Agent Card calls `AgentCard()` per request to pick up a change.
([#824](https://github.com/action-state-group/capsule-evidence/issues/824))

### Changed (python, breaking): `disclose` refuses a selection that names no record

It used to append a disclosure record of nothing. `--out` is opened before anything is recorded; the ledger record is still appended before the file is written, and if that write then fails, the command exits 1 and names the record the ledger holds.
([#600](https://github.com/action-state-group/capsule-evidence/issues/600))

### Changed (python, breaking): `disclose --out` never overwrites a file

**Breaking:** `--out` refuses a path that already exists (`… choose another name. Nothing was recorded.`) and records nothing. Before, it overwrote any file, the ledger itself included. A pipe, or `/dev/stdout` to a pipe or terminal, still works; to write to a file by redirection use `--json` without `--out`.
([#831](https://github.com/action-state-group/capsule-evidence/issues/831))

### Changed (python): the adopter path says what happened

`ledger view` marks a failed record in words (`✗ changed after sealing`, or `✗ failed verification`); `verify --store` names a failed record by its position and `capsule_id`; `push()` says on stderr why it sent nothing (no witness configured, or witnessing off). The README and start-here install into a virtual environment.
([#611](https://github.com/action-state-group/capsule-evidence/issues/611))

### Added (python): `verify --store` groups records by OTel span

When two verified records name one span, it lists them by trace and span id digest, as `capsule-verify-records` does.
([#651](https://github.com/action-state-group/capsule-evidence/issues/651))

### Changed (rust/capsule-emit-store, breaking): JCS is agent-action-capsule's

The crate's copied serializer is gone. Output is the same, except that a value nested more than 128 levels deep is now refused, as in the other implementations.
([#664](https://github.com/action-state-group/capsule-evidence/issues/664))

### Added (go/store): the responder enforces a host's `disclosure-pack/0` member

Set `ResponderPolicy.Pack` (on a shelf, `ShelfConfig.Responder`) to the member the host's commitment pins. Its tiers decide what is answered, and neither a derivation grant nor a record permission widens it; `standard_history/1` keeps its own switch. Its budgets are counted per requester in memory, charged by who asks and never by what the subject holds, once per recorded answer across a window roll. Its `max_request_bytes` holds on `Respond`, MCP and A2A; the manifest and `Doctor` describe it. `Open` refuses a member that lists a derivation digest or `standard_history/5`, naming them, since this responder computes neither, or a private class it does not know. Without `Pack`, answers are unchanged. A windowed shelf refuses `RefusalPolicySpecific`.
([#789](https://github.com/action-state-group/capsule-evidence/issues/789))

### Changed (go/store, breaking): a member lists `standard_history/5` only for a book that answers it

`ReadEarlierPolicy` listed `standard_history/5` whenever the switch was on. It now does so only when `EarlierDefinitions.StandardHistory` is set; a host whose responder has a standard-history source must set it. `SharePolicy.Pack` and `DisclosurePolicy.Pack` take the same `EarlierDefinitions` as an optional argument, and the holder's switch is kept in the member's `settings`.
([evidencebook#1558](https://github.com/action-state-group/evidencebook/issues/1558))

### Fixed (go/store, rust/capsule-emit-store): `policy_check` no longer reads these honest refusals as `policy_mismatch`; results change

- A derivation over a subject it does not apply to, such as a history card over a `checkpoint_range` or a `record`, now reads `MATCH`: no policy promises that answer. History cards apply to `full_history` and `checkpoints`, `standard_history` and Service History to `full_history`, `exchange_corroboration/1` to `correlation`.
- A refusal of an `exchange` or `correlation` subject that only the asker's own `subject_records` list would show it was entitled to now reads `NOT_CHECKED`: the responder may hold a record of that subject naming someone else ([#822](https://github.com/action-state-group/capsule-evidence/issues/822)). A `record` subject is held as before.
- A signed asker's `policy_declined` of an answer only a counterparty gets, or when either signed tier has a finite budget, now reads `NOT_CHECKED`: a windowed responder may not recognize the asker as a counterparty, or may have counted it in the other signed tier, whatever the asker's evidence shows.

([#820](https://github.com/action-state-group/capsule-evidence/issues/820), [#789](https://github.com/action-state-group/capsule-evidence/issues/789))

### Changed (python, breaking): `ledger view` no longer shows a dispatched effect as `applied`

An effect sealed `dispatched` now reads `dispatched_unconfirmed`, the verifier's word for it; only an effect the verifier reads as confirmed (status `confirmed` with a response digest) reads `applied`, and only such a record is labelled `(confirmed)`. A script that matches `:applied` no longer matches unconfirmed effects. The effect column widens to fit.
([#610](https://github.com/action-state-group/capsule-evidence/issues/610), [#569](https://github.com/action-state-group/capsule-evidence/issues/569))

### Fixed (python): `ledger show` passes over a line whose `capsule_id` is not a string

It raised instead of finding the record asked for. ([#769](https://github.com/action-state-group/capsule-evidence/issues/769))

### Fixed (go/store): `PolicyCheck` no longer reads an honest `policy_declined` as `policy_mismatch`; results change

A `policy_declined` of a listed answer was a `MISMATCH`, although a responder also sends that reason for a pin or freshness floor it cannot meet, a subject it does not hold, and what a derivation's definition requires. It is now a `MISMATCH` only when the request pins a checkpoint the responder signed, that the asker held when it asked, of the log named by the commitment the asker fetched for this ask, and asks for `checkpoints` or a history card; every other one is `NOT_CHECKED`, including some that read `MISMATCH` before. An asker supplies the new `RetainedPolicy.LogID` and `PolicyEvidence.Checkpoints` (`PolicyCheckpointProof`); without them it gets `NOT_CHECKED`. This applies to every member shape, so members without a profile now raise fewer findings: their `policy_declined` needs the same proof. Their other refusal reasons read as before.
([evidencebook#1529](https://github.com/action-state-group/evidencebook/issues/1529), [evidencebook#1559](https://github.com/action-state-group/evidencebook/issues/1559))

### Changed (go/store, the Rust and Python stores): which records a correlation subject names (breaking)

A record now answers `{"correlation": X}` exactly when X is the whole value of its `subject_ref` or of its `correlation.exchange_id` (Evidence Request -01 section 3.1.1); in a Rust shelf the second member is the profile's designated one, the first of `ShelfConfig::correlation_members`. Before, each record was held under one identifier only:

- a record with an `exchange_id` is now also answered under its `subject_ref`;
- a record that only cites a `subject_root` is no longer answered under that root's `subject_id`. For example, a `{"correlation": <case id>}` request to a case book answers only the records that carry the id.

A responder therefore may disclose a record it did not before. Every non-empty `subject_ref` is now a key a requester can ask for, including a per-step value, on a record that used to be reached only through its `exchange_id`. The sharing rules are unchanged: Go answers record bodies only to a counterparty of every record the key names, while the Rust and Python stores' `peers` setting answered any authenticated requester until it was narrowed the same way (evidencebook#1671). Do not put a value in `subject_ref` that should not select the record. The subject convention's admission rules, its index and the subject bundle are unchanged. In the shared vectors, `subject/admission.json`'s `held_under` is now a list. Removed: Python `capsule_emit_store.subject.correlation_of` (use `correlations_of`) and Rust `Subjects::cited_subject_id` (use `subject::correlation_ids`).
([evidencebook#1513](https://github.com/action-state-group/evidencebook/issues/1513))

### Changed (python, breaking): `verify --store` checks the content of bookkeeping lines

A checkpoint stamp, witness backfill or disclosure record could be rewritten under its old id and `verify --store` still passed. It now recomputes each one's id from the stored line. A run that exited 0 can now exit 1, naming the line, when the content does not match the id, a line repeats a JSON member, a padding record does not check out, or a stored line carries a kind only readers make up (`archived_segment`, `unreadable_entry`). The output ends with a `bookkeeping:` count that says which members no id covers. A disclosure record written by 0.15.0 or earlier reads `NOT CHECKED` and does not fail. ([what each id covers](docs/checkpoint.md#what-verify---store-checks-in-a-bookkeeping-line))
([#806](https://github.com/action-state-group/capsule-evidence/issues/806))

### Fixed (python): `build_capsule` refuses a non-string `effect_attestation`

It wrote a record that then failed verification. ([#808](https://github.com/action-state-group/capsule-evidence/issues/808))

### Changed (go/store): the UCP adapter attributes ML-DSA records

A merchant profile whose `config.record_kids` names an ML-DSA-65 or ML-DSA-87 key (an RFC 9964 public JWK, `kty` `AKP`) failed the `ucp.evidence_link.profile` check. The key is now used: a record signed with it is verified and attributed to it. An ML-DSA record no listed key matches reads `NOT_CHECKED`, or `FAIL` when its `key_id` cannot name the key its signature names. A `record_kids` entry that is not a record key, such as an EC key or an ML-DSA entry carrying `priv`, no longer fails the profile; it is passed over and the check's explanation (`-explain`) says why. ([#815](https://github.com/action-state-group/capsule-evidence/issues/815))

**Changed result:** an Ed25519 record whose signature and `key_id` verify, under a key the profile does not name, now reads attribution `NOT_CHECKED` instead of `FAIL`. A gate that stops only on `FAIL`, such as the exit status of `adapt ucp`, no longer stops on it: require attribution `PASS` to accept a record as the merchant's. An empty `record_kids` member now fails the profile; a profile naming only Ed25519 keys accepted it before.
([#818](https://github.com/action-state-group/capsule-evidence/issues/818))

### Added (go/store): `EarlierReading.Pack()`

It writes the `disclosure-pack/0` member that an earlier `policy` member reads as, such as capsulectl's `stranger_safe` and `share_deal_half`. It refuses a reading it could not write in full: holder settings, a stranger budget, or anything under contract.
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Changed (python, breaking): `verify --store` fails a ledger its checkpoints contradict

`capsule-emit verify --store` checked records one at a time, so it reported VALID after a record was deleted or two were swapped. It now also compares the ledger with every checkpoint the ledger holds and ends with a `ledger:` line. A run that exited 0 can now exit 1: when records were changed, removed or reordered under a checkpoint, when a checkpoint covers more entries than the ledger holds, or when a checkpoint's signature does not verify. A checkpoint whose signature cannot be checked here is reported as not checked, not as a failure. A ledger with no signed checkpoint reads `INCOMPLETE` and still exits 0. `bundle` refuses a contradicted ledger instead of using an older checkpoint. A passing line does not show that nothing is missing: whoever can delete records can delete a checkpoint too.
([#796](https://github.com/action-state-group/capsule-evidence/issues/796))

### Added (python): `verify --bundle` verifies a disclosure file

It takes the file `disclose --out` writes and exits 0 `VALID` or 1 `INVALID`.
([#742](https://github.com/action-state-group/capsule-evidence/issues/742))

### Fixed (python)

- `verify_disclosure()` now rejects a proof filed under another record's id, disclosed payload fields that differ from the signed `disclosed_fields`, a missing or different capsule copy in an envelope, and a proof or envelope for an id the disclosure does not list. ([#802](https://github.com/action-state-group/capsule-evidence/issues/802))
- `confirms=` of another stream's capsule adds its citation even when a caller's reference of another `type` carries the same digest. ([#794](https://github.com/action-state-group/capsule-evidence/issues/794))
- `seal()` and the other effect-taking calls now refuse an `effect.status` outside `planned`, `dispatched`, `confirmed`, `failed` and `reverted` when the record would fail verification with it. Put your own business status in the sealed payload. `build_capsule` still accepts another status when the record verifies with it, and now refuses a `planned` effect that carries an `effect_attestation`. ([#740](https://github.com/action-state-group/capsule-evidence/issues/740))
- `disclose`'s refusal for a record no checkpoint covers now says how to cover it (from Python, or a one-line `python -c` from the shell). ([#741](https://github.com/action-state-group/capsule-evidence/issues/741))
- `disclose` no longer carries `CAPSULE_WITNESS=stub` stamps, which made the disclosure fail its own verification. It says one was left out, and the disclosure is self-attested where the stub was the only stamp. ([#798](https://github.com/action-state-group/capsule-evidence/issues/798))

### Documentation

- What each witness receipt grade shows: `observed-only` shows existence and time, not that nothing was deleted. ([#800](https://github.com/action-state-group/capsule-evidence/issues/800))
- Which check catches a deleted or reordered record, and what it cannot catch. ([#744](https://github.com/action-state-group/capsule-evidence/issues/744))

### Changed (go/store): a member name in a derivation field path may hold `-`

A declared field such as `statement.model_attestation.compute_attestation.x-mesh-poc-v1.usage` now registers: `-` is allowed after the first character of a name. A holder on an earlier version refuses a definition that declares such a path. The Plan IR's dataset-plan field paths do not allow `-`. The shared vectors (`go/store/testdata/derivation/vectors.json`) are regenerated with a new record and a `mesh-member` definition, so the book's anchor moves from `134b49a8…` to `c7a40c60…` and its tree size from 10 to 11.
([evidencebook#1540](https://github.com/action-state-group/evidencebook/issues/1540))

### Added (go/store): the disclosure pack profile v0 (`disclosure-pack/0`)

`go/store` reads and writes the `policy` member of a signed `disclosure-policy/0` file under the [disclosure pack profile v0](https://github.com/action-state-group/evidencebook/blob/main/docs/disclosure-pack-profile-v0.md). The gate decides what each tier is answered, and the strangers' budget, from the member the sharing switches and a held disclosure policy read as. `PolicyCheck` checks a refusal against the policy retained when the request was made and raises `policy_mismatch`. A member a host supplies is not enforced yet ([#789](https://github.com/action-state-group/capsule-evidence/issues/789)).
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Changed (go/store): `history_segments: peers` is read as `counterparties`

Record, exchange and correlation bodies are answered only to a counterparty of every record the subject names. A signed requester that is not that counterparty, previously answered under `peers`, is now refused. `book doctor` says when the setting was narrowed.
([evidencebook#1138](https://github.com/action-state-group/evidencebook/issues/1138))

### Added (go/artifact): `ResolveStoredKeys()` reads a ledger's ML-DSA records

A Go artifact store constructed with `artifact.ResolveStoredKeys()` verifies an ML-DSA record with the public key stored in its `producer_public_key` artifact. The key authorizes nothing: a store with a trusted list reports an unlisted signer as `ErrUntrustedSigner`. The option is off by default.
([#782](https://github.com/action-state-group/capsule-evidence/issues/782))

### Changed (go/otelcollector): the Collector pins a published release set

`go/otelcollector/go.mod` requires the root module version that release set 1 carries, and CI fails when the Collector's pins or its built binaries differ from the set `release-set.pin` names (`scripts/check-release-set.sh`). A later set is adopted by moving `release-set.pin` and `go.mod` together.
([release set format](https://github.com/action-state-group/evidencebook/blob/main/docs/RELEASE-SET.md))

### Added (python): `verify --bundle` takes ML-DSA public keys

`capsule-emit verify --bundle` accepts `--public-key-file` for records signed with ML-DSA-65 or ML-DSA-87. It prints the key's thumbprint and shows the signature row as "–": the signature verifies against the key you supplied, which shows the bytes are unaltered since signing, not who signed them. `bundle` builds a Bundle of ML-DSA records, and `verify --bundle` checks it with the ledger's public keys.

Known limitation: Without `--public-key-file`, or with a key that is not the producer's, an ML-DSA record's signature is reported as not verifying. With no key that does not mean a bad signature; pass the producer's public key (PEM).
([#766](https://github.com/action-state-group/capsule-evidence/issues/766))

### Added (go): books with an ML-DSA record identity export Evidence Bundles

A `store` Book or Shelf with a `RecordIdentity` exports Evidence Bundles and builds reports that verify with that identity's public key. A record another ML-DSA key sealed is refused with `ErrUnsupported`, and a book on a SCITT substrate exports no ML-DSA record.
([#773](https://github.com/action-state-group/capsule-evidence/issues/773))

## 0.21.0 — 2026-12-09

0.20.0 was tagged but its PyPI upload failed ([#750](https://github.com/action-state-group/capsule-evidence/issues/750)), so 0.21.0 is the first PyPI release that carries the 0.20.0 changes below.

### Fixed (python): `evidence` no longer counts a record not held as capsule

`capsule-emit evidence` counted an `unsigned_capsule` or `entry` position as VALID. It now lists it marked "not verified evidence", leaves it out of every count and summary, and reads the class a SQL ledger stored. `ledger view` no longer raises on a `capsule_id` that is not a string.
([#761](https://github.com/action-state-group/capsule-evidence/issues/761), [#752](https://github.com/action-state-group/capsule-evidence/issues/752))

### Added (go): record-header links admit the nine Evidence Layer -01 types

The `store` package's record headers admit `amends`, `disputes` and `resolves` beside `cites`, `adjudicates`, `supersedes`, `acknowledges`, `rebuts` and `closes`. The store admits only: it gives the three no meaning and does not check the draft's `resolves` target rule, which is the reader's check.

**Compatibility break:** a released reader that knows six types refuses a header carrying any of the three. The Python store and Rust crate changelogs record the same break, with the Rust `LinkType` changes.
([#758](https://github.com/action-state-group/capsule-evidence/issues/758))

### Added (python): a SQL ledger takes ML-DSA records

`seal()`, holds, disclosure records and `append_result` accept an ML-DSA signer on a SQL ledger, and `log()` accepts one and signs nothing with it. A `capsule` record keeps the producer's public key beside it, so reading it needs no key; the key resolves the signature and authorizes nothing. `verify`, `status`, `ledger view` and `evidence --no-viewer-link` read it; `bundle` and viewer links cannot carry ML-DSA records yet. A disclosure record keeps none: its recipient needs the producer's public key, as before. A signed line you append yourself needs the key (`append_to_ledger(..., keys=)`). A ledger whose only signer is ML-DSA gets no checkpoint and is not witnessed until capsule-emit can cut ML-DSA checkpoints ([#655](https://github.com/action-state-group/capsule-evidence/issues/655)).

**Breaking for readers:** reading a SQL ledger that holds an ML-DSA `capsule` needs a capsule-emit newer than 0.20.0; an older one fails to read the record, with `envelope_key_unresolved`.
([#745](https://github.com/action-state-group/capsule-evidence/issues/745))

### Fixed (python): a SQL ledger refuses every producer signature that does not verify

An ML-DSA envelope that does not verify, including one whose key is not supplied or whose protected header does not decode, is refused; it used to be held as an `entry`. So is a disclosure record with a signature that does not verify.
([#745](https://github.com/action-state-group/capsule-evidence/issues/745))

### Fixed (python): `status` counts only signed capsules as receipts

"receipts sealed", the provenance breakdowns, "witnessed", "awaiting witness", "records awaiting checkpoint" and `--json` `capsule_count*` no longer count unsigned records or `log()` entries. Those are shown on the `record(s) not held as capsule, none verified evidence` line that `verify` and `ledger view` print, and in the new `--json` field `held_apart`. `--json` consumers: these values can be lower than before for the same ledger; the difference is in `held_apart`.
([#716](https://github.com/action-state-group/capsule-evidence/issues/716))

### Fixed (go): a close/v1 Close may carry amends, disputes and resolves links

`store.ReadClose` refused them; it now validates against agent-action-capsule's current close/v1 schema and gives the three no meaning.
([#754](https://github.com/action-state-group/capsule-evidence/issues/754))

### Added (go): a store book can seal its records with ML-DSA, opt-in

`store.Config.RecordIdentity` and `store.ShelfConfig.RecordIdentity` take an ML-DSA-65 or ML-DSA-87 signing identity for Producer Envelopes only. Everything else the book signs stays under `Signer`, and checkpoints stay Ed25519. Such a book cannot export Evidence Bundles or build reports, or be closed for windows, yet; records already sealed with ML-DSA stay unexportable if it is turned off.
([evidencebook#1355](https://github.com/action-state-group/evidencebook/issues/1355))

### Added (go, python): readers verify ML-DSA records with caller-supplied public keys

- Python: `keys=` on the verify calls, record proof, disclosure, `append_result`, the store-backed ledger and the artifact stores; `trusted` lists take ML-DSA keys; `capsule-emit verify --store ... --public-key-file`.
- Go: `VerifyEnvelopeWithKeys`; `artifact.TrustMLDSA` and `artifact.ResolveKeys`; `ProducerKeys` on window-chain and report-coverage options; `capsule-verify-records -public-key-file` takes ML-DSA keys.
- `keys`, `ResolveKeys` and `capsule-emit`'s `--public-key-file` only resolve a signature; `trusted`, `TrustMLDSA`, `VerifyRecordTrustedKeys` and `capsule-verify-records -public-key-file` also trust the key. Evidence Bundles, ML-DSA checkpoint verification and witnessing are not covered.
([#630](https://github.com/action-state-group/capsule-evidence/issues/630))

### Fixed (python): a SQL ledger refuses a signature that fails verification and warns when it holds a line as an entry

A line whose producer signature is a COSE_Sign1 that does not verify is now refused; it used to be stored as an `entry`. A custom signer's output, a line that fails the Capsule checks and one a reader would not return exactly as written are still stored as an `entry`, now with a warning.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (go, python): opt-in ML-DSA-65 and ML-DSA-87 Producer Envelope signing

Ed25519 stays the default, with unchanged bytes. An ML-DSA signer cannot sign checkpoint statements, so its checkpoints are not registered with a witness, and `require_witness=True` refuses such a signer. A reader needs the signer's public key (see the readers entry above).

Both languages sign ML-DSA-65 (-49) and ML-DSA-87 (-50) following agent-action-capsule draft -07: the envelope `kid` of an ML-DSA key is its COSE Key Thumbprint (SHA-256, or SHA-384 for ML-DSA-87 under the CNSA 2.0 profile).

- Go: `NewMLDSA65SigningIdentity`, `NewMLDSA87SigningIdentity`, `SigningIdentity.WithCNSA2`, the accessors `Algorithm`, `PublicKey` and `KeyID`, and `NewSigningIdentity` now accepts external signers of all three algorithms (its public key argument is now `[]byte`: existing calls compile, but a stored function value of the old type does not).
- Python: `new_mldsa65_signing_identity`, `new_mldsa87_signing_identity`, and `LocalKeypairSigner(path, algorithm=..., cnsa2=...)`. `LocalKeypairSigner.rotate` keeps the key's algorithm, and now signs the binding and writes the new key under one lock, switching to it only once it is on disk.
- Python: `scitt-cose>=0.6.0` is now a direct requirement, because ML-DSA envelopes are signed through it.
- Go: the verifier's `citation_purpose` registry now knows `checkpoint_equivocation`, which the agent-action-capsule module this builds on seeds.
([#609](https://github.com/action-state-group/capsule-emit/issues/609))

## 0.20.0 — 2026-12-09

### Fixed (python): a later receipt that does not verify no longer hides a real one in `status` or `bundle` on a file ledger

For a witness whose key is in the witness directory, `status` (`--witness-directory`, else `CAPSULE_WITNESS_DIRECTORY`) and `bundle` (`CAPSULE_WITNESS_DIRECTORY`) use the first receipt that verifies, not the last line for that URL; a witness with no receipt that verifies counts as awaiting a stamp. What the file ledger resends is unchanged.
([#719](https://github.com/action-state-group/capsule-evidence/issues/719))

### Changed (python): `verify` and `ledger view` no longer count unsigned entries as valid capsules

For every ledger form, a record with no producer signature (such as a `log()` entry) or with a signature claim that does not verify is marked "not verified evidence" and counted on its own line; one that passes its checks reports `checks_ok` in place of `VALID` or `✓` and is left out of the `VALID` and record totals. Exit codes are unchanged.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): checkpoints and witness delivery on a SQL ledger

`seal()`, `log()` and `push()` publish checkpoints on a SQL ledger, with the cadence counted from the ledger, and `require_witness=True` works there. A SQL ledger sends only to witnesses whose key is in the `witnesses.json` named by the new `CAPSULE_WITNESS_DIRECTORY`. On a SQL ledger with that directory set, `status` and `bundle` skip a witness backfill that does not verify and show the receipt that does. On every ledger layout, the `status` grade now counts any receipt of a checkpoint that verifies, not only the latest per witness. A Rekor witness that answers a resend with "already logged" (HTTP 409) now yields that entry's receipt instead of failing every retry.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): the ledger writers take a SQL ledger

- `seal()`, `log()` and the other ledger writers write a SQL ledger (a directory holding `ledger.db`, or a database URL with `#name`). Hold capsules are now signed, in every ledger layout.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): the ledger readers take a SQL ledger

`ledger view` and `show`, `verify --store`, `status`, `bundle`, `ledger export` (with a new `--raw`) and the scan commands read a `ledger.db` directory or a `mysql://…#name` ledger. The package registers the `agent_action_capsule.ledger_loaders` entry point.
([#635](https://github.com/action-state-group/capsule-evidence/issues/635))

### Added (python): a ledger that writes a CLL log and an artifact store in one transaction

`capsule_emit.sql_ledger.SqlLedger` keeps a ledger in one SQLite, MySQL or PostgreSQL database (PostgreSQL needs the `postgres` extra): each append writes the CLL entry and its artifact record together, and a checkpoint commits together with its stamp. The contract is [docs/ledger.md](docs/ledger.md), with its conformance cases in `test-vectors/ledger/`. `seal()` and the other ledger writers write it (see the writers entry above). It needs checkpointed-local-log `>=0.10,<0.11`.
([#636](https://github.com/action-state-group/capsule-evidence/issues/636), PostgreSQL [#687](https://github.com/action-state-group/capsule-evidence/issues/687))

### Fixed (go, python, ts, rust): PostgreSQL provisioning no longer hides tables in a later `search_path` schema

`Init`, which `InitIndex` and `Reindex` run, created its tables in the first `search_path` schema even when they already existed in a later one, so the new empty tables hid the stored records. It now creates nothing when `search_path` resolves all five tables in one schema. It creates all five when it resolves none, and the three index tables when it resolves only the two record tables, in the first schema. Any other state, tables split across schemas included, is now refused as `invalid`, including a partly provisioned database that `Init` used to complete ([artifact store contract](docs/artifact-store.md#built-in-backends-and-shared-formats)).
Empty tables an earlier version created in front of the stored ones are not removed.
([#694](https://github.com/action-state-group/capsule-evidence/issues/694))

### Added (python, ts, rust): PostgreSQL artifact stores

The artifact store has a PostgreSQL backend in Python (`capsule_emit.artifact.postgres`, the `postgres` extra), TypeScript (`./artifact/postgres`, optional `pg` and `@types/pg` peers) and Rust (the `capsule-emit-artifact` `postgres` feature), beside Go's. Each reads and writes the same tables and rows as the others. Each joins a caller's `READ COMMITTED` transaction ([artifact store contract](docs/artifact-store.md#optional-transactional-extension)).
([#645](https://github.com/action-state-group/capsule-evidence/issues/645))

### Fixed (go): PostgreSQL index tables in a later `search_path` schema

`artifact/postgres` looked for the index tables only in the first schema, so it admitted records without indexing them. It now looks for the tables `search_path` resolves, as the other three languages do.
Records admitted that way stay unindexed. To index them, run `Reindex`.
([#667](https://github.com/action-state-group/capsule-evidence/issues/667))

### Fixed (go, python, ts): concurrent identical MySQL puts no longer deadlock

When several identical `put`s found the record already stored, each held a shared lock from its failed `INSERT` and then read it `FOR UPDATE`, so they deadlocked one another and could use up the four retries and return MySQL error 1213. The duplicate check now reads `FOR SHARE`. A duplicate `put_tx` therefore takes a shared, not exclusive, lock on the record in the caller's transaction (a lock the transaction already holds stays) ([artifact store contract](docs/artifact-store.md#optional-transactional-extension)). The Rust crate has the same fix.
([#670](https://github.com/action-state-group/capsule-evidence/issues/670))

### Added (python): record classes, any-signer and a record size setting in the artifact store

The [artifact store contract](docs/artifact-store.md#record-classes) gains three record classes: `capsule` (the default, unchanged), `unsigned_capsule` and `entry` (opaque bytes that nothing authenticates). A store admits the new ones only when constructed with `admit`; otherwise it reports `unsupported`. `any_signer` accepts any producer while still verifying the envelope, and `max_record_bytes` sets the record size limit (8 MiB by default, 256 MiB at most). The Python stores implement all of it; Go, TypeScript and Rust follow in [#644](https://github.com/action-state-group/capsule-emit/issues/644). Existing records, checksums and JSONL lines do not change. A SQL database created before this needs one `migrate()` call to hold the new classes; until then it works for `capsule` records as before. New databases get a `record_class` column in every language. Until [#644](https://github.com/action-state-group/capsule-emit/issues/644), a Go, TypeScript or Rust store reports a SQL record of a new class as `corrupt` and a JSONL one as `invalid`: the library is older than the class, and the record was not altered.
([#643](https://github.com/action-state-group/capsule-emit/issues/643))

### Fixed (python): telemetry-sealed OTel records no longer claim a confirmed effect

The Python OTel span exporter and `seal_otlp_file` wrote an `effect` member with status `confirmed` (`failed` for an error span) from a span that had already ended. A span records that an operation ended and its status, not the effect's response, so under the -05 confirmed-effect invariant (section 5.3: no `confirmed` without a `response_digest` over the observed response) the record could not claim it. Both now write no `effect` member and commit the span status only in `agent_output_digest` (`OK` or `ERROR`), as the Go Collector exporter does, and say the record came from telemetry with top-level `provenance: "collector"` (they ranked as `runtime` on dedup before) and `compute_attestation.runtime: "otel"`; the Collector keeps `otel-collector`, which names the Collector component. `seal_otlp_file` keeps its `provenance_mode: backfilled`. Records sealed before this change keep their `effect` member. `CapsuleEmitterBase.emit_capsule` and `emit_capsule` take a new optional `provenance` argument. `test-vectors/otel/check_python.py` now checks each record's `effect`, `provenance`, `runtime` and `agent_output_digest` against fixed expected values with one function (`runtime` per producer), for `seal_otlp_file`, the live exporter and the Collector's own records (`--records`).
([#545](https://github.com/action-state-group/capsule-emit/issues/545))

### Changed (ci, examples, python-store): internal CI installs agent-action-capsule from main

The `disclose --policy` vectors are vendored under `python/tests/data/disclosure-policy`. (`capsulectl disclose` is unchanged: it builds an Evidence Bundle, not an envelope.)

Internal CI now installs agent-action-capsule from main (the commit is printed), and three breaks that exposed are fixed:

- Fixed (examples): the goose demo's escalation now binds to the blocked order ([#602](https://github.com/action-state-group/capsule-emit/issues/602)).
- Tests: the anchor honesty stub serves a verifiable receipt, so the anchor wait test passes on agent-action-capsule main (agent-action-capsule#685) as well as 0.19.0 ([#601](https://github.com/action-state-group/capsule-emit/issues/601)).
- python-store: a ranged checkpoints request is written as `checkpoint_range` with agent-action-capsule 0.19+ (ER -03 section 3.1); on 0.19+ the old `{"checkpoints": [a, b]}` is refused `request_malformed`, so 0.17.x and 0.18.x readers cannot ask a 0.19+ store for a range. With 0.17.x the store keeps the old form and also answers `checkpoint_range` ([#603](https://github.com/action-state-group/capsule-emit/issues/603)).

([#599](https://github.com/action-state-group/capsule-emit/issues/599))

### Added (go, rust, python): the store core moves in from evidencebook, with its history

The producer-side store (record, shelf, book and request answering) is now built here, imported with its commit history: Go package `go/store` (with `go/store/adapter` and its interop programs), crate `rust/capsule-emit-store` (and the interlock crate `rust/capsule-emit-store-interop`) and the Python distribution `python-store` (import name `capsule_emit_store`). None of it imports an engine, deal or report package: the deal profiles, the row-status computation, the engine-running Python facade and the report code stay on the company side. Nothing is released or tagged; the new names are unreleased and change with the rename. The shared vectors live in `go/store/testdata`, and a new check (`scripts/store-interlock.sh`) runs the scripted shelf across Go, Python and Rust. `go/go.mod` moves to `agent-action-capsule/go` v0.25.0 and adds `checkpointed-local-log/go` v0.4.0, which the moved code needs.
([#537](https://github.com/action-state-group/capsule-emit/issues/537))

### Fixed (go): readers check a sealed `org.agentactioncapsule.otel` block before using it

Go `capsuleexporter.BlockProblems` checks a block, and on a sealed record (Go `RecordBlockProblems`) returns the same sorted problem codes: each id must be lowercase hex of its W3C length or a SHA-256 digest, all ids must share one form, `tracestate` must not appear in clear, and semconv and resource attributes must be allow-list rows with the value forms a producer writes. `capsule-verify-records` prints `warn line N <id>: ...` after that record's verdict (`warn line N: ...` when the record did not verify); it does not print the malformed value, and verdicts, totals and exit status are unchanged. Go `VerifyRecord` keeps its `(string, error)` contract. The must-fail vectors are in `test-vectors/otel/malformed`.
([#582](https://github.com/action-state-group/capsule-emit/issues/582))

### Changed (go): the OTel block builders read allow-list tables callers cannot change

In Go, `capsuleexporter.BuildBlock` and `Config.Validate` read unexported tables; `ResourceAttributes` and `SemconvAttributes` are now deprecated detached copies, and changing them has no effect.
([#586](https://github.com/action-state-group/capsule-emit/issues/586))

### Changed (go): `capsule-verify-records` counts records by provenance

`capsule-verify-records` names each record's declared `provenance` on its line and splits its totals by it, so records declaring `collector` are counted apart from records declaring any other provenance.
([#578](https://github.com/action-state-group/capsule-emit/issues/578), [#583](https://github.com/action-state-group/capsule-emit/issues/583))

### Removed (go): the `semconv_source` override

The Collector exporter's `semconv_source` setting is removed. `semconv.source` in the `org.agentactioncapsule.otel` block always names `open-telemetry/semantic-conventions-genai@8c1b98a`, the commit the one allow-list table was drawn from; before, any string, the empty one included, could be written there while the same table classified the span. A Collector configuration that still sets `semconv_source` now fails to load.
([#577](https://github.com/action-state-group/capsule-emit/issues/577))

### Fixed (go, python): shared OTel vectors for an empty span name and the tracestate digest

The shared vectors in `test-vectors/otel` gain these cases, and the Go and Python runners check them.
([#576](https://github.com/action-state-group/capsule-emit/issues/576))

### Changed (go, python): OTel table drift check and shared vectors

A drift check in the Collector component's checks fails when the generated Python module and the table differ. The shared vectors in `test-vectors/otel` gain a case for every table entry class and pin these values.
([#534](https://github.com/action-state-group/capsule-emit/issues/534), [#552](https://github.com/action-state-group/capsule-emit/issues/552), [#553](https://github.com/action-state-group/capsule-emit/issues/553))

### Added (go): an OpenTelemetry Collector exporter that seals effect spans in the tracing pipeline

The `capsule` exporter (module `github.com/action-state-group/capsule-emit/go/otelcollector`, package `capsuleexporter`) classifies each span the Collector hands it and writes one signed Capsule per effect span, with the `org.agentactioncapsule.otel` block at `model_attestation.compute_attestation`, the same path as the Python producer. It is the reference for span classification, the default-deny allow-list and the block; the shared vectors in `test-vectors/otel` pin it, and the Python `seal_otlp_file` runs them in CI. It only observes: it hands signed records to its own writer through a queue bounded by count and bytes, so a slow disk never delays the pipeline, and it never returns an error to it. Records carry `provenance: "collector"` and `runtime: "otel-collector"`, and no `effect` member, since a tap never sees an effect's response. A float attribute is carried as its RFC 8785 decimal string. `examples/otel-collector/run.sh` runs a real Collector over the fixture, verifies each record with the new `capsule-verify-records` command, and compares the records with both Python ports' (`seal_otlp_file` and `CapsuleOTelSpanExporter`); `scripts/check.sh` and the new `OTel Collector component` workflow run it. The Go producer gains `Input.ComputeMembers` for extra `compute_attestation` members. Not released: the block must first be defined in the aac-otel -01 draft. Docs: `docs/extensions/otel-collector.md`.
([#519](https://github.com/action-state-group/capsule-emit/issues/519))

### Fixed (python, examples): the MCP and Goose tests pass on mcp 1.x and 2.x and run in CI

The FastMCP tests imported `mcp.server.fastmcp`, which mcp 2.x renamed to `mcp.server.mcpserver`, so 10 of them failed on a fresh `capsule-emit[mcp]` install; they now import either, as the server already did. The Goose `CAPSULE_ANCHOR=true` test now names an anchor endpoint, which core needs before it anchors (the server passes `anchor=True`; core's own `CAPSULE_ANCHOR` switch takes only `legacy-on`). The extras CI job (main, nightly, dispatch) gains `mcp`, `mcp-1` and `adk` entries, so these tests no longer skip there. `examples/goose-capsule/demo.py --help` prints usage and exits; before, it ran the demo, which anchors live by default. `docs/adapters/goose.md` and `docs/adapters/openai-agents.md` no longer pin mcp below 2.
([#531](https://github.com/action-state-group/capsule-emit/issues/531), [#365](https://github.com/action-state-group/capsule-emit/issues/365))

### Added (rust): a `scrapi+http(s)://` witness entry registers checkpoints with a SCRAPI Transparency Service

`capsule-emit` (Rust) now sends a checkpoint to a SCRAPI service (`POST /entries`) when a witness-list entry is `scrapi+https://host` or `scrapi+http://host`, the same selector the Python package takes; every other entry still goes to a `/checkpoints` witness unchanged. The receipt binds to its checkpoint by SHA-256 of the checkpoint's COSE statement (the leaf a SCRAPI service registers), not by the digest a `/checkpoints` receipt carries, so a SCRAPI receipt is kept in `witness-backfill.jsonl` and read back after a restart; `effective_witnesses_with_cose` is the form that takes the COSE. A store-backed log keys a SCRAPI entry's witness rows `scrapi:https://host`, because `+` is not a CLL identifier character. The Rust crate (0.0.16) requires `checkpointed-local-log` 0.6.2, which carries the `ScrapiClient` it uses. Tested against a local SCRAPI stub only; no real service is contacted.
([#513](https://github.com/action-state-group/capsule-emit/issues/513))

### Fixed (examples): the listener demos render evidence again, and a workflow runs every example

The agno, strands, llamaindex, litellm, openai-agents, adk and langchain (and LangGraph) demos called `capsule-emit evidence` with neither `--base-url` nor `--no-viewer-link`, which the command refuses, so each ended in `DEMO FAILED`; they now pass `--no-viewer-link`. `examples/nanda-tax-audit` seals its auditor's fines as decimal strings, since a JSON float in a digest-bearing field is refused. The new Examples workflow (on main, nightly and on dispatch) runs every demo and example test suite listed in `.github/scripts/examples.sh` in its own fresh install, and `scripts/check.sh` runs the same list.
([#491](https://github.com/action-state-group/capsule-emit/issues/491))

### Removed (examples): `examples/nanda-trust-capsule`

It imported `nest_plugins_reference.trust.agent_receipts`, which is in no published `nest-plugins-reference` release (0.1.0, 0.1.1); upstream moved its trust layer to `src/nandatown/layers/`. No one could install it. `examples/nanda-tax-audit` remains the NANDA composition example and now runs in CI.
([#491](https://github.com/action-state-group/capsule-emit/issues/491))

### Added (examples): the A2A agent card advertises the node's evidence-commitment

`examples/a2a-task-evidence/commitment_entry.py` writes the `capabilities.extensions[]` entry of `evidence-commitment-carriers-v0` section 5.2 and reads it back: it checks the entry's form, fetches `commitment_uri`, compares the digest and verifies the commitment's own signature and staples. The example server adds the entry only with `--commitment` and `--commitment-uri`; the `a2a-task-evidence/v1` extension is unchanged. See `docs/a2a-extension/commitment-entry.md`.
([#410](https://github.com/action-state-group/capsule-emit/issues/410))

### Added (go): `artifact/postgres`, a PostgreSQL `artifact.Store` and `artifact.TxStore`

The new `artifact/postgres` package implements the artifact store contract on PostgreSQL through `database/sql` and the pgx stdlib driver (`github.com/jackc/pgx/v5`, a new module dependency): namespaces, idempotent `Init` and `Put`, fail-closed reads, padding records, original-data purge and the index extension, passing the shared `artifacttest.Run` suite including durable reopen. `PutTx`/`GetTx` take a `*sql.Tx`, so `artifact.TxStore` is unchanged; the package documentation shows an artifact write and an application row committed in one transaction, and why a native `pgx.Tx` cannot join. The shared SQL index code gained placeholder and insert hooks for drivers without `LastInsertId`.
([#454](https://github.com/action-state-group/capsule-emit/issues/454))

### Added (go): `CanonicalizeForDigest` turns decoded JSON numbers into digest-safe values

`emit.CanonicalizeForDigest` is the Go twin of Python's `canonicalize_for_digest`. A float in decoded tool arguments, such as `{"temperature":0.5}`, becomes its RFC 8785 decimal string so `DigestJSON` accepts it; integer tokens stay integers; NaN, infinities, binary64 overflow and integers outside ±(2^53−1) return an error naming the field. `DigestJSON` stays strict. Shared Python/Go vectors in `test-vectors/number-canonicalization` pin the same digest in both languages.
([#428](https://github.com/action-state-group/capsule-emit/issues/428))

## 0.19.0 — 2026-12-06

### Fixed (python): `seal_approval` seals a closure that meets the deferral binding rule, and `list_pending` counts only a bound closure as closing

Changed behavior to check first: after upgrading, a blocked capsule that an earlier release's approval or denial closed (a `supersedes` with a fresh `action_id`) is listed by `list_pending` again. That closure does not meet the deferral binding rule (agent-action-capsule spec -06, section 5.4.4), so a verifier that checks the rule does not count it. Sealing the approval or denial again with `seal_approval` closes it.

- `seal_approval`: an approval or denial over a blocked, deferred, escalated or expired capsule carries the parent's full `action_id`; an approval also carries the `effect.type` and `request_digest` (when present) of the farthest Effect Record up the parent's `supersedes` path (the original request); a denial carries no effect. The parent is found by recomputed `capsule_id`. It raises `ValueError` and seals nothing when the parent is missing or does not recompute, when an approval's path reaches a capsule that is missing or does not recompute (a denial needs only the parent), or when `effect_type=` disagrees with the original request's type. No argument is added.
- `list_pending`: a `supersedes` counts as closing only when this binding holds, and an `escalated` (or `deferred`, `needs_decision`, `hitl_dispatched`) capsule with no valid closure is listed. A `hold.reserve` parent is closed as before, and a legacy `resolves` still closes its item, unchecked, as before.
- `emit_capsule`'s effect takes an optional `request_digest`, written to the Effect Record; existing records are unchanged.
- The `agent-action-capsule` floor stays 0.16.0. No `agent-action-capsule` release through 0.19.0 checks the deferral binding, and none accepts a planned Effect Record that carries `request_digest`, so a deferral that commits to a request digest needs a later release. Tested with 0.16.0 installed: it accepts the dispatched effect, with the digest, that an approval writes.

- Fixed (python): `emit_capsule` takes an optional `action_id`, so a `supersedes` over a blocked, deferred, escalated or expired capsule can carry the parent's `action_id` as agent-action-capsule's deferral binding rule requires ([#602](https://github.com/action-state-group/capsule-emit/issues/602)).

([#604](https://github.com/action-state-group/capsule-emit/issues/604))

### Added (python): `capsule-emit disclose --policy FILE --recipient ID` builds one recipient's envelope from a plain disclosure policy file

`disclose` (CLI, and `capsule_emit.disclose.disclose(policy_text=..., recipient=...)`) reads the plain disclosure policy file agent-action-capsule defines and builds each selected record's Disclosure Envelope for the one recipient named, by agent-action-capsule's `build_disclosure_envelope_from_policy`; nothing is selected or checked here. The recipient id is a label, not an identity, and becomes the disclosure record's `audience`; the completeness statement is `selected` and the fields the policy withholds are recorded as `suppressed_fields`. `--policy` is refused with `--audience`, `--payloads` and `--suppress`; `--reveal` still supplies the originals. An unknown, empty or repeated recipient, a malformed policy, or a named field with no original fails with agent-action-capsule's `policy_*` or `disclosure_*` code, writes nothing and appends no disclosure record. Without `--policy` nothing changes. `--policy` needs an agent-action-capsule release after 0.19.0, because none through 0.19.0 provides `build_disclosure_envelope_from_policy`; on a release without it, `--policy` stops with one error line, exits 1 and writes nothing.


([#599](https://github.com/action-state-group/capsule-emit/issues/599))

### Fixed (python): readers check a sealed `org.agentactioncapsule.otel` block before using it

Python `capsule_emit.otel.block.block_problems` checks a block, and on a sealed record (Python's readers) returns the same sorted problem codes: each id must be lowercase hex of its W3C length or a SHA-256 digest, all ids must share one form, `tracestate` must not appear in clear, and semconv and resource attributes must be allow-list rows with the value forms a producer writes. The agentgateway trace join shows a record whose block is malformed, a JSON `null` block included, in the new state `malformed trace context`, with cause `otel_block_malformed`, the row field `block_problems` and summary counts. It no longer stops with exit status 2 on such a record and no longer falls back to the record time for a malformed block; a well-formed planned record can still use its record time. `capsule-emit verify --store` prints a warning naming the record and the problem codes; it does not print the malformed value, and verdicts, totals and exit status are unchanged.
([#582](https://github.com/action-state-group/capsule-emit/issues/582))

### Changed (python): the OTel block builders read allow-list tables callers cannot change

In Python, `capsule_emit.otel.RESOURCE_ATTRS` and `SEMCONV_ATTRS` are now read-only views, and the block builder reads private tables, so assigning into or rebinding the public names no longer changes what a block carries under its `semconv.source`.
([#586](https://github.com/action-state-group/capsule-emit/issues/586))

### Changed (python): `status` and `verify --store` count records by provenance

`capsule-emit status` (text and `--json`) and `capsule-emit verify --store` count backfilled records (`provenance_mode.mode` `"backfilled"`) apart from contemporaneous ones, and show the top-level `provenance` each record declares as its own split; `verify --store` labels each line with both. `status --json` keeps `capsule_count` and adds `capsule_count_by_mode` and `capsule_count_by_provenance`, each summing to it. `capsule_count` and `records_awaiting_checkpoint` used to count padding leaves on a ledger that holds them; padding leaves are now excluded from both and from the new breakdowns.
([#578](https://github.com/action-state-group/capsule-emit/issues/578), [#583](https://github.com/action-state-group/capsule-emit/issues/583))

### Changed (python): the agentgateway trace join counts the exporters' model calls and judges each record on its own block

The agentgateway trace join (`python -m capsule_emit.adapters.agentgateway_join`) counts as model calls exactly the spans the exporters classify as model inference, through the new `capsule_emit.otel.signal.is_model_inference_span`: `embeddings` calls now count, and a span carrying a non-blank `gen_ai.tool.name` does not; `MODEL_OPERATIONS` now equals `GENAI_INFERENCE_OPERATIONS`. "no trace" now means only that a record carries no `org.agentactioncapsule.otel` block. A record whose trace is not in the export reads "trace not in export", and a row with no time at or before the call's start reads "can't place in time" and counts nothing, where an agentgateway outcome on its own row used to count from the response side. Each row is judged on its own block, so a planned record no longer borrows its outcome's. Records that carry the block and were sealed by the Python SDK exporter, `seal_otlp_file` or the Go Collector exporter are now joined too, from the start of the span they were sealed from when that span is in the export (a trace in the export without that span reads "can't place in time"); a record with no `effect` member is labelled with its `action_id` without the trailing UUID and shows "no status in this record". JSON rows gain `effect_member`, and the summary gains the two new states and the `no_request_side_boundary` cause.
([#580](https://github.com/action-state-group/capsule-emit/issues/580), [#581](https://github.com/action-state-group/capsule-emit/issues/581))

### Removed (python): `stamp_reverse_join` and the `aac.capsule_id` span attribute

`capsule_emit.otel.stamp_reverse_join` and `REVERSE_JOIN_ATTRIBUTE` are removed, and no capsule-emit code writes the `aac.capsule_id` span attribute any more. Name a sealed record from its span with `stamp_capsule_reference(span, capsule_id, action_verb=..., decision=...)`, which sets the AAC telemetry-binding profile's `receipt.digest`, `action.verb` and, when the caller has a guard's verdict, `decision`. Unlike `stamp_reverse_join`, it refuses a second, different capsule on a span that already references one.
([#579](https://github.com/action-state-group/capsule-emit/issues/579))

### Removed (python): the `semconv_source` override

The Python `semconv_source=` parameter of `CapsuleOTelSpanExporter`, `seal_otlp_file`, `process_span_facts` and `build_otel_block` is removed, as is `build_otel_block`'s `semconv_table=` parameter. `semconv.source` in the `org.agentactioncapsule.otel` block always names `open-telemetry/semantic-conventions-genai@8c1b98a`, the commit the one allow-list table was drawn from; before, any string, the empty one included, could be written there while the same table classified the span. Python raises `TypeError` for the keyword.
([#577](https://github.com/action-state-group/capsule-emit/issues/577))

### Fixed (python): an OTel span with an empty name, and the tracestate digest, match the Go reference

With `clear_trace_context` on, `CapsuleOTelSpanExporter` and `seal_otlp_file` wrote `span_name: "unknown"` for a span with an empty name; the block now omits `span_name`, as the Go Collector component does (the capsule's action is still named `unknown`). `tracestate_digest` is SHA-256 over the `tracestate` value as received in the Go component and `seal_otlp_file`. The OpenTelemetry Python SDK keeps no raw header, so the SDK exporter and `seal(..., trace_context="current")` digest the SDK's own serialization (`TraceState.to_header()`): the same digest when the header is already in that form, a different one when it carries optional whitespace around its members.
([#576](https://github.com/action-state-group/capsule-emit/issues/576))

### Changed (python): OTel span classification reads the Go reference's table and recognizes only ASCII values

The OTel span classification sets and the attribute allow-list now live in one table owned by the Go Collector component (`go/otelcollector/capsuleexporter/table.go`). The Python port reads a module generated from it, `capsule_emit/_otel_table.py`; the public names in `capsule_emit.otel` are unchanged. The read-only HTTP methods are in that table too, so `capsule_emit.connector` classifies an HTTP call from the generated set instead of its own copy; the module sits outside `capsule_emit.otel`, so importing `capsule_emit.connector` still loads no OTel code. `CapsuleOTelSpanExporter` and `seal_otlp_file`, like the Go component, now trim only ASCII whitespace from `db.operation.name` and `messaging.operation.type` and fold only ASCII case, and a value with any non-ASCII character is not recognized: that rule decides nothing, so a span no later rule decides seals by the fail-safe default. Before, Python trimmed U+001C to U+001F and Unicode spaces and case-mapped Unicode letters, so `"\x1cSELECT"`, `ſelect` (U+017F) and `"\u00a0SELECT"` read as `SELECT` and such a span was not sealed. When the HTTP method decides an OTel span, an `http.request.method` with a non-ASCII character, such as `OPTIONſ`, is now an effect instead of reading as `OPTIONS` (a GenAI inference span with no tool name is still an observation); `capsule_emit.connector.classify_signal_1` keeps its rule for its other callers.
([#534](https://github.com/action-state-group/capsule-emit/issues/534), [#552](https://github.com/action-state-group/capsule-emit/issues/552), [#553](https://github.com/action-state-group/capsule-emit/issues/553))

### Changed (python): GenAI model-inference spans are no longer sealed as effects

`CapsuleOTelSpanExporter` and `seal_otlp_file` classify a span whose `gen_ai.operation.name` is `chat`, `generate_content`, `text_completion` or `embeddings` as an observation and seal nothing for it, even when the span also carries `http.request.method: POST`. Before, such a span sealed an effect record by the fail-safe default, so a model call read as an action done. A span with a non-empty `gen_ai.tool.name` (an `execute_tool` span), the other GenAI operations and a span with no deciding attribute seal as before.
([#516](https://github.com/action-state-group/capsule-emit/issues/516))

### Fixed (python): an OTel span with a float attribute seals instead of failing

A float attribute in the `org.agentactioncapsule.otel` block, also inside an array, is now carried as its RFC 8785 decimal string, so a span with `gen_ai.request.temperature` seals; before, the exporter and `seal_otlp_file` failed to seal it. NaN, infinities and integers outside ±(2^53−1) omit the attribute and the span still seals. `trace_flags` of `00` is omitted, and a `digest_only` row with a non-string value is omitted rather than digested as text. These rules match the Go Collector component, which is the reference, with the Python exporter and `seal_otlp_file` as its ports.
([#519](https://github.com/action-state-group/capsule-emit/issues/519))

### Added (python): span references in the telemetry-binding profile's field names

`capsule_emit.otel.stamp_capsule_reference(span, capsule_id, action_verb=..., decision=...)` sets `receipt.digest`, `action.verb` and `decision` on a live span, as the AAC telemetry-binding profile names them. `action_verb` is required; `decision` is set only when given, and nothing is set when no capsule was sealed. A reference without `decision` is partial: the profile lists it as MUST, so such a span does not conform.
([#517](https://github.com/action-state-group/capsule-emit/issues/517))

### Added (python): `seal(..., trace_context="current")` carries the active span's trace context

The capsule gets the active OpenTelemetry span's `org.agentactioncapsule.otel` block, the same digest-only block `CapsuleOTelSpanExporter` builds for that span. With no active span or without `opentelemetry` installed it seals without the block and raises nothing. Once the seal succeeds, the exporter in the same process does not seal that span again. In the slot form the block goes on the composition only.
([#518](https://github.com/action-state-group/capsule-emit/issues/518))

### Fixed (python): `MCPCapsuleEmitter` reads the client's name and version on mcp 2.x, and the `mcp` extra is `mcp>=1.0,<3`

On mcp 2.x, `MCPCapsuleEmitter` dropped the client's name and version from a tool's `Context`, because 2.x names the field `client_info`; it now reads either. The `mcp` extra is now `mcp>=1.0,<3`, the range the tests run on.
([#531](https://github.com/action-state-group/capsule-emit/issues/531), [#365](https://github.com/action-state-group/capsule-emit/issues/365))

## 0.18.0 — 2026-11-21

### Added (python): `capsule-emit task-request` builds a seal request for one agent task's conversation

`capsule_emit.task_request.task_seal_request` and `capsule-emit task-request` turn one task's messages into a `capsule-seal-request/v1` whose payload is `{case, agent_interaction: {mode, messages}}`, for `capsulectl publish --request`; nothing is sealed unless it is run. By default (`structure`) a message carries only its role, whether it is non-empty, a call ref for each tool call it makes and the call ref a tool message answers (the ordinal of the call id's first appearance, since some servers build ids from the tool name): no text, tool name, argument, id or digest, because a plain hash of a short value can be guessed. `--full-text` seals the text, names, arguments and results for one task, and the record states its `mode`. See `docs/task-record.md`.
([action-state-group/evidencebook-skills#193](https://github.com/action-state-group/evidencebook-skills/issues/193))

## 0.17.0 — 2026-11-17

### Changed (python): depends on `checkpointed-local-log` 0.9

The dependency range moves from `>=0.8,<0.9` to `>=0.9,<0.10`, so capsule-emit installs beside the EvidenceBook Python side on CLL 0.9. With 0.9 a checkpoint's CWT `sub` is the log id, constant per log (CLL -02), instead of `<log_id>#<mmr_size>`; readers still accept the old form, so stored checkpoints keep verifying. A verifier that insists on `<log_id>#<mmr_size>` rejects the checkpoints a node now writes. The witness delivery runners hold a checkpoint until the witness has a receipt for the previous one. The suite passes on Python 3.9 and 3.15.
([#461](https://github.com/action-state-group/capsule-emit/issues/461))

## 0.16.0 — 2026-11-13

### Removed (python): the withdrawn `jcs-n` Capsule ID construction

capsule-emit no longer recomputes a `capsule_id` under `jcs-n` (JCS with `chain` dropped and null and empty members removed), nor reads an absent `canonicalization_id` as `jcs-n`. `compute_capsule_id` and `canonical_capsule_bytes` accept only `jcs`; a `seal()` call that passes `canonicalization_id="jcs-n"` raises `UnsupportedCanonicalizationError`; `KNOWN_ALGORITHMS` drops `jcs-n`, so `verify_canonicalization_id` returns `UNKNOWN_ID` for it and `NON_CONFORMING` for a record with no slot; the legacy ledger refuses such lines, so ledgers holding pre-format-4 lines no longer verify; `VINTAGE_CANONICALIZATION_ID`, `resolve_canonicalization_id` and the legacy-ledger fixture's two `jcs-n` lines are gone. Disclosure records now declare `canonicalization_id: "jcs"`, since they were the one record kind that relied on the absent-id reading; records written before this change are not verifiable. The AAC spec already withdraws `jcs-n`. Maintainer decision: Ethan, 2026-11-13, "放弃" (give up). Ledgers holding pre-format-4 lines can still be read with python/v0.15.0 or earlier.
([#447](https://github.com/action-state-group/capsule-emit/issues/447))

### Fixed (python): `capsule-emit bundle` carries the checkpoint's witness receipts

The bundle's `checkpoint` had no `witnesses`, so a verifier given a witness directory found no receipts even when the ledger held them. `bundle` now adds the receipts the ledger holds for the exact checkpoint the bundle proves against (a ledger store's stamp plus later backfills, or a mesh directory's `checkpoints.jsonl` line); a checkpoint never witnessed gets no member.
([#457](https://github.com/action-state-group/capsule-emit/issues/457))

### Fixed (python): the `inspect-ai` extra caps `agent-client-protocol` below 1.0

`inspect-ai` 0.3.288 imports `acp.helpers`, which `agent-client-protocol` 1.0.0 removed, so `import inspect_ai.agent` failed after a fresh install of the extra. The extra now requires `agent-client-protocol>=0.12.0,<1`; the cap lifts once an `inspect-ai` release supports 1.x.
([#449](https://github.com/action-state-group/capsule-emit/issues/449))

### Added (python): `append_result` and `capsule-emit ledger append-result` append a sealed Evidence Result capsule

A Result is built and sealed by `capsulectl result build`; capsule-emit only appends it (it builds and seals no Result). `append_result(record, ledger)` (`capsule_emit.result`) and `capsule-emit ledger append-result RECORD [--ledger STORE]` take the artifact record `capsulectl result build --capsule-out` writes, check it and append it to a ledger store: the seal and Producer Envelope verify, the `payload` original is an `evidence-result-v0` document bound by the capsule's `agent_input_digest`, and every `acted_on` reference is a record the ledger already holds (append those first). Appending the same Result again writes nothing. A ledger keeps no originals, so the document itself is checked and not stored: the bundle verifies VALID, but a Result page built from it falls back to the generic page until originals are kept (tracked in [#443](https://github.com/action-state-group/capsule-emit/issues/443)). Then `capsule-emit bundle STORE --record RESULT_ID --closure-depth 1 --interval-from 1` writes a bundle rooted on the Result that verifies VALID under strict verification, tested against a Result sealed by capsulectl (`test-vectors/capsulectl-result/`).
([#355](https://github.com/action-state-group/capsule-emit/issues/355))

### Added (python): a store-backed ledger retains a Result's document and `build_store_bundle` carries it, so the Result page renders

`append_result(record, ledger)` now also takes an open store-backed `Ledger` (a CLL entry log and an artifact store: jsonl, memory, sqlite, mysql) and retains the Result's `payload` original beside the capsule, through the new `Ledger.append_record(record)` (it admits a sealed record with its originals; a record with no signed statement needs `require_statements=False`, and a Result is not the head's child, so `linear=False`). `capsule_emit.evidence_bundle.build_store_bundle(log, artifacts, root=..., reveal=[...])` builds an Evidence Bundle from such a ledger and, for each record id named in `reveal`, discloses its retained `payload` as the record's `agent_input`, which is what `capsulectl presentation build --bundle` needs to select the Result page. Nothing is disclosed unless the caller names the record; a default bundle still withholds every original, and the `capsule-emit bundle` command and the flat-ledger path do not change.
([#443](https://github.com/action-state-group/capsule-emit/issues/443))

### Changed (python): a non-string dict key is refused with `NonStringKeyError`

JSON object keys are strings. `seal()` raised a bare `AttributeError` (from the digest layer's key sort) for a dict with an `int`, `float`, `complex`, `None` or tuple key, and `verify_input_digest` raised it too, breaking its never-raises contract. `seal()` now raises `NonStringKeyError` (a `ValueError`, importable from `capsule_emit.pydantic_payload`) naming the path, salted or not; `verify_input_digest` returns NON_CONFORMING; `build_disclosure_envelope` raises `DisclosureError`. The check covers dicts inside dicts, lists and tuples. **Payloads that now raise:** besides the ones that already failed, a payload that holds a tuple or another non-JSON value and also an `int`-keyed dict used to seal through `json.dumps`, which turned the key `1` into `"1"`; it is now refused, and its old digest moves to none. Payloads with string keys keep their digests and already-sealed capsules do not change. Convert every key to a `str` first.
([#439](https://github.com/action-state-group/capsule-emit/issues/439))

### Changed (python): a builtin `complex` is refused like a float

`seal()` used to seal a builtin `complex` as its `repr()` (`"(1+2j)"`) through `default=str`, while a numpy complex was already refused. A complex is two floats, so §5.1's reason for refusing floats applies unchanged. A `complex` (or a subclass) as a value anywhere in a dict, list, tuple, set, frozenset or dataclass, bare or beside a Pydantic model, now raises `FloatInDigestError` naming the path as floats do (`a.b[0]`), salted or not. `verify_input_digest` already returned NON_CONFORMING for such a candidate, and a test now pins it so seal and verify cannot disagree. **Payloads that now raise (their old digests, over `repr()`, move to none):** only payloads that hold a builtin `complex`. Complex-free payloads keep their digests, and already-sealed capsules do not change (write-side refusal). Convert the value to a decimal string, or two decimal strings, first. A complex dict key is refused like any non-string key (see the next entry, [#439](https://github.com/action-state-group/capsule-emit/issues/439)). A Pydantic complex field is not refused when the model sits at the top level or inside a dict, list or tuple: `model_dump(mode="json")` makes it a string before the walk, and a model digests as its dump. A model inside a dataclass or set reaches the walk undumped, and its complex field is refused.
([#437](https://github.com/action-state-group/capsule-emit/issues/437))

### Fixed (python): the float walk no longer runs a metaclass `__getattr__`

The legacy-fallback float walk decided "is a dataclass" with `hasattr`/`dataclasses.fields` on the payload's type, which runs a metaclass `__getattr__`; the walk must run no user code. It now reads `__dataclass_fields__` from the class `__dict__`s along the MRO. A dataclass field shadowed by a data descriptor (a property or a descriptor default) is not read, since reading it runs the descriptor: a float held only there is a known limit, not refused. Other payloads keep their digests. Builtin `complex` was left sealing as its `repr()` here; it is refused in the entry above (#437).
([#435](https://github.com/action-state-group/capsule-emit/issues/435))

### Fixed (python): a float beside a non-JSON value is refused

`seal()` used to seal a float through `repr()` when a non-JSON value (a tuple, `datetime`, set, dataclass or other object) sat in the same `agent_input` / `agent_output`, depending on key order; §5.1 forbids that and `verify_input_digest` could not reproduce the digest. A float anywhere in a dict, list, tuple, set, frozenset, dataclass or Pydantic model within such a payload now raises `FloatInDigestError`, salted or not. Any other object is never inspected and seals exactly as before; a numpy array holding a float is refused by dtype (see the next entry). Float-free payloads digest exactly as before (pinned against the pre-change digests).
([#431](https://github.com/action-state-group/capsule-emit/issues/431))

### Fixed (python): a float held in a numpy array or scalar is refused

`seal()` used to seal a numpy array or scalar with a float or complex dtype (0-d, float16 to longdouble, structured and subarray fields included) through `repr()`, which §5.1 forbids and `verify_input_digest` cannot reproduce. It now raises `FloatInDigestError`, decided by dtype alone: no element is read and no user code runs, so a huge array costs the same as a small one. Float-free payloads digest exactly as before (integer, boolean and string arrays, empty float arrays, object arrays and non-float numpy scalars, pinned against the pre-change digests); only payloads that were already outside §5.1 change, from sealed to refused. Convert the array to a list of decimal strings first. An object-dtype array, or an object field of a structured one, is still not inspected: a known limit.
([#433](https://github.com/action-state-group/capsule-emit/issues/433))

### Added (python): `seal()` accepts Pydantic v2 models

A Pydantic v2 model passed to `seal()` (or inside a dict or list payload) is digested as its
`model_dump(mode="json")`, so no manual serialisation is needed and the digest equals that dump's. The core stays strict
about §5.1: a float field still raises `FloatInDigestError` (its message names the field path and the fix: a `Decimal` or `str` field), custom serializers and field names follow `model_dump(mode="json")`, and a field that is not JSON raises
`capsule_emit.core.PydanticPayloadError` instead of being sealed as `str(value)`. `verify_input_digest` compares a model candidate as its dump. Adapters now dump a model payload the same way before their float-to-string conversion, so a model with a float field seals through an adapter, and a model's digest through an adapter moves from the old `str()` fallback to its JSON dump. Pydantic remains an optional
dependency; v1 models are unchanged.
([#426](https://github.com/action-state-group/capsule-emit/issues/426))

### Added (python): `seal_otlp_file` backfills from an exported OTLP trace file

`capsule_emit.otel.seal_otlp_file` seals the `effect` spans of an OTLP/JSON export through the live exporter's own
classification, allow-list and sealing. Each record is `provenance_mode: backfilled` with `time_rung: self_attested`,
`source_ref` over the trace and span IDs, the span's start as `source_asserted_at`, the file digest as `import_batch`,
the real seal time as `imported_at`, and the span's start and end in `ext.otel.span_time`. A re-run skips spans whose
`source_ref` the ledger already holds. The live exporter is unchanged. Span times are the source's assertion and are not attested; the record's time evidence is its seal time (`imported_at`, plus the witness receipt when witnessing is on). Only live sealing records the time of capture. See [the OTel extension doc](docs/extensions/otel-correlation.md#backfill--sealing-spans-from-an-exported-otlp-trace-file).
(#377)

### Removed (examples): the Goose loop extension

`examples/goose-capsule/loop_server.py` and its tests are gone; the Goose loop reference is EvidenceBook's
[`python/examples/goose`](https://github.com/action-state-group/evidencebook/tree/main/python/examples/goose), so one
remains. The seal-only `examples/goose-capsule/server.py` stays, and ledgers the old extension wrote stay readable with
`capsule-emit verify --store`.
([#400](https://github.com/action-state-group/capsule-emit/issues/400))

## 0.15.0 — 2026-11-01

Python 0.15.0: new records to a flat ledger are refused.

### Changed (Python, breaking): new records to a flat `ledger.jsonl` are refused from 0.15.0

Python 0.15.0 is the `FLAT_WRITES_STOP` release announced in 0.14.0 (capsule-emit#358): `seal()`, `append_to_ledger()`,
holds and every other writer raise `FlatLedgerWriteRefused` for a new record to a flat ledger, whether it was chosen by
argument, by `CAPSULE_LEDGER` or by the old default `./ledger.jsonl`. Reading never stops: `verify --store`,
`ledger view`, `ledger export --jsonl` and the import all still take a flat file, and checkpoint stamps, witness
backfills and disclosure records on an existing flat ledger keep working.

**To migrate**, once per ledger:

```bash
capsule-emit ledger import ledger.jsonl capsule-ledger
```

The import leaves the flat file unchanged and copies the producer key. Then seal with `ledger="capsule-ledger"`, set
`CAPSULE_LEDGER=capsule-ledger`, or leave `ledger=` unset (the default is `./capsule-ledger/`). A ledger that repeats a
`capsule_id` cannot be imported: keep that file for reading and seal new records to a new directory. The refusal
message names the exact command for the ledger it refused.
([#415](https://github.com/action-state-group/capsule-emit/issues/415))

## 0.14.1 — 2026-11-01

Python 0.14.1: the store-backed ledger and the import of a flat Python ledger
into one (#399, #411). The Rust part listed below shipped in `capsule-emit`
0.0.10 (#404).

### Added (Python): the store-backed ledger, as Rust's `Ledger::open_stores`

`capsule_emit.store_backed_ledger.Ledger.open_stores(log, artifacts, indexer)` keeps the ledger in a CLL entry log and
an artifact store, as the Rust crate's `Ledger::open_stores_with_indexer` does: the same record mapping, the same
replay and append checks, `append`, `append_padding`, `pad_to_bucket`, `lookup` and the citation index. The same
appends give byte-identical log values and records in both languages, checked both ways by the fixtures in
`test-vectors/store-backed-ledger/`; checkpoints come from CLL's runner on the same backend. `import_flat` copies a
flat Python ledger's records into one exactly as stored, never re-signed. Checkpoint stamps and witness backfills are
not copied (the flat file keeps them), and a ledger holding a line no store record can keep, such as an unsigned
`log()` entry or a disclosure record, refuses the import before anything is written. `linear=False` and
`require_statements=False` open such a log: a Python flat ledger was never one chain and has no signed statements.
Such a log opens only in Python, since Rust has neither switch.
See `docs/store-backed-ledger.md`.
([#399](https://github.com/action-state-group/capsule-emit/issues/399))

### Changed (Rust): `capsule-emit` moves to checkpointed-local-log 0.4.0 and agent-action-capsule 0.8.0

`Ledger::open_stores_with_indexer` and `CheckpointState::load_log` now take the 0.4.0 store types, so a store-backed
ledger opens on the EvidenceBook shelf's CLL 0.4.0 SQLite backend. `agent-action-capsule` moves to 0.8.0, the release
built on the same CLL (0.7.0 and earlier pin 0.3.1, and mixing the two fails to compile). This is breaking for callers: a program that names either crate must move to the same versions.
No source change was needed in the crate itself; its tests pass unchanged.
([#397](https://github.com/action-state-group/capsule-emit/issues/397))

## 0.14.0 — 2026-10-31

Python 0.14.0, a minor release with one breaking change: the deprecated pre-00
`capsule_emit.evidence_request` is removed (#396); use
`agent_action_capsule.evidence_request`. It also carries `capsule_emit.produce`
(#382), `--period day` (#376), the witness-signed time per witness receipt in
`verify --bundle` (#389), the Goose loop extension and its `loop_ask` tools
(#391, #394), the artifact store index (#381) and the requirement on
`checkpointed-local-log>=0.8,<0.9` (#398, #401). The Rust and TypeScript parts listed
below ship with their own releases.

### Changed (Python): checkpointed-local-log 0.8

The package now requires `checkpointed-local-log>=0.8,<0.9` (was `>=0.7,<0.8`), so it installs beside the
EvidenceBook Python shelf, which uses CLL 0.8's SQLite log and checkpoint runner. The Python tests pass unchanged
on 0.8.0.
([#398](https://github.com/action-state-group/capsule-emit/issues/398))

### Added (Python): `loop_ask` and `loop_ask_reply`, step 07 for the asker

The Goose loop extension seals a `draft-mih-agent-evidence-request-00` request in the asker's book before writing it, and records
the reply: a verified artifact, a signed refusal with its reason, or a recorded absence. Answering requests stays
NOT_CHECKED over stdio.
([#392](https://github.com/action-state-group/capsule-emit/issues/392))

### Removed (Python): the deprecated pre-00 `capsule_emit.evidence_request`

The module, its tests and its README mentions are gone. It spoke the pre-00 evidence request profile (`chain_segment`
subjects, `subject.kind`, map-valued `expected_pin`) and stayed only for capsule-emit-mesh, which is being archived.
Use `agent_action_capsule.evidence_request`, the `draft-mih-agent-evidence-request-00` implementation: it has
`Refusal`, `sign_refusal` and `verify_refusal_offline`. `capsule_emit.chain_segment` stays (the checkpoint-chain
builder and verifier); only its references to the removed responder were dropped.
([#395](https://github.com/action-state-group/capsule-emit/issues/395))

### Added (Python): the Goose loop extension

`examples/goose-capsule/loop_server.py` is a Goose MCP extension with a tool for each loop step whose library
calls existed but had no tool: `loop_book` (02), `loop_admit` (04), `loop_deal_open`, `loop_deal_respond`,
`loop_deal_push` and `loop_deal_reconcile` (05), `loop_settle` and `loop_settle_verify` (06), and `loop_join`
and `loop_probe` (12). Steps 03 and 09 have no tool and are stated as NOT_CHECKED in
`docs/adapters/goose.md`. It moves no money and opens no connection of its own.
([#390](https://github.com/action-state-group/capsule-emit/issues/390))

### Added (Python): the witness-signed time per witness receipt

`capsule-emit verify --bundle` prints, under each witness receipt, the time
the witness signed (`registration_time`) or why none is reported
(`registration_time_reason`: `receipt_not_passed`, `iat_absent`, `iat_invalid`
or `binding_without_iat`), and the `--json` receipts carry both beside the
existing four fields. Both come from agent-action-capsule 0.13.0, now the
minimum; capsule-emit does not parse receipts itself. The time is reported
only from a receipt that passed, and it is what the witness signed: it is not
compared with the checkpoint's timestamp or the current time. A Rekor entry
reads "time not reported": Rekor keeps its own `integratedTime`, which this
check does not read.
([#363](https://github.com/action-state-group/capsule-emit/issues/363))

### Added (Rust): the producing calls Go and TypeScript have

The `capsule-emit` crate has a `produce` module with the Go module's
producing API: `build`, `received`, `carry`, `who`/`can`/`did`/`audit`,
`build_composition`, `digest_json`, `sign`, `seal` (build, sign and return,
writing nothing), `verify_capsule`, `verify_envelope`, `decode_payload`, a
`SigningIdentity` that takes a local Ed25519 key or an external signer, and
the spec constants and wire vocabulary. JSON nesting is capped at 128 levels
(Go: 1000). Its Capsule bytes, Capsule IDs and Producer Envelopes are
identical to Go's: the crate's tests replay
`go/testdata/capsule-emit/format4-interop-v05` and the Go-generated
`go/testdata/produce-cross-check` pack Python also replays, which pins
digests, timestamps and the error text of refused inputs as well. That pack
gained the cases the Rust work needed (non-UTF-8 artifacts, negative zero,
composition of a composition, and 29 more rejections). The existing
`capsule::seal` and the ledger are unchanged.

### Added (all languages): artifact store index and find

The artifact store has an optional index extension (#380). A namespace
declares JSON paths into its Capsules with `init_index(paths)` (Go
`InitIndex`, TypeScript `initIndex`); every backend extracts their values when
it admits a record, and `find(where, since, after, limit)` returns the
matching Capsule IDs in admission order, paged by an opaque cursor, without
reading record bodies. `reindex(paths)` replaces the declaration. The SQL
backends' `init` creates three new tables and leaves the existing two
unchanged. Detect the extension with Go `artifact.IndexStore`, TypeScript
`isIndexStore`, Python `capsule_emit.artifact.index.IndexStore` or the Rust
`IndexStore` trait. See `docs/artifact-store.md`.

### Added (Python): `capsule_emit.produce`, the storage-free producing API (#380)

Python now has the producing calls Go and TypeScript have, in snake_case:
`digest_json`, `build`, `received`, `carry`, `who`/`can`/`did`/`audit`,
`build_composition`, `sign`, `seal`, `verify_envelope`, `verify_capsule`,
`decode_payload`, an Ed25519 signing identity from a key or seed
(`new_ed25519_signing_identity`, `generate_signing_identity`; no
external-signer constructor yet, unlike Go `NewSigningIdentity` and TypeScript
`createSigningIdentity`) and the spec constants, with typed dataclass inputs (`Input`, `SealInput` and their
members). They write nothing: `produce.seal` returns the Capsule ID, the
exact Capsule bytes and the Producer Envelope bytes. For the same inputs the
bytes equal Go's and TypeScript's: the tests replay the shared
`format4-interop-v05` pack and a new Go-generated cross-check
(`go/testdata/produce-cross-check`). The existing `capsule_emit.seal()` and the
rest of the package are unchanged.

### Added (Python): `--period day`

`--period` now accepts `day` besides `week` and `month`, so the unit set is
`{day, week, month}` (#375). `period_bounds("day")` is the current UTC calendar
day, from its first to its last microsecond, inclusive like the other units.

## 0.13.0 — 2026-10-23

Python 0.13.0, a minor release with breaking changes. With no ledger chosen,
`seal()` now writes a ledger store directory, and flat `ledger.jsonl` writing
is deprecated (#358); `append_to_ledger` refuses a line without a `capsule_id`
and does not write a repeated one; and `confirms=` cites another stream's
capsule in `references[]` rather than `chain`. `capsule_emit.verification` is
now agent-action-capsule's verifier (#367). The package requires
`agent-action-capsule>=0.12.0`. The TypeScript and Rust parts of the entries
below are not released yet: they ship with the next
`@action-state-group/capsule-emit` and `capsule-emit` crate releases, and the
crate's release waits on #371.

### Changed (Python): `capsule_emit.verification` is agent-action-capsule's verifier

`capsule_emit.verification.verify_capsule` and `verify_store` are now
`agent_action_capsule.verify` and `verify_store` themselves (#367). The adapter
that replaced AAC's capsule ID check is gone: AAC recomputes the format-4 `jcs`
id, and every other identity profile already fails AAC's check 1 (identity
profile). Verdicts do not change. Findings and one result field do, only for
records that already fail, so no record that verified stops verifying: a record
whose identity profile or `capsule_id` fails check 1 (a vintage `jcs-n` record,
another `format_version` or `canonicalization_id`, a malformed `capsule_id`) no
longer gets a `capsule_id_mismatch` or `capsule_id_uncomputable`, and its
result's `capsule_id` is `None`.

### Changed (Python, breaking): the default ledger is a ledger store directory; flat ledger.jsonl writing is deprecated

With no ledger chosen, `seal()`, `log()`, `received()`, `push()`, the adapters,
the otel processor, the MCP server and agentgateway now write the ledger store
directory `./capsule-ledger/` (checkpointed-local-log's managed `LedgerStore`;
see `docs/legacy-ledger.md`), with its signing key beside it as
`capsule-ledger.signing_key.pem`. `agent-action-capsule verify --store
./capsule-ledger` verifies it: the package now requires
`agent-action-capsule>=0.12.0`, the first release that reads a ledger directory
(agent-action-capsule#372).

Choosing a ledger (`capsule_emit.ledger_layout`): `ledger=` when given, else
`CAPSULE_LEDGER` (which `seal()` now reads too), else the default. A directory
is a store; an existing regular file is a flat ledger; a name that does not
exist becomes a store when it has no `.`, and is refused otherwise.

- **An existing `./ledger.jsonl` keeps working for now.** With no ledger chosen
  and no `./capsule-ledger/`, `seal()` keeps appending to an existing
  `./ledger.jsonl`. New records to any flat ledger emit
  `LedgerDeprecationWarning` (a `FutureWarning`, shown by default) once per
  process per path, naming the command that moves it:
  `capsule-emit ledger import ledger.jsonl ./capsule-ledger`.
- **From capsule-emit 0.15.0, new records to a flat ledger are refused**
  (`FlatLedgerWriteRefused`, with the same import command). Checkpoint stamps,
  witness backfills and disclosure records on an existing flat ledger never
  stop, so `push()` and `disclose` keep working, and reading a flat ledger
  never ends.
- **No new flat ledger is created.** A `ledger=` or `CAPSULE_LEDGER` path ending
  in `.jsonl` that does not exist is refused, naming a store to use instead. A
  caller that passed a fresh `.jsonl` path per run must switch to a directory.
- An import that publishes `./capsule-ledger/` while a `seal()` waits on the old
  default's lock does not lose that record: the call runs again against the new
  default.
- `LegacyLedger()` and `HoldEngine()` with no path open the ledger `seal()`
  would write, and `append_to_ledger()` with no path writes it. The
  LiteLLM listener reads `CAPSULE_EMIT_LEDGER`, then `CAPSULE_LEDGER`, on every
  call. The MCP server's `capsule_verify` and `capsule_ledger` tools read any ledger
  path, including a flat `.jsonl` that `seal()` would refuse to create.

### Added (Python): `capsule-emit ledger import` and `ledger export --jsonl`

`capsule-emit ledger import LEDGER.jsonl DIR` copies a flat ledger into a new
ledger store, whole or not at all. `DIR` must be new: a name without a `.`, or
an empty directory. Every line is copied in order, so the store holds the same
leaves, and each checkpoint the old file recorded covers the same leaf count and
root over the store's prefix. A line that does not parse (a fragment a crashed
write left) was never an entry: it is skipped and reported. A line without a
64-hex `capsule_id`, or a `capsule_id` that repeats (likely repeated hold lines,
which earlier releases wrote), refuses the import and nothing is written; the
message names the lines and, when the old ledger has a key and the new name
has none, prints the command that keeps the producer key. The
old ledger's default producer key is copied beside the store when the store has
none, so sealing to the store keeps the same identity (the report says when
the store already had a different key, or `CAPSULE_SIGNING_KEY_PATH` overrides
it). Imported lines are recorded as non-consequential history in the store's
index, as checkpointed-local-log's own import records them. Witnessing starts a new
log for the store, because a ledger's log id is its path; the old file's witness
receipts still verify against the old file. The source is never modified and
stays readable.

`capsule-emit ledger export --jsonl DIR [-o FILE]` writes a store's entries as
JSON lines, in order and as stored: a reading copy, not a ledger to seal into.
Importing an export gives
the same lines and roots.

### Added (Python): a ledger kept in a ledger store directory

`seal()`, `log()`, `received()`, `push()` and every writer built on them accept a
ledger store directory as `ledger=`: checkpointed-local-log's managed
`LedgerStore` (`manifest.json` plus JSONL segments under `segments/`). An empty
directory becomes one on the first write; capsule-emit marks the stores it
creates (`capsule-emit-store.json`) and writes only to those, reading any other
managed store. The store holds the same lines a flat `ledger.jsonl` holds
(capsules, `log()` entries, checkpoint stamps, witness backfills, disclosure
records, holds), so the leaves, `capsule_id` values and checkpoint roots match
for the same writes, and witnessing, `bundle`, `record_proof`, `status`,
`disclose`, `ledger view`/`show` and `verify --store` work on both. Reads come
from the segments, so they create no files; the scan-query verbs copy a
managed store's entries into an ephemeral store (authenticity, `consequential`
flags and correlation fields kept) instead of opening it.
Each write takes the ledger's writer lock beside the directory
(`<dir>.lock`), runs the store's crash recovery and appends with an
fsync; the first write builds the store in a staging directory and renames it
into place. A store's key and lock derive from its canonical path, so
`<dir>/`, `<dir>` and a symlink to it are one ledger. A store
with an archived segment is listed with a placeholder (later entries show no
leaf number) and refused (`LedgerArchivedError`) for proofs, status, witnessing,
the scan-query verbs and writes. The first write into an existing empty
directory keeps its mode and group; a mount point is refused (keep the ledger in
a directory inside it). This is not the default yet (capsule-emit#358). Requires
`checkpointed-local-log>=0.7,<0.8`, for `LedgerStore.recover()`.

### Changed (Python, breaking): `append_to_ledger` writes each line once

`capsule_emit.ledger.append_to_ledger`, which writes checkpoint stamps, witness
backfills, disclosure records and hold capsules, now goes through the same
check as `seal()`, on flat ledgers too:

- the line needs a 64-hex lowercase `capsule_id`; a line without one raises
  `ledger_store.LedgerWriteError` (earlier releases wrote it);
- an identical line already in the ledger is not written again (it returns
  that line's position); before, a repeated hold or backfill wrote a second
  line;
- a different line under the same `capsule_id` raises
  `ledger_store.LedgerConflictError`;
- any other failure (a corrupt ledger, a store that cannot record the line) is
  `LedgerWriteError`, with the cause chained.

All three errors are `OSError` subclasses, so the best-effort checkpoint-stamp
and witness-backfill writers still never raise into `emit()`.

### Changed (Python, breaking): `confirms=` cites another stream's capsule in `references[]`

`seal(confirms=...)` (and every helper built on it: `seal_approval`,
`seal_adjudication`, the bilateral and settlement sealers, the adapters) writes
`chain.parent_capsule_id` only when the ledger it seals into already holds the
target. Any other target is another stream's record, so the capsule carries no
`chain` and cites it in `references[]` instead:
`{"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": <capsule_id>,
"citation_purpose": "responds_to"}`, appended to any `references=` the caller
passed unless one already cites that digest. `relation=` is not written for such
a target. Earlier releases wrote a cross-stream `confirms=` as a `chain` link,
which draft-05 reserves for the producer's own same-stream parent; code that
follows `chain.parent_capsule_id` from one organization's capsule to another's
now finds the link in `references[]`, and `verify --store` no longer reports
such a capsule's parent as missing. The stream is the ledger file you pass: a
capsule in an earlier, rotated ledger (or a typo'd id) is now cited rather than
chained, so pass the ledger that holds the parent to keep `chain`.
`docs/chaining.md` describes cross-stream citation and no longer carries the
"under revision" note. Go, TypeScript and Rust take `chain` and `references`
explicitly and are unchanged.

### Added: artifact stores admit padding records

The artifact store contract (`docs/artifact-store.md`) admits padding records
(Evidence Layer -00, "What a Checkpoint Reveals") beside Capsules, in Go,
TypeScript, Python and Rust: a record whose `record_type` is `padding` is
checked by its closed member set, its `store_nonce` and its recomputed
`capsule_id` instead of the format-4 profile and AAC Class 1, still needs a
trusted Producer Envelope, and may declare only unbound artifacts. `get` can
therefore return a padding record; a caller that needs a Capsule checks
`record_type` (`PADDING_RECORD_TYPE` in each language). The conformance
vectors add padding cases. Both legacy ledgers (Python `ledger.jsonl`, Rust
`capsules.jsonl`) store a padding record through `put` and return it from
`get`; it was `not_found`, and a padding line not in a padding record's shape
is now `invalid`.
This lets a log keep its padding leaves in the same store as its Capsules
(capsule-emit#341).

### Changed: TypeScript requires agent-action-capsule 0.4.0

`@action-state-group/capsule-emit` now pins
`@action-state-group/agent-action-capsule` at 0.4.0 instead of 0.1.0, and its
tests replay the AAC corpus at the 0.4.0 release commit. AAC 0.4.0's strict
JSON decoder keeps a member named `__proto__` as an ordinary member
(agent-action-capsule#224); under 0.1.0 it set the object's prototype and
dropped out, so a bound original carrying one failed verification with
`digest_mismatch`. Such a record now round-trips through every artifact store.
AAC 0.4.0 also adds Class 1 check 9 (`provenance_mode`), so `verifyCapsule`,
and every artifact store read, now refuses a Capsule whose `provenance_mode`
is malformed, overclaims its time rung, or has the time-laundering shape;
0.1.0 accepted these. Tests replay the 23 single-Capsule cases of AAC's
`provenance-mode-vectors` at the pin.
The TypeScript package adds no Evidence Bundle API: an artifact `Store` is
already a record store for AAC's `proofSourceFromCll` (capsule-emit#347).

### Changed: `capsule-emit status` speaks in receipts

The default text view of `capsule-emit status` (Python) now reports receipts
sealed, witnessed and awaiting witness, with no checkpoint vocabulary. The
checkpoint count, the latest checkpoint's grade and coverage, records awaiting
checkpoint, checkpoints awaiting stamp and the per-witness backlog move to the
new `--verbose` flag. `--json` output is unchanged. A script that read those
lines from the default text view should read `--json` instead
(capsule-emit#337).

### Fixed

- `capsule-emit bundle --all`'s help, its "no range" message and the README
  no longer say agent-action-capsule#339 lifts the limit for checkpoint
  stamps. #339 will let a range cover padding leaves only; a range over a
  `ledger.jsonl`'s checkpoint stamps stays refused, and such a bundle reads
  INCOMPLETE, until a draft defines the stamp record. For a repeated leaf the
  message now says a range stays refused, instead of pointing at #339.

## 0.12.0 — 2026-10-20

A minor release with breaking changes. Evidence Bundles (`evidence-bundle/v2`)
now come from one producer, agent-action-capsule's
`agent_action_capsule.bundle.build_evidence_bundle`; capsule-emit supplies the
proof sources for its ledgers and no longer builds bundles itself (#338). The
package now requires `agent-action-capsule>=0.11.0`, the release that ships
that producer.

### Added

- `capsule-emit bundle LEDGER -o FILE` writes an Evidence Bundle of a
  `ledger.jsonl` or a mesh ledger directory, proven under the log's signed
  checkpoint. Name one scope: `--exchange`, `--peer`, `--since`/`--until` or
  `--record` carries exactly the records in scope, each with its inclusion
  proof (no range proof unless `--interval-from SEQ`, closure depth 0 unless
  `--closure-depth N`); `--all` proves the whole log, seq 1 to the checkpoint
  tip, at closure depth 2, leaving out records appended after the checkpoint.
  A range cannot yet cover a leaf that is not a record (a `ledger.jsonl`'s
  checkpoint stamps, a padding line); agent-action-capsule#339 lifts this for
  padding only (see the Unreleased Fixed entry). So
  when such a leaf lies inside, `--all` carries no range, proves each record
  alone (the bundle reads INCOMPLETE) and names the leaf; `--interval-from`
  over one is refused by name, as is a scoped record the checkpoint does not
  cover yet.
  A Python mesh `LedgerStore` directory (the frozen
  harness's layout) is refused; `bundle` reads the flat `capsules.jsonl` +
  `checkpoints.jsonl` layout the Rust plugin writes.
- `LegacyLedger.load_cll()` reads a `ledger.jsonl`'s CLL checkpoint state: the
  newest checkpoint stamp whose `checkpoint_cose` verifies, with MMR nodes
  folded from the ledger's own entries and checked against the signed root.
  `proof_source_from_cll(ledger, ledger)` then feeds the producer.
  `commit_cll` is unsupported.
- `capsule_emit.evidence_bundle.MeshLedgerLog(ledger_dir, signing_key=None)`
  reads a mesh ledger directory (`capsules.jsonl`, `checkpoints.jsonl`) as the
  same three interfaces. It uses a checkpoint line's `checkpoint_cose`, or
  signs the newest verified checkpoint with the node's key when the line has
  none; `MeshLedgerError` names every refusal.

### Breaking

- `capsule_emit.bundle` is renamed `capsule_emit.record_proof`: `bundle()` is
  `record_proof()`, `verify_bundle()` is `verify_record_proof()`, `Bundle` is
  `RecordProof` and `BundleError` is `RecordProofError` (CLL's
  `cll.checkpoint.bundle` types under those names).
- `capsule_emit.evidence` is renamed `capsule_emit.verification_comment`:
  `build_evidence_markdown()` is `build_verification_comment()` and
  `EvidenceError` is `VerificationCommentError`. Its viewer link carries the
  new optional `bundle=` as it is (refused when strict verification reads it
  INVALID), else the capsules as agent-action-capsule's
  `build_unproven_bundle`, and the comment says whether the link carries a log
  proof. The comment's offline commands name `capsule-emit verify --store`
  instead of `capsule-emit permalink --ledger ... --check`.
- `capsule_emit.scoped_export` (`export`, `Scope`, `ExportError`) and the
  `capsule-emit export` command are removed: use `capsule-emit bundle`.
- `capsule_emit.permalink.build_bundle` is removed, and `build_url` takes a
  finished bundle: `build_url(bundle, *, base_url, bundle_locations=None,
  max_url_bytes=MAX_INLINE_URL_BYTES)` (it took capsules, `bundle=` and
  `disclosures=`). Build the bundle with `capsule-emit bundle` or with
  agent-action-capsule's `build_evidence_bundle` or `build_unproven_bundle`.
- `capsule_emit.permalink.BUNDLE_KIND`, `capsule_emit.permalink.BUNDLE_VERSION`
  and `capsule_emit.evidence_file.BUNDLE_KIND` are removed: use
  `agent_action_capsule.bundle.BUNDLE_KIND`.
- `capsule-emit permalink`: `--bundle FILE` links that file's bundle as it is
  (it was a flag); capsule files always become one unproven bundle rooted at
  the last file, and `--bundle-out` writes that exact bundle. `--ledger`,
  `--from-run` and `--all` are removed. `--check` on a `--bundle` file runs
  agent-action-capsule's strict verifier and refuses an INVALID bundle.
- `capsule-emit evidence` gains `--bundle FILE`; its comment text changes as
  above.
- `test-vectors/permalink-bundle` is regenerated: each case gives the
  `closure_depth` its bundle is built with by `build_unproven_bundle`, instead
  of the `bundle` flag.

## 0.11.0 — 2026-10-16

A minor release with breaking changes. `ledger_io.local_payload_store()` is
removed, and `disclose()` can read originals from an Artifact Store (#331).
Evidence-file, settlement, witness-receipt and producer-signature verification
are agent-action-capsule's, and capsule-emit builds Capsules itself, so the
package requires `agent-action-capsule>=0.9.0` and calls no deprecated AAC
API (#332). Some inputs AAC's stricter checks refuse are listed below.

### Added: `disclose()` reads originals from an Artifact Store

`disclose(..., store=...)` takes an optional Artifact Store
(`capsule_emit.artifact.Store`) and reads each selected record's bound
`agent_input` and `agent_output` originals from it by `capsule_id` (#328).
`reveal` still works for applications that keep originals elsewhere, and a
field in `reveal` wins over the store's copy. A committed field the store
cannot supply is reported by state (`purged`, `never_retained`, `not_stored`,
`undeclared`): `payloads="all"` refuses and names it, and `payloads="selected"`
records it in the signed `completeness["unavailable"]`. Other store errors fail
the disclosure. `LegacyLedger` keeps no originals and is refused as `store`;
[legacy-ledger.md](docs/legacy-ledger.md#disclosing-originals) shows how to pair
a legacy `ledger.jsonl` with a separate store, or keep using `reveal`.

A JSON `null` original, from the store or from `reveal`, is now checked
against its committed digest and disclosed. Before, `reveal={id: {field:
None}}` was silently withheld while `payloads="all"` counted the field as
supplied.

### Removed (breaking): `ledger_io.local_payload_store()`

`capsule_emit.ledger_io.local_payload_store()` is removed, and with it the last
import of the archived `capsule_ledger` package. It returned capsule-ledger's
`PayloadStore`, worked only with that package installed from git, and had no
caller in this package. Keep originals in an Artifact Store and pass it to
`disclose(store=...)` instead.

### Changed: capsule-emit builds Capsules itself

agent-action-capsule 0.9.0 deprecates its producer, `agent_action_capsule.emit()`, and its
CrewAI and LangChain integrations (action-state-group/agent-action-capsule#281). Producing
Capsules is this package's job:

- `capsule_emit.builder.build_capsule` is the builder `seal()`, `received()` and `log()` use. It is
  `agent_action_capsule.emit()` moved here unchanged in behaviour, so every Capsule this package
  seals stays byte-for-byte the same, and it seals through AAC's `Capsule.seal()`. Nothing here
  calls a deprecated AAC API any more.
- `capsule_emit.adapters.crewai.CrewAICapsuleEmitter` and
  `capsule_emit.adapters.langchain.LangChainCapsuleEmitter` are the replacements AAC's
  deprecation warnings name.
- `build_disclosure_envelope` checks with AAC's `disclosure_envelope.build_disclosure_envelope`,
  keeping this package's keyword signature and `DisclosureError` messages.
- The builder tests AAC dropped live here now (`tests/test_builder*.py`), together with the
  adapter behaviours AAC's integration tests covered (`tests/test_adapters_moved_from_aac.py`).

### Changed: verification is agent-action-capsule's

Evidence-file, witness-receipt, producer-signature and settlement verification now live in
agent-action-capsule (action-state-group/agent-action-capsule#280), and this package calls them.
The package requires `agent-action-capsule>=0.9.0`. Results are unchanged on this package's
tests and vectors.

- `capsule_emit.evidence_file.check_evidence_file` (`capsule-emit verify --bundle`) reads the
  file and reports AAC's `verify_bundle(bundle, strict=True, ...)`.
- `capsule_emit.settlement.verify_settlements` and the draft's tables (`LEGS`, `MEMBERS`,
  `structure_failures`, ...) come from `agent_action_capsule.settlement`. Building and sealing
  legs (`amount`, `wrap`, `build_leg`, `seal_leg`) stay here.
- `signing.verify_capsule_signature_tristate`, `witness_bindings.verify_rekor_receipt`,
  `verify_scrapi_receipt`, `binding_of`, `endpoint_of`, and `witness_directory.row_for` and
  `row_public_keys_pem` call AAC's `producer_envelope.verify_record_signature` and
  `agent_action_capsule.witness`. Their signatures are unchanged.
- AAC's checks are stricter in a few places, so some inputs this package accepted before are now
  refused:
  - A witness receipt counts as a stub only when `is_stub` is JSON `true`.
  - `checkpoint.cose` must be unpadded canonical base64url. A padded one was already INVALID,
    because AAC refused it for interval coverage and membership. Now the `checkpoint` claim fails
    too (`checkpoint_signature_malformed`).
  - A record's `signature` and `key_id` must be hex digit pairs with no whitespace, or the
    signature is `invalid`. The message for a malformed envelope is AAC's.
  - Settlement legs, in `build_leg`, `seal_leg` and `verify_settlements`: an RFC 3339 time must
    name a real instant (no 30 February, no leap second), payment-reference qualifiers must be
    strings, and the optional delivery members must have the draft's types. A leg sealed by 0.10
    with such a value is now reported `settlement_malformed`. In `verify_settlements`, wrapped
    `content` that is not canonical unpadded base64url is `wrapped_digest_mismatch`.

## 0.10.0 — 2026-10-15

A minor release with breaking changes: the HTML pages, `capsule-emit report`
and `ledger view --html` are removed, and the package
requires `checkpointed-local-log>=0.6,<0.7`.

### Removed (breaking): the HTML pages

`capsule-emit report`, `capsule-emit ledger view --html`,
`capsule_emit.evidence_report` (`render_report_html`) and
`capsule_emit.viewer.render_html` are removed.

**Correction (2027-01-01):** these two pages have no current home. This entry
first sent readers to the capsule-viewer repository, which is now archived;
what it installs does not read a current ledger correctly
([#1679](https://github.com/action-state-group/capsule-evidence/issues/1679)).
With the current package, `capsule-evidence ledger view LEDGER` shows the
records as a table, and
`capsule-evidence verify --bundle FILE --public-key-file KEY` checks a bundle.

There are no forwarding wrappers here. `capsule-emit ledger view` (the terminal
table, `viewer.render_table`), `verify --bundle` and `check_evidence_file` stay
here.

### Fixed: `verify --bundle` checks a file's disclosures

`check_evidence_file` dropped the disclosure results of
agent-action-capsule's `verify_bundle`, so a file whose `disclosures` overlay
did not match what its records commit to was INCOMPLETE at worst. A file that
carries the overlay now gets a `disclosures` check: it passes when every
disclosed member matches or is withheld, and otherwise fails the file
(INVALID), naming each member by its status (`disclosure_mismatch`,
`disclosure_ineligible_field`, a member with no committed digest). A file
without the overlay is checked as before.

### Fixed: whole-ledger bundles with converging citations finish

`permalink.build_bundle` declared a bundle's citation closure by expanding
every citation path, so records citing a common ancestor (a parent and a
grandparent) grew the walk exponentially and a whole-ledger bundle of a few
dozen of them never finished. Each record is now walked once; the declared
`closure_depth` and `missing` list are unchanged.

### Added: `ledger.jsonl` as a CLL entry log and artifact store backend

`capsule_emit.legacy_ledger.LegacyLedger` puts the flat `ledger.jsonl` behind
`cll.log.EntryStore` and the artifact `Store` (`docs/legacy-ledger.md`).
Existing ledgers open unchanged, with the same sequence positions and
checkpoint roots. It keeps no originals, refuses purge and digest-only appends
with the new `unsupported` code, and declares those limits in `CAPABILITIES`.
`seal()` and `log()` write through it, and the checkpoint index reads the file
through it incrementally instead of re-reading it whole.

### Changed: sealing a `capsule_id` the ledger holds writes nothing

`seal()` and `log()` no longer append a second line for a `capsule_id` already
in the ledger: an identical line returns its existing `seq`, and a different
line under that ID raises `capsule_emit.artifact.ConflictError`. New capsules
produce the same bytes as before. Appends after a torn last line now start a
new line instead of merging into it.

### Added: Rust legacy ledger backend

The Rust ledger (`capsules.jsonl` + `signed-statements/`) is a CLL entry log
and artifact store too, as `capsule_emit_artifact::legacy::LegacyLedger`
behind the crate's `legacy` feature (see `rust/capsule-emit-artifact/CHANGELOG.md`).
The Rust crate now requires `checkpointed-local-log` 0.3.1, one CLL version in
the lock.

### Changed: requires `checkpointed-local-log` 0.6

The dependency is now `checkpointed-local-log>=0.6,<0.7`, for `cll.log`.

### Added: artifact conformance cases for stores without originals

`test-vectors/artifact-store` gains `bare_record`, `bare_rejections` and
`bare_untrusted_on_read`, built on records without originals, and the runners
derive the `originals` and `purge` capabilities from a case's steps.

### Added: one artifact store contract and conformance suite for every language

`docs/artifact-store.md` specifies the optional artifact store (exact sealed
Capsules, Producer Envelopes and originals, with retention and purge) once for
Go, TypeScript, Python and Rust, and `test-vectors/artifact-store` is the
conformance suite every backend runs. Go gains the `artifact.Store` and
`artifact.TxStore` interfaces, an `artifact/memory` backend and
`artifact/artifacttest`. Go SQLite `GetTx` now takes `lock` like MySQL (it
changes nothing on SQLite).

TypeScript's `Store` now includes `namespace` and `init()`, and the new
`TxStore` type (detected with `isTxStore`) covers `putTx(tx, record)` and
`getTx(tx, id, lock)`; SQLite `putTx`/`getTx` take the transaction's database
handle first, and the old forms are deprecated. New subpaths:
`./artifact/memory` and `./artifact/conformance`.

### Fixed: zero-length originals in the Go JSONL and SQLite stores

Both stores wrote a zero-length original and then could not read the record
back. Go JSONL now writes `"content":""` as TypeScript does.
### Added: Python artifact store

`capsule_emit.artifact` stores exact sealed Capsules, Producer Envelopes and
originals with retention and purge, under the shared contract in
`docs/artifact-store.md`: `jsonl`, `memory`, `sqlite` (standard library) and
`mysql` (PyMySQL, the new `mysql` extra) backends behind the `Store` protocol,
with `TxStore` for the SQL backends. Files and rows match the Go and TypeScript
stores byte for byte, and `capsule_emit.artifact.conformance.run` runs the
shared conformance suite against any store. Importing the package loads no
database driver.

### Deprecated: `capsule_emit.evidence_request`

The module implements a pre-00 profile of the Evidence Request protocol. The
-00 implementation is `agent_action_capsule.evidence_request`
(agent-action-capsule 0.8.0), and the Rust crate is
[`evidence-request`](https://crates.io/crates/evidence-request); both live in
agent-action-capsule next to the draft and its vectors
(action-state-group/agent-action-capsule#262). Importing the module now
raises a `DeprecationWarning`. It stays while capsule-emit-mesh still speaks
the pre-00 profile (action-state-group/capsule-emit-mesh#219) and is removed
after that.

### Removed: the `capsule-emit-evidence-request` crate

The Evidence Request protocol crate moved to agent-action-capsule with its
history and continues there as
[`evidence-request`](https://crates.io/crates/evidence-request)
(action-state-group/agent-action-capsule#262). `capsule-emit-evidence-request`
0.0.5, a deprecated re-export of `evidence-request`, is its last release from
this repository; `rust/` now holds only the `capsule-emit` crate.

## 0.9.1 — 2026-10-14

### Changed: Go module path is `github.com/action-state-group/capsule-emit/go`

The Go module now declares `github.com/action-state-group/capsule-emit/go` and
releases as `go/vX.Y.Z` tags here. Versions up to v0.2.0 stay published as
`github.com/action-state-group/capsule-emit-go`; Go treats the paths as
different modules, so move every import in a build together.

### Added: TypeScript release workflow

`publish-ts.yml` publishes `@action-state-group/capsule-emit` from `ts/v*`
releases and refuses versions already on npm. A Go release is the pushed
`go/v*` tag itself and has no workflow.

### Added — evidence-request correlation subject `by: "deal_id"`

A `correlation` subject may now name a deal by `by: "deal_id"`: the one deal id both
parties to a deal hold (for example, capsulectl's `deal open --deal-id`). It matches a
record carrying that value under a `deal_id` key anywhere in the record, including the
top-level `deal_id` member a deal step's Capsule carries. Before this change a Python
responder refused the subject as malformed.

### Changed — requires `checkpointed-local-log` 0.5

The dependency is now `checkpointed-local-log>=0.5,<0.6`. CLL 0.5 has no default witness
and does not use a built-in witness key. Bundle and disclosure verification now delegate
log integrity checks directly to CLL, trusting only the caller's `trust_anchor` keys.
The compatibility guard needed for CLL 0.4 is removed; no-key stamps remain `UNVERIFIED`.

## 0.9.0 — 2026-10-07

### Changed — agent-action-capsule floor raised to 0.7.0

- `pyproject.toml` now requires `agent-action-capsule>=0.7.0`. The old `>=0.4.0` was below what this
  release needs: it stamps the -05 wire (agent-action-capsule 0.6.0 and later), and verification
  hands off to agent-action-capsule, so an environment still on an older release would accept the
  records the 0.7.0 verifier rules reject (non-string in a string-typed field, malformed
  `references[].retention`). CI no longer force-reinstalls agent-action-capsule from a pinned commit;
  it tests the declared floor from PyPI, and still asserts the installed build is the -05 wire.

### Fixed — grade-ladder vocabulary: one axis, and the countersignature annotations

- `TRANSLATION.md`'s ladder table and `docs/why-anchoring.md`'s "honest ladder" section now
  state the ladder as `self-attested` → `witnessed` → `countersigned`, on one axis, and name the
  two countersignature annotations, `self-countersigned` and `unresolved-signer`: they are not
  rungs and leave the grade where witnessing put it (a self-countersigned record with no witness
  receipt is self-attested). Independence is recomputed from the signer's key, never taken as a
  self-reported label: a signer countersigning its own material always resolves as
  `self-countersigned`, regardless of what it claims. The mapping onto an Evidence Result's grade
  is proposed in agent-action-capsule PR #187 (pending). No code or digest behavior changes.

### Changed — BREAKING: capsule-emit writes only the five registered relations

`chain.relation` is now one of `follows`, `confirms`, `supersedes`, `epoch_opens`, `duplicates`
(agent-action-capsule REGISTRY.md section 6); `seal()` / `_emit_capsule` raise `ValueError` for any
other value. New in `capsule_emit.relations`: `REGISTERED_RELATIONS`, `LEGACY_RELATION_ALIASES`,
`registered_meaning()`.

- `seal_adjudication` writes `confirms` (it observes the compared half; the half's open state
  remains), not `adjudicates`. `adjudication.is_adjudication()` recognises an adjudication by its
  adjudication block, or by the legacy `adjudicates` on older records; `chain_segment` uses it.
  `adjudication.RELATION_ADJUDICATES` is now `"confirms"`; `LEGACY_RELATION_ADJUDICATES` is the old
  token.
- `relation=None` with a chain target writes `follows` (the library underneath used to fill in
  the unregistered `sequence`).
- The goose example: its escalation writes `supersedes`, its ordered tool calls `follows`.
- The `seal()` docstring no longer advertises `escalates` / `assesses`; a judge verdict uses
  `confirms`.
- Older records are still read: `sequence`, `resolves`, `escalates`, `adjudicates` and `assesses`
  are documented legacy aliases (`docs/chaining.md`).

### Changed — approvals write the registered `supersedes`, not `resolves`

`seal_approval` wrote `chain.relation = "resolves"`, which is not a registered relation value.
It now writes `supersedes`, the registered terminal relation: an approval or a denial closes the
blocked capsule's open state (every path through `seal_approval` does, so none uses `confirms`).
**Old records still close pending items:** `list_pending` reads `resolves` as a deployed legacy
alias of `supersedes` (`approval.LEGACY_RESOLVES`, `approval.RESOLVING_RELATIONS`); nothing
writes it any more. Documented in `docs/chaining.md`.

### Changed — `checkpointed-local-log` capped below 0.5

The dependency is now `checkpointed-local-log>=0.4.1,<0.5`. cll 0.5 drops its default witness and
built-in witness key (a breaking change capsule-emit adopts in its own release), so a cll release
can no longer change this package's behaviour under it.

### Changed — BREAKING: no default witness, anchor or verify surface

The library no longer sends anything to, or builds links for, a service its caller did not name.

- **Witnessing has no default witness.** With witnessing on and no `witness_url=` /
  `CAPSULE_WITNESS_URL`, no checkpoint leaves the process: a one-time notice says no witness is
  configured and how to name one, `witness_outcome` is `"local_sealed"`, and `push()` returns
  `None`. Before, an unconfigured `seal()` posted checkpoints to
  `https://witness.agentactioncapsule.org`. To keep that, set
  `CAPSULE_WITNESS_URL=https://witness.agentactioncapsule.org` (a public witness, like any other).
- `require_witness=True` with no witness configured raises `WitnessRequiredError`.
- `witness.resolved_witness_urls()` returns `[]` when none is configured (it returned the default).
- `capsule_emit.checkpoint` no longer re-exports `DEFAULT_TS_URL`.
- **The legacy anchor channel has no default endpoint.** An opted-in anchor (`anchor=True` /
  `CAPSULE_ANCHOR=legacy-on`) with no `anchor_url=` / `AAC_ANCHOR_URL` sends nothing
  (`anchor_status` `"skipped"`), where the library underneath would have chosen its own.
- **Verification trusts no built-in witness key.** A witness receipt verifies only under a key the
  caller supplies (`ts_pubkey_pem=`, a `trust_anchor`, or a witness directory the caller names,
  such as the public `witnesses.json`); with none it reads `UNVERIFIED`. Before, a receipt from
  `https://witness.agentactioncapsule.org` was checked under a key built into the library.
  Applies to `witness.verify_witness_stamp_tristate_keyed`, the new `witness.stamp_verdict`,
  `CheckpointWitnessState.grade()`, chain-segment verification and `status`.
  `status.compute_status()` takes `trust_anchor=` / `witness_directory=` (reported as
  `grade_keys`), and `capsule-emit status` takes `--witness-directory`; with no keys the latest
  checkpoint grades self-attested and says its receipts were not checked. `bundle.verify_bundle`
  and `disclose.verify_disclosure` judge a stamp that cll's log check would verify under its own
  built-in key as having no key: `UNVERIFIED` unless `trust_anchor` names it.
- `capsule_emit.checkpoint` no longer re-exports `DEFAULT_TS_PUBLIC_KEY_PEM` or
  `DEFAULT_TS_PUBLIC_KEY_ID`.
- **Permalinks have no default verify surface.** `permalink.DEFAULT_BASE_URL` is removed;
  `build_url()` requires `base_url=`; `capsule-emit permalink` requires `--base-url`;
  `build_evidence_markdown()` and `capsule-emit evidence` require it unless the viewer link is off
  (`viewer_link=False` / `--no-viewer-link`). A public one is `https://verify.agentactioncapsule.org`.

### Added — `export`: a scoped evidence file for a third party

- `capsule-emit export LEDGER_DIR` writes an evidence file (`evidence-bundle/v2`) holding only
  the records in one scope: `--exchange ID`, `--peer NODE`, `--since/--until TIME`, `--record ID`,
  or `--all` (the whole ledger, only on purpose). With no scope it refuses.
- It reads a ledger directory as the Mesh-LLM capsule-emit-mesh plugin writes it
  (`capsules.jsonl`, with padding leaves, and `checkpoints.jsonl`), rebuilds the log, and checks it
  against the newest checkpoint whose signature verifies. The file carries that checkpoint in its
  portable COSE form (signed with the node's own key, `--signing-key`; never created) and one
  inclusion proof per record. A record the checkpoint does not cover yet is refused by name.
- The file says `completeness.selection: "producer-selected"`: each record's place in the log is
  proven, and nothing is claimed about the records between them.
- `verify --bundle` / `report` on such a file: where the installed agent-action-capsule verifier
  does not know producer-selected files (every release up to 0.6.0), the check says so
  ("Producer-selected file; this verifier cannot check its selection"), checks each record's
  inclusion proof against the signed checkpoint itself, and gives INCOMPLETE, never a false
  INVALID. A changed proof or root is still INVALID.

### Changed — BREAKING (default behaviour): a whole-ledger evidence file needs `--all`

- `permalink --ledger PATH --bundle-out FILE` on a ledger of more than one record now **exits 1**
  and writes nothing unless `--all` is given: that file is the node's whole history, across every
  counterparty. Scripts that relied on it pass `--all`, or switch to `capsule-emit export` for a
  scoped file. The URL-only `permalink --ledger` is unchanged.

### Changed — padding
- `read_ledger` no longer reads padding leaves (`record_type: "padding"`) as capsules.

### Changed — `witnesses.json` may publish an Ed25519 witness's key in `public_keys`

- An Ed25519 row's `key_ids` entry is the raw key. A `public_keys` entry used to have to
  hash to a key id, so an Ed25519 key could not be listed there. A `public_keys` entry now
  matches a key id either by its SHA-256 (as before) or, for an Ed25519 key, by its raw
  32 bytes. `row_public_keys_pem` returns the same key either way.
- The `witness.agentactioncapsule.org` row now lists its key in `public_keys`, the value its
  `GET /anchor/authority-pubkey` serves, checked against a receipt it issued.

### Changed — receipt grade `observed-only` (was `countersigned-observed`)

- The existence-and-time receipt grade is now named `observed-only`. A witness registers
  and timestamps a checkpoint; it does not countersign it. `witness.normalize_receipt_grade`
  reads a receipt's label, and a receipt issued before the rename that carries
  `countersigned-observed` still verifies and is reported as `observed-only`, its same
  meaning. `CheckpointWitnessState.receipt_grades()` and `witness_bindings.verify_witnesses()`
  report `observed-only` for both labels, and for a Rekor receipt or an unlabeled SCRAPI
  receipt. A caller that compared a reported grade to the string `"countersigned-observed"`
  should compare to `"observed-only"`.

### Changed — docs

- docs: cite the OTel mapping draft by name (draft-palanisamy-scitt-aac-otel-00)

### Changed — OTel processor: conformance with the OTel mapping profile

- `gen_ai.usage.cache_creation.input_tokens` is now admitted; the table listed
  `gen_ai.usage.cache_write.input_tokens`, which is not an attribute at the pinned
  `open-telemetry/semantic-conventions-genai@8c1b98a`.
- The six "clear-safe, conditional" semconv rows (`gen_ai.workflow.name`,
  `gen_ai.tool.call.id`, `gen_ai.data_source.id`, `gen_ai.memory.store.id`,
  `gen_ai.prompt.name`, `gen_ai.prompt.version`) are omitted unless named in the new
  `admit_conditional` parameter. They were previously carried clear unconditionally.
- `span_name` is carried only with `clear_trace_context=True`; it is no longer replaced by
  its SHA-256 by default, because the profile defines no digest form for it.
- All-zero trace and span IDs are rejected as W3C-invalid.

### Changed — evidence-request refusal reasons aligned to `draft-mih-agent-evidence-request-00`

- `evidence_request.answer()`'s "I hold nothing for this subject" refusal now emits
  `reason="no_such_subject"` (the token `draft-mih-agent-evidence-request-00`, an
  Internet-Draft -00, establishes in its IANA-style registry), not `no_such_record`.
  This repo had modeled that case as the draft's *recorded absence* outcome, which is
  wrong on two counts: `recorded_absence` is not a registry token at all — it is one of
  the draft's three top-level interaction outcomes (artifact, refusal, absence) — and it
  names the *requester's own* record that no answer arrived by a deadline, never
  something a synchronous, always-signed responder like this one produces.
  `REASON_NO_SUCH_RECORD` stays importable for one release as a deprecated alias name;
  `LEGACY_REFUSAL_REASON_ALIASES` / `normalize_refusal_reason()` let a caller that reads a
  peer's refusal keep recognizing the old spelling during a mixed-version rollout.
- Added refusal reason `derivation_unsupported`: a request naming any `derivation` is now
  refused with this reason rather than silently answered as a plain bundle — this responder
  supports no derivation itself (a caller that supports one, e.g. capsule-emit-mesh's
  `served_summary/1`, intercepts before calling `answer()`).
- `request_malformed` and `coverage_unsatisfiable` were already the draft's spellings;
  unchanged. `coverage_unsatisfiable` groups with `no_such_subject` as "evidence not
  found, or not yet committed" per the draft's own status-mapping table — it is not a
  policy-withheld reason like `derivation_unsupported`, and this repo's docs and
  docstrings previously miscategorized it as one.

### Fixed: the first-use witness notice says witnessing, not countersigning

- The notice printed before the first checkpoint goes out said the checkpoint is POSTed "for
  independent countersigning". Posting a checkpoint to a witness is witnessing, and countersigning
  is a different rung of the ladder. The notice now says "for independent witnessing".

### Added: `verify --bundle` and `report` check witness receipts

- An evidence file's checkpoint can carry witness receipts (`checkpoint.witnesses`). They are now
  checked against the **signed** checkpoint, under the keys of a witness directory the verifier
  supplies: `--witness-directory WITNESSES.json` (the `witnesses.json` format). No witness is
  trusted by default: without a directory, no receipt is checked.
- The result is `witnesses` (`check_evidence_file(...).witness`, and `witnesses` in `--json`), with
  one entry per receipt:
  - `pass`: a receipt verifies under a known key;
  - `withheld`: the file carries none, no directory was given, the directory has no row or no key
    for its witness, or the checkpoint itself did not verify;
  - `fail`: a receipt does not verify, or is malformed.
- The bundle draft defines no witness member, so only a failing receipt changes the verdict (to
  INVALID). A file without receipts gets the verdict it got before. The report's "Witness receipts"
  line says which witness each receipt is from and whether it verified.

### Changed: the `checkpointed-local-log` floor is now `>=0.4.1`

From 0.4.1, `LedgerStore.scan` compares a record's time with the bounds as instants, not as
strings. Before it, `report --period` and other period scans dropped a whole-second record
stamped in the period's last second (`…23:59:59Z` sorts after `…23:59:59.999999Z` as a string).

### Added — `capsule_emit.settlement`: payer and payee each record the same payment

- A reference producer and verifier for "Two-Party Settlement Records for Agent Payments",
  [draft-mih-agent-settlement-records-00](https://datatracker.ietf.org/doc/draft-mih-agent-settlement-records/).
  The payer and the payee seal their own legs, in their own logs, under their own keys; nobody
  signs the other side's claim.
- A leg is an ordinary Capsule with a top-level `settlement` member (`version` `"0"`): `terms`,
  `payer_observed` (`amount` + `routing_fee`), `payee_observed` (`received` + `receive_fee`) and
  `delivered` (`delivery.direction` `sent`/`received` + `content_digest`, required unless a
  `carrier` is given). Every leg but the terms names the terms leg's `capsule_id` in
  `terms_ref`. `build_leg()` validates a leg, `seal_leg()` seals it, `wrap()` carries an existing
  signed object by digest over its exact octets (never re-signed), and `counterparty_reference()`
  cites the other side's leg as `counterparty_half`. `_emit_capsule()` gains `payload_members` for
  a profile's own top-level member.
- `verify_settlements(capsules, key_policy=None, wrapped_objects=None)` derives the draft's states
  offline: payment `terms_only` / `payer_stated` / `payee_stated` / `agreed` / `mismatch` /
  `unjoined` and delivery `none` / `stated` / `matched` / `mismatch`, with the draft's failure and
  finding codes. Amounts reconcile as `amount == received + receive_fee`, exactly, never by direct
  equality; an absent `receive_fee` is read as zero only for x402 `exact` (established from the
  wrapped offer or payment payload) and otherwise leaves the pair `unjoined` (`fee_unstated`).
  Lightning `BTC` and on-chain bitcoin are different assets.
- A record is identified by its `capsule_id` and its authenticated key, so a copy of a genuine
  leg signed by another key never stands in for it or excludes it, and a `supersedes` link counts
  only when it is signed by the superseded record's own key (otherwise it is ignored and reported).
  A pair whose two observed legs share a key is never `agreed`: no state of the draft applies, so its
  `payment_state` is `null`, and `sealer_conflation` is listed as a failure and a diagnostic.
- Whether each key belongs to its party is reported separately from the payment state, as the
  draft asks: `key_policy_applied` (without a `key_policy`, `agreed` means two distinct keys agree)
  and `keys`. With a policy, a record under a key it does not accept for the role is refused and
  takes no part; several accepted keys per role (rotation) are fine. What the draft does not make
  a state goes in `diagnostics`: `several_keys_for_role`, `delivery_sealed_under_one_key`,
  `supersedes_ignored`, `sealer_conflation`.
- The draft's 19 conformance vectors run in CI from `test-vectors/settlement-records/`:
  `cases.json` and `registry.json` copied byte for byte from agent-action-capsule at `565d1f0`,
  with that repository's BSD-3 `LICENSE` and a README added; the upstream README, manifest and
  checksum file were not copied, and `SHA256SUMS` here is ours, over the three copied files.

### Fixed — time bounds compare instants, not strings

`holds.aggregate.active_exposure_minor(..., as_of=...)` compared `timestamp <= as_of` as strings.
With whole-second record times (`…23:59:59Z`) next to microsecond ones and bounds
(`…23:59:59.999999Z`), string order is wrong at the last second (`Z` sorts after `.`), so a record
stamped in that second dropped out. It now compares parsed instants (any fraction length, `Z` or an
offset); a record whose time does not parse doesn't count, and an unreadable `as_of` is refused.
`period.py`'s comment no longer says bounds must string-match one format. Its bounds stay the period's
first and last microsecond, which are right when compared as instants, the comparison the ledger
store makes from checkpointed-local-log 0.4.1 on (the floor is now `>=0.4.1`). Boundary tests in
`tests/test_time_bounds.py`.

### Fixed — committed record times are whole seconds with no fraction too

A disclosure record's `timestamp`, a signed refusal's `issued_at` and a hold action's `timestamp`
now use the same whole-second UTC form as checkpoint times (`2026-10-01T23:04:00Z`), not
`isoformat()` microseconds. A test holds all three to the TypeScript CLL verifier's timestamp rule.
The ledger lock file's `acquired_at` is local state and keeps full precision.

### Fixed — checkpoint times are whole seconds with no fraction

The witness path's checkpoints took the checkpoint library's default time, `isoformat()` with
microseconds. A COSE checkpoint's `issued_at` is that time, and the TypeScript CLL verifier holds
RFC 3339 times to one normalized form (no trailing-zero fraction), so it refused about one checkpoint
in ten (any whose microseconds end in 0). Checkpoints now commit to whole-second UTC with no
fraction (`2026-10-01T23:04:00Z`). A test holds a freshly cut checkpoint's time, both the JSON copy
and the signed `issued_at`, to that verifier's rule.

### Added — `capsule-emit verify --bundle` and `capsule-emit report`: check an evidence file offline

- `capsule-emit verify --bundle FILE.json [--require-signature] [--json]` checks an evidence file
  (an AAC Evidence Bundle, `evidence-bundle/v2`, draft-mih-zhang-agent-disclosure-bundle-00) from
  the file alone: every record's `capsule_id`, every record's producer signature, citation closure
  to the declared depth, the signed checkpoint, interval coverage under the checkpoint's range
  root, and each record's inclusion proof. It composes `agent_action_capsule.bundle.verify_bundle`
  with the producer-signature check that verifier leaves to the substrate.
- The checkpoint is read only from its signed COSE form (`checkpoint.cose`): log, size, root, key
  and time come from the verified statement, and a JSON copy that differs from it fails the file.
  A file with no checkpoint signature is never a plain VALID: its coverage and membership claims
  are "not shown", since anyone can rebuild a log over a chosen subset of records.
- Verdicts: `VALID` (exit 0) when everything is proven; `INCOMPLETE` (exit 2) when nothing failed
  but something the file claims is not shown (no signed checkpoint, declared-missing citations,
  unsigned records); `INVALID` (exit 1). It states, without gating, whether the signed
  checkpoint's key signed every record. Proof checks need `checkpointed-local-log>=0.4.0`.
- `capsule-emit report FILE.json [-o OUT.html]` renders one readable page from the same check:
  the verdict, each check in a plain sentence, the records, and what the file does not show (the
  text, records outside its log range, citations it declares missing). No script and no network:
  the page is self-contained. Library: `capsule_emit.evidence_file.check_evidence_file`,
  `capsule_emit.evidence_report.render_report_html`.
- `test-vectors/evidence-file/`: two evidence files an independent producer saved on a live two-node
  run (a padded log, the range bound to the checkpoint by a consistency proof), checked by
  `tests/test_evidence_file_vectors.py` against today's bundle verifier and one that accepts
  consistency-bound ranges.
- The `checkpointed-local-log` floor is now `>=0.4.0`, which `verify --bundle` needs for the range and
  inclusion proof checks.

### Added — OTel processor v0: digest-only `org.agentactioncapsule.otel` correlation (`capsule_emit.otel`)

- `capsule_emit.otel.CapsuleOTelSpanExporter` — an OpenTelemetry Python SDK `SpanExporter`
  (`pip install "capsule-emit[otel]"`) that classifies every span observation/effect via the
  taxonomy above (`classify_span_signal_1`, the OTel-span reference implementation
  `docs/whats-consequential.md` already documented but had no code for), and seals `effect`
  spans as digest-only `org.agentactioncapsule.otel` correlation blocks per
  draft-palanisamy-scitt-aac-otel-00 — allow-list default-deny, trace/span identifiers digested
  by default (`clear_trace_context=True` opts in per the draft's own privacy-assessment
  requirement) — including the span name everywhere it could otherwise leave the process
  (`otel_block["span_name"]` AND the sealed capsule's own `action_id`/`effect.type`, gated by
  the same flag), never-enters content (prompt/completion, tool args/results, session/end-user
  identifiers) never read at all. See `docs/extensions/otel-correlation.md`.
- The reverse-join span attribute (`aac.capsule_id`, provisional) is set reliably via
  `capsule_emit.otel.stamp_reverse_join(span, capsule_id)` for application code that seals
  inline before its own `span.end()`. `CapsuleOTelSpanExporter` itself does NOT attempt this
  attribute — an earlier version stamped `get_current_span()` as a "best-effort" fallback, but
  by export time that span is typically the parent, not the one being joined; a false join is
  worse than no join, so v0 does not attempt it.
- Outcome-context tagging (`ext.otel.outcome_context`, a sibling compute_attestation key, never
  nested inside the OTel block itself per the draft's unconditional "no baggage entries in this
  block" rule) reads real OpenTelemetry Baggage via `opentelemetry.baggage.get_all()` inside
  `export()`, tagging only caller-allow-listed keys (`outcome_context_baggage_keys` — empty by
  default, since no design note naming real keys exists yet; wiring the real keys in once they
  do is a one-line config change, not a code change).

### Fixed — the first checkpoint after a restart carries a consistency proof

- A fresh process chained its first checkpoint from nothing: `prev_size = 0`
  and no `consistency_proof`, for a log the witness already knew. A witness
  that requires a proof on every checkpoint after a log's first refuses that
  (or, in its warn mode, flags it), and the witness's continuity view never
  advanced past it. The witness state now resumes from the newest checkpoint
  stamp already in the ledger (same `log_id` only; a moved ledger is a new
  `log_id` and starts over).
- The witness backlog drain no longer stalls on a checkpoint the witness is
  already past on this ledger's own chain: a 409 naming a last-accepted
  checkpoint that is one of this ledger's stamps, at or beyond the pending one
  (cll >= 0.5 `WitnessContinuityRefused`), skips it and drains the rest.
  Otherwise (the witness is behind, or holds a checkpoint this ledger lacks)
  the drain stops and warns that a ledger whose local state was lost must
  start a new `log_id`.

### Fixed — permalinks use the evidence-bundle/v2 §9 codec; oversize ones fall back to a pointer

- `capsule-emit permalink` and `capsule_emit.permalink.build_url` encoded the
  fragment as padded standard base64 over `json.dumps` of a bare capsule or
  array. No conformant decoder reads that. The fragment is now an
  `evidence-bundle/v2` Bundle encoded with
  `agent_action_capsule.bundle.encode_fragment` (unpadded base64url over JCS),
  and the link opens the viewer's `/bundle` route. One capsule is a Bundle of
  one. A chain's `root` is its last capsule, and its closure depth covers every
  supplied record. A cited capsule that is not supplied is listed in
  `completeness.missing`.
- `--reveal` payloads go in the Bundle-level `disclosures` overlay. Capsules are
  no longer wrapped in `{capsule, disclosures}`.
- A permalink longer than 2 MiB (Chromium's URL cap) used to be printed anyway,
  and it did not open. Now the fragment carries the pointer
  `{"bundle_ref": {"digest", "root", "locations"}}` for the locations you pass
  with `--bundle-location URL`. `--bundle-out PATH` writes the Bundle to host.
  With no location, an oversize permalink exits 1 and prints no URL.
  `resolve_pointer` accepts a fetched Bundle only when its bundle digest and
  `root` equal the pointer's.
- New API: `build_bundle`, `pointer_fragment`, `resolve_pointer`,
  `MAX_INLINE_URL_BYTES`.
- `test-vectors/permalink-bundle/` pins the fragments. They were computed by
  agent-action-capsule's Go `bundle.EncodeFragment`.
- The `agent-action-capsule` floor is now 0.4.0, the first release with
  `agent_action_capsule.bundle`.

### Fixed — bilateral signed payloads are RFC 8785 JCS

- `capsule_emit.bilateral`'s `request_payload`, `action_payload` and
  `confirm_payload` now return the RFC 8785 JCS bytes of the phase object
  (`agent_action_capsule.canonical.jcs`). They used `json.dumps(sort_keys=True)`,
  which escapes every non-ASCII code point, so a payload with any non-ASCII value
  signed different bytes than another JCS implementation computes. ASCII-only
  payloads are byte-identical under both, so signatures over them still verify;
  a signature over a non-ASCII payload made before this change does not.
- The module no longer says the encoding is "TBD".
- `test-vectors/bilateral-payloads/` pins the bytes, computed by
  agent-action-capsule's Go `canonical.JCS`.

### Added — witness bindings (`cll`, `rekor`, `scrapi`) and a plurality policy

- A witness URL's scheme now names its binding: `https://` is the existing `cll` route,
  `rekor+https://` logs the checkpoint in a Sigstore Rekor instance as a `dsse` entry, and
  `scrapi+https://` registers it with a SCITT SCRAPI service. No new setting:
  `witness_url=` / `CAPSULE_WITNESS_URL` take mixed lists, and the backlog and retry machinery
  keys each binding separately.
- `capsule_emit.witness_bindings.verify_witnesses(..., directory=...)` verifies every receipt
  offline against keys read from the witness directory -- the same way for every row, with no
  built-in key for any service -- and applies a `WitnessPolicy(min_receipts, distinct_operators)`.
  It reports per-receipt verdicts and counts, never "trusted". A Rekor receipt is
  `countersigned-observed`, never `mmr-verified`.
- `witnesses.json` at the repository root is the witness directory (rows: `name`, `endpoint`,
  `key_ids`, `since`, optional `binding` and `public_keys`), alphabetical by name. It lists
  `rekor.sigstore.dev` and `witness.agentactioncapsule.org`. `capsule_emit.witness_directory`
  validates it (also published as `docs/schemas/witnesses.schema.json`), and `CONTRIBUTING.md` plus
  `.github/PULL_REQUEST_TEMPLATE/directory-row.md` describe adding a row.
- Rekor uses `dsse`, not `hashedrekord`, because Rekor verifies an Ed25519 `hashedrekord` as
  Ed25519ph over SHA-512 and a checkpoint key signs plain Ed25519.

### Changed — capsules now stamp spec_version -05 (draft -05 wire)

- `seal()`, `received()`, `log()` and the `holds/` lifecycle capsules stamp
  `spec_version: "draft-mih-scitt-agent-action-capsule-05"` (was -04). capsule-emit
  now passes it to `agent_action_capsule.emit()` explicitly
  (`capsule_emit.SPEC_VERSION`), so what it stamps no longer depends on which
  `agent-action-capsule` release is installed.
- Verification is unchanged in behaviour and now stated: -04 and -05 records both
  verify (`capsule_emit.ACCEPTED_SPEC_VERSIONS`), and an unrecognized
  `spec_version` is informational, never by itself a rejection. `spec_version`
  participates in `capsule_id` but selects no algorithm.
- Released vectors are untouched. `test-vectors/producer-envelope/valid-v05/` and
  `test-vectors/slot-composition/valid-v05/` add -05 twins beside the frozen -04
  cases; `SHA256SUMS` and `vectors.json` gain entries for the new files only.
- CI installs `agent-action-capsule` from source at main 439dc02 (the -05 wire;
  no PyPI release carries it yet). The `pyproject.toml` floor is unchanged.

### Added — `verify_witness_stamp_tristate_keyed`: the witness verdict now says which key it was reached under

- `capsule_emit.witness.verify_witness_stamp_tristate_keyed(checkpoint, witness, *, ts_pubkey_pem=None)`
  returns a frozen `StampVerification(verdict, errors, key_pem)`. `key_pem` is the caller's pin,
  else the built-in `DEFAULT_TS_PUBLIC_KEY_PEM` for a witness at `DEFAULT_TS_URL`, else `None`
  (an unpinned witness anywhere else, which is `UNVERIFIED` at best). The key is chosen once and
  passed to the tristate explicitly, so a `WITNESSED` verdict always means "verified under exactly
  `key_pem`".
- The receipt grade (`CheckpointWitnessState.receipt_grades()`) is read under that returned key.
  It no longer repeats the pin-else-default choice, so a later change to how the key is chosen
  cannot leave the grade read under a different key from the one the stamp was verified under.
  It still reads a grade only when the receipt verifies under that key.
- `verify_witness_stamp_tristate` is unchanged and still returns `(verdict, errors)`; for every
  stamp it gives the same verdict and errors as the keyed function.

### Docs — the witness claims on the adapter pages now match what the witness does

- The 14 adapter pages said the checkpoint stream made a re-seal "detectable — by anyone, the key
  holder included". Nothing performs or documents that detection; what an accepted checkpoint gives
  is an outside reference to check the ledger against, and only as far as the witness is trusted
  to be independent of the key holder. The pages now say that.
- The cadence was stated as "every 100 entries or 900 seconds" from a thread "joined at interpreter
  exit". On 0.8.6 the age leg fires only at the next seal (no background timer), and the exit hook
  only waits for a checkpoint already in flight: a run that seals fewer than 100 records within
  900 seconds exits with no checkpoint at all (3 seals → 0 posts; 99 → 0; the 100th → 1). The pages
  now say so, and name the default witness (`witness.agentactioncapsule.org`) and
  `CAPSULE_WITNESS_URL`.
- Five demos that set `CAPSULE_WITNESS=off` commented `anchor_wait` as blocking for "the real
  (stubbed) confirmation"; the witness kill switch also turns the legacy anchor off, so nothing
  reaches the stub. The comment now says the setting is inert there.
- No code or example behavior changed; every page's code blocks are byte-identical.


### Added — Inspect `.eval` log sealing and the bilateral reconciliation fold

- `capsule_emit.adapters.inspect_ai` (extra `inspect-ai`) seals a finished `inspect_ai` `.eval`
  log: one record per model call and per tool call, digested from the harness's own
  request/response bytes and chained in the harness's event order, plus one per sample result.
  The docs say where the signing key lives so a sandboxed process cannot mint a record under the
  harness's `key_id`. `examples/inspect-sealed-log-demo/` walks through it (#177, #178).
- `capsule_emit.reconciliation` folds a requester half against a counterparty half into
  matched / requester_only / contradicted (never a percentage), with a found/not-found
  completeness sampler (#177).

### Added — per-receipt grades beside the derived client grade

- `CheckpointWitnessState.receipt_grades()` reports each effective witness receipt's own grade,
  kept separate from `grade()`'s derived `WITNESSED` / `SELF_ATTESTED`: witnessed means only that
  a receipt exists, never that consistency was checked (#179).

### Changed — examples, tests, docs and CI

- The verify and witness hostnames are canonical on `agentactioncapsule.org`, with a hostname
  lint in CI (#222, #254).
- `examples/a2a-ap2/boundary-seal`: the negative control is an id that can never be registered
  (not hex), and a check notices when a control changes (#284).
- Neutrality scanner: reads only regular files and does not follow symlinks, redacts terms on
  untrusted runs, scans every tracked file, with pinned actions (#233, #234).
- Tests: `verify_disclosure` trusts no built-in witness key (#272); the Evidence Request -00
  vectors are re-copied from agent-action-capsule `ced858f` (#261).
- Docs name every adapter, command, module family and the Rust crates (#278); value sets and
  rules are described directly, and internal planning labels, task tags and paths are removed
  (#235, #279, #280, #281, #282). `.gitignore` excludes env files (#283).

### Rust crates (versioned and released separately)

- The `rust/` crates (`capsule-emit`, `capsule-emit-evidence-request`) landed on this branch
  (#230 to #273, including settlement records #255 and the crates.io Trusted Publishing workflow
  #241). They ship under their own `crates/<name>-v*` tags and are not part of this Python
  release.

## 0.8.6 — 2026-09-23

### Removed — the `ledger-io` extra, which no consumer could ever install

- `pip install "capsule-emit[ledger-io]"` **failed for every consumer of every published wheel.**
  The extra declared `capsule-ledger>=0.0.1`; that package is not on PyPI and never will be — its
  repository was archived 2026-09-02. A published package cannot point an extra at a git URL, so
  the extra had to be removed rather than repaired.
- **CI never noticed because CI is not a consumer:** the test job installs `capsule-ledger` (and
  `capsule-anchor`) from git before running, so the suite has always been green against an
  environment nobody outside this repo can assemble. That is the same blind spot that let three
  demos ship broken (0.8.5) — one layer further down, in the wheel's own metadata.
- Exactly one function needed it. `ledger_io.local_payload_store()` now raises `ImportError` with
  the from-source install line instead of failing obscurely — previously a caller on a real ledger
  directory got a bare `ImportError` from deep inside, and on anything else a silent `None` that
  surfaced as `TypeError: 'NoneType' object does not support the context manager protocol`. Every
  other function in `capsule_emit.ledger_io` works without it and always did.
- **Guard added so this cannot recur:** `clean-room-install` now resolves **every declared extra
  against PyPI alone**, from the built wheel, with no source installs in the environment. Checked
  by hand first — 17 of 18 extras were fine; `ledger-io` was the only one.

### Fixed — the multi-anchor demo's preflight now covers both dependencies, not one

- #214 added a preflight so a reader missing `capsule-anchor` got the real reason instead of a
  start-up timeout. Testing the shipped 0.8.5 wheel showed it only covered one of the two: the
  demo imports `scitt_cose` at module load, which fires **before** the preflight can speak, so a
  reader missing that one still got a raw `ImportError` traceback. That import is now guarded and
  reported through the same one place, with the same install line. Found by running the demo as a
  consumer would after cutting 0.8.5, not before — the functional fixes shipped, this is the
  message.

## 0.8.5 — 2026-09-23

### Fixed — three shipped demos that could not run for anyone who installed the wheel

Found by box job 57, which ran the whole `examples/` tree against the **released 0.8.4 wheel** from
PyPI rather than a checkout: 24 of 28 example directories passed, and the failures were in demos
nobody had re-run since the code around them moved.

- **`multi-anchor-receipt-demo` could not work for any consumer, for two separate reasons.**
  (1) Its own install line said `pip install capsule-anchor`, and **capsule-anchor is not published
  on PyPI** (404) — so the service never started and the demo reported "one or both anchors did not
  start in time", sending the reader after a network problem they did not have. The demo now checks
  for the import up front and prints the real reason plus a from-source install line; the README
  says the same. (2) Even with it installed the demo still failed: `capsule-anchor` now **requires
  `CAPSULE_ANCHOR_PUBLIC_HOST`** (it becomes the `did:web` identity at `/.well-known/did.json`,
  added with its SSRF hardening) and the demo never set it. It now sets loopback, which is the
  honest value for two throwaway in-memory instances. Verified end to end: both anchors up, receipts
  verified, and the partial-reachability scenario reporting `ABSENT` as designed.
- **`amaury-receipt-pack` crashed with `FloatInDigestError`** — it sealed `47.50` as a raw float into
  a digest-bearing monetary field, the one thing every adapter page tells readers not to do. Now the
  decimal string `"47.50"`. The regenerated ledger verifies `4/4 VALID`.
- **`examples/agno-listener/README.md` was a 0-byte file.** Written, modelled on its siblings, with
  output captured from a real run and the async-hook nuance MCP tool calls need.

Noted, not fixed here: 13 other example directories have no README at all. A missing README does not
break a demo; an empty one reads as a broken artifact, which is why only that one was filled.

## 0.8.4

### Fixed — ADK: the long-running flag no longer outlives the call it flags (desk review of #203)

- `ADKCapsuleEmitter` kept five pieces of per-call state; `_lro_ids`, the set of ids a model-call
  event flagged via `long_running_tool_ids`, was the only one nothing ever removed from. It aged on
  its own FIFO clock, out of step with `_seen` and `_lro_pending`, and two failures followed. **(1)**
  A flagged id that aged out before its own placeholder arrived fell through to the plain seal:
  `verdict="executed"`, no `adk_long_running`/`adk_outcome` markers, and a declared effect riding at
  `status: "confirmed"` — a confirmed world-effect for a dispatch that had not happened — after which
  the real outcome was dropped as a `_seen` duplicate. That is the #199 failure reintroduced by the
  change that fixed it. **(2)** `_seal_pending`'s eviction discarded `_seen` but not `_lro_ids`, so
  under mixed callback+tap wiring (the callback path never writes `_lro_ids`) a late response
  re-entered `_seal_pending` and sealed a *second* `pending` record with no `tool_input` and no
  parent, re-opening a chain whose head was orphaned — the opposite of what the eviction log line,
  the docstring, the page and the changelog all promised.
- Now the flag is discarded the moment its placeholder seals, discarded alongside the dedup entry on
  eviction, and discarded when a chain closes on `final`; it is bounded by `max_pending` (the
  call-to-response window it actually spans) rather than by `max_long_running`. Also fixed in the
  same pass: `_seal_update` now refreshes FIFO recency, so an actively progressing chain no longer
  evicts ahead of an idle newer one; and the echoed-placeholder check accepts both shapes a stub can
  take, since ADK hands the callback a tool's return unchanged but normalizes a non-dict return to
  `{"result": value}` for the event stream (`_normalize_tool_result` vs `_as_callback_result`,
  google-adk 2.9.2) — previously a non-dict placeholder never matched its own echo and sealed a
  spurious extra `update`.
- Five regression tests, each verified to fail against the unfixed adapter. The pre-existing eviction
  test drove only the callback path, the one wiring where failure (2) cannot appear.
- Affects 0.8.3, which shipped the original change.

### Fixed — LiteLLM: the documented trust boundary was backwards (desk review of #202)

- The `_client_disconnected` docstring, `docs/adapters/litellm.md` and the #198 changelog entry all
  said the disconnect stamp is metadata litellm seeds from the request body, so "a caller holding a
  proxy key can set the flag itself". **On the proxy path that is false.** litellm carries
  `client_disconnected` in `_UNTRUSTED_METADATA_CONTROL_FIELDS` and pops every such key from
  caller-supplied `metadata` and `litellm_metadata` in `add_litellm_data_to_request`, before the call
  runs; the only writer is the proxy's own `_apply_client_disconnect_metadata`, gated on a real
  disconnect (verified against installed litellm 1.102.0). The caller-settable caveat is true only on
  the pure-SDK path, where there is no proxy in front to strip anything — which the paragraph never
  scoped itself to.
- Wrong in the safe direction: the shipped posture is stronger than the shipped claim. Still a
  security claim on a partner-facing page, now corrected in all three places. Prose only; no code,
  no test, no digest change. Affects 0.8.3.

### Fixed — Dapr Agents: the approval example seals a literal id, and seals before the resume (desk review of #204)

- `docs/adapters/dapr_agents.md`'s `deliver_decision` example passed `tool_call_id="call_abc123"` as
  a literal while the surrounding function never received one, so copying it seals that string into
  every approval record's digest-committed extension. The example now takes the gate object it
  already had and reads `tool_call_id`, `step_name` and `tool_arguments` off it.
- The same example sealed the record *before* `raise_approval_event`, the call that actually resumes
  the workflow. If that call fails, the sealed record claims a decision was delivered when it was
  not. Order reversed, with a sentence on why that failure direction is the honest one.
- The `dapr_agents` extension reference still showed the pre-#200 field set and said only
  "`approver_id` is also included". It now shows a HITL block carrying `approver_id`,
  `approval_request_id` and `tool_call_id`.
- Docs only. Affects 0.8.3.

### Added — LangGraph coverage, documented and tested

- `LangChainCapsuleListener` already seals every tool call a LangGraph
  `StateGraph`/`ToolNode` makes — `ToolNode` routes through the same
  `tool.invoke(call_args, config)` / `tool.ainvoke(call_args, config)` call
  shape (`langgraph-prebuilt` `tool_node.py:958,1105` at `prebuilt==1.1.0`)
  and the same chained LangChain callback manager as any other runnable, so
  no new hook or adapter code was needed. Tested against the released wheel
  (`capsule-emit==0.8.3`, `langgraph==1.2.12`, `langgraph-prebuilt==1.1.0`,
  `langchain-core==1.6.4`): a basic tool call, two tool calls in one turn
  (parallel `ToolNode`, correctly paired by `run_id`), and a raising tool
  (sealed as `planned → failed`). Documented in a new "LangGraph" section of
  `docs/adapters/langchain.md`, including what this does *not* see —
  `interrupt()` raised inside a tool reads as a tool error in the ledger, and
  resuming a rewound checkpoint re-executes the tool for real and seals a
  second, correctly independent record rather than a duplicate. New runnable
  example: `examples/langchain-listener/langgraph_demo.py`.

- Three regression tests guard the claims the new section makes, skipped where `langgraph` is not
  installed (as in CI): a parallel `ToolNode` turn seals both calls and pairs each to its own
  `planned` record by `run_id`; a raising tool seals `errored`/`failed`, chained; and an
  `interrupt()` inside a tool body seals exactly like a broken tool, with nothing in the record
  marking it as paused — the honesty limit the section states, now pinned by a test rather than by
  prose alone.

### Added — `ConnectorPort`: the adapter contract named explicitly (`capsule_emit.connector`)

- Fifteen framework adapters each classified observation-vs-effect (the
  two-signal rule) and captured events into a capsule, informally, in their
  own way. `capsule_emit.connector.ConnectorPort` is that contract as a
  `typing.Protocol` — `classify(event) -> observation | effect`,
  `capture(event) -> seal() | received()`, a declared `boundary_class`
  (`gateway` / `decorator` / `listener` / `engine`) — checkable with
  `isinstance(adapter, ConnectorPort)` rather than read off each adapter's
  source. `classify_signal_1()` implements Signal 1 mechanically off a new
  `ConnectorEvent`, fail-safe default `EFFECT` when no runtime signal is
  present.
- Two adapters conform today, to prove the contract without assuming it onto
  the other thirteen: `adapters.mcp.MCPCapsuleEmitter` (boundary-capture —
  wraps the call at the actual MCP tool boundary) and
  `adapters.langchain_listener.LangChainListenerCore` /
  `LangChainCapsuleListener` (listener — taps LangChain's own callback
  stream). Every other adapter's existing surface is unchanged.
- `docs/whats-consequential.md` extends the two-signal rule with an
  OpenTelemetry-span-derived reading of Signal 1, a formal definition of
  "effect" ("crosses a system boundary carrying a write"), and five worked
  examples.
- `ConnectorPort`, `ConnectorEvent`, `Classification`, `BoundaryClass`, and
  `classify_signal_1` are now exported at package top level
  (`from capsule_emit import ConnectorPort`), and the README adapter table
  notes which adapters conform today.

### Added — Dapr Agents: `record_approval_response`, the HITL record on the native approval flow (#200)

- `DaprAgentsCapsuleEmitter.record_hitl` was documented against a hand-rolled
  `ctx.wait_for_external_event()` gate and was not wired to Dapr Agents' idiomatic path —
  `Hooks(before_tool_call=...)` returning `RequireApproval`, an `ApprovalRequiredEvent`, and the
  human's answer delivered by `DurableAgent.raise_approval_event(instance_id,
  approval_request_id, approved, reason, approver_token)`. `record_approval_response` takes that
  call's own arguments (plus a caller-verified `approver_id` and optional `tool_call_id` /
  `tool_request`), seals the `decide` record (`executed` / `blocked`), and stamps
  `workflow_instance_id`, `approval_request_id`, `tool_call_id`, `approver_id` into the
  `dapr_agents` extension; `record_hitl` and `_dapr_ext` accept the two new correlation ids. The
  module's limitations (L1/L3) now state what the hook context and `ApprovalResponseEvent`
  actually carry (no workflow id, no verified approver; `approver_subject` is plugin-populated
  and `None` as built) and where the record therefore goes: next to `raise_approval_event`,
  never inside the hook. Found by the adapter-coverage recon on dapr-agents 1.0.6.

### Fixed — ADK: a `LongRunningFunctionTool`'s pending placeholder no longer seals as a completed call (#199)

- ADK fires `after_tool_callback` (and emits a function-response event) on whatever a tool returns
  first; for a `LongRunningFunctionTool` that is a pending stub, and progress updates plus the
  real result are injected later under the same `function_call_id`. The framework's
  `is_long_running` check runs *after* the callbacks (it skips the event build, not the callback)
  and the callback signature carries no pending flag — so `ADKCapsuleEmitter.after_tool_callback`
  sealed the stub with the default `verdict="executed"`, indistinguishable from a finished call,
  and the dedup set then dropped every later response as a duplicate id. Now: the placeholder
  seals as a dispatch (`adk_long_running: "true"`, `adk_outcome: "pending"`, digest-committed; a
  declared effect keeps its type with status forced to `dispatched`; an undeclared tool gets no
  effect block, as on the plain path), keyed on `tool.is_long_running` from the callback or the
  model-call event's `long_running_tool_ids` from the tap. Each later response on the event
  stream seals a further record chained to the previous one as `adk_outcome: "update"`; the new
  `long_running_final=` predicate names the terminal one (`adk_outcome: "final"`, chain closed) —
  the adapter never promotes a response to final or to a `confirmed` effect on its own. The
  placeholder echoed on the stream is recognised by canonical form and not sealed twice. Open
  long-running calls are bounded by the new `max_long_running` (default 1024, separate from
  `max_pending`); eviction drops the dedup entry too, so a late response seals as a plain
  unchained call rather than vanishing. Plain tools are unchanged. Found by the adapter-coverage
  recon on google-adk 2.9.1; the update/final split and the effect asymmetry were caught by the
  seance before merge.

### Fixed — LiteLLM: a stream the client abandoned no longer seals as a confirmed completion (#198)

- litellm bills a mid-stream client disconnect as a *success* event over a partial response
  (`metadata.client_disconnected = True`, error code 499; neither hook fires by name — the
  proxy's `_bill_partial_streamed_spend_on_disconnect` assembles the chunks that went out and
  dispatches success logging). `LiteLLMListenerCore.on_success_core` sealed that event exactly
  like a natural end-of-stream: effect `confirmed`, indistinguishable from a full completion.
  It now reads the stamp (on `model_call_details.metadata` or `litellm_params.metadata`) and
  seals the outcome with effect status `dispatched`, stamping `client_disconnected: true` and
  `response_completeness: partial` into `compute_attestation` (digest-committed). Completed
  streams are unchanged. Behind the proxy the stamp is server-set only, and on the pure-SDK path a
  caller can understate its own call as partial but never overstate one — stated on the page. Found
  by the adapter-coverage recon on litellm 1.101.0.

### Fixed — vintage structural-rejection test tracks upstream's format-4-only verifier

- `tests/test_canonicalization_id_emitter.py::TestVintageRule::test_explicit_null_is_the_signed_vintage_shape`
  asserted `verify_store_signed` rejects an explicit-null vintage (`format_version "2"`) record with
  `canonicalization_profile_mismatch` — the code upstream `agent_action_capsule` used to raise when a
  format-2 record declared `canonicalization_id` at all. Upstream's reference verifier is now
  format-4-only (`Capsule.__post_init__`/`compute_capsule_id` reject any `format_version` other than
  `"4"` outright, before the canonicalization-profile check is ever reached; format-2 verification
  moved to the frozen `legacy-verify/v0.1.0` release). The test now asserts `unsupported_format_version`
  and adds a companion assertion that an absent-field vintage record (no `canonicalization_id` key at
  all, not just an explicit null) is rejected identically — this check is format-version-driven, not
  value-driven. No production code changed; `capsule-emit`'s own producers already build only
  `format_version "4"` (confirmed: the one non-`emit()` producer path,
  `capsule_emit/holds/capsules.py`, is migrated separately).
### Fixed — hold-lifecycle capsules now build at `format_version` `"4"`

- `capsule_emit/holds/capsules.py` hardcoded `format_version="2"` and never declared
  `canonicalization_id`, following the pre-reversal vintage profile. `agent_action_capsule`'s
  strict producer path (`Capsule.__post_init__`, `compute_capsule_id`) has since made format-2
  verify-only — it now unconditionally rejects producing anything but `format_version="4"` +
  `canonicalization_id="jcs"` — so every `HoldEngine.evaluate_and_reserve()`/release/expire/
  reconcile call raised `InvariantError: unsupported format_version '2'; expected '4' (§5.1)`.
  `hold.reserve`/`hold.release`/`hold.expire`/`hold.reconcile`/refusal capsules now build via
  `agent_action_capsule.Capsule` with `format_version="4"`, `spec_version=
  "draft-mih-scitt-agent-action-capsule-04"`, and `canonicalization_id="jcs"` (reusing
  `capsule_emit.numbers.CANONICALIZATION_ID`, the same constant the core `emit()` path pins to),
  matching every other capsule this library produces. `capsule_id` for hold capsules changes as
  a result; this is a wire-format fix, not a new digest scheme — old format-2 ledger records
  remain verify-only and unaffected. No test fixtures existed on disk for this path; the builder
  itself was the "fixture."

### Added — `capsule-emit verify --require-signature` (#185)

- `verify_store_signed(records, *, require_signature=False)` gains the keyword: when true, a
  record that carries no producer envelope (`producer_signature_unclaimed`) is a failing
  finding — INVALID, exit 1 — for ledgers whose producer always signs. Default unchanged.

### Changed — `verify` names unsigned records (#185)

- After the `N/M VALID` tally, `capsule-emit verify` prints one line when any record carries
  no producer signature: `N record(s) carry no producer signature (producer_signature_unclaimed)`.
  Fully signed ledgers print exactly what they did before.

### Fixed — companion MCP server on mcp 2.x (#184)

- `capsule_emit/server.py` imports `MCPServer` on mcp >= 2 (renamed from `FastMCP`) and
  `FastMCP` below; the constructor call already passed `instructions` by keyword, so nothing
  else changes. A stdio smoke test drives `python -m capsule_emit.server` with the SDK's own
  client under whichever mcp major is installed.

### Changed — example demos verify with the composed check (#185 follow-up)

- Every `examples/*/demo.py` now verifies through `capsule_emit.signing.verify_store_signed`
  and prints a tristate per record — `VALID` / `INVALID` / `UNSIGNED(warning)` — instead of the
  payload verifier's boolean. Records built with `agent_action_capsule.emit()` directly (two
  interop demos) now show `UNSIGNED` instead of an indistinguishable `PASS`. Chained capsules are
  verified against the full ledger, never a one-element list (a singleton store produced a false
  `chain_parent_missing` on three demos during the change).

## 0.8.2

### Fixed — agentgateway adapter: a refused `tools/call` left no record and shifted every later pairing by one

**What changed.** The `ExtMcp` servicer sealed one capsule per `tools/call`, at
`CheckResponse`, by popping a FIFO of `CheckRequest` params. agentgateway runs guardrail
processors in order and the first `Reject` short-circuits the request phase — the response
phase never runs for that call — so a call refused by a processor listed *after*
capsule-emit produced no capsule, its FIFO entry went stale, and the next response was
sealed under the refused call's arguments: a verifying, false record, and every later
record in the session off by one. Reproduced against agentgateway v1.5.0.

The adapter now seals a **planned** capsule at `CheckRequest` and an **outcome** capsule
at `CheckResponse` chained to it (`effect.status="confirmed"`, or `verdict="errored"` /
`effect.status="failed"` for a JSON-RPC error or `isError: true` result — previously every
result sealed as `executed`). A call with no response leaves its planned capsule as the
record. Pairing is asserted only when unambiguous: stale plans expire after
`CAPSULE_AG_PENDING_TTL` seconds (default 120); with more than one plan pending the outcome
is sealed unchained with `compute_attestation["ext.agentgateway.pairing"]` naming the
candidate planned ids, never a guess. `McpRequest.service_names` is sealed as
`ext.agentgateway.backends` so records join the gateway's access log. `serve()` /
`CapsuleEmitServicer` gain `pending_ttl=`.

**Migration.** Consumers counting one record per call now see two (`effect.status`
`planned` then `confirmed`/`failed`); the outcome record carries both digests and the
authority block from both hooks, the planned record the request-phase block only.

See `tests/test_agentgateway.py`, `docs/adapters/agentgateway.md` (pairing design note +
the executed refused-call run).

### Deprecated — `EmitResult.anchored` / `.anchor_status`

**What changed.** `EmitResult.anchored` / `.anchor_status` report only the legacy,
non-default anchor channel and are kept for backward compatibility — new code should use
`witness_outcome`, the channel actually on by default since 0.5.0. Both fields are now
explicitly marked deprecated in the class docstring. `repr(EmitResult(...))` no longer
shows `anchored=`/`anchor_status=` on the default (non-legacy) path, where
`anchor_status` is always `"skipped"` and the fields were vestigial — it renders the
frozen `EmitResult(capsule_id=...) #logged @ leaf N` shape (item 9, PR #87) with nothing
stale beside it. When the legacy channel is actually engaged (`anchor_status !=
"skipped"`), the repr still surfaces both fields, since they're meaningful there. The
fields themselves are unchanged and still populated on every `EmitResult`.

See `tests/test_logged_leaf_repr.py`.

### Changed — dependencies

- `[llamaindex]` extra pins `llama-index-workflows>=2.14,<2.24`. 2.24.0 (2026-09-16)
  makes `FunctionAgent.run()` raise `TypeError: unhashable type: 'FunctionAgent'` before
  any tool runs, with or without the listener installed; 2.23.x is clean. #182 tracks
  lifting the pin.

### Changed — docs

- `docs/adapters/{agno,adk,strands,llamaindex}.md` now open with what the record is for
  (log vs. record, three claims, a 10-minute proof, network behavior, what it does not do)
  and carry the previous material under Reference; each proof re-run on the released 0.8.1
  wheel. New hermetic `examples/adk-capsule/demo.py`.
- `docs/adapters/{openai-agents,msft-agent-framework,litellm,mcp,goose,hermes,dapr_agents}.md`
  converted the same way; hermes and dapr_agents carry inline proofs the docs gate executes.
- All thirteen adapter pages state what `capsule-emit verify` establishes, verified on the
  released wheel: the payload verifier plus every producer signature present
  (`verify_store_signed`, since 0.6.0); a record with no envelope prints VALID (#185); the
  checkpoint comparison against the transparency service is the one check outside it. The
  signature and key id sit outside the digest, so the signature proves the key named in the
  record signed that id and nothing more until the key is pinned out of band; the default
  witness cadence and the unwitnessed tail are stated.
- `docs/adapters/hermes.md`: the Notes said `after_tool` seals no effect block by default; it
  seals `dispatched`. Corrected.
- `docs/adapters/goose.md` and `examples/goose-capsule/server.py` use mcp 2.x `MCPServer`
  (FastMCP on mcp < 2); the companion server needs `mcp<2` until #184 ports it.
- `examples/{litellm-listener,mcp-capsule,goose-capsule}/demo.py` set `CAPSULE_WITNESS=off`
  themselves, as the agno/strands demos do.

## 0.8.1

### Added — `seal(..., references=...)`: draft-04 §5.5.5 cross-record citations (#166)

`seal()` now accepts `references=` (a tuple of `agent-action-capsule` `ReferenceEntry`
citations) and threads them to AAC **before** `capsule_id` calculation, signing, and
persistence — so references are committed to the content address, not bolted on after.
Slot composition rules: `seal(payload, references=...)` cites on the single payload capsule;
`seal(who(...), did(...), references=...)` cites on the **composition capsule only** (member
capsules never receive `references[]`). A `"references"` key *inside* the payload dict stays
inside the payload digest and is never promoted to a top-level Capsule `references[]` — only an
explicit `references=` kwarg does (guarded by tests). The AAC dependency floor is raised to
`>=0.3.0` (the version that carries `references[]`).

### Added — `ledger_io.py`: capsule-ledger's read/verify seam homed here (#160)

The read/verify seam previously living in capsule-ledger now has its home in capsule-emit, so a
consumer reads and verifies a ledger through one library.

### Added — `examples/a2a-task-evidence` + adapter docs

A running a2a-task-evidence reference example, plus Strands and LlamaIndex adapter doc pages.

### Fixed — `status` renders witness identity neutrally

`status` now renders a witness by its host and self-declared operator, never by our brand — the
neutral-surface discipline (a witness is one row in an alphabetical directory).

## 0.8.0

### Added — `strict-tier KAT class`: dup keys, -0, leading zero (#157)

The strict verification tier previously only caught float tokens (a post-parse float-value
scan), missing duplicate object keys and the negative-zero integer token — `json.loads`
silently collapses both before the verifier ever sees them. Rewritten to inspect raw JSON
tokens directly via `json.loads`'s `parse_int`/`parse_float`/`object_pairs_hook`, closing the
gap so the tier implements the full four-item KAT class: float token form, duplicate keys,
negative zero, and leading-zero integers.

### Added — `ledger.py` learns the `cll.ledger.store.LedgerStore` layout

`read_ledger`/`read_ledger_entries` (and therefore `view`/`view_chains`/
`show`, and every internal caller — `evidence_request.answer`,
`signing.resolve_signer`) now accept a directory holding a
`cll.ledger.store.LedgerStore` (`manifest.json` present — see the new
`is_ledger_store()`) in addition to this repo's own flat JSONL file. A
consumer that has adopted `cll.ledger.store.LedgerStore` as its own capsule
backend (capsule-emit-mesh is the first)
can now point `ledger show`/the library functions straight at its ledger
directory, without capsule-emit needing any consumer-specific wiring.

Reads a store segment-by-segment via `cll.ledger.store`/`cll.ledger.
segments` directly (never `LedgerStore.scan()`, which raises
`SegmentUnmounted` for the whole call the instant any segment anywhere in
the log is archived) — an unmounted segment is reported as one synthesized
`kind="archived_segment"` entry (`ARCHIVED_SEGMENT_KIND`, carrying
`segment`/`first_seq`/`last_seq`/`record_count`/`checkpoint_root`/
`mmr_size`/`note="archived -- mount to view"`) in `read_ledger_entries`'s
raw stream, filtered out of `read_ledger`'s capsule-only view the same way
the other bookkeeping kinds already are — never a crash, never silently
dropped. `show()` reports a labeled "archived -- mount to view" hint
instead of a flat "not found" when the missing capsule might be behind an
unmounted segment.

Floor bumped to `checkpointed-local-log>=0.2.0` (segment rotation/archival
— `LedgerStore.rotate_at_checkpoint`, `list_segments`/`mount_segment`/
`unmount_segment`, `SegmentManifest` — shipped there). Purely additive: a
flat-file ledger (this repo's own default `seal()`/`push()` convention) is
completely unaffected.

### Added — `correlation` evidence-request subject (#155)

`subject: {kind: "correlation", by: "nonce" | "exchange_id" | "counterparty", value}` on the
evidence-request door: resolves to every capsule in this ledger carrying `value` under `by`'s
correlator field. Answer is range-shaped (capped/paged like `range`); a value matching nothing
is a signed `no_such_record` refusal, never an empty artifact.

### Fixed — three-state entry-authorship; `log()`, the unsigned append verb

`verify_bundle`/`verify_store_signed` collapsed "no producer signature" and "producer
signature fails" into the same INVALID verdict, so an honestly-unsigned entry read as forged.
`capsule_emit.signing.AuthorshipVerdict` (AUTHORED/UNCLAIMED/INVALID) is now the one shared
path both verifiers route through; UNCLAIMED is a non-fatal notice, INVALID still gates
fatal. `capsule_emit.surface.log()` is a new, honestly-named unsigned append verb (opaque
digest, full MMR/checkpoint/witness participation, never a signature/key_id) — there is no
`sign=` kwarg anywhere, so `seal(sign=False)` can never become reachable.

### Fixed — evidence-request `range` cap/paging; pull-only checkpoint writes

A `range` subject had no cap or paging, so a large ledger's selector was a one-request
memory/CPU amplifier. `answer()` now returns at most `MAX_PAGE_SIZE` bundles per `range`
request, carrying `next_page_token` when more remains. Also: a `min_freshness` request with a
deadline could force a node to write a checkpoint just because the requester asked;
`allow_forced_checkpoint` (default `False`) now gates that on the node's own opt-in as well.

### Added — fail-closed `require_witness` profile + anti-equivocation docs

`require_witness=True` on `_emit_capsule()` (and therefore `seal()`/`received()`) forces a
synchronous checkpoint and raises `capsule_emit.witness.WitnessRequiredError` unless a
configured witness actually confirms it — never a silent local-only capsule for a profile
that demanded one. Default behavior (`require_witness=False`) is unchanged.
`EmitResult.witness_outcome` reports which of four states applied. `docs/checkpoint.md` gains
a "Fail-closed" section and an anti-equivocation section on verifying with `bundle()`, not
`verify_input_digest()`.

### Added — `chain_segment` evidence-request subject, the cheap form of history

A third evidence-request subject kind, `{kind: "chain_segment", from_size, to_size}` (or `{last: N}`): the
checkpoint CHAIN itself — each signed checkpoint, its witness receipts, and one consistency
proof per link — plus per-checkpoint leaf counts by kind, and for adjudication leaves a
verdict/role split. No records, no inclusion proofs; O(checkpoints), not O(records), so a
stranger's history ask no longer costs one full bundle per record. `capsule_emit.chain_segment`
ships only the vocabulary this repo already owns (`stamp`, `adjudication`); a caller with its
own record taxonomy supplies its own `classify` callback. `verify_chain_segment()` is the
paired offline verifier — walks every link from the artifact alone, stops at the first broken
link.

## 0.7.0

### Changed — emit now depends on `cll` (checkpointed-local-log) (#139)

**Minor, not patch:** this release adds a new runtime dependency
(`checkpointed-local-log`), which changes downstream install graphs —
that is a MINOR bump by semver, not a patch. 0.6.x remains the pre-`cll`
line (patches only); 0.7.0 is the "emit now stands on `cll`" release.

**What changed.** `capsule_emit.checkpoint` (the MMR/COSE core) graduates
out of this repo into the `checkpointed-local-log` repo's `cll` package,
per the W3 one-neutral-library-per-spec decision — the log layer is
deliberately not capsule-specific, so it no longer lives under a
`capsule-*`-branded name. `capsule_emit/checkpoint/{core,cose_wire,emit,
index,store}.py` become true module aliases over `cll.checkpoint.*` (not
name-copying re-exports — several call sites and tests rely on real
identity, e.g. monkeypatching `DEFAULT_TS_URL`). `capsule_emit.bundle`
becomes a thin wrapper over `cll.checkpoint.bundle`'s genericized
record/range-level disclosure-bundle primitive, supplying this repo's own
JSONL-ledger reading and capsule-specific receipt-authenticity check.
`checkpointed-local-log>=0.1.0` (which pulls in `scitt-cose`/`cbor2`/
`agent-action-capsule` transitively) moves to `[project.dependencies]` — a
CORE dependency, not the old `checkpoint` extra (removed): the checkpoint
submodules import `cll.checkpoint.*` unconditionally at module scope, and
witnessing reaches that import from a plain `pip install capsule-emit`
since it's on by default, so every install needs `cll` present.

**Compatibility.** Every existing `capsule_emit.checkpoint.*` /
`capsule_emit.bundle.*` import path keeps working unchanged — this is a
dependency-graph and internal-layering change, not an API break. Full
test suite green against `cll`-as-dependency (1313 passed, 0 failed).

**Alias removal horizon: 0.8.** The `capsule_emit.checkpoint.{core,cose_wire,
emit,index,store}` compat aliases (the `sys.modules` true-alias shims over
`cll.checkpoint.*`) are slated for removal in capsule-emit 0.8 — each now
emits a `DeprecationWarning` on import pointing callers at the equivalent
`cll.checkpoint.*` import path directly. `capsule_emit.bundle` is unaffected
(it carries real capsule-specific logic, not a pure alias, and stays).

**Sequencing.** Held until `checkpointed-local-log` flips public (spec-only,
Sept 9 I-D critical path) and `cll` publishes to PyPI — see that repo's
held branch, same name (`w3-1-cll-extraction`).

## 0.6.1

### Fixed — float tool-arg canonicalization broke the capsule chain (capsule-emit#128, #135)

A tool argument typed `float` made the LangChain listener drop the planned capsule at the
digest layer (raw-float rejection), while the tool still ran — leaving a confirmed record
with `chain: null` and no ledger trace of why. `AgnoCapsuleListener` reproduced the same
failure on both its sync and async hooks.

- `capsule_emit.numbers.canonicalize_for_digest` walks a payload and renders every binary64
  float as its RFC 8785 §3.2.2.3 decimal string before digesting, reusing the existing
  `float_to_str` — one rule, one place.
- `adapters/_base.py`'s `emit_capsule()` applies it to `tool_input`/`tool_output`, covering
  LangChain, Agno, CrewAI, MCP, ADK, Hermes, Goose, and dapr at once. `seal()`/`received()`
  stay strict — a direct caller still owns its own data.
- No digest shift for float-free payloads — they pass through byte-identical, guarded by
  frozen vectors on pristine main (`test_adapter_digest_stability.py`). `1` and `1.0` still
  digest differently and deterministically; `1.0` and `"1"` digest identically.
- NaN/±Infinity still cannot be sealed; listeners warn-and-skip rather than raise, and the
  outcome record now carries `unchained_reason` so an orphaned tool call is legible from the
  ledger alone.

## 0.5.1

Launch-blocker fixes for fresh installs (capsule-emit#123 + a producer/verifier interop mismatch):

- **Pin `agent-action-capsule>=0.2.0`.** 0.5.0 allowed aac 0.1.0, which lacks `agent_action_capsule.media_types` — a fresh `pip install capsule-emit==0.5.0` crashed on the first `seal()` with `ModuleNotFoundError`. Source/editable installs masked it.
- **capsule_id interop.** With aac 0.2.0, capsules now `verify --store` cleanly. aac 0.2.0 fixes a `capsule_id` recompute that omitted the `signature`/`key_id` local-only envelope exclusion (Python + Go), which had made every capsule-emit 0.5.x capsule fail verification.
- **CI: clean-room install guard.** A new `clean-room-install` job builds the wheel and, in a fresh PyPI-only venv, runs `seal()` **and** `verify --store` end-to-end — the from-nothing path that was never actually tested. The main test matrix now installs aac from PyPI (via the pin), not from git source.

## 0.6.0

### Added — neutral fold/account core (`capsule_emit.account`) (#132)

**What changed.** A new public subpackage, `capsule_emit.account`, is the single neutral
implementation of the fold/account contract — definition-as-DATA plus its `definition_digest`,
the account object, and replay/verify. It exists so downstream consumers (a ledger's folds
layer, a mesh account capsule) re-import THIS module through the public interface instead of
re-forking the definition/digest/replay contracts; there must be no second `definition_digest`
implementation anywhere in the neutral stack.

- **Definition-as-data.** `AccountDefinition` / `parse_definition` model a fold definition as
  plain data with a stable `definition_digest`, plus a `Predicate` over a bounded op set
  (`BOUNDED_PREDICATE_OPS`) — no free-form code path.
- **Both derivation classes.** `DERIVATION_DETERMINISTIC` (replay recomputes the asserted result
  and byte-matches it) and `DERIVATION_MODEL_ASSISTED` (replay verifies the carried provenance
  rather than recomputing). `DERIVATION_CLASSES` is the closed set; `verify_account` /
  `VerificationResult` are idempotent on replay.
- **Account object.** `build_account` mints an `Account` of
  `{selection(kind, coverage), derivation(definition_digest | registry_token, class),
  asserted_result, provenance}`.
- **Fail-closed on unknown, at BOTH boundaries.** An unrecognized `selection_kind` or
  `derivation_class` is rejected at construction (`AccountConstructionError`) **and** again at
  verify (`AccountVerificationError` via `verify_account`) — never guessed, never defaulted.
  `AccountDefinitionError` covers a malformed definition.
- **Meter-not-price.** An account counts and asserts a result over a selected range or set; it
  carries no currency, rate, or price.

### Added — `chain_segment` selection kind (#133)

`SELECTION_CHAIN_SEGMENT` joins `SELECTION_RANGE` and `SELECTION_EXPLICIT_SET` in the closed
`SELECTION_KINDS` set — an additive third way to name the covered leaves of a fold (a contiguous
segment of a chain). Unknown selection kinds remain fail-closed at construction and verify.

### Added / Changed — slot-form composition; `compose()`/`carry()` removed

**What changed.** The v4 developer surface
ships complete: `who()`/`can()`/`did()`/`audit()` slot wrappers, passed into `seal()`, replace the
v3 `compose([...])` flat-bind verb; `push()` forces an immediate, synchronous checkpoint instead of
waiting on cadence.

- **Slot wrappers.** `seal(who(a), can(b), did(c), audit(d))` mints (or references) each member and
  produces ONE composition capsule citing them by CPB typed digest ref, annotated with a `slot` key
  — composition semantics, not a new protected claim; `#107`'s `capsule_id` construction is
  untouched. Single-payload `seal(payload)` is byte-for-byte unchanged. A slot wrapper's value is
  either a payload (minted fresh, under the slot name as its action) or an already-produced
  `Capsule` (referenced as-is — `can(received(...))` is byte-identical to calling `received(...)`
  standalone, the slot-composition acceptance case). Bare foreign bytes nested in a slot wrapper are refused,
  same as `seal()`'s own dispatch rule — never guessed.
- **`push()`.** New public verb: forces a checkpoint now, synchronously, sharing the per-ledger
  dispatch lock the cadence-triggered async path uses so the two never race. A no-op when
  witnessing is off or there is nothing new to checkpoint.
- **Clean break, no deprecation:** `compose()` and `carry()` are removed from `__all__` and the
  module namespace (there were no users yet). `compose()`'s flat-bind body survives as the private
  `_compose()` helper the slot-form calls; `carry()`'s body was already `received()`'s. Fixed the
  one adapter calling the public `seal()` verb in the old flat-kwargs shape
  (`adapters/agentgateway.py`) to call the internal primitive directly, like every other adapter.
- **Docs:** AGENTS.md/README.md/ADOPT.md canonical snippets now teach `seal()`, not the
  already-removed `emit()`; `AGENTS.md` shows the slot-form composition once. The OpenClaw skill's
  `seal_server.py` no longer re-enables the legacy per-record anchor channel by default
  (`anchor=(not _ANCHOR_OFF)` was a regression against the off-by-default anchor).

### Fixed — the verify surface authenticates cryptography, not just structure

**What changed.** An adversarial run against `origin/main`
found the offline read/verify surface authenticated almost nothing: the self-attested Ed25519
signature (`#80`) was minted on every capsule but never checked by a shipped verify path, `verify_bundle`
never content-authenticated the receipt it hands a stranger, and the `witnessed` grade was
presence-only (`len(witnesses) > 0`), so a hand-fabricated stamp laundered a self-attested checkpoint
to `witnessed` on every offline read path. Three fixes, landed together (they share one root — the
read path trusted structure over cryptography):

- **BLOCKER-1** — `capsule_emit.signing.verify_store_signed` composes `agent_action_capsule.verify_store`
  with `verify_capsule_signature`, so a key-less forgery (attacker-authored content, invented
  signature/key_id, `capsule_id` recomputed to match) reports INVALID naming the record. Wired into
  CLI `capsule-emit verify`, `ledger view`'s inline verify column, and `permalink`/`evidence`'s
  `check_capsules`.
- **HIGH-2** — `verify_bundle` now recomputes the receipt's own `capsule_id` from its content and
  checks its self-attested signature before reporting VALID — a bundle whose receipt body was
  tampered but `capsule_id` left alone is now caught.
- **HIGH-3** — `capsule_emit.checkpoint.verify_witness_stamp_offline` is a new primitive: a witness
  stamp must be bound to its checkpoint (`entry_hash` recomputed, not trusted) and decode as a
  structurally valid COSE Receipt before it counts. `CheckpointRecord.grade()` and `verify_bundle`
  both use it now — presence in `witnesses` alone no longer grades `witnessed`. Pass a pinned
  `ts_pubkey_pem` for the full identity-bound signature check on top of the structural one.

The three original attack scripts (`/tmp/atk/attack_forge_sig.py`, `attack6b.py`, `attack45.py`) are
reconstructed as permanent regression tests in `tests/test_verify_authenticates_nothing_regressions.py`.

### Fixed — fast-follow hardening on the verify surface

**What changed.** Manager review of the above batch found a residual gap and an honesty gap; both
close here, on the same `verify_bundle`/`grade()` surface:

- **Consistency-proof label (Decision 2).** `verify_bundle` already verified the MMR consistency
  proof bridging `prior_checkpoint` to the covering checkpoint; it now labels a pass for exactly what
  it proves — a notice reading `"history intact between checkpoints N and M"` (anti-**rewrite**) that
  never says or implies `"no fork"` / `"not equivocated"`. Anti-equivocation is the witness's and
  multi-witness config's job, never this offline check's. The first-checkpoint edge
  (`prev_size == 0`, no prior to check continuity against) gets its own honest notice too.
- **Sophisticated-forger closure.** `verify_witness_stamp_offline`'s default (no `ts_pubkey_pem`) tier
  graded `WITNESSED` on receipt *shape* alone — a forger with the public `scitt_cose.build_receipt`
  could mint a well-formed, checkpoint-bound receipt signed with a key of their own choosing and
  launder self-attested to witnessed, one sophistication level up from a garbage-bytes forgery. Fixed
  by pinning the known default witness's (`witness.agentactioncapsule.org`) Ed25519 public key
  (`DEFAULT_TS_PUBLIC_KEY_PEM`) in the default read path: a stamp whose `ts_url` matches the pinned
  default is now signature-verified for the full `WITNESSED` guarantee automatically; a stamp from any
  other TS, with no caller-supplied key, reports `"witness shape valid; TS identity unverified"` and
  grades `SELF_ATTESTED` rather than `WITNESSED`.
- **Doc note.** `CheckpointRecord.grade()`'s two rungs (self-attested/witnessed) are correct as
  shipped — `countersigned`, the ladder's third rung, is a receipt-level property from a
  counterparty/operator's countersign path, not a checkpoint-level fact, so it has no representation
  in `grade()`.

`disclose.verify_disclosure` was adjusted to only fold a bundle's fatal errors (not its non-fatal
notices) into its own result, so the new consistency/first-checkpoint notices don't flip an otherwise
valid disclosure to invalid.

### Added — stub witness + `CAPSULE_ENV=production` refusal

**What changed.** `CAPSULE_WITNESS=stub` previously had no dedicated behavior at all —
only `{"off","0","false","no"}` were recognized as off-values, so a stray `stub` would
have been treated as "on" and attempted a real network call. It is now a distinct
third mode (`capsule_emit.witness.witness_mode()`): the real checkpoint mechanics run —
MMR sync, checkpoint build, signature, stamp persistence — against a new in-process
stub (`capsule_emit.checkpoint.register_checkpoint_stub`), zero network, and the grade
never leaves `Grade.SELF_ATTESTED` no matter how many stub stamps accumulate
(`WitnessRecord.is_stub`, excluded from `CheckpointRecord.grade()`'s witnessed any-of).
`CAPSULE_ENV=production` together with a stub-armed witness now refuses to run —
`capsule_emit.witness.StubWitnessInProductionError`, raised synchronously at the top of
`seal()`/`carry()`/`compose()`, before the capsule is ever written. The scream
surfaces at the first stub-armed `seal()` (a distinct
first-use notice, never conflated with the real witnessing notice) and in `status`
(`"stub_witness": true`, a loud `⚠ STUB WITNESS` line, `witnessing_mode_now`).

**Marker alignment (2026-08-24).** The CLL I-D's "Stub Countersignatures" section
(draft-mih-scitt-checkpointed-local-log-00) now fixes the normative stub marker: a
stub countersignature's COSE protected header MUST carry `cll-stub` (label TBD1,
pending IANA assignment) with value `true`, listed in `crit`. `STUB_MARKER` is now
`"cll-stub"`, and `register_checkpoint_stub`'s placeholder JSON receipt uses that same
name/value plus a `crit`-shaped list naming it — forward-compatible with the real COSE
protected-header encoding once separate COSE-wire work lands the wire format itself
(capsule-emit's stub receipts are still JSON, not COSE_Sign1, today).

See `tests/test_stub_witness.py`, `tests/checkpoint/test_checkpoint_emit.py`, and
`docs/checkpoint.md`'s "Test & dev — the stub witness" section.

### Added — durable witness-outage retry, per-witness cursors, honest status lag

**What changed.** Witnessing is default-on, so outage handling is launch behavior:
a checkpoint that failed to register with a witness was already persisted
(self-attested — no drop), but nothing ever retried it, and `status` had no way
to know a later retry succeeded. New `capsule_emit.witness.retry_pending_witness_stamps`
drains each configured witness's backlog independently (a per-witness cursor,
oldest-pending-first, stopping at that witness's own first failure per call) —
the backlog itself is derived fresh from the ledger on every call
(`checkpoint_witness_backlog`/`checkpoint_witness_states`), not a separate
in-memory or side-file queue, so it survives a process restart intact and never
grows the process's own memory footprint. A late-arriving stamp can't rewrite an
already-persisted checkpoint entry, so it lands as its own small
`checkpoint_witness_backfill` ledger entry (new `ledger.WITNESS_BACKFILL_KIND`)
citing the original checkpoint's `entry_digest`. `_build_and_register` drains the
backlog automatically before handling each cycle's newly-due checkpoint, so
recovery happens on the next real `emit()`/`seal()` after a witness returns, with
no new background timer.

`status`'s `checkpoints_awaiting_stamp` now reads each checkpoint's EFFECTIVE
witness set (original registration + any backfill), not just its own
never-updated `witnesses` list — previously a checkpoint that got backfilled
after an outage would show "awaiting stamp" forever. New `witness_backlog` field
(and `capsule-emit status --witness-url URL`, repeatable) reports, per
currently-configured witness, how many checkpoints it specifically has not yet
confirmed — so a multi-witness deployment can see that one witness being down
never hid the others having already advanced.

See `tests/test_witness_outage_queue.py` and `docs/checkpoint.md`'s new "Witness
outage" section.

### Added — `received()`, standalone + nested-in-`seal()` carry dispatch

**What changed.** There was no `received()` verb — `git grep` for `received` across
the tree returned zero verb-usage hits, and `seal()` performed zero type-checking on
its payload, so raw/undeclared foreign bytes were silently digested with no refusal
and no error naming a fix. New `received(artifact_bytes, *, type, ...)`: the
standalone carry form (`effect = received(bytes, type="machine-mandate")` — same
mechanism as `carry()`, but the foreign artifact is recorded under its own declared
registered type instead of `carry()`'s generic `"foreign-artifact"` marker) and the
nested-in-`seal()` form (`seal(received(bytes, type=...))`, which `seal()` recognizes
by the resulting capsule's `carried_artifact` field and returns unchanged rather than
re-sealing — byte-identical to the standalone form, and it does not append twice).
`seal()` now refuses raw `bytes`/`bytearray` payloads outright, naming `received()` as
the fix — dispatch between "content I authored" and "bytes someone else signed" is
never guessed.

`carry()` is kept, unchanged, alongside `received()` in this release (decouples the
new-verb risk from a breaking removal); its deprecation is a later, separate change.

See `tests/test_seal_carry_compose.py` (dispatch-ambiguity refusal, standalone-carry,
and nested-in-wrapper cases) and `capsule_emit/surface.py`'s module docstring.

### Added — flock-based one-log-one-writer locking

**What changed.** No OS-level write coordination existed: `git grep` for
`flock|fcntl|filelock|LOCK_EX` across the tree returned zero results, and
`ledger.py`'s `_append_lock` (`threading.Lock`) only ever protected same-process
thread races — its own inline comment said so. Two OS *processes* writing to the
same ledger had no coordination beyond OS append-mode atomicity. `append_to_ledger`
now takes an OS-level `flock` (POSIX `fcntl`) on a sidecar `<ledger>.lock` file for
the duration of each append — mandatory, no opt-out. A second process that finds the
lock held fails immediately with `capsule_emit.ledger.LedgerLockedError`, naming the
holder (pid/host/timestamp read from the lock file); waiting is opt-in only
(`append_to_ledger(..., wait=True[, timeout=seconds])`), never silent, because a torn
log manufactures fork evidence.

This is an intentional behavior change: multi-process writers against one log
directory (previously undocumented and unsafe) now get a hard, named error instead
of a silent, lucky-or-not interleave.

See `tests/test_ledger_locking.py` (includes a real two-process test — prior
concurrency coverage was thread-level only) and `docs/concurrency.md`.

### Added — `disclose` CLI verb

**What changed.** There was no `disclose` verb — only `disclosure.py`'s narrow
single-capsule Disclosure Envelope builder, with no `--audience`, no range, no
completeness statement, and no self-sealing disclosure record. New
`capsule_emit.disclose` module + `capsule-emit disclose <path> <id|range> --audience
NAME [--payloads all|selected] [--reveal SELECTOR:FIELD=payload.json] [--suppress
FIELD]` CLI verb: `bundle()` plus selected payload content (built
per record via the existing `build_disclosure_envelope`), a **completeness
statement** (`"contiguous"` for a single id/`id1..id2` range, `"producer-selected"`
for an explicit `id1,id2,...` list — never overstated), an **audience-suppression
profile** (`--suppress`, recorded rather than silently dropped), and its own
**self-sealing disclosure record** — signed with the same producer `Signer` `seal()`
uses, appended to the same ledger as a new `kind` (`capsule_emit.ledger
.DISCLOSURE_RECORD_KIND`) so it becomes an MMR leaf like any other entry
("disclosures are receipts too"). `--payloads all` (default) refuses to build an
incomplete disclosure that claims completeness (the equivocation-honesty rule);
`--payloads selected` discloses exactly what's supplied. `read_ledger()` and
`bundle()`'s own record resolution both exclude the new `disclosure_record` kind, the
same way they already exclude checkpoint-stamp entries (see `ledger
.NON_CAPSULE_KINDS`). `--claim`-driven selection is plugin sugar, out of scope for
this neutral primitive.

See `tests/test_disclose.py`, `docs/checkpoint.md`'s "Disclose" section.

### Added — `#logged @ leaf N` repr

**What changed.** `EmitResult.__repr__` and `capsule-emit ledger show` previously gave
no indication that a sealed capsule is already a leaf in your log, ambiently, before any
checkpoint. `EmitResult` gains a `seq` field — this capsule's
1-indexed position in its ledger file, the same `seq` `capsule_emit.witness`'s
`_JsonlLogSource.scan` assigns per raw line (checkpoint-stamp entries counted too), so it
becomes the MMR leaf index once a checkpoint covers it. `capsule_emit.ledger.append_to_ledger`
now returns this position. Both `repr(cap)` and `ledger show`'s header render it as
`#logged @ leaf <seq>`.

See `tests/test_logged_leaf_repr.py`.

### Changed — kill switch now scopes all egress, not just checkpoint posting

**What changed.** `witness=False` / `CAPSULE_WITNESS=off` used to gate only checkpoint
posting — `status`'s witness-receipt re-check had nothing to gate it, and the
legacy anchor channel was gated solely by the separate `CAPSULE_ANCHOR`
env var, so `CAPSULE_WITNESS=off` alone left it fully live. It is now the single switch
that zeroes all three: `capsule_emit.core._emit_capsule()` ANDs the legacy anchor
channel's own on/off decision with the witness kill switch (an explicit `anchor=True` /
`CAPSULE_ANCHOR=legacy-on` no longer re-enables anchor egress when witnessing is off),
and `capsule_emit.status.compute_status()` skips its read-only witness-receipt GET
whenever the kill switch is set, independent of whether `--offline` was also passed.
**Breaking:** the (until now supported) `anchor=True, witness=False` combination no
longer dispatches the legacy anchor channel — see `tests/test_anchor_disclosure_and_capsule_anchor_env.py`,
updated accordingly.

See `tests/test_kill_switch_scope.py`, `docs/checkpoint.md`'s "Kill switch scope" section.

### Added — `status` CLI verb

**What changed.** No `status` verb existed at all (confirmed against `cli.py`'s actual
subparser list), and there was no separate `fetch` verb either. `capsule-emit status
<ledger> [--offline] [--json]` is net-new (`capsule_emit/status.py`): it reports each
checkpoint's ladder rung (`self-attested` / `witnessed`, via `grade()`), and two
honest lag numbers — records awaiting the next checkpoint (sealed capsules, and a
checkpoint's own not-yet-covered stamp entry, past the latest checkpoint's covered leaf
count per stamp entry) and checkpoints still awaiting a witness stamp (persisted checkpoints
graded `self-attested`). Unless `--offline`, it makes exactly one read-only network
call — a GET of the Transparency Service's public key to independently re-confirm the
latest checkpoint's already-held witness receipt(s) (`verify_receipt_offline`); it never
re-registers a self-attested checkpoint to obtain a new stamp, since that would write a
new TS log entry — writes belong to `push`, not to a read verb. This folds the audit's
"fetch" concept into `status` per the public API's set of read verbs, matching every
other read verb's "reads never write" rule.

See `tests/test_status.py` and `docs/checkpoint.md`'s "Checking status" section.

### Added — `bundle()`, the hand-to-anyone artifact

**What changed.** New `capsule_emit.bundle` module: `bundle(path, capsule_id)` assembles
the shape the public API defines for one record — receipt + inclusion proof + covering
checkpoint (with its witness stamp(s)) + prior checkpoint + consistency proof between the
two — into one standalone `Bundle` object, JSON-round-trippable via `to_dict()`/
`from_dict()`. `verify_bundle(b)` is the pure, offline, total counterpart: it checks
inclusion, both checkpoints' signatures, the `prev_size`/`prev_root` linkage, and the
consistency proof, never raising. `prior_checkpoint`/`consistency_proof` are `None`
together, and only when the covering checkpoint is the log's first (`prev_size == 0`) —
the honest edge case the two-sided append bracket has no lower bound for yet, not a gap.

Also new: `capsule_emit.checkpoint.verify_checkpoint_signature_offline` — a checkpoint
signature check using only the checkpoint's own `key_id` (Ed25519 public key, no private
key, no live `Signer`). The existing `verify_checkpoint_signature` needs a `Signer`
capable of reproducing the signature (the producer's own round-trip check); that's
useless to a stranger verifying a bundle, which is the entire reason
`o16-14-precond-checkpoint-signer` moved the default checkpoint signer to a persisted
Ed25519 identity ahead of this change.

**Out of scope (per the audit).** No CLI verb yet — `disclose` (item 10), `status`'s
render surface (item 17), and `verify`'s bundle mode are each their own item and build on
this library function, not re-planned here. Witness-stamp re-confirmation
(`checkpoint.verify_receipt_offline`) stays a separate, explicit step in `verify_bundle`
since it may need a network fetch of the TS public key.

See `tests/test_bundle.py` and `docs/checkpoint.md`'s new "Bundle" section.

### Added — checkpoint grade: self-attested / witnessed

**What changed.** `CheckpointRecord` gains a `grade()` method and a new `Grade` enum
(`capsule_emit.checkpoint.Grade`, also exported from `capsule_emit.checkpoint.emit`):
`Grade.SELF_ATTESTED` until at least one witness stamp lands, `Grade.WITNESSED`
afterward. Fan-out-to-all and per-endpoint failure isolation already worked (multiple
`witness_url`s each get an independent registration attempt — one endpoint failing never
blocks the others); what was missing was any concept of "grade" at all —
`git grep grade` in `capsule_emit/` previously returned nothing. The transition is
any-of, not all-of: the first valid stamp already flips the
grade, and additional independently-operated witnesses only ever compound independence,
never gate it further. A "valid stamp" here is any `WitnessRecord` present on
`cp.witnesses` — `capsule_emit.witness._build_and_register` only ever appends one after
`register_checkpoint` returns without raising, so presence already means a successful
registration.

**Out of scope (per the audit).** Per-witness cursor/queue state (strict in-order
draining) is O5/O13's scope, not re-planned here. The ladder's third rung,
`countersigned`, is a distinct mechanism (a counterparty/operator receipt citing this
one) with no representation in `Grade`. Wiring `grade()` into a render surface
(`status`, `show`, `bundle`, `disclose`) is each of those verbs' own item once they
exist — this change is additive and does not call `grade()` from anywhere yet.

See `tests/checkpoint/test_checkpoint_emit.py`'s grade tests and
`tests/test_witness_multi_and_notice.py::test_one_valid_stamp_grades_witnessed_even_if_another_endpoint_fails`.

### Added — age-based checkpoint cadence + explicit idle-silence guarantee

**What changed.** `capsule_emit.witness.maybe_checkpoint` (the default `emit()` wiring)
and `capsule_emit.checkpoint.emit.due_for_checkpoint` (the manual/direct API) previously
only ever came due on an entry-count cadence (`cadence_entries`, default 100) — there was
no age-based leg at all, contrary to the documented "Cadence: 100 entries or 15
minutes, whichever first, both configurable." Both now also come due once
`cadence_seconds` (`CheckpointConfig.cadence_seconds` / new `CAPSULE_WITNESS_CADENCE_SECONDS`
env var, default 900 — 15 minutes) has elapsed since the first unwitnessed entry after the
last checkpoint, whichever leg fires first.

**Idle silence, explicitly.** The age leg only ever fires when there is at least one
unwitnessed entry — `due_for_checkpoint` returns `False` outright when
`entries_since_last <= 0`, regardless of `seconds_since_last`, and
`witness.maybe_checkpoint`'s age clock (`witness._armed_at`) is only ever read from
inside a call that itself only runs on the back of a real `emit()`. There is no
background timer or polling thread, so an idle log (no new `emit()` calls) never comes
due on age alone — this is structural, not a runtime guard. Checkpoint-stamp entries
reinforce this: they are written directly through
`ledger.append_to_ledger`, never through `core.emit()`, so persisting a stamp neither
advances the entry counter nor resets/starts the age clock.

**Compatibility.** `due_for_checkpoint`'s new `seconds_since_last` parameter is
keyword-only and defaults to `None` (entry-count-only behavior, matching the prior
signature exactly). `CheckpointConfig.cadence_seconds` defaults to 900 for
constructors/`from_dict()` that don't set it.

See `tests/test_witness_idle_silence_and_age_cadence.py` and `docs/checkpoint.md`.

### Changed — checkpoint/witness stamps are now persisted ledger entries

**What changed.** Previously, once `capsule_emit.witness`'s default checkpoint/witness
wiring built and registered a checkpoint, the returned `WitnessRecord`(s) were attached
only via `cp.witnesses.append(...)` — an in-memory mutation of a `CheckpointRecord` that
was never itself written anywhere; a process restart discarded it. Now every checkpoint
`capsule_emit.witness` builds (witnessed or, if every endpoint failed, still
self-attested) is written back into the *same ledger it covers* as its own JSONL entry —
`{"kind": "checkpoint_stamp", "v": 1, "capsule_id": <checkpoint.entry_digest()>,
"checkpoint": {...}}` — through the same `capsule_emit.ledger.append_to_ledger` every
capsule already goes through. That entry becomes an MMR leaf the *next* checkpoint's
`mmr.sync()` folds in, so checkpoint N's stamp is genuinely covered by checkpoint N+1,
matching the documented rule: "the stamp does land as its own log entry ...
checkpoint N's stamp is covered by checkpoint N+1."

**Leaf coverage (PM gate ruling 2026-08-24).** The leaf commits to the checkpoint entry
AS PERSISTED — signature and witnesses included — via the new
`CheckpointRecord.entry_digest()`, not `CheckpointRecord.digest()` (the signing-body-only
value registered with the TS, unchanged for that purpose). Flipping or deleting a byte of
a persisted stamp's `witnesses` now changes its leaf and breaks the covering checkpoint's
root; see `test_tampering_with_persisted_stamp_witnesses_breaks_inclusion_under_the_covering_root`.

**Read-path compatibility.** `capsule_emit.ledger.read_ledger` filters checkpoint-stamp
entries out by default, so every existing capsule-only consumer (the CLI, `ledger.view` /
`view_chains` / `show`, `server`, `permalink`, `approval`, `holds`) keeps seeing exactly
the capsule stream it always has. `capsule_emit.ledger.read_ledger_entries` returns the
raw file, stamps included — `capsule_emit.witness._JsonlLogSource.scan` now uses this so
the checkpoint layer's own MMR indexes stamp entries as leaves too.

**Foundational.** Audit items 5 (idle-silence's stamp-exclusion leg), 11 (multi-witness
grading), 14 (`bundle`), and 17 (`status`) depend on stamp entries existing in the log at
all. Stamp entries never advance `witness.maybe_checkpoint`'s cadence/idle counter — they
are written directly via `append_to_ledger`, not through `core.emit()`.

See `tests/test_witness_stamp_persistence.py` and `docs/checkpoint.md`'s new
"Checkpoint/stamp persistence" section.

### Changed — BREAKING (default-behavior): per-seal anchor killed as a default; single egress channel

**What changed.** The per-seal SCITT anchor submission that `seal()`/`carry()`/`compose()`
(and the deprecated `emit()`) dispatched on every call by default has been killed as a
default. The checkpoint/witness stream (above) is now the **only** default network
egress path. The anchor channel still exists, as an explicit, non-default opt-in —
pass `anchor=True`, or set `CAPSULE_ANCHOR=legacy-on` (a value deliberately distinct
from the pre-0.5.0 on-values, so an existing `CAPSULE_ANCHOR=true`/unset config does
not silently keep double-egress alive across this upgrade) — kept for one release as a
rollback path. `EmitResult.anchored` / `.anchor_status` are unchanged in shape but now
report `"skipped"` / `False` for the overwhelming majority of calls (anything that
doesn't explicitly opt in). See `docs/why-anchoring.md` and `docs/checkpoint.md`.

**Why.** The dual-channel default (anchor AND witness both firing on every call) was
an undercounted-migration gap against the v4 developer surface (`seal(payload)`
promises one egress story, not two independent default network paths with overlapping
purposes). See the migration audit.

**Rollback.** `CAPSULE_ANCHOR=legacy-on` restores the pre-0.5.0 per-seal anchor
dispatch for one release; not a code revert.

### Added — one-time stderr notice for stale `CAPSULE_ANCHOR=true`/`1`/`yes` (#81 follow-up 1)

**What changed.** The single-egress flip above was documented but silent at runtime: a
pre-0.5.0 affirmative `CAPSULE_ANCHOR` value (`true`/`1`/`yes`, case-insensitive) now
resolves to single-egress with no signal that the setting stopped doing anything.
`seal()`/`carry()`/`compose()` now print a one-time stderr notice, the first time such
a value is seen, naming the value, explaining it is now a no-op, and pointing at
`CAPSULE_ANCHOR=legacy-on` to restore the old behavior. `off`/`0`/`false`/`no`/unset/
`legacy-on` never trigger it, and an explicit `anchor=` kwarg (which always wins over
the env var) suppresses it too, since nothing was silently overridden in that case.

## [0.5.0] — 2026-08-23

### Added — BREAKING (capsule shape): every `seal()`/`carry()`/`compose()` result is now cryptographically signed

**What changed.** `seal()` (`capsule_emit.core._emit_capsule`) never touched a `Signer`
at all — no cryptographic signature existed over sealed capsule content anywhere outside
the opt-in checkpoint layer, and that layer's own default signer (`witness._AutoSigner`)
is ephemeral HMAC-SHA256, not a persisted asymmetric keypair. Now every capsule carries
`signature` (an Ed25519 signature, hex) and `key_id` (the raw Ed25519 public key, hex —
verify straight from the capsule, no registry lookup) by default, signed by a new
`capsule_emit.signing.LocalKeypairSigner`: an Ed25519 keypair auto-generated on first use
and persisted to disk (mode 0600, one key per ledger path by default) so the SAME key
signs every capsule across process restarts. `capsule_id` is computed AFTER
`signature`/`key_id` are added, so it commits to them too — stripping or swapping either
changes `capsule_id`.

**No opt-out, only a choice of key.** `seal(..., signer=<your Signer>)` or
`seal(..., signing_key_path=...)` (or `CAPSULE_SIGNING_KEY_PATH`) bring your own
KMS/HSM/TPM signer or relocate the default key file; there is no way to seal an
unsigned capsule. `capsule_emit.signing.verify_capsule_signature(capsule)` checks the
signature; `LocalKeypairSigner.rotate()` generates a new keypair and returns a
`RotationRecord` binding the old key to the new one (the OLD key signs the NEW
`key_id`), the substrate for a future key-binding WHO-slot receipt.

**New required dependency.** `cryptography>=42.0` moves from the optional `checkpoint`
extra to `capsule-emit`'s base `dependencies` — signing is unconditional, so the base
install needs it. `import capsule_emit` alone still does not import `cryptography` (or
`capsule_emit.checkpoint`) — the cost lands only on the first actual `seal()` call.

**Docs.** `docs/anatomy.md` no longer claims a producer signature is absent from
`cap.capsule` by default — see its "Where 'signed' and 'receipt' come in" section for
what's still layered above `signature`/`key_id` (identity binding, the COSE_Sign1
Signed-Statement wire format).

### Changed — BREAKING (default-behavior): CLL checkpoint/witness is now default-ON

**What changed.** The CLL checkpoint/witness layer (`capsule_emit.checkpoint`, shipped
opt-in in the previous release via the `cll-extract-mmr-to-capsule-emit` port) is now
wired into `capsule_emit.core.emit()`'s default path. Previously a caller had to
`import capsule_emit.checkpoint` and drive `MmrLedger` / `emit_checkpoint` /
`register_checkpoint` by hand to get a witnessed stream at all — near-zero adopters
ever did, so the differentiator never reached the market. Now every ledger
participates automatically: once it accumulates `capsule_emit.witness.DEFAULT_CADENCE_ENTRIES`
(100) entries since its last checkpoint, a signed peaks checkpoint is built and
registered with a Transparency Service with zero code change required.

**Both prior rulings hold across the flip:**
- **Digest-only (privacy posture).** Only the checkpoint's own SHA-256
  digest crosses the wire — no capsule content, no ledger path, no action names. Same
  posture as the already-default per-emit anchor. Registration is async,
  fire-and-forget, on a daemon thread; a cadence-crossing `emit()` call never blocks.
- **Zero cost for non-users (the code's original opt-in reason).** Activation is lazy,
  per ledger path: a caller who emits once and exits, or whose ledger never crosses the
  cadence threshold, imports nothing from `capsule_emit.checkpoint` and builds no MMR —
  `tests/test_checkpoint_layer0_cost.py` and the new
  `tests/test_witness_default_on.py::test_single_default_emit_never_imports_checkpoint_subpackage`
  /  `test_many_emits_below_cadence_still_never_import_checkpoint` assert this directly,
  in a subprocess, so a regression here cannot hide behind another test's warm
  `sys.modules`.

**Endpoint.** Defaults to `witness.agentactioncapsule.org` — semantically a
witness, not the anchor, though it's the same donated public-good tier the
anchor already uses under the hood, not the Authority (that boundary is
unchanged). **[Currently served via `anchor.agentactioncapsule.org` — the
`witness.` CNAME has not propagated yet; `register_checkpoint` dispatches the
default URL's request to the anchor host until it does, so registration keeps
working today. See `capsule_emit.checkpoint.emit._PENDING_CNAME_TARGETS`.]**
Overridable per call (`emit(..., witness_url=...)`) or globally
(`CAPSULE_WITNESS_URL`); any conforming Transparency Service is substitutable.

**Multiple witnesses.** `witness_url=` (and `CAPSULE_WITNESS_URL`) now accept
either a single endpoint or several — a list, or a comma-separated string —
fanning the same checkpoint out to each independently. One endpoint failing
never blocks the others. A single default endpoint is used unless you opt
into more.

**First-use notice.** The first time a checkpoint actually goes out over the
network for a process, `capsule-emit` prints one line to stderr, once: what's
sent (a 32-byte digest, structurally incapable of carrying capsule content),
where (the resolved endpoint(s)), and how to turn it off. It never prints
again in the same process.

**Off switch.** `emit(..., witness=False)` opts out one call/ledger; `CAPSULE_WITNESS=off`
opts out everywhere without a code change. An explicit `witness=` kwarg always wins over
the env var.

**Signing.** The default path signs checkpoints with an ephemeral, per-process HMAC key
auto-generated the first time a ledger needs one. This is sufficient for that ledger's
own rollback/consistency self-check (the checkpoint chain's own integrity), but it is
not persisted across a process restart and carries no externally-attributable identity —
a deployment that wants either should drive `capsule_emit.checkpoint`'s primitives
directly with its own `Signer`, which remains fully supported and unchanged.

**Honest scope, not overclaimed.** A single-TS default checkpoint is
**witnessed (single witness)**: it upgrades the stream from *self-attested*
to third-party-checkable — the witness vouches the records under it
**existed, in that order, and haven't been rewritten since** (existence +
order + non-deletion), **never** that their content is true. It is **not**
the *multi-witness, equivocation-resistant* tier (see
[why anchoring makes it trustworthy](docs/why-anchoring.md#be-precise-about-what-it-proves-and-doesnt)),
which specifically requires witnesses a verifier can cross-check — the same
checkpoint independently co-signed by, or registered to, more than one
independently-operated log. Registering the default checkpoint with more than
one Transparency Service (see "Multiple witnesses" above) is what climbs that
ladder; the zero-config default does not do it for you. `docs/checkpoint.md`
and `docs/why-anchoring.md` say so plainly rather than letting the feature's
own name overclaim it.

**Docs reconciled:** `capsule_emit/checkpoint/__init__.py` and
`capsule_emit/checkpoint/emit.py`'s module docstrings, `capsule_emit/witness.py`'s
module docstring, `docs/checkpoint.md` (new "Default wiring" section, manual-use
section retitled, trust-tier language rewritten), `docs/why-anchoring.md` (ladder
now names the single-witness tier the checkpoint stream reaches), and `README.md`
(new "Checkpoint — your log now proves itself" section) all now describe the
default-ON path, the witness/anchor endpoint split, and multi-witness config; the
manual/direct API (`MmrLedger`, `CheckpointConfig`, `emit_checkpoint`,
`register_checkpoint`) is unchanged and remains independently documented for callers who
want their own cadence, key, or Transparency Service.

### Fixed — LAUNCH BLOCKER: anchor had no first-run disclosure

**The bug (found by Ethan, tested against shipped 0.4.0).** `anchor` defaults to
on, and the very first `seal()`/`carry()`/`compose()` call in a process
dispatched an async, digest-only SCITT anchor submission with **no disclosure
at all** — it only became visible as a cryptic `RuntimeWarning` (a raw
`repr(ModuleNotFoundError(...))`) when the optional `scitt_cose` dependency was
missing, and even then only for whichever anchor futures happened to still be
pending at interpreter shutdown; most vanished silently. This violated the
default-on ruling's safeguard: every default network path
must disclose before it fires. The witness/checkpoint path already got a
correctly-ordered first-checkpoint notice in the previous release
(`emit-witness-0.5.0-followup`) — the anchor path, which fires on every call
rather than lazily, had never had an equivalent.

**Fixed — one combined first-run disclosure.** Before this process's first
anchor *or* witness network attempt, `_emit_capsule()` now prints a single
notice to stderr naming both endpoints (or their env-var overrides) and both
off switches, synchronously, in the calling thread, ahead of dispatch — proven
with a mock that fails if the network call is reached before the notice has
printed (`tests/test_anchor_disclosure_and_capsule_anchor_env.py`). A call
with both paths disabled triggers no network attempt and prints nothing.

**`CAPSULE_ANCHOR` env var reconciled.** The site's setup guide has long
documented `Set CAPSULE_ANCHOR=false` to disable anchoring (Rung 1 of the
adoption ladder) — but `capsule_emit` itself never read that env var; only a
handful of example scripts did their own parsing before passing an explicit
`anchor=`. `anchor` now defaults to `None` (was `True`) and, when left at that
default, resolves via `CAPSULE_ANCHOR` (`off`/`0`/`false`/`no`,
case-insensitive — matching `CAPSULE_WITNESS`'s existing convention exactly),
defaulting to on when unset. An explicit `anchor=` kwarg always overrides the
env var. `CapsuleEmitterBase` and `MCPCapsuleEmitter` (the framework-adapter
base classes) gain the same `anchor: bool | None = None` default for
consistency.

**Missing-dependency failure honesty.** A missing `scitt_cose` (the
`agent-action-capsule[anchor]` extra) is now detected synchronously, once per
process, at the moment of the first anchor attempt — and reported as one
plain stderr line (`pip install 'agent-action-capsule[anchor]'`) instead of
the cryptic per-capsule `ModuleNotFoundError` repr the `atexit` handler used
to warn with. `EmitResult.anchor_status`/`.anchored` were already honestly
derived for this case (never reports `anchored=True` without a real
`AnchorResult`) — only the message was cryptic, not the reported status.

**Endpoint inventory (repo-boundary note).** Three hardcoded anchor-family
domains exist across the stack: `ts.agentactioncapsule.org` (the actual
SCITT-submission default in `agent_action_capsule.anchor`, a separate repo),
`anchor.agentactioncapsule.org` (the domain this repo's docs/examples and the
site document as canonical), and `witness.agentactioncapsule.org` (this
repo's own `capsule_emit.checkpoint.emit.DEFAULT_TS_URL`, already
single-sourced — CNAME onto `anchor.` pending). `ts.` and `anchor.` already
resolve to the same live service via DNS today (confirmed in
`capsule-anchor/README.md`), so this is a naming-hygiene gap, not a live bug —
but true single-sourcing requires a change in `agent-action-capsule` (a
different repo, out of this task's boundary) plus the pending CNAME (an ops
action). Flagged for a follow-up rather than reached into here. This repo's
own disclosure text never hardcodes a domain — it names the resolved
override or the env var, deferring to whichever repo owns the actual default.

### Added — BREAKING: `canonicalization_id` in `compute_attestation` (mesh-llm #1332)

Every emitted capsule now carries `compute_attestation.canonicalization_id: "jcs-n"`,
naming the digest algorithm used to compute `capsule_id` (RFC 8785 JCS over
absent-field-normalised data; SHA-256; lowercase hex).  This field is required by
mesh-llm #1332.  It is distinct from `forwarded_copy.transforms`, which is the
content-transform chain between digest domains — a different concept residing in the
mesh-sidecar block.

**Why this is BREAKING and not versioned:** No previously emitted record carries a
`canonicalization_id`.  The clean migration path — *"old records verify under the
algorithm they recorded"* — is unavailable because nothing was recorded.

**Honest handling of existing records:**

(a) **Existing ledgers are demo-grade.** `ledger-live` already carries the
    briefly-public-key provenance note; nothing of evidentiary weight depends on
    pre-#1332 digests.  The cost of breaking their re-verification is close to zero.

(b) **Retroactive mapping — labelled documented-not-recorded, an inference.**
    Records with `format_version ≤ '2'` that carry no `canonicalization_id` used
    one of two legacy conventions (`repr()` or `f"{x:.3f}"`), neither of which is
    the `jcs-n` rule.  Inferring that they used `jcs-n` would be false; the honest
    label is *"legacy repr-era, convention undeclared."*  Do not verify old digests
    against `jcs-n`; the result is undefined.

(c) **The identifier ships in this PR** — the fix and the spec obligation are one
    change, per the decision of record (2026-08-17).

**Number-rule additions (same PR):**

- `capsule_emit.numbers.float_to_str` — RFC 8785 §3.2.2.3 (ECMA-262 §7.1.12.1)
  binary-float-to-string.  Retires `repr()` and `f"{x:.3f}"` everywhere.  Rust
  side: `ryu-js` 1.0.3 (boa-dev, ECMAScript-compliant, ~28M downloads).
- `capsule_emit.numbers.CANONICALIZATION_ID = "jcs-n"` — the provisional identifier
  (two-maintainer CPB concurrence pending; field ships regardless).
- RFC 8785 Appendix B KAT set added to `tests/test_float_to_str.py` with exact
  IEEE 754 bit patterns.  The KATs catch a compliance gap in an implementing crate
  at the moment it matters; citing `ryu-js` is not the same as testing it.
- `FloatInDigestError` and `UnsafeIntegerError` now propagate immediately at
  `emit()` and `MCPCapsuleEmitter` call sites, naming the rejected field, rather
  than being silently swallowed by the adapter's fail-safe wrapper.

### Added
- **MCP toolset digest — `ext.mcp`** (`capsule_emit/adapters/mcp.py`): closes the gap NSA CSI
  *"MCP: Security Design Considerations"* (May 2026, U/OO/6030316-26) documents — a capsule
  proves what the agent did, not which tool descriptions the model was shown, so a server
  that swaps a tool's description after gaining trust was previously invisible in the record.
  `MCPCapsuleEmitter.capture_toolset(tools)` digests the tool manifest as presented to the
  model (name + description + input schema, JCS canonicalized, sorted by name) and carries it
  as a namespaced payload extension (`ext.mcp.toolset_digest` + `digest_alg` + a
  `manifest_ref` typed reference) on every capsule — the same value while the toolset is
  stable, a visible digest change between adjacent capsules on a mid-session swap.
  `emit_manifest_artifact=True` (default) also writes the canonical manifest bytes to disk as
  openable evidence on first capture and on every change; `False` withholds the bytes while
  keeping the digest visible. See `docs/extensions/mcp-toolset-digest.md` for the exact
  digest context.

### Fixed
- `_pending_anchors` (the module-level dict backing the atexit anchor-join
  handler added in 0.4.0) no longer leaks one entry per `emit()` call forever
  on the default non-blocking path. `_track_pending_anchor` now sweeps
  already-completed futures out of the dict on every new submission — correct
  for both anchor success and anchor failure, since `AnchorFuture.done()`
  goes `True` on either outcome inside `async_anchor`'s worker thread. A
  single capsule anchored right before a process goes idle (no further
  `emit()` calls to trigger a sweep) still relies on the `atexit` handler as
  the final backstop — that residual, bounded case is not fully eliminated,
  only made non-unbounded.
- `examples/mcp-capsule/demo.py` now passes `anchor_wait=10.0` so the
  flagship demo shows a genuine `anchored: True` / `anchor_status: confirmed`
  against a reachable endpoint, instead of the honest-but-discouraging
  `anchored: False` the 0.4.0 fix otherwise surfaces on every run.
  `MCPCapsuleEmitter` and `CapsuleEmitterBase` gain an `anchor_wait=` param
  threaded through to `emit()`.
- `examples/mcp-capsule/demo.py`: `submit_order`'s `amount` parameter was typed `float`,
  which made every capsule in the demo fail to seal (`FloatInDigestError`, silently
  swallowed by the adapter's fail-safe emit, so the demo crashed later on a `None` capsule).
  Now `str`, per the profile's exact-decimal-string rule for monetary values (§5.1).

### Known limitations
- **A failed anchor submission leaves no durable trace.** On the default
  non-blocking path, a background anchor failure is visible only as an
  in-memory `EmitResult` (never observed unless the caller passed
  `anchor_wait=`) or a `RuntimeWarning` printed to stderr by the `atexit`
  handler at interpreter shutdown — the ledger row itself records nothing
  about the failure. A long-running service that never inspects stderr, or a
  short-lived script whose stderr isn't captured, has no way to discover or
  retry a dropped submission after the fact. A retry queue or a sidecar
  failure log would close this gap; tracked as a follow-up, not fixed here.

## [0.4.0] — 2026-08-05

### Fixed — BREAKING: `EmitResult.anchored` is now honestly derived (capsule-emit#43)

**What `anchored` used to mean:** `True` whenever `emit(anchor=True)` was called
(the default), *regardless of whether the anchor submission ever succeeded*.
`core.py` fired the digest off to `agent_action_capsule.anchor.anchor()` (a
fire-and-forget helper that swallows every exception with no error path) and
then hardcoded `anchored = True` on the next line — unconditionally. Unreachable
endpoint, DNS failure, HTTP 500, no `AAC_ANCHOR_URL` set at all: still `True`.
This directly contradicted this same library family's own MUST — "`anchored`
is reported ONLY when a receipt actually verifies" (`agent_action_capsule`'s
`transparent.py` / `verify.py` / `cli.py`) — a conformance defect in the
flagship SDK against a rule enforced everywhere else in the same package.
**`capsule-emit` 0.3.2, published on PyPI, carries this old, incorrect
semantics** — anyone who installed `capsule-emit` before this release and
relied on `anchored=True` as evidence of a successful submission was told
something the library never verified.

**What `anchored` means now:** `True` if, and only if, a real `AnchorResult`
confirmed the submission via `agent_action_capsule.anchor.async_anchor()`
(the `AnchorFuture`/`AnchorResult`/`AnchorError` surface). The default
non-blocking anchor path — still the default — can never observe that outcome
by the time `emit()` returns, so `anchored` is now `False` in the common case.
This is correct, not a regression: the old `True` was never true.

- `EmitResult` gains `anchor_status: "confirmed" | "submitted" | "failed" |
  "skipped"` for callers who want the weaker "was it submitted" fact without
  it being confused for actual confirmation.
- `emit()` gains `anchor_wait: float | None = None` — block up to N seconds
  for the real outcome and get an honest `anchored` back synchronously.
- An `atexit` handler now joins outstanding anchor futures (bounded, shared
  timeout, default 5s, overridable via `CAPSULE_EMIT_ATEXIT_ANCHOR_TIMEOUT`)
  so a short-lived process (script, CLI, notebook, test) no longer silently
  drops an in-flight submission on exit — the exact race independently
  reported three times by @thisjody, including in a real signing ceremony.
  On timeout or failure the handler emits a `RuntimeWarning` naming the
  `capsule_id` and endpoint; a genuine success is never warned about.
- `agent-action-capsule` dependency now pins `[anchor]` (pulls in
  `scitt-cose`/`cryptography`) so the default `anchor=True` path actually
  works out of the box — it previously depended on the bare package, which
  does not include what `async_anchor()` needs.
- Swept every re-export of the old always-`True` claim onto the corrected
  semantics: `skills/openclaw/seal_server.py`'s `/seal` and `/verify`
  endpoints, `examples/mcp-capsule/demo.py`, `examples/nanda-tax-audit`
  (which never branched on `.anchored` but used "anchored" narratively to
  mean "capsule-sealed" — corrected to avoid the same ambiguity), and
  `examples/nanda-trust-capsule`'s reputation-gate docstrings (gate 3 checks
  local-ledger presence, not public-anchor confirmation — was documented as
  "the public time-anchor gate," which it was never enforcing).

**If you pin `capsule-emit` and check `.anchored`:** re-audit that check. If
you need a real synchronous confirmation, pass `anchor_wait=`. If you only
need "was a submission attempted," use `.anchor_status`. Filed and reported
by [@thisjody](https://github.com/thisjody) — thank you for the clean repro
and the accurate root-cause instinct (Fixes #43).

## [0.3.2] — 2026-07-13

### Added
- **Bilateral asymmetry — the ghost** (`capsule_emit/bilateral.py`):
  `BilateralState.COUNTERSIGN_REFUSED`, `BilateralHandshake.ghost()`
  (REQUESTED → COUNTERSIGN_REFUSED), and `seal_ghost()` (emits
  `verdict_class="countersign_refused"`, `effect.status="planned"`,
  `chain.relation="supersedes"`, chained to the request capsule). A ghost is not
  a both-assert: the honest party holds two capsules (request + ghost), the
  counterparty holds zero — the asymmetry is provable end-to-end. Three-arc demo
  (authorized, blocked, ghost) under `examples/bilateral-ghost/`.

### Fixed
- **Seal/verify digest canonicalization mismatch** (`core._digest`): `emit()` sealed
  `agent_input_digest` / `agent_output_digest` / `response_digest` with
  `json.dumps(sort_keys=True)`, while `verify_input_digest()` recomputes with RFC 8785
  (JCS). For "clean" values (all-ASCII, no null, no empty container) the two coincide,
  but for any value carrying a `null`, an empty `{}`/`[]`, or a non-ASCII field they
  diverged — so a **faithfully-sealed** input could fail `verify_input_digest()`
  (returned `False`) and any downstream anchored-receipt check would wrongly reject it.
  `_digest` now delegates to the same `json_digest` (JCS) the verifier uses, so
  seal and verify always agree. Capsule IDs for clean inputs are unchanged
  (JCS ≡ sorted-key JSON there), so this is backward-compatible for existing
  clean-receipt ledgers.

- **`verify_input_digest` never throws** (`verify.py`): per the profile's structured-result
  contract ("a verifier MUST return a structured result, never throw"), a candidate that
  cannot be JCS-canonicalized — e.g. one carrying a raw float (§5.1) — now returns `False`
  instead of propagating `FloatInDigestError`. This closes a crash/DoS surface where a single
  float-bearing receipt could abort a caller's scoring/verification loop.

### Changed (behavior)
- **Floats now fail closed at `emit()`.** A raw JSON float in `agent_input` / `agent_output`
  is a §5.1 error (it cannot be reproducibly digested), so `emit()` raises `FloatInDigestError`
  at seal time rather than silently sealing a receipt its own verifier could never confirm.
  **Encode monetary/quantity values as exact decimal strings** (or integer minor units) before
  sealing. Non-JSON-native types the legacy encoder tolerated (e.g. tuples) still fall back and
  seal. This is a behavior change from 0.3.1, which accepted floats and sealed a non-verifiable
  (non-JCS) digest.

## [0.3.0] — 2026-07-06

### Added
- **Bilateral attestation** (`capsule_emit/bilateral.py`): `BilateralHandshake` state machine,
  canonical payload functions, `seal_request`/`seal_action`/`seal_bilateral`, and a
  `dict_verifier`/`dict_signer` HMAC demo; four-move Org A ↔ Org B example under `examples/bilateral/`.
- **Engine-free ledger viewer** (`capsule_emit/viewer.py`): `render_table()` (refusal markers,
  actor lineage labels, verify column) and `render_html()` (single-file dark theme);
  `ledger view --html <path>` added to the CLI.
- **Approval record + pending-action pattern** (`capsule_emit/approval.py`): `seal_approval()`
  (approver identity, `human_disposed`, `chain.relation="resolves"`) and crash-safe `list_pending()`
  that reads only from the JSONL ledger.
- **Verified-flow wicket**: constraint → check → gate → seal, with a `constraints=` kwarg on the MCP adapter.
- **MCP flagship**: adapter hardening plus a stranger-runnable 5-minute quickstart.
- **AAuth bilateral interop example** and the **Amaury receipt pack** (`examples/amaury-receipt-pack/` —
  four sample capsules with an anchor + pyscitt verification walkthrough).

### Changed
- Pinned `agent-action-capsule>=0.1.0` (the bilateral `verify_pair`, `history`, and
  selective-disclosure modules ship in the 0.1.0 CORE).

## [0.1.1] — 2026-06-21

### Fixed
- `core.emit()` now accepts and threads `human_disposed`, `approver`, `decision`, and
  `relation` parameters — previously hardcoded, so HITL and superseding capsules were
  not expressible via `emit()`.
- `InvariantError` raised when `human_disposed=True` without `approver="human"`, and
  when `relation != "confirms"` without `confirms=<id>` — prevents silently wrong records.
- `adapters/_base.py`: `emit_capsule()` threads all four new params to `core.emit()` —
  adapter-emitted capsules now carry correct disposition and chain fields.
- `agent-action-capsule` pinned to `>=0.0.3` (0.0.2 had a digest-drop bug and no
  JSONL `--store` support; 0.0.3 is the fixed verifier).

### Added
- 100 hardening tests across producer, adapters, and interop paths (W4/W5/W8).
- `relation=` parameter on `emit()` — pass `"supersedes"` or `"escalates"` for non-confirm chains.
- Seeded vocabulary in docs: examples now use `effect.type="write_order"` (a registered
  value) so `verify` produces clean output on the tutorial path.
- "No effect block by default" note in Hermes, LangChain, CrewAI adapter docs.

## [0.1.0] — alpha

Initial public release: the producer/emission layer for the Agent Action Capsule
profile.

### Added
- `emit()` — one call to seal a content-addressed, digest-committed capsule of an agent
  action and its outcome (may/did verdict + confirmed-effect binding).
- Anchoring on by default — digest-only submission to a SCITT transparency log,
  recorded in an RFC 9162 transparency log (inclusion checkable against the log;
  surfacing the receipt onto the result is roadmap); repointable via `AAC_ANCHOR_URL`
  / `anchor_url=`, disable with `anchor=False`.
- Chaining via `confirms=` (parent linkage; `approved → executed → confirmed`).
- Layer capture: `agent_input`, `agent_output`, `model`, and compute attestation
  digest-committed into the capsule.
- Framework adapters: MCP (`@emitter.tool`), LangChain callback, CrewAI `wrap()`,
  Hermes — over one shared `CapsuleEmitterBase`.
- `manifest.md` declaration parser (declare autonomy + constraints; enforcement
  is a downstream, same-file concern).
- `capsule-emit ledger view` CLI over the local append-only JSONL ledger.
- Apache-2.0 license; neutrality CI gate; product-free substrate.

[Unreleased]: https://github.com/action-state-group/capsule-emit/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/action-state-group/capsule-emit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/action-state-group/capsule-emit/releases/tag/v0.1.0
