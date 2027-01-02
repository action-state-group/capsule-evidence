# ATIF v2 files: record the actions of a finished run

[ATIF](https://github.com/harbor-framework/atif) is an open file format for what an agent
did in a run. Its project ships converters for the session logs of Claude Code, Codex and
other harnesses. `capsulectl import atif` reads one finished ATIF v2 file
(`.atif.jsonl`) and seals one signed record for each action in it that changed
something, in a `capsulectl` profile's log.

**These records are made from a harness log after the run. Nothing was observed live.**
A record shows what the file said when you imported it. It does not show that the log is
true or complete: anyone who could edit the log before the import could change what the
records say. Every record says this about itself. To record calls while they happen, use a live
adapter from [the list](README.md).

## What you get

1. **One record for each consequential action.** A step can hold several actions, and each
   gets its own record. It carries the SHA-256 of the exact file, the action's place in it
   and the `action_id`. It is marked `backfilled`, and the action's time is marked as the
   file's claim (`time_rung: self_attested`).
2. **The outcome the file gives.**

   | In the file | `outcome` | Effect status |
   |---|---|---|
   | output (also one marked as shortened or removed), an exit code, an HTTP status, or an explicit `errored: false` | `finished` | `confirmed` |
   | `errored: true`, an `error`, a non-zero exit code, or an HTTP status of 400 or more | `errored` | `failed` |
   | an approval that was `rejected` | `rejected` | `planned` |
   | an approval that timed out | `approval_timeout` | `planned` |
   | `task_detached: true`: started in the background | `detached` | `dispatched` |
   | none of these | `no_result` | `planned` |
   | an unknown approval decision, or a refused action that has an exit code or HTTP status or was started in the background (`task_detached`) | `unclear` | `planned` |

   `confirmed` and `failed` are the harness's report. They are not an independent check.
3. **Digests, not content.** Arguments, output and error text go in as digests. Tool names
   go in as they are when they look like identifiers, and ids when they are printable text
   without spaces; otherwise as digests. A digest of a short or guessable value can still be
   worked out by trying values. When the file marks a value as shortened or redacted, the record says so
   (`input_altered_in_file`, `output_altered_in_file`), because the digest is then of that
   version.
4. **No session id.** The records do not contain the session id of the file, or a value
   derived from it. Converters often name a trajectory after its session, so the record
   gives a trajectory by its place in the file instead: `trajectory: 1` is the first. A
   copied step says `copied: true`, and `original_trajectory` when the original is in the
   file; for a copy of a copy, `first_trajectory` is where the chain ends. An id or name
   that contains a session or trajectory id of the file is left out. Who holds the file can
   look the ids up in it.

   Records made by `capsulectl` v0.1.35 or earlier contain the session id in their content.
   If you share that content, the id goes with it. They stay as they are and still verify.
5. **A report** of every action in the file: recorded, skipped as a read, copied,
   already recorded, or recorded live.

## Which actions are recorded

The [two-signal rule](../whats-consequential.md): changes are recorded, plain reads are
skipped and counted, and unknown counts as a change. An action is skipped only when

- the file's tool list marks its tool read-only (`read_only_hint: true`) and not
  destructive; or
- it has no such mark, it is not a tool-server or other external tool, and its `canonical`
  type is one plain read: reading, searching or listing files, a search of the web, code,
  docs, a knowledge base or logs, a `GET`, `HEAD` or `OPTIONS` fetch, looking at a
  task, message, resource or skill, or context the harness itself added
  (`synthetic_context`); or
- you name its tool with `--read-only-tool`, by the exact name in the file.

Converters set the `canonical` type from the tool's name. Three types can hide a change, so
they are recorded: a `search` of a database, which can be any SQL, a `web_fetch` with no
method, and a batch (`multi`), whose list can leave out calls the converter did not
recognize. An action the file calls a file write, move or delete is recorded even when its
tool is marked or named as read-only.
An action of type `shell_command` is recorded, `ls` included, unless its tool is marked or
named as read-only.
The import cannot tell that a read touched sensitive data. To record every action, reads
included, add `--record-reads`.

## No double records

- **The same file again** adds nothing. After an import that stopped part way, run it again
  to add the rest.
- **The same run exported again** to another file, on the same computer, adds only actions that are new or whose
  session, result, input or time differs. Unrelated runs can repeat the same ids, so an
  action that differs only in session, time or result is recorded, and a note says how many
  there are. A copied step whose original the file calls `(unknown)` is recorded again from
  each new file. A copied step does not carry the session its original ran in, so when a
  copy and its original come from two files and their sessions differ, both are recorded,
  with that note. Two copies of one step from files with different sessions count as one
  action when everything else about them agrees: the second is not recorded, and no note
  says so.

  Which run a record is of is not in the record. `capsulectl` keeps it on this computer, as
  digests, in `$XDG_STATE_HOME/capsule/atif-import/PROFILE.jsonl` (or under
  `~/.local/state`). On another computer, or when that file is gone, an action with the id,
  tool and input of a record from another file is recorded and listed under
  `possible_duplicates`. Importing the same exact file again does not need it, and restores it.
- **A step copied into another trajectory** of the file is recorded once, also when the copy
  has no result yet. A copy that ended differently is recorded too, and so is one whose
  original the file calls `(unknown)`; a note says how many.
- **An action already recorded live** in the same log: a hook record does not name its
  session, so the import cannot be certain that it is of the same action. **If you record a
  run with the hook and also import its file, every action of the run that both cover is in
  the log twice.** A note in the report counts the new
  records this may be true of. When the call id
  agrees, or the tool and the input do, the action is recorded and listed under
  `possible_duplicates`. A hook record whose call id and input are those of one action of the
  file is listed for that action only, not for another with the same input. Hook records made by `capsulectl` v0.1.35 or earlier name their session:
  when it, the call id, the tool and the input digest all agree and fit one action of the
  file, the action is skipped. An action whose output prints the id of a record in this
  log that was not itself imported from an ATIF file is listed there too. If a matched live record has another outcome than the file, a note says so and the
  live record stands. Other records of actions do not name a call, so they cannot be
  compared; the report says how many there are.

Only the log of the profile you import into is looked at. Once a record's payload is purged,
it is known only to another import of the same exact file.

## What it refuses

An events file (`.atif-e.jsonl`), ATIF v1, any major version other than 2, a compressed
file, and a file that is damaged or cut short. The error says what is wrong, and no record
is written. The whole file is read before the first record.

A file with no time for an action is refused too, because a record made after the fact
must carry the time its source gives.

## What it does *not* do

- **It does not show that the log is true**, or that it holds everything the agent did.
- **It does not validate every rule of the format.** It checks what the records rest on:
  that each line is whole and no step is missing, and the members it reads. A file that was
  cut at a line end and does not say how many steps it has looks whole; the report then
  has a note that it could not tell.
- **It does not see inside an action.** A shell call is one record, whatever the command did.
- **It does not follow a background task.** `detached` says only that the task was started.
- **A refused action can look errored.** If the converter writes a refusal only as error
  text, the record says `errored`.
- **It does not protect the log.** Checkpoint and witness the log separately, with
  `capsulectl cll checkpoint`.

## Network behavior

The import uses no network, unless the profile's store is on a database server, and it
contacts no witness. A jsonl store has one writer at a time: while an import runs, a live
recorder cannot write to the same jsonl log and can miss calls. Import when no agent is
being recorded, or use sqlite.

Two imports into one log must not run at once: each would find the other's records missing
and record them again. For a sqlite or jsonl store, the import takes a lock beside the
database file, or in the jsonl directory, so a second import waits a few seconds, then stops
with an error if the first is still running. Every profile that names the same file shares this lock, whatever
config directory it is in. For a MySQL store the lock is only on this machine and config
directory, so do not import into one MySQL log from two places at once, nor into one
sqlite file on a shared drive from two machines.

## Add it yourself

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
# 1. A profile with a key and a local store
mkdir -p ~/.capsule && chmod 700 ~/.capsule
capsulectl key generate --output ~/.capsule/runs.key      # prints the public key
capsulectl profile create --name runs --type sqlite \
  --sqlite-path ~/.capsule/runs.db --namespace runs --log-id runs \
  --operator "your-team" --signing-key-file ~/.capsule/runs.key \
  --trusted-key PUBLIC_KEY_HEX
capsulectl store init --profile runs

# 2. Import a finished run
capsulectl import atif --file run.atif.jsonl --profile runs
```

For `session.atif.jsonl`, the example in the ATIF specification, the report is:

```json
{"actions":1,"already_recorded":0,"copied_steps":0,
 "file_sha256":"b17a311e16ffde5079c90d76a2c121573f5bb6b059af0ec4d1c93ab42de87467","notes":[],
 "outcomes":{"finished":1},"possible_duplicates":[],"recorded":1,"recorded_live":0,
 "schema_version":"ATIF-v2.0","skipped_reads":0,"spec_version":"capsule-cli-result/v1","trajectories":2,"voice":"silent"}
```

## Or tell your coding agent

> Import this finished ATIF v2 file with `capsulectl import atif`, as in
> capsule-evidence's `docs/adapters/atif.md`. Create a sqlite `capsulectl` profile named
> `runs` if there is none. Don't print the signing key. Show me the import's report,
> with its notes and `possible_duplicates`.

## Verify

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl verify --profile runs                              # the log and its records
capsulectl import atif --check --file run.atif.jsonl --profile runs   # the file
```

`--check` writes nothing. It fails when one byte of the file has changed since the import,
or when a record citing the file does not match what the file says of that action: the
payload, by the digest the record signs (`agent_input_digest`), the effect and the time, or
when a record's payload is gone and was not purged. It also fails when no record cites the file because everything in it was skipped or already
recorded; the message names both causes. `actions_without_record` counts the actions in the
file that no record citing it covers, and `payloads_purged` the records whose payload is
gone; the signed digest still covers them. `--check` does not check signatures; `verify`
does. Keep the file: the log holds its digest, not its content.
