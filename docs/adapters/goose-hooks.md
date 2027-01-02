# goose hooks: record the tool calls a goose agent makes

The [goose extension adapter](goose.md) seals the calls made to one MCP server,
the one you add it to. This adapter sits on goose's own
[hooks](https://goose-docs.ai/docs/guides/context-engineering/hooks/) instead. It
records the calls to built-in tools and to extensions that goose sends to hooks, with
no change to any MCP server and without relying on the model to remember.

It is two pieces:

- `capsulectl hook`, which reads one hook message and writes to a `capsulectl`
  profile's log, the same log your other `capsulectl` records are in. It knows no
  agent host by name.
- [`capsule-hooks`](../../examples/goose-hooks-capsule/capsule-hooks/), a goose
  plugin that runs it, with a `host.json` that says what goose's messages mean.

**With a provider that runs its own tools, this plugin records nothing, and nothing
warns you.** Claude Code through `claude-acp` is the one tested: its calls ran and the
log stayed empty. goose sends no hook event for a tool it did not run itself. To check,
have the agent run `ls` with its shell tool (a plain read by `tree` or `analyze` is
skipped on purpose), then see that the log has a new entry:

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl cll list --profile goose
```

If it has none, nothing is being recorded.

**You can turn this off, and it does not see everything.** Anyone who can edit
goose's settings or the plugin folder can stop the recording. A missing record does
not show that nothing happened. See [What it does *not* do](#what-it-does-not-do).

## What you get

1. **A planned record, then an outcome.**

   | goose event | Record |
   |---|---|
   | `PreToolUse` | `planned` |
   | `PostToolUse` | `confirmed`, chained to the planned record |
   | `PostToolUseFailure` | `failed`, chained to the planned record |
   | `PreToolUseResult` with a denial | none if the call already has its planned record, which then stands alone; otherwise the planned record. A denial that fits more than one open call, or one an `unresolved` outcome named, writes no record and is not counted as missed |

   `confirmed` and `failed` are goose's report of the call. They are not an
   independent check of what happened.

   **A call you decline in goose's own approval prompt** never runs, and what the log
   holds depends on your goose version:

   | goose | Records for a declined call |
   |---|---|
   | 1.59.2 | none: goose sends no hook event, and nothing is counted as missed |
   | 1.60.0, 1.60.2 | `planned` only |
   | 1.61.0, 1.64.0 | `planned`, then `failed`, although the tool never ran |

   This is for a call the recorder records in the ordinary way, not one it skips or leaves to
   seal itself (see [Which calls are recorded](#which-calls-are-recorded)). These are the
   versions tried. From 1.60.0 goose runs `PreToolUse` when the model asks
   for the call, before the prompt; 1.59.2 runs it after you allow the call. A denial by
   another plugin's hook is a different path: it is the `PreToolUseResult` row above.

   **A planned record standing alone does not say why.** The log cannot tell a denied
   call, or on goose 1.60 one you declined, from one whose outcome was lost or one that
   is still running. A denial is not
   marked, also when the denial is the first this hook hears of the call and it seals
   the planned record then.
2. **Pairing only when one call fits.** goose sends a `tool_call_id`. An outcome is
   chained to the open planned record with the same session, id, tool and input. When
   there is an id, input is not compared if one of the two messages carries none. When two open calls fit, the
   outcome is sealed unchained as `unresolved`, naming the candidates. When none fits, usually because its start was missed, it is `unmatched`.

   **After an `unresolved` outcome, the calls it named stay in doubt.** Any of them may be
   the one that ended. Say a host sends no call id, and calls A and B, with the same tool
   and input, are both open. A's outcome is `unresolved`. If an identical call C then
   starts, B's outcome fits A, B and C, so it is `unresolved` too and is not chained to C.
   Identical calls in that session pair again once as many outcomes have arrived as there
   are calls in doubt. If one of those outcomes never arrives, because it was lost or the
   call was denied, they stay `unresolved` for the rest of the session, or until that
   input has not been seen for seven days.

   **A start the recorder does not know of can still lead to a wrong pairing.** The start
   may have been missed, the run may have stopped after sealing the planned record and
   before saving its own state, or another hook may have denied the call first. If an
   identical call with the same id, or with no id, is open then, the unknown call's outcome
   or denial counts as the open call's. That call's own outcome can then be chained to a
   later identical call. The same can happen with a host that sends no call id and gives the
   input in only one of a call's messages.
   A call's planned record and the outcome chained to it share one `action_id`, a random
   value. An `unresolved` or `unmatched` outcome has its own, and so has the outcome of a
   call that started before you updated from v0.1.35 or earlier: follow
   `chain.parent_capsule_id` there, as in all older records.
3. **Digests, not content.** Arguments, results and error text go in as digests. The
   tool name and call id go in as they are when they look like
   identifiers, and as digests when they do not. A digest of a short or guessable
   value can still be worked out by trying values.
4. **No session id.** Hook records do not contain goose's session id, or a value derived
   from it. It stays in local state, where it pairs a call's start with its outcome. A
   call id or tool name that contains the session id is left out.

   **Records made by capsulectl v0.1.35 or earlier contain the app's session id in their
   content. If you share that content, the id goes with it.** They stay as they are and still
   verify.
5. **A count of what was missed.** An event whose recording failed leaves a marker, and
   the next record carries the count as `missed_events`. If goose itself had to kill the
   hook, the marker is counted once it is two minutes old. If no call follows, goose's
   session-end event seals the count. If goose sends none, or the marker is still too
   young then, the count waits for the next recorded call with this profile.

## Which calls are recorded

The [two-signal rule](../whats-consequential.md): changes are recorded, plain reads are
skipped, and unknown counts as a change. goose's hook message does not carry a tool's
MCP annotations, so the recorder skips only:

- goose's built-in `tree` and `analyze`, which goose itself annotates as read-only
  (`read_only_tools` in `host.json`). goose sends its own tools under these bare names, so
  `developer__tree` would be another extension's tool and is recorded;
- tools you name with `--read-only-tool`, by their exact name.

Every shell call is recorded, `ls` included, because a line of text cannot show that it
only reads. The hook cannot tell that a read touched sensitive data. To record every
call the hook sees, reads included, add `--record-reads`.

**An action that seals itself is recorded once.** A shell call that is exactly one
`capsulectl record action` or `capsulectl publish` command adds no second record when the
record it printed is in this log and, for `record action`, names the same command. For a
tool that seals its own calls somewhere else, such as a server using `@emitter.tool()`,
name it with `--self-sealing-tool`. Its successful calls are then left to it, and its
failed and denied calls are recorded here. The exception is an `unresolved` outcome: it is
recorded here even if the call sealed itself.

## If the recorder fails

**By default the tool call goes ahead.** goose reads exit status 2 from a `PreToolUse`
hook as a denial, and both `capsulectl` and some shells use 2 for their own errors. So the
plugin turns every failure into status 1, which goose treats as a failed hook and lets
pass. Keep the `|| exit 1` if you edit the command.

To stop the call instead, change `"on_failure": "allow"` to `"block"` under `PreToolUse`
in the plugin's `hooks/hooks.json`. A missing `capsulectl` or a mistyped profile then
blocks every tool call, reads included.

## Network behavior and added delay

`capsulectl hook` uses no network. It refuses a profile whose store is on a database
server, and it contacts no witness. Checkpoint and witness the log separately, with
`capsulectl cll checkpoint`.

goose waits for each hook. Time added to one successful tool call (three hook runs:
before, decision, after), measured by running the plugin's script outside goose, on an
Apple M4 that was also doing other work, 30 calls per row:

| Store | Records already in the log | Median | Second slowest of 30 |
|---|---|---|---|
| sqlite | 0 | 83 ms | 93 ms |
| sqlite | 10,000 | 93 ms | 97 ms |
| jsonl | 0 | 83 ms | 88 ms |
| jsonl | 10,000 | 142 ms | 184 ms |

Use sqlite for a long-lived log: a jsonl log is read in full on every run. Calls goose
runs in parallel queue for the log, so each can wait for the others. A hook run gives up
5 seconds (`--timeout`) after its setup, which is reading the profile and `host.json`, plus
250 ms to finish a write under way. That holds also while another program is writing the
store. goose's own limit is the 10 seconds set in `hooks.json`. Keep `--timeout` well
under that. Both are per run, and one call has three.

## What it does *not* do

- **It does not prove that every action was recorded.** An event goose never sends, or a
  hook that was turned off, leaves no record and no count. `missed_events` covers only
  hook runs that started and did not finish, and an event whose marker could not be
  written is not counted.
- **The count can be too high.** It includes an event that is in the log after all when
  the run was killed or ran out of time just after sealing, when the store reported an
  error for a write that went through, or when the run was paused for over two minutes and
  then finished. A run that dies after sealing a count and before clearing it leaves the
  same events to be counted again.
- **It does not protect the log from the agent.** An agent with a shell runs as you, so it
  may be able to reach the signing key, the log, the recorder's state and the hook
  settings. A witnessed checkpoint helps show that history was rewritten afterwards. It
  does not show an action that was never recorded.
- **It does not see inside a call.** A shell call is one record, whatever the command goes
  on to do.
- **It does not see what goose does not send to hooks**: tools run by the model provider
  (such as `claude-acp`), a recipe's final-output tool, calls goose rejects as malformed or
  unknown, and on goose 1.59.2 a call you decline in the approval prompt.

## Add it yourself

You need a `capsulectl` that has the `hook` command, and a goose that sends
`tool_call_id` and `PreToolUseResult`, with a provider whose tools goose runs itself. The
[transcript](../../examples/goose-hooks-capsule/TRANSCRIPT.md) was run with goose v1.64.0
and a scripted model. For declines in the approval prompt to be recorded at all, use
goose 1.60.0 or later.

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
# 1. A profile with a key and a local store
mkdir -p ~/.capsule && chmod 700 ~/.capsule
capsulectl key generate --output ~/.capsule/goose.key      # prints the public key
capsulectl profile create --name goose --type sqlite \
  --sqlite-path ~/.capsule/goose.db --namespace goose --log-id goose \
  --operator "your-team" --signing-key-file ~/.capsule/goose.key \
  --trusted-key PUBLIC_KEY_HEX
capsulectl store init --profile goose

# 2. The plugin, for every project (or <project>/.agents/plugins for one)
mkdir -p ~/.agents/plugins
cp -R examples/goose-hooks-capsule/capsule-hooks ~/.agents/plugins/
```

The word after `record.sh` in `hooks/hooks.json` is the profile name. Recorder options go
after it, before `|| exit 1`, on every event's command alike:

```json
"command": "sh \"${PLUGIN_ROOT}/record.sh\" goose --read-only-tool github__list_issues || exit 1"
```

Install it once. goose runs one copy of a plugin folder name, but a second copy under
another name records every call twice, and then no outcome can be paired.

## Or tell your coding agent

> Set up the goose hook recorder from capsule-evidence's `docs/adapters/goose-hooks.md`.
> Create a sqlite `capsulectl` profile named `goose`, copy
> `examples/goose-hooks-capsule/capsule-hooks` to `~/.agents/plugins/`, and leave
> `on_failure` as it is. Don't print the signing key. Show me each command before you run it.

## Verify after a goose session

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl cll list --profile goose
capsulectl verify --profile goose
capsulectl get --capsule-id CAPSULE_ID --profile goose
```

`cll list` gives the capsule ids and `verify` checks them. Neither shows what a record
says: `get` does, with the tool in the payload and `planned`, `confirmed` or `failed` in
`capsule.effect.status`.

`verify` does not check the stored times, such as the `appended_at` that `cll list` prints:
one that was altered still passes.

## Turn it off

Add `"disabledPlugins": ["capsule-hooks"]` to `~/.config/goose/settings.json` and restart
goose. If you have no such file, create it with exactly this:

```json
{"disabledPlugins": ["capsule-hooks"]}
```

You can delete the plugin folder after that. The rest stays: the records, the signing key
(`~/.capsule/goose.key`), the database (`~/.capsule/goose.db`), the profile and the
recorder's state (`~/.local/state/capsule/hook/goose`, or under `$XDG_STATE_HOME` if you
set it). `capsulectl profile retire goose`
renames the profile and deletes nothing.
