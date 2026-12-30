# capsulectl plugins: the `cli-plugin/v1` contract

This document is the whole contract. A third party writing a `capsulectl`
plugin needs nothing else -- not `capsule-engine`, not any other repository. The
plugin boundary is deliberately narrow: **base verbs work against any
service, carry no account logic, and a plugin can extend the surface but can
never change what a core verb -- especially `verify` -- says.**

Where a plugin of your own plugs in, before an action and after the work, is [EXTENSION-SEAM.md](EXTENSION-SEAM.md); both points use contracts already in this repository.

## What a plugin is

A plugin is a single executable file named `capsulectl-<name>` on one of the
trusted discovery roots below. `capsulectl` discovers it, runs a handshake,
and if the handshake passes, wires `<name>` up as a top-level subcommand that
execs the launcher with the remaining CLI arguments passed through unchanged.

A launcher gets there by an operator copying it onto a root, or by
`capsulectl plugin install` (see "Installing plugins" below), which places it
on the per-user root. There is no enable/disable state: a launcher on a
trusted root is the whole of a plugin's installation.

## Discovery roots

`capsulectl` scans, in order:

1. `/usr/local/lib/capsulectl/plugins`
2. `$HOME/.local/lib/capsulectl/plugins`

An earlier root shadows a later one: for a name, the first launcher, in root
order, that passes the trusted-path check and the handshake is the plugin, and
a later launcher of the same name is never handshaked. A launcher that is
refused or fails the handshake is listed as such and shadows nothing. A page
builder is told of it too: `presentation build` and `list` report it under
`plugins_refused` with reason `launcher_refused`, unless another root's
launcher serves the name.

Both roots can be replaced entirely by setting `CAPSULECTL_PLUGIN_ROOTS` to
one or more paths, separated by the platform's `PATH` list separator (`:` on
Unix). This is for tests and unusual deployments; it replaces the default
roots, it does not add to them.

## Trust: what a launcher must look like before it is even handshaked

Before `capsulectl` will run `cli-plugin-metadata` against a candidate, the
launcher's path must pass every one of these checks (Docker's plugin
discovery model is the reference):

- It resolves (after following symlinks) to a path **inside** one of the
  trusted roots. A symlink cannot be used to redirect discovery to a target
  outside the roots.
- The resolved target is a regular file.
- Walking from the resolved file up to (and including) the trusted root it
  matched, every directory and the file itself is:
  - owned by the current user or by root, and
  - not group-writable and not other-writable.

  The system root's parents are not walked: they are system directories.
  The per-user root's are, because `~/.local` can be group-writable or a
  symlink into a shared directory. Every directory a name is looked up in
  while `$HOME/.local/lib/capsulectl/plugins` resolves from `$HOME` is
  checked with the same rule, including those inside each symlink's target
  (every hop of a chain), along with the resolved root and the parents of
  each up to `$HOME` (up to `/` for one outside `$HOME`; a root-owned sticky
  directory such as `/tmp` is accepted there). Each symlink followed must
  be owned by the user or root, since in a sticky directory a link stays its
  owner's to repoint. `$HOME` itself is checked; its parents, and the
  directories a symlinked `$HOME` passes through, are not: they are the
  account's, as the system root's parents are the system's. No group
  is exempt, not even the user's own: a group's name or id says nothing
  about who else belongs to it. On stock Ubuntu (umask 002) that means a
  one-time `chmod go-w ~/.local ~/.local/lib ~/.local/lib/capsulectl`, which
  `plugin install` does itself (below); a refusal names each directory and
  the `chmod` that fixes it.
- The symlink hops on the launcher's own path below its root are checked
  the same way. The walk above follows only the resolved path, so a
  directory holding a hop off that path (`R/capsulectl-x` -> `R/a/link` ->
  `R/b/x` leaves `R/a` off it) is checked here: every directory a name is
  looked up in from the root down, and the owner of every link followed.
  Inside the root the strict rule applies; outside it (a hop through
  another directory), a root-owned sticky directory is accepted.

A launcher that fails any of these checks is skipped during discovery: it is
never wired up as a command, and `capsulectl plugin ls` lists it under
`refused` with the reason. This is re-checked again at dispatch time, immediately before
exec, so a launcher swapped out between discovery and invocation is still
caught.

**What runs is what was checked.** The handshake, dispatch and the rules
checker execute (or read) the resolved path the checks judged, never the
name the launcher was found by. A symlink on that name swapped after the
check reaches nothing that runs. argv[0] is still the name it was found by;
a shell-script launcher's `$0`, which is the path the kernel executed, is
the resolved path.

## The handshake

`capsulectl` runs `<launcher> cli-plugin-metadata` with a 15-second timeout,
the launchers of one folder at the same time, and expects exactly one line of
JSON on stdout. A launcher that does not answer in time is stopped and refused
as any other that fails; a command that needs it then has `retryable` true,
since a busy computer can be the cause.

```json
{
  "name": "example",
  "vendor": "Example Org",
  "version": "1.2.3",
  "plugin_api": "cli-plugin/v1",
  "subcommands": ["do-a-thing", "do-another-thing"]
}
```

| Field         | Required | Meaning                                                            |
|---------------|----------|---------------------------------------------------------------------|
| `name`        | yes      | Must equal the launcher's filename with the `capsulectl-` prefix stripped. A mismatch is a handshake failure. |
| `vendor`      | no       | Free text, shown in `capsulectl plugin ls` and in the command's `--help`. |
| `version`     | no       | Free text, shown in `capsulectl plugin ls`. |
| `core_version` | no      | Free text. The capsulectl release a plugin that embeds the core's code was built against, which the version check below compares. A plugin without it is not checked, and its `version` is never read as one. |
| `plugin_api`  | yes      | Must be exactly `"cli-plugin/v1"`. Any other value (including a newer or older version string) is a handshake failure -- there is no negotiation. |
| `subcommands` | no       | Free text list, shown in the command's `--help` as a hint; `capsulectl` does not parse or validate it. |
| `verbs`       | no       | The verbs the plugin adds to the core's: `["check"]` (see [A plugin's verb](#a-plugins-verb)). A plugin built on the host package sets `PluginMetadata.Verbs`. |
| `history_checkers` | no  | The History card tokens the plugin checks for `verify --history`: `[{"token": "standard_history/1"}]` (see [History checkers](#history-checkers)). An older capsulectl ignores it. A plugin built on the host package sets `PluginMetadata.HistoryCheckers`. |
| `wording`     | no       | The plugin's own built-in wording pack, an `aac.wording-pack/v0` object in the core's locale that holds no key of the core's pack. `profile update --wording` and `doctor` read it for a profile whose log the plugin keeps (see below); discovery and dispatch ignore it. A plugin built on the host package gets it from `cli.RegisterWording`. |
| `ledger_offline` | no    | A boolean. `true` is the plugin's own word that it never reads or writes a profile's log: it works only on the files it is given. Only the exact name `ledger_offline`, given once, counts; a repeated or differently cased member is no declaration. Without it (absent, `null` or `false`) a plugin is refused on a read-only ledger profile, before it runs. The core does not check the declaration: the refusal stops a mistaken command, not a hostile plugin. Any other value type is a handshake failure. An older capsulectl ignores it. A plugin built on the host package sets `PluginMetadata.LedgerOffline`. |

A launcher that does not exit zero, does not answer within the timeout,
does not print valid JSON, prints a `plugin_api` other than
`cli-plugin/v1`, or prints a `name` that does not match its own filename is
refused: it is not wired up, `capsulectl plugin ls` lists it under `refused`
with the reason, and discovery moves on to the next candidate. Discovery
deduplicates on the filename, so a refused launcher never shadows a valid one
of the same name on a later root.
There is no partial credit and no "wired up but broken" state.

## Dispatch

A launcher that passes discovery and the handshake is added as a top-level
`capsulectl <name>` command. `capsulectl` does not parse any flags for it:
every argument after `<name>` is passed straight through as `argv` to the
launcher, along with the parent process's stdin/stdout/stderr and an
additional environment variable, `CAPSULECTL_PLUGIN_API=cli-plugin/v1`, so a
launcher can assert at runtime which contract version invoked it, and
`CAPSULECTL_BIN`, the path of the `capsulectl` that invoked it (symlinks
resolved), unless the caller's environment already sets it to a value. A launcher that
calls core back uses that path rather than a bare `capsulectl`, which is not
on PATH on every host (a hosted chat never has `~/.local/bin` on it).

The launcher's exit code is propagated as `capsulectl`'s own exit code, and
`capsulectl` prints nothing of its own after a launcher that failed: the
launcher has said why on stderr.

### What a command tells the user: `voice` and `say`

Every result object a command prints carries, beside its own fields, what
an agent says about it (capsule-cli#345). A plugin's commands declare it
the same way, in their own output; `capsulectl` passes a plugin's stdout
through and adds nothing to it.

- `voice`: `silent` (on the record, say nothing), `line` (say `say`), `ask`
  (a card: `ask` holds its tag, question, facts, reasons and options; `say`
  is the same card as text), `report` (say `say`; `attach` names the page to
  send after it) or `error` (say `say` and stop; `hold` is `true`).
- `say`: one string, lines joined by `\n`, spoken verbatim. It never holds
  an id, a digest, a rule id, a flag or a UTC time.
- Words come from a wording pack in the published `aac.wording-pack/v0`
  format: the built-in packs, or the pack a profile pins with
  `profile update --wording FILE`. The built-in words are the core's neutral
  pack plus the plugin's own pack, which a plugin adds to its process with
  `cli.RegisterWording` (once, before anything speaks) and which its
  handshake carries as `wording`. A pinned pack should hold every key of the
  core's pack and, for a profile whose log a plugin keeps, every key of that
  plugin's pack: one pack is never mixed with another. A pinned pack that is
  missing, changed or incomplete, or whose `card.terms.*` entries are blank
  or don't use exactly the built-in placeholders (so a card could hide a term
  a yes agrees to), whichever pack holds them, is not used: the whole
  built-in pack speaks, the result carries `"wording": "built-in"` and
  `doctor` names the problem. `profile update --wording` refuses a pack whose
  `card.terms.*` entries could hide a term, and refuses to pin when the
  plugin is not installed. A pack that only lacks keys (a plugin built before
  a key was added) is pinned, so the older plugin keeps installing: the
  output carries a `wording_notice` naming the missing keys and saying the
  profile uses the built-in wording for everything, not just the missing keys, until the pack is updated, and
  `doctor --install-check` adds the same line to `warnings` (not `issues`:
  `ok` and the exit code are unchanged). `doctor` checks a pin the same way;
  with the plugin gone it reports the pack the core's commands still speak
  and a `notice` that the plugin's keys were not checked.
- A failed command that printed nothing gets one error object on stdout
  from the binary that ran it, after the usual stderr line, with the same
  exit code. When stdout is a terminal the object is left out: it is for a
  program reading stdout, and the person has the stderr line. `capsulectl` never writes one for a launcher that ran. A
  result object with no `voice` comes from a plugin that predates this
  contract.

`--profile` reaches a launcher wherever it is written. Given after the
plugin's name, it is one of the launcher's own arguments. Given before it
(`capsulectl --profile a deal list`), it is passed through too, ahead of the
remaining arguments, and the profile it names is also set as
`CAPSULECTL_PROFILE` in the launcher's environment. A core command the
launcher runs back without `--profile` uses `CAPSULECTL_PROFILE`, so it acts on
the same profile; a `--profile` it does pass wins. When `--profile` is given
both before and after the plugin's name, the later one wins, as it does for
any repeated flag.

## Installing plugins

```
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl plugin install deal book --release actionstate/v0.44.0
capsulectl plugin install --all --release actionstate/v0.44.0
capsulectl plugin install ./capsulectl-x    # a launcher file (an operand containing /)
capsulectl plugin remove NAME
```

Both manage only the per-user root, `$HOME/.local/lib/capsulectl/plugins`. A
system-wide plugin stays an operator step. Windows is out of scope: plugins,
their trust checks and these commands are Unix-only.

**Who may run them.** They refuse to run through `sudo` (`SUDO_UID` set) or
as anyone other than the owner of `$HOME`. Root installing into its own home
is fine. For these two commands `capsulectl` skips plugin discovery, so no
installed plugin runs before their checks. With `CAPSULECTL_PLUGIN_ROOTS`
set, the list must contain the per-user root.

**The path check.** Install also runs the trust walk's per-user root
check above, and checks more. Before it writes or runs anything, it resolves
the path once and checks every component of the resolved path from `/`
down: each must be owned by the user or root and neither group- nor
other-writable. The only exception is a root-owned directory with the
sticky bit set (`/tmp`), as in the per-user root check, never for the walk
from a launcher up to its root. A symlinked `~/.local` is
judged by where it leads. Before checking, install heals the path as the
cadence and `doctor` do (below), over the existing part of the path from `/`
and every directory the walk looks a name up in so far; if any of them
cannot be healed, it changes none. Its output then carries
`plugin_root_healed`, in `doctor`'s `user_root` shape, naming each directory
with its mode before and after. Anything the heal leaves is refused: one
refusal lists every failing component and the fix, why the heal did not
apply, each chmod that failed and why, and which directories install had
already tightened, since those stay so (as when install fails later for
another reason).
From then on install and remove use only that checked canonical path: to
open the root, to run the handshake, and to inspect other roots' launchers.

**When a host loosens the chain again.** Some hosts reset these modes later:
a hosted VM replacement recreates the home as `2770`. The walk then refuses
every plugin in the per-user root. Two commands put back the `chmod go-w`
that install required: `cll checkpoint cadence`, when it finds no deal
plugin to run because the per-user one is refused, and `doctor`. They (and
`plugin install`, above) act
only when every refused component is a directory owned by the process's
user, at or under `$HOME`, not sticky, whose only fault is group or other
write; when the per-user root resolves and is a plugin root (install,
which creates the root, needs only the existing part of its path); and, as
root,
when `$HOME` is at least two levels below `/`. A setgid directory heals
only when the process is root or in the directory's group, since otherwise
the kernel drops setgid on chmod. They open each directory without
following a link at any level and recheck it before changing it, and
remove only the write bits. If the kernel still drops setgid (a root
without `CAP_FSETID`), the line lists that directory under
`setgid_dropped`: files created in it then take the creator's group, not
the directory's. Anything else stays refused as before. The walk itself is
unchanged and still judges every plugin run.

The cadence writes one JSON line to its log before it runs the tick:
`plugin_root_healed` names each directory with its mode before and after,
or `plugin_root_heal_failed`. When the deal plugin was not run, it writes
`plugin_unavailable` (not found, or refused). When it was started and then
killed, or could not be started, it writes `plugin_stopped`, and that tick
may have done part of its work. Each carries the message stderr shows.
`doctor` reports the outcome as `plugins.user_root`,
and `doctor --install-check` as `user_root`: `ok`, `absent`, `healed` or
`refused`. A refusal there adds no issue of its own; the plugin check
fails when the profile's plugin is the one refused.

**The person's answer about these folders.** Before any other plugin command
the program closes the folders itself only when the person has said yes to each
one. When the deal plugin, or any other in the per-user root, is refused only
because folders under the home are writable by others, and every one of them
has a saved yes, it removes group and other write (under the limits above),
prints one line per folder changed on stderr, and runs the command:

> Other accounts on this computer could change files in `<folder>` again, so I
> removed their write access, as you agreed.

A folder with no answer: nothing is changed, and the refusal asks "May I remove
their write access, now and again later if the setting comes back? Nothing else
about them changes.", names every open folder
and the command that saves the answer, and ends with the usual refusal and fix.
`capsulectl check`, a plugin's verb, is not there
while its plugin is refused: see [A plugin's verb](#a-plugins-verb).
If the system also drops a folder's setgid
bit, the line says so. A saved answer file that others can read or write, that
another account owns, or that is not as this program writes it, closes nothing on any path: the refusal names the file,
and saving the person's answer again replaces it (keeping only the noes it
held). If the file is too broken to read, an earlier no in it is lost.
A saved no: the program stays stopped and says so, and `doctor`, `plugin
install` and the cadence leave the folders as they are too. When a closing
fails for any folder, nothing is run.

`capsulectl plugin folders` lists the open folders and the saved answers.
`--allow DIR` and `--deny DIR` (each repeatable) save the person's answer (a
folder named by both saves nothing) and
change no folder; the last answer for a folder wins. Save only what the person
themselves answered. `--allow` takes only a folder that is the home or inside
it and owned by the user. The answers are kept in
`$XDG_CONFIG_HOME/capsule/folder-access.json`, readable by the user alone.

Closing a folder does not show that nothing was changed while it was open. The
rules-check program is still compared with the one that was set up before it
runs.

**Install from a file.**

1. Missing directories of the root are created one at a time, 0755.
2. The file is copied into the root under a temporary name discovery never
   runs (`.install-*`), and its handshake runs.
3. The name it reports must match `^[a-z][a-z0-9-]{0,62}$` and must not
   be a core command.
4. A plugin that declares a `core_version` has it checked (see "Versions").
5. If an earlier root holds a launcher of that name that discovery would
   accept, install refuses (exit 5), because that one would still run. A
   launcher there that sits on an unsafe path is never run, and is reported
   as a possible shadow. One the walk refuses does not shadow.
6. The temporary file is renamed over `capsulectl-<name>`. The rename is
   the commit point. If the directory cannot be synced afterwards, install
   says so ("durability not confirmed") rather than reporting a refusal.

Any refusal before the rename leaves the destination unchanged and removes
the temporary file. A killed install can leave a `.install-*` file behind.
It is never run, and `plugin ls` lists it under `interrupted_installs`; a
`.install-*.d` directory may hold the files a killed release install had
replaced, under `.old`.

**Install from a release.** `plugin install NAME... --release TAG` (or
`--all`: every plugin the release has for this machine) needs no `gh`. It
reads the release over HTTPS from GitHub, with no account or token.

1. **Who signed.** One publisher is accepted: repository
   `action-state-group/actionstate`, workflow `.github/workflows/release.yml`,
   for exactly the tag asked for. `--signer-repo` and `--signer-workflow`,
   only together, name another; nothing downloaded can. The output gives the
   identity as `accepted_identity`.
2. **What is checked.** `pairing.json`, every plugin and every archive must
   be covered by a Sigstore build attestation from that identity, with a
   transparency log entry, verified against the trusted root from Sigstore's
   own repository (cached under the user cache directory). The attested
   commit must be the one `pairing.json` names and the one the tag points at
   now. Each file must also match `pairing.json` and `SHA256SUMS`. There is
   no checksum-only fallback.
3. **The core release.** On a release capsulectl, a release built for
   another one is refused before any plugin is downloaded, unless
   `--allow-version-mismatch`. A development capsulectl does not check it.
4. **What is installed.** The named plugins, then from the release's
   archives the presentation files their handshakes name, and nothing else.
   An archive entry that is a link, or would land outside the folder, refuses
   the install. A file a plugin names and no archive has is listed as
   `missing_presentation_files`: the plugin's commands work without it. For
   the actionstate plugin, on releases up to 0.44.0, the output also names the
   command that writes it, `capsulectl actionstate presentation install`.
5. **All or nothing.** Every file replaces the old one only after everything
   passed, and a failure puts the old ones back; if one cannot be put back,
   the error says where the previous files are kept. Each file is replaced in
   one step, but a command started meanwhile can see some plugins new and
   some old. A run that is killed in the middle leaves some of each: run the
   install again. The files it had replaced are in `.install-*.d/.old` in the
   plugin root. A machine that loses power in the middle is not covered.

`plugin install` and `plugin remove` hold one lock in the plugin root, so two
runs never change it together.

**No install by name alone.** Without `--release`, `plugin install NAME`
refuses: a plugin ships from its own release, not capsulectl's.

**Remove** deletes `capsulectl-NAME` from the per-user root if it is a
regular file. It leaves a `capsulectl-NAME.d/` presentation directory in
place, and reports which launcher, if any, dispatch would now select from
another root.

### Versions

- The handshake's `version` stays free text on the wire.
- **Plugins that embed the core.** A plugin built from this repository's host
  package carries the core release it embeds, its `core_version`, which is
  expected to equal the core's. A plugin that declares none is not checked:
  - `plugin install` refuses a mismatch on a release core unless
    `--allow-version-mismatch` is given.
  - A development core does not check it.
  - Dispatch, on a release core, prints a one-line warning naming the
    launcher and how to update it, then runs the command.
  - `doctor --install-check --profile P` fails when the plugin P needs is
    missing or mismatched.

## Plugins that keep a profile's log

The core (capsule-cli#236, #428) keeps no deal store. It can keep an evidence
store of its own (`--log store`, on this module's neutral `go/store`), which an
implementer does not need in order to conform. A plugin can keep a profile's log instead, built and released from its own
repository (capsule-cli#326); the evidence book plugin and the deal plugin are
the ones the company ships. Each release publishes the plugins' binaries,
`SHA256SUMS` and a build attestation from that repository's workflow. A
binary is built against one capsulectl release, which its handshake reports as
`core_version` (see "Versions"). Download the one built for your capsulectl,
check it, and install the downloaded file, such as `capsulectl plugin install
./capsulectl-<name>-<version>-<os>-<arch>`. Install names the plugin by its
handshake, not by the file name.

A plugin that changes a profile holds the profile lock around the read and the
write: `cli.LockProfiles`, `cli.LoadProfile`, the change, `cli.SaveProfile(p,
true)`, release. Without it a change made by another run at the same time, a
removed trusted key included, can be written over.

A plugin is a whole `capsulectl` command tree with its own commands
added, so the core can hand it a core command it cannot run itself:

- **A profile's log has one owner**, declared in the profile as `log: cll`
  or `log: <plugin>` (`profile create --log`), and never changed afterwards;
  a jsonl profile with a `log_id` must say which. The plugin name is any plugin name that is not a core
  command; a jsonl profile with a `log_id` (a log the plugin keeps itself) or
  a sqlite profile with a namespace (a store the plugin writes and the core
  only reads) can name one. A plain profile (mysql, a sqlite profile that
  names no plugin, or a jsonl profile with `log: cll`) keeps a CLL the core
  writes, checkpoints and bundles with no plugin. When a plugin keeps a
  jsonl profile's log, the core runs `publish`, `cll list|append`,
  `cll checkpoint create|status|publish`, `store init` and
  `bundle|disclose|permalink` on it in the plugin the profile names, with the
  same arguments. A profile saved before the field, with a `log_id` and no
  `log:`, has no declared owner: its commands stop with the one-command fix,
  `capsulectl profile update --profile NAME --log <cll or the plugin>`. A
  plugin serves its own profiles in its own process by registering a
  `LogBackend` for its name (`cli.RegisterLogBackend`). Without the plugin
  those commands refuse and say which plugin to install.
- `bundle`, `disclose` and `permalink` read no flag before they know whose
  log the selected profile has: if a plugin keeps it and this process does not
  serve it, the whole command line goes to that plugin, so the plugin's own
  flags reach it. A sqlite profile with a namespace can name its plugin in
  `log:` too (the plugin writes that store; the core only reads it). In its
  own process a plugin adds those flags with `cli.ExtendBundle` and mounts a
  command under a core one with `cli.GraftCommand`.

  These two are a Go API of the host package, outside `cli-plugin/v1`. A
  `BundleExtension`'s `Flags` must skip a flag the command already defines
  because defining one twice panics. Its `Run` runs
  after the flags are parsed and before the command's own checks, and the
  first extension that reports the command handled ends it. Its `Page` builds
  the page `--html` writes (the presentation plugin registers one); a process
  that registers none forwards every `--html` line on a core-kept profile to the
  `presentation` plugin, so a plugin that embeds the core needs no renderer of its
  own, and a profile whose log or store a plugin keeps is never forwarded
  (its owner answers). `PluginMetadata.OwnCommandsOnly` lists only the
  plugin's own commands in its help; the embedded core commands still run
  on a line the core forwarded. `GraftCommand`
  takes a function that builds the command, called for each tree the process
  builds (a command keeps the flag values of its last run), replaces a child
  of the same name, needs a non-empty path of core commands,
  and panics on a path that names none. `bundle --profile <p> --help` shows
  the core's help, without a plugin's flags.

- **A store a plugin owns is written by that plugin only.** The plugin opens
  it with `cli.OpenOwnedTarget`, passing a `PluginStoreWriter` that names the
  plugin and reports whether it still holds the store's writer lock (a store
  marked for another plugin is refused before anything is written), and records its ownership
  with `Target.MarkOwned` (or `cli.MarkStoreOwned` on a sqlite handle it
  already holds) on its writable paths (never on a read). A store
  carrying that marker, or the older deal store marker, is refused by every
  core write verb whatever the profile says; the core reads it. The older
  marker records no owner, so it only refuses writes (and a `bundle`, which
  would read the store without the owner's rules for what a copy may carry); it is the one
  compatibility exception to the core knowing no plugin's stored data, and not
  a precedent for a second. `profile create` and
  `update` refuse a `log:` that disagrees with the owner the store records;
  `update` may bring a profile in line with it.

This hand-over is the one place the core calls into a plugin for a core
verb, with one more exception: `bundle --html` and `disclose --html` (a page) go
to the `presentation` plugin, the page renderer, on the raw command line and
before anything is read, written or recorded (`routeToPresentation`). Otherwise it
goes only to the plugin the selected profile names. The core finds it
as it finds any plugin, by name on a trusted root, with no vendor check: the
trusted roots' ownership and permission checks are what keep a lookalike
out. `verify` and `countersign verify` are never handed over.

A plugin builds against the core's host package,
`github.com/action-state-group/capsule-evidence/capsulectl/cli`, required at a
capsulectl release (the module's tag `capsulectl/vX.Y.Z`): build it in its own
repository, or install its release assets. Plugins written before the core
moved to this repository require the same package under the old module path,
`github.com/action-state-group/capsule-cli/cli`, at a release up to
the last one published there; they keep building against that release and
switch to the new path with their next release.

## A plugin's verb

A plugin with a `check` subcommand may declare `"verbs": ["check"]` in its
handshake (`PluginMetadata.Verbs`). When exactly one installed plugin does,
`capsulectl check ARGS` runs that plugin's `check ARGS`, and the first screen
of `--help` lists `check` and names the plugin. When more than one declares it,
`capsulectl check` is refused and names both. A plugin whose launcher is named
`capsulectl-check` still answers `capsulectl check` itself; another plugin's
declaration does not take it. The member is read by its exact name: repeated,
differently cased, or not an array of strings refuses the handshake. A value
the core does not know is ignored, and no plugin can claim `record`, `ask`,
`verify` or `show`. An older `capsulectl` ignores the member.

`capsulectl check` exists only while that plugin is accepted. While it is
refused over folders the person has agreed to close, run `capsulectl <plugin>
check ARGS` once: that closes them, and `capsulectl check` works again.

## Help groups

`capsulectl --help` shows only the first screen: the verbs (`check` among them
when a plugin declares it, see [A plugin's verb](#a-plugins-verb)) and the set-up
commands. `capsulectl help all` groups every command in the order Check (a
plugin's verb), Record, Ask, Verify, Show, Set up, then Expert for every other
command; nothing is
hidden there and a heading with no command is left out. A discovered
plugin's top-level entry is always under Expert. Its own subcommands are the
launcher's: `capsulectl <name> --help` is passed to the launcher like any other
argument, so the plugin prints that help itself, and the handshake's
`subcommands` stay a hint.

A Go plugin built on `cli.NewPluginCommand` groups its subcommands the same way
by setting Cobra's own `GroupID` field on each one to `check`, `record`, `ask`,
`verify`, `show`, `setup` or `expert`; it does not call `AddGroup`. `NewPluginCommand`
adds the headings that have a visible member, in that order. A subcommand's
group is decided in this order: a parent on which the plugin called `AddGroup`
itself, before passing it in, is left exactly as the plugin set it; otherwise
a subcommand's own `GroupID` wins; a command that replaces or is grafted onto a
core path (`GraftCommand`) without one takes that core command's group (a
grafted `cll append` stays under Record); and any other subcommand of a parent
that has a grouped subcommand goes under Expert. A parent none of whose
subcommands has a group keeps Cobra's plain list. On the tree `NewPluginCommand`
returns, do not add a group ID a core command already has: Cobra appends
groups, so that heading and its commands would be listed twice. Group each command by
what a person does with it: a command whose subcommands serve several verbs
goes under Expert, and its own help is grouped by its subcommands.

```go
history := &cobra.Command{Use: "history", GroupID: "show", RunE: runHistory}
request := &cobra.Command{Use: "request", GroupID: "ask", RunE: runRequest}
ledger := &cobra.Command{Use: "ledger", Short: "Ledger commands"}
ledger.AddCommand(history, request)
root := cli.NewPluginCommand(cli.PluginMetadata{Name: "ledger", Vendor: "ACME"}, ledger)
```

## Reserved verbs

A plugin can never shadow a core verb. `capsulectl`'s reserved names are:

- every core top-level command: `profile`, `key`, `bundle`, `disclose`,
  `permalink`, `countersign`, `store`, `seal`, `get`, `verify`, `publish`,
  `cll`, `plugin`, `doctor`
- cobra's built-ins: `help`, `completion`

If a discovered, handshake-valid launcher's name collides with any of these,
it is silently dropped from dispatch (it still appears, harmlessly, in
`capsulectl plugin ls`, since `ls` only reports what discovery found -- it
does not apply the reservation filter). A launcher whose name contains
whitespace is also dropped, since cobra would otherwise derive its command
name from the first whitespace-delimited token and could collide with a
reserved name that way.

There is also no per-subcommand reservation below the top level: a plugin
cannot register `capsulectl countersign something` or `capsulectl bundle
something` -- a third-party plugin is always exactly one new top-level verb,
dispatched whole to the launcher, which owns everything under it. (A plugin that keeps a profile's log also receives the core verbs of its
profiles.)

## History checkers

One exception to the rule below: `capsulectl verify --history` on a served
`standard_history/1`, `/3`, `/4`, `/5` or `/6` answer hands the card to a checker a
plugin declares, so the donated core names no company property and holds no
company acceptance rule. The core keeps its own signature, binding, derivation
and anchor checks; the checker decides only whether the card is acceptable.

- **Declaring.** The handshake's `history_checkers` lists `{"token": ...}`
  entries, each with that one member and no member repeated (as in the handshake itself). Only the five routed tokens count;
  `standard_history/2` is not routed, and any other token is ignored. An absent
  or `null` member declares nothing.
- **Where it loads from.** Only the built-in plugin roots, never roots
  `CAPSULECTL_PLUGIN_ROOTS` names, because the answer decides ACCEPTED. The core
  scans every launcher there before it deduplicates names, runs the trust check
  again at dispatch, and executes the resolved path that made the declaration.
- **Invoking.** `<launcher> history-check <token>`, the card's octets (the
  envelope's artifact, byte for byte) on stdin, `PATH` and `HOME` only, a 10
  second limit, at most 1 MiB of output. The launcher's own `history-check`
  command is its to implement.
- **Answering.** One JSON object on stdout with exactly these members:

  ```json
  {"schema": "history-checker-result/v0", "decision": "accept", "properties": {"row": "PASS"}}
  ```

  `decision` is `accept`, `refuse` or `not_checked`. `properties` is an object of
  strings (each value a JSON string, valid UTF-8; `null` is refused), possibly
  empty; the core prints it as `history_properties` (left out when empty) and
  names no row. Only `accept` passes. `refuse` is NOT_ACCEPTED with a finding.
- **Not checked.** A `not_checked` answer, a failed or hung or oversize or
  invalid answer, a launcher that lost its trust, a token two launchers
  declare, and a declaration the core cannot read (a malformed entry makes its
  own token unusable; a member or entry that names no token makes all five) all
  leave the card not checked: NOT_ACCEPTED with nothing failed, exit 3, and a
  message that names only the token. It is never accepted: the core has no
  check of its own. A core failure (signature, binding, derivation) stays a
  failure, exit 1, whatever the checker answers.
- **No declaration.** A token no plugin declares is not checked: the core keeps
  no built-in check of a card, so such a card is NOT_ACCEPTED with nothing
  failed, exit 3, as above.

## The rule that matters most: a plugin may never change what `verify` says

(The one exception is a [History checker](#history-checkers), which decides a served History card and nothing else.)

**`capsulectl verify` and `capsulectl countersign verify` are core verbs.
No plugin mechanism can intercept, wrap, override, or post-process their
output.** There is no hook, filter, or middleware point in the dispatch path
above -- a plugin is reachable only as its own separate top-level command
name, and that name is refused outright if it collides with `verify` (or
any other reserved name). Apart from that exception, a plugin cannot make `verify` print something a
plugin computed, cannot suppress a `verify` finding, and cannot inject a
finding of its own into `verify`'s output.

This is a boundary, not an oversight: the base verbs (`bundle`, `verify`,
`countersign request`, `countersign verify`, and everything else in this
CLI) work against **any** service and carry **no account logic**. Anything
that needs account-specific behavior, a private verification policy, or a
company-specific check belongs in the plugin's own top-level verb, which a
caller invokes explicitly and which is visibly separate from the neutral
core's verdict -- never folded into it. A relying party who runs
`capsulectl verify` or `capsulectl countersign verify` is reading this
repository's code and nothing else, regardless of which plugins happen to
be installed on the machine that ran it. (The one exception is the
[History checker](#history-checkers) above: an installed checker in a
built-in root decides a served History card.)

**A plugin that defines an extension reads it in its own verb.** `capsulectl
verify --bundle` lists an extension it does not read as uninterpreted ("Not
checked here: KIND ..."). A plugin that defines such an extension checks it in
its own top-level verb, with the core's assessor around it, through the Go API
`AssessBundle`, `PageGateWith` and `VerifyBundleFileWith`, which take an
`ExtensionReader` factory (`VerifyNarration` gives the verb the same say line).
Two rules keep that boundary: a reader only adds to the core's result (its
witness claim is reported beside the core's, its entries are for kinds the core
does not read, and each carries `read_by`), and the core's own commands never
install one. The API carries agent-action-capsule Go types, so a plugin's
agent-action-capsule version must match the core's.

## Writing a plugin without reading `capsule-engine`

Everything above is the whole contract: name your executable
`capsulectl-<name>`, put it on a trusted root with sane permissions, answer
`cli-plugin-metadata` with `plugin_api: "cli-plugin/v1"` and a `name`
matching your filename, and implement whatever subcommands you want under
that one top-level verb. `capsulectl` never inspects your plugin's
behavior beyond the handshake -- for a third-party plugin there is nothing
else it will call into, and nothing in `capsule-engine` (or any other
repository) that this contract depends on.
