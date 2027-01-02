// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The core keeps no plugin's log (capsule-cli#236, #428). A profile names the
// plugin that keeps its log (Profile.LogOwner); a plugin is a capsulectl binary
// in its own right: the core command tree plus its own commands, built with
// NewPluginCommand. When the core meets a profile whose log a plugin keeps and
// cannot serve it, it runs the same command line in that plugin, which runs it
// with the backend the core lacks.

// ProfileEnv carries the selected profile into a plugin and into every
// command a plugin runs back in the core: `--profile` given anywhere on the
// command line wins over it.
const ProfileEnv = "CAPSULECTL_PROFILE"

// LogBackend opens the logs a plugin keeps for the profiles that name it as
// their log owner (Profile.LogOwner). A plugin registers one for its own
// name (RegisterLogBackend); a core process has none and runs the command in
// the owner instead.
type LogBackend interface {
	// Init creates the profile's book files for `store init`. It signs
	// nothing and opens no book.
	Init(ctx context.Context, p Profile) error
	// Open opens the profile's book for writing and holds its writer lock
	// until Release. artifacts is the profile's artifact store, which holds
	// every published capsule and every record's originals.
	Open(ctx context.Context, p Profile, artifacts ArtifactStore) (OwnedLog, error)
	// List is `cll list` on a book profile: read-only, no lock.
	List(ctx context.Context, p Profile, after, through uint64, limit int, all bool) (entries any, next uint64, err error) //nolint:antislop // exported interface that plugins implement; each backend lists its own entries
	// WitnessStore keeps the delivery state of the book's checkpoints.
	WitnessStore(p Profile) cll.WitnessStateStore
}

// RecordKeyInitializer is an optional LogBackend method for a backend whose
// new store takes a choice of record key: `store init --record-key` reaches it
// as InitWithRecordKey, with a name from RecordKeys, instead of Init. A backend
// without it refuses the flag before anything is created, so a requested key is
// never dropped silently. The backend owns what the key means for a store that
// already exists: it must refuse a key that differs from that store's, never
// switch it. It also prints any creation notice itself (the core prints only
// the command's result), since the notice is the plugin's wording about its key.
type RecordKeyInitializer interface {
	InitWithRecordKey(ctx context.Context, p Profile, recordKey string) error
}

// RecordKeys are the record key algorithms `store init --record-key` accepts.
var RecordKeys = []string{"ml-dsa-65", "ed25519"}

type recordKeyContext struct{}

// withRecordKey carries the requested record key from `store init` to the
// backend call in OpenTarget.
func withRecordKey(ctx context.Context, recordKey string) context.Context {
	return context.WithValue(ctx, recordKeyContext{}, recordKey)
}

// recordKeyFrom is the record key `store init` requested, or "" when none.
func recordKeyFrom(ctx context.Context) string {
	key, _ := ctx.Value(recordKeyContext{}).(string)
	return key
}

// LogIDOwner is an optional LogBackend method for a backend that keeps more
// than one log for a profile. OwnsLogID reports whether logID is one of the
// profile's logs besides p.LogID; VerifyCheckpoint then accepts its
// checkpoints, with the signature, trusted-key and size checks unchanged. A
// backend that declares a log id vouches that it belongs to the profile: the
// core does not check the claim beyond requiring the id to read
// "<log_id>/<suffix>", so a declared id always reads as a child of the profile's log_id. A
// backend without the method, and a process with no in-process backend,
// accept only p.LogID.
type LogIDOwner interface {
	OwnsLogID(p Profile, logID string) bool
}

// underLogID reports whether logID has the form "<log_id>/<suffix>" of a log
// under the profile's.
func underLogID(p Profile, logID string) bool {
	suffix, ok := strings.CutPrefix(logID, p.LogID+"/")
	return ok && suffix != ""
}

// backendOwnsLogID is whether p's in-process backend declares logID.
func backendOwnsLogID(p Profile, logID string) bool {
	if !underLogID(p, logID) {
		return false
	}
	b, ok := backendFor(p).(LogIDOwner)
	return ok && b.OwnsLogID(p, logID)
}

// LogWithholder is implemented by an OwnedLog whose Bundle honors
// LogBundleRequest.Withhold. `disclose --withhold-payload` is refused on a
// log that does not, so a plugin that ignores the field cannot disclose what
// the caller asked to leave out.
type LogWithholder interface {
	WithholdsPayloads() bool
}

// OwnedLog is one open log of a plugin-kept profile.
type OwnedLog interface {
	// Publish seals the request as a capsule of the book, carrying its
	// record header, and commits that capsule as the record itself.
	Publish(ctx context.Context, r Request, key ed25519.PrivateKey) (Publication, error)
	// Append commits a capsule sealed elsewhere (`cll append`), already in
	// the artifact store, by wrapping it in a record.
	Append(ctx context.Context, record artifact.Record) (seq uint64, warning string, err error)
	// Checkpoint cuts a checkpoint; a non-empty service is the witness it is
	// then due for.
	Checkpoint(ctx context.Context, service string) (map[string]any, error) //nolint:antislop // exported interface that plugins implement; the result is the backend's own report
	// Bundle builds an Evidence Bundle and puts it on record.
	Bundle(ctx context.Context, req LogBundleRequest) ([]byte, error)
	Release() error
}

// LogBundleRequest is `bundle`, `disclose` or `permalink` on a plugin-kept
// profile.
type LogBundleRequest struct {
	Root         string
	ClosureDepth int
	Payloads     string
	Suppress     map[string]bool
	// Withhold names records (by capsule_id) whose originals the bundle does
	// not carry; it is set only for a log that implements LogWithholder.
	Withhold        map[string]bool
	Disclose        bool
	AttachOriginals bool
	// DiscloseRootOnly opens the root alone: the records it cites travel with
	// their proofs and nothing of theirs is disclosed. A backend that cannot
	// refuses nothing; the command names what it opened.
	DiscloseRootOnly bool
	ProducerKey      ed25519.PublicKey
}

// logBackends are the backends this process serves, by plugin name. A plugin
// registers its own before building its tree; the core registers none.
var logBackends = map[string]LogBackend{}

// RegisterLogBackend installs the backend that serves the profiles whose log
// the plugin name keeps, in this binary.
func RegisterLogBackend(name string, b LogBackend) { logBackends[name] = b }

// backendFor is the backend serving p's log in this process, or nil when p's
// log is the core's or its owner's plugin runs elsewhere.
func backendFor(p Profile) LogBackend {
	owner := p.LogOwner()
	if owner == "" {
		return nil
	}
	return logBackends[owner]
}

// errLogNeedsPlugin is reached only when a plugin-kept profile gets past the
// delegation below without a backend, which a command must never allow.
func errLogNeedsPlugin(p Profile) error {
	return InputError(fmt.Sprintf("profile %s keeps its log in the capsulectl-%s plugin; run this command through capsulectl with that plugin installed", p.Name, p.LogOwner()))
}

// delegateLog runs c's command line in the plugin that keeps p's log when this
// binary has no backend for it, and reports whether it did. Commands that
// write, list or bundle a profile's log call it first, before they read any
// input or open anything.
func delegateLog(c *cobra.Command, p Profile, args []string) (bool, error) {
	if !p.HasPluginLog() {
		return false, nil
	}
	return runInLogOwner(c, p, args)
}

// runInLogOwner runs c's command line in the plugin that owns p, unless this
// process has its backend, and reports whether it did.
func runInLogOwner(c *cobra.Command, p Profile, args []string) (bool, error) {
	return runInLogOwnerLine(c, p, func() []string { return CommandLine(c, args) })
}

// runInLogOwnerLine is runInLogOwner with the command line built by line, only
// when the owner is to run it.
func runInLogOwnerLine(c *cobra.Command, p Profile, line func() []string) (bool, error) {
	if backendFor(p) != nil {
		return false, nil
	}
	if p.LogOwner() == runningPlugin {
		// The owner's own process without a backend for its log: running the
		// command in the owner again would start this process again.
		return true, InputError(fmt.Sprintf("capsulectl-%s keeps the log of profile %s but registers no backend for it, so this command cannot run on it", runningPlugin, p.Name))
	}
	return true, ForwardToPlugin(c, p.LogOwner(), line())
}

// runningPlugin is the name of the plugin this process is (NewPluginCommand),
// or "" in the core.
var runningPlugin string

// CommandLine rebuilds the invocation c parsed: its path below the root,
// every flag set on it (persistent ones included, a repeated flag once per
// value), then args after "--".
func CommandLine(c *cobra.Command, args []string) []string {
	path := commandPath(c)
	c.Flags().Visit(func(f *pflag.Flag) {
		if slice, ok := f.Value.(pflag.SliceValue); ok {
			for _, v := range slice.GetSlice() {
				path = append(path, "--"+f.Name+"="+v)
			}
			return
		}
		path = append(path, "--"+f.Name+"="+f.Value.String())
	})
	if len(args) > 0 {
		path = append(append(path, "--"), args...)
	}
	return path
}

// ForwardToPlugin runs the plugin name with args, or says it is
// not installed and where to install it.
func ForwardToPlugin(c *cobra.Command, name string, args []string) error {
	plugins, refused := discoverPluginFor(name)
	return forwardDiscovered(c, name, args, plugins, refused)
}

// forwardToPluginAs is ForwardToPlugin with the profile the plugin inherits
// named instead of scanned out of args.
func forwardToPluginAs(c *cobra.Command, name string, args []string, profile string, extraEnv ...string) error {
	plugins, refused := discoverPluginFor(name)
	plugins, refused, err := healForDispatch(c, name, plugins, refused)
	if err != nil {
		return err
	}
	for _, info := range plugins {
		if info.Name == name {
			if err := refuseSilentOpening(c, info, args); err != nil {
				return err
			}
			return execPluginAs(c, info, args, profile, pluginExecOps{}, extraEnv...)
		}
	}
	return missingPluginError(name, refused)
}

// forwardDiscovered is ForwardToPlugin over one discovery's result.
func forwardDiscovered(c *cobra.Command, name string, args []string, plugins []pluginInfo, refused []refusedPlugin) error {
	plugins, refused, err := healForDispatch(c, name, plugins, refused)
	if err != nil {
		return err
	}
	for _, info := range plugins {
		if info.Name == name {
			return execPlugin(c, info, args)
		}
	}
	return missingPluginError(name, refused)
}

// missingPluginError says a plugin is refused, with why, when
// discovery refused it (refused is that discovery's, so no launcher is run
// again), and otherwise that it is not installed and how to install it.
func missingPluginError(name string, refused []refusedPlugin) error {
	if err := refusedPluginError(name, refused); err != nil {
		return err
	}
	return InputError(fmt.Sprintf("this needs the capsulectl-%s plugin, which is not installed: install the plugin file from its release, built for this capsulectl, then run capsulectl plugin install ./capsulectl-%s", name, name))
}

// profileInArgs is the profile a plugin's raw command line selects: the last
// --profile value in it (pflag's own rule), else the inherited one.
func profileInArgs(args []string) string {
	name := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			i = len(args)
		case a == "--profile" && i+1 < len(args):
			name = args[i+1]
			i++
		case strings.HasPrefix(a, "--profile="):
			name = strings.TrimPrefix(a, "--profile=")
		}
	}
	return cmp.Or(name, inheritedProfile())
}

// inheritedProfile is ProfileEnv, read only inside a plugin run (where
// capsulectl set CAPSULECTL_PLUGIN_API for the plugin and its children), so
// a stray export in an operator's shell never selects a profile the command
// line did not name.
func inheritedProfile() string {
	if os.Getenv("CAPSULECTL_PLUGIN_API") == "" {
		return ""
	}
	return os.Getenv(ProfileEnv)
}

// refusedPluginError is the refusal of a capsulectl-<name> launcher that
// discovery found and did not wire up, with its reason (which names the fix,
// such as the chmod for a group-writable ~/.local), or nil when none was
// refused: a refused plugin is installed, so "not installed" would mislead.
func refusedPluginError(name string, refused []refusedPlugin) error {
	for _, r := range refused {
		if filepath.Base(r.Path) == pluginLauncherPrefix+name {
			msg := fmt.Sprintf("the capsulectl-%s plugin at %s is refused: %s", name, terminalSafe(r.Path), terminalSafe(r.Reason))
			// A reason that ends in "fix: <command>" already names the next step, and the
			// command is pasted from the end of the line, so nothing follows it.
			// plugin ls is named only by the next step, not by a reason that
			// ends in its own fix.
			if !namesItsFix(r.Reason) {
				return pluginRefusal{startUpHint(r.timedOut, msg+refusalNextStep(name, r.Reason), actionPluginLs)}
			}
			return pluginRefusal{InputError(msg)}
		}
	}
	return nil
}

// refusalNextStep is the sentence after a refusal reason that names no fix of
// its own. A plugin that answered but does not fit this capsulectl (another
// plugin_api, or a metadata name that is not its filename's) fails the same way
// every time, so only a release made for this capsulectl helps; any other
// refusal may be passing (a retry) or a damaged file (reinstall).
func refusalNextStep(name, reason string) string {
	install := fmt.Sprintf("capsulectl plugin install ./capsulectl-%s (capsulectl plugin ls lists every refused plugin)", name)
	if strings.Contains(reason, `plugin_api "`) || strings.Contains(reason, "metadata names the command") {
		return ". Next: install a release of the plugin made for this capsulectl with " + install
	}
	return ". Next: try the command again. If it is refused again, reinstall it from its release with " + install
}

// namesItsFix reports whether a refusal reason is the untrusted-path one from
// plugin_install.go, which ends in "; fix: <command>". Matching the whole
// shape, not "fix: ", keeps a plugin-chosen name from suppressing the next step.
func namesItsFix(reason string) bool {
	return strings.Contains(reason, " is on a path another user could change (") && strings.Contains(reason, "); fix: ")
}

// pluginRefusal marks an input-class refusal of a plugin, so the narration says
// the plugin could not be used instead of blaming the request. Exit code and
// the safe reason are the wrapped InputError's.
type pluginRefusal struct{ error }

func (p pluginRefusal) Unwrap() error { return p.error }

// terminalSafe escapes the control characters in s, and the format and
// line or paragraph separator characters (a right-to-left override can
// reorder what a line shows). A refused launcher's path, and the paths its
// refusal names, may be written by the very user the refusal is about, who
// must not reach the operator's terminal with escape sequences or line
// breaks.
func terminalSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			if r > 0xffff {
				fmt.Fprintf(&b, "\\U%08x", r)
			} else if r > 0xff {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				fmt.Fprintf(&b, "\\x%02x", r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// refusedPluginPlaceholder answers a refused launcher's name with its
// refusal, where cobra would say only "unknown command".
func refusedPluginPlaceholder(name string, refused []refusedPlugin) *cobra.Command {
	return &cobra.Command{
		Use:                name,
		Short:              "(plugin capsulectl-" + name + ", refused: see capsulectl plugin ls)",
		DisableFlagParsing: true,
		RunE: func(c *cobra.Command, args []string) error {
			plugins, still, err := healForDispatch(c, name, nil, refused)
			if err != nil {
				return err
			}
			for _, info := range plugins {
				if info.Name != name {
					continue
				}
				// guardLedger saw no plugin annotation on this placeholder.
				profile := profileInArgs(args)
				if p, err := LoadProfile(profile); profile != "" && !info.LedgerOffline && err == nil && p.Type == LedgerProfileType {
					return ledgerRefusal("error.ledger.plugin")
				}
				return execPluginAs(c, info, args, profile, pluginExecOps{})
			}
			// Never nil: the launcher can be gone after the folders closed.
			return missingPluginError(name, still)
		},
	}
}

// PluginMetadata is what a plugin binary answers to the
// cli-plugin-metadata handshake.
type PluginMetadata struct {
	Name        string
	Vendor      string
	Subcommands []string
	// Presentations are the modules the plugin ships beside its launcher
	// (plugin_presentations.go); none for most plugins.
	Presentations []PluginPresentation
	// HistoryCheckers are the History card tokens (standard_history/1, ...)
	// the plugin's own `history-check <token>` command checks
	// (history_checker.go).
	HistoryCheckers []string
	// Verbs are the verbs the plugin adds to the core's: "check" only, for a
	// plugin with a `check` subcommand. When one installed plugin declares it,
	// `capsulectl check` runs that subcommand.
	Verbs []string
	// OwnCommandsOnly also refuses the embedded core commands, so the
	// plugin's public commands are its own; only a page line the core
	// forwards still runs. Every plugin's help lists only its own commands.
	OwnCommandsOnly bool
	// LedgerOffline declares, in the handshake's ledger_offline member, that
	// the plugin never reads or writes a profile's log, so a ledger profile
	// does not stop it. It is the plugin's own word; the core does not check it.
	LedgerOffline bool
}

// buildingPlugin is set while NewPluginCommand builds its tree: the core
// commands are left out of its help, and refused for a plugin that asks for
// OwnCommandsOnly.
var buildingPlugin *PluginMetadata

// NewCommandWith is the capsulectl tree with cmds added at the top level, in
// the same process. Each replaces any core command of the same name: a
// transitional alias, or the plugin's own dispatch. It discovers no plugin.
// Tests of plugin commands run against it.
func NewCommandWith(cmds ...*cobra.Command) *cobra.Command {
	return newCommand(false, cmds)
}

// NewPluginCommand is a plugin binary's tree: NewCommandWith,
// named capsulectl-<name>, answering the cli-plugin-metadata handshake.
func NewPluginCommand(meta PluginMetadata, cmds ...*cobra.Command) *cobra.Command {
	runningPlugin = meta.Name
	buildingPlugin = &meta
	root, grafted := buildTree(false, cmds)
	buildingPlugin = nil
	root.Use = pluginLauncherPrefix + meta.Name
	root.Short = "The capsulectl " + meta.Name + " plugin"
	root.Long = pluginHelp(root, meta, grafted)
	root.CompletionOptions.HiddenDefaultCmd = true
	// It is reached as `capsulectl <name>`, so its help and its messages
	// name its commands that way: `capsulectl ledger history`.
	root.Annotations = map[string]string{cobra.CommandDisplayNameAnnotation: "capsulectl " + meta.Name}
	root.Version = FirstNonEmpty(PluginVersion, CLIVersion)
	root.SetVersionTemplate(root.Use + " {{.Version}} (commit " + FirstNonEmpty(PluginCommit, CLICommit) + ")\n")
	handshake := &cobra.Command{Use: "cli-plugin-metadata", Hidden: true, Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		return writePlainJSON(c, pluginInfo{Name: meta.Name, Vendor: meta.Vendor, Version: root.Version, CoreVersion: CLIVersion, PluginAPI: PluginAPI, Subcommands: meta.Subcommands, Presentations: meta.Presentations, HistoryCheckers: historyCheckersMember(meta.HistoryCheckers), Verbs: verbsMember(meta.Verbs), Wording: registeredWordingBytes, LedgerOffline: meta.LedgerOffline})
	}}
	root.AddCommand(handshake)
	return root
}

// pluginHelp is the heading of a plugin's --help: whose it is, that the core
// commands left out of the list still run, and what the plugin adds to them
// (capsule-cli#722). It reads the tree as built, so call it on that tree, with the lines buildTree returned for it.
func pluginHelp(root *cobra.Command, meta PluginMetadata, grafted []string) string {
	text := "The capsulectl " + meta.Name + " plugin. The commands listed here are the plugin's own."
	if meta.OwnCommandsOnly {
		return text
	}
	text += "\nCore commands run here too; `capsulectl help all` lists them."
	var added []string
	for _, line := range grafted {
		added = append(added, "capsulectl "+meta.Name+" "+line)
	}
	for _, command := range root.Commands() {
		if flags := strings.Fields(command.Annotations[pluginFlagsAnnotation]); len(flags) > 0 {
			added = append(added, "capsulectl "+meta.Name+" "+command.Name()+" --"+strings.Join(flags, " --"))
		}
	}
	if len(added) > 0 {
		text += "\n\nAdded to core commands:\n  " + strings.Join(added, "\n  ")
	}
	return text
}

// replaceCommands adds cmds to root, removing any command already there
// under the same name first.
func replaceCommands(root *cobra.Command, cmds []*cobra.Command) {
	for _, cmd := range cmds {
		for _, existing := range root.Commands() {
			if existing.Name() == cmd.Name() {
				root.RemoveCommand(existing)
			}
		}
		root.AddCommand(cmd)
	}
}

// writePlainJSON writes v as one line of plain JSON: the handshake's own format,
// not a capsule-cli-result.
func writePlainJSON(c *cobra.Command, v any) error {
	return json.NewEncoder(c.OutOrStdout()).Encode(v)
}

// DescribePlugin sets what a plugin's root is described as in the command list
// and at the head of its own --help, above the heading NewPluginCommand wrote.
func DescribePlugin(root *cobra.Command, text string) {
	root.Short = text
	root.Long = text + "\n\n" + root.Long
}

// NewPluginCommandFor is the tree of a plugin that is one command: `capsulectl
// <name> ARGS` runs cmd with ARGS at the launcher's root, since the host passes
// everything after the plugin's name through. cmd's flags, arguments and
// run function move onto the root.
func NewPluginCommandFor(meta PluginMetadata, cmd *cobra.Command) *cobra.Command {
	root := NewPluginCommand(meta)
	root.Short = cmd.Short
	// The root's own help is the command's: what it does, and its argument,
	// which Cobra's usage line (the launcher's name) does not show.
	root.Long = FirstNonEmpty(cmd.Long, cmd.Short)
	if _, usage, ok := strings.Cut(cmd.Use, " "); ok {
		root.Long = "Usage: capsulectl " + cmd.Name() + " " + usage + " [flags]\n\n" + root.Long
	}
	if cmd.Args != nil {
		// The argument check names its command and usage from cmd.Use ("map
		// CONTRACT"), not from the launcher root's "capsulectl-map".
		check := cmd.Args
		root.Args = func(_ *cobra.Command, args []string) error { return check(cmd, args) }
	}
	// The root takes cmd's positional arguments, so a subcommand name there
	// would be taken for a command: a file called `profile` or `help`. It has
	// no subcommands at all: the handshake is answered from RunE, for its one
	// exact call, and the help flag is the way to ask for help.
	var handshake *cobra.Command
	for _, sub := range root.Commands() {
		if sub.Name() == "cli-plugin-metadata" {
			handshake = sub
		}
		root.RemoveCommand(sub)
	}
	// The host's call is `capsulectl-<name> cli-plugin-metadata`, no flags: with a
	// flag the argument is the command's own (a file of that name).
	isHandshake := func(c *cobra.Command, args []string) bool {
		return handshake != nil && len(args) == 1 && args[0] == "cli-plugin-metadata" && c.Flags().NFlag() == 0
	}
	if check := root.Args; check != nil {
		root.Args = func(c *cobra.Command, args []string) error {
			if isHandshake(c, args) {
				return nil
			}
			return check(c, args)
		}
	}
	run := cmd.RunE
	root.RunE = func(c *cobra.Command, args []string) error {
		if isHandshake(c, args) {
			return handshake.RunE(c, nil)
		}
		return run(c, args)
	}
	// cmd's flags, but not its registered form: that is cmd's alone.
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name != plainFormFlag && root.Flags().Lookup(f.Name) == nil {
			root.Flags().AddFlag(f)
		}
	})
	root.CompletionOptions.DisableDefaultCmd = true
	return root
}
