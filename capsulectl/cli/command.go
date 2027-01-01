// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/spf13/cobra"
)

// publishLong is publish's help: what a first-time user needs before it.
const publishLong = `Seal a record of one action, keep its files and add it to your log.

Once per profile, first: capsulectl store init --profile NAME

The --request file is JSON, such as (set Timestamp to the present time):
  {"spec_version": "capsule-seal-request/v1",
   "capsule": {"ActionID": "first-action", "ActionType": "fyi", "Operator": "My Org",
               "Developer": "my-agent", "Timestamp": "2026-01-02T03:04:05Z"},
   "payload": {"note": "hello"}}

A first record from start to verified: capsulectl profile create --help`

// writeSeedFile writes seed in the hex format `--signing-key-file` reads, to
// a new file only.
func writeSeedFile(path string, seed []byte) error {
	// O_EXCL: never clobber an existing signing key, and guarantee the seed
	// is created owner-only (0600 applies only on create).
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(e, os.ErrExist) {
		// "path", not "file": O_EXCL also refuses a directory or a dangling
		// symlink there. Named as typed, so a person with several seed files
		// sees which one was refused.
		return InputError("signing key output path already exists: " + shownPath(path))
	}
	if e != nil {
		return InputError("cannot create signing key file (it must not already exist)")
	}
	_, we := f.WriteString(hex.EncodeToString(seed))
	if e := errors.Join(we, f.Close()); e != nil {
		// The file is this call's own (O_EXCL): leave no partial key behind.
		_ = os.Remove(path)
		return InputError("could not write the seed to --output: check that its directory exists and is writable")
	}
	return nil
}

// keyCommands generates Ed25519 signing keys and derives their public key so a
// caller needs no external crypto tooling. The seed (secret) is written to a
// file in the exact hex format `--signing-key-file` reads; only the public key
// is printed. KEY_FILE is a positional argument.
func keyCommands() *cobra.Command {
	key := &cobra.Command{Use: "key", Short: "Generate and inspect Ed25519 signing keys"}
	generate := &cobra.Command{Use: "generate", Short: "Generate an Ed25519 signing key: write the seed file, print the public key", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		path, _ := c.Flags().GetString("output")
		if path == "" {
			return InputError("--output is required: the path to write the new seed file to (it must not exist yet)")
		}
		public, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		if e := writeSeedFile(path, private.Seed()); e != nil {
			return e
		}
		return Output(c, map[string]string{"public_key": hex.EncodeToString(public), "signing_key_file": path})
	}}
	generate.Flags().StringP("output", "o", "", "path to write the 32-byte seed (hex, mode 0600)")
	showPublic := &cobra.Command{Use: "show-public KEY_FILE", Short: "Print the public key for an existing Ed25519 key file (hex seed or PEM)", Args: OneArg, RunE: func(c *cobra.Command, args []string) error {
		if e := requirePath("KEY_FILE", args[0]); e != nil {
			return e
		}
		raw, e := ReadInput(args[0])
		if e != nil {
			return e
		}
		private, e := PrivateKey(Secret{Value: strings.TrimSpace(string(raw))})
		if e != nil {
			return e
		}
		pub, ok := private.Public().(ed25519.PublicKey)
		if !ok {
			return InputError("the key file does not hold an Ed25519 key")
		}
		return Output(c, map[string]string{"public_key": hex.EncodeToString(pub)})
	}}
	key.AddCommand(generate, showPublic)
	return key
}

// Selected is the profile the command line selects, for a command that works
// on its log: one whose owner it does not declare is refused with the fix.
//
// A command of capsulectl calls it before it opens, writes or sends anything;
// when a plugin's command does is the plugin's to say (ErrorPhase).
func Selected(c *cobra.Command) (Profile, error) {
	p, err := selectedProfile(c)
	if err != nil {
		if !strings.HasPrefix(c.Root().Use, pluginLauncherPrefix) {
			err = beforeWork(err)
		}
		return p, err
	}
	if p.OwnerUndeclared() {
		return p, InputError("profile " + p.Name + " has no declared log owner: capsulectl profile update --profile " + p.Name + " --log <cll or the plugin that keeps its log>")
	}
	return p, nil
}

// selectedProfile is Selected without the owner check, for the command that
// declares the owner.
func selectedProfile(c *cobra.Command) (Profile, error) {
	name, _ := c.Flags().GetString("profile")
	if name == "" {
		// A plugin, and a command a plugin runs back in the core, inherit
		// the profile its caller selected.
		name = inheritedProfile()
	}
	if name == "" {
		return Profile{}, missingOption("--profile", InputErrorActions(refusedCommand(c)+" needs --profile NAME (see `capsulectl profile list`)", actionProfileList))
	}
	p, err := LoadProfile(name)
	if err != nil {
		return p, errors.Join(ErrInput, err)
	}
	return p, nil
}

// flagUnknown and flagBadValue pick the flag name out of a flag-parsing error
// without its value: a mistyped value can be a secret typed into the wrong
// flag.
var (
	flagUnknown  = regexp.MustCompile(`^unknown (?:shorthand )?flag: (\S+)`)
	flagBadValue = regexp.MustCompile(`for "([^"]+)" flag`)
	flagNoValue  = regexp.MustCompile(`^flag needs an argument: (\S+)`)
)

// unknownCommand is cobra's refusal of a first word that names no command.
var unknownCommand = regexp.MustCompile(`^unknown command ("(?:[^"\\]|\\.)*") for `)

// commandWord is the shape of a word that may be echoed back as a mistyped
// command: a short lowercase name. Anything else (a key or token typed where a
// command goes) is not repeated.
var commandWord = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)

// unknownCommandError turns cobra's unknown-command refusal into an input
// error that names the word only when it is command-shaped, and the commands it
// is close to, so a mistyped `capsulectl version` is not the masked failure.
func unknownCommandError(root *cobra.Command, name string, err error) error {
	m := unknownCommand.FindStringSubmatch(err.Error())
	if m == nil {
		return err
	}
	return beforeWork(requestFault{unknownCommandHint(root, name, m[1]), "unknown", ""})
}

// unknownCommandHint is unknownCommandError for the quoted word cobra named.
func unknownCommandHint(root *cobra.Command, name, quoted string) error {
	help := "run `" + name + " --help` for the commands"
	plugin := strings.HasPrefix(root.Use, pluginLauncherPrefix)
	if plugin {
		help = "run `" + root.DisplayName() + " --help` for the commands"
	}
	word, e := strconv.Unquote(quoted)
	if e != nil || !commandWord.MatchString(word) {
		if plugin {
			// The word is not echoed, but the plugin's verbs are still the answer.
			return InputErrorActions("unknown command"+pluginVerbsHint(root)+"; "+help, actionHelp)
		}
		return InputErrorActions("unknown command; "+help, actionHelp)
	}
	msg := fmt.Sprintf("unknown command %q", word)
	if word == "version" {
		msg += "; for the version, run `" + name + " --version`"
	}
	if near := root.SuggestionsFor(word); len(near) > 0 {
		msg += "; did you mean " + strings.Join(near, ", ")
	}
	if plugin {
		// An installed plugin's own tree: the plugin is here, so say which
		// verbs it has instead of telling the user to install it.
		return InputErrorActions(msg+pluginVerbsHint(root)+"; "+help, actionHelp)
	}
	if word == "presentation" {
		// The page renderer's own commands (capsule-cli#719).
		msg += "; presentation build and list are the presentation plugin's: install it with `capsulectl plugin install ./capsulectl-presentation` (the capsulectl-presentation file of the release that carries this capsulectl)"
		return InputErrorActions(msg+"; "+help, actionHelp)
	}
	msg += "; a plugin's verb needs its plugin: `capsulectl plugin ls` lists the installed ones and `capsulectl plugin install ./<plugin file>` installs one"
	return InputErrorActions(msg+"; "+help, actionPluginLs, actionHelp)
}

// pluginVerbsHint lists the verbs of an installed plugin's own tree, for
// `unknown command` (capsule-cli#824).
func pluginVerbsHint(root *cobra.Command) string {
	var verbs []string
	for _, c := range root.Commands() {
		if c.Hidden || !c.IsAvailableCommand() || c.Name() == "help" || c.Name() == "completion" {
			continue
		}
		verbs = append(verbs, c.Name())
	}
	sort.Strings(verbs)
	if len(verbs) == 0 {
		return "; " + root.DisplayName() + " has no commands"
	}
	return "; " + root.DisplayName() + " commands: " + strings.Join(verbs, ", ")
}

// flagError names the flag a command line got wrong, never its value.
func flagError(c *cobra.Command, err error) error {
	return beforeWork(flagHint(c, err))
}

func flagHint(c *cobra.Command, err error) error {
	msg := err.Error()
	switch {
	case flagUnknown.MatchString(msg):
		return requestFault{InputErrorActions(fmt.Sprintf("%s has no flag %s; see --help", refusedCommand(c), flagUnknown.FindStringSubmatch(msg)[1]), actionHelp), "unknown", ""}
	case flagNoValue.MatchString(msg):
		return requestFault{InputError(fmt.Sprintf("flag %s needs a value", flagNoValue.FindStringSubmatch(msg)[1])), "option", ""}
	case flagBadValue.MatchString(msg):
		return InputErrorActions(fmt.Sprintf("flag %s has a value of the wrong type; see --help for what it takes", flagBadValue.FindStringSubmatch(msg)[1]), actionHelp)
	default:
		return InputErrorActions(refusedCommand(c)+": a flag could not be parsed; see --help", actionHelp)
	}
}

// emitRemovedAfter is the date after which `emit` is removed.
const emitRemovedAfter = "January 31, 2027"

// deprecatedEmitCommand is `seal` under its old name: out of help, and one
// line on standard error names the replacement and the date it goes after.
func deprecatedEmitCommand() *cobra.Command {
	cmd := sealToFileCommand("emit", "seal-output", "Deprecated: use `capsulectl seal`; will be removed after "+emitRemovedAfter)
	cmd.Hidden = true
	run := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		fmt.Fprintf(c.ErrOrStderr(), "capsulectl: `capsulectl emit` is deprecated; use `capsulectl seal --request <file> --output <file>` (`emit` will be removed after %s)\n", emitRemovedAfter)
		return run(c, args)
	}
	return cmd
}

// sealToFileCommand builds the seal/emit command shape: sign a request, prepare
// and self-verify the resulting artifact.Record, and write it to a file --
// never a database. `outputFlag` names the required output-path flag, so
// `seal` and `emit` can share one implementation while each keeping the flag
// name their own callers already expect.
func sealToFileCommand(use, outputFlag, short string) *cobra.Command {
	cmd := &cobra.Command{Use: use, Short: short, Long: short + `.

The request is a capsule-seal-request/v1 file. It may carry a top-level "decision_id": one non-empty string, sealed as the capsule's decision_id so every step of one decision can carry the same id. A null, empty or non-string value, a duplicate, a name that is not exactly lowercase decision_id, or an id set both at the top level and inside the capsule is refused.`, Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		request, _ := c.Flags().GetString("request")
		path, _ := c.Flags().GetString(outputFlag)
		if path == "" {
			return beforeWork(missingOption("--"+outputFlag, InputError("--"+outputFlag+" is required")))
		}
		if e := requirePath("--request", request); e != nil {
			return beforeWork(missingOption("--request", e))
		}
		raw, e := ReadInput(request)
		if e != nil {
			return beforeWork(e)
		}
		r, e := ParseRequest(raw)
		if e != nil {
			return e
		}
		key, e := PrivateKey(p.Signing)
		if e != nil {
			return e
		}
		record, e := Seal(r, key)
		if e != nil {
			return e
		}
		record, e = artifact.Prepare(record)
		if e != nil {
			return e
		}
		public, ok := key.Public().(ed25519.PublicKey)
		if !ok {
			return InputError("the profile's signing key is not an Ed25519 key")
		}
		if _, e = artifact.Verify(record, []ed25519.PublicKey{public}); e != nil {
			return e
		}
		b, e := json.Marshal(record)
		if e != nil {
			return e
		}
		if e = AtomicFile(path, b, false); e != nil {
			return e
		}
		return Output(c, map[string]string{"capsule_id": record.CapsuleID, "artifact": path})
	}}
	cmd.Flags().String("request", "", "capsule-seal-request/v1 JSON file")
	cmd.Flags().String(outputFlag, "", "New artifact.Record JSON file, byte fields are base64")
	return cmd
}

// ErrInput: a program imports capsulectl/bundlecheck, the import for checking a bundle.
var ErrInput = bundlecore.ErrInput

// InputError is part of the bundle check.
func InputError(reason string) error {
	return bundlecore.InputError(reason)
}

// Hint: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func Hint(class error, message string) error {
	return bundlecore.Hint(class, message)
}

// The local commands a hint can offer in available_actions (R2.1: installed
// capabilities only; each is a built-in verb of capsulectl).
const (
	actionProfileList = "profile list"
	actionProfileShow = "profile show"
	actionPluginLs    = "plugin ls"
	actionStoreInit   = "store init"
	actionHelp        = "help"
)

// HintActions is Hint for a message that names the local commands in actions,
// which the failure object then offers in available_actions.
func HintActions(class error, message string, actions ...string) error {
	return &bundlecore.HintError{Class: class, Message: message, Actions: actions}
}

// InputErrorActions is InputError for a reason that names local commands.
func InputErrorActions(reason string, actions ...string) error {
	return HintActions(ErrInput, reason, actions...)
}

// hintActions is the actions of the hint SafeError shows: the first hint in
// err's chain, so the field never offers a command the printed error does not
// name.
func hintActions(err error) []string {
	var h *bundlecore.HintError
	if errors.As(err, &h) {
		return h.Actions
	}
	return nil
}

// refusedCommand names c in a refusal: its path below the root, since the
// error line already starts with the program's name ("capsulectl: get needs
// ..."). The root itself keeps its name.
func refusedCommand(c *cobra.Command) string {
	if !c.HasParent() {
		// A single-command plugin's root is its command: `discover`, not
		// `capsulectl discover`, after the program's own "capsulectl:".
		if runningPlugin != "" {
			return strings.TrimPrefix(c.CommandPath(), "capsulectl ")
		}
		return c.CommandPath()
	}
	// A plugin's root is named by its display name in the path ("capsulectl
	// presentation"): `capsulectl presentation build` keeps its plugin word,
	// and a page line the core forwarded (`bundle`, `disclose`) is named as
	// the core named it.
	path := c.CommandPath()
	for _, name := range []string{c.Root().Name(), "capsulectl"} {
		if trimmed := strings.TrimPrefix(path, name+" "); trimmed != path {
			path = trimmed
			break
		}
	}
	if runningPlugin != "" && os.Getenv(pageLineEnv) != "" {
		path = strings.TrimPrefix(path, runningPlugin+" ")
	}
	return path
}

func NoArgs(c *cobra.Command, args []string) error {
	if len(args) != 0 {
		return beforeWork(InputErrorActions(fmt.Sprintf("%s takes no positional arguments (got %d); every input is a --flag, see --help", refusedCommand(c), len(args)), actionHelp))
	}
	return nil
}
func OneArg(c *cobra.Command, args []string) error {
	if len(args) != 1 {
		return beforeWork(InputError(fmt.Sprintf("%s takes exactly one positional argument (got %d): %s", refusedCommand(c), len(args), c.Use)))
	}
	return nil
}
func Output(c *cobra.Command, value any) error {
	// RawMessage preserves exact JSON numbers while promoting result fields.
	data, err := marshalPlain(value)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return errors.New("command output must be a JSON object")
	}
	if _, exists := fields["spec_version"]; exists {
		return errors.New("command output uses reserved spec_version field")
	}
	fields["spec_version"] = json.RawMessage(`"capsule-cli-result/v1"`)
	// A command that sets no voice is silent (capsule-cli#345), unless its
	// voice follows its outcome and is added after it ran.
	if _, exists := fields["voice"]; !exists && !byOutcome(c) {
		fields["voice"] = json.RawMessage(`"silent"`)
	}
	markResult(c.OutOrStdout())
	resultCommand.Store(c)
	return encodePlain(c.OutOrStdout(), fields)
}

// encodePlain writes v as one JSON line without HTML escaping, so a command
// hint such as `<hex COSE_Key>` reads as it must be typed. It is for output a
// person or tool reads; signed and hashed bytes keep their own encoding.
func encodePlain(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// marshalPlain is encodePlain's json.Marshal.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := encodePlain(&b, v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// SafeError: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func SafeError(err error) string {
	return bundlecore.SafeError(err)
}
func ExitCode(err error) int {
	var exit *PluginExit
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.Code
	case errors.Is(err, ErrInput):
		return 2
	case errors.Is(err, errCheckoutNotValid):
		return 9
	case errors.Is(err, errCheckoutUncertain):
		return 10
	case errors.As(err, &checkedInPart{}):
		return checkedInPartExit
	case errors.Is(err, ErrPartial), errors.Is(err, errInstalledNotDurable):
		return 3
	case errors.Is(err, ErrPending):
		return 4
	case errors.Is(err, ErrConflict):
		return 5
	case errors.Is(err, ErrAlarm):
		return 6
	case errors.Is(err, ErrPaused):
		return 7
	case errors.Is(err, ErrRefused):
		return 8
	default:
		return 1
	}
}

// ErrAlarm is part of the bundle check.
var ErrAlarm = bundlecore.ErrAlarm

// devVersion is what a build that names no version reports.
const devVersion = "0.1.0-dev"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		CLIVersion = installedVersion(CLIVersion, info)
	}
}

// installedVersion is the version of a capsulectl `go install`ed at a release,
// which has no linker-set one: the module's. A version the linker set stands,
// and a build from a checkout (it records its VCS revision) or of another
// module that imports this package keeps set.
func installedVersion(set string, info *debug.BuildInfo) string {
	const module = "github.com/action-state-group/capsule-evidence/capsulectl"
	if set != devVersion || info.Main.Path != module || !strings.HasPrefix(info.Main.Version, "v") {
		return set
	}
	if slices.ContainsFunc(info.Settings, func(s debug.BuildSetting) bool { return s.Key == "vcs.revision" }) {
		return set
	}
	return info.Main.Version
}

// CLIVersion and CLICommit are reported by both --version and `doctor`, so the
// two can never silently drift apart. Release builds set them with
// -ldflags "-X github.com/action-state-group/capsule-evidence/capsulectl/cli.CLIVersion=<tag>
// -X github.com/action-state-group/capsule-evidence/capsulectl/cli.CLICommit=<sha>"
// (.github/workflows/capsulectl-release.yml); a plain `go build` reports the defaults.
var (
	CLIVersion = devVersion
	CLICommit  = "unknown"
)

// PluginVersion and PluginCommit are a plugin's own release tag
// and commit, set with -X by the plugin's release build. In a plugin binary
// CLIVersion and CLICommit stay the capsule-cli release it embeds. Both are
// empty in capsulectl itself and in plugins built inside this repository.
var (
	PluginVersion string
	PluginCommit  string
)

// NewCommand returns a fresh tree: no shared flag/config state across
// invocations. It holds the core commands and every plugin discovered on the
// trusted roots.
func NewCommand() *cobra.Command {
	return newCommand(true, nil)
}

// NewCommandFor is NewCommand for a process started with args (os.Args[1:]):
// it handshakes only the plugins that command line needs, none for a core
// command, so a call does not pay for every installed plugin. The tree holds
// the commands args can reach; build it with NewCommand to reach every plugin.
func NewCommandFor(args []string) *cobra.Command {
	root, _ := buildTreeFor(true, args, nil)
	return root
}

// newCommand builds the tree. With discover, it adds the discovered plugins
// extra commands are added in process, each replacing a command of the same
// name.
func newCommand(discover bool, extra []*cobra.Command) *cobra.Command {
	root, _ := buildTree(discover, extra)
	return root
}

// buildTree builds the command tree and returns it with the lines for the
// grafts it mounted (see applyGrafts), which a plugin's help lists. It
// only reads the registered grafts, so it may run at once for several trees
// (each graft's build callback is called by each).
func buildTree(discover bool, extra []*cobra.Command) (*cobra.Command, []string) {
	return buildTreeFor(discover, nil, extra)
}

// buildTreeFor is buildTree with the arguments that select which plugins to
// discover (selectPlugins); nil selects every plugin.
func buildTreeFor(discover bool, args []string, extra []*cobra.Command) (*cobra.Command, []string) {
	root := &cobra.Command{Use: "capsulectl", Short: "Record what an agent did, ask for evidence, verify it and show it", Version: CLIVersion, SilenceUsage: true, SilenceErrors: true}
	root.SetVersionTemplate("capsulectl {{.Version}} (commit " + CLICommit + ")\n")
	root.PersistentFlags().String("profile", "", "Named target for commands that operate on a profile")
	root.PersistentFlags().Bool(resultJSONFlag, false, "Print the JSON result at a terminal too (or set "+resultJSONEnv+"=1); captured output is always JSON")
	// Left out of the help screens: the skills and scripts name it.
	_ = root.PersistentFlags().MarkHidden(resultJSONFlag)
	root.SetFlagErrorFunc(flagError)
	root.AddCommand(profileCommands(retireOps{}))
	root.AddCommand(keyCommands())
	root.AddCommand(commitmentCommands())
	root.AddCommand(mailboxCommands(func() time.Time { return time.Now().UTC() }))
	root.AddCommand(httpCommands())
	root.AddCommand(bundleCommands()...)
	root.AddCommand(countersignCommands(nil))
	store := &cobra.Command{Use: "store", Short: "Initialize the profile's artifact and CLL store"}
	init := &cobra.Command{Use: "init", Short: "Create the store's artifact tables and CLL log. Writes nothing to the profile, except that with --record-key ml-dsa-65 the log's plugin may add the new record key to trusted_cose_keys", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		ctx := c.Context()
		if c.Flags().Changed("record-key") {
			key, _ := c.Flags().GetString("record-key")
			if !slices.Contains(RecordKeys, key) {
				return InputError("--record-key must be one of " + strings.Join(RecordKeys, ", "))
			}
			if p.LogPlugin() == "" {
				return InputError("--record-key works only on a jsonl profile whose log a plugin keeps; profile " + p.Name + " is not one")
			}
			ctx = withRecordKey(ctx, key)
		}
		if done, e := delegateLog(c, p, nil); done {
			return e
		}
		if recordKeyFrom(ctx) != "" {
			if _, ok := backendFor(p).(RecordKeyInitializer); !ok {
				return InputError("the capsulectl-" + p.LogOwner() + " plugin does not take --record-key: update it, or leave the flag out to use the plugin's default key")
			}
		}
		return withTarget(ctx, p, UseInitialization, func(*Target) error {
			return Output(c, map[string]string{"log_id": p.LogID, "status": "initialized"})
		})
	}}
	init.Flags().String("record-key", "", "Key type that signs the new store's records: "+strings.Join(RecordKeys, " or ")+"; only for a jsonl profile whose log a plugin keeps (default: the plugin's choice)")
	store.AddCommand(init)
	store.AddCommand(storeVerifyCommand())
	root.AddCommand(store)
	root.AddCommand(sealToFileCommand("seal", "output", "Seal to an explicit private artifact file; no database connection"))
	// `emit` is a deprecated second name for `seal`, with its own output flag.
	// It still runs and writes the same output until emitRemovedAfter.
	root.AddCommand(deprecatedEmitCommand())
	get := &cobra.Command{Use: "get", Short: "Read the artifact SDK record, not the CLL entry", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		id, _ := c.Flags().GetString("capsule-id")
		if b, e := hex.DecodeString(id); e != nil || len(b) != 32 {
			return InputError("--capsule-id is required: a Capsule ID, 64 hex characters")
		}
		return withTarget(c.Context(), p, readTargetUse(p, UseArtifacts), func(t *Target) error {
			var r artifact.Record
			if p.Type == LedgerProfileType {
				r, e = ledgerGet(c.Context(), t, id)
			} else {
				r, e = t.Artifacts.Get(c.Context(), id)
			}
			if errors.Is(e, artifact.ErrNotFound) && p.HasPluginLog() {
				return Hint(ErrInput, "the artifact store holds no capsule "+id+"; a capsule published on a profile whose log is an evidence store or a plugin's has its record's id, not the one `seal` gives (publish reports both, as capsule_id and sealed_id, and `cll list` lists the record ids)")
			}
			if errors.Is(e, artifact.ErrNotFound) && p.HasOwnedStore() {
				return Hint(ErrInput, ownedStoreMissHint(p, id))
			}
			if e != nil {
				return t.explainArtifacts(c.Context(), e)
			}
			raw, _ := c.Flags().GetBool("raw")
			value := getRecordOutput(r, raw)
			path, _ := c.Flags().GetString("output")
			if path != "" {
				b, e := json.Marshal(value)
				if e != nil {
					return e
				}
				if e = AtomicFile(path, b, false); e != nil {
					return e
				}
				return Output(c, map[string]string{"capsule_id": id, "artifact": path})
			}
			return Output(c, value)
		})
	}}
	get.Flags().String("capsule-id", "", "Capsule ID")
	get.Flags().Bool("raw", false, "Preserve SDK byte fields as base64 for exact-byte export and verify; field openings (opening.* originals, which the capsule does not bind) are left out of either view")
	get.Flags().String("output", "", "Write readable JSON to a file; use --raw for a verifiable artifact.Record")
	root.AddCommand(get)
	root.AddCommand(verifyCommand(0, nil))
	publish := &cobra.Command{Use: "publish", Short: "Seal, persist artifacts, and append to CLL", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := selectedWritable(c)
		if e != nil {
			return e
		}
		counterparty, _ := c.Flags().GetString("counterparty")
		if c.Flags().Changed("counterparty") {
			if p.LogOwner() != LogStore {
				return InputError("--counterparty needs a --log store profile: only its records can be asked for")
			}
			if e = checkIdentity("--counterparty", counterparty); e != nil {
				return e
			}
		}
		if done, e := delegateLog(c, p, nil); done {
			return e
		}
		path, _ := c.Flags().GetString("request")
		if path == "" {
			return beforeWork(missingOption("--request", InputErrorActions("publish needs --request FILE, a JSON file as in the example of `capsulectl profile create --help`; run `capsulectl store init --profile "+p.Name+"` once first", actionHelp)))
		}
		raw, e := ReadInput(path)
		if e != nil {
			return beforeWork(e)
		}
		r, e := ParseRequest(raw)
		if e != nil {
			return e
		}
		private, e := publisherKey(p)
		if e != nil {
			return e
		}
		return withTarget(c.Context(), p, UsePublication, func(t *Target) error {
			if s, ok := t.Owned.(*storeLog); ok {
				s.counterparty = counterparty
			}
			result, e := t.Publish(c.Context(), r, private)
			if result.CapsuleID != "" {
				if outErr := Output(c, result); outErr != nil {
					return outErr
				}
			}
			return e
		})
	}}
	publish.Long = publishLong
	publish.Flags().String("request", "", "capsule-seal-request/v1 JSON file")
	publish.Flags().String("counterparty", "", "The other party to this record: their identity, exactly as you will pass it to respond --requester once you have authenticated them (their Ed25519 public key, 64 lowercase hex). `respond` gives the record only to them; leave this out and it gives the record to no one. The identity is written into the signed record as plain text and can't be changed later. Needs a --log store profile")
	root.AddCommand(publish)
	root.AddCommand(NewRecordCommand())
	root.AddCommand(newHookCommand())
	root.AddCommand(newImportCommand())
	logs := &cobra.Command{Use: "cll", Short: "Append to, list and verify the profile's checkpointed log"}
	root.AddCommand(logs)
	list := &cobra.Command{Use: "list", Short: "List CLL entries in sequence order", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		after, _ := c.Flags().GetUint64("after")
		through, _ := c.Flags().GetUint64("through")
		limit, _ := c.Flags().GetInt("limit")
		switch {
		case limit < 1 || limit > cll.MaxScanLimit:
			return InputError(fmt.Sprintf("--limit must be from 1 to %d", cll.MaxScanLimit))
		case after > cll.MaxPortableInteger:
			return InputError(fmt.Sprintf("--after must be at most %d", uint64(cll.MaxPortableInteger)))
		case through != 0 && through < after:
			return InputError("--through must be 0 (unbounded) or at least --after")
		}
		// --log-id reads another log of the same store: a deal profile keeps
		// one log per deal (deal/<deal id>) beside its cadence log.
		if logID, _ := c.Flags().GetString("log-id"); logID != "" {
			if p.Type == LedgerProfileType {
				return ledgerRefusal("error.ledger.name")
			}
			if !LogName.MatchString(logID) {
				return InputError("--log-id must be lowercase letters, digits and ._:/-, such as deal/deal-0123456789abcdef")
			}
			if p.HasPluginLog() {
				return InputError("--log-id does not apply to a profile whose log " + p.LogOwner() + " keeps: it has one log")
			}
			p.LogID = logID
		}
		if done, e := delegateLog(c, p, nil); done {
			return e
		}
		return withTarget(c.Context(), p, readTargetUse(p, UseCLLRead), func(t *Target) error {
			if p.HasPluginLog() {
				all, _ := c.Flags().GetBool("all")
				items, next, e := backendFor(p).List(c.Context(), p, after, through, limit, all)
				if e != nil {
					return e
				}
				return Output(c, map[string]any{"entries": items, "next_after": next, "log_id": p.LogID})
			}
			entries, e := t.Log.ScanEntries(c.Context(), after, limit)
			if e != nil {
				return e
			}
			items := make([]map[string]any, 0, len(entries))
			next := after
			for _, entry := range entries {
				if through != 0 && entry.Seq > through {
					break
				}
				// A ledger entry whose record is missing is an error, not a row.
				if p.Type == LedgerProfileType {
					if _, e := ledgerRecord(c.Context(), t, hex.EncodeToString(entry.Value)); e != nil && !errors.Is(e, artifact.ErrUntrustedSigner) && !errors.Is(e, artifact.ErrKeyUnresolvable) {
						return e
					}
				}
				items = append(items, map[string]any{"sequence": entry.Seq, "capsule_id": hex.EncodeToString(entry.Value), "appended_at": entry.AppendedAt})
				next = entry.Seq
			}
			note := storedTimeNote
			// A ledger also keeps unsigned records, which have no signed time.
			if p.Type == LedgerProfileType {
				note += " Records in this log may be unsigned; `get` shows the signed time of a record that has one."
			} else {
				note += " `get` shows the signed time."
			}
			return Output(c, map[string]any{"entries": items, "next_after": next, "log_id": p.LogID, "appended_at_note": note})
		})
	}}
	list.Flags().Uint64("after", 0, "Exclusive sequence lower bound")
	list.Flags().Uint64("through", 0, "Inclusive sequence upper bound (0 unbounded)")
	list.Flags().Int("limit", 100, "Page limit, at most 1000")
	list.Flags().Bool("all", false, "Plugin-kept logs: also list the log's internal records")
	list.Flags().String("log-id", "", "Read this log of the profile's store instead of its log_id (a deal's log is deal/<deal id>)")
	logs.AddCommand(list)
	appendCmd := &cobra.Command{Use: "append", Short: "Append a Capsule ID to the CLL as a new entry", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		p, e := Selected(c)
		if e != nil {
			return e
		}
		if done, e := delegateLog(c, p, nil); done {
			return e
		}
		path, _ := c.Flags().GetString("capsule")
		if e := requirePath("--capsule", path); e != nil {
			return beforeWork(missingOption("--capsule", e))
		}
		r, e := readRecord(path)
		if e != nil {
			return e
		}
		keys, cose, e := profileTrust(p)
		if e != nil {
			return e
		}
		if _, e = artifact.Verify(r, keys, trustMLDSA(cose)); e != nil {
			return e
		}
		if len(MissingBindings(r)) != 0 {
			return Hint(ErrPartial, causeMissingOriginal)
		}
		use := UseCLL
		if p.Namespace != "" {
			use = UsePublication
		}
		return withTarget(c.Context(), p, use, func(t *Target) error {
			if t.Artifacts != nil {
				if e = t.Artifacts.Put(c.Context(), r); e != nil {
					return e
				}
			}
			if t.Owned != nil {
				seq, warning, e := t.Owned.Append(c.Context(), r)
				if e != nil {
					return e
				}
				result := map[string]any{"capsule_id": r.CapsuleID, "sequence": seq, "log_id": p.LogID}
				if warning != "" {
					result["warning"] = warning
				}
				return Output(c, result)
			}
			entry, e := appendRecord(c.Context(), t.Log, r.CapsuleID)
			if e != nil {
				return e
			}
			return Output(c, map[string]any{"capsule_id": r.CapsuleID, "sequence": entry.Seq, "log_id": p.LogID})
		})
	}}
	appendCmd.Flags().String("capsule", "", "Verified artifact.Record file; persisted first only when artifact storage is configured")
	logs.AddCommand(appendCmd)
	addCheckpointCommands(logs)
	root.AddCommand(NarrateByOutcome(doctorCommand(), doctorNarration))
	root.AddCommand(pluginGroup(pluginInstallOps{}))
	if buildingPlugin == nil {
		root.AddCommand(askCommand(), showCommand())
	}
	managing := args
	if managing == nil {
		managing = os.Args[1:]
	}
	if discover && !isPluginManagement(root, managing) {
		addCheckVerb(root, addPluginCommands(root, selectPlugins(root, args), pluginExecOps{}))
	}
	root.AddCommand(coreRequestCommand(), coreRespondCommand())
	replaceCommands(root, extra)
	grafted := applyGrafts(root)
	if buildingPlugin != nil {
		own := map[string]bool{}
		for _, c := range extra {
			own[c.Name()] = true
		}
		hidden := map[string]bool{}
		for _, c := range root.Commands() {
			if !own[c.Name()] {
				c.Hidden, hidden[c.Name()] = true, true
			}
		}
		if buildingPlugin.OwnCommandsOnly {
			// A hidden core command runs only on a line the core forwarded for
			// a page (pageLineEnv): the plugin's public commands are its own.
			root.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
				top := c
				for top.HasParent() && top.Parent().HasParent() {
					top = top.Parent()
				}
				if hidden[top.Name()] && !(os.Getenv(pageLineEnv) != "" && pageLineCommands[top.Name()]) {
					return InputErrorActions(fmt.Sprintf("%s is not a command of %s; run `%s --help` for its commands", top.Name(), root.DisplayName(), root.DisplayName()), actionHelp)
				}
				return nil
			}
		}
	}
	root.SetHelpCommand(&cobra.Command{Use: "help [command]", Short: "Help about any command", RunE: func(c *cobra.Command, args []string) error {
		if len(args) == 1 && args[0] == helpAll {
			return allCommandsHelp(root)
		}
		target, _, e := root.Find(args)
		if e != nil {
			return unknownCommandError(root, root.Name(), e)
		}
		return target.Help()
	}})
	guardLedger(root)
	applyHelpGroups(root)
	if buildingPlugin == nil {
		showVerbsFirst(root)
	}
	return root, grafted
}

// ownedStoreMissHint explains a `get` miss on a profile whose sqlite store a
// plugin owns: the artifact store holds no such id, and the plugin's own
// commands read that profile's records. The core names the owner and no verb
// of its own: a plugin's verbs are the plugin's to document.
func ownedStoreMissHint(p Profile, id string) string {
	return "the artifact store holds no capsule " + id + "; this profile's store is kept by the " + p.LogOwner() + " plugin, whose own commands read its records (see `capsulectl " + p.LogOwner() + " --help`)"
}

// RefusedCommand names c in a refusal, for a plugin's argument checks.
func RefusedCommand(c *cobra.Command) string { return refusedCommand(c) }

// Summary marks err as such an outcome.
func Summary(err error) error { return &bundlecore.SummaryError{Err: err} }

func verifyCommand(pageSize int, boundTaken func()) *cobra.Command {
	verify := &cobra.Command{Use: "verify", Short: "Verify a Capsule's identity, signature, trust and bound artifacts, check an Evidence Bundle or a History offline, or, with no file, verify the profile's store (--profile NAME)", Example: "  capsulectl verify --profile NAME --capsule ARTIFACT.json\n  capsulectl verify --bundle RECEIPT.html", Args: NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		holderKeys, _ := c.Flags().GetStringArray("holder-key")
		historyPath, _ := c.Flags().GetString("history")
		given := 0
		for _, name := range []string{"capsule", "bundle", "history"} {
			if v, _ := c.Flags().GetString(name); v != "" {
				given++
			}
		}
		switch {
		case given > 1:
			// An input error (exit 2), never a failed check.
			return InputError("give one of --capsule, --bundle and --history")
		case len(holderKeys) > 0 && historyPath == "":
			return InputError("--holder-key goes with --history")
		case historyPath == "" && (c.Flags().Changed("receipt") || c.Flags().Changed("anchor-witness-policy") || c.Flags().Changed("counterparty-key") || c.Flags().Changed("checkpoint-key") || c.Flags().Changed("also-served") || c.Flags().Changed("log-key") || c.Flags().Changed("witness-key") || c.Flags().Changed("peer-key") || c.Flags().Changed("outcome-policy")):
			return InputError("--receipt, --anchor-witness-policy, --counterparty-key, --checkpoint-key, --also-served, --log-key, --witness-key, --peer-key and --outcome-policy go with --history")
		case historyPath != "" && c.Flags().Changed("witness-directory"):
			return InputError("--witness-directory goes with --bundle; a History carries no witness receipt to check")
		}
		if bundlePath, _ := c.Flags().GetString("bundle"); bundlePath != "" {
			return verifyBundleFile(c, bundlePath)
		}
		if historyPath != "" {
			return verifyHistoryFile(c, historyPath, holderKeys)
		}
		p, e := Selected(c)
		if e != nil {
			return e
		}
		path, _ := c.Flags().GetString("capsule")
		if path == "" {
			if c.Flags().Changed("witness-directory") {
				return InputError("--witness-directory goes with --bundle; a store carries no witness receipt to check")
			}
			return verifyStore(c, p, pageSize, boundTaken)
		}
		raw, e := ReadInput(path)
		if e != nil {
			return e
		}
		shape, e := capsuleFileShape(path, raw)
		if e != nil {
			return e
		}
		if shape == capsuleShapeSent {
			return verifySentPair(c, p, path)
		}
		if shape == capsuleShapeBare {
			return verifyBareCapsule(c, p, path, raw)
		}
		var r artifact.Record
		if e = DecodeJSONAs("--capsule "+path, raw, &r); e != nil {
			return e
		}
		return verifyRecordCapsule(c, p, r)
	}}
	verify.Flags().String("capsule", "", "A capsule file: an artifact.Record (as `seal --output` and `get --raw` write) or a bare Agent Action Capsule with an inline signature and key_id (as capsule-evidence seals); its shape is read from its members and named in the output")
	verify.Flags().String("bundle", "", "Evidence Bundle (evidence-bundle/v2) JSON file, or an HTML receipt page that carries one, verified offline from the file; an ML-DSA record signer is trusted only under a key you give (--trusted-cose-key, --profile), never a key the file carries")
	verify.Flags().StringSlice(trustedCOSEKeyFlag, nil, "With --bundle: a producer's ML-DSA public key to trust, as COSE_Key hex (repeatable); added to the trusted_cose_keys of --profile, never replacing them")
	verify.Flags().StringArray(trustedLogKeyFlag, nil, "With --bundle: a log's ML-DSA public key, as <log_id>=<hex COSE_Key> (repeatable); <log_id> is the checkpoint's iss and sub, which must be the same; it checks that log's checkpoint and no other")
	// A PreRunE, so a plugin that replaces RunE keeps the refusal.
	verify.PreRunE = func(c *cobra.Command, _ []string) error {
		if bundle, _ := c.Flags().GetString("bundle"); bundle == "" && c.Flags().Changed(trustedCOSEKeyFlag) {
			return InputError("--trusted-cose-key goes with --bundle; for a capsule or a store, list the key in the profile")
		}
		if bundle, _ := c.Flags().GetString("bundle"); bundle == "" && c.Flags().Changed(trustedLogKeyFlag) {
			return InputError("--trusted-log-key goes with --bundle; for a store, list the key in the profile")
		}
		return nil
	}
	verify.Flags().String("witness-directory", "", "With --bundle: a witness directory (witnesses.json format) naming the witnesses and keys whose receipts to check; without it no receipt is checked")
	verify.Flags().String("history", "", "A History file: a one-file personal_history_basic/1 (the profile's §8.2 form), a served standard_history/1, standard_history/3, standard_history/4, standard_history/5 or standard_history/6 answer {history, request, reply} (or a staple file as a plugin's staple command prints it, {derivation, staple: {request, reply}}), a stapled history_card/1 or history_card/2 (an evidence-commitment/1 or a {history: \"history_card/1\" or \"history_card/2\", request, reply} file), an inference-service-history/0, /1 or /2 file {history, definition, request, reply} (the definition is the file's and its profile must be the same revision as the file's history: compare its definition_digest with the one you hold), or a personal_history_outcome/1 file {history, definition, exchanges, evidence, openings}, chosen by its own id. In a {history, request, reply} file (with or without definition) the request and the reply are each a {media_type, octets_text} object (octets_hex for CBOR), for example {\"media_type\": \"application/json\", \"octets_text\": \"{...}\"}, not the JSON itself; a staple as a plugin prints it, {derivation, staple}, holds the JSON itself and is given unchanged; its envelopes and History properties are checked offline, from the file alone, with agent-action-capsule's verifier (the card of a served standard_history answer is checked by the checker a plugin declares for its token, see docs/PLUGINS.md)")
	verify.Flags().StringArray("holder-key", nil, "With --history: a holder key you accept, as 64 lowercase hex characters, obtained from the holder by another channel (repeat for each); without one no History is accepted")
	verify.Flags().StringArray("receipt", nil, "With --history on a personal_history_basic/1, standard_history or stapled history_card file: a witness receipt (a COSE Receipt file) over the History's anchor, beside the card (repeat for each); with none, anchor_witnessed is NOT_PRESENT")
	verify.Flags().String("counterparty-key", "", "With --history on a stapled history_card/1 or history_card/2 (a commitment or a {history, request, reply} file): the key you hold for the staple's sender, as 64 lowercase hex characters, from the deal or request you hold, never from the staple; without it the sender is not checked and the staple is not ACCEPTED")
	verify.Flags().StringArray("checkpoint-key", nil, "With --history on a stapled history card: a log key you accept for the card's checkpoints, as 64 lowercase hex characters (repeat for each); the checkpoint key need not be the sender's; without one the checkpoint key is not checked and the staple is not ACCEPTED")
	verify.Flags().StringArray("also-served", nil, "With --history on a stapled {history: \"history_card/1\" or \"history_card/2\", request, reply} file: another answer to the same question (same responder, subject and anchor), served to a different caller or over another channel, in the same {history, request, reply} form (repeat for each); the staple is compared with them for caller_invariance, which is NOT_CHECKED without one")
	verify.Flags().StringArray("log-key", nil, "With --history on an inference-service-history/0, /1 or /2 file: a log key you accept for the History's checkpoints, as 64 lowercase hex characters (repeat for each); without one no checkpoint is accepted, so the History is not accepted")
	verify.Flags().StringArray("witness-key", nil, "With --history on an inference-service-history/0, /1 or /2 file: a witness key whose receipts you count, as 64 lowercase hex characters (repeat for each); without one no receipt is counted")
	verify.Flags().StringArray("peer-key", nil, "With --history on an inference-service-history/0, /1 or /2 file: a peer key whose half confirms an exchange, as 64 lowercase hex characters (repeat for each); without one no exchange is peer-confirmed")
	verify.Flags().String("outcome-policy", "", "With --history on a personal_history_outcome/1 file: a JSON file holding your outcome policy: {predicate_table, outcome_roles:{counterparty,judge}, outcome_requirements:[{id,predicate,sources}]}; without it no claim counts")
	verify.Flags().String("anchor-witness-policy", "", "With --history and --receipt, on the same files as --receipt: the witness policy you accept, JSON {\"witnesses\":[{\"name\",\"keys\":[hex DER SubjectPublicKeyInfo]}]}; without it no receipt can pass")
	verify.AddCommand(verifyUCPCheckoutCommand())
	return NarrateByOutcome(verify, verifyNarration)
}

// withTarget opens p for use, runs fn, and joins t.Close() into its error.
func withTarget(ctx context.Context, p Profile, use TargetUse, fn func(*Target) error) (err error) {
	t, err := OpenTarget(ctx, p, use)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()
	return fn(t)
}

func selectedWritable(c *cobra.Command) (Profile, error) {
	p, err := Selected(c)
	if err == nil && p.ReadOnly {
		return Profile{}, ErrReadOnlyCLL
	}
	return p, err
}

func readTargetUse(p Profile, normal TargetUse) TargetUse {
	if p.Type == LedgerProfileType {
		return UseRead
	}
	return normal
}
