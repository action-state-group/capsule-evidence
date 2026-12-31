// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/spf13/cobra"
)

// The narration contract (capsule-cli#345): every result object an agent
// reads says whether to speak and exactly what. voice is one of these; say
// is the text to speak verbatim, lines joined by "\n", with its values filled
// here from sealed fields, never by the agent. Words come from one wording
// pack (aac.wording-pack/v0): the built-in neutral pack, or the complete pack
// the profile pins (profile update --wording).
const (
	VoiceSilent = "silent"
	VoiceAsk    = "ask"
	VoiceLine   = "line"
	VoiceReport = "report"
	VoiceError  = "error"
)

// Narration is the part of a result an agent speaks from. Empty fields are
// left out of the output.
type Narration struct {
	Voice  string  `json:"voice"`
	Say    string  `json:"say,omitempty"`
	Ask    *Ask    `json:"ask,omitempty"`
	Attach *Attach `json:"attach,omitempty"`
	// Hold is true with voice error only: the agent stops, and goes on with
	// nothing that pays or shares.
	Hold bool `json:"hold,omitempty"`
	// Reason is set on a failed verify: the built-in line of the key Say was
	// taken from, so the two never disagree. It is not printed with the
	// narration; the failure fields carry it (NarrateByOutcome).
	Reason string `json:"-"`
	// Wording is "built-in" when the profile's pinned pack could not be
	// used and the built-in pack spoke instead.
	Wording string `json:"wording,omitempty"`
}

// Ask is a card the agent shows the user (voice ask). On a check it is the
// sealed card's parts; Options are the check's sealed options. Terms names
// each term a yes agrees to beside the action itself. Reply "words" says
// the answer is the user's own words rather than a button.
type Ask struct {
	Tag        string      `json:"tag"`
	Question   string      `json:"question"`
	Facts      string      `json:"facts,omitempty"`
	Terms      string      `json:"terms,omitempty"`
	Why        []string    `json:"why,omitempty"`
	GoodToKnow string      `json:"good_to_know,omitempty"`
	Next       string      `json:"next,omitempty"`
	Options    []AskOption `json:"options"`
	Reply      string      `json:"reply,omitempty"`
	// HoldSay is what to say when the user holds and no command runs (a
	// card no answer is sealed for).
	HoldSay string `json:"hold_say,omitempty"`
	// WhyKey is the pack key that says the reasons, when not the default
	// "Why I'm asking" (a deny says why it stopped).
	WhyKey string `json:"-"`
}

// AskOption is one button: its label and the choice `deal note --kind
// approval --choice` takes for it.
type AskOption struct {
	Label  string `json:"label"`
	Choice string `json:"choice"`
}

// Attach is the page a report sends after its lines.
type Attach struct {
	Path      string `json:"path"`
	MediaType string `json:"media_type"`
	Label     string `json:"label"`
}

// Narrate adds n's fields to a result map before Output.
func Narrate(out map[string]any, n Narration) map[string]any { //nolint:antislop // exported; plugins pass whatever result object their command prints
	out["voice"] = n.Voice
	if n.Say != "" {
		out["say"] = n.Say
	}
	if n.Ask != nil {
		out["ask"] = n.Ask
	}
	if n.Attach != nil {
		out["attach"] = n.Attach
	}
	if n.Hold {
		out["hold"] = true
	}
	if n.Wording != "" {
		out["wording"] = n.Wording
	}
	return out
}

// Lines joins the non-empty lines of a say.
func Lines(lines ...string) string {
	return strings.Join(slices.DeleteFunc(lines, func(s string) bool { return s == "" }), "\n")
}

// WordingPackID names the built-in neutral pack.
const WordingPackID = "capsulectl.wording/v0"

// Wording is part of the bundle check.
type Wording = bundlecore.Wording

// BuiltinWording is part of the bundle check.
func BuiltinWording() Wording {
	return bundlecore.BuiltinWording()
}

// registeredWording is the built-in pack a plugin added to its own process,
// and registeredWordingBytes that pack as the plugin ships it: its
// cli-plugin-metadata handshake carries it (pluginInfo.Wording), so the core
// process checks a pinned pack against the plugin's keys too.
var (
	registeredWordingBytes []byte
)

// RegisterWording adds a plugin's own built-in wording pack to this process,
// beside the core's: the keys its commands speak that the core's pack does
// not hold. A plugin calls it once, before anything speaks (from init or at
// the top of main). A pack that is not valid, is in another locale, or holds
// a key of the core's pack is a build defect and panics, as a late or second
// call does.
func RegisterWording(raw []byte) {
	if bundlecore.WordingFrozen.Load() || bundlecore.RegisteredWording != nil {
		panic("RegisterWording: call it once, before anything speaks")
	}
	w, err := pluginPack(raw)
	if err != nil {
		panic("RegisterWording: " + err.Error())
	}
	bundlecore.RegisteredWording, registeredWordingBytes = &w, slices.Clone(raw)
}

// pluginPack parses a plugin's built-in pack: a valid pack in the core's
// locale that adds keys and redefines none of the core's.
func pluginPack(raw []byte) (Wording, error) {
	w, err := bundlecore.ParseWording(raw)
	if err != nil {
		return Wording{}, errors.New("the plugin's wording pack is " + err.Error())
	}
	core := bundlecore.CoreWording()
	if w.Locale != core.Locale {
		return Wording{}, fmt.Errorf("the plugin's wording pack is in locale %s, the core's in %s", w.Locale, core.Locale)
	}
	for _, k := range slices.Sorted(maps.Keys(w.Entries)) {
		if _, ok := core.Entries[k]; ok {
			return Wording{}, errors.New("the plugin's wording pack redefines the core's key " + k)
		}
	}
	return w, nil
}

// BuiltinWordingBytes is the core's built-in pack as distributed.
func BuiltinWordingBytes() []byte { return slices.Clone(bundlecore.CoreBuiltinWordingBytes) }

// builtinPacks is what a pinned pack must cover: the core's built-in pack
// and, for the plugin it also speaks for, that plugin's (Plugin names it,
// capsulectl-<Plugin>; empty when there is none). One pack is never mixed
// with another, so a pinned pack holds every key of both.
type builtinPacks struct {
	Plugin string
	Core   map[string]string
	Own    map[string]string
}

// processPacks are the packs this process speaks with.
func processPacks() builtinPacks {
	b := builtinPacks{Core: bundlecore.CoreWording().Entries}
	if bundlecore.RegisteredWording != nil {
		b.Plugin, b.Own = runningPlugin, bundlecore.RegisteredWording.Entries
	}
	return b
}

// profilePacks are the packs the commands of p speak with across processes:
// the core's, plus the built-in pack of the plugin that keeps p's log, from
// its handshake when that plugin is not this process. A plugin whose
// handshake carries no pack speaks with the core's words alone. A plugin
// that is not installed, or whose pack is not one, is an error: its keys
// cannot be checked.
func profilePacks(p Profile) (builtinPacks, error) {
	owner := p.LogPlugin()
	if owner == "" {
		return builtinPacks{Core: bundlecore.CoreWording().Entries}, nil
	}
	if owner == runningPlugin {
		return processPacks(), nil
	}
	plugins, refused := discoverPluginFor(owner)
	for _, info := range plugins {
		if info.Name != owner {
			continue
		}
		b := builtinPacks{Plugin: owner, Core: bundlecore.CoreWording().Entries}
		if len(info.Wording) > 0 {
			w, err := pluginPack(info.Wording)
			if err != nil {
				return builtinPacks{}, fmt.Errorf("capsulectl-%s: %w", owner, err)
			}
			b.Own = w.Entries
		}
		return b, nil
	}
	return builtinPacks{}, missingPluginError(owner, refused)
}

// missing are the keys of b w lacks, the core's and the plugin's apart.
func (b builtinPacks) missing(w Wording) (core, own []string) {
	lacks := func(ref map[string]string) []string {
		var out []string
		for k := range ref {
			if _, ok := w.Entries[k]; !ok && !slices.Contains(optionalKeys, k) {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		return out
	}
	return lacks(b.Core), lacks(b.Own)
}

// hidingTerms is the first card.terms entry of w that could hide a term
// from the card's terms line, or "": an approval adopts exactly the terms
// that line names (capsule-cli#380), so each entry must say something and
// use exactly the built-in entry's placeholders, whichever of b's packs
// holds it. One missing drops a term; one extra is never filled, and Line
// then says nothing at all.
func (b builtinPacks) hidingTerms(w Wording) string {
	builtin := maps.Clone(b.Core)
	maps.Copy(builtin, b.Own)
	placeholders := func(text string) []string {
		return slices.Compact(slices.Sorted(slices.Values(bundlecore.Placeholder.FindAllString(text, -1))))
	}
	for _, k := range slices.Sorted(maps.Keys(builtin)) {
		if !strings.HasPrefix(k, "card.terms.") {
			continue
		}
		// An absent entry is a missing key, which missing reports.
		got, ok := w.Entries[k]
		if !ok {
			continue
		}
		if strings.TrimSpace(got) == "" || !slices.Equal(placeholders(got), placeholders(builtin[k])) {
			return k
		}
	}
	return ""
}

// lacksOwn is the line for a pack that holds the core's keys but not the
// plugin's: a pack made from the core's pack alone, as one was before the
// plugin's words left the core.
func (b builtinPacks) lacksOwn(own []string) string {
	return fmt.Sprintf("lacks %d of the capsulectl-%s plugin's keys, first %s: a pack that plugin speaks with holds the core's keys and its own", len(own), b.Plugin, own[0])
}

func packDigest(raw []byte) string { return BytesDigest(raw) }

// ProfileWording is a profile's pinned wording pack.
type ProfileWording struct {
	Path   string `yaml:"path,omitempty" mapstructure:"path"`
	SHA256 string `yaml:"sha256,omitempty" mapstructure:"sha256"`
}

// pinWording pins the pack at path on p, or removes the pin for "". A pack
// that is not valid, cannot be checked against the plugin that keeps p's log
// or could hide a term a yes agrees to is refused. A pack that only lacks
// keys is pinned, as ActiveWording accepts it at run time: the whole built-in
// pack speaks, and notice says so (empty for a complete pack), so a plugin
// built before a key was added keeps installing on a newer core.
func pinWording(p *Profile, path string) (notice string, err error) {
	if path == "" {
		p.Wording = ProfileWording{}
		return "", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", InputError("--wording needs a readable file path")
	}
	raw, err := ReadInput(abs)
	if err != nil {
		return "", err
	}
	w, err := bundlecore.ParseWording(raw)
	if err != nil {
		return "", InputError("--wording " + path + " is " + err.Error())
	}
	b, err := profilePacks(*p)
	if err != nil {
		// err names a plugin and a key or locale, never a secret.
		return "", startUpHint(errors.Is(err, errStartUpTimeout), fmt.Sprintf("--wording %s cannot be checked against the words of the plugin that keeps this profile's log: %v", path, err))
	}
	if k := b.hidingTerms(w); k != "" {
		return "", InputError(fmt.Sprintf("--wording %s could hide a term a yes agrees to: %s must say something and use exactly the built-in entry's placeholders", path, k))
	}
	p.Wording = ProfileWording{Path: abs, SHA256: packDigest(raw)}
	if lacks := b.lacking(w); lacks != "" {
		return lacks + ". " + builtinUntilUpdated, nil
	}
	return "", nil
}

// builtinUntilUpdated closes every notice and warning about a pack that
// lacks keys: what the user hears meanwhile and what fixes it.
// lackingPrefix starts every line lacking returns.
const lackingPrefix = "the pinned wording pack lacks"

const builtinUntilUpdated = "This profile uses the built-in wording for everything, not just the missing keys, until the pack is updated."

// lacking is why w cannot be used with b, when it lacks keys, or "". Shared
// by the pin and the run time so the two never say different things.
func (b builtinPacks) lacking(w Wording) string {
	core, own := b.missing(w)
	switch {
	case len(core) > 0:
		return lackingPrefix + " keys this release uses: " + strings.Join(core, ", ")
	case len(own) > 0:
		return "the pinned wording pack " + b.lacksOwn(own)
	}
	return ""
}

// ActiveWording is the pack p speaks with in this process, and why the
// pinned one is not used when it is not: missing, changed since it was
// pinned, lacking a key this process speaks (a later release's, or a
// plugin's), or wording the card's terms line so it could hide a term a yes
// agrees to (hidingTerms). Then the whole built-in pack is used, never a mix
// of the two.
func ActiveWording(p Profile) (Wording, string) {
	return activeWording(p, processPacks())
}

// profileWording is ActiveWording checked against every pack p's commands
// speak with, in this process or the plugin's (doctor). When the plugin's
// pack cannot be read, the pack is checked as this process's commands use
// it, and notice says the plugin's keys were not checked.
func profileWording(p Profile) (w Wording, problem, notice string) {
	b, err := profilePacks(p)
	if err != nil {
		w, problem = ActiveWording(p)
		return w, problem, "the pinned wording pack was not checked against the words of the plugin that keeps this profile's log: " + err.Error()
	}
	w, problem = activeWording(p, b)
	return w, problem, ""
}

func activeWording(p Profile, b builtinPacks) (Wording, string) {
	if p.Wording.Path == "" {
		return BuiltinWording(), ""
	}
	raw, err := os.ReadFile(p.Wording.Path)
	switch {
	case err != nil:
		return BuiltinWording(), "the pinned wording pack cannot be read: " + p.Wording.Path
	case packDigest(raw) != p.Wording.SHA256:
		return BuiltinWording(), "the pinned wording pack changed since it was pinned: pin it again with profile update --wording"
	}
	w, err := bundlecore.ParseWording(raw)
	if err != nil {
		return BuiltinWording(), "the pinned wording pack is " + err.Error()
	}
	if lacks := b.lacking(w); lacks != "" {
		return BuiltinWording(), lacks
	}
	if k := b.hidingTerms(w); k != "" {
		return BuiltinWording(), "the pinned wording pack could hide a term a yes agrees to: " + k
	}
	w.Source = "pinned"
	return w, ""
}

// V is part of the bundle check.
type V = bundlecore.V

// outputWritten counts what this process wrote to its stdout, so a failure
// that already printed something gets no error object after it.
var outputWritten atomic.Int64

// Stdout is the process's stdout, counted. Mains hand it to the root
// command; a plugin is given the file itself.
type Stdout struct{ File *os.File }

func (s Stdout) Write(b []byte) (int, error) {
	n, err := s.File.Write(b)
	outputWritten.Add(int64(n))
	return n, err
}

// stdoutFile is w's file when w is the counted stdout, so a plugin writes to
// the real stdout and not behind a pipe.
func stdoutFile(w io.Writer) io.Writer {
	switch s := w.(type) {
	case Stdout:
		return s.File
	case *heldStdout:
		// Whatever the core printed before the plugin goes out first.
		_ = s.flush()
		return s.File
	}
	return w
}

// errPluginNotStarted marks a plugin that never ran: it wrote nothing, so
// the core speaks its error.
var errPluginNotStarted = errors.New("plugin not started")

// NarrationExempt, on a command's Annotations, marks an operator command no
// agent runs (a monitor): its failure keeps its own plain line and no object.
const NarrationExempt = "narration-exempt"

// ErrorPhase tells, for a failed command, whether the user's step had
// happened yet: "before" (nothing was done), "after" (it happened outside,
// and the record may be incomplete) or "other". A plugin sets it for its
// own commands.
var ErrorPhase = func(*cobra.Command) string { return "other" }

// Exit ends a main: the error line on stderr as before, and, when the
// command wrote nothing to stdout, one error object an agent speaks from.
// It returns the exit code.
func Exit(cmd *cobra.Command, err error, name string) int {
	return exitTo(Stdout{File: os.Stdout}, os.Stderr, cmd, err, name)
}

func exitTo(stdout, stderr io.Writer, cmd *cobra.Command, err error, name string) int {
	msg := SafeError(err)
	if msg != "" {
		fmt.Fprintln(stderr, name+": "+msg)
	}
	// The error object is for a program reading stdout. A person at a
	// terminal has the line above, unless the run asked for the JSON.
	if msg != "" && personReads(cmd, stdout) && !wantsJSON(cmd) {
		return ExitCode(err)
	}
	if obj := errorObject(cmd, err); obj != nil && outputWritten.Load() == 0 {
		_ = encodePlain(stdout, obj)
	}
	return ExitCode(err)
}

// terminalKey is the context key under which a test says whether a person
// reads stdout.
type terminalKey struct{}

// personReads is whether cmd's stdout, w, is read by a person: it is a
// terminal, unless the command's context says.
func personReads(cmd *cobra.Command, w io.Writer) bool {
	if cmd != nil && cmd.Context() != nil {
		if said, ok := cmd.Context().Value(terminalKey{}).(bool); ok {
			return said
		}
	}
	return stdoutIsTerminal(w)
}

// stdoutIsTerminal is whether w is a terminal (a character device).
func stdoutIsTerminal(w io.Writer) bool {
	var f *os.File
	switch out := w.(type) {
	case Stdout:
		f = out.File
	case *os.File:
		f = out
	}
	if f == nil {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// errorResult is the error object: the members of Failure and Narration and the
// local policy, declared in the order of their names, which is how they print.
type errorResult struct {
	Ask              *Ask            `json:"ask,omitempty"`
	Attach           *Attach         `json:"attach,omitempty"`
	AvailableActions []FailureAction `json:"available_actions"`
	Error            string          `json:"error,omitempty"`
	ErrorClass       string          `json:"error_class,omitempty"`
	Hold             bool            `json:"hold,omitempty"`
	// Policy is localPolicy's object.
	Policy      any    `json:"policy,omitempty"`
	Reason      string `json:"reason"`
	Requirement string `json:"requirement"`
	Retryable   bool   `json:"retryable"`
	Say         string `json:"say,omitempty"`
	SpecVersion string `json:"spec_version"`
	Status      string `json:"status,omitempty"`
	Voice       string `json:"voice"`
	Wording     string `json:"wording,omitempty"`
}

// errorObject is the error result for a failed command, or nil when none is
// written: a plugin that ran (it speaks for itself) or an exempt command.
func errorObject(cmd *cobra.Command, err error) *errorResult {
	// A plugin that spoke (its stdout is counted, or went to a terminal) is
	// not spoken for again: exitTo writes nothing once output was written. One
	// that failed without a word gets this object.
	for c := cmd; c != nil; c = c.Parent() {
		if c.Annotations[NarrationExempt] != "" {
			return nil
		}
	}
	phase := "other"
	build := func(w Wording) Narration {
		return Narration{Voice: VoiceError, Hold: true, Say: cmp.Or(refusalSay(w, errorCause(err)), Lines(w.Line("say.error."+phase, nil), causeLine(w, errorCause(err))))}
	}
	n := speakWith(Profile{}, false, build)
	if cmd != nil {
		phase = ErrorPhase(cmd)
		n = NarrateWith(cmd, build)
	}
	f := FailureOf(err)
	out := &errorResult{
		Ask: n.Ask, Attach: n.Attach, AvailableActions: f.AvailableActions,
		Error: f.Error, ErrorClass: f.ErrorClass, Hold: n.Hold,
		Reason: f.Reason, Requirement: f.Requirement, Retryable: f.Retryable,
		Say: n.Say, SpecVersion: f.SpecVersion, Status: f.Status,
		Voice: n.Voice, Wording: n.Wording,
	}
	var policyName string
	if cmd != nil {
		policyName, _ = cmd.Flags().GetString("profile")
	}
	if policy := localPolicy(policyName); policy != nil {
		out.Policy = policy
	}
	return out
}

// optionalKeys are core keys a pinned pack may lack: it then says what it said
// before they were added.
var optionalKeys = []string{"say.error.cause.refused", "say.error.cause.you_refused", "say.error.cause.check_no_answer", "say.error.refused", "say.verify.store_changed", "say.verify.witness_failed"}

// causeLine is w's sentence for cause.
func causeLine(w Wording, cause string) string {
	key := "say.error.cause." + cause
	line := w.Line(key, nil)
	if line == "" && slices.Contains(optionalKeys, key) {
		return w.Line("say.error.cause.other", nil)
	}
	return line
}

// refusalSay is all a refusal says, with no opening line: an opening that
// promises a retry, or says nothing was recorded, is untrue of one. "" for
// another cause, or for a pack without the line.
func refusalSay(w Wording, cause string) string {
	switch cause {
	case "refused":
		return w.Line("say.error.refused", nil)
	case "you_refused", "check_no_answer":
		return w.Line("say.error.cause."+cause, nil)
	}
	return ""
}

// errorCause is the cause key for an error's class.
func errorCause(err error) string {
	var refusal pluginRefusal
	switch {
	case errors.As(err, &refusal):
		return "plugin_refused"
	// Before ErrInput: the publisher checks join both (cli/storage.go).
	case errors.Is(err, errNoPluginsUnderTag):
		return "no_plugins_under_tag"
	case errors.Is(err, errNoSuchPlugin):
		return "no_such_plugin"
	case errors.Is(err, errNoPluginsForDevice):
		return "no_plugins_for_device"
	case errors.Is(err, errOwnKeyUntrusted):
		return "own_key_untrusted"
	case errors.Is(err, artifact.ErrUntrustedSigner):
		return "untrusted_signer"
	case errors.Is(err, ErrInput):
		return "input"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPending):
		return "pending"
	case errors.Is(err, ErrPartial):
		return "partial"
	case errors.Is(err, ErrPaused):
		return "paused"
	case errors.Is(err, ErrNoAnswer):
		return "no_answer"
	case errors.Is(err, errStoreNotInitialized):
		return "not_set_up"
	case refusalCause(err) != "":
		return refusalCause(err)
	default:
		return "other"
	}
}

// Run executes a main's root command with the counted stdout and returns
// the exit code, writing the error line and, when nothing was printed, the
// error object.
func Run(ctx context.Context, root *cobra.Command, name string) int {
	return runTo(ctx, root, name, os.Stdout, os.Stderr)
}

func runTo(ctx context.Context, root *cobra.Command, name string, stdout *os.File, stderr io.Writer) int {
	outputWritten.Store(0)
	// Output is held until the command ends, so a failure that already
	// printed its result carries the failure fields in that one object.
	held := &heldStdout{File: stdout}
	out := Stdout{File: stdout}
	root.SetOut(held)
	root.SetErr(stderr)
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		if werr := held.flush(); werr != nil || held.err != nil {
			fmt.Fprintln(stderr, name+": could not write the result to stdout")
			return 1
		}
		return 0
	}
	err = unknownCommandError(root, name, err)
	if held.buf.Len() > 0 {
		var policyName string
		if cmd != nil {
			policyName, _ = cmd.Flags().GetString("profile")
		}
		if merr := held.mergeFailure(err, localPolicy(policyName)); merr != nil || held.err != nil {
			fmt.Fprintln(stderr, name+": could not write the result to stdout")
		}
	}
	return exitTo(out, stderr, cmd, err, name)
}

// narratedByOutcome marks a command whose voice follows its outcome (the
// error it returns), known only after it printed: Output then adds no
// default voice, and NarrateByOutcome adds one after the run.
const narratedByOutcome = "narrated-by-outcome"

func byOutcome(c *cobra.Command) bool {
	for ; c != nil; c = c.Parent() {
		if c.Annotations[narratedByOutcome] != "" {
			return true
		}
	}
	return false
}

// NarrateByOutcome wraps cmd's RunE: what it prints is held, and when it is
// one result object, narrate's fields for the run's outcome are added to it
// before it is written. Members keep their order (verify --history's report
// is read in order).
func NarrateByOutcome(cmd *cobra.Command, narrate func(c *cobra.Command, result map[string]any, err error) Narration) *cobra.Command { //nolint:antislop // exported; narrate reads whatever result object the wrapped command printed
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[narratedByOutcome] = "true"
	run := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		out := c.OutOrStdout()
		var held strings.Builder
		c.SetOut(&held)
		err := run(c, args)
		c.SetOut(out)
		text := held.String()
		var result map[string]any
		trimmed := strings.TrimRight(text, "\n")
		if json.Unmarshal([]byte(trimmed), &result) != nil || !strings.HasSuffix(trimmed, "}") {
			_, werr := io.WriteString(out, text)
			return errors.Join(err, werr)
		}
		// A result that already carries a voice was spoken by its producer,
		// as a plugin forwarded to writes its own: it speaks for itself, so
		// it passes through byte for byte and a second voice and say are
		// never added (capsule-cli#679).
		if _, spoken := result["voice"]; spoken {
			markResult(out)
			_, werr := io.WriteString(out, text)
			return errors.Join(err, werr)
		}
		n := narrate(c, result, err)
		fields, merr := marshalPlain(n)
		if err != nil && n.Reason != "" {
			err = reasonedError{err, n.Reason}
		}
		if merr != nil {
			return errors.Join(err, merr)
		}
		markResult(out)
		_, werr := io.WriteString(out, strings.TrimSuffix(trimmed, "}")+","+string(fields[1:])+"\n")
		return errors.Join(err, werr)
	}
	return cmd
}

// VerifyNarration is verifyNarration for a plugin's own verify verb
// (NarrateByOutcome(verb, VerifyNarration)): the same words for the verdict, a
// served refusal and the extensions not read here.
func VerifyNarration(c *cobra.Command, result map[string]any, err error) Narration { //nolint:antislop // exported; NarrateByOutcome's callback signature
	return verifyNarration(c, result, err)
}

// verifyNarration is verify's report line: unchanged when every check
// passed, unable when something could not be checked here (exit 3), refused
// when the only gap is a refusal the other side signed (also exit 3), changed
// when a check failed. A History that failed a check is not a file that
// changed, so it has its own line; a stapled card that checks out but answers
// no request has another, and one where nothing failed but a key was not given
// names the checks that could not run (both exit 3; the verdict stays
// NOT_ACCEPTED).
func verifyNarration(c *cobra.Command, result map[string]any, err error) Narration { //nolint:antislop // NarrateByOutcome's callback signature
	key, vals := verifyKey(result["checkpoint"], result["entries"], err)
	// A store is this log, not this file: verify with no file of its own.
	if key == "say.verify.changed" && (errors.As(err, &errStoreFailure{}) || storeVerify(c)) {
		key = "say.verify.store_changed"
	}
	reason := ""
	if err != nil {
		// reason copies nothing from the file checked: the date a History
		// claims stays in say. {checks} are this verifier's own names.
		plain := key
		if plain == "say.verify.no_history" {
			plain = "say.verify.no_history_undated"
		}
		reason = BuiltinWording().Line(plain, vals)
	}
	// Whatever the verdict, the line says which extensions this verifier did
	// not interpret: VALID is what it checked, not everything the file
	// carries, and a reader of an INCOMPLETE one must know what was never
	// looked at (capsule-cli#428).
	kinds := uninterpretedKinds(result)
	// A deal file holds records in its x-deal-v1 part, which this verifier
	// does not read, so its line says which records were checked and which
	// command checks the rest (capsule-evidence#1395).
	deal := hasUninterpreted(result, dealExtension)
	// A plugin that reported every part checked leaves none to name, and a
	// file checked in part names its parts in its own line.
	// A failed subject statement was checked, and the line is its failure.
	if c != nil && c.Annotations[partsChecked] != "" || errors.As(err, &checkedInPart{}) || errors.As(err, &errSubjectShort{}) {
		kinds, deal = nil, false
	}
	// A failed --receipt leaves an accepted History accepted, with no finding,
	// so the line says it (#1324).
	witnessed, _ := result["anchor_witnessed"].(map[string]any)
	noWitness := result["verdict"] == "ACCEPTED" && witnessed["status"] == statusFail
	// A file that was checked and rests on a checkpoint in the earlier form
	// says so, in the words of the Python package's evidence-file check.
	checkpoint, _ := result["checkpoint"].(map[string]any)
	labels, _ := checkpoint["findings"].([]any)
	earlierForm := result["verdict"] != "INVALID" && key != "say.verify.unable" && slices.Contains(labels, any(bundlecore.EarlierForm))
	// A reader's witness check of an extension (a deal plugin's `witnessed`
	// member) never changes the verdict, so the line says when it failed
	// (#1648), in the file's own report and in a composed member's.
	witnessFailed := false
	for reports := []any{result}; len(reports) > 0; {
		report, _ := reports[0].(map[string]any)
		reports = reports[1:]
		entries, _ := report["extensions"].([]any)
		for _, raw := range entries {
			entry, _ := raw.(map[string]any)
			check, _ := entry["witnessed"].(map[string]any)
			witnessFailed = witnessFailed || check["status"] == "failed"
			composed, _ := entry["composed"].(map[string]any)
			members, _ := composed["members"].([]any)
			for _, raw := range members {
				member, _ := raw.(map[string]any)
				reports = append(reports, member["bundle"])
			}
		}
	}
	return NarrateWith(c, func(w Wording) Narration {
		say := w.Line(key, vals)
		if say == "" && key == "say.verify.store_changed" {
			say = w.Line("say.verify.changed", nil)
		}
		if noWitness && say != "" {
			if more := w.Line("say.verify.receipt_no_witness", nil); more != "" {
				say += " " + more
			}
		}
		if deal { // may replace the line, so it comes before what is added to it
			identities, _ := result["record_identity"].(map[string]any)
			parts, _ := result["not_read"].([]any)
			say = dealSay(w, len(identities), kinds, key, vals, say, dealCommand(c, parts))
		}
		if witnessFailed && say != "" {
			// A pinned pack may be older than this line, so the built-in words stand in.
			const key = "say.verify.witness_failed"
			say += " " + cmp.Or(w.Line(key, nil), BuiltinWording().Line(key, nil))
		}
		if earlierForm && say != "" {
			// A pinned pack may be older than this line, so the built-in words stand in.
			const key = "say.verify.earlier_form"
			say += " " + cmp.Or(w.Line(key, nil), BuiltinWording().Line(key, nil))
		}
		// What to do next ends the line: it may end in a command.
		var partly checkedInPart
		if errors.As(err, &partly) && partly.next != "" && say != "" {
			say += " " + partly.next
		}
		switch {
		case deal:
		case say == "":
		case len(kinds) > 0:
			if more := w.Line("say.verify.not_read", V{"kinds": strings.Join(kinds, ", ")}); more != "" {
				say += " " + more
			}
		}
		return Narration{Voice: VoiceReport, Say: say, Reason: reason}
	})
}

// dealSay is the line for a deal file: what was not checked and the command
// that checks it come first, and "unchanged" speaks only for the records the
// file lists. Any other line, a failure's included, stays first.
func dealSay(w Wording, records int, kinds []string, key string, vals V, say, command string) string {
	// A pack that cannot word the outcome must not take the rest with it.
	say = cmp.Or(say, BuiltinWording().Line(key, vals))
	notRead := V{"parts": strconv.Itoa(len(kinds)), "kinds": strings.Join(kinds, ", ")}
	notReadKey := "say.verify.deal_not_read"
	if len(kinds) == 1 {
		notReadKey += "_one"
	}
	// Carried contents are the part a reader takes to have been checked.
	if slices.ContainsFunc(kinds, func(kind string) bool { return strings.HasSuffix(kind, "/payloads") }) {
		notReadKey = "say.verify.deal_contents_not_read"
	}
	// A pack that words one of these with a placeholder it does not get would
	// drop what was not checked, so the built-in words stand in.
	line := func(key string, vals V) string {
		return cmp.Or(w.Line(key, vals), BuiltinWording().Line(key, vals))
	}
	unread := line(notReadKey, notRead) + " " + line("say.verify.deal_command", V{"command": command})
	if key != "say.verify.unchanged" {
		return say + " " + unread
	}
	checkedKey := "say.verify.deal_unchanged"
	if records == 1 {
		checkedKey += "_one"
	}
	return unread + " " + line(checkedKey, V{"n": strconv.Itoa(records)})
}

// dealCommand is the command the line names: the one the report's not_read
// carries, which knows the path a plugin passed without a --bundle flag, else
// the one for c's flag.
func dealCommand(c *cobra.Command, notRead []any) string {
	for _, raw := range notRead {
		part, _ := raw.(map[string]any)
		if command, _ := part["command"].(string); part["kind"] == dealExtension && command != "" {
			return command
		}
	}
	return dealVerify(bundleFlag(c))
}

// bundleFlag is the --bundle path c was given, empty for a command without one.
func bundleFlag(c *cobra.Command) string {
	if c == nil || c.Flags().Lookup("bundle") == nil {
		return ""
	}
	path, _ := c.Flags().GetString("bundle")
	return path
}

// storeVerify reports capsulectl's own verify run on a profile's store.
func storeVerify(c *cobra.Command) bool {
	if c == nil || c.Flags().Lookup("bundle") == nil {
		return false
	}
	// By value, as verify dispatches: --bundle="" verifies the store.
	for _, name := range []string{"bundle", "capsule", "history"} {
		if file, _ := c.Flags().GetString(name); file != "" {
			return false
		}
	}
	return true
}

// verifyKey is the report line verify speaks for this outcome, and its values.
// checkpoint and entries are the result's members of those names.
func verifyKey(checkpoint, entries any, err error) (string, V) {
	key := "say.verify.unchanged"
	vals := V{}
	var notRun bundlecore.ErrChecksNotRun
	var noHistory bundlecore.ErrNoHistory
	var partly checkedInPart
	switch {
	case err == nil:
		// A profile's store with no checkpoint: nothing was locked.
		if checkpoint == partCheckpoint {
			key = "say.verify.part_checkpoint"
		}
		if checkpoint == noCheckpoint {
			key = "say.verify.no_checkpoint"
			if entries == float64(0) {
				key = "say.verify.empty"
			}
		}
	case errors.As(err, &notRun):
		key = "say.verify.history_checks_not_run"
		vals["checks"] = strings.Join(notRun.Checks, ", ")
	case errors.As(err, &noHistory):
		key = "say.verify.no_history_undated"
		if noHistory.Since != "" {
			key = "say.verify.no_history"
			vals["since"] = noHistory.Since
		}
	case errors.As(err, &errServedRefusalsOnly{}):
		key = "say.verify.refused"
	case errors.Is(err, ErrHistoryAnswersNoRequest):
		key = "say.verify.history_answers_no_request"
	case errors.As(err, &errUnlistedKey{}):
		key = "say.verify.unlisted_key"
	case errors.As(err, &errSubjectShort{}):
		key = "say.verify.subject_short"
	case errors.As(err, &partly):
		key = "say.verify.in_part"
		vals["kinds"] = strings.Join(named(partly.kinds), ", ")
	case errors.Is(err, ErrPartial):
		key = "say.verify.unable"
	case errors.Is(err, ErrHistoryNotAccepted):
		key = "say.verify.history_not_accepted"
	case errors.As(err, &errReceiptKind{}):
		key = "say.verify.receipt_kind"
	default:
		key = "say.verify.changed"
		// What a failed store check may say about a lock.
		var store errStoreFailure
		errors.As(err, &store)
		if store.signerOnly {
			key = "say.verify.signer_uncompared"
			if store.compared {
				key = "say.verify.signer_matched"
			}
		}
		switch checkpoint {
		case noCheckpoint:
			if !store.signerOnly {
				key = "say.verify.changed_no_checkpoint"
			}
		case lateCheckpoint:
			if !store.signerOnly {
				key = "say.verify.changed_after_checkpoint"
			}
		case mismatchCheckpoint:
			key = "say.verify.checkpoint_mismatch"
		case failedCheckpoint, unreadCheckpoint:
			key = "say.verify.checkpoint_unusable"
			if store.mismatch {
				key = "say.verify.checkpoint_unusable_and_record"
			}
		}
	}
	return key, vals
}

// doctorNarration is silent when nothing needs fixing, and one line with
// the number of problems when something does.
func doctorNarration(c *cobra.Command, result map[string]any, _ error) Narration { //nolint:antislop // NarrateByOutcome's callback signature
	n := countIssues(result)
	if n == 0 {
		return Narration{Voice: VoiceSilent}
	}
	return NarrateWith(c, func(w Wording) Narration {
		if n == 1 {
			return Narration{Voice: VoiceLine, Say: w.Line("say.doctor.issues.one", nil)}
		}
		return Narration{Voice: VoiceLine, Say: w.Line("say.doctor.issues.other", V{"count": fmt.Sprint(n)})}
	})
}

// countIssues counts the "issue" members anywhere in a doctor report.
func countIssues(v any) int {
	n := 0
	switch t := v.(type) { //nolint:antislop // walks whatever object a command printed, stopping at issue members
	case map[string]any:
		for k, x := range t {
			if k == "issue" {
				if s, _ := x.(string); s != "" {
					n++
				}
				continue
			}
			if list, ok := x.([]any); ok && k == "issues" {
				n += len(list)
				continue
			}
			n += countIssues(x)
		}
	case []any:
		for _, x := range t {
			n += countIssues(x)
		}
	}
	return n
}

// Speak adds the narration build makes with p's wording to out. When the
// pinned pack cannot be used, the result says so ("wording": "built-in").
func Speak(out map[string]any, p Profile, build func(Wording) Narration) map[string]any { //nolint:antislop // exported; plugins pass whatever result object their command prints
	return Narrate(out, speakWith(p, true, build))
}

// speakWith builds a narration with p's wording (or the built-in pack when
// there is no profile), marked when a pinned pack could not be used.
func speakWith(p Profile, hasProfile bool, build func(Wording) Narration) Narration {
	w, problem := BuiltinWording(), ""
	if hasProfile {
		w, problem = ActiveWording(p)
	}
	n := build(w)
	if problem != "" {
		n.Wording = w.Source
	}
	return n
}

// NarrateWith builds a narration with the selected profile's wording, or
// the built-in pack when no profile is selected.
func NarrateWith(c *cobra.Command, build func(Wording) Narration) Narration {
	p, err := Selected(c)
	return speakWith(p, err == nil, build)
}

// whyLine says the reasons through the pack's key. After a closing label
// ("…: {why}.") each reason reads as its own sentence, with one full stop.
// A pack that puts {why} anywhere else keeps them one clause, joined with "; ".
func whyLine(w Wording, key string, why []string) string {
	if !strings.HasSuffix(w.Entries[key], ": {why}.") {
		return w.Line(key, V{"why": strings.Join(why, "; ")})
	}
	// Quotes and brackets around a reason are not its first letter or its end.
	const opening, closing = " \"'“‘(「『（", " \"'”’)」』）"
	said := slices.Clone(why)
	for i, reason := range said {
		if i > 0 {
			start := len(reason) - len(strings.TrimLeft(reason, opening))
			// A name that starts a reason keeps its case: iPhone, lamp.example.
			word, _, _ := strings.Cut(reason[start:], " ")
			if strings.IndexFunc(word, unicode.IsUpper) < 0 && !strings.Contains(strings.TrimRight(word, ".?!…"+closing), ".") {
				first, size := utf8.DecodeRuneInString(reason[start:])
				reason = reason[:start] + string(unicode.ToUpper(first)) + reason[start+size:]
			}
		}
		// An ellipsis inside brackets shortens what they hold, not the sentence.
		bare := strings.TrimRight(reason, closing)
		last, _ := utf8.DecodeLastRuneInString(bare)
		if !strings.ContainsRune(".?!…。？！", last) || last == '…' && strings.ContainsAny(reason[len(bare):], ")）") {
			reason = strings.TrimRight(reason, " ") + "."
		}
		said[i] = reason
	}
	// The label's own full stop closes the last sentence.
	text := w.Line(key, V{"why": strings.Join(said, " ")})
	return strings.TrimSuffix(text, ".")
}

// AskText is a card as the lines the user reads: the tag, the question,
// the facts, the terms a yes agrees to, why it is asked, what is good to
// know and what comes next.
// Button labels are not part of it.
func AskText(w Wording, a Ask) string {
	lines := []string{a.Tag, a.Question, a.Facts, a.Terms}
	if len(a.Why) > 0 {
		lines = append(lines, whyLine(w, cmp.Or(a.WhyKey, "card.why.label"), a.Why))
	}
	if a.GoodToKnow != "" {
		lines = append(lines, w.Line("card.good_to_know.label", V{"text": a.GoodToKnow}))
	}
	if a.Next != "" {
		lines = append(lines, w.Line("card.next.label", V{"text": a.Next}))
	}
	if a.Reply == "words" {
		lines = append(lines, w.Line("card.reply.words", nil))
	}
	return Lines(lines...)
}

// What the report did not read is the assessment's, so a program importing
// capsulectl/bundlecheck gets not_read too.
const dealExtension = bundlecore.DealExtension

type notReadPart = bundlecore.NotReadPart

var (
	dealVerify         = bundlecore.DealVerify
	hasUninterpreted   = bundlecore.HasUninterpreted
	uninterpretedKinds = bundlecore.UninterpretedKinds
)
