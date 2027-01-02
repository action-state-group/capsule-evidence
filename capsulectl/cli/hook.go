// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/spf13/cobra"
)

// hookPhase is where in a tool call's life a host's hook fired.
type hookPhase int

const (
	hookIgnored    hookPhase = iota // an event that records nothing
	hookBefore                      // the call is about to run
	hookSucceeded                   // the host reports the call succeeded
	hookFailed                      // the host reports the call failed
	hookDenied                      // the host reports the call will not run
	hookSessionEnd                  // the session is over
)

// hookEvent is one host hook message, in the recorder's own terms.
type hookEvent struct {
	Phase   hookPhase
	Session string
	CallID  string // empty when the host gives none
	Tool    string
	// Each is nil when the host sent none.
	Input, Output, Error json.RawMessage
	// ReadOnly is the host's own word that the tool only reads.
	ReadOnly bool
	// ShellCommand is the command line when the tool is the host's shell.
	ShellCommand string
}

const (
	hookCallKind        = "hook-tool-call/v0"
	hookOutcomeKind     = "hook-tool-outcome/v0"
	hookMissedKind      = "hook-missed-events/v0"
	hookOutcomeArtifact = "tool_outcome"

	hookDefaultTimeout = 5 * time.Second
	hookMaxTimeout     = time.Minute
	// hookGrace is how long past its deadline a run may still finish what it
	// is writing, so that a record just sealed is not counted as missed.
	hookGrace = 250 * time.Millisecond
)

// hookRecorder records one event.
type hookRecorder struct {
	host          string
	profile       Profile
	operator      string
	developer     string
	state         hookState
	marker        string
	timeout       time.Duration
	recordReads   bool
	readOnlyTools []string
	selfSealing   []string
	missed        []string // markers this run seals the count of
	sealed        atomic.Bool
	target        *Target
	key           ed25519.PrivateKey
	now           func() time.Time
}

func newHookCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hook --host-file FILE",
		Short: "Record one tool call event from an agent host's hook, read from stdin",
		Long: "Reads one hook message from stdin and records it in the profile's log: a planned record before a tool call, and a confirmed or failed record after it, chained to the planned one. " +
			"The agent host runs this command; its hook settings decide whether a tool call waits for it or goes ahead when it fails. " +
			"Arguments, results and error text are recorded as digests. It prints nothing on success and exits 1 when it could not record. " +
			"It uses no network, so it needs a sqlite or jsonl profile whose log the core keeps.",
		RunE: func(c *cobra.Command, args []string) error {
			err := NoArgs(c, args)
			if err == nil {
				err = runHook(c)
			}
			return hookExit(c, err)
		},
	}
	cmd.SetFlagErrorFunc(hookExit)
	f := cmd.Flags()
	f.String("host-file", "", "The description of the agent host's hook messages, a capsule-hook-host/v0 JSON file that ships with the hook")
	f.String("operator", "", "The operator identity (default: the profile's operator; one is required)")
	f.String("developer", "", "The developer identity (default capsulectl)")
	f.Bool("record-reads", false, "Record every tool call the hook sees, plain reads included")
	f.StringSlice("read-only-tool", nil, "A tool, by the exact name the host uses, that only reads and is not recorded (repeatable)")
	f.StringSlice("self-sealing-tool", nil, "A tool, by the exact name the host uses, that seals its own calls: only its failed and denied calls are recorded here (repeatable)")
	f.Duration("timeout", hookDefaultTimeout, "Give up after this long; keep it under the host's own hook timeout")
	f.String("state", "", "The recorder's state directory (default $XDG_STATE_HOME/capsule/hook/PROFILE, or under ~/.local/state)")
	f.String("marker", "", "The marker file a hook script already created for this event under the state directory's events/")
	return cmd
}

// hookExit makes every failure exit status 1: some hosts read 2, the input
// error class, as "deny this tool call".
func hookExit(c *cobra.Command, err error) error {
	if err == nil {
		return nil
	}
	fmt.Fprintln(c.ErrOrStderr(), "capsulectl hook: not recorded, or not completely: "+SafeError(err))
	return &PluginExit{Code: 1}
}

func runHook(c *cobra.Command) (err error) {
	f := c.Flags()
	r := hookRecorder{now: time.Now}
	hostFile, _ := f.GetString("host-file")
	r.marker, _ = f.GetString("marker")
	r.timeout, _ = f.GetDuration("timeout")
	r.recordReads, _ = f.GetBool("record-reads")
	r.readOnlyTools, _ = f.GetStringSlice("read-only-tool")
	r.selfSealing, _ = f.GetStringSlice("self-sealing-tool")
	stateDir, _ := f.GetString("state")

	p, err := Selected(c)
	if err != nil {
		return err
	}
	if stateDir == "" {
		if stateDir, err = defaultHookStateDir(p.Name); err != nil {
			return err
		}
	}
	if stateDir, err = filepath.Abs(stateDir); err != nil {
		return err
	}
	r.profile, r.state = p, hookState{dir: stateDir}
	if err = r.state.init(); err != nil {
		return err
	}
	if err = r.mark(); err != nil {
		return err
	}
	// From here a failure leaves its marker behind, renamed, and the next
	// record counts it, unless the event's record is already in the log.
	defer func() {
		if err != nil && !r.sealed.Load() {
			err = errors.Join(err, os.Rename(r.marker, r.marker+hookMissedSuffix))
			return
		}
		// The marker is gone when a later run took this one for dead.
		if e := os.Remove(r.marker); !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}()

	host, err := loadHookHost(hostFile)
	if err != nil {
		return err
	}
	r.host = host.Host
	if r.timeout <= 0 || r.timeout > hookMaxTimeout {
		return InputError("--timeout must be over 0 and at most " + hookMaxTimeout.String())
	}
	ctx, cancel := context.WithTimeout(c.Context(), r.timeout)
	defer cancel()
	raw, err := readHookMessage(ctx, c.InOrStdin())
	if err != nil {
		return err
	}
	if len(raw) > MaxInput {
		return InputError("the hook message exceeds the 12 MiB size limit")
	}
	ev, err := host.parse(raw)
	if err != nil {
		return InputError(err.Error())
	}
	if ev.Phase == hookIgnored || (ev.Phase != hookSessionEnd && r.plainRead(ev)) {
		return nil
	}
	if r.operator, r.developer, err = requireCheckOperator(c, p, "hook"); err != nil {
		return err
	}
	return withinDeadline(ctx, hookGrace, func() error { return r.record(ctx, ev) })
}

// withinDeadline runs fn and gives up on it when ctx and then grace have run
// out. Not every wait below fn heeds ctx: SQLite waits up to 5 seconds at a
// time for another writer, and a file sync waits for the disk. What fn was
// doing ends with the process, as it would when the host kills it.
func withinDeadline(ctx context.Context, grace time.Duration, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	select {
	case err := <-done:
		return err
	case <-time.After(grace):
		return ctx.Err()
	}
}

// readHookMessage reads stdin until its end or the deadline. On the deadline
// the read is abandoned; the process is about to exit.
func readHookMessage(ctx context.Context, in io.Reader) ([]byte, error) {
	type result struct {
		raw []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		raw, err := io.ReadAll(io.LimitReader(in, MaxInput+1))
		done <- result{raw, err}
	}()
	select {
	case got := <-done:
		return got.raw, got.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// mark makes sure this event has a marker of its own in the state directory.
func (r *hookRecorder) mark() error {
	if r.marker != "" {
		abs, err := filepath.Abs(r.marker)
		if err != nil {
			return err
		}
		if filepath.Dir(abs) != r.state.eventsDir() {
			return InputError("--marker must be a file in " + r.state.eventsDir())
		}
		if _, err = os.Lstat(abs); err != nil {
			return InputError("--marker names a file that does not exist")
		}
		r.marker = abs
		return nil
	}
	f, err := os.CreateTemp(r.state.eventsDir(), "e.")
	if err != nil {
		return err
	}
	r.marker = f.Name()
	return f.Close()
}

// plainRead is Signal 1 of docs/whats-consequential.md for a hook event: a
// call is skipped only when the host or the operator says the tool reads.
// Anything else, every shell line included, counts as a change.
func (r *hookRecorder) plainRead(ev hookEvent) bool {
	return !r.recordReads && (ev.ReadOnly || slices.Contains(r.readOnlyTools, ev.Tool))
}

// record takes the recorder's lock and records ev. Hosts run hooks of
// parallel calls at once, so runs queue here for the log.
func (r *hookRecorder) record(ctx context.Context, ev hookEvent) (err error) {
	deadline, _ := ctx.Deadline()
	lock, err := lockFile(r.state.lockPath(), time.Until(deadline), 5*time.Millisecond)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if r.missed, err = r.state.missed(r.marker, r.now()); err != nil {
		return err
	}
	defer func() {
		if r.target != nil {
			err = errors.Join(err, r.target.Close())
		}
	}()
	r.state.prune(r.now())
	if ev.Phase == hookSessionEnd {
		if len(r.missed) == 0 {
			return nil
		}
		_, err = r.seal(ctx, newHookActionID(r.host), &hookPayload{Kind: hookMissedKind, Host: r.host}, nil, nil, "")
		return err
	}

	key := hookCallKey(r.host, ev)
	call, err := r.state.loadCall(key)
	if err != nil {
		return err
	}
	switch ev.Phase {
	case hookBefore:
		return r.before(ctx, ev, key, call)
	case hookDenied:
		return r.denied(ctx, ev, key, call)
	default:
		return r.after(ctx, ev, key, call)
	}
}

func (r *hookRecorder) before(ctx context.Context, ev hookEvent, key string, call hookCall) error {
	open := newHookOpenCall(ev)
	argv, sealing := selfSealingCommand(ev.ShellCommand)
	switch {
	case slices.Contains(r.selfSealing, ev.Tool):
		open.SelfSealing = "declared"
	case sealing:
		open.SelfSealing = "command"
		if argv != nil {
			argvJSON, _ := json.Marshal(argv)
			open.ArgvDigest = "sha256:" + checkSHA256Hex(argvJSON)
		}
		if err := r.open(ctx); err != nil {
			return err
		}
		counter, ok := r.target.Log.(cll.EntryCounter)
		if !ok {
			return errors.New("this profile's log cannot count its entries")
		}
		n, err := counter.EntryCount(ctx)
		if err != nil {
			return err
		}
		open.LogSeq = n
	default:
		open.ActionID = newHookActionID(r.host)
		id, err := r.planned(ctx, ev, open.ActionID)
		if err != nil {
			return err
		}
		open.PlannedID = id
	}
	call.Open = append(call.Open, open)
	return r.state.saveCall(key, call)
}

// denied records a call the host will not run. Its planned record stands and
// nothing is chained to it. A call denied before this hook saw it, or one
// that was expected to seal itself, gets its planned record now.
func (r *hookRecorder) denied(ctx context.Context, ev hookEvent, key string, call hookCall) error {
	matches, resolved := call.take(ev)
	if !resolved {
		// Which call was denied is unknown, and it may be one whose start this
		// hook never saw. So the state is left as it was: counting a call as
		// ended here could let a later outcome be chained to the wrong call.
		return nil
	}
	if err := r.state.saveCall(key, call); err != nil {
		return err
	}
	if len(matches) == 0 || matches[0].SelfSealing != "" {
		_, err := r.planned(ctx, ev, newHookActionID(r.host))
		return err
	}
	return nil
}

// after records how a call ended. The call is closed in the state first: a
// run that dies in between leaves a planned record with no outcome and a
// marker, never an ended call that a later outcome could be chained to. Calls
// an outcome could not be told apart between stay open, marked (see take).
func (r *hookRecorder) after(ctx context.Context, ev hookEvent, key string, call hookCall) error {
	matches, resolved := call.take(ev)
	if err := r.state.saveCall(key, call); err != nil {
		return err
	}
	pairing := &hookPairing{}
	parent := ""
	// An outcome that belongs to no one planned record is an action of its own.
	actionID := newHookActionID(r.host)
	switch {
	case len(matches) == 0:
		pairing.Status = "unmatched"
	case !resolved:
		// A guessed pairing is a false record.
		candidates := []string{}
		for _, o := range matches {
			if o.PlannedID != "" {
				candidates = append(candidates, o.PlannedID)
			}
		}
		pairing.Status, pairing.OpenCalls, pairing.Candidates = "unresolved", len(matches), &candidates
	case matches[0].SelfSealing != "":
		sealed, err := r.sealedItself(ctx, ev, matches[0])
		if err != nil || sealed {
			return err
		}
		pairing.Status, pairing.SelfSealed = "unmatched", "not_found"
	default:
		parent = matches[0].PlannedID
		pairing.Status = "paired"
		// Empty when a version that did not keep it wrote the state.
		actionID = cmp.Or(matches[0].ActionID, actionID)
	}

	outcome := map[string]any{"kind": hookOutcomeKind, "host_reported": "succeeded"}
	status := emit.EffectConfirmed
	if ev.Phase == hookFailed {
		outcome["host_reported"], status = "failed", emit.EffectFailed
	}
	if ev.Output != nil {
		outcome["output_digest"] = hookDigest(ev.Output)
	}
	if ev.Error != nil {
		outcome["error_digest"] = hookDigest(ev.Error)
	}
	doc, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	payload := r.callPayload(ev, "after")
	payload.Pairing = pairing
	_, err = r.seal(ctx, actionID, payload, r.effect(ev, status), doc, parent)
	return err
}

// planned seals the record that a call was about to run.
func (r *hookRecorder) planned(ctx context.Context, ev hookEvent, actionID string) (string, error) {
	return r.seal(ctx, actionID, r.callPayload(ev, "before"), r.effect(ev, emit.EffectPlanned), nil, "")
}

// hookPayload is the payload of a hook record: a tool call without its
// content, or the count of missed events. The fields are in the order of their
// member names, the order the record has always had.
type hookPayload struct {
	CallID       string       `json:"call_id,omitempty"`
	CallIDDigest string       `json:"call_id_digest,omitempty"`
	Host         string       `json:"host"`
	InputDigest  string       `json:"input_digest,omitempty"`
	Kind         string       `json:"kind"`
	MissedEvents int          `json:"missed_events,omitempty"`
	Pairing      *hookPairing `json:"pairing,omitempty"`
	Phase        string       `json:"phase,omitempty"`
	Tool         string       `json:"tool,omitempty"`
	ToolDigest   string       `json:"tool_digest,omitempty"`
}

// hookPairing says which planned record an outcome belongs to. Candidates is
// written, even when empty, only for an unresolved pairing.
type hookPairing struct {
	Candidates *[]string `json:"candidates,omitempty"`
	OpenCalls  int       `json:"open_calls,omitempty"`
	SelfSealed string    `json:"self_sealed,omitempty"`
	Status     string    `json:"status"`
}

// callPayload describes the call without its content. The host's session id
// stays in the local state: the Capsule format admits none, also no digest of
// one.
func (r *hookRecorder) callPayload(ev hookEvent, phase string) *hookPayload {
	m := &hookPayload{Kind: hookCallKind, Host: r.host, Phase: phase}
	for _, f := range []struct {
		name, value   string
		plain, digest *string
	}{
		{"tool", dropSessionID(ev.Tool, ev.Session), &m.Tool, &m.ToolDigest},
		{"call_id", dropSessionID(ev.CallID, ev.Session), &m.CallID, &m.CallIDDigest},
	} {
		switch {
		case f.value == "":
		case GuardMetadata(map[string]string{f.name: f.value}) == nil:
			*f.plain = f.value
		default: // not shaped like an identifier, so it may be content
			text, _ := json.Marshal(f.value)
			*f.digest = hookDigest(text)
		}
	}
	if ev.Input != nil {
		m.InputDigest = hookDigest(ev.Input)
	}
	return m
}

// newHookActionID names one call. It is random, so that it says nothing about
// the session; the call's planned record and its outcome share it.
func newHookActionID(host string) string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand ends the process instead
	return "hook:" + host + ":" + hex.EncodeToString(b[:])
}

// dropSessionID is a name or id as it may go into a record: empty when it is,
// or contains, one of the session ids. One under 8 characters, such as a
// counter, can be part of any name by chance, so it only has to differ.
func dropSessionID(value string, sessions ...string) string {
	for _, s := range sessions {
		if s != "" && (value == s || utf8.RuneCountInString(s) >= 8 && strings.Contains(value, s)) {
			return ""
		}
	}
	return value
}

func (r *hookRecorder) effect(ev hookEvent, status emit.EffectStatus) *emit.Effect {
	e := &emit.Effect{Type: ev.Tool, Status: status,
		// The hook cannot tell whether a call can be undone.
		IrreversibilityClass: emit.IrreversibilityNotStated}
	if dropSessionID(ev.Tool, ev.Session) == "" || GuardMetadata(map[string]string{"tool": ev.Tool}) != nil {
		e.Type = "unnamed_tool"
	}
	if status != emit.EffectPlanned {
		e.EffectAttestation = emit.AttestationRuntimeClaimed
	}
	return e
}

// seal publishes one record to the profile's log, with the count of missed
// events when there is one, and then clears the markers it counted. A run
// that dies between the two leaves them to be counted again: the count can
// be too high, never silently too low.
func (r *hookRecorder) seal(ctx context.Context, actionID string, payload *hookPayload, effect *emit.Effect, outcome []byte, parent string) (string, error) {
	if err := r.open(ctx); err != nil {
		return "", err
	}
	if len(r.missed) > 0 {
		payload.MissedEvents = len(r.missed)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	now := r.now().UTC()
	req := Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{
			ActionID:   actionID,
			ActionType: emit.ActionTypeFYI,
			Operator:   r.operator,
			Developer:  r.developer,
			Timestamp:  now,
			Provenance: emit.ProvenanceRuntime,
			Effect:     effect,
		},
		Runtime: r.host,
		Payload: body,
	}
	if outcome != nil {
		// The host's report, digests only, is the original behind the
		// effect's response digest.
		digest, err := emit.DigestJSON(json.RawMessage(outcome))
		if err != nil {
			return "", err
		}
		effect.ResponseDigest = digest
		req.Artifacts = []artifact.Artifact{{Name: hookOutcomeArtifact, Binding: artifact.EffectResponseDigest, State: artifact.Present, Content: outcome}}
	}
	if parent != "" {
		req.Capsule.Chain = &emit.Chain{ParentCapsuleID: parent, Relation: emit.ChainConfirms}
	}
	pub, err := r.target.Publish(ctx, req, r.key)
	if err != nil {
		return "", err
	}
	r.sealed.Store(true)
	for _, m := range r.missed {
		_ = os.Remove(m)
	}
	r.missed = nil
	return pub.CapsuleID, nil
}

// open opens the profile's log once, waiting while another command writes it.
func (r *hookRecorder) open(ctx context.Context) error {
	if r.target != nil {
		return nil
	}
	p := r.profile
	if p.ReadOnly {
		return ErrReadOnlyCLL
	}
	if p.Type != "sqlite" && p.Type != "jsonl" {
		return InputError("hook uses no network while the agent waits, so it needs a sqlite or jsonl profile; profile " + p.Name + " is " + p.Type)
	}
	if p.LogOwner() != "" {
		return InputError("hook needs a profile whose log the core keeps; profile " + p.Name + " keeps its log in the capsulectl-" + p.LogOwner() + " plugin")
	}
	key, err := publisherKey(p)
	if err != nil {
		return err
	}
	for {
		t, err := OpenTarget(ctx, p, UsePublication)
		if err == nil {
			r.target, r.key = t, key
			return nil
		}
		if !errors.Is(err, cll.ErrContention) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// hookDigest is the digest a record carries for a JSON value the host sent:
// the AAC JSON-DIGEST, as the Python adapters use for tool arguments, or, for a
// value that has none (an integer over 2^53, a repeated member), the SHA-256
// of the bytes as sent. The prefix says which.
func hookDigest(raw json.RawMessage) string {
	var v any
	// emit.DigestJSON is strict about the bytes; the decode here is not, so
	// the strict check on repeated members is made on the raw value.
	if unmarshalNumbers(raw, &v) == nil && checkNoDuplicateMembers(json.NewDecoder(strings.NewReader(string(raw)))) == nil {
		if canonical, err := emit.CanonicalizeForDigest(v); err == nil {
			if digest, err := emit.DigestJSON(canonical); err == nil {
				return "jcs-sha256:" + digest
			}
		}
	}
	return "sha256:" + checkSHA256Hex(raw)
}

// selfSealingCommand reports whether line is exactly one capsulectl command
// that seals a record of its own (`record action` or `publish`), so the hook
// would record the same action again. A line that could do anything else
// (a second command, a pipe, a substitution, a redirection) is not. For
// `record action` it returns the command after --, which the record names.
func selfSealingCommand(line string) (argv []string, ok bool) {
	words, ok := simpleCommand(line)
	if !ok || len(words) < 2 || filepath.Base(words[0]) != "capsulectl" {
		return nil, false
	}
	args := words[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "--profile") {
		if args[0] == "--profile" && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "publish" {
		return nil, true
	}
	end := slices.Index(args, "--")
	if len(args) < 2 || args[0] != "record" || args[1] != "action" || end < 0 || end+1 == len(args) {
		return nil, false
	}
	return args[end+1:], true
}

// simpleCommand splits a shell line into words when it is one plain command:
// only bare words and quoted text, with nothing the shell would expand, join
// or redirect. It refuses what it does not know.
func simpleCommand(line string) (words []string, ok bool) {
	const bare = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:,@%+="
	var word strings.Builder
	inWord := false
	for i := 0; i < len(line); i++ {
		switch ch := line[i]; {
		case ch == ' ' || ch == '\t':
			if inWord {
				words, inWord = append(words, word.String()), false
				word.Reset()
			}
		case ch == '\'' || ch == '"':
			end := strings.IndexByte(line[i+1:], ch)
			if end < 0 {
				return nil, false
			}
			text := line[i+1 : i+1+end]
			if ch == '"' && strings.ContainsAny(text, "$`\\!") {
				return nil, false
			}
			word.WriteString(text)
			inWord = true
			i += end + 1
		case strings.IndexByte(bare, ch) >= 0:
			word.WriteByte(ch)
			inWord = true
		default:
			return nil, false
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, len(words) > 0 && !strings.Contains(words[0], "=")
}

var hookSealedID = regexp.MustCompile(`"(?:record_capsule_id|capsule_id)"\s*:\s*"([0-9a-f]{64})"`)

// sealedItself reports whether a call expected to seal its own record did. A
// command must have printed the id of a record that entered this log after
// the call began and, for `record action`, that record must name the same
// command: what the command ran may print ids of its own. A declared tool seals elsewhere, so the operator's word is
// taken for its successful calls; a failed one is recorded here.
func (r *hookRecorder) sealedItself(ctx context.Context, ev hookEvent, open hookOpenCall) (bool, error) {
	if open.SelfSealing == "declared" {
		return ev.Phase == hookSucceeded, nil
	}
	printed := map[string]bool{}
	var v any
	if json.Unmarshal(ev.Output, &v) == nil {
		walkStrings(v, func(s string) {
			for _, m := range hookSealedID.FindAllStringSubmatch(s, -1) {
				printed[m[1]] = true
			}
		})
	}
	if len(printed) == 0 {
		return false, nil
	}
	if err := r.open(ctx); err != nil {
		return false, err
	}
	for id := range printed {
		value, err := hex.DecodeString(id)
		if err != nil {
			return false, err
		}
		entry, err := r.target.Log.GetEntry(ctx, value)
		if errors.Is(err, cll.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if entry.Seq <= open.LogSeq {
			continue
		}
		if open.ArgvDigest == "" {
			return true, nil
		}
		rec, err := r.target.Artifacts.Get(ctx, id)
		if err != nil {
			return false, err
		}
		if m, err := checkPayloadOf(rec); err == nil && m["kind"] == checkRecordKind && m["argv_digest"] == open.ArgvDigest {
			return true, nil
		}
	}
	return false, nil
}

func walkStrings(v any, fn func(string)) {
	switch t := v.(type) { //nolint:antislop // any JSON value a host sends must be walked
	case string:
		fn(t)
	case []any:
		for _, item := range t {
			walkStrings(item, fn)
		}
	case map[string]any:
		for _, item := range t {
			walkStrings(item, fn)
		}
	}
}
