// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/spf13/cobra"
)

// The check-plugin contract (docs/CHECK-PLUGIN.md): before a governed action,
// capsulectl runs the profile's pinned check plugin on one JSON input, reads
// one JSON answer, seals that answer as a capsule and only then lets the
// action run. The plugin is the executable the profile's rules_checker pin
// names (command, SHA-256, timeout) with protocol "check-plugin/v0"; a pin
// without it is the older rules checker and is left alone. The core knows no
// plugin: any conforming executable answers the same way.
const (
	CheckProtocol     = "check-plugin/v0"
	CheckInputSchema  = "check-plugin-input/v0"
	CheckResultSchema = "check-plugin-result/v0"

	checkAnswerKind = "check-answer/v0"
	checkRecordKind = "check-action-record/v0"
	checkHumanKind  = "check-human-answer/v0"
	// checkReleasePrefix starts the signed action_id of an action record that
	// ran on a person's answer; the answer's capsule id follows it.
	checkReleasePrefix = "check-release:"
	checkClaimKind     = "check-claim/v0"
	checkNoneConfig    = "none_configured"
	checkMaxOutput     = RulesMaxOutput
	checkMaxContext    = 64 << 10
	DecisionAllow      = "allow"
	DecisionRefuse     = "refuse"
	DecisionAskHuman   = "ask_human"
)

// ErrRefused is a governed action the check did not let run: refused, or a
// configured check that could not answer. Nothing ran; the answer is sealed.
// errActionRan marks a pending record whose governed command already ran: the
// failure fields say a rerun is not a retry (it would run the command twice).
var errActionRan = errors.New("the governed action already ran")

// ErrRefused is part of the bundle check.
var ErrRefused = bundlecore.ErrRefused

type CheckAction struct {
	Name          string          `json:"name"`
	PayloadDigest string          `json:"payload_digest"`
	ArgvDigest    string          `json:"argv_digest"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

type CheckIdentity struct {
	Operator  string `json:"operator"`
	Developer string `json:"developer"`
}

// CheckInput is what the plugin reads on stdin. The payload itself is sent
// only when the pin opts in (send_payload): by default the plugin sees the
// digest alone.
type CheckInput struct {
	Schema   string          `json:"schema"`
	Action   CheckAction     `json:"action"`
	Identity CheckIdentity   `json:"identity"`
	Context  json.RawMessage `json:"context,omitempty"`
}

type CheckReason struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type CheckPluginID struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CheckAnswer is the one answer a conforming plugin prints on stdout.
type CheckAnswer struct {
	Schema   string        `json:"schema"`
	Decision string        `json:"decision"`
	Reasons  []CheckReason `json:"reasons"`
	Plugin   CheckPluginID `json:"plugin"`
}

// ParseCheckAnswer reads a plugin's answer strictly: exactly one JSON
// object of the contract's members, one of the three decisions, reasons when
// the answer is not allow, and the plugin's name and version.
func ParseCheckAnswer(raw []byte) (CheckAnswer, error) {
	var r CheckAnswer
	if err := DecodeJSONAs("the check plugin's answer", raw, &r); err != nil {
		return r, err
	}
	// Member names are exact (encoding/json would match "Decision" to
	// decision) and reasons is required as an array, null or absent
	// included. The bytes must also be sealable: a duplicate member would
	// pass the struct decode and fail when the answer is bound.
	if err := checkNoDuplicateMembers(json.NewDecoder(bytes.NewReader(raw))); err != nil {
		return r, err
	}
	if err := checkExactMembers(raw); err != nil {
		return r, err
	}
	if _, err := emit.DigestJSON(json.RawMessage(raw)); err != nil {
		return r, errors.New("the answer cannot be sealed as JSON: " + err.Error())
	}
	switch {
	case r.Schema != CheckResultSchema:
		return r, fmt.Errorf("schema must be %s", CheckResultSchema)
	case !slices.Contains([]string{DecisionAllow, DecisionRefuse, DecisionAskHuman}, r.Decision):
		return r, errors.New("decision must be allow, refuse or ask_human")
	case r.Decision != DecisionAllow && len(r.Reasons) == 0:
		return r, errors.New("a refuse or ask_human answer needs at least one reason")
	case r.Plugin.Name == "" || r.Plugin.Version == "":
		return r, errors.New("plugin.name and plugin.version are required")
	}
	for _, reason := range r.Reasons {
		if reason.Code == "" || reason.Text == "" {
			return r, errors.New("every reason needs a code and a text")
		}
	}
	return r, nil
}

// checkNoDuplicateMembers walks one JSON value and refuses an object that
// repeats a member name, which a struct decode would silently merge.
func checkNoDuplicateMembers(d *json.Decoder) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			if seen[name] {
				return errors.New("the answer repeats the member " + name)
			}
			seen[name] = true
			if err := checkNoDuplicateMembers(d); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := checkNoDuplicateMembers(d); err != nil {
				return err
			}
		}
	}
	_, err = d.Token()
	return err
}

// checkExactMembers holds the answer's members to the contract's exact
// names and shapes, at every level.
func checkExactMembers(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return errors.New("the answer is not a JSON object")
	}
	keys := func(m map[string]json.RawMessage, want ...string) bool {
		if len(m) != len(want) {
			return false
		}
		for _, k := range want {
			if _, ok := m[k]; !ok {
				return false
			}
		}
		return true
	}
	if !keys(top, "schema", "decision", "reasons", "plugin") {
		return errors.New("the answer's members must be exactly schema, decision, reasons and plugin")
	}
	if !bytes.HasPrefix(bytes.TrimSpace(top["reasons"]), []byte("[")) {
		return errors.New("reasons is required and must be an array")
	}
	var reasons []map[string]json.RawMessage
	if err := json.Unmarshal(top["reasons"], &reasons); err != nil {
		return errors.New("reasons must be an array of objects")
	}
	for _, reason := range reasons {
		if !keys(reason, "code", "text") {
			return errors.New("each reason's members must be exactly code and text")
		}
	}
	var plugin map[string]json.RawMessage
	if err := json.Unmarshal(top["plugin"], &plugin); err != nil || !keys(plugin, "name", "version") {
		return errors.New("plugin's members must be exactly name and version")
	}
	return nil
}

// Failure classes of a configured plugin that could not answer (exported as
// CheckFailure* in checkapi.go).
const (
	checkUnavailable   = CheckFailureUnavailable
	checkTimeout       = CheckFailureTimeout
	checkCrashed       = CheckFailureCrashed
	checkMalformed     = CheckFailureMalformed
	checkNonconforming = CheckFailureNonconforming
)

// capWriter keeps at most n bytes and records that more arrived, so a plugin
// cannot grow the core's memory.
type capWriter struct {
	buf      bytes.Buffer
	n        int
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	total := len(p)
	if room := w.n - w.buf.Len(); len(p) > room {
		w.overflow = true
		p = p[:max(room, 0)]
	}
	w.buf.Write(p)
	return total, nil
}

// errCheckPluginChanged is shown to the person as it is: it holds no path and
// no hash, and it says what to do, as after every upgrade of the plugin.
var errCheckPluginChanged = Hint(errors.New("the check plugin changed since it was pinned"),
	"a person has to pin it again (also after an upgrade): capsulectl profile update --profile NAME --rules-checker FILE")

// checkExecutableCopy reads the pinned executable once from its checked
// trusted path, hashes those bytes against the pin and writes them to a
// private directory: the copy runs, so what runs is what was hashed.
func checkExecutableCopy(pin ProfileRulesChecker) (path string, cleanup func(), err error) {
	cleanup = func() {}
	if len(pin.Command) == 0 {
		return "", cleanup, errors.New("no check plugin is pinned")
	}
	checked, err := CheckedTrustedPath(pin.Command[0])
	if err != nil {
		return "", cleanup, err
	}
	f, err := os.Open(checked)
	if err != nil {
		return "", cleanup, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, RulesMaxExecutable+1))
	if err != nil {
		return "", cleanup, err
	}
	if len(raw) > RulesMaxExecutable {
		return "", cleanup, errors.New("the pinned check plugin is too large")
	}
	if BytesDigest(raw) != pin.SHA256 {
		return "", cleanup, errCheckPluginChanged
	}
	dir, err := os.MkdirTemp("", "capsulectl-check-")
	if err != nil {
		return "", cleanup, err
	}
	cleanup = func() { os.RemoveAll(dir) }
	path = filepath.Join(dir, "plugin")
	if err = os.WriteFile(path, raw, 0o700); err != nil {
		cleanup()
		return "", func() {}, err
	}
	return path, cleanup, nil
}

// runCheckPlugin runs the pinned plugin on input and classifies what came
// back. It never errors: a plugin that could not answer is an outcome whose
// decision is refuse.
func runCheckPlugin(ctx context.Context, pin ProfileRulesChecker, input []byte) CheckOutcome {
	fail := func(class, detail string) CheckOutcome {
		return CheckOutcome{Decision: DecisionRefuse, Failure: class, Detail: detail}
	}
	timeout, err := RulesTimeout(pin.Timeout)
	if err != nil {
		return fail(checkUnavailable, SafeError(err))
	}
	copied, cleanup, err := checkExecutableCopy(pin)
	defer cleanup()
	if err != nil {
		return fail(checkUnavailable, SafeError(err))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, copied, pin.Command[1:]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	cmd.Stdin = bytes.NewReader(input)
	stdout, stderr := &capWriter{n: checkMaxOutput}, &capWriter{n: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	KillGroupOnCancel(cmd)
	cmd.WaitDelay = time.Second
	runErr := cmd.Run()
	raw := stdout.buf.Bytes()
	rawDigest := BytesDigest(raw)
	withRaw := func(o CheckOutcome) CheckOutcome {
		o.Raw, o.RawSHA256, o.Truncated = raw, rawDigest, stdout.overflow
		return o
	}
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return withRaw(fail(checkTimeout, "the check plugin did not answer within "+timeout.String()))
	case runErr != nil:
		why := cmp.Or(strings.TrimSpace(stderr.buf.String()), runErr.Error())
		return withRaw(fail(checkCrashed, "the check plugin failed: "+firstLine(why)))
	case stdout.overflow:
		return withRaw(fail(checkNonconforming, fmt.Sprintf("the check plugin's answer is over %d bytes", checkMaxOutput)))
	case !json.Valid(raw):
		return withRaw(fail(checkMalformed, "the check plugin's answer is not one JSON value"))
	}
	result, err := ParseCheckAnswer(raw)
	if err != nil {
		return withRaw(fail(checkNonconforming, SafeError(err)))
	}
	return withRaw(CheckOutcome{Decision: result.Decision, Answer: &result})
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

func checkSHA256Hex(b []byte) string { return BytesDigest(b) }

// checkActionDigest binds an approval to the action as run: its name, its
// payload digest, the exact argv, the program it resolves to, the working
// directory and the context it was checked with. The plugin judges the
// declared action; the core does not sandbox what the command then does.
func checkActionDigest(name, payloadDigest string, argv []string, program, cwd string, context []byte) string {
	b, _ := json.Marshal(struct {
		Name          string   `json:"name"`
		PayloadDigest string   `json:"payload_digest"`
		Argv          []string `json:"argv"`
		Program       string   `json:"program"`
		Cwd           string   `json:"cwd"`
		ContextDigest string   `json:"context_digest"`
	}{name, payloadDigest, argv, program, cwd, checkSHA256Hex(context)})
	return checkSHA256Hex(b)
}

// checkSealer is the core's Checker over its own Target; the core's commands
// and the internal tests build it from a target, a key and the identity.
type checkSealer struct {
	t         *Target
	key       ed25519.PrivateKey
	operator  string
	developer string
	pin       ProfileRulesChecker
}

func (s checkSealer) checker() (Checker, error) {
	trusted, cose, err := profileTrust(s.t.Profile)
	if err != nil {
		return Checker{}, err
	}
	return Checker{Log: targetCheckLog{s.t}, Key: s.key, Trusted: trusted, TrustedCOSE: cose, Pin: s.pin, Operator: s.operator, Developer: s.developer}, nil
}

func (s checkSealer) claim(ctx context.Context, answer artifact.Record) (string, error) {
	c, err := s.checker()
	if err != nil {
		return "", err
	}
	return c.claim(ctx, answer)
}

// checkPayloadOf reads the JSON payload original a sealed record carries.
// It trusts nothing: use verifiedPayload for a record whose signer matters.
func checkPayloadOf(r artifact.Record) (map[string]any, error) {
	for _, a := range r.Artifacts {
		if a.Name == "payload" && a.State == artifact.Present {
			var m map[string]any
			if err := json.Unmarshal(a.Content, &m); err != nil {
				return nil, err
			}
			return m, nil
		}
	}
	return nil, errors.New("the capsule carries no payload original")
}

// verifiedPayload verifies the record against the trusted keys and returns
// its payload only when that payload is the original the signed capsule
// commits to, so an unbound attachment named payload never passes for it.
func verifiedPayload(r artifact.Record, trusted []ed25519.PublicKey, cose ...cosekey.Key) (map[string]any, error) {
	checks, err := artifact.Verify(r, trusted, trustMLDSA(cose))
	if err != nil {
		return nil, err
	}
	v, ok := checks["payload"]
	if !ok || !v.Bound || !v.Verified || v.State != artifact.Present {
		return nil, errors.New("the capsule's payload is not bound to its signed digest")
	}
	for _, a := range r.Artifacts {
		if a.Name == "payload" && a.Binding != artifact.PayloadDigest {
			return nil, errors.New("the attachment named payload is not bound to the capsule's payload_digest")
		}
	}
	return checkPayloadOf(r)
}

// checkScanLog calls fn with the payload of every record of the profile's
// own log that carries one. Any read error stops the scan with that error,
// so a caller that decides on "not found" fails closed on a record it could
// not read.
func checkScanLog(ctx context.Context, t *Target, fn func(id string, rec artifact.Record, payload map[string]any) bool) error {
	return checkScan(ctx, targetCheckLog{t}, fn)
}

// NewRecordCommand is `record`: the governed action and the person's
// answer to a held one. publish stays the verb that seals a request.
func NewRecordCommand() *cobra.Command {
	group := &cobra.Command{Use: "record", Short: "Run an action behind the profile's check, recording the answer, or answer a held one"}
	group.AddCommand(newRecordActionCommand(), newRecordAnswerCommand())
	return group
}

// requireCheckOperator returns the operator the command acts as, or refuses
// when it has no visible character: the check-plugin/v0 input needs
// identity.operator (minLength 1) and sealing refuses an empty one, so the
// refusal names the flag and the profile field before anything runs.
func requireCheckOperator(c *cobra.Command, p Profile, verb string) (operator, developer string, err error) {
	operator, developer = checkOperator(c, p)
	if !operatorVisible(operator) {
		return "", "", InputError(verb + " needs an operator: pass --operator NAME, or set one on profile \"" + p.Name + "\" with capsulectl profile update --profile " + p.Name + " --operator NAME")
	}
	return operator, developer, nil
}

func checkOperator(c *cobra.Command, p Profile) (operator, developer string) {
	operator, _ = c.Flags().GetString("operator")
	developer, _ = c.Flags().GetString("developer")
	return cmp.Or(operator, p.Operator), cmp.Or(developer, "capsulectl")
}

func newRecordActionCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "action --name NAME [flags] -- COMMAND [ARG...]",
		Short: "Run COMMAND behind the profile's check plugin and record the answer and the action",
		Long: "Runs the profile's pinned check plugin (profile update --rules-checker, protocol " + CheckProtocol + ") on the action, " +
			"seals its answer as a capsule, and runs COMMAND only on allow. refuse, or a plugin that cannot answer, runs nothing (exit 8); " +
			"ask_human runs nothing until a person answers (exit 7; `record answer`, then --approval). With no check plugin pinned the command runs and the record says no check ran. " +
			"COMMAND's output goes to stderr; stdout is the JSON result.",
		Args: cobra.ArbitraryArgs,
		RunE: runRecordAction,
	}
	cmd.Flags().String("name", "", "The action's name, as the check plugin sees it")
	cmd.Flags().String("payload", "", "A file holding the action's payload; its digest goes to the plugin (the bytes too when the pin sets send_payload)")
	cmd.Flags().String("context", "", "A JSON object file of caller context for the plugin")
	cmd.Flags().String("operator", "", "The operator identity (default: the profile's operator; one is required)")
	cmd.Flags().String("developer", "", "The developer identity (default capsulectl)")
	cmd.Flags().String("approval", "", "The human-answer record file `record answer --out` wrote, to run an action a person approved")
	return cmd
}

type recordActionResult struct {
	Action          string   `json:"action"`
	Decision        string   `json:"decision"`
	Failure         string   `json:"failure,omitempty"`
	Ran             bool     `json:"ran"`
	ExitStatus      *int     `json:"exit_status,omitempty"`
	Signal          string   `json:"signal,omitempty"`
	AnswerCapsuleID string   `json:"answer_capsule_id,omitempty"`
	RecordCapsuleID string   `json:"record_capsule_id"`
	Reasons         []string `json:"reasons,omitempty"`
}

func runRecordAction(c *cobra.Command, args []string) (err error) {
	p, e := Selected(c)
	if e != nil {
		return e
	}
	if p.ReadOnly {
		return ErrReadOnlyCLL
	}
	if p.LogPlugin() != "" {
		return InputError("record action needs a profile whose log the core keeps; profile " + p.Name + " keeps its log in the capsulectl-" + p.LogOwner() + " plugin")
	}
	name, _ := c.Flags().GetString("name")
	if name == "" || len(args) == 0 {
		return InputError("record action needs --name and the command after --: capsulectl record action --name NAME -- COMMAND [ARG...]")
	}
	operator, developer, e := requireCheckOperator(c, p, "record action")
	if e != nil {
		return e
	}
	var payload, ctxBytes []byte
	if path, _ := c.Flags().GetString("payload"); path != "" {
		if payload, e = ReadInput(path); e != nil {
			return e
		}
	}
	if path, _ := c.Flags().GetString("context"); path != "" {
		if ctxBytes, e = ReadInput(path); e != nil {
			return e
		}
		var obj map[string]any
		if e = DecodeJSONAs("--context", ctxBytes, &obj); e != nil || obj == nil || len(ctxBytes) > checkMaxContext {
			return InputError("--context must be one JSON object file of at most 64 KiB")
		}
	}
	private, e := publisherKey(p)
	if e != nil {
		return e
	}
	t, e := OpenTarget(c.Context(), p, UsePublication)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, t.Close()) }()

	pin := p.RulesChecker
	checker, e := checkSealer{t: t, key: private, operator: operator, developer: developer, pin: pin}.checker()
	if e != nil {
		return e
	}
	payloadDigest := "sha256:" + checkSHA256Hex(payload)
	program, e := exec.LookPath(args[0])
	if e != nil {
		return InputError("the command " + args[0] + " was not found: nothing was checked or run")
	}
	cwd, _ := os.Getwd()
	argvJSON, _ := json.Marshal(args)
	argvDigest := "sha256:" + checkSHA256Hex(argvJSON)
	actionDigest := checkActionDigest(name, payloadDigest, args, program, cwd, ctxBytes)
	result := recordActionResult{Action: name}
	record := map[string]any{"action_name": name, "payload_digest": payloadDigest, "action_digest": actionDigest, "argv_digest": argvDigest}

	run := true
	var held error
	switch {
	case pin.Protocol != "" && pin.Protocol != CheckProtocol:
		return InputError("this profile's rules_checker names protocol " + pin.Protocol + ", which this capsulectl does not run; nothing was checked or run")
	case pin.Protocol == "":
		if c.Flags().Changed("approval") {
			return InputError("--approval answers an ask_human check, and this profile pins no check plugin")
		}
		result.Decision = checkNoneConfig
		record["check"] = checkNoneConfig
	case c.Flags().Changed("approval") && p.LogOwner() == LogStore:
		return InputError("check-plugin approvals are not available on a --log store profile yet; nothing ran")
	case c.Flags().Changed("approval"):
		// A person answered a held ask_human: the plugin is not asked again.
		path, _ := c.Flags().GetString("approval")
		if _, e := checker.approverKeys(); e != nil {
			return e
		}
		if e := requirePath("--approval", path); e != nil {
			return e
		}
		approval, e := readRecord(path)
		if e != nil {
			return e
		}
		appr, e := checker.Approve(c.Context(), approval, actionDigest)
		if errors.Is(e, errApprovalSpent) {
			// Say so on the record when we can: the command did not run, and
			// the claim (or the earlier run) that spent the approval is cited.
			spent := map[string]any{"action_name": name, "payload_digest": payloadDigest, "action_digest": actionDigest, "argv_digest": argvDigest,
				"check": "approval_spent", "answer_capsule_id": appr.AnswerID, "claim_capsule_id": appr.ClaimID, "ran": false}
			if pub, _, perr := checker.SealActionRecord(c.Context(), actionDigest, spent); perr == nil {
				fmt.Fprintln(c.ErrOrStderr(), "recorded as not run: "+pub.CapsuleID)
			}
		}
		if e != nil {
			return e
		}
		decision, answerID, humanID := appr.Decision, appr.AnswerID, appr.HumanID
		record["check"], record["answer_capsule_id"], record["human_answer_capsule_id"] = "answered", answerID, humanID
		result.AnswerCapsuleID = answerID
		if decision == DecisionAllow {
			result.Decision = "allow_by_human"
		} else {
			run, held = false, noRule{ErrRefused, "you_refused"}
			result.Decision = "refuse_by_human"
		}
	default:
		in := CheckInput{Schema: CheckInputSchema, Action: CheckAction{Name: name, PayloadDigest: payloadDigest, ArgvDigest: argvDigest}, Identity: CheckIdentity{Operator: operator, Developer: developer}}
		if pin.SendPayload && payload != nil {
			if !json.Valid(payload) {
				return InputError("send_payload needs --payload to be a JSON file")
			}
			in.Action.Payload = payload
		}
		if ctxBytes != nil {
			in.Context = ctxBytes
		}
		out, e := checker.Run(c.Context(), in)
		if e != nil {
			return e
		}
		// Nothing runs unless the answer is sealed and appended first.
		answerID, e := checker.SealAnswer(c.Context(), actionDigest, out)
		if e != nil {
			return e
		}
		result.AnswerCapsuleID, result.Decision, result.Failure = answerID, out.Decision, out.Failure
		record["check"], record["answer_capsule_id"] = "answered", answerID
		if out.Answer != nil {
			for _, r := range out.Answer.Reasons {
				result.Reasons = append(result.Reasons, r.Code+": "+r.Text)
			}
		} else {
			result.Reasons = []string{out.Failure + ": " + out.Detail}
		}
		switch out.Decision {
		case DecisionAllow:
		case DecisionAskHuman:
			run, held = false, ErrPaused
		default:
			run, held = false, ErrRefused
			// No answer from the checker is not the rules saying no.
			if out.Failure != "" {
				held = noRule{ErrRefused, "check_no_answer"}
			}
		}
	}

	// exitErr is the command's own failure, reported as exit 1 so the core's
	// states (4 pending, 7 held, 8 refused) are never confused with a child's
	// exit status, which the result and the record carry exactly.
	var exitErr error
	if run {
		cmd := exec.CommandContext(c.Context(), program, args[1:]...)
		cmd.Args[0] = args[0]
		cmd.Stdin, cmd.Stdout, cmd.Stderr = c.InOrStdin(), c.ErrOrStderr(), c.ErrOrStderr()
		if startErr := cmd.Start(); startErr != nil {
			record["start_error"] = firstLine(startErr.Error())
			fmt.Fprintln(c.ErrOrStderr(), "the action could not be started: "+firstLine(startErr.Error()))
			exitErr = &PluginExit{Code: 1}
		} else {
			result.Ran = true
			code := 0
			if waitErr := cmd.Wait(); waitErr != nil {
				if ee, ok := errors.AsType[*exec.ExitError](waitErr); ok {
					code = ee.ExitCode()
					if code < 0 {
						record["signal"], result.Signal = ee.String(), ee.String()
					}
				} else {
					code = -1
				}
				exitErr = &PluginExit{Code: 1}
			}
			result.ExitStatus = &code
		}
	}
	record["ran"], record["decision"] = result.Ran, result.Decision
	if result.ExitStatus != nil {
		record["exit_status"] = *result.ExitStatus
	}
	pub, req, e := checker.SealActionRecord(c.Context(), actionDigest, record)
	if e != nil {
		if result.Ran {
			// The command already ran: report the record as pending and
			// hand over the frozen request, so `publish --request` finishes
			// it and nothing runs twice.
			frozen, _ := json.Marshal(req)
			fmt.Fprintf(c.ErrOrStderr(), "the action ran but its record is not sealed; finish it with `capsulectl publish --request FILE` on this request:\n%s\n", frozen)
			return errors.Join(ErrPending, errActionRan, e)
		}
		return e
	}
	result.RecordCapsuleID = pub.CapsuleID
	var out any = result
	// A refused step says so; any other result of this command stays silent.
	if errors.Is(held, ErrRefused) {
		n := NarrateWith(c, func(w Wording) Narration { return refusedStep(w, held) })
		out = struct {
			recordActionResult
			Narration
		}{result, n}
	}
	if e = Output(c, out); e != nil {
		return e
	}
	if held != nil {
		return held
	}
	return exitErr
}

// refusedStep is what a refused record action says: one line, or nothing, as
// before, for a pinned pack without it.
func refusedStep(w Wording, err error) Narration {
	say := refusalSay(w, errorCause(err))
	if say == "" {
		return Narration{Voice: VoiceSilent}
	}
	return Narration{Voice: VoiceError, Hold: true, Say: say}
}

// errApprovalSpent and errAgentKeyApprover are the API's errors under the
// names the internal tests use.
var (
	errApprovalSpent    = ErrApprovalSpent
	errAgentKeyApprover = ErrAgentKeyApprover
)

// checkNoOwnKey fails when keys holds the public half of the private key.
func checkNoOwnKey(keys []ed25519.PublicKey, private ed25519.PrivateKey) error {
	own := private.Public().(ed25519.PublicKey)
	if slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(own) }) {
		return ErrAgentKeyApprover
	}
	return nil
}

func newRecordAnswerCommand() *cobra.Command {
	var allow, refuse bool
	var reason, out, checkPath string
	cmd := &cobra.Command{
		Use:   "answer --check FILE (--allow | --refuse) --reason TEXT --out FILE",
		Short: "Answer a held ask_human check as a person: seal the answer and write the record file the agent passes as --approval",
		Args:  NoArgs,
		RunE: func(c *cobra.Command, _ []string) (err error) {
			p, e := Selected(c)
			if e != nil {
				return e
			}
			if p.ReadOnly {
				return ErrReadOnlyCLL
			}
			if p.LogOwner() == LogStore {
				return InputError("check-plugin approvals are not available on a --log store profile yet; use --log cll for them")
			}
			if p.HasPluginLog() {
				return InputError("record answer needs a profile whose log the core keeps")
			}
			if allow == refuse || reason == "" || out == "" {
				return InputError("record answer needs exactly one of --allow or --refuse, a --reason and an --out file")
			}
			operator, developer, e := requireCheckOperator(c, p, "record answer")
			if e != nil {
				return e
			}
			if e := requirePath("--check", checkPath); e != nil {
				return e
			}
			rec, e := readRecord(checkPath)
			if e != nil {
				return e
			}
			trusted, cose, e := profileTrust(p)
			if e != nil {
				return e
			}
			m, e := verifiedPayload(rec, trusted, cose...)
			if e != nil {
				return InputError(fmt.Sprintf("the --check file is not a verified answer of a key this profile trusts: %v", e))
			}
			if m["kind"] != checkAnswerKind || m["effective_decision"] != DecisionAskHuman {
				return InputError("--check must be an ask_human check answer record")
			}
			digest, _ := m["action_digest"].(string)
			if len(digest) != 64 {
				return InputError("the check answer carries no action digest")
			}
			private, e := publisherKey(p)
			if e != nil {
				return e
			}
			t, e := OpenTarget(c.Context(), p, UsePublication)
			if e != nil {
				return e
			}
			defer func() { err = errors.Join(err, t.Close()) }()
			sealer, e := checkSealer{t: t, key: private, operator: operator, developer: developer}.checker()
			if e != nil {
				return e
			}
			decision := DecisionAllow
			if refuse {
				decision = DecisionRefuse
			}
			req, e := sealer.request(checkHumanKind, digest, map[string]any{"check_answer_capsule_id": rec.CapsuleID, "action_digest": digest, "decision": decision, "reason": reason})
			if e != nil {
				return e
			}
			pub, e := sealer.publish(c.Context(), req)
			if e != nil {
				return e
			}
			sealed, e := t.Artifacts.Get(c.Context(), pub.CapsuleID)
			if e != nil {
				return e
			}
			b, e := json.Marshal(sealed)
			if e != nil {
				return e
			}
			if e = os.WriteFile(out, b, 0o600); e != nil {
				return e
			}
			return Output(c, map[string]any{"capsule_id": pub.CapsuleID, "decision": decision, "out": out})
		},
	}
	cmd.Flags().StringVar(&checkPath, "check", "", "The ask_human check answer record file (capsulectl get --raw --output)")
	cmd.Flags().BoolVar(&allow, "allow", false, "Allow the action")
	cmd.Flags().BoolVar(&refuse, "refuse", false, "Refuse the action")
	cmd.Flags().StringVar(&reason, "reason", "", "Why")
	cmd.Flags().StringVar(&out, "out", "", "Write the answer's record file here")
	cmd.Flags().String("operator", "", "The operator identity (default: the profile's operator; one is required)")
	cmd.Flags().String("developer", "", "The developer identity (default capsulectl)")
	return cmd
}
