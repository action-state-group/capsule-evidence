// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The failure fields of capsule-cli-result/v1 (schemas/capsule-cli-result-v1.json):
// siblings of `error` that say, for an agent, whether a failed command left
// evidence unresolved (a status) or failed for a reason (an error_class). The
// exit code stays what it was; these fields are computed from the same typed
// causes, in ExitCode's order, so the two cannot disagree.

// failureShape is the machine-readable class of one failure.
type failureShape struct {
	// status is set when the failure is missing evidence rather than a fault:
	// INSUFFICIENT (part could not be checked) or UNRESOLVED (still waiting).
	// SATISFIED is never a failure; UNKNOWN is reserved for a producer that
	// can tell the evidence does not exist.
	status string
	// class is the error_class when status is empty.
	class string
	// retryable: repeating the same invocation later can succeed.
	retryable bool
}

// reasonedError is a command's failure with the sentence its result's say was
// taken from, for the failure fields' reason.
type reasonedError struct {
	error
	reason string
}

func (e reasonedError) Unwrap() error { return e.error }

// noRule marks a refusal no rule made (a person said no, the checker could not
// answer, a release or a checkout did not pass): it keeps the exit and class of
// ErrRefused without saying the rules did not allow it. cause is its sentence's
// key, or "" for the one `other` has.
type noRule struct {
	error
	cause string
}

func (n noRule) Unwrap() error { return n.error }

// refusalCause is the cause key of a refusal that has its own sentence, or "".
// A plugin's exit 8 is a rule's refusal, as ErrRefused is.
func refusalCause(err error) string {
	var n noRule
	if errors.As(err, &n) {
		return n.cause
	}
	var exit *PluginExit
	if errors.Is(err, ErrRefused) || errors.As(err, &exit) && exit.Code == 8 {
		return "refused"
	}
	return ""
}

func classifyFailure(err error) failureShape {
	var exit *PluginExit
	switch {
	case errors.As(err, &exit):
		// The plugin's own exit code names the class (PluginExit.Unwrap).
		if exit.Code == 8 {
			return failureShape{class: "refused"}
		}
		if inner := exit.Unwrap(); inner != nil {
			return classifyFailure(inner)
		}
		return failureShape{class: "operation_failed"}
	case errors.Is(err, errInstalledNotDurable):
		// Exit 3, but the install happened: a fault, not missing evidence.
		return failureShape{class: "not_durable", retryable: true}
	case errors.Is(err, errStoreNotInitialized):
		return failureShape{class: "not_set_up", retryable: true}
	case errors.Is(err, ErrInput):
		return failureShape{class: "invalid_input", retryable: errors.Is(err, errStartUpTimeout)}
	case errors.Is(err, ErrPartial):
		return failureShape{status: "INSUFFICIENT"}
	case errors.Is(err, ErrPending):
		// Retrying the same request is ErrPending's own recovery, except for a
		// governed action that already ran: rerunning the command would run it
		// twice, and only `publish --request` finishes it.
		return failureShape{status: "UNRESOLVED", retryable: !errors.Is(err, errActionRan)}
	case errors.Is(err, ErrConflict):
		return failureShape{class: "conflict"}
	case errors.Is(err, ErrAlarm):
		return failureShape{class: "alarm"}
	case errors.Is(err, ErrPaused):
		return failureShape{class: "paused", retryable: true}
	case errors.Is(err, ErrRefused):
		return failureShape{class: "refused"}
	case errors.Is(err, ErrNoAnswer):
		// A transport or HTTP fault, not evidence that is missing.
		return failureShape{class: "no_answer", retryable: true}
	}
	return failureShape{class: "operation_failed", retryable: errors.Is(err, errStartUpTimeout)}
}

// Failure is the capsule-cli-result/v1 failure object, typed: the members
// FailureResult returns as a map.
type Failure struct {
	AvailableActions []FailureAction `json:"available_actions"`
	Error            string          `json:"error,omitempty"`
	ErrorClass       string          `json:"error_class,omitempty"`
	Reason           string          `json:"reason"`
	Requirement      string          `json:"requirement"`
	Retryable        bool            `json:"retryable"`
	SpecVersion      string          `json:"spec_version"`
	Status           string          `json:"status,omitempty"`
}

// FailureAction is one local command a failure's hint offers.
type FailureAction struct {
	Action string `json:"action"`
}

// FailureOf is FailureResult's object for err, typed; see FailureResult for
// what each member holds.
func FailureOf(err error) Failure {
	shape := classifyFailure(err)
	cause := errorCause(err)
	var said reasonedError
	errors.As(err, &said)
	actions := []FailureAction{}
	for _, a := range hintActions(err) {
		actions = append(actions, FailureAction{Action: a})
	}
	f := Failure{
		AvailableActions: actions,
		// A plugin's own exit has no core line (SafeError is empty).
		Error:       SafeError(err),
		Reason:      cmp.Or(said.reason, causeLine(BuiltinWording(), cause), BuiltinWording().Line("say.error.other", nil)),
		Requirement: cause,
		Retryable:   shape.retryable,
		SpecVersion: "capsule-cli-result/v1",
		Status:      shape.status,
	}
	if shape.status == "" {
		f.ErrorClass = shape.class
	}
	return f
}

// addFailureFields adds the R1 fields to out. requirement and reason come
// from stable codes and the built-in wording pack, never from the error text
// (SafeError can carry a caller's file path or a hint), so no hostile bytes
// reach them. available_actions are the local commands the producer of a hint
// named in its own message (Hint's actions), never read back out of the text,
// so a caller's input that quotes a command offers nothing; a failure with no
// such hint has an empty list. It never sets `error` and
// never overwrites a field the producer already set.
func addFailureFields(out map[string]any, err error, policy map[string]any) { //nolint:antislop // fills the result object of FailureResult's kept signature; typed form Failure
	failure := FailureOf(err)
	set := func(k string, v any) {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	if failure.Status != "" {
		set("status", failure.Status)
	} else {
		set("error_class", failure.ErrorClass)
	}
	set("requirement", failure.Requirement)
	set("reason", failure.Reason)
	set("retryable", failure.Retryable)
	actions := []any{}
	for _, a := range failure.AvailableActions {
		actions = append(actions, map[string]any{"action": a.Action})
	}
	set("available_actions", actions)
	if policy != nil {
		set("policy", policy)
	}
}

// FailureResult is the capsule-cli-result/v1 failure object for err: what
// capsulectl prints when a command fails without having printed a result (a
// command that already printed its own result keeps that object's fields and
// gains only the R1 ones), for a Go surface that is not the CLI
// (an MCP tool result, an HTTP error body) to return, so the same failure gives
// the same object on every surface. The keys are exactly:
//
//   - spec_version, always "capsule-cli-result/v1";
//   - error, the text SafeError gives (omitted when it is empty);
//   - status (INSUFFICIENT or UNRESOLVED: evidence missing) or error_class (a
//     fault), never both;
//   - requirement and reason, from stable codes and the built-in wording, never
//     from the error text;
//   - retryable and available_actions.
//
// The CLI's narration keys (voice, say, ask, attach, hold, wording) and
// policy are not part of it. policy.name comes from a capsulectl profile, not
// from err: a caller with a pinned local policy adds it itself. may_proceed is
// never set.
//
// The class follows the error it is given, as the exit code does: build err
// from the exported sentinels (ErrInput, ErrConflict, ErrPartial, ErrPending,
// ErrRefused, ErrNoAnswer, ...), InputError and Hint. An unclassified error is
// operation_failed and a nil err is a caller bug that gets the same fallback
// (ExitCode(nil) is success: do not call this on success). Malformed wrappers
// such as Hint(nil, ...) or Summary(nil) panic when SafeError renders them.
//
// Disclosure: error and available_actions are what the CLI prints. error
// carries the text of a Hint, an InputFileError (a caller-supplied path) and a
// Summary verbatim, anywhere in the wrapped chain (a Hint also prints its class error's
// text, so never use a raw upstream or driver error as a hint's class), and a
// bare raw upstream or driver error is masked; available_actions come from a hint in the chain. A
// surface that must not show them encodes the original error and then redacts
// error and filters available_actions in the returned map. It does not swap in
// another error, which can change the class and retryable (a bare ErrPending
// for one whose action already ran reads as retryable).
func FailureResult(err error) map[string]any { //nolint:antislop // exported signature kept, Go callers filter this map; typed form FailureOf
	out := map[string]any{"spec_version": "capsule-cli-result/v1"}
	// A plugin's own exit has no core line (SafeError is empty): no error key.
	if msg := SafeError(err); msg != "" {
		out["error"] = msg
	}
	addFailureFields(out, err, nil)
	return out
}

// localPolicy is the `policy` field: present only when the selected profile
// pins a rules checker or check plugin, named by its executable's base name.
// The record layer never decides may_proceed, so none is set here.
func localPolicy(name string) map[string]any { //nolint:antislop // a member of FailureResult's object, set on its map (narration.go)
	name = cmp.Or(name, inheritedProfile())
	if name == "" {
		return nil
	}
	p, err := LoadProfile(name)
	if err != nil || len(p.RulesChecker.Command) == 0 {
		return nil
	}
	return map[string]any{"name": filepath.Base(p.RulesChecker.Command[0])}
}

// heldStdout holds a command's stdout until it ends, so a failure that has
// already printed its result object can still carry the failure fields in that
// one object (a second object would break one-object-per-failure). It holds
// only a result object: when the first write was not marked as one by its
// producer (markResult: Output and the other result writers), a raw bundle or
// a text report, everything streams straight through. The producer says so;
// the bytes are never sniffed, since a raw artifact can embed the marker.
type heldStdout struct {
	File *os.File
	buf  bytes.Buffer
	// result is set by markResult for the next write; started is set by the
	// first write, which decides through.
	result  bool
	started bool
	through bool
	// err is the first failure to write to the file.
	err error
}

// markResult tells a held stdout that the next write is a result object.
func markResult(w io.Writer) {
	if h, ok := w.(*heldStdout); ok {
		h.result = true
	}
}

func (h *heldStdout) Write(b []byte) (int, error) {
	outputWritten.Add(int64(len(b)))
	if !h.started {
		h.started = true
		h.through = !h.result
	}
	h.result = false
	if h.through {
		n, err := h.File.Write(b)
		if err != nil && h.err == nil {
			h.err = err
		}
		return n, err
	}
	return h.buf.Write(b)
}

// flush writes what was held to the real stdout, once: as it is, or, for a
// result a person reads at a terminal, in its plain form.
func (h *heldStdout) flush() error {
	cmd := resultCommand.Swap(nil)
	if h.buf.Len() == 0 {
		return nil
	}
	out := h.buf.Bytes()
	if cmd != nil && personReads(cmd, h.File) && !wantsJSON(cmd) {
		if plain, ok := plainResult(cmd, out); ok {
			out = []byte(plain)
		}
	}
	_, err := h.File.Write(out)
	h.buf.Reset()
	if err != nil && h.err == nil {
		h.err = err
	}
	return err
}

// mergeFailure writes the held output with the failure fields added, if it
// is exactly one capsule-cli-result/v1 object; any other output (a raw
// artifact such as `bundle --html` without --out, several lines) is written
// unchanged. It reports whether the held output was a result object.
func (h *heldStdout) mergeFailure(err error, policy map[string]any) error { //nolint:antislop // passes localPolicy's member of FailureResult's object
	text := strings.TrimRight(h.buf.String(), "\n")
	var result map[string]any
	if json.Unmarshal([]byte(text), &result) == nil && strings.HasSuffix(text, "}") && result["spec_version"] == "capsule-cli-result/v1" && !strings.Contains(text, "\n") {
		// Splice, as NarrateByOutcome does: the producer's own bytes (key
		// order, exact numbers) stay as they were.
		added := map[string]any{}
		addFailureFields(added, err, policy)
		for k := range added {
			if _, exists := result[k]; exists {
				delete(added, k)
			}
		}
		fields, merr := marshalPlain(added)
		if merr != nil {
			return merr
		}
		out := text
		if len(fields) > 2 {
			out = strings.TrimSuffix(text, "}") + "," + string(fields[1:])
		}
		h.buf.Reset()
		h.buf.WriteString(out + "\n")
	}
	return h.flush()
}

var _ io.Writer = (*heldStdout)(nil)
