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

// noRule marks a refusal no rule made (a person said no, the checker could not
// answer, a release or a checkout did not pass): it keeps the exit and class of
// ErrRefused without saying the rules did not allow it.
type noRule struct{ error }

func (n noRule) Unwrap() error { return n.error }

// ruleRefused reports a refusal by a check or rule: ErrRefused, or a plugin's
// exit 8.
func ruleRefused(err error) bool {
	if errors.As(err, &noRule{}) {
		return false
	}
	var exit *PluginExit
	return errors.Is(err, ErrRefused) || errors.As(err, &exit) && exit.Code == 8
}

// changedContent reports that a verify found content changed after it was
// locked: a record that no longer matches its id in a bundle, or one that does
// not match the store. Only then is say.verify.changed also the reason; a
// malformed checkpoint or signature, a bad receipt or a file that could not be
// read is not that.
func changedContent(result map[string]any, err error) bool {
	var store errStoreFailure
	changed := errors.As(err, &store) && store.mismatch
	// record_identity means this only in a bundle verify's result.
	if errors.Is(err, ErrBundleInvalid) {
		identities, _ := result["record_identity"].(map[string]any)
		for _, status := range identities {
			changed = changed || status == "failed"
		}
	}
	if !changed {
		return false
	}
	key, _ := verifyKey(result, err)
	return key == "say.verify.changed"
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

// addFailureFields adds the R1 fields to out. requirement and reason come
// from stable codes and the built-in wording pack, never from the error text
// (SafeError can carry a caller's file path or a hint), so no hostile bytes
// reach them. available_actions are the local commands the producer of a hint
// named in its own message (Hint's actions), never read back out of the text,
// so a caller's input that quotes a command offers nothing; a failure with no
// such hint has an empty list. It never sets `error` and
// never overwrites a field the producer already set.
func addFailureFields(out map[string]any, err error, policy map[string]any) {
	shape := classifyFailure(err)
	cause := errorCause(err)
	set := func(k string, v any) {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	if shape.status != "" {
		set("status", shape.status)
	} else {
		set("error_class", shape.class)
	}
	set("requirement", cause)
	set("reason", cmp.Or(causeLine(BuiltinWording(), cause), BuiltinWording().Line("say.error.other", nil)))
	set("retryable", shape.retryable)
	actions := []any{}
	for _, a := range hintActions(err) {
		actions = append(actions, map[string]any{"action": a})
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
func FailureResult(err error) map[string]any {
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
func localPolicy(name string) map[string]any {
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

// flush writes what was held to the real stdout, once.
func (h *heldStdout) flush() error {
	if h.buf.Len() == 0 {
		return nil
	}
	_, err := h.File.Write(h.buf.Bytes())
	h.buf.Reset()
	if err != nil && h.err == nil {
		h.err = err
	}
	return err
}

// mergeFailure writes the held output with the failure fields added, when it
// is exactly one capsule-cli-result/v1 object; any other output (a raw
// artifact such as `bundle --html` without --out, several lines) is written
// unchanged. It reports whether the held output was a result object.
func (h *heldStdout) mergeFailure(err error, policy map[string]any) error {
	text := strings.TrimRight(h.buf.String(), "\n")
	var result map[string]any
	if json.Unmarshal([]byte(text), &result) == nil && strings.HasSuffix(text, "}") && result["spec_version"] == "capsule-cli-result/v1" && !strings.Contains(text, "\n") {
		// Splice, as NarrateByOutcome does: the producer's own bytes (key
		// order, exact numbers) stay as they were.
		added := map[string]any{}
		addFailureFields(added, err, policy)
		if changedContent(result, err) {
			added["reason"] = BuiltinWording().Line("say.verify.changed", nil)
		}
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
		_, werr := io.WriteString(h.File, out+"\n")
		return werr
	}
	return h.flush()
}

var _ io.Writer = (*heldStdout)(nil)
