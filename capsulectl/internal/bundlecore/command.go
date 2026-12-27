// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"

	"github.com/action-state-group/capsule-evidence/go/artifact"
)

var ErrInput = errors.New("invalid input or profile configuration")

// inputError is an input-class error (exit 2) whose reason is shown to the
// operator. The reason must name the field, flag or file at fault and what is
// expected, and must never carry a secret, a credential or a record's content
// (TestNoGenericInputErrors holds every call site to this).
func InputError(reason string) error { return Hint(ErrInput, reason) }

// HintError is an error whose message tells the operator what to do next.
// It holds no secret -- no key, credential, DSN or record content -- so
// SafeError prints it instead of the class alone (an input hint without the
// class text, which names nothing).
type HintError struct {
	Class   error  `json:"-"`
	Message string `json:"-"`
	// actions are the local commands the message names, in the words
	// available_actions carries them. Only a producer that wrote the message
	// sets them; they are never read back out of message text, which can quote
	// a caller's input.
	Actions []string `json:"-"`
}

func (h *HintError) Error() string { return h.Message }

func (h *HintError) Unwrap() error { return h.Class }

// hint wraps a non-secret, actionable message under an error class (ErrInput
// or ErrConflict), which still decides the exit code.
func Hint(class error, message string) error { return &HintError{Class: class, Message: message} }

// SafeError intentionally never returns a driver/config/request error string:
// those may contain DSNs, SQL values, invalid secret flags, or service bodies.
func SafeError(err error) string {
	var exit *PluginExit
	if errors.As(err, &exit) {
		// The plugin said it on stderr already.
		return ""
	}
	var noHistory ErrNoHistory
	var fileErr *InputFileError
	var summary *SummaryError
	var hintErr *HintError
	switch {
	case errors.As(err, &hintErr):
		// Written to be shown. An input refusal's hint names the input or
		// profile setting at fault, so it stands alone (the exit code
		// already says the class); another class leads with the class.
		if errors.Is(hintErr.Class, ErrInput) {
			return hintErr.Message
		}
		return hintErr.Class.Error() + ": " + hintErr.Message
	case errors.As(err, &fileErr):
		// The path is caller-supplied via a flag, so surfacing it discloses
		// nothing sensitive and distinguishes a missing input file from a
		// profile/configuration problem.
		return fileErr.Error()
	case errors.As(err, &summary):
		// A plugin's own outcome, already reported in full; only its
		// one-line summary is left to print.
		return summary.Error()
	case errors.Is(err, artifact.ErrKeyUnresolvable):
		// Before ErrInvalid, which it also matches: nothing is held against the signature.
		return LedgerWords("finding.ledger.key_not_held", nil)
	case errors.Is(err, artifact.ErrUntrustedSigner):
		return "producer is not authorized by the profile trusted_keys or trusted_cose_keys"
	case errors.Is(err, ErrInput):
		return ErrInput.Error()
	case errors.Is(err, ErrConflict):
		return ErrConflict.Error()
	case errors.Is(err, ErrPending):
		return ErrPending.Error()
	case errors.Is(err, ErrReadOnlyCLL):
		return ErrReadOnlyCLL.Error()
	case errors.Is(err, ErrHistoryAnswersNoRequest):
		return "history checks out but answers no request"
	case errors.As(err, new(ErrChecksNotRun)):
		return "history checks could not run: a key was not given"
	case errors.As(err, &noHistory):
		if noHistory.Since != "" {
			return "no history as of " + noHistory.Since
		}
		return "no history"
	case errors.Is(err, ErrPartial):
		return ErrPartial.Error()
	case errors.Is(err, ErrBundleInvalid):
		return ErrBundleInvalid.Error()
	case errors.Is(err, ErrHistoryNotAccepted):
		return ErrHistoryNotAccepted.Error()
	case errors.Is(err, ErrEmailUnverified):
		return ErrEmailUnverified.Error()
	case errors.Is(err, ErrObjectUnverified):
		return ErrObjectUnverified.Error()
	case errors.Is(err, ErrStatementInvalid):
		return ErrStatementInvalid.Error()
	case errors.Is(err, ErrPaused):
		return ErrPaused.Error()
	case errors.Is(err, ErrRefused):
		return ErrRefused.Error()
	case errors.Is(err, ErrNoAnswer):
		return ErrNoAnswer.Error()
	case errors.Is(err, ErrAnswerNotVerified):
		return ErrAnswerNotVerified.Error()
	default:
		return "operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)"
	}
}

// ErrAlarm is the exit class of a monitor that found what it watches for gone
// wrong (a stale log, a rewritten history): exit code 6. A plugin's alarm is a
// Hint on a class of its own that wraps it.
var ErrAlarm = errors.New("alarm")

// SummaryError is an outcome a plugin has already reported in full (a
// breaking `contract diff`, an invalid `contract validate`): SafeError prints
// its text as written and the exit code is the wrapped error's.
type SummaryError struct {
	Err error `json:"-"`
}

func (e *SummaryError) Error() string { return e.Err.Error() }

func (e *SummaryError) Unwrap() error { return e.Err }
