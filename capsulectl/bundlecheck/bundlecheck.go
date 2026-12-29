// SPDX-License-Identifier: Apache-2.0

// Package bundlecheck is the import for checking an Evidence Bundle from a
// program: the check `capsulectl verify --bundle` makes, without the
// command-line program, a database driver or a signing service.
//
// Decode a bundle with DecodeBundleJSON and judge it with AssessBundleWithKeys,
// or ask with PageGateWithKeys whether a page may show it. Each name here is
// the same value or type as the one of that name in capsulectl/cli, so
// errors.Is and errors.As see one set of errors.
package bundlecheck

import (
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
)

// DefaultBundleURL is the public bundle page.
const DefaultBundleURL = bundlecore.DefaultBundleURL

var (
	// ErrInput is the class of an invalid input or profile configuration.
	ErrInput = bundlecore.ErrInput
	// ErrBundleInvalid is a failed Evidence Bundle check.
	ErrBundleInvalid = bundlecore.ErrBundleInvalid
)

type (
	// ExtensionReader reads the extensions of a bundle that the core does not.
	ExtensionReader = bundlecore.ExtensionReader
	// ExtensionReaderFactory builds a reader for one assessed bundle.
	ExtensionReaderFactory = bundlecore.ExtensionReaderFactory
	// ExtensionContext is what the core hands an ExtensionReader.
	ExtensionContext = bundlecore.ExtensionContext
	// ExtensionEntry is one extension report entry returned by an ExtensionReader.
	ExtensionEntry = bundlecore.ExtensionEntry
	// ExtensionField is one reader-defined JSON member on an ExtensionEntry or ReaderReceipt.
	ExtensionField = bundlecore.ExtensionField
	// ReaderReceipt is one witness receipt reported by ExtensionReader.Witnesses.
	ReaderReceipt = bundlecore.ReaderReceipt
	// WitnessReceipt is one witness receipt in the core report shape.
	WitnessReceipt = bundlecore.WitnessReceipt
)

// StringField returns an ExtensionField holding a JSON string value.
func StringField(name, value string) ExtensionField { return bundlecore.StringField(name, value) }

// BoolField returns an ExtensionField holding a JSON boolean value.
func BoolField(name string, value bool) ExtensionField { return bundlecore.BoolField(name, value) }

// IntField returns an ExtensionField holding a JSON integer value.
func IntField(name string, value int64) ExtensionField { return bundlecore.IntField(name, value) }

// StringsField returns an ExtensionField holding a JSON array of strings.
func StringsField(name string, values []string) ExtensionField {
	return bundlecore.StringsField(name, values)
}

// JSONField marshals value as JSON and returns it as an ExtensionField.
func JSONField[T any](name string, value T) (ExtensionField, error) {
	return bundlecore.JSONField(name, value)
}

// NewWitnessReceipt converts an AAC witness receipt result into the report shape.
func NewWitnessReceipt(r witness.ReceiptResult) WitnessReceipt {
	return bundlecore.NewWitnessReceipt(r)
}

// DecodeBundleJSON decodes an Evidence Bundle file: one JSON object, numbers
// kept as json.Number. Its errors are of class ErrInput.
func DecodeBundleJSON(raw []byte) (map[string]interface{}, error) { //nolint:antislop // exported signature kept; forwards bundlecore's
	return bundlecore.DecodeBundleJSON(raw)
}

// AssessBundleWithKeys judges a decoded bundle: the verdict, the verdict of a
// page showing it and the report. directory names the witnesses, keys are the
// verifier's own ML-DSA public keys, and both may be nil, as may newReader.
func AssessBundleWithKeys(value map[string]interface{}, directory *witness.Directory, keys []cosekey.Key, newReader ExtensionReaderFactory) (verdict, pageVerdict string, report map[string]any, err error) { //nolint:antislop // exported signature kept; forwards bundlecore's
	return bundlecore.AssessBundleWithKeys(value, directory, keys, newReader)
}

// PageGateWithKeys refuses a page for a bundle that a page cannot stand behind.
func PageGateWithKeys(value map[string]interface{}, keys []cosekey.Key, newReader ExtensionReaderFactory) error { //nolint:antislop // exported signature kept; forwards bundlecore's
	return bundlecore.PageGateWithKeys(value, keys, newReader)
}

// ReportRowsShown counts the rows of a report/v1 root and those a page can
// show; ok is false when the root is not a report/v1 document.
func ReportRowsShown(value map[string]interface{}) (shown, total int, ok bool) { //nolint:antislop // exported signature kept; forwards bundlecore's
	return bundlecore.ReportRowsShown(value)
}

// UnmetClaims names each claim of an AssessBundleWithKeys report that did not
// pass, in a stable order.
func UnmetClaims(result map[string]any) []string { return bundlecore.UnmetClaims(result) } //nolint:antislop // exported signature kept; forwards bundlecore's

// SafeError is the message of err that is safe to print: never a driver,
// configuration or request error string.
func SafeError(err error) string { return bundlecore.SafeError(err) }

// Hint wraps a non-secret, actionable message under an error class.
func Hint(class error, message string) error { return bundlecore.Hint(class, message) }
