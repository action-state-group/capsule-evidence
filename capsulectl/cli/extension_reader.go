// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
)

// ExtensionReader: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ExtensionReader = bundlecore.ExtensionReader

// ExtensionReaderFactory: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ExtensionReaderFactory = bundlecore.ExtensionReaderFactory

// ExtensionContext: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ExtensionContext = bundlecore.ExtensionContext

// ExtensionEntry: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ExtensionEntry = bundlecore.ExtensionEntry

// ExtensionField: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ExtensionField = bundlecore.ExtensionField

// ReaderReceipt: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type ReaderReceipt = bundlecore.ReaderReceipt

// WitnessReceipt: a program imports capsulectl/bundlecheck, the import for checking a bundle.
type WitnessReceipt = bundlecore.WitnessReceipt

// AssessBundle is the verdict, the page verdict and the report `verify --bundle`
// prints for an Evidence Bundle value, with an optional factory of readers for
// the extensions the core does not read. A nil factory is exactly the core's
// own assessment. A non-nil error is a reader bug (an entry for a kind the core
// reads, a read without an entry): the other results must not be used.
func AssessBundle(value map[string]interface{}, directory *witness.Directory, newReader ExtensionReaderFactory) (verdict, pageVerdict string, report map[string]any, err error) { //nolint:antislop // exported signature kept, plugins call it; it forwards bundlecore's
	return AssessBundleWithKeys(value, directory, nil, newReader)
}

// AssessBundleWithKeys: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func AssessBundleWithKeys(value map[string]interface{}, directory *witness.Directory, keys []cosekey.Key, newReader ExtensionReaderFactory) (verdict, pageVerdict string, report map[string]any, err error) { //nolint:antislop // exported signature kept, plugins call it; it forwards bundlecore's
	return bundlecore.AssessBundleWithKeys(value, directory, keys, newReader)
}
