// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
)

// A page that checks itself (`bundle --html`, `disclose --html`, a plugin's
// report page) carries a verdict its reader takes at face value. The page
// runtime's banner says the bundle passed whenever its own checks pass, which
// is more than `verify --bundle` may say about the same bundle, and it shows
// no rows, without failing, when the report the bundle carries cannot be
// built. So capsulectl writes a page only when it can stand behind what the
// page shows: the bundle is VALID by `verify --bundle`'s own verdict, or
// INCOMPLETE only for composed/v1 refusal members the observer signed with its
// own key (their refused case is what the page draws), and a report/v1 root
// shows every one of its rows.

// pageGate refuses a page for a bundle that is not VALID, or whose
// report/v1 root would show fewer rows than it has. The bundle is judged as
// `verify --bundle` reads it from a file (its JSON, decoded the same way), so
// the page and the file can never get different verdicts.
func PageGate(value map[string]interface{}) error { //nolint:antislop // for a caller with a decoded map; Bundle.PageGate is the typed form
	return PageGateWith(value, nil)
}

// PageGate is PageGate for this bundle.
func (b Bundle) PageGate() error { return PageGate(b.members) }

// PageGateWith is PageGate with an optional factory of readers for the
// extensions the core does not read (see ExtensionReader), so a caller's own
// gate judges a page as its own verb judges the file. The core's gate passes nil.
func PageGateWith(value map[string]interface{}, newReader ExtensionReaderFactory) error { //nolint:antislop // for a caller with a decoded map; Bundle.PageGateWith is the typed form
	return PageGateWithKeys(value, nil, newReader)
}

// PageGateWith is PageGateWith for this bundle.
func (b Bundle) PageGateWith(newReader ExtensionReaderFactory) error {
	return PageGateWith(b.members, newReader)
}

// PageGateWithKeys: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func PageGateWithKeys(value map[string]interface{}, keys []cosekey.Key, newReader ExtensionReaderFactory) error { //nolint:antislop // for a caller with a decoded map; Bundle.PageGateWithKeys is the typed form
	return bundlecore.PageGateWithKeys(value, keys, newReader)
}

// PageGateWithKeys is PageGateWithKeys for this bundle.
func (b Bundle) PageGateWithKeys(keys []cosekey.Key, newReader ExtensionReaderFactory) error {
	return PageGateWithKeys(b.members, keys, newReader)
}

// UnmetClaims: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func UnmetClaims(result map[string]any) []string { //nolint:antislop // the report as BundleVerdict returns it; BundleReport.UnmetClaims is the typed form
	return bundlecore.UnmetClaims(result)
}

// ReportRowsShown: a program imports capsulectl/bundlecheck, the import for checking a bundle.
func ReportRowsShown(value map[string]interface{}) (shown, total int, ok bool) { //nolint:antislop // for a caller with a decoded map; Bundle.ReportRowsShown is the typed form
	return bundlecore.ReportRowsShown(value)
}

// ReportRowsShown is ReportRowsShown for this bundle.
func (b Bundle) ReportRowsShown() (shown, total int, ok bool) { return ReportRowsShown(b.members) }

// errMLDSAPage refuses a page, or a link to one, of a bundle whose records
// are signed with ML-DSA: the page's own check reads Ed25519 only.
var errMLDSAPage = Hint(ErrPartial, "no page written: a page cannot check ML-DSA signatures yet and would show them as failed; run `bundle` or `disclose` with --out FILE and without --html, then check it with `capsulectl verify --bundle FILE --profile NAME`")

// hasMLDSARecord reports that a record of the bundle is signed with ML-DSA
// under one of keys.
func hasMLDSARecord(bundle Bundle, keys []cosekey.Key) bool {
	records, _ := bundle.members["records"].([]interface{})
	for _, record := range records {
		signer, ok := envelope.RecordSigner(record, keys)
		if ok && (signer.Alg == envelope.COSEAlgorithmMLDSA65 || signer.Alg == envelope.COSEAlgorithmMLDSA87) {
			return true
		}
	}
	return false
}

// errJSONLPage refuses a page on a profile whose log a plugin keeps: its
// bundles carry the plugin's own records (closes, disclosures, index roots)
// beside the capsules, and discloses headers, none of which a page shows.
var errJSONLPage = Hint(ErrInput, "no page written: a bundle of a log a plugin keeps carries that log's own records and their headers, which a page cannot show; publish on a plain profile for a page (the README's self-checking report example), or write the bundle with --out")
