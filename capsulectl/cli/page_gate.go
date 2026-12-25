// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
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
func PageGate(value map[string]interface{}) error {
	return PageGateWith(value, nil)
}

// PageGateWith is PageGate with an optional factory of readers for the
// extensions the core does not read (see ExtensionReader), so a caller's own
// gate judges a page as its own verb judges the file. The core's gate passes nil.
func PageGateWith(value map[string]interface{}, newReader ExtensionReaderFactory) error {
	return PageGateWithKeys(value, nil, newReader)
}

// PageGateWithKeys is PageGateWith with the verifier's own ML-DSA public keys
// (see AssessBundleWithKeys).
func PageGateWithKeys(value map[string]interface{}, keys []cosekey.Key, newReader ExtensionReaderFactory) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if value, err = DecodeBundleJSON(raw); err != nil {
		return err
	}
	env := &assessEnv{keys: keys, newReader: newReader}
	_, pageVerdict, result := bundleAssessment(value, env)
	if env.readerError != nil {
		return env.readerError
	}
	// A composed/v1 refusal whose signature verifies is the observer's served
	// answer: the verdict stays INCOMPLETE (not served) but the page draws the
	// refused case and its banner says so (capsule-cli#511).
	if pageVerdict != "VALID" {
		reason := "verification incomplete"
		class := ErrPartial
		if pageVerdict == "INVALID" {
			reason, class = "verification failed", ErrBundleInvalid
		}
		return Hint(class, fmt.Sprintf("no page written: `verify --bundle` calls this bundle %s (%s: %s), and a page must never claim more than that; write the bundle with --out and check it with `capsulectl verify --bundle`",
			pageVerdict, reason, strings.Join(UnmetClaims(result), ", ")))
	}
	if shown, total, ok := ReportRowsShown(value); ok && (total == 0 || shown < total) {
		return Hint(ErrPartial, fmt.Sprintf("no page written: its report would show %d of %d rows, because the records its rows cite are not in this bundle", shown, total))
	}
	return nil
}

// unmetClaims names each claim of a bundleVerdict result that did not pass,
// in a stable order, for the refusal message.
func UnmetClaims(result map[string]any) []string {
	var unmet []string
	for name, v := range result {
		c, ok := v.(claimOutput)
		if !ok || c.Status == "pass" {
			continue
		}
		unmet = append(unmet, name+" "+c.Status)
	}
	// A reader's claims that did not pass, named by the reader.
	readerClaims, _ := result["reader_claims"].([]map[string]any)
	for _, c := range readerClaims {
		if status, _ := c["status"].(string); status != "pass" {
			name, _ := c["read_by"].(string)
			findings, _ := c["findings"].([]string)
			unmet = append(unmet, strings.TrimSpace(name+" "+status+" "+strings.Join(findings, ",")))
		}
	}
	sort.Strings(unmet)
	if len(unmet) == 0 {
		unmet = []string{"a record or disclosure did not check out"}
	}
	return unmet
}

// reportRowsShown counts, for a bundle whose root discloses a report/v1
// payload, its rows and those whose every citation is a record in the
// bundle: what the viewer's report page can show. ok is false when the root
// is not a report/v1 document (another root family, which has no rows).
func ReportRowsShown(value map[string]interface{}) (shown, total int, ok bool) {
	root, _ := value["root"].(string)
	disclosures, _ := value["disclosures"].(map[string]interface{})
	members, _ := disclosures[root].(map[string]interface{})
	report, _ := members["agent_input"].(map[string]interface{})
	if report["spec_version"] != "report/v1" {
		return 0, 0, false
	}
	inBundle := map[string]bool{}
	records, _ := value["records"].([]interface{})
	for _, r := range records {
		if m, isMap := r.(map[string]interface{}); isMap {
			if id, isString := m["capsule_id"].(string); isString {
				inBundle[id] = true
			}
		}
	}
	rows, _ := report["rows"].([]interface{})
	for _, r := range rows {
		row, _ := r.(map[string]interface{})
		refs, _ := row["references"].([]interface{})
		resolved := true
		for _, x := range refs {
			ref, _ := x.(map[string]interface{})
			if digest, _ := ref["digest"].(string); !inBundle[digest] {
				resolved = false
			}
		}
		if resolved {
			shown++
		}
	}
	return shown, len(rows), true
}

// errMLDSAPage refuses a page, or a link to one, of a bundle whose records
// are signed with ML-DSA: the page's own check reads Ed25519 only.
var errMLDSAPage = Hint(ErrPartial, "no page written: a page cannot check ML-DSA signatures yet and would show them as failed; run `bundle` or `disclose` with --out FILE and without --html, then check it with `capsulectl verify --bundle FILE --profile NAME`")

// hasMLDSARecord reports that a record of the bundle is signed with ML-DSA
// under one of keys.
func hasMLDSARecord(bundle map[string]interface{}, keys []cosekey.Key) bool {
	records, _ := bundle["records"].([]interface{})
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
