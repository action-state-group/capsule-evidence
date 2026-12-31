// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// PageGateWithKeys is PageGateWith with the verifier's own ML-DSA public keys
// (see AssessBundleWithKeys).
func PageGateWithKeys(value map[string]interface{}, keys []cosekey.Key, newReader ExtensionReaderFactory) error { //nolint:antislop // backs exported bundlecheck.PageGateWithKeys, cli.PageGate, cli.PageGateWith, and cli.PageGateWithKeys
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if value, err = DecodeBundleJSON(raw); err != nil {
		return err
	}
	env := &AssessEnv{Keys: keys, NewReader: newReader}
	_, pageVerdict, result := BundleAssessment(value, env)
	if env.ReaderError != nil {
		return env.ReaderError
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
func UnmetClaims(result map[string]any) []string { //nolint:antislop // backs exported bundlecheck.UnmetClaims and cli.UnmetClaims on the open report map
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
func ReportRowsShown(value map[string]interface{}) (shown, total int, ok bool) { //nolint:antislop // backs exported bundlecheck.ReportRowsShown and cli.ReportRowsShown on the open bundle object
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
