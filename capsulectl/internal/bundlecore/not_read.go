// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

// DealExtension is the Evidence Bundle extension of a deal file.
const DealExtension = "x-deal-v1"

// DealVerify is the command that checks the deal file at path whole, with the
// path quoted when a shell would split or expand it; with no path, as for an
// assessed value, it says <file>. It is a value, not pack text: the pack's
// words name no flag.
func DealVerify(path string) string {
	switch {
	case path == "":
		path = "<file>"
	case strings.ContainsFunc(path, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-/:@+,", r)
	}):
		path = "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	}
	return "capsulectl deal verify --bundle " + path
}

// NotReadPart is one extension a report lists as not read, with the command
// that reads it, when one does.
type NotReadPart struct {
	Kind    string `json:"kind"`
	Command string `json:"command,omitempty"`
}

// dealReadKinds are the parts `deal verify` checks in a deal file: its
// records, its sealed report and the other party's half. It does not check the
// carried payloads.
var dealReadKinds = []string{DealExtension, "x-deal-report/v0", "x-deal-v1-counterparty-half"}

// NotRead is a report's not_read field: the extensions its line names, for a
// reader that does not parse the line (capsule-evidence#1395). It reads the
// report as printed, as the line does.
func NotRead(report map[string]any, path string) ([]NotReadPart, error) { //nolint:antislop // reads the open report map built for exported bundlecheck.AssessBundleWithKeys, cli.AssessBundleWithKeys, and cli.BundleVerdict
	data, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	// Numbers stay as printed: a reader's entry may hold one no float64 can.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var printed map[string]any
	if err := decoder.Decode(&printed); err != nil {
		return nil, err
	}
	var parts []NotReadPart
	for _, kind := range UninterpretedKinds(printed) {
		part := NotReadPart{Kind: kind}
		if slices.Contains(dealReadKinds, kind) && HasUninterpreted(printed, kind) && HasUninterpreted(printed, DealExtension) {
			part.Command = DealVerify(path)
		}
		parts = append(parts, part)
	}
	return parts, nil
}

// HasUninterpreted reports that the file's own extensions, not a composed
// member's, list kind as uninterpreted.
func HasUninterpreted(result map[string]any, kind string) bool { //nolint:antislop // reads open report map for NotRead and exported cli.VerifyNarration
	entries, _ := result["extensions"].([]any)
	for _, raw := range entries {
		entry, _ := raw.(map[string]any)
		if entry["kind"] == kind && entry["status"] == "uninterpreted" {
			return true
		}
	}
	return false
}

// UninterpretedKinds are the extension kinds a verify --bundle report lists
// as uninterpreted, in report order, without repeats, including those of the
// member bundles of a composed bundle (a valid composition must not hide an
// unread extension inside a member). Only the report's own extensions and
// composed members' bundle reports are read, never a producer's body text.
func UninterpretedKinds(result map[string]any) []string { //nolint:antislop // walks open report map for NotRead and exported cli.VerifyNarration
	var kinds []string
	var walk func(report map[string]any) //nolint:antislop // reads members of an open decoded report object; []any would be no type
	walk = func(report map[string]any) { //nolint:antislop // reads members of an open decoded report object; []any would be no type
		list, _ := report["extensions"].([]any)
		for _, raw := range list {
			entry, _ := raw.(map[string]any)
			kind, _ := entry["kind"].(string)
			if status, _ := entry["status"].(string); status == "uninterpreted" && kind != "" && !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
			composed, _ := entry["composed"].(map[string]any)
			members, _ := composed["members"].([]any)
			for _, m := range members {
				member, _ := m.(map[string]any)
				if bundle, ok := member["bundle"].(map[string]any); ok {
					walk(bundle)
				}
			}
		}
	}
	walk(result)
	return kinds
}
