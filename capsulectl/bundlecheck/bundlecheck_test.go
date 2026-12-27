// SPDX-License-Identifier: Apache-2.0

package bundlecheck_test

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/bundlecheck"
)

// A program reaches a verdict and the error classes through this package alone.
func TestCheckABundle(t *testing.T) {
	raw, err := os.ReadFile("../cli/testdata/countersign-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundlecheck.DecodeBundleJSON(append(raw, '{')); !errors.Is(err, bundlecheck.ErrInput) {
		t.Fatalf("trailing data: %v", err)
	}
	bundle, err := bundlecheck.DecodeBundleJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	verdict, _, report, err := bundlecheck.AssessBundleWithKeys(bundle, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if gate := bundlecheck.PageGateWithKeys(bundle, nil, nil); (gate == nil) != (verdict == "VALID") {
		t.Fatalf("verdict %s, unmet %v, gate %v", verdict, bundlecheck.UnmetClaims(report), gate)
	}
	hint := bundlecheck.Hint(bundlecheck.ErrInput, "say this")
	if !errors.Is(hint, bundlecheck.ErrInput) || bundlecheck.SafeError(hint) == "" {
		t.Fatalf("hint: %v", hint)
	}
}

// A program's report names what was not read, as `verify --bundle` prints it.
func TestReportListsWhatWasNotRead(t *testing.T) {
	raw, err := os.ReadFile("../cli/testdata/countersign-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bundlecheck.DecodeBundleJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	bundle["extensions"] = map[string]any{"x-deal-v1": map[string]any{}}
	_, _, report, err := bundlecheck.AssessBundleWithKeys(bundle, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(report["not_read"])
	if err != nil {
		t.Fatal(err)
	}
	const want = `[{"kind":"x-deal-v1","command":"capsulectl deal verify --bundle \u003cfile\u003e"}]`
	if string(got) != want {
		t.Fatalf("not_read %s", got)
	}
}
