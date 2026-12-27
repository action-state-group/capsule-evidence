// SPDX-License-Identifier: Apache-2.0

package bundlecheck_test

import (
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
