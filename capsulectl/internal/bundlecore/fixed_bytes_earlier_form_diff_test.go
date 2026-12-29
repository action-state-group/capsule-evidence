// SPDX-License-Identifier: Apache-2.0

package bundlecore_test

import (
	"os"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/stretchr/testify/require"
)

// These cases compare AssessBundleWithKeys on bundles whose checkpoints use the
// draft -01 claims form ("checkpoint_earlier_form") against the expected bytes
// recorded by the released capsulectl/v0.1.33 tag.
//
// On main (commit 74523729, #1492 / #1517), verify_bundle.go adds the
// "not_independently_verified" member to reports that contain a passing claim
// with "checkpoint_earlier_form". The capsulectl/v0.1.33 release omitted that
// member. Per the characterization policy, the release bytes are kept intact
// in this dedicated test file and remain red on main for a person to decide.
func TestFixedBytesEarlierFormReleaseDiff(t *testing.T) {
	parentWitDir := loadFixedWitnessDirectory(t, "parent-witness-directory.json")

	earlierRaw, err := os.ReadFile("testdata/fixed-bundle.json")
	require.NoError(t, err)
	earlierVal, err := bundlecore.DecodeBundleJSON(earlierRaw)
	require.NoError(t, err)

	cases := []struct {
		name     string
		value    map[string]interface{}
		dir      *witness.Directory
		expected string
	}{
		{
			name:     "fixed-bundle-earlier-form",
			value:    earlierVal,
			expected: "earlier-form-assess.v0133.json",
		},
		{
			name:     "empty-history-signed",
			value:    loadFixedBundle(t, "bundle-empty-history-signed.json"),
			expected: "assess-empty-history-signed.json",
		},
		{
			name:     "parent-witness-pos-witnessed-whole",
			value:    loadFixedBundle(t, "bundle-parent-witness-pos-witnessed-whole.json"),
			dir:      parentWitDir,
			expected: "assess-parent-witness-pos-witnessed-whole.json",
		},
		{
			name:     "parent-witness-neg-path-edited",
			value:    loadFixedBundle(t, "bundle-parent-witness-neg-path-edited.json"),
			dir:      parentWitDir,
			expected: "assess-parent-witness-neg-path-edited.json",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(c.value, c.dir, nil, nil)
			assertMatchesExpectedJSON(t, c.expected, map[string]any{
				"verdict":      verdict,
				"page_verdict": pageVerdict,
				"report":       report,
				"error":        errText(assessErr),
			})
		})
	}
}
