// SPDX-License-Identifier: Apache-2.0

package bundlecore_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/stretchr/testify/require"
)

// These cases compare AssessBundleWithKeys on bundles whose checkpoints use the
// draft -01 claims form ("checkpoint_earlier_form") against stored expected bytes.
//
// Compared to capsulectl/v0.1.33, PR #1517 (commit 74523729, #1492 / #1497)
// intentionally added "not_independently_verified" to reports carrying a passing
// "checkpoint_earlier_form" claim; every other byte matches capsulectl/v0.1.33.
func TestFixedBytesEarlierForm(t *testing.T) {
	parentWitDir := loadFixedWitnessDirectory(t, "parent-witness-directory.json")

	cases := []struct {
		name      string
		inputPath string
		dir       *witness.Directory
		expected  string
	}{
		{
			name:      "fixed-bundle-earlier-form",
			inputPath: "testdata/fixed-bundle.json",
			expected:  "earlier-form-assess.json",
		},
		{
			name:      "empty-history-signed",
			inputPath: filepath.Join(fixedInputsDir, "bundle-empty-history-signed.json"),
			expected:  "assess-empty-history-signed.json",
		},
		{
			name:      "parent-witness-pos-witnessed-whole",
			inputPath: filepath.Join(fixedInputsDir, "bundle-parent-witness-pos-witnessed-whole.json"),
			dir:       parentWitDir,
			expected:  "assess-parent-witness-pos-witnessed-whole.json",
		},
		{
			name:      "parent-witness-neg-path-edited",
			inputPath: filepath.Join(fixedInputsDir, "bundle-parent-witness-neg-path-edited.json"),
			dir:       parentWitDir,
			expected:  "assess-parent-witness-neg-path-edited.json",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := os.ReadFile(c.inputPath)
			require.NoError(t, err)
			val, err := bundlecore.DecodeBundleJSON(raw)
			require.NoError(t, err)
			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, c.dir, nil, nil)
			assertMatchesExpectedJSON(t, c.expected, map[string]any{
				"verdict":      verdict,
				"page_verdict": pageVerdict,
				"report":       report,
				"error":        errText(assessErr),
			})
		})
	}
}
