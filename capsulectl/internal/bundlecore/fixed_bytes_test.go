// SPDX-License-Identifier: Apache-2.0

package bundlecore_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
)

// testdata/fixed-bundle.json is composed-refusal-sample.json with an extension
// no reader knows. testdata/fixed-report.json is what the released
// capsulectl/v0.1.31 reported for it, not the code under test.
// One difference since: agent-action-capsule 0.39 (#1506) names the sample's
// checkpoint_earlier_form on the three rows that rest on the checkpoint, and
// not_independently_verified names those rows (capsule-evidence#1492).
func TestFixedReportBytes(t *testing.T) {
	bundle, err := os.ReadFile("testdata/fixed-bundle.json")
	require.NoError(t, err)
	// Past the largest integer a digest may hold.
	unsafe := bytes.Replace(bundle, []byte("9007199254740991"), []byte("9007199254740993"), 1)
	require.NotEqual(t, bundle, unsafe)
	assess := func(raw []byte) map[string]any {
		value, err := bundlecore.DecodeBundleJSON(raw)
		require.NoError(t, err)
		verdict, page, report, err := bundlecore.AssessBundleWithKeys(value, nil, nil, nil)
		require.NoError(t, err)
		// The sample's one refusal member is signed: INCOMPLETE, shown by a page.
		assert.Equal(t, "INCOMPLETE", verdict)
		assert.Equal(t, "VALID", page)
		return report
	}
	got, err := json.MarshalIndent(assess(bundle), "", "  ")
	require.NoError(t, err)
	want, err := os.ReadFile("testdata/fixed-report.json")
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSuffix(string(want), "\n"), string(got))
	assert.Equal(t, "", assess(unsafe)["bundle_digest"], "no digest is taken over an unsafe integer")
}

func TestFixedDecodeRefusal(t *testing.T) {
	_, err := bundlecore.DecodeBundleJSON([]byte(`{"bundle_version":"2"} {}`))
	require.ErrorIs(t, err, bundlecore.ErrInput)
	assert.Equal(t, "the bundle file is not valid JSON", bundlecore.SafeError(err))
}
