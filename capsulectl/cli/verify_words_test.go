// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A pass that rests on a checkpoint in the earlier form is named at the top of
// the result, beside its status (capsule-evidence#1492).
func TestAnEarlierFormPassIsNamedNotIndependentlyVerified(t *testing.T) {
	r := newOlderStoreRig(t)
	const record = "792f72fce01355eff2282e3d7bdf1e323edcb656f6d3860c9d5908ca054675cc"
	path := filepath.Join(r.dir, "bundle.json")
	_, err := invoke(t, "", "bundle", "--profile", r.p.Name, "--root", record, "--out", path)
	require.NoError(t, err)
	result, err := verifyBundleOutput(t, path)
	require.NoError(t, err)
	assert.Equal(t, "VALID", result["verdict"])
	assert.Equal(t, []any{"checkpoint", "interval_coverage", "per_record_membership"}, result["not_independently_verified"])

	// With nothing resting on the earlier form there is no such member.
	value := readBundle(t, path)
	delete(value, "checkpoint")
	delete(value, "completeness_certificate")
	result, _ = verifyBundleOutput(t, writeBundle(t, value))
	assert.NotContains(t, result, "not_independently_verified")
}
