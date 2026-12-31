// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"path/filepath"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The commands open a book an older release wrote, whose checkpoint is in the
// draft -01 claims form, and its bundle keeps its verdict, says so and may
// have a page.
func TestAnOlderBookIsReadAndItsBundleStaysValid(t *testing.T) {
	r := newOlderStoreRig(t)
	r.run(t, "verify")
	// The book's second record; the first cites one the book does not hold.
	const record = "792f72fce01355eff2282e3d7bdf1e323edcb656f6d3860c9d5908ca054675cc"
	path := filepath.Join(r.dir, "bundle.json")
	_, err := invoke(t, "", "bundle", "--profile", r.p.Name, "--root", record, "--out", path)
	require.NoError(t, err)
	result, err := verifyBundleOutput(t, path)
	require.NoError(t, err)
	assert.Equal(t, "VALID", result["verdict"])
	for _, claim := range []string{"checkpoint", "interval_coverage", "per_record_membership"} {
		assert.Equal(t, map[string]any{"status": "pass", "findings": []any{bundlecore.EarlierForm}}, result[claim], claim)
	}
	assert.Contains(t, result["say"], BuiltinWording().Entries["say.verify.unchanged"])
	assert.Contains(t, result["say"], BuiltinWording().Entries["say.verify.earlier_form"])

	value := readBundle(t, path)
	assert.NoError(t, PageGate(value))
	// A deal file's line keeps the sentence about the checkpoint.
	value["extensions"] = map[string]any{"x-deal-v1": map[string]any{}}
	result, err = verifyBundleOutput(t, writeBundle(t, value))
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, result["say"], "Checked in part: x-deal-v1 not checked.")
	assert.Contains(t, result["say"], BuiltinWording().Entries["say.verify.earlier_form"])
	delete(value, "extensions")

	// One more finding, and the same file is not clean.
	delete(value["checkpoint"].(map[string]any), "cose")
	result, err = verifyBundleOutput(t, writeBundle(t, value))
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, "INCOMPLETE", result["verdict"])
	assert.Error(t, PageGate(value))

	// The store's own check reads it, and the next checkpoint continues it.
	r.run(t, "store", "verify")
	r.run(t, "cll", "checkpoint", "create")
	r.run(t, "verify")
}

func TestOnlyTheEarlierFormLabelLeavesAPassClean(t *testing.T) {
	pass := func(findings ...string) aacbundle.ClaimResult {
		return aacbundle.ClaimResult{Status: "pass", Findings: findings}
	}
	assert.True(t, bundlecore.CleanPass(pass()))
	assert.True(t, bundlecore.CleanPass(pass(bundlecore.EarlierForm)))
	assert.False(t, bundlecore.CleanPass(pass("checkpoint_unverified")))
	assert.False(t, bundlecore.CleanPass(pass(bundlecore.EarlierForm, "checkpoint_unverified")))
	assert.False(t, bundlecore.CleanPass(aacbundle.ClaimResult{Status: "withheld", Findings: []string{bundlecore.EarlierForm}}))
}
