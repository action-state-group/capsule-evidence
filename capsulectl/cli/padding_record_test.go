// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A store holds padding records beside Capsules (artifact.PaddingRecordType),
// so a read that promises a Capsule refuses one.
func TestGetCapsuleRefusesAPaddingRecord(t *testing.T) {
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	padding := vectors.Records["padding"]
	require.NotEmpty(t, padding.CapsuleID)
	store := fixedMemArtifacts{padding.CapsuleID: padding}

	capsule, err := cli.GetCapsule(context.Background(), store, padding.CapsuleID)
	assert.ErrorContains(t, err, "is a padding record")
	assert.Nil(t, capsule)

	capsule, err = cli.GetCapsuleWithKeys(context.Background(), store, padding.CapsuleID, nil)
	assert.ErrorContains(t, err, "is a padding record")
	assert.Nil(t, capsule)
}

// A log's leaves hold padding records too, and a bundle's disclosures read
// every leaf: the refusal above must not reach that read.
func TestDisclosuresReadEveryLeafPaddingIncluded(t *testing.T) {
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	padding := vectors.Records["padding"]
	store, _, _, parent, child, _, _ := cliCheckpointedFixture(t)
	store[padding.CapsuleID] = padding
	var leaves [][]byte
	for _, id := range []string{parent.CapsuleID, padding.CapsuleID, child.CapsuleID} {
		leaf, err := hex.DecodeString(id)
		require.NoError(t, err)
		leaves = append(leaves, leaf)
	}

	_, disclosed, err := cli.Disclosures(t.Context(), store, leaves, "all", cli.BundleOptions{Root: child.CapsuleID})
	require.NoError(t, err)
	assert.Contains(t, disclosed, child.CapsuleID)
	assert.NotContains(t, disclosed, padding.CapsuleID)
}
