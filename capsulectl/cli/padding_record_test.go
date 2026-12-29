// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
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

func TestAssembleBundleOverALogWithAPaddingLeaf(t *testing.T) {
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	padding := vectors.Records["padding"]
	store, log, profile, _, child, _, _ := cliCheckpointedFixture(t)
	store[padding.CapsuleID] = padding
	leaf, err := hex.DecodeString(padding.CapsuleID)
	require.NoError(t, err)
	_, err = log.Append(t.Context(), cll.AppendInput{Value: leaf, AppendedAt: cliFixedTimeCP})
	require.NoError(t, err)
	_, err = cli.CutCheckpointAt(t.Context(), profile, log, cliFixedTimeCP.Add(time.Minute))
	require.NoError(t, err)

	for _, payloads := range []string{"all", "selected", "none"} {
		assembled, err := cli.AssembleBundle(t.Context(), store, log, profile.LogID, cli.BundleOptions{
			Root: child.CapsuleID, ClosureDepth: 2, Payloads: payloads, WithDisclosure: payloads != "none",
		})
		require.NoError(t, err, payloads)
		raw, err := json.Marshal(assembled)
		require.NoError(t, err)
		decoded, err := cli.DecodeBundleJSON(raw)
		require.NoError(t, err)
		require.NoError(t, cli.VerifyProducedBundle(decoded, payloads != "none"), payloads)
		certificate, _ := decoded["completeness_certificate"].(map[string]any)
		assert.Len(t, certificate["non_record_leaves"], 1, payloads)
	}
}
