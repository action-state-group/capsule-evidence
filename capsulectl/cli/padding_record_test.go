// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"context"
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
