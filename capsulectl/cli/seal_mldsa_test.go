// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealWithAnMLDSAIdentity(t *testing.T) {
	identity, listed := mldsaIdentity(t)
	record, err := SealWith(fixtureRequest(t), identity)
	require.NoError(t, err)
	cose, err := ParseCOSEKeys([]string{listed})
	require.NoError(t, err)
	_, err = artifact.Verify(record, nil, trustMLDSA(cose))
	require.NoError(t, err)
	_, key := profileFixture(t)
	classic, err := Seal(fixtureRequest(t), key)
	require.NoError(t, err)
	assert.Equal(t, classic.CapsuleID, record.CapsuleID, "the signer is outside the capsule's identity")
}
