package store

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An Ed25519 record carries its key, so the plain call judges its signature.
func TestVerifyBundleRefusesAFailedRecordSignature(t *testing.T) {
	data, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	_, err = VerifyBundle(data)
	require.NoError(t, err)

	verified, err := VerifyBundle(flipFirstRecordSignature(t, data))
	require.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "record signatures")
	assert.ErrorContains(t, err, "producer_signature_invalid")
	assert.Empty(t, verified.Bytes)

	_, err = VerifyBundleWithKeys(flipFirstRecordSignature(t, data))
	require.ErrorContains(t, err, "record signatures")
}

// An ML-DSA record names its key by thumbprint: with no key it is not judged,
// so the plain call reads the bundle as before and the keyed call refuses it.
func TestVerifyBundleDoesNotJudgeAnUnresolvedRecordSignature(t *testing.T) {
	data, _, public := mldsaDefaultBundle(t)
	flipped := flipFirstRecordSignature(t, data)
	_, err := VerifyBundle(flipped)
	require.NoError(t, err)
	_, err = VerifyBundleWithKeys(flipped, public)
	require.ErrorContains(t, err, "record signatures")
}
