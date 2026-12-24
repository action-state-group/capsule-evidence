package store

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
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

// A record with its signature deleted, or signed with a key nothing resolves,
// is accepted, and Findings names it.
func TestVerifyBundleNamesUnsignedAndUncheckedRecords(t *testing.T) {
	data, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	record := tree["records"].([]any)[0].(map[string]any)
	id := record["capsule_id"].(string)
	delete(record, "signature")
	delete(record, "key_id")
	unsigned, err := json.Marshal(tree)
	require.NoError(t, err)
	verified, err := VerifyBundle(unsigned)
	require.NoError(t, err)
	assert.Contains(t, verified.Findings, "producer_signature_unclaimed:"+id)
	require.NoError(t, verified.FullyVerified())

	mldsa, _, _ := mldsaDefaultBundle(t)
	verified, err = VerifyBundle(mldsa)
	require.NoError(t, err)
	assert.True(t, slices.ContainsFunc(verified.Findings, func(f string) bool {
		return strings.HasPrefix(f, "producer_signature_unchecked:")
	}), "%v", verified.Findings)
}
