package store

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// flipRecordSignature changes the last hex digit of the first record's producer
// signature, leaving everything the checkpoint covers as it was.
func flipRecordSignature(t *testing.T, data []byte) []byte {
	t.Helper()
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	record := tree["records"].([]any)[0].(map[string]any)
	signature := record["signature"].(string)
	last := "0"
	if signature[len(signature)-1] == '0' {
		last = "1"
	}
	record["signature"] = signature[:len(signature)-1] + last
	out, err := json.Marshal(tree)
	require.NoError(t, err)
	return out
}

// An Ed25519 record carries its key, so the plain call judges its signature.
func TestVerifyBundleRefusesAFailedRecordSignature(t *testing.T) {
	data, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	_, err = VerifyBundle(data)
	require.NoError(t, err)

	verified, err := VerifyBundle(flipRecordSignature(t, data))
	require.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "record signatures")
	assert.ErrorContains(t, err, "producer_signature_invalid")
	assert.Empty(t, verified.Bytes)

	_, err = VerifyBundleWithKeys(flipRecordSignature(t, data))
	require.ErrorContains(t, err, "record signatures")
}

// An ML-DSA record names its key by thumbprint: with no key it is not judged,
// so the plain call reads the bundle as before and the keyed call refuses it.
func TestVerifyBundleDoesNotJudgeAnUnresolvedRecordSignature(t *testing.T) {
	data, _, public := mldsaDefaultBundle(t)
	flipped := flipRecordSignature(t, data)
	_, err := VerifyBundle(flipped)
	require.NoError(t, err)
	_, err = VerifyBundleWithKeys(flipped, public)
	require.ErrorContains(t, err, "record signatures")
}
