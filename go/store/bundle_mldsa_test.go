// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixture is what capsule-evidence's `bundle` writes for a ledger signed under
// its ML-DSA-65 default (a throwaway key): records and checkpoint name their key
// by thumbprint and the bundle carries no public key.
func mldsaDefaultBundle(t *testing.T) ([]byte, string, []byte) {
	t.Helper()
	data, err := os.ReadFile("testdata/mldsa_default_bundle.json")
	require.NoError(t, err)
	raw, err := os.ReadFile("testdata/mldsa_default_bundle.meta.json")
	require.NoError(t, err)
	var meta struct {
		LogID     string `json:"log_id"`
		PublicKey string `json:"public_key"`
	}
	require.NoError(t, json.Unmarshal(raw, &meta))
	public, err := hex.DecodeString(meta.PublicKey)
	require.NoError(t, err)
	return data, meta.LogID, public
}

func TestVerifyBundleWithKeysAuthenticatesAnMLDSACheckpoint(t *testing.T) {
	data, logID, public := mldsaDefaultBundle(t)

	// From its bytes alone the checkpoint cannot be authenticated.
	bare, err := VerifyBundle(data)
	if err == nil {
		assert.False(t, bare.AnchorAuthenticated)
	}

	verified, err := VerifyBundleWithKeys(data, public)
	require.NoError(t, err)
	assert.True(t, verified.AnchorAuthenticated)
	assert.Equal(t, logID, verified.LogID)
	assert.NotEmpty(t, verified.AnchorKeyID)
}

func TestVerifyBundleWithKeysRefusesAnotherKeyAndAnotherLog(t *testing.T) {
	data, logID, public := mldsaDefaultBundle(t)

	other := append([]byte(nil), public...)
	other[0] ^= 0xff
	verified, err := VerifyBundleWithKeys(data, other)
	if err == nil {
		assert.False(t, verified.AnchorAuthenticated)
	}

	// A bundle that names another log is not vouched for by this key.
	moved := bytes.Replace(data, []byte(logID), []byte("00"+logID[2:]), -1)
	verified, err = VerifyBundleWithKeys(moved, public)
	if err == nil {
		assert.False(t, verified.AnchorAuthenticated)
	}
}

func TestVerifyBundleWithKeysRefusesAKeyOfNoKnownSize(t *testing.T) {
	data, _, _ := mldsaDefaultBundle(t)
	_, err := VerifyBundleWithKeys(data, []byte{1, 2, 3})
	require.ErrorIs(t, err, ErrInvalid)
}

func TestVerifyBundleWithKeysAppliesTheLimitsBeforeItReadsTheKeys(t *testing.T) {
	deep := bytes.Repeat([]byte("["), MaxReplyDepth+2)
	_, err := VerifyBundleWithKeys(deep, []byte{1, 2, 3})
	require.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "limit: bundle depth")
	assert.NotContains(t, err.Error(), "public key")
}

func TestVerifyBundleWithKeysOnABundleThatNamesNoLogBindsNoCheckpointKey(t *testing.T) {
	data, _, public := mldsaDefaultBundle(t)
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	delete(tree, "checkpoint")
	bare, err := json.Marshal(tree)
	require.NoError(t, err)
	// The keys are not refused for want of a log: the verdict is the bundle's own.
	verified, err := VerifyBundleWithKeys(bare, public)
	if err != nil {
		assert.NotContains(t, err.Error(), "names no checkpoint log")
	}
	assert.False(t, verified.AnchorAuthenticated)
}

func TestVerifyBundleWithNoKeysIsVerifyBundle(t *testing.T) {
	data, _, _ := mldsaDefaultBundle(t)
	a, errA := VerifyBundle(data)
	b, errB := VerifyBundleWithKeys(data)
	assert.Equal(t, errA, errB)
	assert.Equal(t, a.AnchorAuthenticated, b.AnchorAuthenticated)
}

// flipFirstRecordSignature changes the last hex digit of the first record's
// producer signature, so the signature no longer verifies.
func flipFirstRecordSignature(t *testing.T, data []byte) []byte {
	t.Helper()
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	record := tree["records"].([]any)[0].(map[string]any)
	signature := record["signature"].(string)
	last := signature[len(signature)-1]
	flipped := byte('0')
	if last == '0' {
		flipped = '1'
	}
	record["signature"] = signature[:len(signature)-1] + string(flipped)
	out, err := json.Marshal(tree)
	require.NoError(t, err)
	return out
}

func TestVerifyBundleWithKeysRefusesAFlippedRecordSignature(t *testing.T) {
	data, _, public := mldsaDefaultBundle(t)
	_, err := VerifyBundleWithKeys(data, public)
	require.NoError(t, err)

	_, err = VerifyBundleWithKeys(flipFirstRecordSignature(t, data), public)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "record signatures")
}

// tamperedEd25519Bundle is an Ed25519 bundle whose checkpoint signature has a
// flipped character: plain VerifyBundle refuses it.
func tamperedEd25519Bundle(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	member := tree["checkpoint"].(map[string]any)
	cose := []byte(member["cose"].(string))
	at := len(cose) - 5
	if cose[at] == 'A' {
		cose[at] = 'B'
	} else {
		cose[at] = 'A'
	}
	member["cose"] = string(cose)
	out, err := json.Marshal(tree)
	require.NoError(t, err)
	return out
}

func TestVerifyBundleWithKeysDoesNotTurnARefusalIntoSuccess(t *testing.T) {
	tampered := tamperedEd25519Bundle(t)
	_, err := VerifyBundle(tampered)
	require.ErrorIs(t, err, ErrInvalid)

	// A key of another algorithm (the ML-DSA key) cannot cover the Ed25519
	// checkpoint, but it must not make the tampered bundle return no error.
	_, _, public := mldsaDefaultBundle(t)
	_, err = VerifyBundleWithKeys(tampered, public)
	require.ErrorIs(t, err, ErrInvalid)
}

// mutate returns data with edit applied to its decoded tree.
func mutate(t *testing.T, data []byte, edit func(tree map[string]any)) []byte {
	t.Helper()
	var tree map[string]any
	require.NoError(t, json.Unmarshal(data, &tree))
	edit(tree)
	out, err := json.Marshal(tree)
	require.NoError(t, err)
	return out
}

// The keyed call errs wherever the plain call errs: keys add authentication
// and resolve more record signatures, and never make a refusal succeed.
func TestVerifyBundleWithKeysErrsWhereVerifyBundleErrs(t *testing.T) {
	mldsa, _, public := mldsaDefaultBundle(t)
	ed, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	member := func(tree map[string]any) map[string]any { return tree["checkpoint"].(map[string]any) }
	cases := map[string][]byte{
		"ml-dsa as written":        mldsa,
		"ed25519 as written":       ed,
		"ml-dsa no checkpoint":     mutate(t, mldsa, func(tree map[string]any) { delete(tree, "checkpoint") }),
		"ed25519 tampered cose":    tamperedEd25519Bundle(t),
		"ed25519 other log id":     mutate(t, ed, func(tree map[string]any) { member(tree)["log_id"] = "other-log" }),
		"ml-dsa other log id":      mutate(t, mldsa, func(tree map[string]any) { member(tree)["log_id"] = "other-log" }),
		"ml-dsa flipped record":    flipFirstRecordSignature(t, mldsa),
		"ml-dsa root changed":      mutate(t, mldsa, func(tree map[string]any) { member(tree)["root"] = "00" + member(tree)["root"].(string)[2:] }),
		"ed25519 mmr size changed": mutate(t, ed, func(tree map[string]any) { member(tree)["mmr_size"] = float64(1) }),
		"not an object":            []byte(`[]`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, plain := VerifyBundle(data)
			_, keyed := VerifyBundleWithKeys(data, public)
			if plain != nil {
				assert.Error(t, keyed, "plain refuses: %v", plain)
			}
		})
	}
	// Plain accepts what the keys exist for, so the keyless step refuses nothing there.
	_, err = VerifyBundle(mldsa)
	require.NoError(t, err)
}
