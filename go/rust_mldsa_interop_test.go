// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRustSignedMLDSA65RecordVerifies checks a capsule the Rust crate sealed
// and signed with ML-DSA-65 (capsule-evidence#1061; the fixture is written by
// rust/capsule-emit/tests/mldsa.rs): the capsule verifies, its envelope
// verifies under the stated key, key_id is that key's SHA-256 COSE Key
// Thumbprint, and the key is the one Go derives from the same 32-byte seed.
func TestRustSignedMLDSA65RecordVerifies(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "rust", "capsule-emit", "tests", "fixtures", "rust_mldsa65_record.json"))
	require.NoError(t, err)
	var fixture struct {
		PublicKeyHex string          `json:"public_key_hex"`
		Record       json.RawMessage `json:"record"`
	}
	require.NoError(t, json.Unmarshal(data, &fixture))
	publicKey, err := hex.DecodeString(fixture.PublicKeyHex)
	require.NoError(t, err)

	seed := sha256.Sum256([]byte("aac-pq-vectors/rust/interop"))
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	require.NoError(t, err)
	assert.Equal(t, publicKey, privateKey.PublicKey().Bytes())

	capsule, err := VerifyCapsule(fixture.Record)
	require.NoError(t, err)
	require.True(t, capsule.OK, "%v", capsule.Findings)

	var record struct {
		CapsuleID string `json:"capsule_id"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	require.NoError(t, json.Unmarshal(fixture.Record, &record))
	require.NotNil(t, capsule.CapsuleID)
	assert.Equal(t, record.CapsuleID, *capsule.CapsuleID)
	envelope, err := hex.DecodeString(record.Signature)
	require.NoError(t, err)

	result, err := VerifyEnvelopeWithKeys(record.CapsuleID, envelope, publicKey)
	require.NoError(t, err)
	require.True(t, result.OK, "%v", result.Findings)
	assert.Equal(t, cosekey.AlgMLDSA65, result.Alg)
	assert.Equal(t, publicKey, result.PublicKey)

	thumbprint := cosekey.Thumbprint(cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65, Pub: publicKey}, crypto.SHA256)
	assert.Equal(t, hex.EncodeToString(thumbprint), record.KeyID)

	// Without the key the envelope names no key Go can check.
	unresolved, err := VerifyEnvelopeWithKeys(record.CapsuleID, envelope)
	require.Error(t, err)
	assert.False(t, unresolved.OK)
}
