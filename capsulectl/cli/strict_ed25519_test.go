// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The identity point encodes as 01 followed by 31 zero bytes. As a public key
// it has order 1, and the signature R = identity, S = 0 satisfies the plain
// cofactorless equation for every message, so crypto/ed25519.Verify accepts
// it. interop-profile-v1 (strict Ed25519 rule) and AAC's strict check refuse it.
var identityPoint = append([]byte{1}, make([]byte, 31)...)

func forgedIdentitySignature() []byte {
	return append(append([]byte{}, identityPoint...), make([]byte, 32)...)
}

// TestForgedSignatureIsAcceptedByPlainEd25519 pins the premise of the tests
// below: the forgery verifies under crypto/ed25519, so only the strict check
// can refuse it.
func TestForgedSignatureIsAcceptedByPlainEd25519(t *testing.T) {
	assert.True(t, ed25519.Verify(identityPoint, []byte("any message"), forgedIdentitySignature()))
}

func TestStrictEd25519RefusalDoorSmallOrderKey(t *testing.T) {
	digest := sha256Hex([]byte("request"))
	forged := refusalWire{
		RequestDigest: digest, Reason: "no_such_record", IssuedAt: "2026-01-01T00:00:00Z",
		KeyID: hex.EncodeToString(identityPoint), Sig: hex.EncodeToString(forgedIdentitySignature()),
	}
	require.Error(t, verifyRefusal(forged), "a refusal signed by a small-order key with an identity R must fail closed")

	// The same refusal under a real key still verifies, so the failure above
	// is the strict rule and not a malformed fixture.
	public, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signed, err := canonical.JCS(map[string]interface{}{"issued_at": forged.IssuedAt, "reason": forged.Reason, "request_digest": digest})
	require.NoError(t, err)
	good := forged
	good.KeyID, good.Sig = hex.EncodeToString(public), hex.EncodeToString(ed25519.Sign(private, signed))
	require.NoError(t, verifyRefusal(good))
}

func TestStrictEd25519CommitmentVerifyRefusesSmallOrderKey(t *testing.T) {
	spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(identityPoint))
	require.NoError(t, err)
	zeros := hex.EncodeToString(make([]byte, 32))
	doc := map[string]any{
		"profile": "evidence-commitment/1", "node_id": zeros, "key_id": hex.EncodeToString(identityPoint),
		"issued_at": "2026-01-01T00:00:00Z", "spki": base64.StdEncoding.EncodeToString(spki),
		"sig": map[string]any{"alg": "Ed25519", "canon": "jcs", "value": base64.RawURLEncoding.EncodeToString(forgedIdentitySignature())},
	}
	octets, err := json.Marshal(doc)
	require.NoError(t, err)
	d := checkCommitmentOctets(octets)
	assert.Equal(t, reasonCommitmentSignature, d.Refused, "detail: %s", d.Detail)
}

func TestStrictEd25519StapleCommitmentCheckRefusesSmallOrderKey(t *testing.T) {
	key := hex.EncodeToString(identityPoint)
	doc := map[string]any{
		"profile": "evidence-commitment/1", "key_id": key,
		"sig": map[string]any{"alg": "Ed25519", "canon": "jcs", "value": base64.RawURLEncoding.EncodeToString(forgedIdentitySignature())},
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	row := commitmentChecks(raw, key)
	assert.Equal(t, statusFail, row.Properties["commitment_signature"])
}

func TestStrictEd25519CountersignRefusesSmallOrderKey(t *testing.T) {
	over := hex.EncodeToString(sha256.New().Sum(nil))
	signer := map[string]interface{}{"id": "forger", "key_id": hex.EncodeToString(identityPoint)}
	statement := map[string]interface{}{"checks": []interface{}{}}
	_, err := verifyCountersignSignature(hex.EncodeToString(identityPoint), over, signer, statement, "countersign/v1", hex.EncodeToString(forgedIdentitySignature()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not verify")
}
