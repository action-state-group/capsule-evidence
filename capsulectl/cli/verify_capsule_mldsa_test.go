// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mldsaCase is one record of AAC's ML-DSA record vectors with the candidate
// COSE_Keys it is graded against.
type mldsaCase struct {
	Name   string          `json:"name"`
	Record json.RawMessage `json:"record"`
	Keys   []string        `json:"keys"`
}

func mldsaVector(t *testing.T, name string) mldsaCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/aac-pq-mldsa/record-cases.json")
	require.NoError(t, err)
	var file struct {
		Cases []mldsaCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	for _, c := range file.Cases {
		if c.Name == name {
			return c
		}
	}
	require.Failf(t, "no such vector", "%s", name)
	return mldsaCase{}
}

// verifyMLDSAVector verifies the vector's record under a profile that lists
// the given COSE_Keys and no Ed25519 key.
func verifyMLDSAVector(t *testing.T, c mldsaCase, trusted []string) (map[string]any, error) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.TrustedKeys = nil
	p.TrustedCOSEKeys = trusted
	require.NoError(t, SaveProfile(p, false))
	path := filepath.Join(t.TempDir(), "capsule.json")
	require.NoError(t, os.WriteFile(path, c.Record, 0o600))
	return verifyCapsuleOutput(t, path)
}

func TestVerifyCapsuleTrustsAnMLDSASignatureUnderAListedKey(t *testing.T) {
	for _, name := range []string{"mldsa65-kid-sha256-keyid-sha256-signer", "mldsa87-kid-sha384-keyid-sha384-signer"} {
		c := mldsaVector(t, name)
		result, err := verifyMLDSAVector(t, c, c.Keys)
		require.NoError(t, err, result)
		assert.Equal(t, "passed", result["capsule_identity"], name)
		assert.Equal(t, "passed", result["producer_signature_and_trust"], name)
	}
}

// AAC -07 Key discovery: with no key, or only another signer's, the envelope
// is unresolved, which is not a signature that does not verify.
func TestVerifyCapsuleReportsAnUnresolvedMLDSAKeyAsNotChecked(t *testing.T) {
	for _, name := range []string{"mldsa65-key-unresolved", "mldsa65-key-unresolved-wrong-candidate"} {
		c := mldsaVector(t, name)
		result, err := verifyMLDSAVector(t, c, c.Keys)
		require.ErrorIs(t, err, ErrPartial, name)
		assert.Equal(t, 3, ExitCode(err), name)
		assert.Equal(t, "passed", result["capsule_identity"], name)
		assert.Contains(t, result["producer_signature"], "not_performed: no trusted COSE_Key matches the signature's kid 70431913", name)
		assert.Contains(t, result["producer_signature"], "capsulectl profile update --profile test --trusted-cose-key", name)
		assert.NotContains(t, result["producer_signature"], "does not verify", name)
		assert.Equal(t, "not_performed", result["producer_trust"], name)
		assert.NotContains(t, result, "producer_signature_and_trust", name)
	}
}

// The report names the envelope's kid, which for ML-DSA-87 need not be the
// key_id; with keys already listed it says the flag replaces them.
func TestVerifyCapsuleNamesTheUnresolvedKID(t *testing.T) {
	c := mldsaVector(t, "mldsa87-key-unresolved-keyid-sha384")
	var record struct {
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	require.NoError(t, json.Unmarshal(c.Record, &record))
	signature, err := hex.DecodeString(record.Signature)
	require.NoError(t, err)
	kid := hex.EncodeToString(envelope.ProtectedKID(signature))
	require.NotEqual(t, record.KeyID, kid)

	other := mldsaVector(t, "mldsa65-kid-sha256-keyid-sha256-signer").Keys[0]
	result, err := verifyMLDSAVector(t, c, []string{other})
	require.ErrorIs(t, err, ErrPartial, result)
	assert.Contains(t, result["producer_signature"], "signature's kid "+kid+",")
	assert.Contains(t, result["producer_signature"], "repeat it for each key already listed")

	result, err = verifyMLDSAVector(t, c, nil)
	require.ErrorIs(t, err, ErrPartial, result)
	assert.NotContains(t, result["producer_signature"], "already listed")
}

// Listed Ed25519 keys do not turn an unresolved ML-DSA key into an untrusted
// signer.
func TestVerifyCapsuleUnresolvedMLDSAKeyIgnoresTrustedKeys(t *testing.T) {
	c := mldsaVector(t, "mldsa65-key-unresolved")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NotEmpty(t, p.TrustedKeys)
	require.NoError(t, SaveProfile(p, false))
	path := filepath.Join(t.TempDir(), "capsule.json")
	require.NoError(t, os.WriteFile(path, c.Record, 0o600))
	result, err := verifyCapsuleOutput(t, path)
	require.ErrorIs(t, err, ErrPartial, result)
	assert.Equal(t, "not_performed", result["producer_trust"])
	assert.NotContains(t, result, "producer_signature_and_trust")
}

// A signature checked under the listed key and failing it, a key of the wrong
// algorithm, and a key_id that cannot name the envelope's key are failures.
func TestVerifyCapsuleFailsABadMLDSASignature(t *testing.T) {
	for _, name := range []string{"mldsa65-signature-altered", "mldsa65-key-mismatch", "mldsa65-key-unresolved-keyid-other"} {
		c := mldsaVector(t, name)
		result, err := verifyMLDSAVector(t, c, c.Keys)
		require.Error(t, err, name)
		assert.Equal(t, 1, ExitCode(err), name)
		assert.Equal(t, "passed", result["capsule_identity"], name)
		assert.Contains(t, result["producer_signature"], "does not verify", name)
	}
}

func TestProfileRefusesATrustedCOSEKeyThatIsNotMLDSA(t *testing.T) {
	// An OKP (Ed25519) COSE_Key: {1: 1, -1: 6, -2: h'11…'}.
	okp := "a3010120062158201111111111111111111111111111111111111111111111111111111111111111"
	for name, value := range map[string]string{"not hex": "zz", "not a COSE_Key": "00", "an Ed25519 COSE_Key": okp} {
		_, err := ParseCOSEKeys([]string{value})
		require.Error(t, err, name)
		assert.Equal(t, 2, ExitCode(err), name)
	}
}

func TestProfileUpdateWritesTrustedCOSEKeys(t *testing.T) {
	c := mldsaVector(t, "mldsa65-kid-sha256-keyid-sha256-signer")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "profile", "update", "--profile", "test", "--trusted-cose-key", c.Keys[0])
	require.NoError(t, err)
	got, err := LoadProfile("test")
	require.NoError(t, err)
	assert.Equal(t, []string{c.Keys[0]}, got.TrustedCOSEKeys)
	assert.Equal(t, p.TrustedKeys, got.TrustedKeys)

	// The flag sets the whole list: it replaces, it does not add.
	other := mldsaVector(t, "mldsa87-kid-sha384-keyid-sha384-signer").Keys[1]
	_, err = invoke(t, "", "profile", "update", "--profile", "test", "--trusted-cose-key", other)
	require.NoError(t, err)
	got, err = LoadProfile("test")
	require.NoError(t, err)
	assert.Equal(t, []string{other}, got.TrustedCOSEKeys)
}

// The printed hint reads as typed, and the exit-3 line names the unresolved
// key, not an original.
func TestVerifyCapsuleUnresolvedKeyStreams(t *testing.T) {
	c := mldsaVector(t, "mldsa65-key-unresolved")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	path := filepath.Join(t.TempDir(), "capsule.json")
	require.NoError(t, os.WriteFile(path, c.Record, 0o600))
	code, stdout, stderr := runCapsulectl(t, "verify", "--profile", "test", "--capsule", path)
	assert.Equal(t, 3, code)
	assert.Contains(t, stdout, "--trusted-cose-key <hex COSE_Key>")
	assert.Equal(t, "capsulectl: verification incomplete: the signature's key was not resolved, so the signature was not checked\n", stderr)
}
