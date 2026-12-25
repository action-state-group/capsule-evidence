// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

func TestSealMatchesBuildAndSign(t *testing.T) {
	edIdentity, err := NewEd25519SigningIdentity(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize)))
	require.NoError(t, err)
	identities := []struct {
		name     string
		identity SigningIdentity
		key      cosekey.Key
	}{
		{
			name:     "Ed25519",
			identity: edIdentity,
			key:      cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: edIdentity.PublicKey()},
		},
		{
			name:     "ML-DSA-65",
			identity: mldsaIdentity(t, AlgorithmMLDSA65, 5),
			key:      candidate(mldsaIdentity(t, AlgorithmMLDSA65, 5)),
		},
		{
			name:     "ML-DSA-87",
			identity: mldsaIdentity(t, AlgorithmMLDSA87, 6),
			key:      candidate(mldsaIdentity(t, AlgorithmMLDSA87, 6)),
		},
	}

	payload := map[string]any{"request": "transfer", "amount": 100}
	output := map[string]any{"status": "ok"}
	inDigest, err := DigestJSON(payload)
	require.NoError(t, err)
	outDigest, err := DigestJSON(output)
	require.NoError(t, err)
	model := &Model{Provider: "anthropic", ModelID: "claude-sonnet-4-6"}
	member := mustBuild(t, validInput())

	artifact := []byte("opaque foreign artifact bytes")
	artifactSum := sha256.Sum256(artifact)
	artifactHex := hex.EncodeToString(artifactSum[:])

	kinds := []struct {
		name  string
		build func() (BuiltPayload, error)
		seal  func(SigningIdentity) (Result, error)
	}{
		{
			name: "authored",
			build: func() (BuiltPayload, error) {
				in := validInput()
				in.Model = model
				in.Compute = &ComputeAttestation{
					AgentInputDigest:  inDigest,
					AgentOutputDigest: outDigest,
					Runtime:           "test-runtime",
				}
				return Build(in)
			},
			seal: func(id SigningIdentity) (Result, error) {
				return Seal(SealInput{
					Capsule:     validInput(),
					Payload:     payload,
					AgentOutput: output,
					Model:       model,
					Runtime:     "test-runtime",
					Identity:    id,
				})
			},
		},
		{
			name: "composition",
			build: func() (BuiltPayload, error) {
				in := validInput()
				in.ActionID = "composition-diff"
				in.Compute = &ComputeAttestation{Runtime: "composer"}
				return BuildComposition(in, Did(member))
			},
			seal: func(id SigningIdentity) (Result, error) {
				in := validInput()
				in.ActionID = "composition-diff"
				return Seal(SealInput{
					Capsule:  in,
					Members:  []SlotMember{Did(member)},
					Runtime:  "composer",
					Identity: id,
				})
			},
		},
		{
			name: "carried",
			build: func() (BuiltPayload, error) {
				in := validInput()
				in.ActionID = "carried-diff"
				return Carry(in, artifact)
			},
			seal: func(id SigningIdentity) (Result, error) {
				in := validInput()
				in.ActionID = "carried-diff"
				in.compute = &computeAttestation{
					CarriedArtifact: &digestReference{
						Type:      foreignArtifactType,
						DigestAlg: digestAlgorithmSHA256,
						Digest:    artifactHex,
					},
					CarriedInputDigest: artifactHex,
				}
				return Seal(SealInput{Capsule: in, Identity: id})
			},
		},
	}

	for _, id := range identities {
		for _, kind := range kinds {
			t.Run(kind.name+"/"+id.name, func(t *testing.T) {
				built, err := kind.build()
				require.NoError(t, err)
				wantEnvelope, err := Sign(built, id.identity)
				require.NoError(t, err)

				got, err := kind.seal(id.identity)
				require.NoError(t, err)
				assert.Equal(t, built.CapsuleID, got.CapsuleID)
				assert.Equal(t, built.JSON, got.Payload)
				if id.identity.Algorithm() == cose.AlgorithmEdDSA {
					assert.Equal(t, wantEnvelope, got.Envelope)
				}
				for _, env := range [][]byte{wantEnvelope, got.Envelope} {
					verified := upstreamenvelope.VerifyWithKeys(got.CapsuleID, env, []cosekey.Key{id.key})
					require.True(t, verified.OK, "%v", verified.Findings)
					assert.Equal(t, int64(id.identity.Algorithm()), verified.Alg)
				}
			})
		}
	}
}

func TestSealAndSignRejectBadIdentityAndSHA384ID(t *testing.T) {
	edIdentity, err := NewEd25519SigningIdentity(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	require.NoError(t, err)

	// Nil signer error takes precedence over malformed JSON/ID in Sign and fails in Seal.
	_, err = Sign(BuiltPayload{CapsuleID: "BAD", JSON: []byte("{")}, SigningIdentity{})
	assert.EqualError(t, err, "valid signing identity is required")
	_, err = Seal(SealInput{Capsule: validInput()})
	assert.EqualError(t, err, "valid signing identity is required")

	// Bad ID error takes precedence over malformed JSON in Sign.
	_, err = Sign(BuiltPayload{CapsuleID: "BAD", JSON: []byte("{")}, edIdentity)
	assert.EqualError(t, err, "Capsule ID must be 64 lowercase hexadecimal characters")

	// Hand-built mismatched BuiltPayload is rejected by Sign.
	built := mustBuild(t, validInput())
	_, err = Sign(BuiltPayload{CapsuleID: requestDigest, JSON: built.JSON}, edIdentity)
	assert.EqualError(t, err, "built Capsule does not match Capsule ID")

	// digest_alg: "SHA-384" produces a 96-hex Capsule ID which Build accepts and Seal must reject.
	sha384Input := validInput()
	sha384Input.ActionType = ActionTypeFYI
	sha384Input.Disposition = nil
	sha384Input.Effect = nil
	sha384Input.Extensions = []Extension{{Name: "digest_alg", Value: json.RawMessage(`"SHA-384"`)}}
	sha384Built, err := Build(sha384Input)
	require.NoError(t, err)
	assert.Len(t, sha384Built.CapsuleID, 96)
	_, err = Seal(SealInput{Capsule: sha384Input, Identity: edIdentity})
	assert.EqualError(t, err, "Capsule ID must be 64 lowercase hexadecimal characters")
}

func TestValidatePayloadTextUTF8Paths(t *testing.T) {
	bad := string([]byte{'x', 0xff})
	tests := []struct {
		name  string
		value any
		want  string
	}{
		{
			name:  "top-level key",
			value: map[string]any{bad: "ok"},
			want:  "payload key at $ must be valid UTF-8",
		},
		{
			name:  "top-level string",
			value: bad,
			want:  "payload text at $ must be valid UTF-8",
		},
		{
			name:  "nested map key",
			value: map[string]any{"a": map[string]any{"b": map[string]any{bad: "ok"}}},
			want:  "payload key at $.a.b must be valid UTF-8",
		},
		{
			name:  "map key inside array",
			value: map[string]any{"a": []any{"ok", map[string]any{bad: "ok"}}},
			want:  "payload key at $.a[1] must be valid UTF-8",
		},
		{
			name:  "nested string",
			value: map[string]any{"a": map[string]any{"b": bad}},
			want:  "payload text at $.a.b must be valid UTF-8",
		},
		{
			name:  "array element string",
			value: map[string]any{"a": map[string]any{"b": []any{"ok", "still-ok", bad}}},
			want:  "payload text at $.a.b[2] must be valid UTF-8",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validatePayloadText(test.value, "$")
			assert.EqualError(t, err, test.want)
		})
	}
}

func oracleProducerProtectedHeaders(algorithm cose.Algorithm, keyID []byte) ([]byte, error) {
	header := []byte{0xa3}
	for _, item := range []any{3, ContentType, 4, keyID, 1, int64(algorithm)} {
		encoded, err := cbor.Marshal(item)
		if err != nil {
			return nil, err
		}
		header = append(header, encoded...)
	}
	return cbor.Marshal(header)
}

func TestProducerProtectedHeadersMatchesCBOROracle(t *testing.T) {
	algs := []cose.Algorithm{cose.AlgorithmEdDSA, AlgorithmMLDSA65, AlgorithmMLDSA87}
	lengths := []int{0, 23, 24, 32, 48, 209, 210, 211, 212, 255, 256, 65535, 65536}
	for _, alg := range algs {
		for _, n := range lengths {
			t.Run(fmt.Sprintf("alg=%d/len=%d", alg, n), func(t *testing.T) {
				kid := bytes.Repeat([]byte{byte(n%251 + 1)}, n)
				want, err := oracleProducerProtectedHeaders(alg, kid)
				require.NoError(t, err)
				got, err := producerProtectedHeaders(alg, kid)
				require.NoError(t, err)
				assert.Equal(t, want, got)
			})
		}
	}

	edgeAlgs := []cose.Algorithm{0, 23, 24, -24, -25, math.MaxInt64, math.MinInt64}
	for _, alg := range edgeAlgs {
		t.Run(fmt.Sprintf("edge-alg=%d", alg), func(t *testing.T) {
			kid := bytes.Repeat([]byte{0x5a}, 32)
			want, err := oracleProducerProtectedHeaders(alg, kid)
			require.NoError(t, err)
			got, err := producerProtectedHeaders(alg, kid)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}
