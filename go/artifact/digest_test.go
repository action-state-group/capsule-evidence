// SPDX-License-Identifier: Apache-2.0

package artifact

import (
	"fmt"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDigestAtAllFieldsAndErrors(t *testing.T) {
	valid := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name    string
		capsule map[string]any
		field   DigestField
		want    string
		wantErr string
	}{
		{
			name:    "payload_present",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_input_digest": valid}}},
			field:   PayloadDigest,
			want:    valid,
		},
		{
			name:    "agent_output_present",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_output_digest": valid}}},
			field:   AgentOutputDigest,
			want:    valid,
		},
		{
			name:    "effect_request_present",
			capsule: map[string]any{"effect": map[string]any{"request_digest": valid}},
			field:   EffectRequestDigest,
			want:    valid,
		},
		{
			name:    "effect_response_present",
			capsule: map[string]any{"effect": map[string]any{"response_digest": valid}},
			field:   EffectResponseDigest,
			want:    valid,
		},
		{
			name:    "nil_capsule",
			capsule: nil,
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "missing_top_intermediate",
			capsule: map[string]any{},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_top_intermediate",
			capsule: map[string]any{"model_attestation": nil},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("missing %s", AgentOutputDigest),
		},
		{
			name:    "non_object_top_intermediate",
			capsule: map[string]any{"effect": "nope"},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("missing %s", EffectRequestDigest),
		},
		{
			name:    "missing_nested_intermediate",
			capsule: map[string]any{"model_attestation": map[string]any{}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_nested_intermediate",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": nil}},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("missing %s", AgentOutputDigest),
		},
		{
			name:    "missing_leaf",
			capsule: map[string]any{"effect": map[string]any{}},
			field:   EffectResponseDigest,
			wantErr: fmt.Sprintf("missing %s", EffectResponseDigest),
		},
		{
			name:    "missing_leaf_model",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{}}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("missing %s", PayloadDigest),
		},
		{
			name:    "null_leaf_effect",
			capsule: map[string]any{"effect": map[string]any{"request_digest": nil}},
			field:   EffectRequestDigest,
			wantErr: fmt.Sprintf("malformed %s", EffectRequestDigest),
		},
		{
			name:    "null_leaf_model",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_input_digest": nil}}},
			field:   PayloadDigest,
			wantErr: fmt.Sprintf("malformed %s", PayloadDigest),
		},
		{
			name:    "non_string_leaf",
			capsule: map[string]any{"effect": map[string]any{"response_digest": 123}},
			field:   EffectResponseDigest,
			wantErr: fmt.Sprintf("malformed %s", EffectResponseDigest),
		},
		{
			name:    "invalid_hex_leaf",
			capsule: map[string]any{"model_attestation": map[string]any{"compute_attestation": map[string]any{"agent_output_digest": strings.Repeat("A", 64)}}},
			field:   AgentOutputDigest,
			wantErr: fmt.Sprintf("malformed %s", AgentOutputDigest),
		},
		{
			name:    "unsupported_field",
			capsule: map[string]any{},
			field:   DigestField("effect.other"),
			wantErr: "unsupported digest field effect.other",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := digestAt(tc.capsule, tc.field)
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
				return
			}
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, fmt.Sprintf("%s: %s", ErrInvalid, tc.wantErr), err.Error())
		})
	}
}

func TestVerifyCapsuleBytesDecodeAndPadding(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"invalid_json", []byte("{")},
		{"non_object_json", []byte(`["not-an-object"]`)},
		{"null_json", []byte("null")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, verifyErr := emit.VerifyCapsule(tc.raw)
			require.Error(t, verifyErr)
			want := fmt.Errorf("%w: capsule verification: %v", ErrInvalid, verifyErr)

			decoded, err := verifyCapsuleBytes(Record{CapsuleID: strings.Repeat("0", 64), Capsule: tc.raw})
			assert.Nil(t, decoded)
			require.ErrorIs(t, err, ErrInvalid)
			assert.Equal(t, want.Error(), err.Error())
		})
	}

	nonce := strings.Repeat("b", 64)
	body := map[string]any{
		"record_type":    PaddingRecordType,
		"epistemic_type": "producer_claim",
		"store_nonce":    nonce,
	}
	id, err := emit.DigestJSON(body)
	require.NoError(t, err)
	raw := []byte(fmt.Sprintf(`{"capsule_id":%q,"record_type":"padding","epistemic_type":"producer_claim","store_nonce":%q}`, id, nonce))

	decoded, err := verifyCapsuleBytes(Record{CapsuleID: id, Capsule: raw})
	require.NoError(t, err)
	assert.Equal(t, PaddingRecordType, decoded["record_type"])

	// An unsigned_capsule record carrying record_type=padding must not take the
	// padding branch; it falls through to emit.VerifyCapsule.
	decoded, err = verifyCapsuleBytes(Record{CapsuleID: id, Class: ClassUnsignedCapsule, Capsule: raw})
	assert.Nil(t, decoded)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "capsule verification:")
}
