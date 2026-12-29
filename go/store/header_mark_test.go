// SPDX-License-Identifier: Apache-2.0

package store

import "testing"

func TestAMarkedAgentInputDigestCommitsNoHeader(t *testing.T) {
	header := []byte(`{"a":1}`)
	for _, mark := range []string{"", "salted-pair/1", "salted-pair/2"} {
		compute := map[string]any{}
		if mark != "" {
			compute["agent_input_commitment"] = mark
		}
		fields := map[string]any{"model_attestation": map[string]any{"compute_attestation": compute}}
		err := checkCapsuleBinding(digestBytes(header), fields, header)
		if (err == nil) != (mark == "") {
			t.Errorf("mark %q: %v", mark, err)
		}
	}
}
