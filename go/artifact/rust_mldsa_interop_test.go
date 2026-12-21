// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRustUnsignedCapsuleWithProducerKeyIsInvalid reads two records the Rust
// crate encoded (capsule-evidence#1063; the fixture is written by
// rust/capsule-emit/tests/mldsa.rs): an unsigned_capsule carrying
// producer_public_key, which Go refuses as Rust does, and the same record
// without it, which both admit.
func TestRustUnsignedCapsuleWithProducerKeyIsInvalid(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "rust", "capsule-emit", "tests", "fixtures", "rust_unsigned_producer_key_record.jsonl"))
	require.NoError(t, err)
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	require.Len(t, lines, 2)
	records := make([]artifact.Record, len(lines))
	for i, line := range lines {
		require.NoError(t, json.Unmarshal(line, &records[i]))
		assert.Equal(t, artifact.ClassUnsignedCapsule, records[i].Class)
	}
	options := []artifact.Option{artifact.Admit(artifact.ClassUnsignedCapsule), artifact.AnySigner(), artifact.ResolveStoredKeys()}

	_, err = artifact.Verify(records[0], nil, options...)
	require.ErrorIs(t, err, artifact.ErrInvalid)
	assert.Contains(t, err.Error(), "unsigned_capsule records have no producer_public_key")

	_, err = artifact.Verify(records[1], nil, options...)
	require.NoError(t, err)
}
