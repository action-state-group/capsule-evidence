// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors were computed apart from this package (HMAC-SHA256 by hand).
func TestCounterpartyKeysVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/counterparty-keys/vectors.json")
	require.NoError(t, err)
	var file struct {
		Cases []struct {
			Name       string `json:"name"`
			Root       string `json:"root"`
			Index      string `json:"index"`
			Record     string `json:"record_ed25519_seed"`
			MLDSA      string `json:"record_mldsa_seed"`
			Checkpoint string `json:"checkpoint_ed25519_seed"`
			LogID      string `json:"log_id"`
			Operator   string `json:"operator"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Len(t, file.Cases, 3)
	// No value of any case equals another: across purposes, indexes and roots.
	seen := map[string]string{}
	for _, c := range file.Cases {
		root, err := hex.DecodeString(c.Root)
		require.NoError(t, err)
		index, err := hex.DecodeString(c.Index)
		require.NoError(t, err)
		keys, err := DeriveCounterpartyKeys(root, index)
		require.NoError(t, err, c.Name)
		got := []string{
			hex.EncodeToString(keys.Record.Seed()), hex.EncodeToString(keys.RecordMLDSASeed[:]),
			hex.EncodeToString(keys.Checkpoint.Seed()), keys.LogID, keys.Operator,
		}
		assert.Equal(t, []string{c.Record, c.MLDSA, c.Checkpoint, c.LogID, c.Operator}, got, c.Name)
		for i, v := range got {
			assert.Empty(t, seen[v], "%s value %d repeats one of %s", c.Name, i, seen[v])
			seen[v] = c.Name
		}
	}
}

func TestCounterpartyKeysRefusesOtherSizes(t *testing.T) {
	root, index := make([]byte, CounterpartyRootSize), make([]byte, CounterpartyIndexSize)
	for name, in := range map[string][2][]byte{
		"no root":     {nil, index},
		"short root":  {root[1:], index},
		"long root":   {append([]byte{0}, root...), index},
		"no index":    {root, nil},
		"short index": {root, index[1:]},
		"long index":  {root, append([]byte{0}, index...)},
	} {
		_, err := DeriveCounterpartyKeys(in[0], in[1])
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}
