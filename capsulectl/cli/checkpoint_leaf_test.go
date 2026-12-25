// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The leaf a log has is the one `cll checkpoint create` cuts in: the newer for a
// new log, its own for a log that already has one. `cll verify --proof` accepts
// a proof from either and refuses a wrong one.
func TestCheckpointCreateLeafFormat(t *testing.T) {
	for name, want := range map[string]mmr.LeafFormat{"new log": mmr.LeafFormatMMR01, "cll-02 log": mmr.LeafFormatCLL02} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			p, key := profileFixture(t)
			require.NoError(t, SaveProfile(p, false))
			backend := memory.New()
			defer func() { require.NoError(t, backend.Close()) }()
			values := [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)}
			add := func(value []byte) {
				_, err := backend.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
				require.NoError(t, err)
			}
			add(values[0])
			if want == mmr.LeafFormatCLL02 {
				signer, err := checkpoint.NewEd25519Signer(key)
				require.NoError(t, err)
				config := checkpoint.DefaultRunnerConfig(p.LogID)
				config.Cadence.CadenceEntries = 1
				config.LeafFormat = mmr.LeafFormatCLL02
				runner, err := checkpoint.NewRunner(config, backend, signer)
				require.NoError(t, err)
				_, err = runner.RunOnce(t.Context(), time.Now().UTC())
				require.NoError(t, err)
				add(values[1])
			}
			_, err := CutCheckpoint(t.Context(), p, backend)
			require.NoError(t, err)
			if want == mmr.LeafFormatMMR01 {
				add(values[1])
				_, err = CutCheckpoint(t.Context(), p, backend)
				require.NoError(t, err)
			}

			state, err := backend.LoadCLL(t.Context())
			require.NoError(t, err)
			format, err := mmr.DetectLeafFormat(state.Nodes[0], values[0])
			require.NoError(t, err)
			assert.Equal(t, want, format)
			tree, err := mmr.NewWithLeafFormat(state.Nodes, want)
			require.NoError(t, err)
			for index, value := range values {
				inclusion, err := tree.InclusionProof(uint64(index), state.Checkpoint.Size)
				require.NoError(t, err)
				verify := func(id []byte) error {
					raw, err := json.Marshal(Proof{Checkpoint: state.Checkpoint.Bytes, CapsuleID: hex.EncodeToString(id), InclusionProof: &inclusion})
					require.NoError(t, err)
					path := filepath.Join(t.TempDir(), "proof.json")
					require.NoError(t, os.WriteFile(path, raw, 0600))
					_, err = invoke(t, "", "cll", "verify", "--profile", p.Name, "--proof", path)
					return err
				}
				require.NoError(t, verify(value), "leaf %d", index)
				require.ErrorContains(t, verify(bytes.Repeat([]byte{9}, 32)), "invalid inclusion proof", "leaf %d", index)
			}
		})
	}
}
