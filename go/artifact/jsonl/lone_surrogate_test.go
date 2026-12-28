// SPDX-License-Identifier: Apache-2.0

package jsonl_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Writes refuse a lone surrogate escape, but a file may already hold one and
// Get reads it as U+FFFD: the index lists it under that reading.
func TestJSONLIndexListsAStoredLoneSurrogate(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	identity, err := emit.NewEd25519SigningIdentity(private)
	require.NoError(t, err)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{ActionID: "surrogate", ActionType: emit.ActionTypeFYI,
			Operator: "test-operator", Developer: "a�b", Timestamp: time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC)},
		Payload: json.RawMessage(`{}`), AgentOutput: json.RawMessage(`{}`), Identity: identity,
	})
	require.NoError(t, err)
	capsule := strings.NewReplacer("a�b", `a\ud800b`, `a�b`, `a\ud800b`).Replace(string(sealed.Payload))
	require.Contains(t, capsule, `\ud800`)
	line, err := jsonv2.Marshal(artifact.Record{CapsuleID: sealed.CapsuleID, Capsule: []byte(capsule),
		ProducerEnvelope: sealed.Envelope, Artifacts: []artifact.Artifact{}})
	require.NoError(t, err)
	raw, err := jsonv2.Marshal(artifact.Record{CapsuleID: sealed.CapsuleID,
		Capsule:          []byte(strings.Replace(capsule, `\ud800`, "\xff", 1)),
		ProducerEnvelope: sealed.Envelope, Artifacts: []artifact.Artifact{}})
	require.NoError(t, err)

	for name, open := range map[string]func(path, dir string) (*jsonl.Store, error){
		"memory": func(path, _ string) (*jsonl.Store, error) {
			return jsonl.New(path, "surrogate", []ed25519.PublicKey{pub})
		},
		"indexed": func(path, dir string) (*jsonl.Store, error) {
			return jsonl.NewIndexed(path, filepath.Join(dir, "index.db"), "surrogate", []ed25519.PublicKey{pub})
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "records.jsonl")
			require.NoError(t, os.WriteFile(path, append(append([]byte{}, line...), '\n'), 0o600))
			store, err := open(path, dir)
			require.NoError(t, err)
			_, err = store.Get(t.Context(), sealed.CapsuleID)
			require.NoError(t, err)
			require.NoError(t, store.InitIndex(t.Context(), []string{"developer"}))
			page, err := store.Find(t.Context(), artifact.Query{Where: map[string]string{"developer": "a�b"}, Limit: 10})
			require.NoError(t, err)
			assert.Equal(t, []string{sealed.CapsuleID}, page.IDs)

			// Raw bytes that are not UTF-8 are refused by a read and stay unlisted.
			require.NoError(t, os.WriteFile(path, append(append([]byte{}, raw...), '\n'), 0o600))
			store, err = open(path, t.TempDir())
			require.NoError(t, err)
			_, err = store.Get(t.Context(), sealed.CapsuleID)
			require.Error(t, err)
			require.NoError(t, store.InitIndex(t.Context(), []string{"developer"}))
			page, err = store.Find(t.Context(), artifact.Query{Limit: 10})
			require.NoError(t, err)
			assert.Empty(t, page.IDs)
		})
	}
}
