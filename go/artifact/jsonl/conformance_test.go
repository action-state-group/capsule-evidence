// SPDX-License-Identifier: Apache-2.0

package jsonl_test

import (
	"context"
	"crypto/ed25519"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	jsonlstore "github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	"github.com/stretchr/testify/require"
)

func TestConformance(t *testing.T) {
	h := artifacttest.Harness[string]{
		NewBacking: func(t *testing.T) string { return filepath.Join(t.TempDir(), "artifacts.jsonl") },
		Open: func(_ *testing.T, path, namespace string, trusted []ed25519.PublicKey) (artifact.Store, error) {
			return jsonlstore.New(path, namespace, trusted)
		},
		OpenWithOptions: func(_ *testing.T, path, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (artifact.Store, error) {
			return jsonlstore.New(path, namespace, trusted, opts...)
		},
		Capabilities: artifacttest.Capabilities{Durable: true},
	}
	artifacttest.Run(t, h)
	artifacttest.RunStoredKeys(t, h)
}

// TestConformanceLines pins the exact JSONL line for every line vector, in both
// directions, as Put writes and readAt parses it.
func TestConformanceLines(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	require.NotEmpty(t, v.Lines)
	for _, line := range v.Lines {
		t.Run(line.Record, func(t *testing.T) {
			encoded, err := jsonv2.Marshal(v.Records[line.Record])
			require.NoError(t, err)
			require.Equal(t, line.Line, string(encoded))
			var decoded artifact.Record
			require.NoError(t, jsonv2.Unmarshal([]byte(line.Line), &decoded))
			require.Empty(t, artifacttest.Diff(v.Records[line.Record], decoded))
		})
	}
}

func TestConformanceIndexed(t *testing.T) {
	open := func(_ *testing.T, path, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (artifact.Store, error) {
		return jsonlstore.NewIndexed(path, path+".index", namespace, trusted, opts...)
	}
	h := artifacttest.Harness[string]{
		NewBacking: func(t *testing.T) string { return filepath.Join(t.TempDir(), "artifacts.jsonl") },
		Open: func(t *testing.T, path, namespace string, trusted []ed25519.PublicKey) (artifact.Store, error) {
			return open(t, path, namespace, trusted)
		},
		OpenWithOptions: open,
		Capabilities:    artifacttest.Capabilities{Durable: true},
	}
	artifacttest.Run(t, h)
	artifacttest.RunStoredKeys(t, h)
}

// A write after the whole file was loaded leaves no earlier line out of the
// index.
func TestIndexedPutAfterAFullLoad(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	var lines []string
	var ids []string
	seen := map[string]bool{}
	for _, line := range v.Lines {
		record := v.Records[line.Record]
		if !seen[record.CapsuleID] && len(ids) < 2 {
			seen[record.CapsuleID] = true
			lines, ids = append(lines, line.Line+"\n"), append(ids, record.CapsuleID)
		}
	}
	require.Len(t, ids, 2)
	path := filepath.Join(t.TempDir(), "a.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(lines[0]), 0o600))
	open := func() *jsonlstore.Store {
		s, err := jsonlstore.NewIndexed(path, path+".index", "ns", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
		require.NoError(t, err)
		return s
	}
	s := open()
	require.NoError(t, s.InitIndex(context.Background(), nil))
	var second artifact.Record
	require.NoError(t, jsonv2.Unmarshal([]byte(lines[1]), &second))
	require.NoError(t, s.Put(context.Background(), second))
	_, err = open().Get(context.Background(), ids[0])
	require.NotErrorIs(t, err, artifact.ErrNotFound)
}
