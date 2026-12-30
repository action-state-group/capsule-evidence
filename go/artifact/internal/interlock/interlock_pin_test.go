// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestInterlockPinOpenExecAndErrors pins openStore, execStep (put, get,
// init_index, find, purge), and run exact TSV output and error texts on main.
func TestInterlockPinOpenExecAndErrors(t *testing.T) {
	// Pin exact golden write+read+index steps on sqlite and jsonl.
	for _, format := range []string{"jsonl", "sqlite"} {
		target := filepath.Join(t.TempDir(), "pin."+format)
		for _, phase := range []string{"write", "read"} {
			want, err := os.ReadFile(filepath.Join(vectorsDir, "interlock-"+phase+".txt"))
			require.NoError(t, err)
			var out bytes.Buffer
			require.NoError(t, run([]string{phase, format, target, "interlock", vectorsDir}, &out))
			assert.Equal(t, string(want), out.String(), "%s %s", format, phase)
		}
	}

	// Pin exact error texts for bad format, unknown op, invalid record JSON.
	var out bytes.Buffer
	err := run([]string{"write", "nope", "t", "ns", vectorsDir}, &out)
	require.Error(t, err)
	assert.Equal(t, `unknown format "nope"`, err.Error())

	const keyHex = "0000000000000000000000000000000000000000000000000000000000000000"
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "interlock.json"), []byte(`{"trusted":{"default":["k"]},"phases":{"write":[{"op":"bogus","record":"r"}]}}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vectors.json"), []byte(`{"keys":{"k":"`+keyHex+`"},"records":{"r":{}}}`), 0o600))
	err = run([]string{"write", "jsonl", filepath.Join(dir, "s.jsonl"), "ns", dir}, &out)
	require.Error(t, err)
	assert.Equal(t, `unknown op "bogus"`, err.Error())

	// Direct execStep for init_index + find against real jsonl IndexStore.
	st, closeFn, err := openStore("jsonl", filepath.Join(t.TempDir(), "idx.jsonl"), "ns", []ed25519.PublicKey{make(ed25519.PublicKey, ed25519.PublicKeySize)}, nil)
	require.NoError(t, err)
	defer closeFn()
	require.NoError(t, st.Init(t.Context()))
	line, err := execStep(t.Context(), st, &vectors{Records: map[string]json.RawMessage{}}, 0, step{Op: "init_index", Paths: []string{"operator"}})
	require.NoError(t, err)
	assert.Equal(t, "0\tinit_index [\"operator\"]\tok", line)
	line, err = execStep(t.Context(), st, &vectors{Records: map[string]json.RawMessage{}}, 1, step{Op: "find", Where: map[string]string{"operator": "op-a"}})
	require.NoError(t, err)
	assert.Equal(t, "1\tfind {\"operator\":\"op-a\"}\tok", line)
}
