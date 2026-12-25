// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

const vectorsDir = "../../../../test-vectors/artifact-store"

// TestReproducesGoldenReports: the Go adapter's reports are the interlock's
// goldens, for each local format.
func TestReproducesGoldenReports(t *testing.T) {
	want := map[string][]byte{}
	phases := []string{"write", "read", "strict", "check"}
	classPhases := []string{"classes-write", "classes-read", "classes-closed"}
	for _, phase := range append(slices.Clone(phases), classPhases...) {
		data, err := os.ReadFile(filepath.Join(vectorsDir, "interlock-"+phase+".txt"))
		require.NoError(t, err)
		want[phase] = data
	}
	for _, format := range []string{"jsonl", "sqlite"} {
		target := filepath.Join(t.TempDir(), "store."+format)
		for _, phase := range phases {
			var out bytes.Buffer
			require.NoError(t, run([]string{phase, format, target, "interlock", vectorsDir}, &out))
			require.Equal(t, string(want[phase]), out.String(), "%s %s", format, phase)
		}
		classTarget := filepath.Join(t.TempDir(), "classes."+format)
		for _, phase := range classPhases {
			var out bytes.Buffer
			require.NoError(t, run([]string{phase, format, classTarget, "interlock", vectorsDir}, &out))
			require.Equal(t, string(want[phase]), out.String(), "%s %s", format, phase)
		}
	}
}

func TestRejectsBadArguments(t *testing.T) {
	var out bytes.Buffer
	require.Error(t, run(nil, &out))
	require.Error(t, run([]string{"write", "csv", "x", "ns", vectorsDir}, &out))
	require.Error(t, run([]string{"scan", "jsonl", filepath.Join(t.TempDir(), "a"), "ns", vectorsDir}, &out))
	require.Error(t, run([]string{"write", "jsonl", "x", "ns", t.TempDir()}, &out))
	require.Error(t, run([]string{"write", "jsonl", "x", "-bad", vectorsDir}, &out))
	require.Equal(t, "storage_error", outcome(os.ErrNotExist))
}

func TestRejectsUnknownKeyAndRecord(t *testing.T) {
	const keyHex = "0000000000000000000000000000000000000000000000000000000000000000"
	cases := map[string]struct {
		plan    string
		vectors string
		want    string
	}{
		"unknown trusted key": {
			plan:    `{"trusted":{"default":["missing"]},"phases":{"write":[]}}`,
			vectors: `{"keys":{},"records":{}}`,
			want:    `unknown key "missing"`,
		},
		"unknown record on get": {
			plan:    `{"trusted":{"default":["k"]},"phases":{"write":[{"op":"get","record":"missing"}]}}`,
			vectors: `{"keys":{"k":"` + keyHex + `"},"records":{}}`,
			want:    `unknown record "missing"`,
		},
		"unknown record on purge": {
			plan:    `{"trusted":{"default":["k"]},"phases":{"write":[{"op":"purge","record":"missing"}]}}`,
			vectors: `{"keys":{"k":"` + keyHex + `"},"records":{}}`,
			want:    `unknown record "missing"`,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "interlock.json"), []byte(c.plan), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "vectors.json"), []byte(c.vectors), 0o600))
			var out bytes.Buffer
			err := run([]string{"write", "jsonl", filepath.Join(dir, "store.jsonl"), "ns", dir}, &out)
			require.ErrorContains(t, err, c.want)
		})
	}
}
