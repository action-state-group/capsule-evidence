// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEveryOperationAnswersForEveryRecord(t *testing.T) {
	const records = 5
	dir := t.TempDir()
	require.NoError(t, makeBook(t.Context(), dir, records))
	for op, count := range map[string]int{
		"seal": records, "verify_records": records, "verify_bundle": 1, "verify_store_bundle": 1,
		"disclose": records - timeMarkers, "verify_disclosures": records - timeMarkers,
	} {
		var out bytes.Buffer
		require.NoError(t, run(&out, dir, op, 0), op)
		var got struct {
			Samples []int64  `json:"samples_ns"`
			Answers []string `json:"answers"`
		}
		require.NoError(t, json.Unmarshal(out.Bytes(), &got), op)
		require.Len(t, got.Samples, 10, op)
		require.Len(t, got.Answers, count, op)
		for _, answer := range got.Answers {
			require.NotEmpty(t, answer, op)
			if strings.HasPrefix(op, "verify") {
				require.Equal(t, "VALID", strings.Fields(answer)[0], op)
			}
		}
	}
}

func TestRunRefuses(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, run(&out, t.TempDir(), "no_such_operation", 0))
	require.JSONEq(t, `{"unsupported":true}`, out.String())

	require.Error(t, makeBook(t.Context(), t.TempDir(), timeMarkers))

	dir := t.TempDir()
	require.Error(t, run(&out, dir, "verify_bundle", 0))
	for name, op := range map[string]string{
		"bundle.json": "verify_bundle", "records.jsonl": "verify_records", "envelopes.jsonl": "disclose", "payloads.jsonl": "seal",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("{\n"), 0o600))
		require.Error(t, run(&out, dir, op, 0), op)
	}
}
