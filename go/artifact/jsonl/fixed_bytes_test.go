// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/artifact/jsonl.
// Read-only: compares exact outputs against testdata/fixedbytes/jsonl.json.
// Expected bytes come strictly from tag go/v0.19.0 (f8e65cd4fd121cf7c3b2c1b417537cefc3517363):
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
package jsonl_test

import (
	"bytes"
	"crypto/ed25519"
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
	"github.com/stretchr/testify/require"
)

type fixedStepRow struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	Indexed    bool   `json:"indexed,omitempty"`
	DiskBytes  string `json:"disk_bytes,omitempty"`
	RecordJSON string `json:"record_json,omitempty"`
	PageJSON   string `json:"page_json,omitempty"`
	Err        string `json:"err,omitempty"`
}

type fixedDiskEdgeRow struct {
	Name   string `json:"name"`
	NewErr string `json:"new_err,omitempty"`
	GetErr string `json:"get_err,omitempty"`
}

type fixedJSONLSuite struct {
	Lifecycle []fixedStepRow     `json:"lifecycle"`
	DiskEdges []fixedDiskEdgeRow `json:"disk_edges"`
	Indexed   []fixedStepRow     `json:"indexed"`
}

func fixedMakeRecord(t *testing.T, seedByte byte, actionID string, ts time.Time, payloadJSON string) (artifact.Record, ed25519.PublicKey) {
	t.Helper()
	// TEST-ONLY deterministic 32-byte Ed25519 seed.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, 32))
	pub, ok := priv.Public().(ed25519.PublicKey)
	require.True(t, ok)
	id, err := emit.NewEd25519SigningIdentity(priv)
	require.NoError(t, err)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   actionID,
			ActionType: emit.ActionTypeFYI,
			Operator:   "test-operator.example",
			Developer:  "test-dev@1",
			Timestamp:  ts,
		},
		Payload:  json.RawMessage(payloadJSON),
		Identity: id,
	})
	require.NoError(t, err)
	return artifact.Record{
		CapsuleID:        sealed.CapsuleID,
		Capsule:          sealed.Payload,
		ProducerEnvelope: sealed.Envelope,
		Artifacts: []artifact.Artifact{
			{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(payloadJSON), State: artifact.Present},
			{Name: "agent_output", State: artifact.NeverRetained},
			{Name: "note", Content: []byte("unbound"), State: artifact.Present},
		},
	}, pub
}

// fixedNormalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed
// modal verb ("json: unable to " vs "json: cannot ", picked once per process
// via map iteration in encoding/json/v2/errors.go).
func fixedNormalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

func TestFixedBytesJSONL(t *testing.T) {
	var s fixedJSONLSuite
	ctx := t.Context()

	rec1, pub := fixedMakeRecord(t, 0x41, "act-1", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), `{"k":"v1"}`)
	rec2, _ := fixedMakeRecord(t, 0x41, "act-2", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), `{"k":"v2"}`)
	unsignedRec := artifact.Record{
		CapsuleID: rec2.CapsuleID,
		Class:     artifact.ClassUnsignedCapsule,
		Capsule:   rec2.Capsule,
	}
	entryRec := artifact.Record{
		CapsuleID: strings.Repeat("e", 64),
		Class:     artifact.ClassEntry,
		Capsule:   []byte("opaque-entry-bytes"),
	}

	tmp := t.TempDir()
	path := filepath.Join(tmp, "store.jsonl")
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"new-empty-path", func() error { _, err := jsonl.New("", "ns-jsonl", []ed25519.PublicKey{pub}); return err }},
		{"new-bad-namespace", func() error { _, err := jsonl.New(path, "-bad", []ed25519.PublicKey{pub}); return err }},
		{"new-indexed-empty-index-path", func() error { _, err := jsonl.NewIndexed(path, "", "ns-jsonl", []ed25519.PublicKey{pub}); return err }},
		{"new-indexed-same-path", func() error { _, err := jsonl.NewIndexed(path, path, "ns-jsonl", []ed25519.PublicKey{pub}); return err }},
		{"new-indexed-wal-collision", func() error {
			_, err := jsonl.NewIndexed(path+"-wal", path, "ns-jsonl", []ed25519.PublicKey{pub})
			return err
		}},
	} {
		row := fixedStepRow{Name: tc.name}
		if err := tc.run(); err != nil {
			row.Err = err.Error()
		}
		s.Lifecycle = append(s.Lifecycle, row)
	}

	st, err := jsonl.New(path, "ns-jsonl", []ed25519.PublicKey{pub}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, st.Init(ctx))
	s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "init", Namespace: st.Namespace(), Indexed: st.Indexed()})

	require.NoError(t, st.Put(ctx, rec1))
	disk1, err := os.ReadFile(path)
	require.NoError(t, err)
	got1, err := st.Get(ctx, rec1.CapsuleID)
	require.NoError(t, err)
	got1Raw, err := jsonv2.Marshal(got1)
	require.NoError(t, err)
	s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "put-and-get-capsule", DiskBytes: string(disk1), RecordJSON: string(got1Raw)})

	retryErr := st.Put(ctx, rec1)
	row := fixedStepRow{Name: "put-idempotent-retry"}
	if retryErr != nil {
		row.Err = retryErr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, row)

	conflictRec := rec1
	conflictRec.Artifacts = []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(`{"k":"v1"}`), State: artifact.Present}}
	cerr := st.Put(ctx, conflictRec)
	cRow := fixedStepRow{Name: "put-conflict"}
	if cerr != nil {
		cRow.Err = cerr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, cRow)

	require.NoError(t, st.Purge(ctx, rec1.CapsuleID))
	diskPurged, err := os.ReadFile(path)
	require.NoError(t, err)
	gotPurged, err := st.Get(ctx, rec1.CapsuleID)
	require.NoError(t, err)
	gotPurgedRaw, err := jsonv2.Marshal(gotPurged)
	require.NoError(t, err)
	s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "purge-and-get", DiskBytes: string(diskPurged), RecordJSON: string(gotPurgedRaw)})

	perr := st.Put(ctx, rec1)
	pRow := fixedStepRow{Name: "put-after-purge"}
	if perr != nil {
		pRow.Err = perr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, pRow)

	require.NoError(t, st.Put(ctx, unsignedRec))
	require.NoError(t, st.Put(ctx, entryRec))
	diskAll, err := os.ReadFile(path)
	require.NoError(t, err)
	s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "put-unsigned-and-entry", DiskBytes: string(diskAll)})

	if _, gerr := st.Get(ctx, strings.Repeat("0", 64)); gerr != nil {
		s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "get-not-found", Err: gerr.Error()})
	}
	if _, gerr := st.Get(ctx, "not-hex"); gerr != nil {
		s.Lifecycle = append(s.Lifecycle, fixedStepRow{Name: "get-invalid-id", Err: gerr.Error()})
	}

	validLine := strings.TrimSuffix(string(disk1), "\n")
	for _, tc := range []struct {
		name string
		line string
		id   string
	}{
		{"missing-capsule-id", `{"capsule":"e30=","producer_envelope":"AA==","artifacts":[]}` + "\n", rec1.CapsuleID},
		{"extra-member-in-line", strings.Replace(validLine, `{`, `{"extra_field":1,`, 1) + "\n", rec1.CapsuleID},
		{"mistyped-capsule-id-number", strings.Replace(validLine, `"capsule_id":"`+rec1.CapsuleID+`"`, `"capsule_id":123`, 1) + "\n", rec1.CapsuleID},
		{"mistyped-class-number", strings.Replace(validLine, `{`, `{"class":1,`, 1) + "\n", rec1.CapsuleID},
		{"null-class-in-line", strings.Replace(validLine, `{`, `{"class":null,`, 1) + "\n", rec1.CapsuleID},
		{"case-variant-capsule-id", strings.Replace(validLine, `"capsule_id"`, `"Capsule_ID"`, 1) + "\n", rec1.CapsuleID},
		{"torn-unterminated-line", validLine, rec1.CapsuleID},
		{"corrupt-json-line", "{not-json\n", rec1.CapsuleID},
	} {
		require.NotEqual(t, validLine+"\n", tc.line, "disk edge case %s did not mutate validLine", tc.name)
		edgePath := filepath.Join(tmp, "edge-"+tc.name+".jsonl")
		require.NoError(t, os.WriteFile(edgePath, []byte(tc.line), 0o600))
		edgeRow := fixedDiskEdgeRow{Name: tc.name}
		est, nerr := jsonl.New(edgePath, "ns-edge", []ed25519.PublicKey{pub})
		if nerr != nil {
			edgeRow.NewErr = fixedNormalizeJSONv2Err(nerr.Error())
		} else if _, gerr := est.Get(ctx, tc.id); gerr != nil {
			edgeRow.GetErr = fixedNormalizeJSONv2Err(gerr.Error())
		}
		s.DiskEdges = append(s.DiskEdges, edgeRow)
	}

	idxDataPath := filepath.Join(tmp, "idx-data.jsonl")
	idxPath := filepath.Join(tmp, "idx-cache.db")
	ist, err := jsonl.NewIndexed(idxDataPath, idxPath, "ns-idx", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, ist.Init(ctx))
	require.NoError(t, ist.InitIndex(ctx, []string{"action_id", "operator"}))
	require.NoError(t, ist.Put(ctx, rec1))
	require.NoError(t, ist.Put(ctx, rec2))
	s.Indexed = append(s.Indexed, fixedStepRow{Name: "init-indexed", Namespace: ist.Namespace(), Indexed: ist.Indexed()})

	p1, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Limit: 1})
	require.NoError(t, err)
	p1Raw, err := json.Marshal(p1)
	require.NoError(t, err)
	s.Indexed = append(s.Indexed, fixedStepRow{Name: "find-page-1", PageJSON: string(p1Raw)})

	p2, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Since: "2026-10-02T00:00:00Z", After: p1.Next, Limit: 10})
	require.NoError(t, err)
	p2Raw, err := json.Marshal(p2)
	require.NoError(t, err)
	s.Indexed = append(s.Indexed, fixedStepRow{Name: "find-page-2-since", PageJSON: string(p2Raw)})

	require.NoError(t, ist.Reindex(ctx, []string{"action_id"}))
	p3, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"action_id": "act-2"}})
	require.NoError(t, err)
	p3Raw, err := json.Marshal(p3)
	require.NoError(t, err)
	s.Indexed = append(s.Indexed, fixedStepRow{Name: "reindex-and-find", PageJSON: string(p3Raw)})

	got, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "jsonl.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "artifact/jsonl fixed bytes differ from %s", wantPath)
}
