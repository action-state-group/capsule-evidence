// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/artifact/jsonl fixed-bytes tests
// (writes jsonl.json only; jsonl-indexed-recovery.json holds main's PR #1532
// sidecar refusals and damaged-index recovery and is not generated from the tag).
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./artifact/jsonl/testdata/genfixed <out-dir>
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
)

type stepRow struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	Indexed    bool   `json:"indexed,omitempty"`
	DiskBytes  string `json:"disk_bytes,omitempty"`
	RecordJSON string `json:"record_json,omitempty"`
	PageJSON   string `json:"page_json,omitempty"`
	Err        string `json:"err,omitempty"`
}

type diskEdgeRow struct {
	Name   string `json:"name"`
	NewErr string `json:"new_err,omitempty"`
	GetErr string `json:"get_err,omitempty"`
}

type jsonlSuite struct {
	Lifecycle []stepRow     `json:"lifecycle"`
	DiskEdges []diskEdgeRow `json:"disk_edges"`
	Indexed   []stepRow     `json:"indexed"`
}

func makeRecord(seedByte byte, actionID string, ts time.Time, payloadJSON string) (artifact.Record, ed25519.PublicKey, error) {
	// TEST-ONLY deterministic 32-byte Ed25519 seed.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, 32))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return artifact.Record{}, nil, fmt.Errorf("unexpected public key type")
	}
	id, err := emit.NewEd25519SigningIdentity(priv)
	if err != nil {
		return artifact.Record{}, nil, err
	}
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
	if err != nil {
		return artifact.Record{}, nil, err
	}
	return artifact.Record{
		CapsuleID:        sealed.CapsuleID,
		Capsule:          sealed.Payload,
		ProducerEnvelope: sealed.Envelope,
		Artifacts: []artifact.Artifact{
			{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(payloadJSON), State: artifact.Present},
			{Name: "agent_output", State: artifact.NeverRetained},
			{Name: "note", Content: []byte("unbound"), State: artifact.Present},
		},
	}, pub, nil
}

// normalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed modal
// verb ("json: unable to " vs "json: cannot ", picked once per process via
// map iteration in encoding/json/v2/errors.go).
func normalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

func computeSuite() (jsonlSuite, error) {
	var s jsonlSuite
	ctx := context.Background()

	rec1, pub, err := makeRecord(0x41, "act-1", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), `{"k":"v1"}`)
	if err != nil {
		return s, err
	}
	rec2, _, err := makeRecord(0x41, "act-2", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), `{"k":"v2"}`)
	if err != nil {
		return s, err
	}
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

	tmp, err := os.MkdirTemp("", "jsonl-fixed-*")
	if err != nil {
		return s, err
	}
	defer os.RemoveAll(tmp)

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
		row := stepRow{Name: tc.name}
		if err := tc.run(); err != nil {
			row.Err = err.Error()
		}
		s.Lifecycle = append(s.Lifecycle, row)
	}

	st, err := jsonl.New(path, "ns-jsonl", []ed25519.PublicKey{pub}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	if err != nil {
		return s, err
	}
	if err := st.Init(ctx); err != nil {
		return s, err
	}
	s.Lifecycle = append(s.Lifecycle, stepRow{Name: "init", Namespace: st.Namespace(), Indexed: st.Indexed()})

	// Put rec1 and capture exact on-disk JSONL wire line
	if err := st.Put(ctx, rec1); err != nil {
		return s, err
	}
	disk1, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	got1, err := st.Get(ctx, rec1.CapsuleID)
	if err != nil {
		return s, err
	}
	got1Raw, err := jsonv2.Marshal(got1)
	if err != nil {
		return s, err
	}
	s.Lifecycle = append(s.Lifecycle, stepRow{Name: "put-and-get-capsule", DiskBytes: string(disk1), RecordJSON: string(got1Raw)})

	// Idempotent retry
	retryErr := st.Put(ctx, rec1)
	row := stepRow{Name: "put-idempotent-retry"}
	if retryErr != nil {
		row.Err = retryErr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, row)

	// Conflicting Put
	conflictRec := rec1
	conflictRec.Artifacts = []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(`{"k":"v1"}`), State: artifact.Present}}
	cerr := st.Put(ctx, conflictRec)
	cRow := stepRow{Name: "put-conflict"}
	if cerr != nil {
		cRow.Err = cerr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, cRow)

	// Purge and capture exact rewritten JSONL wire line + Put-after-purge refusal
	if err := st.Purge(ctx, rec1.CapsuleID); err != nil {
		return s, err
	}
	diskPurged, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	gotPurged, err := st.Get(ctx, rec1.CapsuleID)
	if err != nil {
		return s, err
	}
	gotPurgedRaw, err := jsonv2.Marshal(gotPurged)
	if err != nil {
		return s, err
	}
	s.Lifecycle = append(s.Lifecycle, stepRow{Name: "purge-and-get", DiskBytes: string(diskPurged), RecordJSON: string(gotPurgedRaw)})

	perr := st.Put(ctx, rec1)
	pRow := stepRow{Name: "put-after-purge"}
	if perr != nil {
		pRow.Err = perr.Error()
	}
	s.Lifecycle = append(s.Lifecycle, pRow)

	// Put unsigned_capsule and entry classes and capture full wire file
	if err := st.Put(ctx, unsignedRec); err != nil {
		return s, err
	}
	if err := st.Put(ctx, entryRec); err != nil {
		return s, err
	}
	diskAll, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	s.Lifecycle = append(s.Lifecycle, stepRow{Name: "put-unsigned-and-entry", DiskBytes: string(diskAll)})

	// Missing & invalid ID lookups
	if _, gerr := st.Get(ctx, strings.Repeat("0", 64)); gerr != nil {
		s.Lifecycle = append(s.Lifecycle, stepRow{Name: "get-not-found", Err: gerr.Error()})
	}
	if _, gerr := st.Get(ctx, "not-hex"); gerr != nil {
		s.Lifecycle = append(s.Lifecycle, stepRow{Name: "get-invalid-id", Err: gerr.Error()})
	}

	// Disk line edge cases (missing, extra, mistyped, null, case-variant, torn line, invalid JSON)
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
		if tc.line == validLine+"\n" {
			return s, fmt.Errorf("disk edge case %s did not mutate validLine", tc.name)
		}
		edgePath := filepath.Join(tmp, "edge-"+tc.name+".jsonl")
		if err := os.WriteFile(edgePath, []byte(tc.line), 0o600); err != nil {
			return s, err
		}
		edgeRow := diskEdgeRow{Name: tc.name}
		est, nerr := jsonl.New(edgePath, "ns-edge", []ed25519.PublicKey{pub})
		if nerr != nil {
			edgeRow.NewErr = normalizeJSONv2Err(nerr.Error())
		} else if _, gerr := est.Get(ctx, tc.id); gerr != nil {
			edgeRow.GetErr = normalizeJSONv2Err(gerr.Error())
		}
		s.DiskEdges = append(s.DiskEdges, edgeRow)
	}

	// Indexed store (NewIndexed + InitIndex + Find + Reindex)
	idxDataPath := filepath.Join(tmp, "idx-data.jsonl")
	idxPath := filepath.Join(tmp, "idx-cache.db")
	ist, err := jsonl.NewIndexed(idxDataPath, idxPath, "ns-idx", []ed25519.PublicKey{pub})
	if err != nil {
		return s, err
	}
	if err := ist.Init(ctx); err != nil {
		return s, err
	}
	if err := ist.InitIndex(ctx, []string{"action_id", "operator"}); err != nil {
		return s, err
	}
	if err := ist.Put(ctx, rec1); err != nil {
		return s, err
	}
	if err := ist.Put(ctx, rec2); err != nil {
		return s, err
	}
	s.Indexed = append(s.Indexed, stepRow{Name: "init-indexed", Namespace: ist.Namespace(), Indexed: ist.Indexed()})

	p1, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Limit: 1})
	if err != nil {
		return s, err
	}
	p1Raw, err := json.Marshal(p1)
	if err != nil {
		return s, err
	}
	s.Indexed = append(s.Indexed, stepRow{Name: "find-page-1", PageJSON: string(p1Raw)})

	p2, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Since: "2026-10-02T00:00:00Z", After: p1.Next, Limit: 10})
	if err != nil {
		return s, err
	}
	p2Raw, err := json.Marshal(p2)
	if err != nil {
		return s, err
	}
	s.Indexed = append(s.Indexed, stepRow{Name: "find-page-2-since", PageJSON: string(p2Raw)})

	if err := ist.Reindex(ctx, []string{"action_id"}); err != nil {
		return s, err
	}
	p3, err := ist.Find(ctx, artifact.Query{Where: map[string]string{"action_id": "act-2"}})
	if err != nil {
		return s, err
	}
	p3Raw, err := json.Marshal(p3)
	if err != nil {
		return s, err
	}
	s.Indexed = append(s.Indexed, stepRow{Name: "reindex-and-find", PageJSON: string(p3Raw)})

	return s, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <out-dir>\n", os.Args[0])
		os.Exit(2)
	}
	outDir := os.Args[1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", outDir, err)
		os.Exit(1)
	}
	suite, err := computeSuite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "compute suite: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	outFile := filepath.Join(outDir, "jsonl.json")
	if err := os.WriteFile(outFile, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outFile, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", outFile, len(raw))
}
