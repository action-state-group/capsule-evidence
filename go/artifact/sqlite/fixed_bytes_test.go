// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/artifact/sqlite (embedded SQLite,
// no external database server).
// Read-only: compares exact outputs against testdata/fixedbytes/sqlite.json.
// Expected bytes come strictly from tag go/v0.19.0 (f8e65cd4fd121cf7c3b2c1b417537cefc3517363):
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
package sqlite_test

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

type fixedStepRow struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	RecordJSON string `json:"record_json,omitempty"`
	PageJSON   string `json:"page_json,omitempty"`
	Err        string `json:"err,omitempty"`
}

type fixedSQLiteSuite struct {
	Steps []fixedStepRow `json:"steps"`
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
		},
	}, pub
}

func fixedOpenDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA foreign_keys = ON`)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestFixedBytesSQLite(t *testing.T) {
	var s fixedSQLiteSuite
	ctx := t.Context()

	rec1, pub := fixedMakeRecord(t, 0x61, "sql-1", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), `{"n":1}`)
	rec2, _ := fixedMakeRecord(t, 0x61, "sql-2", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), `{"n":2}`)
	rec3, _ := fixedMakeRecord(t, 0x61, "sql-3", time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC), `{"n":3}`)
	entryRec := artifact.Record{CapsuleID: strings.Repeat("e", 64), Class: artifact.ClassEntry, Capsule: []byte("opaque-sql")}

	db := fixedOpenDB(t, filepath.Join(t.TempDir(), "main.db"))

	if _, nerr := sqlitestore.New(nil, "ns-sql", []ed25519.PublicKey{pub}); nerr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "new-nil-db", Err: nerr.Error()})
	}
	st, err := sqlitestore.New(db, "ns-sql", []ed25519.PublicKey{pub}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, st.Init(ctx))
	require.NoError(t, st.Migrate(ctx))
	s.Steps = append(s.Steps, fixedStepRow{Name: "init-and-migrate", Namespace: st.Namespace()})

	if _, ferr := st.Find(ctx, artifact.Query{}); ferr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "find-before-init-index", Err: ferr.Error()})
	}
	require.NoError(t, st.Put(ctx, rec1))
	got1, err := st.Get(ctx, rec1.CapsuleID)
	require.NoError(t, err)
	raw1, err := jsonv2.Marshal(got1)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "put-and-get", RecordJSON: string(raw1)})

	if err := st.Put(ctx, rec1); err != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "put-idempotent-retry", Err: err.Error()})
	} else {
		s.Steps = append(s.Steps, fixedStepRow{Name: "put-idempotent-retry"})
	}

	conflict := rec1
	conflict.Artifacts = []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(`{"n":1}`), State: artifact.Present}}
	if cerr := st.Put(ctx, conflict); cerr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "put-conflict", Err: cerr.Error()})
	}

	require.NoError(t, st.Purge(ctx, rec1.CapsuleID))
	purged, err := st.Get(ctx, rec1.CapsuleID)
	require.NoError(t, err)
	rawPurged, err := jsonv2.Marshal(purged)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "purge-and-get", RecordJSON: string(rawPurged)})

	if perr := st.Put(ctx, rec1); perr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "put-after-purge", Err: perr.Error()})
	}

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, st.PutTx(ctx, tx, rec2))
	gotTx, err := st.GetTx(ctx, tx, rec2.CapsuleID, true)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
	rawTx, err := jsonv2.Marshal(gotTx)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "put-tx-and-get-tx", RecordJSON: string(rawTx)})

	tx2, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	require.NoError(t, st.PutOn(ctx, tx2, rec3))
	require.NoError(t, tx2.Commit())
	got3, err := st.Get(ctx, rec3.CapsuleID)
	require.NoError(t, err)
	raw3, err := jsonv2.Marshal(got3)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "put-on-and-get", RecordJSON: string(raw3)})

	require.NoError(t, st.Put(ctx, entryRec))
	if _, gerr := st.Get(ctx, strings.Repeat("0", 64)); gerr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "get-not-found", Err: gerr.Error()})
	}
	if _, gerr := st.Get(ctx, "bad"); gerr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "get-invalid-id", Err: gerr.Error()})
	}

	require.NoError(t, st.InitIndex(ctx, []string{"action_id", "operator"}))
	if cerr := st.InitIndex(ctx, []string{"action_id"}); cerr != nil {
		s.Steps = append(s.Steps, fixedStepRow{Name: "init-index-conflict", Err: cerr.Error()})
	}
	p1, err := st.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Limit: 2})
	require.NoError(t, err)
	p1Raw, err := json.Marshal(p1)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "find-page-1", PageJSON: string(p1Raw)})

	p2, err := st.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Since: "2026-10-02T00:00:00Z", After: p1.Next})
	require.NoError(t, err)
	p2Raw, err := json.Marshal(p2)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "find-page-2", PageJSON: string(p2Raw)})

	require.NoError(t, st.Reindex(ctx, []string{"action_id"}))
	p3, err := st.Find(ctx, artifact.Query{Where: map[string]string{"action_id": "sql-3"}})
	require.NoError(t, err)
	p3Raw, err := json.Marshal(p3)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "reindex-and-find", PageJSON: string(p3Raw)})

	pageDB := fixedOpenDB(t, filepath.Join(t.TempDir(), "page.db"))
	pst, err := sqlitestore.New(pageDB, "ns-page", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, pst.Init(ctx))
	require.NoError(t, pst.InitIndex(ctx, nil))
	for i := 1; i <= 11; i++ {
		rec := artifact.Record{
			CapsuleID: fmt.Sprintf("%064x", i),
			Class:     artifact.ClassEntry,
			Capsule:   []byte(fmt.Sprintf("entry-%02d", i)),
		}
		require.NoError(t, pst.Put(ctx, rec))
	}
	p10, err := pst.Find(ctx, artifact.Query{Limit: 10})
	require.NoError(t, err)
	p10Raw, err := json.Marshal(p10)
	require.NoError(t, err)
	s.Steps = append(s.Steps, fixedStepRow{Name: "find-page-cursor-10", PageJSON: string(p10Raw)})

	got, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "sqlite.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "artifact/sqlite fixed bytes differ from %s", wantPath)
}
