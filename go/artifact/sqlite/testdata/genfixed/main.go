// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/artifact/sqlite fixed-bytes tests.
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./artifact/sqlite/testdata/genfixed <out-dir>
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	_ "modernc.org/sqlite"
)

type stepRow struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace,omitempty"`
	RecordJSON string `json:"record_json,omitempty"`
	PageJSON   string `json:"page_json,omitempty"`
	Err        string `json:"err,omitempty"`
}

type sqliteSuite struct {
	Steps []stepRow `json:"steps"`
}

type lostTableSuite struct {
	Cases []stepRow `json:"cases"`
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
		},
	}, pub, nil
}

func openDB(path string) (*sql.DB, error) {
	uri := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func computeSuite() (sqliteSuite, lostTableSuite, error) {
	var s sqliteSuite
	var lost lostTableSuite
	ctx := context.Background()

	rec1, pub, err := makeRecord(0x61, "sql-1", time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), `{"n":1}`)
	if err != nil {
		return s, lost, err
	}
	rec2, _, err := makeRecord(0x61, "sql-2", time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), `{"n":2}`)
	if err != nil {
		return s, lost, err
	}
	rec3, _, err := makeRecord(0x61, "sql-3", time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC), `{"n":3}`)
	if err != nil {
		return s, lost, err
	}
	entryRec := artifact.Record{CapsuleID: strings.Repeat("e", 64), Class: artifact.ClassEntry, Capsule: []byte("opaque-sql")}

	tmp, err := os.MkdirTemp("", "sqlite-fixed-*")
	if err != nil {
		return s, lost, err
	}
	defer os.RemoveAll(tmp)

	db, err := openDB(filepath.Join(tmp, "main.db"))
	if err != nil {
		return s, lost, err
	}
	defer db.Close()

	if _, nerr := sqlitestore.New(nil, "ns-sql", []ed25519.PublicKey{pub}); nerr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "new-nil-db", Err: nerr.Error()})
	}
	st, err := sqlitestore.New(db, "ns-sql", []ed25519.PublicKey{pub}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	if err != nil {
		return s, lost, err
	}
	if err := st.Init(ctx); err != nil {
		return s, lost, err
	}
	if err := st.Migrate(ctx); err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "init-and-migrate", Namespace: st.Namespace()})

	if _, ferr := st.Find(ctx, artifact.Query{}); ferr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "find-before-init-index", Err: ferr.Error()})
	}
	if err := st.Put(ctx, rec1); err != nil {
		return s, lost, err
	}
	got1, err := st.Get(ctx, rec1.CapsuleID)
	if err != nil {
		return s, lost, err
	}
	raw1, err := jsonv2.Marshal(got1)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "put-and-get", RecordJSON: string(raw1)})

	if err := st.Put(ctx, rec1); err != nil {
		s.Steps = append(s.Steps, stepRow{Name: "put-idempotent-retry", Err: err.Error()})
	} else {
		s.Steps = append(s.Steps, stepRow{Name: "put-idempotent-retry"})
	}

	conflict := rec1
	conflict.Artifacts = []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(`{"n":1}`), State: artifact.Present}}
	if cerr := st.Put(ctx, conflict); cerr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "put-conflict", Err: cerr.Error()})
	}

	if err := st.Purge(ctx, rec1.CapsuleID); err != nil {
		return s, lost, err
	}
	purged, err := st.Get(ctx, rec1.CapsuleID)
	if err != nil {
		return s, lost, err
	}
	rawPurged, err := jsonv2.Marshal(purged)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "purge-and-get", RecordJSON: string(rawPurged)})

	if perr := st.Put(ctx, rec1); perr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "put-after-purge", Err: perr.Error()})
	}

	// PutTx + GetTx
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return s, lost, err
	}
	if err := st.PutTx(ctx, tx, rec2); err != nil {
		_ = tx.Rollback()
		return s, lost, err
	}
	gotTx, err := st.GetTx(ctx, tx, rec2.CapsuleID, true)
	if err != nil {
		_ = tx.Rollback()
		return s, lost, err
	}
	if err := tx.Commit(); err != nil {
		return s, lost, err
	}
	rawTx, err := jsonv2.Marshal(gotTx)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "put-tx-and-get-tx", RecordJSON: string(rawTx)})

	// PutOn with SQLHandle
	tx2, err := db.BeginTx(ctx, nil)
	if err != nil {
		return s, lost, err
	}
	if err := st.PutOn(ctx, tx2, rec3); err != nil {
		_ = tx2.Rollback()
		return s, lost, err
	}
	if err := tx2.Commit(); err != nil {
		return s, lost, err
	}
	got3, err := st.Get(ctx, rec3.CapsuleID)
	if err != nil {
		return s, lost, err
	}
	raw3, err := jsonv2.Marshal(got3)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "put-on-and-get", RecordJSON: string(raw3)})

	if err := st.Put(ctx, entryRec); err != nil {
		return s, lost, err
	}
	if _, gerr := st.Get(ctx, strings.Repeat("0", 64)); gerr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "get-not-found", Err: gerr.Error()})
	}
	if _, gerr := st.Get(ctx, "bad"); gerr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "get-invalid-id", Err: gerr.Error()})
	}

	if err := st.InitIndex(ctx, []string{"action_id", "operator"}); err != nil {
		return s, lost, err
	}
	if cerr := st.InitIndex(ctx, []string{"action_id"}); cerr != nil {
		s.Steps = append(s.Steps, stepRow{Name: "init-index-conflict", Err: cerr.Error()})
	}
	p1, err := st.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Limit: 2})
	if err != nil {
		return s, lost, err
	}
	p1Raw, err := json.Marshal(p1)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "find-page-1", PageJSON: string(p1Raw)})

	p2, err := st.Find(ctx, artifact.Query{Where: map[string]string{"operator": "test-operator.example"}, Since: "2026-10-02T00:00:00Z", After: p1.Next})
	if err != nil {
		return s, lost, err
	}
	p2Raw, err := json.Marshal(p2)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "find-page-2", PageJSON: string(p2Raw)})

	if err := st.Reindex(ctx, []string{"action_id"}); err != nil {
		return s, lost, err
	}
	p3, err := st.Find(ctx, artifact.Query{Where: map[string]string{"action_id": "sql-3"}})
	if err != nil {
		return s, lost, err
	}
	p3Raw, err := json.Marshal(p3)
	if err != nil {
		return s, lost, err
	}
	s.Steps = append(s.Steps, stepRow{Name: "reindex-and-find", PageJSON: string(p3Raw)})

	// Separate case: Init on a SQLite DB that lost capsule_store_artifacts
	// (changed on main by PR #1518 after go/v0.19.0).
	lostDB, err := openDB(filepath.Join(tmp, "lost.db"))
	if err != nil {
		return s, lost, err
	}
	defer lostDB.Close()
	lostStore, err := sqlitestore.New(lostDB, "ns-lost", nil, artifact.AnySigner())
	if err != nil {
		return s, lost, err
	}
	if err := lostStore.Init(ctx); err != nil {
		return s, lost, err
	}
	if _, err := lostDB.Exec(`DROP TABLE capsule_store_artifacts`); err != nil {
		return s, lost, err
	}
	lrow := stepRow{Name: "init-after-dropped-artifacts-table"}
	if ierr := lostStore.Init(ctx); ierr != nil {
		lrow.Err = ierr.Error()
	}
	lost.Cases = append(lost.Cases, lrow)

	return s, lost, nil
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes)\n", path, len(raw))
	return nil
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
	suite, lost, err := computeSuite()
	if err != nil {
		fmt.Fprintf(os.Stderr, "compute suite: %v\n", err)
		os.Exit(1)
	}
	if err := writeJSON(filepath.Join(outDir, "sqlite.json"), suite); err != nil {
		fmt.Fprintf(os.Stderr, "write sqlite.json: %v\n", err)
		os.Exit(1)
	}
	if err := writeJSON(filepath.Join(outDir, "sqlite-lost-table.v0190.json"), lost); err != nil {
		fmt.Fprintf(os.Stderr, "write sqlite-lost-table.v0190.json: %v\n", err)
		os.Exit(1)
	}
}
