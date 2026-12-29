// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/artifact/internal/sqlclass fixed-bytes tests.
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./artifact/internal/sqlclass/testdata/genfixed <out-dir>
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	_ "modernc.org/sqlite"
)

type dupRow struct {
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

type colRow struct {
	Name        string   `json:"name"`
	SelectExpr  string   `json:"select_expr,omitempty"`
	Column      string   `json:"column,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Args        []string `json:"args,omitempty"`
	Err         string   `json:"err,omitempty"`
}

type txRow struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Err   string `json:"err,omitempty"`
}

type retryRow struct {
	Name     string `json:"name"`
	Attempts int    `json:"attempts"`
	Err      string `json:"err,omitempty"`
}

type sqlClassSuite struct {
	CheckDuplicate []dupRow   `json:"check_duplicate"`
	Column         []colRow   `json:"column"`
	Transactions   []txRow    `json:"transactions"`
	Retry          []retryRow `json:"retry"`
}

func toStrings(vals []any) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = fmt.Sprint(v)
	}
	return out
}

func computeSuite() (sqlClassSuite, error) {
	var s sqlClassSuite
	ctx := context.Background()

	presentRec := artifact.Record{Artifacts: []artifact.Artifact{{Name: "p", State: artifact.Present}}}
	purgedRec := artifact.Record{Artifacts: []artifact.Artifact{{Name: "p", State: artifact.Purged}}}
	for _, tc := range []struct {
		name              string
		old               artifact.Record
		oldHash, wantHash string
	}{
		{"valid-same-hash-present", presentRec, "h1", "h1"},
		{"refuse-conflict-different-hash", presentRec, "h1", "h2"},
		{"refuse-conflict-beats-purged", purgedRec, "h1", "h2"},
		{"refuse-purged-same-hash", purgedRec, "h1", "h1"},
	} {
		row := dupRow{Name: tc.name}
		if err := sqlclass.CheckDuplicate(tc.old, tc.oldHash, tc.wantHash); err != nil {
			row.Err = err.Error()
		}
		s.CheckDuplicate = append(s.CheckDuplicate, row)
	}

	tmp, err := os.MkdirTemp("", "sqlclass-fixed-*")
	if err != nil {
		return s, err
	}
	defer os.RemoveAll(tmp)

	uri := (&url.URL{Scheme: "file", Path: filepath.Join(tmp, "sqlclass.db"), RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return s, err
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.ExecContext(ctx, `CREATE TABLE capsule_store_capsules (id TEXT PRIMARY KEY)`); err != nil {
		return s, err
	}

	col := &sqlclass.Column{
		Exists: `SELECT COUNT(*) FROM pragma_table_info('capsule_store_capsules') WHERE name = 'record_class'`,
		Add:    `ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'`,
	}

	selBefore, err := col.Select(ctx, db)
	if err != nil {
		return s, err
	}
	s.Column = append(s.Column, colRow{Name: "select-before-migrate", SelectExpr: selBefore})

	c0, p0, a0, err := col.Insert(ctx, db, artifact.ClassCapsule)
	if err != nil {
		return s, err
	}
	s.Column = append(s.Column, colRow{Name: "insert-capsule-before-migrate", Column: c0, Placeholder: p0, Args: toStrings(a0)})

	_, _, _, ierr := col.Insert(ctx, db, artifact.ClassEntry)
	row := colRow{Name: "refuse-insert-entry-before-migrate"}
	if ierr != nil {
		row.Err = ierr.Error()
	}
	s.Column = append(s.Column, row)

	if err := col.Migrate(ctx, db); err != nil {
		return s, err
	}
	if err := col.Migrate(ctx, db); err != nil {
		return s, err
	}

	selAfter, err := col.Select(ctx, db)
	if err != nil {
		return s, err
	}
	s.Column = append(s.Column, colRow{Name: "select-after-migrate", SelectExpr: selAfter})

	c1, p1, a1, err := col.Insert(ctx, db, artifact.ClassEntry)
	if err != nil {
		return s, err
	}
	s.Column = append(s.Column, colRow{Name: "insert-entry-after-migrate", Column: c1, Placeholder: p1, Args: toStrings(a1)})

	c2, p2, a2, err := col.Insert(ctx, db, artifact.ClassUnsignedCapsule)
	if err != nil {
		return s, err
	}
	s.Column = append(s.Column, colRow{Name: "insert-unsigned-after-migrate", Column: c2, Placeholder: p2, Args: toStrings(a2)})

	countRows := func() (int, error) {
		var n int
		return n, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capsule_store_capsules`).Scan(&n)
	}
	if err := sqlclass.InTx(ctx, db, nil, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO capsule_store_capsules (id) VALUES ('k1')`)
		return e
	}); err != nil {
		return s, err
	}
	n1, err := countRows()
	if err != nil {
		return s, err
	}
	s.Transactions = append(s.Transactions, txRow{Name: "in-tx-commit", Count: n1})

	rbErr := sqlclass.InTx(ctx, db, nil, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx, `INSERT INTO capsule_store_capsules (id) VALUES ('k2')`); e != nil {
			return e
		}
		return errors.New("abort-tx")
	})
	n2, err := countRows()
	if err != nil {
		return s, err
	}
	rbRow := txRow{Name: "in-tx-rollback", Count: n2}
	if rbErr != nil {
		rbRow.Err = rbErr.Error()
	}
	s.Transactions = append(s.Transactions, rbRow)

	errTransient := errors.New("transient")
	errPermanent := errors.New("permanent")
	isTransient := func(e error) bool { return errors.Is(e, errTransient) }
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	for _, tc := range []struct {
		name  string
		c     context.Context
		failN int
		err   error
	}{
		{"retry-succeeds-first", ctx, 0, nil},
		{"retry-non-retryable", ctx, 1, errPermanent},
		{"retry-succeeds-third", ctx, 2, errTransient},
		{"retry-exhausted-five", ctx, 10, errTransient},
		{"retry-canceled-ctx", canceledCtx, 0, nil},
	} {
		attempts := 0
		rerr := sqlclass.Retry(tc.c, isTransient, func() error {
			attempts++
			if attempts <= tc.failN {
				return tc.err
			}
			return nil
		})
		rRow := retryRow{Name: tc.name, Attempts: attempts}
		if rerr != nil {
			rRow.Err = rerr.Error()
		}
		s.Retry = append(s.Retry, rRow)
	}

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
	outFile := filepath.Join(outDir, "sqlclass.json")
	if err := os.WriteFile(outFile, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outFile, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", outFile, len(raw))
}
