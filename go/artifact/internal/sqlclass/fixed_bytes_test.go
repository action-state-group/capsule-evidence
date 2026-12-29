// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/artifact/internal/sqlclass.
// Read-only: compares exact outputs against testdata/fixedbytes/sqlclass.json.
// Expected bytes come strictly from tag go/v0.19.0 (f8e65cd4fd121cf7c3b2c1b417537cefc3517363):
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
package sqlclass_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

type fixedDupRow struct {
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

type fixedColRow struct {
	Name        string   `json:"name"`
	SelectExpr  string   `json:"select_expr,omitempty"`
	Column      string   `json:"column,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Args        []string `json:"args,omitempty"`
	Err         string   `json:"err,omitempty"`
}

type fixedTxRow struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Err   string `json:"err,omitempty"`
}

type fixedRetryRow struct {
	Name     string `json:"name"`
	Attempts int    `json:"attempts"`
	Err      string `json:"err,omitempty"`
}

type fixedSQLClassSuite struct {
	CheckDuplicate []fixedDupRow   `json:"check_duplicate"`
	Column         []fixedColRow   `json:"column"`
	Transactions   []fixedTxRow    `json:"transactions"`
	Retry          []fixedRetryRow `json:"retry"`
}

func TestFixedBytesSQLClass(t *testing.T) {
	var s fixedSQLClassSuite
	ctx := t.Context()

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
		row := fixedDupRow{Name: tc.name}
		if err := sqlclass.CheckDuplicate(tc.old, tc.oldHash, tc.wantHash); err != nil {
			row.Err = err.Error()
		}
		s.CheckDuplicate = append(s.CheckDuplicate, row)
	}

	uri := (&url.URL{Scheme: "file", Path: filepath.Join(t.TempDir(), "sqlclass.db"), RawQuery: "mode=rwc"}).String()
	db, err := sql.Open("sqlite", uri)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.ExecContext(ctx, `CREATE TABLE capsule_store_capsules (id TEXT PRIMARY KEY)`)
	require.NoError(t, err)

	col := &sqlclass.Column{
		Exists: `SELECT COUNT(*) FROM pragma_table_info('capsule_store_capsules') WHERE name = 'record_class'`,
		Add:    `ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'`,
	}

	selBefore, err := col.Select(ctx, db)
	require.NoError(t, err)
	s.Column = append(s.Column, fixedColRow{Name: "select-before-migrate", SelectExpr: selBefore})

	c0, p0, a0, err := col.Insert(ctx, db, artifact.ClassCapsule)
	require.NoError(t, err)
	s.Column = append(s.Column, fixedColRow{Name: "insert-capsule-before-migrate", Column: c0, Placeholder: p0, Args: fixedStrings(a0)})

	_, _, _, ierr := col.Insert(ctx, db, artifact.ClassEntry)
	row := fixedColRow{Name: "refuse-insert-entry-before-migrate"}
	if ierr != nil {
		row.Err = ierr.Error()
	}
	s.Column = append(s.Column, row)

	require.NoError(t, col.Migrate(ctx, db))
	require.NoError(t, col.Migrate(ctx, db))

	selAfter, err := col.Select(ctx, db)
	require.NoError(t, err)
	s.Column = append(s.Column, fixedColRow{Name: "select-after-migrate", SelectExpr: selAfter})

	c1, p1, a1, err := col.Insert(ctx, db, artifact.ClassEntry)
	require.NoError(t, err)
	s.Column = append(s.Column, fixedColRow{Name: "insert-entry-after-migrate", Column: c1, Placeholder: p1, Args: fixedStrings(a1)})

	c2, p2, a2, err := col.Insert(ctx, db, artifact.ClassUnsignedCapsule)
	require.NoError(t, err)
	s.Column = append(s.Column, fixedColRow{Name: "insert-unsigned-after-migrate", Column: c2, Placeholder: p2, Args: fixedStrings(a2)})

	countRows := func() int {
		var n int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM capsule_store_capsules`).Scan(&n))
		return n
	}
	err = sqlclass.InTx(ctx, db, nil, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO capsule_store_capsules (id) VALUES ('k1')`)
		return e
	})
	require.NoError(t, err)
	s.Transactions = append(s.Transactions, fixedTxRow{Name: "in-tx-commit", Count: countRows()})

	rbErr := sqlclass.InTx(ctx, db, nil, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx, `INSERT INTO capsule_store_capsules (id) VALUES ('k2')`); e != nil {
			return e
		}
		return errors.New("abort-tx")
	})
	rbRow := fixedTxRow{Name: "in-tx-rollback", Count: countRows()}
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
		rRow := fixedRetryRow{Name: tc.name, Attempts: attempts}
		if rerr != nil {
			rRow.Err = rerr.Error()
		}
		s.Retry = append(s.Retry, rRow)
	}

	got, err := json.MarshalIndent(s, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')

	wantPath := filepath.Join("testdata", "fixedbytes", "sqlclass.json")
	want, err := os.ReadFile(wantPath)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "artifact/internal/sqlclass fixed bytes differ from %s", wantPath)
}

func fixedStrings(vals []any) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = fmt.Sprint(v)
	}
	return out
}
