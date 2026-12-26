// SPDX-License-Identifier: Apache-2.0

package store

import (
	"database/sql"
	"errors"
	"testing"
)

// A panic while indexing a written line that the caller recovers leaves the
// transaction open, so it keeps the index's only connection, and the store is
// not marked behind its journal (#1296).
func TestAppendIndexedPanicKeepsTheConnection(t *testing.T) {
	s, err := OpenIndexedFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Release() })
	sentinel := errors.New("index panic")
	func() {
		defer func() {
			if got := recover(); got != sentinel {
				t.Fatalf("recovered %v", got)
			}
		}()
		_ = s.appendIndexed(s.records, "records", &s.end, "line", func(tx *sql.Tx, _ int64, _ int) error {
			t.Cleanup(func() { _ = tx.Rollback() })
			panic(sentinel)
		})
	}()
	if n := s.db.Stats().InUse; n != 1 {
		t.Fatalf("connections in use: %d", n)
	}
	if s.broken != nil {
		t.Fatalf("broken: %v", s.broken)
	}
}
