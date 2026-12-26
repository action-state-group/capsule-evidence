// SPDX-License-Identifier: Apache-2.0

package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// A panic while indexing a written line that the caller recovers rolls the
// transaction back, frees the index's only connection and marks the store
// behind its journal (#1296).
func TestAppendIndexedPanicMarksTheStoreBroken(t *testing.T) {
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
		_ = s.appendIndexed(s.records, "records", &s.end, "line", func(*sql.Tx, int64, int) error { panic(sentinel) })
	}()
	if n := s.db.Stats().InUse; n != 0 {
		t.Fatalf("connections in use: %d", n)
	}
	if s.broken == nil || !strings.Contains(s.broken.Error(), "behind its journal") {
		t.Fatalf("broken: %v", s.broken)
	}
}
