// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"modernc.org/sqlite"
)

// Keep SQLite's queries and transactions, injecting errors only at the
// driver boundary where cancellation would otherwise race database/sql.
type faultConnector struct{ wrap func(driver.Conn) driver.Conn }

func (f faultConnector) Driver() driver.Driver { return &sqlite.Driver{} }

func (f faultConnector) Connect(context.Context) (driver.Conn, error) {
	c, err := f.Driver().Open(":memory:")
	if err != nil {
		return nil, err
	}
	return f.wrap(c), nil
}

func faultDB(t *testing.T, schema string, wrap func(driver.Conn) driver.Conn) *sql.DB {
	t.Helper()
	db := sql.OpenDB(faultConnector{wrap})
	t.Cleanup(func() { _ = db.Close() })
	_, err := db.Exec(schema)
	require.NoError(t, err)
	return db
}

type faultConn struct {
	driver.Conn
	commits *int
}
type faultTx struct {
	driver.Tx
	commits *int
}

func (c faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	return faultTx{tx, c.commits}, err
}

func (tx faultTx) Commit() error {
	*tx.commits++
	return errors.Join(errors.New("unexpected commit"), tx.Tx.Rollback())
}

func (tx faultTx) Rollback() error {
	if err := tx.Tx.Rollback(); err != nil {
		return err
	}
	return sql.ErrTxDone
}

func failTx(c driver.Conn) driver.Conn { return faultConn{c, new(int)} }

func TestDuplicateCheckpointSkipsCommit(t *testing.T) {
	var commits int
	counting := func(c driver.Conn) driver.Conn { return faultConn{c, &commits} }
	s := sqliteStore{db: faultDB(t, sqliteStoreSchema, counting), bookID: "b"}
	_, err := s.db.Exec(`INSERT INTO book_checkpoints(book_id,n,checkpoint_id,checkpoint) VALUES('b',1,'cp','{"id":"cp"}')`)
	require.NoError(t, err)
	require.NoError(t, s.PutCheckpoint(t.Context(), Checkpoint{ID: "cp"}))
	require.Zero(t, commits, "a duplicate checkpoint commits nothing")
}

func TestPutRecordRollbackError(t *testing.T) {
	s := sqliteStore{db: newShelfFixture(t).open(t).db, bookID: "b"}
	_, err := s.db.Exec(`CREATE TRIGGER fail BEFORE INSERT ON book_records BEGIN SELECT RAISE(ROLLBACK,'fail'); END`)
	require.NoError(t, err)
	err = s.PutRecord(t.Context(), StoredRecord{Seq: 1, RecordID: "r"})
	require.ErrorContains(t, err, "fail")
	require.IsType(t, (*sqlite.Error)(nil), err)
}

// A book on an older log supports no profile. Only a request that carries no
// profile member is told it names none; an empty one names an identifier.
func TestOlderLogDoesNotCallAnEmptyProfileUnnamed(t *testing.T) {
	book := newFixture(t, "older", 67).openIn(t, logFormatOlder)
	mustAppend(t, book, Entry{RecordType: "observation", EpistemicType: ObservedEvent})
	_, err := book.Checkpoint(context.Background())
	require.NoError(t, err)
	for _, absent := range []bool{true, false} {
		value := map[string]any{"subject": map[string]any{"checkpoints": nil}, "coverage": map[string]any{"min_freshness": uint64(1)}}
		if !absent {
			value["profile"] = ""
		}
		for _, mediaType := range []string{MediaTypeJSON, MediaTypeCBOR} {
			octets, err := evidencerequest.Encode(mediaType, value)
			require.NoError(t, err)
			refusal := mustRefusal(t, respondAs(t, book, Message{Octets: octets, MediaType: mediaType}, ""), ReasonRequestMalformed)
			want := olderLogDetail
			if absent {
				want = "the request names no profile; " + want
			}
			assert.Equal(t, want, refusal.Detail, "absent=%v %s", absent, mediaType)
		}
	}
}

func TestNamesNoProfileReadsWhatTheRequestParserAccepts(t *testing.T) {
	// More elements than the generic CBOR reader takes by default.
	value := map[string]any{"subject": map[string]any{"checkpoints": nil}, "coverage": map[string]any{"min_freshness": uint64(1)}, "x": make([]any, 131073)}
	octets, err := evidencerequest.Encode(MediaTypeCBOR, value)
	require.NoError(t, err)
	m := Message{Octets: octets, MediaType: MediaTypeCBOR}
	require.Empty(t, readRecordedRequest(m).reason)
	assert.True(t, namesNoProfile(m))
}
