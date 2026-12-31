// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// TestCLLMaterialMatchesSingleLeafSetMaterial pins that single-record CLL
// material (SubjectRecord and record_payload/1) matches cllSetMaterial for
// that single leaf byte for byte, and that uncovered leaves fail with
// ErrNotCovered on every path.
func TestCLLMaterialMatchesSingleLeafSetMaterial(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-cll-material-pin", 31)
	book := f.open(t)
	r1 := mustAppend(t, book, Entry{
		RecordType:    "observation",
		EpistemicType: ObservedEvent,
		SubjectRef:    "item-1",
		Payloads:      [][]byte{[]byte("payload-1")},
	})
	cp1, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	r2 := mustAppend(t, book, Entry{
		RecordType:    "observation",
		EpistemicType: ObservedEvent,
		SubjectRef:    "item-2",
		Payloads:      [][]byte{[]byte("payload-2")},
	})
	cp2, err := book.Checkpoint(ctx)
	require.NoError(t, err)

	view, err := book.view(ctx, book.log, nil)
	require.NoError(t, err)
	prover2, err := book.cllProver(ctx, cp2)
	require.NoError(t, err)

	leaf1, ok := view.leaves[r1.RecordID]
	require.True(t, ok)
	leaf2, ok := view.leaves[r2.RecordID]
	require.True(t, ok)

	for _, tc := range []struct {
		name string
		leaf uint64
		id   string
	}{
		{"first", leaf1, r1.RecordID},
		{"second", leaf2, r2.RecordID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantEntries, wantItems, err := cllSetMaterial(prover2, []uint64{tc.leaf})
			require.NoError(t, err)
			require.Len(t, wantEntries, 2)
			assert.Equal(t, KindCLLCheckpoint, wantEntries[0].Kind)
			assert.Equal(t, KindCLLInclusionProof, wantEntries[1].Kind)

			recBuilt, err := book.buildArtifact(ctx, view, EvidenceRequest{
				Subject: Subject{Kind: SubjectRecord, Digest: tc.id},
			}, cp2, []uint64{tc.leaf}, nil)
			require.NoError(t, err)
			assert.Equal(t, wantEntries, recBuilt.verification)
			assert.Equal(t, wantItems, recBuilt.material)

			payBuilt, err := book.recordPayload(ctx, view, tc.leaf, cp2)
			require.NoError(t, err)
			require.GreaterOrEqual(t, len(payBuilt.verification), 2)
			tailEntries := payBuilt.verification[len(payBuilt.verification)-2:]
			tailItems := payBuilt.material[len(payBuilt.material)-2:]
			assert.Equal(t, wantEntries, tailEntries)
			assert.Equal(t, wantItems, tailItems)
		})
	}

	// Uncovered leaf under cp1 must return ErrNotCovered across all three paths.
	prover1, err := book.cllProver(ctx, cp1)
	require.NoError(t, err)

	entries, items, err := cllSetMaterial(prover1, []uint64{leaf1, leaf2})
	require.Nil(t, entries)
	require.Nil(t, items)
	require.ErrorIs(t, err, ErrNotCovered)
	wantErr := err.Error()

	_, err = book.buildArtifact(ctx, view, EvidenceRequest{
		Subject: Subject{Kind: SubjectRecord, Digest: r2.RecordID},
	}, cp1, []uint64{leaf2}, nil)
	require.ErrorIs(t, err, ErrNotCovered)
	assert.Equal(t, wantErr, err.Error())

	_, err = book.recordPayload(ctx, view, leaf2, cp1)
	require.ErrorIs(t, err, ErrNotCovered)
	assert.Equal(t, wantErr, err.Error())
}

// TestBuildArtifactPreimageErrors pins storedLocked and capsulePreimage error
// propagation across SubjectRecord, record-set, and record_payload/1.
func TestBuildArtifactPreimageErrors(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T) (*Shelf, *Book, Record, Checkpoint, *bookView, uint64) {
		t.Helper()
		shelf := newShelfFixture(t).open(t)
		book := mustOpenBook(t, shelf, "deal/preimage-err")
		rec := mustAppend(t, book, Entry{
			RecordType:    "observation",
			EpistemicType: ObservedEvent,
			SubjectRef:    "order-1",
			Payloads:      [][]byte{[]byte("payload-bytes")},
		})
		cp, err := book.Checkpoint(ctx)
		require.NoError(t, err)
		view, err := book.view(ctx, book.log, nil)
		require.NoError(t, err)
		leaf, ok := view.leaves[rec.RecordID]
		require.True(t, ok)
		return shelf, book, rec, cp, view, leaf
	}

	t.Run("success preimage bytes agree across all three paths", func(t *testing.T) {
		_, book, rec, cp, view, leaf := setup(t)
		recBuilt, err := book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: rec.RecordID}}, cp, []uint64{leaf}, nil)
		require.NoError(t, err)
		assert.Equal(t, rec.RecordID, digestBytes(recBuilt.artifact))

		setBuilt, err := book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}}, cp, []uint64{leaf}, nil)
		require.NoError(t, err)
		var decoded struct {
			Records []struct {
				Body      string `json:"body"`
				Digest    string `json:"digest"`
				LeafIndex uint64 `json:"leaf_index"`
			} `json:"records"`
		}
		require.NoError(t, json.Unmarshal(setBuilt.artifact, &decoded))
		require.Len(t, decoded.Records, 1)
		assert.Equal(t, rec.RecordID, decoded.Records[0].Digest)
		assert.Equal(t, leaf, decoded.Records[0].LeafIndex)
		assert.Equal(t, hex.EncodeToString(recBuilt.artifact), decoded.Records[0].Body)

		payBuilt, err := book.recordPayload(ctx, view, leaf, cp)
		require.NoError(t, err)
		require.NotEmpty(t, payBuilt.material)
		assert.Equal(t, recBuilt.artifact, payBuilt.material[0])
	})

	t.Run("missing stored record returns ErrNotFound", func(t *testing.T) {
		shelf, book, rec, cp, view, leaf := setup(t)
		_, err := shelf.db.ExecContext(ctx, `DELETE FROM book_records WHERE book_id = ? AND record_id = ?`, "deal/preimage-err", rec.RecordID)
		require.NoError(t, err)

		_, err = book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: rec.RecordID}}, cp, []uint64{leaf}, nil)
		require.ErrorIs(t, err, ErrNotFound)
		wantErr := err.Error()

		_, err = book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}}, cp, []uint64{leaf}, nil)
		require.ErrorIs(t, err, ErrNotFound)
		assert.Equal(t, wantErr, err.Error())

		_, err = book.recordPayload(ctx, view, leaf, cp)
		require.ErrorIs(t, err, ErrNotFound)
		assert.Equal(t, wantErr, err.Error())
	})

	t.Run("corrupt stored capsule returns ErrCorrupt", func(t *testing.T) {
		shelf, book, rec, cp, view, leaf := setup(t)
		_, err := shelf.db.ExecContext(ctx, `UPDATE book_records SET capsule = '{' WHERE book_id = ? AND record_id = ?`, "deal/preimage-err", rec.RecordID)
		require.NoError(t, err)

		_, err = book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: rec.RecordID}}, cp, []uint64{leaf}, nil)
		require.ErrorIs(t, err, ErrCorrupt)
		wantErr := err.Error()

		_, err = book.buildArtifact(ctx, view, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}}, cp, []uint64{leaf}, nil)
		require.ErrorIs(t, err, ErrCorrupt)
		assert.Equal(t, wantErr, err.Error())

		_, err = book.recordPayload(ctx, view, leaf, cp)
		require.ErrorIs(t, err, ErrCorrupt)
		assert.Equal(t, wantErr, err.Error())
	})
}

// TestWithTxAndWithTxJoinSemantics pins commit, rollback, BeginTx cancellation,
// and the single behavioral difference between withTx and withTxJoin when
// tx.Rollback() also returns an error.
func TestWithTxAndWithTxJoinSemantics(t *testing.T) {
	ctx := context.Background()
	const schema = `CREATE TABLE items (id INTEGER PRIMARY KEY)`

	for _, tc := range []struct {
		name string
		fn   func(context.Context, *sql.DB, func(*sql.Tx) error) error
	}{
		{"withTx", withTx},
		{"withTxJoin", withTxJoin},
	} {
		t.Run(tc.name+"/commit and rollback", func(t *testing.T) {
			db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "tx.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			_, err = db.ExecContext(ctx, schema)
			require.NoError(t, err)

			require.NoError(t, tc.fn(ctx, db, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO items (id) VALUES (1)`)
				return err
			}))

			boom := errors.New("callback failed")
			err = tc.fn(ctx, db, func(tx *sql.Tx) error {
				if _, execErr := tx.ExecContext(ctx, `INSERT INTO items (id) VALUES (2)`); execErr != nil {
					return execErr
				}
				return boom
			})
			require.ErrorIs(t, err, boom)

			var count int
			require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&count))
			assert.Equal(t, 1, count, "rolled-back write must not persist")

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			called := false
			err = tc.fn(cancelled, db, func(*sql.Tx) error {
				called = true
				return nil
			})
			require.ErrorIs(t, err, context.Canceled)
			assert.False(t, called)
		})
	}

	t.Run("rollback error is discarded by withTx and joined by withTxJoin", func(t *testing.T) {
		boom := errors.New("callback failed")

		db1 := faultDB(t, schema, failTx)
		err := withTx(ctx, db1, func(tx *sql.Tx) error {
			if _, execErr := tx.ExecContext(ctx, `INSERT INTO items (id) VALUES (1)`); execErr != nil {
				return execErr
			}
			return boom
		})
		require.ErrorIs(t, err, boom)
		assert.NotErrorIs(t, err, sql.ErrTxDone)
		assert.Equal(t, boom, err)
		var count int
		require.NoError(t, db1.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&count))
		assert.Equal(t, 0, count)

		db2 := faultDB(t, schema, failTx)
		err = withTxJoin(ctx, db2, func(tx *sql.Tx) error {
			if _, execErr := tx.ExecContext(ctx, `INSERT INTO items (id) VALUES (1)`); execErr != nil {
				return execErr
			}
			return boom
		})
		require.ErrorIs(t, err, boom)
		require.ErrorIs(t, err, sql.ErrTxDone)
		require.NoError(t, db2.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&count))
		assert.Equal(t, 0, count)
	})
}

// TestFactCommitLinkValidationAndRandomOrder pins that linkValue runs after
// statusValue and before drawing either salt, and that newJournalFact reports
// random-source exhaustion without turning it into ErrInvalid.
func TestFactCommitLinkValidationAndRandomOrder(t *testing.T) {
	d1, d2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	validBase := FactInput{Profile: "deal", BookID: d1, LogID: "deal/1", CheckpointSHA256: d2, Size: 2}

	t.Run("invalid link consumes zero random bytes", func(t *testing.T) {
		cr := &countingReader{r: bytes.NewReader(bytes.Repeat([]byte{0x11}, 64))}
		in := validBase
		in.Link = LinkValue{CheckedOver: []string{d1, d1}}
		_, _, _, err := newBookFact(in, newRandomSource(cr))
		require.ErrorIs(t, err, ErrInvalid)
		assert.EqualError(t, err, "evidencerequest: invalid: a digest checked over twice")
		assert.Equal(t, 0, cr.n, "link validation must happen before drawing salts")
	})

	t.Run("invalid status fails before invalid link and draws zero random bytes", func(t *testing.T) {
		cr := &countingReader{r: bytes.NewReader(bytes.Repeat([]byte{0x11}, 64))}
		in := validBase
		in.Status = json.RawMessage(`[1]`)
		in.Link = LinkValue{CheckedOver: []string{d1, d1}}
		_, _, _, err := newBookFact(in, newRandomSource(cr))
		require.ErrorIs(t, err, ErrInvalid)
		assert.EqualError(t, err, "evidencerequest: invalid: a fact's status is a JSON object")
		assert.Equal(t, 0, cr.n)
	})

	t.Run("newJournalFact random exhaustion and exact salt draw count", func(t *testing.T) {
		status := JournalStatus{Size: 1, CheckpointSHA256: d2}
		for _, avail := range []int{0, 32} {
			_, _, _, err := newJournalFact("journal", status, newRandomSource(bytes.NewReader(make([]byte, avail))))
			require.Error(t, err, "avail=%d", avail)
			assert.NotErrorIs(t, err, ErrInvalid, "avail=%d", avail)
		}
		cr := &countingReader{r: bytes.NewReader(bytes.Repeat([]byte{0x22}, 96))}
		_, _, _, err := newJournalFact("journal", status, newRandomSource(cr))
		require.NoError(t, err)
		assert.Equal(t, 64, cr.n, "two 32-byte salts")
	})
}

// TestOpenSQLiteFilePragmasAndErrorUnlock pins the SQLite DSN pragmas on both
// OpenStampHost and OpenSQLiteShelf and verifies that an open failure after
// lock acquisition releases the writer lock cleanly.
func TestOpenSQLiteFilePragmasAndErrorUnlock(t *testing.T) {
	ctx := context.Background()

	assertPragmas := func(t *testing.T, db *sql.DB) {
		t.Helper()
		var journalMode string
		require.NoError(t, db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode))
		assert.Equal(t, "wal", strings.ToLower(journalMode))
		var busyTimeout int
		require.NoError(t, db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busyTimeout))
		assert.Equal(t, 5000, busyTimeout)
		var synchronous int
		require.NoError(t, db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&synchronous))
		assert.Equal(t, 2, synchronous, "FULL")
	}

	assertLockFree := func(t *testing.T, lockPath string) {
		t.Helper()
		lockCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		unlock, err := lockWriter(lockCtx, lockPath)
		require.NoError(t, err, "writer lock must be released after failed open")
		require.NoError(t, unlock())
	}

	t.Run("OpenStampHost pragmas and unlock on corrupt file", func(t *testing.T) {
		h := openTestHost(t)
		assertPragmas(t, h.db)

		badPath := filepath.Join(t.TempDir(), "corrupt-host.db")
		require.NoError(t, os.WriteFile(badPath, []byte("not a sqlite database"), 0o600))
		_, err := OpenStampHost(ctx, StampHostConfig{
			Path: badPath, LogID: "host-stamp/0123456789abcdef", Key: seededKey(201),
			Witnesses: testWitnesses(t),
		})
		require.Error(t, err)
		assertLockFree(t, badPath+".lock")
	})

	t.Run("OpenSQLiteShelf pragmas and unlock on corrupt file", func(t *testing.T) {
		shelf := newShelfFixture(t).open(t)
		assertPragmas(t, shelf.db)

		f := newShelfFixture(t)
		require.NoError(t, os.WriteFile(f.path, []byte("not a sqlite database"), 0o600))
		_, err := OpenSQLiteShelf(ctx, f.cfg)
		require.Error(t, err)
		assertLockFree(t, f.path+".lock")
	})
}
