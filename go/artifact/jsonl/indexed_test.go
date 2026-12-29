// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndexedCoversTheFile(t *testing.T) {
	dir := t.TempDir()
	path, index := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	require.NoError(t, os.WriteFile(path, []byte("{\"capsule_id\":\"a\"}\n{\"capsule_id\":\"b\"}\n"), 0o600))
	open := func() *Store {
		s, err := NewIndexed(path, index, "ns", nil, artifact.AnySigner())
		require.NoError(t, err)
		return s
	}
	at := func(s *Store, id string) (indexEntry, bool) {
		entry, ok, err := s.entryLocked(id)
		require.NoError(t, err)
		return entry, ok
	}
	s := open()
	b, ok := at(s, "b")
	require.True(t, ok)
	assert.Equal(t, int64(19), b.offset)
	s = open()
	_, ok = at(s, "a")
	require.True(t, ok)
	assert.Empty(t, s.index, "a current index reads no line into memory")

	// Appended lines are scanned in; a torn one is not.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString("{\"capsule_id\":\"c\"}\n{\"capsule_id\":\"torn\"")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	s = open()
	_, ok = at(s, "c")
	assert.True(t, ok)
	_, ok = at(s, "torn")
	assert.False(t, ok)

	// A changed covered line, or a shorter file, rebuilds.
	require.NoError(t, os.WriteFile(path, []byte("{\"capsule_id\":\"z\"}\n"), 0o600))
	s = open()
	_, ok = at(s, "a")
	assert.False(t, ok)
	_, ok = at(s, "z")
	assert.True(t, ok)

	require.NoError(t, os.WriteFile(index, []byte("not an index"), 0o600))
	_, ok = at(open(), "z")
	assert.True(t, ok)
}

func TestIndexedRefusesTheStoreFileAsItsIndex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("{\"capsule_id\":\"a\"}\n"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Link(path, link))
	for _, index := range []string{path, filepath.Join(dir, ".", "a.jsonl"), link} {
		_, err := NewIndexed(path, index, "ns", nil, artifact.AnySigner())
		require.ErrorIs(t, err, artifact.ErrInvalid)
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "{\"capsule_id\":\"a\"}\n", string(data))
}

func TestIndexedRefusesAnIndexWhoseJournalIsTheStore(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "link")))
	_, linked := NewIndexed(filepath.Join(dir, "real-journal"), filepath.Join(dir, "link"), "ns", nil, artifact.AnySigner())
	require.ErrorIs(t, linked, artifact.ErrInvalid)
	_, err := NewIndexed(filepath.Join(dir, "data-journal"), filepath.Join(dir, "data"), "ns", nil, artifact.AnySigner())
	require.ErrorIs(t, err, artifact.ErrInvalid)
	_, err = NewIndexed(filepath.Join(dir, "data-journal"), filepath.Join(dir, "data")+"/", "ns", nil, artifact.AnySigner())
	require.ErrorIs(t, err, artifact.ErrInvalid)
}

// "link/.." is the parent of the link's target, not of the link.
func TestIndexedResolvesAnIndexPathThroughALink(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "x", "sub"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(dir, "x", "sub"), filepath.Join(dir, "link")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cache"), []byte("unrelated"), 0o600))
	s, err := NewIndexed(filepath.Join(dir, "absent"), filepath.Join(dir, "link")+"/../cache", "ns", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, s.catchUp())
	data, err := os.ReadFile(filepath.Join(dir, "cache"))
	require.NoError(t, err)
	assert.Equal(t, "unrelated", string(data))
}

func TestIndexedInvalidLinesEntry(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-indexed-invalid-entry")
	dir := t.TempDir()
	path := filepath.Join(dir, "artifacts.jsonl")
	indexPath := filepath.Join(dir, "artifacts.index")
	trusted := []ed25519.PublicKey{pub}

	s, err := NewIndexed(path, indexPath, "test-invalid-entry", trusted)
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))
	require.NoError(t, s.Put(t.Context(), rec))

	info, err := os.Stat(path)
	require.NoError(t, err)
	fileSize := info.Size()

	cases := map[string]struct {
		offset int64
		length int64
	}{
		"negative length":      {0, -1},
		"negative offset":      {-1, 10},
		"huge length":          {0, 1 << 40},
		"max int64 length":     {0, math.MaxInt64},
		"offset past eof":      {fileSize + 100, 10},
		"max int64 offset":     {math.MaxInt64, 1},
		"length spans eof":     {fileSize - 4, 8},
		"offset at eof length": {fileSize, 1},
		"mid-line offset":      {1, 10},
		"short of the line":    {0, 10},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := s.withIndex(func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE lines SET offset=?, length=? WHERE capsule_id=?", tc.offset, tc.length, rec.CapsuleID)
				return err
			})
			require.NoError(t, err)

			// Reopen so entryLocked reads the tampered row from SQLite while
			// journal still covers the file (no rebuild).
			reopened, err := NewIndexed(path, indexPath, "test-invalid-entry", trusted)
			require.NoError(t, err)
			// The entry is not the record's line: the index is made again from the file.
			got, err := reopened.Get(t.Context(), rec.CapsuleID)
			require.NoError(t, err)
			assert.Equal(t, rec.Capsule, got.Capsule)

			require.NoError(t, s.withIndex(func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE lines SET offset=?, length=? WHERE capsule_id=?", tc.offset, tc.length, rec.CapsuleID)
				return err
			}))
			reopened2, err := NewIndexed(path, indexPath, "test-invalid-entry", trusted)
			require.NoError(t, err)
			require.NoError(t, reopened2.Put(t.Context(), rec))
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, fileSize, after.Size(), "a damaged entry must not append the record again")
		})
	}
}

type journalRow struct {
	covered    int64
	lastOffset int64
	lastDigest []byte
}

func readJournal(t *testing.T, s *Store) (journalRow, bool) {
	t.Helper()
	var row journalRow
	var ok bool
	err := s.withIndex(func(tx *sql.Tx) error {
		err := tx.QueryRow("SELECT covered,last_offset,last_digest FROM journal WHERE id=1").Scan(&row.covered, &row.lastOffset, &row.lastDigest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	require.NoError(t, err)
	return row, ok
}

func TestIndexedScanNewJournal(t *testing.T) {
	open := func(path, indexPath string) *Store {
		t.Helper()
		s, err := NewIndexed(path, indexPath, "ns", nil, artifact.AnySigner())
		require.NoError(t, err)
		return s
	}
	wantRow := func(offset int64, line string) journalRow {
		sum := sha256.Sum256([]byte(line))
		return journalRow{covered: offset + int64(len(line)), lastOffset: offset, lastDigest: sum[:]}
	}

	t.Run("empty file leaves journal absent", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		s := open(path, indexPath)
		require.NoError(t, s.catchUp())
		_, ok := readJournal(t, s)
		assert.False(t, ok)
	})

	t.Run("torn only file leaves journal absent", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		require.NoError(t, os.WriteFile(path, []byte(`{"capsule_id":"torn"`), 0o600))
		s := open(path, indexPath)
		require.NoError(t, s.catchUp())
		_, ok := readJournal(t, s)
		assert.False(t, ok)
	})

	t.Run("multi-line batch crossing 64KiB buffer boundary", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		lines := []string{
			fmt.Sprintf(`{"capsule_id":"first","pad":%q}`+"\n", strings.Repeat("a", 30<<10)),
			fmt.Sprintf(`{"capsule_id":"second","pad":%q}`+"\n", strings.Repeat("b", 40<<10)),
			fmt.Sprintf(`{"capsule_id":"long","pad":%q}`+"\n", strings.Repeat("c", lineBufferSize+1024)),
			`{"capsule_id":"last"}` + "\n",
		}
		var content strings.Builder
		for _, l := range lines {
			content.WriteString(l)
		}
		require.Greater(t, content.Len(), 2*lineBufferSize)
		require.NoError(t, os.WriteFile(path, []byte(content.String()), 0o600))

		s := open(path, indexPath)
		require.NoError(t, s.catchUp())

		var lastOffset int64
		for i, l := range lines {
			if i == len(lines)-1 {
				break
			}
			lastOffset += int64(len(l))
		}
		got, ok := readJournal(t, s)
		require.True(t, ok)
		assert.Equal(t, wantRow(lastOffset, lines[len(lines)-1]), got)

		entry, found, err := s.entryLocked("last")
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, indexEntry{offset: lastOffset, length: int64(len(lines[len(lines)-1]) - 1)}, entry)
	})

	t.Run("batch ending with unindexed or corrupt complete line", func(t *testing.T) {
		for name, tail := range map[string]string{
			"invalid json":         "not-json\n",
			"missing capsule_id":   `{"other":1}` + "\n",
			"partial json garbage": `{"capsule_id":"bad"!!!` + "\n",
		} {
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
				first := fmt.Sprintf(`{"capsule_id":"ok","pad":%q}`+"\n", strings.Repeat("x", lineBufferSize))
				require.NoError(t, os.WriteFile(path, []byte(first+tail), 0o600))

				s := open(path, indexPath)
				require.NoError(t, s.catchUp())

				got, ok := readJournal(t, s)
				require.True(t, ok)
				assert.Equal(t, wantRow(int64(len(first)), tail), got)

				_, found, err := s.entryLocked("ok")
				require.NoError(t, err)
				assert.True(t, found)
				_, found, err = s.entryLocked("bad")
				require.NoError(t, err)
				assert.False(t, found)
			})
		}
	})

	t.Run("complete lines followed by torn tail update journal and avoid rescan", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		l1 := `{"capsule_id":"one"}` + "\n"
		// Pad l2 so l1+l2 fills an exact buffer multiple, then make l3 fill the
		// entire 64 KiB read buffer so the subsequent torn read overwrites it if
		// scanNew aliases readRawLine's buffer.
		l2Prefix, l2Suffix := `{"capsule_id":"two","pad":"`, "\"}\n"
		l2 := l2Prefix + strings.Repeat("d", lineBufferSize-len(l1)-len(l2Prefix)-len(l2Suffix)) + l2Suffix
		require.Equal(t, lineBufferSize, len(l1)+len(l2))
		l3Prefix, l3Suffix := `{"capsule_id":"three","pad":"`, "\"}\n"
		l3 := l3Prefix + strings.Repeat("e", lineBufferSize-len(l3Prefix)-len(l3Suffix)) + l3Suffix
		require.Equal(t, lineBufferSize, len(l3))
		torn := `{"capsule_id":"torn"`
		require.NoError(t, os.WriteFile(path, []byte(l1+l2+l3+torn), 0o600))

		s := open(path, indexPath)
		require.NoError(t, s.catchUp())

		want := wantRow(int64(len(l1)+len(l2)), l3)
		got, ok := readJournal(t, s)
		require.True(t, ok)
		assert.Equal(t, want, got)

		_, found, err := s.entryLocked("three")
		require.NoError(t, err)
		assert.True(t, found)
		_, found, err = s.entryLocked("torn")
		require.NoError(t, err)
		assert.False(t, found)

		// Delete "one" from lines while leaving journal untouched. A reopen
		// must trust journal and only inspect the torn tail without rescanning
		// lines 1..3.
		require.NoError(t, s.withIndex(func(tx *sql.Tx) error {
			_, err := tx.Exec("DELETE FROM lines WHERE capsule_id='one'")
			return err
		}))

		reopened := open(path, indexPath)
		require.NoError(t, reopened.catchUp())
		got2, ok := readJournal(t, reopened)
		require.True(t, ok)
		assert.Equal(t, want, got2)

		_, found, err = reopened.entryLocked("one")
		require.NoError(t, err)
		assert.False(t, found, "complete lines before the torn tail must not be rescanned")
		_, found, err = reopened.entryLocked("three")
		require.NoError(t, err)
		assert.True(t, found)
	})
}

func TestIndexedColdEntryLocked(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-cold-entry")
	trusted := []ed25519.PublicKey{pub}
	missingID := strings.Repeat("0", 64)

	t.Run("cold get existing and missing plus caughtUp lookup without store file", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		writer, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, writer.Init(t.Context()))
		require.NoError(t, writer.Put(t.Context(), rec))

		s, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		assert.False(t, s.caughtUp)
		got, err := s.Get(t.Context(), rec.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, rec.Capsule, got.Capsule)
		assert.True(t, s.caughtUp)
		assert.Empty(t, s.index)

		_, err = s.Get(t.Context(), missingID)
		require.ErrorIs(t, err, artifact.ErrNotFound)

		// When caughtUp is already true, entryLocked must not open s.path.
		require.NoError(t, os.Remove(path))
		_, found, err := s.entryLocked(missingID)
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("cold put on existing id", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		writer, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, writer.Init(t.Context()))
		require.NoError(t, writer.Put(t.Context(), rec))

		reopened, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, reopened.Put(t.Context(), rec))
		assert.True(t, reopened.caughtUp)

		conflict := rec
		conflict.Artifacts = append([]artifact.Artifact(nil), rec.Artifacts...)
		conflict.Artifacts[2].Content = []byte("changed")
		assert.ErrorIs(t, reopened.Put(t.Context(), conflict), artifact.ErrConflict)
	})

	t.Run("missing file get leaves no index file", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "missing.jsonl"), filepath.Join(dir, "missing.index")
		s, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		_, err = s.Get(t.Context(), missingID)
		require.ErrorIs(t, err, artifact.ErrNotFound)
		_, err = os.Stat(indexPath)
		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.False(t, s.caughtUp)
	})

	t.Run("damaged index rebuilds on cold get", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		writer, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, writer.Init(t.Context()))
		require.NoError(t, writer.Put(t.Context(), rec))

		require.NoError(t, os.WriteFile(indexPath, []byte("not a sqlite database"), 0o600))
		s, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		got, err := s.Get(t.Context(), rec.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, rec.Capsule, got.Capsule)
		assert.True(t, s.caughtUp)
	})

	t.Run("lookup error after clean scan returns error without rebuild", func(t *testing.T) {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		writer, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, writer.Init(t.Context()))
		require.NoError(t, writer.Put(t.Context(), rec))

		// Keep journal covering path so scanNewTx succeeds with zero writes,
		// while making SELECT from lines fail with a SQLite error.
		require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
			_, err := tx.Exec(`
				CREATE TABLE marker (v INTEGER NOT NULL);
				INSERT INTO marker VALUES (42);
				DROP TABLE lines;
				CREATE VIEW lines AS SELECT 1 AS offset, 1 AS length, 'x' AS capsule_id FROM missing_table;`)
			return err
		}))

		s, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		_, err = s.Get(t.Context(), rec.CapsuleID)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing_table")
		assert.NotContains(t, err.Error(), "jsonl index:")
		assert.False(t, s.caughtUp)

		var marker int
		require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
			return tx.QueryRow("SELECT v FROM marker").Scan(&marker)
		}))
		assert.Equal(t, 42, marker, "lookup error must not delete and rebuild the index")
	})
}

func TestIndexedDeletedIndexWhileCaughtUp(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-deleted-index-1")
	newRec, newPub := testutil.Record(t, "jsonl-deleted-index-2")
	trusted := []ed25519.PublicKey{pub, newPub}
	missingID := strings.Repeat("0", 64)

	dir := t.TempDir()
	path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	writer, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	require.NoError(t, writer.Put(t.Context(), rec))

	s2, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	_, err = s2.Get(t.Context(), missingID)
	require.ErrorIs(t, err, artifact.ErrNotFound)
	require.True(t, s2.caughtUp)
	require.Empty(t, s2.index)

	// Deleting the index while caughtUp is true must rebuild on Get.
	require.NoError(t, os.Remove(indexPath))
	got, err := s2.Get(t.Context(), rec.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, rec.Capsule, got.Capsule)
	assert.True(t, s2.caughtUp)

	// Deleting the index again must still detect conflicts without changing s.path.
	beforePut, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.Remove(indexPath))
	conflict := rec
	conflict.Artifacts = append([]artifact.Artifact(nil), rec.Artifacts...)
	conflict.Artifacts[2].Content = []byte("changed")
	assert.ErrorIs(t, s2.Put(t.Context(), conflict), artifact.ErrConflict)
	afterConflict, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, beforePut, afterConflict)
	assert.True(t, s2.caughtUp)

	// Deleting the index again before Put of a new record keeps both records intact.
	require.NoError(t, os.Remove(indexPath))
	require.NoError(t, s2.Put(t.Context(), newRec))
	assert.True(t, s2.caughtUp)

	s3, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	got1, err := s3.Get(t.Context(), rec.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, rec.Capsule, got1.Capsule)
	got2, err := s3.Get(t.Context(), newRec.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, newRec.Capsule, got2.Capsule)

	// catchUp must also notice and rebuild a deleted index when caughtUp is true.
	require.NoError(t, os.Remove(indexPath))
	require.NoError(t, s3.catchUp())
	_, err = os.Stat(indexPath)
	require.NoError(t, err)
	row, ok := readJournal(t, s3)
	assert.True(t, ok)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, info.Size(), row.covered)

	// Deleting both indexPath and path while caughtUp leaves no empty index file.
	require.NoError(t, os.Remove(indexPath))
	require.NoError(t, os.Remove(path))
	_, err = s3.Get(t.Context(), rec.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrNotFound)
	assert.False(t, s3.caughtUp)
	_, err = os.Stat(indexPath)
	assert.ErrorIs(t, err, os.ErrNotExist)

	// withIndexOpen(false, ...) must fail with ErrNotExist without creating the file.
	err = s3.withIndexOpen(false, func(*sql.Tx) error { return nil })
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Stat(indexPath)
	assert.ErrorIs(t, err, os.ErrNotExist)

	// Verify the mode=rw URI query parameter prevents SQLite itself from creating
	// a missing file even if unlinked between OpenFile and sql.Open.
	uri := url.URL{Scheme: "file", Path: indexPath, RawQuery: "_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&mode=rw"}
	db, err := sql.Open("sqlite", uri.String())
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Begin()
	require.Error(t, err)
	_, statErr := os.Stat(indexPath)
	assert.ErrorIs(t, statErr, os.ErrNotExist)

	// Replacing the index with an empty file while caughtUp must not silently
	// create empty tables and report ErrNotFound.
	require.NoError(t, os.WriteFile(indexPath, nil, 0o600))
	s3.caughtUp = true
	_, err = s3.Get(t.Context(), rec.CapsuleID)
	require.Error(t, err)
	assert.NotErrorIs(t, err, artifact.ErrNotFound)
}

func TestPutIndexEntryLength(t *testing.T) {
	recNormal, pub := testutil.Record(t, "jsonl-len-normal")
	recTorn, pubTorn := testutil.Record(t, "jsonl-len-torn")
	trusted := []ed25519.PublicKey{pub, pubTorn}

	dir := t.TempDir()
	path := filepath.Join(dir, "artifacts.jsonl")
	s, err := New(path, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))

	preparedNormal, err := s.config.Prepare(recNormal)
	require.NoError(t, err)
	normalBytes, err := jsonv2.Marshal(preparedNormal)
	require.NoError(t, err)
	require.NoError(t, s.Put(t.Context(), recNormal))
	assert.Equal(t, indexEntry{offset: 0, length: int64(len(normalBytes))}, s.index[recNormal.CapsuleID])

	torn := `{"capsule_id":"partial"`
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = f.WriteString(torn)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	preparedTorn, err := s.config.Prepare(recTorn)
	require.NoError(t, err)
	tornBytes, err := jsonv2.Marshal(preparedTorn)
	require.NoError(t, err)
	wantOffset := int64(len(normalBytes) + 1 + len(torn) + 1)
	require.NoError(t, s.Put(t.Context(), recTorn))
	assert.Equal(t, indexEntry{offset: wantOffset, length: int64(len(tornBytes))}, s.index[recTorn.CapsuleID])

	disk, err := os.ReadFile(path)
	require.NoError(t, err)
	entry := s.index[recTorn.CapsuleID]
	assert.Equal(t, tornBytes, disk[entry.offset:entry.offset+entry.length])
	assert.Equal(t, byte('\n'), disk[entry.offset+entry.length])

	got, err := s.Get(t.Context(), recTorn.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, recTorn.Capsule, got.Capsule)
}

func BenchmarkIndexedCatchUp(b *testing.B) {
	const records = 1000
	var data bytes.Buffer
	for i := range records {
		fmt.Fprintf(&data, `{"capsule_id":"%064x","capsule":%q,"producer_envelope":%q,"artifacts":[]}`+"\n", i, strings.Repeat("A", 4000), strings.Repeat("B", 200))
	}
	dir := b.TempDir()
	path := filepath.Join(dir, "artifacts.jsonl")
	indexPath := filepath.Join(dir, "artifacts.index")
	require.NoError(b, os.WriteFile(path, data.Bytes(), 0o600))
	lastID := fmt.Sprintf("%064x", records-1)

	b.SetBytes(int64(data.Len()))
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		_ = os.Remove(indexPath)
		b.StartTimer()
		s, err := NewIndexed(path, indexPath, "bench", nil, artifact.AnySigner())
		require.NoError(b, err)
		_, ok, err := s.entryLocked(lastID)
		require.NoError(b, err)
		require.True(b, ok)
	}
}

func BenchmarkIndexedColdGet(b *testing.B) {
	const records = 100
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(b, err)
	identity, err := emit.NewEd25519SigningIdentity(priv)
	require.NoError(b, err)
	trusted := []ed25519.PublicKey{pub}

	dir := b.TempDir()
	path := filepath.Join(dir, "artifacts.jsonl")
	indexPath := filepath.Join(dir, "artifacts.index")
	writer, err := NewIndexed(path, indexPath, "bench-cold-get", trusted)
	require.NoError(b, err)
	require.NoError(b, writer.Init(b.Context()))

	var targetID string
	for i := range records {
		payload := json.RawMessage(fmt.Sprintf(`{"i":%d}`, i))
		sealed, err := emit.Seal(emit.SealInput{
			Capsule: emit.Input{
				ActionID:   fmt.Sprintf("bench-cold-%d", i),
				ActionType: emit.ActionTypeFYI,
				Operator:   "op",
				Developer:  "dev",
				Timestamp:  time.Date(2026, 9, 8, 1, 2, 3, 0, time.UTC),
			},
			Payload:  payload,
			Identity: identity,
		})
		require.NoError(b, err)
		rec := artifact.Record{
			CapsuleID:        sealed.CapsuleID,
			Capsule:          sealed.Payload,
			ProducerEnvelope: sealed.Envelope,
			Artifacts: []artifact.Artifact{
				{Name: "payload", Binding: artifact.PayloadDigest, Content: payload, State: artifact.Present},
			},
		}
		require.NoError(b, writer.Put(b.Context(), rec))
		if i == records/2 {
			targetID = rec.CapsuleID
		}
	}

	b.ReportAllocs()
	for b.Loop() {
		s, err := NewIndexed(path, indexPath, "bench-cold-get", trusted)
		require.NoError(b, err)
		_, err = s.Get(b.Context(), targetID)
		require.NoError(b, err)
	}
}

// Two readers of a stale index scan it in and leave it in place; neither
// deletes it for waiting on the other (capsule-evidence#1244).
func TestIndexedStaleReadersLeaveTheIndex(t *testing.T) {
	recs := make([]artifact.Record, 2)
	trusted := make([]ed25519.PublicKey, 2)
	for i := range recs {
		recs[i], trusted[i] = testutil.Record(t, fmt.Sprintf("jsonl-stale-readers-%d", i))
	}
	for range 20 {
		dir := t.TempDir()
		path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
		indexed, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, indexed.Init(t.Context()))
		require.NoError(t, indexed.Put(t.Context(), recs[0]))
		plain, err := New(path, "ns", trusted)
		require.NoError(t, err)
		require.NoError(t, plain.Put(t.Context(), recs[1])) // the index is now stale
		// A table only this index file has: it is gone if the file is replaced.
		require.NoError(t, indexed.withIndex(func(tx *sql.Tx) error {
			_, err := tx.Exec("CREATE TABLE marker (v INTEGER)")
			return err
		}))
		// Both readers meet a held write lock, so they contend for it.
		holder, err := sql.Open("sqlite", indexPath)
		require.NoError(t, err)
		holder.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = holder.Close() })
		_, err = holder.Exec("BEGIN IMMEDIATE")
		require.NoError(t, err)

		arrived := arrivals(t)
		var wait sync.WaitGroup
		for range 2 {
			reader, err := NewIndexed(path, indexPath, "ns", trusted)
			require.NoError(t, err)
			wait.Add(1)
			go func() {
				defer wait.Done()
				_, err := reader.Get(t.Context(), recs[1].CapsuleID)
				assert.NoError(t, err)
			}()
		}
		awaitArrivals(t, arrived, 2)
		_, err = holder.Exec("ROLLBACK")
		require.NoError(t, err)
		require.NoError(t, holder.Close())
		wait.Wait()
		requireMarker(t, indexed)
	}
}

// arrivals receives once for each time a store is about to wait for a lock.
func arrivals(t *testing.T) <-chan struct{} {
	t.Helper()
	arrived := make(chan struct{}, 16)
	waiting = func() { arrived <- struct{}{} }
	t.Cleanup(func() { waiting = func() {} })
	return arrived
}

// awaitArrivals waits for n arrivals, and fails rather than hang when a reader
// stopped before it got there. The hook is cleared once they have come.
func awaitArrivals(t *testing.T, arrived <-chan struct{}, n int) {
	t.Helper()
	for range n {
		select {
		case <-arrived:
		case <-time.After(4 * time.Second): // within the busy timeout
			t.Fatal("no reader came to wait for the lock")
		}
	}
	waiting = func() {}
}

func requireMarker(t *testing.T, s *Store) {
	t.Helper()
	require.NoError(t, s.withIndex(func(tx *sql.Tx) error {
		var count int
		return tx.QueryRow("SELECT COUNT(*) FROM marker").Scan(&count)
	}), "the index was replaced")
}

// A row that does not scan is damage, to a store that has read the index and to
// one that has not.
func TestIndexedRowThatDoesNotScanIsRebuilt(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-unscannable")
	trusted := []ed25519.PublicKey{pub}
	dir := t.TempDir()
	path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	writer, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	require.NoError(t, writer.Put(t.Context(), rec))
	warm, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, warm.catchUp())

	for _, name := range []string{"warm", "cold"} {
		for _, column := range []string{"length", "offset"} {
			t.Run(name+" "+column, func(t *testing.T) {
				reader := warm
				if name == "cold" {
					reader, err = NewIndexed(path, indexPath, "ns", trusted)
					require.NoError(t, err)
				}
				require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
					_, err := tx.Exec("UPDATE lines SET " + column + "='x'")
					return err
				}))
				_, err := reader.Get(t.Context(), rec.CapsuleID)
				require.NoError(t, err)
			})
		}
	}
}

// A reader that waited to replace an index another replaced returns what the
// new one says, a miss included, and keeps it.
func TestIndexedWaitingReplacerKeepsTheNewIndex(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-waiting-replacer")
	trusted := []ed25519.PublicKey{pub}
	spurious := strings.Repeat("1", 64)
	dir := t.TempDir()
	path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	writer, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	require.NoError(t, writer.Put(t.Context(), rec))
	require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO lines VALUES (?,1,1)", spurious)
		return err
	}))

	unlock, err := writer.lockReplacing()
	require.NoError(t, err)
	unlock = sync.OnceFunc(unlock)
	t.Cleanup(unlock)
	reader, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	arrived := arrivals(t)
	done := make(chan error, 1)
	go func() {
		_, err := reader.Get(t.Context(), spurious)
		done <- err
	}()
	// Its first lookup, then the replacement lock: it has seen the damage.
	awaitArrivals(t, arrived, 2)
	require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM lines WHERE capsule_id=?; CREATE TABLE marker (v INTEGER)", spurious)
		return err
	}))
	unlock()
	require.ErrorIs(t, <-done, artifact.ErrNotFound)
	requireMarker(t, writer)
}

// An index another connection holds past the busy timeout is an error, and
// the index is left as it was.
func TestIndexedBusyIndexIsLeftAlone(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-busy-index")
	trusted := []ed25519.PublicKey{pub}
	dir := t.TempDir()
	path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	writer, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	require.NoError(t, writer.Put(t.Context(), rec))
	before, err := os.Stat(indexPath)
	require.NoError(t, err)

	holder, err := sql.Open("sqlite", indexPath)
	require.NoError(t, err)
	defer holder.Close()
	holder.SetMaxOpenConns(1)
	_, err = holder.Exec("BEGIN EXCLUSIVE")
	require.NoError(t, err)

	reader, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	_, err = reader.Get(t.Context(), rec.CapsuleID)
	require.ErrorContains(t, err, "SQLITE_BUSY")
	_, err = holder.Exec("ROLLBACK")
	require.NoError(t, err)
	after, err := os.Stat(indexPath)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after))
	_, err = reader.Get(t.Context(), rec.CapsuleID)
	require.NoError(t, err)
}

// A journal that names a huge covered length is scanned again, not allocated.
func TestIndexedDamagedJournalSizesNothing(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-damaged-journal")
	trusted := []ed25519.PublicKey{pub}
	dir := t.TempDir()
	path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
	writer, err := NewIndexed(path, indexPath, "ns", trusted)
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	require.NoError(t, writer.Put(t.Context(), rec))
	// 64 MiB of unindexable lines, so that a span over the whole file is large.
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	filler := []byte(strings.Repeat("x", 60<<10-1) + "\n")
	const lines = 1100
	for range lines {
		_, err = file.Write(filler)
		require.NoError(t, err)
	}
	require.NoError(t, file.Close())
	info, err := os.Stat(path)
	require.NoError(t, err)

	t.Run("an entry over many lines", func(t *testing.T) {
		require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE lines SET offset=0, length=?", info.Size()-1)
			return err
		}))
		reader, err := NewIndexed(path, indexPath, "ns", trusted)
		require.NoError(t, err)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err = reader.Get(t.Context(), rec.CapsuleID)
		runtime.ReadMemStats(&after)
		require.NoError(t, err)
		assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(info.Size()/2))
	})
	for name, set := range map[string]string{
		"a huge span":  fmt.Sprintf("covered=%d, last_offset=0", info.Size()),
		"not a number": "covered='x'",
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, writer.withIndex(func(tx *sql.Tx) error {
				_, err := tx.Exec("UPDATE journal SET " + set)
				return err
			}))
			reader, err := NewIndexed(path, indexPath, "ns", trusted)
			require.NoError(t, err)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err = reader.Get(t.Context(), rec.CapsuleID)
			runtime.ReadMemStats(&after)
			require.NoError(t, err)
			if name == "a huge span" {
				assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(info.Size()/2))
			}
		})
	}
}

// A table with other columns is damage: the index is made again.
func TestIndexedAnotherSchemaIsReplaced(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-other-schema")
	trusted := []ed25519.PublicKey{pub}
	for name, schema := range map[string]string{
		"upper case":     "DROP TABLE lines; CREATE TABLE LINES (capsule_id TEXT PRIMARY KEY, offset INTEGER)",
		"two columns":    "DROP TABLE lines; CREATE TABLE lines (capsule_id TEXT PRIMARY KEY, offset INTEGER)",
		"other names":    "DROP TABLE journal; CREATE TABLE journal (a, b, c, d)",
		"no primary key": "DROP TABLE lines; CREATE TABLE lines (capsule_id TEXT, offset INTEGER NOT NULL, length INTEGER NOT NULL)",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, indexPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.index")
			writer, err := NewIndexed(path, indexPath, "ns", trusted)
			require.NoError(t, err)
			require.NoError(t, writer.Init(t.Context()))
			require.NoError(t, writer.Put(t.Context(), rec))
			db, err := sql.Open("sqlite", indexPath)
			require.NoError(t, err)
			_, err = db.Exec(schema)
			require.NoError(t, err)
			require.NoError(t, db.Close())

			reader, err := NewIndexed(path, indexPath, "ns", trusted)
			require.NoError(t, err)
			got, err := reader.Get(t.Context(), rec.CapsuleID)
			require.NoError(t, err)
			assert.Equal(t, rec.Capsule, got.Capsule)
		})
	}
}
