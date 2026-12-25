// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			_, err = reopened.Get(t.Context(), rec.CapsuleID)
			require.ErrorIs(t, err, artifact.ErrCorrupt)

			reopened2, err := NewIndexed(path, indexPath, "test-invalid-entry", trusted)
			require.NoError(t, err)
			require.ErrorIs(t, reopened2.Put(t.Context(), rec), artifact.ErrCorrupt)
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
