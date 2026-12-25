// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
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
