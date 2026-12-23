// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unloadedSafe are the exported Book methods that answer without the history:
// they read the size, the last record, the index or the store.
var unloadedSafe = []string{
	// Writes and lookups by id or index.
	"Append", "AppendAt", "AppendCapsule", "Acknowledge", "Rebut", "Get", "Sealed", "Query", "QueryCommitted",
	// The size, the last record or the store.
	"Size", "Closed", "Info", "IndexState", "Checkpoints", "Release",
	// Through checkpointAtLocked, a subject record's admission or another
	// method that loads.
	"Checkpoint", "CheckpointAt", "SealSubjectRoot", "RequestSent", "SealResult",
	// No history read.
	"TimeMarkerFor", "RegisterDerivation",
}

// Every other exported method of Book loads the history first, so none
// answers from a book that holds none of it.
func TestExportedBookMethodsLoadTheHistory(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok || f.Recv == nil || !f.Name.IsExported() || slices.Contains(unloadedSafe, f.Name.Name) {
				continue
			}
			star, ok := f.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if ident, ok := star.X.(*ast.Ident); !ok || ident.Name != "Book" {
				continue
			}
			var loads bool
			ast.Inspect(f.Body, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && (s.Sel.Name == "load" || s.Sel.Name == "loadLocked") {
					loads = true
				}
				return true
			})
			assert.True(t, loads, "%s: Book.%s does not load the history", name, f.Name.Name)
		}
	}
}

// indexedConfig is f.config over the indexed store and log. It does not call
// f.config, whose store reads the whole journal.
func indexedConfig(t *testing.T, f *bookFixture) Config {
	t.Helper()
	records, err := OpenIndexedFileStore(filepath.Join(f.dir, "records"))
	require.NoError(t, err)
	substrate, err := OpenCLLIndexed(filepath.Join(f.dir, "cll.jsonl"), filepath.Join(f.dir, "cll.index"), f.id+"-log", seededKey(f.seed+100))
	require.NoError(t, err)
	signer, err := NewEd25519Signer(seededKey(f.seed))
	require.NoError(t, err)
	originals, err := OpenOriginalsFileIndexed(context.Background(), filepath.Join(f.dir, "originals.jsonl"), filepath.Join(f.dir, "originals.index"), "book", []ed25519.PublicKey{signer.PublicKey()})
	require.NoError(t, err)
	return Config{BookID: f.id, Operator: f.id + "-operator", Store: records, Substrate: substrate, Originals: originals, Signer: signer, Now: f.clock.Now,
		Responder: ResponderPolicy{RefusalPolicy: RefusalPolicySpecific}}
}

func openIndexed(t *testing.T, f *bookFixture) *Book {
	t.Helper()
	book, err := Open(context.Background(), indexedConfig(t, f))
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	return book
}

func eagerRecords(t *testing.T, f *bookFixture) []Record {
	t.Helper()
	book := f.open(t)
	defer func() { require.NoError(t, book.Release()) }()
	require.NoError(t, book.load(context.Background()))
	return book.logLocked()
}

func TestIndexedBookReopensWithoutItsHistory(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed", 7)
	book := openIndexed(t, f)
	first := mustAppend(t, book, observation("s1", "a"))
	second := mustAppend(t, book, observation("s2", "b"))
	_, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	size := book.Size()
	assert.GreaterOrEqual(t, size, uint64(2))
	got, err := book.Get(ctx, first.RecordID)
	require.NoError(t, err)
	assert.Equal(t, first, got)
	found, err := book.Query(ctx, Filter{SubjectRef: "s2"})
	require.NoError(t, err)
	assert.Equal(t, []Record{second}, found)
	_, err = book.Get(ctx, strings.Repeat("0", 64))
	require.ErrorIs(t, err, ErrNotFound)
	third := mustAppend(t, book, observation("s1", "c"))
	require.NotNil(t, book.unloaded, "an append and a lookup need no history")
	sealed, err := book.Sealed(ctx, third.RecordID)
	require.NoError(t, err)
	assert.Equal(t, third.Seq, sealed.Seq)
	require.NoError(t, book.Release())

	// What another open reads is what was written.
	all := eagerRecords(t, f)
	assert.Len(t, all, int(size)+1)
	assert.Equal(t, third, all[len(all)-1])
	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	// The first use of the history loads all of it.
	_, err = book.Checkpoint(ctx)
	require.NoError(t, err)
	require.Nil(t, book.unloaded)
	require.NoError(t, book.Release())
	assert.Equal(t, all, eagerRecords(t, f)[:len(all)])
}

// A store written without the index, or by another book, is recovered in full.
func TestIndexedBookRecoversWhenTheIndexDoesNotDescribeIt(t *testing.T) {
	f := newFixture(t, "indexed-stale", 9)
	book := openIndexed(t, f)
	mustAppend(t, book, observation("s", "a"))
	require.NoError(t, book.Release())

	plain := f.open(t)
	mustAppend(t, plain, observation("s", "b"))
	require.NoError(t, plain.Release())

	book = openIndexed(t, f)
	assert.Nil(t, book.unloaded)
	assert.Equal(t, uint64(2), book.Size())
	require.NoError(t, book.Release())

	other := indexedConfig(t, f)
	other.BookID = "another"
	_, err := Open(context.Background(), other)
	require.ErrorIs(t, err, ErrCorrupt)
}

// A record that does not verify is refused when read, not at open.
func TestIndexedBookChecksARecordWhenItReadsIt(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-tamper", 11)
	book := openIndexed(t, f)
	first := mustAppend(t, book, observation("s", "a"))
	mustAppend(t, book, observation("s", "b"))
	require.NoError(t, book.Release())

	path := filepath.Join(f.dir, "records", "records.jsonl")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	// The same length, in a line that is not the last.
	require.NoError(t, os.WriteFile(path, bytes.Replace(data, []byte(`"observation"`), []byte(`"observatiom"`), 1), 0o600))

	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	_, err = book.Get(ctx, first.RecordID)
	require.ErrorIs(t, err, ErrCorrupt)
	_, err = book.Sealed(ctx, first.RecordID)
	require.ErrorIs(t, err, ErrCorrupt)
	_, err = book.Query(ctx, Filter{SubjectRef: "s"})
	require.ErrorIs(t, err, ErrCorrupt)
	_, err = book.Checkpoint(ctx)
	require.ErrorIs(t, err, ErrCorrupt)
	require.NotNil(t, book.unloaded)
	_, err = book.Bundle(ctx, BundleRequest{})
	require.ErrorIs(t, err, ErrCorrupt)
}

// A changed last line, or a shorter journal, is never partly trusted.
func TestIndexedStoreRebuildsOnAChangedBoundary(t *testing.T) {
	for name, damage := range map[string]func([]byte) []byte{
		"last line replaced": func(data []byte) []byte {
			i := bytes.LastIndex(data, []byte(`"observation"`))
			return append(append(append([]byte{}, data[:i]...), `"observatiom"`...), data[i+len(`"observation"`):]...)
		},
		"truncated": func(data []byte) []byte { return data[:bytes.LastIndexByte(data[:len(data)-1], '\n')+1] },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "indexed-boundary", 13)
			book := openIndexed(t, f)
			mustAppend(t, book, observation("s", "a"))
			mustAppend(t, book, observation("s", "b"))
			require.NoError(t, book.Release())
			path := filepath.Join(f.dir, "records", "records.jsonl")
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, damage(data), 0o600))
			cfg := indexedConfig(t, f)
			_, err = Open(context.Background(), cfg)
			require.ErrorIs(t, err, ErrCorrupt)
			require.NoError(t, cfg.Store.Release())
			require.NoError(t, cfg.Substrate.Release())
		})
	}
}

func TestIndexedBookAdmitsSubjectMembersUnloaded(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-subject", 15)
	book := openIndexed(t, f)
	root, err := book.SealSubjectRoot(ctx, SubjectRootStatement{SubjectKind: "patient", SubjectID: "patient-1", Membership: MembershipLog}, Entry{})
	require.NoError(t, err)
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	mustAppend(t, book, observation("s", "a"))
	require.NotNil(t, book.unloaded)
	_, err = book.CloseSubject(ctx, root.RecordID)
	require.NoError(t, err)
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	_, err = book.Append(ctx, observation("s", "late"))
	require.ErrorIs(t, err, ErrInvalid)
}

func TestIndexedStoreKeepsOneCheckpointPerID(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := OpenIndexedFileStore(dir)
	require.NoError(t, err)
	require.NoError(t, store.PutCheckpoint(ctx, Checkpoint{ID: "a", Statement: []byte("1")}))
	require.NoError(t, store.PutCheckpoint(ctx, Checkpoint{ID: "b"}))
	require.NoError(t, store.Release())
	for range 2 {
		store, err = OpenIndexedFileStore(dir)
		require.NoError(t, err)
		require.NoError(t, store.PutCheckpoint(ctx, Checkpoint{ID: "a", Statement: []byte("2")}))
		require.NoError(t, store.PutCheckpoint(ctx, Checkpoint{ID: "c"}))
		held, err := store.Checkpoints(ctx)
		require.NoError(t, err)
		ids := []string{}
		for _, cp := range held {
			ids = append(ids, cp.ID)
		}
		assert.Equal(t, []string{"a", "b", "c"}, ids)
		require.NoError(t, store.Release())
		require.NoError(t, os.Remove(filepath.Join(dir, openIndexName)))
	}
}
