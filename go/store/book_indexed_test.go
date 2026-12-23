// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
			if !ok || !f.Name.IsExported() || slices.Contains(unloadedSafe, f.Name.Name) {
				continue
			}
			// Its receiver, or a parameter.
			params := f.Type.Params.List
			if f.Recv != nil {
				params = append(slices.Clone(f.Recv.List), params...)
			}
			takesBook := slices.ContainsFunc(params, func(p *ast.Field) bool {
				star, ok := p.Type.(*ast.StarExpr)
				if !ok {
					return false
				}
				ident, ok := star.X.(*ast.Ident)
				return ok && ident.Name == "Book"
			})
			if !takesBook {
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

// failingLog fails the next append.
type failingLog struct {
	Substrate
	fail bool
}

func (l *failingLog) Append(ctx context.Context, id string, at time.Time) (uint64, error) {
	if l.fail {
		l.fail = false
		return 0, errors.New("log unavailable")
	}
	return l.Substrate.Append(ctx, id, at)
}

// A record stored and not yet logged is neither answered nor admitted twice.
func TestIndexedBookPendingRecord(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-pending", 25)
	require.NoError(t, openIndexed(t, f).Release())
	cfg := indexedConfig(t, f)
	log := &failingLog{Substrate: cfg.Substrate}
	cfg.Substrate = log
	book, err := Open(ctx, cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, book.Release()) }()
	require.NotNil(t, book.unloaded)

	log.fail = true
	_, err = book.Append(ctx, observation("s", "a"))
	require.Error(t, err)
	require.NotNil(t, book.pending)
	record := *book.pending
	_, err = book.Get(ctx, record.RecordID)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = book.Sealed(ctx, record.RecordID)
	require.ErrorIs(t, err, ErrNotFound)

	_, err = book.Checkpoint(ctx)
	require.NoError(t, err)
	next := mustAppend(t, book, observation("s", "b"))
	held := 0
	for _, r := range book.logLocked() {
		if r.RecordID == record.RecordID {
			held++
		}
	}
	assert.Equal(t, 1, held)
	assert.Equal(t, book.Size(), next.Seq)
}

// A line written and not indexed stops the handle, so no number is reused.
func TestIndexedStoreStopsAfterAnIndexFailure(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-broken", 27)
	book := openIndexed(t, f)
	mustAppend(t, book, observation("s", "a"))
	_, err := book.index_.db.ExecContext(ctx, "CREATE TRIGGER t BEFORE INSERT ON positions BEGIN SELECT RAISE(ABORT,'full'); END")
	require.NoError(t, err)
	_, err = book.Append(ctx, observation("s", "b"))
	require.ErrorContains(t, err, "behind its journal")
	_, err = book.Append(ctx, observation("s", "c"))
	require.ErrorContains(t, err, "behind its journal")
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	assert.Equal(t, uint64(2), book.Size())
}

// A subject close that missed the saved state is not forgotten.
func TestIndexedBookKeepsACloseThatWasNotSaved(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-stale-close", 29)
	book := openIndexed(t, f)
	root, err := book.SealSubjectRoot(ctx, SubjectRootStatement{SubjectKind: "patient", SubjectID: "p", Membership: MembershipLog}, Entry{})
	require.NoError(t, err)
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	_, err = book.CloseSubject(ctx, root.RecordID)
	require.NoError(t, err)
	// As after a failed save: the state is one record behind.
	_, err = book.index_.db.ExecContext(ctx, "UPDATE book SET size=size-1; UPDATE subjects SET close_id=''")
	require.NoError(t, err)
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	require.Nil(t, book.unloaded)
	_, err = book.Append(ctx, observation("s", "late"))
	require.ErrorIs(t, err, ErrInvalid)
}

// A failed save is repaired by the next write of a loaded book.
func TestIndexedLoadedBookRepairsAFailedSave(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-repair", 33)
	book := openIndexed(t, f)
	mustAppend(t, book, observation("s", "a"))
	require.NoError(t, book.load(ctx))
	_, err := book.index_.db.ExecContext(ctx, "CREATE TRIGGER t BEFORE UPDATE ON book BEGIN SELECT RAISE(ABORT,'full'); END")
	require.NoError(t, err)
	_, err = book.Append(ctx, observation("s", "b"))
	require.Error(t, err)
	mustAppend(t, book, observation("s", "c"))
	require.NoError(t, book.Release())

	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	found, err := book.Query(ctx, Filter{SubjectRef: "s"})
	require.NoError(t, err)
	assert.Len(t, found, 3)
}
