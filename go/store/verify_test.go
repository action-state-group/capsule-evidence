// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// snapshot is every file's path, mode and bytes.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = info.Mode().String() + string(data)
		return err
	}))
	return out
}

func TestVerifyNamesTheFirstFailureAndChangesNothing(t *testing.T) {
	edit := func(t *testing.T, path string, change func(string) string) {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, []byte(change(string(data))), 0o600))
	}
	records := func(f *bookFixture) string { return filepath.Join(f.dir, "records", "records.jsonl") }
	for name, c := range map[string]struct {
		damage func(*testing.T, *bookFixture)
		want   string
	}{
		"clean": {func(*testing.T, *bookFixture) {}, ""},
		"corrupt record": {func(t *testing.T, f *bookFixture) {
			edit(t, records(f), func(s string) string { return strings.Replace(s, `"observation"`, `"observatiom"`, 1) })
		}, "record 1 ("},
		"torn line": {func(t *testing.T, f *bookFixture) { appendRaw(t, records(f), `{"seq":3`) }, "records.jsonl line 3 is torn"},
		"record not in the log": {func(t *testing.T, f *bookFixture) {
			log, err := os.ReadFile(filepath.Join(f.dir, "cll.jsonl"))
			require.NoError(t, err)
			book := f.open(t)
			mustAppend(t, book, observation("s", "c"))
			require.NoError(t, book.Release())
			require.NoError(t, os.WriteFile(filepath.Join(f.dir, "cll.jsonl"), log, 0o600))
		}, "is not in the log"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, "verify", 17)
			book := f.open(t)
			mustAppend(t, book, observation("s", "a"))
			mustAppend(t, book, observation("s", "b"))
			require.NoError(t, book.Release())
			c.damage(t, f)

			// The configuration's own store would repair a torn line.
			signer, err := NewEd25519Signer(seededKey(f.seed))
			require.NoError(t, err)
			substrate, err := OpenCLL(filepath.Join(f.dir, "cll.jsonl"), f.id+"-log", seededKey(f.seed+100))
			require.NoError(t, err)
			defer func() { require.NoError(t, substrate.Release()) }()
			originals, err := OpenOriginalsFile(ctx, filepath.Join(f.dir, "originals.jsonl"), "book", signer.PublicKey())
			require.NoError(t, err)
			before := snapshot(t, f.dir)

			err = Verify(ctx, filepath.Join(f.dir, "records"), Config{BookID: f.id, Operator: f.id + "-operator", Substrate: substrate, Originals: originals, Signer: signer})
			if c.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrCorrupt)
				assert.Contains(t, err.Error(), c.want)
			}
			assert.Equal(t, before, snapshot(t, f.dir))
		})
	}
}

// Opening an indexed store and writing to it reads none of the earlier lines:
// with every one of them overwritten, both still succeed, and Verify fails.
func TestIndexedWriteReadsNoEarlierLine(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-bounded", 19)
	book := openIndexed(t, f)
	for range 50 {
		mustAppend(t, book, observation("s", "a"))
	}
	require.NoError(t, book.Release())

	for _, path := range []string{filepath.Join(f.dir, "records", "records.jsonl"), filepath.Join(f.dir, "cll.jsonl")} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		lines := strings.SplitAfter(string(data), "\n")
		// The last line, which open checks, and the log's header stay.
		for i := 1; i < len(lines)-2; i++ {
			lines[i] = strings.Repeat("x", len(lines[i])-1) + "\n"
		}
		require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600))
	}
	book = openIndexed(t, f)
	require.NotNil(t, book.unloaded)
	mustAppend(t, book, observation("s", "b"))
	_, err := book.Checkpoint(ctx)
	require.ErrorIs(t, err, ErrCorrupt)
}

// A record changed on disk after the book loaded is not exported.
func TestExportRefusesARecordChangedAfterLoad(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "indexed-export", 23)
	book := openIndexed(t, f)
	first := mustAppend(t, book, observation("s", "a"))
	mustAppend(t, book, observation("s", "b"))
	req := BundleRequest{Root: first.RecordID}
	_, err := book.Bundle(ctx, req)
	require.NoError(t, err)

	path := filepath.Join(f.dir, "records", "records.jsonl")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(data), `"observation"`, `"observatiom"`, 1)), 0o600))
	_, err = book.Bundle(ctx, req)
	require.ErrorIs(t, err, ErrCorrupt)
}

func TestVerifyRefusesAnIndexedStoreAndAMissingOriginal(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "verify-indexed", 31)
	book := openIndexed(t, f)
	record := mustAppend(t, book, observation("s", "a"))
	require.NoError(t, book.Release())

	cfg := indexedConfig(t, f)
	dir := filepath.Join(f.dir, "records")
	require.ErrorIs(t, Verify(ctx, dir, cfg), ErrInvalid)
	require.NoError(t, cfg.Store.Release())
	require.NoError(t, cfg.Substrate.Release())

	substrate, err := OpenCLL(filepath.Join(f.dir, "cll.jsonl"), f.id+"-log", seededKey(f.seed+100))
	require.NoError(t, err)
	defer func() { require.NoError(t, substrate.Release()) }()
	cfg.Substrate = substrate
	require.ErrorIs(t, Verify(ctx, dir, cfg), ErrInvalid)

	// A record the book says it holds, with its original gone.
	path := filepath.Join(f.dir, "originals.jsonl")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	cfg.Originals, err = OpenOriginalsFile(ctx, path, "book", cfg.Signer.PublicKey())
	require.NoError(t, err)
	err = Verify(ctx, dir, cfg)
	require.ErrorIs(t, err, ErrCorrupt)
	assert.Contains(t, err.Error(), record.RecordID)
}
