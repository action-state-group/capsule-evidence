// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func matchingDirEntries(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var matches []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			matches = append(matches, entry.Name())
		}
	}
	return matches
}

// TestTempCopyErrorsAndCleanup pins Dump and HandoverJSON's scratch-directory
// prefixes, error paths, cleanup of temporary copies, and non-mutation of the
// original shelf.
func TestTempCopyErrorsAndCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("scratch prefixes on MkdirTemp failure", func(t *testing.T) {
		dir := t.TempDir()
		notDir := filepath.Join(dir, "not-a-dir")
		require.NoError(t, os.WriteFile(notDir, nil, 0o600))
		t.Setenv("TMPDIR", notDir)

		for _, tc := range []struct {
			name   string
			prefix string
			fn     func(context.Context, string) ([]byte, error)
		}{
			{"Dump", `^shelf-dump-\d+$`, Dump},
			{"HandoverJSON", `^shelf-handover-\d+$`, HandoverJSON},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out, err := tc.fn(ctx, dir)
				require.Nil(t, out)
				var pathErr *fs.PathError
				require.ErrorAs(t, err, &pathErr)
				require.Regexp(t, tc.prefix, filepath.Base(pathErr.Path))
			})
		}
	})

	t.Run("missing shelf fails and removes scratch directory", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		missing := filepath.Join(t.TempDir(), "missing")

		out, err := Dump(ctx, missing)
		require.Nil(t, out)
		require.Error(t, err)
		assert.Empty(t, matchingDirEntries(t, tmp, "shelf-dump-"))

		out, err = HandoverJSON(ctx, missing)
		require.Nil(t, out)
		require.Error(t, err)
		assert.Empty(t, matchingDirEntries(t, tmp, "shelf-handover-"))
	})

	t.Run("HandoverJSON fails on v1 shelf without modifying it or leaking scratch", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))

		out, err := HandoverJSON(ctx, dir)
		require.Nil(t, out)
		require.Error(t, err)
		assert.Empty(t, matchingDirEntries(t, tmp, "shelf-handover-"))

		// Original shelf is unlocked and unchanged.
		got, err := Dump(ctx, dir)
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join(vectorDir, "after-write.json"))
		require.NoError(t, err)
		assert.Equal(t, string(want), string(got))
	})

	t.Run("HandoverJSON leaves migrated shelf unchanged across calls", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		require.NoError(t, Continue(ctx, dir))
		require.NoError(t, Migrate(ctx, dir))

		first, err := HandoverJSON(ctx, dir)
		require.NoError(t, err)
		second, err := HandoverJSON(ctx, dir)
		require.NoError(t, err)
		assert.Equal(t, string(first), string(second))
		assert.Empty(t, matchingDirEntries(t, tmp, "shelf-handover-"))
	})
}

// TestPruneSkipsUnwitnessedAndStampTicks pins that checkIndex skips
// unwitnessed tree ticks while both checkIndex and checkSuperseded skip stamp
// ticks and propagate cadence.Get errors.
func TestPruneSkipsUnwitnessedAndStampTicks(t *testing.T) {
	ctx := context.Background()

	t.Run("unwitnessed tree tick without index row passes", func(t *testing.T) {
		dir := t.TempDir()
		e, err := open(ctx, filepath.Join(dir, FileName), "evidencebook shelf vectors/prune", Start)
		require.NoError(t, err)
		released := false
		t.Cleanup(func() {
			if !released {
				_ = e.release()
			}
		})
		require.NoError(t, e.appendHost(ctx, 1))
		first, err := e.tick(ctx)
		require.NoError(t, err)
		require.NoError(t, e.witness(ctx, first))
		// Second checkpoint is newer and left unwitnessed so cadence_witnessed
		// has no row for it; checkIndex must skip it.
		require.NoError(t, e.appendHost(ctx, 2))
		_, err = e.tick(ctx)
		require.NoError(t, err)
		released = true
		require.NoError(t, e.release())

		in, err := PruningInEffect(ctx, dir)
		require.NoError(t, err)
		assert.True(t, in)
	})

	t.Run("migrated shelf with stamp ticks passes", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		require.NoError(t, Continue(ctx, dir))
		require.NoError(t, Migrate(ctx, dir))

		in, err := PruningInEffect(ctx, dir)
		require.NoError(t, err)
		assert.True(t, in)
	})

	t.Run("corrupt tick row fails checkIndex and checkSuperseded", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		require.NoError(t, Continue(ctx, dir))

		db, err := openDB(filepath.Join(dir, FileName))
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `UPDATE cadence_ticks SET leaves = '{' WHERE tick = 1`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		_, err = PruningInEffect(ctx, dir)
		require.ErrorIs(t, err, store.ErrCorrupt)
	})
}

// TestPlantErrorsAndRelease pins PlantTick, PlantMigration, and
// PlantMigrationCheckpointed error paths, scratch-directory prefixes, cleanup,
// and shelf release.
func TestPlantErrorsAndRelease(t *testing.T) {
	ctx := context.Background()

	t.Run("plant scratch prefix on MkdirTemp failure", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "not-a-dir")
		require.NoError(t, os.WriteFile(notDir, nil, 0o600))

		for _, tc := range []struct {
			name string
			fn   func(context.Context, string) error
		}{
			{"PlantMigration", func(ctx context.Context, dir string) error { return PlantMigration(ctx, dir, 2) }},
			{"PlantMigrationCheckpointed", PlantMigrationCheckpointed},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.fn(ctx, notDir)
				var pathErr *fs.PathError
				require.ErrorAs(t, err, &pathErr)
				require.Regexp(t, `^plant-\d+$`, filepath.Base(pathErr.Path))
			})
		}
	})

	t.Run("PlantMigration and PlantMigrationCheckpointed fail cleanly on migrated shelf", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fn   func(context.Context, string) error
		}{
			{"PlantMigration", func(ctx context.Context, dir string) error { return PlantMigration(ctx, dir, 2) }},
			{"PlantMigrationCheckpointed", PlantMigrationCheckpointed},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				require.NoError(t, Write(ctx, dir))
				require.NoError(t, Continue(ctx, dir))
				require.NoError(t, Migrate(ctx, dir))

				err := tc.fn(ctx, dir)
				require.Error(t, err)
				assert.Empty(t, matchingDirEntries(t, dir, "plant-"))

				// Shelf remains unlocked and readable.
				_, err = Dump(ctx, dir)
				require.NoError(t, err)
			})
		}
	})

	t.Run("PlantTick fails cleanly on corrupt tick and releases locks and scratch", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		require.NoError(t, Continue(ctx, dir))

		db, err := openDB(filepath.Join(dir, FileName))
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `UPDATE cadence_ticks SET leaves = '{' WHERE tick = (SELECT MAX(tick) FROM cadence_ticks)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		err = PlantTick(ctx, dir)
		require.ErrorIs(t, err, store.ErrCorrupt)
		assert.Empty(t, matchingDirEntries(t, dir, "plant-"))

		// Writer lock on the original shelf was released.
		release, err := Hold(ctx, dir)
		require.NoError(t, err)
		require.NoError(t, release())
	})

	t.Run("PlantTick fails cleanly when cancelled", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		cancelled, cancel := context.WithCancel(ctx)
		cancel()

		err := PlantTick(cancelled, dir)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, matchingDirEntries(t, dir, "plant-"))

		release, err := Hold(ctx, dir)
		require.NoError(t, err)
		require.NoError(t, release())
	})
}
