// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJSONLInitSyncsFileAndDirectoryOnCreate(t *testing.T) {
	_, pub := testutil.Record(t, "jsonl-sync-init")
	dir := t.TempDir()
	evalDir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	path := filepath.Join(dir, "artifacts.jsonl")
	s, err := New(path, "test-sync-init", []ed25519.PublicKey{pub})
	require.NoError(t, err)

	var events []string
	s.syncFile = func(f *os.File) error {
		events = append(events, "file:"+filepath.Clean(f.Name()))
		return f.Sync()
	}
	s.syncDir = func(d string) error {
		events = append(events, "dir:"+filepath.Clean(d))
		return syncDir(d)
	}

	require.NoError(t, s.Init(t.Context()))
	assert.Equal(t, []string{"file:" + filepath.Clean(path), "dir:" + filepath.Clean(evalDir)}, events)

	// Calling Init on an already-created file is a no-op and does not sync.
	events = nil
	require.NoError(t, s.Init(t.Context()))
	assert.Empty(t, events)
}

func TestJSONLInitReturnsSyncErrors(t *testing.T) {
	t.Run("file sync fails", func(t *testing.T) {
		_, pub := testutil.Record(t, "jsonl-sync-init-ferr")
		dir := t.TempDir()
		path := filepath.Join(dir, "artifacts.jsonl")
		s, err := New(path, "test-sync-init-ferr", []ed25519.PublicKey{pub})
		require.NoError(t, err)

		want := errors.New("injected init file sync failure")
		dirSynced := false
		s.syncFile = func(*os.File) error { return want }
		s.syncDir = func(string) error { dirSynced = true; return nil }

		err = s.Init(t.Context())
		require.ErrorIs(t, err, want)
		assert.False(t, dirSynced, "dir sync must not run when file sync fails")
		_, statErr := os.Stat(path)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "unsynced empty file must be removed on file sync failure")

		// Clearing the fault and retrying Init must create and sync both file and dir.
		var events []string
		s.syncFile = func(f *os.File) error {
			events = append(events, "file")
			return f.Sync()
		}
		s.syncDir = func(d string) error {
			events = append(events, "dir")
			return syncDir(d)
		}
		require.NoError(t, s.Init(t.Context()))
		assert.Equal(t, []string{"file", "dir"}, events)
	})

	t.Run("dir sync fails", func(t *testing.T) {
		_, pub := testutil.Record(t, "jsonl-sync-init-derr")
		dir := t.TempDir()
		path := filepath.Join(dir, "artifacts.jsonl")
		s, err := New(path, "test-sync-init-derr", []ed25519.PublicKey{pub})
		require.NoError(t, err)

		want := errors.New("injected init dir sync failure")
		fileSynced := false
		s.syncFile = func(f *os.File) error { fileSynced = true; return f.Sync() }
		s.syncDir = func(string) error { return want }

		err = s.Init(t.Context())
		require.ErrorIs(t, err, want)
		assert.True(t, fileSynced, "file sync must run before dir sync")
		_, statErr := os.Stat(path)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "unsynced empty file must be removed on dir sync failure")

		// Retrying Init after clearing the fault must not treat the file as already initialized.
		var events []string
		s.syncFile = func(f *os.File) error {
			events = append(events, "file")
			return f.Sync()
		}
		s.syncDir = func(d string) error {
			events = append(events, "dir")
			return syncDir(d)
		}
		require.NoError(t, s.Init(t.Context()))
		assert.Equal(t, []string{"file", "dir"}, events)
	})
}

func TestJSONLPutSyncsFileOnly(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-sync-put")
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	s, err := New(path, "test-sync-put", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))

	var events []string
	s.syncFile = func(f *os.File) error {
		events = append(events, "file:"+filepath.Clean(f.Name()))
		return f.Sync()
	}
	s.syncDir = func(d string) error {
		events = append(events, "dir:"+filepath.Clean(d))
		return syncDir(d)
	}

	require.NoError(t, s.Put(t.Context(), rec))
	assert.Equal(t, []string{"file:" + filepath.Clean(path)}, events)

	// Byte-identical retry appends no bytes, still syncs the file (not the dir),
	// and surfaces a sync failure.
	beforeRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	events = nil
	require.NoError(t, s.Put(t.Context(), rec))
	assert.Equal(t, []string{"file:" + filepath.Clean(path)}, events)
	afterRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, beforeRaw, afterRaw)

	want := errors.New("injected retry sync failure")
	s.syncFile = func(*os.File) error { return want }
	require.ErrorIs(t, s.Put(t.Context(), rec), want)
}

func TestJSONLPutReturnsSyncErrorAndRollsBack(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-sync-put-err")
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	s, err := New(path, "test-sync-put-err", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))

	// Seed a torn tail so we also prove rollback restores the pre-Put offset.
	torn := []byte(`{"capsule_id":`)
	require.NoError(t, os.WriteFile(path, torn, 0o644))

	want := errors.New("injected put sync failure")
	s.syncFile = func(*os.File) error { return want }
	err = s.Put(t.Context(), rec)
	require.ErrorIs(t, err, want)

	// Record must not appear in memory or on disk after a failed sync.
	_, err = s.Get(t.Context(), rec.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrNotFound)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, torn, raw)

	reopened, err := New(path, "test-sync-put-err", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	_, err = reopened.Get(t.Context(), rec.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrNotFound)

	// Retry once sync succeeds again.
	s.syncFile = nil
	require.NoError(t, s.Put(t.Context(), rec))
	got, err := s.Get(t.Context(), rec.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, rec.CapsuleID, got.CapsuleID)
}

func TestJSONLPutKeepsIndexConsistentOnPostSyncCloseError(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-sync-put-close-err")
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	s, err := New(path, "test-sync-put-close-err", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))

	// Sync succeeds (bytes are durable), then closing f early forces Put's
	// explicit f.Close() to return os.ErrClosed.
	s.syncFile = func(f *os.File) error {
		if err := f.Sync(); err != nil {
			return err
		}
		return f.Close()
	}
	err = s.Put(t.Context(), rec)
	require.ErrorIs(t, err, os.ErrClosed)

	// In-memory index must still match the durably synced line on disk.
	s.syncFile = nil
	got, err := s.Get(t.Context(), rec.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, rec.CapsuleID, got.CapsuleID)

	// Idempotent retry must succeed without appending a duplicate line.
	beforeRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, s.Put(t.Context(), rec))
	afterRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, beforeRaw, afterRaw)

	// Conflicting Put with same capsule ID must still return ErrConflict.
	conflict := rec
	conflict.Artifacts = append([]artifact.Artifact(nil), rec.Artifacts...)
	conflict.Artifacts[2].Content = []byte("conflicting bytes")
	require.ErrorIs(t, s.Put(t.Context(), conflict), artifact.ErrConflict)
}

func TestJSONLPutIndexesLineWhenSyncAndTruncateBothFail(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-sync-put-trunc-err")
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	s, err := New(path, "test-sync-put-trunc-err", []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))

	// Closing f inside syncFile makes the rollback f.Truncate fail with os.ErrClosed,
	// leaving the written line on disk.
	want := errors.New("injected sync failure before failed truncate")
	s.syncFile = func(f *os.File) error {
		_ = f.Close()
		return want
	}
	err = s.Put(t.Context(), rec)
	require.ErrorIs(t, err, want)
	require.ErrorIs(t, err, os.ErrClosed)

	// Because the line remains on disk and was indexed, a conflicting Put fails
	// with ErrConflict and an idempotent retry syncs the file without duplicating it.
	var synced bool
	s.syncFile = func(f *os.File) error {
		synced = true
		return f.Sync()
	}
	conflict := rec
	conflict.Artifacts = append([]artifact.Artifact(nil), rec.Artifacts...)
	conflict.Artifacts[2].Content = []byte("conflicting bytes")
	require.ErrorIs(t, s.Put(t.Context(), conflict), artifact.ErrConflict)

	beforeRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, s.Put(t.Context(), rec))
	assert.True(t, synced, "idempotent retry must sync the previously unsynced line")
	afterRaw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, beforeRaw, afterRaw)
}

func TestJSONLPurgeSyncsTempFileBeforeRenameAndDirAfterRename(t *testing.T) {
	recA, pubA := testutil.Record(t, "jsonl-sync-purge-a")
	recB, pubB := testutil.Record(t, "jsonl-sync-purge-b")
	dir := t.TempDir()
	evalDir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	path := filepath.Join(dir, "artifacts.jsonl")
	s, err := New(path, "test-sync-purge", []ed25519.PublicKey{pubA, pubB})
	require.NoError(t, err)
	require.NoError(t, s.Init(t.Context()))
	require.NoError(t, s.Put(t.Context(), recA))
	require.NoError(t, s.Put(t.Context(), recB))

	var events []string
	var sawTempName string
	s.syncFile = func(f *os.File) error {
		sawTempName = filepath.Clean(f.Name())
		events = append(events, "file")
		// Temp file must already be flushed and synced before rename: temp holds
		// the purged record while target still has recA Present.
		assert.NotEqual(t, filepath.Clean(path), sawTempName)
		assert.Equal(t, filepath.Clean(evalDir), filepath.Dir(sawTempName))
		tmpRaw, tmpErr := os.ReadFile(sawTempName)
		require.NoError(t, tmpErr)
		assert.Contains(t, string(tmpRaw), `"purged"`, "temp file must be flushed before sync")
		raw, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		assert.NotContains(t, string(raw), `"purged"`, "target file must not be renamed before temp file sync")
		return f.Sync()
	}
	s.syncDir = func(d string) error {
		events = append(events, "dir:"+filepath.Clean(d))
		// Directory must be synced after rename: target already has recA Purged.
		raw, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		assert.Contains(t, string(raw), `"purged"`, "target file must already be renamed when dir sync runs")
		return syncDir(d)
	}

	require.NoError(t, s.Purge(t.Context(), recA.CapsuleID))
	assert.Equal(t, []string{"file", "dir:" + filepath.Clean(evalDir)}, events)
	_, err = os.Stat(sawTempName)
	assert.True(t, os.IsNotExist(err), "temp file should be renamed away")
}

func TestJSONLPurgeReturnsSyncErrors(t *testing.T) {
	t.Run("temp file sync fails before rename", func(t *testing.T) {
		rec, pub := testutil.Record(t, "jsonl-sync-purge-ferr")
		dir := t.TempDir()
		path := filepath.Join(dir, "artifacts.jsonl")
		s, err := New(path, "test-sync-purge-ferr", []ed25519.PublicKey{pub})
		require.NoError(t, err)
		require.NoError(t, s.Init(t.Context()))
		require.NoError(t, s.Put(t.Context(), rec))

		want := errors.New("injected purge file sync failure")
		dirSynced := false
		s.syncFile = func(*os.File) error { return want }
		s.syncDir = func(string) error { dirSynced = true; return nil }

		err = s.Purge(t.Context(), rec.CapsuleID)
		require.ErrorIs(t, err, want)
		assert.False(t, dirSynced, "dir sync must not run when temp file sync fails")

		// Original file stays unpurged and no temp file leaks.
		got, err := s.Get(t.Context(), rec.CapsuleID)
		require.NoError(t, err)
		hasPresent := false
		for _, a := range got.Artifacts {
			if a.State == artifact.Present {
				hasPresent = true
			}
		}
		assert.True(t, hasPresent, "record must remain unpurged when temp file sync fails")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range entries {
			assert.False(t, strings.HasPrefix(e.Name(), ".jsonl-rewrite-"), "temp file leaked: %s", e.Name())
		}
	})

	t.Run("dir sync fails after rename", func(t *testing.T) {
		recA, pubA := testutil.Record(t, "jsonl-sync-purge-derr-a")
		recB, pubB := testutil.Record(t, "jsonl-sync-purge-derr-b")
		dir := t.TempDir()
		path := filepath.Join(dir, "artifacts.jsonl")
		indexPath := filepath.Join(dir, "artifacts.jsonl.index")
		s, err := NewIndexed(path, indexPath, "test-sync-purge-derr", []ed25519.PublicKey{pubA, pubB})
		require.NoError(t, err)
		require.NoError(t, s.Init(t.Context()))
		require.NoError(t, s.Put(t.Context(), recA))
		require.NoError(t, s.Put(t.Context(), recB))

		want := errors.New("injected purge dir sync failure")
		s.syncDir = func(string) error { return want }

		err = s.Purge(t.Context(), recA.CapsuleID)
		require.ErrorIs(t, err, want)

		// Rename already succeeded, so in-memory and derived indexes must still
		// read both records cleanly at their new offsets.
		gotA, err := s.Get(t.Context(), recA.CapsuleID)
		require.NoError(t, err)
		for _, a := range gotA.Artifacts {
			assert.NotEqual(t, artifact.Present, a.State)
		}
		gotB, err := s.Get(t.Context(), recB.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, recB.CapsuleID, gotB.CapsuleID)

		// Verify the persisted derived index itself (reopened store queries SQLite).
		reopened, err := NewIndexed(path, indexPath, "test-sync-purge-derr", []ed25519.PublicKey{pubA, pubB})
		require.NoError(t, err)
		gotA2, err := reopened.Get(t.Context(), recA.CapsuleID)
		require.NoError(t, err)
		for _, a := range gotA2.Artifacts {
			assert.NotEqual(t, artifact.Present, a.State)
		}
		gotB2, err := reopened.Get(t.Context(), recB.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, recB.CapsuleID, gotB2.CapsuleID)
		assert.Empty(t, reopened.index, "reopened indexed store should serve from the rebuilt derived index")
	})
}

// "link/.." is the parent of the link's target, not of the link; Init and Purge
// must create temporary files in and sync that resolved parent directory.
func TestJSONLSyncsParentDirAcrossSymlinkDotDot(t *testing.T) {
	rec, pub := testutil.Record(t, "jsonl-sync-symlink-dotdot")
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	require.NoError(t, os.MkdirAll(filepath.Join(realDir, "sub"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(realDir, "sub"), filepath.Join(base, "link")))

	wantDir, err := filepath.EvalSymlinks(realDir)
	require.NoError(t, err)
	path := filepath.Join(base, "link") + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "artifacts.jsonl"

	s, err := New(path, "test-sync-symlink", []ed25519.PublicKey{pub})
	require.NoError(t, err)

	var syncedDirs []string
	var tempDirs []string
	s.syncDir = func(d string) error {
		syncedDirs = append(syncedDirs, filepath.Clean(d))
		return syncDir(d)
	}
	s.syncFile = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), ".jsonl-rewrite-") {
			tempDirs = append(tempDirs, filepath.Dir(filepath.Clean(f.Name())))
		}
		return f.Sync()
	}

	require.NoError(t, s.Init(t.Context()))
	assert.Equal(t, []string{filepath.Clean(wantDir)}, syncedDirs)

	syncedDirs = nil
	require.NoError(t, s.Put(t.Context(), rec))
	assert.Empty(t, syncedDirs)

	require.NoError(t, s.Purge(t.Context(), rec.CapsuleID))
	assert.Equal(t, []string{filepath.Clean(wantDir)}, syncedDirs)
	assert.Equal(t, []string{filepath.Clean(wantDir)}, tempDirs)

	// Confirm the file lives in realDir, not base.
	_, err = os.Stat(filepath.Join(realDir, "artifacts.jsonl"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(base, "artifacts.jsonl"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}
