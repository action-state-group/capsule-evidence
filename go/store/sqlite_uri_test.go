package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every character a URI reads as something other than part of a path.
const awkwardFolder = "Work #1? 100% %41 done"

func awkwardDir(t *testing.T) (parent, dir string) {
	t.Helper()
	parent = t.TempDir()
	dir = filepath.Join(parent, awkwardFolder)
	require.NoError(t, os.Mkdir(dir, 0o700))
	return parent, dir
}

// assertOnlyFolder fails when an unescaped path has made a file beside the folder.
func assertOnlyFolder(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, awkwardFolder, entries[0].Name())
}

func TestMigrateInAFolderWhoseNameAURIWouldSplit(t *testing.T) {
	ctx := context.Background()
	parent, dir := awkwardDir(t)
	f := newShelfFixture(t)
	f.path = filepath.Join(dir, "deal.db")
	f.cfg.Path = f.path
	shelf := f.open(t)
	c, _ := newStampCadence(t, shelf)
	mustAppend(t, mustOpenBook(t, shelf, "deal/a"), observation("a", "1"))

	require.NoError(t, c.Migrate(ctx, tickTime))

	backup, err := sql.Open("sqlite", sqliteFileURI(f.path+".v1.bak")+"?mode=ro")
	require.NoError(t, err)
	defer backup.Close()
	assert.Equal(t, 1, shelfVersion(t, backup))
	assertOnlyFolder(t, parent)
}

func TestOpenSQLiteIndexInAFolderWhoseNameAURIWouldSplit(t *testing.T) {
	parent, dir := awkwardDir(t)
	path := filepath.Join(dir, "index.db")
	index, err := OpenSQLiteIndex(path)
	require.NoError(t, err)
	require.NoError(t, index.db.Close())
	assert.FileExists(t, path)
	assertOnlyFolder(t, parent)
}

// A ".." after a symbolic link is the link target's parent, not the folder the
// link is in: the path must reach SQLite uncleaned.
func TestOpenSQLiteIndexKeepsDotDotAfterALink(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "other", "sub"), 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(root, "data"), 0o700))
	if err := os.Symlink(filepath.Join(root, "other", "sub"), filepath.Join(root, "data", "link")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	index, err := OpenSQLiteIndex(root + "/data/link/../index.db")
	require.NoError(t, err)
	require.NoError(t, index.db.Close())
	assert.FileExists(t, filepath.Join(root, "other", "index.db"))
	assert.NoFileExists(t, filepath.Join(root, "data", "index.db"))
}
