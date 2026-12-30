// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retireOn returns retireOps whose clock fixes the date a retired profile is
// named with.
func retireOn(t *testing.T, day string) retireOps {
	t.Helper()
	at, err := time.Parse("2006-01-02", day)
	require.NoError(t, err)
	return retireOps{clock: func() time.Time { return at }}
}

func invokeRetire(t *testing.T, ops retireOps, args ...string) (string, error) {
	t.Helper()
	root, _ := buildTreeFor(true, args, []*cobra.Command{profileCommands(ops)})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

// jsonlWithARecord is a plain jsonl profile (the fixture's name) holding one
// published, checkpointed capsule, and that capsule's id.
func jsonlWithARecord(t *testing.T) (Profile, string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, key := profileFixture(t)
	p.Type, p.Log = "jsonl", LogCLL // a plain jsonl profile: the core keeps its log
	p.Connection.Database = filepath.Join(t.TempDir(), "store")
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	request, err := ParseRequest(requestFixture(t))
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), p, UsePublication)
	require.NoError(t, err)
	published, err := target.Publish(t.Context(), request, key)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	// A plain log proves its records from a checkpoint (a book cuts its own).
	_, err = invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err)
	return p, published.CapsuleID
}

// treeDigests is every regular file under dir, by relative path, with its
// SHA-256.
func treeDigests(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		sum := sha256.Sum256(raw)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	}))
	return out
}

// bundleVerdictOf is verify --bundle's verdict on a profile's bundle of root.
func bundleVerdictOf(t *testing.T, profile, root string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.json")
	_, err := invoke(t, "", "bundle", "--profile", profile, "--root", root, "--out", path)
	require.NoError(t, err)
	out, _ := invoke(t, "", "verify", "--bundle", path) // INCOMPLETE exits 3 and still prints
	var result struct {
		Verdict string `json:"verdict"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	require.NotEmpty(t, result.Verdict)
	return result.Verdict
}

func profileNames(t *testing.T) []string {
	t.Helper()
	out, err := invoke(t, "", "profile", "list")
	require.NoError(t, err)
	var listed struct {
		Profiles []string `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &listed))
	return listed.Profiles
}

// Retiring frees the name and changes nothing the profile recorded: the
// same log id and data, every file byte for byte, and the retired profile
// bundles the same record with the same verdict. The name can be used again.
func TestProfileRetireFreesTheNameAndKeepsEverything(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	p, root := jsonlWithARecord(t)
	verdict := bundleVerdictOf(t, p.Name, root)
	files := treeDigests(t, p.Connection.Database)

	out, err := invokeRetire(t, ops, "profile", "retire", p.Name)
	require.NoError(t, err)
	retired := p.Name + "-retired-20261007"
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &result))
	assert.Equal(t, retired, result["now"])
	assert.Contains(t, result["note"], "refers to a free name")

	assert.Equal(t, []string{retired}, profileNames(t), "the old name is free")
	r, err := LoadProfile(retired)
	require.NoError(t, err)
	assert.Equal(t, p.LogID, r.LogID)
	assert.Equal(t, p.Connection.Database, r.Connection.Database)
	assert.False(t, r.ReadOnly, "a jsonl bundle puts itself on record, which read-only would refuse")
	assert.Equal(t, files, treeDigests(t, p.Connection.Database), "nothing in the data directory changed")
	assert.Equal(t, verdict, bundleVerdictOf(t, retired, root), "the retired profile bundles its record as before")

	_, err = invoke(t, "", "profile", "create", "--name", p.Name, "--type", "sqlite", "--sqlite-path", filepath.Join(t.TempDir(), "new.db"),
		"--operator", "example-operator", "--log-id", "new-log")
	require.NoError(t, err, "the name can be used again")

	_, err = invokeRetire(t, ops, "profile", "retire", p.Name)
	require.NoError(t, err)
	assert.Contains(t, profileNames(t), retired+"-2", "a second retire the same day")
}

func TestProfileRetireRefusesWhatItCannotDo(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, err := invoke(t, "", "profile", "retire", "absent")
	require.ErrorIs(t, err, ErrInput)

	p, _ := profileFixture(t)
	p.Name = strings.Repeat("a", 60)
	require.NoError(t, SaveProfile(p, false))
	_, err = invoke(t, "", "profile", "retire", p.Name)
	require.ErrorIs(t, err, ErrInput, "too long a name to retire")
	assert.Contains(t, profileNames(t), p.Name, "and it is left as it was")
}

// --move-data renames a jsonl profile's data directory, and the retired
// profile reads it there; it refuses a sqlite profile, a target that exists,
// and a key file inside the directory, leaving the profile as it was.
func TestProfileRetireMoveData(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	p, root := jsonlWithARecord(t)
	verdict := bundleVerdictOf(t, p.Name, root)
	files := treeDigests(t, p.Connection.Database)

	exists := t.TempDir()
	_, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", exists)
	require.ErrorIs(t, err, ErrInput, "the target exists")
	assert.Contains(t, profileNames(t), p.Name)

	moved := filepath.Join(t.TempDir(), "retired-store")
	_, err = invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", moved)
	require.NoError(t, err)
	assert.NoDirExists(t, p.Connection.Database)
	r, err := LoadProfile(p.Name + "-retired-20261007")
	require.NoError(t, err)
	assert.Equal(t, moved, r.Connection.Database)
	assert.Equal(t, files, treeDigests(t, moved), "moved byte for byte")
	assert.Equal(t, verdict, bundleVerdictOf(t, r.Name, root))
}

func TestProfileRetireMoveDataRefusals(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.Type = "sqlite"
	p.Connection.Database = filepath.Join(t.TempDir(), "store.db")
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "profile", "retire", p.Name, "--move-data", filepath.Join(t.TempDir(), "x"))
	require.ErrorIs(t, err, ErrInput, "a sqlite store is not moved")
	assert.Contains(t, profileNames(t), p.Name)

	q, _ := jsonlWithARecord(t)
	key := filepath.Join(q.Connection.Database, "signing.key")
	require.NoError(t, os.WriteFile(key, []byte("not read"), 0o600))
	q.Signing = Secret{File: key}
	require.NoError(t, SaveProfile(q, true))
	_, err = invoke(t, "", "profile", "retire", q.Name, "--move-data", filepath.Join(t.TempDir(), "y"))
	require.ErrorIs(t, err, ErrInput, "a key file inside the data directory")
	assert.Contains(t, profileNames(t), q.Name)
	assert.DirExists(t, q.Connection.Database)
}

// lockJournal holds a journal's writer lock as a running command would, until
// the returned release.
func lockJournal(t *testing.T, dir string) func() {
	t.Helper()
	var path string
	for _, candidate := range []string{filepath.Join(dir, "book", "log.jsonl"), filepath.Join(dir, JSONLLogFile)} {
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
			break
		}
	}
	require.NotEmpty(t, path, "the store has a journal")
	f, err := os.Open(path)
	require.NoError(t, err)
	require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB))
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
}

// A store a running command has open is not retired, with or without
// --move-data: nothing changes, and once it is free the retire goes ahead.
func TestProfileRetireRefusesAStoreInUse(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	p, _ := jsonlWithARecord(t)
	release := lockJournal(t, p.Connection.Database)
	for _, args := range [][]string{{}, {"--move-data", filepath.Join(t.TempDir(), "moved")}} {
		_, err := invokeRetire(t, ops, append([]string{"profile", "retire", p.Name}, args...)...)
		require.ErrorIs(t, err, ErrConflict, "%v", args)
		assert.Equal(t, []string{p.Name}, profileNames(t), "nothing changed %v", args)
		assert.DirExists(t, p.Connection.Database)
	}
	release()
	_, err := invokeRetire(t, ops, "profile", "retire", p.Name)
	require.NoError(t, err)
}

// A data directory on another filesystem is not moved: the retire is
// refused, and the profile, its name and its data stay as they were.
func TestProfileRetireMoveDataAcrossFilesystems(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	p, _ := jsonlWithARecord(t)
	ops.rename = func(from, to string) error {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.EXDEV}
	}
	_, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", filepath.Join(t.TempDir(), "moved"))
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, err.Error(), "must stay on the data directory's filesystem")
	assert.Equal(t, []string{p.Name}, profileNames(t), "the retired file this run wrote is removed")
	assert.DirExists(t, p.Connection.Database)
}

// When the old profile file cannot be removed after the data moved, the data
// goes back and the retire is undone; if it cannot go back, the retired
// profile, the only file pointing at the moved data, is kept.
func TestProfileRetireFailingHalfWay(t *testing.T) {
	for _, back := range []bool{true, false} {
		p, _ := jsonlWithARecord(t)
		moved := filepath.Join(t.TempDir(), "moved")
		ops := retireOn(t, "2026-10-07")
		ops.remove = func(path string) error {
			if strings.HasSuffix(path, string(filepath.Separator)+p.Name+".yaml") {
				return &os.PathError{Op: "remove", Path: path, Err: syscall.EACCES}
			}
			return os.Remove(path)
		}
		ops.rename = func(from, to string) error {
			if from == moved && !back {
				return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.EACCES}
			}
			return os.Rename(from, to)
		}
		_, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--move-data", moved)
		require.Error(t, err)
		retired := p.Name + "-retired-20261007"
		if back {
			assert.Equal(t, []string{p.Name}, profileNames(t), "undone: the data went back")
			assert.DirExists(t, p.Connection.Database)
			assert.NoDirExists(t, moved)
		} else {
			require.ErrorIs(t, err, ErrConflict)
			assert.Contains(t, err.Error(), "retire stopped half-way")
			assert.ElementsMatch(t, []string{p.Name, retired}, profileNames(t), "the retired profile is kept")
			r, err := LoadProfile(retired)
			require.NoError(t, err)
			assert.Equal(t, moved, r.Connection.Database, "and points at the moved data")
			assert.DirExists(t, moved)
		}
	}
}

// holdJSONLStore skips non-jsonl and plugin-owned profiles, ignores an absent
// journal, surfaces non-ErrNotExist open errors, refuses an already-locked
// journal with ErrConflict (closing its fd), and locks/unlocks/closes on
// success.
func TestHoldJSONLStore(t *testing.T) {
	mk := func(name, typ, log, dir string) Profile {
		p := Profile{Name: name, Type: typ, Log: log, LogID: "log-1"}
		p.Connection.Database = dir
		return p
	}
	t.Run("skips non-jsonl and plugin-owned profiles even if journal is locked", func(t *testing.T) {
		dir := t.TempDir()
		journal := filepath.Join(dir, JSONLLogFile)
		require.NoError(t, os.WriteFile(journal, []byte("{}\n"), 0o600))
		unlock := lockJournal(t, dir)
		defer unlock()
		for _, p := range []Profile{
			mk("sq", "sqlite", "", dir),
			mk("pl", "jsonl", "ledger", dir),
		} {
			rel, err := holdJSONLStore(p)
			require.NoError(t, err)
			require.NoError(t, rel())
		}
	})

	t.Run("missing journal succeeds with noop release", func(t *testing.T) {
		p := mk("empty", "jsonl", LogCLL, t.TempDir())
		rel, err := holdJSONLStore(p)
		require.NoError(t, err)
		require.NoError(t, rel())
	})

	t.Run("non-ErrNotExist open error is returned", func(t *testing.T) {
		notDir := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(notDir, []byte("x"), 0o600))
		p := mk("bad", "jsonl", LogCLL, notDir)
		rel, err := holdJSONLStore(p)
		assert.Nil(t, rel)
		require.Error(t, err)
		assert.False(t, errors.Is(err, os.ErrNotExist))
		assert.False(t, errors.Is(err, ErrConflict))
		assert.ErrorIs(t, err, syscall.ENOTDIR)
	})

	t.Run("locked journal returns ErrConflict and closes its fd", func(t *testing.T) {
		dir := t.TempDir()
		journal := filepath.Join(dir, JSONLLogFile)
		require.NoError(t, os.WriteFile(journal, []byte("{}\n"), 0o600))
		unlock := lockJournal(t, dir)
		p := mk("busy", "jsonl", LogCLL, dir)
		rel, err := holdJSONLStore(p)
		assert.Nil(t, rel)
		require.ErrorIs(t, err, ErrConflict)
		assert.Contains(t, err.Error(), "profile busy's store is in use by a running capsulectl command; retire it when that has finished")
		unlock()
		// Once the external holder unlocks, acquiring the lock succeeds immediately.
		rel, err = holdJSONLStore(p)
		require.NoError(t, err)
		require.NoError(t, rel())
	})

	t.Run("locks exclusively, releases lock, and closes fd", func(t *testing.T) {
		dir := t.TempDir()
		journal := filepath.Join(dir, JSONLLogFile)
		require.NoError(t, os.WriteFile(journal, []byte("{}\n"), 0o600))
		p := mk("ok", "jsonl", LogCLL, dir)
		rel, err := holdJSONLStore(p)
		require.NoError(t, err)
		// Second attempt while held fails with ErrConflict.
		_, busyErr := holdJSONLStore(p)
		require.ErrorIs(t, busyErr, ErrConflict)
		// Release unlocks and closes the file descriptor.
		require.NoError(t, rel())
		assert.Error(t, rel(), "second release must error, confirming the fd was closed")
		// Lock is free again after release.
		rel2, err := holdJSONLStore(p)
		require.NoError(t, err)
		require.NoError(t, rel2())
	})
}

func TestProfileRetireDefaultClockUsesTodayUTC(t *testing.T) {
	p, _ := jsonlWithARecord(t)
	before := time.Now().UTC().Format("20060102")
	out, err := invoke(t, "", "profile", "retire", p.Name)
	after := time.Now().UTC().Format("20060102")
	require.NoError(t, err, out)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	got, _ := result["now"].(string)
	assert.Contains(t, []string{p.Name + "-retired-" + before, p.Name + "-retired-" + after}, got)
}
