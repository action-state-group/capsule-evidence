// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// retireClock dates a retired profile's name; retireRename and retireRemove
// do the file changes. Tests set them.
var (
	retireClock  = func() time.Time { return time.Now().UTC() }
	retireRename = os.Rename
	retireRemove = os.Remove
)

// `profile retire NAME` frees a profile's name without touching what it
// recorded: the profile is renamed NAME-retired-YYYYMMDD (NAME-retired-
// YYYYMMDD-2, -3, ... when that is taken), with its log id, keys and data
// directory unchanged, so every record, checkpoint and witness receipt stays
// in its own log and the retired profile still bundles and verifies it.
// Nothing is deleted or re-logged. It is not made read-only: a jsonl
// profile's bundle puts itself on record, which a read-only profile refuses.
//
// --move-data DIR also renames a jsonl profile's data directory to DIR (a
// path that does not exist yet, on the same filesystem), for an install that
// wants the old path for a new profile.
func profileRetireCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "retire NAME",
		Short: "Rename a profile to NAME-retired-YYYYMMDD, freeing its name; nothing it recorded is moved, changed or deleted",
		Args:  OneArg,
		RunE: func(c *cobra.Command, args []string) error {
			moveTo, _ := c.Flags().GetString("move-data")
			result, err := retireProfile(args[0], moveTo)
			if err != nil {
				return err
			}
			return Output(c, result)
		},
	}
	cmd.Flags().String("move-data", "", "Also rename a jsonl profile's data directory to this new path (same filesystem), for a new profile to use the old one")
	return cmd
}

func retireProfile(name, moveTo string) (_ map[string]any, err error) {
	// Held until the old file is removed: a change saved to it after the
	// read below would be lost with it.
	releaseProfiles, err := LockProfiles()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, releaseProfiles()) }()
	p, err := LoadProfile(name) // its errors already say what is wrong
	if err != nil {
		return nil, err
	}
	retired, err := retiredName(name)
	if err != nil {
		return nil, err
	}
	if moveTo != "" && p.OwnerUndeclared() {
		return nil, InputError("profile " + p.Name + " has no declared log owner, so its data cannot be moved safely: capsulectl profile update --profile " + p.Name + " --log <cll or the plugin that keeps its log>")
	}
	if moveTo != "" && p.HasPluginLog() {
		// The locks below are the core's own journal's; a plugin that keeps the
		// log in files of its own could be written to while its directory moves.
		return nil, InputError("--move-data is not supported for a profile whose log the capsulectl-" + p.LogOwner() + " plugin keeps")
	}
	// A store a running command has open is not retired. The locks are held
	// until the retire is done, and follow the files through --move-data's
	// rename, so nothing opens the store mid-move.
	release, err := holdJSONLStore(p)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, release()) }()
	data := p.Connection.Database
	if moveTo != "" {
		if moveTo, err = checkDataMove(p, moveTo); err != nil {
			return nil, err
		}
	}
	oldPath, err := ProfilePath(name)
	if err != nil {
		return nil, err
	}
	p.Name = retired
	if moveTo != "" {
		p.Connection.Database = moveTo
	}
	// The retired profile is written first, create-only; the data moves next;
	// the old file goes last. A failure before the last step leaves NAME as
	// it was, and removes the retired file this run wrote.
	if err = SaveProfile(p, false); err != nil {
		return nil, err
	}
	undo := func(cause error) (map[string]any, error) {
		if path, e := ProfilePath(retired); e == nil {
			cause = errors.Join(cause, retireRemove(path))
		}
		return nil, cause
	}
	if moveTo != "" {
		if err = retireRename(data, moveTo); err != nil {
			if errors.Is(err, syscall.EXDEV) {
				err = InputError("--move-data must stay on the data directory's filesystem; nothing was changed")
			}
			return undo(err)
		}
	}
	if err = retireRemove(oldPath); err != nil {
		if moveTo != "" {
			if back := retireRename(moveTo, data); back != nil {
				// The data stays moved, and the retired profile is the only
				// file that points at it: keep it.
				return nil, errors.Join(err, back, Hint(ErrConflict, fmt.Sprintf(
					"retire stopped half-way: the data is at %s and profile %s points at it; profile %s still exists and points at %s, which no longer holds it", moveTo, retired, name, data)))
			}
		}
		return undo(err)
	}
	result := map[string]any{
		"retired": name, "now": retired, "log_id": p.LogID, "data": p.Connection.Database,
		"note": "nothing it recorded changed; `capsulectl --profile " + retired + "` still bundles and verifies it. " +
			"Anything that ran with --profile " + name + " (a scheduled checkpoint cadence, a plugin) now refers to a free name: point it at the new profile or at " + retired,
	}
	return result, nil
}

// retiredName is the first free NAME-retired-YYYYMMDD[-N] for name.
func retiredName(name string) (string, error) {
	base := name + "-retired-" + retireClock().Format("20060102")
	for n := 1; n < 100; n++ {
		candidate := base
		if n > 1 {
			candidate = fmt.Sprintf("%s-%d", base, n)
		}
		if !profileName.MatchString(candidate) {
			return "", InputError("profile " + name + " is too long a name to retire as " + candidate + " (at most 64 characters)")
		}
		path, err := ProfilePath(candidate)
		if err != nil {
			return "", err
		}
		if _, err = os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", InputError("profile " + name + " has been retired 99 times today")
}

// checkDataMove refuses a --move-data the retire cannot do safely: only a
// jsonl profile's data directory moves (a sqlite store has sibling files), to
// a new path, and never one holding a key file the profile names by path.
func checkDataMove(p Profile, moveTo string) (string, error) {
	if p.Type != "jsonl" {
		return "", InputError("--move-data moves a jsonl profile's data directory; a " + p.Type + " profile keeps its store where it is")
	}
	target, err := filepath.Abs(moveTo)
	if err != nil {
		return "", err
	}
	if _, err = os.Lstat(target); err == nil {
		return "", InputError("--move-data " + moveTo + " already exists: name a new path")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	data, err := filepath.Abs(p.Connection.Database)
	if err != nil {
		return "", err
	}
	for _, s := range []Secret{p.Signing, p.Checkpoint.Signing, p.Checkpoint.Token, p.Credentials.Password} {
		if s.File == "" {
			continue
		}
		file, err := filepath.Abs(s.File)
		if err != nil {
			return "", err
		}
		if rel, err := filepath.Rel(data, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", InputError("--move-data: the profile names a key file inside its data directory (" + s.File + "), which a move would break; retire without --move-data")
		}
	}
	return target, nil
}

// holdJSONLStore takes, without waiting, the writer lock the core's journal
// (cll.jsonl) of a jsonl profile's store holds while a command writes it, and
// returns a release. A lock that is already held means a running command has
// the store open: refused. A log a plugin keeps has locks of its own, which the
// core does not know.
func holdJSONLStore(p Profile) (func() error, error) {
	release := func() error { return nil }
	if p.Type != "jsonl" || p.HasPluginLog() {
		return release, nil
	}
	var held []*os.File
	release = func() error {
		var errs []error
		for _, f := range held {
			errs = append(errs, syscall.Flock(int(f.Fd()), syscall.LOCK_UN), f.Close())
		}
		return errors.Join(errs...)
	}
	for _, journal := range []string{filepath.Join(p.Connection.Database, JSONLLogFile)} {
		f, err := os.Open(journal)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.Join(err, release())
		}
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			err = errors.Join(f.Close(), release())
			return nil, errors.Join(err, Hint(ErrConflict, "profile "+p.Name+"'s store is in use by a running capsulectl command; retire it when that has finished"))
		}
		held = append(held, f)
	}
	return release, nil
}
