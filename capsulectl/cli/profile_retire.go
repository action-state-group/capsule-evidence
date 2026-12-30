// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// retireOps holds the clock and file operations for `profile retire`. Zero
// fields use the real defaults.
type retireOps struct {
	clock    func() time.Time
	rename   func(string, string) error
	remove   func(string) error
	replace  func(Profile) error
	lockHeld func()
}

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
//
// --new-log LOG_ID also starts a new log under NAME: the same settings and
// keys, the log id LOG_ID and an empty data directory beside the old one,
// initialized as `store init` does. It does not go with --move-data, so the
// old log's files are never touched and no step leaves NAME on a moved log. It is how a
// book whose log is in the older log format comes to answer requests under
// evidence-interop/3. A log id is never used twice: a log that starts again
// under its old id looks like a fork to whoever saw a checkpoint of the first.
func profileRetireCommand(ops retireOps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "retire NAME",
		Short: "Rename a profile to NAME-retired-YYYYMMDD, freeing its name; nothing it recorded is moved, changed or deleted",
		Args:  OneArg,
		RunE: func(c *cobra.Command, args []string) error {
			moveTo, _ := c.Flags().GetString("move-data")
			newLog, _ := c.Flags().GetString("new-log")
			if c.Flags().Changed("new-log") && newLog == "" {
				return InputError("--new-log needs the new log's id")
			}
			if newLog != "" && moveTo != "" {
				return InputError("--new-log and --move-data do not go together: --new-log leaves the old log's data where it is and gives the new log a directory of its own")
			}
			result, pluginLog, err := retireProfile(c, args[0], moveTo, newLog, ops)
			if err != nil {
				return err
			}
			if pluginLog != nil {
				if err = initPluginLog(c, *pluginLog, result.Now); err != nil {
					return err
				}
			}
			return Output(c, result)
		},
	}
	cmd.Flags().String("move-data", "", "Also rename a jsonl profile's data directory to this new path (same filesystem), for a new profile to use the old one")
	cmd.Flags().String("new-log", "", "Also start a new, empty log with this log id under NAME, with the same settings and keys (a jsonl profile); a book whose log uses the older log format answers requests again from a new log")
	return cmd
}

// initPluginLog has the plugin that keeps the new log create its store. The
// plugin reads the profile by its name, so this runs once NAME is the new
// profile; until it succeeds every command on NAME asks for `store init`. The
// profile lock is free by then, so another run may have changed NAME before the
// plugin read it: NAME must still be p afterwards. The error says what to run.
func initPluginLog(c *cobra.Command, p Profile, retired string) error {
	// The plugin's own result is not this command's.
	out := c.OutOrStdout()
	c.SetOut(&bytes.Buffer{})
	defer c.SetOut(out)
	failed := ForwardToPlugin(c, p.LogOwner(), []string{"store", "init", "--profile=" + p.Name})
	text := "profile " + p.Name + " was retired as " + retired + " and named the new log " + p.LogID + ", but "
	now, err := LoadProfile(p.Name)
	switch {
	case err != nil:
		return HintActions(errRetireUnfinished, text+"profile "+p.Name+" could not be read again, so it is not certain that log's store was created. "+findNewLog(p), findNewLogActions...)
	case now.LogID != p.LogID || now.Connection.Database != p.Connection.Database:
		return HintActions(errRetireUnfinished, text+"profile "+p.Name+" was changed meanwhile, so it is not certain that log's store was created. "+findNewLog(p), findNewLogActions...)
	case failed != nil:
		return HintActions(errRetireUnfinished, text+"the capsulectl-"+p.LogOwner()+" plugin failed to create that log's store; run `capsulectl store init --profile "+p.Name+"`", actionStoreInit)
	}
	return nil
}

// findNewLog tells how to finish when NAME may not be the new log's profile.
// `profile list` gives only names, so the profile is confirmed by its settings.
func findNewLog(p Profile) string {
	return "See the names with `capsulectl profile list`, confirm with `capsulectl profile show NAME` which one has log_id " + p.LogID + " and the data directory " + p.Connection.Database + ", and run `capsulectl store init --profile NAME` on that one"
}

var findNewLogActions = []string{actionProfileList, actionProfileShow, actionStoreInit}

// newLogProfile is p with a new log: its id, and a free data directory beside
// the old one.
func newLogProfile(c *cobra.Command, p Profile, newLog string) (Profile, error) {
	switch {
	case p.HasOwnedStore():
		return p, InputErrorActions("the capsulectl-"+p.LogOwner()+" plugin writes profile "+p.Name+"'s store and starts its logs itself: run `capsulectl profile retire "+p.Name+"`, then make "+p.Name+" again with that plugin in a new directory under the same keys (`capsulectl "+p.LogOwner()+" --help`)", actionHelp)
	case p.Type != "jsonl" || p.LogID == "":
		return p, InputError("--new-log starts a new log for a jsonl profile with a log_id; retire this one without it and create the new profile with `capsulectl profile create`")
	case p.OwnerUndeclared():
		return p, InputError("profile " + p.Name + " has no declared log owner: capsulectl profile update --profile " + p.Name + " --log <cll or the plugin that keeps its log>")
	case p.ReadOnly:
		return p, InputError("profile " + p.Name + " is read-only, so it cannot start a new log")
	}
	// The plugin that will create the new store is looked for before anything
	// changes.
	if owner := p.LogOwner(); p.HasPluginLog() && backendFor(p) == nil {
		found, refusals := discoverPluginFor(owner)
		plugins, refused, err := healForDispatch(c, owner, found, refusals)
		if err != nil {
			return p, err
		}
		if !slices.ContainsFunc(plugins, func(info pluginInfo) bool { return info.Name == owner }) {
			return p, missingPluginError(owner, refused)
		}
	}
	dir, err := ProfilesDir()
	if err != nil {
		return p, err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return p, err
	}
	// A directory is taken once a profile names it, before its store exists.
	taken := map[string]bool{}
	for _, file := range files {
		name, isProfile := strings.CutSuffix(file.Name(), ".yaml")
		if !isProfile {
			continue
		}
		// A profile that breaks a rule is returned beside its error; one that
		// could not be read is not, and may hold this very id.
		other, err := LoadProfile(name)
		if err != nil && other.Name == "" {
			return p, InputError("the log id of profile " + name + " cannot be read, so --new-log " + newLog + " may already be in use; repair or remove that profile first: " + err.Error())
		}
		if other.LogID == newLog {
			return p, InputError("--new-log " + newLog + " is the log id of profile " + name + ": give the new log an id of its own")
		}
		if other.Type != "jsonl" && other.Type != "sqlite" || other.Connection.Database == "" {
			continue
		}
		path, err := resolvedPath(other.Connection.Database)
		if err != nil {
			return p, InputError("the data directory of profile " + name + " cannot be resolved, so the new log could be given the same one; repair or remove that profile first")
		}
		taken[path] = true
	}
	p.LogID = newLog
	data := filepath.Clean(p.Connection.Database)
	for n := 2; n < 100; n++ {
		candidate := fmt.Sprintf("%s-%d", data, n)
		if path, err := resolvedPath(candidate); err != nil {
			return p, err
		} else if taken[path] {
			continue
		}
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			p.Connection.Database = candidate
			return p, p.validate()
		} else if err != nil {
			return p, err
		}
	}
	return p, InputError("the data directories " + data + "-2 to -99 all exist or belong to a profile")
}

// resolvedPath is canonicalPath for comparing directories: it refuses a
// symlink to nothing, which canonicalPath takes for a name not used yet.
func resolvedPath(path string) (string, error) {
	resolved, existing, missing, err := canonicalPath(path)
	if err != nil || len(missing) == 0 {
		return resolved, err
	}
	if _, err := os.Lstat(filepath.Join(existing, missing[0])); !errors.Is(err, os.ErrNotExist) {
		return "", errors.Join(InputError(path+" goes through a symlink to nothing"), err)
	}
	return resolved, nil
}

// retireResult is what `profile retire` prints.
type retireResult struct {
	Data     string `json:"data"`
	LogID    string `json:"log_id"`
	NewData  string `json:"new_data,omitempty"`
	NewLogID string `json:"new_log_id,omitempty"`
	Note     string `json:"note"`
	Now      string `json:"now"`
	Retired  string `json:"retired"`
}

// retireProfile returns the command's result and, when a plugin keeps the new
// log, the new profile: its store is still to be created.
func retireProfile(c *cobra.Command, name, moveTo, newLog string, ops retireOps) (_ *retireResult, pluginLog *Profile, err error) {
	if ops.clock == nil {
		ops.clock = func() time.Time { return time.Now().UTC() }
	}
	if ops.rename == nil {
		ops.rename = os.Rename
	}
	if ops.remove == nil {
		ops.remove = os.Remove
	}
	if ops.replace == nil {
		ops.replace = func(p Profile) error { return SaveProfile(p, true) }
	}
	// Held until the old file is removed: a change saved to it after the
	// read below would be lost with it.
	releaseProfiles, err := lockProfiles(ops.lockHeld)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, releaseProfiles()) }()
	p, err := LoadProfile(name) // its errors already say what is wrong
	if err != nil {
		return nil, nil, err
	}
	retired, err := retiredName(name, ops.clock)
	if err != nil {
		return nil, nil, err
	}
	if moveTo != "" && p.OwnerUndeclared() {
		return nil, nil, InputError("profile " + p.Name + " has no declared log owner, so its data cannot be moved safely: capsulectl profile update --profile " + p.Name + " --log <cll or the plugin that keeps its log>")
	}
	if moveTo != "" && p.HasPluginLog() {
		// The locks below are the core's own journal's; a plugin that keeps the
		// log in files of its own could be written to while its directory moves.
		return nil, nil, InputError("--move-data is not supported for a profile whose log the capsulectl-" + p.LogOwner() + " plugin keeps")
	}
	// A store a running command has open is not retired. The locks are held
	// until the retire is done, and follow the files through --move-data's
	// rename, so nothing opens the store mid-move.
	release, err := holdJSONLStore(p)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, release()) }()
	data := p.Connection.Database
	if moveTo != "" {
		if moveTo, err = checkDataMove(p, moveTo); err != nil {
			return nil, nil, err
		}
	}
	oldPath, err := ProfilePath(name)
	if err != nil {
		return nil, nil, err
	}
	var next Profile
	if newLog != "" {
		if next, err = newLogProfile(c, p, newLog); err != nil {
			return nil, nil, err
		}
		// The new store is made first: a failure or a crash up to here leaves
		// an unused directory and every profile as it was.
		if next.HasPluginLog() && backendFor(next) == nil {
			pluginLog = &next
		} else if err = createStore(c.Context(), next); err != nil {
			return nil, nil, Hint(errNewLogStore, fmt.Sprintf("the new log's store could not be created at %s; profile %s is unchanged, so remove that directory if it exists and try again", next.Connection.Database, name))
		}
	}
	p.Name = retired
	if moveTo != "" {
		p.Connection.Database = moveTo
	}
	// The retired profile is written first, create-only; the data moves next;
	// the old file goes last, or is replaced by the new log's. A failure before
	// the last step leaves NAME as it was, and removes the retired file this run
	// wrote.
	if err = SaveProfile(p, false); err != nil {
		return nil, nil, err
	}
	undo := func(cause error) (*retireResult, *Profile, error) {
		if path, e := ProfilePath(retired); e == nil {
			cause = errors.Join(cause, ops.remove(path))
		}
		return nil, nil, cause
	}
	if moveTo != "" {
		if err = ops.rename(data, moveTo); err != nil {
			if errors.Is(err, syscall.EXDEV) {
				err = InputError("--move-data must stay on the data directory's filesystem; nothing was changed")
			}
			return undo(err)
		}
	}
	last := func() error { return ops.remove(oldPath) }
	if newLog != "" {
		last = func() error {
			err := ops.replace(next)
			if err == nil {
				return nil
			}
			// It can fail after the replacement, on the directory's sync. Then
			// the retired profile is the only one that names the old log.
			if now, e := LoadProfile(name); e != nil || now.LogID != p.LogID {
				return errReplaced{err}
			}
			return err
		}
	}
	if err = last(); err != nil {
		if replaced := (errReplaced{}); errors.As(err, &replaced) {
			text := fmt.Sprintf("profile %s was retired as %s and %s now names the new log %s, but that change may not survive a power loss. ", name, retired, name, newLog)
			if pluginLog != nil {
				return nil, nil, HintActions(errRetireUnfinished, text+"That log's store was not created either. "+findNewLog(next), findNewLogActions...)
			}
			return nil, nil, HintActions(errRetireUnfinished, text+"Check each with `capsulectl profile show NAME`", actionProfileShow)
		}
		if moveTo != "" {
			if back := ops.rename(moveTo, data); back != nil {
				// The data stays moved, and the retired profile is the only
				// file that points at it: keep it.
				return nil, nil, errors.Join(err, back, Hint(ErrConflict, fmt.Sprintf(
					"retire stopped half-way: the data is at %s and profile %s points at it; profile %s still exists and points at %s, which no longer holds it", moveTo, retired, name, data)))
			}
		}
		return undo(err)
	}
	result := &retireResult{
		Retired: name, Now: retired, LogID: p.LogID, Data: p.Connection.Database,
		Note: "nothing it recorded changed; `capsulectl --profile " + retired + "` still bundles and verifies it. " +
			"Anything that ran with --profile " + name + " (a scheduled checkpoint cadence, a plugin) now refers to a free name: point it at the new profile or at " + retired,
	}
	if newLog != "" {
		result.NewLogID, result.NewData = next.LogID, next.Connection.Database
		result.Note = "nothing the old log recorded changed; `capsulectl --profile " + retired + "` still bundles and verifies it. " +
			"Profile " + name + " now writes to the new, empty log " + next.LogID + ", so what ran with --profile " + name + " needs no change; restart any process that has the old log open"
	}
	return result, pluginLog, nil
}

// The retire's own failure classes: an error that is no Hint is printed
// without its text (SafeError).
var (
	errNewLogStore = errors.New("new log not started")
	// NAME already names the new log, so the same command must not run again.
	errRetireUnfinished = errors.New("profile retired, not finished")
)

// errReplaced is a failure to save a profile after the file was replaced.
type errReplaced struct{ error }

func (e errReplaced) Unwrap() error { return e.error }

// createStore initializes the store of p, a profile not saved yet.
func createStore(ctx context.Context, p Profile) error {
	t, err := OpenTarget(ctx, p, UseInitialization)
	if err != nil {
		return err
	}
	if err = t.Close(); err != nil {
		return err
	}
	// The profile that names this store is synced when it is saved, so the
	// store must be on disk before it, the directories' own entries included.
	data := p.Connection.Database
	err = filepath.WalkDir(data, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() && !d.Type().IsRegular() {
			return err
		}
		return syncPath(path)
	})
	if err != nil {
		return err
	}
	return syncPath(filepath.Dir(data))
}

// syncPath syncs a file or a directory.
func syncPath(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// retiredName is the first free NAME-retired-YYYYMMDD[-N] for name.
func retiredName(name string, clock func() time.Time) (string, error) {
	base := name + "-retired-" + clock().Format("20060102")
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
	if p.Type != "jsonl" || p.HasPluginLog() {
		return func() error { return nil }, nil
	}
	f, err := os.Open(filepath.Join(p.Connection.Database, JSONLLogFile))
	if errors.Is(err, os.ErrNotExist) {
		return func() error { return nil }, nil
	}
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(f.Close(), Hint(ErrConflict, "profile "+p.Name+"'s store is in use by a running capsulectl command; retire it when that has finished"))
	}
	return func() error { return errors.Join(syscall.Flock(int(f.Fd()), syscall.LOCK_UN), f.Close()) }, nil
}
