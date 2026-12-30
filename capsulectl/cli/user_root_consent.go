// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// A host can loosen the plugin root's folders again after install
// (capsule-cli#336). doctor, plugin install and the cadence close them as
// healUserRoot says. Before any other plugin command the program closes them
// only when the person has said yes for each one, and it saves what they said
// (capsule-evidence#1631). A saved no stops every one of those paths.

const (
	folderAccessVersion = "folder-access/v0"
	folderYes           = "yes"
	folderNo            = "no"
	folderClosedLine    = "Other accounts on this computer could change files in %s again, so I removed their write access, as you agreed."
	folderSetgidLine    = "The system also removed the folder's setgid bit."
	folderQuestion      = "capsulectl stopped because other accounts on this computer may be able to change files in %s. May I remove their write access, now and again later if the setting comes back? Nothing else about them changes."
	consentHealedReason = "the person agreed to have other accounts' write access to these directories removed"
)

// folderAccess is what the person said, by folder.
type folderAccess struct {
	Version string            `json:"version"`
	Folders map[string]string `json:"folders"`
}

// folderAccessPath is beside the profiles folder.
func folderAccessPath() (string, error) {
	profiles, err := ProfilesDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(profiles), "folder-access.json"), nil
}

// encodeFolderAnswers is the one form of the answer file: what is saved, and
// all that is trusted when read.
func encodeFolderAnswers(answers map[string]string) ([]byte, error) {
	raw, err := json.Marshal(folderAccess{Version: folderAccessVersion, Folders: answers})
	return append(raw, '\n'), err
}

// parseFolderAnswers reads an answer file. whole is false when the file is not
// exactly what this program writes (another version or value, a folder named
// twice); answers then holds the folders whose yes or no still reads.
func parseFolderAnswers(raw []byte) (answers map[string]string, whole bool) {
	var saved struct {
		Folders map[string]json.RawMessage `json:"folders"`
	}
	answers = map[string]string{}
	if json.Unmarshal(raw, &saved) != nil {
		return answers, false
	}
	for folder, value := range saved.Folders {
		var answer string
		if json.Unmarshal(value, &answer) == nil && (answer == folderYes || answer == folderNo) {
			answers[folder] = answer
		}
	}
	written, err := encodeFolderAnswers(answers)
	return answers, err == nil && bytes.Equal(raw, written)
}

// folderAnswers is the saved answers, none when nothing was saved. A file that
// is there but cannot be trusted (others can read or write it, or it is not
// understood) is an error, and then no path closes a folder: a saved no may be
// in it.
func folderAnswers() (map[string]string, error) {
	path, err := folderAccessPath()
	if err != nil {
		return map[string]string{}, nil // no place a file could have been saved
	}
	raw, err := readProtected(path)
	// ENOTDIR: a file stands where a folder above would, so there is none.
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return map[string]string{}, nil
	}
	if err == nil && ownedByProcess(path) {
		if answers, whole := parseFolderAnswers(raw); whole {
			return answers, nil
		}
	}
	return nil, InputError(terminalSafe("the saved folder answers in " + path + " cannot be used (it is not yours alone to read and write, or it is not understood), so no folder is closed."))
}

// askForAnswer is the question about the folders of problems, with the command
// that saves the person's answer for them.
func askForAnswer(problems []unsafePathProblem) string {
	var shown, quoted []string
	for _, p := range problems {
		shown = append(shown, p.path)
		quoted = append(quoted, shellQuote(p.path))
	}
	return terminalSafe(fmt.Sprintf(folderQuestion, strings.Join(shown, ", ")) +
		" Ask the person, and save only their own answer: capsulectl plugin folders --allow " + strings.Join(quoted, " --allow ") +
		" (or --deny for a no), then run the command again.")
}

// ownedByProcess reports whether path itself is this user's: a file another
// account put there says nothing about the person, also to a root run.
func ownedByProcess(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	uid, _, _ := healProcess()
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// savedNos is the noes of an answer file that cannot be trusted, kept when it
// is replaced: a no only ever stops a closing, a yes from it could start one.
// Only a regular file is opened: a pipe in its place would never answer.
func savedNos() map[string]string {
	nos := map[string]string{}
	path, err := folderAccessPath()
	if err != nil {
		return nos
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nos
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nos
	}
	answers, _ := parseFolderAnswers(raw)
	for folder, answer := range answers {
		if answer == folderNo {
			nos[folder] = answer
		}
	}
	return nos
}

// saveFolderAnswers puts a new protected file over whatever is there. The
// caller holds the lock.
func saveFolderAnswers(answers map[string]string) error {
	path, err := folderAccessPath()
	if err != nil {
		return err
	}
	raw, err := encodeFolderAnswers(answers)
	if err != nil {
		return err
	}
	next := path + ".new"
	if err := os.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := AtomicFile(next, raw, false); err != nil {
		return err
	}
	if err := os.Rename(next, path); err != nil {
		return err
	}
	// Synced, so that a crash cannot bring an earlier yes back over a no.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// resolvedFolder is the path an answer is kept under.
func resolvedFolder(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return filepath.Clean(path)
}

// lockFolderAnswers holds the one lock a writer of the answers keeps from
// reading them until they are saved, so that no answer is lost.
func lockFolderAnswers() (release func() error, err error) {
	path, err := folderAccessPath()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := lockFile(path+".lock", profileLockWait, 50*time.Millisecond)
	if errors.Is(err, errLockHeld) {
		return nil, InputError("another run is saving a folder answer: try again when it has finished")
	}
	if err != nil {
		return nil, err
	}
	return f.Close, nil
}

// recordFolderAnswers adds what the person said to the saved answers and
// returns them all. A folder named both ways saves nothing.
func recordFolderAnswers(home string, allow, deny []string) (map[string]string, error) {
	if len(allow)+len(deny) == 0 {
		return folderAnswers()
	}
	said := map[string]string{}
	for _, folder := range allow {
		real, err := ownFolderInHome(home, folder)
		if err != nil {
			return nil, err
		}
		said[real] = folderYes
	}
	for _, folder := range deny {
		if !filepath.IsAbs(folder) {
			return nil, InputError("name the folder by its full path: " + terminalSafe(folder))
		}
		real := resolvedFolder(folder)
		if said[real] == folderYes {
			return nil, InputError("nothing saved: " + terminalSafe(folder) + " is named by both --allow and --deny")
		}
		said[real] = folderNo
	}
	release, err := lockFolderAnswers()
	if err != nil {
		return nil, err
	}
	defer func() { _ = release() }()
	answers, err := folderAnswers()
	if err != nil {
		answers = savedNos()
	}
	maps.Copy(answers, said)
	return answers, saveFolderAnswers(answers)
}

// deniedFolder is the first of problems the person said no to.
func deniedFolder(answers map[string]string, problems []unsafePathProblem) (string, bool) {
	for _, p := range problems {
		if answers[resolvedFolder(p.path)] == folderNo {
			return p.path, true
		}
	}
	return "", false
}

func saidNo(folder string) string {
	return terminalSafe("the person said no to removing other accounts' write access to " + folder +
		", so it is left as it is (to record a new answer of theirs: capsulectl plugin folders --allow " + shellQuote(folder) + ")")
}

// onlyWritable reports whether every problem is one the heal can close: a
// folder under home whose only fault is group or other write.
func onlyWritable(home string, problems []unsafePathProblem) bool {
	real := resolvedFolder(home)
	for _, p := range problems {
		if p.owner || p.unresolved || !errors.Is(p.err, errWritable) || !within(real, resolvedFolder(p.path)) {
			return false
		}
	}
	return len(problems) > 0
}

// within reports whether path is dir or under it.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// healForDispatch runs before a plugin command: when the per-user plugin of
// that name is refused only because folders are writable by others, it closes
// them if the person agreed for every one, and discovers again. Otherwise it
// changes nothing and returns why, when it can say more than the refusal does.
func healForDispatch(c *cobra.Command, name string, plugins []pluginInfo, refused []refusedPlugin) ([]pluginInfo, []refusedPlugin, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || !userPluginRefused(home, name, plugins, refused) || !userRootIsTrusted(home) {
		return plugins, refused, nil
	}
	problems := userRootAncestryProblems(home)
	if !onlyWritable(home, problems) {
		return plugins, refused, nil
	}
	stop := func(why string) ([]pluginInfo, []refusedPlugin, error) {
		return nil, nil, pluginRefusal{InputError(why + " The capsulectl-" + name + " plugin is refused until then.")}
	}
	// An unusable file holds no answer, so the question is asked again.
	answers, unusable := folderAnswers()
	if folder, denied := deniedFolder(answers, problems); denied {
		return stop(saidNo(folder) + ".")
	}
	if slices.ContainsFunc(problems, func(p unsafePathProblem) bool { return answers[resolvedFolder(p.path)] != folderYes }) {
		// The refusal as it was, last: it ends in the fix a person can paste.
		why := askForAnswer(problems) + " " + refusedPluginError(name, refused).Error()
		if unusable != nil {
			why = unusable.Error() + " " + why
		}
		return nil, nil, pluginRefusal{InputError(why)}
	}
	// Exactly the folders just judged: one that opens now is not closed.
	h := healProblems(home, problems, consentHealedReason)
	for _, path := range h.ChmodGoW {
		if _, failed := h.Failed[path]; !failed {
			line := fmt.Sprintf(folderClosedLine, terminalSafe(path))
			if slices.Contains(h.SetgidDropped, path) {
				line += " " + folderSetgidLine
			}
			fmt.Fprintln(c.ErrOrStderr(), line)
		}
	}
	if h.State == "refused" || len(h.Failed) > 0 {
		why := cmp.Or(h.why, h.Error)
		for _, path := range slices.Sorted(maps.Keys(h.Failed)) {
			why += " " + path + ": " + h.Failed[path]
		}
		return stop("capsulectl could not remove other accounts' write access (" + terminalSafe(strings.TrimSpace(why)) + ").")
	}
	plugins, refused = discoverPluginFor(name)
	return plugins, refused, nil
}

// pluginFoldersCommand is `plugin folders`: it saves what the person said, and
// changes no folder.
func pluginFoldersCommand() *cobra.Command {
	var allow, deny []string
	c := &cobra.Command{
		Use:   "folders",
		Short: "Show or save the person's answer about folders other accounts can write",
		Long: "Without a flag, lists the folders on the plugin root's path that other accounts can write and the saved answers, and changes nothing. " +
			"--allow and --deny save the person's answer for a folder and change no folder; a later run's answer replaces an earlier one, " +
			"and a folder named by both in one run saves nothing. " +
			"Save only what the person themselves answered. With a saved yes, a later plugin command removes their write access first; " +
			"with a saved no it stays stopped, and so do doctor, plugin install and the checkpoint cadence.",
		Args: NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			home, err := os.UserHomeDir()
			if err != nil || home == "" {
				return InputError("HOME is not set, so there is no plugin root whose folders could be listed")
			}
			answers, err := recordFolderAnswers(home, allow, deny)
			// A list is asked for to find out what to answer, so an unusable
			// file is reported in it.
			unusable := ""
			if err != nil {
				if len(allow)+len(deny) > 0 {
					return err
				}
				answers, unusable = map[string]string{}, err.Error()
			}
			open := []string{}
			for _, p := range userRootAncestryProblems(home) {
				if errors.Is(p.err, errWritable) {
					open = append(open, p.path)
				}
			}
			listed := map[string]any{"open": open, "answers": answers}
			if unusable != "" {
				listed["unusable"] = unusable
			}
			return Output(c, listed)
		},
	}
	c.Flags().StringArrayVar(&allow, "allow", nil, "a folder the person agreed to close to other accounts' writes (repeatable)")
	c.Flags().StringArrayVar(&deny, "deny", nil, "a folder the person said to leave as it is (repeatable)")
	return c
}

// ownFolderInHome is folder resolved, when it is the person's home or inside it
// and theirs.
func ownFolderInHome(home, folder string) (string, error) {
	refuse := func(why string) (string, error) {
		return "", InputError("not saved: " + terminalSafe(folder) + " " + why)
	}
	if !filepath.IsAbs(folder) {
		return refuse("is not a full path")
	}
	real, err := filepath.EvalSymlinks(folder)
	if errors.Is(err, fs.ErrNotExist) {
		return refuse("does not exist")
	}
	if err != nil {
		return refuse("does not resolve")
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return refuse("is not a folder")
	}
	if !within(resolvedFolder(home), real) {
		return refuse("is not inside your home folder")
	}
	uid, _, _ := healProcess()
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
		return refuse("is not owned by you")
	}
	return real, nil
}
