// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// capsule-evidence#1631: before an ordinary plugin command the program closes
// a folder to other accounts only when the person said yes to that folder.

const closedSuffix = " again, so I removed their write access, as you agreed."

// loosened is a deal plugin under a HOME a host has made group-writable.
func loosened(t *testing.T) (home, root, marker string) {
	t.Helper()
	home, root, marker = dealHome(t, "")
	chmodOwnGroup(t, home, 0o775)
	return home, root, marker
}

func tick(t *testing.T) (string, error) {
	t.Helper()
	return invoke(t, "", "deal", "tick")
}

func allow(t *testing.T, folders ...string) {
	t.Helper()
	answer(t, "--allow", folders...)
}

func answer(t *testing.T, flag string, folders ...string) {
	t.Helper()
	args := []string{"plugin", "folders"}
	for _, f := range folders {
		args = append(args, flag, f)
	}
	out, err := invoke(t, "", args...)
	require.NoError(t, err, out)
}

func TestASavedYesClosesTheFolderBeforeAPluginCommand(t *testing.T) {
	home, _, marker := loosened(t)
	allow(t, home)
	assert.Equal(t, uint32(0o775), modeOf(t, home), "saving the answer changes no folder")

	stdout, stderr := invokeApart(t, "deal", "tick")
	assert.Contains(t, stderr, "Other accounts on this computer could change files in "+home+closedSuffix)
	assert.NotContains(t, stdout, "write access", "stdout is the command's own")
	assert.True(t, ran(marker))
	assert.Equal(t, uint32(0o755), modeOf(t, home))

	// A host loosens it again: the same answer stands.
	chmodOwnGroup(t, home, 0o775)
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.Contains(t, out, closedSuffix)
	assert.Equal(t, uint32(0o755), modeOf(t, home))
}

func TestASavedYesAlsoCoversACoreCommandThatForwards(t *testing.T) {
	home, _, marker := loosened(t)
	allow(t, home)
	out, err := invoke(t, "", "bundle", "--profile", "deal", "--root", "abc")
	require.NoError(t, err, out)
	assert.Contains(t, out, closedSuffix)
	assert.True(t, ran(marker))
}

func TestFoldersThatAreFineAskNothing(t *testing.T) {
	_, _, marker := dealHome(t, "")
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "write access")
	assert.True(t, ran(marker))
}

func TestWithNoAnswerNothingChangesAndTheQuestionIsAsked(t *testing.T) {
	home, _, marker := loosened(t)
	out, err := tick(t)
	require.ErrorIs(t, err, ErrInput, out)
	assert.Contains(t, err.Error(), fmt.Sprintf(folderQuestion, home))
	assert.Contains(t, err.Error(), "capsulectl plugin folders --allow "+home)
	assert.Contains(t, err.Error(), "fix: ")
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	assert.False(t, ran(marker))
}

func TestASavedNoStopsEveryPathAndSaysWhy(t *testing.T) {
	home, root, marker := loosened(t)
	answer(t, "--deny", home)
	why := "the person said no to removing other accounts' write access to " + home

	for name, args := range map[string][]string{
		"plugin command": {"deal", "tick"},
		"forwarded":      {"bundle", "--profile", "deal", "--root", "abc"},
		"cadence":        {"cll", "checkpoint", "cadence", "--profile", "deal"},
	} {
		out, err := invoke(t, "", args...) // each in a new command tree
		require.ErrorIs(t, err, ErrInput, "%s: %s", name, out)
		assert.Contains(t, err.Error(), why, name)
		assert.NotContains(t, err.Error(), "May I remove", name)
	}
	doctor := doctorUserRoot()
	assert.Equal(t, "refused", doctor.State)
	assert.Contains(t, doctor.Error, why)
	install := healInstallPath(home)
	assert.Equal(t, "refused", install.State)
	assert.Contains(t, install.why, why)
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	assert.False(t, ran(marker))

	// The last answer wins, both ways.
	allow(t, home)
	out, err := tick(t)
	require.NoError(t, err, out)
	require.FileExists(t, marker)
	chmodOwnGroup(t, home, 0o775)
	answer(t, "--deny", home)
	_, err = tick(t)
	require.ErrorContains(t, err, why)
	assert.NotEmpty(t, root)
}

func TestASecondOpenFolderChangesNothing(t *testing.T) {
	home, _, marker := loosened(t)
	local := filepath.Join(home, ".local")
	chmodOwnGroup(t, local, 0o775)
	allow(t, home)
	_, err := tick(t)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, err.Error(), fmt.Sprintf(folderQuestion, home+", "+local), "every open folder is named")
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	assert.Equal(t, uint32(0o775), modeOf(t, local))
	assert.False(t, ran(marker))

	allow(t, local)
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.True(t, ran(marker))
}

func TestAFailedClosingRunsNothing(t *testing.T) {
	for name, failOn := range map[string]int{"all of it": 1, "part of it": 2} {
		t.Run(name, func(t *testing.T) {
			home, _, marker := loosened(t)
			local := filepath.Join(home, ".local")
			chmodOwnGroup(t, local, 0o775)
			allow(t, home, local)
			calls := 0
			seam(t, &healChmod, func(fd int, mode uint32) error {
				if calls++; calls >= failOn {
					return errors.New("injected")
				}
				return unix.Fchmod(fd, mode)
			})
			out, err := tick(t)
			require.ErrorIs(t, err, ErrInput, out)
			assert.Contains(t, err.Error(), "could not remove other accounts' write access")
			assert.Contains(t, err.Error(), "injected")
			assert.False(t, ran(marker))
		})
	}
}

func TestACadenceThatPartlyFailsDoesNotHealAgain(t *testing.T) {
	home, _, marker := loosened(t)
	local := filepath.Join(home, ".local")
	chmodOwnGroup(t, local, 0o775)
	allow(t, home, local)
	calls := 0
	seam(t, &healChmod, func(fd int, mode uint32) error {
		if calls++; calls == 2 {
			return errors.New("injected")
		}
		return unix.Fchmod(fd, mode)
	})
	lines, rest, err := cadenceLines(t)
	require.ErrorIs(t, err, ErrInput, rest)
	require.NotNil(t, lines["plugin_unavailable"], rest)
	assert.Equal(t, 2, calls)
	assert.False(t, ran(marker))
}

func TestAClosingAnotherRunDidFirstSaysNothing(t *testing.T) {
	home, _, marker := loosened(t)
	allow(t, home)
	seam(t, &healBeforePreflight, func() { require.NoError(t, os.Chmod(home, 0o755)) })
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "write access")
	assert.True(t, ran(marker))
}

func TestPluginFoldersSavesOnlyTheirOwnFoldersInHome(t *testing.T) {
	home, _, _ := loosened(t)
	file := filepath.Join(home, "notes")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for folder, why := range map[string]string{
		"relative":                     "is not a full path",
		filepath.Join(home, "missing"): "does not exist",
		file:                           "is not a folder",
		safeTempDir(t):                 "is not inside your home folder",
		filepath.Dir(home):             "is not inside your home folder",
	} {
		_, err := invoke(t, "", "plugin", "folders", "--allow", folder)
		require.ErrorIs(t, err, ErrInput, folder)
		assert.Contains(t, err.Error(), why, folder)
	}
	seam(t, &healProcess, func() (int, int, []int) { return os.Getuid() + 1, os.Getgid(), nil })
	_, err := invoke(t, "", "plugin", "folders", "--allow", home)
	require.ErrorContains(t, err, "is not owned by you")
	assert.Empty(t, savedAnswers(t))
}

func TestPluginFoldersListsAndChangesNothing(t *testing.T) {
	home, _, _ := loosened(t)
	listed := func() (v struct {
		Open    []string          `json:"open"`
		Answers map[string]string `json:"answers"`
	}) {
		out, err := invoke(t, "", "plugin", "folders")
		require.NoError(t, err, out)
		require.NoError(t, json.Unmarshal([]byte(out), &v), out)
		return v
	}
	before := listed()
	assert.Equal(t, []string{home}, before.Open)
	assert.Empty(t, before.Answers)
	path, err := folderAccessPath()
	require.NoError(t, err)
	assert.NoFileExists(t, path)

	allow(t, home)
	assert.Equal(t, map[string]string{home: folderYes}, listed().Answers)
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestAnAnswerFileNotUnderstoodClosesNothing(t *testing.T) {
	home, _, marker := loosened(t)
	allow(t, home)
	path, err := folderAccessPath()
	require.NoError(t, err)
	saved, err := os.ReadFile(path)
	require.NoError(t, err)
	for name, spoil := range map[string]func(){
		"readable by others": func() { require.NoError(t, os.Chmod(path, 0o644)) },
		"not JSON":           func() { require.NoError(t, os.WriteFile(path, []byte("yes"), 0o600)) },
		"another version": func() {
			require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `{"version":"folder-access/v9","folders":{%q:"yes"}}`, home), 0o600))
		},
	} {
		spoil()
		_, err := tick(t)
		require.ErrorContains(t, err, "cannot be used", name)
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.WriteFile(path, saved, 0o600))
	}
	assert.False(t, ran(marker))
}

func TestARulesCheckProgramChangedWhileOpenIsRefusedAfterTheClosing(t *testing.T) {
	home, root, marker := dealHome(t, "")
	program := filepath.Join(root, "rules-check")
	require.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\n"), 0o700))
	pin := ProfileRulesChecker{Command: []string{program}, SHA256: BytesDigest([]byte("#!/bin/sh\n"))}
	chmodOwnGroup(t, home, 0o775)
	require.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\nexit 0\n"), 0o700))

	allow(t, home)
	out, err := tick(t)
	require.NoError(t, err, out)
	require.True(t, ran(marker))
	_, cleanup, err := checkExecutableCopy(pin)
	defer cleanup()
	assert.ErrorIs(t, err, errCheckPluginChanged)
}

func TestAFolderNamedBothWaysSavesNothing(t *testing.T) {
	home, _, _ := loosened(t)
	for _, args := range [][]string{
		{"--allow", home, "--deny", home},
		{"--deny", home, "--allow", home},
	} {
		_, err := invoke(t, "", append([]string{"plugin", "folders"}, args...)...)
		require.ErrorContains(t, err, "is named by both --allow and --deny")
		assert.Empty(t, savedAnswers(t))
	}
}

func TestSavingAnAnswerWaitsForTheOneBeingSaved(t *testing.T) {
	home, _, _ := loosened(t)
	local := filepath.Join(home, ".local")
	release, err := lockFolderAnswers()
	require.NoError(t, err)
	seam(t, &profileLockWait, 100*time.Millisecond)
	_, err = invoke(t, "", "plugin", "folders", "--allow", local)
	require.ErrorContains(t, err, "another run is saving a folder answer")

	profileLockWait = 30 * time.Second
	done := make(chan error)
	go func() {
		_, err := recordFolderAnswers(home, []string{local}, nil)
		done <- err
	}()
	// Saved by the run that holds the lock, while the other one waits.
	require.NoError(t, saveFolderAnswers(map[string]string{home: folderNo}))
	require.NoError(t, release())
	require.NoError(t, <-done)
	assert.Equal(t, map[string]string{home: folderNo, local: folderYes}, savedAnswers(t))
}

func TestARefusalEscapesControlCharactersInAFolderName(t *testing.T) {
	why := saidNo("/h/a\nb\x1b[2J")
	assert.NotContains(t, why, "\n")
	assert.NotContains(t, why, "\x1b")
	assert.Contains(t, why, `a\x0ab\x1b[2J`)
}

func TestALauncherGoneDuringTheClosingIsNotReportedAsRun(t *testing.T) {
	home, root, marker := loosened(t)
	allow(t, home)
	launcher := filepath.Join(root, pluginLauncherPrefix+"deal")
	seam(t, &healBeforePreflight, func() { require.NoError(t, os.Remove(launcher)) })
	out, err := tick(t)
	require.ErrorIs(t, err, ErrInput, out)
	assert.ErrorContains(t, err, "is not installed")
	assert.False(t, ran(marker))
}

// `profile retire --new-log` looks for the log's plugin itself, so it closes
// the folders as agreed before it changes a profile, or changes none.
func TestRetireWithANewLogClosesTheFolderOnlyWithAYes(t *testing.T) {
	for name, tc := range map[string]struct {
		before func(t *testing.T, home, launcher string)
		want   string // "" is a retire that succeeds
	}{
		"a yes":     {before: func(t *testing.T, home, _ string) { allow(t, home) }},
		"no answer": {want: "May I remove their write access, now and again later"},
		"a no": {before: func(t *testing.T, home, _ string) { answer(t, "--deny", home) },
			want: "the person said no"},
		"a failed closing": {before: func(t *testing.T, home, _ string) {
			allow(t, home)
			seam(t, &healChmod, func(int, uint32) error { return errors.New("injected") })
		}, want: "could not remove other accounts' write access"},
		"still refused": {before: func(t *testing.T, home, launcher string) {
			allow(t, home)
			require.NoError(t, os.Chmod(launcher, 0o777))
		}, want: "is refused"},
	} {
		t.Run(name, func(t *testing.T) {
			home, root := installHome(t)
			ops := retireOn(t, "2026-12-24")
			p, _ := jsonlWithARecord(t)
			p.Log, p.Operator = "keeper", "test-operator"
			require.NoError(t, SaveProfile(p, true))
			require.NoError(t, os.MkdirAll(root, 0o755))
			for dir := root; dir != home; dir = filepath.Dir(dir) {
				require.NoError(t, os.Chmod(dir, 0o755))
			}
			marker := filepath.Join(safeTempDir(t), "ran")
			launcher := writeLauncher(t, root, "capsulectl-keeper", "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then echo '{\"name\":\"keeper\",\"vendor\":\"t\",\"version\":\"1\",\"plugin_api\":\"cli-plugin/v1\",\"subcommands\":[\"store\"]}'; exit 0; fi\necho ran >> "+marker+"\n", 0o755)
			home, err := filepath.EvalSymlinks(home)
			require.NoError(t, err)
			chmodOwnGroup(t, home, 0o775)
			if tc.before != nil {
				tc.before(t, home, launcher)
			}

			out, err := invokeRetire(t, ops, "profile", "retire", p.Name, "--new-log", "another-log")

			now, loadErr := LoadProfile(p.Name)
			require.NoError(t, loadErr)
			_, retiredErr := LoadProfile(p.Name + "-retired-20261224")
			if tc.want == "" {
				require.NoError(t, err, out)
				assert.Equal(t, "another-log", now.LogID)
				require.NoError(t, retiredErr)
				assert.True(t, ran(marker))
				assert.Equal(t, uint32(0o755), modeOf(t, home))
				return
			}
			require.ErrorIs(t, err, ErrInput, out)
			assert.ErrorContains(t, err, tc.want)
			assert.Equal(t, p.LogID, now.LogID, "the profile is unchanged")
			assert.Error(t, retiredErr, "no retired profile is written")
			assert.False(t, ran(marker), "store init is not run")
		})
	}
}

func savedAnswers(t *testing.T) map[string]string {
	t.Helper()
	answers, err := folderAnswers()
	require.NoError(t, err)
	return answers
}

// A host that loosens folders may loosen the answer file too: a saved no in it
// still stops every path, and a new answer replaces the file.
func TestALoosenedAnswerFileClosesNothingUntilAnsweredAgain(t *testing.T) {
	home, _, marker := loosened(t)
	local := filepath.Join(home, ".local")
	answer(t, "--deny", local)
	allow(t, home)
	path, err := folderAccessPath()
	require.NoError(t, err)
	require.NoError(t, os.Chmod(path, 0o664))

	for name, args := range map[string][]string{
		"plugin command": {"deal", "tick"},
		"cadence":        {"cll", "checkpoint", "cadence", "--profile", "deal"},
	} {
		out, err := invoke(t, "", args...)
		require.ErrorIs(t, err, ErrInput, "%s: %s", name, out)
		assert.Contains(t, err.Error(), "cannot be used", name)
		assert.Contains(t, err.Error(), "capsulectl plugin folders --allow", name)
	}
	doctor := doctorUserRoot()
	assert.Equal(t, "refused", doctor.State)
	assert.Contains(t, doctor.Error, "cannot be used")
	install := healInstallPath(home)
	assert.Equal(t, "refused", install.State)
	assert.Contains(t, install.why, "cannot be used")
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	assert.False(t, ran(marker))

	allow(t, home)
	assert.Equal(t, map[string]string{local: folderNo, home: folderYes}, savedAnswers(t), "the yes is the new one, the no is kept")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.True(t, ran(marker))
}

func TestADroppedSetgidBitIsSaid(t *testing.T) {
	home, _, _ := loosened(t)
	require.NoError(t, os.Chmod(home, 0o775|os.ModeSetgid))
	allow(t, home)
	seam(t, &healChmod, func(fd int, mode uint32) error { return unix.Fchmod(fd, mode&^unix.S_ISGID) })
	out, err := tick(t)
	require.NoError(t, err, out)
	assert.Contains(t, out, closedSuffix+" "+folderSetgidLine)
}

// Anything in the file that is not understood closes nothing, and every no
// that can still be read survives the next answer.
func TestAnAnswerNotUnderstoodKeepsEveryReadableNo(t *testing.T) {
	home, _, marker := loosened(t)
	allow(t, home)
	path, err := folderAccessPath()
	require.NoError(t, err)
	for name, folders := range map[string]string{
		"an unknown answer": `{"/kept":"no","/x":"maybe"}`,
		"not a string":      `{"/kept":"no","/x":42}`,
		"a folder twice":    `{"/kept":"no","/x":"no","/x":"nope"}`,
	} {
		require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `{"version":%q,"folders":%s}`, folderAccessVersion, folders), 0o600))
		_, err := tick(t)
		require.ErrorContains(t, err, "cannot be used", name)
		assert.Equal(t, "refused", doctorUserRoot().State, name)
		require.NoError(t, os.Chmod(path, 0o664))
		allow(t, home)
		assert.Equal(t, map[string]string{"/kept": folderNo, home: folderYes}, savedAnswers(t), name)
	}
	require.NoError(t, os.WriteFile(path, []byte(`{"folders":{"/kept":"no"}}`), 0o600))
	allow(t, home)
	assert.Equal(t, folderNo, savedAnswers(t)["/kept"], "a no without a version is kept")
	for name, content := range map[string]string{"no folders": "", "null folders": `,"folders":null`} {
		require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `{"version":%q%s}`, folderAccessVersion, content), 0o600))
		_, err := tick(t)
		require.ErrorContains(t, err, "cannot be used", name)
	}
	assert.False(t, ran(marker))
}

func TestAPipeInPlaceOfTheAnswerFileIsReplaced(t *testing.T) {
	home, _, _ := loosened(t)
	path, err := folderAccessPath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, unix.Mkfifo(path, 0o600))
	// readProtected must not open it either.
	_, err = tick(t)
	require.ErrorContains(t, err, "cannot be used")
	allow(t, home)
	assert.Equal(t, map[string]string{home: folderYes}, savedAnswers(t))
}

// The answer file in every state it can be found in: only a missing one and
// the person's own, written by this program, are believed.
func TestWhichAnswerFilesAreBelieved(t *testing.T) {
	_, _, _ = loosened(t)
	path, err := folderAccessPath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	answers, err := folderAnswers()
	require.NoError(t, err, "no file")
	assert.Empty(t, answers)

	written, err := encodeFolderAnswers(map[string]string{"/kept": folderNo})
	require.NoError(t, err)
	put := func(content []byte) func() {
		return func() { require.NoError(t, os.WriteFile(path, content, 0o600)) }
	}
	for name, tc := range map[string]struct {
		make     func()
		uid      int // added to the process's own
		believed bool
		kept     bool // the no survives the next answer
	}{
		"as written":      {make: put(written), believed: true, kept: true},
		"broken JSON":     {make: put(written[:len(written)-4])},
		"unknown field":   {make: put(append([]byte(`{"extra":1,`), written[1:]...)), kept: true},
		"written by hand": {make: put(append(written, ' ')), kept: true},
		// Canonical but for the second key: the later yes must not be believed.
		"a no then a yes": {make: put(fmt.Appendf(nil, `{"version":%q,"folders":{"/kept":"no","/kept":"yes"}}`+"\n", folderAccessVersion))},
		"a link": {make: func() {
			other := filepath.Join(t.TempDir(), "other")
			require.NoError(t, os.WriteFile(other, written, 0o600))
			require.NoError(t, os.Symlink(other, path))
		}},
		"another owner": {make: put(written), uid: 1, kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(path))
			tc.make()
			seam(t, &healProcess, func() (int, int, []int) { return os.Getuid() + tc.uid, os.Getgid(), nil })
			_, err := folderAnswers()
			assert.Equal(t, tc.believed, err == nil, err)
			local := resolvedFolder(filepath.Dir(path))
			require.NoError(t, saveNewAnswer(local))
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			got, whole := parseFolderAnswers(raw)
			assert.True(t, whole, "a new answer leaves a file as written")
			assert.Equal(t, folderNo, got[local])
			assert.Equal(t, tc.kept, got["/kept"] == folderNo)
		})
	}
}

func saveNewAnswer(folder string) error {
	_, err := recordFolderAnswers("", nil, []string{folder})
	return err
}

// With an answer file that cannot be used, the refusal and the list both still
// say which folders the question is about.
func TestAnUnusableAnswerFileStillNamesTheFolders(t *testing.T) {
	home, _, _ := loosened(t)
	allow(t, home)
	path, err := folderAccessPath()
	require.NoError(t, err)
	require.NoError(t, os.Chmod(path, 0o664))

	_, err = tick(t)
	require.ErrorContains(t, err, "cannot be used")
	assert.ErrorContains(t, err, fmt.Sprintf(folderQuestion, home))
	assert.ErrorContains(t, err, "capsulectl plugin folders --allow "+home)

	out, err := invoke(t, "", "plugin", "folders")
	require.NoError(t, err, out)
	var listed struct {
		Open     []string `json:"open"`
		Unusable string   `json:"unusable"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &listed), out)
	assert.Equal(t, []string{home}, listed.Open)
	assert.Contains(t, listed.Unusable, "cannot be used")
}
