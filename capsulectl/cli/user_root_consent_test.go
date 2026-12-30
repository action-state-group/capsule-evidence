// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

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
	assert.Empty(t, folderAnswers())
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

func TestAnAnswerFileNotUnderstoodHoldsNoAnswer(t *testing.T) {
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
		require.ErrorContains(t, err, "May I remove their write access?", name)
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
