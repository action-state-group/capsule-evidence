// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptRepo is a throwaway git repository holding a copy of one of this
// repository's scripts under scripts/, so the script's cd to its parent
// lands there, plus files.
func scriptRepo(t *testing.T, script string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	body, err := os.ReadFile(filepath.Join("..", "scripts", script))
	require.NoError(t, err)
	files["scripts/"+script] = string(body)
	for name, text := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(text), 0o755))
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	return dir
}

// A go list that fails must fail the neutral-modules check, not pass it with
// an empty graph.
func TestCheckNeutralDepsFailsWhenGoListFails(t *testing.T) {
	dir := scriptRepo(t, "check-neutral-deps.sh", map[string]string{})
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
	cmd := exec.Command("bash", filepath.Join(dir, "scripts", "check-neutral-deps.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	require.Error(t, err, string(out))
	assert.Contains(t, string(out), "go list failed")
}

// The base package's dependency check: package cli names no capsule-viewer
// package and no other capsule-cli package (the plugins and the deal pieces
// build on cli, never the reverse), and a clean list passes.
func TestCheckNeutralDepsFlagsNonBaseDependenciesOfTheBasePackage(t *testing.T) {
	const prefix = "github.com/action-state-group/"
	for name, tc := range map[string]struct {
		deps string
		fail string
	}{
		"clean":       {deps: prefix + "capsule-evidence/capsulectl/cli\n" + prefix + "agent-action-capsule/go/canonical\n"},
		"viewer":      {deps: prefix + "capsule-evidence/capsulectl/cli\n" + prefix + "capsule-viewer/go/emitter\n", fail: "depends on capsule-viewer"},
		"dealcheck":   {deps: prefix + "capsule-evidence/capsulectl/cli\n" + prefix + "capsule-evidence/capsulectl/dealcheck\n", fail: "non-base package " + prefix + "capsule-evidence/capsulectl/dealcheck"},
		"module root": {deps: prefix + "capsule-evidence/capsulectl/cli\n" + prefix + "capsule-evidence/capsulectl\n", fail: "non-base package " + prefix + "capsule-evidence/capsulectl"},
		"settlement":  {deps: prefix + "capsule-evidence/capsulectl/cli\n" + prefix + "capsule-evidence/capsulectl/settlement\n", fail: "non-base package " + prefix + "capsule-evidence/capsulectl/settlement"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scriptRepo(t, "check-neutral-deps.sh", map[string]string{"go.mod": "module github.com/action-state-group/capsule-evidence/capsulectl\n"})
			bin := t.TempDir()
			deps := filepath.Join(bin, "deps.txt")
			require.NoError(t, os.WriteFile(deps, []byte(tc.deps), 0o644))
			self := prefix + "capsule-evidence/capsulectl"
			stub := "#!/bin/sh\ncase \"$*\" in\n\"list -m\") echo " + self + " ;;\n*-test*) echo " + self + " ;;\n*) cat " + deps + " ;;\nesac\n"
			require.NoError(t, os.WriteFile(filepath.Join(bin, "go"), []byte(stub), 0o755))
			cmd := exec.Command("bash", filepath.Join(dir, "scripts", "check-neutral-deps.sh"))
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if tc.fail == "" {
				require.NoError(t, err, string(out))
				return
			}
			require.Error(t, err, string(out))
			assert.Contains(t, string(out), tc.fail)
		})
	}
}
