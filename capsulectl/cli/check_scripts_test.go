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

// The moved-paths check reports repository paths into the moved trees, not
// URLs that happen to contain the same words, and --fail turns it into an
// error.
func TestCheckMovedPaths(t *testing.T) {
	dir := scriptRepo(t, "check-moved-paths.sh", map[string]string{
		"docs/a.md": "see skills/deal/SKILL.md\n",
		"docs/b.md": "fetched from https://example.test/api/plugins/cmd/demo\n",
		"docs/c.md": "the agent host's copy: /path/to/the/agent/skills/deal/SKILL.md\n",
		"Makefile":  "\tcd $(root)/plugins/cmd/capsulectl-deal\n",

		"changelog.d/x.md": "- **Changed:** removed skills/deal/SKILL.md\n",
	})
	run := func(args ...string) (string, error) {
		out, err := exec.Command("bash", append([]string{filepath.Join(dir, "scripts", "check-moved-paths.sh")}, args...)...).CombinedOutput()
		return string(out), err
	}
	out, err := run()
	require.NoError(t, err, "warn mode never fails")
	assert.Contains(t, out, "::warning::docs/a.md references a moved path")
	assert.Contains(t, out, "::warning::Makefile references a moved path")
	assert.NotContains(t, out, "docs/b.md", "a URL is not a repository path")
	assert.NotContains(t, out, "docs/c.md", "an absolute path is not a repository path")
	assert.NotContains(t, out, "changelog.d", "a fragment is history on its way into CHANGELOG.md")

	out, err = run("--fail")
	require.Error(t, err)
	assert.Contains(t, out, "::error::docs/a.md")
}

// With --fail, a repository with nothing pointing into the moved trees
// passes; one where a moved tree still exists fails; and a git grep that
// cannot run (here, no repository at all) fails the check rather than
// reading as no hits.
func TestCheckMovedPathsFailMode(t *testing.T) {
	clean := scriptRepo(t, "check-moved-paths.sh", map[string]string{"docs/a.md": "nothing moved here\n"})
	out, err := exec.Command("bash", filepath.Join(clean, "scripts", "check-moved-paths.sh"), "--fail").CombinedOutput()
	require.NoError(t, err, string(out))

	tree := scriptRepo(t, "check-moved-paths.sh", map[string]string{"plugins/go.mod": "module x\n"})
	out, err = exec.Command("bash", filepath.Join(tree, "scripts", "check-moved-paths.sh"), "--fail").CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "::error::plugins/ still exists")

	norepo := t.TempDir()
	body, err := os.ReadFile(filepath.Join("..", "scripts", "check-moved-paths.sh"))
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(norepo, "scripts"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(norepo, "scripts", "check-moved-paths.sh"), body, 0o755))
	cmd := exec.Command("bash", filepath.Join(norepo, "scripts", "check-moved-paths.sh"), "--fail")
	cmd.Env = append(os.Environ(), "GIT_CEILING_DIRECTORIES="+filepath.Dir(norepo))
	out, err = cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, string(out))
	assert.Equal(t, 2, exit.ExitCode(), string(out))
	assert.Contains(t, string(out), "git grep failed")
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
		"clean":       {deps: prefix + "capsule-cli/cli\n" + prefix + "agent-action-capsule/go/canonical\n"},
		"viewer":      {deps: prefix + "capsule-cli/cli\n" + prefix + "capsule-viewer/go/emitter\n", fail: "depends on capsule-viewer"},
		"dealcheck":   {deps: prefix + "capsule-cli/cli\n" + prefix + "capsule-cli/dealcheck\n", fail: "non-base package " + prefix + "capsule-cli/dealcheck"},
		"module root": {deps: prefix + "capsule-cli/cli\n" + prefix + "capsule-cli\n", fail: "non-base package " + prefix + "capsule-cli"},
		"settlement":  {deps: prefix + "capsule-cli/cli\n" + prefix + "capsule-cli/settlement\n", fail: "non-base package " + prefix + "capsule-cli/settlement"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scriptRepo(t, "check-neutral-deps.sh", map[string]string{"go.mod": "module example\n"})
			bin := t.TempDir()
			deps := filepath.Join(bin, "deps.txt")
			require.NoError(t, os.WriteFile(deps, []byte(tc.deps), 0o644))
			stub := "#!/bin/sh\ncase \"$*\" in\n*-test*) echo " + prefix + "capsule-cli ;;\n*) cat " + deps + " ;;\nesac\n"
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
