// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// invocation is a shell line that runs capsulectl: first on the line, after a
// pipe, a list operator or "$(", or behind variable assignments.
var invocation = regexp.MustCompile(`(^|[|&;(]\s*|\$\(\s*)(\$ )?(\w+=\S+\s+)*(capsulectl|"\$\{?CAPSULECTL(_BIN)?\}?"|\$\{?CAPSULECTL(_BIN)?\}?)\s+[a-z-]`)

var shellFence = regexp.MustCompile("^\\s*```\\s*(sh|bash|shell|zsh|console)?\\s*$")

// uncovered lists the lines of one shell text that run capsulectl before
// anything asks for the JSON.
func uncovered(lines []string) []int {
	var found []int
	asked := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, resultJSONEnv+"=1") {
			asked = true
		}
		if !asked && invocation.MatchString(line) && !strings.Contains(line, "--"+resultJSONFlag) &&
			!strings.Contains(line, "--help") && !strings.Contains(line, "--version") {
			found = append(found, i)
		}
	}
	return found
}

// personFacing are the READMEs a person follows at a terminal: what a later
// line reads there is captured with "$(", where the JSON stays, and the rest
// is read, in its plain form.
var personFacing = map[string]bool{"README.md": true, "python/README.md": true, "capsulectl/README.md": true}

// Every shipped script and documented command that runs capsulectl asks for
// the JSON, so a program running it inside a terminal keeps reading JSON
// (capsule-evidence#1503).
func TestShippedCommandsAskForTheJSON(t *testing.T) {
	root := filepath.Join("..", "..")
	var missing []string
	checked := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "target", "testdata", "changelog.d", ".venv", "dist", ".claude", "test-vectors":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if personFacing[filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))] {
			return nil
		}
		script := strings.HasSuffix(name, ".sh")
		if !script && !strings.HasSuffix(name, ".md") || name == "CHANGELOG.md" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(raw), "\n")
		report := func(from int, block []string) {
			checked++
			for _, i := range uncovered(block) {
				missing = append(missing, path+":"+strconv.Itoa(from+i+1)+": "+strings.TrimSpace(block[i]))
			}
		}
		if script {
			report(0, lines)
			return nil
		}
		for i := 0; i < len(lines); i++ {
			if !shellFence.MatchString(lines[i]) {
				if strings.HasPrefix(strings.TrimSpace(lines[i]), "```") {
					for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
					}
				}
				continue
			}
			from := i + 1
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
			}
			report(from, lines[from:min(i, len(lines))])
		}
		return nil
	})
	require.NoError(t, err)
	assert.Greater(t, checked, 20, "the shipped documents were not found")
	assert.Empty(t, missing, strings.Join(missing, "\n"))
}

// In the READMEs a person follows, the output a later line reads is captured.
func TestTheReadmesCaptureWhatALaterLineReads(t *testing.T) {
	reads := regexp.MustCompile(`^\s*(\$ )?(\w+=\S+\s+)*capsulectl (key generate|publish)\b`)
	for path := range personFacing {
		raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
		require.NoError(t, err)
		fenced := false
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				continue
			}
			if fenced && !strings.Contains(line, "--help") {
				assert.False(t, reads.MatchString(line), "%s:%d is not captured with \"$(\": %s", path, i+1, line)
			}
		}
	}
}

func TestUncoveredFindsAnInvocation(t *testing.T) {
	assert.Equal(t, []int{0, 1}, uncovered([]string{"capsulectl doctor", `ID=$(capsulectl publish --profile p)`, "# capsulectl doctor", "pip install capsulectl"}))
	assert.Empty(t, uncovered([]string{"export CAPSULECTL_JSON=1", "capsulectl doctor"}))
	assert.Empty(t, uncovered([]string{"capsulectl --result-json doctor", "capsulectl publish --help"}))
}
