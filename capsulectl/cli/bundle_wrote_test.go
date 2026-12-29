// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wroteLines are the lines of stderr that say a file was written.
func wroteLines(stderr string) []string {
	var lines []string
	for line := range strings.Lines(stderr) {
		if strings.HasPrefix(line, "Wrote ") {
			lines = append(lines, strings.TrimSuffix(line, "\n"))
		}
	}
	return lines
}

// bundle and disclose name each file they write, once, on stderr, the same at a
// terminal and captured.
func TestBundleAndDiscloseNameEachFileTheyWrite(t *testing.T) {
	extensions := bundleExtensions
	bundleExtensions = append(slices.Clone(extensions), BundleExtension{Page: func(map[string]any, string) ([]byte, error) { return []byte("<html>"), nil }})
	t.Cleanup(func() { bundleExtensions = extensions })
	t.Setenv(resultJSONEnv, "")
	for _, verb := range []string{"bundle", "disclose"} {
		for name, terminal := range map[string]bool{"captured": false, "terminal": true} {
			t.Run(verb+" "+name, func(t *testing.T) {
				d := newDisclosureProfile(t)
				root := d.publish("first", `{"a":1}`)
				d.checkpoint()
				path := func(name string) string { return filepath.Join(d.dir, name) }
				run := func(args ...string) (int, string, string) {
					args = append([]string{verb, "--profile", "rep", "--root", root}, args...)
					old := os.Args
					os.Args = append([]string{"capsulectl"}, args...)
					defer func() { os.Args = old }()
					out, err := os.CreateTemp(t.TempDir(), "stdout")
					require.NoError(t, err)
					defer out.Close()
					command := NewCommandFor(args)
					command.SetArgs(args)
					var stderr strings.Builder
					code := runTo(context.WithValue(t.Context(), terminalKey{}, terminal), command, "capsulectl", out, &stderr)
					stdout, err := os.ReadFile(out.Name())
					require.NoError(t, err)
					return code, string(stdout), stderr.String()
				}

				code, stdout, stderr := run("--out", path("b.json"))
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, []string{"Wrote " + path("b.json") + "."}, wroteLines(stderr))
				assert.NotContains(t, stdout, "Wrote ")

				code, _, stderr = run("--html", path("p.html"))
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, []string{"Wrote " + path("p.html") + "."}, wroteLines(stderr))

				code, stdout, stderr = run("--html", path("both.html"), "--out", path("both.json"))
				require.Equal(t, 0, code, stderr)
				assert.Equal(t, []string{"Wrote " + path("both.html") + ".", "Wrote " + path("both.json") + "."}, wroteLines(stderr))
				assert.NotContains(t, stdout, "Wrote ")

				code, stdout, stderr = run("--out", path("b.json"))
				assert.Equal(t, 2, code)
				assert.Empty(t, wroteLines(stderr+stdout), "nothing was written")

				// The page is written, then --out fails on the same file.
				link := path("link")
				require.NoError(t, os.Symlink(".", link))
				code, stdout, stderr = run("--html", path("same"), "--out", filepath.Join(link, "same"))
				assert.Equal(t, 2, code)
				assert.Equal(t, []string{"Wrote " + path("same") + "."}, wroteLines(stderr))
				assert.NotContains(t, stdout, "Wrote ")
			})
		}
	}
}
