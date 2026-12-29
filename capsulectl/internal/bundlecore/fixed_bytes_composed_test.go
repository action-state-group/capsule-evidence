package bundlecore_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The composed-*.json inputs are containers from agent-action-capsule's
// vectors/bundle/composed, composed-history and composed-key-source, and
// composed-anchor-*.json are bundle-composed-interop-valid.json with the
// member checkpoint's cose removed or damaged. The composed-expected files are
// what the released capsulectl/v0.1.33 reported for them, not the code under
// test. The one member added since that release, not_independently_verified
// (capsule-evidence#1517), is taken out before the comparison, and how often
// each case carries it is pinned in composed-added-since-v0.1.33.json.
// FIXEDBYTES_OUT writes a run's output to another folder.
func TestFixedBytesComposed(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join(fixedInputsDir, "composed-*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, inputs)
	sort.Strings(inputs)

	out := os.Getenv("FIXEDBYTES_OUT")
	if out != "" {
		to, err := os.Stat(out)
		require.NoError(t, err)
		fixtures, err := os.Stat(fixedComposedDir)
		if err == nil {
			require.False(t, os.SameFile(to, fixtures), "FIXEDBYTES_OUT must not be the fixture folder")
		}
	}

	var added map[string]int
	raw, err := os.ReadFile("testdata/fixed/composed-added-since-v0.1.33.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &added))
	// The member is never the first of its object, so its leading comma goes
	// with it.
	since := regexp.MustCompile(`,\n *"not_independently_verified": \[[^\]]*\]`)

	for _, input := range inputs {
		name := filepath.Base(input)
		t.Run(strings.TrimSuffix(name, ".json"), func(t *testing.T) {
			value, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, name))
			require.NoError(t, err)
			env := &bundlecore.AssessEnv{}
			verdict, pageVerdict, report := bundlecore.BundleAssessment(value, env)
			notRead, err := bundlecore.NotRead(report, "composed.json")
			require.NoError(t, err)
			gate := ""
			if err := bundlecore.PageGateWithKeys(value, nil, nil); err != nil {
				gate = err.Error()
			}
			got, err := json.MarshalIndent(map[string]any{
				"verdict":      verdict,
				"page_verdict": pageVerdict,
				"report":       report,
				"not_read":     notRead,
				"page_gate":    gate,
			}, "", " ")
			require.NoError(t, err)
			got = append(got, '\n')
			if out != "" {
				require.NoError(t, os.WriteFile(filepath.Join(out, name), got, 0o644))
				return
			}
			want, err := os.ReadFile(filepath.Join(fixedComposedDir, name))
			require.NoError(t, err)
			assert.Equal(t, added[name], len(since.FindAll(got, -1)))
			assert.Equal(t, string(want), string(since.ReplaceAll(got, nil)))
		})
	}
}

const fixedComposedDir = "testdata/fixed/composed-expected"
