// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ucpSeller = "https://shop.example"

func ucpArgs(change map[string]string) []string {
	flags := map[string]string{
		"--checkout":              "testdata/verify-ucp/checkout.json",
		"--seller":                ucpSeller,
		"--seller-profile":        "testdata/verify-ucp/profile.json",
		"--seller-profile-origin": ucpSeller,
		"--records":               "testdata/verify-ucp/records.json",
		"--terms-files":           "testdata/verify-ucp/terms-files.json",
	}
	for k, v := range change {
		flags[k] = v
	}
	args := []string{"verify", "ucp-checkout"}
	for _, k := range []string{"--checkout", "--seller", "--seller-profile", "--seller-profile-origin", "--records", "--terms-files"} {
		if flags[k] != "" {
			args = append(args, k, flags[k])
		}
	}
	return args
}

func ucpFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

func TestVerifyUCPCheckout(t *testing.T) {
	noKeys := func(t *testing.T) string {
		b, err := os.ReadFile("testdata/verify-ucp/profile.json")
		require.NoError(t, err)
		var p map[string]any
		require.NoError(t, json.Unmarshal(b, &p))
		delete(p, "keys")
		out, err := json.Marshal(p)
		require.NoError(t, err)
		return ucpFile(t, "profile.json", string(out))
	}
	for _, tc := range []struct {
		name    string
		change  func(t *testing.T) map[string]string
		exit    int
		verdict string
	}{
		{name: "valid", exit: 0, verdict: "valid"},
		{name: "profile from another origin", exit: 9, verdict: "not_valid",
			change: func(*testing.T) map[string]string {
				return map[string]string{"--seller-profile-origin": "https://other.example"}
			}},
		{name: "missing records", exit: 10, verdict: "could_not_tell",
			change: func(t *testing.T) map[string]string {
				return map[string]string{"--records": ucpFile(t, "r.json", "{}")}
			}},
		{name: "no keys", exit: 10, verdict: "could_not_tell",
			change: func(t *testing.T) map[string]string { return map[string]string{"--seller-profile": noKeys(t)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var change map[string]string
			if tc.change != nil {
				change = tc.change(t)
			}
			out, err := invoke(t, "", ucpArgs(change)...)
			assert.Equal(t, tc.exit, ExitCode(err), out)
			var got struct {
				Verdict   string   `json:"verdict"`
				Covers    string   `json:"covers"`
				CheckedAt string   `json:"checked_at"`
				Expiry    string   `json:"expiry"`
				Reasons   []string `json:"reasons"`
			}
			require.NoError(t, json.NewDecoder(strings.NewReader(out)).Decode(&got), out)
			assert.Equal(t, tc.verdict, got.Verdict)
			assert.Contains(t, got.Covers, "does not say that the seller is honest")
			assert.NotEmpty(t, got.CheckedAt)
			assert.Equal(t, "no expiry was stated", got.Expiry)
			assert.Equal(t, tc.exit == 0, len(got.Reasons) == 0, got.Reasons)
		})
	}
}

// An input the command cannot read is a usage error, never a verdict.
func TestVerifyUCPCheckoutInput(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"no checkout":          {"--checkout": ""},
		"no seller":            {"--seller": ""},
		"unreadable checkout":  {"--checkout": "testdata/verify-ucp/none.json"},
		"records not a map":    {"--records": ucpFile(t, "r.json", "[]")},
		"terms files not JSON": {"--terms-files": ucpFile(t, "t.json", "{")},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := invoke(t, "", ucpArgs(change)...)
			assert.Equal(t, 2, ExitCode(err), out)
		})
	}
}

// The built binary holds the schemas the adapter verifies itself against: a
// file missing from the embed would fail every checkout.
func TestVerifyUCPCheckoutFromTheBuiltBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	binary := filepath.Join(t.TempDir(), "capsulectl")
	output, err := exec.Command(goTool, "build", "-o", binary, "../cmd/capsulectl").CombinedOutput()
	require.NoError(t, err, string(output))
	output, err = exec.Command(binary, ucpArgs(nil)...).CombinedOutput()
	require.NoError(t, err, string(output))
	assert.Contains(t, string(output), `"verdict":"valid"`)
}
