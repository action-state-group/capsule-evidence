// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func doctorReport(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out, e := invoke(t, "", append([]string{"doctor"}, args...)...)
	require.NoError(t, e)
	var report map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	return report
}

func TestDoctorWithoutProfile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	report := doctorReport(t)
	assert.Equal(t, CLIVersion, report["binary_version"])
	assert.Equal(t, CLICommit, report["binary_commit"])
	profile, _ := report["profile"].(map[string]any)
	assert.Equal(t, "", profile["selected"])
	assert.Equal(t, false, profile["present"])
	assert.Equal(t, float64(0), profile["configured_profiles"])
	witness, _ := report["witness"].(map[string]any)
	assert.Equal(t, false, witness["checked"])
	plugins, _ := report["plugins"].(map[string]any)
	assert.NotNil(t, plugins["roots"])
}

func TestDoctorUnknownProfileReportsIssueNotFailure(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	report := doctorReport(t, "--profile", "does-not-exist")
	profile, _ := report["profile"].(map[string]any)
	assert.Equal(t, false, profile["present"])
	assert.NotEmpty(t, profile["issue"])
}

func TestDoctorSigningKeyFilePermissions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	secretValue := p.Signing.Value
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(secretValue), 0o600))
	p.Signing = Secret{File: keyPath}
	require.NoError(t, SaveProfile(p, false))

	report := doctorReport(t, "--profile", p.Name)
	profile, _ := report["profile"].(map[string]any)
	assert.Equal(t, true, profile["present"])
	signing, _ := profile["signing_key"].(map[string]any)
	assert.Equal(t, "file", signing["source"])
	file, _ := signing["file"].(map[string]any)
	assert.Equal(t, true, file["ok"])
	assert.Equal(t, keyPath, file["path"])

	// Widen permissions: doctor must flag it, and the report never contains
	// the key material even though the file is now world-readable.
	require.NoError(t, os.Chmod(keyPath, 0o644))
	report = doctorReport(t, "--profile", p.Name)
	profile, _ = report["profile"].(map[string]any)
	signing, _ = profile["signing_key"].(map[string]any)
	file, _ = signing["file"].(map[string]any)
	assert.Equal(t, false, file["ok"])
	raw, e := json.Marshal(report)
	require.NoError(t, e)
	assert.NotContains(t, string(raw), secretValue)
}

func TestDoctorSigningKeyFromEnvNeverPrintsValue(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	secretValue := p.Signing.Value
	p.Signing = Secret{Env: "DOCTOR_TEST_SIGNING_KEY"}
	require.NoError(t, SaveProfile(p, false))
	t.Setenv("DOCTOR_TEST_SIGNING_KEY", secretValue)

	report := doctorReport(t, "--profile", p.Name)
	profile, _ := report["profile"].(map[string]any)
	signing, _ := profile["signing_key"].(map[string]any)
	assert.Equal(t, "environment", signing["source"])
	assert.Equal(t, "DOCTOR_TEST_SIGNING_KEY", signing["env_var"])
	assert.Equal(t, true, signing["set"])
	raw, e := json.Marshal(report)
	require.NoError(t, e)
	assert.NotContains(t, string(raw), secretValue)
}

func TestDoctorWitnessReachabilityIsOptInAndNeverSendsAuth(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var sawAuth bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") != ""
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/health", r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	p, _ := profileFixture(t)
	p.Checkpoint.Endpoint = server.URL
	p.Checkpoint.PublicKey = p.TrustedKeys[0]
	// serviceID (used elsewhere) requires HTTPS; doctor's own reachability
	// probe intentionally does not call serviceID, so an http:// test server
	// is fine here.
	require.NoError(t, SaveProfile(p, false))

	// Without --check-witness: no request at all.
	report := doctorReport(t, "--profile", p.Name)
	witness, _ := report["witness"].(map[string]any)
	assert.Equal(t, false, witness["checked"])
	assert.False(t, sawAuth)

	// With --check-witness: an unauthenticated GET of /health reaches the server.
	report = doctorReport(t, "--profile", p.Name, "--check-witness")
	witness, _ = report["witness"].(map[string]any)
	assert.Equal(t, true, witness["checked"])
	assert.Equal(t, true, witness["reachable"])
	request, _ := witness["request"].(map[string]any)
	assert.Equal(t, server.URL+"/health", request["url"])
	assert.Equal(t, "GET", request["method"])
	assert.False(t, sawAuth, "doctor must never attach a token to its reachability probe")
	assert.Equal(t, true, witness["ok"])

	// An endpoint that does not answer is not ok, even with a good key.
	server.Close()
	report = doctorReport(t, "--profile", p.Name, "--check-witness")
	witness, _ = report["witness"].(map[string]any)
	assert.Equal(t, false, witness["reachable"])
	assert.Equal(t, false, witness["ok"])
	assert.Contains(t, witness["issue"], "did not answer")
}

// TestDoctorWitnessFailsWithoutPublicKey: an endpoint with no witness public
// key, or a malformed one, is a failure (exit 3) that names the field and the
// fix, whether or not the endpoint answers.
func TestDoctorWitnessFailsWithoutPublicKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusMethodNotAllowed) }))
	defer server.Close()
	for name, key := range map[string]string{"missing": "", "malformed": "39bb654c"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			p, _ := profileFixture(t)
			p.Checkpoint.Endpoint = server.URL
			p.Checkpoint.PublicKey = key
			require.NoError(t, SaveProfile(p, false))
			out, err := invoke(t, "", "doctor", "--profile", p.Name, "--check-witness")
			require.ErrorIs(t, err, ErrPartial)
			var report map[string]any
			require.NoError(t, json.Unmarshal([]byte(out), &report))
			witness, _ := report["witness"].(map[string]any)
			assert.Equal(t, false, witness["ok"])
			issue := witness["public_key"].(map[string]any)["issue"].(string)
			assert.Contains(t, issue, "checkpoint.public_key")
			assert.Contains(t, issue, "capsulectl profile update --profile test --checkpoint-public-key <64-hex Ed25519 key>")
		})
	}
}

func TestDoctorPluginTrustWalk(t *testing.T) {
	root := pluginRoot(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeLauncher(t, root, "capsulectl-guard", fakePlugin, 0o755)
	// group-writable: discovered but untrusted, so it must not appear.
	writeLauncher(t, root, "capsulectl-untrusted", fakePlugin, 0o775)

	report := doctorReport(t)
	plugins, _ := report["plugins"].(map[string]any)
	discovered, _ := plugins["discovered"].([]any)
	require.Len(t, discovered, 1)
	entry, _ := discovered[0].(map[string]any)
	assert.Equal(t, "guard", entry["name"])
}

// A plugin whose metadata declares a doctor subcommand is listed by the
// command that runs it; the core names no plugin of its own.
func TestDoctorListsPluginDoctors(t *testing.T) {
	root := pluginRoot(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	writeLauncher(t, root, "capsulectl-guard", fakePlugin, 0o755)
	writeLauncher(t, root, "capsulectl-audit", strings.ReplaceAll(strings.ReplaceAll(fakePlugin, `"guard"`, `"audit"`), `["decide"]`, `["close","doctor"]`), 0o755)

	// A plugin named like a core command is never dispatched to, so its
	// doctor is not listed: `capsulectl verify doctor` reaches the core.
	writeLauncher(t, root, "capsulectl-verify", strings.ReplaceAll(strings.ReplaceAll(fakePlugin, `"guard"`, `"verify"`), `["decide"]`, `["doctor"]`), 0o755)

	report := doctorReport(t)
	plugins, _ := report["plugins"].(map[string]any)
	assert.Equal(t, []any{"capsulectl audit doctor"}, plugins["doctors"])
	require.NoError(t, os.Remove(filepath.Join(root, "capsulectl-verify")))

	// With no such plugin the list is empty, not missing.
	require.NoError(t, os.Remove(filepath.Join(root, "capsulectl-audit")))
	plugins, _ = doctorReport(t)["plugins"].(map[string]any)
	assert.Equal(t, []any{}, plugins["doctors"])
}

func TestDoctorNeverPrintsAPrivateKeySeed(t *testing.T) {
	// A regression guard for the item's own "never prints a token" line: even
	// with an inline (Value) signing secret -- the least-safe of the three
	// sources -- doctor must not echo it.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))
	report := doctorReport(t, "--profile", p.Name)
	raw, e := json.Marshal(report)
	require.NoError(t, e)
	assert.NotContains(t, string(raw), p.Signing.Value)
	_, err := hex.DecodeString(p.Signing.Value)
	require.NoError(t, err, "sanity: fixture signing value is a real hex seed, not an already-safe placeholder")
}

// A witness that answers the probe with a 4xx or 5xx is reachable but not ok,
// and the output says what it answered, to which request.
func TestDoctorWitnessErrorStatusIsNotOK(t *testing.T) {
	for _, status := range []int{http.StatusMethodNotAllowed, http.StatusNotFound, http.StatusInternalServerError} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		p, _ := profileFixture(t)
		p.Checkpoint.Endpoint = server.URL
		p.Checkpoint.PublicKey = p.TrustedKeys[0]
		require.NoError(t, SaveProfile(p, false))
		report := doctorReport(t, "--profile", p.Name, "--check-witness")
		witness, _ := report["witness"].(map[string]any)
		assert.Equal(t, true, witness["reachable"])
		assert.Equal(t, float64(status), witness["status_code"])
		assert.Equal(t, false, witness["ok"], "HTTP %d is not ok", status)
		assert.Contains(t, witness["issue"], fmt.Sprintf("answered HTTP %d to GET %s/health", status, server.URL))
		server.Close()
	}
}
