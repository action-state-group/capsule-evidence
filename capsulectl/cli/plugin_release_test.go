// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	testTag    = "actionstate/v1.2.0"
	testCommit = "1111111111111111111111111111111111111111"
)

func fileSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fakeAttestation stands for a Sigstore bundle: who signed, from which
// commit, and the digests covered. The real checks are tested below.
type fakeAttestation struct {
	Identity string   `json:"identity"`
	Commit   string   `json:"commit"`
	Digests  []string `json:"digests"`
}

func (a fakeAttestation) bytes() []byte {
	data, _ := json.Marshal(a)
	return data
}

type tarEntry struct {
	name string
	body []byte
	link bool
}

func tarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	w := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Size: int64(len(e.body)), Mode: 0o644}
		if e.link {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, "/etc/passwd", 0
		}
		require.NoError(t, w.WriteHeader(h))
		if !e.link {
			_, err := w.Write(e.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, w.Close())
	require.NoError(t, gz.Close())
	return out.Bytes()
}

// modulePlugin is a plugin whose handshake names a script and a style in dir.
func modulePlugin(t *testing.T, name, dir string, script, style []byte) []byte {
	t.Helper()
	manifest := map[string]any{
		"spec_version": "aac.presentation-manifest/v0", "id": "test." + name + "/v0",
		"presentation_api": "aac.presentation-api/v0", "runtime_min": "0.1.0", "trust_class": "trusted-executable",
		"requires": map[string]any{"bundle_kind": "evidence-bundle/v2"}, "audiences": []string{"*"}, "formats": []string{"html"},
		"fallback": false, "priority": 1,
		"executable": map[string]any{"carrier": "module-slot", "script_sha256": fileSHA(script), "style_sha256": []string{fileSHA(style)}},
	}
	meta, err := json.Marshal(map[string]any{"name": name, "vendor": "t", "version": "v1.2.0", "plugin_api": "cli-plugin/v1",
		"presentations": []any{map[string]any{"manifest": manifest, "files": []any{
			map[string]any{"role": "script", "path": dir + "/a.js", "sha256": fileSHA(script)},
			map[string]any{"role": "style", "path": dir + "/a.css", "sha256": fileSHA(style)},
		}}}})
	require.NoError(t, err)
	return []byte("#!/bin/sh\necho '" + string(meta) + "'\n")
}

func plainPlugin(name, version string) []byte {
	return []byte(launcherScript(name, version, ""))
}

// fakeRelease is a release served over HTTP. A test changes its fields, then
// calls serve.
type fakeRelease struct {
	t          *testing.T
	plugins    map[string][]byte
	archives   map[string][]byte
	coreVer    string
	tagAt      string
	identity   string
	commit     string
	tamper     map[string][]byte // served instead, after digests are taken
	missing    []string          // not served
	unattested []string          // left out of the attestation
}

func newFakeRelease(t *testing.T) *fakeRelease {
	return &fakeRelease{t: t, plugins: map[string][]byte{}, archives: map[string][]byte{}, coreVer: CLIVersion,
		tagAt: testCommit, identity: releaseSigner{releaseSignerRepository, releaseSignerWorkflow}.identity(testTag), commit: testCommit, tamper: map[string][]byte{}}
}

func assetName(plugin string) string {
	return "capsulectl-" + plugin + "-v1.2.0-" + runtime.GOOS + "-" + runtime.GOARCH
}

func (f *fakeRelease) serve() pluginInstallOps {
	t := f.t
	files := map[string][]byte{}
	for name, data := range f.plugins {
		files[assetName(name)] = data
	}
	for name, data := range f.archives {
		files[name] = data
	}
	attestation := fakeAttestation{Identity: f.identity, Commit: f.commit}
	for name, data := range files {
		if !slices.Contains(f.unattested, name) {
			attestation.Digests = append(attestation.Digests, fileSHA(data))
		}
	}
	for name := range f.plugins {
		files["capsulectl-"+name+"-v1.2.0.sigstore.json"] = attestation.bytes()
	}
	var assets []releaseAsset
	var sums strings.Builder
	for name, data := range files {
		assets = append(assets, releaseAsset{Name: name, SHA256: fileSHA(data), Origin: "company"})
		fmt.Fprintf(&sums, "%s  %s\n", fileSHA(data), name)
	}
	pairing, err := json.Marshal(map[string]any{"schema": "actionstate-pairing/1", "tag": testTag, "commit": testCommit, "core": map[string]any{"version": f.coreVer}, "assets": assets})
	require.NoError(t, err)
	files["pairing.json"] = pairing
	files["pairing.json.sigstore.json"] = fakeAttestation{Identity: f.identity, Commit: f.commit, Digests: []string{fileSHA(pairing)}}.bytes()
	files["SHA256SUMS"] = []byte(sums.String())
	for name, data := range f.tamper {
		files[name] = data
	}
	for _, name := range f.missing {
		delete(files, name)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+releaseSignerRepository+".git/info/refs" {
			_, _ = w.Write(advertisement(testTagObject+" refs/tags/"+testTag, f.tagAt+" refs/tags/"+testTag+"^{}"))
			return
		}
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/"+releaseSignerRepository+"/releases/download/"+testTag+"/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	download := releaseDownloadHost
	releaseDownloadHost = server.URL
	t.Cleanup(func() {
		server.Close()
		releaseDownloadHost = download
	})
	return pluginInstallOps{
		attest: func(bundleJSON, digest []byte, identity string) (string, error) {
			var a fakeAttestation
			if err := json.Unmarshal(bundleJSON, &a); err != nil {
				return "", err
			}
			if a.Identity != identity || !slices.Contains(a.Digests, hex.EncodeToString(digest)) {
				return "", errors.New("not attested")
			}
			return a.Commit, nil
		},
	}
}

const testTagObject = "3333333333333333333333333333333333333333"

// advertisement is the answer to info/refs for a repository with these refs.
func advertisement(refs ...string) []byte {
	var b strings.Builder
	pkt := func(line string) { fmt.Fprintf(&b, "%04x%s\n", len(line)+5, line) }
	pkt("# service=git-upload-pack")
	b.WriteString("0000")
	pkt(testCommit + " HEAD\x00multi_ack symref=HEAD:refs/heads/main")
	for _, ref := range refs {
		pkt(ref)
	}
	b.WriteString("0000")
	return []byte(b.String())
}

// The commit a release's assets must be attested for is the tag's, as
// strongly as when the API was asked: peeled, from the download host, and no
// answer for a tag that is not there.
func TestTagCommit(t *testing.T) {
	assert.Equal(t, "https://github.com", releaseDownloadHost, "the tag is read over TLS from the host of the assets")
	const commit = "4444444444444444444444444444444444444444"
	full := advertisement(testTagObject+" refs/tags/"+testTag, commit+" refs/tags/"+testTag+"^{}")
	var home string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/back" {
			http.Redirect(w, r, home+"/back", http.StatusFound)
			return
		}
		_, _ = w.Write(full)
	}))
	t.Cleanup(elsewhere.Close)
	for name, c := range map[string]struct {
		body     []byte
		redirect string
		status   int
		want     string
		refused  string
	}{
		"annotated tag":     {body: full, want: commit},
		"lightweight tag":   {body: advertisement(commit + " refs/tags/" + testTag), want: commit},
		"missing tag":       {body: advertisement(commit + " refs/tags/" + testTag + "0"), refused: "lists no tag"},
		"no repository":     {status: http.StatusNotFound, refused: "has no"},
		"cut after the tag": {body: full[:bytes.Index(full, []byte(commit+" refs"))-4], refused: "not a complete list"},
		"not refs":          {body: []byte("<html>"), refused: "not a complete list"},
		"another host":      {redirect: elsewhere.URL, refused: "redirected away"},
		"away and back":     {redirect: elsewhere.URL + "/back", refused: "redirected away"},
		"peeled alone":      {body: advertisement(commit + " refs/tags/" + testTag + "^{}"), refused: "not a complete list"},
		"peeled elsewhere":  {body: advertisement(testTagObject+" refs/tags/"+testTag, commit+" refs/tags/x", commit+" refs/tags/"+testTag+"^{}"), refused: "not a complete list"},
		"flush first":       {body: append([]byte("0000"), full[34:]...), refused: "not a complete list"},
		"space after ^{}":   {body: advertisement(testTagObject+" refs/tags/"+testTag, commit+" refs/tags/"+testTag+"^{} "), refused: "not a complete list"},
		"NUL in a name":     {body: advertisement(commit + " refs/tags/" + testTag + "\x00x"), refused: "not a complete list"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/back":
					_, _ = w.Write(full)
				case c.redirect != "":
					http.Redirect(w, r, c.redirect, http.StatusMovedPermanently)
				case c.status != 0:
					w.WriteHeader(c.status)
				default:
					_, _ = w.Write(c.body)
				}
			}))
			old := releaseDownloadHost
			releaseDownloadHost, home = server.URL, server.URL
			t.Cleanup(func() { releaseDownloadHost = old; server.Close() })
			got, err := tagCommit(t.Context(), releaseSignerRepository, testTag)
			if c.refused != "" {
				require.ErrorContains(t, err, c.refused)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

var (
	testScript = []byte("// script\n")
	testStyle  = []byte("/* style */\n")
)

// standardRelease has a plugin with a module (deal) and one without (acme).
func standardRelease(t *testing.T) *fakeRelease {
	f := newFakeRelease(t)
	f.plugins["deal"] = modulePlugin(t, "deal", "capsulectl-deal.d", testScript, testStyle)
	f.plugins["acme"] = plainPlugin("acme", "")
	f.archives["deal-view-v1.2.0.tar.gz"] = tarGz(t, tarEntry{name: "capsulectl-deal.d/a.js", body: testScript}, tarEntry{name: "capsulectl-deal.d/a.css", body: testStyle}, tarEntry{name: "skills/x.md", body: []byte("x")})
	return f
}

func invokePluginCmd(t *testing.T, ops pluginInstallOps, args ...string) (string, error) {
	t.Helper()
	root, _ := buildTreeFor(false, args, []*cobra.Command{pluginGroup(ops)})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func installFrom(t *testing.T, ops pluginInstallOps, args ...string) (releaseResult, error) {
	t.Helper()
	out, err := invokePluginCmd(t, ops, append([]string{"plugin", "install", "--release", testTag}, args...)...)
	var r releaseResult
	if err == nil {
		require.NoError(t, json.Unmarshal([]byte(out), &r), out)
	}
	return r, err
}

func TestPluginInstallFromARelease(t *testing.T) {
	_, root := installHome(t)
	ops := standardRelease(t).serve()
	r, err := installFrom(t, ops, "--all")
	require.NoError(t, err)
	require.Len(t, r.Installed, 2)
	assert.Equal(t, []string{"capsulectl-deal.d/a.css", "capsulectl-deal.d/a.js"}, r.Files)
	assert.Empty(t, r.MissingFiles)
	assert.Equal(t, "https://github.com/action-state-group/actionstate/.github/workflows/release.yml@refs/tags/"+testTag, r.AcceptedIdentity)
	for _, p := range []string{"capsulectl-deal", "capsulectl-acme", "capsulectl-deal.d/a.js"} {
		assert.FileExists(t, filepath.Join(root, p))
	}
	assert.NoFileExists(t, filepath.Join(root, "skills", "x.md"), "no plugin names it")
	noLeftovers(t, root)

	// Again, over what is there.
	r, err = installFrom(t, ops, "deal")
	require.NoError(t, err)
	require.Len(t, r.Installed, 1)
	assert.Equal(t, "v1.2.0", r.Installed[0].ReplacedVersion)
	noLeftovers(t, root)
}

func TestPluginInstallReportsAFileNoArchiveHas(t *testing.T) {
	_, root := installHome(t)
	f := standardRelease(t)
	f.archives = map[string][]byte{}
	ops := f.serve()
	r, err := installFrom(t, ops, "deal")
	require.NoError(t, err)
	assert.Equal(t, []string{"capsulectl-deal.d/a.css", "capsulectl-deal.d/a.js"}, r.MissingFiles)
	assert.FileExists(t, filepath.Join(root, "capsulectl-deal"))
}

func TestPluginInstallFromAReleaseRefuses(t *testing.T) {
	archive := func(entries ...tarEntry) func(*testing.T, *fakeRelease) {
		return func(t *testing.T, f *fakeRelease) {
			f.archives["deal-view-v1.2.0.tar.gz"] = tarGz(t, entries...)
		}
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *fakeRelease)
		args   []string
		want   string
		// reason is the plain-language sentence, where the refusal has its own.
		reason string
	}{
		"unknown plugin": {args: []string{"deal", "nope"}, want: "has no plugin nope", reason: "That release has no such plugin for this device."},
		"unknown release": {change: func(_ *testing.T, f *fakeRelease) { f.missing = []string{"pairing.json"} }, want: "the release has no",
			reason: "There are no plugins to install under that release tag."},
		"nothing for this device": {change: func(_ *testing.T, f *fakeRelease) { f.plugins = map[string][]byte{} }, want: "has no plugin for",
			reason: "That release has no plugins for this device."},
		"other workflow": {change: func(_ *testing.T, f *fakeRelease) {
			f.identity = strings.Replace(f.identity, "release.yml", "ci.yml", 1)
		}, want: "not attested"},
		"other tag":      {change: func(_ *testing.T, f *fakeRelease) { f.identity = strings.Replace(f.identity, "v1.2.0", "v1.1.0", 1) }, want: "not attested"},
		"other commit":   {change: func(_ *testing.T, f *fakeRelease) { f.commit = "2222" }, want: "names commit"},
		"moved tag":      {change: func(_ *testing.T, f *fakeRelease) { f.tagAt = testTagObject }, want: "points at " + testTagObject + " now"},
		"altered plugin": {change: func(_ *testing.T, f *fakeRelease) { f.tamper[assetName("deal")] = plainPlugin("deal", "") }, want: "checksum"},
		"unattested":     {change: func(_ *testing.T, f *fakeRelease) { f.unattested = []string{"deal-view-v1.2.0.tar.gz"} }, want: "not attested"},
		"no bundle":      {change: func(_ *testing.T, f *fakeRelease) { f.missing = []string{"capsulectl-deal-v1.2.0.sigstore.json"} }, want: "the release has no"},
		"not in sums":    {change: func(_ *testing.T, f *fakeRelease) { f.tamper["SHA256SUMS"] = []byte("") }, want: "not in SHA256SUMS"},
		"escaping entry": {change: archive(tarEntry{name: "../evil", body: testScript}), want: "not a plain file or directory inside"},
		"linked entry":   {change: archive(tarEntry{name: "capsulectl-deal.d/a.js", link: true}), want: "not a plain file or directory inside"},
		"wrong file":     {change: archive(tarEntry{name: "capsulectl-deal.d/a.js", body: []byte("other")}), want: "not the file its plugin names"},
		"a launcher path": {change: func(t *testing.T, f *fakeRelease) {
			f.plugins["deal"] = modulePlugin(t, "deal", "capsulectl-acme.d", testScript, testStyle)
		}, want: "not in a directory of its own"},
		"misnamed": {change: func(_ *testing.T, f *fakeRelease) { f.plugins["deal"] = plainPlugin("other", "") }, want: "names itself"},
	} {
		t.Run(name, func(t *testing.T) {
			_, root := installHome(t)
			require.NoError(t, os.MkdirAll(root, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-acme"), plainPlugin("acme", "old"), 0o755))
			f := standardRelease(t)
			if c.change != nil {
				c.change(t, f)
			}
			ops := f.serve()
			args := c.args
			if args == nil {
				args = []string{"--all"}
			}
			_, err := installFrom(t, ops, args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
			reason := c.reason
			if reason == "" {
				reason = "Something went wrong on this device."
			}
			assert.Equal(t, reason, FailureResult(err)["reason"])
			assert.Equal(t, 8, ExitCode(err))
			// Nothing changed: acme is as it was, and deal is not there.
			kept, err := os.ReadFile(filepath.Join(root, "capsulectl-acme"))
			require.NoError(t, err)
			assert.Equal(t, plainPlugin("acme", "old"), kept)
			assert.NoFileExists(t, filepath.Join(root, "capsulectl-deal"))
			noLeftovers(t, root)
		})
	}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// A first install that fails at its second plugin, and cannot take the first
// one out again, names that file and no folder of old files: there is none.
func TestPluginInstallNamesTheNewFileItCouldNotRemove(t *testing.T) {
	_, root := installHome(t)
	f := standardRelease(t)
	f.archives = map[string][]byte{}
	ops := f.serve()
	ops.rename = func(r *os.Root, from, to string) error {
		if to == "capsulectl-deal" {
			return syscall.ENOSPC
		}
		return r.Rename(from, to)
	}
	ops.remove = func(*os.Root, string) error { return syscall.EACCES }
	_, err := installFrom(t, ops, "--all")
	require.Error(t, err)
	said := SafeError(err)
	assert.Contains(t, said, "the install stopped halfway: no space left on device")
	assert.Contains(t, said, "~/.local/lib/capsulectl/plugins/capsulectl-acme is new and could not be removed: permission denied")
	assert.NotContains(t, said, "previous files")
	assert.Equal(t, false, FailureResult(err)["retryable"])
	assert.FileExists(t, filepath.Join(root, "capsulectl-acme"))
	noLeftovers(t, root)
}

// A failed install says at which step, why, whether running it again is safe,
// and leaves every plugin as it was.
func TestPluginInstallFromAReleaseSaysWhyItFailed(t *testing.T) {
	const again, same = "it is safe to run the same command again", "running it again gives the same answer until that changes"
	drop := func(w http.ResponseWriter) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	short := func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
	}
	for name, c := range map[string]struct {
		file  string
		serve func(http.ResponseWriter)
		build func(*fakeRelease)                  // before the release is served
		setUp func(*testing.T, *pluginInstallOps) // after
		want  []string
		exit  int
		retry bool
	}{
		"no server": {setUp: func(t *testing.T, _ *pluginInstallOps) {
			server := httptest.NewServer(http.NotFoundHandler())
			server.Close()
			releaseDownloadHost = server.URL
		}, want: []string{"the download failed", "pairing.json could not be read (the connection was refused)", again}, exit: 1, retry: true},
		"no such host": {setUp: func(t *testing.T, _ *pluginInstallOps) {
			client := releaseClient
			t.Cleanup(func() { releaseClient = client })
			releaseClient = &http.Client{Transport: failingTransport{&net.DNSError{Err: "no such host", Name: "github.com", IsNotFound: true}}}
		}, want: []string{"could not be read (the server's name could not be looked up)", again}, exit: 1, retry: true},
		"cut off":   {file: "SHA256SUMS", serve: drop, want: []string{"SHA256SUMS could not be read (the connection was cut)", again}, exit: 1, retry: true},
		"cut short": {file: "pairing.json", serve: short, want: []string{"pairing.json could not be read to its end (the connection was cut)", again}, exit: 1, retry: true},
		"server error": {file: "pairing.json", serve: func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) },
			want: []string{"pairing.json answered 502", again}, exit: 1, retry: true},
		"no trusted root": {setUp: func(_ *testing.T, ops *pluginInstallOps) {
			ops.attest = func([]byte, []byte, string) (string, error) {
				return "", trustedRootFailure(fmt.Errorf("tuf refresh failed: %w", &metadata.ErrDownloadHTTP{StatusCode: 503, URL: "https://x"}))
			}
		}, want: []string{"the Sigstore trusted root, which the attestation check needs, could not be downloaded (the server answered 503)", again}, exit: 1, retry: true},
		"a trusted root that does not verify": {setUp: func(_ *testing.T, ops *pluginInstallOps) {
			ops.attest = func([]byte, []byte, string) (string, error) {
				return "", trustedRootFailure(&metadata.ErrExpiredMetadata{Msg: "root.json is expired"})
			}
		}, want: []string{"the attestation check of pairing.json failed", "root.json is expired", same}, exit: 8},
		"not attested": {build: func(f *fakeRelease) { f.unattested = []string{assetName("deal")} },
			want: []string{"the attestation check of deal failed", same}, exit: 8},
		"no answer at start-up": {setUp: func(t *testing.T, _ *pluginInstallOps) { shortStartUp(t, 3*time.Second) }, build: func(f *fakeRelease) { f.plugins["deal"] = []byte("#!/bin/sh\nexec sleep 20\n") },
			want: []string{"the start-up check did not finish", "capsulectl-deal gave no answer to its start-up check within 15 seconds; the computer may be busy", again, "If it gives no answer again, install another release"}, exit: 1, retry: true},
		"cannot start": {build: func(f *fakeRelease) { f.plugins["deal"] = []byte("#!/bin/sh\nexit 3\n") },
			want: []string{"capsulectl-deal: not installed", "start-up check (cli-plugin-metadata, exit status 3)", same}, exit: 2},
		"no interpreter": {build: func(f *fakeRelease) { f.plugins["deal"] = []byte("#!/no/such/interpreter\n") },
			want: []string{"capsulectl-deal: not installed", "start-up check", same}, exit: 2},
		"not a plugin": {build: func(f *fakeRelease) { f.plugins["deal"] = []byte("#!/bin/sh\necho hello\n") },
			want: []string{"capsulectl-deal: not installed", "cli-plugin-metadata is not JSON", same}, exit: 2},
		"a cache that times out": {setUp: func(t *testing.T, ops *pluginInstallOps) {
			home, err := os.UserHomeDir()
			require.NoError(t, err)
			ops.attest = func([]byte, []byte, string) (string, error) {
				return "", trustedRootFailure(fmt.Errorf("tuf: %w", &fs.PathError{Op: "mkdir", Path: filepath.Join(home, "cache"), Err: syscall.ETIMEDOUT}))
			}
		}, want: []string{"the attestation check of pairing.json failed", "mkdir ~/cache: ", same}, exit: 8},
		"a cache rename that times out": {setUp: func(_ *testing.T, ops *pluginInstallOps) {
			ops.attest = func([]byte, []byte, string) (string, error) {
				return "", trustedRootFailure(fmt.Errorf("tuf: %w", &os.LinkError{Op: "rename", Old: "a", New: "b", Err: syscall.ETIMEDOUT}))
			}
		}, want: []string{"the attestation check of pairing.json failed", "rename a b: ", same}, exit: 8},
		"a local fault": {setUp: func(_ *testing.T, ops *pluginInstallOps) {
			ops.rename = func(r *os.Root, from, to string) error {
				if to == "capsulectl-deal" {
					return &fs.PathError{Op: "rename", Path: to, Err: syscall.ENOSPC}
				}
				return r.Rename(from, to)
			}
		}, want: []string{"could not be installed on this device", "rename capsulectl-deal: no space left on device", same}, exit: 1},
		"a proxy": {setUp: func(t *testing.T, _ *pluginInstallOps) {
			client := releaseClient
			t.Cleanup(func() { releaseClient = client })
			releaseClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:9", User: url.UserPassword("me", "word")})}}
		}, want: []string{"pairing.json could not be read (the connection was refused)", again}, exit: 1, retry: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, root := installHome(t)
			require.NoError(t, os.MkdirAll(root, 0o755))
			acme := filepath.Join(root, "capsulectl-acme")
			require.NoError(t, os.WriteFile(acme, plainPlugin("acme", "old"), 0o755))
			f := standardRelease(t)
			if c.build != nil {
				c.build(f)
			}
			ops := f.serve()
			if c.setUp != nil {
				c.setUp(t, &ops)
			}
			if c.serve != nil {
				release, err := url.Parse(releaseDownloadHost)
				require.NoError(t, err)
				through := httputil.NewSingleHostReverseProxy(release)
				front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, "/"+c.file) {
						c.serve(w)
						return
					}
					through.ServeHTTP(w, r)
				}))
				t.Cleanup(front.Close)
				releaseDownloadHost = front.URL
			}
			_, err := installFrom(t, ops, "--all")
			require.Error(t, err)
			said := SafeError(err)
			for _, want := range c.want {
				assert.Contains(t, said, want)
			}
			for _, never := range []string{"suppressed", filepath.Dir(filepath.Dir(root)), "127.0.0.1:9", "word"} {
				assert.NotContains(t, said, never)
			}
			assert.Equal(t, c.exit, ExitCode(err))
			assert.Equal(t, c.retry, FailureResult(err)["retryable"])
			kept, err := os.ReadFile(acme)
			require.NoError(t, err)
			assert.Equal(t, plainPlugin("acme", "old"), kept)
			assert.NoFileExists(t, filepath.Join(root, "capsulectl-deal"))
			noLeftovers(t, root)
		})
	}
}

func TestPluginInstallFromAReleaseForAnotherCore(t *testing.T) {
	installHome(t)
	old := CLIVersion
	t.Cleanup(func() { CLIVersion = old })
	CLIVersion = "v0.2.0"
	f := standardRelease(t)
	f.coreVer = "v0.1.0"
	ops := f.serve()
	_, err := installFrom(t, ops, "deal")
	assert.ErrorIs(t, err, ErrConflict)
	assert.Contains(t, SafeError(err), "use capsulectl v0.1.0 with it, or pass --allow-version-mismatch to install it anyway")
	_, err = installFrom(t, ops, "deal", "--allow-version-mismatch")
	assert.NoError(t, err)
}

func TestPluginInstallPutsEverythingBackWhenARenameFails(t *testing.T) {
	_, root := installHome(t)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "capsulectl-deal.d"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-acme"), plainPlugin("acme", "old"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-deal.d", "a.js"), []byte("old"), 0o644))
	ops := standardRelease(t).serve()
	failed := 0
	ops.rename = func(r *os.Root, from, to string) error {
		if to == "capsulectl-deal" {
			failed++
			return errors.New("disk full")
		}
		return r.Rename(from, to)
	}
	_, err := installFrom(t, ops, "--all")
	require.ErrorContains(t, err, "disk full")
	assert.Equal(t, 1, failed)
	got, err := os.ReadFile(filepath.Join(root, "capsulectl-acme"))
	require.NoError(t, err)
	assert.Equal(t, plainPlugin("acme", "old"), got)
	got, err = os.ReadFile(filepath.Join(root, "capsulectl-deal.d", "a.js"))
	require.NoError(t, err)
	assert.Equal(t, "old", string(got))
	assert.NoFileExists(t, filepath.Join(root, "capsulectl-deal.d", "a.css"))
	assert.NoFileExists(t, filepath.Join(root, "capsulectl-deal"))
	noLeftovers(t, root)
}

func TestPluginInstallRefusesALinkedModuleDirectory(t *testing.T) {
	_, root := installHome(t)
	require.NoError(t, os.MkdirAll(root, 0o755))
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(root, "capsulectl-deal.d")))
	ops := standardRelease(t).serve()
	_, err := installFrom(t, ops, "deal")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not a directory of yours")
	assert.NoFileExists(t, filepath.Join(root, "capsulectl-deal"))
}

func TestPluginInstallAndRemoveWaitForTheRootLock(t *testing.T) {
	_, root := installHome(t)
	require.NoError(t, os.MkdirAll(root, 0o755))
	was := pluginRootLockWait
	t.Cleanup(func() { pluginRootLockWait = was })
	pluginRootLockWait = 100 * time.Millisecond
	unlock, err := lockPluginRoot(root)
	require.NoError(t, err)
	defer unlock()
	ops := standardRelease(t).serve()
	for _, args := range [][]string{
		{"plugin", "install", "--release", testTag, "acme"},
		{"plugin", "install", launcherFile(t, "acme", "1", "")},
		{"plugin", "remove", "acme"},
	} {
		_, err := invokePluginCmd(t, ops, args...)
		require.ErrorIs(t, err, ErrInput, args)
		assert.Contains(t, err.Error(), "still held")
	}
}

func TestPluginInstallReleaseCommandLine(t *testing.T) {
	installHome(t)
	for _, args := range [][]string{
		{"plugin", "install", "--all"},
		{"plugin", "install", "--release=", "./x"},
		{"plugin", "install", "--signer-repo", "a/b", "./x"},
		{"plugin", "install", "--release", testTag},
		{"plugin", "install", "--release", testTag, "--all", "acme"},
		{"plugin", "install", "--release", testTag, "--signer-repo", "a/b", "acme"},
		{"plugin", "install", "--release", "latest", "acme"},
		{"plugin", "install", "--release", testTag, "../acme"},
	} {
		_, err := invoke(t, "", args...)
		assert.ErrorIs(t, err, ErrInput, args)
	}
}

// The checks on a Sigstore entity, against a virtual Sigstore.
func TestVerifyEntity(t *testing.T) {
	sigstore, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	artifact := []byte("plugin bytes")
	sum := sha256.Sum256(artifact)
	identity := releaseSigner{releaseSignerRepository, releaseSignerWorkflow}.identity(testTag)
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"x","digest":{"sha256":"` + hex.EncodeToString(sum[:]) + `"}}],"predicate":{}}`)
	entity, err := sigstore.Attest(identity, githubActionsIssuer, statement)
	require.NoError(t, err)
	_, err = verifyEntity(sigstore, entity, sum[:], identity)
	require.NoError(t, err)

	other := sha256.Sum256([]byte("other bytes"))
	_, err = verifyEntity(sigstore, entity, other[:], identity)
	assert.Error(t, err)
	_, err = verifyEntity(sigstore, entity, sum[:], strings.Replace(identity, "v1.2.0", "v1.1.0", 1))
	assert.Error(t, err)
	elsewhere, err := sigstore.Attest(identity, "https://accounts.example.com", statement)
	require.NoError(t, err)
	_, err = verifyEntity(sigstore, elsewhere, sum[:], identity)
	assert.Error(t, err)
	stranger, err := ca.NewVirtualSigstore()
	require.NoError(t, err)
	_, err = verifyEntity(stranger, entity, sum[:], identity)
	assert.Error(t, err)
}

// The released actionstate/v0.44.0 attestations, verified offline against the
// public Sigstore trusted root saved beside them.
func TestVerifyARealRelease(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "release", name))
		require.NoError(t, err)
		return data
	}
	trusted, err := root.NewTrustedRootFromJSON(read("trusted_root.json"))
	require.NoError(t, err)
	signer := releaseSigner{releaseSignerRepository, releaseSignerWorkflow}
	identity := signer.identity("actionstate/v0.44.0")
	pairingJSON := read("pairing.json")
	var pairing releasePairing
	require.NoError(t, json.Unmarshal(pairingJSON, &pairing))
	sum := sha256.Sum256(pairingJSON)
	commit, err := verifyBundle(trusted, read("pairing.json.sigstore.json"), sum[:], identity)
	require.NoError(t, err)
	assert.Equal(t, pairing.Commit, commit)

	assets := 0
	for _, a := range pairing.Assets {
		if a.Origin != "company" || strings.HasSuffix(a.Name, ".sigstore.json") {
			continue
		}
		digest, err := hex.DecodeString(a.SHA256)
		require.NoError(t, err)
		commit, err := verifyBundle(trusted, read("capsulectl-book-v0.44.0.sigstore.json"), digest, identity)
		require.NoError(t, err, a.Name)
		assert.Equal(t, pairing.Commit, commit)
		assets++
	}
	assert.Greater(t, assets, 30)

	for _, wrong := range []string{
		signer.identity("actionstate/v0.43.0"),
		releaseSigner{"action-state-group/other", releaseSignerWorkflow}.identity("actionstate/v0.44.0"),
		releaseSigner{releaseSignerRepository, ".github/workflows/ci.yml"}.identity("actionstate/v0.44.0"),
	} {
		_, err = verifyBundle(trusted, read("pairing.json.sigstore.json"), sum[:], wrong)
		assert.Error(t, err, wrong)
	}
}

func TestPluginInstallKeepsWhatItCouldNotPutBack(t *testing.T) {
	for name, cause := range map[string]error{"disk full": errors.New("disk full"), "the kept file is gone": fs.ErrNotExist} {
		t.Run(name, func(t *testing.T) { keepsWhatItCouldNotPutBack(t, cause) })
	}
}

func keepsWhatItCouldNotPutBack(t *testing.T, cause error) {
	home, root := installHome(t)
	require.NoError(t, os.MkdirAll(root, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-acme"), plainPlugin("acme", "old"), 0o755))
	ops := standardRelease(t).serve()
	ops.rename = func(r *os.Root, from, to string) error {
		if to == "capsulectl-deal" || strings.Contains(from, "/.old/") {
			return cause
		}
		return r.Rename(from, to)
	}
	_, failed := installFrom(t, ops, "--all")
	require.Error(t, failed)
	assert.Contains(t, SafeError(failed), "the install stopped halfway")
	assert.NotContains(t, SafeError(failed), root)
	assert.Equal(t, false, FailureResult(failed)["retryable"])
	kept, err := filepath.Glob(filepath.Join(root, pluginInstallPrefix+"*", ".old", "capsulectl-acme"))
	require.NoError(t, err)
	require.Len(t, kept, 1)
	folder, inHome := strings.CutPrefix(filepath.Dir(kept[0]), home)
	require.True(t, inHome)
	assert.True(t, strings.HasSuffix(SafeError(failed), " are in ~"+folder), SafeError(failed))
	got, err := os.ReadFile(kept[0])
	require.NoError(t, err)
	assert.Equal(t, plainPlugin("acme", "old"), got)
}

func TestPluginInstallSaysHowToWriteTheActionstateModule(t *testing.T) {
	installHome(t)
	f := newFakeRelease(t)
	f.plugins["actionstate"] = modulePlugin(t, "actionstate", "capsulectl-actionstate.d", testScript, testStyle)
	ops := f.serve()
	r, err := installFrom(t, ops, "actionstate")
	require.NoError(t, err)
	assert.Contains(t, r.MissingNote, "capsulectl actionstate presentation install")
}

const defaultAttestHelperEnv = "CAPSULECTL_TEST_DEFAULT_ATTEST"

// With a zero pluginInstallOps, downloadRelease defaults ops.attest to
// verifyReleaseAttestation rather than skipping attestation. Runs in a
// subprocess with a blocked Sigstore TUF cache path so sigstoreTrustedRoot
// fails deterministically offline without network I/O or poisoning the parent
// process's sync.OnceValues cache.
func TestPluginInstallDefaultAttestUsesRealVerifier(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestPluginInstallDefaultAttestHelper$")
	cmd.Env = append(os.Environ(), defaultAttestHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
}

func TestPluginInstallDefaultAttestHelper(t *testing.T) {
	if os.Getenv(defaultAttestHelperEnv) != "1" {
		return
	}
	home, root := installHome(t)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	cache, err := os.UserCacheDir()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(cache, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cache, "capsule"), []byte("block-tuf-cache"), 0o600))

	f := standardRelease(t)
	f.tamper["pairing.json.sigstore.json"] = []byte("not a Sigstore bundle")
	_ = f.serve()

	_, err = installFrom(t, pluginInstallOps{}, "--all")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the attestation check of pairing.json failed")
	assert.Contains(t, err.Error(), "the Sigstore trusted root cannot be had")
	assert.NotContains(t, err.Error(), "names commit")
	assert.Equal(t, 8, ExitCode(err))
	assert.NoFileExists(t, filepath.Join(root, "capsulectl-acme"))
	noLeftovers(t, root)
}

// If a newly placed file is already gone when rollback removes it, rollback
// treats fs.ErrNotExist as removed and does not report an unrecovered install.
func TestPluginInstallRollbackIgnoresAlreadyGoneNewFile(t *testing.T) {
	_, root := installHome(t)
	f := standardRelease(t)
	f.archives = map[string][]byte{}
	ops := f.serve()
	removed := false
	ops.rename = func(r *os.Root, from, to string) error {
		if to == "capsulectl-deal" {
			require.NoError(t, r.Remove("capsulectl-acme"))
			removed = true
			return syscall.ENOSPC
		}
		return r.Rename(from, to)
	}
	_, err := installFrom(t, ops, "--all")
	require.Error(t, err)
	assert.True(t, removed)
	assert.False(t, errors.As(err, new(*notTakenOut)), "already-gone new file must not wrap in *notTakenOut: %v", err)
	said := SafeError(err)
	assert.NotContains(t, said, "the install stopped halfway")
	assert.NotContains(t, said, "is new and could not be removed")
	assert.NoFileExists(t, filepath.Join(root, "capsulectl-acme"))
	noLeftovers(t, root)
}
