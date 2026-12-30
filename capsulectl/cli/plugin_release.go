// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Where a release is read from. Tests replace these; nothing else does.
var (
	releaseDownloadHost = "https://github.com"
	releaseClient       = &http.Client{Timeout: 10 * time.Minute}
)

// pluginInstallOps holds the attestation and filesystem seams of `plugin
// install`; nil fields use the real operations.
type pluginInstallOps struct {
	attest  func(bundleJSON, digest []byte, identity string) (string, error)
	rename  func(*os.Root, string, string) error
	remove  func(*os.Root, string) error
	syncDir func(*os.Root) error
}

const (
	releaseAssetLimit   = 256 << 20
	releaseArchiveFiles = 10000
)

var (
	releaseTagGrammar      = regexp.MustCompile(`^([a-z0-9][a-z0-9-]*/)?v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	releaseRepoGrammar     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	releaseWorkflowGrammar = regexp.MustCompile(`^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$`)
	releaseAssetGrammar    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// releaseRequest is one `plugin install --release` command line.
type releaseRequest struct {
	tag           string
	names         []string
	all           bool
	signer        releaseSigner
	allowMismatch bool
}

// releasePairing is what a release says it holds (pairing.json).
type releasePairing struct {
	Schema string `json:"schema"`
	Tag    string `json:"tag"`
	Commit string `json:"commit"`
	Core   struct {
		Version string `json:"version"`
	} `json:"core"`
	Assets []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Origin string `json:"origin"`
}

// releaseResult is what a release install did.
type releaseResult struct {
	Release          string                `json:"release"`
	AcceptedIdentity string                `json:"accepted_identity"`
	Installed        []pluginInstallResult `json:"installed"`
	Files            []string              `json:"presentation_files,omitempty"`
	// MissingFiles are presentation files a plugin names and the release
	// does not ship; the plugin's commands work without them.
	MissingFiles []string `json:"missing_presentation_files,omitempty"`
	// MissingNote says how to write a missing file, where a plugin can.
	MissingNote string `json:"missing_presentation_note,omitempty"`
}

// actionstate releases up to 0.44.0 ship no archive with the actionstate
// plugin's page module; its own command writes it.
const actionstateModuleNote = "this release does not ship the actionstate page module; write it with: capsulectl actionstate presentation install"

// releaseDownloads is everything a release install needs, verified, and
// nothing written yet.
type releaseDownloads struct {
	names    []string
	plugins  map[string][]byte
	archives map[string][]byte
}

func checkReleaseRequest(req releaseRequest) error {
	switch {
	case !releaseTagGrammar.MatchString(req.tag):
		return InputError(fmt.Sprintf("%q is not a release tag such as actionstate/v0.44.0", req.tag))
	case !releaseRepoGrammar.MatchString(req.signer.repository) || !releaseWorkflowGrammar.MatchString(req.signer.workflow):
		return InputError("--signer-repo is OWNER/NAME and --signer-workflow is .github/workflows/FILE.yml")
	case req.all == (len(req.names) > 0):
		return InputError("name the plugins to install from the release, or give --all")
	}
	for _, name := range req.names {
		if !pluginNameGrammar.MatchString(name) {
			return InputError(fmt.Sprintf("%q is not a plugin name", name))
		}
	}
	return nil
}

func releaseRefused(format string, args ...any) error {
	return Hint(noRule{error: ErrRefused}, "not installed: "+fmt.Sprintf(format, args...))
}

// Refusals for something that is not there. The first three have their own
// plain-language sentence.
var (
	errNoPluginsUnderTag  = errors.New("no plugins under the release tag")
	errNoSuchPlugin       = errors.New("no such plugin in the release")
	errNoPluginsForDevice = errors.New("no plugins in the release for this device")
	errRedirectedAway     = errors.New("redirected to another host")
	errNoSuchAsset        = errors.New("no such file in the release")
)

func releaseMissing(cause error, format string, args ...any) error {
	return Hint(noRule{error: fmt.Errorf("%w: %w", ErrRefused, cause)}, "not installed: "+fmt.Sprintf(format, args...))
}

// installFault is the class of a release install that failed without being
// refused: text leads the message in place of the wrapped class's own words.
type installFault struct {
	text  string
	class error
}

func (f installFault) Error() string { return f.text }
func (f installFault) Unwrap() error { return f.class }

func releaseUnread(format string, args ...any) error {
	return Hint(installFault{"the download failed", ErrNoAnswer}, "not installed: "+fmt.Sprintf(format, args...))
}

// explainReleaseInstall adds to a failed release install whether to run it
// again, which only a failed download and a start-up check that timed out are
// reasons for, and gives a local fault its cause. A path under home is written ~, except in an input error, whose
// text can hold a command to paste.
func explainReleaseInstall(home string, err error) error {
	const (
		again = "; no plugin was changed, so it is safe to run the same command again"
		same  = "; no plugin was changed, and running it again gives the same answer until that changes"
	)
	short := func(said string) string {
		if real, e := filepath.EvalSymlinks(home); e == nil {
			said = strings.ReplaceAll(said, real, "~")
		}
		return strings.ReplaceAll(said, home, "~")
	}
	var lost *notPutBack
	var left *notTakenOut
	var start *startUpError
	var hint *bundlecore.HintError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &lost), errors.As(err, &left):
		return Hint(installFault{"the install stopped halfway", err}, short(err.Error()))
	case errors.As(err, &start) && errors.Is(err, errStartUpTimeout):
		return Hint(start.class, start.message+again+". If it gives no answer again, install another release of the plugin")
	case errors.As(err, &start):
		return Hint(start.class, short(start.message)+same)
	case errors.As(err, &hint):
		switch {
		case errors.Is(err, ErrNoAnswer):
			return Hint(hint.Class, hint.Message+again)
		case errors.Is(err, ErrRefused):
			return Hint(hint.Class, short(hint.Message)+same)
		}
		return err // an input or a conflict says what to change
	}
	return Hint(installFault{"the plugins could not be installed on this device", err}, "not installed: "+short(err.Error())+same)
}

// startUpFault names the launcher a release's start-up check failed on. One
// that gave no answer in time is a fault of this device, not of the input.
func startUpFault(launcher string, err error) error {
	if errors.Is(err, errStartUpTimeout) {
		return &startUpError{installFault{"the start-up check did not finish", errStartUpTimeout}, "not installed: " + launcher + " " + errStartUpTimeout.Error()}
	}
	var hint *bundlecore.HintError
	if errors.As(err, &hint) && errors.Is(err, ErrInput) {
		return &startUpError{hint.Class, launcher + ": " + hint.Message}
	}
	return err
}

// startUpError is a launcher of the release that this device cannot use.
type startUpError struct {
	class   error
	message string
}

func (e *startUpError) Error() string { return e.message }
func (e *startUpError) Unwrap() error { return e.class }

// readFault says in fixed words why a download failed: the error itself can
// name a proxy's address. It reports false for an error that is not one of the
// connection or the server.
func readFault(err error) (string, bool) {
	var (
		timeout interface{ Timeout() bool }
		name    *net.DNSError
		cert    *tls.CertificateVerificationError
		status  *metadata.ErrDownloadHTTP
		request *url.Error
	)
	switch {
	case errors.Is(err, context.Canceled):
		return "it was stopped", true
	case errors.As(err, &timeout) && timeout.Timeout():
		return "it timed out", true
	case errors.As(err, &name):
		return "the server's name could not be looked up", true
	case errors.As(err, &cert):
		return "the server's certificate was not accepted", true
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused", true
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "the connection was cut", true
	case errors.As(err, &status):
		return fmt.Sprintf("the server answered %d", status.StatusCode), true
	}
	return "the connection failed", errors.As(err, &request)
}

// fetchRelease reads one URL, at most limit bytes.
func fetchRelease(ctx context.Context, url string, limit int64) ([]byte, error) {
	return fetchReleaseFrom(ctx, url, limit, "")
}

// fetchReleaseFrom is fetchRelease, following no redirect away from host, when
// one is given: every hop keeps its scheme and name.
func fetchReleaseFrom(ctx context.Context, url string, limit int64, host string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := *releaseClient
	if host != "" {
		client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
			if next.URL.Scheme+"://"+next.URL.Host != host || len(via) >= 10 {
				return errRedirectedAway
			}
			return nil
		}
	}
	response, err := client.Do(request)
	if errors.Is(err, errRedirectedAway) {
		return nil, releaseRefused("%s redirected away from %s", url, host)
	}
	if err != nil {
		cause, _ := readFault(err)
		return nil, releaseUnread("%s could not be read (%s)", url, cause)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return nil, releaseMissing(errNoSuchAsset, "the release has no %s", url)
	case response.StatusCode != http.StatusOK:
		return nil, releaseUnread("%s answered %d", url, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		cause, _ := readFault(err)
		return nil, releaseUnread("%s could not be read to its end (%s)", url, cause)
	}
	if int64(len(data)) > limit {
		return nil, releaseRefused("%s is over %d bytes", url, limit)
	}
	return data, nil
}

// tagCommit is the commit the tag points at now, so that a whole earlier set
// of assets under a moved tag is not taken for this release. It is read from
// the ref advertisement git itself fetches, on the host the assets come from:
// api.github.com allows an address only 60 unsigned requests an hour.
func tagCommit(ctx context.Context, repository, tag string) (string, error) {
	url := releaseDownloadHost + "/" + repository + ".git/info/refs?service=git-upload-pack"
	data, err := fetchReleaseFrom(ctx, url, 64<<20, releaseDownloadHost)
	if err != nil {
		return "", err
	}
	refs, ok := advertisedRefs(data)
	if !ok {
		return "", releaseRefused("%s is not a complete list of refs", url)
	}
	// An annotated tag is listed twice: the tag object, and, as ^{}, the
	// commit it leads to. A lightweight tag is its commit.
	commit, ok := refs["refs/tags/"+tag+"^{}"]
	if !ok {
		commit, ok = refs["refs/tags/"+tag]
	}
	if !ok {
		return "", releaseMissing(errNoSuchAsset, "%s lists no tag %s", url, tag)
	}
	return commit, nil
}

// advertisedRefs reads a smart-HTTP ref advertisement: pkt-lines of a service
// line, a flush, the refs and a last flush. A list cut short is not read, as it
// could end between a tag and the commit it leads to.
func advertisedRefs(data []byte) (map[string]string, bool) {
	refs := map[string]string{}
	flushes, previous := 0, ""
	for first := true; len(data) > 0; first = false {
		if len(data) < 4 {
			return nil, false
		}
		n, err := strconv.ParseUint(string(data[:4]), 16, 16)
		if err != nil {
			return nil, false
		}
		if n == 0 {
			if first {
				return nil, false
			}
			flushes++
			data = data[4:]
			continue
		}
		if n < 4 || int(n) > len(data) {
			return nil, false
		}
		line := strings.TrimSuffix(string(data[4:n]), "\n")
		data = data[n:]
		if first {
			if line != "# service=git-upload-pack" {
				return nil, false
			}
			continue
		}
		if len(refs) == 0 {
			line, _, _ = strings.Cut(line, "\x00") // the first ref carries capabilities
		}
		id, name, ok := strings.Cut(line, " ")
		if !ok || flushes != 1 || !isObjectID(id) {
			return nil, false
		}
		if _, seen := refs[name]; seen || !isRefName(strings.TrimSuffix(name, "^{}")) {
			return nil, false
		}
		// What a tag leads to is listed directly under the tag.
		if tag, peeled := strings.CutSuffix(name, "^{}"); peeled && tag != previous {
			return nil, false
		}
		refs[name], previous = id, name
	}
	return refs, flushes == 2
}

// isRefName refuses the characters git allows in no ref name.
func isRefName(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune("~^:?*[\\", r) })
}

func isObjectID(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil && (len(s) == 40 || len(s) == 64) && s == strings.ToLower(s)
}

// downloadRelease reads and verifies everything the request needs. It writes
// nothing.
func downloadRelease(ctx context.Context, req releaseRequest, ops pluginInstallOps) (releaseDownloads, error) {
	var got releaseDownloads
	base := releaseDownloadHost + "/" + req.signer.repository + "/releases/download/" + req.tag + "/"
	identity := req.signer.identity(req.tag)
	if ops.attest == nil {
		ops.attest = verifyReleaseAttestation
	}
	attest := func(name string, data, bundleJSON []byte, commit string) (string, error) {
		digest := sha256.Sum256(data)
		named, err := ops.attest(bundleJSON, digest[:], identity)
		if errors.Is(err, ErrNoAnswer) {
			return "", err
		}
		if err != nil {
			return "", releaseRefused("the attestation check of %s failed: %v", name, err)
		}
		if commit != "" && named != commit {
			return "", releaseRefused("%s is attested for commit %q, not the release's %s", name, named, commit)
		}
		return named, nil
	}

	pairingJSON, err := fetchRelease(ctx, base+"pairing.json", 1<<20)
	// pairing.json is the first file read: without it the tag has nothing to
	// install, whether or not a release exists under it.
	if errors.Is(err, errNoSuchAsset) {
		return got, releaseMissing(errNoPluginsUnderTag, "the release has no %s", base+"pairing.json")
	}
	if err != nil {
		return got, err
	}
	pairingBundle, err := fetchRelease(ctx, base+"pairing.json.sigstore.json", 4<<20)
	if err != nil {
		return got, err
	}
	attested, err := attest("pairing.json", pairingJSON, pairingBundle, "")
	if err != nil {
		return got, err
	}
	var pairing releasePairing
	if err := json.Unmarshal(pairingJSON, &pairing); err != nil || pairing.Schema != "actionstate-pairing/1" {
		return got, releaseRefused("pairing.json is not an actionstate-pairing/1 file")
	}
	switch {
	case pairing.Tag != req.tag:
		return got, releaseRefused("pairing.json is for %q, not %s", pairing.Tag, req.tag)
	case pairing.Commit == "" || pairing.Commit != attested:
		return got, releaseRefused("pairing.json names commit %q and its attestation %q", pairing.Commit, attested)
	case isReleaseCore() && pairing.Core.Version != CLIVersion && !req.allowMismatch:
		return got, Hint(ErrConflict, fmt.Sprintf("not installed: %s is built for capsulectl %s but this capsulectl is %s; use capsulectl %s with it, or pass --allow-version-mismatch to install it anyway", req.tag, pairing.Core.Version, CLIVersion, pairing.Core.Version))
	}
	current, err := tagCommit(ctx, req.signer.repository, req.tag)
	if err != nil {
		return got, err
	}
	if current != pairing.Commit {
		return got, releaseRefused("the tag %s points at %s now, and these files were built from %s", req.tag, current, pairing.Commit)
	}

	sumsFile, err := fetchRelease(ctx, base+"SHA256SUMS", 1<<20)
	if err != nil {
		return got, err
	}
	sums := map[string]string{}
	for line := range strings.SplitSeq(string(sumsFile), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 {
			sums[strings.TrimPrefix(fields[1], "*")] = fields[0]
		}
	}
	company := map[string]string{}
	for _, a := range pairing.Assets {
		if a.Origin == "company" && releaseAssetGrammar.MatchString(a.Name) {
			company[a.Name] = a.SHA256
		}
	}
	asset := func(name string, limit int64) ([]byte, error) {
		want, ok := company[name]
		if !ok {
			return nil, releaseRefused("%s has no asset %s", req.tag, name)
		}
		if sums[name] != want {
			return nil, releaseRefused("%s is not in SHA256SUMS with the digest pairing.json gives it", name)
		}
		data, err := fetchRelease(ctx, base+name, limit)
		if err != nil {
			return nil, err
		}
		if BytesDigest(data) != want {
			return nil, releaseRefused("%s does not have the release's checksum", name)
		}
		return data, nil
	}

	version := req.tag[strings.LastIndex(req.tag, "/")+1:]
	suffix := "-" + version + "-" + runtime.GOOS + "-" + runtime.GOARCH
	got.names = slices.Clone(req.names)
	if req.all {
		for name := range company {
			plugin, found := strings.CutSuffix(strings.TrimPrefix(name, pluginLauncherPrefix), suffix)
			if found && strings.HasPrefix(name, pluginLauncherPrefix) && pluginNameGrammar.MatchString(plugin) {
				got.names = append(got.names, plugin)
			}
		}
	}
	slices.Sort(got.names)
	got.names = slices.Compact(got.names)
	if len(got.names) == 0 {
		return got, releaseMissing(errNoPluginsForDevice, "%s has no plugin for %s-%s", req.tag, runtime.GOOS, runtime.GOARCH)
	}
	// Every name is checked before the first download.
	for _, name := range got.names {
		if _, ok := company[pluginLauncherPrefix+name+suffix]; !ok {
			return got, releaseMissing(errNoSuchPlugin, "%s has no plugin %s for %s-%s", req.tag, name, runtime.GOOS, runtime.GOARCH)
		}
	}
	got.plugins, got.archives = map[string][]byte{}, map[string][]byte{}
	var firstBundle []byte
	for _, name := range got.names {
		bundleJSON, err := asset(pluginLauncherPrefix+name+"-"+version+".sigstore.json", 4<<20)
		if err != nil {
			return got, err
		}
		if firstBundle == nil {
			firstBundle = bundleJSON
		}
		data, err := asset(pluginLauncherPrefix+name+suffix, releaseAssetLimit)
		if err != nil {
			return got, err
		}
		if _, err := attest(name, data, bundleJSON, pairing.Commit); err != nil {
			return got, err
		}
		got.plugins[name] = data
	}
	for name := range company {
		if !strings.HasSuffix(name, ".tar.gz") {
			continue
		}
		data, err := asset(name, releaseAssetLimit)
		if err != nil {
			return got, err
		}
		if _, err := attest(name, data, firstBundle, pairing.Commit); err != nil {
			return got, err
		}
		got.archives[name] = data
	}
	return got, nil
}

// installRelease downloads, verifies and installs; either every plugin and
// its files are replaced, or none is.
func installRelease(ctx context.Context, home string, req releaseRequest, ops pluginInstallOps) (result releaseResult, err error) {
	defer func() { err = explainReleaseInstall(home, err) }()
	result = releaseResult{Release: req.tag, AcceptedIdentity: req.signer.identity(req.tag)}
	if err := checkReleaseRequest(req); err != nil {
		return result, err
	}
	got, err := downloadRelease(ctx, req, ops)
	if err != nil {
		return result, err
	}
	root, r, closeRoot, err := openPluginRoot(home, true)
	if err != nil {
		return result, err
	}
	defer closeRoot()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return result, err
	}
	stage := pluginInstallPrefix + hex.EncodeToString(b[:]) + ".d"
	if err := r.Mkdir(stage, 0o700); err != nil {
		return result, err
	}
	keepStage := false
	defer func() {
		if !keepStage {
			_ = r.RemoveAll(stage)
		}
	}()

	// declared is every presentation file a staged plugin names, by path.
	declared := map[string]string{}
	var launchers []string
	infos := map[string]pluginInfo{}
	for _, name := range got.names {
		launcher := pluginLauncherPrefix + name
		staged := stage + "/" + launcher
		if err := writeStaged(r, staged, 0o755, got.plugins[name]); err != nil {
			return result, err
		}
		installed, info, err := checkCandidate(r, root, staged, req.allowMismatch)
		if err != nil {
			return result, startUpFault(launcher, err)
		}
		if installed.Name != name {
			return result, releaseRefused("the release's %s names itself %q", launcher, installed.Name)
		}
		installed.Checks = append(installed.Checks, "release attestation", "release checksum")
		result.Installed = append(result.Installed, installed)
		launchers = append(launchers, launcher)
		infos[name] = info
		for _, module := range info.Presentations {
			for _, f := range module.Files {
				if err := checkDeclaredPath(name, f.Path); err != nil {
					return result, err
				}
				if other, ok := declared[f.Path]; ok && other != f.SHA256 {
					return result, releaseRefused("two plugins name %s with different digests", f.Path)
				}
				declared[f.Path] = f.SHA256
			}
		}
	}

	staged := map[string]bool{}
	for _, archive := range slices.Sorted(maps.Keys(got.archives)) {
		if err := extractDeclared(r, stage, got.archives[archive], declared, staged); err != nil {
			return result, releaseRefused("%s: %v", archive, err)
		}
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(root, stage))
	if err != nil {
		return result, err
	}
	for _, name := range got.names {
		for _, module := range infos[name].Presentations {
			if err := checkStagedModule(resolved, module, staged); err != nil {
				return result, releaseRefused("%s: %v", name, err)
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(declared)) {
		if staged[p] {
			result.Files = append(result.Files, p)
		} else {
			result.MissingFiles = append(result.MissingFiles, p)
			if strings.HasPrefix(p, pluginLauncherPrefix+"actionstate.d/") {
				result.MissingNote = actionstateModuleNote
			}
		}
	}
	// Files first, so that a launcher is never in place before what it names.
	err = swapStagedWith(r, root, stage, append(slices.Clone(result.Files), launchers...), ops)
	_, keepStage = errors.AsType[*notPutBack](err)
	return result, err
}

// plainPath reports whether p is a relative slash path that stays where it
// says.
func plainPath(p string) bool {
	return p != "" && p == path.Clean(p) && !path.IsAbs(p) && p != ".." && !strings.HasPrefix(p, "../") && !strings.Contains(p, `\`)
}

// checkDeclaredPath requires a presentation file to sit in a module directory:
// the plugin's own capsulectl-NAME.d, or one that is no launcher's.
func checkDeclaredPath(name, p string) error {
	first, rest, _ := strings.Cut(p, "/")
	own := first == pluginLauncherPrefix+name+".d"
	if !plainPath(p) || rest == "" || strings.HasPrefix(first, ".") || (!own && strings.HasPrefix(first, pluginLauncherPrefix)) {
		return releaseRefused("%s names the presentation file %q, which is not in a directory of its own", name, p)
	}
	return nil
}

func writeStaged(r *os.Root, name string, mode os.FileMode, data []byte) error {
	return writeRootFile(r, name, mode, false, func(w io.Writer) error { _, err := w.Write(data); return err })
}

// extractDeclared writes into stage the archive's entries a plugin declares.
// An entry that is not a plain file or directory inside the tree refuses the
// whole archive.
func extractDeclared(r *os.Root, stage string, archive []byte, declared map[string]string, staged map[string]bool) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return errors.New("not a gzip archive")
	}
	entries := tar.NewReader(gz)
	for count := 0; ; count++ {
		header, err := entries.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil || count >= releaseArchiveFiles {
			return errors.New("not a readable archive")
		}
		name := strings.TrimSuffix(header.Name, "/")
		if !plainPath(name) || (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir) {
			return fmt.Errorf("the entry %q is not a plain file or directory inside the plugin folder", header.Name)
		}
		want, wanted := declared[name]
		if header.Typeflag != tar.TypeReg || !wanted {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(entries, presentationFileLimit+1))
		if err != nil || len(data) > presentationFileLimit {
			return fmt.Errorf("%s is unreadable or over %d bytes", name, presentationFileLimit)
		}
		if BytesDigest(data) != want {
			return fmt.Errorf("%s is not the file its plugin names", name)
		}
		if staged[name] {
			continue
		}
		if err := r.MkdirAll(stage+"/"+path.Dir(name), 0o755); err != nil {
			return err
		}
		if err := writeStaged(r, stage+"/"+name, 0o644, data); err != nil {
			return err
		}
		staged[name] = true
	}
}

// checkStagedModule checks a module's manifest, and, when the release ships
// all of its files, the module as the loader would.
func checkStagedModule(dir string, module PluginPresentation, staged map[string]bool) error {
	schema, err := PresentationSchema("manifest")
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(module.Manifest))
	if err != nil || schema.Validate(doc) != nil {
		return errors.New("a presentation manifest is not an aac.presentation-manifest/v0")
	}
	for _, f := range module.Files {
		if !staged[f.Path] {
			return nil
		}
	}
	_, err = loadPresentation(dir, module)
	return err
}

// checkDestination requires every directory on the way to p to be one of the
// root's own, trusted as the root is, and p itself a regular file or absent.
func checkDestination(r *os.Root, root, p string) error {
	parts := strings.Split(p, "/")
	for i := range parts {
		sub := strings.Join(parts[:i+1], "/")
		st, err := r.Lstat(sub)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if i == len(parts)-1 {
			if !st.Mode().IsRegular() {
				return releaseRefused("%s exists and is not a regular file", filepath.Join(root, sub))
			}
			return nil
		}
		if !st.IsDir() || checkTrustedComponent(filepath.Join(root, sub), os.Getuid(), false) != nil {
			return releaseRefused("%s is not a directory of yours that only you can write", filepath.Join(root, sub))
		}
	}
	return nil
}

// notPutBack is a failed swap whose old files could not all be restored;
// they stay in the staging directory, which is then kept.
type notPutBack struct {
	kept string
	err  error
}

func (e *notPutBack) Error() string {
	return fmt.Sprintf("%v; the previous files that could not be put back are in %s", e.err, e.kept)
}

func (e *notPutBack) Unwrap() error { return e.err }

// notTakenOut is a failed swap that put every old file back and left a new one
// where none was.
type notTakenOut struct{ err error }

func (e *notTakenOut) Error() string { return e.err.Error() }
func (e *notTakenOut) Unwrap() error { return e.err }

// swapStaged renames every staged file over its destination, keeping a link
// to the old one, and puts them all back if any step fails. Each destination
// holds the old file or the new one at every moment; a reader can see some new
// and some old while it runs. A run that is killed between two renames leaves
// some of each, with the old files in the stage's .old. A machine that loses
// power is not covered.
func swapStaged(r *os.Root, root, stage string, files []string) error {
	return swapStagedWith(r, root, stage, files, pluginInstallOps{})
}

func swapStagedWith(r *os.Root, root, stage string, files []string, ops pluginInstallOps) (err error) {
	if ops.rename == nil {
		ops.rename = (*os.Root).Rename
	}
	if ops.remove == nil {
		ops.remove = (*os.Root).Remove
	}
	for _, p := range files {
		if err := checkDestination(r, root, p); err != nil {
			return err
		}
	}
	old := stage + "/.old"
	type step struct {
		path, kept string
	}
	var done []step
	defer func() {
		if err == nil {
			return
		}
		var failed, left error
		for i := len(done) - 1; i >= 0; i-- {
			s := done[i]
			// Already gone is as good as removed; an old file that is not
			// there to put back is not.
			if s.kept == "" {
				if back := ops.remove(r, s.path); back != nil && !errors.Is(back, fs.ErrNotExist) {
					left = errors.Join(left, fmt.Errorf("%s is new and could not be removed: %w", filepath.Join(root, s.path), back))
				}
			} else if back := ops.rename(r, s.kept, s.path); back != nil {
				failed = errors.Join(failed, fmt.Errorf("%s could not be put back: %w", filepath.Join(root, s.path), back))
			}
		}
		if failed != nil {
			err = &notPutBack{kept: filepath.Join(root, old), err: errors.Join(err, failed, left)}
		} else if left != nil {
			err = &notTakenOut{errors.Join(err, left)}
		}
	}()
	dirs := map[string]bool{".": true}
	for _, p := range files {
		if err := r.MkdirAll(path.Dir(p), 0o755); err != nil {
			return err
		}
		kept := ""
		if _, err := r.Lstat(p); err == nil {
			kept = old + "/" + p
			if err := r.MkdirAll(path.Dir(kept), 0o700); err != nil {
				return err
			}
			if err := r.Link(p, kept); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := ops.rename(r, stage+"/"+p, p); err != nil {
			return err
		}
		done = append(done, step{p, kept})
		dirs[path.Dir(p)] = true
	}
	for dir := range dirs {
		d, err := r.Open(dir)
		if err != nil {
			return err
		}
		err = d.Sync()
		if cerr := d.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// lockPluginRoot takes the one lock every install and remove holds while it
// changes the plugin root.
func lockPluginRoot(root string) (func(), error) {
	p := filepath.Join(root, ".lock")
	f, err := lockFile(p, pluginRootLockWait, 50*time.Millisecond)
	if errors.Is(err, errLockHeld) {
		return nil, InputError(fmt.Sprintf("another run is changing the installed plugins and still held %s after %g seconds: try again when it has finished", p, pluginRootLockWait.Seconds()))
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

var pluginRootLockWait = 30 * time.Second
