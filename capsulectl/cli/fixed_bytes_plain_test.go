// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected text in plainPinned was printed by these same tests run against
// the released capsulectl/v0.1.33, not against the code under test. Paths,
// server addresses, record ids and times of the run are replaced by names.

var (
	plainTime = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)
	plainLink = regexp.MustCompile(`hook:goose:([0-9a-f]+|missed):\d+`)
)

// plain replaces each old string with its name and every time with <time>.
func plain(s string, names ...string) string {
	for i := 0; i+1 < len(names); i += 2 {
		if names[i] != "" {
			s = strings.ReplaceAll(s, names[i], names[i+1])
		}
	}
	return plainLink.ReplaceAllString(plainTime.ReplaceAllString(s, "<time>"), "hook:goose:$1:<n>")
}

func pin(t *testing.T, name, got string) {
	t.Helper()
	assert.Equal(t, plainPinned[name], got, name)
}

func plainError(err error) string {
	if err == nil {
		return "exit 0"
	}
	return fmt.Sprintf("exit %d: %v", ExitCode(err), err)
}

// plainRecords is the payload and the originals of every record of the log, in
// log order.
func plainRecords(t *testing.T, p Profile) (string, []string) {
	t.Helper()
	target, err := OpenTarget(t.Context(), p, UseRead)
	require.NoError(t, err)
	defer func() { require.NoError(t, target.Close()) }()
	entries, err := target.Log.ScanEntries(t.Context(), 0, cll.MaxScanLimit)
	require.NoError(t, err)
	var out strings.Builder
	var ids []string
	for i, e := range entries {
		id := hex.EncodeToString(e.Value)
		ids = append(ids, id, fmt.Sprintf("<record %d>", i))
		rec, err := target.Artifacts.Get(t.Context(), id)
		require.NoError(t, err)
		for _, a := range rec.Artifacts {
			fmt.Fprintf(&out, "%d %s %s\n", i, a.Name, a.Content)
		}
	}
	return out.String(), ids
}

func TestFixedBytesATIF(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "atif-v2", "*.atif*.jsonl"))
	require.NoError(t, err)
	require.Len(t, files, 12)
	for _, path := range files {
		name := "atif " + filepath.Base(path)
		t.Run(filepath.Base(path), func(t *testing.T) {
			r := newATIFRig(t, "jsonl")
			first, firstErr := r.try(path)
			records, ids := plainRecords(t, r.profile)
			check, checkErr := r.try(path, "--check")
			again, againErr := r.try(path)
			all := plain(strings.Join([]string{first, plainError(firstErr), records, check, plainError(checkErr), again, plainError(againErr)}, "\n"), append(ids, filepath.Dir(r.profile.Connection.Database), "<store>")...)
			sum := sha256.Sum256([]byte(all))
			pin(t, name, hex.EncodeToString(sum[:]))
		})
	}
}

// The members only some actions have, each written plain or as a digest.
func TestFixedBytesATIFMembers(t *testing.T) {
	r := newATIFRig(t, "jsonl")
	doc := atifRun(
		`{"action_id":"a","name":"Bash","canonical_type":"shell","parent_action_id":"p","task_id":"task one","approval":{"decision":"rejected","authority":"a person <x>"},"input":{"command":"é <>& \u2028"}}`,
		`{"action_id":"long id with spaces é","name":"tool with spaces","approval":{"authority":"user"}}`,
		`{"action_id":"c","name":"Write","result":{"status":"error","error":"no"}}`,
	)
	path := writeATIF(t, doc)
	out, err := r.try(path)
	records, ids := plainRecords(t, r.profile)
	check, checkErr := r.try(path, "--check")
	pin(t, "atif members", plain(strings.Join([]string{out, plainError(err), records, check, plainError(checkErr)}, "\n"), ids...))
}

func TestFixedBytesHook(t *testing.T) {
	pre := func(id string) string { return gooseMessage("PreToolUse", id, "shell", shellInput("make <é>")) }
	post := func(id string) string {
		return gooseMessage("PostToolUse", id, "shell", shellOutput("make <é>", "ok"))
	}
	for name, run := range map[string]func(r *hookRig){
		"paired": func(r *hookRig) { r.must(pre("a")); r.must(post("a")) },
		"failed": func(r *hookRig) {
			r.must(pre("a"))
			r.must(gooseMessage("PostToolUseFailure", "a", "shell", map[string]any{"tool_error": "boom"}))
		},
		"unmatched": func(r *hookRig) { r.must(post("a")) },
		"unresolved": func(r *hookRig) {
			for _, m := range []string{pre(""), pre(""), post("")} {
				r.must(m)
			}
		},
		"unresolved without candidates": func(r *hookRig) {
			for _, m := range []string{pre(""), pre(""), gooseMessage("PostToolUseFailure", "", "shell", shellInput("make <é>"))} {
				r.must(m, "--self-sealing-tool", "shell")
			}
		},
		"self sealed not found": func(r *hookRig) {
			r.must(gooseMessage("PreToolUse", "a", "shell", shellInput("capsulectl publish --profile goose")))
			r.must(gooseMessage("PostToolUse", "a", "shell", shellOutput("capsulectl publish --profile goose", "nothing")))
		},
		"content names": func(r *hookRig) {
			r.must(gooseMessage("PreToolUse", "an id with spaces é", "a tool with spaces", nil))
		},
		"missed": func(r *hookRig) {
			require.Error(r.t, r.send(`not json`))
			r.must(pre("a"))
			require.Error(r.t, r.send(`not json`))
			r.must(gooseMessage("SessionEnd", "", "", nil))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newHookRig(t, "sqlite")
			run(r)
			records, ids := plainRecords(t, r.profile)
			pin(t, "hook "+name, plain(records, ids...))
		})
	}
}

// doctorNames replaces what differs between runs and between builds.
func doctorNames(out string, names ...string) string {
	quoted := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	out = strings.ReplaceAll(out, `"binary_version":`+quoted(CLIVersion), `"binary_version":"<version>"`)
	out = strings.ReplaceAll(out, `"binary_commit":`+quoted(CLICommit), `"binary_commit":"<commit>"`)
	return plain(out, names...)
}

func TestFixedBytesDoctor(t *testing.T) {
	root := pluginRoot(t)
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeLauncher(t, root, "capsulectl-audit", strings.ReplaceAll(strings.ReplaceAll(fakePlugin, `"guard"`, `"audit"`), `["decide"]`, `["close","doctor"]`), 0o755)
	keys := t.TempDir()
	doctor := func(name string, args ...string) {
		out, err := invoke(t, "", append([]string{"doctor"}, args...)...)
		pin(t, "doctor "+name, doctorNames(out+plainError(err), home, "<home>", root, "<root>", config, "<config>", keys, "<keys>"))
	}
	doctor("no profile")
	doctor("no such profile", "--profile", "nope")

	good, wide := filepath.Join(keys, "good"), filepath.Join(keys, "wide")
	require.NoError(t, os.WriteFile(good, []byte("x"), 0o600))
	require.NoError(t, os.WriteFile(wide, []byte("x"), 0o644))
	require.NoError(t, os.Chmod(wide, 0o644))
	t.Setenv("PLAIN_PINNED_KEY", "x")
	save := func(change func(p *Profile)) {
		p, _ := profileFixture(t)
		p.TrustedKeys = []string{strings.Repeat("ab", 32)}
		change(&p)
		require.NoError(t, SaveProfile(p, true))
	}
	require.NoError(t, func() error { p, _ := profileFixture(t); return SaveProfile(p, false) }())
	for name, secret := range map[string]Secret{
		"file": {File: good}, "wide file": {File: wide}, "no file": {File: filepath.Join(keys, "none")}, "directory": {File: keys},
		"environment": {Env: "PLAIN_PINNED_KEY"}, "environment unset": {Env: "PLAIN_PINNED_UNSET"}, "inline": {Value: strings.Repeat("cd", 32)},
	} {
		save(func(p *Profile) { p.Signing = secret })
		doctor("key "+name, "--profile", "test")
	}

	digest := strings.Repeat("12", 32)
	for name, checker := range map[string]ProfileRulesChecker{
		"checker":            {Command: []string{"/opt/rules"}, SHA256: digest, DefinitionDigest: digest},
		"checker unpinned":   {Command: []string{"/opt/rules"}, SHA256: digest},
		"checker roles":      {Command: []string{"/opt/rules"}, SHA256: digest, DefinitionDigest: digest, Roles: map[string]ProfileRulesRole{"buyer": {Pack: "b", DefinitionDigest: digest}, "seller": {Pack: "s"}}},
		"checker role alone": {Command: []string{"/opt/rules"}, SHA256: digest, DefinitionDigests: []string{digest, strings.Repeat("34", 32)}, Roles: map[string]ProfileRulesRole{"seller": {Pack: "s"}}},
	} {
		save(func(p *Profile) { p.RulesChecker = checker })
		doctor(name, "--profile", "test")
	}
	save(func(p *Profile) {
		p.Wording = ProfileWording{Path: filepath.Join(keys, "none.json"), SHA256: digest}
	})
	doctor("wording unusable", "--profile", "test")
}

func TestFixedBytesDoctorWitness(t *testing.T) {
	root := pluginRoot(t)
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	home := t.TempDir()
	t.Setenv("HOME", home)
	old := witnessProbeTimeout
	witnessProbeTimeout = 500 * time.Millisecond
	t.Cleanup(func() { witnessProbeTimeout = old })
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/bad/"):
			w.WriteHeader(http.StatusInternalServerError)
		case strings.HasPrefix(r.URL.Path, "/slow/"):
			<-release
		}
	}))
	defer server.Close()
	defer close(release)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	key := strings.Repeat("ab", 32)
	for name, checkpoint := range map[string][2]string{
		"ok": {server.URL, key}, "status 500": {server.URL + "/bad", key}, "slow": {server.URL + "/slow", key},
		"closed": {dead.URL, key}, "no key": {server.URL, ""}, "no endpoint": {"", key},
	} {
		p, _ := profileFixture(t)
		p.TrustedKeys = []string{key}
		p.Signing = Secret{Env: "PLAIN_PINNED_UNSET"}
		p.Checkpoint.Endpoint, p.Checkpoint.PublicKey = checkpoint[0], checkpoint[1]
		p.Name = strings.ReplaceAll(name, " ", "-")
		require.NoError(t, SaveProfile(p, false))
		out, err := invoke(t, "", "doctor", "--profile", p.Name, "--check-witness")
		pin(t, "doctor witness "+name, doctorNames(out+plainError(err), home, "<home>", root, "<root>", server.URL, "<server>", dead.URL, "<closed>"))
	}
}

func TestFixedBytesHTTPManifest(t *testing.T) {
	const url = `,"request_url":"/evidence/request"`
	for name, manifest := range map[string]string{
		"good":               `{"bindings":["http"],"drafts":"d1","profiles":["p1","p2"]` + url + `}`,
		"string binding":     `{"bindings":"http"` + url + `}`,
		"members absent":     `{"bindings":["http"]` + url + `}`,
		"bindings absent":    `{"request_url":"/evidence/request"}`,
		"url absent":         `{"bindings":["http"]}`,
		"url number":         `{"bindings":["http"],"request_url":1}`,
		"wrong case":         `{"Bindings":["http"]` + url + `}`,
		"null bindings":      `{"bindings":null` + url + `}`,
		"null drafts":        `{"bindings":["http"],"drafts":null` + url + `}`,
		"null profiles":      `{"bindings":["http"],"profiles":null` + url + `}`,
		"null binding":       `{"bindings":["http",null]` + url + `}`,
		"number binding":     `{"bindings":["http",42]` + url + `}`,
		"object drafts":      `{"bindings":["http"],"drafts":{}` + url + `}`,
		"number profile":     `{"bindings":["http"],"profiles":[1]` + url + `}`,
		"duplicate url":      `{"bindings":["http"]` + url + url + `}`,
		"unpaired surrogate": `{"bindings":["http"],"drafts":"\ud800"` + url + `}`,
		"not an object":      `["http"]`,
		"not json":           `nope`,
		"url is not http":    `{"bindings":["http"],"request_url":"ftp://x/y"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newHTTPAskFixture(t)
			answer := answerFor(t, f.key, f.octets)
			r := newHTTPResponder(t, func(string) string { return manifest }, reply200(answer))
			out, err := invoke(t, "", "http", "ask", "--request", f.request, "--allow-private-network", "--origin", r.URL, "--output", f.output)
			sum := sha256.Sum256(answer)
			pin(t, "manifest "+name, plain(fmt.Sprintf("%sposted %d\n%s", out, len(r.posted), plainError(err)), r.URL, "<server>", f.dir, "<dir>", hex.EncodeToString(sum[:]), "<reply>"))
		})
	}
}

func TestFixedBytesMergedFailure(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	p.RulesChecker.Command = []string{"/opt/checks/house<rules>"}
	require.NoError(t, SaveProfile(p, false))
	merge := func(name, printed string, failure error, policy bool) {
		file, err := os.Create(filepath.Join(t.TempDir(), "out"))
		require.NoError(t, err)
		h := &heldStdout{File: file}
		markResult(h)
		_, err = io.WriteString(h, printed+"\n")
		require.NoError(t, err)
		if policy {
			require.NoError(t, h.mergeFailure(failure, localPolicy("test")))
		} else {
			require.NoError(t, h.mergeFailure(failure, localPolicy("")))
		}
		require.NoError(t, file.Close())
		merged, err := os.ReadFile(file.Name())
		require.NoError(t, err)
		pin(t, "merged "+name, string(merged))
	}
	printed := `{"z":1.50,"spec_version":"capsule-cli-result/v1","a":"é<>&"}`
	merge("refused with policy", printed, ErrRefused, true)
	merge("pending", printed, ErrPending, false)
	merge("actions", printed, InputErrorActions("no profile <yet>", "profile list", "help"), false)
	merge("fields already set", `{"spec_version":"capsule-cli-result/v1","retryable":"mine","policy":1,"status":null}`, ErrPartial, true)
}

func TestFixedBytesProfileRetire(t *testing.T) {
	ops := retireOn(t, "2026-10-07")
	for name, flags := range map[string][]string{"plain": nil, "new log": {"--new-log", "next-log"}, "move data": {"--move-data"}} {
		t.Run(name, func(t *testing.T) {
			p, _ := jsonlWithARecord(t)
			args := append([]string{"profile", "retire", p.Name}, flags...)
			moved := filepath.Join(t.TempDir(), "moved")
			if name == "move data" {
				args = append(args, moved)
			}
			out, err := invokeRetire(t, ops, args...)
			names := []string{moved, "<moved>", p.Connection.Database, "<data>"}
			if next, e := LoadProfile(p.Name); e == nil {
				names = append(names, next.Connection.Database, "<new data>")
			}
			pin(t, "retire "+name, plain(out+plainError(err), names...))
		})
	}
}

func TestFixedBytesPresentations(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	presentationPlugin(t, root, "view", moduleSlotFixture())
	bad := moduleSlotFixture()
	bad.entries = slices.Clone(bad.entries)
	bad.entries[0] = map[string]any{"role": "script", "path": "missing.js", "sha256": strings.Repeat("0", 64)}
	bad.files = map[string][]byte{}
	presentationPlugin(t, root, "zbad", bad)

	out, err := invoke(t, "", "plugin", "ls")
	resolved, e := filepath.EvalSymlinks(root)
	require.NoError(t, e)
	pin(t, "plugin ls", plain(out+plainError(err), resolved, "<root>", root, "<root>"))

	// The exported module serializes as it did.
	whole, err := json.Marshal(discovered(t, "view").presentations)
	require.NoError(t, err)
	pin(t, "presentation json", string(whole))

	for _, name := range []string{"view", "zbad"} {
		got := discovered(t, name)
		var shown strings.Builder
		for _, m := range got.presentations {
			// The exported manifest stays a tree of maps and lists, which its
			// readers assert on.
			fmt.Fprintf(&shown, "%s %s %s %#v %#v %#v\n", m.ID, m.TrustClass, m.Plugin, m.Manifest["requires"], m.Manifest["executable"].(map[string]any)["style_sha256"], m.Manifest["priority"])
		}
		if got.refusal != nil {
			fmt.Fprintf(&shown, "%s %s %s", got.refusal.Reason, got.refusal.File, got.refusal.Detail)
		}
		pin(t, "presentation "+name, plain(shown.String(), resolved, "<root>", root, "<root>"))
	}
}

// A record's members are read by their exact names, absent and null alike
// counting as no session and no original trajectory.
func TestATIFReadsPayloadMembersByExactName(t *testing.T) {
	const none = `[[null,null],null,null,null,null,null]`
	for name, body := range map[string]string{"no payload": ``, "not an object": `[1]`, "wrong case": `{"Action_ID":"a","Trajectory_ID":"t","TOOL":"x"}`} {
		assert.Equal(t, none, atifCall(atifPayloadObject([]byte(body))), name)
	}
	assert.Equal(t, `[["t",null],"a",null,1,null,null]`, atifCall(atifPayloadObject([]byte(`{"trajectory_id":"t","action_id":"a","tool":1,"original_trajectory_id":null}`))))
	assert.Equal(t, `[["o",null],null,null,null,null,null]`, atifCall(atifPayloadObject([]byte(`{"trajectory_id":"t","original_trajectory_id":"o"}`))))
	quoted := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	for body, session := range map[string]string{
		`{"session_id":"s"}`:        `["s",null]`,
		`{"session_id":null}`:       `null`,
		`{"Session_ID":"s"}`:        `null`,
		`{"session_id_digest":"d"}`: `[null,"d"]`,
	} {
		payload := atifPayloadObject([]byte(body))
		assert.Equal(t, `[`+quoted(atifCall(payload))+`,`+session+`,null,null]`, atifFacts(payload), body)
	}
}

// The typed forms say what the kept untyped ones say.
func TestTypedFormsMatchTheKeptOnes(t *testing.T) {
	for _, err := range []error{ErrRefused, ErrPending, ErrPartial, &PluginExit{Code: 8}, InputErrorActions("no profile", "profile list", "help")} {
		typed, e := json.Marshal(FailureOf(err))
		require.NoError(t, e)
		kept, e := json.Marshal(FailureResult(err))
		require.NoError(t, e)
		assert.JSONEq(t, string(kept), string(typed))
	}

	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	whole := moduleSlotFixture()
	whole.manifest["requires"] = map[string]any{"bundle_kind": "evidence-bundle/v2", "profiles": []any{}}
	whole.manifest["forbids"] = map[string]any{"profiles": []any{"result_version:capsule-cli-result/v1"}}
	declarative := declarativeFixture(map[string]any{"level": "L0", "source": "/a", "kind": "count", "label_key": "heading.l0"})
	for name, fixture := range map[string]presentationFixture{"view": whole, "shown": declarative} {
		presentationPlugin(t, root, name, fixture)
		got := discovered(t, name)
		require.Nil(t, got.refusal, name)
		require.Len(t, got.presentations, 1)
		typed, err := json.Marshal(got.presentations[0].Document)
		require.NoError(t, err)
		kept, err := json.Marshal(got.presentations[0].Manifest)
		require.NoError(t, err)
		assert.JSONEq(t, string(kept), string(typed), name)
	}
}

// Of a repeated member of a manifest the last one counts, whole: nothing of the
// first is merged into it.
func TestARepeatedManifestMemberIsNotMerged(t *testing.T) {
	fixture := moduleSlotFixture()
	manifest, err := json.Marshal(fixture.manifest)
	require.NoError(t, err)
	// The manifest's own executable, which pins a stylesheet, and then a
	// second one that pins none.
	second := fmt.Sprintf(`,"executable":{"carrier":"module-slot","script_sha256":%q,"wording_sha256":%q}}`, hexSHA256(fixtureScript), hexSHA256(fixtureWording))
	manifest = []byte(strings.TrimSuffix(string(manifest), "}") + second)
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	writeFixtureFiles(t, root, fixture)
	dir, err := filepath.EvalSymlinks(root)
	require.NoError(t, err)
	load := func(roles ...string) (PresentationModule, error) {
		var files []PluginPresentationFile
		for _, e := range fixture.entries {
			if slices.Contains(roles, e["role"].(string)) {
				files = append(files, PluginPresentationFile{Role: e["role"].(string), Path: e["path"].(string), SHA256: e["sha256"].(string)})
			}
		}
		return loadPresentation(dir, PluginPresentation{Manifest: manifest, Files: files})
	}
	got, err := load("script", "wording")
	require.NoError(t, err)
	assert.Empty(t, got.Document.Executable.StyleSHA256)
	_, err = load("script", "style", "wording")
	require.ErrorContains(t, err, "style_sha256")
}

func TestFixedBytesCountersignMembers(t *testing.T) {
	pin(t, "countersign members", countersignPlainCases(t))
}

// countersignPlainCases is what `countersign request` and `countersign verify`
// print for bundles whose members are absent, null, of another JSON type or
// empty.
func countersignPlainCases(t *testing.T) string {
	t.Helper()
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	// The body of the request the stub got, handed back to the test's goroutine.
	bodies := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		bodies <- string(b)
		http.Error(w, "no", http.StatusTeapot)
	}))
	defer server.Close()
	useCountersignClient(t, server)

	raw, err := os.ReadFile(filepath.Join("testdata", "countersign", "time-marker", "legacy-record.json"))
	require.NoError(t, err)
	load := func() (map[string]interface{}, map[string]interface{}, string) {
		bundle, err := DecodeBundleJSON(raw)
		require.NoError(t, err)
		record := bundle["records"].([]interface{})[0].(map[string]interface{})
		return bundle, record, record["capsule_id"].(string)
	}
	directory := filepath.Join(t.TempDir(), "directory.json")
	require.NoError(t, os.WriteFile(directory, []byte(`[]`), 0o600))
	var out strings.Builder
	run := func(name string, bundle map[string]interface{}) {
		b, err := json.Marshal(bundle)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "bundle.json")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		_, err = invoke(t, "", "countersign", "request", "--profile", profile.Name, "--service", server.URL, "--window", "30d", "--bundle", path)
		sent, requested := "not sent", strings.ReplaceAll(plainError(err), server.URL, "<service>")
		var posted string
		select {
		case posted = <-bodies:
		default:
		}
		if posted != "" {
			// The words for the stub's HTTP 418 changed after v0.1.33; only
			// the exit status is compared.
			requested = fmt.Sprintf("exit %d", ExitCode(err))
			sum := sha256.Sum256([]byte(countersignRequester.ReplaceAllString(posted, `$1<key>$2<signature>`)))
			sent = "sent " + hex.EncodeToString(sum[:4])
		}
		verified, verifyErr := invoke(t, "", "countersign", "verify", path, "--profile", profile.Name, "--directory", directory)
		sum := sha256.Sum256([]byte(verified))
		fmt.Fprintf(&out, "%s | %s | %s | verify %s %s\n", name, sent,
			requested, hex.EncodeToString(sum[:4]), plainError(verifyErr))
	}
	top := func(name, member string, value interface{}) {
		bundle, _, _ := load()
		bundle[member] = value
		run(name, bundle)
	}
	bundle, _, _ := load()
	run("unchanged", bundle)
	bundle, _, _ = load()
	delete(bundle, "records")
	run("no records", bundle)
	for name, v := range map[string]string{
		"null": `null`, "string": `"x"`, "empty": `[]`, "non-object record": `["x"]`, "null record": `[null]`,
	} {
		top("records "+name, "records", json.RawMessage(v))
	}
	for name, v := range map[string]string{
		"null": `null`, "string": `"x"`, "empty": `{}`, "placement null": `{"placement":null}`,
		"reproduction null": `{"reproduction":null}`, "count 0": `{"placed_records":0}`, "count 0.0": `{"placed_records":0.0}`,
		"count string": `{"placed_records":"0"}`, "count null": `{"placed_records":null}`, "count 2": `{"placed_records":2}`,
		"named": `{"placement":1,"record_type":"close","book_id":"b é","seq":7}`, "seq string": `{"placement":1,"book_id":"b","seq":"7"}`,
		"other case": `{"Placement":1,"PLACED_RECORDS":2}`,
	} {
		bundle, record, _ := load()
		record["evidence_record_header"] = json.RawMessage(v)
		run("header "+name, bundle)
		bundle, record, _ = load()
		record["evidence_record_header"] = json.RawMessage(v)
		record["capsule_id"] = 5
		run("header, numeric id, "+name, bundle)
	}
	header := map[string]interface{}{"v": 1, "book_id": "b", "seq": 3, "record_type": "message", "epistemic_type": "statement", "committed_at": "2026-12-06T07:00:00Z", "links": []interface{}{}, "placement": true}
	headerJSON, err := json.Marshal(header)
	require.NoError(t, err)
	decoded, err := DecodeBundleJSON(headerJSON)
	require.NoError(t, err)
	digest, err := canonical.JSONDigest(decoded)
	require.NoError(t, err)
	// A disclosed agent input or input original, with and without the capsule
	// committing to it.
	for _, committed := range []string{"none", "same", "other", "number"} {
		shown := func(name string, mutate func(bundle map[string]interface{}, id string)) {
			bundle, record, id := load()
			if value, ok := map[string]interface{}{"same": digest, "other": strings.Repeat("0", 64), "number": 5}[committed]; ok {
				record["model_attestation"] = map[string]interface{}{"compute_attestation": map[string]interface{}{"agent_input_digest": value}}
			}
			mutate(bundle, id)
			run(name+", committed "+committed, bundle)
		}
		shown("disclosed header", func(b map[string]interface{}, id string) {
			b["disclosures"] = map[string]interface{}{id: map[string]interface{}{"agent_input": header}}
		})
		shown("original header", func(b map[string]interface{}, id string) {
			b["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{id: base64.RawURLEncoding.EncodeToString(headerJSON)}}
		})
		shown("original trailing bytes", func(b map[string]interface{}, id string) {
			b["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{id: base64.RawURLEncoding.EncodeToString(append(headerJSON, '1'))}}
		})
		shown("original not base64", func(b map[string]interface{}, id string) {
			b["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{id: "!!"}}
		})
		shown("original number", func(b map[string]interface{}, id string) {
			b["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{id: 5}}
		})
		shown("disclosed null", func(b map[string]interface{}, id string) {
			b["disclosures"] = map[string]interface{}{id: map[string]interface{}{"agent_input": nil}}
		})
	}
	for _, member := range []string{"disclosures", "extensions", "countersignatures"} {
		for name, v := range map[string]string{"null": `null`, "string": `"x"`, "empty object": `{}`, "empty list": `[]`, "list of junk": `[5,null,{}]`} {
			top(member+" "+name, member, json.RawMessage(v))
		}
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// The requester's key and signature, new with every run.
var countersignRequester = regexp.MustCompile(`("requester":\{"id":"[^"]*","key_id":")[0-9a-f]+("\},"requester_signature":")[0-9a-f]+`)

func TestFixedBytesSealedDisclosure(t *testing.T) {
	pin(t, "sealed disclosure", sealedDisclosureBytes(t))
}

// sealedDisclosureBytes is what a disclose puts in the store: the record it
// seals, byte for byte but for the nonce.
func sealedDisclosureBytes(t *testing.T) string {
	t.Helper()
	d := newDisclosureProfile(t)
	root := d.publish("check-config", `{"check":"config <é> & more","result":"same"}`)
	d.checkpoint()
	d.report("disclose", root)
	ids := d.logIDs()
	require.Len(t, ids, 2)
	p, err := LoadProfile("rep")
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), p, UseRead)
	require.NoError(t, err)
	defer func() { require.NoError(t, target.Close()) }()
	record, err := target.Artifacts.Get(t.Context(), ids[1])
	require.NoError(t, err)
	var out strings.Builder
	for _, a := range record.Artifacts {
		fmt.Fprintf(&out, "%s %s\n", a.Name, disclosureNonce.ReplaceAllString(string(a.Content), `"nonce":"<nonce>"`))
	}
	return strings.TrimSuffix(out.String(), "\n")
}

var disclosureNonce = regexp.MustCompile(`"nonce":"[0-9a-f]{64}"`)

// Printed by capsulectl/v0.1.33 (fixed_bytes_plain_test.go).
var plainPinned = map[string]string{
	"sealed disclosure": `payload {"nonce":"<nonce>","payloads_mode":"all","revealed":{"00c9c3c55e8569fe8a197ac2dcd1a1275b1faa6a6b2587a12d067ae27165fb64":{"agent_input":"14b19a5b98794a7cf23f440794d168b7d76738aef68cccf5e4ee52b5d13625e1"}},"root":"00c9c3c55e8569fe8a197ac2dcd1a1275b1faa6a6b2587a12d067ae27165fb64","suppressed_fields":[],"type":"disclosure_record"}`,
	"countersign members": `countersignatures empty list | sent b532510a | exit 1 | verify b34b7aa5 exit 0
countersignatures empty object | sent 537e0b00 | exit 1 | verify e3b0c442 exit 2: bundle countersignatures member is not an array
countersignatures list of junk | sent 73ec45ec | exit 1 | verify e3b0c442 exit 1: countersignatures[0] is malformed: json: cannot unmarshal number into Go value of type cli.CountersignatureEntry
countersignatures null | sent 975bd228 | exit 1 | verify e3b0c442 exit 2: bundle countersignatures member is not an array
countersignatures string | sent abc95276 | exit 1 | verify e3b0c442 exit 2: bundle countersignatures member is not an array
disclosed header, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify ffabebd0 exit 0
disclosed header, committed number | not sent | exit 2: countersign request refuses this bundle: a "message" record ("b"#3) was placed at a time the caller stated (its header carries placement), not read from a clock | verify 1a24b8a1 exit 0
disclosed header, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify b3c72302 exit 0
disclosed header, committed same | not sent | exit 2: countersign request refuses this bundle: a "message" record ("b"#3) was placed at a time the caller stated (its header carries placement), not read from a clock | verify e3162331 exit 0
disclosed null, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 51c95f7a exit 0
disclosed null, committed number | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 45ad4b7c exit 0
disclosed null, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 0c4f3b9d exit 0
disclosed null, committed same | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify e81ccd85 exit 0
disclosures empty list | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 2c38bedb exit 0
disclosures empty object | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 11c45dad exit 0
disclosures list of junk | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 1d1c757c exit 0
disclosures null | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 1767c31c exit 0
disclosures string | not sent | exit 2: countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member | verify 8c51d8fa exit 0
extensions empty list | sent e7682591 | exit 1 | verify c74b51e5 exit 0
extensions empty object | sent 22b6aa5b | exit 1 | verify 01f446aa exit 0
extensions list of junk | sent de5f7e74 | exit 1 | verify 25a617fc exit 0
extensions null | sent 4c2aa878 | exit 1 | verify 7470ea36 exit 0
extensions string | sent 9ea1fefb | exit 1 | verify d93d8e2c exit 0
header count 0 | sent 1ce9f9d6 | exit 1 | verify 1cb0c609 exit 0
header count 0.0 | not sent | exit 1: float at $.records[0].evidence_record_header.placed_records: §5.1 forbids floating-point values in digest-bearing fields | verify e3b0c442 exit 1: float at $.records[0].evidence_record_header.placed_records: §5.1 forbids floating-point values in digest-bearing fields
header count 2 | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify 57016930 exit 0
header count null | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify 83d28e7b exit 0
header count string | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify e87aabfc exit 0
header empty | sent 027e8ea0 | exit 1 | verify 58f3276f exit 0
header named | not sent | exit 2: countersign request refuses this bundle: a "close" record ("b é"#7) was placed at a time the caller stated (its header carries placement), not read from a clock | verify 2c5e0048 exit 0
header null | sent 8e67a10f | exit 1 | verify adb16c54 exit 0
header other case | sent 42c28a1f | exit 1 | verify 9b27881f exit 0
header placement null | not sent | exit 2: countersign request refuses this bundle: a record was placed at a time the caller stated (its header carries placement), not read from a clock | verify e8c0416e exit 0
header reproduction null | not sent | exit 2: countersign request refuses this bundle: it comes from a reproduced scratch book (a record header carries reproduction), whose times were given by the caller | verify 16e2ad66 exit 0
header seq string | not sent | exit 2: countersign request refuses this bundle: a record was placed at a time the caller stated (its header carries placement), not read from a clock | verify bf4520c4 exit 0
header string | sent ac69cdf6 | exit 1 | verify e1e605c6 exit 0
header, numeric id, count 0 | sent fe5ba931 | exit 1 | verify dc237a2c exit 0
header, numeric id, count 0.0 | not sent | exit 1: float at $.records[0].evidence_record_header.placed_records: §5.1 forbids floating-point values in digest-bearing fields | verify e3b0c442 exit 1: float at $.records[0].evidence_record_header.placed_records: §5.1 forbids floating-point values in digest-bearing fields
header, numeric id, count 2 | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify 2ccf7ea0 exit 0
header, numeric id, count null | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify 8db3d2aa exit 0
header, numeric id, count string | not sent | exit 2: countersign request refuses this bundle: a record closes records placed at times the caller stated (its header carries placed_records) | verify 6f15cfa1 exit 0
header, numeric id, empty | sent 629148f5 | exit 1 | verify 4ada1712 exit 0
header, numeric id, named | not sent | exit 2: countersign request refuses this bundle: a "close" record ("b é"#7) was placed at a time the caller stated (its header carries placement), not read from a clock | verify 36225942 exit 0
header, numeric id, null | sent f3780f6f | exit 1 | verify c59ac480 exit 0
header, numeric id, other case | sent ff957bb9 | exit 1 | verify 8fe42160 exit 0
header, numeric id, placement null | not sent | exit 2: countersign request refuses this bundle: a record was placed at a time the caller stated (its header carries placement), not read from a clock | verify d85fc67d exit 0
header, numeric id, reproduction null | not sent | exit 2: countersign request refuses this bundle: it comes from a reproduced scratch book (a record header carries reproduction), whose times were given by the caller | verify 8eb3188c exit 0
header, numeric id, seq string | not sent | exit 2: countersign request refuses this bundle: a record was placed at a time the caller stated (its header carries placement), not read from a clock | verify 5e8db0a8 exit 0
header, numeric id, string | sent 2307e148 | exit 1 | verify 9b2c2ff8 exit 0
no records | sent 712d70af | exit 1 | verify bf3d0b97 exit 0
original header, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 6c49b26b exit 0
original header, committed number | not sent | exit 2: countersign request refuses this bundle: a "message" record ("b"#3) was placed at a time the caller stated (its header carries placement), not read from a clock | verify e1a4018b exit 0
original header, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 211af462 exit 0
original header, committed same | not sent | exit 2: countersign request refuses this bundle: a "message" record ("b"#3) was placed at a time the caller stated (its header carries placement), not read from a clock | verify af2ece7c exit 0
original not base64, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify d9a09a4e exit 0
original not base64, committed number | sent b2f29f4d | exit 1 | verify ef149908 exit 0
original not base64, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 26b0e3ff exit 0
original not base64, committed same | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify e3b5b80e exit 0
original number, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 389815f0 exit 0
original number, committed number | sent 6ebc214c | exit 1 | verify 8520172d exit 0
original number, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify e5357201 exit 0
original number, committed same | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 789e8ed2 exit 0
original trailing bytes, committed none | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify dc784bd5 exit 0
original trailing bytes, committed number | sent 13d6fd68 | exit 1 | verify 455a7d7b exit 0
original trailing bytes, committed other | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 109485db exit 0
original trailing bytes, committed same | not sent | exit 2: countersign request refuses this bundle: the header shown for capsule "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646" does not match its agent_input_digest | verify 84e1cdf1 exit 0
records empty | sent 51a60f06 | exit 1 | verify 6622d59e exit 0
records non-object record | sent 4c2d4959 | exit 1 | verify 40db0c3e exit 0
records null record | sent 6bc32c44 | exit 1 | verify 3cd07203 exit 0
records null | sent c319c2a2 | exit 1 | verify 10bb256f exit 0
records string | sent 5661ed8f | exit 1 | verify 17a6b288 exit 0
unchanged | sent 85061a82 | exit 1 | verify b34b7aa5 exit 0`,
	"atif claude-code-compaction-cancel.atif.jsonl":   `c7f19d53536143b1ed3aef1ae0352b1df36468252ac468efd312a7018da3f6d9`,
	"atif claude-code-minimal.atif.jsonl":             `9c821fa7a50e8c7545022ad9a15d3716cd10941febdecc9915fd23b74c06f5a4`,
	"atif claude-code-streaming-parallel.atif.jsonl":  `5c1357c75acd7c2b31b590be92d1845e09c114ea04d1a936b2a9a497b9bc8a26`,
	"atif claude-code-subagent-skills-mcp.atif.jsonl": `5d5d6920df4e29564bbcb5c5ccc8fe0b5a21f7a8edbebe4bbb85f95b1ebff8f6`,
	"atif codex-exec-json.atif.jsonl":                 `bb9a5829eaca21c3ef19caf2a7d1400fdd552787697718db28f77c3ef32bcac7`,
	"atif codex-legacy-chat.atif.jsonl":               `2ca6df344995eb6a896065c9e290240474145470545528cde9a8af894cbdf5b3`,
	"atif codex-minimal.atif.jsonl":                   `9b16e6a72a65f9b115785caba1f3bfb2f740085e9812285d647e6ebf7e1786b7`,
	"atif codex-rollout-full.atif.jsonl":              `c86bafd287660b5e4d375fa9fce05a7c08f767fc05f23531b3fd405b98731cef`,
	"atif members": `{"actions":3,"already_recorded":0,"copied_steps":0,"file_sha256":"2e990fb9723ee4250bde2ec710e5989bf1f1c4b8433e915cd803789084aa1435","notes":[],"outcomes":{"no_result":1,"rejected":1,"unclear":1},"possible_duplicates":[],"recorded":3,"recorded_live":0,"schema_version":"ATIF-v2.0","skipped_reads":0,"spec_version":"capsule-cli-result/v1","trajectories":1,"voice":"silent"}

exit 0
0 payload {"action_id":"a","agent":"my-agent","approval":{"authority":"jcs-sha256:a477fd282ae4a0150d7558adb3f376205fab0a752299c24925516cda8f402b22","decision":"rejected"},"kind":"atif-action/v0","parent_action_id":"p","result":{"outcome":"rejected"},"session_id":"s1","source":{"format":"ATIF-v2.0","index":0,"line":3,"sha256":"2e990fb9723ee4250bde2ec710e5989bf1f1c4b8433e915cd803789084aa1435"},"statement":"Made from a harness log after the run, not observed live. It shows what the file said when it was imported, not that the log is true.","step_id":1,"step_source":"agent","task_id_digest":"jcs-sha256:6ed67bf3c8aaf779c74cfe24706b6c350385f174034b3013b835880ab4ed2641","time":{"asserted_at":"<time>","from":"trajectory.start_time"},"tool":"Bash","trajectory_id":"t1"}
1 payload {"action_id_digest":"jcs-sha256:d5127a10235acb8257b06d025b84497c7abdea9cbf9e6ea8bcbc9b8d1df8bd83","agent":"my-agent","approval":{"authority":"user","decision":""},"kind":"atif-action/v0","result":{"outcome":"unclear"},"session_id":"s1","source":{"format":"ATIF-v2.0","index":0,"line":4,"sha256":"2e990fb9723ee4250bde2ec710e5989bf1f1c4b8433e915cd803789084aa1435"},"statement":"Made from a harness log after the run, not observed live. It shows what the file said when it was imported, not that the log is true.","step_id":2,"step_source":"agent","time":{"asserted_at":"<time>","from":"trajectory.start_time"},"tool_digest":"jcs-sha256:5639a9bf1dc6699bc47e63fe011ae9d8727396be2304fdfaa0a2097af8d5c632","trajectory_id":"t1"}
2 payload {"action_id":"c","agent":"my-agent","kind":"atif-action/v0","result":{"outcome":"no_result"},"session_id":"s1","source":{"format":"ATIF-v2.0","index":0,"line":5,"sha256":"2e990fb9723ee4250bde2ec710e5989bf1f1c4b8433e915cd803789084aa1435"},"statement":"Made from a harness log after the run, not observed live. It shows what the file said when it was imported, not that the log is true.","step_id":3,"step_source":"agent","time":{"asserted_at":"<time>","from":"trajectory.start_time"},"tool":"Write","trajectory_id":"t1"}

{"actions_without_record":0,"file_sha256":"2e990fb9723ee4250bde2ec710e5989bf1f1c4b8433e915cd803789084aa1435","payloads_purged":0,"records_checked":3,"spec_version":"capsule-cli-result/v1","voice":"silent"}

exit 0`,
	"atif mid-step-fork-self-contained.atif.jsonl": `e541a6c416cec283a32c32d98eedb2256f9ad8cfcc62ad24cb94b5f5adbd4e17`,
	"atif multi-trajectory-manifest.atif.jsonl":    `fa1567f4c19b697bebe571888ae33efbdb95f247e0e7311999c7b87b351865c0`,
	"atif session.atif-e.jsonl":                    `7edaf808f03a15fd28856c53bbe6310fefe576a05df318c9b7e60e2be4d61407`,
	"atif session.atif.jsonl":                      `3a9d47ec3517b8d50a8ae1223cf86b416222a352205c38c47bac88ce55152106`,
	"doctor checker": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"rules_checker":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212"],"sha256":"1212121212121212121212121212121212121212121212121212121212121212"},"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor checker role alone": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"rules_checker":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212","3434343434343434343434343434343434343434343434343434343434343434"],"roles":{"buyer":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212","3434343434343434343434343434343434343434343434343434343434343434"],"pack":""},"seller":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212","3434343434343434343434343434343434343434343434343434343434343434"],"pack":"s"}},"sha256":"1212121212121212121212121212121212121212121212121212121212121212"},"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor checker roles": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"rules_checker":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212"],"roles":{"buyer":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212"],"pack":"b"},"seller":{"definition_digests":["1212121212121212121212121212121212121212121212121212121212121212"],"pack":"s"}},"sha256":"1212121212121212121212121212121212121212121212121212121212121212"},"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor checker unpinned": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"rules_checker":{"definition_digests":[],"notice":"no definition digest pinned: whatever ruleset the checker reports is evaluated","sha256":"1212121212121212121212121212121212121212121212121212121212121212"},"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key directory": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"file":{"ok":false,"path":"<keys>","reason":"not a regular file"},"source":"file"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key environment": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"env_var":"PLAIN_PINNED_KEY","set":true,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key environment unset": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key file": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"file":{"ok":true,"path":"<keys>/good"},"source":"file"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key inline": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key no file": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"file":{"ok":false,"path":"<keys>/none","reason":"cannot stat file"},"source":"file"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor key wide file": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"file":{"ok":false,"path":"<keys>/wide","reason":"accessible beyond its owner"},"source":"file"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"silent"}
exit 0`,
	"doctor no profile": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"configured_profiles":0,"present":false,"selected":""},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"no --profile selected"},"voice":"silent"}
exit 0`,
	"doctor no such profile": "{\"binary_commit\":\"<commit>\",\"binary_version\":\"<version>\",\"plugins\":{\"discovered\":[{\"name\":\"audit\",\"plugin_api\":\"cli-plugin/v1\",\"vendor\":\"ACME Compliance\",\"version\":\"1.2.3\"}],\"doctors\":[\"capsulectl audit doctor\"],\"roots\":[\"<root>\"],\"user_root\":{\"state\":\"absent\",\"reason\":\"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots\"}},\"profile\":{\"issue\":\"profile nope was not found, or its file is readable by others than its owner (chmod 600): see `capsulectl profile list`, or create it with `capsulectl profile create`\",\"present\":false,\"selected\":\"nope\"},\"spec_version\":\"capsule-cli-result/v1\",\"witness\":{\"checked\":false,\"reason\":\"profile did not load\"},\"voice\":\"line\",\"say\":\"Setup check found 1 problem.\"}\nexit 0",
	"doctor witness closed": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"closed","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":true,"consent":"pending: network consent needed, or no network. The request did not reach the witness. Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for 127.0.0.1, not a one-time one (\"allow once\"). The witness is 127.0.0.1; a grant for 127.0.0.1 covers it and all its subdomains.","issue":"the checkpoint endpoint did not answer the probe: check the URL and the network","ok":false,"public_key":{"ok":true},"reachable":false,"request":{"method":"GET","url":"<closed>/health"}},"voice":"line","say":"Setup check found 1 problem."}
exit 0`,
	"doctor witness no endpoint": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"no-endpoint","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"profile has no checkpoint.endpoint configured"},"voice":"silent"}
exit 0`,
	"doctor witness no key": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"no-key","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":true,"consent":"Reached from this command. Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for 127.0.0.1, not a one-time one (\"allow once\"). The witness is 127.0.0.1; a grant for 127.0.0.1 covers it and all its subdomains.","ok":false,"public_key":{"issue":"checkpoint.public_key is required when checkpoint.endpoint is set: capsulectl profile update --profile no-key --checkpoint-public-key <64-hex Ed25519 key>","ok":false},"reachable":true,"request":{"method":"GET","url":"<server>/health"},"status_code":200},"voice":"line","say":"Setup check found 1 problem."}
exit 3: verification incomplete`,
	"doctor witness ok": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"ok","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":true,"consent":"Reached from this command. Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for 127.0.0.1, not a one-time one (\"allow once\"). The witness is 127.0.0.1; a grant for 127.0.0.1 covers it and all its subdomains.","ok":true,"public_key":{"ok":true},"reachable":true,"request":{"method":"GET","url":"<server>/health"},"status_code":200},"voice":"silent"}
exit 0`,
	"doctor witness slow": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"slow","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":true,"consent":"Reached from this command. Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for 127.0.0.1, not a one-time one (\"allow once\"). The witness is 127.0.0.1; a grant for 127.0.0.1 covers it and all its subdomains.","issue":"the checkpoint endpoint was reached but did not answer the probe within 500ms: the witness or the network to it is slow","ok":false,"public_key":{"ok":true},"reachable":false,"request":{"method":"GET","url":"<server>/slow/health"},"timed_out":true},"voice":"line","say":"Setup check found 1 problem."}
exit 0`,
	"doctor witness status 500": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[],"doctors":[],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"status-500","signing_key":{"env_var":"PLAIN_PINNED_UNSET","set":false,"source":"environment"},"type":"mysql"},"spec_version":"capsule-cli-result/v1","witness":{"checked":true,"consent":"Reached from this command. Ticks run on a schedule, with nobody present to answer a network prompt, so they need a standing grant (\"Always allow this site\") for 127.0.0.1, not a one-time one (\"allow once\"). The witness is 127.0.0.1; a grant for 127.0.0.1 covers it and all its subdomains.","issue":"the checkpoint endpoint answered HTTP 500 to GET <server>/bad/health: a witness that works answers it with success; check the URL","ok":false,"public_key":{"ok":true},"reachable":true,"request":{"method":"GET","url":"<server>/bad/health"},"status_code":500},"voice":"line","say":"Setup check found 1 problem."}
exit 0`,
	"doctor wording unusable": `{"binary_commit":"<commit>","binary_version":"<version>","plugins":{"discovered":[{"name":"audit","plugin_api":"cli-plugin/v1","vendor":"ACME Compliance","version":"1.2.3"}],"doctors":["capsulectl audit doctor"],"roots":["<root>"],"user_root":{"state":"absent","reason":"<home>/.local/lib/capsulectl/plugins is not one of the plugin roots"}},"profile":{"present":true,"selected":"test","signing_key":{"note":"stored directly in the profile file (owner-only permissions already required to load the profile)","source":"inline_value"},"type":"mysql","wording":{"issue":"the pinned wording pack cannot be read: <keys>/none.json","pinned":"<keys>/none.json","sha256":"1212121212121212121212121212121212121212121212121212121212121212","used":"built-in"}},"spec_version":"capsule-cli-result/v1","witness":{"checked":false,"reason":"opt-in: pass --check-witness"},"voice":"line","say":"Setup check found 1 problem.","wording":"built-in"}
exit 0`,
	"hook content names": `0 payload {"call_id_digest":"jcs-sha256:39523f0fce83919eb5a40766c037f49a6ac650cc013e8ab8c936fe9fc9ddd8a4","host":"goose","kind":"hook-tool-call/v0","phase":"before","session_id":"20261219_1","tool_digest":"jcs-sha256:4d9e063b9bed0c78e419d3fa633a035f3903674f0d6917e53342f00040358e58"}
`,
	"hook failed": `0 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","phase":"before","session_id":"20261219_1","tool":"shell"}
1 payload {"call_id":"a","host":"goose","kind":"hook-tool-call/v0","pairing":{"status":"paired"},"phase":"after","session_id":"20261219_1","tool":"shell"}
1 tool_outcome {"host_reported":"failed","kind":"hook-tool-outcome/v0"}
`,
	"hook missed": `0 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","missed_events":1,"phase":"before","session_id":"20261219_1","tool":"shell"}
1 payload {"host":"goose","kind":"hook-missed-events/v0","missed_events":1}
`,
	"hook paired": `0 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","phase":"before","session_id":"20261219_1","tool":"shell"}
1 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","pairing":{"status":"paired"},"phase":"after","session_id":"20261219_1","tool":"shell"}
1 tool_outcome {"host_reported":"succeeded","kind":"hook-tool-outcome/v0","output_digest":"jcs-sha256:d2f2c65cec8c8df72244baa58ad45e0e2fbceeb0e96eaa86cd7fa2ad652ed485"}
`,
	"hook self sealed not found": `0 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5846187a74a00fca4636a5a764f0b132f834812ae0458220adab7507b5d0fa05","kind":"hook-tool-call/v0","pairing":{"self_sealed":"not_found","status":"unmatched"},"phase":"after","session_id":"20261219_1","tool":"shell"}
0 tool_outcome {"host_reported":"succeeded","kind":"hook-tool-outcome/v0","output_digest":"jcs-sha256:4bec5adc8726181bc3005a5ee9b2b27c27d282adf43d142e125098f3707fb075"}
`,
	"hook unmatched": `0 payload {"call_id":"a","host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","pairing":{"status":"unmatched"},"phase":"after","session_id":"20261219_1","tool":"shell"}
0 tool_outcome {"host_reported":"succeeded","kind":"hook-tool-outcome/v0","output_digest":"jcs-sha256:d2f2c65cec8c8df72244baa58ad45e0e2fbceeb0e96eaa86cd7fa2ad652ed485"}
`,
	"hook unresolved": `0 payload {"host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","phase":"before","session_id":"20261219_1","tool":"shell"}
1 payload {"host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","phase":"before","session_id":"20261219_1","tool":"shell"}
2 payload {"host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","pairing":{"candidates":["<record 0>","<record 1>"],"open_calls":2,"status":"unresolved"},"phase":"after","session_id":"20261219_1","tool":"shell"}
2 tool_outcome {"host_reported":"succeeded","kind":"hook-tool-outcome/v0","output_digest":"jcs-sha256:d2f2c65cec8c8df72244baa58ad45e0e2fbceeb0e96eaa86cd7fa2ad652ed485"}
`,
	"hook unresolved without candidates": `0 payload {"host":"goose","input_digest":"jcs-sha256:5dd261daae3f9f97f890c94f19359341718a1ace9f0f828e24076bd3a5c169fd","kind":"hook-tool-call/v0","pairing":{"candidates":[],"open_calls":2,"status":"unresolved"},"phase":"after","session_id":"20261219_1","tool":"shell"}
0 tool_outcome {"host_reported":"failed","kind":"hook-tool-outcome/v0"}
`,
	"manifest bindings absent": `posted 0
exit 2: the manifest's bindings do not list http: this responder is not asked over HTTP here`,
	"manifest duplicate url": `posted 0
exit 1: the manifest is not a well-formed JSON object`,
	"manifest good": `{"content_type":"application/json","http_status":200,"manifest_drafts":["d1"],"manifest_profiles":["p1","p2"],"outcome":"envelope","output":"<dir>/reply.json","reply_digest":"<reply>","request_digest":"aab6f7005037594db8072be1ac82a390e2bf776dad31ccbbace6c0ba78ba43b8","request_url":"<server>/evidence/request","spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}
posted 1
exit 0`,
	"manifest members absent": `{"content_type":"application/json","http_status":200,"outcome":"envelope","output":"<dir>/reply.json","reply_digest":"<reply>","request_digest":"aab6f7005037594db8072be1ac82a390e2bf776dad31ccbbace6c0ba78ba43b8","request_url":"<server>/evidence/request","spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}
posted 1
exit 0`,
	"manifest not an object": `posted 0
exit 1: the manifest is not a well-formed JSON object`,
	"manifest not json": `posted 0
exit 1: the manifest is not a well-formed JSON object`,
	"manifest null binding": `posted 0
exit 1: the manifest's bindings are not text strings: the manifest is malformed`,
	"manifest null bindings": `posted 0
exit 1: the manifest's bindings is null: the manifest is malformed`,
	"manifest null drafts": `posted 0
exit 1: the manifest's drafts is null: the manifest is malformed`,
	"manifest null profiles": `posted 0
exit 1: the manifest's profiles is null: the manifest is malformed`,
	"manifest number binding": `posted 0
exit 1: the manifest's bindings are not text strings: the manifest is malformed`,
	"manifest number profile": `posted 0
exit 1: the manifest's drafts or profiles are not text strings: the manifest is malformed`,
	"manifest object drafts": `posted 0
exit 1: the manifest's drafts or profiles are not text strings: the manifest is malformed`,
	"manifest string binding": `{"content_type":"application/json","http_status":200,"outcome":"envelope","output":"<dir>/reply.json","reply_digest":"<reply>","request_digest":"aab6f7005037594db8072be1ac82a390e2bf776dad31ccbbace6c0ba78ba43b8","request_url":"<server>/evidence/request","spec_version":"capsule-cli-result/v1","status":"answered","voice":"silent"}
posted 1
exit 0`,
	"manifest unpaired surrogate": `posted 0
exit 1: the manifest is not a well-formed JSON object`,
	"manifest url absent": `posted 0
exit 2: the manifest lists http but names no request_url`,
	"manifest url is not http": `posted 0
exit 2: the manifest's request_url must be an https URL`,
	"manifest url number": `posted 0
exit 2: the manifest lists http but names no request_url`,
	"manifest wrong case": `posted 0
exit 2: the manifest's bindings do not list http: this responder is not asked over HTTP here`,
	"merged actions": `{"z":1.50,"spec_version":"capsule-cli-result/v1","a":"é<>&","available_actions":[{"action":"profile list"},{"action":"help"}],"error_class":"invalid_input","reason":"Something in the request was not right.","requirement":"input","retryable":false}
`,
	"merged fields already set": `{"spec_version":"capsule-cli-result/v1","retryable":"mine","policy":1,"status":null,"available_actions":[],"reason":"Part of it could not be checked.","requirement":"partial"}
`,
	"merged pending": `{"z":1.50,"spec_version":"capsule-cli-result/v1","a":"é<>&","available_actions":[],"reason":"It is still waiting on something.","requirement":"pending","retryable":true,"status":"UNRESOLVED"}
`,
	"merged refused with policy": `{"z":1.50,"spec_version":"capsule-cli-result/v1","a":"é<>&","available_actions":[],"error_class":"refused","policy":{"name":"house<rules>"},"reason":"The rules did not allow it.","requirement":"refused","retryable":false}
`,
	"plugin ls": `{"plugins":[{"name":"view","path":"<root>/capsulectl-view","plugin_api":"cli-plugin/v1","presentations":[{"id":"org.example.view/v0","presentation_api":"aac.presentation-api/v0","runtime_min":"0.1.0","trust_class":"trusted-executable"}],"subcommands":["decide"],"vendor":"Example","version":"1.0.0"},{"name":"zbad","path":"<root>/capsulectl-zbad","plugin_api":"cli-plugin/v1","presentations":[],"presentations_refused":{"reason":"missing_file","file":"missing.js","detail":"presentation 0: org.example.view/v0: cannot resolve missing.js: lstat <root>/missing.js: no such file or directory"},"subcommands":["decide"],"vendor":"Example","version":"1.0.0"}],"refused":[],"roots":["<root>"],"spec_version":"capsule-cli-result/v1","voice":"silent"}
exit 0`,
	"presentation json": `[{"ID":"org.example.view/v0","TrustClass":"trusted-executable","Manifest":{"audiences":["*"],"executable":{"carrier":"module-slot","script_sha256":"fac38eb570cb94ad10f0ff7065d25aee75bbc63e6e212f3387fe7163a76e348b","style_sha256":["df1cb3b7bd92cc4b2ff027a3e423550e16043b0e2e6d99fde3f2fe46cacfa7e4"],"wording_sha256":"cb04591c0b3c08ebb8480efd9c834670663bf1e8a32c2ce3e62ff7d328180d87"},"fallback":false,"formats":["html"],"id":"org.example.view/v0","presentation_api":"aac.presentation-api/v0","priority":1,"requires":{"bundle_kind":"evidence-bundle/v2"},"runtime_min":"0.1.0","spec_version":"aac.presentation-manifest/v0","trust_class":"trusted-executable"},"Script":{"SHA256":"fac38eb570cb94ad10f0ff7065d25aee75bbc63e6e212f3387fe7163a76e348b","Bytes":"Z2xvYmFsVGhpcy5leGFtcGxlVmlldyA9IDE7"},"Styles":[{"SHA256":"df1cb3b7bd92cc4b2ff027a3e423550e16043b0e2e6d99fde3f2fe46cacfa7e4","Bytes":"LmV4YW1wbGUgeyBjb2xvcjogaW5oZXJpdDsgfQ=="}],"Wording":{"SHA256":"cb04591c0b3c08ebb8480efd9c834670663bf1e8a32c2ce3e62ff7d328180d87","Bytes":"eyJ3b3JkaW5nX3BhY2tfdmVyc2lvbiI6ICJhYWMud29yZGluZy1wYWNrL3YwIiwgImlkIjogIm9yZy5leGFtcGxlLnZpZXcud29yZGluZy92MCIsICJsb2NhbGUiOiAiZW4iLCAiZW50cmllcyI6IHsiaGVhZGluZy5sMCI6ICJXaGF0IG1hdHRlcnMifX0="},"Plugin":"view"}]`,
	"presentation view": `org.example.view/v0 trusted-executable view map[string]interface {}{"bundle_kind":"evidence-bundle/v2"} []interface {}{"df1cb3b7bd92cc4b2ff027a3e423550e16043b0e2e6d99fde3f2fe46cacfa7e4"} 1
`,
	"presentation zbad": `missing_file missing.js presentation 0: org.example.view/v0: cannot resolve missing.js: lstat <root>/missing.js: no such file or directory`,
	"retire move data":  "{\"data\":\"<moved>\",\"log_id\":\"test-log\",\"note\":\"nothing it recorded changed; `capsulectl --profile test-retired-20261007` still bundles and verifies it. Anything that ran with --profile test (a scheduled checkpoint cadence, a plugin) now refers to a free name: point it at the new profile or at test-retired-20261007\",\"now\":\"test-retired-20261007\",\"retired\":\"test\",\"spec_version\":\"capsule-cli-result/v1\",\"voice\":\"silent\"}\nexit 0",
	"retire new log":    "{\"data\":\"<data>\",\"log_id\":\"test-log\",\"new_data\":\"<data>-2\",\"new_log_id\":\"next-log\",\"note\":\"nothing the old log recorded changed; `capsulectl --profile test-retired-20261007` still bundles and verifies it. Profile test now writes to the new, empty log next-log, so what ran with --profile test needs no change; restart any process that has the old log open\",\"now\":\"test-retired-20261007\",\"retired\":\"test\",\"spec_version\":\"capsule-cli-result/v1\",\"voice\":\"silent\"}\nexit 0",
	"retire plain":      "{\"data\":\"<data>\",\"log_id\":\"test-log\",\"note\":\"nothing it recorded changed; `capsulectl --profile test-retired-20261007` still bundles and verifies it. Anything that ran with --profile test (a scheduled checkpoint cadence, a plugin) now refers to a free name: point it at the new profile or at test-retired-20261007\",\"now\":\"test-retired-20261007\",\"retired\":\"test\",\"spec_version\":\"capsule-cli-result/v1\",\"voice\":\"silent\"}\nexit 0",
}

// sealedRequests is a CheckLog that keeps the requests a checker publishes.
type sealedRequests struct {
	CheckLog
	requests []Request
}

func (l *sealedRequests) Publish(_ context.Context, r Request, _ ed25519.PrivateKey) (Publication, error) {
	l.requests = append(l.requests, r)
	return Publication{CapsuleID: "published"}, nil
}

var nanoSuffix = regexp.MustCompile(`:\d{10,}$`)

// checkAPIBytes is every payload the check API seals, one line each.
func checkAPIBytes(t *testing.T) string {
	log := &sealedRequests{}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
	c := Checker{Log: log, Key: key, Operator: "op", Developer: "dev"}
	digest := strings.Repeat("ab", 32)
	allow := `{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"p","version":"1"}}`
	ask := `{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"a <b> & c"}],"plugin":{"name":"p","version":"1"}}`
	for _, out := range []CheckOutcome{
		{Raw: []byte(allow), InputSHA256: "in"},
		{Raw: []byte(ask), InputSHA256: "in"},
		{Failure: CheckFailureTimeout, Detail: "slow <1s>", Raw: []byte("half"), InputSHA256: "in", Truncated: true},
		{Failure: CheckFailureCrashed, Raw: nil},
		{Failure: CheckFailureUnavailable, Detail: "gone", InputSHA256: "in"},
	} {
		_, err := c.SealAnswer(t.Context(), digest, out)
		require.NoError(t, err)
	}
	for _, record := range []map[string]any{
		nil,
		{"check": "answered", "answer_capsule_id": "a", "human_answer_capsule_id": "", "ran": true},
		{"check": "answered", "answer_capsule_id": "a", "human_answer_capsule_id": nil, "ran": false},
		{"answer_capsule_id": 7, "human_answer_capsule_id": "h", "kind": "other"},
	} {
		req, err := c.ActionRecordRequest(digest, record)
		require.NoError(t, err)
		log.requests = append(log.requests, req)
	}
	var lines []string
	for _, r := range log.requests {
		lines = append(lines, fmt.Sprintf("%s %s %s", nanoSuffix.ReplaceAllString(r.Capsule.ActionID, ""), r.Payload, r.AgentOutput))
	}
	answer, err := Seal(Request{Version: "capsule-seal-request/v1", Capsule: emit.Input{ActionID: "answer:1", ActionType: emit.ActionTypeFYI, Operator: "op", Developer: "dev", Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)}, Payload: []byte(`{}`)}, key)
	require.NoError(t, err)
	claim, err := c.claimRecord(answer)
	require.NoError(t, err)
	lines = append(lines, claim.CapsuleID)
	for _, a := range claim.Artifacts {
		if a.Name == "payload" {
			lines = append(lines, string(a.Content))
		}
	}
	for _, short := range []string{"", "abc"} {
		_, err := c.ActionRecordRequest(short, nil)
		lines = append(lines, err.Error())
	}
	return strings.Join(lines, "\n")
}

var anyDigest = regexp.MustCompile(`[0-9a-f]{64}`)

// storeVerifyBytes is what verify --profile prints for each kind of finding.
func storeVerifyBytes(t *testing.T) string {
	var lines []string
	say := func(label string, args ...string) {
		code, out, errOut := runCapsulectl(t, args...)
		lines = append(lines, fmt.Sprintf("%s %d %s%s", label, code, anyDigest.ReplaceAllString(out, "<digest>"), anyDigest.ReplaceAllString(errOut, "<digest>")))
	}
	d := newDisclosureProfile(t)
	first := d.publish("one", `{"n":1}`)
	d.publish("two", `{"n":2}`)
	say("no checkpoint", "verify", "--profile", "rep")
	d.checkpoint()
	d.publish("three", `{"n":3}`)
	say("part", "verify", "--profile", "rep")
	require.NoError(t, openRep(t, UseArtifacts).Artifacts.Purge(t.Context(), first))
	say("purged", "verify", "--profile", "rep")
	other, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	d.run("profile", "update", "--profile", "rep", "--trusted-key", hex.EncodeToString(other))
	say("other signer", "verify", "--profile", "rep")

	signed := ledgerLines(t, "mixed")[1]
	envelope, err := hex.DecodeString(lineField(t, signed, "signature"))
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(signed), &body))
	delete(body, "signature")
	delete(body, "key_id")
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	vectors, err := artifacttest.Load()
	require.NoError(t, err)
	unsigned := ledgerLines(t, "logonly")
	for label, records := range map[string][]artifact.Record{
		"ledger unsigned": {unsignedRecord(t, unsigned[0]), unsignedRecord(t, unsigned[1])},
		"ledger entries":  {entryRecord("not JSON at all"), entryRecord(`{"kind":"something_else"}`)},
		"ledger vectors":  {vectors.Records["basic"], vectors.Records["padding"]},
		"ledger signed":   {{CapsuleID: lineField(t, signed, "capsule_id"), Capsule: raw, ProducerEnvelope: envelope}},
	} {
		newLedger(t, records...)
		say(label, "verify", "--profile", "led")
	}
	slices.Sort(lines[4:]) // the ledger cases come from a map
	return strings.Join(lines, "")
}

// The expected bytes are what capsulectl/v0.1.33 wrote.
func TestFixedBytesCheckAPIPayloads(t *testing.T) {
	require.Equal(t, `check-answer/v0:abababababababab {"action_digest":"abababababababababababababababababababababababababababababababab","answer":{"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"p","version":"1"}},"effective_decision":"allow","input_sha256":"in","kind":"check-answer/v0","plugin":{"name":"p","version":"1"},"raw_output_sha256":"5074c6dcbf131cdb15e6050f796c1abeae8e46e63a6fabc358a1bf9f85a8d501","reasons":[]} {"schema":"check-plugin-result/v0","decision":"allow","reasons":[],"plugin":{"name":"p","version":"1"}}
check-answer/v0:abababababababab {"action_digest":"abababababababababababababababababababababababababababababababab","answer":{"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"a \u003cb\u003e \u0026 c"}],"plugin":{"name":"p","version":"1"}},"effective_decision":"ask_human","input_sha256":"in","kind":"check-answer/v0","plugin":{"name":"p","version":"1"},"raw_output_sha256":"fc1640545f5f74faab56ab56ca58296ce695362020cfda294a838a8c2d2b5a52","reasons":[{"code":"big","text":"a \u003cb\u003e \u0026 c"}]} {"schema":"check-plugin-result/v0","decision":"ask_human","reasons":[{"code":"big","text":"a <b> & c"}],"plugin":{"name":"p","version":"1"}}
check-answer/v0:abababababababab {"action_digest":"abababababababababababababababababababababababababababababababab","effective_decision":"refuse","failure":"timeout","failure_detail":"slow \u003c1s\u003e","input_sha256":"in","kind":"check-answer/v0","raw_output_sha256":"a11ae06469c63740d7b0ecf802f282a0d46e94f31a654dfcd3c0dc6dc277f904","raw_output_truncated":true} null
check-answer/v0:abababababababab {"action_digest":"abababababababababababababababababababababababababababababababab","effective_decision":"refuse","failure":"crashed","failure_detail":"","input_sha256":"","kind":"check-answer/v0","raw_output_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"} null
check-answer/v0:abababababababab {"action_digest":"abababababababababababababababababababababababababababababababab","effective_decision":"refuse","failure":"unavailable","failure_detail":"gone","input_sha256":"in","kind":"check-answer/v0","raw_output_sha256":""} null
check-action-record/v0:abababababababab {"kind":"check-action-record/v0"} null
check-release:a:abababababababab {"answer_capsule_id":"a","check":"answered","human_answer_capsule_id":"","kind":"check-action-record/v0","ran":true} null
check-action-record/v0:abababababababab {"answer_capsule_id":"a","check":"answered","human_answer_capsule_id":null,"kind":"check-action-record/v0","ran":false} null
check-action-record/v0:abababababababab {"answer_capsule_id":7,"human_answer_capsule_id":"h","kind":"check-action-record/v0"} null
4787afecabe7cde3cd2317bf13ccc115482bdbf324ad517b04fd614ddccd063f
{"answer_capsule_id":"99c2146cec127c418eed4574ecd2b78e809524a016bde84422300e97c68d10f4","kind":"check-claim/v0"}
the action digest must be the 64 hex characters CheckActionDigest returns
the action digest must be the 64 hex characters CheckActionDigest returns`, checkAPIBytes(t))
}

func TestFixedBytesStoreVerify(t *testing.T) {
	require.Equal(t, `no checkpoint 0 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"none: this log has no checkpoint","could_not_check":[],"entries":2,"failed":[],"log_id":"rep-log","records_passed":2,"spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report","say":"Checked: the records match this log's store. This log has no checkpoint, so nothing is locked yet."}
part 0 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"compared: entries were added after it","could_not_check":[],"entries":3,"failed":[],"log_id":"rep-log","records_passed":3,"spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report","say":"Checked: the records match this log's store. Some were added after the last checkpoint, so those are not locked yet."}
purged 3 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"compared: entries were added after it","could_not_check":[{"sequence":1,"capsule_id":"<digest>","check":"originals","reason":"original not retained: model_attestation.compute_attestation.agent_input_digest"},{"sequence":1,"capsule_id":"<digest>","check":"originals","reason":"bound original not verified: payload"}],"entries":3,"failed":[],"log_id":"rep-log","records_passed":2,"spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report","say":"I couldn't check this file here.","available_actions":[],"reason":"I couldn't check this file here.","requirement":"partial","retryable":false,"status":"INSUFFICIENT"}
capsulectl: verification incomplete: a record's original is missing or not verified
other signer 1 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"compared: entries were added after it","could_not_check":[],"entries":3,"failed":[{"sequence":1,"capsule_id":"<digest>","check":"record","reason":"producer signer is not trusted"},{"sequence":2,"capsule_id":"<digest>","check":"record","reason":"producer signer is not trusted"},{"sequence":3,"capsule_id":"<digest>","check":"record","reason":"producer signer is not trusted"}],"log_id":"rep-log","records_passed":0,"spec_version":"capsule-cli-result/v1","store_checks":"incomplete","voice":"report","say":"Failed: a record in this log is signed by a key this profile does not trust. Nothing shows the record was changed.","available_actions":[],"error_class":"operation_failed","reason":"Failed: a record in this log is signed by a key this profile does not trust. Nothing shows the record was changed.","requirement":"other","retryable":false}
capsulectl: operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)
ledger entries 3 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"not_performed: stamps are checked, the log is not replayed against them","could_not_check":[{"sequence":1,"capsule_id":"<digest>","check":"record","reason":"This entry is kept as it was given; nothing here can check it."},{"sequence":2,"capsule_id":"<digest>","check":"record","reason":"This entry is kept as it was given; nothing here can check it."}],"entries":2,"failed":[],"log_id":"seal","not_verified_evidence":{"entry":{"records":2,"checks_ok":0},"unsigned_capsule":{"records":0,"checks_ok":0}},"records_passed":0,"spec_version":"capsule-cli-result/v1","store_checks":"incomplete","voice":"report","say":"I couldn't check this file here.","available_actions":[],"reason":"I couldn't check this file here.","requirement":"partial","retryable":false,"status":"INSUFFICIENT"}
capsulectl: verification incomplete
ledger signed 3 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"not_performed: stamps are checked, the log is not replayed against them","could_not_check":[{"sequence":1,"capsule_id":"<digest>","check":"originals","reason":"original not retained: model_attestation.compute_attestation.agent_input_digest"}],"entries":1,"failed":[],"log_id":"seal","not_verified_evidence":{"entry":{"records":0,"checks_ok":0},"unsigned_capsule":{"records":0,"checks_ok":0}},"records_passed":0,"spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report","say":"I couldn't check this file here.","available_actions":[],"reason":"I couldn't check this file here.","requirement":"partial","retryable":false,"status":"INSUFFICIENT"}
capsulectl: verification incomplete: a record's original is missing or not verified
ledger unsigned 0 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"not_performed: stamps are checked, the log is not replayed against them","could_not_check":[],"entries":2,"failed":[],"log_id":"seal","not_verified_evidence":{"entry":{"records":0,"checks_ok":0},"unsigned_capsule":{"records":2,"checks_ok":2}},"records_passed":0,"say":"Checked: every check capsulectl ran on this ledger passed. Only signed capsules count as verified evidence.","spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report"}
ledger vectors 0 {"appended_at_note":"This is the time the record was stored. It is not checked.","business_truth":"not_performed","checkpoint":"not_performed: stamps are checked, the log is not replayed against them","could_not_check":[],"entries":2,"failed":[],"log_id":"seal","not_verified_evidence":{"entry":{"records":1,"checks_ok":1},"unsigned_capsule":{"records":0,"checks_ok":0}},"records_passed":1,"say":"Checked: every check capsulectl ran on this ledger passed. Only signed capsules count as verified evidence.","spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report"}
`, storeVerifyBytes(t))
}
