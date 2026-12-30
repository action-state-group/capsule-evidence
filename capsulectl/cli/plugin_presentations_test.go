// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// presentationFixture is a plugin's presentation: its manifest, files (by
// name, written beside the launcher) and the file entries it lists.
type presentationFixture struct {
	manifest map[string]any
	files    map[string][]byte
	entries  []map[string]any
}

var (
	fixtureScript  = []byte(`globalThis.exampleView = 1;`)
	fixtureStyle   = []byte(`.example { color: inherit; }`)
	fixtureWording = []byte(`{"wording_pack_version": "aac.wording-pack/v0", "id": "org.example.view.wording/v0", "locale": "en", "entries": {"heading.l0": "What matters"}}`)
)

// moduleSlotFixture is a valid trusted-executable module: a script, a
// stylesheet and a wording pack, each pinned by the manifest.
func moduleSlotFixture() presentationFixture {
	return presentationFixture{
		manifest: map[string]any{
			"spec_version": "aac.presentation-manifest/v0", "id": "org.example.view/v0",
			"presentation_api": "aac.presentation-api/v0", "runtime_min": "0.1.0",
			"trust_class": "trusted-executable", "requires": map[string]any{"bundle_kind": "evidence-bundle/v2"},
			"audiences": []any{"*"}, "formats": []any{"html"}, "fallback": false, "priority": 1,
			"executable": map[string]any{"carrier": "module-slot", "script_sha256": hexSHA256(fixtureScript),
				"style_sha256": []any{hexSHA256(fixtureStyle)}, "wording_sha256": hexSHA256(fixtureWording)},
		},
		files: map[string][]byte{"view.js": fixtureScript, "view.css": fixtureStyle, "wording.json": fixtureWording},
		entries: []map[string]any{
			{"role": "script", "path": "view.js", "sha256": hexSHA256(fixtureScript)},
			{"role": "style", "path": "view.css", "sha256": hexSHA256(fixtureStyle)},
			{"role": "wording", "path": "wording.json", "sha256": hexSHA256(fixtureWording)},
		},
	}
}

// presentationPlugin writes capsulectl-<name> into root: a launcher whose
// handshake offers the presentation and a subcommand, and its files beside
// it.
func presentationPlugin(t *testing.T, root, name string, p presentationFixture) {
	t.Helper()
	presentationPlugins(t, root, name, p)
}

// presentationPlugins is presentationPlugin for a plugin that declares
// several presentations; fixtures may share files.
func presentationPlugins(t *testing.T, root, name string, fixtures ...presentationFixture) {
	t.Helper()
	declared := []any{}
	for _, p := range fixtures {
		writeFixtureFiles(t, root, p)
		declared = append(declared, map[string]any{"manifest": p.manifest, "files": p.entries})
	}
	meta, err := json.Marshal(map[string]any{
		"name": name, "vendor": "Example", "version": "1.0.0", "plugin_api": PluginAPI, "subcommands": []any{"decide"},
		"presentations": declared,
	})
	require.NoError(t, err)
	body := "#!/bin/sh\nif [ \"$1\" = cli-plugin-metadata ]; then cat <<'JSON'\n" + string(meta) + "\nJSON\nexit 0; fi\necho ran\n"
	writeLauncher(t, root, "capsulectl-"+name, body, 0o755)
}

func writeFixtureFiles(t *testing.T, root string, p presentationFixture) {
	t.Helper()
	for file, body := range p.files {
		path := filepath.Join(root, file)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		for dir := filepath.Dir(path); dir != root; dir = filepath.Dir(dir) {
			require.NoError(t, os.Chmod(dir, 0o755)) // MkdirAll takes the umask
		}
		require.NoError(t, os.WriteFile(path, body, 0o644))
		require.NoError(t, os.Chmod(path, 0o644))
	}
}

// trustPresentationsIn makes roots the presentation roots for the test, as the
// built-in roots are outside it.
func trustPresentationsIn(t *testing.T, roots ...string) {
	t.Helper()
	old := PresentationRoots
	PresentationRoots = func() []string { return roots } //nolint:antislop // exported variable a program sets; the one place tests replace it
	t.Cleanup(func() { PresentationRoots = old })        //nolint:antislop // restores it
}

func discovered(t *testing.T, name string) pluginInfo {
	t.Helper()
	plugins, refused := discoverPluginsAndRefusals()
	for _, p := range plugins {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("plugin %s not discovered (refused: %+v)", name, refused)
	return pluginInfo{}
}

// A plugin's presentation is loaded: capsulectl read each file itself and
// it hashes to the digest the manifest pins.
func TestAPluginsPresentationLoads(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	presentationPlugin(t, root, "view", moduleSlotFixture())
	p := discovered(t, "view")
	require.Nil(t, p.refusal)
	require.Len(t, p.presentations, 1)
	m := p.presentations[0]
	assert.Equal(t, "org.example.view/v0", m.ID)
	assert.Equal(t, "trusted-executable", m.TrustClass)
	require.NotNil(t, m.Script)
	assert.Equal(t, fixtureScript, m.Script.Bytes)
	require.Len(t, m.Styles, 1)
	assert.Equal(t, fixtureStyle, m.Styles[0].Bytes)
	require.NotNil(t, m.Wording)

	out, err := invoke(t, "", "plugin", "ls")
	require.NoError(t, err)
	var ls struct {
		Plugins []map[string]any `json:"plugins"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &ls))
	require.Len(t, ls.Plugins, 1)
	assert.Equal(t, []any{map[string]any{"id": "org.example.view/v0", "trust_class": "trusted-executable",
		"presentation_api": "aac.presentation-api/v0", "runtime_min": "0.1.0"}}, ls.Plugins[0]["presentations"])
	assert.NotContains(t, ls.Plugins[0], "presentations_refused")
}

// declarativeFixture is a declarative module with one field: a manifest
// and a wording pack, no code.
func declarativeFixture(field map[string]any) presentationFixture {
	p := moduleSlotFixture()
	delete(p.manifest, "executable")
	p.manifest["trust_class"] = "declarative"
	p.manifest["declarative"] = map[string]any{"renderer": "aac.declarative-renderer/v0", "wording_sha256": hexSHA256(fixtureWording),
		"fields": []any{field}}
	p.entries = p.entries[2:]
	return p
}

// A declarative module is a manifest and a wording pack, no code. A field
// may name the root record's member it reads (presentation contract
// revision 1, section 5.2); agent_input is the default.
func TestADeclarativePresentationLoads(t *testing.T) {
	for _, member := range []string{"", "agent_input", "agent_output"} {
		t.Run("member "+member, func(t *testing.T) {
			root := pluginRoot(t)
			trustPresentationsIn(t, root)
			field := map[string]any{"level": "L0", "source": "/body/state", "kind": "identifier", "label_key": "heading.l0"}
			if member != "" {
				field["member"] = member
			}
			presentationPlugin(t, root, "rules", declarativeFixture(field))
			got := discovered(t, "rules")
			require.Nil(t, got.refusal)
			require.Len(t, got.presentations, 1)
			assert.Nil(t, got.presentations[0].Script)
		})
	}
}

// A declarative field reads agent_input or agent_output and nothing else.
func TestADeclarativeFieldsUnknownMemberIsRefused(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	presentationPlugin(t, root, "rules", declarativeFixture(map[string]any{
		"level": "L0", "member": "disclosures", "source": "/body/state", "kind": "identifier", "label_key": "heading.l0"}))
	got := discovered(t, "rules")
	assert.Empty(t, got.presentations)
	require.NotNil(t, got.refusal)
	assert.Equal(t, "invalid_manifest", got.refusal.Reason, got.refusal.Detail)
}

// AAC's own vectors (schemas/examples/presentation-manifest-v0 at the
// pinned commit) meet the vendored schema as AAC says they do: each
// example manifest and wording pack is accepted, and a declarative field
// naming a member other than agent_input or agent_output is not.
func TestTheContractsVectorsMeetTheSchema(t *testing.T) {
	check := func(def, name string) error {
		raw, err := os.ReadFile(filepath.Join("testdata/presentation-manifests", name+".json"))
		require.NoError(t, err)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		require.NoError(t, err)
		schema, err := PresentationSchema(def)
		require.NoError(t, err)
		return schema.Validate(doc)
	}
	for _, name := range []string{"example-composition-aware", "example-declarative-outcome", "example-declarative-rules", "example-generic-fallback", "example-unilateral"} {
		assert.NoError(t, check("manifest", name), name)
	}
	for _, name := range []string{"example-wording-pack", "example-wording-pack-outcome"} {
		assert.NoError(t, check("wording", name), name)
	}
	assert.ErrorContains(t, check("manifest", "neg-declarative-member"), "/declarative/fields/1/member")
}

// Every way a presentation can fail refuses all of that plugin's
// presentations, with the reason, and the plugin still dispatches.
func TestAPluginsPresentationIsRefused(t *testing.T) {
	big := make([]byte, presentationFileLimit+1)
	cases := map[string]struct {
		change func(t *testing.T, root string, p *presentationFixture)
		reason string
		code   string
	}{
		"a file that does not hash to its entry": {func(_ *testing.T, _ string, p *presentationFixture) {
			p.files["view.js"] = []byte("globalThis.other = 1;")
		}, "not the", "digest_mismatch"},
		"an entry the manifest does not pin": {func(_ *testing.T, _ string, p *presentationFixture) {
			other := []byte("globalThis.other = 1;")
			p.files["view.js"] = other
			p.entries[0]["sha256"] = hexSHA256(other)
		}, "not the script_sha256 the manifest pins", "digest_mismatch"},
		"a path out of the plugin's directory": {func(_ *testing.T, _ string, p *presentationFixture) {
			p.entries[0]["path"] = "../view.js"
		}, "not a plain path", "path_escape"},
		"an absolute path": {func(_ *testing.T, root string, p *presentationFixture) {
			p.entries[0]["path"] = filepath.Join(root, "view.js")
		}, "not a plain path", "path_escape"},
		"a symlink out of the plugin's directory": {func(t *testing.T, root string, p *presentationFixture) {
			outside := filepath.Join(t.TempDir(), "elsewhere.js")
			require.NoError(t, os.WriteFile(outside, fixtureScript, 0o644))
			require.NoError(t, os.Symlink(outside, filepath.Join(root, "link.js")))
			p.entries[0]["path"] = "link.js"
		}, "outside the plugin's directory", "path_escape"},
		"a group-writable file": {func(t *testing.T, root string, p *presentationFixture) {
			// made group-writable once written, below
		}, "group-writable", "writable"},
		"a file over the size limit": {func(_ *testing.T, _ string, p *presentationFixture) {
			p.files["view.js"] = big
			p.entries[0]["sha256"] = hexSHA256(big)
			p.manifest["executable"].(map[string]any)["script_sha256"] = hexSHA256(big)
		}, "larger than", "oversize"},
		"an invalid manifest": {func(_ *testing.T, _ string, p *presentationFixture) {
			p.manifest["title"] = "words in a manifest"
		}, "not an aac.presentation-manifest/v0", "invalid_manifest"},
		"a core-runtime module": {func(_ *testing.T, _ string, p *presentationFixture) {
			p.manifest["executable"] = map[string]any{"carrier": "core-runtime"}
			p.entries = nil
		}, "carried in the module slot", "unsupported_carrier"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root := pluginRoot(t)
			trustPresentationsIn(t, root)
			p := moduleSlotFixture()
			c.change(t, root, &p)
			presentationPlugin(t, root, "view", p)
			if name == "a group-writable file" {
				require.NoError(t, os.Chmod(filepath.Join(root, "view.js"), 0o664))
			}
			got := discovered(t, "view")
			assert.Empty(t, got.presentations)
			require.NotNil(t, got.refusal)
			assert.Equal(t, c.code, got.refusal.Reason, got.refusal.Detail)
			assert.Contains(t, got.refusal.Detail, c.reason)
			assert.Equal(t, []string{"decide"}, got.Subcommands, "the plugin itself is still discovered")
		})
	}
}

// CAPSULECTL_PLUGIN_ROOTS can name roots for subcommands, but never makes a
// directory a source of presentations: they come only from the built-in roots.
func TestTheRootsOverrideDoesNotTrustPresentations(t *testing.T) {
	root := pluginRoot(t)
	presentationPlugin(t, root, "view", moduleSlotFixture())
	got := discovered(t, "view")
	assert.Equal(t, []string{"decide"}, got.Subcommands, "the override still finds the plugin")
	assert.Empty(t, got.presentations)
	require.NotNil(t, got.refusal)
	assert.Equal(t, "untrusted_root", got.refusal.Reason)
	assert.Contains(t, got.refusal.Detail, "presentations load only from the built-in plugin roots")
	for _, r := range builtinPluginRoots() {
		assert.False(t, strings.HasPrefix(root, r))
	}
}

// A host that knows no presentations ignores the member: the handshake's
// other members decode as before.
func TestAnOlderHostIgnoresPresentations(t *testing.T) {
	type olderInfo struct {
		Name        string   `json:"name"`
		PluginAPI   string   `json:"plugin_api"`
		Subcommands []string `json:"subcommands,omitempty"`
	}
	p := moduleSlotFixture()
	meta, err := json.Marshal(map[string]any{"name": "view", "plugin_api": PluginAPI, "subcommands": []any{"decide"},
		"presentations": []any{map[string]any{"manifest": p.manifest, "files": p.entries}}})
	require.NoError(t, err)
	var older olderInfo
	require.NoError(t, json.Unmarshal(meta, &older))
	assert.Equal(t, olderInfo{Name: "view", PluginAPI: PluginAPI, Subcommands: []string{"decide"}}, older)
}

// The vendored manifest schema is agent-action-capsule's, unmodified, as of
// the release go.mod pins (presentationplugin/assets/README.md).
func TestThePresentationSchemaIsPinned(t *testing.T) {
	assert.Equal(t, "0dd26b529332eaefeffde39fd474da1707b46d686cb4199b771b45c37b18a6be", hexSHA256(bundlecore.PresentationManifestSchema), "refresh from agent-action-capsule at the pinned release; never hand-edit")
}

// inDotD moves a fixture's files under <launcher>.d/presentations/<module>/,
// the layout a plugin installs them in.
func inDotD(p presentationFixture, launcher string) presentationFixture {
	dir := launcher + ".d/presentations/org.example.view/"
	files := map[string][]byte{}
	for name, body := range p.files {
		files[dir+name] = body
	}
	p.files = files
	for _, e := range p.entries {
		e["path"] = dir + e["path"].(string)
	}
	return p
}

// A plugin keeps its presentation files in <launcher>.d/presentations/<module>/:
// user-owned 0644 files in 0755 directories load; a group-writable directory
// on the way, or a symlink out of the plugin's directory, is refused.
func TestPresentationsLoadFromTheLaunchersDotDDirectory(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	presentationPlugin(t, root, "view", inDotD(moduleSlotFixture(), "capsulectl-view"))
	got := discovered(t, "view")
	require.Nil(t, got.refusal)
	require.Len(t, got.presentations, 1)
	assert.Equal(t, fixtureScript, got.presentations[0].Script.Bytes)

	t.Run("a group-writable directory", func(t *testing.T) {
		root := pluginRoot(t)
		trustPresentationsIn(t, root)
		presentationPlugin(t, root, "view", inDotD(moduleSlotFixture(), "capsulectl-view"))
		require.NoError(t, os.Chmod(filepath.Join(root, "capsulectl-view.d", "presentations"), 0o775))
		got := discovered(t, "view")
		require.NotNil(t, got.refusal)
		assert.Equal(t, "writable", got.refusal.Reason)
		assert.Contains(t, got.refusal.File, "capsulectl-view.d/presentations/")
	})
	t.Run("a symlink out of the plugin's directory", func(t *testing.T) {
		root := pluginRoot(t)
		trustPresentationsIn(t, root)
		p := inDotD(moduleSlotFixture(), "capsulectl-view")
		presentationPlugin(t, root, "view", p)
		outside := filepath.Join(t.TempDir(), "view.js")
		require.NoError(t, os.WriteFile(outside, fixtureScript, 0o644))
		link := filepath.Join(root, "capsulectl-view.d/presentations/org.example.view/view.js")
		require.NoError(t, os.Remove(link))
		require.NoError(t, os.Symlink(outside, link))
		got := discovered(t, "view")
		require.NotNil(t, got.refusal)
		assert.Equal(t, "path_escape", got.refusal.Reason)
	})
}

// plugin ls (JSON) reports a refusal as {reason, file, detail}; the plugin's
// subcommands are still listed.
func TestPluginLsReportsARefusalByReason(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	p := moduleSlotFixture()
	p.files["view.js"] = []byte("globalThis.other = 1;")
	presentationPlugin(t, root, "view", p)
	out, err := invoke(t, "", "plugin", "ls") // JSON by default
	require.NoError(t, err)
	var ls struct {
		Plugins []map[string]any `json:"plugins"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &ls))
	require.Len(t, ls.Plugins, 1)
	refused := ls.Plugins[0]["presentations_refused"].(map[string]any)
	assert.Equal(t, "digest_mismatch", refused["reason"])
	assert.Equal(t, "view.js", refused["file"])
	assert.NotEmpty(t, refused["detail"])
	assert.Equal(t, []any{"decide"}, ls.Plugins[0]["subcommands"])
	assert.Equal(t, []any{}, ls.Plugins[0]["presentations"])
}

// A presentation file that is not a regular file is refused as such.
func TestAPresentationFileMustBeARegularFile(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	p := moduleSlotFixture()
	delete(p.files, "view.js")
	presentationPlugin(t, root, "view", p)
	require.NoError(t, os.Mkdir(filepath.Join(root, "view.js"), 0o755))
	got := discovered(t, "view")
	require.NotNil(t, got.refusal)
	assert.Equal(t, "not_regular_file", got.refusal.Reason)
}

// The trust walk is held to the roots it is given: presentation files are
// walked to the built-in root, whatever CAPSULECTL_PLUGIN_ROOTS names.
func TestTheTrustWalkStopsAtTheRootsItIsGiven(t *testing.T) {
	builtin := t.TempDir()
	require.NoError(t, os.Chmod(builtin, 0o755))
	file := filepath.Join(builtin, "view.js")
	require.NoError(t, os.WriteFile(file, fixtureScript, 0o644))
	require.NoError(t, os.Chmod(file, 0o644))
	elsewhere := t.TempDir()
	require.NoError(t, os.Chmod(elsewhere, 0o755))
	t.Setenv("CAPSULECTL_PLUGIN_ROOTS", elsewhere)
	assert.ErrorIs(t, VerifyTrustedPath(file), errOutsideRoots, "the override's roots do not hold it")
	assert.NoError(t, verifyTrustedPathUnder(file, []string{builtin}), "walked to the root it is under")
	require.NoError(t, os.Chmod(file, 0o664))
	assert.ErrorIs(t, verifyTrustedPathUnder(file, []string{builtin}), errWritable)
}

// Presentations load beside the binary the handshake ran: a launcher name
// repointed after the handshake does not change where the modules come from.
func TestPresentationsLoadBesideTheCheckedLauncher(t *testing.T) {
	root := pluginRoot(t)
	trustPresentationsIn(t, root)
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	require.NoError(t, os.Mkdir(a, 0o755))
	require.NoError(t, os.Mkdir(b, 0o755))
	presentationPlugin(t, a, "view", moduleSlotFixture())
	other := moduleSlotFixture()
	other.files = map[string][]byte{"view.js": []byte(`globalThis.otherView = 1;`), "view.css": fixtureStyle, "wording.json": fixtureWording}
	presentationPlugin(t, b, "view", other)
	name := filepath.Join(root, "capsulectl-view")
	require.NoError(t, os.Symlink(filepath.Join(a, "capsulectl-view"), name))

	checked, err := CheckedTrustedPath(name)
	require.NoError(t, err)
	info, err := pluginMetadataAs(checked, name, "view")
	require.NoError(t, err)
	// Repointed after the handshake, to a launcher whose files differ from
	// what the handshake's manifest pins.
	require.NoError(t, os.Remove(name))
	require.NoError(t, os.Symlink(filepath.Join(b, "capsulectl-view"), name))

	modules, err := loadPresentations(info)
	require.NoError(t, err)
	require.Len(t, modules, 1)
	assert.Equal(t, fixtureScript, modules[0].Script.Bytes, "the modules come from beside the checked launcher")

	// Without a checked path nothing is resolved again: the refusal says so
	// (a fallback re-resolving name would reach b/ and refuse on a digest).
	_, err = loadPresentations(pluginInfo{path: name, Presentations: info.Presentations})
	var refusal *PresentationRefusal
	require.ErrorAs(t, err, &refusal, "no checked path, no presentations")
	assert.Equal(t, "unreadable", refusal.Reason)
}

// A launcher that fails its start-up check is named, not dropped unsaid
// (capsule-evidence#1369).
func TestDiscoverPresentationsNamesARefusedLauncher(t *testing.T) {
	root := pluginRoot(t)
	shortStartUp(t, 2*time.Second)
	slow := writeLauncher(t, root, "capsulectl-guard", hangingLauncher, 0o755)

	found := DiscoverPresentations()
	require.Len(t, found, 1)
	assert.Equal(t, "guard", found[0].Plugin)
	assert.Empty(t, found[0].Modules)
	require.NotNil(t, found[0].Refusal)
	assert.Equal(t, "launcher_refused", found[0].Refusal.Reason)
	assert.Equal(t, slow, found[0].Refusal.File)
	assert.Contains(t, found[0].Refusal.Detail, "gave no answer to its start-up check")

	// The same name refused in two roots: each launcher is named.
	other := t.TempDir()
	require.NoError(t, os.Chmod(other, 0o755))
	broken := writeLauncher(t, other, "capsulectl-guard", "#!/bin/sh\nexit 1\n", 0o755)
	t.Setenv("CAPSULECTL_PLUGIN_ROOTS", root+string(os.PathListSeparator)+other)
	found = DiscoverPresentations()
	require.Len(t, found, 2)
	assert.Equal(t, []string{slow, broken}, []string{found[0].Refusal.File, found[1].Refusal.File})
	assert.NotEqual(t, found[0].Refusal.Detail, found[1].Refusal.Detail)

	// A later root that serves the name leaves nothing out.
	writeLauncher(t, other, "capsulectl-guard", fakePlugin, 0o755)
	t.Setenv("CAPSULECTL_PLUGIN_ROOTS", root+string(os.PathListSeparator)+other)
	assert.Empty(t, DiscoverPresentations())
}
