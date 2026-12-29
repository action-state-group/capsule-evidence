// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// A plugin may contribute presentations: modules a page builder can put in a
// page (agent-action-capsule's presentation contract,
// aac.presentation-manifest/v0). The cli-plugin/v1 handshake carries them as
// an optional member that an older capsulectl ignores:
//
//	"presentations": [{"manifest": {…}, "files": [{"role": "script", "path": "…", "sha256": "…"}]}]
//
// The manifest is the module's identity: its id is the module id, its
// trust_class says whether it is code (trusted-executable) or a manifest and
// wording only (declarative), and its presentation_api and runtime_min say
// which presentation runtime it needs, independently of cli-plugin/v1.
//
// capsulectl reads every file itself: a path relative to the launcher's own
// directory, which must stay inside it, held to the same ownership and
// permission rules as the launcher, read up to presentationFileLimit bytes and
// hashed. Each digest must equal the one the file entry states and the one the
// manifest pins for that role. Any failure refuses all of that plugin's
// presentations, with the reason; its subcommands are unaffected.
//
// Presentations load only from the two built-in trusted roots, never from
// roots CAPSULECTL_PLUGIN_ROOTS names: a presentation's code runs in every
// page it is put in, so no environment variable may widen where it comes from.

// presentationFileLimit caps one presentation file.
const presentationFileLimit = 1 << 20

// presentationRoots are where presentations may come from: the built-in
// trusted roots. A test replaces it; nothing else does.
var PresentationRoots = builtinPluginRoots

func builtinPluginRoots() []string {
	roots := []string{"/usr/local/lib/capsulectl/plugins"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, ".local", "lib", "capsulectl", "plugins"))
	}
	return roots
}

// PresentationRefusal is why a plugin's presentations were refused: a
// machine-readable reason, the file it concerns (when one), and the detail.
// The reasons: untrusted_root, invalid_manifest, invalid_files,
// unsupported_carrier, duplicate_id, path_escape, not_regular_file, writable,
// missing_file, oversize, digest_mismatch, invalid_wording, unreadable,
// launcher_refused (discovery refused the launcher, so what it ships is
// unknown; only DiscoverPresentations gives it).
type PresentationRefusal struct {
	Reason string `json:"reason"`
	File   string `json:"file,omitempty"`
	Detail string `json:"detail"`
}

func (r *PresentationRefusal) Error() string { return r.Detail }

func refuse(reason, file, format string, args ...interface{}) error {
	return &PresentationRefusal{Reason: reason, File: file, Detail: fmt.Sprintf(format, args...)}
}

// asRefusal is err as a refusal; an error loadPresentations did not classify
// (the launcher could not be resolved, the schema could not be read) is
// "unreadable".
func asRefusal(err error) *PresentationRefusal {
	var r *PresentationRefusal
	if errors.As(err, &r) {
		return r
	}
	return &PresentationRefusal{Reason: "unreadable", Detail: err.Error()}
}

// PluginPresentation is one module a plugin offers, as its handshake states
// it (PluginMetadata.Presentations): the manifest, and each file's role, path
// beside the launcher and digest.
type PluginPresentation struct {
	Manifest json.RawMessage          `json:"manifest"`
	Files    []PluginPresentationFile `json:"files"`
}

// PluginPresentationFile is one file of a module: its Role (script, style or
// wording), its Path relative to the launcher's directory and inside it, and
// its SHA256 as 64 lowercase hex characters.
type PluginPresentationFile struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// PresentationModule is a presentation a plugin contributed, checked: only
// loadPresentations makes one. Its files are the bytes capsulectl read and
// hashed, by role.
type PresentationModule struct {
	ID         string
	TrustClass string
	Manifest   map[string]interface{} //nolint:antislop // exported field kept, page builders read it; typed form Document
	// Document is the manifest, typed, for reading. Write Manifest, not this:
	// this drops an empty list under forbids.
	Document PresentationManifest `json:"-"`
	Script   *PresentationFile
	Styles   []PresentationFile
	Wording  *PresentationFile
	Plugin   string
}

// PresentationManifest is an aac.presentation-manifest/v0. Its schema, which
// a manifest passes before it is read, allows no member that is not here.
type PresentationManifest struct {
	SpecVersion     string                   `json:"spec_version"`
	ID              string                   `json:"id"`
	PresentationAPI string                   `json:"presentation_api"`
	RuntimeMin      string                   `json:"runtime_min"`
	TrustClass      string                   `json:"trust_class"`
	Requires        PresentationRequires     `json:"requires"`
	Forbids         *PresentationForbids     `json:"forbids,omitempty"`
	Audiences       []string                 `json:"audiences"`
	Formats         []string                 `json:"formats"`
	Fallback        bool                     `json:"fallback"`
	Priority        json.Number              `json:"priority,omitempty"`
	Executable      *PresentationExecutable  `json:"executable,omitempty"`
	Declarative     *PresentationDeclarative `json:"declarative,omitempty"`
}

// PresentationRequires is the bundles a module shows.
type PresentationRequires struct {
	BundleKind string   `json:"bundle_kind"`
	Profiles   []string `json:"profiles,omitzero"`
	Extensions *struct {
		Required []string `json:"required"`
	} `json:"extensions,omitempty"`
}

// PresentationForbids is the bundles a module does not show.
type PresentationForbids struct {
	Profiles   []string `json:"profiles,omitempty"`
	Extensions []string `json:"extensions,omitempty"`
}

// PresentationExecutable is a trusted-executable module's carrier and pins.
type PresentationExecutable struct {
	Carrier       string   `json:"carrier"`
	ScriptSHA256  string   `json:"script_sha256,omitempty"`
	StyleSHA256   []string `json:"style_sha256,omitempty"`
	WordingSHA256 string   `json:"wording_sha256,omitempty"`
}

// PresentationDeclarative is a declarative module's body.
type PresentationDeclarative struct {
	Renderer      string              `json:"renderer"`
	WordingSHA256 string              `json:"wording_sha256"`
	Fields        []PresentationField `json:"fields"`
}

// PresentationField is one field a declarative module shows.
type PresentationField struct {
	Level          string               `json:"level"`
	Member         string               `json:"member,omitempty"`
	Source         string               `json:"source"`
	Kind           string               `json:"kind"`
	LabelKey       string               `json:"label_key"`
	ValueKeyPrefix string               `json:"value_key_prefix,omitempty"`
	Columns        []PresentationColumn `json:"columns,omitempty"`
}

// PresentationColumn is one column of a rows field.
type PresentationColumn struct {
	Source         string `json:"source"`
	Kind           string `json:"kind"`
	LabelKey       string `json:"label_key"`
	ValueKeyPrefix string `json:"value_key_prefix,omitempty"`
}

// PresentationFile is one file of a module, as read and hashed.
type PresentationFile struct {
	SHA256 string
	Bytes  []byte
}

var (
	lowerHexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// PresentationSchema is part of the bundle check.
func PresentationSchema(def string) (*jsonschema.Schema, error) {
	return bundlecore.PresentationSchema(def)
}

// loadPresentations checks a plugin's presentations against its launcher's
// directory. It returns them all, or none and the reason.
func loadPresentations(info pluginInfo) ([]PresentationModule, error) {
	if len(info.Presentations) == 0 {
		return nil, nil
	}
	// The path the handshake ran, never info.path resolved again, so the
	// modules come from beside the binary that listed them.
	launcher := info.checked
	if launcher == "" {
		return nil, refuse("unreadable", "", "%s: no checked launcher path to load presentations beside", info.path)
	}
	if root := rootOf(launcher, PresentationRoots()); root == "" {
		return nil, refuse("untrusted_root", "", "presentations load only from the built-in plugin roots (%s), and %s is not under one", strings.Join(PresentationRoots(), ", "), launcher)
	}
	dir := filepath.Dir(launcher)
	seen := map[string]bool{}
	var out []PresentationModule
	for i, p := range info.Presentations {
		m, err := loadPresentation(dir, p)
		if err != nil {
			var r *PresentationRefusal
			if errors.As(err, &r) {
				r.Detail = fmt.Sprintf("presentation %d: %s", i, r.Detail)
			}
			return nil, err
		}
		if seen[m.ID] {
			return nil, refuse("duplicate_id", "", "presentation %d: the module id %s is given twice", i, m.ID)
		}
		seen[m.ID] = true
		m.Plugin = info.Name
		out = append(out, m)
	}
	return out, nil
}

func rootOf(path string, roots []string) string {
	for _, root := range roots {
		rr, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		if path == rr || strings.HasPrefix(path, rr+string(os.PathSeparator)) {
			return rr
		}
	}
	return ""
}

func loadPresentation(dir string, p PluginPresentation) (PresentationModule, error) {
	var m PresentationModule
	schema, err := PresentationSchema("manifest")
	if err != nil {
		return m, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(p.Manifest))
	if err != nil {
		return m, refuse("invalid_manifest", "", "the manifest is not JSON")
	}
	if err = schema.Validate(doc); err != nil {
		return m, refuse("invalid_manifest", "", "the manifest is not an aac.presentation-manifest/v0: %s", FirstSchemaError(err))
	}
	if err = json.Unmarshal(p.Manifest, &m.Manifest); err != nil {
		return m, err
	}
	// Typed from the map, not the bytes: of a repeated member the map keeps
	// the last, where decoding into a struct would merge the two.
	checked, err := json.Marshal(m.Manifest)
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(checked, &m.Document); err != nil {
		return m, err
	}
	m.ID, m.TrustClass = m.Document.ID, m.Document.TrustClass
	var script string
	var styles []string
	var wording string
	switch m.TrustClass {
	case "trusted-executable":
		exec := m.Document.Executable
		if exec == nil || exec.Carrier != "module-slot" {
			return m, refuse("unsupported_carrier", "", "%s: a plugin's module is carried in the module slot; core-runtime modules ship inside the runtime", m.ID)
		}
		script, wording = exec.ScriptSHA256, exec.WordingSHA256
		styles = append(styles, exec.StyleSHA256...)
	case "declarative":
		if m.Document.Declarative != nil {
			wording = m.Document.Declarative.WordingSHA256
		}
	}
	byRole := map[string][]PluginPresentationFile{}
	for _, f := range p.Files {
		byRole[f.Role] = append(byRole[f.Role], f)
	}
	for role := range byRole {
		if role != "script" && role != "style" && role != "wording" {
			return m, refuse("invalid_files", "", "%s: unknown file role %q", m.ID, role)
		}
	}
	read := func(f PluginPresentationFile) (PresentationFile, error) {
		if !lowerHexDigest.MatchString(f.SHA256) {
			return PresentationFile{}, refuse("invalid_files", f.Path, "%s: %s's sha256 is not 64 lowercase hex", m.ID, f.Path)
		}
		bytes, err := readPresentationFile(dir, f.Path)
		if err != nil {
			var r *PresentationRefusal
			if errors.As(err, &r) {
				r.Detail = m.ID + ": " + r.Detail
			}
			return PresentationFile{}, err
		}
		if got := BytesDigest(bytes); got != f.SHA256 {
			return PresentationFile{}, refuse("digest_mismatch", f.Path, "%s: %s hashes to %s, not the %s it states", m.ID, f.Path, got, f.SHA256)
		}
		return PresentationFile{SHA256: f.SHA256, Bytes: bytes}, nil
	}

	// The script: exactly one for a module-slot module, none otherwise.
	switch scripts := byRole["script"]; {
	case script == "" && len(scripts) > 0:
		return m, refuse("invalid_files", "", "%s: a %s module carries no script", m.ID, m.TrustClass)
	case script != "" && len(scripts) != 1:
		return m, refuse("invalid_files", "", "%s: the manifest pins one script; the plugin lists %d", m.ID, len(scripts))
	case script != "":
		f, err := read(scripts[0])
		if err != nil {
			return m, err
		}
		if f.SHA256 != script {
			return m, refuse("digest_mismatch", scripts[0].Path, "%s: the script is %s, not the script_sha256 the manifest pins", m.ID, f.SHA256)
		}
		m.Script = &f
	}
	// The stylesheets: exactly the set the manifest pins.
	var gotStyles []string
	for _, s := range byRole["style"] {
		f, err := read(s)
		if err != nil {
			return m, err
		}
		m.Styles = append(m.Styles, f)
		gotStyles = append(gotStyles, f.SHA256)
	}
	slices.Sort(gotStyles)
	slices.Sort(styles)
	if !slices.Equal(gotStyles, styles) {
		return m, refuse("digest_mismatch", "", "%s: the stylesheets listed are not the style_sha256 the manifest pins", m.ID)
	}
	// The wording pack: the one the manifest pins, a valid wording pack.
	switch words := byRole["wording"]; {
	case wording == "" && len(words) > 0:
		return m, refuse("invalid_files", "", "%s: the manifest pins no wording pack", m.ID)
	case wording != "" && len(words) != 1:
		return m, refuse("invalid_files", "", "%s: the manifest pins one wording pack; the plugin lists %d", m.ID, len(words))
	case wording != "":
		f, err := read(words[0])
		if err != nil {
			return m, err
		}
		if f.SHA256 != wording {
			return m, refuse("digest_mismatch", words[0].Path, "%s: the wording pack is %s, not the wording_sha256 the manifest pins", m.ID, f.SHA256)
		}
		pack, err := jsonschema.UnmarshalJSON(bytes.NewReader(f.Bytes))
		if err != nil {
			return m, refuse("invalid_wording", words[0].Path, "%s: the wording pack is not JSON", m.ID)
		}
		schema, err := PresentationSchema("wording")
		if err != nil {
			return m, err
		}
		if err = schema.Validate(pack); err != nil {
			return m, refuse("invalid_wording", words[0].Path, "%s: the wording pack is not valid: %s", m.ID, FirstSchemaError(err))
		}
		m.Wording = &f
	}
	return m, nil
}

func AsList(v interface{}) []interface{} {
	list, _ := v.([]interface{})
	return list
}

// readPresentationFile reads a file a plugin names, relative to its
// launcher's directory: it must stay inside that directory once symlinks are
// resolved, be a regular file under the launcher's own trust rules, and be at
// most presentationFileLimit bytes.
func readPresentationFile(dir, rel string) ([]byte, error) {
	if rel == "" || filepath.IsAbs(rel) || rel != filepath.Clean(rel) || strings.HasPrefix(rel, "..") {
		return nil, refuse("path_escape", rel, "%q is not a plain path relative to the plugin's directory", rel)
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(dir, rel))
	if err != nil {
		return nil, refuse("missing_file", rel, "cannot resolve %s: %v", rel, err)
	}
	if !strings.HasPrefix(resolved, dir+string(os.PathSeparator)) {
		return nil, refuse("path_escape", rel, "%s resolves to %s, outside the plugin's directory", rel, resolved)
	}
	// The trust walk stops at the built-in root the plugin is under, never at
	// a root CAPSULECTL_PLUGIN_ROOTS names.
	if err = verifyTrustedPathUnder(resolved, PresentationRoots()); err != nil {
		reason := "path_escape"
		switch {
		case errors.Is(err, errNotRegularFile):
			reason = "not_regular_file"
		case errors.Is(err, errWritable), errors.Is(err, errNotTrustedOwner):
			reason = "writable"
		}
		return nil, refuse(reason, rel, "%v", err)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, presentationFileLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > presentationFileLimit {
		return nil, refuse("oversize", rel, "%s is larger than %d bytes", rel, presentationFileLimit)
	}
	return data, nil
}

// PluginPresentations is one discovered plugin's checked presentation modules,
// or why they were refused. The page builder, which runs in the presentation
// plugin's process, reads them through DiscoverPresentations; the trust checks
// stay in loadPresentations.
type PluginPresentations struct {
	Plugin  string
	Modules []PresentationModule
	Refusal *PresentationRefusal
}

// DiscoverPresentations lists the installed plugins that ship presentation
// modules, or were refused for them, in discovery order, and then each launcher
// discovery refused (reason launcher_refused): what it ships is unknown, so a
// page builder names it instead of leaving it out unsaid. A refused launcher
// whose name another root's launcher serves is not listed.
func DiscoverPresentations() []PluginPresentations {
	var out []PluginPresentations
	plugins, refused := discoverPluginsAndRefusals()
	served := map[string]bool{}
	for _, p := range plugins {
		served[p.Name] = true
		if p.refusal != nil || len(p.presentations) > 0 {
			out = append(out, PluginPresentations{Plugin: p.Name, Modules: p.presentations, Refusal: p.refusal})
		}
	}
	for _, r := range refused {
		name := strings.TrimPrefix(filepath.Base(r.Path), pluginLauncherPrefix)
		if !served[name] {
			out = append(out, PluginPresentations{Plugin: name, Refusal: &PresentationRefusal{
				Reason: "launcher_refused", File: r.Path, Detail: r.Reason,
			}})
		}
	}
	return out
}
