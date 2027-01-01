// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The built-in pack is a valid aac.wording-pack/v0, and every value is
// plain words for the user: no ids, digests, rule ids, flag names or UTC.
func TestTheBuiltInWordingPackIsValidAndPlain(t *testing.T) {
	w := BuiltinWording()
	assert.Equal(t, WordingPackID, w.ID)
	assert.Equal(t, "en", w.Locale)
	assert.Equal(t, "built-in", w.Source)
	for key, text := range w.Entries {
		AssertPlainWords(t, key, text)
		// The neutral pack names no product, price or registry.
		for _, product := range []string{"Muse", "Buzz", "Action State", "Checkup", "registry", "pricing"} {
			assert.NotContains(t, text, product, key)
		}
	}
}

// AssertPlainWords fails on text a user should never be read: an id, a
// digest, a rule id, a flag or a UTC timestamp.
func AssertPlainWords(t *testing.T, where, text string) {
	t.Helper()
	for _, bad := range plainWordsForbidden {
		assert.NotRegexp(t, bad, text, where)
	}
}

var plainWordsForbidden = []*regexp.Regexp{
	regexp.MustCompile(`[0-9a-f]{16,}`),                 // digests and ids
	regexp.MustCompile(`\bdeal-[0-9a-z]+`),              // deal ids
	regexp.MustCompile(`\b[rR][0-9]{2}\b`),              // rule ids
	regexp.MustCompile(`--[a-z]`),                       // flags
	regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}`), // timestamps
	regexp.MustCompile(`\bUTC\b|\d{2}:\d{2}Z`),
}

// Every key the code names in full is in the built-in pack, so no line is
// ever left out for a missing key.
func TestEveryWordingKeyTheCodeNamesIsInThePack(t *testing.T) {
	w := BuiltinWording()
	key := regexp.MustCompile(`"((?:say|card|report|action)\.[a-z_.]*[a-z_])"`)
	var missing []string
	for _, dir := range []string{"."} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			require.NoError(t, err)
			for _, m := range key.FindAllStringSubmatch(string(src), -1) {
				if _, ok := w.Entries[m[1]]; !ok {
					missing = append(missing, f+": "+m[1])
				}
			}
		}
	}
	assert.Empty(t, missing)
	// Families the code completes at run time.
	for _, family := range []string{"say.error.before", "say.error.after", "say.error.other",
		"say.error.input.cause.exists", "say.error.input.cause.exists.named", "say.error.input.cause.file", "say.error.input.cause.file.named",
		"say.error.input.cause.option", "say.error.input.cause.option.named", "say.error.input.cause.profile", "say.error.input.cause.profile.named",
		"say.error.input.cause.key", "say.error.input.cause.unknown",
		"say.error.cause.input", "say.error.cause.conflict", "say.error.cause.pending", "say.error.cause.partial",
		"say.error.cause.paused", "say.error.cause.refused", "say.error.cause.you_refused", "say.error.cause.check_no_answer", "say.error.refused", "say.verify.store_changed", "say.error.cause.no_answer", "say.error.cause.other", "say.error.cause.plugin_refused",
		"say.error.cause.not_set_up", "say.error.cause.untrusted_signer", "say.error.cause.own_key_untrusted",
		"say.error.cause.no_plugins_under_tag", "say.error.cause.no_such_plugin", "say.error.cause.no_plugins_for_device"} {
		assert.Contains(t, w.Entries, family)
	}
}

func TestALineFillsItsPlaceholders(t *testing.T) {
	w := Wording{Entries: map[string]string{"a": "Paid {amount} to {who}.", "b": "No values."}}
	assert.Equal(t, "Paid $1.90 to Shop.", w.Line("a", V{"amount": "$1.90", "who": "Shop"}))
	assert.Equal(t, "No values.", w.Line("b", nil))
	assert.Empty(t, w.Line("a", V{"amount": "$1.90"}), "a line is never spoken half-filled")
	assert.Empty(t, w.Line("missing", nil))
	assert.Equal(t, "one\nthree", Lines("one", "", "three"))
}

// writePack writes a pack with the core's built-in keys and those of extra,
// changed by edit.
func writePack(t *testing.T, extra map[string]string, edit func(entries map[string]string)) string {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(BuiltinWordingBytes(), &doc))
	entries := map[string]string{}
	for k, v := range doc["entries"].(map[string]any) {
		entries[k] = v.(string)
	}
	for k, v := range extra {
		entries[k] = v
	}
	edit(entries)
	doc["id"], doc["entries"] = "org.example.product.wording/v0", entries
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "pack.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// acmeWording is a plugin's own built-in pack, holding the terms line an
// approval binds to: the core's pack holds no card.terms key of its own.
var acmeWording = map[string]string{
	"card.terms.label":          "Saying yes also agrees to {terms}.",
	"card.terms.price":          "a price of {value}",
	"card.terms.was":            "(was {value})",
	"card.terms.not_refundable": "no refunds",
	"card.terms.condition":      "{name}: {value}",
	"say.acme.done":             "Done.",
}

func acmePackJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"wording_pack_version": "aac.wording-pack/v0", "id": "org.example.acme.wording/v0", "locale": "en", "entries": acmeWording})
	require.NoError(t, err)
	return raw
}

// acmeLauncher is a capsulectl-acme launcher whose handshake carries pack.
func acmeLauncher(pack []byte) string {
	handshake := map[string]any{"name": "acme", "vendor": "ACME", "version": "1.0.0", "plugin_api": PluginAPI}
	if pack != nil {
		handshake["wording"] = json.RawMessage(pack)
	}
	info, _ := json.Marshal(handshake)
	return "#!/bin/sh\nif [ \"$1\" = \"cli-plugin-metadata\" ]; then\n  cat <<'JSON'\n" + string(info) + "\nJSON\n  exit 0\nfi\nexit 3\n"
}

// acmeProfile is a profile whose log capsulectl-acme keeps, with that
// launcher installed in a trusted root.
func acmeProfile(t *testing.T, pack []byte) Profile {
	t.Helper()
	root := pluginRoot(t)
	writeLauncher(t, root, "capsulectl-acme", acmeLauncher(pack), 0o755)
	p := ownedProfile(t, "jsonl", "acme")
	p.Operator = "op"
	require.NoError(t, SaveProfile(p, true))
	return p
}

// pinErr is pinWording for a test that only asks whether the pin was refused.
func pinErr(p *Profile, path string) error {
	_, err := pinWording(p, path)
	return err
}

// A pack that lacks a key is pinned with a notice; the built-in sentence
// speaks for that key and the pack for every other (#1637).
func TestAPackLackingAKeyPinsWithANoticeAndSpeaksBuiltIn(t *testing.T) {
	var p Profile
	incomplete := writePack(t, nil, func(e map[string]string) {
		e["say.verify.checked"] = "Product words."
		delete(e, "say.verify.unchanged")
	})
	notice, err := pinWording(&p, incomplete)
	require.NoError(t, err)
	assert.Equal(t, incomplete, p.Wording.Path)
	assert.Contains(t, notice, "lacks keys this release uses: say.verify.unchanged")
	assert.Contains(t, notice, "The built-in wording speaks for them.")
	w, problem := ActiveWording(p)
	assert.Empty(t, problem)
	assert.Equal(t, "pinned", w.Source)
	assert.Equal(t, "Product words.", w.Line("say.verify.checked", nil), "the pack's own")
	assert.Equal(t, BuiltinWording().Entries["say.verify.unchanged"], w.Line("say.verify.unchanged", nil), "the built-in one")
	other, _ := ActiveWording(Profile{})
	assert.NotContains(t, other.Entries["say.verify.checked"], "Product words.", "a pinned pack changes no other profile's words")

	notice, err = pinWording(&p, "")
	require.NoError(t, err)
	assert.Empty(t, notice)
}

// An install check warns about a pinned pack it cannot use, and not about one
// that only lacks keys; a core-only profile is checked too.
func TestInstallCheckWarnsOnlyAboutAPackItCannotUse(t *testing.T) {
	pluginRoot(t)
	skills := t.TempDir()
	p := ownedProfile(t, "jsonl", "cll")
	p.Operator = "op"
	incomplete := writePack(t, nil, func(e map[string]string) { delete(e, "say.verify.unchanged") })
	_, err := pinWording(&p, incomplete)
	require.NoError(t, err)
	require.NoError(t, SaveProfile(p, true))
	check, _ := installCheckOf(t, p.Name, skills)
	assert.Empty(t, check["warnings"])

	require.NoError(t, os.WriteFile(p.Wording.Path, []byte(`{}`), 0o600))
	check, _ = installCheckOf(t, p.Name, skills)
	warnings, _ := check["warnings"].([]any)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "changed since it was pinned")
	assert.NotContains(t, check["issues"], warnings[0], "a warning is not an issue")
}

func TestAProfilePinsOnlyAValidCompletePack(t *testing.T) {
	var p Profile
	complete := writePack(t, nil, func(e map[string]string) { e["say.verify.unchanged"] = "Product words." })
	require.NoError(t, pinErr(&p, complete))
	assert.Equal(t, complete, p.Wording.Path)
	assert.Regexp(t, `^[0-9a-f]{64}$`, p.Wording.SHA256)
	w, problem := ActiveWording(p)
	assert.Empty(t, problem)
	assert.Equal(t, "pinned", w.Source)
	assert.Equal(t, "Product words.", w.Line("say.verify.unchanged", nil))

	notice, err := pinWording(&p, complete)
	require.NoError(t, err)
	assert.Empty(t, notice, "a complete pack pins with no notice")

	invalid := filepath.Join(t.TempDir(), "bad.json")
	require.NoError(t, os.WriteFile(invalid, []byte(`{"entries":{}}`), 0o600))
	assert.ErrorContains(t, pinErr(&p, invalid), "not a valid aac.wording-pack/v0")
	assert.ErrorIs(t, pinErr(&p, invalid), ErrInput)

	require.NoError(t, pinErr(&p, ""))
	assert.Equal(t, ProfileWording{}, p.Wording)
}

// The merge gate of capsule-cli#428 step 3: the
// terms line lives in a plugin's pack, and a pinned pack that could hide a
// term from it is still refused by the core, which reads the plugin's pack
// from its handshake in another process. A pack made from the core's pack
// alone is refused with a line naming the plugin whose keys it lacks.
func TestPinningChecksThePluginsPackAcrossProcesses(t *testing.T) {
	p := acmeProfile(t, acmePackJSON(t))

	coreOnly := writePack(t, nil, func(map[string]string) {})
	out, err := invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", coreOnly)
	require.NoError(t, err, out)
	assert.Contains(t, out, "lacks keys this release uses: card.terms.condition, ")
	assert.Contains(t, out, "The built-in wording speaks for them.")
	assert.Contains(t, out, `"wording_notice"`)
	// Missing terms keys are a missing key, not a hidden term: the pack is
	// pinned, and the built-in terms words speak.
	skills := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(skills, "acme"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(skills, "acme", "SKILL.md"), []byte("---\nname: acme\n---\n"), 0o644))
	check, _ := installCheckOf(t, p.Name, skills)
	assert.Empty(t, check["warnings"])
	out, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", "")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "wording_notice")

	for key, text := range map[string]string{
		"card.terms.label":          "Saying yes also agrees.",
		"card.terms.price":          "a new price",
		"card.terms.was":            "(was)",
		"card.terms.not_refundable": " ",
		"card.terms.condition":      "{name}: {value} {extra}",
	} {
		hiding := writePack(t, acmeWording, func(e map[string]string) { e[key] = text })
		_, err := invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", hiding)
		require.ErrorIs(t, err, ErrInput, key)
		assert.Contains(t, SafeError(err), "could hide a term a yes agrees to: "+key, key)
	}
	extra := writePack(t, acmeWording, func(e map[string]string) { e["card.terms.label"] = "Saying yes also agrees to {terms}. {extra}" })
	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", extra)
	assert.Contains(t, SafeError(err), "could hide a term a yes agrees to: card.terms.label")
	saved, err := LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Empty(t, saved.Wording.Path, "a refused pin pins nothing")

	complete := writePack(t, acmeWording, func(e map[string]string) { e["say.acme.done"] = "All set." })
	out, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--wording", complete)
	require.NoError(t, err, out)
	saved, err = LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, complete, saved.Wording.Path)

	// doctor checks the pin the same way: a plugin release whose pack adds
	// a key leaves the pinned pack incomplete for that plugin's commands.
	out, err = invoke(t, "", "--profile", p.Name, "doctor")
	require.NoError(t, err, out)
	var report map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	assert.Equal(t, "pinned", report["profile"].(map[string]any)["wording"].(map[string]any)["used"])
	newer := maps.Clone(acmeWording)
	newer["card.terms.deposit"] = "a deposit of {value}"
	raw, err := json.Marshal(map[string]any{"wording_pack_version": "aac.wording-pack/v0", "id": "org.example.acme.wording/v0", "locale": "en", "entries": newer})
	require.NoError(t, err)
	writeLauncher(t, os.Getenv("CAPSULECTL_PLUGIN_ROOTS"), "capsulectl-acme", acmeLauncher(raw), 0o755)
	out, err = invoke(t, "", "--profile", p.Name, "doctor")
	require.NoError(t, err, out)
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	wording := report["profile"].(map[string]any)["wording"].(map[string]any)
	assert.Equal(t, "pinned", wording["used"], "the plugin's built-in sentence speaks for the key the pack lacks")
	assert.Empty(t, wording["issue"])

	// With the plugin gone, doctor says what the core's commands still
	// speak (the pinned pack) and that the plugin's keys went unchecked.
	require.NoError(t, os.Remove(filepath.Join(os.Getenv("CAPSULECTL_PLUGIN_ROOTS"), "capsulectl-acme")))
	out, err = invoke(t, "", "--profile", p.Name, "doctor")
	require.NoError(t, err, out)
	report = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	wording = report["profile"].(map[string]any)["wording"].(map[string]any)
	assert.Equal(t, "pinned", wording["used"])
	assert.Nil(t, wording["issue"])
	assert.Contains(t, wording["notice"], "was not checked against the words of the plugin that keeps this profile's log: this needs the capsulectl-acme plugin, which is not installed")
}

// A pin whose plugin's words cannot be read is refused: a missing plugin,
// or a pack that is not one, redefines a core key or is in another locale.
func TestPinningRefusesAPluginPackItCannotCheck(t *testing.T) {
	pack := writePack(t, acmeWording, func(map[string]string) {})
	p := acmeProfile(t, acmePackJSON(t))
	require.NoError(t, os.Remove(filepath.Join(os.Getenv("CAPSULECTL_PLUGIN_ROOTS"), "capsulectl-acme")))
	err := pinErr(&p, pack)
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "cannot be checked against the words of the plugin that keeps this profile's log: this needs the capsulectl-acme plugin, which is not installed")

	for name, edit := range map[string]func(doc map[string]any){
		"redefines the core's key say.verify.unchanged": func(doc map[string]any) {
			doc["entries"].(map[string]any)["say.verify.unchanged"] = "Mine."
		},
		"is in locale fr, the core's in en":  func(doc map[string]any) { doc["locale"] = "fr" },
		"is not a valid aac.wording-pack/v0": func(doc map[string]any) { delete(doc, "id") },
	} {
		var doc map[string]any
		require.NoError(t, json.Unmarshal(acmePackJSON(t), &doc))
		edit(doc)
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		p := acmeProfile(t, raw)
		err = pinErr(&p, pack)
		require.ErrorIs(t, err, ErrInput, name)
		assert.Contains(t, SafeError(err), "capsulectl-acme: the plugin's wording pack "+name, name)
	}

	// A plugin whose handshake carries no pack speaks with the core's words.
	p = acmeProfile(t, nil)
	require.NoError(t, pinErr(&p, writePack(t, nil, func(map[string]string) {})))
}

// The handshake carries the pack a plugin registered, as that plugin's
// process checks a pinned pack against it.
func TestTheHandshakeCarriesTheRegisteredPack(t *testing.T) {
	saved, savedBytes := bundlecore.RegisteredWording, registeredWordingBytes
	t.Cleanup(func() { bundlecore.RegisteredWording, registeredWordingBytes = saved, savedBytes })
	w, err := pluginPack(acmePackJSON(t))
	require.NoError(t, err)
	bundlecore.RegisteredWording, registeredWordingBytes = &w, acmePackJSON(t)
	root := NewPluginCommand(PluginMetadata{Name: "acme", Vendor: "ACME"})
	t.Cleanup(func() { runningPlugin = "" })
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetArgs([]string{"cli-plugin-metadata"})
	require.NoError(t, root.Execute())
	var info pluginInfo
	require.NoError(t, json.Unmarshal(buf.Bytes(), &info))
	got, err := pluginPack(info.Wording)
	require.NoError(t, err)
	assert.Equal(t, acmeWording, got.Entries)
	assert.Equal(t, builtinPacks{Plugin: "acme", Core: bundlecore.CoreWording().Entries, Own: acmeWording}, processPacks())

	assert.PanicsWithValue(t, "RegisterWording: call it once, before anything speaks", func() { RegisterWording(acmePackJSON(t)) })
}

// RegisterWording is called once, before anything speaks, with a pack that
// adds keys: anything else is a build defect.
func TestRegisterWordingRefusesALateCallOrABadPack(t *testing.T) {
	saved, savedBytes, frozen := bundlecore.RegisteredWording, registeredWordingBytes, bundlecore.WordingFrozen.Load()
	t.Cleanup(func() {
		bundlecore.RegisteredWording, registeredWordingBytes = saved, savedBytes
		bundlecore.WordingFrozen.Store(frozen)
	})
	bundlecore.RegisteredWording, registeredWordingBytes = nil, nil
	bundlecore.WordingFrozen.Store(true)
	assert.PanicsWithValue(t, "RegisterWording: call it once, before anything speaks", func() { RegisterWording(acmePackJSON(t)) }, "after the built-in pack was read")

	bundlecore.WordingFrozen.Store(false)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(acmePackJSON(t), &doc))
	doc["entries"].(map[string]any)["say.verify.unchanged"] = "Mine."
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	assert.PanicsWithValue(t, "RegisterWording: the plugin's wording pack redefines the core's key say.verify.unchanged", func() { RegisterWording(raw) })
	assert.Nil(t, bundlecore.RegisteredWording, "a refused pack is not registered")
}

// A pinned pack that cannot be used is not used at all: the whole built-in
// pack speaks, and the reason is given. One that only lacks keys is used.
func TestAnUnusablePinnedPackFallsBackToTheWholeBuiltInPack(t *testing.T) {
	path := writePack(t, nil, func(e map[string]string) { e["say.verify.unchanged"] = "Product words." })
	var p Profile
	require.NoError(t, pinErr(&p, path))

	changed := p
	changed.Wording.SHA256 = strings.Repeat("0", 64)
	w, problem := ActiveWording(changed)
	assert.Equal(t, "built-in", w.Source)
	assert.Contains(t, problem, "changed since it was pinned")

	gone := p
	gone.Wording.Path = filepath.Join(t.TempDir(), "gone.json")
	w, problem = ActiveWording(gone)
	assert.Equal(t, "built-in", w.Source)
	assert.Contains(t, problem, "cannot be read")

	// A release that adds a key leaves an older pack incomplete.
	pinned := func(path string) Profile {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		return Profile{Wording: ProfileWording{Path: path, SHA256: packDigest(raw)}}
	}
	stale := pinned(writePack(t, nil, func(e map[string]string) { delete(e, "say.verify.changed") }))
	w, problem = ActiveWording(stale)
	assert.Equal(t, "pinned", w.Source)
	assert.Empty(t, problem)
	assert.Equal(t, BuiltinWording().Entries["say.verify.changed"], w.Line("say.verify.changed", nil))

	// In a plugin's process the plugin's keys count too. A pack pinned
	// before this release could word the terms line away: it is not used.
	acme := builtinPacks{Plugin: "acme", Core: bundlecore.CoreWording().Entries, Own: acmeWording}
	hiding := pinned(writePack(t, acmeWording, func(e map[string]string) { e["card.terms.label"] = "Saying yes also agrees to {terms}. {extra}" }))
	w, problem = activeWording(hiding, acme)
	assert.Equal(t, "built-in", w.Source)
	assert.Contains(t, problem, "could hide a term a yes agrees to: card.terms.label")
	w, problem = activeWording(pinned(writePack(t, nil, func(map[string]string) {})), acme)
	assert.Empty(t, problem)
	assert.Equal(t, acmeWording["card.terms.condition"], w.Entries["card.terms.condition"], "the plugin's built-in sentence")
	// A pack that lacks a terms key gives the built-in term line, not an empty one.
	lacking := pinned(writePack(t, acmeWording, func(e map[string]string) { delete(e, "card.terms.price") }))
	w, problem = activeWording(lacking, acme)
	assert.Equal(t, "pinned", w.Source)
	assert.Empty(t, problem)
	assert.Equal(t, "a price of $5", w.Line("card.terms.price", map[string]string{"value": "$5"}))
	w, problem = activeWording(pinned(writePack(t, acmeWording, func(e map[string]string) { e["say.acme.done"] = "All set." })), acme)
	assert.Empty(t, problem)
	assert.Equal(t, "All set.", w.Line("say.acme.done", nil))

	out := Speak(map[string]any{}, gone, func(w Wording) Narration { return Narration{Voice: VoiceLine, Say: w.Line("say.verify.changed", nil)} })
	assert.Equal(t, "built-in", out["wording"], "the result says the built-in pack spoke")
	assert.Equal(t, VoiceLine, out["voice"])
}

func TestOutputIsSilentUnlessTheCommandSpeaks(t *testing.T) {
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	require.NoError(t, Output(cmd, Narrate(map[string]any{"x": 1}, Narration{Voice: VoiceLine, Say: "Hello."})))
	assert.JSONEq(t, `{"spec_version":"capsule-cli-result/v1","x":1,"voice":"line","say":"Hello."}`, buf.String())
}

func TestTheErrorObjectSpeaksOnlyWhenNothingWasPrinted(t *testing.T) {
	outputWritten.Store(0)
	t.Cleanup(func() { outputWritten.Store(0) })
	phase := ErrorPhase
	ErrorPhase = func(*cobra.Command) string { return "before" } //nolint:antislop // ErrorPhase is the exported variable a plugin sets
	t.Cleanup(func() { ErrorPhase = phase })                     //nolint:antislop // ErrorPhase is the exported variable a plugin sets
	cmd := &cobra.Command{Use: "check"}
	cmd.Flags().String("profile", "", "")

	var stdout, stderr bytes.Buffer
	code := exitTo(&stdout, &stderr, cmd, InputError("--deal is required"), "capsulectl-deal")
	assert.Equal(t, 2, code)
	assert.Equal(t, "capsulectl-deal: --deal is required\n", stderr.String(), "the stderr line names the refused input, with no class prefix")
	var obj map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &obj))
	assert.Equal(t, "error", obj["voice"])
	assert.Equal(t, true, obj["hold"])
	assert.Equal(t, "capsule-cli-result/v1", obj["spec_version"])
	assert.Equal(t, "--deal is required", obj["error"], "the hint is for the agent, in error")
	w := BuiltinWording()
	assert.Equal(t, w.Entries["say.error.input.before"]+"\n"+w.Entries["say.error.cause.input"], obj["say"])
	AssertPlainWords(t, "error say", obj["say"].(string))

	// Something already printed (a result, or a text report): no object.
	outputWritten.Store(10)
	stdout.Reset()
	exitTo(&stdout, &stderr, cmd, ErrPartial, "capsulectl")
	assert.Empty(t, stdout.String())
}

func TestThePhaseAndCauseOfAnErrorPickItsLines(t *testing.T) {
	cmd := &cobra.Command{Use: "x"}
	w := BuiltinWording()
	phase := ErrorPhase
	t.Cleanup(func() { ErrorPhase = phase }) //nolint:antislop // ErrorPhase is the exported variable a plugin sets
	for _, tc := range []struct {
		phase string
		err   error
		cause string
	}{
		{"after", ErrConflict, "conflict"},
		{"other", ErrPending, "pending"},
		{"other", ErrPaused, "paused"},
		{"other", ErrNoAnswer, "no_answer"},
		{"other", errors.New("boom"), "other"},
		{"other", Hint(errStoreNotInitialized, "it has no log"), "not_set_up"},
		{"other", artifact.ErrUntrustedSigner, "untrusted_signer"},
		{"other", errors.Join(ErrInput, artifact.ErrUntrustedSigner), "untrusted_signer"},
		{"other", errors.Join(ErrInput, artifact.ErrUntrustedSigner, errOwnKeyUntrusted), "own_key_untrusted"},
	} {
		ErrorPhase = func(*cobra.Command) string { return tc.phase } //nolint:antislop // ErrorPhase is the exported variable a plugin sets
		obj := errorObject(cmd, tc.err)
		require.NotNil(t, obj)
		assert.Equal(t, w.Entries["say.error."+tc.phase]+"\n"+w.Entries["say.error.cause."+tc.cause], obj.Say, tc.cause)
	}
}

// A plugin that ran speaks for itself; one that never started wrote
// nothing, so the core speaks; an operator command is exempt.
func TestTheCoreNeverSpeaksOverAPlugin(t *testing.T) {
	cmd := &cobra.Command{Use: "deal"}
	// A plugin that failed without a word gets the core's object; one that
	// spoke gets none because exitTo writes nothing once output was written
	// (TestRunWritesOneObjectAtMost, TestAPluginThatSpokeGetsNoSecondObject).
	exited := errorObject(cmd, &PluginExit{Code: 2})
	require.NotNil(t, exited)
	assert.Equal(t, "invalid_input", exited.ErrorClass)
	assert.Empty(t, exited.Error, "the plugin said it on stderr")
	assert.NotNil(t, errorObject(cmd, Hint(errPluginStopped, "deal stopped before it finished (signal: killed)")))
	notStarted := errors.Join(Hint(errPluginStopped, "plugin deal could not be started"), errPluginNotStarted, os.ErrNotExist)
	assert.NotNil(t, errorObject(cmd, notStarted))

	canary := &cobra.Command{Use: "canary", Annotations: map[string]string{NarrationExempt: "true"}}
	watch := &cobra.Command{Use: "watch"}
	canary.AddCommand(watch)
	assert.Nil(t, errorObject(watch, ErrAlarm))
}

// The counted stdout hands a plugin the file itself, so it is not put
// behind a pipe.
func TestAPluginGetsTheRealStdout(t *testing.T) {
	assert.Same(t, os.Stdout, stdoutFile(Stdout{File: os.Stdout}))
	var buf bytes.Buffer
	assert.Same(t, &buf, stdoutFile(&buf))
}

func TestAVerifyResultSaysWhatItFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		key  string
		exit error
	}{
		{nil, "say.verify.unchanged", nil},
		{ErrPartial, "say.verify.unable", ErrPartial},
		{ErrBundleInvalid, "say.verify.changed", ErrBundleInvalid},
		{ErrHistoryNotAccepted, "say.verify.history_not_accepted", ErrHistoryNotAccepted},
		{ErrHistoryAnswersNoRequest, "say.verify.history_answers_no_request", ErrHistoryAnswersNoRequest},
	} {
		cmd := NarrateByOutcome(&cobra.Command{Use: "verify", SilenceErrors: true, SilenceUsage: true, RunE: func(c *cobra.Command, _ []string) error {
			// Members in their own order, as verify --history writes them.
			_, err := c.OutOrStdout().Write([]byte(`{"spec_version":"capsule-cli-result/v1","z":1,"a":2}` + "\n"))
			require.NoError(t, err)
			return tc.exit
		}}, verifyNarration)
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs(nil)
		err := cmd.Execute()
		assert.ErrorIs(t, err, tc.err)
		assert.True(t, strings.HasPrefix(buf.String(), `{"spec_version":"capsule-cli-result/v1","z":1,"a":2,"voice":"report"`), buf.String())
		var obj map[string]any
		require.NoError(t, json.Unmarshal(buf.Bytes(), &obj))
		assert.Equal(t, BuiltinWording().Entries[tc.key], obj["say"])
	}
	// Text is passed through untouched.
	cmd := NarrateByOutcome(&cobra.Command{Use: "t", RunE: func(c *cobra.Command, _ []string) error {
		_, err := c.OutOrStdout().Write([]byte("a table\n"))
		return err
	}}, verifyNarration)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	require.NoError(t, cmd.Execute())
	assert.Equal(t, "a table\n", buf.String())
}

func TestDoctorSpeaksOnlyWhenSomethingNeedsFixing(t *testing.T) {
	cmd := &cobra.Command{Use: "doctor"}
	assert.Equal(t, VoiceSilent, doctorNarration(cmd, map[string]any{"profile": map[string]any{"present": true}}, nil).Voice)
	one := doctorNarration(cmd, map[string]any{"profile": map[string]any{"wording": map[string]any{"issue": "x"}}}, nil)
	assert.Equal(t, VoiceLine, one.Voice)
	assert.Equal(t, BuiltinWording().Entries["say.doctor.issues.one"], one.Say)
	two := doctorNarration(cmd, map[string]any{"install_check": map[string]any{"issues": []any{"a", "b"}}}, nil)
	assert.Equal(t, "Setup check found 2 problems.", two.Say)
}

// A card renders as the lines the user reads, labels kept apart.
func TestACardRendersAsItsLines(t *testing.T) {
	w := BuiltinWording()
	text := AskText(w, Ask{Tag: "PAUSED FOR YOU", Question: "Raise your limit?", Why: []string{"first payment"},
		Reply: "words", Options: []AskOption{{Label: "Hold", Choice: "hold"}}})
	assert.Equal(t, "PAUSED FOR YOU\nRaise your limit?\nWhy I'm asking: first payment.\n"+w.Entries["card.reply.words"], text)
	assert.NotContains(t, text, "Hold")
}

// Several reasons read as several sentences; the card's own Why is untouched.
func TestACardSaysSeveralReasonsApart(t *testing.T) {
	w := BuiltinWording()
	inline := Wording{Entries: map[string]string{"card.why.label": "Because {why}, I need your OK."}}
	for name, tc := range map[string]struct {
		w    Wording
		key  string
		why  []string
		want string
	}{
		"one":                   {w: w, why: []string{"it needs approval."}, want: "Why I'm asking: it needs approval."},
		"one, unpunctuated":     {w: w, why: []string{"first payment"}, want: "Why I'm asking: first payment."},
		"several":               {w: w, why: []string{"it's over your limit", "I have no record that you named desk lamp"}, want: "Why I'm asking: it's over your limit. I have no record that you named desk lamp."},
		"already punctuated":    {w: w, why: []string{"this needs approval.", "is it you?"}, want: "Why I'm asking: this needs approval. Is it you?"},
		"ends in a stop":        {w: w, why: []string{"really!", "this needs approval."}, want: "Why I'm asking: really! This needs approval."},
		"quoted end":            {w: w, why: []string{"they asked “is it you?”"}, want: "Why I'm asking: they asked “is it you?”"},
		"cut short":             {w: w, why: []string{"the checker said…", "(it is new)"}, want: "Why I'm asking: the checker said… (It is new)."},
		"cut short in brackets": {w: w, why: []string{"it's not what you asked for (this is Funny Otter…)", "I picked size small"}, want: "Why I'm asking: it's not what you asked for (this is Funny Otter…). I picked size small."},
		"cut short, last":       {w: w, why: []string{"it is new", "it is not it (Otter…)"}, want: "Why I'm asking: it is new. It is not it (Otter…)."},
		"cut short, bracketed":  {w: w, why: []string{"(the checker said…)", "it is new"}, want: "Why I'm asking: (the checker said…). It is new."},
		"full-width brackets":   {w: w, why: []string{"不是你要的（水獭…）", "it is new"}, want: "Why I'm asking: 不是你要的（水獭…）. It is new."},
		"quoted after bracket":  {w: w, why: []string{"they said “it (Otter…)” ", "it is new"}, want: "Why I'm asking: they said “it (Otter…)”. It is new."},
		"cut short in quotes":   {w: w, why: []string{"they said “the checker said…”", "it is new"}, want: "Why I'm asking: they said “the checker said…” It is new."},
		"quoted start":          {w: w, why: []string{"it is new", "“seller protection” is off"}, want: "Why I'm asking: it is new. “Seller protection” is off."},
		"names keep case":       {w: w, why: []string{"it is new", "iPhone is not what you asked for", "lamp.example is very new"}, want: "Why I'm asking: it is new. iPhone is not what you asked for. lamp.example is very new."},
		"mid-sentence pack":     {w: inline, why: []string{"it is new", "it is large"}, want: "Because it is new; it is large, I need your OK."},
	} {
		t.Run(name, func(t *testing.T) {
			before := slices.Clone(tc.why)
			assert.Equal(t, tc.want, AskText(tc.w, Ask{Why: tc.why, WhyKey: tc.key}))
			assert.Equal(t, before, tc.why)
		})
	}
	stopped := Wording{Entries: map[string]string{"card.why.label_stopped": "Why I stopped: {why}."}}
	assert.Equal(t, "Why I stopped: your rules don't allow this. They asked for a code.",
		AskText(stopped, Ask{Why: []string{"your rules don't allow this", "they asked for a code"}, WhyKey: "card.why.label_stopped"}))
}

// The keys are listed once, sorted, so the pack reads in order.
func TestThePackIsSorted(t *testing.T) {
	var doc struct {
		Entries json.RawMessage `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(BuiltinWordingBytes(), &doc))
	keys := regexp.MustCompile(`"([^"]+)":`).FindAllStringSubmatch(string(doc.Entries), -1)
	var names []string
	for _, k := range keys {
		names = append(names, k[1])
	}
	assert.True(t, sort.StringsAreSorted(names))
}

// A profile pins its pack with profile update --wording, and doctor names a
// pinned pack that can no longer be used.
func TestDoctorNamesAPinnedPackItCannotUse(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, e := invoke(t, "", "profile", "create", "--name", "one", "--type", "mysql", "--mysql-host", "localhost", "--mysql-database", "local", "--mysql-tls", "false", "--log-id", "log-a")
	require.NoError(t, e)
	pack := writePack(t, nil, func(e map[string]string) { e["say.verify.unchanged"] = "Product words." })
	out, e := invoke(t, "", "profile", "update", "--profile", "one", "--wording", pack)
	require.NoError(t, e, out)
	p, e := LoadProfile("one")
	require.NoError(t, e)
	assert.Equal(t, pack, p.Wording.Path)

	out, e = invoke(t, "", "--profile", "one", "doctor")
	require.NoError(t, e, out)
	var report map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	assert.Equal(t, "pinned", report["profile"].(map[string]any)["wording"].(map[string]any)["used"])
	assert.Equal(t, VoiceSilent, report["voice"])

	require.NoError(t, os.WriteFile(pack, []byte(`{}`), 0o600))
	out, e = invoke(t, "", "--profile", "one", "doctor")
	require.NoError(t, e, out)
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	wording := report["profile"].(map[string]any)["wording"].(map[string]any)
	assert.Equal(t, "built-in", wording["used"])
	assert.Contains(t, wording["issue"], "changed since it was pinned")
	assert.Equal(t, VoiceLine, report["voice"])
	assert.Equal(t, BuiltinWording().Entries["say.doctor.issues.one"], report["say"])

	out, e = invoke(t, "", "profile", "update", "--profile", "one", "--wording", "")
	require.NoError(t, e, out)
	p, e = LoadProfile("one")
	require.NoError(t, e)
	assert.Equal(t, ProfileWording{}, p.Wording)
}

// The whole path a main takes: what the command printed is counted, and a
// failure gets an error object only when nothing was printed.
func TestRunWritesOneObjectAtMost(t *testing.T) {
	run := func(t *testing.T, body func(c *cobra.Command) error) (string, string, int) {
		t.Helper()
		root := &cobra.Command{Use: "capsulectl", SilenceErrors: true, SilenceUsage: true}
		root.PersistentFlags().String("profile", "", "")
		root.AddCommand(&cobra.Command{Use: "x", RunE: func(c *cobra.Command, _ []string) error { return body(c) }})
		root.SetArgs([]string{"x"})
		stdout, err := os.CreateTemp(t.TempDir(), "stdout")
		require.NoError(t, err)
		var stderr bytes.Buffer
		code := runTo(t.Context(), root, "capsulectl", stdout, &stderr)
		raw, err := os.ReadFile(stdout.Name())
		require.NoError(t, err)
		return string(raw), stderr.String(), code
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	out, errLine, code := run(t, func(*cobra.Command) error { return InputError("--deal is required") })
	assert.Equal(t, 2, code)
	assert.Equal(t, "capsulectl: --deal is required\n", errLine)
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &obj), out)
	assert.Equal(t, "error", obj["voice"])

	out, _, code = run(t, func(c *cobra.Command) error {
		require.NoError(t, Output(c, map[string]any{"verified": false}))
		return ErrPartial
	})
	assert.Equal(t, 3, code)
	assert.Equal(t, 1, strings.Count(out, "\n"), "the result alone: %s", out)
	assert.NotContains(t, out, `"voice":"error"`)

	out, _, _ = run(t, func(c *cobra.Command) error {
		_, err := c.OutOrStdout().Write([]byte("a text report\n"))
		require.NoError(t, err)
		return Summary(errors.New("document does not satisfy the schema"))
	})
	assert.Equal(t, "a text report\n", out)

	out, _, code = run(t, func(*cobra.Command) error { return &PluginExit{Code: 5} })
	assert.Equal(t, 5, code)
	obj = nil
	require.NoError(t, json.Unmarshal([]byte(out), &obj), out)
	assert.Equal(t, "conflict", obj["error_class"], "a plugin that failed without a word gets the core's object")

	out, _, code = run(t, func(*cobra.Command) error {
		outputWritten.Add(1) // what pluginStdout counts when the plugin spoke
		return &PluginExit{Code: 5}
	})
	assert.Equal(t, 5, code)
	assert.Empty(t, out, "a plugin that spoke is not spoken for again")
}

// When the pinned pack cannot be used, every result the built-in pack
// speaks says so, an error and a verify report among them.
func TestEveryFallbackIsMarked(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, e := invoke(t, "", "profile", "create", "--name", "one", "--type", "mysql", "--mysql-host", "localhost", "--mysql-database", "local", "--mysql-tls", "false", "--log-id", "log-a")
	require.NoError(t, e)
	pack := writePack(t, nil, func(map[string]string) {})
	_, e = invoke(t, "", "profile", "update", "--profile", "one", "--wording", pack)
	require.NoError(t, e)
	require.NoError(t, os.Remove(pack))

	cmd := &cobra.Command{Use: "check"}
	cmd.Flags().String("profile", "one", "")
	assert.Equal(t, "built-in", errorObject(cmd, InputError("x")).Wording)
	assert.Equal(t, "built-in", verifyNarration(cmd, nil, nil).Wording)
	assert.Equal(t, "", verifyNarration(&cobra.Command{Use: "verify"}, nil, nil).Wording, "no profile: the built-in pack is the one in use")
}

// The narration merged into a result and the error object leave a command hint
// unescaped too.
func TestNarrationAndErrorObjectLeaveHintsUnescaped(t *testing.T) {
	say := "add it with --trusted-cose-key <hex COSE_Key>"
	cmd := NarrateByOutcome(&cobra.Command{Use: "t", RunE: func(c *cobra.Command, _ []string) error {
		return Output(c, map[string]any{"sequence": uint64(9007199254740993)})
	}}, func(*cobra.Command, map[string]any, error) Narration { return Narration{Say: say} })
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	require.NoError(t, cmd.Execute())
	assert.Contains(t, buf.String(), `"say":"`+say+`"`)
	assert.Contains(t, buf.String(), `"sequence":9007199254740993`)

	outputWritten.Store(0)
	var stdout, stderr bytes.Buffer
	hint := "add its public key with `capsulectl profile update --checkpoint-trusted-key <64-hex key>`"
	exitTo(&stdout, &stderr, &cobra.Command{Use: "x"}, InputError(hint), "capsulectl")
	assert.Contains(t, stdout.String(), "<64-hex key>")
	assert.Contains(t, stderr.String(), "<64-hex key>")
}

// At a terminal a failure is its one line; a pipe or a file gets the error
// object as before, and the exit code is the same (#1471).
func TestATerminalGetsTheErrorLineOnly(t *testing.T) {
	run := func(atTerminal bool) (int, string, string) {
		f, err := os.CreateTemp(t.TempDir(), "stdout")
		require.NoError(t, err)
		defer f.Close()
		root := &cobra.Command{Use: "capsulectl", SilenceErrors: true, SilenceUsage: true}
		root.AddCommand(&cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { return InputError("no such thing") }})
		root.SetArgs([]string{"x"})
		var stderr bytes.Buffer
		code := runTo(context.WithValue(t.Context(), terminalKey{}, atTerminal), root, "capsulectl", f, &stderr)
		out, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return code, string(out), stderr.String()
	}
	pipeCode, piped, pipeErr := run(false)
	code, printed, line := run(true)
	assert.Equal(t, pipeCode, code)
	assert.Contains(t, piped, `"error_class"`)
	assert.Empty(t, printed)
	assert.Equal(t, pipeErr, line)
	assert.Contains(t, line, "capsulectl: no such thing")
}

// A result a command already printed is still written when it then fails, at
// a terminal too.
func TestATerminalStillGetsAPrintedResult(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	defer f.Close()
	root := &cobra.Command{Use: "capsulectl", SilenceErrors: true, SilenceUsage: true}
	root.AddCommand(&cobra.Command{Use: "x", RunE: func(c *cobra.Command, _ []string) error {
		if err := Output(c, map[string]any{"a": 1}); err != nil {
			return err
		}
		return InputError("no such thing")
	}})
	root.SetArgs([]string{"x"})
	var stderr bytes.Buffer
	runTo(context.WithValue(t.Context(), terminalKey{}, true), root, "capsulectl", f, &stderr)
	out, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	// In its plain form, with why it then failed (capsule-evidence#1503).
	assert.Contains(t, string(out), "a: 1\n")
	assert.Contains(t, string(out), "reason: ")
}

// Only the number 0 reads as an empty log: a missing entries, another type or
// an integer zero keeps the line for a log with no checkpoint.
func TestOnlyTheNumberZeroReadsAsAnEmptyLog(t *testing.T) {
	for name, c := range map[string]struct {
		result map[string]any
		want   string
	}{
		"missing":      {map[string]any{}, "say.verify.no_checkpoint"},
		"null":         {map[string]any{"entries": nil}, "say.verify.no_checkpoint"},
		"a string":     {map[string]any{"entries": "0"}, "say.verify.no_checkpoint"},
		"an int":       {map[string]any{"entries": int(0)}, "say.verify.no_checkpoint"},
		"the number 0": {map[string]any{"entries": float64(0)}, "say.verify.empty"},
	} {
		c.result["checkpoint"] = noCheckpoint
		key, _ := verifyKey(c.result["checkpoint"], c.result["entries"], nil)
		assert.Equal(t, c.want, key, name)
	}
}
