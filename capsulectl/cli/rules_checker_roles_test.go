// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	digestA = strings.Repeat("a", 64)
	digestB = strings.Repeat("b", 64)
	digestC = strings.Repeat("c", 64)
)

// pinFile writes a --rules-checker pin file for a checker under the plugin root.
func pinFile(t *testing.T, root, body string) string {
	t.Helper()
	checker := writeLauncher(t, root, "checker", "#!/bin/sh\n", 0o755)
	path := filepath.Join(t.TempDir(), "pin.json")
	require.NoError(t, os.WriteFile(path, []byte(strings.ReplaceAll(body, "CHECKER", checker)), 0o600))
	return path
}

func TestProfileValidationRefusesBadRoleEntries(t *testing.T) {
	good := ProfileRulesRole{Pack: "asg/x", DefinitionDigest: digestA}
	for name, roles := range map[string]map[string]ProfileRulesRole{
		"unknown role":    {"broker": good},
		"empty entry":     {"buyer": {}},
		"both digests":    {"buyer": {DefinitionDigest: digestA, DefinitionDigests: []string{digestB, digestC}}},
		"bad digest":      {"buyer": {DefinitionDigest: "nope"}},
		"bad digest list": {"buyer": {DefinitionDigests: []string{digestA, "nope"}}},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := profileFixture(t)
			p.RulesChecker = ProfileRulesChecker{Command: []string{"/x"}, DefinitionDigest: digestA, Roles: roles}
			assert.Error(t, p.validate())
		})
	}
	p, _ := profileFixture(t)
	p.RulesChecker = ProfileRulesChecker{Command: []string{"/x"}, DefinitionDigest: digestB, Roles: map[string]ProfileRulesRole{"buyer": good}}
	assert.NoError(t, p.validate())
}

// Plain doctor reports each role's pin; a pack-only role shows the flat digests it keeps.
func TestDoctorReportsPerRolePins(t *testing.T) {
	root := pluginRoot(t)
	owned := ownedProfile(t, "jsonl", "ledger")
	checkerPath := writeLauncher(t, root, "checker", "#!/bin/sh\n", 0o755)
	owned.RulesChecker = ProfileRulesChecker{Command: []string{checkerPath}, DefinitionDigest: digestC, Roles: map[string]ProfileRulesRole{
		"buyer":  {Pack: "asg/everyday", DefinitionDigest: digestA},
		"seller": {Pack: "asg/seller"}}}
	require.NoError(t, SaveProfile(owned, true))

	checker := doctorReport(t, "--profile", owned.Name)["profile"].(map[string]any)["rules_checker"].(map[string]any)
	assert.NotContains(t, checker, "notice")
	roles := checker["roles"].(map[string]any)
	assert.Equal(t, []any{digestA}, roles["buyer"].(map[string]any)["definition_digests"])
	assert.Equal(t, "asg/seller", roles["seller"].(map[string]any)["pack"])
	assert.Equal(t, []any{digestC}, roles["seller"].(map[string]any)["definition_digests"])
	assert.NotContains(t, roles["seller"], "notice")
	assert.NotContains(t, checker, "missing_roles")
}

// MissingRoles names a role with no digest to check against.
func TestMissingRolesNamesARoleWithoutADigest(t *testing.T) {
	r := ProfileRulesChecker{Roles: map[string]ProfileRulesRole{"buyer": {Pack: "asg/x", DefinitionDigest: digestA}, "seller": {Pack: "asg/y"}}}
	assert.Equal(t, []string{"seller"}, r.MissingRoles())
	assert.Empty(t, ProfileRulesChecker{DefinitionDigest: digestA}.MissingRoles())
}

// Until the deal plugin checks per role, a profile holding roles without a
// flat default would run unpinned, so it does not validate (remove when
// a plugin checks per role).
func TestProfileWithRolesNeedsAFlatDefaultUntilTheDealPluginChecksPerRole(t *testing.T) {
	p, _ := profileFixture(t)
	p.RulesChecker = ProfileRulesChecker{Command: []string{"/x"}, Roles: map[string]ProfileRulesRole{"buyer": {Pack: "asg/x", DefinitionDigest: digestA}}}
	err := p.validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "until a plugin checks per role")
	p.RulesChecker.DefinitionDigest = digestB
	assert.NoError(t, p.validate())
}

// Install-check says nothing about roles for a checker pinned without them.
func TestInstallCheckIgnoresRolesWhenNoneArePinned(t *testing.T) {
	root := pluginRoot(t)
	owned := ownedProfile(t, "jsonl", "ledger")
	owned.RulesChecker = ProfileRulesChecker{Command: []string{writeLauncher(t, root, "checker", "#!/bin/sh\n", 0o755)}}
	require.NoError(t, SaveProfile(owned, true))
	check, _ := installCheckOf(t, owned.Name, t.TempDir())
	for _, issue := range check["issues"].([]any) {
		assert.NotContains(t, issue, "rules pack")
	}
}

// A hand-edited profile file with a kind the pin would refuse does not load: the stored pin
// always holds a valid kind, so a deal pack's digest is never silently kept private by a typo.
func TestAProfileWithAnUnknownRulesCheckerKindDoesNotValidate(t *testing.T) {
	p, _ := profileFixture(t)
	require.NoError(t, p.validate())
	p.RulesChecker.Kind = "deal"
	require.NoError(t, p.validate())
	for _, kind := range []string{"Deal", "deals", "share"} {
		p.RulesChecker.Kind = kind
		err := p.validate()
		require.ErrorIs(t, err, ErrInput, kind)
		assert.Contains(t, err.Error(), "rules_checker kind must be one of")
	}
}

// A pin with no kind shows and saves as it did before the kind existed: no member for it.
func TestAPinWithNoKindAddsNoMemberToTheProfileShow(t *testing.T) {
	raw, err := json.Marshal(ProfileRulesChecker{Command: []string{"/x"}, DefinitionDigest: digestA})
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Kind")
	raw, err = json.Marshal(ProfileRulesChecker{Command: []string{"/x"}, DefinitionDigest: digestA, Kind: "deal"})
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"Kind":"deal"`)
}
