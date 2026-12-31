// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
)

// answeringDeal installs a capsulectl-deal that answers every verify with report
// and exit, and keeps the arguments and the file it was given.
func answeringDeal(t *testing.T, report string, exit int) (seen string) {
	t.Helper()
	root := pluginRoot(t)
	seen = t.TempDir()
	body := `#!/bin/sh
if [ "$1" = "cli-plugin-metadata" ]; then
  echo '{"name":"deal","vendor":"Example","version":"1.0.0","plugin_api":"cli-plugin/v1","subcommands":["report"]}'
  exit 0
fi
echo "$*" > '` + seen + `/args'
echo "$CAPSULECTL_VERIFY_FORWARDED" > '` + seen + `/forwarded'
for a in "$@"; do case $a in --bundle=*) cp "${a#--bundle=}" '` + seen + `/bundle'; echo "read ${a#--bundle=}" >&2;; esac; done
cat <<'JSON'
` + report + `
JSON
exit ` + string(rune('0'+exit)) + `
`
	writeLauncher(t, root, "capsulectl-deal", body, 0o755)
	return seen
}

func dealFile(t *testing.T, extensions ...string) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	return producedBundle(t, func(v map[string]interface{}) {
		members := map[string]interface{}{}
		for _, kind := range extensions {
			members[kind] = map[string]interface{}{}
		}
		v["extensions"] = members
	})
}

const dealPassed = `{"verdict":"VALID","spec_version":"capsule-cli-result/v1","voice":"report","say":"Not checked: x-deal-report/v0","not_read":[{"kind":"x-deal-report/v0"}],"extensions":[{"kind":"x-deal-report/v0","status":"uninterpreted"},{"kind":"x-deal-v1","status":"pass","read_by":"capsulectl-deal","checked_parts":["x-deal-report/v0"]}]}`

// A file whose every part the plugin reports checked reads as a clean pass,
// and the plugin judged the bytes the core read.
func TestVerifyBundleHandsADealFileToThePlugin(t *testing.T) {
	path := dealFile(t, "x-deal-v1", "x-deal-report/v0")
	seen := answeringDeal(t, dealPassed, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 0, code, out+errOut)
	result := decodeResult(t, out)
	assert.Equal(t, "VALID", result["verdict"])
	assert.NotContains(t, result, "not_read")
	assert.Equal(t, "Checked: unchanged since it was locked.", result["say"])

	given, err := os.ReadFile(filepath.Join(seen, "bundle"))
	require.NoError(t, err)
	want, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(given))
	assert.Contains(t, errOut, "read "+path, "the copy's path is named as the caller's")
	forwarded, err := os.ReadFile(filepath.Join(seen, "forwarded"))
	require.NoError(t, err)
	assert.Equal(t, "1\n", string(forwarded), "the plugin is told it was handed the file")
}

// A part no one checked is never a pass: an old plugin, which does not say what
// it checked, and a part the plugin leaves out, in this file or a nested one.
func TestVerifyBundleChecksInPartWhatNoOneChecked(t *testing.T) {
	for name, report := range map[string]struct {
		report string
		kinds  []string
	}{
		"an old plugin": {`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","read_by":"capsulectl-deal"},{"kind":"x-deal-report/v0","status":"uninterpreted"}]}`,
			[]string{"x-deal-report/v0", "x-deal-v1"}},
		"no entry at all": {`{"verdict":"VALID"}`,
			[]string{"x-deal-report/v0", "x-deal-v1"}},
		"a part left out": {`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","read_by":"capsulectl-deal","checked_parts":[]},{"kind":"x-deal-report/v0","status":"uninterpreted"}]}`,
			[]string{"x-deal-report/v0"}},
		"an entry that did not pass": {`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"fail","read_by":"capsulectl-deal","checked_parts":["x-deal-report/v0"]}]}`,
			[]string{"x-deal-report/v0", "x-deal-v1"}},
		"another reader's entry": {`{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","read_by":"other","checked_parts":["x-deal-report/v0"]}]}`,
			[]string{"x-deal-report/v0", "x-deal-v1"}},
		"a nested part": {`{"verdict":"VALID","extensions":[{"kind":"composed/v1","status":"pass","composed":{"members":[{"bundle":{"extensions":[{"kind":"x-other/1","status":"uninterpreted"}]}}]}},{"kind":"x-deal-sale/v0","status":"pass","read_by":"capsulectl-deal","checked_parts":[],"unchecked_parts":["x-deal-seller/v0"]}]}`,
			[]string{"x-deal-report/v0", "x-deal-v1", "x-deal-seller/v0", "x-other/1"}},
	} {
		path := dealFile(t, "x-deal-v1", "x-deal-report/v0")
		answeringDeal(t, report.report, 0)
		code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
		require.Equal(t, 11, code, name+out+errOut)
		result := decodeResult(t, out)
		assert.Equal(t, "INCOMPLETE", result["verdict"], name)
		var named []string
		for _, part := range result["not_read"].([]any) {
			named = append(named, part.(map[string]any)["kind"].(string))
		}
		assert.Equal(t, report.kinds, named, name)
		assert.Contains(t, result["say"], "Checked in part: ", name)
		assert.Contains(t, errOut, "checked in part: ", name)
	}
}

// The plugin's failure is the command's, byte for byte but for the path.
func TestVerifyBundlePassesThePluginsFailureOn(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	answeringDeal(t, `{"verdict":"INVALID","voice":"report","say":"changed"}`, 1)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 1, code, out+errOut)
	assert.Equal(t, `{"verdict":"INVALID","voice":"report","say":"changed"}`+"\n", out)
}

// A History card's block is the plugin's to check: a changed one fails there
// and the file is INVALID; an unchanged one the plugin reads in part, so the
// file is never a whole pass.
func TestVerifyBundleHandsAHistoryCardOn(t *testing.T) {
	const block = "x-standard-history/v0"
	const receipt = "x-standard-history-anchor-witness/v0"
	for name, c := range map[string]struct {
		report  string
		exit    int
		verdict string
		want    int
	}{
		"changed":   {`{"verdict":"INVALID","spec_version":"capsule-cli-result/v1","extensions":[{"kind":"` + block + `","status":"fail","read_by":"capsulectl-deal","checked_parts":[]}]}`, 1, "INVALID", 1},
		"unchanged": {`{"verdict":"VALID","spec_version":"capsule-cli-result/v1","extensions":[{"kind":"` + block + `","status":"uninterpreted","read_by":"capsulectl-deal","checked_parts":[]},{"kind":"` + receipt + `","status":"uninterpreted"}]}`, 0, "INCOMPLETE", 11},
	} {
		t.Run(name, func(t *testing.T) {
			path := dealFile(t, block, receipt)
			seen := answeringDeal(t, c.report, c.exit)
			code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
			require.Equal(t, c.want, code, out+errOut)
			assert.FileExists(t, filepath.Join(seen, "args"), "the plugin was asked")
			assert.Equal(t, c.verdict, decodeResult(t, out)["verdict"])
		})
	}
}

// Without the plugin, or for a kind no plugin reads, the core says what it
// checked and how to check the rest; nothing the file says runs a program.
func TestVerifyBundleChecksInPartWithoutThePlugin(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	pluginRoot(t)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.Equal(t, "INCOMPLETE", decodeResult(t, out)["verdict"])
	assert.Contains(t, errOut, "capsulectl plugin install ./capsulectl-deal")

	path = dealFile(t, "x-deal-v1", "x-vendor/1")
	seen := answeringDeal(t, dealPassed, 0)
	code, out, errOut = runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// A plugin's verb reads the file itself and never runs a plugin.
func TestVerifyBundleFileWithRunsNoPlugin(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	seen := answeringDeal(t, dealPassed, 0)
	cmd := NewCommand()
	cmd.SetOut(io.Discard)
	require.NoError(t, VerifyBundleFileWith(cmd, path, nil))
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// A plugin that answers nothing readable is an error, never a pass.
func TestVerifyBundleRefusesAPluginThatReportsNothing(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	answeringDeal(t, `not JSON`, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	assert.NotZero(t, code, out+errOut)
	var result map[string]any
	if json.Unmarshal([]byte(out), &result) == nil {
		assert.NotEqual(t, "VALID", result["verdict"])
	}
}

// A file the core itself fails stays failed: no plugin is asked.
func TestVerifyBundleHandsNoFailedFileOn(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{"x-deal-v1": map[string]interface{}{}}
		v["records"].([]interface{})[0].(map[string]interface{})["operator"] = "someone else"
	})
	seen := answeringDeal(t, dealPassed, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 1, code, out+errOut)
	assert.Equal(t, "INVALID", decodeResult(t, out)["verdict"])
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// An old plugin's answer says to update it, and ordinary contents that match
// their record keep a passing file passing while replaced ones do not.
func TestVerifyBundleSaysWhatToDoNext(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	answeringDeal(t, `{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","read_by":"capsulectl-deal"}]}`, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.Equal(t, "Checked in part: x-deal-v1 not checked. Update the capsulectl-deal plugin to the one from actionstate 0.54.0 or newer", decodeResult(t, out)["say"])
}

func contentsChecked(raw []byte, report partReport) map[string]bool {
	core, _ := coreChecked(raw, report)
	return core
}

func TestContentsMatchTheirRecord(t *testing.T) {
	data := []byte(`{}`)
	sum := sha256.Sum256(data)
	digest, encoded := hex.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(data)
	bundle := func(named, content string) map[string]any {
		return map[string]any{"records": []any{map[string]any{"d": named}}, "extensions": map[string]any{"x/payloads": map[string]any{digest: content}}}
	}
	for name, one := range map[string]struct {
		value map[string]any
		want  bool
	}{
		"as recorded": {bundle(digest, encoded), true},
		"replaced":    {bundle(digest, "e30A"), false},
		"not named":   {bundle("another", encoded), false},
		"in a member": {map[string]any{"extensions": map[string]any{"composed/v1": map[string]any{"members": []any{map[string]any{"bundle": bundle(digest, "e30A")}}}}}, false},
	} {
		assert.Equal(t, one.want, contentsChecked(mustMarshal(t, one.value), partReport{})["x/payloads"], name)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// A composed member is compared with the same member: a report that accounts
// for one and leaves the other out does not pass.
func TestCoverageComparesMemberWithMember(t *testing.T) {
	member := `{"bundle":{"extensions":[{"kind":"x/1","status":"uninterpreted"}]}}`
	read := `{"bundle":{"extensions":[{"kind":"x/1","status":"pass","read_by":"r","checked_parts":[]}]}}`
	report := func(members string) partReport {
		var r partReport
		require.NoError(t, json.Unmarshal([]byte(`{"extensions":[{"kind":"composed/v1","status":"pass","composed":{"members":[`+members+`]}}]}`), &r))
		return r
	}
	found := report(member + "," + member)
	assert.Empty(t, coverage{by: "r"}.unchecked(found, report(read+","+read)))
	assert.Equal(t, []string{"x/1"}, coverage{by: "r"}.unchecked(found, report(read)))
	assert.Equal(t, []string{"x/1"}, coverage{by: "r"}.unchecked(found, report(read+`,{"bundle":{}}`)))
}

// Member names are read exactly, as the verifier reads them: a second member
// that differs only in case changes nothing.
func TestContentsReadMembersByTheirExactNames(t *testing.T) {
	sum := sha256.Sum256([]byte(`{}`))
	digest := hex.EncodeToString(sum[:])
	raw := `{"records":[],"Records":[{"d":"` + digest + `"}],"extensions":{"x/payloads":{"` + digest + `":"e30"}},"Extensions":{}}`
	assert.False(t, contentsChecked([]byte(raw), partReport{})["x/payloads"])
	bad := `{"records":[],"extensions":{"x/payloads":{"` + digest + `":"e30"}}}`
	composed := `{"extensions":{"composed/v1":{"members":[{"bundle":` + bad + `,"Bundle":{}}],"Members":[]}}}`
	good, seen := contentsChecked([]byte(composed), partReport{})["x/payloads"]
	assert.True(t, seen && !good, "the member the verifier reads is the one matched")
}

// What the core could not establish stays so: no plugin is asked, and nothing
// it would say can make a pass of it.
func TestVerifyBundleHandsNoIncompleteFileOn(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{"x-deal-v1": map[string]interface{}{}}
		delete(v, "checkpoint")
	})
	seen := answeringDeal(t, dealPassed, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.NotZero(t, code, out+errOut)
	assert.NotEqual(t, "VALID", decodeResult(t, out)["verdict"])
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// A core the plugin calls back hands nothing on, and still is no pass.
func TestVerifyBundleInsideAPluginRunsNoPlugin(t *testing.T) {
	path := dealFile(t, "x-deal-v1")
	seen := answeringDeal(t, dealPassed, 0)
	t.Setenv(forwardedEnv, "1")
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// Carried contents the core checked are not named as unread.
func TestVerifyBundleNamesNoCheckedContentsAsUnread(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	sum := sha256.Sum256([]byte(`{}`))
	digest := hex.EncodeToString(sum[:])
	value := map[string]any{"records": []any{map[string]any{"d": digest}}, "extensions": map[string]any{"x/payloads": map[string]any{digest: "e30"}}}
	assert.True(t, contentsChecked(mustMarshal(t, value), partReport{})["x/payloads"])
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", producedBundle(t, nil))
	require.Equal(t, 0, code, out+errOut)
	assert.NotContains(t, decodeResult(t, out), "not_read")
}

// A digest only a superseded or escaped member would show does not count: the
// records matched are the ones the check read.
func TestVerifyBundleMatchesContentsAgainstTheRecordsItRead(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	sum := sha256.Sum256([]byte(`{}`))
	digest := hex.EncodeToString(sum[:])
	raw, err := os.ReadFile(producedBundle(t, func(v map[string]interface{}) {
		v["extensions"] = map[string]interface{}{"x/payloads": map[string]interface{}{digest: "e30"}}
	}))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "doubled.json")
	require.NoError(t, os.WriteFile(path, append([]byte(`{"records":["`+digest+`"],`), raw[1:]...), 0o600))
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.NotZero(t, code, out+errOut)
}

// A bundle with real carried contents reads as checked: neither not_read nor
// the line names them.
func TestVerifyBundleReadsARealBundlesContentsAsChecked(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", filepath.Join("testdata", "bundle-leaf-formats", "new-log.json"))
	require.Equal(t, 0, code, out+errOut)
	result := decodeResult(t, out)
	assert.NotContains(t, result, "not_read")
	assert.NotContains(t, result["say"], "Not checked")
}

// A digest a disclosed record header names counts once the report has matched
// that disclosure against its record, and not before: go/store's bundles name
// their contents only there.
func TestContentsNamedByAMatchedDisclosure(t *testing.T) {
	sum := sha256.Sum256([]byte(`{}`))
	digest := hex.EncodeToString(sum[:])
	raw := mustMarshal(t, map[string]any{"records": []any{}, "disclosures": map[string]any{"c": map[string]any{"agent_input": map[string]any{"d": digest}}},
		"extensions": map[string]any{"x/payloads": map[string]any{digest: "e30"}}})
	for status, want := range map[string]bool{"disclosure_match": true, "withheld": false, "disclosure_mismatch": false} {
		report := partReport{Disclosures: []disclosedMember{{CapsuleID: "c", Member: "agent_input", Status: status}}}
		assert.Equal(t, want, contentsChecked(raw, report)["x/payloads"], status)
	}
}

// A good bundle written by go/store reads as checked.
func TestVerifyBundleReadsAStoreBundlesContentsAsChecked(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", filepath.Join("..", "..", "go", "store", "testdata", "earlier-form", "v0.15.0", "bundle.json"))
	require.Equal(t, 0, code, out+errOut)
}

// A member without a bundle does not shift the members after it off their
// reports.
func TestContentsOfAMemberAfterAnAbsentOne(t *testing.T) {
	sum := sha256.Sum256([]byte(`{}`))
	digest := hex.EncodeToString(sum[:])
	member := map[string]any{"records": []any{}, "disclosures": map[string]any{"c": map[string]any{"agent_input": digest}},
		"extensions": map[string]any{"x/payloads": map[string]any{digest: "e30"}}}
	raw := mustMarshal(t, map[string]any{"extensions": map[string]any{"composed/v1": map[string]any{"members": []any{map[string]any{}, map[string]any{"bundle": member}}}}})
	var report partReport
	require.NoError(t, json.Unmarshal([]byte(`{"extensions":[{"kind":"composed/v1","composed":{"members":[{},{"bundle":{"disclosures":[{"capsule_id":"c","member":"agent_input","status":"disclosure_match"}]}}]}}]}`), &report))
	assert.True(t, contentsChecked(raw, report)["x/payloads"])
}

// A part a person could not place by its kind is named in plain words.
func TestCheckedInPartNamesAReportsFigures(t *testing.T) {
	path := dealFile(t, "contract-report/v1", "x/subject", "x-vendor/1")
	pluginRoot(t)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.Equal(t, "Checked in part: the figures in this report (contract-report/v1), x-vendor/1, that this file holds every record about its subject (x/subject) not checked.", decodeResult(t, out)["say"])
}

// A file stating it holds every record about its subject passes when it does,
// and fails when the records show it does not.
func TestVerifyBundleChecksASubjectStatement(t *testing.T) {
	cases := map[string]struct {
		code    int
		verdict string
	}{"full-field.json": {0, "VALID"}, "full-field-omits-member.json": {1, "INVALID"}}
	for name, want := range cases {
		path := filepath.Join("..", "..", "go", "store", "testdata", "subject", name)
		code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
		require.Equal(t, want.code, code, name+errOut)
		result := decodeResult(t, out)
		assert.Equal(t, want.verdict, result["verdict"], name)
		if want.code != 0 {
			assert.Contains(t, result["say"], "about its subject does not agree", name)
			assert.NotContains(t, result["say"], "changed", name)
			assert.NotContains(t, strings.ToLower(result["say"].(string)), "not checked", name)
		}
	}
}

func subjectVectorFile(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "go", "store", "testdata", "subject", name))
	require.NoError(t, err)
	var value map[string]any
	require.NoError(t, json.Unmarshal(raw, &value))
	return value
}

// A false subject statement fails in a composed member too; over a bundle that
// does not verify on its own it is neither passed nor failed.
func TestSubjectStatementInAMemberAndWithoutItsPrerequisite(t *testing.T) {
	short := subjectVectorFile(t, "full-field-omits-member.json")
	composed := map[string]any{"extensions": map[string]any{aacbundle.ComposedKind: map[string]any{
		"members": []any{map[string]any{"bundle": short}},
	}}}
	_, failed := coreChecked(mustMarshal(t, composed), partReport{})
	assert.True(t, failed)

	delete(short, "checkpoint")
	core, failed := coreChecked(mustMarshal(t, short), partReport{})
	assert.False(t, failed)
	exts, ok := short["extensions"].(map[string]any)
	require.True(t, ok)
	for kind := range exts {
		if strings.HasSuffix(kind, subjectSuffix) {
			assert.False(t, core[kind], kind)
		}
	}
}

// A deal file whose subject statement is false is not handed to the plugin.
func TestVerifyBundleHandsNoFalseSubjectStatementOn(t *testing.T) {
	value := subjectVectorFile(t, "full-field-omits-member.json")
	exts, ok := value["extensions"].(map[string]any)
	require.True(t, ok)
	exts["x-deal-v1"] = map[string]any{}
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, mustMarshal(t, value), 0o600))
	seen := answeringDeal(t, dealPassed, 0)
	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 1, code, out+errOut)
	assert.NoFileExists(t, filepath.Join(seen, "args"))
}

// The hand-off is a plugin command, so a saved answer about an open folder
// holds for it too (#1633).
func TestVerifyBundleHandOffFollowsTheFolderAnswer(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := dealFile(t, "x-deal-v1")
	home, root, marker := loosened(t)
	const passed = `{"verdict":"VALID","extensions":[{"kind":"x-deal-v1","status":"pass","read_by":"capsulectl-deal","checked_parts":[]}]}`
	launcher := "#!/bin/sh\n" +
		`if [ "$1" = cli-plugin-metadata ]; then echo '{"name":"deal","vendor":"t","version":"1","plugin_api":"cli-plugin/v1"}'; exit 0; fi` +
		"\necho ran >> " + marker + "\necho '" + passed + "'\n"
	require.NoError(t, os.WriteFile(filepath.Join(root, "capsulectl-deal"), []byte(launcher), 0o755))

	code, out, errOut := runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.Contains(t, decodeResult(t, out)["say"], "capsulectl plugin folders --allow "+home)
	assert.False(t, ran(marker))

	answer(t, "--deny", home)
	code, out, errOut = runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 11, code, out+errOut)
	assert.Contains(t, decodeResult(t, out)["say"], "the person said no")
	assert.Equal(t, uint32(0o775), modeOf(t, home))
	assert.False(t, ran(marker))

	allow(t, home)
	code, out, errOut = runCapsulectl(t, "verify", "--bundle", path)
	require.Equal(t, 0, code, out+errOut)
	assert.Equal(t, "VALID", decodeResult(t, out)["verdict"])
	assert.Contains(t, errOut, closedSuffix, out)
	assert.True(t, ran(marker), out+errOut)
	assert.Equal(t, uint32(0o755), modeOf(t, home))
}
