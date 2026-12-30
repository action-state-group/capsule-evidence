package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-evidence/go"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// invokeApart is invoke with stdout and stderr kept apart.
func invokeApart(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	c := NewCommandFor(args)
	var out, errs bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&errs)
	c.SetArgs(args)
	require.NoError(t, c.ExecuteContext(t.Context()), errs.String())
	return out.String(), errs.String()
}

func alsoOpenedIn(t *testing.T, stdout string) []string {
	t.Helper()
	var result struct {
		AlsoOpened []string `json:"also_opened"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &result), stdout)
	return result.AlsoOpened
}

// disclose and permalink name each record other than the root whose contents
// they opened (capsule-evidence#1617).
func TestDiscloseNamesTheCitedRecordsItOpened(t *testing.T) {
	p, first := discloseFixture(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = append(p.TrustedCOSEKeys, listed)
	require.NoError(t, SaveProfile(p, true))
	request := fixtureRequest(t)
	request.Capsule.ActionID = "cites-the-first"
	request.Capsule.Chain = &emit.Chain{ParentCapsuleID: first, Relation: emit.ChainConfirms}
	target, err := OpenTarget(t.Context(), p, UsePublication)
	require.NoError(t, err)
	published, err := target.PublishWith(t.Context(), request, identity)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	out, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err, out)
	root := published.CapsuleID

	args := []string{"disclose", "--profile", p.Name, "--root", root, "--out", filepath.Join(t.TempDir(), "b.json")}
	stdout, stderr := invokeApart(t, args...)
	assert.Equal(t, []string{first}, alsoOpenedIn(t, stdout))
	assert.Contains(t, stderr, "other than the one you asked for: "+first+". To open only")
	assert.Contains(t, stderr, "--closure-depth 0")

	// Without --out stdout is the bundle alone.
	stdout, stderr = invokeApart(t, "disclose", "--profile", p.Name, "--root", root)
	assert.NotContains(t, stdout, "also_opened")
	assert.Contains(t, stderr, first)

	// Nothing is named where only the root is opened, or nothing is.
	for name, args := range map[string][]string{
		"depth 0": {"disclose", "--closure-depth", "0"},
		"bundle":  {"bundle"},
	} {
		stdout, stderr = invokeApart(t, append(args, "--profile", p.Name, "--root", root, "--out", filepath.Join(t.TempDir(), "b.json"))...)
		assert.NotContains(t, stdout, "also_opened", name)
		assert.NotContains(t, stderr, "Also opened", name)
	}
}

func TestAStoreDiscloseNamesTheCitedRecordsItOpened(t *testing.T) {
	for name, extra := range map[string][]string{
		"sealed by the caller": nil,
		"header only":          {"--counterparty", buyerKey},
	} {
		t.Run(name, func(t *testing.T) {
			r := newStoreRig(t)
			first := r.run(t, append([]string{"publish", "--request", r.request}, extra...)...)["capsule_id"].(string)
			citing := filepath.Join(r.dir, "citing.json")
			writeCitingRequest(t, citing, first)
			root := r.run(t, "publish", "--request", citing)["capsule_id"].(string)
			r.run(t, "cll", "checkpoint", "create")

			stdout, stderr := invokeApart(t, "disclose", "--profile", r.p.Name, "--root", root, "--out", filepath.Join(r.dir, "b.json"))
			assert.Equal(t, []string{first}, alsoOpenedIn(t, stdout))
			assert.Contains(t, stderr, first+". A --log store profile cannot open only one record")

			link, stderr := invokeApart(t, "permalink", "--profile", r.p.Name, "--root", root)
			assert.True(t, strings.HasPrefix(link, DefaultBundleURL), link)
			assert.Contains(t, stderr, "other than the one you asked for: "+first)
		})
	}
}

// A record its caller sealed has no disclosures entry when its original is not
// JSON: the carried payload names it.
func TestACarriedPayloadAloneCountsAsOpened(t *testing.T) {
	root, other, unopened, digest := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	record := func(id, commitment string) map[string]interface{} {
		return map[string]interface{}{"capsule_id": id, evidencestore.RecordHeaderMember: map[string]interface{}{"payload_commitments": []string{commitment}}}
	}
	opened, err := alsoOpened(map[string]interface{}{
		"root":       root,
		"records":    []interface{}{record(root, digest), record(other, digest), record(unopened, root)},
		"extensions": map[string]interface{}{evidencestore.ExtensionPayloads: map[string]interface{}{digest: "eA"}},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{other}, opened)
}

func writeCitingRequest(t *testing.T, path, cited string) {
	t.Helper()
	var request map[string]any
	require.NoError(t, json.Unmarshal(requestFixture(t), &request))
	request["capsule"].(map[string]any)["ActionID"] = "cites-another"
	request["chain"] = map[string]any{"parent_capsule_id": cited, "relation": "confirms"}
	encoded, err := json.Marshal(request)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
}

func TestTheOpenedNoticeFitsWhatWasWritten(t *testing.T) {
	ids := []string{strings.Repeat("a", 64)}
	assert.Contains(t, openedNotice(ids, false, false), "--out or --html path")
	link := openedNotice(ids, false, true)
	assert.Contains(t, link, "send that link instead")
	assert.NotContains(t, link, "--out")
}
