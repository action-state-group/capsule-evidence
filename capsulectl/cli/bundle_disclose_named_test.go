package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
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

// assertOpensOnly reads the written bundle: the cited record is carried, and
// nothing of it is disclosed.
func assertOpensOnly(t *testing.T, path, root, cited string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var view openedView
	require.NoError(t, json.Unmarshal(raw, &view))
	var carried []string
	for _, record := range view.Records {
		carried = append(carried, record.CapsuleID)
	}
	assert.Contains(t, carried, cited)
	assert.Contains(t, view.Disclosures, root)
	assert.NotContains(t, view.Disclosures, cited)
	var value map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &value))
	opened, err := alsoOpened(value, true)
	require.NoError(t, err)
	assert.Empty(t, opened)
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

	// With no depth the cited record travels closed, and stderr says so.
	closed := filepath.Join(t.TempDir(), "closed.json")
	stdout, stderr := invokeApart(t, "disclose", "--profile", p.Name, "--root", root, "--out", closed)
	assert.NotContains(t, stdout, "also_opened")
	assert.Contains(t, stderr, "Only the record you named is open. The file also holds proofs of 1 record it cites: its contents are closed, but its type and time can be seen. To open it too, run it again with --closure-depth 2.")
	assert.NotContains(t, stderr, "cannot be closed")
	assert.Contains(t, stderr, "--closure-depth 2")
	assertOpensOnly(t, closed, root, first)

	args := []string{"disclose", "--profile", p.Name, "--root", root, "--closure-depth", "2", "--out", filepath.Join(t.TempDir(), "b.json")}
	stdout, stderr = invokeApart(t, args...)
	assert.Equal(t, []string{first}, alsoOpenedIn(t, stdout))
	assert.Contains(t, stderr, "other than the one you asked for: "+first+". To open only")
	assert.Contains(t, stderr, "without --closure-depth")

	// Without --out stdout is the bundle alone.
	stdout, stderr = invokeApart(t, "disclose", "--profile", p.Name, "--root", root, "--closure-depth", "2")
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

			closed := filepath.Join(r.dir, "closed.json")
			stdout, stderr := invokeApart(t, "disclose", "--profile", r.p.Name, "--root", root, "--out", closed)
			assert.NotContains(t, stdout, "also_opened")
			assert.Contains(t, stderr, "Only the record you named is open. The file also holds proofs of 1 record it cites:")
			assertOpensOnly(t, closed, root, first)
			// A header the caller sealed into its record cannot be closed: it
			// is named before the file is sent.
			const named = "is inside the record itself and cannot be closed"
			if extra == nil {
				assert.Contains(t, stderr, "The header of "+first+" "+named)
			} else {
				assert.NotContains(t, stderr, named)
			}

			// A record that wraps a capsule is also asked for by the capsule's
			// id: the notice walks from the record the bundle names.
			if extra != nil {
				asked := wrappedCapsuleID(t, closed)
				require.NotEqual(t, root, asked)
				_, stderr = invokeApart(t, "disclose", "--profile", r.p.Name, "--root", asked, "--out", filepath.Join(r.dir, "asked.json"))
				assert.Contains(t, stderr, "Only the record you named is open.")
			}

			stdout, stderr = invokeApart(t, "disclose", "--profile", r.p.Name, "--root", root, "--closure-depth", "2", "--out", filepath.Join(r.dir, "b.json"))
			assert.Equal(t, []string{first}, alsoOpenedIn(t, stdout))
			assert.Contains(t, stderr, "without --closure-depth")
			// Keeping the cited record closed changes no verdict.
			verdict := func(path string) any {
				out, _ := invoke(t, "", "verify", "--bundle", path, "--profile", r.p.Name)
				var result map[string]any
				require.NoError(t, json.NewDecoder(strings.NewReader(out)).Decode(&result), out)
				return result["verdict"]
			}
			want := verdict(filepath.Join(r.dir, "b.json"))
			assert.Contains(t, []any{"VALID", "INCOMPLETE"}, want)
			assert.Equal(t, want, verdict(closed))

			// A link opens the named record only, like the file.
			link, stderr := invokeApart(t, "permalink", "--profile", r.p.Name, "--root", root)
			assert.Contains(t, stderr, "Only the record you named is open. The link also holds")
			decoded, err := aacbundle.DecodeFragment(strings.TrimSpace(link[strings.Index(link, "#")+1:]))
			require.NoError(t, err)
			opened, err := alsoOpened(decoded.(map[string]any), true)
			require.NoError(t, err)
			assert.Empty(t, opened)

			link, stderr = invokeApart(t, "permalink", "--profile", r.p.Name, "--root", root, "--closure-depth", "2")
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
	}, false)
	require.NoError(t, err)
	assert.Equal(t, []string{other}, opened)
}

// wrappedCapsuleID is the capsule the bundle's root record is about, as its
// disclosed header names it.
func wrappedCapsuleID(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var view openedView
	require.NoError(t, json.Unmarshal(raw, &view))
	header, err := view.rootHeader()
	require.NoError(t, err)
	require.NotEmpty(t, header.SubjectRef)
	return header.SubjectRef
}

func TestAWrappingRootsOwnOriginalIsNotAnotherRecords(t *testing.T) {
	root, wrapped, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	opened, err := alsoOpened(map[string]interface{}{
		"root":    root,
		"records": []interface{}{map[string]interface{}{"capsule_id": root}},
		"disclosures": map[string]interface{}{root: map[string]interface{}{evidencestore.HeaderMember: map[string]interface{}{
			"record_type": recordPublishedCapsule, "subject_ref": wrapped,
		}}},
		"extensions": map[string]interface{}{InputOriginalsExtension: map[string]interface{}{wrapped: "eA", other: "eA"}},
	}, true)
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
	for name, notice := range map[string]func(bool) string{
		"opened":  func(link bool) string { return openedNotice(ids, false, link) },
		"headers": func(link bool) string { return headerNotice(ids, link) },
	} {
		if name == "headers" {
			assert.Contains(t, notice(false), "before you send the file.", name)
			assert.Contains(t, notice(true), "before you send the link.", name)
		} else {
			assert.Contains(t, notice(false), "--out or --html path", name)
			assert.Contains(t, notice(true), "send that link instead", name)
		}
		assert.NotContains(t, notice(true), "--out", name)
	}
	assert.Contains(t, openedNotice(ids, true, false), "does not open only one record yet")
}

// The sender is told of every other carried record's header, cited or not, and
// of one that travels though another record was opened; the recipient's copy
// says neither (capsule-evidence#1617).
func TestEveryInlineHeaderThatTravelsIsNamed(t *testing.T) {
	root, cited, between, opened := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	record := func(id string, parent string) map[string]interface{} {
		capsule := map[string]interface{}{"capsule_id": id, evidencestore.RecordHeaderMember: map[string]interface{}{"record_type": "published_capsule"}}
		if parent != "" {
			capsule["chain"] = map[string]interface{}{"parent_capsule_id": parent}
		}
		return capsule
	}
	value := map[string]interface{}{"root": root, "records": []interface{}{record(root, cited), record(cited, ""), record(between, ""), record(opened, "")}}
	said, err := closedNotices(value, []string{opened}, 2, true, false)
	require.NoError(t, err)
	assert.Equal(t, []string{headerNotice([]string{cited, between}, false)}, said)

	// With a depth given the headers are named all the same.
	said, err = closedNotices(value, []string{opened}, 2, false, false)
	require.NoError(t, err)
	assert.Equal(t, []string{headerNotice([]string{cited, between}, false)}, said)

	said, err = closedNotices(value, nil, 2, true, false)
	require.NoError(t, err)
	require.Len(t, said, 2)
	assert.Contains(t, said[0], "Only the record you named is open.")
	assert.Contains(t, said[0], "Fields a record carries inside itself still show")
	assert.Equal(t, headerNotice([]string{cited, between, opened}, false), said[1])
}

// A negative depth is refused: the library reads it as the default depth.
func TestDiscloseRefusesANegativeDepth(t *testing.T) {
	p, first := discloseFixture(t)
	for _, use := range []string{"disclose", "permalink"} {
		_, err := invoke(t, "", use, "--profile", p.Name, "--root", first, "--closure-depth", "-1")
		require.ErrorIs(t, err, ErrInput, use)
	}
}
