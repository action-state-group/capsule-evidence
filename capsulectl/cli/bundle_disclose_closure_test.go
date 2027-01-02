// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
)

// A disclosing bundle carries originals for the root and what it cites to the
// closure depth, and no other record's: those still prove their place in the
// log. Its payloads_mode says so.
func TestDiscloseCarriesOnlyTheCitationClosure(t *testing.T) {
	// threeRecordLog: first <- second <- root, and root also cites first.
	profile, store, log, records := threeRecordLog(t)
	first, second, root := records[0].CapsuleID, records[1].CapsuleID, records[2].CapsuleID
	for _, tc := range []struct {
		name  string
		root  string
		depth int
		ids   []string
		mode  string
	}{
		{"the first record alone", first, 2, []string{first}, "selected"},
		{"a record it cites", second, 2, []string{first, second}, "selected"},
		{"past the depth", second, 0, []string{second}, "selected"},
		{"the whole log cited", root, 2, []string{first, second, root}, "all"},
	} {
		for _, payloads := range []string{"all", "selected"} {
			t.Run(tc.name+" "+payloads, func(t *testing.T) {
				bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: tc.root, ClosureDepth: tc.depth, Payloads: payloads, WithDisclosure: true})
				require.NoError(t, err)
				overlay, _ := bundle["disclosures"].(map[string]interface{})
				got := make([]string, 0, len(overlay))
				for id := range overlay {
					got = append(got, id)
				}
				assert.ElementsMatch(t, tc.ids, got)
				want := tc.mode
				if payloads == "selected" {
					want = "selected"
				}
				assert.Equal(t, want, bundle["completeness"].(map[string]interface{})["payloads_mode"])
				require.Len(t, bundle["records"], 3, "the range still carries the log")
				verified := aacbundle.VerifyBundle(bundle)
				assert.Equal(t, "pass", verified.PerRecordMembership.Status)
				for _, result := range verified.Disclosures {
					assert.NotEqual(t, disclosure.Mismatch, result.Status)
				}
				record, err := DisclosureRecord(bundle)
				require.NoError(t, err)
				assert.Len(t, record["revealed"], len(tc.ids), "the disclosure record names only what was disclosed")
			})
		}
	}

	// With both members suppressed, what is left out beyond the closure is
	// nothing the claim covers.
	both, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: first, ClosureDepth: 2, Payloads: "all", WithDisclosure: true, Suppress: map[string]bool{"agent_input": true, "agent_output": true}})
	require.NoError(t, err)
	assert.Equal(t, "all", both["completeness"].(map[string]interface{})["payloads_mode"])

	// A plugin's Disclosures call gets no "all" claim beside a withheld record.
	var leaves [][]byte
	for _, record := range records {
		value, err := hex.DecodeString(record.CapsuleID)
		require.NoError(t, err)
		leaves = append(leaves, value)
	}
	_, _, err = Disclosures(t.Context(), store, leaves, "all", BundleOptions{Withhold: map[string]bool{first: true}})
	require.ErrorIs(t, err, ErrInput)

	// A plugin that asks for the root alone gets the root alone.
	mode, rootOnly, err := Disclosures(t.Context(), store, leaves, "all", BundleOptions{Root: second, DiscloseRootOnly: true})
	require.NoError(t, err)
	assert.Equal(t, "selected", mode)
	assert.Equal(t, []string{second}, slices.Collect(maps.Keys(rootOnly)))

	// --suppress still withholds a member type inside the closure.
	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: second, ClosureDepth: 2, Payloads: "selected", WithDisclosure: true, Suppress: map[string]bool{"agent_input": true}})
	require.NoError(t, err)
	for _, members := range bundle["disclosures"].(map[string]interface{}) {
		assert.NotContains(t, members, "agent_input")
	}
}

// --payloads all refuses a missing original inside the closure, and not one
// outside it, which the bundle does not disclose anyway.
func TestPayloadsAllNeedsTheClosuresOriginalsOnly(t *testing.T) {
	profile, store, log, records := threeRecordLog(t)
	first, second := records[0], records[1]
	drop := func(record artifact.Record) {
		kept := []artifact.Artifact{}
		for _, a := range record.Artifacts {
			if a.Binding != artifact.AgentOutputDigest {
				kept = append(kept, a)
			}
		}
		record.Artifacts = kept
		store[record.CapsuleID] = record
	}
	options := BundleOptions{Root: first.CapsuleID, ClosureDepth: 2, Payloads: "all", WithDisclosure: true}
	drop(second)
	_, err := AssembleBundle(t.Context(), store, log, profile.LogID, options)
	require.NoError(t, err)
	drop(first)
	_, err = AssembleBundle(t.Context(), store, log, profile.LogID, options)
	require.ErrorContains(t, err, "not retained")
}

func TestACitationSpelledOtherThanSHA256IsWarned(t *testing.T) {
	ref := func(alg, id string) citation {
		return citation{Type: "agent-action-capsule", DigestAlg: alg, Digest: id}
	}
	view := citationView{Records: []citedRecord{
		{CapsuleID: "a"}, {CapsuleID: "b"},
		{CapsuleID: "root", References: []citation{ref("sha256", "a"), ref("SHA-256", "b"), ref("sha-256", "b"), ref("sha256", "absent")}},
	}}
	warnings := unfollowedCitations(view, "root", 2)
	require.Len(t, warnings, 1, "b is followed by its other citation, and no record is absent")
	assert.Contains(t, warnings[0], "record root cites a ")
	assert.Empty(t, unfollowedCitations(view, "root", 0), "no citation is followed at depth 0")
	view.Disclosures = map[string]json.RawMessage{"a": nil}
	assert.Empty(t, unfollowedCitations(view, "root", 2), "a was disclosed all the same")
}

// A record's malformed reference does not stop the warning for the others.
func TestTheCitationViewSkipsAMemberOfAnotherType(t *testing.T) {
	view := readCitationView([]byte(`{"records":[{"capsule_id":"a","references":[{"digest_alg":123}]},` +
		`{"capsule_id":"root","references":[{"type":"agent-action-capsule","digest_alg":"sha256","digest":"a"}]}]}`))
	assert.Len(t, unfollowedCitations(view, "root", 2), 1)
}
