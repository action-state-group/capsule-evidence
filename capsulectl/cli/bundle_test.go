// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mapArtifactStore map[string]artifact.Record

func (s mapArtifactStore) Get(_ context.Context, id string) (artifact.Record, error) {
	record, ok := s[id]
	if !ok {
		return artifact.Record{}, artifact.ErrNotFound
	}
	return record, nil
}

func TestAssembleDiscloseAndPermalink(t *testing.T) {
	profile, key := profileFixture(t)
	store := mapArtifactStore{}
	first := bundleRecord(t, key, nil, nil)
	// second chains to first; a reference back to first would duplicate the chain
	// parent, which §5.5.5 forbids. root exercises the non-chain citation edge.
	second := bundleRecord(t, key, &emit.Chain{ParentCapsuleID: first.CapsuleID, Relation: emit.ChainConfirms}, nil)
	root := bundleRecord(t, key, &emit.Chain{ParentCapsuleID: second.CapsuleID, Relation: emit.ChainConfirms}, []emit.Reference{{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: first.CapsuleID}})
	for _, record := range []artifact.Record{first, second, root} {
		store[record.CapsuleID] = record
	}
	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	for _, record := range []artifact.Record{first, second, root} {
		value, err := hex.DecodeString(record.CapsuleID)
		require.NoError(t, err)
		_, err = log.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
		require.NoError(t, err)
	}
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(profile.LogID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root.CapsuleID, ClosureDepth: 2, Payloads: "all"})
	require.NoError(t, err)
	verified := aacbundle.VerifyBundle(bundle)
	require.Equal(t, "pass", verified.GraphClosure.Status)
	require.Equal(t, "pass", verified.IntervalCoverage.Status)
	require.Equal(t, "pass", verified.PerRecordMembership.Status)

	disclosed, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root.CapsuleID, ClosureDepth: 2, Payloads: "all", WithDisclosure: true, Suppress: map[string]bool{"agent_input": true}})
	require.NoError(t, err)
	verified = aacbundle.VerifyBundle(disclosed)
	matched, withheld := false, false
	for _, result := range verified.Disclosures {
		matched = matched || result.Member == "agent_output" && result.Status == disclosure.Match
		withheld = withheld || result.Member == "agent_input" && result.Status == "withheld"
	}
	require.True(t, matched, "stored nested agent output must pass DE-3")
	require.True(t, withheld, "suppressed input must remain withheld")

	fragment, err := aacbundle.EncodeFragment(disclosed)
	require.NoError(t, err)
	roundTripped, err := aacbundle.DecodeFragment(fragment)
	require.NoError(t, err)
	require.IsType(t, map[string]interface{}{}, roundTripped)
}

func TestPayloadsAllRequiresEveryOriginalAtDepthZero(t *testing.T) {
	profile, key := profileFixture(t)
	store := mapArtifactStore{}
	rec := bundleRecord(t, key, nil, nil)
	// Keep the committed agent_output_digest but drop the retained original, so a
	// payloads=all claim cannot be honored.
	kept := make([]artifact.Artifact, 0, len(rec.Artifacts))
	for _, a := range rec.Artifacts {
		if a.Binding != artifact.AgentOutputDigest {
			kept = append(kept, a)
		}
	}
	rec.Artifacts = kept
	store[rec.CapsuleID] = rec
	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	value, err := hex.DecodeString(rec.CapsuleID)
	require.NoError(t, err)
	_, err = log.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(profile.LogID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	// ClosureDepth 0 is honored (root-only); payloads=all must refuse the missing original.
	_, err = AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: rec.CapsuleID, ClosureDepth: 0, Payloads: "all", WithDisclosure: true})
	require.ErrorContains(t, err, "not retained")
}

// TestDisclosureRecordCommitsToExactlyWhatWasDisclosed recomputes the
// disclosure record independently of production code: a disclose seals it
// as its capsule's input (TestADisclosureIsASealedCapsuleOfIdsAndDigestsOnly
// checks that the log grows by that capsule), so it must name exactly what
// was disclosed, by digest.
func TestDisclosureRecordCommitsToExactlyWhatWasDisclosed(t *testing.T) {
	profile, key := profileFixture(t)
	store := mapArtifactStore{}
	rec := bundleRecord(t, key, nil, nil)
	store[rec.CapsuleID] = rec
	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	value, err := hex.DecodeString(rec.CapsuleID)
	require.NoError(t, err)
	_, err = log.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(profile.LogID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: rec.CapsuleID, ClosureDepth: 2, Payloads: "all", WithDisclosure: true})
	require.NoError(t, err)

	// Recompute the expected digest independently of disclosureRecord()'s
	// implementation, straight from the disclosed overlay and completeness block.
	overlay := bundle["disclosures"].(map[string]interface{})
	members := overlay[rec.CapsuleID].(map[string]interface{})
	inputDigest, err := canonical.JSONDigest(members["agent_input"])
	require.NoError(t, err)
	outputDigest, err := canonical.JSONDigest(members["agent_output"])
	require.NoError(t, err)
	expected := map[string]interface{}{
		"type":              "disclosure_record",
		"root":              rec.CapsuleID,
		"payloads_mode":     "all",
		"suppressed_fields": []interface{}{},
		"revealed": map[string]interface{}{
			rec.CapsuleID: map[string]interface{}{"agent_input": inputDigest, "agent_output": outputDigest},
		},
	}
	expectedDigest, err := canonical.JSONDigest(expected)
	require.NoError(t, err)
	record, err := DisclosureRecord(bundle)
	require.NoError(t, err)
	recordDigest, err := canonical.JSONDigest(record)
	require.NoError(t, err)
	assert.Equal(t, expectedDigest, recordDigest, "the sealed record must commit to exactly what was disclosed")
}

// TestDisclosureRecordNamesEverySuppressedField is the negative on the
// trusted path: a disclose that suppresses a member must not silently drop it
// from the sealed record -- the commitment must name every suppressed field.
func TestDisclosureRecordNamesEverySuppressedField(t *testing.T) {
	profile, key := profileFixture(t)
	store := mapArtifactStore{}
	rec := bundleRecord(t, key, nil, nil)
	store[rec.CapsuleID] = rec
	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	value, err := hex.DecodeString(rec.CapsuleID)
	require.NoError(t, err)
	_, err = log.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(profile.LogID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: rec.CapsuleID, ClosureDepth: 2, Payloads: "selected", Suppress: map[string]bool{"agent_input": true}, WithDisclosure: true})
	require.NoError(t, err)

	record, err := DisclosureRecord(bundle)
	require.NoError(t, err)
	assert.Equal(t, []interface{}{"agent_input"}, record["suppressed_fields"])
	revealed := record["revealed"].(map[string]interface{})[rec.CapsuleID].(map[string]interface{})
	_, stillRevealed := revealed["agent_input"]
	assert.False(t, stillRevealed, "a suppressed member must not appear as revealed in the sealed record")
}

func bundleRecord(t *testing.T, key ed25519.PrivateKey, chain *emit.Chain, references []emit.Reference) artifact.Record {
	t.Helper()
	request, err := ParseRequest(requestFixture(t))
	require.NoError(t, err)
	request.Capsule.Chain = chain
	request.Capsule.References = references
	record, err := Seal(request, key)
	require.NoError(t, err)
	return record
}

// AssembleBundle's bundle is AAC's producer output for the same options:
// capsulectl adds nothing after assembly.
func TestAssembleBundleIsAACsProducerOutput(t *testing.T) {
	profile, key := profileFixture(t)
	store, log, root := checkpointedStore(t, key, profile.LogID)
	public := key.Public().(ed25519.PublicKey)

	got, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root, ClosureDepth: 2, Payloads: "none", ProducerKey: public})
	require.NoError(t, err)
	depth := 2
	want, err := aacbundle.BuildEvidenceBundle(t.Context(), aacbundle.ProofSourceFromCLL(log, bundleRecords{store}), aacbundle.BuildOptions{
		Root: root, IntervalFrom: 1, ClosureDepth: &depth, PayloadsMode: "selected", SuppressedFields: []string{}, ProducerKey: public,
		Verification: map[string]interface{}{"producer": "capsulectl", "checks": []interface{}{"graph_closure", "interval_coverage", "per_record_membership"}},
	})
	require.NoError(t, err)
	gotDigest, err := aacbundle.BundleDigest(got)
	require.NoError(t, err)
	wantDigest, err := aacbundle.BundleDigest(want)
	require.NoError(t, err)
	assert.Equal(t, wantDigest, gotDigest)

	checkpoint := got["checkpoint"].(map[string]interface{})
	assert.NotEmpty(t, checkpoint["cose"])
	keys := make([]string, 0, len(checkpoint))
	for key := range checkpoint {
		keys = append(keys, key)
	}
	// The signed fields and the COSE statement once, as cose: no legacy
	// statement copy, and not the signing body's kind and v.
	assert.ElementsMatch(t, []string{"log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp", "cose"}, keys)
	assert.NotContains(t, got, "disclosures")
}

func TestAssembleBundleRefusals(t *testing.T) {
	profile, key := profileFixture(t)
	store, log, root := checkpointedStore(t, key, profile.LogID)

	_, err := AssembleBundle(t.Context(), store, log, "another/log", BundleOptions{Root: root, ClosureDepth: 2})
	assert.ErrorContains(t, err, "names log "+profile.LogID+", not another/log")

	unchecked := memory.New()
	t.Cleanup(func() { require.NoError(t, unchecked.Close()) })
	value, err := hex.DecodeString(root)
	require.NoError(t, err)
	_, err = unchecked.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
	require.NoError(t, err)
	_, err = AssembleBundle(t.Context(), store, unchecked, profile.LogID, BundleOptions{Root: root, ClosureDepth: 2})
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "the log has no checkpoint yet")

	// A root that is not a record is the producer's refusal.
	_, err = AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: strings.Repeat("a", 64), ClosureDepth: 2})
	var refused *aacbundle.BuildError
	assert.ErrorAs(t, err, &refused)
}

// threeRecordLog is a checkpointed log of three chained records and the
// artifact store holding their originals; root cites the other two.
func threeRecordLog(t *testing.T) (Profile, mapArtifactStore, cll.Backend, []artifact.Record) {
	t.Helper()
	profile, key := profileFixture(t)
	store := mapArtifactStore{}
	first := bundleRecord(t, key, nil, nil)
	second := bundleRecord(t, key, &emit.Chain{ParentCapsuleID: first.CapsuleID, Relation: emit.ChainConfirms}, nil)
	root := bundleRecord(t, key, &emit.Chain{ParentCapsuleID: second.CapsuleID, Relation: emit.ChainConfirms}, []emit.Reference{{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: first.CapsuleID}})
	records := []artifact.Record{first, second, root}
	log := memory.New()
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	for _, record := range records {
		store[record.CapsuleID] = record
		value, err := hex.DecodeString(record.CapsuleID)
		require.NoError(t, err)
		_, err = log.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Now().UTC()})
		require.NoError(t, err)
	}
	signer, err := checkpoint.NewEd25519Signer(key)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(profile.LogID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)
	return profile, store, log, records
}

// A record named in Withhold carries no originals: its members read withheld
// and every other record still matches; the bundle is otherwise sound.
func TestAssembleWithholdsOneRecordsPayload(t *testing.T) {
	profile, store, log, records := threeRecordLog(t)
	first, second, root := records[0], records[1], records[2]
	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root.CapsuleID, ClosureDepth: 2, Payloads: "selected", WithDisclosure: true, Withhold: map[string]bool{first.CapsuleID: true}})
	require.NoError(t, err)
	verified := aacbundle.VerifyBundle(bundle)
	require.Equal(t, "pass", verified.PerRecordMembership.Status)
	matched := map[string]bool{}
	withheld := map[string]bool{}
	for _, result := range verified.Disclosures {
		switch result.Status {
		case disclosure.Match:
			matched[result.CapsuleID] = true
		case "withheld":
			withheld[result.CapsuleID] = true
		}
	}
	assert.True(t, withheld[first.CapsuleID], "the named record reads withheld")
	assert.False(t, matched[first.CapsuleID], "and none of its originals match")
	assert.True(t, matched[second.CapsuleID] && matched[root.CapsuleID], "the others are still disclosed")
}

// A checkpointed record outside the root's citation closure can be withheld
// too, and the bundle's membership proof still passes.
func TestAssembleWithholdsACheckpointedRecordOutsideTheClosure(t *testing.T) {
	profile, store, log, records := threeRecordLog(t)
	first, root := records[0], records[2]
	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: root.CapsuleID, ClosureDepth: 0, Payloads: "selected", WithDisclosure: true, Withhold: map[string]bool{first.CapsuleID: true}})
	require.NoError(t, err)
	verified := aacbundle.VerifyBundle(bundle)
	require.Equal(t, "pass", verified.PerRecordMembership.Status)
	seen := 0
	for _, result := range verified.Disclosures {
		if result.CapsuleID == first.CapsuleID {
			seen++
			assert.Equal(t, "withheld", result.Status, result.Member)
		}
	}
	assert.NotZero(t, seen, "the verifier reports the withheld record's members")
	overlay, _ := bundle["disclosures"].(map[string]interface{})
	assert.NotContains(t, overlay, first.CapsuleID)
}

func TestAssembleRefusesWithholdOfAnUnknownRecord(t *testing.T) {
	profile, store, log, records := threeRecordLog(t)
	unknown := strings.Repeat("ab", 32)
	_, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: records[2].CapsuleID, ClosureDepth: 2, Payloads: "selected", WithDisclosure: true, Withhold: map[string]bool{unknown: true}})
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), unknown)
	assert.Contains(t, SafeError(err), "not a checkpointed record")
}

func TestAssembleRefusesWithholdWithPayloadsAll(t *testing.T) {
	profile, store, log, records := threeRecordLog(t)
	_, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: records[2].CapsuleID, ClosureDepth: 2, Payloads: "all", WithDisclosure: true, Withhold: map[string]bool{records[0].CapsuleID: true}})
	require.ErrorIs(t, err, ErrInput)
	assert.Contains(t, SafeError(err), "cannot withhold any")
}

// discloseFixture is a sqlite profile holding one published, checkpointed
// record, and that record's id.
func discloseFixture(t *testing.T) (Profile, string) {
	t.Helper()
	p := sqliteProfile(t)
	identity, listed := mldsaIdentity(t)
	p.TrustedCOSEKeys = []string{listed}
	require.NoError(t, SaveProfile(p, false))
	_, err := invoke(t, "", "store", "init", "--profile", p.Name)
	require.NoError(t, err)
	target, err := OpenTarget(t.Context(), p, UsePublication)
	require.NoError(t, err)
	pub, err := target.PublishWith(t.Context(), fixtureRequest(t), identity)
	require.NoError(t, err)
	require.NoError(t, target.Close())
	out, err := invoke(t, "", "cll", "checkpoint", "create", "--profile", p.Name)
	require.NoError(t, err, out)
	return p, pub.CapsuleID
}

func TestDiscloseWithholdPayloadFlag(t *testing.T) {
	p, id := discloseFixture(t)
	disclose := func(args ...string) (string, error) {
		return invoke(t, "", append([]string{"disclose", "--profile", p.Name, "--root", id}, args...)...)
	}
	entries := func() string {
		out, err := invoke(t, "", "cll", "list", "--profile", p.Name)
		require.NoError(t, err, out)
		return out
	}
	before := entries()
	// Refusals come before anything is written or recorded.
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"payloads default is all": {[]string{"--withhold-payload", id}, "needs --payloads selected"},
		"payloads all explicit":   {[]string{"--payloads", "all", "--withhold-payload", id}, "needs --payloads selected"},
		"not a capsule id":        {[]string{"--payloads", "selected", "--withhold-payload", "xyz"}, "64 lowercase hex"},
		"empty value":             {[]string{"--payloads", "selected", "--withhold-payload", ""}, "64 lowercase hex"},
		"unknown record":          {[]string{"--payloads", "selected", "--withhold-payload", strings.Repeat("ab", 32)}, "not a checkpointed record"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "b.json")
			_, err := disclose(append(tc.args, "--out", path)...)
			require.ErrorIs(t, err, ErrInput)
			assert.Contains(t, SafeError(err), tc.want)
			_, statErr := os.Stat(path)
			assert.True(t, os.IsNotExist(statErr), "a refused disclose writes nothing")
			assert.Equal(t, before, entries(), "and records no disclosure")
		})
	}
	// bundle and permalink do not take it.
	_, err := invoke(t, "", "bundle", "--profile", p.Name, "--root", id, "--withhold-payload", id)
	require.Error(t, err)
	_, err = invoke(t, "", "permalink", "--profile", p.Name, "--root", id, "--withhold-payload", id)
	require.Error(t, err)

	// A repeated id is one record; the bundle verifies and the record is withheld.
	path := filepath.Join(t.TempDir(), "b.json")
	out, err := disclose("--payloads", "selected", "--withhold-payload", id, "--withhold-payload", id, "--out", path)
	require.NoError(t, err, out)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	bundle, err := DecodeBundleJSON(raw)
	require.NoError(t, err)
	verified := aacbundle.VerifyBundle(bundle)
	require.Equal(t, "pass", verified.PerRecordMembership.Status)
	require.NotEmpty(t, verified.Disclosures)
	for _, result := range verified.Disclosures {
		assert.Equal(t, "withheld", result.Status, result.Member)
	}
	// Withholding costs the bundle no verdict: verify says what it says of the
	// same disclosure that withholds nothing.
	verdict := func(path string) string {
		out, err := invoke(t, "", "verify", "--bundle", path, "--profile", p.Name)
		require.NoError(t, err, out)
		var result map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(out), &result), out)
		v, ok := result["verdict"].(string)
		require.True(t, ok, out)
		return v
	}
	plain := filepath.Join(t.TempDir(), "plain.json")
	out, err = disclose("--payloads", "selected", "--out", plain)
	require.NoError(t, err, out)
	assert.Equal(t, verdict(plain), verdict(path))
}

// A record under an ML-DSA key the profile does not list cannot be read into a
// bundle: the refusal says why and what to do, not a bare failure
// (capsule-evidence#1358).
func TestDiscloseUnlistedMLDSAKeySaysWhy(t *testing.T) {
	extensions := bundleExtensions
	t.Cleanup(func() { bundleExtensions = extensions })
	bundleExtensions = append(slices.Clone(extensions), BundleExtension{Page: func(map[string]interface{}, string) ([]byte, error) { return []byte("<html>"), nil }})
	d := newDisclosureProfile(t)
	id := d.publish("signed", `{"n":1}`)
	signUnlisted(t, id)
	d.checkpoint()
	out, html := filepath.Join(d.dir, "d.json"), filepath.Join(d.dir, "d.html")
	_, err := invoke(t, "", "disclose", "--profile", "rep", "--root", id, "--out", out, "--html", html)
	require.ErrorIs(t, err, ErrPartial)
	assert.Contains(t, err.Error(), "nothing written: "+causeUnresolvedKey)
	assert.Contains(t, err.Error(), "--profile rep --trusted-cose-key")
	assert.NoFileExists(t, out)
	assert.NoFileExists(t, html)
	// The flag replaces the list: with a key already listed, say to repeat it.
	assert.NotContains(t, err.Error(), "sets the whole list")
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(other)
	require.NoError(t, err)
	d.run("profile", "update", "--profile", "rep", "--trusted-cose-key", coseKey(t, "mldsa65", hex.EncodeToString(identity.PublicKey())))
	_, err = invoke(t, "", "disclose", "--profile", "rep", "--root", id, "--out", out, "--html", html)
	assert.ErrorContains(t, err, "(the flag sets the whole list: repeat it for each key already listed)")
}
