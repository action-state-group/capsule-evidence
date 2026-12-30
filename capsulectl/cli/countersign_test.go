// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/fxamacker/cbor/v2"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// withheldBundleFixture builds a checkpointed, single-record, payloads=none
// Evidence Bundle -- the exact shape countersign request submits.
func withheldBundleFixture(t *testing.T) (map[string]interface{}, Profile, ed25519.PrivateKey) {
	t.Helper()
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
	config.LeafFormat = mmr.LeafFormatCLL02 // the leaf the pinned Python verifier reads
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	bundle, err := AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: rec.CapsuleID, ClosureDepth: 2, Payloads: "none"})
	require.NoError(t, err)
	_, hasDisclosures := bundle["disclosures"]
	require.False(t, hasDisclosures, "payloads=none must never carry a disclosures overlay")
	// The draft's payloads_mode has no "none": a digests-only bundle is a
	// selection that reveals nothing.
	assert.Equal(t, "selected", bundle["completeness"].(map[string]interface{})["payloads_mode"])
	return bundle, profile, key
}

// signCountersignEntry sets entry.Signature to key's signature over the
// entry's countersign/v1 signing input.
func signCountersignEntry(t *testing.T, key ed25519.PrivateKey, entry *CountersignatureEntry) {
	t.Helper()
	statement, err := JSONValue(entry.Statement)
	require.NoError(t, err)
	signer, err := JSONValue(entry.Signer)
	require.NoError(t, err)
	message, err := CountersignSigningInput(entry.Over, signer, statement, entry.Type)
	require.NoError(t, err)
	entry.Signature = hex.EncodeToString(ed25519.Sign(key, message))
}

// countersignerEntry signs a bundle digest and statement with a fresh
// countersigner key and returns the wire entry plus that key's hex public key.
func countersignerEntry(t *testing.T, digest string, checks []CountersignCheck) (CountersignatureEntry, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	entry := CountersignatureEntry{
		Type:      CountersignAPI,
		Signer:    CountersignSigner{ID: "countersign.example", KeyID: hex.EncodeToString(public)},
		Over:      digest,
		Statement: CountersignStatement{Checks: checks, RecomputedAt: "2026-09-16T00:00:00Z", Scope: CountersignScope{LedgerID: "test-log", ClosureDepth: json.Number("2")}},
	}
	signCountersignEntry(t, private, &entry)
	return entry, hex.EncodeToString(public)
}

func TestPayloadsNoneRejectsDisclosure(t *testing.T) {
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
	config.LeafFormat = mmr.LeafFormatCLL02 // the leaf the pinned Python verifier reads
	runner, err := checkpoint.NewRunner(config, log, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), time.Now().UTC())
	require.NoError(t, err)

	_, err = AssembleBundle(t.Context(), store, log, profile.LogID, BundleOptions{Root: rec.CapsuleID, ClosureDepth: 2, Payloads: "none", WithDisclosure: true})
	require.ErrorContains(t, err, "cannot be combined")
}

// TestCountersignRequestAgainstMockService drives the real request path: sign
// the withheld bundle's digest with the requester's ledger key, submit to a
// mock countersign service over HTTPS, and attach the returned entry.
func TestCountersignRequestAgainstMockService(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)

	var observedRequesterKeyID string
	entry, counterKeyHex := countersignerEntry(t, digest, []CountersignCheck{{Name: "chain_consistency", Result: "pass"}, {Name: "range_membership", Result: "pass"}})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var submission countersignSubmission
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		require.NoError(t, decoder.Decode(&submission))
		observedRequesterKeyID = submission.Requester.KeyID
		assert.Equal(t, "30d", submission.Window)
		assert.Equal(t, digest, mustDigest(t, submittedBundle(t, submission)))
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(countersignSubmissionResponse{Countersignatures: []CountersignatureEntry{entry}}))
	}))
	defer server.Close()
	client := &http.Client{Transport: server.Client().Transport, Timeout: 5 * time.Second}

	submission, gotDigest, err := buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
	require.NoError(t, err)
	require.Equal(t, digest, gotDigest)
	entries, err := requestCountersignatures(t.Context(), client, server.URL, submission, gotDigest)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	requesterPublic, ok := key.Public().(ed25519.PublicKey)
	require.True(t, ok)
	assert.Equal(t, hex.EncodeToString(requesterPublic), observedRequesterKeyID)

	require.NoError(t, AttachCountersignatures(bundle, entries))
	countersignatures, ok := bundle["countersignatures"].([]interface{})
	require.True(t, ok)
	require.Len(t, countersignatures, 1)

	// The attached entry must itself still verify offline, independent of the
	// service that produced it.
	directory := countersignerDirectory{Countersigners: []countersignerDirectoryRow{{Name: "Countersign Test Operator", KeyIDs: []string{counterKeyHex}}}}
	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(directory))
	}))
	defer dirServer.Close()
	dirClient := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	gotDigest2, reports, summary, err := VerifyCountersignatures(t.Context(), dirClient, dirServer.URL, bundle, trusted)
	require.NoError(t, err)
	assert.Equal(t, digest, gotDigest2)
	require.Len(t, reports, 1)
	assert.Equal(t, "resolved", reports[0].State)
	assert.Equal(t, "Countersign Test Operator", reports[0].SignerName)
	assert.Equal(t, "resolved", summary)
	assert.Nil(t, reports[0].Independent, "a signer matching no record key is never reported independent")
	assert.Equal(t, notTiedDetail, reports[0].Detail)
	assert.Equal(t, receiptAbsent, reports[0].Receipt, "an entry without a receipt is still valid; its receipt is reported absent")
}

// TestCountersignRequestRefusesReproducedBundle: a record header carrying the
// reproduction marker (evidencebook#232 guard 2) is refused before anything is
// signed; the same bundle without the marker is unchanged.
func TestCountersignRequestRefusesReproducedBundle(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	_, _, err := buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
	require.NoError(t, err)

	records, ok := bundle["records"].([]interface{})
	require.True(t, ok)
	require.NotEmpty(t, records)
	record, ok := records[0].(map[string]interface{})
	require.True(t, ok)
	// The fixture's record carries no Evidence Record header; give it one,
	// marked as a reproduced scratch book's records are.
	record["evidence_record_header"] = map[string]interface{}{"reproduction": map[string]interface{}{"clock": "caller"}}

	_, _, err = buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
	require.ErrorContains(t, err, "reproduced scratch book")
	assert.ErrorIs(t, err, ErrInput)
}

// TestCountersignRequestRefusesCallerTimedHeaders: a record header carrying
// placement, or a Close header with placed_records above 0, is refused before
// anything is signed (the zero submission and empty digest come back); the
// same bundle with no marker, a zero count or an unknown header member passes.
func TestCountersignRequestRefusesCallerTimedHeaders(t *testing.T) {
	placement := map[string]interface{}{"clock": "stated", "time_rung": "self_attested", "actual_commit_at": "2026-12-06T07:00:00Z"}
	closeHeader := func(count interface{}) map[string]interface{} {
		return map[string]interface{}{"record_type": "close", "book_id": "book-1", "seq": json.Number("7"), "placed_records": count}
	}
	cases := []struct {
		name    string
		header  map[string]interface{}
		refused string
	}{
		{"placed record", map[string]interface{}{"record_type": "message", "book_id": "book-1", "seq": json.Number("3"), "placement": placement}, `"message" record ("book-1"#3) was placed at a time the caller stated`},
		{"null placement is still the marker", map[string]interface{}{"placement": nil}, "placed at a time the caller stated"},
		{"close over placed records, json.Number", closeHeader(json.Number("2")), `"close" record ("book-1"#7) closes records placed`},
		{"close over placed records, float64", closeHeader(float64(1)), "closes records placed"},
		{"non-numeric count is a claim", closeHeader("1"), "closes records placed"},
		{"null count is a claim", closeHeader(nil), "closes records placed"},
		{"close without a count", map[string]interface{}{"record_type": "close", "book_id": "book-1", "seq": json.Number("7")}, ""},
		{"zero count, json.Number", closeHeader(json.Number("0")), ""},
		{"ordinary record", map[string]interface{}{"record_type": "message", "book_id": "book-1", "seq": json.Number("3")}, ""},
		{"unknown header member", map[string]interface{}{"record_type": "message", "x-other": map[string]interface{}{"clock": "stated"}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundle, profile, key := withheldBundleFixture(t)
			records, ok := bundle["records"].([]interface{})
			require.True(t, ok)
			require.NotEmpty(t, records)
			record, ok := records[0].(map[string]interface{})
			require.True(t, ok)
			record["evidence_record_header"] = tc.header

			submission, digest, err := buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
			if tc.refused == "" {
				require.NoError(t, err)
				assert.NotEmpty(t, digest)
				return
			}
			require.ErrorContains(t, err, tc.refused)
			assert.ErrorIs(t, err, ErrInput)
			assert.Empty(t, digest)
			assert.Empty(t, submission.RequesterSignature)
		})
	}
}

// TestCountersignRefusesDisclosedPlacedHeaders: a book-sealed record's header
// is the capsule's agent input, carried in the bundle only as a disclosure.
// The evidencebook-produced fixture (evidencebook#1325 head 2c804678) is a
// daily Close with placed_records 4 whose placed records are not in the
// bundle; it is refused, and the same bundle with the count removed passes
// this guard. A disclosed placement member is refused the same way.
func TestCountersignRefusesDisclosedPlacedHeaders(t *testing.T) {
	load := func(t *testing.T) (map[string]interface{}, map[string]interface{}) {
		raw, err := os.ReadFile(filepath.Join("testdata", "countersign", "eb-1325-placed-close-bundle.json"))
		require.NoError(t, err)
		bundle, err := DecodeBundleJSON(raw)
		require.NoError(t, err)
		disclosures, ok := bundle["disclosures"].(map[string]interface{})
		require.True(t, ok)
		require.Len(t, disclosures, 1)
		for _, d := range disclosures {
			input, ok := d.(map[string]interface{})["agent_input"].(map[string]interface{})
			require.True(t, ok)
			return bundle, input
		}
		return nil, nil
	}

	// redigest makes the capsule commit the header as it now stands, so a test
	// that edits a marker still exercises the marker check, not the digest check.
	redigest := func(t *testing.T, bundle map[string]interface{}, input map[string]interface{}) {
		digest, err := canonical.JSONDigest(input)
		require.NoError(t, err)
		for _, raw := range bundle["records"].([]interface{}) {
			record := raw.(map[string]interface{})
			if record["capsule_id"] == "062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2" {
				record["model_attestation"].(map[string]interface{})["compute_attestation"].(map[string]interface{})["agent_input_digest"] = digest
			}
		}
	}

	t.Run("close over placed records", func(t *testing.T) {
		bundle, input := load(t)
		require.Equal(t, "close", input["record_type"])
		err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
		require.ErrorContains(t, err, `"close" record ("effects/case/urn:tau2:airline:gpt-4.1:task-1:trial-0"#8) closes records placed`)
		assert.ErrorIs(t, err, ErrInput)
	})
	t.Run("count removed passes the guard", func(t *testing.T) {
		bundle, input := load(t)
		delete(input, "placed_records")
		redigest(t, bundle, input)
		require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
	})
	t.Run("a swapped header is refused, not trusted", func(t *testing.T) {
		bundle, input := load(t)
		delete(input, "placed_records") // marker stripped, capsule still commits the original
		err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
		require.ErrorContains(t, err, "does not match its agent_input_digest")
		assert.ErrorIs(t, err, ErrInput)
	})
	t.Run("an ordinary input naming placement is not a header", func(t *testing.T) {
		bundle, input := load(t)
		for k := range input {
			delete(input, k)
		}
		input["placement"] = "sidebar"
		redigest(t, bundle, input)
		require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
		// Even with a header's identifying members, an input missing the rest
		// of the schema's required members is not a header.
		input["record_type"], input["book_id"], input["seq"] = "x", "y", json.Number("1")
		redigest(t, bundle, input)
		require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
	})
	t.Run("a replaced original that no longer matches is refused whatever its shape", func(t *testing.T) {
		bundle, input := load(t)
		original, err := json.Marshal(map[string]interface{}{"placement": "sidebar"})
		require.NoError(t, err)
		_ = input
		delete(bundle, "disclosures")
		bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{
			"062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2": base64.RawURLEncoding.EncodeToString(original),
		}}
		require.ErrorContains(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}), "does not match its agent_input_digest")
		// Replaced by JSON that is not an object, or by bytes that are not
		// base64url JSON at all: the capsule's digest still binds the original.
		// Trailing bytes after an original whose first value does match.
		matching, err := json.Marshal(input)
		require.NoError(t, err)
		redigest(t, bundle, input)
		bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{
			"062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2": base64.RawURLEncoding.EncodeToString(append(matching, []byte(" {}")...)),
		}}
		assert.ErrorContains(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}), "does not match its agent_input_digest", "trailing bytes after a matching value")
		for name, encoded := range map[string]string{
			"null":           base64.RawURLEncoding.EncodeToString([]byte("null")),
			"string":         base64.RawURLEncoding.EncodeToString([]byte(`"x"`)),
			"not base64url":  "!!!",
			"not JSON":       base64.RawURLEncoding.EncodeToString([]byte("{")),
			"trailing bytes": base64.RawURLEncoding.EncodeToString([]byte("{} {}")),
		} {
			bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{
				"062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2": encoded,
			}}
			assert.ErrorContains(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}), "does not match its agent_input_digest", name)
		}
	})
	t.Run("identifiers are quoted in the refusal", func(t *testing.T) {
		bundle, input := load(t)
		input["book_id"] = "b\n\x1b[31mx"
		redigest(t, bundle, input)
		err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "\x1b")
		assert.NotContains(t, err.Error(), "\n")
	})
	t.Run("header carried only in the input-originals extension", func(t *testing.T) {
		bundle, input := load(t)
		original, err := json.Marshal(input)
		require.NoError(t, err)
		delete(bundle, "disclosures")
		bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{
			"062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2": base64.RawURLEncoding.EncodeToString(original),
		}}
		require.ErrorContains(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}), "closes records placed")
		delete(input, "placed_records")
		redigest(t, bundle, input)
		clean, err := json.Marshal(input)
		require.NoError(t, err)
		bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{
			"062c91035526fffe127434b6b8130948953d78bc8a8bfbb433c8d8fa4c76afb2": base64.RawURLEncoding.EncodeToString(clean),
		}}
		require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
	})
	t.Run("disclosed placement", func(t *testing.T) {
		bundle, input := load(t)
		delete(input, "placed_records")
		input["placement"] = map[string]interface{}{"clock": "stated", "time_rung": "self_attested", "actual_commit_at": "2026-12-06T08:37:07Z"}
		redigest(t, bundle, input)
		require.ErrorContains(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}), "was placed at a time the caller stated")
	})
}

// TestCountersignRequestCommandRefusesPlacedCloseBundle runs the real
// `countersign request` command on the evidencebook-produced placed Close
// fixture: it exits with the input-error code naming the placed records (not
// the generic disclosures refusal), before any request is made (the service
// host is unresolvable, so a send would fail differently) and leaves the
// bundle file's bytes unchanged.
func TestCountersignRequestCommandRefusesPlacedCloseBundle(t *testing.T) {
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	raw, err := os.ReadFile(filepath.Join("testdata", "countersign", "eb-1325-placed-close-bundle.json"))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	_, err = invoke(t, "", "countersign", "request", "--profile", profile.Name, "--service", "https://countersign.invalid/", "--window", "30d", "--bundle", path)
	require.ErrorIs(t, err, ErrInput)
	assert.Equal(t, ExitCode(ErrInput), ExitCode(err))
	assert.ErrorContains(t, err, "closes records placed at times the caller stated")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, raw, after)
}

// TestIsZeroCount: only the number 0 (either decoded form) is a zero count.
func TestIsZeroCount(t *testing.T) {
	assert.True(t, isZeroCount(json.Number("0")))
	assert.True(t, isZeroCount(float64(0)))
	assert.False(t, isZeroCount(json.Number("1")))
	assert.False(t, isZeroCount(float64(2)))
	assert.False(t, isZeroCount("0"))
	assert.False(t, isZeroCount(nil))
}

// TestCountersignVerifyTamperedEntryFails is the mutant-catching negative:
// flipping a byte of the signature must flip verification to failure, not
// silently pass.
func TestCountersignVerifyTamperedEntryFails(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "chain_consistency", Result: "pass"}})

	sigBytes, err := hex.DecodeString(entry.Signature)
	require.NoError(t, err)
	sigBytes[0] ^= 1
	entry.Signature = hex.EncodeToString(sigBytes)
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "invalid", reports[0].State, "a tampered countersignature must fail verification, not pass silently")
	assert.Contains(t, reports[0].Detail, "does not verify")
	assert.Equal(t, "invalid", summary)
	require.Error(t, HasInvalidCountersignature(reports))
}

// TestCountersignVerifyTamperedOverFails covers the other tamper vector: an
// entry's "over" no longer names the bundle it is attached to.
func TestCountersignVerifyTamperedOverFails(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, nil)
	entry.Over = "0000000000000000000000000000000000000000000000000000000000000000"
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, reports, _, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "invalid", reports[0].State)
	assert.Contains(t, reports[0].Detail, "different bundle digest")
	require.Error(t, HasInvalidCountersignature(reports))
}

// TestCountersignVerifyUnresolvedSigner is the directory-miss case: a
// well-formed, correctly-signed entry whose signer is simply absent from the
// directory must be reported (not silently dropped) and must not be
// confused with a resolved, independent countersignature.
func TestCountersignVerifyUnresolvedSigner(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "key_hygiene", Result: "pass"}})
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	emptyDirectory := countersignerDirectory{}
	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(emptyDirectory))
	}))
	defer dirServer.Close()
	client := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}

	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, dirServer.URL, bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "unresolved_signer", reports[0].State)
	assert.Equal(t, "unresolved_signer", summary)
	assert.Empty(t, reports[0].SignerName, "an unresolved signer must never surface a directory name")
}

// TestCountersignVerifySelfSignatureNotIndependent covers the producer's-own-
// key case: well-formed and correctly signed, but must render as not
// independent, never as a resolved third-party countersignature.
func TestCountersignVerifySelfSignatureNotIndependent(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	public, ok := key.Public().(ed25519.PublicKey)
	require.True(t, ok)
	entry := CountersignatureEntry{
		Type:      CountersignAPI,
		Signer:    CountersignSigner{ID: profile.LogID, KeyID: hex.EncodeToString(public)},
		Over:      digest,
		Statement: CountersignStatement{RecomputedAt: "2026-09-16T00:00:00Z", Scope: CountersignScope{LedgerID: profile.LogID}},
	}
	signCountersignEntry(t, key, &entry)
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "not_independent", reports[0].State)
	assert.False(t, *reports[0].Independent)
	assert.Equal(t, "not_independent", summary)
	assert.Empty(t, reports[0].SignerIndependentOf, "the producer's own key is never resolved against the directory")
}

// TestCountersignVerifyRecordSignerIsNotIndependent covers a countersigner
// whose key signed a record in the Bundle but is neither a trusted producer key
// nor the declared producer key: it is still tied to a record key.
func TestCountersignVerifyRecordSignerIsNotIndependent(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	public, ok := key.Public().(ed25519.PublicKey)
	require.True(t, ok)
	entry := CountersignatureEntry{
		Type:      CountersignAPI,
		Signer:    CountersignSigner{ID: profile.LogID, KeyID: hex.EncodeToString(public)},
		Over:      digest,
		Statement: CountersignStatement{RecomputedAt: "2026-09-16T00:00:00Z", Scope: CountersignScope{LedgerID: profile.LogID}},
	}
	signCountersignEntry(t, key, &entry)
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	client := &http.Client{Timeout: 5 * time.Second}
	// No trusted producer keys and no producer-key/v1 declaration: only the
	// record's own signature ties the key.
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, nil)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "not_independent", reports[0].State)
	require.NotNil(t, reports[0].Independent)
	assert.False(t, *reports[0].Independent)
	assert.Empty(t, reports[0].Detail, "a tied key never carries the not-tied wording")
	assert.Equal(t, "not_independent", summary)
}

// TestCountersignVerifyForgedRecordDoesNotTieKey: a record that names the
// countersigner's key_id but whose signature does not verify authenticates no
// key, so the countersigner stays unmatched (resolved or unresolved, never
// not_independent).
func TestCountersignVerifyForgedRecordDoesNotTieKey(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	records, ok := bundle["records"].([]interface{})
	require.True(t, ok)
	for _, raw := range records {
		record, ok := raw.(map[string]interface{})
		require.True(t, ok)
		signature, ok := record["signature"].(string)
		require.True(t, ok, "the fixture record carries its signature")
		// The envelope's last bytes are the COSE signature: flip one bit
		// there, leaving the envelope well-formed and its kid intact, so
		// only the signature check can reject it.
		bad := []byte(signature)
		last := len(bad) - 1
		if bad[last] == '0' {
			bad[last] = '1'
		} else {
			bad[last] = '0'
		}
		record["signature"] = string(bad)
	}
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	public, ok := key.Public().(ed25519.PublicKey)
	require.True(t, ok)
	entry := CountersignatureEntry{
		Type:      CountersignAPI,
		Signer:    CountersignSigner{ID: profile.LogID, KeyID: hex.EncodeToString(public)},
		Over:      digest,
		Statement: CountersignStatement{RecomputedAt: "2026-09-16T00:00:00Z", Scope: CountersignScope{LedgerID: profile.LogID}},
	}
	signCountersignEntry(t, key, &entry)
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer dirServer.Close()
	client := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}
	_, reports, _, err := VerifyCountersignatures(t.Context(), client, dirServer.URL, bundle, nil)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "unresolved_signer", reports[0].State)
	assert.Nil(t, reports[0].Independent)
	assert.Equal(t, notTiedDetail, reports[0].Detail)
}

// TestCountersignVerifyCommandMatchedSignerStdout runs the real command for a
// countersigner whose key is the profile's own: stdout keeps independent:false
// and carries no not-tied wording, with a clean exit status.
func TestCountersignVerifyCommandMatchedSignerStdout(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	public, ok := key.Public().(ed25519.PublicKey)
	require.True(t, ok)
	entry := CountersignatureEntry{
		Type:      CountersignAPI,
		Signer:    CountersignSigner{ID: profile.LogID, KeyID: hex.EncodeToString(public)},
		Over:      digest,
		Statement: CountersignStatement{RecomputedAt: "2026-09-16T00:00:00Z", Scope: CountersignScope{LedgerID: profile.LogID}},
	}
	signCountersignEntry(t, key, &entry)
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	require.NoError(t, os.WriteFile(bundlePath, encoded, 0o600))
	listPath := filepath.Join(dir, "countersigners.json")
	require.NoError(t, os.WriteFile(listPath, []byte(`[]`), 0o600))

	out, err := invoke(t, "", "countersign", "verify", "--profile", profile.Name, "--directory", listPath, bundlePath)
	require.NoError(t, err)
	var result map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(out), &result), out)
	report := result["countersignatures"].([]interface{})[0].(map[string]interface{})
	assert.Equal(t, "not_independent", report["state"])
	assert.Equal(t, false, report["independent"])
	assert.NotContains(t, report, "detail")
	assert.NotContains(t, out, "not tied to any record key")
}

func TestCountersignVerifyNoEntriesIsNone(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	assert.Empty(t, reports)
	assert.Equal(t, "none", summary)
}

// TestCountersignVerifyUnknownTypeIsUnverifiedNotRejected exercises the -00
// spec's own reserved slot: an entry of a type this CLI does not define (the
// initial registered "cose-sign1") must be reported unverified, never fail
// the bundle and never be silently dropped.
func TestCountersignVerifyUnknownTypeIsUnverifiedNotRejected(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	raw := map[string]interface{}{"type": "cose-sign1", "signature": "not-a-real-cose-sign1"}
	bundle["countersignatures"] = []interface{}{raw}

	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "unverified", reports[0].State)
	assert.Equal(t, "unverified", summary)
}

// TestCountersignVerifyRequiresADirectory: no countersigner list is
// privileged by the CLI, so verify names one or refuses (exit 2).
func TestCountersignVerifyRequiresADirectory(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	_, err = invoke(t, "", "countersign", "verify", "--profile", profile.Name, path)
	assert.Equal(t, 2, ExitCode(err))
	// What the operator sees says what to do, not only "invalid input".
	assert.Contains(t, SafeError(err), "--directory is required")
}

func TestValidateDirectoryTakesAnHTTPSURLOrAFile(t *testing.T) {
	for _, ok := range []string{"https://example.org/countersigners.json", "countersigners.json", "/tmp/dir/list.json"} {
		got, err := validateDirectory(ok)
		require.NoError(t, err, ok)
		assert.Equal(t, ok, got)
	}
	for _, refused := range []string{"", "http://example.org/list.json", "https://user:pw@example.org/list.json", "https://example.org/list.json#frag", "file:///tmp/list.json"} {
		_, err := validateDirectory(refused)
		assert.ErrorIs(t, err, ErrInput, refused)
		assert.Contains(t, SafeError(err), "--directory", refused)
	}
}

func TestDecodeCountersignerDirectoryAcceptsBothShapes(t *testing.T) {
	bare, err := decodeCountersignerDirectory([]byte(`[{"name":"A","key_ids":["aa"]}]`))
	require.NoError(t, err)
	assert.Equal(t, []countersignerDirectoryRow{{Name: "A", KeyIDs: []string{"aa"}}}, bare.Countersigners)

	object, err := decodeCountersignerDirectory([]byte(`{"witnesses":[{"name":"W"}],"countersigners":[{"name":"A","key_ids":["aa"],"endpoint":"https://a.example"}]}`))
	require.NoError(t, err)
	assert.Equal(t, "https://a.example", object.Countersigners[0].Endpoint)

	_, err = decodeCountersignerDirectory([]byte(`{"witnesses":[]}`))
	assert.ErrorIs(t, err, ErrInput, "an object with no countersigners array")
	assert.Contains(t, SafeError(err), "no countersigners array")
	_, err = decodeCountersignerDirectory([]byte(`[{"name":"A","key_ids":["aa"],"score":5}]`))
	assert.ErrorIs(t, err, ErrInput, "a row with a field this CLI does not define")
	_, err = decodeCountersignerDirectory([]byte(`"not a directory"`))
	assert.ErrorIs(t, err, ErrInput)
}

// liveDirectorySHA256 pins testdata/countersigners-bare-array.json: a saved,
// byte-for-byte copy of a live countersigner's published list, in the bare
// [{name, key_ids}] shape.
const liveDirectorySHA256 = "199116ee61c452a848da4ccff030d2f484326bb36bd2d05d0800e700ec9830bb"

func TestASavedLiveCountersignerListResolvesItsKey(t *testing.T) {
	path := filepath.Join("testdata", "countersigners-bare-array.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, liveDirectorySHA256, hex.EncodeToString(sum[:]), "the saved list drifted from the copy it was taken as")

	dir, err := fetchCountersignerDirectory(t.Context(), nil, path)
	require.NoError(t, err)
	require.Len(t, dir.Countersigners, 1)
	row, found := resolveSigner(dir, "26305f8760045f56ed4e8833ba502410cd6a2bdacfb52382c070140cbfa2f4fd")
	require.True(t, found)
	assert.Equal(t, "Action State Group", row.Name)
	_, found = resolveSigner(dir, strings.Repeat("ab", 32))
	assert.False(t, found)
}

// TestCountersignVerifyResolvesAgainstADirectoryFile runs the real command
// with --directory naming a local bare-array file: a countersigner the file
// lists is resolved; one it does not list is an unresolved signer.
func TestCountersignVerifyResolvesAgainstADirectoryFile(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, signerKey := countersignerEntry(t, digest, []CountersignCheck{{Name: "range membership", Result: "established"}})
	encodedEntry, err := json.Marshal(entry)
	require.NoError(t, err)
	var rawEntry interface{}
	require.NoError(t, json.Unmarshal(encodedEntry, &rawEntry))
	bundle["countersignatures"] = []interface{}{rawEntry}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	require.NoError(t, os.WriteFile(bundlePath, encoded, 0o600))

	partyA, partyB := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	for _, tc := range []struct {
		list          string
		state         string
		independentOf []interface{}
	}{
		{`[{"name":"Countersign Test Operator","key_ids":["` + signerKey + `"]}]`, "resolved", nil},
		// The row's independent_of is reported as the row states it.
		{`[{"name":"Countersign Test Operator","key_ids":["` + signerKey + `"],"independent_of":["` + partyA + `","` + partyB + `"]}]`, "resolved", []interface{}{partyA, partyB}},
		// A list on another signer's row is never reported for this one.
		{`[{"name":"Someone Else","key_ids":["` + strings.Repeat("cd", 32) + `"],"independent_of":["` + partyA + `"]}]`, "unresolved_signer", nil},
	} {
		listPath := filepath.Join(dir, "countersigners.json")
		require.NoError(t, os.WriteFile(listPath, []byte(tc.list), 0o600))
		out, err := invoke(t, "", "countersign", "verify", "--profile", profile.Name, "--directory", listPath, bundlePath)
		var result map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(out), &result), out)
		reports := result["countersignatures"].([]interface{})
		require.Len(t, reports, 1)
		report := reports[0].(map[string]interface{})
		assert.Equal(t, tc.state, report["state"], tc.list)
		// Neither unmatched branch claims independence: the member is absent
		// (a reader takes the verdict from state) and detail carries the ruled
		// wording.
		assert.NotContains(t, report, "independent", tc.list)
		assert.Equal(t, "signed by a key not tied to any record key in this Bundle", report["detail"], tc.list)
		if tc.independentOf == nil {
			assert.NotContains(t, report, "signer_independent_of", tc.list)
		} else {
			assert.Equal(t, tc.independentOf, report["signer_independent_of"], tc.list)
		}
		if tc.state == "resolved" {
			assert.NoError(t, err)
		} else {
			assert.ErrorIs(t, err, ErrPartial)
		}
	}
}

func submittedBundle(t *testing.T, submission countersignSubmission) map[string]interface{} {
	t.Helper()
	bundle, err := DecodeBundleJSON(submission.Bundle)
	require.NoError(t, err)
	return bundle
}

func mustDigest(t *testing.T, bundle map[string]interface{}) string {
	t.Helper()
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	return digest
}

// TestCountersignBundleAgreesWithPythonVerifier is the cross-implementation
// agreement check §7b requires for anything computing a digest or
// canonicalization another one of our implementations also computes: the
// same withheld bundle, verified independently by the Python bundle_verifier,
// must reach the same digest and the same pass/withheld verdicts as the Go
// side already asserts inside AssembleBundle. scripts/test.sh runs it against
// the pinned verifier (crossCheckPython).
func TestCountersignBundleAgreesWithPythonVerifier(t *testing.T) {
	pythonPath := crossCheckPython(t, "import agent_action_capsule.bundle")

	bundle, _, _ := withheldBundleFixture(t)
	goResult := aacbundle.VerifyBundle(bundle)
	goDigest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)

	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	bundleFile := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(bundleFile, encoded, 0o600))

	const script = `
import json, sys
from agent_action_capsule import bundle as b
with open(sys.argv[1]) as f:
    value = json.load(f)
result = b.verify_bundle(value)
print(json.dumps({
    "bundle_digest": b.bundle_digest(value),
    "graph_closure": result.graph_closure.status,
    "interval_coverage": result.interval_coverage.status,
    "per_record_membership": result.per_record_membership.status,
}))
`
	out, err := exec.Command(pythonPath, "-c", script, bundleFile).Output()
	require.NoError(t, err, "python bundle verifier invocation failed")
	var pyResult struct {
		BundleDigest        string `json:"bundle_digest"`
		GraphClosure        string `json:"graph_closure"`
		IntervalCoverage    string `json:"interval_coverage"`
		PerRecordMembership string `json:"per_record_membership"`
	}
	require.NoError(t, json.Unmarshal(out, &pyResult))

	assert.Equal(t, goDigest, pyResult.BundleDigest, "Go and Python must compute the identical bundle digest")
	assert.Equal(t, goResult.GraphClosure.Status, pyResult.GraphClosure)
	assert.Equal(t, goResult.IntervalCoverage.Status, pyResult.IntervalCoverage)
	assert.Equal(t, goResult.PerRecordMembership.Status, pyResult.PerRecordMembership)
	assert.Equal(t, "pass", pyResult.GraphClosure)
	assert.Equal(t, "pass", pyResult.IntervalCoverage)
	assert.Equal(t, "pass", pyResult.PerRecordMembership)
}

// countersignVectorSHA256 pins testdata/countersign-v1.json to the golden
// vector capsule-anchor generates and commits
// (packages/tests/countersign/vectors/countersign-v1.json). The two copies
// must stay byte-identical: regenerate there, copy here, update this pin.
const countersignVectorSHA256 = "8d4ccf3850325267c07bae3f82882185694a719ca822093ac129da11cccc0ca2"

type countersignVector struct {
	SignerPublicKeyHex   string                 `json:"signer_public_key_hex"`
	ProducerPublicKeyHex string                 `json:"producer_public_key_hex"`
	Directory            json.RawMessage        `json:"directory"`
	Bundle               map[string]interface{} `json:"bundle"`
	BundleDigest         string                 `json:"bundle_digest"`
	SigningInput         string                 `json:"signing_input"`
	Entry                interface{}            `json:"entry"`
	Negative             []struct {
		Name   string            `json:"name"`
		Entry  interface{}       `json:"entry"`
		Expect map[string]string `json:"expect"`
	} `json:"negative"`
}

func loadCountersignVector(t *testing.T) countersignVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "countersign-v1.json"))
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, countersignVectorSHA256, hex.EncodeToString(sum[:]), "testdata/countersign-v1.json drifted from the pinned golden vector")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var vector countersignVector
	require.NoError(t, decoder.Decode(&vector))
	return vector
}

// verifyVectorEntry attaches entry to a copy of the vector's bundle and runs
// the real countersign verify core against the vector's directory.
func verifyVectorEntry(t *testing.T, vector countersignVector, entry interface{}) (string, []CountersignatureReport, string, error) {
	t.Helper()
	bundle, err := JSONValue(vector.Bundle)
	require.NoError(t, err)
	bundleMap, ok := bundle.(map[string]interface{})
	require.True(t, ok)
	bundleMap["countersignatures"] = []interface{}{entry}
	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(vector.Directory)
	}))
	t.Cleanup(dirServer.Close)
	client := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}
	trusted, err := ParseKeys([]string{vector.ProducerPublicKeyHex})
	require.NoError(t, err)
	return VerifyCountersignatures(t.Context(), client, dirServer.URL, bundleMap, trusted)
}

// TestCountersignGoldenVectorSigningInput checks this CLI builds exactly the
// vector's signing input, UTF8(JCS({over, signer, statement, type})), from
// the entry.
func TestCountersignGoldenVectorSigningInput(t *testing.T) {
	vector := loadCountersignVector(t)
	entry, ok := vector.Entry.(map[string]interface{})
	require.True(t, ok)
	over, _ := entry["over"].(string)
	entryType, _ := entry["type"].(string)
	message, err := CountersignSigningInput(over, entry["signer"], entry["statement"], entryType)
	require.NoError(t, err)
	assert.Equal(t, vector.SigningInput, string(message))
}

// TestCountersignGoldenVectorVerifies is the cross-language acceptance proof:
// an entry produced by capsule-anchor's real signer and log verifies here,
// signature and receipt, and resolves against the directory.
func TestCountersignGoldenVectorVerifies(t *testing.T) {
	vector := loadCountersignVector(t)
	digest, reports, summary, err := verifyVectorEntry(t, vector, vector.Entry)
	require.NoError(t, err, "the anchor-produced golden entry must verify")
	assert.Equal(t, vector.BundleDigest, digest)
	require.Len(t, reports, 1)
	assert.Equal(t, "resolved", reports[0].State)
	assert.Equal(t, "Countersign Test Operator", reports[0].SignerName)
	assert.Equal(t, receiptVerified, reports[0].Receipt, reports[0].ReceiptDetail)
	assert.Nil(t, reports[0].Independent)
	assert.Equal(t, notTiedDetail, reports[0].Detail)
	assert.Equal(t, "resolved", summary)
	require.Len(t, reports[0].Checks, 5)
	assert.Equal(t, CountersignCheck{Name: "range membership", Result: "failed"}, reports[0].Checks[1])
}

// TestCountersignGoldenVectorNegatives runs every negative case in the
// vector. flipped-result is the one this fix exists for: the genuine
// signature with one result rewritten "failed" -> "established" must fail.
func TestCountersignGoldenVectorNegatives(t *testing.T) {
	vector := loadCountersignVector(t)
	names := map[string]bool{}
	for _, tc := range vector.Negative {
		names[tc.Name] = true
		t.Run(tc.Name, func(t *testing.T) {
			_, reports, _, err := verifyVectorEntry(t, vector, tc.Entry)
			require.NoError(t, err)
			if tc.Expect["signature"] == "invalid" {
				require.Len(t, reports, 1)
				assert.Equal(t, "invalid", reports[0].State, "a countersignature whose signing input was altered must fail verification")
				assert.Contains(t, reports[0].Detail, "does not verify")
				assert.Nil(t, reports[0].Checks, "checks of an invalid entry must never be displayed")
				require.Error(t, HasInvalidCountersignature(reports))
				return
			}
			require.Len(t, reports, 1)
			assert.Equal(t, tc.Expect["receipt"], reports[0].Receipt)
			assert.NotEmpty(t, reports[0].ReceiptDetail)
			if tc.Name == "receipt-for-other-statement-no-entry-hash" {
				// With no entry_hash to compare, the receipt must fail on
				// the inclusion proof or the receipt signature itself.
				assert.NotContains(t, reports[0].ReceiptDetail, "entry_hash")
			}
			assert.Equal(t, "resolved", reports[0].State, "an unverified receipt does not invalidate the entry")
		})
	}
	for _, name := range []string{"flipped-result", "digest-only-signature", "spoofed-signer-id", "signature-without-signer", "receipt-for-other-statement", "receipt-for-other-statement-no-entry-hash"} {
		assert.True(t, names[name], "golden vector is missing negative case %q", name)
	}
}

// TestCountersignRequestRefusesFlippedResult covers the request path: a
// service response whose statement was altered after signing is refused
// before it is ever attached to the bundle file.
func TestCountersignRequestRefusesFlippedResult(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "range membership", Result: "failed"}})
	entry.Statement.Checks[0].Result = "established"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(countersignSubmissionResponse{Countersignatures: []CountersignatureEntry{entry}}))
	}))
	defer server.Close()
	client := &http.Client{Transport: server.Client().Transport, Timeout: 5 * time.Second}
	submission, gotDigest, err := buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
	require.NoError(t, err)
	_, err = requestCountersignatures(t.Context(), client, server.URL, submission, gotDigest)
	require.Error(t, err)
	assert.ErrorContains(t, err, "does not verify")
}

// invokeCountersignVerify writes bundle to a file and runs the real
// `countersign verify` command against it under profile.
func invokeCountersignVerify(t *testing.T, profile Profile, bundle map[string]interface{}) (map[string]interface{}, error) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	encoded, err := json.Marshal(bundle)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	out, err := invoke(t, "", "countersign", "verify", "--profile", profile.Name, "--directory", "https://directory.invalid/witnesses.json", path)
	var result map[string]interface{}
	if out != "" {
		_ = json.Unmarshal([]byte(out), &result)
	}
	return result, err
}

// TestCountersignVerifyUnknownTypeExitsPartial: an entry this CLI cannot
// verify must not let the command report success.
func TestCountersignVerifyUnknownTypeExitsPartial(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	bundle["countersignatures"] = []interface{}{map[string]interface{}{"type": "countersign/v2", "signer": map[string]interface{}{"id": "x", "key_id": "ab"}}}
	result, err := invokeCountersignVerify(t, profile, bundle)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, 3, ExitCode(err))
	assert.Equal(t, "unverified", result["summary"])
}

// TestCountersignVerifyInvalidEntryIsReportedNotFatal: one tampered entry is
// reported invalid with its checks hidden, and the other entries are still
// verified and reported.
func TestCountersignVerifyInvalidEntryIsReportedNotFatal(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	tampered, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "range membership", Result: "failed"}})
	tampered.Statement.Checks[0].Result = "established"
	good, goodKey := countersignerEntry(t, digest, []CountersignCheck{{Name: "cadence", Result: "established"}})
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{tampered, good}))

	directory := countersignerDirectory{Countersigners: []countersignerDirectoryRow{{Name: "Countersign Test Operator", KeyIDs: []string{goodKey}}}}
	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(directory))
	}))
	defer dirServer.Close()
	client := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)

	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, dirServer.URL, bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 2)
	assert.Equal(t, "invalid", reports[0].State)
	assert.Contains(t, reports[0].Detail, "does not verify")
	assert.Nil(t, reports[0].Checks, "checks of an invalid entry must never be displayed")
	assert.Nil(t, reports[0].Independent)
	assert.Empty(t, reports[0].RecomputedAt)
	assert.Equal(t, "resolved", reports[1].State)
	assert.Equal(t, "resolved", summary)
}

// TestCountersignVerifyInvalidEntryFailsTheCommand: the command still exits
// non-zero when any entry is invalid, after reporting every entry.
func TestCountersignVerifyInvalidEntryFailsTheCommand(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "range membership", Result: "failed"}})
	entry.Statement.Checks[0].Result = "established"
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))

	result, err := invokeCountersignVerify(t, profile, bundle)
	require.Error(t, err)
	assert.Equal(t, 1, ExitCode(err))
	assert.Equal(t, "invalid", result["summary"])
	reports, ok := result["countersignatures"].([]interface{})
	require.True(t, ok)
	require.Len(t, reports, 1)
	report := reports[0].(map[string]interface{})
	assert.Equal(t, "invalid", report["state"])
	assert.NotContains(t, report, "checks")
}

// TestCountersignVerifyNonArrayCountersignaturesIsAnError: a present
// countersignatures member that is not an array is malformed, never "none".
func TestCountersignVerifyNonArrayCountersignaturesIsAnError(t *testing.T) {
	for name, value := range map[string]interface{}{
		"object": map[string]interface{}{"type": "countersign/v1"},
		"string": "countersigned",
		"null":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			bundle, profile, _ := withheldBundleFixture(t)
			bundle["countersignatures"] = value
			trusted, err := ParseKeys(profile.TrustedKeys)
			require.NoError(t, err)
			client := &http.Client{Timeout: 5 * time.Second}
			_, _, summary, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
			require.Error(t, err, "a non-array countersignatures member must not be reported as %q", summary)
			assert.ErrorIs(t, err, ErrInput)

			_, err = invokeCountersignVerify(t, profile, bundle)
			assert.Equal(t, 2, ExitCode(err))
		})
	}
}

// TestCountersignVerifyRequiresLowercaseHex: signature and signer.key_id are
// lowercase hexadecimal on the wire; an otherwise-valid entry spelled in
// uppercase is invalid.
func TestCountersignVerifyRequiresLowercaseHex(t *testing.T) {
	for _, field := range []string{"signature", "key_id"} {
		t.Run(field, func(t *testing.T) {
			bundle, profile, _ := withheldBundleFixture(t)
			digest, err := aacbundle.BundleDigest(bundle)
			require.NoError(t, err)
			entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "cadence", Result: "established"}})
			if field == "signature" {
				entry.Signature = strings.ToUpper(entry.Signature)
			} else {
				entry.Signer.KeyID = strings.ToUpper(entry.Signer.KeyID)
			}
			require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))
			trusted, err := ParseKeys(profile.TrustedKeys)
			require.NoError(t, err)
			client := &http.Client{Timeout: 5 * time.Second}
			_, reports, _, err := VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
			require.NoError(t, err)
			require.Len(t, reports, 1)
			assert.Equal(t, "invalid", reports[0].State)
			assert.Contains(t, reports[0].Detail, "lowercase")
		})
	}
}

// TestCountersignVerifyMissingTypeIsVerifiedAsV1 pins the tolerance for an
// entry with an empty "type": it is verified as countersign/v1, over a
// signing input carrying "type": "countersign/v1".
func TestCountersignVerifyMissingTypeIsVerifiedAsV1(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "cadence", Result: "established"}})
	entry.Type = ""
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	client := &http.Client{Timeout: 5 * time.Second}
	_, _, _, err = VerifyCountersignatures(t.Context(), client, "https://directory.invalid/witnesses.json", bundle, trusted)
	// Valid and independent, so verify goes on to fetch the (unreachable)
	// directory: the signature itself was accepted.
	require.ErrorContains(t, err, "countersigner directory")
}

// TestCountersignVerifySpoofedSignerIDIsInvalid: signer is inside the signing
// input, so rewriting signer.id after signing (to borrow another
// countersigner's name) makes the entry invalid, and the request path
// refuses it.
func TestCountersignVerifySpoofedSignerIDIsInvalid(t *testing.T) {
	bundle, profile, key := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "cadence", Result: "established"}})
	entry.Signer.ID = "did:web:someone-else.example"

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(countersignSubmissionResponse{Countersignatures: []CountersignatureEntry{entry}}))
	}))
	defer server.Close()
	client := &http.Client{Transport: server.Client().Transport, Timeout: 5 * time.Second}
	submission, gotDigest, err := buildCountersignSubmission(BundleOf(bundle), "30d", profile.LogID, key, Profile{})
	require.NoError(t, err)
	_, err = requestCountersignatures(t.Context(), client, server.URL, submission, gotDigest)
	require.ErrorContains(t, err, "does not verify")

	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	_, reports, _, err := VerifyCountersignatures(t.Context(), &http.Client{Timeout: 5 * time.Second}, "https://directory.invalid/witnesses.json", bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "invalid", reports[0].State)
	assert.Nil(t, reports[0].Checks)
}

// DecodeBundleJSON is aacbundle.Decode under the input class: one JSON
// object, numbers kept, and nothing after it.
func TestDecodeBundleJSONReadsOneObject(t *testing.T) {
	value, err := DecodeBundleJSON([]byte(`{"checkpoint":{"mmr_size":8}}`))
	require.NoError(t, err)
	require.Equal(t, json.Number("8"), value["checkpoint"].(map[string]interface{})["mmr_size"])
	for name, raw := range map[string]string{
		"not JSON":       `{"root":`,
		"trailing data":  `{"root":"a"} {}`,
		"an array":       `[{"root":"a"}]`,
		"invalid UTF-8":  "{\"a\":\"\xff\"}",
		"lone surrogate": `{"a":"\ud800"}`,
	} {
		_, err := DecodeBundleJSON([]byte(raw))
		require.ErrorIs(t, err, ErrInput, name)
		require.Contains(t, SafeError(err), "the bundle file is not valid JSON", name)
	}
}

// TestProfileCountersignDirectory: the profile names one countersigner
// directory, held to the bar countersign verify --directory is; an update of
// another field keeps it, and an empty value removes it.
func TestProfileCountersignDirectory(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	p, _ := profileFixture(t)
	require.NoError(t, SaveProfile(p, false))

	for _, refused := range []string{"http://example.org/list.json", "https://user:pw@example.org/list.json", "https://example.org/list.json#frag"} {
		_, err := invoke(t, "", "profile", "update", "--profile", p.Name, "--countersign-directory", refused)
		require.ErrorIs(t, err, ErrInput, refused)
		assert.Contains(t, SafeError(err), "--countersign-directory must be", refused)
	}
	stored, err := LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Empty(t, stored.Countersign.Directory, "nothing was written")
	// A profile that names none shows nothing new.
	shown, err := invoke(t, "", "profile", "show", p.Name)
	require.NoError(t, err)
	assert.NotContains(t, shown, "Countersign")

	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--countersign-directory", "https://example.org/countersigners.json")
	require.NoError(t, err)
	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--clock-tolerance", "2m")
	require.NoError(t, err)
	stored, err = LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, "https://example.org/countersigners.json", stored.Countersign.Directory)

	// A file is kept by its absolute path, whatever directory the command
	// ran from.
	t.Chdir(t.TempDir())
	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--countersign-directory", "countersigners.json")
	require.NoError(t, err)
	stored, err = LoadProfile(p.Name)
	require.NoError(t, err)
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(wd, "countersigners.json"), stored.Countersign.Directory)

	// An update of another field leaves a stored value as it is, even one
	// written by hand.
	stored.Countersign.Directory = "by-hand.json"
	require.NoError(t, SaveProfile(stored, true))
	t.Chdir(t.TempDir())
	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--clock-tolerance", "3m")
	require.NoError(t, err)
	stored, err = LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Equal(t, "by-hand.json", stored.Countersign.Directory)

	_, err = invoke(t, "", "profile", "update", "--profile", p.Name, "--countersign-directory", "")
	require.NoError(t, err)
	stored, err = LoadProfile(p.Name)
	require.NoError(t, err)
	assert.Empty(t, stored.Countersign.Directory)
}

// The evidencebook fixtures in testdata/countersign/time-marker are copied from
// evidencebook main at bc3afe7d (SOURCE.md there): withheld bundles whose
// records are sealed by evidencebook's book sealer, each carrying its signed
// evidence_time_marker member (or none, for legacy-record).
func timeMarkerFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "countersign", "time-marker", name+".json"))
	require.NoError(t, err)
	return raw
}

func decodedTimeMarkerFixture(t *testing.T, name string) map[string]interface{} {
	t.Helper()
	bundle, err := DecodeBundleJSON(timeMarkerFixture(t, name))
	require.NoError(t, err)
	return bundle
}

// resealCapsule recomputes a capsule's capsule_id after a change and signs it
// with key, as a producer would, so a test can set any member value behind a
// valid identity and signature.
func resealCapsule(t *testing.T, capsule map[string]interface{}, key ed25519.PrivateKey) {
	t.Helper()
	preimage := map[string]interface{}{}
	for name, member := range capsule {
		if name != "capsule_id" && !canonical.LocalOnlyFields[name] {
			preimage[name] = member
		}
	}
	data, err := canonical.JCS(preimage)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	capsule["capsule_id"] = hex.EncodeToString(sum[:])
	public := key.Public().(ed25519.PublicKey)
	contentType := "application/agent-action-capsule-id"
	protected := append([]byte{0xa3, 0x03, 0x78, byte(len(contentType))}, contentType...)
	protected = append(protected, 0x04, 0x58, ed25519.PublicKeySize)
	protected = append(protected, public...)
	protected = append(protected, 0x01, 0x27)
	message := cose.NewSign1Message()
	message.Headers.RawProtected = append([]byte{0x58, byte(len(protected))}, protected...)
	message.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
	message.Payload = sum[:]
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, key)
	require.NoError(t, err)
	require.NoError(t, message.Sign(rand.Reader, nil, signer))
	envelope, err := message.MarshalCBOR()
	require.NoError(t, err)
	capsule["signature"] = hex.EncodeToString(envelope)
	capsule["key_id"] = hex.EncodeToString(public)
}

func firstRecord(t *testing.T, bundle map[string]interface{}) map[string]interface{} {
	t.Helper()
	records, ok := bundle["records"].([]interface{})
	require.True(t, ok)
	record, ok := records[0].(map[string]interface{})
	require.True(t, ok)
	return record
}

func countersignClientFor(server *httptest.Server) func() *http.Client {
	return func() *http.Client {
		return &http.Client{Transport: server.Client().Transport, Timeout: 5 * time.Second}
	}
}

// invokeCountersign runs a countersign command whose HTTP client trusts server.
func invokeCountersign(t *testing.T, server *httptest.Server, args ...string) (string, error) {
	t.Helper()
	root, _ := buildTreeFor(true, args, []*cobra.Command{countersignCommands(countersignClientFor(server))})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func runCapsulectlCountersign(t *testing.T, server *httptest.Server, args ...string) (int, string, string) {
	t.Helper()
	root, _ := buildTreeFor(true, args, []*cobra.Command{countersignCommands(countersignClientFor(server))})
	root.SetArgs(args)
	var stderr bytes.Buffer
	f, e := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, e)
	t.Cleanup(func() { _ = f.Close() })
	code := runTo(t.Context(), root, "capsulectl", f, &stderr)
	b, e := os.ReadFile(f.Name())
	require.NoError(t, e)
	return code, string(b), stderr.String()
}

// The command, run against a local TLS countersign stub, refuses each marked
// fixture before anything is signed, sent or written (the stub sees no
// request and the bundle file is byte for byte unchanged), and sends the
// unmarked and legacy fixtures once, writing the countersignature back; the
// legacy one reports how many records carry no time marker.
func TestCountersignRequestCommandReadsTheSignedTimeMarker(t *testing.T) {
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var submission countersignSubmission
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		require.NoError(t, decoder.Decode(&submission))
		entry, _ := countersignerEntry(t, mustDigest(t, submittedBundle(t, submission)), []CountersignCheck{{Name: "chain_consistency", Result: "pass"}})
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(countersignSubmissionResponse{Countersignatures: []CountersignatureEntry{entry}}))
	}))
	defer server.Close()

	cases := []struct {
		fixture string
		refused string
		note    string
	}{
		{"placed-record", "was placed at a time the caller stated (its signed evidence_time_marker carries placement)", ""},
		{"placed-close", "closes 2 records placed at times the caller stated (its signed evidence_time_marker carries placed_records)", ""},
		{"reproduced-record", "reproduced scratch book (its signed evidence_time_marker carries reproduction)", ""},
		{"new-unmarked", "", ""},
		{"legacy-record", "", "3 of 3 records carry no time marker and show no record header; this command did not check how they were timed."},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			raw := timeMarkerFixture(t, tc.fixture)
			path := filepath.Join(t.TempDir(), "bundle.json")
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			requests.Store(0)
			out, err := invokeCountersign(t, server, "countersign", "request", "--profile", profile.Name, "--service", server.URL, "--window", "30d", "--bundle", path)
			after, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			if tc.refused != "" {
				require.ErrorIs(t, err, ErrInput)
				assert.ErrorContains(t, err, tc.refused)
				assert.Zero(t, requests.Load(), "a refused bundle is never sent")
				assert.Equal(t, raw, after)
				return
			}
			require.NoError(t, err)
			assert.EqualValues(t, 1, requests.Load())
			assert.NotEqual(t, raw, after, "the countersignature is written back")
			var result map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(out), &result))
			if tc.note == "" {
				assert.NotContains(t, result, "time_marker_note")
			} else {
				assert.Equal(t, tc.note, result["time_marker_note"])
			}
		})
	}
}

// A verified {"rule":1} is accepted whatever its record is; legacy records,
// which carry no member, get the note with the count and the plain fact, and
// a bundle whose every record carries a member gets none.
func TestCountersignTimeMarkerNote(t *testing.T) {
	assert.Empty(t, timeMarkerNote(BundleOf(decodedTimeMarkerFixture(t, "new-unmarked")), Profile{}))
	legacy := decodedTimeMarkerFixture(t, "legacy-record")
	require.NoError(t, refuseCallerTimedBundle(BundleOf(legacy), Profile{}))
	assert.Equal(t, "3 of 3 records carry no time marker and show no record header; this command did not check how they were timed.", timeMarkerNote(BundleOf(legacy), Profile{}))
	// A shown header is checked by the header refusals, so it is not counted.
	firstRecord(t, legacy)["evidence_record_header"] = map[string]interface{}{"record_type": "message"}
	assert.Equal(t, "2 of 3 records carry no time marker and show no record header; this command did not check how they were timed.", timeMarkerNote(BundleOf(legacy), Profile{}))
	require.NoError(t, refuseCallerTimedBundle(BundleOf(decodedTimeMarkerFixture(t, "new-unmarked")), Profile{}))

	// A header original held to its capsule's agent_input_digest is examined,
	// so its record leaves the count.
	withHeader := decodedTimeMarkerFixture(t, "legacy-record")
	original := map[string]interface{}{"v": json.Number("1"), "book_id": "book-1", "seq": json.Number("3"), "record_type": "message", "epistemic_type": "statement", "committed_at": "2026-12-06T07:00:00Z", "links": []interface{}{}}
	digest, err := canonical.JSONDigest(original)
	require.NoError(t, err)
	record := firstRecord(t, withHeader)
	record["model_attestation"] = map[string]interface{}{"compute_attestation": map[string]interface{}{"agent_input_digest": digest}}
	encoded, err := json.Marshal(original)
	require.NoError(t, err)
	withHeader["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{record["capsule_id"].(string): base64.RawURLEncoding.EncodeToString(encoded)}}
	require.NoError(t, refuseCallerTimedBundle(BundleOf(withHeader), Profile{}))
	assert.Equal(t, "2 of 3 records carry no time marker and show no record header; this command did not check how they were timed.", timeMarkerNote(BundleOf(withHeader), Profile{}))

	// Only a header the guard actually examined is left out of the count: a
	// null or non-object records[] header, and an input original that is not an
	// Evidence Record header, are not.
	for name, mutate := range map[string]func(bundle, record map[string]interface{}){
		"null header":       func(_, record map[string]interface{}) { record["evidence_record_header"] = nil },
		"non-object header": func(_, record map[string]interface{}) { record["evidence_record_header"] = "x" },
		"business input original": func(bundle, record map[string]interface{}) {
			input := map[string]interface{}{"order": "1"}
			digest, err := canonical.JSONDigest(input)
			require.NoError(t, err)
			record["model_attestation"] = map[string]interface{}{"compute_attestation": map[string]interface{}{"agent_input_digest": digest}}
			raw, err := json.Marshal(input)
			require.NoError(t, err)
			bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{record["capsule_id"].(string): base64.RawURLEncoding.EncodeToString(raw)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := decodedTimeMarkerFixture(t, "legacy-record")
			mutate(bundle, firstRecord(t, bundle))
			require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
			assert.Equal(t, "3 of 3 records carry no time marker and show no record header; this command did not check how they were timed.", timeMarkerNote(BundleOf(bundle), Profile{}))
		})
	}
}

// Every record is checked, not only the first: a later capsule carrying a
// placed member under a valid identity and signature refuses the bundle and is
// named, behind a first record that is a verified {"rule":1}.
func TestCountersignRefusesAMarkedLaterRecord(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	bundle := decodedTimeMarkerFixture(t, "new-unmarked")
	require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
	records := bundle["records"].([]interface{})
	later := records[len(records)-1].(map[string]interface{})
	later[timeMarkerMember] = map[string]interface{}{"rule": json.Number("1"), "placement": "stated"}
	resealCapsule(t, later, key)
	err = refuseCallerTimedBundle(BundleOf(bundle), Profile{})
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, later["capsule_id"].(string))
	assert.ErrorContains(t, err, "carries placement")
}

// A member behind a valid capsule_id and producer signature (resealed with a
// test key) is read; every shape the sealer never writes is refused, and so
// is a member that cannot be trusted: a changed member under the old id, a
// matching id under an invalid signature, a missing signature.
func TestCountersignRefusesUntrustedOrInvalidTimeMarker(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	obj := func(members ...interface{}) map[string]interface{} {
		m := map[string]interface{}{}
		for i := 0; i < len(members); i += 2 {
			m[members[i].(string)] = members[i+1]
		}
		return m
	}
	one := json.Number("1")
	cases := []struct {
		name    string
		member  interface{}
		refused string
	}{
		{"rule only", obj("rule", one), ""},
		{"placement", obj("rule", one, "placement", "stated"), "carries placement"},
		{"placed_records", obj("rule", one, "placed_records", json.Number("3")), "carries placed_records"},
		{"reproduction", obj("rule", one, "reproduction", "caller"), "carries reproduction"},
		{"null", nil, "invalid evidence_time_marker (it is not an object)"},
		{"not an object", "stated", "it is not an object"},
		{"no rule", obj("placement", "stated"), "a rule that is not 1"},
		{"unknown rule", obj("rule", json.Number("2")), "a rule that is not 1"},
		{"unknown member", obj("rule", one, "x", one), `unknown member "x"`},
		{"placement other value", obj("rule", one, "placement", "backfilled"), `placement that is not "stated"`},
		{"reproduction other value", obj("rule", one, "reproduction", "yes"), `reproduction that is not "caller"`},
		{"placed_records zero", obj("rule", one, "placed_records", json.Number("0")), "count of at least 1"},
		{"placed_records negative", obj("rule", one, "placed_records", json.Number("-1")), "count of at least 1"},
		{"placed_records string", obj("rule", one, "placed_records", "2"), "count of at least 1"},
		{"placement with a count", obj("rule", one, "placement", "stated", "placed_records", one), "no record carries together"},
		{"placement with reproduction", obj("rule", one, "placement", "stated", "reproduction", "caller"), "no record carries together"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundle := decodedTimeMarkerFixture(t, "new-unmarked")
			record := firstRecord(t, bundle)
			record[timeMarkerMember] = tc.member
			resealCapsule(t, record, key)
			err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
			if tc.refused == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInput)
			assert.ErrorContains(t, err, tc.refused)
		})
	}

	// Numbers a capsule_id cannot cover (AAC forbids floats and unsafe
	// integers in digest-bearing members) never get past the identity check;
	// the parse refuses them as well.
	for _, value := range []json.Number{"1.0", "1.5", "1e0", "99999999999999999999", "-1", "+1"} {
		_, err := parseTimeMarker(obj("rule", one, "placed_records", value))
		assert.Error(t, err, string(value))
	}
	_, err = parseTimeMarker(obj("rule", json.Number("1.0")))
	assert.Error(t, err)
	// A {"rule":1} capsule is trusted only while its identity and signature hold.
	untrusted := []struct {
		name    string
		mutate  func(record map[string]interface{})
		refused string
	}{
		{"member changed under the old capsule_id", func(r map[string]interface{}) { r[timeMarkerMember] = obj("rule", one, "x", one) }, "capsule_id does not match its content"},
		{"tampered member, id not recomputed", func(r map[string]interface{}) { r[timeMarkerMember] = obj("rule", one, "placement", "stated") }, "capsule_id does not match its content"},
		{"id matches content, signature by another key", func(r map[string]interface{}) {
			resealCapsule(t, r, key)
			r["key_id"] = hex.EncodeToString(other.Public().(ed25519.PublicKey))
		}, "producer signature does not verify"},
		{"id matches content, signature removed", func(r map[string]interface{}) {
			resealCapsule(t, r, key)
			delete(r, "signature")
			delete(r, "key_id")
		}, "producer signature does not verify"},
		{"id matches content, signature corrupted", func(r map[string]interface{}) {
			resealCapsule(t, r, key)
			sig := r["signature"].(string)
			flipped := "0"
			if sig[len(sig)-1] == '0' {
				flipped = "1"
			}
			r["signature"] = sig[:len(sig)-1] + flipped
		}, "producer signature does not verify"},
	}
	for _, tc := range untrusted {
		t.Run(tc.name, func(t *testing.T) {
			bundle := decodedTimeMarkerFixture(t, "new-unmarked")
			require.NoError(t, refuseCallerTimedBundle(BundleOf(bundle), Profile{}))
			tc.mutate(firstRecord(t, bundle))
			err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
			require.ErrorIs(t, err, ErrInput)
			assert.ErrorContains(t, err, tc.refused)
		})
	}

	// A mutation that leaves a member with a placed marker is refused for the
	// marker only once the signature holds: a bad signature is named first.
	bundle := decodedTimeMarkerFixture(t, "placed-record")
	firstRecord(t, bundle)["signature"] = "00"
	err = refuseCallerTimedBundle(BundleOf(bundle), Profile{})
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "producer signature does not verify")
}

// Where a header is shown beside a verified member, the two must say the same:
// {"rule":1} against a header carrying a marker, and a placed member against a
// header carrying none, are both refused as a disagreement, from a record's
// own header and from a disclosed header or input original held to the
// capsule's agent_input_digest.
func TestCountersignTimeMarkerMustAgreeWithAVisibleHeader(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	one := json.Number("1")
	header := func(extra map[string]interface{}) map[string]interface{} {
		h := map[string]interface{}{"v": one, "book_id": "book-1", "seq": json.Number("3"), "record_type": "message", "epistemic_type": "statement", "committed_at": "2026-12-06T07:00:00Z", "links": []interface{}{}}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	placement := map[string]interface{}{"clock": "stated"}
	cases := []struct {
		name   string
		member map[string]interface{}
		header map[string]interface{}
		agrees bool
		field  string
	}{
		{"rule only against a plain header", map[string]interface{}{"rule": one}, header(nil), true, ""},
		{"rule only against a placed header", map[string]interface{}{"rule": one}, header(map[string]interface{}{"placement": placement}), false, "placement"},
		{"rule only against a reproduced header", map[string]interface{}{"rule": one}, header(map[string]interface{}{"reproduction": map[string]interface{}{"clock": "caller"}}), false, "reproduction"},
		{"rule only against a Close over placed records", map[string]interface{}{"rule": one}, header(map[string]interface{}{"placed_records": json.Number("2")}), false, "placed_records"},
		{"rule only against a zero count", map[string]interface{}{"rule": one}, header(map[string]interface{}{"placed_records": json.Number("0")}), true, ""},
	}
	for _, tc := range cases {
		build := func(t *testing.T, ownHeader bool) (map[string]interface{}, map[string]interface{}) {
			bundle := decodedTimeMarkerFixture(t, "new-unmarked")
			record := firstRecord(t, bundle)
			record[timeMarkerMember] = tc.member
			if ownHeader {
				record["evidence_record_header"] = tc.header
			}
			digest, err := canonical.JSONDigest(tc.header)
			require.NoError(t, err)
			record["model_attestation"] = map[string]interface{}{"compute_attestation": map[string]interface{}{"agent_input_digest": digest}}
			resealCapsule(t, record, key)
			return bundle, record
		}
		check := func(t *testing.T, err error) {
			if tc.agrees {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInput)
		}
		t.Run(tc.name+", record header", func(t *testing.T) {
			bundle, _ := build(t, true)
			err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
			check(t, err)
			if !tc.agrees {
				assert.ErrorContains(t, err, "disagrees with its record header on "+tc.field)
			}
		})
		t.Run(tc.name+", disclosed header", func(t *testing.T) {
			bundle, record := build(t, false)
			bundle["disclosures"] = map[string]interface{}{record["capsule_id"].(string): map[string]interface{}{"agent_input": tc.header}}
			err := refuseCallerTimedBundle(BundleOf(bundle), Profile{})
			check(t, err)
			if !tc.agrees {
				assert.ErrorContains(t, err, "disagrees with its record header on "+tc.field)
			}
		})
		t.Run(tc.name+", input original", func(t *testing.T) {
			bundle, record := build(t, false)
			raw, err := json.Marshal(tc.header)
			require.NoError(t, err)
			bundle["extensions"] = map[string]interface{}{InputOriginalsExtension: map[string]interface{}{record["capsule_id"].(string): base64.RawURLEncoding.EncodeToString(raw)}}
			err = refuseCallerTimedBundle(BundleOf(bundle), Profile{})
			check(t, err)
			if !tc.agrees {
				assert.ErrorContains(t, err, "disagrees with its record header on "+tc.field)
			}
		})
	}
}

// The decoder folds a duplicated member name (the last value wins), and the
// guard reads, verifies and the request sends that same folded object, so a
// duplicate cannot show the guard one marker and the service another: a
// folded-in placement fails the identity check, and a duplicate that folds to
// the signed value is the signed value.
func TestCountersignDuplicateTimeMarkerKeysFoldBeforeTheGuard(t *testing.T) {
	raw := string(timeMarkerFixture(t, "new-unmarked"))
	marker := `"evidence_time_marker":{"rule":1}`
	require.Contains(t, raw, marker)
	replaced := func(with string) map[string]interface{} {
		bundle, err := DecodeBundleJSON([]byte(strings.Replace(raw, marker, with, 1)))
		require.NoError(t, err)
		return bundle
	}
	err := refuseCallerTimedBundle(BundleOf(replaced(marker+`,"evidence_time_marker":{"rule":1,"placement":"stated"}`)), Profile{})
	require.ErrorIs(t, err, ErrInput)
	assert.ErrorContains(t, err, "capsule_id does not match its content")
	require.NoError(t, refuseCallerTimedBundle(BundleOf(replaced(`"evidence_time_marker":{"rule":1,"rule":1}`)), Profile{}))
}

// `countersign request` sends the signed submission to the --service URL and
// nowhere else (#738): no redirect is followed, whatever its status, scheme or
// Location, the bundle file stays as it was, and the error never repeats the
// address the service answered with.
func TestCountersignRequestRefusesRedirects(t *testing.T) {
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))

	var targetRequests atomic.Int64
	count := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetRequests.Add(1) })
	tlsTarget := httptest.NewTLSServer(count)
	defer tlsTarget.Close()
	plainTarget := httptest.NewServer(count)
	defer plainTarget.Close()

	for _, tc := range []struct {
		name     string
		status   int
		location string
	}{
		{"301", http.StatusMovedPermanently, tlsTarget.URL},
		{"302", http.StatusFound, tlsTarget.URL},
		{"303", http.StatusSeeOther, tlsTarget.URL},
		{"307", http.StatusTemporaryRedirect, tlsTarget.URL},
		{"308", http.StatusPermanentRedirect, tlsTarget.URL},
		{"307 to plain HTTP", http.StatusTemporaryRedirect, plainTarget.URL},
		{"308 to plain HTTP", http.StatusPermanentRedirect, plainTarget.URL},
		{"302 without Location", http.StatusFound, ""},
		{"307 without Location", http.StatusTemporaryRedirect, ""},
		{"307 with an unparsable Location", http.StatusTemporaryRedirect, "https://%zz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var serviceRequests atomic.Int64
			service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				serviceRequests.Add(1)
				if tc.location != "" {
					w.Header().Set("Location", tc.location)
				}
				w.WriteHeader(tc.status)
			}))
			defer service.Close()
			raw := timeMarkerFixture(t, "new-unmarked")
			path := filepath.Join(t.TempDir(), "bundle.json")
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			targetRequests.Store(0)

			_, err := invokeCountersign(t, service, "countersign", "request", "--profile", profile.Name, "--service", service.URL, "--window", "30d", "--bundle", path)

			require.ErrorIs(t, err, ErrInput)
			assert.Equal(t, 2, ExitCode(err))
			shown := SafeError(err)
			assert.Contains(t, shown, fmt.Sprintf("--service answered with an HTTP %d redirect, which was not followed", tc.status))
			assert.Contains(t, shown, "the --service URL received the signed submission, and it was sent nowhere else")
			if tc.location != "" {
				assert.NotContains(t, shown, tc.location)
			}
			assert.EqualValues(t, 1, serviceRequests.Load())
			assert.Zero(t, targetRequests.Load(), "nothing reaches the redirect target")
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, raw, after)
		})
	}
}

// resealMLDSA is resealCapsule with a deterministic ML-DSA-65 signer; it
// returns the signer's COSE_Key in the hex a profile lists.
func resealMLDSA(t *testing.T, capsule map[string]interface{}, seed byte) string {
	t.Helper()
	seedBytes := make([]byte, mldsa.PrivateKeySize)
	seedBytes[0] = seed
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seedBytes)
	require.NoError(t, err)
	key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: envelope.COSEAlgorithmMLDSA65, Pub: private.PublicKey().Bytes()}
	preimage := map[string]interface{}{}
	for name, member := range capsule {
		if name != "capsule_id" && name != "signature" && name != "key_id" && !canonical.LocalOnlyFields[name] {
			preimage[name] = member
		}
	}
	data, err := canonical.JCS(preimage)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	mode, err := cbor.CanonicalEncOptions().EncMode()
	require.NoError(t, err)
	kid := cosekey.Thumbprint(key, crypto.SHA256)
	protected, err := mode.Marshal(map[int64]interface{}{1: key.Alg, 3: envelope.ContentType, 4: kid})
	require.NoError(t, err)
	toSign, err := mode.Marshal([]interface{}{"Signature1", protected, []byte{}, sum[:]})
	require.NoError(t, err)
	signature, err := private.SignDeterministic(toSign, nil)
	require.NoError(t, err)
	message, err := mode.Marshal(cbor.Tag{Number: 18, Content: []interface{}{protected, map[int64]interface{}{}, sum[:], signature}})
	require.NoError(t, err)
	capsule["capsule_id"] = hex.EncodeToString(sum[:])
	capsule["signature"] = hex.EncodeToString(message)
	capsule["key_id"] = hex.EncodeToString(kid)
	encoded, err := mode.Marshal(map[int64]interface{}{1: key.Kty, 3: key.Alg, -1: key.Pub})
	require.NoError(t, err)
	return hex.EncodeToString(encoded)
}

// countersign request checks a marked ML-DSA record under the profile's
// trusted COSE_Keys: a listed key's record is sent, an unlisted key's is
// refused as not checked, and nothing is sent or written on a refusal.
func TestCountersignRequestCommandChecksMLDSAUnderTheProfileKeys(t *testing.T) {
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var submission countersignSubmission
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		require.NoError(t, decoder.Decode(&submission))
		entry, _ := countersignerEntry(t, mustDigest(t, submittedBundle(t, submission)), []CountersignCheck{{Name: "chain_consistency", Result: "pass"}})
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(countersignSubmissionResponse{Countersignatures: []CountersignatureEntry{entry}}))
	}))
	defer server.Close()

	// A legacy bundle whose first record is marked and ML-DSA signed: a mixed
	// bundle, whose other two records keep the unmarked note.
	build := func(marker string) (map[string]interface{}, string) {
		bundle := decodedTimeMarkerFixture(t, "legacy-record")
		record := firstRecord(t, bundle)
		decoder := json.NewDecoder(strings.NewReader(marker))
		decoder.UseNumber()
		var member interface{}
		require.NoError(t, decoder.Decode(&member))
		record[timeMarkerMember] = member
		return bundle, resealMLDSA(t, record, 1)
	}
	_, otherKey := func() (map[string]interface{}, string) {
		record := map[string]interface{}{}
		return record, resealMLDSA(t, record, 2)
	}()

	cases := []struct {
		name    string
		marker  string
		listed  func(own string) []string
		alter   bool
		refused string
	}{
		{name: "listed key", marker: `{"rule":1}`, listed: func(own string) []string { return []string{own} }},
		{name: "no key", marker: `{"rule":1}`, listed: func(string) []string { return nil }, refused: "so the signature was not checked; add the producer's key with capsulectl profile update --profile " + profile.Name + " --trusted-cose-key <hex COSE_Key>"},
		{name: "wrong key", marker: `{"rule":1}`, listed: func(string) []string { return []string{otherKey} }, refused: "repeat it for each key already listed"},
		{name: "bad signature", marker: `{"rule":1}`, listed: func(own string) []string { return []string{own} }, alter: true, refused: "does not verify under its key_id"},
		{name: "time marker", marker: `{"rule":1,"placement":"stated"}`, listed: func(own string) []string { return []string{own} }, refused: "was placed at a time the caller stated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bundle, own := build(tc.marker)
			if tc.alter {
				record := firstRecord(t, bundle)
				signature, err := hex.DecodeString(record["signature"].(string))
				require.NoError(t, err)
				signature[len(signature)-1] ^= 1
				record["signature"] = hex.EncodeToString(signature)
			}
			p := profile
			p.TrustedCOSEKeys = tc.listed(own)
			require.NoError(t, SaveProfile(p, false))
			t.Cleanup(func() { require.NoError(t, os.RemoveAll(os.Getenv("XDG_CONFIG_HOME"))) })
			raw, err := json.Marshal(bundle)
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "bundle.json")
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			requests.Store(0)
			out, err := invokeCountersign(t, server, "countersign", "request", "--profile", p.Name, "--service", server.URL, "--window", "30d", "--bundle", path)
			after, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			if tc.refused != "" {
				require.ErrorIs(t, err, ErrInput)
				assert.ErrorContains(t, err, tc.refused)
				assert.Zero(t, requests.Load(), "a refused bundle is never sent")
				assert.Equal(t, raw, after)
				if tc.name == "no key" {
					signature, err := hex.DecodeString(firstRecord(t, bundle)["signature"].(string))
					require.NoError(t, err)
					kid := "signature's kid " + hex.EncodeToString(envelope.ProtectedKID(signature))
					code, stdout, stderr := runCapsulectlCountersign(t, server, "countersign", "request", "--profile", p.Name, "--service", server.URL, "--window", "30d", "--bundle", path)
					assert.Equal(t, 2, code)
					for _, stream := range []string{stdout, stderr} {
						assert.Contains(t, stream, kid)
						assert.Contains(t, stream, "--trusted-cose-key <hex COSE_Key>")
					}
					assert.Zero(t, requests.Load())
				}
				return
			}
			require.NoError(t, err)
			assert.EqualValues(t, 1, requests.Load())
			assert.NotEqual(t, raw, after)
			var result map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(out), &result))
			assert.Equal(t, "2 of 3 records carry no time marker and show no record header; this command did not check how they were timed.", result["time_marker_note"])
		})
	}
}

func TestResolveSignerFollowsAACsReading(t *testing.T) {
	key := strings.Repeat("ab", 32)
	row := func(name, id string) countersignerDirectoryRow {
		return countersignerDirectoryRow{Name: name, KeyIDs: []string{id}}
	}
	for name, tc := range map[string]struct {
		rows []countersignerDirectoryRow
		want string
	}{
		"one name":                   {[]countersignerDirectoryRow{row("Alice", key)}, "Alice"},
		"the same name twice":        {[]countersignerDirectoryRow{row("Alice", key), row("Alice", key)}, "Alice"},
		"two names":                  {[]countersignerDirectoryRow{row("Alice", key), row("Bob", key)}, ""},
		"two names, then the first":  {[]countersignerDirectoryRow{row("Alice", key), row("Bob", key), row("Alice", key)}, ""},
		"an upper-case key id":       {[]countersignerDirectoryRow{row("Alice", strings.ToUpper(key))}, ""},
		"a row without a name":       {[]countersignerDirectoryRow{row("", key)}, ""},
		"a nameless row beside one":  {[]countersignerDirectoryRow{row("", key), row("Alice", key)}, "Alice"},
		"a name that lists no match": {[]countersignerDirectoryRow{row("Alice", strings.Repeat("cd", 32))}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := resolveSigner(countersignerDirectory{Countersigners: tc.rows}, key)
			assert.Equal(t, tc.want != "", ok)
			assert.Equal(t, tc.want, got.Name)
		})
	}
}

func TestCountersignVerifyAKeyUnderTwoNamesIsUnresolved(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	digest, err := aacbundle.BundleDigest(bundle)
	require.NoError(t, err)
	entry, _ := countersignerEntry(t, digest, []CountersignCheck{{Name: "key_hygiene", Result: "pass"}})
	require.NoError(t, AttachCountersignatures(bundle, []CountersignatureEntry{entry}))
	directory := countersignerDirectory{Countersigners: []countersignerDirectoryRow{
		{Name: "Alice", KeyIDs: []string{entry.Signer.KeyID}},
		{Name: "Bob", KeyIDs: []string{entry.Signer.KeyID}},
	}}
	dirServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(directory))
	}))
	defer dirServer.Close()
	client := &http.Client{Transport: dirServer.Client().Transport, Timeout: 5 * time.Second}
	trusted, err := ParseKeys(profile.TrustedKeys)
	require.NoError(t, err)
	_, reports, summary, err := VerifyCountersignatures(t.Context(), client, dirServer.URL, bundle, trusted)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, "unresolved_signer", reports[0].State)
	assert.Equal(t, "unresolved_signer", summary)
	assert.Empty(t, reports[0].SignerName)
}

// The refusal names what a person can look for in the bundle (capsule-cli#652).
func TestCountersignRequestNamesTheDisclosuresMember(t *testing.T) {
	bundle, profile, _ := withheldBundleFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	bundle["disclosures"] = map[string]interface{}{}
	raw, err := json.Marshal(bundle)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	_, err = invoke(t, "", "countersign", "request", "--profile", profile.Name, "--service", "https://countersign.invalid/", "--window", "30d", "--bundle", path)
	require.ErrorIs(t, err, ErrInput)
	assert.Equal(t, "countersign request refuses a bundle carrying disclosures; submit a bundle with no disclosures member", SafeError(err))
}

func TestCountersignRequestDefaultClientRefusesUntrustedTLS(t *testing.T) {
	profile, _ := profileFixture(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(profile, false))
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	raw := timeMarkerFixture(t, "new-unmarked")
	path := filepath.Join(t.TempDir(), "bundle.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	_, err := invoke(t, "", "countersign", "request", "--profile", profile.Name, "--service", server.URL, "--window", "30d", "--bundle", path)
	require.ErrorIs(t, err, errNotCountersigned)
	assert.Equal(t, 1, ExitCode(err))
	assert.Contains(t, SafeError(err), "no answer came back from --service")
	assert.Zero(t, requests.Load())
}

func TestASubmissionTheServiceDidNotAcceptSaysWhy(t *testing.T) {
	const secret = "service-body-secret"
	for code, next := range map[int]string{
		401: "did not authorize", 404: "check the --service URL", 422: "check the bundle and --window",
		429: "wait", 500: "again later", 418: "service's operator",
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(secret))
		}))
		var out map[string]any
		err := postJSON(t.Context(), server.Client(), server.URL, map[string]any{}, &out)
		server.Close()
		require.Error(t, err)
		assert.Equal(t, 1, ExitCode(err))
		msg := SafeError(err)
		assert.Contains(t, msg, fmt.Sprintf("HTTP %d", code))
		assert.Contains(t, msg, next)
		assert.NotContains(t, msg, secret)
	}
	// A response that does not decode: its member names are not repeated.
	odd := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"` + secret + `":true}`))
	}))
	var response countersignSubmissionResponse
	decodeErr := postJSON(t.Context(), odd.Client(), odd.URL, map[string]any{}, &response)
	odd.Close()
	assert.Contains(t, SafeError(decodeErr), "not a countersignature response")
	assert.NotContains(t, SafeError(decodeErr), secret)

	gone := httptest.NewTLSServer(http.NotFoundHandler())
	gone.Close()
	var out map[string]any
	err := postJSON(t.Context(), gone.Client(), gone.URL, map[string]any{}, &out)
	assert.Contains(t, SafeError(err), "no answer came back")
}
