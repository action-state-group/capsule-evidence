// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// compareBundleVerification checks that reusing strict.VerificationResult when
// !strictProofsRewritten(tree, strict) produces the exact fields verifyBundle
// reads from aacbundle.VerifyBundleWithOptions(decoded, options).
func compareBundleVerification(t *testing.T, name string, data []byte, publicKeys [][]byte) (rewritten bool) {
	t.Helper()
	decoded, err := decodeJSON(data)
	require.NoError(t, err, name)
	tree := jsonNode{value: decoded}
	logID, _ := tree.get("checkpoint").get("log_id").str()
	keys, err := newBundleKeys(logID, publicKeys)
	require.NoError(t, err, name)
	options := aacbundle.Options{
		CandidateKeys:  keys.producers,
		CheckpointKeys: keys.checkpoints,
	}

	want := aacbundle.VerifyBundleWithOptions(decoded, options)
	strict := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{Options: options})
	rewritten = strictProofsRewritten(tree, strict)

	got := strict.VerificationResult
	if rewritten {
		got = aacbundle.VerifyBundleWithOptions(decoded, options)
	}

	assert.Equal(t, want.BundleDigest, got.BundleDigest, "%s: BundleDigest", name)
	assert.Equal(t, want.GraphClosure, got.GraphClosure, "%s: GraphClosure", name)
	assert.Equal(t, want.IntervalCoverage, got.IntervalCoverage, "%s: IntervalCoverage", name)
	assert.Equal(t, want.PerRecordMembership, got.PerRecordMembership, "%s: PerRecordMembership", name)
	assert.Equal(t, want.Disclosures, got.Disclosures, "%s: Disclosures", name)
	assert.True(t, reflect.DeepEqual(want.CapsuleResults, got.CapsuleResults), "%s: CapsuleResults mismatch", name)
	return rewritten
}

func TestVerifyBundleSinglePassEquivalence(t *testing.T) {
	// Authenticated Ed25519 range bundle must take the single-pass fast path.
	derived, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	assert.False(t, compareBundleVerification(t, "derived-report", derived, nil),
		"authenticated Ed25519 range bundle should not re-run VerifyBundleWithOptions")

	// Authenticated ML-DSA range bundle takes the fast path when given its key,
	// and falls back when keyless (checkpoint unverified).
	mldsa, _, pub := mldsaDefaultBundle(t)
	assert.True(t, compareBundleVerification(t, "mldsa-keyless", mldsa, nil))
	assert.False(t, compareBundleVerification(t, "mldsa-keyed", mldsa, [][]byte{pub}),
		"authenticated ML-DSA range bundle should not re-run VerifyBundleWithOptions")

	// Tampered producer signature: signatures claim fails either way, and embedded
	// proof claims still agree.
	compareBundleVerification(t, "derived-tampered-sig", flipFirstRecordSignature(t, derived), nil)

	// Synthetic mutations covering every branch of strictProofsRewritten.
	mutate := func(base []byte, fn func(map[string]any)) []byte {
		t.Helper()
		var m map[string]any
		require.NoError(t, json.Unmarshal(base, &m))
		fn(m)
		out, err := json.Marshal(m)
		require.NoError(t, err)
		return out
	}

	// Producer-selected bundles rewrite proof claims in strict mode -> fallback.
	assert.True(t, compareBundleVerification(t, "producer-selected", mutate(derived, func(m map[string]any) {
		m["completeness"] = map[string]any{"selection": aacbundle.SelectionProducerSelected}
	}), nil))
	// Non-string selection is not producer-selected -> fast path when checkpoint passes.
	assert.False(t, compareBundleVerification(t, "non-string-selection", mutate(derived, func(m map[string]any) {
		m["completeness"] = map[string]any{"selection": 123}
	}), nil))
	// Missing or tampered checkpoint COSE -> unauthenticated -> fallback.
	assert.True(t, compareBundleVerification(t, "no-checkpoint-cose", mutate(derived, func(m map[string]any) {
		delete(m["checkpoint"].(map[string]any), "cose")
	}), nil))
	assert.True(t, compareBundleVerification(t, "bad-checkpoint-cose", mutate(derived, func(m map[string]any) {
		m["checkpoint"].(map[string]any)["cose"] = "AAAA"
	}), nil))
	// Wrong kind or version -> !strict.KindOK -> fast path (plain verbatim).
	assert.False(t, compareBundleVerification(t, "wrong-kind", mutate(derived, func(m map[string]any) {
		m["bundle_kind"] = "other/v1"
	}), nil))
	assert.False(t, compareBundleVerification(t, "wrong-version", mutate(derived, func(m map[string]any) {
		m["bundle_version"] = "1"
	}), nil))
	// Well-formed empty-history bundle: strict.History != nil -> fast path even
	// without an authenticated checkpoint.
	emptyHistoryRaw := []byte(`{"bundle_version":"2","bundle_kind":"evidence-bundle/v2","records":[],"completeness":{"records_mode":"complete","payloads_mode":"none"}}`)
	assert.False(t, compareBundleVerification(t, "empty-history-no-checkpoint", emptyHistoryRaw, nil),
		"empty-history bundle should not re-run VerifyBundleWithOptions")
	emptyHistoryBadCP := []byte(`{"bundle_version":"2","bundle_kind":"evidence-bundle/v2","records":[],"completeness":{"records_mode":"complete","payloads_mode":"none"},"checkpoint":{"cose":"AAAA"}}`)
	assert.False(t, compareBundleVerification(t, "empty-history-bad-checkpoint", emptyHistoryBadCP, nil),
		"empty-history bundle with bad checkpoint should not re-run VerifyBundleWithOptions")

	// Empty object, empty records (rooted -> not empty-history), non-object record element.
	compareBundleVerification(t, "empty-object", []byte(`{}`), nil)
	compareBundleVerification(t, "empty-records", mutate(derived, func(m map[string]any) {
		m["records"] = []any{}
	}), nil)
	compareBundleVerification(t, "non-object-record", mutate(derived, func(m map[string]any) {
		m["records"] = []any{123}
	}), nil)

	// Every local testdata bundle file.
	localPatterns := []string{
		"testdata/legacy-citation-purpose/bundle.json",
		"testdata/subject/*.json",
	}
	for _, pat := range localPatterns {
		matches, err := filepath.Glob(pat)
		require.NoError(t, err)
		for _, p := range matches {
			raw, err := os.ReadFile(p)
			require.NoError(t, err)
			compareBundleVerification(t, p, raw, nil)
		}
	}

	// Upstream agent-action-capsule bundle corpora (including strict,
	// certificate-mode, record-keys, non-record-leaves, composed-history,
	// parent-log-witness and standalone bundles).
	aacRepo := os.Getenv("AAC_REPO")
	if aacRepo == "" {
		return
	}
	standalone, err := filepath.Glob(filepath.Join(aacRepo, "vectors", "bundle", "bundles", "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, standalone)
	for _, p := range standalone {
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		compareBundleVerification(t, filepath.Base(p), raw, nil)
	}

	corpusFiles := []string{
		"vectors/bundle/strict/vectors.json",
		"vectors/bundle/certificate-mode/vectors.json",
		"vectors/bundle/record-keys/vectors.json",
		"vectors/bundle/non-record-leaves/vectors.json",
		"vectors/bundle/composed-history/vectors.json",
		"vectors/bundle/parent-log-witness/vectors.json",
	}
	testedCases := 0
	for _, rel := range corpusFiles {
		raw, err := os.ReadFile(filepath.Join(aacRepo, rel))
		require.NoError(t, err)
		var doc struct {
			Cases []struct {
				ID     string          `json:"id"`
				Bundle json.RawMessage `json:"bundle"`
			} `json:"cases"`
		}
		require.NoError(t, json.Unmarshal(raw, &doc), rel)
		for _, c := range doc.Cases {
			if len(c.Bundle) == 0 {
				continue
			}
			testedCases++
			compareBundleVerification(t, rel+":"+c.ID, c.Bundle, nil)
		}
	}
	require.Greater(t, testedCases, 50, "expected upstream bundle corpus cases to run")
}
