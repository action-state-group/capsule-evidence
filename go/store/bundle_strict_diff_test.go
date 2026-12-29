// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verifyBundleTwoCallOracle is the pre-change verifyBundle implementation that
// unconditionally runs both aacbundle.VerifyBundleWithOptions and
// aacbundle.VerifyStrict.
func verifyBundleTwoCallOracle(data []byte, publicKeys [][]byte) (VerifiedBundle, error) {
	if len(publicKeys) > 0 {
		if _, err := verifyBundleTwoCallOracle(data, nil); err != nil {
			return VerifiedBundle{}, err
		}
	}
	if len(data) > MaxBundleBytes {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle bytes: %d over %d", ErrInvalid, len(data), MaxBundleBytes)
	}
	if jsonDepthOver(data, MaxReplyDepth) {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle depth: over %d", ErrInvalid, MaxReplyDepth)
	}
	if jsonValuesOver(data, MaxBundleValues) {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle values: over %d", ErrInvalid, MaxBundleValues)
	}
	decoded, err := decodeJSON(data)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle JSON: %v", ErrInvalid, err)
	}
	tree := jsonNode{value: decoded}
	if !tree.isObject() {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle is not a JSON object", ErrInvalid)
	}
	if err := rejectFoldedKeys(tree, "$"); err != nil {
		return VerifiedBundle{}, err
	}
	if n := len(tree.get("records").items()); n > MaxReplyItems {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: records: %d over %d", ErrInvalid, n, MaxReplyItems)
	}
	if n := len(tree.get("checkpoint").get("witnesses").items()); n > MaxReplyReceipts {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: witness receipts: %d over %d", ErrInvalid, n, MaxReplyReceipts)
	}
	logID, _ := tree.get("checkpoint").get("log_id").str()
	keys, err := newBundleKeys(logID, publicKeys)
	if err != nil {
		return VerifiedBundle{}, err
	}
	options := aacbundle.Options{
		CandidateKeys:  keys.producers,
		CheckpointKeys: keys.checkpoints,
	}
	result := aacbundle.VerifyBundleWithOptions(decoded, options)
	strict := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{Options: options})
	signatures := strict.Claim("signatures")
	if signatures != nil && signatures.Status == "fail" {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle record signatures: %v", ErrInvalid, signatures.Findings)
	}
	out := VerifiedBundle{
		Bytes:      bytes.Clone(data),
		Payloads:   make(map[string][]byte),
		Extensions: make(map[string]json.RawMessage),
		Claims: BundleClaims{
			GraphClosure:        result.GraphClosure.Status,
			IntervalCoverage:    result.IntervalCoverage.Status,
			PerRecordMembership: result.PerRecordMembership.Status,
		},
	}
	if result.BundleDigest != nil {
		out.Digest = *result.BundleDigest
	}
	for _, claim := range []aacbundle.ClaimResult{result.GraphClosure, result.IntervalCoverage, result.PerRecordMembership} {
		if claim.Status == "fail" {
			return out, fmt.Errorf("%w: bundle verification failed: %v", ErrInvalid, claim.Findings)
		}
		out.Findings = append(out.Findings, claim.Findings...)
	}
	if signatures != nil {
		out.Findings = append(out.Findings, signatures.Findings...)
	}
	for _, record := range strict.Records {
		if record.KeySource == aacbundle.KeyFromBundle {
			out.Findings = append(out.Findings, "producer_signature_unchecked:"+record.CapsuleID, FindingRecordSignerUntrusted+":"+record.CapsuleID)
		}
	}
	certificate, checkpointMember := tree.get("completeness_certificate"), tree.get("checkpoint")
	if certificate.isObject() && checkpointMember.isObject() {
		out.LogID, _ = certificate.get("log_id").str()
		out.IntervalFirst, _ = certificate.get("first_seq").uint()
		out.IntervalLast, _ = certificate.get("last_seq").uint()
		logIDStated := checkpointMember.has("log_id")
		if logIDStated {
			var ok bool
			if out.Anchor.LogID, ok = checkpointMember.get("log_id").str(); !ok || out.Anchor.LogID == "" {
				return out, fmt.Errorf("%w: checkpoint log_id is not a non-empty string", ErrInvalid)
			}
		}
		out.Anchor.Root, _ = checkpointMember.get("root").str()
		out.Anchor.MMRSize, _ = checkpointMember.get("mmr_size").uint()
		out.Anchor.COSE, _ = checkpointMember.get("cose").str()
		out.AnchorAuthenticated = result.IntervalCoverage.Status == "pass" && !slices.Contains(result.IntervalCoverage.Findings, "checkpoint_unverified")
		if out.AnchorAuthenticated {
			statement, err := base64.RawURLEncoding.DecodeString(out.Anchor.COSE)
			if err != nil {
				return out, fmt.Errorf("%w: checkpoint statement: %v", ErrInvalid, err)
			}
			cp, err := checkpointFromStatementWith(statement, keys.checkpoints)
			if err != nil {
				return out, err
			}
			if cp.Root != out.Anchor.Root || cp.TreeSize != out.Anchor.MMRSize || cp.LogID != out.LogID || logIDStated && out.Anchor.LogID != cp.LogID {
				return out, fmt.Errorf("%w: checkpoint statement does not name the verified interval", ErrInvalid)
			}
			out.AnchorKeyID = cp.KeyID
			out.AnchorStatement = statement
		}
		if stated, present := checkpointMember.value.(map[string]any)["witnesses"]; present {
			if _, isArray := stated.([]any); !isArray {
				return out, fmt.Errorf("%w: checkpoint.witnesses is not an array", ErrInvalid)
			}
		}
		for _, entry := range checkpointMember.get("witnesses").items() {
			raw, err := entry.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: witness receipt: %v", ErrInvalid, err)
			}
			out.Witnesses = append(out.Witnesses, raw)
		}
	}
	extensions := tree.get("extensions")
	for _, key := range extensions.keys() {
		if out.Extensions[key], err = extensions.get(key).canonical(); err != nil {
			return out, fmt.Errorf("%w: extension %s: %v", ErrInvalid, key, err)
		}
	}
	matched := make(map[string]bool)
	for _, d := range result.Disclosures {
		if d.Member == HeaderMember && d.Status == disclosure.Match {
			matched[d.CapsuleID] = true
		}
	}
	for _, record := range tree.get("records").items() {
		id, ok := record.get("capsule_id").str()
		if !ok {
			return out, fmt.Errorf("%w: bundle record has no capsule_id", ErrInvalid)
		}
		peer := PeerRecord{RecordID: id, CapsuleOK: result.CapsuleResults[id].OK}
		peer.Seq, _ = certificate.get("memberships").get(id).get("log_coordinates").get("seq").uint()
		if record.has(TimeMarkerMember) {
			if peer.TimeMarker, err = parseTimeMarker(record.get(TimeMarkerMember).value); err != nil {
				return out, fmt.Errorf("record %s: %w", id, err)
			}
		}
		if peer.TimeMarker.Known && record.has(RecordHeaderMember) && !record.get(RecordHeaderMember).present() {
			return out, fmt.Errorf("%w: record %s carries an empty %s beside its %s", ErrInvalid, id, RecordHeaderMember, TimeMarkerMember)
		}
		if header := record.get(RecordHeaderMember); header.present() {
			raw, err := header.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: carried header: %v", ErrInvalid, err)
			}
			parsed, err := strictHeader(raw)
			if err != nil && peer.TimeMarker.Known {
				return out, fmt.Errorf("%w: record %s shows a header that does not parse (%v) beside its %s", ErrInvalid, id, err, TimeMarkerMember)
			}
			if err == nil && peer.CapsuleOK {
				peer.Header, peer.HeaderVerified = &parsed, true
			}
		} else if header := tree.get("disclosures").get(id).get(HeaderMember); header.present() && matched[id] && !record.get("model_attestation").get("compute_attestation").has("agent_input_commitment") {
			raw, err := header.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: disclosed header: %v", ErrInvalid, err)
			}
			parsed, err := strictHeader(raw)
			if err != nil && peer.TimeMarker.Known {
				return out, fmt.Errorf("%w: record %s discloses a header that does not parse (%v) beside its %s", ErrInvalid, id, err, TimeMarkerMember)
			}
			if err == nil {
				peer.Header, peer.HeaderVerified = &parsed, true
			}
		}
		if peer.Header != nil && peer.HeaderVerified && peer.TimeMarker.Known {
			if err := checkTimeMarkerHeader(peer.TimeMarker, *peer.Header); err != nil {
				return out, fmt.Errorf("%w: record %s: %v", ErrInvalid, id, err)
			}
		}
		out.Records = append(out.Records, peer)
	}
	payloads := extensions.get(ExtensionPayloads)
	for _, digest := range payloads.keys() {
		value, ok := payloads.get(digest).str()
		if !ok {
			return out, fmt.Errorf("%w: disclosed payload %s is not a string", ErrInvalid, digest)
		}
		rawPayload, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || digestBytes(rawPayload) != digest {
			return out, fmt.Errorf("%w: disclosed payload does not hash to %s", ErrInvalid, digest)
		}
		out.Payloads[digest] = rawPayload
	}
	return out, nil
}

// compareBundleVerification calls the production verifyBundle and asserts its
// full result (including Findings, Claims, Anchor, Records, Payloads) and error
// match the pre-change two-call verifyBundleTwoCallOracle. It also returns
// whether strictProofsRewritten triggers the fallback for this input.
func compareBundleVerification(t *testing.T, name string, data []byte, publicKeys [][]byte) (rewritten bool) {
	t.Helper()
	got, gotErr := verifyBundle(data, publicKeys)
	want, wantErr := verifyBundleTwoCallOracle(data, publicKeys)
	if wantErr != nil {
		require.Error(t, gotErr, "%s: expected error %v", name, wantErr)
		assert.Equal(t, errors.Is(wantErr, ErrInvalid), errors.Is(gotErr, ErrInvalid), "%s: ErrInvalid mismatch", name)
		assert.Equal(t, wantErr.Error(), gotErr.Error(), "%s: error text mismatch", name)
	} else {
		require.NoError(t, gotErr, "%s: unexpected error", name)
	}
	assert.Equal(t, want, got, "%s: VerifiedBundle mismatch", name)

	decoded, err := decodeJSON(data)
	require.NoError(t, err, name)
	tree := jsonNode{value: decoded}
	logID, _ := tree.get("checkpoint").get("log_id").str()
	keys, err := newBundleKeys(logID, publicKeys)
	require.NoError(t, err, name)
	strict := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{Options: aacbundle.Options{
		CandidateKeys:  keys.producers,
		CheckpointKeys: keys.checkpoints,
	}})
	return strictProofsRewritten(tree, strict)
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
