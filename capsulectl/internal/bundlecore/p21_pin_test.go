// SPDX-License-Identifier: Apache-2.0

package bundlecore_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

func p21TestKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("TEST-ONLY-BUNDLECORE-FIXED-KEY:" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func p21ComposedMember(t *testing.T, report map[string]any) map[string]any {
	t.Helper()
	exts, ok := report["extensions"].([]map[string]any)
	require.True(t, ok)
	for _, x := range exts {
		if x["kind"] == aacbundle.ComposedKind {
			composed, ok := x["composed"].(map[string]any)
			require.True(t, ok)
			members, ok := composed["members"].([]map[string]any)
			require.True(t, ok)
			require.Len(t, members, 1)
			return members[0]
		}
	}
	t.Fatal("composed/v1 extension not found in report")
	return nil
}

// (a) An interop response with a non-string responder: pin today's findings.
func TestP21InteropResponseNonStringResponder(t *testing.T) {
	for _, tc := range []struct {
		name      string
		responder any
	}{
		{"number", json.Number("123")},
		{"null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-composed-interop-valid.json"))
			require.NoError(t, err)
			block := val["extensions"].(map[string]any)[aacbundle.ComposedKind].(map[string]any)
			member := block["members"].([]any)[0].(map[string]any)
			response := member["response"].(map[string]any)
			response["responder"] = tc.responder
			block["composed_digest"], err = aacbundle.ComposedDigest(block)
			require.NoError(t, err)

			assert.Equal(t, bundlecore.InteropResponseProfile, bundlecore.ResponseProfile(response))
			assert.Equal(t, aacbundle.RefusalSignatureInvalid, bundlecore.VerifyResponseSignature(response))
			_, envOK := bundlecore.InteropEnvelope(response)
			assert.False(t, envOK)

			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, nil, nil, nil)
			require.NoError(t, assessErr)
			assert.Equal(t, "INVALID", verdict)
			assert.Equal(t, "INVALID", pageVerdict)

			gotMember := p21ComposedMember(t, report)
			assert.Equal(t, map[string]any{
				"status":  aacbundle.RefusalSignatureInvalid,
				"profile": bundlecore.InteropResponseProfile,
			}, gotMember["response_signature"])
			assert.Equal(t, []string{
				"response_signature_invalid",
				"response_anchor_not_checkpoint",
			}, gotMember["findings"])
		})
	}
}

// (b) anchor.digest = SHA-256 of nothing, with checkpoint.cose "" and absent:
// response_anchor_not_checkpoint must still be reported.
func TestP21InteropAnchorDigestEmptyWithEmptyOrAbsentCOSE(t *testing.T) {
	emptyDigest := evidencerequest.Digest(nil)
	require.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyDigest)

	for _, tc := range []struct {
		name   string
		mutate func(cp map[string]any)
	}{
		{"cose_empty", func(cp map[string]any) { cp["cose"] = "" }},
		{"cose_absent", func(cp map[string]any) { delete(cp, "cose") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-composed-interop-valid.json"))
			require.NoError(t, err)
			block := val["extensions"].(map[string]any)[aacbundle.ComposedKind].(map[string]any)
			member := block["members"].([]any)[0].(map[string]any)
			memberBundle := member["bundle"].(map[string]any)
			tc.mutate(memberBundle["checkpoint"].(map[string]any))
			member["digest"], err = aacbundle.BundleDigest(memberBundle)
			require.NoError(t, err)

			response := member["response"].(map[string]any)
			response["artifact_digest"] = member["digest"]
			response["anchor"].(map[string]any)["digest"] = emptyDigest
			block["composed_digest"], err = aacbundle.ComposedDigest(block)
			require.NoError(t, err)

			// InteropEnvelope must succeed so interopAnchorBound reaches the cose check.
			env, envOK := bundlecore.InteropEnvelope(response)
			require.True(t, envOK)
			require.Equal(t, emptyDigest, env.Anchor.Digest)

			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, nil, nil, nil)
			require.NoError(t, assessErr)
			assert.Equal(t, "INVALID", verdict)
			assert.Equal(t, "INVALID", pageVerdict)

			gotMember := p21ComposedMember(t, report)
			assert.Equal(t, []string{
				"response_signature_invalid",
				"response_anchor_not_checkpoint",
			}, gotMember["findings"])
		})
	}
}

// (c) The producer_selected tampered case with selection changed to another
// string and to a number keeps the plain verifier reading. Also verify on an
// unsigned-checkpoint bundle (where plain passes and strict withholds) that
// another string or a number does not take strict's reading.
func TestP21ProducerSelectedTamperedNonMatchingSelectionUsesPlainReading(t *testing.T) {
	for _, tc := range []struct {
		name      string
		selection any
	}{
		{"other_string", "interval-other"},
		{"number", json.Number("1")},
	} {
		t.Run("tampered_"+tc.name, func(t *testing.T) {
			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-producer-selected-tampered.json"))
			require.NoError(t, err)
			val["completeness"].(map[string]any)["selection"] = tc.selection

			plain := aacbundle.VerifyBundleWithOptions(val, bundlecore.CoreBundleOptions)
			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, nil, nil, nil)
			require.NoError(t, assessErr)
			assert.Equal(t, "INCOMPLETE", verdict)
			assert.Equal(t, "INCOMPLETE", pageVerdict)

			icJSON, err := json.Marshal(report["interval_coverage"])
			require.NoError(t, err)
			prmJSON, err := json.Marshal(report["per_record_membership"])
			require.NoError(t, err)
			assert.Equal(t, "withheld", plain.IntervalCoverage.Status)
			assert.Equal(t, []string{"certificate_mode_unsupported"}, plain.IntervalCoverage.Findings)
			assert.Equal(t, `{"status":"withheld","findings":["certificate_mode_unsupported"]}`, string(icJSON))
			assert.Equal(t, `{"status":"withheld","findings":["certificate_mode_unsupported"]}`, string(prmJSON))
		})

		t.Run("unsigned_cp_"+tc.name, func(t *testing.T) {
			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-modern-unsigned-checkpoint.json"))
			require.NoError(t, err)
			val["completeness"].(map[string]any)["selection"] = tc.selection

			plain := aacbundle.VerifyBundleWithOptions(val, bundlecore.CoreBundleOptions)
			strict := aacbundle.VerifyStrict(val, aacbundle.StrictOptions{Options: bundlecore.CoreBundleOptions})
			require.Equal(t, []string{"certificate_mode_unsupported", "checkpoint_unverified"}, strict.IntervalCoverage.Findings)
			require.Equal(t, []string{"certificate_mode_unsupported", "checkpoint_unverified"}, strict.PerRecordMembership.Findings)
			require.Equal(t, []string{"certificate_mode_unsupported"}, plain.IntervalCoverage.Findings)
			require.Equal(t, []string{"certificate_mode_unsupported"}, plain.PerRecordMembership.Findings)

			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, nil, nil, nil)
			require.NoError(t, assessErr)
			assert.Equal(t, "INCOMPLETE", verdict)
			assert.Equal(t, "INCOMPLETE", pageVerdict)

			icJSON, err := json.Marshal(report["interval_coverage"])
			require.NoError(t, err)
			prmJSON, err := json.Marshal(report["per_record_membership"])
			require.NoError(t, err)
			assert.Equal(t, `{"status":"withheld","findings":["certificate_mode_unsupported"]}`, string(icJSON))
			assert.Equal(t, `{"status":"withheld","findings":["certificate_mode_unsupported"]}`, string(prmJSON))
		})
	}
}

func p21SignWitnessReceipt(t *testing.T, statement []byte, key ed25519.PrivateKey, iat int64) map[string]any {
	t.Helper()
	rec, err := checkpoint.ParseRecord(statement)
	require.NoError(t, err)
	entry, err := rec.EntryHash()
	require.NoError(t, err)
	proof, err := cbor.Marshal([]any{int64(1), int64(0), [][]byte{}})
	require.NoError(t, err)
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
	msg.Headers.Protected[int64(395)] = int64(1)
	msg.Headers.Protected[int64(15)] = map[any]any{int64(6): iat}
	msg.Headers.Unprotected[int64(396)] = map[any]any{int64(-1): []any{proof}}
	msg.Payload = leaf[:]
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, key)
	require.NoError(t, err)
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	msg.Payload = nil
	encoded, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return map[string]any{
		"ts_url":      "https://witness.test.invalid",
		"entry_hash":  hex.EncodeToString(entry),
		"receipt_b64": base64.StdEncoding.EncodeToString(encoded),
		"leaf_index":  "0",
		"tree_size":   json.Number("1"),
	}
}

func p21BuildModernParentWitnessBundle(t *testing.T, withWitnessReceipt bool) map[string]any {
	t.Helper()
	val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-modern-valid.json"))
	require.NoError(t, err)
	cp := val["checkpoint"].(map[string]any)
	coseBytes, err := base64.RawURLEncoding.Strict().DecodeString(cp["cose"].(string))
	require.NoError(t, err)
	logID := cp["log_id"].(string)
	mmrSize := cp["mmr_size"].(json.Number)

	const salt = "test-only-parent-witness-salt"
	cpDigest := sha256.Sum256(coseBytes)
	leafBody, err := canonical.JCS(map[string]any{
		"checkpoint_sha256": hex.EncodeToString(cpDigest[:]),
		"log_id":            logID,
		"salt":              salt,
		"size":              mmrSize,
	})
	require.NoError(t, err)
	leaf := sha256.Sum256(append([]byte{0x00}, leafBody...))

	parentLog := memory.New()
	t.Cleanup(func() { _ = parentLog.Close() })
	t0 := time.Date(2026, 1, 1, 0, 3, 0, 0, time.UTC)
	_, err = parentLog.Append(t.Context(), cll.AppendInput{Value: leaf[:], AppendedAt: t0})
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(p21TestKey("checkpoint-signer"))
	require.NoError(t, err)
	cfg := checkpoint.DefaultRunnerConfig("test-only-parent-log")
	cfg.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(cfg, parentLog, signer)
	require.NoError(t, err)
	ran, err := runner.RunOnce(t.Context(), t0)
	require.NoError(t, err)
	require.True(t, ran)
	st, err := parentLog.LoadCLL(t.Context())
	require.NoError(t, err)
	require.NotNil(t, st.Checkpoint)
	parentStmt := st.Checkpoint.Bytes

	var witnesses []any
	if withWitnessReceipt {
		witnesses = []any{p21SignWitnessReceipt(t, parentStmt, p21TestKey("witness-primary"), 1767225600)}
	} else {
		witnesses = []any{}
	}

	val["extensions"] = map[string]any{
		aacbundle.ParentLogWitnessKind: map[string]any{
			"log_id": logID,
			"size":   json.Number("3"),
			"salt":   salt,
			"index":  json.Number("0"),
			"path":   []any{},
			"parent": map[string]any{
				"log_id":      "test-only-parent-log",
				"leaf":        string(mmr.LeafFormatMMR01),
				"entry_index": json.Number("0"),
				"checkpoint": map[string]any{
					"cose": base64.RawURLEncoding.EncodeToString(parentStmt),
				},
				"inclusion_proof": map[string]any{
					"v":           json.Number("1"),
					"kind":        "inclusion",
					"size":        json.Number("1"),
					"leaf_index":  json.Number("0"),
					"witness":     []any{},
					"peaks_left":  []any{},
					"peaks_right": []any{},
				},
				"witnesses": witnesses,
			},
		},
	}
	return val
}

// (d) A passing parent witness with no finding emits "findings": [] (never null),
// keys in exact order extent, findings, receipts, status, and extent omitted
// (not null) with "receipts": [] when there is no extent/receipt.
func TestP21ParentWitnessPassingNoFindingsAndEmptyReceipts(t *testing.T) {
	witnessDir := loadFixedWitnessDirectory(t, "witness-directory.json")

	t.Run("passing_no_findings", func(t *testing.T) {
		val := p21BuildModernParentWitnessBundle(t, true)
		verdict, pageVerdict, report, err := bundlecore.AssessBundleWithKeys(val, witnessDir, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, "VALID", verdict)
		assert.Equal(t, "VALID", pageVerdict)

		exts := report["extensions"].([]map[string]any)
		require.Len(t, exts, 1)
		assert.Equal(t, aacbundle.ParentLogWitnessKind, exts[0]["kind"])
		assert.Equal(t, "pass", exts[0]["status"])

		pwJSON, err := json.Marshal(exts[0]["parent_witness"])
		require.NoError(t, err)
		got := string(pwJSON)
		const want = `{"extent":{"entries":2,"of":2,"whole":true},"findings":[],"receipts":[{"binding":"cll","key_id":"6d547f73408e4806051163d305c21c60b77b65ad3034a6621ef665c1460eb1ab","reason":"ok (receipt carries no grade label)","registration_time":1767225600,"registration_time_reason":null,"registration_time_text":"signed by the witness at 2026-01-01T00:00:00Z","status":"pass","ts_url":"https://witness.test.invalid"}],"status":"pass"}`
		assert.Equal(t, want, got)
	})

	t.Run("withheld_no_extent_empty_receipts", func(t *testing.T) {
		val := p21BuildModernParentWitnessBundle(t, false)
		verdict, pageVerdict, report, err := bundlecore.AssessBundleWithKeys(val, witnessDir, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, "VALID", verdict)
		assert.Equal(t, "VALID", pageVerdict)

		exts := report["extensions"].([]map[string]any)
		require.Len(t, exts, 1)
		assert.Equal(t, "withheld", exts[0]["status"])

		pwJSON, err := json.Marshal(exts[0]["parent_witness"])
		require.NoError(t, err)
		const want = `{"findings":["witness_receipt_absent"],"receipts":[],"status":"withheld"}`
		assert.Equal(t, want, string(pwJSON))
		assert.False(t, strings.Contains(string(pwJSON), `"extent"`))
	})
}

// (e) A checkpoint that parses as COSE_Sign1 but does not verify, with a witness
// receipt: pin today's witnesses claim.
func TestP21CheckpointParsesButDoesNotVerifyWithWitnessReceipt(t *testing.T) {
	witnessDir := loadFixedWitnessDirectory(t, "witness-directory.json")

	for _, tc := range []struct {
		name               string
		mutate             func(t *testing.T, cp map[string]any)
		wantCPFindings     []string
		wantWitnessStatus  string
		wantWitnessFinding []string
	}{
		{
			name: "root_field_mismatch",
			mutate: func(t *testing.T, cp map[string]any) {
				root := cp["root"].(string)
				if strings.HasPrefix(root, "0") {
					cp["root"] = "1" + root[1:]
				} else {
					cp["root"] = "0" + root[1:]
				}
			},
			wantCPFindings:     []string{"checkpoint_field_mismatch:root"},
			wantWitnessStatus:  "withheld",
			wantWitnessFinding: []string{"checkpoint_unverified"},
		},
		{
			name: "cose_signature_invalid",
			mutate: func(t *testing.T, cp map[string]any) {
				raw, err := base64.RawURLEncoding.Strict().DecodeString(cp["cose"].(string))
				require.NoError(t, err)
				raw[len(raw)-1] ^= 0x01
				cp["cose"] = base64.RawURLEncoding.EncodeToString(raw)
			},
			wantCPFindings:     []string{"checkpoint_signature_invalid"},
			wantWitnessStatus:  "withheld",
			wantWitnessFinding: []string{"checkpoint_unverified"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			val, err := bundlecore.DecodeBundleJSON(readFixedInputBytes(t, "bundle-witness-verified-iat.json"))
			require.NoError(t, err)
			cp := val["checkpoint"].(map[string]any)
			require.NotEmpty(t, cp["witnesses"])
			tc.mutate(t, cp)

			// Confirm the checkpoint COSE still parses as COSE_Sign1 yet fails VerifyCheckpoint.
			coseBytes, err := base64.RawURLEncoding.Strict().DecodeString(cp["cose"].(string))
			require.NoError(t, err)
			var msg cose.Sign1Message
			require.NoError(t, msg.UnmarshalCBOR(coseBytes))
			cpClaim, stmt := bundlecore.CheckpointClaim(val)
			assert.Equal(t, "fail", cpClaim.Status)
			assert.Equal(t, tc.wantCPFindings, cpClaim.Findings)
			assert.Nil(t, stmt)

			verdict, pageVerdict, report, assessErr := bundlecore.AssessBundleWithKeys(val, witnessDir, nil, nil)
			require.NoError(t, assessErr)
			assert.Equal(t, "INVALID", verdict)
			assert.Equal(t, "INVALID", pageVerdict)

			wJSON, err := json.Marshal(report["witnesses"])
			require.NoError(t, err)
			wantJSON, err := json.Marshal(map[string]any{
				"status":   tc.wantWitnessStatus,
				"findings": tc.wantWitnessFinding,
				"receipts": []any{},
			})
			require.NoError(t, err)
			assert.Equal(t, string(wantJSON), string(wJSON))
		})
	}
}
