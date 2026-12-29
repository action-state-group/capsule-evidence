// SPDX-License-Identifier: Apache-2.0

// Command genfixed generates frozen inputs and expected output bytes for
// capsulectl/internal/bundlecore fixed-bytes characterization tests.
//
// Run this command separately against the pinned release tag (capsulectl/v0.1.33);
// the tests themselves are strictly read-only and never invoke this generator.
//
// Usage (from capsulectl/):
//
//	go run ./internal/bundlecore/testdata/genfixed/main.go -out ./internal/bundlecore/testdata/fixed
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// Fixed timestamps and test-only constants (no real keys, no settlement preimages).
var (
	fixedTime      = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fixedTimeChild = time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	fixedTimeCP    = time.Date(2026, 1, 1, 0, 2, 0, 0, time.UTC)
	fixedTimeIAT   = int64(1767225600) // 2026-01-01T00:00:00Z
)

const testWitnessURL = "https://witness.test.invalid"

func main() {
	outDir := flag.String("out", "./internal/bundlecore/testdata/fixed", "output directory for frozen inputs and expected bytes")
	cliTestdata := flag.String("cli-testdata", "./cli/testdata", "path to capsulectl/cli/testdata for existing public test vectors")
	existingFixedBundle := flag.String("existing-fixed-bundle", "./internal/bundlecore/testdata/fixed-bundle.json", "path to existing earlier-form fixed-bundle.json")
	flag.Parse()

	if err := run(*outDir, *cliTestdata, *existingFixedBundle); err != nil {
		fmt.Fprintf(os.Stderr, "genfixed: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir, cliTestdata, existingFixedBundle string) error {
	ctx := context.Background()
	inDir := filepath.Join(outDir, "inputs")
	expDir := filepath.Join(outDir, "expected")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(expDir, 0o755); err != nil {
		return err
	}

	// 1. Build deterministic test-only Ed25519 keys (explicitly test-only).
	_, producerKey := testEd25519Key("producer-primary")
	_, logKey := testEd25519Key("checkpoint-signer")
	witnessPub, witnessKey := testEd25519Key("witness-primary")
	_, witnessWrongKey := testEd25519Key("witness-wrong")
	observerPub, observerKey := testEd25519Key("composed-observer")
	otherObserverPub, otherObserverKey := testEd25519Key("composed-other-observer")

	// Save test witness directory fixture and parse into witness.Directory.
	witnessDirDoc := map[string]any{
		"directory_version": "1",
		"witnesses": []map[string]any{{
			"name":     "test-only-witness",
			"endpoint": testWitnessURL,
			"since":    "2026-01-01",
			"key_ids":  []string{hex.EncodeToString(witnessPub)},
		}},
	}
	if err := writeJSON(filepath.Join(inDir, "witness-directory.json"), witnessDirDoc); err != nil {
		return err
	}
	witnessDirBytes, err := json.Marshal(witnessDirDoc)
	if err != nil {
		return err
	}
	witnessDir, err := witness.ParseDirectory(witnessDirBytes)
	if err != nil {
		return fmt.Errorf("parse test witness directory: %w", err)
	}

	// 2. Modern 2-record chain bundle (VALID).
	modernValid, parentID, childID, err := buildModernChainBundle(ctx, producerKey, logKey, "test-only-log-01", nil, nil)
	if err != nil {
		return fmt.Errorf("modern valid bundle: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-modern-valid.json"), modernValid); err != nil {
		return err
	}

	// Tampered record signature (INVALID).
	modernTamperedSig := mustDeepCloneBundle(modernValid)
	recs := modernTamperedSig["records"].([]interface{})
	rec0 := recs[0].(map[string]interface{})
	rec0["signature"] = flipFirstHexByte(rec0["signature"].(string))
	if err := writeJSON(filepath.Join(inDir, "bundle-modern-tampered-sig.json"), modernTamperedSig); err != nil {
		return err
	}

	// Tampered disclosure (INVALID).
	modernTamperedDisc := mustDeepCloneBundle(modernValid)
	discs := modernTamperedDisc["disclosures"].(map[string]interface{})
	childDisc := discs[childID].(map[string]interface{})
	childDisc["agent_input"] = map[string]interface{}{"action": "tampered"}
	if err := writeJSON(filepath.Join(inDir, "bundle-modern-tampered-disclosure.json"), modernTamperedDisc); err != nil {
		return err
	}

	// Unsigned checkpoint (INCOMPLETE).
	modernUnsigned := mustDeepCloneBundle(modernValid)
	delete(modernUnsigned["checkpoint"].(map[string]interface{}), "cose")
	if err := writeJSON(filepath.Join(inDir, "bundle-modern-unsigned-checkpoint.json"), modernUnsigned); err != nil {
		return err
	}

	// Tampered checkpoint signature (INVALID).
	modernTamperedCP := mustDeepCloneBundle(modernValid)
	cpObj := modernTamperedCP["checkpoint"].(map[string]interface{})
	coseBytes, err := base64.RawURLEncoding.DecodeString(cpObj["cose"].(string))
	if err != nil {
		return err
	}
	coseBytes[len(coseBytes)-1] ^= 0x01
	cpObj["cose"] = base64.RawURLEncoding.EncodeToString(coseBytes)
	if err := writeJSON(filepath.Join(inDir, "bundle-modern-tampered-checkpoint.json"), modernTamperedCP); err != nil {
		return err
	}

	// 3. Producer-selected bundle (valid INCOMPLETE and tampered proof INVALID).
	prodSelValid, err := buildProducerSelectedBundle(ctx, producerKey, logKey, "test-only-log-selected")
	if err != nil {
		return fmt.Errorf("producer-selected bundle: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-producer-selected-valid.json"), prodSelValid); err != nil {
		return err
	}
	prodSelTampered := mustDeepCloneBundle(prodSelValid)
	if err := tamperInclusionProof(prodSelTampered); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-producer-selected-tampered.json"), prodSelTampered); err != nil {
		return err
	}

	// 4. Witnessed bundles (verified with iat, forged, disallowed alg).
	witVerified := mustDeepCloneBundle(modernValid)
	if err := attachWitnessReceipt(witVerified, witnessKey, &fixedTimeIAT, false); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-witness-verified-iat.json"), witVerified); err != nil {
		return err
	}

	witForged := mustDeepCloneBundle(modernValid)
	if err := attachWitnessReceipt(witForged, witnessWrongKey, &fixedTimeIAT, false); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-witness-forged.json"), witForged); err != nil {
		return err
	}

	witBadAlg := mustDeepCloneBundle(modernValid)
	if err := attachWitnessReceipt(witBadAlg, witnessKey, nil, true); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-witness-disallowed-alg.json"), witBadAlg); err != nil {
		return err
	}

	// 5. ML-DSA-65 bundle built from AAC's public test-only ML-DSA record vector.
	mldsaBundle, mldsaKeyHex, err := buildMLDSABundle(ctx, cliTestdata, logKey)
	if err != nil {
		return fmt.Errorf("mldsa bundle: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-mldsa65-with-record-keys.json"), mldsaBundle); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "mldsa65-caller-key.json"), map[string]string{"cose_key_hex": mldsaKeyHex}); err != nil {
		return err
	}
	mldsaNoKeys := mustDeepCloneBundle(mldsaBundle)
	delete(mldsaNoKeys, "extensions")
	if err := writeJSON(filepath.Join(inDir, "bundle-mldsa65-no-record-keys.json"), mldsaNoKeys); err != nil {
		return err
	}
	mldsaCallerKeys, err := parseCOSEKeyHex(mldsaKeyHex)
	if err != nil {
		return err
	}

	// 6. Composed bundles (interop response valid/bad-anchor/wrong-observer, digest-bound valid, served refusal, refusal wrong observer).
	memberBundle, _, _, err := buildModernChainBundle(ctx, observerKey, logKey, "test-only-log-member", nil, nil)
	if err != nil {
		return fmt.Errorf("member bundle: %w", err)
	}
	compInteropValid, err := buildComposedInteropBundle(modernValid, memberBundle, observerPub, observerKey, observerPub, "")
	if err != nil {
		return fmt.Errorf("composed interop valid: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-interop-valid.json"), compInteropValid); err != nil {
		return err
	}
	compInteropBadAnchor, err := buildComposedInteropBundle(modernValid, memberBundle, observerPub, observerKey, observerPub, strings.Repeat("e", 64))
	if err != nil {
		return fmt.Errorf("composed interop bad anchor: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-interop-bad-anchor.json"), compInteropBadAnchor); err != nil {
		return err
	}
	compInteropWrongObs, err := buildComposedInteropBundle(modernValid, memberBundle, observerPub, otherObserverKey, otherObserverPub, "")
	if err != nil {
		return fmt.Errorf("composed interop wrong observer: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-interop-wrong-observer.json"), compInteropWrongObs); err != nil {
		return err
	}
	compDigestBoundValid, err := buildComposedDigestBoundBundle(modernValid, memberBundle, observerPub, observerKey)
	if err != nil {
		return fmt.Errorf("composed digest-bound valid: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-digest-bound-valid.json"), compDigestBoundValid); err != nil {
		return err
	}
	compServedRefusal, err := buildComposedRefusalBundle(modernValid, observerPub, observerKey, observerPub)
	if err != nil {
		return fmt.Errorf("composed served refusal: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-served-refusal.json"), compServedRefusal); err != nil {
		return err
	}
	compRefusalWrongObs, err := buildComposedRefusalBundle(modernValid, observerPub, otherObserverKey, otherObserverPub)
	if err != nil {
		return fmt.Errorf("composed refusal wrong observer: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-composed-refusal-wrong-observer.json"), compRefusalWrongObs); err != nil {
		return err
	}

	// 7. Category coverage bundles (unsigned PASS, invalid signature FAIL).
	catPass := mustDeepCloneBundle(modernValid)
	catPass["category_coverage"] = map[string]interface{}{
		"set":        "x-test-coverage",
		"categories": map[string]interface{}{"alpha": map[string]interface{}{"status": "AVAILABLE"}},
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-category-coverage-pass.json"), catPass); err != nil {
		return err
	}
	catFail := mustDeepCloneBundle(modernValid)
	catFail["category_coverage"] = map[string]interface{}{
		"set":        "x-test-coverage",
		"categories": map[string]interface{}{"alpha": map[string]interface{}{"status": "AVAILABLE"}},
		"signer":     map[string]interface{}{"key_id": strings.Repeat("ab", 32)},
		"signature":  strings.Repeat("cd", 64),
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-category-coverage-fail.json"), catFail); err != nil {
		return err
	}

	// 8. Bundles with uninterpreted extensions (deal + custom) for NotRead and ExtensionReader.
	extDeal := mustDeepCloneBundle(modernValid)
	extDeal["extensions"] = map[string]interface{}{
		"x-custom-payloads/v1":        map[string]interface{}{"count": 1},
		"x-deal-report/v0":            map[string]interface{}{"version": 0},
		bundlecore.DealExtension:      map[string]interface{}{"version": 1},
		"x-deal-v1-counterparty-half": map[string]interface{}{"version": 1},
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-extensions-deal.json"), extDeal); err != nil {
		return err
	}
	extCustom := mustDeepCloneBundle(modernValid)
	extCustom["extensions"] = map[string]interface{}{
		"x-custom-ext/v1": map[string]interface{}{"marker": "fixed"},
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-extensions-custom.json"), extCustom); err != nil {
		return err
	}

	// 9. Report/v1 bundles for PageGateWithKeys & ReportRowsShown (all cited present vs missing citation).
	reportComplete, _, _, err := buildModernChainBundle(ctx, producerKey, logKey, "test-only-log-report-ok", nil, func(pID string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{
			"spec_version": "report/v1",
			"title":        "Fixed Report Complete",
			"rows": []any{map[string]any{
				"row_id": "row-1",
				"label":  "Resolved citation",
				"status": "same",
				"references": []any{map[string]any{
					"type":             "agent-action-capsule",
					"digest_alg":       "sha256",
					"digest":           pID,
					"citation_purpose": "acted_on",
				}},
			}},
		})
		return raw
	})
	if err != nil {
		return fmt.Errorf("report complete bundle: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-report-complete.json"), reportComplete); err != nil {
		return err
	}
	reportMissing, _, _, err := buildModernChainBundle(ctx, producerKey, logKey, "test-only-log-report-missing", nil, func(_ string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{
			"spec_version": "report/v1",
			"title":        "Fixed Report Missing Citation",
			"rows": []any{map[string]any{
				"row_id": "row-1",
				"label":  "Missing citation",
				"status": "same",
				"references": []any{map[string]any{
					"type":             "agent-action-capsule",
					"digest_alg":       "sha256",
					"digest":           strings.Repeat("f", 64),
					"citation_purpose": "acted_on",
				}},
			}},
		})
		return raw
	})
	if err != nil {
		return fmt.Errorf("report missing bundle: %w", err)
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-report-missing-citation.json"), reportMissing); err != nil {
		return err
	}
	_ = parentID

	// 10. Empty-history and parent-log-witness public test vectors (frozen copies into inputs/).
	emptyBundlesRaw, err := os.ReadFile(filepath.Join(cliTestdata, "empty-history", "bundles.json"))
	if err != nil {
		return err
	}
	var emptyBundles map[string]json.RawMessage
	if err := json.Unmarshal(emptyBundlesRaw, &emptyBundles); err != nil {
		return err
	}
	emptyNoCP, err := bundlecore.DecodeBundleJSON(emptyBundles["no_checkpoint"])
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-empty-history-no-checkpoint.json"), emptyNoCP); err != nil {
		return err
	}
	emptySigned, err := bundlecore.DecodeBundleJSON(emptyBundles["signed"])
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-empty-history-signed.json"), emptySigned); err != nil {
		return err
	}

	parentWitRaw, err := os.ReadFile(filepath.Join(cliTestdata, "parent-log-witness", "cases.json"))
	if err != nil {
		return err
	}
	var parentWitDoc struct {
		WitnessDirectory json.RawMessage `json:"witness_directory"`
		Cases            []struct {
			ID     string          `json:"id"`
			Bundle json.RawMessage `json:"bundle"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(parentWitRaw, &parentWitDoc); err != nil {
		return err
	}
	parentWitDir, err := witness.ParseDirectory(parentWitDoc.WitnessDirectory)
	if err != nil {
		return fmt.Errorf("parse parent witness directory: %w", err)
	}
	var parentWitDirJSON any
	if err := json.Unmarshal(parentWitDoc.WitnessDirectory, &parentWitDirJSON); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "parent-witness-directory.json"), parentWitDirJSON); err != nil {
		return err
	}
	parentWitByID := map[string]map[string]interface{}{}
	for _, c := range parentWitDoc.Cases {
		if c.ID == "pos-witnessed-whole" || c.ID == "neg-path-edited" {
			b, err := bundlecore.DecodeBundleJSON(c.Bundle)
			if err != nil {
				return err
			}
			parentWitByID[c.ID] = b
			if err := writeJSON(filepath.Join(inDir, "bundle-parent-witness-"+c.ID+".json"), b); err != nil {
				return err
			}
		}
	}

	// =========================================================================
	// Generate expected outputs from the code under this build (capsulectl/v0.1.33).
	// =========================================================================

	// A. AssessBundleWithKeys cases (re-decoded from JSON bytes so json.Number matches tests exactly).
	type assessSpec struct {
		name      string
		bundle    map[string]interface{}
		dir       *witness.Directory
		keys      []cosekey.Key
		newReader bundlecore.ExtensionReaderFactory
	}
	assessCases := []assessSpec{
		{name: "modern-valid", bundle: modernValid},
		{name: "modern-tampered-sig", bundle: modernTamperedSig},
		{name: "modern-tampered-disclosure", bundle: modernTamperedDisc},
		{name: "modern-unsigned-checkpoint", bundle: modernUnsigned},
		{name: "modern-tampered-checkpoint", bundle: modernTamperedCP},
		{name: "producer-selected-valid", bundle: prodSelValid},
		{name: "producer-selected-tampered", bundle: prodSelTampered},
		{name: "witness-verified-iat", bundle: witVerified, dir: &witnessDir},
		{name: "witness-untrusted", bundle: witVerified, dir: nil},
		{name: "witness-forged", bundle: witForged, dir: &witnessDir},
		{name: "witness-disallowed-alg", bundle: witBadAlg, dir: &witnessDir},
		{name: "mldsa65-caller-key", bundle: mldsaBundle, keys: mldsaCallerKeys},
		{name: "mldsa65-bundle-key", bundle: mldsaBundle, keys: nil},
		{name: "mldsa65-unchecked", bundle: mldsaNoKeys, keys: nil},
		{name: "composed-interop-valid", bundle: compInteropValid},
		{name: "composed-interop-bad-anchor", bundle: compInteropBadAnchor},
		{name: "composed-interop-wrong-observer", bundle: compInteropWrongObs},
		{name: "composed-digest-bound-valid", bundle: compDigestBoundValid},
		{name: "composed-served-refusal", bundle: compServedRefusal},
		{name: "composed-refusal-wrong-observer", bundle: compRefusalWrongObs},
		{name: "category-coverage-pass", bundle: catPass},
		{name: "category-coverage-fail", bundle: catFail},
		{name: "empty-history-no-checkpoint", bundle: emptyNoCP},
		{name: "empty-history-signed", bundle: emptySigned},
		{name: "parent-witness-pos-witnessed-whole", bundle: parentWitByID["pos-witnessed-whole"], dir: &parentWitDir},
		{name: "parent-witness-neg-path-edited", bundle: parentWitByID["neg-path-edited"], dir: &parentWitDir},
		{name: "reader-pass", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedPassReader{} }},
		{name: "reader-fail", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedFailReader{} }},
		{name: "reader-error-nil-entry", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedNilEntryReader{} }},
		{name: "reader-error-core-kind", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedCoreKindReader{} }},
		{name: "reader-error-empty-kind", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedEmptyKindReader{} }},
		{name: "reader-error-factory-panic", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { panic("boom-factory") }},
		{name: "reader-error-read-panic", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedPanicReadReader{} }},
	}

	for _, c := range assessCases {
		decoded, err := roundTripBundle(c.bundle)
		if err != nil {
			return fmt.Errorf("round-trip %s: %w", c.name, err)
		}
		verdict, pageVerdict, report, err := bundlecore.AssessBundleWithKeys(decoded, c.dir, c.keys, c.newReader)
		out := map[string]any{
			"verdict":      verdict,
			"page_verdict": pageVerdict,
			"report":       report,
			"error":        errString(err),
		}
		if err := writeJSON(filepath.Join(expDir, "assess-"+c.name+".json"), out); err != nil {
			return err
		}
	}

	// B. Earlier-form sample from existing testdata/fixed-bundle.json (for Rule 9 diff test!).
	earlierRaw, err := os.ReadFile(existingFixedBundle)
	if err != nil {
		return err
	}
	earlierVal, err := bundlecore.DecodeBundleJSON(earlierRaw)
	if err != nil {
		return err
	}
	eVerdict, ePage, eReport, eErr := bundlecore.AssessBundleWithKeys(earlierVal, nil, nil, nil)
	if err := writeJSON(filepath.Join(expDir, "earlier-form-assess.v0133.json"), map[string]any{
		"verdict":      eVerdict,
		"page_verdict": ePage,
		"report":       eReport,
		"error":        errString(eErr),
	}); err != nil {
		return err
	}

	// C. BundleAssessment direct env cases (Path + NotRead, NoHistory, Unchecked, Untrusted, receiptKindAlone).
	bundleAssessmentOut := map[string]any{}
	{
		decoded, err := roundTripBundle(extDeal)
		if err != nil {
			return err
		}
		env := &bundlecore.AssessEnv{Path: "dir/my 'deal' file.json"}
		v, pv, rep := bundlecore.BundleAssessment(decoded, env)
		bundleAssessmentOut["deal_path_quoted"] = map[string]any{
			"verdict":      v,
			"page_verdict": pv,
			"no_history":   env.NoHistory,
			"not_read":     rep["not_read"],
			"report":       rep,
		}
	}
	{
		decoded, err := roundTripBundle(witBadAlg)
		if err != nil {
			return err
		}
		var kindAlone bool
		env := &bundlecore.AssessEnv{Directory: &witnessDir}
		v, pv, _ := bundlecore.BundleAssessment(decoded, env, &kindAlone)
		bundleAssessmentOut["receipt_kind_alone_true"] = map[string]any{
			"verdict":            v,
			"page_verdict":       pv,
			"receipt_kind_alone": kindAlone,
		}
	}
	{
		decoded, err := roundTripBundle(witForged)
		if err != nil {
			return err
		}
		var kindAlone bool
		env := &bundlecore.AssessEnv{Directory: &witnessDir}
		v, pv, _ := bundlecore.BundleAssessment(decoded, env, &kindAlone)
		bundleAssessmentOut["receipt_kind_alone_false"] = map[string]any{
			"verdict":            v,
			"page_verdict":       pv,
			"receipt_kind_alone": kindAlone,
		}
	}
	{
		decoded, err := roundTripBundle(emptyNoCP)
		if err != nil {
			return err
		}
		env := &bundlecore.AssessEnv{}
		v, pv, _ := bundlecore.BundleAssessment(decoded, env)
		bundleAssessmentOut["empty_history_no_cp"] = map[string]any{
			"verdict":      v,
			"page_verdict": pv,
			"no_history":   env.NoHistory,
		}
	}
	{
		decoded, err := roundTripBundle(mldsaBundle)
		if err != nil {
			return err
		}
		env := &bundlecore.AssessEnv{}
		v, pv, _ := bundlecore.BundleAssessment(decoded, env)
		bundleAssessmentOut["mldsa_untrusted"] = map[string]any{
			"verdict":         v,
			"page_verdict":    pv,
			"untrusted_count": len(env.Untrusted),
			"unchecked_count": len(env.Unchecked),
		}
	}
	{
		decoded, err := roundTripBundle(mldsaNoKeys)
		if err != nil {
			return err
		}
		env := &bundlecore.AssessEnv{}
		v, pv, _ := bundlecore.BundleAssessment(decoded, env)
		bundleAssessmentOut["mldsa_unchecked"] = map[string]any{
			"verdict":         v,
			"page_verdict":    pv,
			"untrusted_count": len(env.Untrusted),
			"unchecked_count": len(env.Unchecked),
		}
	}
	if err := writeJSON(filepath.Join(expDir, "bundle-assessment-env.json"), bundleAssessmentOut); err != nil {
		return err
	}

	// D. PageGateWithKeys cases (passes and exact refusal texts + error classes).
	pageGateCases := []struct {
		name      string
		bundle    map[string]interface{}
		keys      []cosekey.Key
		newReader bundlecore.ExtensionReaderFactory
	}{
		{name: "modern-valid", bundle: modernValid},
		{name: "composed-served-refusal", bundle: compServedRefusal},
		{name: "modern-tampered-sig", bundle: modernTamperedSig},
		{name: "modern-unsigned-checkpoint", bundle: modernUnsigned},
		{name: "mldsa65-caller-key", bundle: mldsaBundle, keys: mldsaCallerKeys},
		{name: "mldsa65-no-caller-key", bundle: mldsaBundle, keys: nil},
		{name: "report-complete", bundle: reportComplete},
		{name: "report-missing-citation", bundle: reportMissing},
		{name: "reader-fail", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedFailReader{} }},
		{name: "reader-error-nil-entry", bundle: extCustom, newReader: func() bundlecore.ExtensionReader { return fixedNilEntryReader{} }},
	}
	pageGateOut := map[string]any{}
	for _, c := range pageGateCases {
		decoded, err := roundTripBundle(c.bundle)
		if err != nil {
			return err
		}
		err = bundlecore.PageGateWithKeys(decoded, c.keys, c.newReader)
		pageGateOut[c.name] = map[string]any{
			"error":      errString(err),
			"safe_error": safeErrOrEmpty(err),
			"is_partial": errors.Is(err, bundlecore.ErrPartial),
			"is_invalid": errors.Is(err, bundlecore.ErrBundleInvalid),
			"is_input":   errors.Is(err, bundlecore.ErrInput),
		}
	}
	if err := writeJSON(filepath.Join(expDir, "page-gate.json"), pageGateOut); err != nil {
		return err
	}

	// E. DecodeBundleJSON cases (valid with large json.Number + all refusals).
	decodeInputs := map[string]string{
		"valid-large-int": `{"bundle_version":"2","large":9007199254740993}`,
		"malformed":       `{bad`,
		"empty":           ``,
		"array":           `[1,2,3]`,
		"scalar":          `"not-an-object"`,
		"null":            `null`,
		"trailing":        `{"bundle_version":"2"} {}`,
		"duplicate-key":   `{"a":1,"a":2}`,
	}
	if err := writeJSON(filepath.Join(inDir, "decode-cases.json"), decodeInputs); err != nil {
		return err
	}
	decodeOut := map[string]any{}
	for name, raw := range decodeInputs {
		val, err := bundlecore.DecodeBundleJSON([]byte(raw))
		entry := map[string]any{
			"error":      errString(err),
			"safe_error": safeErrOrEmpty(err),
			"is_input":   errors.Is(err, bundlecore.ErrInput),
		}
		if err == nil {
			b, mErr := json.Marshal(val)
			if mErr != nil {
				return mErr
			}
			entry["marshaled"] = string(b)
			if num, ok := val["large"].(json.Number); ok {
				entry["large_number_exact"] = num.String()
			}
		}
		decodeOut[name] = entry
	}
	if err := writeJSON(filepath.Join(expDir, "decode-bundle-json.json"), decodeOut); err != nil {
		return err
	}

	// F. CheckpointClaim, ReceiptsClaim, RegistrationTimeText, OnlyReceiptKind, CleanPass.
	cpClaimOut := map[string]any{}
	for name, b := range map[string]map[string]interface{}{
		"modern-valid":       modernValid,
		"modern-unsigned":    modernUnsigned,
		"modern-tampered-cp": modernTamperedCP,
		"earlier-form":       earlierVal,
	} {
		decoded, err := roundTripBundle(b)
		if err != nil {
			return err
		}
		c, stmt := bundlecore.CheckpointClaim(decoded)
		cpClaimOut[name] = map[string]any{
			"status":        c.Status,
			"findings":      nonNil(c.Findings),
			"statement_hex": hex.EncodeToString(stmt),
		}
	}
	if err := writeJSON(filepath.Join(expDir, "checkpoint-claim.json"), cpClaimOut); err != nil {
		return err
	}

	// ReceiptsClaim cases against the modern-valid verified checkpoint statement.
	modernValidDecoded, err := roundTripBundle(modernValid)
	if err != nil {
		return err
	}
	_, validStmt := bundlecore.CheckpointClaim(modernValidDecoded)
	witVerifiedDecoded, err := roundTripBundle(witVerified)
	if err != nil {
		return err
	}
	witForgedDecoded, err := roundTripBundle(witForged)
	if err != nil {
		return err
	}
	witBadAlgDecoded, err := roundTripBundle(witBadAlg)
	if err != nil {
		return err
	}
	witNoIAT := mustDeepCloneBundle(modernValid)
	if err := attachWitnessReceipt(witNoIAT, witnessKey, nil, false); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-witness-verified-no-iat.json"), witNoIAT); err != nil {
		return err
	}
	witNoIATDecoded, err := roundTripBundle(witNoIAT)
	if err != nil {
		return err
	}
	receiptsOut := map[string]any{}
	for _, rc := range []struct {
		name    string
		entries any
		stmt    []byte
		dir     *witness.Directory
	}{
		{"verified-with-iat", witVerifiedDecoded["checkpoint"].(map[string]any)["witnesses"], validStmt, &witnessDir},
		{"verified-no-iat", witNoIATDecoded["checkpoint"].(map[string]any)["witnesses"], validStmt, &witnessDir},
		{"untrusted-nil-dir", witVerifiedDecoded["checkpoint"].(map[string]any)["witnesses"], validStmt, nil},
		{"forged", witForgedDecoded["checkpoint"].(map[string]any)["witnesses"], validStmt, &witnessDir},
		{"disallowed-alg", witBadAlgDecoded["checkpoint"].(map[string]any)["witnesses"], validStmt, &witnessDir},
		{"malformed-entry", []any{"not-an-object"}, validStmt, &witnessDir},
		{"absent-nil", nil, validStmt, &witnessDir},
		{"unverified-checkpoint", witVerifiedDecoded["checkpoint"].(map[string]any)["witnesses"], nil, &witnessDir},
	} {
		cl, recs := bundlecore.ReceiptsClaim(rc.entries, rc.stmt, rc.dir)
		receiptsOut[rc.name] = map[string]any{
			"status":            cl.Status,
			"findings":          nonNil(cl.Findings),
			"receipts":          recs,
			"only_receipt_kind": bundlecore.OnlyReceiptKind(cl.Findings, recs),
		}
	}
	if err := writeJSON(filepath.Join(expDir, "receipts-claim.json"), receiptsOut); err != nil {
		return err
	}

	// RegistrationTimeText + OnlyReceiptKind + CleanPass direct cases.
	rekorReason := witness.ReasonBindingWithoutIat
	absentReason := "iat_absent"
	regTimeOut := map[string]string{
		"signed_iat":        bundlecore.RegistrationTimeText(witness.ReceiptResult{RegistrationTime: &fixedTimeIAT}),
		"rekor_without_iat": bundlecore.RegistrationTimeText(witness.ReceiptResult{RegistrationTimeReason: &rekorReason}),
		"absent_reason":     bundlecore.RegistrationTimeText(witness.ReceiptResult{RegistrationTimeReason: &absentReason}),
		"empty_reason":      bundlecore.RegistrationTimeText(witness.ReceiptResult{}),
	}
	cleanPassOut := map[string]bool{
		"pass_empty":        bundlecore.CleanPass(aacbundle.ClaimResult{Status: "pass"}),
		"pass_earlier_form": bundlecore.CleanPass(aacbundle.ClaimResult{Status: "pass", Findings: []string{bundlecore.EarlierForm}}),
		"pass_other":        bundlecore.CleanPass(aacbundle.ClaimResult{Status: "pass", Findings: []string{"other_finding"}}),
		"withheld":          bundlecore.CleanPass(aacbundle.ClaimResult{Status: "withheld"}),
		"fail":              bundlecore.CleanPass(aacbundle.ClaimResult{Status: "fail"}),
	}
	onlyReceiptKindOut := map[string]bool{
		"alg_only": bundlecore.OnlyReceiptKind(nil, []map[string]any{
			{"status": witness.StatusFail, "binding": "cose", "reason": "receipt does not verify for this checkpoint under the pinned key: receipt alg is not EdDSA"},
		}),
		"alg_only_with_malformed": bundlecore.OnlyReceiptKind([]string{"witness_receipt_malformed:0"}, []map[string]any{
			{"status": witness.StatusFail, "binding": "cose", "reason": "receipt alg is not EdDSA"},
		}),
		"rekor_alg_text": bundlecore.OnlyReceiptKind(nil, []map[string]any{
			{"status": witness.StatusFail, "binding": witness.BindingRekor, "reason": "receipt alg is not EdDSA"},
		}),
		"other_reason": bundlecore.OnlyReceiptKind(nil, []map[string]any{
			{"status": witness.StatusFail, "binding": "cose", "reason": "signature verification failed"},
		}),
		"pass_only": bundlecore.OnlyReceiptKind(nil, []map[string]any{
			{"status": witness.StatusPass, "binding": "cose", "reason": ""},
		}),
	}
	if err := writeJSON(filepath.Join(expDir, "witness-and-claim-helpers.json"), map[string]any{
		"registration_time_text": regTimeOut,
		"clean_pass":             cleanPassOut,
		"only_receipt_kind":      onlyReceiptKindOut,
	}); err != nil {
		return err
	}

	// G. SignaturesClaim, NoteKeySources, CategoryCoverageClaim.
	sigClaimOut := map[string]any{}
	{
		cl, st := bundlecore.SignaturesClaim(aacbundle.StrictResult{
			Claims: []aacbundle.NamedClaim{
				{Name: "records", ClaimResult: aacbundle.ClaimResult{Status: "pass"}},
				{Name: "signatures", ClaimResult: aacbundle.ClaimResult{Status: "fail", Findings: []string{"signature_invalid"}}},
			},
			Records: []aacbundle.RecordResult{
				{CapsuleID: "cap-a", Signature: "authored"},
				{CapsuleID: "cap-b", Signature: "unclaimed"},
				{CapsuleID: "cap-c", Signature: "invalid"},
			},
		})
		sigClaimOut["with_signatures_claim"] = map[string]any{"status": cl.Status, "findings": nonNil(cl.Findings), "states": st}
	}
	{
		cl, st := bundlecore.SignaturesClaim(aacbundle.StrictResult{
			Claims: []aacbundle.NamedClaim{
				{Name: "records", ClaimResult: aacbundle.ClaimResult{Status: "fail", Findings: []string{"not_a_bundle"}}},
			},
		})
		sigClaimOut["fallback_records_claim"] = map[string]any{"status": cl.Status, "findings": nonNil(cl.Findings), "states": st}
	}
	noteKeyOut := map[string]any{}
	{
		env := &bundlecore.AssessEnv{}
		val := map[string]any{"records": []any{
			map[string]any{"capsule_id": "cap-caller", "signature": "aa"},
			map[string]any{"capsule_id": "cap-mixed", "signature": "bb"},
			map[string]any{"capsule_id": "cap-mixed", "signature": "cc"},
		}}
		signers := env.NoteKeySources(val, aacbundle.StrictResult{Records: []aacbundle.RecordResult{
			{CapsuleID: "cap-caller", KeySource: aacbundle.KeyFromCaller},
			{CapsuleID: "cap-mixed", KeySource: aacbundle.KeyFromCaller},
			{CapsuleID: "cap-mixed", KeySource: aacbundle.KeyFromBundle},
		}})
		noteKeyOut["mixed_and_caller"] = map[string]any{
			"signers":         signers,
			"untrusted_count": len(env.Untrusted),
		}
	}
	catClaimOut := map[string]any{}
	{
		failedProps := []aacbundle.CategoryProperty{
			{Name: "category_coverage_form", Value: aacbundle.CoverageFail},
			{Name: "category_coverage_request", Value: aacbundle.CoverageNotChecked},
		}
		for _, tc := range []struct {
			name   string
			strict aacbundle.StrictResult
		}{
			{"absent", aacbundle.StrictResult{Verdict: aacbundle.VerdictInvalid}},
			{"invalid_with_fail", aacbundle.StrictResult{Verdict: aacbundle.VerdictInvalid, CategoryCoverage: failedProps}},
			{"valid_with_fail", aacbundle.StrictResult{Verdict: aacbundle.VerdictValid, CategoryCoverage: failedProps}},
			{"invalid_no_fail", aacbundle.StrictResult{Verdict: aacbundle.VerdictInvalid, CategoryCoverage: []aacbundle.CategoryProperty{{Name: "category_coverage_form", Value: aacbundle.CoveragePass}}}},
		} {
			props, cl := bundlecore.CategoryCoverageClaim(tc.strict)
			catClaimOut[tc.name] = map[string]any{"properties": props, "status": cl.Status, "findings": nonNil(cl.Findings)}
		}
	}
	if err := writeJSON(filepath.Join(expDir, "claims-and-key-sources.json"), map[string]any{
		"signatures_claim":        sigClaimOut,
		"note_key_sources":        noteKeyOut,
		"category_coverage_claim": catClaimOut,
	}); err != nil {
		return err
	}

	// H. VerifyRefusalSignature, RefusalProfile, VerifyResponseSignature, ResponseProfile, InteropEnvelope.
	carriedRaw, err := os.ReadFile(filepath.Join(cliTestdata, "carried-signature-profiles", "cases.json"))
	if err != nil {
		return err
	}
	var carriedDoc struct {
		Cases []struct {
			ID     string          `json:"id"`
			Kind   string          `json:"kind"`
			Object json.RawMessage `json:"object"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(carriedRaw, &carriedDoc); err != nil {
		return err
	}
	selectedCarriedIDs := map[string]bool{
		"three-member-verified":            true,
		"refusal-with-policy-digest":       true,
		"whole-refusal-with-policy-digest": true,
		"three-member-tampered":            true,
		"response-verified":                true,
		"response-tampered":                true,
	}
	carriedInputs := map[string]map[string]any{}
	carriedOut := map[string]any{}
	for _, c := range carriedDoc.Cases {
		if !selectedCarriedIDs[c.ID] {
			continue
		}
		obj, err := bundlecore.DecodeBundleJSON(c.Object)
		if err != nil {
			return err
		}
		carriedInputs[c.ID] = map[string]any{"kind": c.Kind, "object": obj}
		if c.Kind == "refusal" {
			carriedOut[c.ID] = map[string]any{
				"profile": bundlecore.RefusalProfile(obj),
				"status":  bundlecore.VerifyRefusalSignature(obj),
			}
		} else {
			carriedOut[c.ID] = map[string]any{
				"profile": bundlecore.ResponseProfile(obj),
				"status":  bundlecore.VerifyResponseSignature(obj),
			}
		}
	}
	// Also include interop response objects (valid, tampered, with artifact, with key_id, bad profile, dropped verification).
	interopRespValid := extractComposedResponse(compInteropValid)
	interopRespTampered := mustDeepCloneBundle(interopRespValid)
	interopRespTampered["sig"] = flipFirstHexByte(interopRespTampered["sig"].(string))
	interopRespWithArtifact := mustDeepCloneBundle(interopRespValid)
	interopRespWithArtifact["artifact"] = ""
	interopRespWithKeyID := mustDeepCloneBundle(interopRespValid)
	interopRespWithKeyID["key_id"] = interopRespWithKeyID["responder"]
	interopRespBadProfile := mustDeepCloneBundle(interopRespValid)
	interopRespBadProfile["profile"] = "evidence-interop/9"
	interopRespDroppedVerif := mustDeepCloneBundle(interopRespValid)
	delete(interopRespDroppedVerif, "verification_content")
	interopRespNotEnvelope := map[string]any{"responder": "not-an-envelope"}

	interopInputs := map[string]map[string]any{
		"interop-valid":                interopRespValid,
		"interop-tampered":             interopRespTampered,
		"interop-with-artifact":        interopRespWithArtifact,
		"interop-with-key-id":          interopRespWithKeyID,
		"interop-bad-profile":          interopRespBadProfile,
		"interop-dropped-verification": interopRespDroppedVerif,
		"interop-not-envelope":         interopRespNotEnvelope,
	}
	if err := writeJSON(filepath.Join(inDir, "carried-signatures.json"), map[string]any{
		"aac_cases":     carriedInputs,
		"interop_cases": interopInputs,
	}); err != nil {
		return err
	}
	interopOut := map[string]any{}
	for name, resp := range interopInputs {
		decoded, err := roundTripBundle(resp)
		if err != nil {
			return err
		}
		env, ok := bundlecore.InteropEnvelope(decoded)
		entry := map[string]any{
			"profile":     bundlecore.ResponseProfile(decoded),
			"status":      bundlecore.VerifyResponseSignature(decoded),
			"envelope_ok": ok,
		}
		if ok {
			entry["envelope_profile"] = env.Profile
			entry["envelope_responder"] = env.Responder
			entry["envelope_anchor"] = env.Anchor.Digest
			entry["envelope_artifact_digest"] = env.ArtifactDigest
			entry["envelope_issued_at"] = env.IssuedAt
		}
		interopOut[name] = entry
	}
	if err := writeJSON(filepath.Join(expDir, "carried-signatures.json"), map[string]any{
		"aac_cases":     carriedOut,
		"interop_cases": interopOut,
	}); err != nil {
		return err
	}

	// I. NotRead, UninterpretedKinds, HasUninterpreted, DealVerify, CoreCheckedAgainstDraft, StatedLeaves, UnmetClaims, ReportRowsShown.
	notReadReport := map[string]any{
		"extensions": []any{
			map[string]any{"kind": "x-custom-payloads/v1", "status": "uninterpreted"},
			map[string]any{"kind": "x-deal-report/v0", "status": "uninterpreted"},
			map[string]any{"kind": bundlecore.DealExtension, "status": "uninterpreted"},
			map[string]any{"kind": "x-deal-v1-counterparty-half", "status": "uninterpreted"},
			map[string]any{
				"kind":   "composed/v1",
				"status": "pass",
				"composed": map[string]any{
					"members": []any{
						map[string]any{
							"bundle": map[string]any{
								"extensions": []any{
									map[string]any{"kind": "x-member-only/v1", "status": "uninterpreted"},
									map[string]any{"kind": "x-custom-payloads/v1", "status": "uninterpreted"},
								},
							},
						},
					},
				},
			},
		},
	}
	notReadNoDeal := map[string]any{
		"extensions": []any{
			map[string]any{"kind": "x-deal-report/v0", "status": "uninterpreted"},
		},
	}
	partsPlain, err := bundlecore.NotRead(notReadReport, "keep.json")
	if err != nil {
		return err
	}
	partsEmpty, err := bundlecore.NotRead(notReadReport, "")
	if err != nil {
		return err
	}
	partsQuoted, err := bundlecore.NotRead(notReadReport, "dir/my 'deal' file.json")
	if err != nil {
		return err
	}
	partsNoDeal, err := bundlecore.NotRead(notReadNoDeal, "keep.json")
	if err != nil {
		return err
	}

	// CoreCheckedAgainstDraft & StatedLeaves.
	draftInputs := map[string]map[string]any{
		"default":     {},
		"record_keys": {"extensions": map[string]any{aacbundle.RecordKeysKind: map[string]any{}}},
		"cert_leaf":   {"completeness_certificate": map[string]any{"leaf": "capsule_id_v1"}},
		"parent_leaf": {"extensions": map[string]any{"parent-log-witness/v1": map[string]any{"parent": map[string]any{"leaf": "capsule_id_v1"}}}},
		"both_leaves": {
			"completeness_certificate": map[string]any{"leaf": "leaf-a"},
			"extensions":               map[string]any{"parent-log-witness/v1": map[string]any{"parent": map[string]any{"leaf": "leaf-b"}}},
		},
	}
	draftOut := map[string]any{}
	for name, b := range draftInputs {
		draftOut[name] = map[string]any{
			"draft":  bundlecore.CoreCheckedAgainstDraft(b),
			"leaves": bundlecore.StatedLeaves(b),
		}
	}

	// ReportRowsShown + UnmetClaims.
	rCompleteDecoded, err := roundTripBundle(reportComplete)
	if err != nil {
		return err
	}
	rMissingDecoded, err := roundTripBundle(reportMissing)
	if err != nil {
		return err
	}
	cShown, cTotal, cOK := bundlecore.ReportRowsShown(rCompleteDecoded)
	mShown, mTotal, mOK := bundlecore.ReportRowsShown(rMissingDecoded)
	nShown, nTotal, nOK := bundlecore.ReportRowsShown(modernValidDecoded)
	_, _, unsignedReport, _ := bundlecore.AssessBundleWithKeys(mustRoundTrip(modernUnsigned), nil, nil, nil)
	_, _, readerFailReport, _ := bundlecore.AssessBundleWithKeys(mustRoundTrip(extCustom), nil, nil, func() bundlecore.ExtensionReader { return fixedFailReader{} })

	if err := writeJSON(filepath.Join(expDir, "not-read-and-helpers.json"), map[string]any{
		"deal_verify": map[string]string{
			"empty":      bundlecore.DealVerify(""),
			"simple":     bundlecore.DealVerify("dir/file_1.json"),
			"spaces":     bundlecore.DealVerify("dir/my file.json"),
			"single_q":   bundlecore.DealVerify("it's.json"),
			"dollar_sub": bundlecore.DealVerify("$(id).json"),
		},
		"not_read_plain":             partsPlain,
		"not_read_empty_path":        partsEmpty,
		"not_read_quoted_path":       partsQuoted,
		"not_read_without_deal_root": partsNoDeal,
		"uninterpreted_kinds":        bundlecore.UninterpretedKinds(notReadReport),
		"has_uninterpreted_top":      bundlecore.HasUninterpreted(notReadReport, bundlecore.DealExtension),
		"has_uninterpreted_member":   bundlecore.HasUninterpreted(notReadReport, "x-member-only/v1"),
		"checked_against_and_leaves": draftOut,
		"report_rows_shown": map[string]any{
			"complete":   map[string]any{"shown": cShown, "total": cTotal, "ok": cOK},
			"missing":    map[string]any{"shown": mShown, "total": mTotal, "ok": mOK},
			"non_report": map[string]any{"shown": nShown, "total": nTotal, "ok": nOK},
		},
		"unmet_claims": map[string]any{
			"unsigned_report":    bundlecore.UnmetClaims(unsignedReport),
			"reader_fail_report": bundlecore.UnmetClaims(readerFailReport),
			"fallback_empty":     bundlecore.UnmetClaims(map[string]any{}),
		},
	}); err != nil {
		return err
	}

	// J. ParseWording, (Wording).Line, LedgerWords, PresentationSchema, FirstSchemaError, DescribeSchemaLeaf.
	wordingSamples := map[string]string{
		"valid":              `{"wording_pack_version":"aac.wording-pack/v0","id":"org.example.wording/v0","locale":"en","entries":{"greeting":"hello {name}","plain":"plain line"}}`,
		"not-json":           `{bad`,
		"missing-required":   `{"wording_pack_version":"aac.wording-pack/v0","id":"org.example.wording/v0","locale":"en"}`,
		"bad-const":          `{"wording_pack_version":"aac.wording-pack/v9","id":"org.example.wording/v0","locale":"en","entries":{"k":"v"}}`,
		"bad-type":           `{"wording_pack_version":"aac.wording-pack/v0","id":123,"locale":"en","entries":{"k":"v"}}`,
		"bad-additional":     `{"wording_pack_version":"aac.wording-pack/v0","id":"org.example.wording/v0","locale":"en","entries":{"k":"v"},"extra":true}`,
		"bad-min-properties": `{"wording_pack_version":"aac.wording-pack/v0","id":"org.example.wording/v0","locale":"en","entries":{}}`,
		"bad-min-length":     `{"wording_pack_version":"aac.wording-pack/v0","id":"org.example.wording/v0","locale":"en","entries":{"k":""}}`,
		"bad-pattern":        `{"wording_pack_version":"aac.wording-pack/v0","id":"INVALID ID","locale":"en","entries":{"k":"v"}}`,
	}
	if err := writeJSON(filepath.Join(inDir, "wording-cases.json"), wordingSamples); err != nil {
		return err
	}
	wordingOut := map[string]any{}
	for name, raw := range wordingSamples {
		w, err := bundlecore.ParseWording([]byte(raw))
		entry := map[string]any{"error": errString(err)}
		if err == nil {
			entry["id"] = w.ID
			entry["locale"] = w.Locale
			entry["line_filled"] = w.Line("greeting", bundlecore.V{"name": "world"})
			entry["line_missing_var"] = w.Line("greeting", bundlecore.V{})
			entry["line_missing_key"] = w.Line("absent", bundlecore.V{})
			entry["line_plain"] = w.Line("plain", nil)
		}
		wordingOut[name] = entry
	}
	manifestSchema, err := bundlecore.PresentationSchema("manifest")
	if err != nil {
		return err
	}
	manifestSchemaSamples := map[string]string{
		"bad-enum":      `{"spec_version":"aac.presentation-manifest/v0","id":"org.example.view/v0","presentation_api":"aac.presentation-api/v0","runtime_min":"0.1.0","trust_class":"trusted-executable","requires":{"bundle_kind":"evidence-bundle/v2"},"audiences":["*"],"formats":["unknown"],"fallback":true,"executable":{"carrier":"core-runtime"}}`,
		"bad-min-items": `{"spec_version":"aac.presentation-manifest/v0","id":"org.example.view/v0","presentation_api":"aac.presentation-api/v0","runtime_min":"0.1.0","trust_class":"trusted-executable","requires":{"bundle_kind":"evidence-bundle/v2"},"audiences":[],"formats":["html"],"fallback":true,"executable":{"carrier":"core-runtime"}}`,
	}
	if err := writeJSON(filepath.Join(inDir, "manifest-schema-cases.json"), manifestSchemaSamples); err != nil {
		return err
	}
	manifestSchemaOut := map[string]string{}
	for name, raw := range manifestSchemaSamples {
		var doc any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			return err
		}
		manifestSchemaOut[name] = bundlecore.FirstSchemaError(manifestSchema.Validate(doc))
	}
	builtin := bundlecore.BuiltinWording()
	builtinKeys := make([]string, 0, len(builtin.Entries))
	for k := range builtin.Entries {
		builtinKeys = append(builtinKeys, k)
	}
	sort.Strings(builtinKeys)
	if err := writeJSON(filepath.Join(expDir, "wording-and-schema.json"), map[string]any{
		"parse_cases":                   wordingOut,
		"manifest_schema_errors":        manifestSchemaOut,
		"builtin_id":                    builtin.ID,
		"builtin_locale":                builtin.Locale,
		"builtin_source":                builtin.Source,
		"builtin_entry_count":           len(builtin.Entries),
		"ledger_words_key_not_held":     bundlecore.LedgerWords("finding.ledger.key_not_held", nil),
		"ledger_words_missing_fallback": bundlecore.LedgerWords("missing.test.key", nil),
		"first_schema_error_non_schema": bundlecore.FirstSchemaError(errors.New("plain error")),
		"first_non_empty":               bundlecore.FirstNonEmpty("", "", "chosen", "later"),
	}); err != nil {
		return err
	}

	// K. SafeError across every error branch in command.go.
	safeErrCases := []struct {
		name string
		err  error
	}{
		{"plugin_exit_2", &bundlecore.PluginExit{Code: 2}},
		{"plugin_exit_6", &bundlecore.PluginExit{Code: 6}},
		{"hint_input", bundlecore.InputError("flag --root must be 64 lowercase hex characters")},
		{"hint_partial", bundlecore.Hint(bundlecore.ErrPartial, "missing witness receipt")},
		{"input_file_not_found", &bundlecore.InputFileError{Path: "missing.json", NotFound: true}},
		{"input_file_unreadable", &bundlecore.InputFileError{Path: "locked.json", NotFound: false}},
		{"summary_error", &bundlecore.SummaryError{Err: errors.New("contract diff found breaking change")}},
		{"key_unresolvable", artifact.ErrKeyUnresolvable},
		{"untrusted_signer", artifact.ErrUntrustedSigner},
		{"err_input", bundlecore.ErrInput},
		{"err_conflict", bundlecore.ErrConflict},
		{"err_pending", bundlecore.ErrPending},
		{"err_read_only_cll", bundlecore.ErrReadOnlyCLL},
		{"err_history_answers_no_request", bundlecore.ErrHistoryAnswersNoRequest},
		{"err_checks_not_run", bundlecore.ErrChecksNotRun{Checks: []string{"signature"}}},
		{"err_no_history_with_since", bundlecore.ErrNoHistory{Since: "2026-01-01T00:00:00Z"}},
		{"err_no_history_without_since", bundlecore.ErrNoHistory{}},
		{"err_partial", bundlecore.ErrPartial},
		{"err_bundle_invalid", bundlecore.ErrBundleInvalid},
		{"err_history_not_accepted", bundlecore.ErrHistoryNotAccepted},
		{"err_email_unverified", bundlecore.ErrEmailUnverified},
		{"err_object_unverified", bundlecore.ErrObjectUnverified},
		{"err_statement_invalid", bundlecore.ErrStatementInvalid},
		{"err_paused", bundlecore.ErrPaused},
		{"err_refused", bundlecore.ErrRefused},
		{"err_no_answer", bundlecore.ErrNoAnswer},
		{"err_answer_not_verified", bundlecore.ErrAnswerNotVerified},
		{"default_suppressed", errors.New("postgres://secret:pass@db.internal/prod")},
	}
	safeErrOut := map[string]any{}
	for _, tc := range safeErrCases {
		entry := map[string]any{
			"safe_error": bundlecore.SafeError(tc.err),
			"raw_error":  tc.err.Error(),
		}
		if pe, ok := tc.err.(*bundlecore.PluginExit); ok {
			entry["unwrap"] = errString(pe.Unwrap())
		}
		safeErrOut[tc.name] = entry
	}
	if err := writeJSON(filepath.Join(expDir, "safe-errors.json"), safeErrOut); err != nil {
		return err
	}

	return nil
}

// --- Deterministic test-only bundle & crypto builders ---

func testEd25519Key(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("TEST-ONLY-BUNDLECORE-FIXED-KEY:" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

type memRecords map[string]struct{ capsule, env []byte }

func (m memRecords) GetRecord(_ context.Context, id string) ([]byte, []byte, error) {
	r, ok := m[id]
	if !ok {
		return nil, nil, aacbundle.ErrRecordNotFound
	}
	return r.capsule, r.env, nil
}

func sealEd25519(priv ed25519.PrivateKey, in emit.Input, payload, agentOutput json.RawMessage) (emit.Result, error) {
	id, err := emit.NewEd25519SigningIdentity(priv)
	if err != nil {
		return emit.Result{}, err
	}
	si := emit.SealInput{
		Capsule:  in,
		Identity: id,
	}
	if len(payload) > 0 {
		si.Payload = payload
	}
	if len(agentOutput) > 0 {
		si.AgentOutput = agentOutput
	}
	return emit.Seal(si)
}

func buildModernChainBundle(
	ctx context.Context,
	producerKey, logKey ed25519.PrivateKey,
	logID string,
	parentPayload json.RawMessage,
	childPayloadFn func(parentID string) json.RawMessage,
) (map[string]interface{}, string, string, error) {
	if parentPayload == nil {
		parentPayload = json.RawMessage(`{"step":"parent","note":"fixed test input"}`)
	}
	parentRec, err := sealEd25519(producerKey, emit.Input{
		ActionID:   "fixed-act-0001",
		ActionType: emit.ActionTypeFYI,
		Operator:   "test-only-operator",
		Developer:  "test-only-developer",
		Timestamp:  fixedTime,
	}, parentPayload, nil)
	if err != nil {
		return nil, "", "", err
	}
	childPayload := json.RawMessage(`{"step":"child","note":"fixed test child"}`)
	if childPayloadFn != nil {
		childPayload = childPayloadFn(parentRec.CapsuleID)
	}
	childRec, err := sealEd25519(producerKey, emit.Input{
		ActionID:   "fixed-act-0002",
		ActionType: emit.ActionTypeFYI,
		Operator:   "test-only-operator",
		Developer:  "test-only-developer",
		Timestamp:  fixedTimeChild,
		References: []emit.Reference{{
			Type:            "agent-action-capsule",
			DigestAlg:       "sha256",
			Digest:          parentRec.CapsuleID,
			CitationPurpose: "acted_on",
		}},
	}, childPayload, json.RawMessage(`{"decision":"allow"}`))
	if err != nil {
		return nil, "", "", err
	}

	log := memory.New()
	defer log.Close()
	for _, rec := range []emit.Result{parentRec, childRec} {
		leaf, err := hex.DecodeString(rec.CapsuleID)
		if err != nil {
			return nil, "", "", err
		}
		if _, err := log.Append(ctx, cll.AppendInput{Value: leaf, AppendedAt: fixedTime}); err != nil {
			return nil, "", "", err
		}
	}
	signer, err := checkpoint.NewEd25519Signer(logKey)
	if err != nil {
		return nil, "", "", err
	}
	cfg := checkpoint.DefaultRunnerConfig(logID)
	cfg.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(cfg, log, signer)
	if err != nil {
		return nil, "", "", err
	}
	if _, err := runner.RunOnce(ctx, fixedTimeCP); err != nil {
		return nil, "", "", err
	}

	records := memRecords{
		parentRec.CapsuleID: {capsule: parentRec.Payload, env: parentRec.Envelope},
		childRec.CapsuleID:  {capsule: childRec.Payload, env: childRec.Envelope},
	}
	built, err := aacbundle.BuildEvidenceBundle(ctx, aacbundle.ProofSourceFromCLL(log, records), aacbundle.BuildOptions{
		Root:         childRec.CapsuleID,
		IntervalFrom: 1,
	})
	if err != nil {
		return nil, "", "", err
	}
	raw, err := json.Marshal(built)
	if err != nil {
		return nil, "", "", err
	}
	val, err := bundlecore.DecodeBundleJSON(raw)
	if err != nil {
		return nil, "", "", err
	}
	var parentIn, childIn, childOut any
	_ = json.Unmarshal(parentPayload, &parentIn)
	_ = json.Unmarshal(childPayload, &childIn)
	_ = json.Unmarshal([]byte(`{"decision":"allow"}`), &childOut)
	val["disclosures"] = map[string]interface{}{
		parentRec.CapsuleID: map[string]interface{}{"agent_input": parentIn},
		childRec.CapsuleID:  map[string]interface{}{"agent_input": childIn, "agent_output": childOut},
	}
	return val, parentRec.CapsuleID, childRec.CapsuleID, nil
}

func buildProducerSelectedBundle(ctx context.Context, producerKey, logKey ed25519.PrivateKey, logID string) (map[string]interface{}, error) {
	rec, err := sealEd25519(producerKey, emit.Input{
		ActionID:   "fixed-selected-0001",
		ActionType: emit.ActionTypeFYI,
		Operator:   "test-only-operator",
		Developer:  "test-only-developer",
		Timestamp:  fixedTime,
	}, json.RawMessage(`{"selected":true}`), nil)
	if err != nil {
		return nil, err
	}
	log := memory.New()
	defer log.Close()
	leaf, err := hex.DecodeString(rec.CapsuleID)
	if err != nil {
		return nil, err
	}
	if _, err := log.Append(ctx, cll.AppendInput{Value: leaf, AppendedAt: fixedTime}); err != nil {
		return nil, err
	}
	for i := byte(1); i <= 3; i++ {
		if _, err := log.Append(ctx, cll.AppendInput{Value: bytes.Repeat([]byte{i}, 32), AppendedAt: fixedTime}); err != nil {
			return nil, err
		}
	}
	signer, err := checkpoint.NewEd25519Signer(logKey)
	if err != nil {
		return nil, err
	}
	cfg := checkpoint.DefaultRunnerConfig(logID)
	cfg.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(cfg, log, signer)
	if err != nil {
		return nil, err
	}
	if _, err := runner.RunOnce(ctx, fixedTimeCP); err != nil {
		return nil, err
	}
	records := memRecords{rec.CapsuleID: {capsule: rec.Payload, env: rec.Envelope}}
	built, err := aacbundle.BuildEvidenceBundle(ctx, aacbundle.ProofSourceFromCLL(log, records), aacbundle.BuildOptions{
		Root:    rec.CapsuleID,
		NoRange: true,
	})
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(built)
	if err != nil {
		return nil, err
	}
	return bundlecore.DecodeBundleJSON(raw)
}

func tamperInclusionProof(b map[string]interface{}) error {
	memberships := b["completeness_certificate"].(map[string]interface{})["memberships"].(map[string]interface{})
	for _, membership := range memberships {
		wit := membership.(map[string]interface{})["inclusion_proof"].(map[string]interface{})["witness"].([]interface{})
		hash, err := hex.DecodeString(wit[0].(string))
		if err != nil {
			return err
		}
		hash[0] ^= 1
		wit[0] = hex.EncodeToString(hash)
		return nil
	}
	return errors.New("no membership found")
}

type otherAlgSigner struct{ key ed25519.PrivateKey }

func (otherAlgSigner) Algorithm() cose.Algorithm { return cose.AlgorithmRS256 }
func (s otherAlgSigner) Sign(_ io.Reader, content []byte) ([]byte, error) {
	return ed25519.Sign(s.key, content), nil
}

func attachWitnessReceipt(b map[string]interface{}, key ed25519.PrivateKey, iat *int64, disallowedAlg bool) error {
	cp := b["checkpoint"].(map[string]interface{})
	statement, err := base64.RawURLEncoding.DecodeString(cp["cose"].(string))
	if err != nil {
		return err
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return err
	}
	entry, err := record.EntryHash()
	if err != nil {
		return err
	}
	proof, err := cbor.Marshal([]any{int64(1), int64(0), [][]byte{}})
	if err != nil {
		return err
	}
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg := cose.NewSign1Message()
	var signer cose.Signer
	if disallowedAlg {
		msg.Headers.Protected.SetAlgorithm(cose.AlgorithmRS256)
		signer = otherAlgSigner{key: key}
	} else {
		msg.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
		signer, err = cose.NewSigner(cose.AlgorithmEdDSA, key)
		if err != nil {
			return err
		}
	}
	msg.Headers.Protected[int64(395)] = int64(1)
	if iat != nil {
		msg.Headers.Protected[int64(15)] = map[any]any{int64(6): *iat}
	}
	msg.Headers.Unprotected[int64(396)] = map[any]any{int64(-1): []any{proof}}
	msg.Payload = leaf[:]
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return err
	}
	msg.Payload = nil
	encoded, err := msg.MarshalCBOR()
	if err != nil {
		return err
	}
	cp["witnesses"] = []interface{}{map[string]interface{}{
		"ts_url":      testWitnessURL,
		"entry_hash":  hex.EncodeToString(entry),
		"receipt_b64": base64.StdEncoding.EncodeToString(encoded),
		"leaf_index":  "0",
		"tree_size":   json.Number("1"),
	}}
	return nil
}

func buildMLDSABundle(ctx context.Context, cliTestdata string, logKey ed25519.PrivateKey) (map[string]interface{}, string, error) {
	raw, err := os.ReadFile(filepath.Join(cliTestdata, "aac-pq-mldsa", "record-cases.json"))
	if err != nil {
		return nil, "", err
	}
	var doc struct {
		Cases []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
			Keys   []string        `json:"keys"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, "", err
	}
	for _, c := range doc.Cases {
		if c.Name != "mldsa65-kid-sha256-keyid-sha256-signer" {
			continue
		}
		record, err := bundlecore.DecodeBundleJSON(c.Record)
		if err != nil {
			return nil, "", err
		}
		id := record["capsule_id"].(string)
		env, err := hex.DecodeString(record["signature"].(string))
		if err != nil {
			return nil, "", err
		}
		delete(record, "signature")
		delete(record, "key_id")
		capsule, err := canonical.JCS(record)
		if err != nil {
			return nil, "", err
		}
		log := memory.New()
		defer log.Close()
		leaf, err := hex.DecodeString(id)
		if err != nil {
			return nil, "", err
		}
		if _, err := log.Append(ctx, cll.AppendInput{Value: leaf, AppendedAt: fixedTime}); err != nil {
			return nil, "", err
		}
		signer, err := checkpoint.NewEd25519Signer(logKey)
		if err != nil {
			return nil, "", err
		}
		cfg := checkpoint.DefaultRunnerConfig("test-only-log-mldsa65")
		cfg.Cadence.CadenceEntries = 1
		runner, err := checkpoint.NewRunner(cfg, log, signer)
		if err != nil {
			return nil, "", err
		}
		if _, err := runner.RunOnce(ctx, fixedTimeCP); err != nil {
			return nil, "", err
		}
		keyHex := c.Keys[1]
		keys, err := parseCOSEKeyHex(keyHex)
		if err != nil {
			return nil, "", err
		}
		built, err := aacbundle.BuildEvidenceBundle(ctx, aacbundle.ProofSourceFromCLL(log, memRecords{
			id: {capsule: capsule, env: env},
		}), aacbundle.BuildOptions{
			Root:          id,
			IntervalFrom:  1,
			CandidateKeys: keys,
		})
		if err != nil {
			return nil, "", err
		}
		encoded, err := json.Marshal(built)
		if err != nil {
			return nil, "", err
		}
		val, err := bundlecore.DecodeBundleJSON(encoded)
		if err != nil {
			return nil, "", err
		}
		// Add one malformed carried COSE key to exercise record_keys.ignored reporting.
		rk := val["extensions"].(map[string]interface{})[aacbundle.RecordKeysKind].(map[string]interface{})
		rk["cose_keys"] = append(rk["cose_keys"].([]interface{}), "abcd")
		return val, keyHex, nil
	}
	return nil, "", errors.New("mldsa65 vector not found")
}

func parseCOSEKeyHex(h string) ([]cosekey.Key, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, err
	}
	k, err := cosekey.Parse(b)
	if err != nil {
		return nil, err
	}
	return []cosekey.Key{k}, nil
}

type ed25519EvSigner ed25519.PrivateKey

func (s ed25519EvSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(s), message), nil
}

func buildComposedInteropBundle(
	containerIn, memberIn map[string]interface{},
	observerPub ed25519.PublicKey,
	signerKey ed25519.PrivateKey,
	responderPub ed25519.PublicKey,
	overrideAnchor string,
) (map[string]interface{}, error) {
	container := mustDeepCloneBundle(containerIn)
	member := mustDeepCloneBundle(memberIn)
	memberDigest, err := aacbundle.BundleDigest(member)
	if err != nil {
		return nil, err
	}
	coseBytes, err := base64.RawURLEncoding.DecodeString(member["checkpoint"].(map[string]interface{})["cose"].(string))
	if err != nil {
		return nil, err
	}
	art, err := canonical.JCS(member)
	if err != nil {
		return nil, err
	}
	anchor := evidencerequest.Digest(coseBytes)
	if overrideAnchor != "" {
		anchor = overrideAnchor
	}
	reqDigest := strings.Repeat("c", 64)
	env, err := evidencerequest.Envelope{
		Profile:             evidencerequest.ProfileID,
		RequestDigest:       reqDigest,
		Subject:             evidencerequest.Subject{Kind: evidencerequest.SubjectRecord, Digest: memberDigest},
		Anchor:              evidencerequest.Anchor{Digest: anchor},
		ArtifactDigest:      memberDigest,
		Verification:        []evidencerequest.VerificationEntry{{Kind: "cll-checkpoint", Digest: evidencerequest.Digest(coseBytes)}},
		Responder:           hex.EncodeToString(responderPub),
		IssuedAt:            "2026-01-01T00:05:00Z",
		Artifact:            art,
		VerificationContent: [][]byte{coseBytes},
	}.Sign(context.Background(), ed25519EvSigner(signerKey))
	if err != nil {
		return nil, err
	}
	envRaw, err := evidencerequest.Encode(evidencerequest.MediaTypeJSON, env.Value())
	if err != nil {
		return nil, err
	}
	resp, err := bundlecore.DecodeBundleJSON(envRaw)
	if err != nil {
		return nil, err
	}
	delete(resp, "artifact")

	obsID := hex.EncodeToString(observerPub)
	block := map[string]interface{}{
		"members": []interface{}{map[string]interface{}{
			"id":             "member-interop",
			"observer":       obsID,
			"request_digest": reqDigest,
			"outcome":        "artifact",
			"digest":         memberDigest,
			"bundle":         member,
			"response":       resp,
		}},
		"observers":       []interface{}{map[string]interface{}{"id": obsID, "role": "party", "custody_domain": strings.Repeat("d", 64)}},
		"joins":           []interface{}{},
		"composed_digest": strings.Repeat("0", 64),
	}
	block["composed_digest"], err = aacbundle.ComposedDigest(block)
	if err != nil {
		return nil, err
	}
	container["extensions"] = map[string]interface{}{aacbundle.ComposedKind: block}
	return container, nil
}

func buildComposedDigestBoundBundle(containerIn, memberIn map[string]interface{}, observerPub ed25519.PublicKey, observerKey ed25519.PrivateKey) (map[string]interface{}, error) {
	container := mustDeepCloneBundle(containerIn)
	member := mustDeepCloneBundle(memberIn)
	memberDigest, err := aacbundle.BundleDigest(member)
	if err != nil {
		return nil, err
	}
	reqDigest := strings.Repeat("b", 64)
	anchor := strings.Repeat("a", 64)
	issuedAt := "2026-01-01T00:05:00Z"
	body, err := aacbundle.ArtifactResponseSigningInput(reqDigest, anchor, "bundle", memberDigest, issuedAt)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(observerKey, body)
	obsID := hex.EncodeToString(observerPub)
	resp := map[string]interface{}{
		"anchor":          anchor,
		"artifact_digest": memberDigest,
		"artifact_kind":   "bundle",
		"issued_at":       issuedAt,
		"key_id":          obsID,
		"request_digest":  reqDigest,
		"sig":             hex.EncodeToString(sig),
	}
	block := map[string]interface{}{
		"members": []interface{}{map[string]interface{}{
			"id":             "member-digest-bound",
			"observer":       obsID,
			"request_digest": reqDigest,
			"outcome":        "artifact",
			"digest":         memberDigest,
			"bundle":         member,
			"response":       resp,
		}},
		"observers":       []interface{}{map[string]interface{}{"id": obsID, "role": "party", "custody_domain": strings.Repeat("d", 64)}},
		"joins":           []interface{}{},
		"composed_digest": strings.Repeat("0", 64),
	}
	block["composed_digest"], err = aacbundle.ComposedDigest(block)
	if err != nil {
		return nil, err
	}
	container["extensions"] = map[string]interface{}{aacbundle.ComposedKind: block}
	return container, nil
}

func buildComposedRefusalBundle(containerIn map[string]interface{}, observerPub ed25519.PublicKey, signerKey ed25519.PrivateKey, signerPub ed25519.PublicKey) (map[string]interface{}, error) {
	container := mustDeepCloneBundle(containerIn)
	reqDigest := strings.Repeat("9", 64)
	issuedAt := "2026-01-01T00:06:00Z"
	reason := "not_authorized"
	signingObj := map[string]any{
		"issued_at":      issuedAt,
		"reason":         reason,
		"request_digest": reqDigest,
	}
	body, err := canonical.JCS(signingObj)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(signerKey, body)
	refusal := map[string]interface{}{
		"issued_at":      issuedAt,
		"key_id":         hex.EncodeToString(signerPub),
		"reason":         reason,
		"request_digest": reqDigest,
		"sig":            hex.EncodeToString(sig),
	}
	refusalJCS, err := canonical.JCS(refusal)
	if err != nil {
		return nil, err
	}
	refDigestSum := sha256.Sum256(refusalJCS)
	obsID := hex.EncodeToString(observerPub)
	block := map[string]interface{}{
		"members": []interface{}{map[string]interface{}{
			"id":             "member-refusal",
			"observer":       obsID,
			"request_digest": reqDigest,
			"outcome":        "refusal",
			"digest":         hex.EncodeToString(refDigestSum[:]),
			"refusal":        refusal,
		}},
		"observers":       []interface{}{map[string]interface{}{"id": obsID, "role": "party", "custody_domain": strings.Repeat("d", 64)}},
		"joins":           []interface{}{},
		"composed_digest": strings.Repeat("0", 64),
	}
	block["composed_digest"], err = aacbundle.ComposedDigest(block)
	if err != nil {
		return nil, err
	}
	container["extensions"] = map[string]interface{}{aacbundle.ComposedKind: block}
	return container, nil
}

func extractComposedResponse(container map[string]interface{}) map[string]interface{} {
	ext := container["extensions"].(map[string]interface{})
	block := ext[aacbundle.ComposedKind].(map[string]interface{})
	members := block["members"].([]interface{})
	return members[0].(map[string]interface{})["response"].(map[string]interface{})
}

// --- Test-only ExtensionReader implementations (mirrored in fixed_bytes_coverage_test.go) ---

type fixedPassReader struct{}

func (fixedPassReader) Name() string { return "fixed-pass-reader" }
func (fixedPassReader) Witnesses(_ *bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{Status: "pass", Findings: []string{}}, []map[string]any{{"source": "fixed-reader", "status": "pass"}}, true
}
func (fixedPassReader) Read(ctx *bundlecore.ExtensionContext, kind string) (map[string]any, []aacbundle.ClaimResult, bool) {
	if kind != "x-custom-ext/v1" {
		return nil, nil, false
	}
	return map[string]any{"status": "pass", "anchored": ctx.Anchored}, []aacbundle.ClaimResult{{Status: "pass"}}, true
}
func (fixedPassReader) Finish(_ *bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return []map[string]any{{"kind": "x-finished-summary/v1", "status": "pass"}}, nil
}

type fixedFailReader struct{}

func (fixedFailReader) Name() string { return "fixed-fail-reader" }
func (fixedFailReader) Witnesses(_ *bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{Status: "fail", Findings: []string{"reader_witness_failed"}}, []map[string]any{{"status": "fail"}}, true
}
func (fixedFailReader) Read(_ *bundlecore.ExtensionContext, kind string) (map[string]any, []aacbundle.ClaimResult, bool) {
	if kind != "x-custom-ext/v1" {
		return nil, nil, false
	}
	return map[string]any{"status": "fail"}, []aacbundle.ClaimResult{{Status: "fail", Findings: []string{"custom_ext_mismatch"}}}, true
}
func (fixedFailReader) Finish(_ *bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return nil, nil
}

type fixedNilEntryReader struct{}

func (fixedNilEntryReader) Name() string { return "fixed-nil-reader" }
func (fixedNilEntryReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedNilEntryReader) Read(_ *bundlecore.ExtensionContext, _ string) (map[string]any, []aacbundle.ClaimResult, bool) {
	return nil, nil, true
}
func (fixedNilEntryReader) Finish(*bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return nil, nil
}

type fixedCoreKindReader struct{}

func (fixedCoreKindReader) Name() string { return "fixed-core-kind-reader" }
func (fixedCoreKindReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedCoreKindReader) Read(*bundlecore.ExtensionContext, string) (map[string]any, []aacbundle.ClaimResult, bool) {
	return nil, nil, false
}
func (fixedCoreKindReader) Finish(*bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return []map[string]any{{"kind": aacbundle.ComposedKind, "status": "pass"}}, nil
}

type fixedEmptyKindReader struct{}

func (fixedEmptyKindReader) Name() string { return "fixed-empty-kind-reader" }
func (fixedEmptyKindReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedEmptyKindReader) Read(*bundlecore.ExtensionContext, string) (map[string]any, []aacbundle.ClaimResult, bool) {
	return nil, nil, false
}
func (fixedEmptyKindReader) Finish(*bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return []map[string]any{{"status": "pass"}}, nil
}

type fixedPanicReadReader struct{}

func (fixedPanicReadReader) Name() string { return "fixed-panic-reader" }
func (fixedPanicReadReader) Witnesses(*bundlecore.ExtensionContext) (aacbundle.ClaimResult, []map[string]any, bool) {
	return aacbundle.ClaimResult{}, nil, false
}
func (fixedPanicReadReader) Read(*bundlecore.ExtensionContext, string) (map[string]any, []aacbundle.ClaimResult, bool) {
	panic("boom-read")
}
func (fixedPanicReadReader) Finish(*bundlecore.ExtensionContext) ([]map[string]any, []aacbundle.ClaimResult) {
	return nil, nil
}

// --- JSON & utility helpers ---

func roundTripBundle(b map[string]interface{}) (map[string]interface{}, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return bundlecore.DecodeBundleJSON(raw)
}

func mustRoundTrip(b map[string]interface{}) map[string]interface{} {
	v, err := roundTripBundle(b)
	if err != nil {
		panic(err)
	}
	return v
}

func mustDeepCloneBundle(b map[string]interface{}) map[string]interface{} {
	return mustRoundTrip(b)
}

func flipFirstHexByte(h string) string {
	if len(h) == 0 {
		return h
	}
	if h[0] == '0' {
		return "1" + h[1:]
	}
	return "0" + h[1:]
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func safeErrOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return bundlecore.SafeError(err)
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
