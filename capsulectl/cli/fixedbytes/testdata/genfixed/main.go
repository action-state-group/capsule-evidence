// SPDX-License-Identifier: Apache-2.0

// Command genfixed generates frozen inputs and expected output bytes for
// capsulectl/cli fixed-bytes characterization tests.
//
// Run this command separately against the pinned release tag (capsulectl/v0.1.33);
// the tests themselves are strictly read-only and never invoke this generator.
//
// Usage (from capsulectl/):
//
//	go run ./cli/fixedbytes/testdata/genfixed/main.go -out ./cli/fixedbytes/testdata/fixed
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/personalhistory"
	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	evidencestore "github.com/action-state-group/capsule-evidence/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	cllwitness "github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/fxamacker/cbor/v2"
	"github.com/spf13/cobra"
	"github.com/veraison/go-cose"
)

// Fixed timestamps and test-only keys (never real keys, never settlement preimages).
var (
	fixedTimeParent = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fixedTimeChild  = time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	fixedTimeCP     = time.Date(2026, 1, 1, 0, 2, 0, 0, time.UTC)
)

const testWitnessEndpoint = "https://witness.test.invalid"

func main() {
	outDir := flag.String("out", "./cli/fixedbytes/testdata/fixed", "output directory for frozen inputs and expected bytes")
	cliTestdata := flag.String("cli-testdata", "./cli/testdata", "path to existing capsulectl/cli/testdata public vectors")
	flag.Parse()

	if err := run(*outDir, *cliTestdata); err != nil {
		fmt.Fprintf(os.Stderr, "genfixed: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir, cliTestdata string) error {
	ctx := context.Background()
	inDir := filepath.Join(outDir, "inputs")
	expDir := filepath.Join(outDir, "expected")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(expDir, 0o755); err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "capsulectl-cli-genfixed-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	// Deterministic test-only Ed25519 keys.
	producerPub, producerKey := testEd25519Key("producer")
	logPub, logKey := testEd25519Key("checkpoint")
	csPub, csKey := testEd25519Key("countersigner-independent")
	csUnknownPub, csUnknownKey := testEd25519Key("countersigner-unknown")
	trustedProdPub, trustedProdKey := testEd25519Key("trusted-producer-extra")
	witnessPub, witnessKey := testEd25519Key("witness")
	_, witnessWrongKey := testEd25519Key("witness-wrong")

	// =========================================================================
	// A. ParseRequest, Seal, SealWith (Ed25519), MissingBindings
	// =========================================================================
	parentReqRaw := mustJSONCompact(map[string]any{
		"spec_version": "capsule-seal-request/v1",
		"capsule": map[string]any{
			"ActionID":   "cli-fixed-act-0001",
			"ActionType": "fyi",
			"Operator":   "test-only-operator",
			"Developer":  "test-only-developer",
			"Timestamp":  fixedTimeParent.Format(time.RFC3339),
		},
		"payload": map[string]any{"step": "parent", "amount": 42},
	})
	parentReq, err := cli.ParseRequest(parentReqRaw)
	if err != nil {
		return fmt.Errorf("parse parent request: %w", err)
	}
	parentRec, err := cli.Seal(parentReq, producerKey)
	if err != nil {
		return fmt.Errorf("seal parent: %w", err)
	}

	childReqRaw := mustJSONCompact(map[string]any{
		"spec_version": "capsule-seal-request/v1",
		"decision_id":  "dec-fixed-0001",
		"capsule": map[string]any{
			"ActionID":   "cli-fixed-act-0002",
			"ActionType": "fyi",
			"Operator":   "test-only-operator",
			"Developer":  "test-only-developer",
			"Timestamp":  fixedTimeChild.Format(time.RFC3339),
			"References": []map[string]any{{
				"Type":            "agent-action-capsule",
				"DigestAlg":       "sha256",
				"Digest":          parentRec.CapsuleID,
				"CitationPurpose": "acted_on",
			}},
		},
		"payload":      map[string]any{"step": "child", "choice": "proceed"},
		"agent_output": map[string]any{"verdict": "ok"},
	})
	childReq, err := cli.ParseRequest(childReqRaw)
	if err != nil {
		return fmt.Errorf("parse child request: %w", err)
	}
	childRec, err := cli.Seal(childReq, producerKey)
	if err != nil {
		return fmt.Errorf("seal child: %w", err)
	}

	// Verify SealWith produces identical bytes for Ed25519 identity.
	edID, err := emit.NewEd25519SigningIdentity(producerKey)
	if err != nil {
		return err
	}
	childRecWith, err := cli.SealWith(childReq, edID)
	if err != nil {
		return err
	}
	if childRecWith.CapsuleID != childRec.CapsuleID || !bytes.Equal(childRecWith.Capsule, childRec.Capsule) || !bytes.Equal(childRecWith.ProducerEnvelope, childRec.ProducerEnvelope) {
		return errors.New("SealWith differed from Seal for Ed25519")
	}

	backfillReqRaw := mustJSONCompact(map[string]any{
		"spec_version": "capsule-seal-request/v1",
		"capsule": map[string]any{
			"ActionID":   "cli-fixed-act-0003",
			"ActionType": "fyi",
			"Operator":   "test-only-operator",
			"Developer":  "test-only-developer",
			"Timestamp":  fixedTimeChild.Format(time.RFC3339),
		},
		"payload": map[string]any{"step": "backfill"},
		"provenance_mode": map[string]any{
			"mode": "backfilled",
			"source_ref": map[string]any{
				"type":       "x-external-ledger-entry",
				"digest_alg": "SHA-256",
				"digest":     strings.Repeat("3", 64),
			},
			"source_asserted_at": "2026-01-01T00:00:30Z",
			"import_batch":       "batch-001",
			"imported_at":        "2026-01-01T00:01:00Z",
		},
		"chain": map[string]any{
			"parent_capsule_id": parentRec.CapsuleID,
			"relation":          "duplicates",
		},
	})
	backfillReq, err := cli.ParseRequest(backfillReqRaw)
	if err != nil {
		return fmt.Errorf("parse backfill request: %w", err)
	}
	backfillRec, err := cli.Seal(backfillReq, producerKey)
	if err != nil {
		return fmt.Errorf("seal backfill: %w", err)
	}

	if err := writeJSON(filepath.Join(inDir, "seal-requests.json"), map[string]string{
		"parent":   string(parentReqRaw),
		"child":    string(childReqRaw),
		"backfill": string(backfillReqRaw),
	}); err != nil {
		return err
	}

	parseRefusalInputs := map[string]string{
		"wrong_spec_version": `{"spec_version":"wrong/v1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z"}}`,
		"unknown_field":      `{"spec_version":"capsule-seal-request/v1","extra":true}`,
		"uppercase_dec_id":   `{"spec_version":"capsule-seal-request/v1","Decision_ID":"d1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z"}}`,
		"duplicate_dec_id":   `{"spec_version":"capsule-seal-request/v1","decision_id":"d1","decision_id":"d2","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z"}}`,
		"null_dec_id":        `{"spec_version":"capsule-seal-request/v1","decision_id":null,"capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z"}}`,
		"empty_dec_id":       `{"spec_version":"capsule-seal-request/v1","decision_id":"","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z"}}`,
		"both_dec_id":        `{"spec_version":"capsule-seal-request/v1","decision_id":"d1","capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z","DecisionID":"d2"}}`,
		"both_prov_mode":     `{"spec_version":"capsule-seal-request/v1","provenance_mode":{"mode":"live"},"capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z","ProvenanceMode":{"Mode":"live"}}}`,
		"both_chain":         `{"spec_version":"capsule-seal-request/v1","chain":{"parent_capsule_id":"` + strings.Repeat("a", 64) + `","relation":"follows"},"capsule":{"ActionID":"a","ActionType":"fyi","Operator":"o","Developer":"d","Timestamp":"2026-01-01T00:00:00Z","Chain":{"ParentCapsuleID":"` + strings.Repeat("a", 64) + `","Relation":"follows"}}}`,
	}
	if err := writeJSON(filepath.Join(inDir, "parse-request-refusals.json"), parseRefusalInputs); err != nil {
		return err
	}
	parseRefusalOut := map[string]any{}
	for name, raw := range parseRefusalInputs {
		_, pErr := cli.ParseRequest([]byte(raw))
		parseRefusalOut[name] = errRecord(pErr)
	}

	// Seal refusals.
	reservedArtReq := parentReq
	reservedArtReq.Artifacts = []artifact.Artifact{{Name: "opening.secret", Binding: artifact.PayloadDigest, State: artifact.Present, Content: []byte(`{}`)}}
	_, errReservedArt := cli.Seal(reservedArtReq, producerKey)

	decideNoDispReq := parentReq
	decideNoDispReq.Capsule.ActionType = emit.ActionTypeDecide
	_, errDecideNoDisp := cli.Seal(decideNoDispReq, producerKey)

	// MissingBindings cases.
	strippedChild := childRec
	strippedChild.Artifacts = nil
	corruptRec := artifact.Record{CapsuleID: childRec.CapsuleID, Capsule: []byte("{bad")}

	if err := writeJSON(filepath.Join(expDir, "seal-and-parse-request.json"), map[string]any{
		"records": map[string]any{
			"parent":     recordView(parentRec),
			"child":      recordView(childRec),
			"child_with": recordView(childRecWith),
			"backfill":   recordView(backfillRec),
		},
		"parse_refusals": parseRefusalOut,
		"seal_refusals": map[string]any{
			"reserved_opening_artifact":  errRecord(errReservedArt),
			"decide_without_disposition": errRecord(errDecideNoDisp),
		},
		"missing_bindings": map[string]any{
			"all_present":     cli.MissingBindings(childRec),
			"stripped_all":    cli.MissingBindings(strippedChild),
			"corrupt_capsule": cli.MissingBindings(corruptRec),
		},
	}); err != nil {
		return err
	}

	// =========================================================================
	// B. CutCheckpointAt, SignedCheckpoint, VerifyCheckpoint, Witness helpers
	// =========================================================================
	logKeyFile := filepath.Join(tmpDir, "log-seed.key")
	if err := os.WriteFile(logKeyFile, []byte(hex.EncodeToString(logKey.Seed())), 0o600); err != nil {
		return err
	}
	cpProfile := cli.Profile{
		Name:  "fixed-test",
		LogID: "cli-fixed-log-01",
	}
	cpProfile.Checkpoint.Signing = cli.Secret{File: logKeyFile}
	cpProfile.Checkpoint.TrustedKeys = []string{hex.EncodeToString(logPub)}
	cpProfile.Checkpoint.PublicKey = hex.EncodeToString(witnessPub)

	memLog := memory.New()
	defer memLog.Close()
	for _, rec := range []artifact.Record{parentRec, childRec} {
		leaf, err := hex.DecodeString(rec.CapsuleID)
		if err != nil {
			return err
		}
		if _, err := memLog.Append(ctx, cll.AppendInput{Value: leaf, AppendedAt: fixedTimeParent}); err != nil {
			return err
		}
	}
	cpState, err := cli.CutCheckpointAt(ctx, cpProfile, memLog, fixedTimeCP)
	if err != nil {
		return fmt.Errorf("CutCheckpointAt: %w", err)
	}

	// CutCheckpointAt refusals.
	roProfile := cpProfile
	roProfile.ReadOnly = true
	_, errCutRO := cli.CutCheckpointAt(ctx, roProfile, memLog, fixedTimeCP)

	noKeyProfile := cpProfile
	noKeyProfile.Checkpoint.Signing = cli.Secret{}
	_, errCutNoKey := cli.CutCheckpointAt(ctx, noKeyProfile, memLog, fixedTimeCP)

	untrustedProfile := cpProfile
	untrustedProfile.Checkpoint.TrustedKeys = nil
	_, errCutUntrusted := cli.CutCheckpointAt(ctx, untrustedProfile, memLog, fixedTimeCP)

	emptyLog := memory.New()
	defer emptyLog.Close()
	_, errCutEmpty := cli.CutCheckpointAt(ctx, cpProfile, emptyLog, fixedTimeCP)

	// SignedCheckpoint & VerifyCheckpoint.
	signedFields, err := cli.SignedCheckpoint(cpState.Bytes)
	if err != nil {
		return fmt.Errorf("SignedCheckpoint: %w", err)
	}
	tamperedCP := append([]byte(nil), cpState.Bytes...)
	tamperedCP[len(tamperedCP)-1] ^= 0x01
	_, errSignedTampered := cli.SignedCheckpoint(tamperedCP)
	_, errSignedBadCBOR := cli.SignedCheckpoint([]byte{0xff, 0x00})

	verifiedCP, err := cli.VerifyCheckpoint(cpProfile, cpState.Bytes)
	if err != nil {
		return fmt.Errorf("VerifyCheckpoint: %w", err)
	}
	wrongLogProfile := cpProfile
	wrongLogProfile.LogID = "other-log"
	_, errVerifyWrongLog := cli.VerifyCheckpoint(wrongLogProfile, cpState.Bytes)
	_, errVerifyUntrusted := cli.VerifyCheckpoint(untrustedProfile, cpState.Bytes)
	_, errVerifyTampered := cli.VerifyCheckpoint(cpProfile, tamperedCP)

	// Witness verification & diagnostic strings.
	cpRec, err := checkpoint.ParseRecord(cpState.Bytes)
	if err != nil {
		return err
	}
	entryHash, err := cpRec.EntryHash()
	if err != nil {
		return err
	}
	validReceiptBytes, err := mintRFC9162Receipt(entryHash, witnessKey)
	if err != nil {
		return err
	}
	forgedReceiptBytes, err := mintRFC9162Receipt(entryHash, witnessWrongKey)
	if err != nil {
		return err
	}
	entryHashHex := hex.EncodeToString(entryHash)
	leafIdx0 := int64(0)
	treeSize1 := int64(1)
	errWitNil := cli.VerifyWitness(cpProfile, cll.WitnessState{Checkpoint: cpState.Bytes})
	errWitValid := cli.VerifyWitness(cpProfile, cll.WitnessState{
		Checkpoint: cpState.Bytes,
		Receipt: &cll.WitnessReceiptState{
			Bytes: validReceiptBytes, EntryHash: entryHashHex, EntryHashScheme: cllwitness.EntryHashSchemeCheckpointDigest,
			LeafIndex: &leafIdx0, TreeSize: &treeSize1,
		},
	})
	errWitIncomplete := cli.VerifyWitness(cpProfile, cll.WitnessState{
		Checkpoint: cpState.Bytes,
		Receipt:    &cll.WitnessReceiptState{Bytes: validReceiptBytes, EntryHash: entryHashHex},
	})
	errWitForged := cli.VerifyWitness(cpProfile, cll.WitnessState{
		Checkpoint: cpState.Bytes,
		Receipt: &cll.WitnessReceiptState{
			Bytes: forgedReceiptBytes, EntryHash: entryHashHex, EntryHashScheme: cllwitness.EntryHashSchemeCheckpointDigest,
			LeafIndex: &leafIdx0, TreeSize: &treeSize1,
		},
	})

	witnessDiagCases := map[string]cll.WitnessState{
		"not_tried":       {},
		"permanent_400":   {Attempts: 1, Permanent: true, LastError: "witness returned HTTP 400: " + cli.WitnessFailureBody(400)},
		"refused_409":     {Attempts: 1, Permanent: true, LastError: "witness returned HTTP 400: " + cli.WitnessFailureBody(409)},
		"retryable_429":   {Attempts: 1, LastError: "witness returned HTTP 503: " + cli.WitnessFailureBody(429)},
		"generic_failure": {Attempts: 2, LastError: "connection refused"},
	}
	witnessDiagOut := map[string]any{}
	for name, st := range witnessDiagCases {
		rCode, rText := cli.WitnessPendingReason(st, testWitnessEndpoint)
		fKind, fText := cli.WitnessFailure("fixed-test", testWitnessEndpoint, st)
		witnessDiagOut[name] = map[string]any{
			"pending_reason":  rCode,
			"pending_text":    rText,
			"failure_kind":    fKind,
			"failure_text":    fText,
			"answered_status": cli.WitnessAnsweredStatus(st),
			"not_retried":     cli.WitnessNotRetried(st),
		}
	}

	if err := writeJSON(filepath.Join(expDir, "checkpoint-and-witness.json"), map[string]any{
		"cut_checkpoint_at": map[string]any{
			"size":      cpState.Size,
			"bytes_hex": hex.EncodeToString(cpState.Bytes),
		},
		"cut_checkpoint_refusals": map[string]any{
			"read_only": errRecord(errCutRO),
			"no_key":    errRecord(errCutNoKey),
			"untrusted": errRecord(errCutUntrusted),
			"empty_log": errRecord(errCutEmpty),
		},
		"signed_checkpoint":          signedFields,
		"signed_checkpoint_tampered": errRecord(errSignedTampered),
		"signed_checkpoint_bad_cbor": errRecord(errSignedBadCBOR),
		"verify_checkpoint_valid": map[string]any{
			"log_id":   verifiedCP.LogID,
			"mmr_size": verifiedCP.MMRSize,
			"key_id":   verifiedCP.KeyID,
		},
		"verify_checkpoint_refusals": map[string]any{
			"wrong_log": errRecord(errVerifyWrongLog),
			"untrusted": errRecord(errVerifyUntrusted),
			"tampered":  errRecord(errVerifyTampered),
		},
		"checkpoint_signer_trusted": map[string]bool{
			"trusted":   cli.CheckpointSignerTrusted(cpProfile, hex.EncodeToString(logPub)),
			"untrusted": cli.CheckpointSignerTrusted(cpProfile, hex.EncodeToString(producerPub)),
		},
		"verify_witness": map[string]any{
			"nil_receipt": errRecord(errWitNil),
			"valid":       errRecord(errWitValid),
			"incomplete":  errRecord(errWitIncomplete),
			"forged":      errRecord(errWitForged),
		},
		"witness_diagnostics": witnessDiagOut,
		"witness_failure_body": map[string]string{
			"400": cli.WitnessFailureBody(400),
			"409": cli.WitnessFailureBody(409),
			"429": cli.WitnessFailureBody(429),
		},
	}); err != nil {
		return err
	}

	// =========================================================================
	// C. AssembleBundle, Disclosures, DisclosureOverlay, DisclosureRecord,
	//    VerifyProducedBundle, GetCapsule, GetCapsuleWithKeys, DeclaredProducerKey,
	//    OlderReaderNotice, Integer
	// =========================================================================
	artStore := memArtifacts{
		parentRec.CapsuleID: parentRec,
		childRec.CapsuleID:  childRec,
	}

	bundleAll, err := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{
		Root:           childRec.CapsuleID,
		ClosureDepth:   2,
		Payloads:       "all",
		WithDisclosure: true,
		ProducerKey:    producerPub,
	})
	if err != nil {
		return fmt.Errorf("AssembleBundle all: %w", err)
	}
	bundleSelected, err := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{
		Root:           childRec.CapsuleID,
		ClosureDepth:   2,
		Payloads:       "selected",
		WithDisclosure: true,
		Withhold:       map[string]bool{parentRec.CapsuleID: true},
		Suppress:       map[string]bool{"agent_output": true},
	})
	if err != nil {
		return fmt.Errorf("AssembleBundle selected: %w", err)
	}
	bundleNone, err := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{
		Root:           childRec.CapsuleID,
		ClosureDepth:   2,
		Payloads:       "none",
		WithDisclosure: false,
	})
	if err != nil {
		return fmt.Errorf("AssembleBundle none: %w", err)
	}
	bundleDepth0, err := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{
		Root:           childRec.CapsuleID,
		ClosureDepth:   0,
		Payloads:       "all",
		WithDisclosure: true,
	})
	if err != nil {
		return fmt.Errorf("AssembleBundle depth 0: %w", err)
	}

	// Freeze assembled bundles into inputs/ as well for verdict & countersign tests.
	if err := writeJSON(filepath.Join(inDir, "bundle-assembled-all.json"), bundleAll); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "bundle-assembled-none.json"), bundleNone); err != nil {
		return err
	}

	// AssembleBundle refusals.
	_, errAsmBadRoot := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: "short"})
	_, errAsmBadPayloads := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "bogus"})
	_, errAsmNoneWithDisc := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "none", WithDisclosure: true})
	_, errAsmAllWithhold := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "all", WithDisclosure: true, Withhold: map[string]bool{parentRec.CapsuleID: true}})
	_, errAsmBadProdKey := cli.AssembleBundle(ctx, artStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "none", ProducerKey: []byte("too-short")})
	_, errAsmWrongLogID := cli.AssembleBundle(ctx, artStore, memLog, "wrong-log-id", cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "none"})
	partialStore := memArtifacts{childRec.CapsuleID: childRec}
	_, errAsmUnheld := cli.AssembleBundle(ctx, partialStore, memLog, cpProfile.LogID, cli.BundleOptions{Root: childRec.CapsuleID, Payloads: "all", WithDisclosure: true})

	// DisclosureRecord, DisclosureOverlay, Disclosures.
	discRecAll, err := cli.DisclosureRecord(bundleAll)
	if err != nil {
		return err
	}
	discRecSel, err := cli.DisclosureRecord(bundleSelected)
	if err != nil {
		return err
	}
	discRecNone, err := cli.DisclosureRecord(bundleNone)
	if err != nil {
		return err
	}
	_, errDiscFloat := cli.DisclosureRecord(map[string]any{
		"root":         childRec.CapsuleID,
		"completeness": map[string]any{"payloads_mode": "all"},
		"disclosures":  map[string]any{childRec.CapsuleID: map[string]any{"agent_input": math.NaN()}},
	})

	ids := []string{parentRec.CapsuleID, childRec.CapsuleID}
	ovFull, err := cli.DisclosureOverlay(ctx, artStore, ids, nil, nil)
	if err != nil {
		return err
	}
	ovFiltered, err := cli.DisclosureOverlay(ctx, artStore, ids, map[string]bool{"agent_output": true}, map[string]bool{parentRec.CapsuleID: true})
	if err != nil {
		return err
	}
	_, errOvMissing := cli.DisclosureOverlay(ctx, partialStore, ids, nil, nil)

	leafBytes := make([][]byte, 2)
	leafBytes[0], _ = hex.DecodeString(parentRec.CapsuleID)
	leafBytes[1], _ = hex.DecodeString(childRec.CapsuleID)
	dModeAll, dMapAll, err := cli.Disclosures(ctx, artStore, leafBytes, "all", cli.BundleOptions{Root: childRec.CapsuleID})
	if err != nil {
		return err
	}
	dModeSel, dMapSel, err := cli.Disclosures(ctx, artStore, leafBytes, "selected", cli.BundleOptions{Root: childRec.CapsuleID, Withhold: map[string]bool{parentRec.CapsuleID: true}})
	if err != nil {
		return err
	}
	_, _, errDiscUnheld := cli.Disclosures(ctx, partialStore, leafBytes, "all", cli.BundleOptions{Root: childRec.CapsuleID})

	// VerifyProducedBundle.
	bundleAllDecoded := mustRoundTripBundle(bundleAll)
	errVPValid := cli.VerifyProducedBundle(bundleAllDecoded, true)
	bundleUnsigned := mustRoundTripBundle(bundleAll)
	delete(bundleUnsigned["checkpoint"].(map[string]any), "cose")
	errVPUnsigned := cli.VerifyProducedBundle(bundleUnsigned, false)
	bundleTamperedDisc := mustRoundTripBundle(bundleAll)
	bundleTamperedDisc["disclosures"].(map[string]any)[childRec.CapsuleID].(map[string]any)["agent_input"] = map[string]any{"tampered": true}
	errVPTamperedDisc := cli.VerifyProducedBundle(bundleTamperedDisc, true)

	// GetCapsule & GetCapsuleWithKeys.
	gotCapEd, err := cli.GetCapsule(ctx, artStore, childRec.CapsuleID)
	if err != nil {
		return err
	}
	tamperedEnvRec := childRec
	tamperedEnvRec.ProducerEnvelope = append([]byte(nil), childRec.ProducerEnvelope...)
	tamperedEnvRec.ProducerEnvelope[len(tamperedEnvRec.ProducerEnvelope)-1] ^= 0x01
	_, errCapTampered := cli.GetCapsule(ctx, memArtifacts{childRec.CapsuleID: tamperedEnvRec}, childRec.CapsuleID)
	_, errCapMismatch := cli.GetCapsule(ctx, memArtifacts{strings.Repeat("a", 64): childRec}, strings.Repeat("a", 64))
	_, errCapMissing := cli.GetCapsule(ctx, artStore, strings.Repeat("b", 64))

	// ML-DSA-65 record from existing public test vector for GetCapsuleWithKeys.
	mldsaRec, mldsaKeyHex, err := loadMLDSAVectorRecord(cliTestdata)
	if err != nil {
		return err
	}
	mldsaKeys, err := cli.ParseCOSEKeys([]string{mldsaKeyHex})
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "mldsa65-record.json"), map[string]any{
		"capsule_id":        mldsaRec.CapsuleID,
		"capsule":           string(mldsaRec.Capsule),
		"producer_envelope": hex.EncodeToString(mldsaRec.ProducerEnvelope),
		"cose_key_hex":      mldsaKeyHex,
	}); err != nil {
		return err
	}
	gotCapMLDSA, err := cli.GetCapsuleWithKeys(ctx, memArtifacts{mldsaRec.CapsuleID: mldsaRec}, mldsaRec.CapsuleID, mldsaKeys)
	if err != nil {
		return err
	}
	_, errCapMLDSANoKey := cli.GetCapsuleWithKeys(ctx, memArtifacts{mldsaRec.CapsuleID: mldsaRec}, mldsaRec.CapsuleID, nil)

	// DeclaredProducerKey, OlderReaderNotice, Integer.
	dpkValid, dpkValidOK := cli.DeclaredProducerKey(bundleAllDecoded)
	dpkAbsent, dpkAbsentOK := cli.DeclaredProducerKey(mustRoundTripBundle(bundleNone))
	dpkUpper, dpkUpperOK := cli.DeclaredProducerKey(map[string]any{
		"extensions": map[string]any{cli.ProducerKeyExtensionKind: map[string]any{"public_key": strings.ToUpper(hex.EncodeToString(producerPub))}},
	})

	if err := writeJSON(filepath.Join(expDir, "assemble-and-disclosures.json"), map[string]any{
		"bundle_all":      bundleAll,
		"bundle_selected": bundleSelected,
		"bundle_none":     bundleNone,
		"bundle_depth_0":  bundleDepth0,
		"assemble_refusals": map[string]any{
			"bad_root":        errRecord(errAsmBadRoot),
			"bad_payloads":    errRecord(errAsmBadPayloads),
			"none_with_disc":  errRecord(errAsmNoneWithDisc),
			"all_withhold":    errRecord(errAsmAllWithhold),
			"bad_prod_key":    errRecord(errAsmBadProdKey),
			"wrong_log_id":    errRecord(errAsmWrongLogID),
			"unheld_artifact": errRecord(errAsmUnheld),
		},
		"disclosure_record": map[string]any{
			"all":          discRecAll,
			"selected":     discRecSel,
			"none":         discRecNone,
			"float_refuse": errRecord(errDiscFloat),
		},
		"disclosure_overlay": map[string]any{
			"full":     ovFull,
			"filtered": ovFiltered,
			"missing":  errRecord(errOvMissing),
		},
		"disclosures_fn": map[string]any{
			"all_mode":      dModeAll,
			"all_map":       dMapAll,
			"selected_mode": dModeSel,
			"selected_map":  dMapSel,
			"unheld":        errRecord(errDiscUnheld),
		},
		"verify_produced_bundle": map[string]any{
			"valid":         errRecord(errVPValid),
			"unsigned":      errRecord(errVPUnsigned),
			"tampered_disc": errRecord(errVPTamperedDisc),
		},
		"get_capsule": map[string]any{
			"ed25519":      gotCapEd,
			"mldsa65":      gotCapMLDSA,
			"mldsa_no_key": errRecord(errCapMLDSANoKey),
			"tampered_env": errRecord(errCapTampered),
			"id_mismatch":  errRecord(errCapMismatch),
			"missing":      errRecord(errCapMissing),
		},
		"declared_producer_key": map[string]any{
			"valid_ok":  dpkValidOK,
			"valid_hex": hex.EncodeToString(dpkValid),
			"absent_ok": dpkAbsentOK,
			"absent":    hex.EncodeToString(dpkAbsent),
			"upper_ok":  dpkUpperOK,
			"upper":     hex.EncodeToString(dpkUpper),
		},
		"older_reader_notice": map[string]string{
			"mmr_profile_01": cli.OlderReaderNotice(map[string]any{"completeness_certificate": map[string]any{"leaf": "mmr-profile-01"}}),
			"cll_v02":        cli.OlderReaderNotice(map[string]any{"completeness_certificate": map[string]any{"leaf": "cll-v0.2"}}),
			"unstated":       cli.OlderReaderNotice(map[string]any{}),
		},
		"integer": map[string]string{
			"zero":    cli.Integer(0).String(),
			"forty":   cli.Integer(42).String(),
			"max_u64": cli.Integer(math.MaxUint64).String(),
		},
	}); err != nil {
		return err
	}

	// =========================================================================
	// D. AttachCountersignatures, CountersignSigningInput, VerifyCountersignatures,
	//    HasInvalidCountersignature
	// =========================================================================
	bundleNoneDecoded := mustRoundTripBundle(bundleNone)
	bundleDigest, err := aacbundle.BundleDigest(bundleNoneDecoded)
	if err != nil {
		return err
	}
	csDirFile := filepath.Join(inDir, "countersigner-directory.json")
	if err := writeJSON(csDirFile, map[string]any{
		"countersigners": []map[string]any{{
			"name":                   "Fixed Test Countersigner",
			"key_ids":                []string{hex.EncodeToString(csPub)},
			"statement_types_issued": []string{cli.CountersignAPI},
			"since":                  "2026-01-01",
			"independent_of":         []string{"test-only-operator"},
		}},
	}); err != nil {
		return err
	}

	entryResolved, err := makeCountersignEntry(bundleDigest, "cs-indep", csPub, csKey, cli.CountersignAPI)
	if err != nil {
		return err
	}
	entrySelf, err := makeCountersignEntry(bundleDigest, "cs-self", producerPub, producerKey, cli.CountersignAPI)
	if err != nil {
		return err
	}
	entryTrustedProd, err := makeCountersignEntry(bundleDigest, "cs-trusted-prod", trustedProdPub, trustedProdKey, cli.CountersignAPI)
	if err != nil {
		return err
	}
	entryUnresolved, err := makeCountersignEntry(bundleDigest, "cs-unknown", csUnknownPub, csUnknownKey, cli.CountersignAPI)
	if err != nil {
		return err
	}
	entryUnverified := cli.CountersignatureEntry{
		Type:      "cose-sign1",
		Signer:    cli.CountersignSigner{ID: "cs-cose", KeyID: hex.EncodeToString(csPub)},
		Over:      bundleDigest,
		Signature: strings.Repeat("aa", 64),
	}
	entryWrongOver, err := makeCountersignEntry(strings.Repeat("0", 64), "cs-wrong-over", csPub, csKey, cli.CountersignAPI)
	if err != nil {
		return err
	}
	entryBadSig := entryResolved
	entryBadSig.Signature = flipFirstHexByte(entryBadSig.Signature)

	// CountersignSigningInput cases.
	sigWireSigner, _ := cli.JSONValue(entryResolved.Signer)
	sigWireStmt, _ := cli.JSONValue(entryResolved.Statement)
	sigInputExplicit, err := cli.CountersignSigningInput(bundleDigest, sigWireSigner, sigWireStmt, cli.CountersignAPI)
	if err != nil {
		return err
	}
	sigInputDefault, err := cli.CountersignSigningInput(bundleDigest, sigWireSigner, sigWireStmt, "")
	if err != nil {
		return err
	}
	sigWireStmtExtra := sigWireStmt.(map[string]any)
	sigWireStmtExtra["extra_wire_member"] = "preserved"
	sigInputExtra, err := cli.CountersignSigningInput(bundleDigest, sigWireSigner, sigWireStmtExtra, cli.CountersignAPI)
	if err != nil {
		return err
	}

	// AttachCountersignatures (1st entry, then append 2nd preserving 1st).
	attached := mustRoundTripBundle(bundleNone)
	if err := cli.AttachCountersignatures(attached, []cli.CountersignatureEntry{entryResolved}); err != nil {
		return err
	}
	attachedOneSnapshot := mustRoundTripBundle(attached)
	if err := cli.AttachCountersignatures(attached, []cli.CountersignatureEntry{entrySelf}); err != nil {
		return err
	}
	attachedTwoSnapshot := mustRoundTripBundle(attached)

	// Save entries so read-only tests attach and verify the exact frozen entries.
	if err := writeJSON(filepath.Join(inDir, "countersign-entries.json"), map[string]any{
		"resolved":         entryResolved,
		"self":             entrySelf,
		"trusted_producer": entryTrustedProd,
		"unresolved":       entryUnresolved,
		"unverified":       entryUnverified,
		"wrong_over":       entryWrongOver,
		"bad_sig":          entryBadSig,
		"trusted_prod_hex": hex.EncodeToString(trustedProdPub),
	}); err != nil {
		return err
	}

	// VerifyCountersignatures across all states + refusals.
	verifyCS := func(entries []cli.CountersignatureEntry, trusted []ed25519.PublicKey) map[string]any {
		b := mustRoundTripBundle(bundleNone)
		if len(entries) > 0 {
			_ = cli.AttachCountersignatures(b, entries)
		}
		dig, reps, sum, vErr := cli.VerifyCountersignatures(ctx, nil, csDirFile, b, trusted)
		invErr := cli.HasInvalidCountersignature(reps)
		return map[string]any{
			"digest":      dig,
			"reports":     reps,
			"summary":     sum,
			"error":       errRecord(vErr),
			"invalid_err": errRecord(invErr),
		}
	}
	notArrayBundle := mustRoundTripBundle(bundleNone)
	notArrayBundle["countersignatures"] = "not-an-array"
	_, _, _, errCSNotArray := cli.VerifyCountersignatures(ctx, nil, csDirFile, notArrayBundle, nil)

	if err := writeJSON(filepath.Join(expDir, "countersignatures.json"), map[string]any{
		"signing_input_explicit": string(sigInputExplicit),
		"signing_input_default":  string(sigInputDefault),
		"signing_input_extra":    string(sigInputExtra),
		"attached_one":           attachedOneSnapshot,
		"attached_two":           attachedTwoSnapshot,
		"verify": map[string]any{
			"none":                    verifyCS(nil, nil),
			"resolved":                verifyCS([]cli.CountersignatureEntry{entryResolved}, nil),
			"not_independent_record":  verifyCS([]cli.CountersignatureEntry{entrySelf}, nil),
			"not_independent_trusted": verifyCS([]cli.CountersignatureEntry{entryTrustedProd}, []ed25519.PublicKey{trustedProdPub}),
			"unresolved":              verifyCS([]cli.CountersignatureEntry{entryUnresolved}, nil),
			"unverified":              verifyCS([]cli.CountersignatureEntry{entryUnverified}, nil),
			"invalid_wrong_over":      verifyCS([]cli.CountersignatureEntry{entryWrongOver}, nil),
			"invalid_bad_sig":         verifyCS([]cli.CountersignatureEntry{entryBadSig}, nil),
			"mixed_resolved_wins":     verifyCS([]cli.CountersignatureEntry{entrySelf, entryUnresolved, entryResolved}, nil),
		},
		"verify_not_array_refusal": errRecord(errCSNotArray),
	}); err != nil {
		return err
	}

	// =========================================================================
	// E. DecodeBundleJSON, DecodeJSON, DecodeJSONAs, DecodeJSONPreserveNumbers,
	//    JSONDecodeReason, JSONValue
	// =========================================================================
	type sampleStruct struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	var sOK sampleStruct
	errDecOK := cli.DecodeJSON([]byte(`{"name":"fixed","count":7}`), &sOK)
	var sSyntax sampleStruct
	errDecSyntax := cli.DecodeJSONAs("--sample", []byte(`{"name":`), &sSyntax)
	var sType sampleStruct
	errDecType := cli.DecodeJSONAs("--sample", []byte(`{"name":"ok","count":"seven"}`), &sType)
	var sUnknown sampleStruct
	errDecUnknown := cli.DecodeJSONAs("--sample", []byte(`{"name":"ok","extra":1}`), &sUnknown)
	var sEmpty sampleStruct
	errDecEmpty := cli.DecodeJSONAs("--sample", []byte(``), &sEmpty)
	var sTrailing sampleStruct
	errDecTrailing := cli.DecodeJSONAs("--sample", []byte(`{"name":"a","count":1} {"name":"b"}`), &sTrailing)

	var numPreserved map[string]any
	errNumPreserved := cli.DecodeJSONPreserveNumbers("--nums", []byte(`{"int_lit":700000,"float_lit":700000.0,"big":9007199254740993}`), &numPreserved)
	jsonValOut, errJSONVal := cli.JSONValue(struct {
		Big uint64 `json:"big"`
	}{Big: 9007199254740993})

	decBundleValid, errDecBundleValid := cli.DecodeBundleJSON([]byte(`{"bundle_version":"2","n":9007199254740993}`))
	_, errDecBundleBad := cli.DecodeBundleJSON([]byte(`{"bundle_version":"2"} {}`))

	if err := writeJSON(filepath.Join(expDir, "json-decoding.json"), map[string]any{
		"decode_json_ok": map[string]any{"value": sOK, "error": errRecord(errDecOK)},
		"decode_refusals": map[string]any{
			"syntax":   errRecord(errDecSyntax),
			"type":     errRecord(errDecType),
			"unknown":  errRecord(errDecUnknown),
			"empty":    errRecord(errDecEmpty),
			"trailing": errRecord(errDecTrailing),
		},
		"json_decode_reason_eof": cli.JSONDecodeReason("--flag", errors.New("unexpected")),
		"preserve_numbers": map[string]any{
			"error":     errRecord(errNumPreserved),
			"int_lit":   fmt.Sprintf("%T:%v", numPreserved["int_lit"], numPreserved["int_lit"]),
			"float_lit": fmt.Sprintf("%T:%v", numPreserved["float_lit"], numPreserved["float_lit"]),
			"big":       fmt.Sprintf("%T:%v", numPreserved["big"], numPreserved["big"]),
		},
		"json_value": map[string]any{
			"error": errRecord(errJSONVal),
			"value": jsonValOut,
		},
		"decode_bundle_json": map[string]any{
			"valid_error": errRecord(errDecBundleValid),
			"valid_n":     fmt.Sprintf("%T:%v", decBundleValid["n"], decBundleValid["n"]),
			"bad_error":   errRecord(errDecBundleBad),
		},
	}); err != nil {
		return err
	}

	// =========================================================================
	// F. Digests, Check Answers, GuardMetadata, Keys, Profiles, Shapes,
	//    LoadWitnessDirectory, FailureResult
	// =========================================================================
	artRespBody, err := cli.ArtifactResponseSigningBody(
		strings.Repeat("1", 64),
		strings.Repeat("2", 64),
		"bundle",
		strings.Repeat("3", 64),
		"2026-01-01T00:00:00Z",
	)
	if err != nil {
		return err
	}
	bytesDig := cli.BytesDigest([]byte("fixed-bytes-digest-input"))
	actDig := cli.CheckActionDigest("deploy", strings.Repeat("a", 64), []string{"capsulectl", "publish"}, "/usr/local/bin/capsulectl", "/work", []byte(`{"env":"test"}`))

	checkAnswerInputs := map[string]string{
		"allow":              `{"schema":"capsule-check-result/v1","decision":"allow","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"refuse":             `{"schema":"capsule-check-result/v1","decision":"refuse","reasons":[{"code":"R1","text":"blocked by rule"}],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"ask_human":          `{"schema":"capsule-check-result/v1","decision":"ask_human","reasons":[{"code":"H1","text":"needs approval"}],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"bad_schema":         `{"schema":"wrong/v1","decision":"allow","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"bad_decision":       `{"schema":"capsule-check-result/v1","decision":"maybe","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"refuse_no_reason":   `{"schema":"capsule-check-result/v1","decision":"refuse","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"missing_plugin_ver": `{"schema":"capsule-check-result/v1","decision":"allow","reasons":[],"plugin":{"name":"rules","version":""}}`,
		"empty_reason_text":  `{"schema":"capsule-check-result/v1","decision":"refuse","reasons":[{"code":"R1","text":""}],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"duplicate_key":      `{"schema":"capsule-check-result/v1","decision":"allow","decision":"refuse","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"wrong_case_member":  `{"schema":"capsule-check-result/v1","Decision":"allow","reasons":[],"plugin":{"name":"rules","version":"1.0.0"}}`,
		"unknown_member":     `{"schema":"capsule-check-result/v1","decision":"allow","reasons":[],"plugin":{"name":"rules","version":"1.0.0"},"extra":1}`,
	}
	if err := writeJSON(filepath.Join(inDir, "check-answers.json"), checkAnswerInputs); err != nil {
		return err
	}
	checkAnswerOut := map[string]any{}
	for name, raw := range checkAnswerInputs {
		ans, aErr := cli.ParseCheckAnswer([]byte(raw))
		entry := map[string]any{"error": errRecord(aErr)}
		if aErr == nil {
			entry["answer"] = ans
		}
		checkAnswerOut[name] = entry
	}

	// GuardMetadata & IsCurrencyCode.
	guardOut := map[string]any{
		"valid":       errRecord(cli.GuardMetadata(map[string]string{"id": "order_123", "host": "api.example.test", "empty": ""}, "host")),
		"bad_pan":     errRecord(cli.GuardMetadata(map[string]string{"note": "4111-1111-1111-1111"})),
		"bad_phone":   errRecord(cli.GuardMetadata(map[string]string{"contact": "+15551234567"})),
		"bad_space":   errRecord(cli.GuardMetadata(map[string]string{"id": "has space"})),
		"bad_host":    errRecord(cli.GuardMetadata(map[string]string{"host": "not_a_host!"}, "host")),
		"currency_ok": cli.IsCurrencyCode("USD"),
		"currency_no": cli.IsCurrencyCode("US1"),
	}

	// Keys & PrivateKey (hex + PKCS#8 PEM + refusals).
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(producerKey)
	if err != nil {
		return err
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))
	hexSeedFile := filepath.Join(tmpDir, "priv-hex.key")
	pemKeyFile := filepath.Join(tmpDir, "priv-pem.key")
	encPEMFile := filepath.Join(tmpDir, "priv-enc.key")
	badTypePEMFile := filepath.Join(tmpDir, "priv-wrongtype.key")
	twoBlockPEMFile := filepath.Join(tmpDir, "priv-twoblock.key")
	badHexFile := filepath.Join(tmpDir, "priv-badhex.key")
	_ = os.WriteFile(hexSeedFile, []byte(hex.EncodeToString(producerKey.Seed())), 0o600)
	_ = os.WriteFile(pemKeyFile, []byte(pemText), 0o600)
	_ = os.WriteFile(encPEMFile, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"), 0o600)
	_ = os.WriteFile(badTypePEMFile, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o600)
	_ = os.WriteFile(twoBlockPEMFile, []byte(pemText+pemText), 0o600)
	_ = os.WriteFile(badHexFile, []byte("not-hex"), 0o600)

	pkHex, errPKHex := cli.PrivateKey(cli.Secret{File: hexSeedFile})
	pkPEM, errPKPEM := cli.PrivateKey(cli.Secret{File: pemKeyFile})
	_, errPKEnc := cli.PrivateKey(cli.Secret{File: encPEMFile})
	_, errPKWrongType := cli.PrivateKey(cli.Secret{File: badTypePEMFile})
	_, errPKTwoBlock := cli.PrivateKey(cli.Secret{File: twoBlockPEMFile})
	_, errPKBadHex := cli.PrivateKey(cli.Secret{File: badHexFile})

	parsedEdKeys, errParseKeysOK := cli.ParseKeys([]string{hex.EncodeToString(producerPub)})
	_, errParseKeysBad := cli.ParseKeys([]string{"abcd"})
	parsedCOSEKeys, errParseCOSEOK := cli.ParseCOSEKeys([]string{mldsaKeyHex})
	_, errParseCOSEBad := cli.ParseCOSEKeys([]string{"abcd"})
	_, errParseCOSENotHex := cli.ParseCOSEKeys([]string{"zzzz"})

	// SaveProfile / LoadProfile / AtomicFile in isolated XDG_CONFIG_HOME.
	xdgDir := filepath.Join(tmpDir, "xdg")
	origXDG := os.Getenv("XDG_CONFIG_HOME")
	_ = os.Setenv("XDG_CONFIG_HOME", xdgDir)
	savedProfile := cli.Profile{
		Name:            "fixed-saved",
		Type:            "sqlite",
		LogID:           "fixed-log",
		Namespace:       "fixed-ns",
		Log:             cli.LogCLL,
		Operator:        "test-only-operator",
		TrustedKeys:     []string{hex.EncodeToString(producerPub)},
		TrustedCOSEKeys: []string{mldsaKeyHex},
	}
	savedProfile.Connection.Database = "/var/tmp/fixed-store.db"
	errSaveOK := cli.SaveProfile(savedProfile, false)
	errSaveDup := cli.SaveProfile(savedProfile, false)
	savedPath, errProfPath := cli.ProfilePath("fixed-saved")
	if errProfPath != nil {
		return errProfPath
	}
	savedYAMLBytes, err := os.ReadFile(savedPath)
	if err != nil {
		return err
	}
	loadedProfile, errLoadOK := cli.LoadProfile("fixed-saved")
	_, errLoadMissing := cli.LoadProfile("absent-profile")
	_, errLoadBadName := cli.LoadProfile("../escape")
	errAtomicReplaceMissing := cli.AtomicFile(filepath.Join(tmpDir, "no-such-file.yaml"), []byte("x"), true)
	ptEd, ptCOSE, errProfTrust := cli.ProfileTrust(loadedProfile)
	_ = os.Setenv("XDG_CONFIG_HOME", origXDG)

	// CapsuleFileShape.
	bareCapRaw, err := os.ReadFile(filepath.Join(cliTestdata, "capsule-emit", "bare-capsule-0.8.6.json"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(inDir, "bare-capsule.json"), bareCapRaw, 0o644); err != nil {
		return err
	}
	recordCapRaw, _ := json.Marshal(childRec)
	sentCapRaw := []byte(`{"record":{"capsule_id":"` + childRec.CapsuleID + `"},"agent_input":{"step":"child"}}`)
	shapeRecord, errShapeRecord := cli.CapsuleFileShape("rec.json", recordCapRaw)
	shapeBare, errShapeBare := cli.CapsuleFileShape("bare.json", bareCapRaw)
	shapeSent, errShapeSent := cli.CapsuleFileShape("sent.json", sentCapRaw)
	shapeBad, errShapeBad := cli.CapsuleFileShape("bad.json", []byte(`{"unrelated":true}`))

	// LoadWitnessDirectory.
	witObjFile := filepath.Join(inDir, "witness-dir-obj.json")
	witArrFile := filepath.Join(inDir, "witness-dir-arr.json")
	witMissingFile := filepath.Join(inDir, "witness-dir-no-array.json")
	witBadRowFile := filepath.Join(inDir, "witness-dir-bad-row.json")
	_ = writeJSON(witObjFile, map[string]any{"directory_version": "1", "witnesses": []map[string]any{{"name": "w1", "endpoint": testWitnessEndpoint, "key_ids": []string{hex.EncodeToString(witnessPub)}}}})
	_ = writeJSON(witArrFile, []map[string]any{{"name": "w1", "endpoint": testWitnessEndpoint, "key_ids": []string{hex.EncodeToString(witnessPub)}}})
	_ = writeJSON(witMissingFile, map[string]any{"directory_version": "1"})
	_ = writeJSON(witBadRowFile, map[string]any{"witnesses": []map[string]any{{"name": 123}}})

	witDirObj, errWitDirObj := cli.LoadWitnessDirectory(witObjFile)
	witObjRow, witObjFound := witDirObj.RowFor(testWitnessEndpoint)
	witDirArr, errWitDirArr := cli.LoadWitnessDirectory(witArrFile)
	witArrRow, witArrFound := witDirArr.RowFor(testWitnessEndpoint)
	_, errWitDirMissing := cli.LoadWitnessDirectory(witMissingFile)
	_, errWitDirBadRow := cli.LoadWitnessDirectory(witBadRowFile)

	// FailureResult & ExitCode.
	failureCases := map[string]error{
		"input_hint":     cli.InputErrorActions("bad flag", "capsulectl verify --help"),
		"partial":        cli.ErrPartial,
		"pending":        cli.ErrPending,
		"conflict":       cli.ErrConflict,
		"bundle_invalid": cli.ErrBundleInvalid,
		"alarm":          cli.ErrAlarm,
		"paused":         cli.ErrPaused,
		"refused":        cli.ErrRefused,
		"plugin_exit_4":  &cli.PluginExit{Code: 4},
		"suppressed":     errors.New("dsn://secret:password@host/db"),
	}
	failureOut := map[string]any{}
	for name, e := range failureCases {
		failureOut[name] = map[string]any{
			"exit_code": cli.ExitCode(e),
			"result":    cli.FailureResult(e),
		}
	}

	if err := writeJSON(filepath.Join(expDir, "digests-keys-profiles-and-failures.json"), map[string]any{
		"artifact_response_signing_body": string(artRespBody),
		"bytes_digest":                   bytesDig,
		"check_action_digest":            actDig,
		"check_answers":                  checkAnswerOut,
		"guard_metadata":                 guardOut,
		"keys": map[string]any{
			"private_hex_pub":    hex.EncodeToString(pkHex.Public().(ed25519.PublicKey)),
			"private_hex_err":    errRecord(errPKHex),
			"private_pem_pub":    hex.EncodeToString(pkPEM.Public().(ed25519.PublicKey)),
			"private_pem_err":    errRecord(errPKPEM),
			"private_enc_err":    errRecord(errPKEnc),
			"private_wrong_type": errRecord(errPKWrongType),
			"private_two_block":  errRecord(errPKTwoBlock),
			"private_bad_hex":    errRecord(errPKBadHex),
			"parse_keys_ok":      edKeysHex(parsedEdKeys),
			"parse_keys_ok_err":  errRecord(errParseKeysOK),
			"parse_keys_bad":     errRecord(errParseKeysBad),
			"parse_cose_ok":      coseKeysView(parsedCOSEKeys),
			"parse_cose_ok_err":  errRecord(errParseCOSEOK),
			"parse_cose_bad":     errRecord(errParseCOSEBad),
			"parse_cose_not_hex": errRecord(errParseCOSENotHex),
		},
		"profiles": map[string]any{
			"save_ok":                errRecord(errSaveOK),
			"save_dup_is_err":        errSaveDup != nil,
			"saved_yaml":             string(savedYAMLBytes),
			"load_ok_err":            errRecord(errLoadOK),
			"load_ok_name":           loadedProfile.Name,
			"load_ok_log_id":         loadedProfile.LogID,
			"load_missing":           errRecord(errLoadMissing),
			"load_bad_name":          errRecord(errLoadBadName),
			"atomic_replace_missing": errRecord(errAtomicReplaceMissing),
			"profile_trust_ed":       edKeysHex(ptEd),
			"profile_trust_cose":     coseKeysView(ptCOSE),
			"profile_trust_err":      errRecord(errProfTrust),
		},
		"capsule_file_shape": map[string]any{
			"record":  map[string]any{"shape": shapeRecord, "error": errRecord(errShapeRecord)},
			"bare":    map[string]any{"shape": shapeBare, "error": errRecord(errShapeBare)},
			"sent":    map[string]any{"shape": shapeSent, "error": errRecord(errShapeSent)},
			"invalid": map[string]any{"shape": shapeBad, "error": errRecord(errShapeBad)},
		},
		"witness_directory": map[string]any{
			"obj_ok":      errRecord(errWitDirObj),
			"obj_row":     witnessRowView(witObjRow, witObjFound),
			"arr_ok":      errRecord(errWitDirArr),
			"arr_row":     witnessRowView(witArrRow, witArrFound),
			"missing_arr": errRecord(errWitDirMissing),
			"bad_row":     errRecord(errWitDirBadRow),
		},
		"failure_results": failureOut,
	}); err != nil {
		return err
	}

	// =========================================================================
	// G. Verdict functions: BundleVerdict, AssessBundle, AssessBundleWithKeys,
	//    PageGate, PageGateWith, PageGateWithKeys, VerifyBundleFileWith,
	//    HistoryVerdict, StapleVerdict
	// =========================================================================
	bundleAllPath := filepath.Join(inDir, "bundle-assembled-all.json")
	bundleUnsignedPath := filepath.Join(inDir, "bundle-assembled-unsigned.json")
	if err := writeJSON(bundleUnsignedPath, bundleUnsigned); err != nil {
		return err
	}
	bundleTamperedSig := mustRoundTripBundle(bundleAll)
	tRec0 := bundleTamperedSig["records"].([]any)[0].(map[string]any)
	tRec0["signature"] = flipFirstHexByte(tRec0["signature"].(string))
	bundleTamperedSigPath := filepath.Join(inDir, "bundle-assembled-tampered-sig.json")
	if err := writeJSON(bundleTamperedSigPath, bundleTamperedSig); err != nil {
		return err
	}
	notBundlePath := filepath.Join(inDir, "not-a-bundle.json")
	if err := writeJSON(notBundlePath, map[string]any{"bundle_kind": "other/v1", "bundle_version": "1"}); err != nil {
		return err
	}

	bvValid, bvValidRep := cli.BundleVerdict(mustRoundTripBundle(bundleAll), nil)
	bvUnsigned, bvUnsignedRep := cli.BundleVerdict(mustRoundTripBundle(bundleUnsigned), nil)
	bvTampered, bvTamperedRep := cli.BundleVerdict(mustRoundTripBundle(bundleTamperedSig), nil)

	abV, abPV, abRep, abErr := cli.AssessBundle(mustRoundTripBundle(bundleAll), nil, nil)
	abkV, abkPV, abkRep, abkErr := cli.AssessBundleWithKeys(mustRoundTripBundle(bundleAll), nil, nil, nil)

	pgValid := cli.PageGate(mustRoundTripBundle(bundleAll))
	pgUnsigned := cli.PageGateWith(mustRoundTripBundle(bundleUnsigned), nil)
	pgTampered := cli.PageGateWithKeys(mustRoundTripBundle(bundleTamperedSig), nil, nil)

	vbfValidOut, vbfValidErr := runVerifyBundleFileWith(bundleAllPath, "")
	vbfUnsignedOut, vbfUnsignedErr := runVerifyBundleFileWith(bundleUnsignedPath, "")
	vbfTamperedOut, vbfTamperedErr := runVerifyBundleFileWith(bundleTamperedSigPath, "")
	vbfNotBundleOut, vbfNotBundleErr := runVerifyBundleFileWith(notBundlePath, "")

	if err := writeJSON(filepath.Join(expDir, "verdicts-bundle.json"), map[string]any{
		"bundle_verdict_valid":     map[string]any{"verdict": bvValid, "report": bvValidRep},
		"bundle_verdict_unsigned":  map[string]any{"verdict": bvUnsigned, "report": bvUnsignedRep},
		"bundle_verdict_tampered":  map[string]any{"verdict": bvTampered, "report": bvTamperedRep},
		"assess_bundle_valid":      map[string]any{"verdict": abV, "page_verdict": abPV, "report": abRep, "error": errRecord(abErr)},
		"assess_bundle_keys_valid": map[string]any{"verdict": abkV, "page_verdict": abkPV, "report": abkRep, "error": errRecord(abkErr)},
		"page_gate_valid":          errRecord(pgValid),
		"page_gate_unsigned":       errRecord(pgUnsigned),
		"page_gate_tampered":       errRecord(pgTampered),
		"verify_file_valid":        map[string]any{"stdout": vbfValidOut, "error": errRecord(vbfValidErr), "exit_code": cli.ExitCode(vbfValidErr)},
		"verify_file_unsigned":     map[string]any{"stdout": vbfUnsignedOut, "error": errRecord(vbfUnsignedErr), "exit_code": cli.ExitCode(vbfUnsignedErr)},
		"verify_file_tampered":     map[string]any{"stdout": vbfTamperedOut, "error": errRecord(vbfTamperedErr), "exit_code": cli.ExitCode(vbfTamperedErr)},
		"verify_file_not_a_bundle": map[string]any{"stdout": vbfNotBundleOut, "error": errRecord(vbfNotBundleErr), "exit_code": cli.ExitCode(vbfNotBundleErr)},
	}); err != nil {
		return err
	}

	// HistoryVerdict (from public personal-history-basic-v0 vector).
	histRaw, histHolderKeys, err := loadFirstAcceptedHistoryVector(cliTestdata)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(inDir, "personal-history-case.json"), histRaw, 0o644); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(inDir, "personal-history-keys.json"), map[string]any{"holder_keys": histHolderKeys}); err != nil {
		return err
	}
	histFile, err := personalhistory.ParseFile(histRaw)
	if err != nil {
		return err
	}
	hvPinned, hvPinnedErr := cli.HistoryVerdict(histFile, histHolderKeys)
	hvUnpinned, hvUnpinnedErr := cli.HistoryVerdict(histFile, nil)
	if err := writeJSON(filepath.Join(expDir, "verdicts-history.json"), map[string]any{
		"pinned":   map[string]any{"report": hvPinned, "error": errRecord(hvPinnedErr)},
		"unpinned": map[string]any{"report": hvUnpinned, "error": errRecord(hvUnpinnedErr)},
	}); err != nil {
		return err
	}

	// StapleVerdict (from public commitment vector).
	stapleRaw, err := os.ReadFile(filepath.Join(cliTestdata, "goose-commitment-v1", "commitment.json"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(inDir, "staple-commitment.json"), stapleRaw, 0o644); err != nil {
		return err
	}
	stapleCounterpartyKey := "8c0c0699a2514ab17971f9596d05cd2ef121f4b21f5aadef34d42edb5a018088"
	stapleCheckpointKey, err := extractCommitmentCheckpointKey(stapleRaw)
	if err != nil {
		return err
	}
	zeroKey := strings.Repeat("0", 64)
	if err := writeJSON(filepath.Join(inDir, "staple-keys.json"), map[string]string{
		"counterparty_key": stapleCounterpartyKey,
		"checkpoint_key":   stapleCheckpointKey,
		"wrong_key":        zeroKey,
	}); err != nil {
		return err
	}
	svBothKeys, svBothErr := cli.StapleVerdict(stapleRaw, []string{stapleCounterpartyKey}, []string{stapleCheckpointKey})
	svNoCPKey, svNoCPErr := cli.StapleVerdict(stapleRaw, []string{stapleCounterpartyKey}, nil)
	svWrongKey, svWrongErr := cli.StapleVerdict(stapleRaw, []string{zeroKey}, []string{stapleCheckpointKey})
	_, svBadKeyErr := cli.StapleVerdict(stapleRaw, []string{"not-64-hex"}, nil)
	_, svNotStapleErr := cli.StapleVerdict([]byte(`{}`), []string{stapleCounterpartyKey}, nil)
	if err := writeJSON(filepath.Join(expDir, "verdicts-staple.json"), map[string]any{
		"with_both_keys":     stapleResultView(svBothKeys, svBothErr),
		"no_checkpoint_key":  stapleResultView(svNoCPKey, svNoCPErr),
		"wrong_key":          stapleResultView(svWrongKey, svWrongErr),
		"bad_key_refusal":    errRecord(svBadKeyErr),
		"not_staple_refusal": errRecord(svNotStapleErr),
	}); err != nil {
		return err
	}

	// =========================================================================
	// H. Earlier-form checkpoint bundle case.
	// =========================================================================
	earlierSampleRaw, err := os.ReadFile(filepath.Join(cliTestdata, "composed-refusal-sample.json"))
	if err != nil {
		return err
	}
	earlierPath := filepath.Join(inDir, "earlier-form-bundle.json")
	if err := os.WriteFile(earlierPath, earlierSampleRaw, 0o644); err != nil {
		return err
	}
	earlierVal, err := cli.DecodeBundleJSON(earlierSampleRaw)
	if err != nil {
		return err
	}
	efBV, efBVRep := cli.BundleVerdict(earlierVal, nil)
	efABV, efABPV, efABRep, efABErr := cli.AssessBundle(mustRoundTripBundle(earlierVal), nil, nil)
	efVBFOut, efVBFErr := runVerifyBundleFileWith(earlierPath, "")
	if err := writeJSON(filepath.Join(expDir, "earlier-form-cli.json"), map[string]any{
		"bundle_verdict":   map[string]any{"verdict": efBV, "report": efBVRep},
		"assess_bundle":    map[string]any{"verdict": efABV, "page_verdict": efABPV, "report": efABRep, "error": errRecord(efABErr)},
		"verify_file_out":  efVBFOut,
		"verify_file_err":  errRecord(efVBFErr),
		"verify_file_exit": cli.ExitCode(efVBFErr),
	}); err != nil {
		return err
	}

	return nil
}

// --- Deterministic helpers ---

func testEd25519Key(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("TEST-ONLY-CLI-FIXED-KEY:" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

type memArtifacts map[string]artifact.Record

func (m memArtifacts) Get(_ context.Context, id string) (artifact.Record, error) {
	r, ok := m[id]
	if !ok {
		return artifact.Record{}, artifact.ErrNotFound
	}
	return r, nil
}

func makeCountersignEntry(over, id string, pub ed25519.PublicKey, priv ed25519.PrivateKey, entryType string) (cli.CountersignatureEntry, error) {
	signer := cli.CountersignSigner{ID: id, KeyID: hex.EncodeToString(pub)}
	stmt := cli.CountersignStatement{
		Checks:       []cli.CountersignCheck{{Name: "graph_closure", Result: "pass"}, {Name: "per_record_membership", Result: "pass"}},
		RecomputedAt: "2026-01-01T00:05:00Z",
		Scope: cli.CountersignScope{
			LedgerID:     "cli-fixed-log-01",
			Period:       json.RawMessage(`"2026-01"`),
			ClosureDepth: json.Number("2"),
		},
	}
	wSigner, err := cli.JSONValue(signer)
	if err != nil {
		return cli.CountersignatureEntry{}, err
	}
	wStmt, err := cli.JSONValue(stmt)
	if err != nil {
		return cli.CountersignatureEntry{}, err
	}
	input, err := cli.CountersignSigningInput(over, wSigner, wStmt, entryType)
	if err != nil {
		return cli.CountersignatureEntry{}, err
	}
	sig := ed25519.Sign(priv, input)
	return cli.CountersignatureEntry{
		Type:      entryType,
		Signer:    signer,
		Over:      over,
		Statement: stmt,
		Signature: hex.EncodeToString(sig),
	}, nil
}

func mintRFC9162Receipt(entry []byte, key ed25519.PrivateKey) ([]byte, error) {
	proof, err := cbor.Marshal([]any{int64(1), int64(0), [][]byte{}})
	if err != nil {
		return nil, err
	}
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
	msg.Headers.Protected[int64(395)] = int64(1)
	msg.Headers.Unprotected[int64(396)] = map[any]any{int64(-1): []any{proof}}
	msg.Payload = leaf[:]
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, key)
	if err != nil {
		return nil, err
	}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		return nil, err
	}
	msg.Payload = nil
	return msg.MarshalCBOR()
}

func loadMLDSAVectorRecord(cliTestdata string) (artifact.Record, string, error) {
	raw, err := os.ReadFile(filepath.Join(cliTestdata, "aac-pq-mldsa", "record-cases.json"))
	if err != nil {
		return artifact.Record{}, "", err
	}
	var doc struct {
		Cases []struct {
			Name   string          `json:"name"`
			Record json.RawMessage `json:"record"`
			Keys   []string        `json:"keys"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return artifact.Record{}, "", err
	}
	for _, c := range doc.Cases {
		if c.Name != "mldsa65-kid-sha256-keyid-sha256-signer" {
			continue
		}
		m, err := cli.DecodeBundleJSON(c.Record)
		if err != nil {
			return artifact.Record{}, "", err
		}
		id := m["capsule_id"].(string)
		env, err := hex.DecodeString(m["signature"].(string))
		if err != nil {
			return artifact.Record{}, "", err
		}
		delete(m, "signature")
		delete(m, "key_id")
		capBytes, err := json.Marshal(m)
		if err != nil {
			return artifact.Record{}, "", err
		}
		return artifact.Record{CapsuleID: id, Capsule: capBytes, ProducerEnvelope: env}, c.Keys[1], nil
	}
	return artifact.Record{}, "", errors.New("mldsa65 vector not found")
}

func loadFirstAcceptedHistoryVector(cliTestdata string) ([]byte, []string, error) {
	raw, err := os.ReadFile(filepath.Join(cliTestdata, "personal-history-basic-v0", "vectors.json"))
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Cases []struct {
			ID     string `json:"id"`
			Inputs struct {
				Definition any `json:"definition"`
				Exchanges  []struct {
					Request any `json:"request"`
					Reply   any `json:"reply"`
				} `json:"exchanges"`
			} `json:"inputs"`
			Pins struct {
				TrustPolicy struct {
					ResponderKeys []string `json:"responder_keys"`
				} `json:"trust_policy"`
			} `json:"pins"`
			Expected struct {
				Accepted bool `json:"accepted"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	for _, c := range doc.Cases {
		if c.Inputs.Definition != nil && c.Expected.Accepted && len(c.Pins.TrustPolicy.ResponderKeys) > 0 {
			ex := make([]any, 0, len(c.Inputs.Exchanges))
			for _, x := range c.Inputs.Exchanges {
				ex = append(ex, map[string]any{"request": x.Request, "reply": x.Reply})
			}
			b, err := json.MarshalIndent(map[string]any{
				"history":    personalhistory.Name,
				"definition": c.Inputs.Definition,
				"exchanges":  ex,
			}, "", "  ")
			if err != nil {
				return nil, nil, err
			}
			return append(b, '\n'), c.Pins.TrustPolicy.ResponderKeys, nil
		}
	}
	return nil, nil, errors.New("no accepted history vector found")
}

func extractCommitmentCheckpointKey(raw []byte) (string, error) {
	var doc struct {
		Checkpoint struct {
			Bytes string `json:"bytes"`
		} `json:"checkpoint"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	cpBytes, err := base64.StdEncoding.DecodeString(doc.Checkpoint.Bytes)
	if err != nil {
		return "", err
	}
	signed, err := evidencestore.ParseSignedCheckpoint(cpBytes)
	if err != nil {
		return "", err
	}
	return signed.KeyID, nil
}

func runVerifyBundleFileWith(bundlePath, dirPath string) (string, error) {
	cmd := &cobra.Command{Use: "verify"}
	cmd.Flags().String("witness-directory", dirPath, "")
	cmd.Flags().String("profile", "", "")
	cmd.Flags().StringSlice("trusted-cose-key", nil, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	err := cli.VerifyBundleFileWith(cmd, bundlePath, nil)
	return out.String(), err
}

func edKeysHex(keys []ed25519.PublicKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = hex.EncodeToString(k)
	}
	return out
}

type coseKeySummary struct {
	Alg    int64  `json:"alg"`
	Crv    int64  `json:"crv"`
	Kty    int64  `json:"kty"`
	PubHex string `json:"pub_hex"`
}

func coseKeysView(keys []cosekey.Key) []coseKeySummary {
	out := make([]coseKeySummary, len(keys))
	for i, k := range keys {
		out[i] = coseKeySummary{Alg: k.Alg, Crv: k.Crv, Kty: k.Kty, PubHex: hex.EncodeToString(k.Pub)}
	}
	return out
}

type witnessRowSummary struct {
	Binding  string   `json:"binding"`
	Endpoint string   `json:"endpoint"`
	Found    bool     `json:"found"`
	KeysErr  string   `json:"keys_err"`
	KeysHex  []string `json:"keys_hex"`
	Name     string   `json:"name"`
}

func witnessRowView(row aacwitness.Row, found bool) witnessRowSummary {
	out := witnessRowSummary{
		Binding:  row.Binding,
		Endpoint: row.Endpoint,
		Found:    found,
		Name:     row.Name,
	}
	if !found {
		return out
	}
	keys, err := row.Keys()
	if err != nil {
		out.KeysErr = err.Error()
		return out
	}
	out.KeysHex = make([]string, len(keys))
	for i, k := range keys {
		switch pub := k.(type) {
		case ed25519.PublicKey:
			out.KeysHex[i] = hex.EncodeToString(pub)
		default:
			out.KeysHex[i] = fmt.Sprintf("%T", k)
		}
	}
	return out
}

func stapleResultView(res cli.StapleResult, err error) map[string]any {
	return map[string]any{
		"error":            errRecord(err),
		"outcome":          errRecord(res.Outcome),
		"outcome_exit":     cli.ExitCode(res.Outcome),
		"counterparty_key": res.CounterpartyKey,
		"derivations":      res.Derivations,
		"not_run":          res.NotRun,
		"report":           res.Report,
	}
}

func recordView(r artifact.Record) map[string]any {
	arts := make([]map[string]any, 0, len(r.Artifacts))
	for _, a := range r.Artifacts {
		arts = append(arts, map[string]any{
			"name":    a.Name,
			"binding": string(a.Binding),
			"state":   string(a.State),
			"content": string(a.Content),
		})
	}
	return map[string]any{
		"capsule_id":        r.CapsuleID,
		"capsule":           string(r.Capsule),
		"producer_envelope": hex.EncodeToString(r.ProducerEnvelope),
		"artifacts":         arts,
	}
}

func errRecord(err error) map[string]any {
	if err == nil {
		return map[string]any{"error": "", "safe_error": "", "exit_code": 0}
	}
	return map[string]any{
		"error":      err.Error(),
		"safe_error": cli.SafeError(err),
		"exit_code":  cli.ExitCode(err),
	}
}

func mustJSONCompact(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func mustRoundTripBundle(b map[string]interface{}) map[string]interface{} {
	raw, err := json.Marshal(b)
	if err != nil {
		panic(err)
	}
	v, err := cli.DecodeBundleJSON(raw)
	if err != nil {
		panic(err)
	}
	return v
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

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
