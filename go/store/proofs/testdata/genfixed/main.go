// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/store/proofs fixed-bytes tests
// (proofs.go and read.go).
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./store/proofs/testdata/genfixed <out-dir>
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/capsule-evidence/go/store/proofs"
)

const merchantKeyHex = "0f39db546354f256c992c7ca54b72073893b8153f9635aa8b2c4a39075fa567e"

type rawProofFile struct {
	Type   string `json:"type"`
	Record struct {
		Type      string `json:"type"`
		DigestAlg string `json:"digest_alg"`
		Digest    string `json:"digest"`
	} `json:"record"`
	Stamps []struct {
		Checkpoint     string   `json:"checkpoint"`
		InclusionProof string   `json:"inclusion_proof"`
		Receipts       []string `json:"receipts"`
	} `json:"stamps"`
	Countersignatures []proofs.Countersignature `json:"countersignatures"`
}

type countersignRow struct {
	Name  string                   `json:"name"`
	Value *proofs.Countersignature `json:"value,omitempty"`
	Err   string                   `json:"err,omitempty"`
}

type builtFileRow struct {
	Name string `json:"name"`
	JSON string `json:"json,omitempty"`
	Err  string `json:"err,omitempty"`
}

type errRow struct {
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

type builderSuite struct {
	Countersign     []countersignRow `json:"countersign"`
	BuiltFiles      []builtFileRow   `json:"built_files"`
	NewBuilderErrs  []errRow         `json:"new_builder_errors"`
	AddStampErrs    []errRow         `json:"add_stamp_errors"`
	AddCountersigEr []errRow         `json:"add_countersignature_errors"`
	ContinueErrs    []errRow         `json:"continue_errors"`
}

type verifyRow struct {
	Name   string        `json:"name"`
	Result proofs.Result `json:"result"`
}

type verifierSuite struct {
	Core          []verifyRow `json:"core"`
	WireMutations []verifyRow `json:"wire_mutations"`
}

func seededEd25519(b byte) (ed25519.PrivateKey, string, error) {
	// TEST-ONLY deterministic 32-byte Ed25519 seed.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, "", fmt.Errorf("unexpected public key type")
	}
	return priv, hex.EncodeToString(pub), nil
}

func flipHex(s string) string {
	if s == "" {
		return "0"
	}
	last := s[len(s)-1]
	rep := "0"
	if last == '0' {
		rep = "1"
	}
	return s[:len(s)-1] + rep
}

func decodeStampFromVector(aacDir, rel string) (proofs.Stamp, rawProofFile, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(aacDir, filepath.FromSlash(rel)))
	if err != nil {
		return proofs.Stamp{}, rawProofFile{}, nil, err
	}
	var pf rawProofFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return proofs.Stamp{}, rawProofFile{}, nil, err
	}
	cp, err := base64.RawURLEncoding.DecodeString(pf.Stamps[0].Checkpoint)
	if err != nil {
		return proofs.Stamp{}, rawProofFile{}, nil, err
	}
	inc, err := base64.RawURLEncoding.DecodeString(pf.Stamps[0].InclusionProof)
	if err != nil {
		return proofs.Stamp{}, rawProofFile{}, nil, err
	}
	var receipts [][]byte
	for _, r := range pf.Stamps[0].Receipts {
		dec, derr := base64.RawURLEncoding.DecodeString(r)
		if derr != nil {
			return proofs.Stamp{}, rawProofFile{}, nil, derr
		}
		receipts = append(receipts, dec)
	}
	return proofs.Stamp{Checkpoint: cp, InclusionProof: inc, Receipts: receipts}, pf, raw, nil
}

func loadCapsuleID(aacDir, rel string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(aacDir, filepath.FromSlash(rel)))
	if err != nil {
		return "", err
	}
	var c struct {
		ID string `json:"capsule_id"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", err
	}
	return c.ID, nil
}

func computeSuites(aacDir string) (builderSuite, verifierSuite, error) {
	var bs builderSuite
	var vs verifierSuite

	dealID, err := loadCapsuleID(aacDir, "capsules/deal-7f3a1c.json")
	if err != nil {
		return bs, vs, err
	}
	evtID, err := loadCapsuleID(aacDir, "capsules/deal-7f3a1c-evt_2.json")
	if err != nil {
		return bs, vs, err
	}
	dealStamp, _, dealRaw, err := decodeStampFromVector(aacDir, "proofs/deal-7f3a1c.proofs.json")
	if err != nil {
		return bs, vs, err
	}
	evtStamp, evtParsed, evtRaw, err := decodeStampFromVector(aacDir, "proofs/deal-7f3a1c-evt_2.proofs.json")
	if err != nil {
		return bs, vs, err
	}
	policyRaw, err := os.ReadFile(filepath.Join(aacDir, "witness-policy.json"))
	if err != nil {
		return bs, vs, err
	}
	var policy witness.AnchorWitnessPolicy
	if err := json.Unmarshal(policyRaw, &policy); err != nil {
		return bs, vs, err
	}

	keyA, pubAHex, err := seededEd25519(0x11)
	if err != nil {
		return bs, vs, err
	}
	keyB, pubBHex, err := seededEd25519(0x22)
	if err != nil {
		return bs, vs, err
	}
	t1 := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 7, 10, 30, 15, 0, time.UTC)

	// === 1. Countersign valid & refusals ===
	c1, err := proofs.Countersign(keyA, evtID, t1)
	if err != nil {
		return bs, vs, err
	}
	bs.Countersign = append(bs.Countersign, countersignRow{Name: "valid-key-a", Value: &c1})

	c2, err := proofs.Countersign(keyB, evtID, t2)
	if err != nil {
		return bs, vs, err
	}
	bs.Countersign = append(bs.Countersign, countersignRow{Name: "valid-key-b", Value: &c2})

	for _, tc := range []struct {
		name string
		key  ed25519.PrivateKey
		id   string
	}{
		{"refuse-short-key", ed25519.PrivateKey{1, 2, 3}, evtID},
		{"refuse-short-capsule-id", keyA, "abcd"},
		{"refuse-uppercase-capsule-id", keyA, strings.ToUpper(evtID)},
	} {
		row := countersignRow{Name: tc.name}
		if _, cerr := proofs.Countersign(tc.key, tc.id, t1); cerr != nil {
			row.Err = cerr.Error()
		}
		bs.Countersign = append(bs.Countersign, row)
	}

	// === 2. Built proof files: empty, one stamp, one countersignature, both, continued ===
	bEmpty, err := proofs.NewBuilder(evtID)
	if err != nil {
		return bs, vs, err
	}
	emptyJSON, err := bEmpty.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "empty-file", JSON: string(emptyJSON)})

	bOneStamp, err := proofs.NewBuilder(evtID)
	if err != nil {
		return bs, vs, err
	}
	if err := bOneStamp.AddStamp(evtStamp); err != nil {
		return bs, vs, err
	}
	oneStampJSON, err := bOneStamp.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "one-stamp-only", JSON: string(oneStampJSON)})

	bOneCS, err := proofs.NewBuilder(evtID)
	if err != nil {
		return bs, vs, err
	}
	if err := bOneCS.AddCountersignature(c1); err != nil {
		return bs, vs, err
	}
	oneCSJSON, err := bOneCS.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "one-countersig-only", JSON: string(oneCSJSON)})

	bBoth, err := proofs.Continue(oneStampJSON, evtID)
	if err != nil {
		return bs, vs, err
	}
	if err := bBoth.AddCountersignature(c1); err != nil {
		return bs, vs, err
	}
	bothJSON, err := bBoth.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "both-stamp-and-countersig", JSON: string(bothJSON)})

	bContinued, err := proofs.Continue(bothJSON, evtID)
	if err != nil {
		return bs, vs, err
	}
	if err := bContinued.AddCountersignature(c2); err != nil {
		return bs, vs, err
	}
	if err := bContinued.AddStamp(evtStamp); err != nil {
		return bs, vs, err
	}
	continuedJSON, err := bContinued.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "both-continued-with-second-entries", JSON: string(continuedJSON)})

	bDealStamp, err := proofs.NewBuilder(dealID)
	if err != nil {
		return bs, vs, err
	}
	if err := bDealStamp.AddStamp(dealStamp); err != nil {
		return bs, vs, err
	}
	dealStampJSON, err := bDealStamp.Marshal()
	if err != nil {
		return bs, vs, err
	}
	bs.BuiltFiles = append(bs.BuiltFiles, builtFileRow{Name: "deal-one-stamp-only", JSON: string(dealStampJSON)})

	// === 3. NewBuilder / AddStamp / AddCountersignature / Continue refusals ===
	for _, tc := range []struct{ name, id string }{
		{"refuse-empty-id", ""},
		{"refuse-short-id", "deadbeef"},
		{"refuse-uppercase-id", strings.ToUpper(evtID)},
	} {
		row := errRow{Name: tc.name}
		if _, nerr := proofs.NewBuilder(tc.id); nerr != nil {
			row.Err = nerr.Error()
		}
		bs.NewBuilderErrs = append(bs.NewBuilderErrs, row)
	}

	bRefuse, err := proofs.NewBuilder(evtID)
	if err != nil {
		return bs, vs, err
	}
	for _, tc := range []struct {
		name  string
		stamp proofs.Stamp
	}{
		{"refuse-no-receipts", proofs.Stamp{Checkpoint: evtStamp.Checkpoint, InclusionProof: evtStamp.InclusionProof}},
		{"refuse-wrong-record-id", dealStamp},
		{"refuse-corrupt-checkpoint-bytes", proofs.Stamp{Checkpoint: []byte("not-cbor"), InclusionProof: evtStamp.InclusionProof, Receipts: evtStamp.Receipts}},
		{"refuse-corrupt-inclusion-proof", proofs.Stamp{Checkpoint: evtStamp.Checkpoint, InclusionProof: []byte("not-proof"), Receipts: evtStamp.Receipts}},
		{"refuse-corrupt-receipt-bytes", proofs.Stamp{Checkpoint: evtStamp.Checkpoint, InclusionProof: evtStamp.InclusionProof, Receipts: [][]byte{[]byte("not-receipt")}}},
	} {
		row := errRow{Name: tc.name}
		if aerr := bRefuse.AddStamp(tc.stamp); aerr != nil {
			row.Err = aerr.Error()
		}
		bs.AddStampErrs = append(bs.AddStampErrs, row)
	}

	cWrongProfile := c1
	cWrongProfile.Profile = "other/1"
	cWrongRecord, err := proofs.Countersign(keyA, dealID, t1)
	if err != nil {
		return bs, vs, err
	}
	cBadReceiver := c1
	cBadReceiver.Receiver = "abcd"
	cBadSigLen := c1
	cBadSigLen.Sig = "abcd"
	cBadTime := c1
	cBadTime.ReceivedAt = "not-a-time"
	cForged := c1
	cForged.Sig = flipHex(c1.Sig)

	for _, tc := range []struct {
		name string
		cs   proofs.Countersignature
	}{
		{"refuse-wrong-profile", cWrongProfile},
		{"refuse-wrong-record", cWrongRecord},
		{"refuse-bad-receiver-len", cBadReceiver},
		{"refuse-bad-sig-len", cBadSigLen},
		{"refuse-bad-received-at", cBadTime},
		{"refuse-forged-sig", cForged},
	} {
		row := errRow{Name: tc.name}
		if cerr := bRefuse.AddCountersignature(tc.cs); cerr != nil {
			row.Err = cerr.Error()
		}
		bs.AddCountersigEr = append(bs.AddCountersigEr, row)
	}

	for _, tc := range []struct {
		name string
		data []byte
		id   string
	}{
		{"refuse-bad-capsule-id", bothJSON, "short"},
		{"refuse-invalid-json", []byte(`{`), evtID},
		{"refuse-duplicate-member", []byte(`{"type":"record-proofs/1","type":"record-proofs/1"}`), evtID},
		{"refuse-empty-object", []byte(`{}`), evtID},
		{"refuse-wrong-record", dealRaw, evtID},
		{"refuse-malformed-stamp-string", []byte(`{"type":"record-proofs/1","record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + evtID + `"},"stamps":["x"]}`), evtID},
		{"refuse-malformed-stamp-receipt-number", []byte(strings.Replace(string(oneStampJSON), `"`+evtParsed.Stamps[0].Receipts[0]+`"`, `123`, 1)), evtID},
		{"refuse-malformed-countersig-missing-field", []byte(`{"type":"record-proofs/1","record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + evtID + `"},"countersignatures":[{"profile":"record-proofs/1"}]}`), evtID},
	} {
		row := errRow{Name: tc.name}
		if _, cerr := proofs.Continue(tc.data, tc.id); cerr != nil {
			row.Err = cerr.Error()
		}
		bs.ContinueErrs = append(bs.ContinueErrs, row)
	}

	// === 4. Verifier core cases: all outcomes, 1 stamp, 1 countersig, both, and all 3 statuses ===
	vFull := proofs.Verifier{
		Witnesses:  policy,
		RecordKeys: []string{merchantKeyHex},
		Directory:  map[string]string{pubAHex: "counterparty-a", pubBHex: "counterparty-b", merchantKeyHex: "the shop"},
	}
	vNoDir := proofs.Verifier{Witnesses: policy, RecordKeys: []string{merchantKeyHex}}
	vNoRecordKeys := proofs.Verifier{Witnesses: policy}
	vEmptyPolicy := proofs.Verifier{RecordKeys: []string{merchantKeyHex}}

	badRecB64 := evtParsed.Stamps[0].Receipts[0]
	badRecFlipped := badRecB64[:len(badRecB64)-2] + "AA"
	if badRecFlipped == badRecB64 {
		badRecFlipped = badRecB64[:len(badRecB64)-2] + "BB"
	}
	oneStampBadReceipts := strings.Replace(string(oneStampJSON), `"`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"`, `"`+badRecFlipped+`"`, 1)
	if oneStampBadReceipts == string(oneStampJSON) {
		return bs, vs, fmt.Errorf("failed to mutate oneStampBadReceipts")
	}
	oneStampBadB64 := strings.Replace(string(oneStampJSON), `"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`"`, `"checkpoint":"bad\nb64"`, 1)
	if oneStampBadB64 == string(oneStampJSON) {
		return bs, vs, fmt.Errorf("failed to mutate oneStampBadB64")
	}
	dealIncB64 := base64.RawURLEncoding.EncodeToString(dealStamp.InclusionProof)
	oneStampWrongInc := strings.Replace(string(oneStampJSON), `"inclusion_proof":"`+evtParsed.Stamps[0].InclusionProof+`"`, `"inclusion_proof":"`+dealIncB64+`"`, 1)
	if oneStampWrongInc == string(oneStampJSON) {
		return bs, vs, fmt.Errorf("failed to mutate oneStampWrongInc")
	}
	oneStampMixedReceipts := strings.Replace(string(oneStampJSON), `"`+evtParsed.Stamps[0].Receipts[0]+`"`, `42,"`+evtParsed.Stamps[0].Receipts[0]+`"`, 1)
	if oneStampMixedReceipts == string(oneStampJSON) {
		return bs, vs, fmt.Errorf("failed to mutate oneStampMixedReceipts")
	}
	oneCSForged := strings.Replace(string(oneCSJSON), `"sig":"`+c1.Sig+`"`, `"sig":"`+cForged.Sig+`"`, 1)
	if oneCSForged == string(oneCSJSON) {
		return bs, vs, fmt.Errorf("failed to mutate oneCSForged")
	}
	bothForgedCS := strings.Replace(string(bothJSON), `"sig":"`+c1.Sig+`"`, `"sig":"`+cForged.Sig+`"`, 1)
	if bothForgedCS == string(bothJSON) {
		return bs, vs, fmt.Errorf("failed to mutate bothForgedCS")
	}

	for _, tc := range []struct {
		name string
		v    proofs.Verifier
		src  proofs.Source
		id   string
	}{
		{"source-no-link", vFull, proofs.NoLink(), evtID},
		{"source-fetch-failed", vFull, proofs.FetchFailed("503 service unavailable"), evtID},
		{"source-zero-value", vFull, proofs.Source{}, evtID},
		{"bad-capsule-id", vFull, proofs.Fetched(bothJSON), "BAD"},
		{"file-empty-entries", vFull, proofs.Fetched(emptyJSON), evtID},
		{"file-one-stamp-verified", vFull, proofs.Fetched(oneStampJSON), evtID},
		{"file-one-stamp-unattributed-log-key", vNoRecordKeys, proofs.Fetched(oneStampJSON), evtID},
		{"file-one-stamp-not-checked", vEmptyPolicy, proofs.Fetched(oneStampJSON), evtID},
		{"file-one-stamp-does-not-verify-bad-receipt-sig", vFull, proofs.Fetched([]byte(oneStampBadReceipts)), evtID},
		{"file-one-stamp-does-not-verify-bad-b64-newline", vFull, proofs.Fetched([]byte(oneStampBadB64)), evtID},
		{"file-one-stamp-does-not-verify-wrong-inclusion", vFull, proofs.Fetched([]byte(oneStampWrongInc)), evtID},
		{"file-one-stamp-mixed-receipts-one-number-and-valid", vFull, proofs.Fetched([]byte(oneStampMixedReceipts)), evtID},
		{"file-one-countersig-verified-unknown-signer", vNoDir, proofs.Fetched(oneCSJSON), evtID},
		{"file-one-countersig-verified-named-directory", vFull, proofs.Fetched(oneCSJSON), evtID},
		{"file-one-countersig-verified-merchant-key", vFull, proofs.Fetched(dealRaw), dealID},
		{"file-one-countersig-does-not-verify-forged-sig", vFull, proofs.Fetched([]byte(oneCSForged)), evtID},
		{"file-both-verified", vFull, proofs.Fetched(bothJSON), evtID},
		{"file-both-stamp-not-checked-countersig-verified", vEmptyPolicy, proofs.Fetched(bothJSON), evtID},
		{"file-both-stamp-verified-countersig-does-not-verify", vFull, proofs.Fetched([]byte(bothForgedCS)), evtID},
		{"aac-vector-deal-7f3a1c", vFull, proofs.Fetched(dealRaw), dealID},
		{"aac-vector-deal-7f3a1c-evt-2", vNoDir, proofs.Fetched(evtRaw), evtID},
		{"aac-vector-wrong-record-id", vFull, proofs.Fetched(dealRaw), evtID},
	} {
		vs.Core = append(vs.Core, verifyRow{Name: tc.name, Result: tc.v.Check(tc.src, tc.id)})
	}

	// === 5. Wire JSON mutations: missing, extra, mistyped, null, case-variant ===
	base := string(bothJSON)
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"wire-missing-type", strings.Replace(base, `"type":"record-proofs/1",`, ``, 1)},
		{"wire-missing-record", strings.Replace(base, `"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"`+evtID+`"},`, ``, 1)},
		{"wire-missing-stamps-optional", strings.Replace(base, `"stamps":[{"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`","inclusion_proof":"`+evtParsed.Stamps[0].InclusionProof+`","receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]}],`, ``, 1)},
		{"wire-missing-countersignatures-optional", strings.Replace(base, `,"countersignatures":[{"profile":"record-proofs/1","acceptance_digest":"`+evtID+`","received_at":"`+c1.ReceivedAt+`","receiver":"`+c1.Receiver+`","sig":"`+c1.Sig+`"}]`, ``, 1)},
		{"wire-extra-top-member", strings.Replace(base, `{`, `{"extra_top":1,`, 1)},
		{"wire-mistyped-type-number", strings.Replace(base, `"type":"record-proofs/1"`, `"type":123`, 1)},
		{"wire-mistyped-record-string", strings.Replace(base, `"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"`+evtID+`"}`, `"record":"not-obj"`, 1)},
		{"wire-mistyped-stamps-object", strings.Replace(base, `"stamps":[{"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`","inclusion_proof":"`+evtParsed.Stamps[0].InclusionProof+`","receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]}]`, `"stamps":{}`, 1)},
		{"wire-mistyped-countersigs-string", strings.Replace(base, `"countersignatures":[{"profile":"record-proofs/1","acceptance_digest":"`+evtID+`","received_at":"`+c1.ReceivedAt+`","receiver":"`+c1.Receiver+`","sig":"`+c1.Sig+`"}]`, `"countersignatures":"none"`, 1)},
		{"wire-null-type", strings.Replace(base, `"type":"record-proofs/1"`, `"type":null`, 1)},
		{"wire-null-stamps", strings.Replace(base, `"stamps":[{"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`","inclusion_proof":"`+evtParsed.Stamps[0].InclusionProof+`","receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]}]`, `"stamps":null`, 1)},
		{"wire-case-variant-top-type", strings.Replace(base, `"type":"record-proofs/1"`, `"Type":"record-proofs/1"`, 1)},
		{"wire-duplicate-member-name", strings.Replace(base, `{`, `{"type":"record-proofs/1",`, 1)},
		{"wire-not-json-object", `[]`},
		{"wire-invalid-json", `{`},
		{"wire-record-missing-digest", strings.Replace(base, `,"digest":"`+evtID+`"`, ``, 1)},
		{"wire-record-extra-member", strings.Replace(base, `"record":{`, `"record":{"extra_rec":1,`, 1)},
		{"wire-record-mistyped-digest-number", strings.Replace(base, `"digest":"`+evtID+`"`, `"digest":123`, 1)},
		{"wire-record-null-digest-alg", strings.Replace(base, `"digest_alg":"SHA-256"`, `"digest_alg":null`, 1)},
		{"wire-record-case-variant-digest", strings.Replace(base, `"digest":"`+evtID+`"`, `"Digest":"`+evtID+`"`, 1)},
		{"wire-stamp-missing-inclusion-proof", strings.Replace(base, `,"inclusion_proof":"`+evtParsed.Stamps[0].InclusionProof+`"`, ``, 1)},
		{"wire-stamp-extra-member", strings.Replace(base, `{"checkpoint":`, `{"extra_stamp":1,"checkpoint":`, 1)},
		{"wire-stamp-mistyped-checkpoint-number", strings.Replace(base, `"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`"`, `"checkpoint":123`, 1)},
		{"wire-stamp-mistyped-receipts-string", strings.Replace(base, `"receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]`, `"receipts":"abc"`, 1)},
		{"wire-stamp-empty-receipts-array", strings.Replace(base, `"receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]`, `"receipts":[]`, 1)},
		{"wire-stamp-receipt-element-number", strings.Replace(base, `"receipts":["`+evtParsed.Stamps[0].Receipts[0]+`","`+evtParsed.Stamps[0].Receipts[1]+`"]`, `"receipts":[123]`, 1)},
		{"wire-stamp-null-checkpoint", strings.Replace(base, `"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`"`, `"checkpoint":null`, 1)},
		{"wire-stamp-case-variant-checkpoint", strings.Replace(base, `"checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`"`, `"Checkpoint":"`+evtParsed.Stamps[0].Checkpoint+`"`, 1)},
		{"wire-countersig-missing-sig", strings.Replace(base, `,"sig":"`+c1.Sig+`"`, ``, 1)},
		{"wire-countersig-extra-member", strings.Replace(base, `{"profile":"record-proofs/1"`, `{"extra_cs":1,"profile":"record-proofs/1"`, 1)},
		{"wire-countersig-mistyped-received-at-number", strings.Replace(base, `"received_at":"`+c1.ReceivedAt+`"`, `"received_at":123`, 1)},
		{"wire-countersig-mistyped-sig-number", strings.Replace(base, `"sig":"`+c1.Sig+`"`, `"sig":456`, 1)},
		{"wire-countersig-null-receiver", strings.Replace(base, `"receiver":"`+c1.Receiver+`"`, `"receiver":null`, 1)},
		{"wire-countersig-case-variant-profile", strings.Replace(base, `"profile":"record-proofs/1"`, `"Profile":"record-proofs/1"`, 1)},
		{"wire-countersig-wrong-profile-value", strings.Replace(base, `"profile":"record-proofs/1"`, `"profile":"other/1"`, 1)},
		{"wire-countersig-bad-received-at-text", strings.Replace(base, `"received_at":"`+c1.ReceivedAt+`"`, `"received_at":"not-a-time"`, 1)},
	} {
		if tc.raw == base {
			return bs, vs, fmt.Errorf("wire mutation %s did not mutate base", tc.name)
		}
		vs.WireMutations = append(vs.WireMutations, verifyRow{Name: tc.name, Result: vFull.Check(proofs.Fetched([]byte(tc.raw)), evtID)})
	}

	return bs, vs, nil
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes)\n", path, len(raw))
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <out-dir>\n", os.Args[0])
		os.Exit(2)
	}
	outDir := os.Args[1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", outDir, err)
		os.Exit(1)
	}
	aacDir := filepath.Join("store", "proofs", "testdata", "aac")
	bs, vs, err := computeSuites(aacDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "computeSuites: %v\n", err)
		os.Exit(1)
	}
	if err := writeJSON(filepath.Join(outDir, "builder.json"), bs); err != nil {
		fmt.Fprintf(os.Stderr, "write builder.json: %v\n", err)
		os.Exit(1)
	}
	if err := writeJSON(filepath.Join(outDir, "verifier.json"), vs); err != nil {
		fmt.Fprintf(os.Stderr, "write verifier.json: %v\n", err)
		os.Exit(1)
	}
}
