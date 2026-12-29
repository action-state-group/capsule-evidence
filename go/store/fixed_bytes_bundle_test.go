// SPDX-License-Identifier: Apache-2.0

// Fixed-bytes characterization tests for go/store/bundle.go, bundle_diff.go,
// bundle_foreign.go, and bundle_producer.go.
// Read-only: compares exact outputs against fixedbytes/testdata/*.json.
// Expected bytes come strictly from tag go/v0.19.0 (f8e65cd4fd121cf7c3b2c1b417537cefc3517363):
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
package store_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

type fixedClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fixedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Second)
	return c.t
}

func fixedSeededKey(seed byte) ed25519.PrivateKey {
	// TEST-ONLY deterministic 32-byte Ed25519 seed.
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed + byte(i)
	}
	return ed25519.NewKeyFromSeed(s)
}

func fixedSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fixedNormalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed
// modal verb ("json: unable to " vs "json: cannot ", picked once per process
// via map iteration in encoding/json/v2/errors.go).
func fixedNormalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

type fixedRegistrar struct {
	registered []string
}

func (f *fixedRegistrar) Register(_ context.Context, recordID string) (store.Receipt, error) {
	f.registered = append(f.registered, recordID)
	return store.Receipt{
		ServiceID: "ts.example",
		TreeSize:  uint64(1000 + len(f.registered)),
		LeafIndex: uint64(999 + len(f.registered)),
		Bytes:     []byte("receipt:" + recordID),
	}, nil
}

type fixedCBORProofTuple struct {
	_     struct{} `cbor:",toarray"`
	Size  int64
	Index int64
	Path  [][]byte
}

type fixedWitnessReceiptWire struct {
	TSURL      string `json:"ts_url"`
	EntryHash  string `json:"entry_hash"`
	ReceiptB64 string `json:"receipt_b64"`
	LeafIndex  int    `json:"leaf_index"`
	TreeSize   int    `json:"tree_size"`
}

func fixedMintWitnessReceipt(t *testing.T, statement []byte, witnessKey ed25519.PrivateKey, iat time.Time) json.RawMessage {
	t.Helper()
	rec, err := checkpoint.ParseRecord(statement)
	require.NoError(t, err)
	entry, err := rec.EntryHash()
	require.NoError(t, err)
	proof, err := cbor.Marshal(fixedCBORProofTuple{Size: 1, Index: 0, Path: [][]byte{}})
	require.NoError(t, err)
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	msg := cose.NewSign1Message()
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
	msg.Headers.Protected[int64(395)] = int64(1)
	msg.Headers.Protected[int64(15)] = map[int64]int64{6: iat.Unix()}
	msg.Headers.Unprotected[int64(396)] = map[int64][][]byte{-1: {proof}}
	msg.Payload = leaf[:]
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, witnessKey)
	require.NoError(t, err)
	// Ed25519 signing is deterministic per RFC 8032 and ignores rand.
	require.NoError(t, msg.Sign(nil, nil, signer))
	msg.Payload = nil
	raw, err := msg.MarshalCBOR()
	require.NoError(t, err)
	out, err := json.Marshal(fixedWitnessReceiptWire{
		TSURL:      "https://witness.test",
		EntryHash:  hex.EncodeToString(entry),
		ReceiptB64: base64.StdEncoding.EncodeToString(raw),
		LeafIndex:  0,
		TreeSize:   1,
	})
	require.NoError(t, err)
	return out
}

func fixedOpenBook(t *testing.T, id string, seed byte, scitt bool) (*store.Book, store.ArtifactStore, store.Signer) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	clock := &fixedClock{t: time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)}
	st, err := store.OpenFileStore(filepath.Join(dir, "records"))
	require.NoError(t, err)
	signer, err := store.NewEd25519Signer(fixedSeededKey(seed))
	require.NoError(t, err)
	originals, err := store.OpenOriginalsFile(ctx, filepath.Join(dir, "originals.jsonl"), "book", signer.PublicKey())
	require.NoError(t, err)
	var sub store.Substrate
	if scitt {
		sub, err = store.NewSCITTReceiptSubstrate("ts.example", &fixedRegistrar{})
	} else {
		sub, err = store.OpenCLL(filepath.Join(dir, "cll.jsonl"), id+"-log", fixedSeededKey(seed+100))
	}
	require.NoError(t, err)
	book, err := store.Open(ctx, store.Config{
		BookID:    id,
		Operator:  id + "-operator",
		Store:     st,
		Substrate: sub,
		Originals: originals,
		Signer:    signer,
		Now:       clock.Now,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	return book, originals, signer
}

func fixedBoundJSONSealer(seed byte, payload []byte) store.CapsuleSealer {
	return func(header store.Header, headerJSON []byte) (emit.Result, error) {
		identity, err := emit.NewEd25519SigningIdentity(fixedSeededKey(seed))
		if err != nil {
			return emit.Result{}, err
		}
		input := emit.Input{
			ActionID:   "caller-action-" + fmt.Sprintf("%d", header.Seq),
			ActionType: emit.ActionTypeFYI,
			Operator:   "caller",
			Developer:  "caller",
			Timestamp:  time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC),
			Extensions: []emit.Extension{{Name: store.RecordHeaderMember, Value: headerJSON}},
		}
		return emit.Seal(emit.SealInput{Capsule: input, Payload: json.RawMessage(payload), Identity: identity})
	}
}

type fixedKVRow struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type fixedBundleCaseRow struct {
	Name                string   `json:"name"`
	Digest              string   `json:"digest,omitempty"`
	AnchorID            string   `json:"anchor_id,omitempty"`
	DisclosureID        string   `json:"disclosure_id,omitempty"`
	DisclosureStatement string   `json:"disclosure_statement,omitempty"`
	DisclosureEntryStmt string   `json:"disclosure_entry_statement,omitempty"`
	InlineHeaders       []string `json:"inline_headers,omitempty"`
	BundleJSON          string   `json:"bundle_json,omitempty"`
	Err                 string   `json:"err,omitempty"`
}

type fixedBundleSuite struct {
	Valid    []fixedBundleCaseRow `json:"valid"`
	Refusals []fixedBundleCaseRow `json:"refusals"`
}

type fixedPeerRecordRow struct {
	RecordID       string `json:"record_id"`
	Seq            uint64 `json:"seq"`
	HasHeader      bool   `json:"has_header"`
	HeaderVerified bool   `json:"header_verified"`
	CapsuleOK      bool   `json:"capsule_ok"`
	RecordType     string `json:"record_type,omitempty"`
}

type fixedVerifyCaseRow struct {
	Name                      string               `json:"name"`
	Digest                    string               `json:"digest,omitempty"`
	LogID                     string               `json:"log_id,omitempty"`
	AnchorLogID               string               `json:"anchor_log_id,omitempty"`
	AnchorRoot                string               `json:"anchor_root,omitempty"`
	AnchorMMRSize             uint64               `json:"anchor_mmr_size,omitempty"`
	AnchorAuthenticated       bool                 `json:"anchor_authenticated,omitempty"`
	AnchorKeyID               string               `json:"anchor_key_id,omitempty"`
	WitnessCount              int                  `json:"witness_count,omitempty"`
	Witnessed                 bool                 `json:"witnessed,omitempty"`
	IntervalFirst             uint64               `json:"interval_first,omitempty"`
	IntervalLast              uint64               `json:"interval_last,omitempty"`
	Claims                    store.BundleClaims   `json:"claims"`
	Records                   []fixedPeerRecordRow `json:"records,omitempty"`
	Payloads                  []fixedKVRow         `json:"payloads,omitempty"`
	Extensions                []fixedKVRow         `json:"extensions,omitempty"`
	Findings                  []string             `json:"findings,omitempty"`
	FullyVerifiedErr          string               `json:"fully_verified_err,omitempty"`
	FullyVerifiedMultiNonPass bool                 `json:"fully_verified_multi_non_pass,omitempty"`
	Err                       string               `json:"err,omitempty"`
}

type fixedFullyVerifiedRow struct {
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

type fixedCoversRow struct {
	Name          string `json:"name"`
	Authenticated bool   `json:"authenticated"`
	First         uint64 `json:"first"`
	Last          uint64 `json:"last"`
	Seq           uint64 `json:"seq"`
	Got           bool   `json:"got"`
}

type fixedVerifySuite struct {
	Valid         []fixedVerifyCaseRow    `json:"valid"`
	FullyVerified []fixedFullyVerifiedRow `json:"fully_verified"`
	Covers        []fixedCoversRow        `json:"covers"`
	Refusals      []fixedVerifyCaseRow    `json:"refusals"`
	WireMutations []fixedVerifyCaseRow    `json:"wire_mutations"`
}

type fixedDiffCaseRow struct {
	Name            string   `json:"name"`
	DroppedRecords  []string `json:"dropped_records,omitempty"`
	DroppedPayloads []string `json:"dropped_payloads,omitempty"`
	Extra           []string `json:"extra,omitempty"`
	Subset          bool     `json:"subset,omitempty"`
	Empty           bool     `json:"empty,omitempty"`
	Err             string   `json:"err,omitempty"`
}

type fixedDiffSuite struct {
	Cases []fixedDiffCaseRow `json:"cases"`
}

type fixedForeignCaseRow struct {
	Name       string `json:"name"`
	BundleJSON string `json:"bundle_json,omitempty"`
	Digest     string `json:"digest,omitempty"`
	Err        string `json:"err,omitempty"`
}

type fixedForeignSuite struct {
	Valid    []fixedForeignCaseRow `json:"valid"`
	Refusals []fixedForeignCaseRow `json:"refusals"`
}

func fixedSummarizeVerified(name string, vb store.VerifiedBundle, err error) fixedVerifyCaseRow {
	row := fixedVerifyCaseRow{Name: name}
	if err != nil {
		row.Err = fixedNormalizeJSONv2Err(err.Error())
		return row
	}
	row.Digest = vb.Digest
	row.LogID = vb.LogID
	row.AnchorLogID = vb.Anchor.LogID
	row.AnchorRoot = vb.Anchor.Root
	row.AnchorMMRSize = vb.Anchor.MMRSize
	row.AnchorAuthenticated = vb.AnchorAuthenticated
	row.AnchorKeyID = vb.AnchorKeyID
	row.WitnessCount = len(vb.Witnesses)
	row.Witnessed = vb.Witnessed
	row.IntervalFirst = vb.IntervalFirst
	row.IntervalLast = vb.IntervalLast
	row.Claims = vb.Claims
	row.Findings = vb.Findings
	for _, r := range vb.Records {
		pr := fixedPeerRecordRow{
			RecordID:       r.RecordID,
			Seq:            r.Seq,
			HasHeader:      r.Header != nil,
			HeaderVerified: r.HeaderVerified,
			CapsuleOK:      r.CapsuleOK,
		}
		if r.Header != nil {
			pr.RecordType = r.Header.RecordType
		}
		row.Records = append(row.Records, pr)
	}
	var pKeys []string
	for k := range vb.Payloads {
		pKeys = append(pKeys, k)
	}
	slices.Sort(pKeys)
	for _, k := range pKeys {
		row.Payloads = append(row.Payloads, fixedKVRow{Key: k, Value: base64.RawURLEncoding.EncodeToString(vb.Payloads[k])})
	}
	var eKeys []string
	for k := range vb.Extensions {
		eKeys = append(eKeys, k)
	}
	slices.Sort(eKeys)
	for _, k := range eKeys {
		row.Extensions = append(row.Extensions, fixedKVRow{Key: k, Value: string(vb.Extensions[k])})
	}
	// VerifiedBundle.FullyVerified iterates a 3-key map (bundle.go:794), so its
	// error string is deterministic only when at most one claim is not "pass".
	nonPass := 0
	if vb.Claims.GraphClosure != "pass" {
		nonPass++
	}
	if vb.Claims.IntervalCoverage != "pass" {
		nonPass++
	}
	if vb.Claims.PerRecordMembership != "pass" {
		nonPass++
	}
	if nonPass <= 1 {
		if fverr := vb.FullyVerified(); fverr != nil {
			row.FullyVerifiedErr = fverr.Error()
		}
	} else {
		row.FullyVerifiedMultiNonPass = true
	}
	return row
}

func fixedRecordBundle(name string, b store.Bundle, err error, includeJSON bool) fixedBundleCaseRow {
	row := fixedBundleCaseRow{Name: name}
	if err != nil {
		row.Err = fixedNormalizeJSONv2Err(err.Error())
		return row
	}
	row.Digest = b.Digest
	row.AnchorID = b.Anchor.ID
	row.DisclosureID = b.Disclosure.RecordID
	row.DisclosureStatement = string(b.Disclosure.Header.Statement)
	if b.DisclosureEntry != nil {
		row.DisclosureEntryStmt = string(b.DisclosureEntry.Statement)
	}
	row.InlineHeaders = b.InlineHeaders
	if includeJSON {
		row.BundleJSON = string(b.JSON)
	}
	return row
}

func fixedForeignOfBook(t *testing.T, book *store.Book) ([]store.ForeignRecord, []byte, []store.Record) {
	t.Helper()
	ctx := t.Context()
	cp, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	recs, err := book.Query(ctx, store.Filter{FromSeq: 1, ToSeq: cp.Entries})
	require.NoError(t, err)
	out := make([]store.ForeignRecord, len(recs))
	for i, r := range recs {
		sealed, err := book.Sealed(ctx, r.RecordID)
		require.NoError(t, err)
		out[i] = store.ForeignRecord{
			Capsule:  sealed.Capsule,
			Envelope: sealed.Envelope,
			Header:   sealed.Header,
			Payloads: map[string][]byte{},
		}
		for _, d := range r.Header.PayloadCommitments {
			p, err := book.ResolvePayload(ctx, r.RecordID, d)
			require.NoError(t, err)
			out[i].Payloads[d] = p
		}
	}
	return out, cp.Statement, recs
}

func fixedLoadRustMLDSAFixture(t *testing.T) ([]byte, []byte, string, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "rust", "capsule-emit", "tests", "fixtures", "rust_mldsa65_record.json"))
	require.NoError(t, err)
	var fx struct {
		PublicKeyHex string          `json:"public_key_hex"`
		Record       json.RawMessage `json:"record"`
	}
	require.NoError(t, json.Unmarshal(raw, &fx))
	var meta struct {
		CapsuleID string `json:"capsule_id"`
		Signature string `json:"signature"`
	}
	require.NoError(t, json.Unmarshal(fx.Record, &meta))
	envBytes, err := hex.DecodeString(meta.Signature)
	require.NoError(t, err)
	pubKey, err := hex.DecodeString(fx.PublicKeyHex)
	require.NoError(t, err)
	recStr := string(fx.Record)
	idx := strings.Index(recStr, ",\n    \"signature\":")
	require.Greater(t, idx, 0)
	return []byte(recStr[:idx] + "\n  }"), envBytes, meta.CapsuleID, pubKey
}

func TestFixedBytesStoreBundle(t *testing.T) {
	ctx := t.Context()
	var bs fixedBundleSuite
	var vs fixedVerifySuite
	var ds fixedDiffSuite
	var fs fixedForeignSuite

	book, _, signer := fixedOpenBook(t, "book-a", 1, false)

	observed, err := book.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "order-17",
		Payloads:      [][]byte{[]byte(`{"status":"approved"}`)},
	})
	require.NoError(t, err)
	claim, err := book.Append(ctx, store.Entry{
		RecordType:    "claim",
		EpistemicType: store.ProducerClaim,
		SubjectRef:    "order-17",
		Links:         []store.Link{{Type: store.Cites, Target: observed.RecordID}},
	})
	require.NoError(t, err)
	ruling, err := book.Append(ctx, store.Entry{
		RecordType:    "ruling",
		EpistemicType: store.Adjudication,
		SubjectRef:    "order-17",
		Payloads:      [][]byte{[]byte(`{"verdict":"ok"}`)},
		Links: []store.Link{
			{Type: store.Adjudicates, Target: claim.RecordID},
			{Type: store.Cites, Target: observed.RecordID},
		},
	})
	require.NoError(t, err)
	earlierCP, err := book.Checkpoint(ctx)
	require.NoError(t, err)
	other, err := book.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "order-18",
		Payloads:      [][]byte{[]byte(`{"status":"held"}`)},
	})
	require.NoError(t, err)
	missingTarget := strings.Repeat("a", 64)
	missingLink, err := book.Append(ctx, store.Entry{
		RecordType:    "claim",
		EpistemicType: store.ProducerClaim,
		SubjectRef:    "order-19",
		Links:         []store.Link{{Type: store.Cites, Target: missingTarget}},
	})
	require.NoError(t, err)
	conductRec, err := book.Append(ctx, store.Entry{
		RecordType:    store.RecordTypeEvidenceResult,
		EpistemicType: store.Adjudication,
		SubjectRef:    "conduct/private@1",
		Statement:     json.RawMessage(`{"claims":[{"contract_ref":"conduct/private@1","verdict":"pass"}]}`),
	})
	require.NoError(t, err)
	inlinePayload := []byte(`{"order":17}`)
	inlineRec, err := book.AppendCapsule(
		ctx,
		store.Entry{RecordType: "published_capsule", EpistemicType: store.ProducerClaim, SubjectRef: "p"},
		[]artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: inlinePayload, State: artifact.Present}},
		fixedBoundJSONSealer(1, inlinePayload),
	)
	require.NoError(t, err)
	unrevealedBook, _, _ := fixedOpenBook(t, "book-u", 5, false)
	unrevealedRec, err := unrevealedBook.AppendCapsule(
		ctx,
		store.Entry{RecordType: "published_capsule", EpistemicType: store.ProducerClaim, SubjectRef: "u"},
		[]artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: inlinePayload, State: artifact.Present}},
		func(header store.Header, headerJSON []byte) (emit.Result, error) {
			identity, serr := emit.NewEd25519SigningIdentity(fixedSeededKey(5))
			if serr != nil {
				return emit.Result{}, serr
			}
			input := emit.Input{
				ActionID:   "caller-unrevealed",
				ActionType: emit.ActionTypeFYI,
				Operator:   "caller",
				Developer:  "caller",
				Timestamp:  time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC),
				Extensions: []emit.Extension{{Name: store.RecordHeaderMember, Value: headerJSON}},
			}
			return emit.Seal(emit.SealInput{Capsule: input, Payload: json.RawMessage(inlinePayload), AgentOutput: json.RawMessage(`{"hidden":true}`), Identity: identity})
		},
	)
	require.NoError(t, err)

	witnessKey := fixedSeededKey(91)
	witnessPub, ok := witnessKey.Public().(ed25519.PublicKey)
	require.True(t, ok)
	witnessDir := []store.WitnessRow{{
		Name:     "test witness",
		Endpoint: "https://witness.test",
		KeyIDs:   []string{hex.EncodeToString(witnessPub)},
	}}
	goodReceipt := fixedMintWitnessReceipt(t, earlierCP.Statement, witnessKey, time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC))
	cpKey, ok := fixedSeededKey(101).Public().(ed25519.PublicKey)
	require.True(t, ok)
	cpKeyHex := hex.EncodeToString(cpKey)

	// === Suite 1: Valid Book.Bundle cases ===
	bSelected, err := book.Bundle(ctx, store.BundleRequest{Root: ruling.RecordID, Payloads: store.PayloadsSelected})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-selected-closure", bSelected, err, true))

	bAll, err := book.Bundle(ctx, store.BundleRequest{Root: ruling.RecordID, Payloads: store.PayloadsAll})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-all-payloads", bAll, err, false))

	bWithholdAll, err := book.Bundle(ctx, store.BundleRequest{Root: ruling.RecordID, WithholdPayloads: true})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-withhold-payloads", bWithholdAll, err, false))

	bWithholdOne, err := book.Bundle(ctx, store.BundleRequest{Root: ruling.RecordID, Withhold: []string{observed.Header.PayloadCommitments[0]}})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-withhold-specific-digest", bWithholdOne, err, false))

	bSuppressHeader, err := book.Bundle(ctx, store.BundleRequest{Root: claim.RecordID, Suppress: []string{store.HeaderMember}})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-suppress-header", bSuppressHeader, err, false))

	bInclude, err := book.Bundle(ctx, store.BundleRequest{Root: claim.RecordID, Include: []string{other.RecordID}})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-include-extra-record", bInclude, err, false))

	bMissing, err := book.Bundle(ctx, store.BundleRequest{Root: missingLink.RecordID})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-declared-incomplete-missing-target", bMissing, err, false))

	bExtProd, err := book.Bundle(ctx, store.BundleRequest{
		Root:        claim.RecordID,
		ProducerKey: signer.PublicKey(),
		Extensions:  map[string]json.RawMessage{"example/ext": json.RawMessage(`{"k":"v"}`)},
	})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-producer-key-and-extension", bExtProd, err, false))

	bElsewhere, err := book.Bundle(ctx, store.BundleRequest{
		Root:                        claim.RecordID,
		At:                          &earlierCP,
		DisclosureRecordedElsewhere: true,
	})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-at-anchor-disclosure-recorded-elsewhere", bElsewhere, err, false))

	bWitnessed, err := book.Bundle(ctx, store.BundleRequest{
		Root:                        claim.RecordID,
		At:                          &earlierCP,
		DisclosureRecordedElsewhere: true,
		Witnesses:                   []json.RawMessage{goodReceipt},
		WitnessDirectory:            witnessDir,
	})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-with-witness-receipt", bWitnessed, err, true))

	bConductOwner, err := book.Bundle(ctx, store.BundleRequest{
		Root:         conductRec.RecordID,
		ConductPacks: []string{"conduct/private"},
		OwnerCopy:    true,
	})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-conduct-owner-copy", bConductOwner, err, false))

	bInlineSuppressed, err := book.Bundle(ctx, store.BundleRequest{
		Root:     inlineRec.RecordID,
		Suppress: []string{store.HeaderMember},
	})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-inline-header-suppressed-allowed", bInlineSuppressed, err, false))

	purgedBook, _, _ := fixedOpenBook(t, "book-p", 2, false)
	pRec, err := purgedBook.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "s-purged",
		Payloads:      [][]byte{[]byte(`{"secret":"gone"}`)},
	})
	require.NoError(t, err)
	_, err = purgedBook.SetRetention(ctx, pRec.RecordID, store.Deleted, "retention period ended")
	require.NoError(t, err)
	bPurgedSel, err := purgedBook.Bundle(ctx, store.BundleRequest{Root: pRec.RecordID, Payloads: store.PayloadsSelected})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-deleted-payload-under-selected", bPurgedSel, err, false))

	scittBook, _, scittSigner := fixedOpenBook(t, "book-s", 3, true)
	sRec, err := scittBook.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "s-scitt",
		Payloads:      [][]byte{[]byte(`{"mode":"scitt"}`)},
	})
	require.NoError(t, err)
	bSCITT, err := scittBook.Bundle(ctx, store.BundleRequest{Root: sRec.RecordID, ProducerKey: scittSigner.PublicKey()})
	bs.Valid = append(bs.Valid, fixedRecordBundle("valid-scitt-substrate-inclusion", bSCITT, err, true))

	// === Suite 1: Refusals ===
	tooManyReceipts := make([]json.RawMessage, store.MaxReplyReceipts+1)
	for i := range tooManyReceipts {
		tooManyReceipts[i] = goodReceipt
	}
	fakeCP := store.Checkpoint{ID: strings.Repeat("f", 64), LogID: "book-a-log"}
	scittCP, err := scittBook.Checkpoint(ctx)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		bk   *store.Book
		req  store.BundleRequest
	}{
		{"refuse-disclosure-elsewhere-without-at", book, store.BundleRequest{Root: claim.RecordID, DisclosureRecordedElsewhere: true}},
		{"refuse-bad-payloads-mode", book, store.BundleRequest{Root: claim.RecordID, Payloads: store.PayloadsMode("bogus")}},
		{"refuse-payloads-all-with-withhold", book, store.BundleRequest{Root: ruling.RecordID, Payloads: store.PayloadsAll, Withhold: []string{observed.Header.PayloadCommitments[0]}}},
		{"refuse-payloads-all-with-withhold-payloads", book, store.BundleRequest{Root: ruling.RecordID, Payloads: store.PayloadsAll, WithholdPayloads: true}},
		{"refuse-negative-closure-depth", book, store.BundleRequest{Root: claim.RecordID, ClosureDepth: -1}},
		{"refuse-bad-producer-key-size", book, store.BundleRequest{Root: claim.RecordID, ProducerKey: ed25519.PublicKey([]byte("short"))}},
		{"refuse-witness-without-at", book, store.BundleRequest{Root: claim.RecordID, Witnesses: []json.RawMessage{goodReceipt}, WitnessDirectory: witnessDir}},
		{"refuse-too-many-witnesses", book, store.BundleRequest{Root: claim.RecordID, At: &earlierCP, Witnesses: tooManyReceipts, WitnessDirectory: witnessDir}},
		{"refuse-witness-without-directory", book, store.BundleRequest{Root: claim.RecordID, At: &earlierCP, Witnesses: []json.RawMessage{goodReceipt}}},
		{"refuse-witness-malformed-json", book, store.BundleRequest{Root: claim.RecordID, At: &earlierCP, Witnesses: []json.RawMessage{json.RawMessage(`{bad`)}, WitnessDirectory: witnessDir}},
		{"refuse-ineligible-suppress-field", book, store.BundleRequest{Root: claim.RecordID, Suppress: []string{"capsule_id"}}},
		{"refuse-extension-producer-key-reserved", book, store.BundleRequest{Root: claim.RecordID, Extensions: map[string]json.RawMessage{"producer-key/v1": json.RawMessage(`{}`)}}},
		{"refuse-extension-composed-reserved", book, store.BundleRequest{Root: claim.RecordID, Extensions: map[string]json.RawMessage{"composed/v1": json.RawMessage(`{}`)}}},
		{"refuse-extension-invalid-json", book, store.BundleRequest{Root: claim.RecordID, Extensions: map[string]json.RawMessage{"example/bad": json.RawMessage(`{`)}}},
		{"refuse-conduct-pack-with-version", book, store.BundleRequest{Root: claim.RecordID, ConductPacks: []string{"conduct/private@1"}}},
		{"refuse-conduct-pack-without-owner-copy", book, store.BundleRequest{Root: conductRec.RecordID, ConductPacks: []string{"conduct/private"}}},
		{"refuse-root-not-found", book, store.BundleRequest{Root: strings.Repeat("9", 64)}},
		{"refuse-include-not-found", book, store.BundleRequest{Root: claim.RecordID, Include: []string{strings.Repeat("8", 64)}}},
		{"refuse-anchor-not-issued-by-book", book, store.BundleRequest{Root: claim.RecordID, At: &fakeCP}},
		{"refuse-record-not-covered-by-earlier-anchor", book, store.BundleRequest{Root: other.RecordID, At: &earlierCP}},
		{"refuse-inline-header-suppressed-when-refused", book, store.BundleRequest{Root: inlineRec.RecordID, Suppress: []string{store.HeaderMember}, RefuseInlineHeaders: true}},
		{"refuse-payloads-all-deleted-payload", purgedBook, store.BundleRequest{Root: pRec.RecordID, Payloads: store.PayloadsAll}},
		{"refuse-payloads-all-unrevealed-agent-output", unrevealedBook, store.BundleRequest{Root: unrevealedRec.RecordID, Payloads: store.PayloadsAll}},
		{"refuse-scitt-with-witness-receipt", scittBook, store.BundleRequest{Root: sRec.RecordID, At: &scittCP, Witnesses: []json.RawMessage{goodReceipt}, WitnessDirectory: witnessDir}},
	} {
		got, berr := tc.bk.Bundle(ctx, tc.req)
		bs.Refusals = append(bs.Refusals, fixedRecordBundle(tc.name, got, berr, false))
	}

	// === Suite 2: Verify ===
	mldsaBundleData, err := os.ReadFile(filepath.Join("testdata", "mldsa_default_bundle.json"))
	require.NoError(t, err)
	mldsaMetaRaw, err := os.ReadFile(filepath.Join("testdata", "mldsa_default_bundle.meta.json"))
	require.NoError(t, err)
	var mldsaMeta struct {
		PublicKey string `json:"public_key"`
	}
	require.NoError(t, json.Unmarshal(mldsaMetaRaw, &mldsaMeta))
	mldsaPub, err := hex.DecodeString(mldsaMeta.PublicKey)
	require.NoError(t, err)
	wrongMLDSAPub := bytes.Clone(mldsaPub)
	wrongMLDSAPub[0] ^= 0xff

	vbEd, err := store.VerifyBundle(bSelected.JSON)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-ed25519-valid-bundle", vbEd, err))

	vbAnsWit, err := store.VerifyBundleAnswer(bWitnessed.JSON, store.ResponderKeys{Checkpoint: cpKeyHex, Witnesses: witnessDir})
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-ed25519-with-witness-answer", vbAnsWit, err))

	vbAnsUnwit, err := store.VerifyBundleAnswer(bSelected.JSON, store.ResponderKeys{Checkpoint: cpKeyHex, Witnesses: witnessDir})
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-ed25519-unwitnessed-answer", vbAnsUnwit, err))

	vbMLDSABare, err := store.VerifyBundle(mldsaBundleData)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-mldsa-bare-unauthenticated", vbMLDSABare, err))

	vbMLDSAKeyed, err := store.VerifyBundleWithKeys(mldsaBundleData, mldsaPub)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-mldsa-with-caller-key", vbMLDSAKeyed, err))

	vbMLDSAWrong, err := store.VerifyBundleWithKeys(mldsaBundleData, wrongMLDSAPub)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-mldsa-with-wrong-key", vbMLDSAWrong, err))

	vbNoKeys, err := store.VerifyBundleWithKeys(bSelected.JSON)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-with-keys-none-equals-verify", vbNoKeys, err))

	vbSCITT, err := store.VerifyBundle(bSCITT.JSON)
	vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-scitt-inclusion-bundle", vbSCITT, err))

	for _, tc := range []struct {
		name string
		vb   store.VerifiedBundle
	}{
		{"all-pass", store.VerifiedBundle{Claims: store.BundleClaims{GraphClosure: "pass", IntervalCoverage: "pass", PerRecordMembership: "pass"}, Records: []store.PeerRecord{{RecordID: strings.Repeat("1", 64), CapsuleOK: true}}}},
		{"graph-closure-withheld", store.VerifiedBundle{Claims: store.BundleClaims{GraphClosure: "withheld", IntervalCoverage: "pass", PerRecordMembership: "pass"}}},
		{"interval-coverage-unverified", store.VerifiedBundle{Claims: store.BundleClaims{GraphClosure: "pass", IntervalCoverage: "unverified", PerRecordMembership: "pass"}}},
		{"membership-withheld", store.VerifiedBundle{Claims: store.BundleClaims{GraphClosure: "pass", IntervalCoverage: "pass", PerRecordMembership: "withheld"}}},
		{"capsule-not-ok", store.VerifiedBundle{Claims: store.BundleClaims{GraphClosure: "pass", IntervalCoverage: "pass", PerRecordMembership: "pass"}, Records: []store.PeerRecord{{RecordID: strings.Repeat("2", 64), CapsuleOK: false}}}},
	} {
		row := fixedFullyVerifiedRow{Name: tc.name}
		if ferr := tc.vb.FullyVerified(); ferr != nil {
			row.Err = ferr.Error()
		}
		vs.FullyVerified = append(vs.FullyVerified, row)
	}

	for _, tc := range []struct {
		name string
		auth bool
		seq  uint64
	}{
		{"auth-below", true, 1},
		{"auth-first", true, 2},
		{"auth-middle", true, 3},
		{"auth-last", true, 5},
		{"auth-above", true, 6},
		{"unauth-middle", false, 3},
	} {
		vb := store.VerifiedBundle{AnchorAuthenticated: tc.auth, IntervalFirst: 2, IntervalLast: 5}
		vs.Covers = append(vs.Covers, fixedCoversRow{Name: tc.name, Authenticated: tc.auth, First: 2, Last: 5, Seq: tc.seq, Got: vb.Covers(tc.seq)})
	}

	unlistedDir := []store.WitnessRow{{Name: "other", Endpoint: "https://other.test", KeyIDs: witnessDir[0].KeyIDs}}
	deepJSON := bytes.Repeat([]byte("["), store.MaxReplyDepth+2)
	flippedMLDSA := strings.Replace(string(mldsaBundleData), `"signature":"`, `"signature":"ff`, 1)
	require.NotEqual(t, string(mldsaBundleData), flippedMLDSA)
	for _, tc := range []struct {
		name string
		run  func() (store.VerifiedBundle, error)
	}{
		{"answer-missing-checkpoint-key", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleAnswer(bSelected.JSON, store.ResponderKeys{})
		}},
		{"answer-wrong-checkpoint-key", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleAnswer(bSelected.JSON, store.ResponderKeys{Checkpoint: strings.Repeat("0", 64)})
		}},
		{"answer-unlisted-witness", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleAnswer(bWitnessed.JSON, store.ResponderKeys{Checkpoint: cpKeyHex, Witnesses: unlistedDir})
		}},
		{"with-keys-bad-key-size", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleWithKeys(mldsaBundleData, []byte{1, 2, 3})
		}},
		{"with-keys-limit-before-key-size", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleWithKeys(deepJSON, []byte{1, 2, 3})
		}},
		{"verify-limit-max-depth", func() (store.VerifiedBundle, error) { return store.VerifyBundle(deepJSON) }},
		{"verify-not-json-object", func() (store.VerifiedBundle, error) { return store.VerifyBundle([]byte(`[]`)) }},
		{"verify-invalid-json", func() (store.VerifiedBundle, error) { return store.VerifyBundle([]byte(`{`)) }},
		{"verify-flipped-mldsa-record-signature", func() (store.VerifiedBundle, error) {
			return store.VerifyBundleWithKeys([]byte(flippedMLDSA), mldsaPub)
		}},
	} {
		vb, verr := tc.run()
		vs.Refusals = append(vs.Refusals, fixedSummarizeVerified(tc.name, vb, verr))
	}

	baseWire := string(bSelected.JSON)
	obsDigest := observed.Header.PayloadCommitments[0]
	obsB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"status":"approved"}`))
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"wire-missing-bundle-version", strings.Replace(baseWire, `"bundle_version":"2",`, ``, 1)},
		{"wire-missing-root", strings.Replace(baseWire, `"root":"`+ruling.RecordID+`",`, ``, 1)},
		{"wire-missing-records", strings.Replace(baseWire, `"records":[`, `"missing_records":[`, 1)},
		{"wire-missing-disclosures", strings.Replace(baseWire, `"disclosures":{`, `"missing_disclosures":{`, 1)},
		{"wire-extra-top-member", strings.Replace(baseWire, `{`, `{"extra_top":1,`, 1)},
		{"wire-extra-checkpoint-member", strings.Replace(baseWire, `"checkpoint":{`, `"checkpoint":{"extra_cp":1,`, 1)},
		{"wire-missing-checkpoint-log-id", strings.Replace(baseWire, `,"log_id":"book-a-log","mmr_size":`, `,"mmr_size":`, 1)},
		{"wire-mistyped-bundle-version-number", strings.Replace(baseWire, `"bundle_version":"2"`, `"bundle_version":2`, 1)},
		{"wire-mistyped-root-number", strings.Replace(baseWire, `"root":"`+ruling.RecordID+`"`, `"root":123`, 1)},
		{"wire-mistyped-checkpoint-log-id-number", strings.Replace(baseWire, `,"log_id":"book-a-log","mmr_size":`, `,"log_id":123,"mmr_size":`, 1)},
		{"wire-mistyped-checkpoint-log-id-empty", strings.Replace(baseWire, `,"log_id":"book-a-log","mmr_size":`, `,"log_id":"","mmr_size":`, 1)},
		{"wire-mistyped-mmr-size-string", strings.Replace(baseWire, fmt.Sprintf(`"mmr_size":%d`, vbEd.Anchor.MMRSize), fmt.Sprintf(`"mmr_size":"%d"`, vbEd.Anchor.MMRSize), 1)},
		{"wire-mistyped-closure-depth-string", strings.Replace(baseWire, `"closure_depth":2`, `"closure_depth":"2"`, 1)},
		{"wire-mistyped-witnesses-object", strings.Replace(baseWire, `"checkpoint":{`, `"checkpoint":{"witnesses":{},`, 1)},
		{"wire-mistyped-payload-value-number", strings.Replace(baseWire, `"`+obsDigest+`":"`+obsB64+`"`, `"`+obsDigest+`":123`, 1)},
		{"wire-null-root", strings.Replace(baseWire, `"root":"`+ruling.RecordID+`"`, `"root":null`, 1)},
		{"wire-null-checkpoint-log-id", strings.Replace(baseWire, `,"log_id":"book-a-log","mmr_size":`, `,"log_id":null,"mmr_size":`, 1)},
		{"wire-null-checkpoint-witnesses", strings.Replace(baseWire, `"checkpoint":{`, `"checkpoint":{"witnesses":null,`, 1)},
		{"wire-case-variant-duplicate-root", strings.Replace(baseWire, `{`, `{"Root":"`+ruling.RecordID+`",`, 1)},
		{"wire-case-variant-only-checkpoint", strings.Replace(baseWire, `"checkpoint":{`, `"Checkpoint":{`, 1)},
		{"wire-case-variant-only-disclosures", strings.Replace(baseWire, `"disclosures":{`, `"Disclosures":{`, 1)},
		{"wire-bad-payload-base64-mismatch", strings.Replace(baseWire, `"`+obsDigest+`":"`+obsB64+`"`, `"`+obsDigest+`":"AAAA"`, 1)},
		{"wire-checkpoint-log-id-mismatch", strings.Replace(baseWire, `,"log_id":"book-a-log","mmr_size":`, `,"log_id":"wrong-log","mmr_size":`, 1)},
	} {
		require.NotEqual(t, baseWire, tc.raw, "wire mutation %s did not mutate baseWire", tc.name)
		vb, verr := store.VerifyBundle([]byte(tc.raw))
		vs.WireMutations = append(vs.WireMutations, fixedSummarizeVerified(tc.name, vb, verr))
	}

	// === Suite 3: DiffBundles ===
	bClaim, err := book.Bundle(ctx, store.BundleRequest{Root: claim.RecordID, Payloads: store.PayloadsSelected})
	require.NoError(t, err)
	otherLogBook, _, _ := fixedOpenBook(t, "book-b", 4, false)
	otherRec, err := otherLogBook.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "other-1",
	})
	require.NoError(t, err)
	bOtherLog, err := otherLogBook.Bundle(ctx, store.BundleRequest{Root: otherRec.RecordID})
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		hi, lo []byte
	}{
		{"diff-narrower-root", bSelected.JSON, bClaim.JSON},
		{"diff-withhold-payloads", bSelected.JSON, bWithholdAll.JSON},
		{"diff-suppress-header", bClaim.JSON, bSuppressHeader.JSON},
		{"diff-identical-level", bClaim.JSON, bClaim.JSON},
		{"diff-non-subset-extra", bClaim.JSON, bSelected.JSON},
		{"refuse-higher-invalid-json", []byte(`{`), bClaim.JSON},
		{"refuse-lower-invalid-json", bClaim.JSON, []byte(`{`)},
		{"refuse-different-logs", bClaim.JSON, bOtherLog.JSON},
		{"refuse-unauthenticated-anchor", bClaim.JSON, bSCITT.JSON},
	} {
		d, derr := store.DiffBundles(tc.hi, tc.lo)
		row := fixedDiffCaseRow{Name: tc.name}
		if derr != nil {
			row.Err = derr.Error()
		} else {
			row.DroppedRecords = d.DroppedRecords
			row.DroppedPayloads = d.DroppedPayloads
			row.Extra = d.Extra
			row.Subset = d.Subset()
			row.Empty = d.Empty()
		}
		ds.Cases = append(ds.Cases, row)
	}

	// === Suite 4: ForeignBundle & ForeignBundleWithKeys ===
	fBook, _, _ := fixedOpenBook(t, "foreign", 7, false)
	_, err = fBook.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "f-1",
		Payloads:      [][]byte{[]byte(`{"f":1}`)},
	})
	require.NoError(t, err)
	_, err = fBook.Append(ctx, store.Entry{
		RecordType:    "observation",
		EpistemicType: store.ObservedEvent,
		SubjectRef:    "f-2",
		Payloads:      [][]byte{[]byte(`{"f":2}`)},
	})
	require.NoError(t, err)
	fRecs, fStmt, fBookRecs := fixedForeignOfBook(t, fBook)
	fRoot := fBookRecs[0].RecordID

	fEdBytes, err := store.ForeignBundle(ctx, fStmt, fRecs, fRoot)
	fRow := fixedForeignCaseRow{Name: "valid-ed25519-foreign-bundle"}
	if err != nil {
		fRow.Err = err.Error()
	} else {
		fRow.BundleJSON = string(fEdBytes)
		fRow.Digest = fixedSHA256Hex(fEdBytes)
	}
	fs.Valid = append(fs.Valid, fRow)

	rustCap, rustEnv, rustID, rustPub := fixedLoadRustMLDSAFixture(t)
	mlSub, err := store.OpenCLL(filepath.Join(t.TempDir(), "mldsa-foreign.jsonl"), "foreign-mldsa-log", fixedSeededKey(117))
	require.NoError(t, err)
	t.Cleanup(func() { _ = mlSub.Release() })
	t0 := time.Date(2026, 9, 26, 12, 0, 1, 0, time.UTC)
	_, err = mlSub.Append(ctx, fRoot, t0)
	require.NoError(t, err)
	_, err = mlSub.Append(ctx, rustID, t0.Add(time.Second))
	require.NoError(t, err)
	mlCP, err := mlSub.Checkpoint(ctx, t0.Add(2*time.Second))
	require.NoError(t, err)
	mlRecords := []store.ForeignRecord{fRecs[0], {Capsule: rustCap, Envelope: rustEnv}}
	rustKey := cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65, Pub: rustPub}
	wrongRustPub := bytes.Clone(rustPub)
	wrongRustPub[0] ^= 0xff
	wrongRustKey := cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65, Pub: wrongRustPub}

	mlBytes, err := store.ForeignBundleWithKeys(ctx, mlCP.Statement, mlRecords, fRoot, []cosekey.Key{rustKey})
	mlRow := fixedForeignCaseRow{Name: "valid-mldsa65-foreign-bundle-with-keys"}
	if err != nil {
		mlRow.Err = err.Error()
	} else {
		mlRow.BundleJSON = string(mlBytes)
		mlRow.Digest = fixedSHA256Hex(mlBytes)
	}
	fs.Valid = append(fs.Valid, mlRow)

	if err == nil {
		vbUntrusted, uerr := store.VerifyBundle(mlBytes)
		vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-foreign-mldsa65-untrusted-carried-key", vbUntrusted, uerr))
		vbTrusted, terr := store.VerifyBundleWithKeys(mlBytes, rustPub)
		vs.Valid = append(vs.Valid, fixedSummarizeVerified("verify-foreign-mldsa65-trusted-caller-key", vbTrusted, terr))
	}

	noPayload := slices.Clone(fRecs)
	noPayload[0].Payloads = nil
	badPayload := slices.Clone(fRecs)
	badPayload[0].Payloads = map[string][]byte{fBookRecs[0].Header.PayloadCommitments[0]: []byte(`{"tampered":true}`)}
	badCapJSON := slices.Clone(fRecs)
	badCapJSON[0].Capsule = []byte(`{not-json`)
	badCapID := slices.Clone(fRecs)
	badCapID[0].Capsule = []byte(`{"capsule_id":"not-hex"}`)
	numCapID := slices.Clone(fRecs)
	numCapID[0].Capsule = []byte(`{"capsule_id":123}`)

	hdrStr := string(fRecs[0].Header)
	withMutatedHeader := func(mut string) []store.ForeignRecord {
		require.NotEqual(t, hdrStr, mut)
		cp := slices.Clone(fRecs)
		cp[0].Header = []byte(mut)
		return cp
	}
	hdrExtra := withMutatedHeader(strings.Replace(hdrStr, `{`, `{"extra_hdr":1,`, 1))
	hdrSeqStr := withMutatedHeader(strings.Replace(hdrStr, `"seq":1`, `"seq":"1"`, 1))
	hdrNullBook := withMutatedHeader(strings.Replace(hdrStr, `"book_id":"foreign"`, `"book_id":null`, 1))
	hdrCaseBook := withMutatedHeader(strings.Replace(hdrStr, `"book_id"`, `"Book_ID"`, 1))

	for _, tc := range []struct {
		name string
		run  func() ([]byte, error)
	}{
		{"refuse-fewer-records-than-checkpoint", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, fRecs[:1], fRoot) }},
		{"refuse-records-out-of-order", func() ([]byte, error) {
			return store.ForeignBundle(ctx, fStmt, []store.ForeignRecord{fRecs[1], fRecs[0]}, fRoot)
		}},
		{"refuse-duplicate-record", func() ([]byte, error) {
			return store.ForeignBundle(ctx, fStmt, []store.ForeignRecord{fRecs[0], fRecs[0]}, fRoot)
		}},
		{"refuse-root-not-in-records", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, fRecs, strings.Repeat("0", 64)) }},
		{"refuse-missing-root-payload", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, noPayload, fRoot) }},
		{"refuse-corrupt-root-payload-digest", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, badPayload, fRoot) }},
		{"refuse-bad-checkpoint-bytes", func() ([]byte, error) { return store.ForeignBundle(ctx, []byte("not-a-checkpoint"), fRecs, fRoot) }},
		{"refuse-record-capsule-not-json", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, badCapJSON, fRoot) }},
		{"refuse-record-capsule-id-not-hex", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, badCapID, fRoot) }},
		{"refuse-record-capsule-id-number", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, numCapID, fRoot) }},
		{"refuse-root-header-extra-member", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, hdrExtra, fRoot) }},
		{"refuse-root-header-mistyped-seq-string", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, hdrSeqStr, fRoot) }},
		{"refuse-root-header-null-book-id", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, hdrNullBook, fRoot) }},
		{"refuse-root-header-case-variant-book-id", func() ([]byte, error) { return store.ForeignBundle(ctx, fStmt, hdrCaseBook, fRoot) }},
		{"refuse-mldsa-without-keys", func() ([]byte, error) { return store.ForeignBundle(ctx, mlCP.Statement, mlRecords, fRoot) }},
		{"refuse-mldsa-with-wrong-key", func() ([]byte, error) {
			return store.ForeignBundleWithKeys(ctx, mlCP.Statement, mlRecords, fRoot, []cosekey.Key{wrongRustKey})
		}},
	} {
		out, ferr := tc.run()
		row := fixedForeignCaseRow{Name: tc.name}
		if ferr != nil {
			row.Err = fixedNormalizeJSONv2Err(ferr.Error())
		} else {
			row.Digest = fixedSHA256Hex(out)
		}
		fs.Refusals = append(fs.Refusals, row)
	}

	compareFile := func(name string, gotVal any) {
		t.Helper()
		got, merr := json.MarshalIndent(gotVal, "", "  ")
		require.NoError(t, merr)
		got = append(got, '\n')
		wantPath := filepath.Join("fixedbytes", "testdata", name)
		want, rerr := os.ReadFile(wantPath)
		require.NoError(t, rerr)
		require.Equal(t, string(want), string(got), "go/store bundle fixed bytes differ from %s", wantPath)
	}

	compareFile("bundle.json", bs)
	compareFile("verify.json", vs)
	compareFile("diff.json", ds)
	compareFile("foreign.json", fs)
}
