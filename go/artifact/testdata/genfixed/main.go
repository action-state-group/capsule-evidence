// SPDX-License-Identifier: Apache-2.0

// Standalone expected-bytes generator for go/artifact fixed-bytes tests.
// Run against an archived copy of the go/v0.19.0 tag:
//
//	mkdir -p /tmp/ce-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ce-v0190
//	go run ./artifact/testdata/genfixed <out-dir>
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
)

type storedClassRow struct {
	Input  string `json:"input"`
	Class  string `json:"class"`
	IsZero bool   `json:"is_zero"`
}

type classUnmarshalRow struct {
	Name   string `json:"name"`
	Class  string `json:"class,omitempty"`
	IsZero bool   `json:"is_zero,omitempty"`
	Err    string `json:"err,omitempty"`
}

type configRow struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Err       string `json:"err,omitempty"`
}

type prepareRow struct {
	Name       string `json:"name"`
	RecordJSON string `json:"record_json,omitempty"`
	Checksum   string `json:"checksum,omitempty"`
	Err        string `json:"err,omitempty"`
}

type checksumRow struct {
	Name     string `json:"name"`
	Checksum string `json:"checksum,omitempty"`
	Err      string `json:"err,omitempty"`
}

type verifiedArtifactRow struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Bound    bool   `json:"bound"`
	Verified bool   `json:"verified"`
}

type verifyRow struct {
	Name      string                `json:"name"`
	Artifacts []verifiedArtifactRow `json:"artifacts,omitempty"`
	Err       string                `json:"err,omitempty"`
}

type wireRecordRow struct {
	Name         string `json:"name"`
	UnmarshalErr string `json:"unmarshal_err,omitempty"`
	PrepareErr   string `json:"prepare_err,omitempty"`
	VerifyErr    string `json:"verify_err,omitempty"`
	Checksum     string `json:"checksum,omitempty"`
}

type configVerifyRow struct {
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

type artifactSuite struct {
	StoredClass    []storedClassRow    `json:"stored_class"`
	ClassUnmarshal []classUnmarshalRow `json:"class_unmarshal"`
	NewConfig      []configRow         `json:"new_config"`
	ConfigVerify   []configVerifyRow   `json:"config_verify"`
	Prepare        []prepareRow        `json:"prepare"`
	Checksums      []checksumRow       `json:"checksums"`
	Verify         []verifyRow         `json:"verify"`
	WireRecords    []wireRecordRow     `json:"wire_records"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// normalizeJSONv2Err canonicalizes Go's encoding/json/v2 Hyrum-proofed modal
// verb ("json: unable to " vs "json: cannot ", picked once per process via
// map iteration in encoding/json/v2/errors.go) so generated expected bytes are
// deterministic across runs.
func normalizeJSONv2Err(s string) string {
	return strings.ReplaceAll(s, "json: unable to ", "json: cannot ")
}

func sortedVerified(m map[string]artifact.ArtifactVerification) []verifiedArtifactRow {
	var names []string
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]verifiedArtifactRow, 0, len(names))
	for _, k := range names {
		v := m[k]
		out = append(out, verifiedArtifactRow{
			Name:     k,
			State:    string(v.State),
			Bound:    v.Bound,
			Verified: v.Verified,
		})
	}
	return out
}

func buildSignedEd25519(seedByte byte) (artifact.Record, ed25519.PublicKey, error) {
	// TEST-ONLY deterministic 32-byte Ed25519 seed.
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, 32))
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return artifact.Record{}, nil, fmt.Errorf("unexpected public key type")
	}
	id, err := emit.NewEd25519SigningIdentity(priv)
	if err != nil {
		return artifact.Record{}, nil, err
	}
	payload := []byte(`{"action":"check","amount":1500}`)
	output := []byte(`{"decision":"proceed"}`)
	req := []byte(`{"target":"ledger"}`)
	resp := []byte(`{"ok":true}`)
	reqDig, err := emit.DigestJSON(json.RawMessage(req))
	if err != nil {
		return artifact.Record{}, nil, err
	}
	respDig, err := emit.DigestJSON(json.RawMessage(resp))
	if err != nil {
		return artifact.Record{}, nil, err
	}
	disp := emit.DecisionAccept
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:   "fixed-act-1",
			ActionType: emit.ActionTypeDecide,
			Operator:   "test-operator.example",
			Developer:  "test-dev@1",
			Timestamp:  time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC),
			Disposition: &emit.Disposition{
				Decision:      disp,
				Approver:      emit.ApproverHuman,
				HumanDisposed: true,
				VerdictClass:  emit.VerdictExecuted,
			},
			Effect: &emit.Effect{
				Type:                 "ledger.write",
				Status:               emit.EffectConfirmed,
				IrreversibilityClass: emit.IrreversibilityTwoWay,
				EffectAttestation:    emit.AttestationRuntimeClaimed,
				RequestDigest:        reqDig,
				ResponseDigest:       respDig,
			},
		},
		Payload:     json.RawMessage(payload),
		AgentOutput: json.RawMessage(output),
		Identity:    id,
	})
	if err != nil {
		return artifact.Record{}, nil, err
	}
	rec := artifact.Record{
		CapsuleID:        sealed.CapsuleID,
		Capsule:          sealed.Payload,
		ProducerEnvelope: sealed.Envelope,
		Artifacts: []artifact.Artifact{
			{Name: "payload", Binding: artifact.PayloadDigest, Content: payload, State: artifact.Present},
			{Name: "agent_output", Binding: artifact.AgentOutputDigest, Content: output, State: artifact.Present},
			{Name: "effect_req", Binding: artifact.EffectRequestDigest, Content: req, State: artifact.Present},
			{Name: "effect_resp", Binding: artifact.EffectResponseDigest, Content: resp, State: artifact.Present},
			{Name: "note", Content: []byte("unbound test note"), State: artifact.Present},
		},
	}
	return rec, pub, nil
}

func mutatePadding(base artifact.Record, bodyJSON []byte) (artifact.Record, error) {
	cid, err := emit.DigestJSON(json.RawMessage(bodyJSON))
	if err != nil {
		return artifact.Record{}, err
	}
	full := strings.Replace(string(bodyJSON), `{`, `{"capsule_id":"`+cid+`",`, 1)
	return artifact.Record{CapsuleID: cid, Capsule: []byte(full), ProducerEnvelope: base.ProducerEnvelope}, nil
}

func computeSuite(rustFixturePath string) (artifactSuite, error) {
	var s artifactSuite

	// 1. StoredClass & Class.IsZero
	for _, in := range []string{"capsule", "unsigned_capsule", "entry", "", "custom"} {
		c := artifact.StoredClass(in)
		s.StoredClass = append(s.StoredClass, storedClassRow{Input: in, Class: string(c), IsZero: c.IsZero()})
	}

	// 2. Class.UnmarshalJSON (valid + mistyped/null/empty/invalid)
	for _, tc := range []struct{ name, raw string }{
		{"capsule", `"capsule"`},
		{"unsigned-capsule", `"unsigned_capsule"`},
		{"entry", `"entry"`},
		{"empty-string", `""`},
		{"unknown-string", `"other"`},
		{"null", `null`},
		{"number", `1`},
		{"bool", `true`},
		{"object", `{}`},
		{"array", `[]`},
		{"invalid-json", `{`},
	} {
		var c artifact.Class
		err := jsonv2.Unmarshal([]byte(tc.raw), &c)
		row := classUnmarshalRow{Name: tc.name}
		if err != nil {
			row.Err = normalizeJSONv2Err(err.Error())
		} else {
			row.Class = string(c)
			row.IsZero = c.IsZero()
		}
		s.ClassUnmarshal = append(s.ClassUnmarshal, row)
	}

	// 3. NewConfig & Options
	rec, pub, err := buildSignedEd25519(0x31)
	if err != nil {
		return s, err
	}
	_, otherPub, err := buildSignedEd25519(0x32)
	if err != nil {
		return s, err
	}
	var rustMLDSA struct {
		PublicKeyHex string          `json:"public_key_hex"`
		Record       json.RawMessage `json:"record"`
	}
	rawRust, err := os.ReadFile(rustFixturePath)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(rawRust, &rustMLDSA); err != nil {
		return s, err
	}
	var rustMeta struct {
		CapsuleID string `json:"capsule_id"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(rustMLDSA.Record, &rustMeta); err != nil {
		return s, err
	}
	mldsaEnv, err := hex.DecodeString(rustMeta.Signature)
	if err != nil {
		return s, err
	}
	mldsaBase := artifact.Record{
		CapsuleID:        rustMeta.CapsuleID,
		Capsule:          []byte(rustMLDSA.Record),
		ProducerEnvelope: mldsaEnv,
	}
	mldsaPub, err := hex.DecodeString(rustMLDSA.PublicKeyHex)
	if err != nil {
		return s, err
	}
	wrongMLDSAPub := bytes.Clone(mldsaPub)
	wrongMLDSAPub[0] ^= 0xff

	for _, tc := range []struct {
		name    string
		ns      string
		trusted []ed25519.PublicKey
		opts    []artifact.Option
	}{
		{"valid-ed25519", "ns-1", []ed25519.PublicKey{pub}, nil},
		{"valid-any-signer-and-admit", "ns.2_a", nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry), artifact.MaxRecordBytes(1024)}},
		{"valid-mldsa-trust-only", "ns-3", nil, []artifact.Option{artifact.TrustMLDSA(mldsaPub), artifact.ResolveStoredKeys()}},
		{"refuse-bad-namespace-empty", "", []ed25519.PublicKey{pub}, nil},
		{"refuse-bad-namespace-leading-dash", "-bad", []ed25519.PublicKey{pub}, nil},
		{"refuse-no-trusted-keys", "ns-1", nil, nil},
		{"refuse-bad-ed25519-key-size", "ns-1", []ed25519.PublicKey{[]byte("short")}, nil},
		{"refuse-any-signer-with-trusted", "ns-1", []ed25519.PublicKey{pub}, []artifact.Option{artifact.AnySigner()}},
		{"refuse-any-signer-with-mldsa", "ns-1", nil, []artifact.Option{artifact.AnySigner(), artifact.TrustMLDSA(mldsaPub)}},
		{"refuse-bad-mldsa-key-size", "ns-1", nil, []artifact.Option{artifact.TrustMLDSA([]byte("short"))}},
		{"refuse-bad-resolve-key-size", "ns-1", nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveKeys([]byte("short"))}},
		{"refuse-nil-option", "ns-1", nil, []artifact.Option{nil}},
		{"refuse-admit-capsule-class", "ns-1", []ed25519.PublicKey{pub}, []artifact.Option{artifact.Admit(artifact.ClassCapsule)}},
		{"refuse-admit-unknown-class", "ns-1", []ed25519.PublicKey{pub}, []artifact.Option{artifact.Admit(artifact.Class("other"))}},
		{"refuse-max-bytes-zero", "ns-1", []ed25519.PublicKey{pub}, []artifact.Option{artifact.MaxRecordBytes(0)}},
		{"refuse-max-bytes-over-ceiling", "ns-1", []ed25519.PublicKey{pub}, []artifact.Option{artifact.MaxRecordBytes(artifact.MaxRecordBytesCeiling + 1)}},
	} {
		cfg, cerr := artifact.NewConfig(tc.ns, tc.trusted, tc.opts...)
		row := configRow{Name: tc.name}
		if cerr != nil {
			row.Err = cerr.Error()
		} else {
			row.Namespace = cfg.Namespace()
		}
		s.NewConfig = append(s.NewConfig, row)
	}

	// 4. Prepare & Config.Prepare
	cfgAll, err := artifact.NewConfig("ns-1", []ed25519.PublicKey{pub}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
	if err != nil {
		return s, err
	}
	cfgSmall, err := artifact.NewConfig("ns-1", []ed25519.PublicKey{pub}, artifact.MaxRecordBytes(16))
	if err != nil {
		return s, err
	}
	cfgStrict, err := artifact.NewConfig("ns-1", []ed25519.PublicKey{pub})
	if err != nil {
		return s, err
	}

	unsignedRec := artifact.Record{
		CapsuleID: rec.CapsuleID,
		Class:     artifact.ClassUnsignedCapsule,
		Capsule:   rec.Capsule,
		Artifacts: []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: rec.Artifacts[0].Content, State: artifact.Present}},
	}
	entryRec := artifact.Record{
		CapsuleID: strings.Repeat("e", 64),
		Class:     artifact.ClassEntry,
		Capsule:   []byte{0xff, 0x00, 0xfe, 0x01},
	}
	tooMany := make([]artifact.Artifact, 65)
	for i := range tooMany {
		tooMany[i] = artifact.Artifact{Name: fmt.Sprintf("a-%d", i), State: artifact.NeverRetained}
	}
	purgedIn := rec
	purgedIn.Artifacts = []artifact.Artifact{{Name: "payload", State: artifact.Purged, ContentSHA256: strings.Repeat("a", 64)}}
	corruptSHA := rec
	corruptSHA.Artifacts = []artifact.Artifact{{Name: "payload", Content: []byte(`{}`), State: artifact.Present, ContentSHA256: strings.Repeat("0", 64)}}
	loneSurrogate := artifact.Record{CapsuleID: strings.Repeat("a", 64), Capsule: []byte(`{"x":"\ud800"}`)}
	hugeEnv := artifact.Record{CapsuleID: strings.Repeat("a", 64), Capsule: []byte(`{}`), ProducerEnvelope: bytes.Repeat([]byte{'x'}, 65536)}
	explicitCapsule := rec
	explicitCapsule.Class = artifact.ClassCapsule

	for _, tc := range []struct {
		name string
		run  func() (artifact.Record, error)
	}{
		{"prepare-valid-capsule-normalized", func() (artifact.Record, error) { return artifact.Prepare(explicitCapsule) }},
		{"prepare-valid-entry-opaque-non-utf8", func() (artifact.Record, error) { return artifact.Prepare(entryRec) }},
		{"prepare-refuse-purged-state", func() (artifact.Record, error) { return artifact.Prepare(purgedIn) }},
		{"prepare-refuse-corrupt-sha256", func() (artifact.Record, error) { return artifact.Prepare(corruptSHA) }},
		{"prepare-refuse-lone-surrogate", func() (artifact.Record, error) { return artifact.Prepare(loneSurrogate) }},
		{"prepare-refuse-too-many-artifacts", func() (artifact.Record, error) {
			return artifact.Prepare(artifact.Record{CapsuleID: strings.Repeat("a", 64), Capsule: []byte(`{}`), Artifacts: tooMany})
		}},
		{"prepare-refuse-envelope-too-large", func() (artifact.Record, error) { return artifact.Prepare(hugeEnv) }},
		{"config-prepare-valid-capsule", func() (artifact.Record, error) { return cfgAll.Prepare(rec) }},
		{"config-prepare-valid-unsigned", func() (artifact.Record, error) { return cfgAll.Prepare(unsignedRec) }},
		{"config-prepare-valid-entry", func() (artifact.Record, error) { return cfgAll.Prepare(entryRec) }},
		{"config-prepare-refuse-unadmitted-entry", func() (artifact.Record, error) { return cfgStrict.Prepare(entryRec) }},
		{"config-prepare-refuse-exceeds-max-bytes", func() (artifact.Record, error) { return cfgSmall.Prepare(rec) }},
		{"config-prepare-refuse-unknown-class", func() (artifact.Record, error) {
			bad := entryRec
			bad.Class = artifact.Class("mystery")
			return cfgAll.Prepare(bad)
		}},
	} {
		got, perr := tc.run()
		row := prepareRow{Name: tc.name}
		if perr != nil {
			row.Err = perr.Error()
		} else {
			raw, err := jsonv2.Marshal(got)
			if err != nil {
				return s, err
			}
			sum, err := got.StorageChecksum()
			if err != nil {
				return s, err
			}
			row.RecordJSON = string(raw)
			row.Checksum = sum
		}
		s.Prepare = append(s.Prepare, row)
	}

	// 5. StorageChecksum invariants (present vs purged, reordered, empty vs nil artifacts, classes)
	prepRec, err := artifact.Prepare(rec)
	if err != nil {
		return s, err
	}
	cfgOther, err := artifact.NewConfig("ns-other", []ed25519.PublicKey{otherPub})
	if err != nil {
		return s, err
	}
	for _, tc := range []struct {
		name string
		cfg  artifact.Config
		rec  artifact.Record
	}{
		{"valid-capsule", cfgStrict, prepRec},
		{"valid-unsigned-admitted", cfgAll, unsignedRec},
		{"valid-entry-admitted", cfgAll, entryRec},
		{"refuse-unadmitted-entry", cfgStrict, entryRec},
		{"refuse-untrusted-signer", cfgOther, prepRec},
	} {
		row := configVerifyRow{Name: tc.name}
		if verr := tc.cfg.Verify(tc.rec); verr != nil {
			row.Err = verr.Error()
		}
		s.ConfigVerify = append(s.ConfigVerify, row)
	}
	purgedEquiv := prepRec
	purgedEquiv.Artifacts = slices.Clone(prepRec.Artifacts)
	for i := range purgedEquiv.Artifacts {
		purgedEquiv.Artifacts[i].Content = nil
		purgedEquiv.Artifacts[i].State = artifact.Purged
	}
	reordered := prepRec
	reordered.Artifacts = slices.Clone(prepRec.Artifacts)
	slices.Reverse(reordered.Artifacts)
	nilArts := artifact.Record{CapsuleID: strings.Repeat("a", 64), Capsule: []byte(`{}`)}
	emptyArts := artifact.Record{CapsuleID: strings.Repeat("a", 64), Capsule: []byte(`{}`), Artifacts: []artifact.Artifact{}}

	for _, tc := range []struct {
		name string
		rec  artifact.Record
	}{
		{"prepared-capsule", prepRec},
		{"purged-capsule-same-checksum", purgedEquiv},
		{"reordered-artifacts-same-checksum", reordered},
		{"nil-artifacts", nilArts},
		{"empty-artifacts-same-as-nil", emptyArts},
		{"unsigned-capsule", unsignedRec},
		{"entry", entryRec},
	} {
		sum, cerr := tc.rec.StorageChecksum()
		row := checksumRow{Name: tc.name, Checksum: sum}
		if cerr != nil {
			row.Err = cerr.Error()
		}
		s.Checksums = append(s.Checksums, row)
	}

	// 6. Verify (Ed25519, ML-DSA, padding, classes, all refusal paths)
	vecs, err := artifacttest.Load()
	if err != nil {
		return s, err
	}
	padPubRaw, err := hex.DecodeString(vecs.Keys["trusted"])
	if err != nil {
		return s, err
	}
	padPub := ed25519.PublicKey(padPubRaw)
	padRec := vecs.Records["padding"]
	padExtra, err := mutatePadding(padRec, []byte(`{"epistemic_type":"producer_claim","extra":1,"record_type":"padding","store_nonce":"`+strings.Repeat("f", 64)+`"}`))
	if err != nil {
		return s, err
	}
	padBadEpistemic, err := mutatePadding(padRec, []byte(`{"epistemic_type":"other","record_type":"padding","store_nonce":"`+strings.Repeat("f", 64)+`"}`))
	if err != nil {
		return s, err
	}
	padNumNonce, err := mutatePadding(padRec, []byte(`{"epistemic_type":"producer_claim","record_type":"padding","store_nonce":123}`))
	if err != nil {
		return s, err
	}
	padNullNonce, err := mutatePadding(padRec, []byte(`{"epistemic_type":"producer_claim","record_type":"padding","store_nonce":null}`))
	if err != nil {
		return s, err
	}
	padCaseNonce, err := mutatePadding(padRec, []byte(`{"epistemic_type":"producer_claim","record_type":"padding","Store_Nonce":"`+strings.Repeat("f", 64)+`"}`))
	if err != nil {
		return s, err
	}

	mldsaStored := mldsaBase
	mldsaStored.Artifacts = []artifact.Artifact{{
		Name: "producer_public_key", Content: mldsaPub, State: artifact.Present, ContentSHA256: sha256Hex(mldsaPub),
	}}
	mldsaPurgedKey := mldsaBase
	mldsaPurgedKey.Artifacts = []artifact.Artifact{{
		Name: "producer_public_key", State: artifact.Purged, ContentSHA256: sha256Hex(mldsaPub),
	}}
	mldsaNeverKey := mldsaBase
	mldsaNeverKey.Artifacts = []artifact.Artifact{{
		Name: "producer_public_key", State: artifact.NeverRetained,
	}}
	mldsaWrongKey := mldsaBase
	mldsaWrongKey.Artifacts = []artifact.Artifact{{
		Name: "producer_public_key", Content: wrongMLDSAPub, State: artifact.Present, ContentSHA256: sha256Hex(wrongMLDSAPub),
	}}

	mixRetention := prepRec
	mixRetention.Artifacts = []artifact.Artifact{
		prepRec.Artifacts[0],
		{Name: "agent_output", Binding: artifact.AgentOutputDigest, State: artifact.Purged, ContentSHA256: sha256Hex(rec.Artifacts[1].Content)},
		{Name: "effect_req", Binding: artifact.EffectRequestDigest, State: artifact.NeverRetained},
		prepRec.Artifacts[4],
	}

	cloneWith := func(base artifact.Record, edit func(*artifact.Record)) artifact.Record {
		cp := base
		cp.Artifacts = slices.Clone(base.Artifacts)
		edit(&cp)
		return cp
	}

	verifyCases := []struct {
		name    string
		rec     artifact.Record
		trusted []ed25519.PublicKey
		opts    []artifact.Option
	}{
		{"valid-ed25519-all-bindings", prepRec, []ed25519.PublicKey{pub}, nil},
		{"valid-ed25519-mixed-retention", mixRetention, []ed25519.PublicKey{pub}, nil},
		{"valid-ed25519-any-signer", prepRec, nil, []artifact.Option{artifact.AnySigner()}},
		{"valid-mldsa65-trusted", mldsaBase, nil, []artifact.Option{artifact.TrustMLDSA(mldsaPub)}},
		{"valid-mldsa65-any-signer-resolve-keys", mldsaBase, nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveKeys(mldsaPub)}},
		{"valid-mldsa65-resolve-stored-key", mldsaStored, nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveStoredKeys()}},
		{"valid-padding", padRec, []ed25519.PublicKey{padPub}, nil},
		{"valid-unsigned-capsule", unsignedRec, nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule)}},
		{"valid-entry", entryRec, nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassEntry)}},
		{"refuse-untrusted-ed25519", prepRec, []ed25519.PublicKey{otherPub}, nil},
		{"refuse-mldsa-unresolvable-purged-key", mldsaPurgedKey, nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveStoredKeys()}},
		{"refuse-mldsa-unresolvable-never-retained-key", mldsaNeverKey, nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveStoredKeys()}},
		{"refuse-mldsa-wrong-stored-key", mldsaWrongKey, nil, []artifact.Option{artifact.AnySigner(), artifact.ResolveStoredKeys(), artifact.ResolveKeys(mldsaPub)}},
		{"refuse-bad-capsule-id", cloneWith(prepRec, func(r *artifact.Record) { r.CapsuleID = "BAD" }), []ed25519.PublicKey{pub}, nil},
		{"refuse-unsigned-with-envelope", cloneWith(unsignedRec, func(r *artifact.Record) { r.ProducerEnvelope = []byte{1} }), nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule)}},
		{"refuse-entry-with-artifact", cloneWith(entryRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.NeverRetained}}
		}), nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassEntry)}},
		{"refuse-bad-artifact-name", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "-bad", State: artifact.NeverRetained}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-duplicate-artifact-name", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "dup", State: artifact.NeverRetained}, {Name: "dup", State: artifact.NeverRetained}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-present-missing-content", cloneWith(prepRec, func(r *artifact.Record) { r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.Present}} }), []ed25519.PublicKey{pub}, nil},
		{"refuse-present-corrupt-sha256", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "note", Content: []byte("hi"), State: artifact.Present, ContentSHA256: strings.Repeat("0", 64)}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-digest-mismatch", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "payload", Binding: artifact.PayloadDigest, Content: []byte(`{"tampered":true}`), State: artifact.Present}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-unsupported-digest-field", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "x", Binding: artifact.DigestField("other.field"), Content: []byte(`{}`), State: artifact.Present}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-invalid-purge-tombstone-content", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.Purged, Content: []byte("x"), ContentSHA256: strings.Repeat("a", 64)}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-invalid-purge-tombstone-sha", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.Purged, ContentSHA256: "short"}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-never-retained-with-content", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.NeverRetained, Content: []byte("x")}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-unknown-retention-state", cloneWith(prepRec, func(r *artifact.Record) {
			r.Artifacts = []artifact.Artifact{{Name: "a", State: artifact.RetentionState("lost")}}
		}), []ed25519.PublicKey{pub}, nil},
		{"refuse-padding-extra-member", padExtra, []ed25519.PublicKey{padPub}, nil},
		{"refuse-padding-bad-epistemic", padBadEpistemic, []ed25519.PublicKey{padPub}, nil},
		{"refuse-padding-mistyped-nonce-number", padNumNonce, []ed25519.PublicKey{padPub}, nil},
		{"refuse-padding-null-nonce", padNullNonce, []ed25519.PublicKey{padPub}, nil},
		{"refuse-padding-case-variant-nonce", padCaseNonce, []ed25519.PublicKey{padPub}, nil},
		{"refuse-unsigned-with-producer-public-key", cloneWith(unsignedRec, func(r *artifact.Record) {
			r.Artifacts = append(r.Artifacts, artifact.Artifact{Name: "producer_public_key", Content: mldsaPub, State: artifact.Present})
		}), nil, []artifact.Option{artifact.AnySigner(), artifact.Admit(artifact.ClassUnsignedCapsule), artifact.ResolveStoredKeys()}},
	}
	for _, tc := range verifyCases {
		got, verr := artifact.Verify(tc.rec, tc.trusted, tc.opts...)
		row := verifyRow{Name: tc.name}
		if verr != nil {
			row.Err = verr.Error()
		} else {
			row.Artifacts = sortedVerified(got)
		}
		s.Verify = append(s.Verify, row)
	}

	// 7. Wire JSON decode of artifact.Record (missing/extra/mistyped/null/case-variant)
	validWireBytes, err := jsonv2.Marshal(prepRec)
	if err != nil {
		return s, err
	}
	validWire := string(validWireBytes)
	for i, tc := range []struct{ name, raw string }{
		{"valid-wire-record", validWire},
		{"missing-capsule-id", strings.Replace(validWire, `"capsule_id":"`+prepRec.CapsuleID+`",`, ``, 1)},
		{"missing-capsule", strings.Replace(validWire, `"capsule":"`, `"other_capsule":"`, 1)},
		{"extra-top-member", strings.Replace(validWire, `{`, `{"extra_top":1,`, 1)},
		{"extra-artifact-member", strings.Replace(validWire, `"name":"payload"`, `"extra_art":1,"name":"payload"`, 1)},
		{"mistyped-capsule-id-number", strings.Replace(validWire, `"capsule_id":"`+prepRec.CapsuleID+`"`, `"capsule_id":123`, 1)},
		{"mistyped-state-number", strings.Replace(validWire, `"state":"present"`, `"state":1`, 1)},
		{"mistyped-class-number", strings.Replace(validWire, `{`, `{"class":1,`, 1)},
		{"null-class", strings.Replace(validWire, `{`, `{"class":null,`, 1)},
		{"null-artifacts", `{"capsule_id":"` + prepRec.CapsuleID + `","capsule":"e30=","producer_envelope":"AA==","artifacts":null}`},
		{"case-variant-capsule-id", strings.Replace(validWire, `"capsule_id"`, `"Capsule_ID"`, 1)},
		{"case-variant-state", strings.Replace(validWire, `"state":"present"`, `"State":"present"`, 1)},
		{"case-variant-class", strings.Replace(validWire, `{`, `{"Class":"entry",`, 1)},
	} {
		if i > 0 && tc.raw == validWire {
			return s, fmt.Errorf("wire case %s did not mutate validWire", tc.name)
		}
		row := wireRecordRow{Name: tc.name}
		var r artifact.Record
		if uerr := jsonv2.Unmarshal([]byte(tc.raw), &r); uerr != nil {
			row.UnmarshalErr = normalizeJSONv2Err(uerr.Error())
		} else {
			p, perr := artifact.Prepare(r)
			if perr != nil {
				row.PrepareErr = perr.Error()
			} else {
				sum, serr := p.StorageChecksum()
				if serr == nil {
					row.Checksum = sum
				}
				if _, verr := artifact.Verify(p, []ed25519.PublicKey{pub}); verr != nil {
					row.VerifyErr = verr.Error()
				}
			}
		}
		s.WireRecords = append(s.WireRecords, row)
	}

	return s, nil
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
	rustFixture := filepath.Join("..", "rust", "capsule-emit", "tests", "fixtures", "rust_mldsa65_record.json")
	suite, err := computeSuite(rustFixture)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compute suite: %v\n", err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	outFile := filepath.Join(outDir, "artifact.json")
	if err := os.WriteFile(outFile, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", outFile, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", outFile, len(raw))
}
