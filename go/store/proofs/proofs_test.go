// SPDX-License-Identifier: Apache-2.0

package proofs

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors are agent-action-capsule's vectors/ucp-extension/ (and its
// business profile example), copied byte for byte; see testdata/README.md.
const aacCommit = "723245d1dd0735b9ca927d7e9e6fa1e1a60abace"

const (
	dealID = "8238aa4e5949478d9edfa9c1966a7795c2a7087eebd3d53cccba6d93ef96ecb7"
	// merchantKey is the business profile's Ed25519 record key (records-2026).
	merchantKey = "0f39db546354f256c992c7ca54b72073893b8153f9635aa8b2c4a39075fa567e"
	// stampedAt is the generator's STAMPED_AT, the witnessed time of witness A.
	stampedAt = "2026-12-05T12:00:30Z"
)

func vec(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "aac", filepath.FromSlash(rel)))
	require.NoError(t, err)
	return b
}

func capsuleID(t testing.TB, rel string) string {
	t.Helper()
	var c struct {
		ID string `json:"capsule_id"`
	}
	require.NoError(t, json.Unmarshal(vec(t, rel), &c))
	return c.ID
}

func verifier(t testing.TB) Verifier {
	t.Helper()
	var policy witness.AnchorWitnessPolicy
	require.NoError(t, json.Unmarshal(vec(t, "witness-policy.json"), &policy))
	return Verifier{Witnesses: policy, RecordKeys: []string{merchantKey}}
}

func TestVectorsPinned(t *testing.T) {
	t.Logf("agent-action-capsule main %s", aacCommit)
	sums := string(vec(t, "SHA256SUMS"))
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		f := strings.Fields(line)
		require.Len(t, f, 2, line)
		got := sha256.Sum256(vec(t, strings.TrimPrefix(f[1], "./")))
		assert.Equal(t, f[0], hex.EncodeToString(got[:]), f[1])
		n++
	}
	assert.Equal(t, 6, n)
}

func unix(t testing.TB, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	return tm.UTC()
}

func TestAACProofFiles(t *testing.T) {
	v := verifier(t)
	at := unix(t, stampedAt)

	t.Run("the deal's file: one timed stamp and the merchant's own countersignature", func(t *testing.T) {
		id := capsuleID(t, "capsules/deal-7f3a1c.json")
		require.Equal(t, dealID, id)
		r := v.Check(Fetched(vec(t, "proofs/deal-7f3a1c.proofs.json")), id)
		require.Equal(t, Entries, r.Outcome, r.Reason)
		require.Len(t, r.Stamps, 1)
		s := r.Stamps[0]
		assert.Equal(t, Verified, s.Status)
		assert.Equal(t, "witness-a", s.Witness)
		require.NotNil(t, s.WitnessedTime)
		assert.Equal(t, at, *s.WitnessedTime)
		assert.True(t, s.LogSignatureAttributed)
		require.Len(t, s.Receipts, 1)
		assert.Equal(t, Verified, s.Receipts[0].Status)
		require.Len(t, r.Countersignatures, 1)
		c := r.Countersignatures[0]
		assert.Equal(t, Verified, c.Status)
		assert.Equal(t, Merchant, c.Attribution)
		assert.Equal(t, merchantKey, c.Receiver)
	})

	t.Run("the delivery's file: both witnesses, one untimed, a countersignature that is not the merchant's", func(t *testing.T) {
		id := capsuleID(t, "capsules/deal-7f3a1c-evt_2.json")
		r := v.Check(Fetched(vec(t, "proofs/deal-7f3a1c-evt_2.proofs.json")), id)
		require.Equal(t, Entries, r.Outcome, r.Reason)
		require.Len(t, r.Stamps, 1)
		s := r.Stamps[0]
		assert.Equal(t, Verified, s.Status)
		assert.Equal(t, "witness-a", s.Witness)
		assert.Equal(t, at, *s.WitnessedTime)
		assert.True(t, s.LogSignatureAttributed)
		require.Len(t, s.Receipts, 2)
		assert.Equal(t, "witness-a", s.Receipts[0].Witness)
		assert.Equal(t, at, *s.Receipts[0].RegistrationTime)
		assert.Equal(t, Verified, s.Receipts[1].Status)
		assert.Equal(t, "witness-b", s.Receipts[1].Witness)
		assert.Nil(t, s.Receipts[1].RegistrationTime, "witnessed, no time")
		require.Len(t, r.Countersignatures, 1)
		assert.Equal(t, Verified, r.Countersignatures[0].Status)
		assert.Equal(t, IndependenceNotShown, r.Countersignatures[0].Attribution)
		assert.Equal(t, "", r.Countersignatures[0].Signer, "a key the reader does not know has no name")
	})

	t.Run("a directory names the countersigner", func(t *testing.T) {
		id := capsuleID(t, "capsules/deal-7f3a1c.json")
		v2 := v
		v2.Directory = map[string]string{merchantKey: "the shop"}
		r := v2.Check(Fetched(vec(t, "proofs/deal-7f3a1c.proofs.json")), id)
		assert.Equal(t, "the shop", r.Countersignatures[0].Signer)
	})

	t.Run("a file is about its own record only", func(t *testing.T) {
		other := capsuleID(t, "capsules/deal-7f3a1c-evt_2.json")
		r := v.Check(Fetched(vec(t, "proofs/deal-7f3a1c.proofs.json")), other)
		assert.Equal(t, NotUsable, r.Outcome)
		assert.Equal(t, "about another record", r.Reason)
	})

	t.Run("an empty witness policy leaves every stamp not checked, the log signature still attributed", func(t *testing.T) {
		v2 := v
		v2.Witnesses = witness.AnchorWitnessPolicy{}
		r := v2.Check(Fetched(vec(t, "proofs/deal-7f3a1c.proofs.json")), dealID)
		assert.Equal(t, NotChecked, r.Stamps[0].Status)
		assert.Equal(t, NotChecked, r.Stamps[0].Receipts[0].Status)
		assert.True(t, r.Stamps[0].LogSignatureAttributed)
		assert.Nil(t, r.Stamps[0].WitnessedTime)
	})

	t.Run("a valid stamp whose log key is not the merchant's is verified with the log signature unattributed", func(t *testing.T) {
		v2 := v
		v2.RecordKeys = nil
		r := v2.Check(Fetched(vec(t, "proofs/deal-7f3a1c.proofs.json")), dealID)
		assert.Equal(t, Verified, r.Stamps[0].Status)
		assert.False(t, r.Stamps[0].LogSignatureAttributed)
		assert.Equal(t, IndependenceNotShown, r.Countersignatures[0].Attribution, "no record key is listed, so none is the merchant's")
	})
}

func TestSection134States(t *testing.T) {
	v := verifier(t)
	assert.Equal(t, Result{Outcome: NoProofFile}, v.Check(NoLink(), dealID))
	r := v.Check(FetchFailed("connection refused"), dealID)
	assert.Equal(t, CouldNotFetch, r.Outcome)
	assert.Equal(t, "connection refused", r.Reason)
	assert.Equal(t, NotUsable, v.Check(Source{}, dealID).Outcome, "no source at all is not a result")

	ref := `"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + dealID + `"}`
	notUsable := map[string]string{
		"an empty body":                  ``,
		"not JSON":                       `<html>`,
		"trailing data":                  `{"type":"record-proofs/1",` + ref + `} {}`,
		"a repeated member name":         `{"type":"record-proofs/1","type":"record-proofs/1",` + ref + `}`,
		"a repeated name in an entry":    `{"type":"record-proofs/1",` + ref + `,"countersignatures":[{"profile":"a","profile":"b","acceptance_digest":"x","received_at":"x","receiver":"x","sig":"x"}]}`,
		"an array":                       `[]`,
		"another type":                   `{"type":"record-proofs/2",` + ref + `}`,
		"no type":                        `{` + ref + `}`,
		"no record":                      `{"type":"record-proofs/1"}`,
		"an extra top-level member":      `{"type":"record-proofs/1",` + ref + `,"note":"hi"}`,
		"an extra member of record":      `{"type":"record-proofs/1","record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + dealID + `","uri":"https://x"}}`,
		"stamps not a list":              `{"type":"record-proofs/1",` + ref + `,"stamps":{}}`,
		"countersignatures not a list":   `{"type":"record-proofs/1",` + ref + `,"countersignatures":"x"}`,
		"a record that is not an object": `{"type":"record-proofs/1","record":"x"}`,
	}
	for name, body := range notUsable {
		t.Run(name, func(t *testing.T) {
			r := v.Check(Fetched([]byte(body)), dealID)
			assert.Equal(t, NotUsable, r.Outcome)
			assert.NotEmpty(t, r.Reason)
		})
	}

	t.Run("a valid empty file is a result of its own", func(t *testing.T) {
		for _, body := range []string{
			`{"type":"record-proofs/1",` + ref + `}`,
			`{"type":"record-proofs/1",` + ref + `,"stamps":[],"countersignatures":[]}`,
		} {
			r := v.Check(Fetched([]byte(body)), dealID)
			assert.Equal(t, Entries, r.Outcome)
			assert.Empty(t, r.Stamps)
			assert.Empty(t, r.Countersignatures)
		}
	})

	t.Run("another record's digest, algorithm or type", func(t *testing.T) {
		for _, rec := range []string{
			`{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + strings.Repeat("0", 64) + `"}`,
			`{"type":"agent-action-capsule","digest_alg":"SHA-512","digest":"` + dealID + `"}`,
			`{"type":"other","digest_alg":"SHA-256","digest":"` + dealID + `"}`,
		} {
			r := v.Check(Fetched([]byte(`{"type":"record-proofs/1","record":`+rec+`}`)), dealID)
			assert.Equal(t, NotUsable, r.Outcome)
			assert.Equal(t, "about another record", r.Reason)
		}
	})

	t.Run("entries not of their form do not verify, without failing the file", func(t *testing.T) {
		body := `{"type":"record-proofs/1",` + ref + `,"stamps":["x",{"checkpoint":"a","inclusion_proof":"b","receipts":[]},{"checkpoint":"a","inclusion_proof":"b","receipts":["c"],"extra":1}],"countersignatures":[1,{"profile":"record-proofs/1"}]}`
		r := v.Check(Fetched([]byte(body)), dealID)
		require.Equal(t, Entries, r.Outcome)
		require.Len(t, r.Stamps, 3)
		require.Len(t, r.Countersignatures, 2)
		for _, s := range r.Stamps {
			assert.Equal(t, DoesNotVerify, s.Status)
		}
		for _, c := range r.Countersignatures {
			assert.Equal(t, DoesNotVerify, c.Status)
		}
	})
}

// --- mutations of the vector's stamp ------------------------------------------

type stampFile struct {
	Stamps []struct {
		Checkpoint     string   `json:"checkpoint"`
		InclusionProof string   `json:"inclusion_proof"`
		Receipts       []string `json:"receipts"`
	} `json:"stamps"`
	Countersignatures []Countersignature `json:"countersignatures"`
}

func vectorFile(t testing.TB, rel string) stampFile {
	t.Helper()
	var f stampFile
	require.NoError(t, json.Unmarshal(vec(t, rel), &f))
	return f
}

func unb64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

// reencode decodes a COSE_Sign1, lets edit change its protected header and
// payload maps, and encodes it again with the original signature (which then
// covers other octets, so only checks that run before the signature can see
// the edit).
func reencode(t testing.TB, octets []byte, edit func(protected, payload map[any]any)) []byte {
	t.Helper()
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(octets, &tag))
	parts := tag.Content.([]any)
	var protected, payload map[any]any
	require.NoError(t, cbor.Unmarshal(parts[0].([]byte), &protected))
	if body, ok := parts[2].([]byte); ok {
		require.NoError(t, cbor.Unmarshal(body, &payload))
	}
	edit(protected, payload)
	em, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	pb, err := em.Marshal(protected)
	require.NoError(t, err)
	parts[0] = pb
	if payload != nil {
		body, err := em.Marshal(payload)
		require.NoError(t, err)
		parts[2] = body
	}
	out, err := em.Marshal(cbor.Tag{Number: 18, Content: parts})
	require.NoError(t, err)
	return out
}

func b64s(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fileWith(t testing.TB, id string, stamps []Stamp, raw []stampJSON) []byte {
	t.Helper()
	b, err := NewBuilder(id)
	require.NoError(t, err)
	b.f.Stamps = append(b.f.Stamps, raw...)
	out, err := b.Marshal()
	require.NoError(t, err)
	return out
}

func TestStampMutations(t *testing.T) {
	v := verifier(t)
	f := vectorFile(t, "proofs/deal-7f3a1c-evt_2.proofs.json")
	evtID := capsuleID(t, "capsules/deal-7f3a1c-evt_2.json")
	cp := unb64(t, f.Stamps[0].Checkpoint)
	inc := f.Stamps[0].InclusionProof
	rcpts := f.Stamps[0].Receipts

	check := func(t *testing.T, checkpoint []byte, inclusion string, receipts []string) StampResult {
		t.Helper()
		body := fileWith(t, evtID, nil, []stampJSON{{Checkpoint: b64s(checkpoint), InclusionProof: inclusion, Receipts: receipts}})
		r := v.Check(Fetched(body), evtID)
		require.Equal(t, Entries, r.Outcome, r.Reason)
		require.Len(t, r.Stamps, 1)
		return r.Stamps[0]
	}

	t.Run("the vector itself", func(t *testing.T) {
		assert.Equal(t, Verified, check(t, cp, inc, rcpts).Status)
	})

	t.Run("a stamp of another record", func(t *testing.T) {
		s := check(t, cp, inc, rcpts)
		_ = s
		body := fileWith(t, dealID, nil, []stampJSON{{Checkpoint: b64s(cp), InclusionProof: inc, Receipts: rcpts}})
		r := v.Check(Fetched(body), dealID)
		assert.Equal(t, DoesNotVerify, r.Stamps[0].Status)
		assert.Contains(t, r.Stamps[0].Reason, "not a stamp of this record")
	})

	t.Run("checkpoint public-file restrictions", func(t *testing.T) {
		why := map[string]string{
			"a header label beyond alg, kid and CWT_Claims": "more than alg EdDSA",
			"a kid that is not 32 octets":                   "kid",
			"CWT_Claims beyond iss and sub":                 "more than iss and sub",
			"an iss with a path":                            "iss is not the merchant's HTTPS origin",
			"an iss that is not https":                      "iss is not the merchant's HTTPS origin",
			"an iss with a query":                           "iss is not the merchant's HTTPS origin",
			"a sub in capitals":                             "sub is not a log name",
			"a sub of 65 characters":                        "sub is not a log name",
			"a payload claim outside CLL's Table 1":         "outside CLL's Table 1",
			"an issued_at that is not the profile's form":   "issued_at or cadence",
			"a cadence of zero":                             "issued_at or cadence",
			"a cadence that is not an integer":              "issued_at or cadence",
		}
		cases := map[string]func(p, pl map[any]any){
			"a header label beyond alg, kid and CWT_Claims": func(p, _ map[any]any) { p[uint64(3)] = "x" },
			"a kid that is not 32 octets":                   func(p, _ map[any]any) { p[uint64(4)] = make([]byte, 31) },
			"CWT_Claims beyond iss and sub":                 func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(6)] = uint64(1) },
			"an iss with a path":                            func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(1)] = "https://shop.example/x" },
			"an iss that is not https":                      func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(1)] = "http://shop.example" },
			"an iss with a query":                           func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(1)] = "https://shop.example?a=b" },
			"a sub in capitals":                             func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(2)] = "Records" },
			"a sub of 65 characters":                        func(p, _ map[any]any) { p[uint64(15)].(map[any]any)[uint64(2)] = strings.Repeat("a", 65) },
			"a payload claim outside CLL's Table 1":         func(_, pl map[any]any) { pl["note"] = "x" },
			"an issued_at that is not the profile's form":   func(_, pl map[any]any) { pl["issued_at"] = "2026-12-05T12:00:00.5Z" },
			"a cadence of zero":                             func(_, pl map[any]any) { pl["cadence"] = uint64(0) },
			"a cadence that is not an integer":              func(_, pl map[any]any) { pl["cadence"] = "60" },
		}
		for name, edit := range cases {
			t.Run(name, func(t *testing.T) {
				s := check(t, reencode(t, cp, edit), inc, rcpts)
				assert.Equal(t, DoesNotVerify, s.Status)
				assert.Contains(t, s.Reason, why[name], "it fails on the restriction, not on a later check")
			})
		}
	})

	t.Run("receipt public-file restrictions, each failing alone", func(t *testing.T) {
		good := unb64(t, rcpts[0])
		why := map[string]string{
			"a private-use label":           "protected label outside",
			"a kid that is not 32 octets":   "kid is not a key identifier",
			"CWT_Claims beyond iat":         "more than iat",
			"an iat that is negative":       "iat is not a time",
			"an iat that is not an integer": "iat is not a time",
			"an iat too large for a time":   "iat is not a time",
			"CWT_Claims that are not a map": "more than iat",
		}
		cases := map[string]func(p, pl map[any]any){
			"a private-use label":           func(p, _ map[any]any) { p[int64(-65537)] = uint64(1) },
			"a kid that is not 32 octets":   func(p, _ map[any]any) { p[uint64(4)] = make([]byte, 16) },
			"CWT_Claims beyond iat":         func(p, _ map[any]any) { p[uint64(15)] = map[any]any{uint64(6): uint64(5), uint64(1): "x"} },
			"an iat that is negative":       func(p, _ map[any]any) { p[uint64(15)] = map[any]any{uint64(6): int64(-1)} },
			"an iat that is not an integer": func(p, _ map[any]any) { p[uint64(15)] = map[any]any{uint64(6): "now"} },
			"an iat too large for a time":   func(p, _ map[any]any) { p[uint64(15)] = map[any]any{uint64(6): uint64(1) << 63} },
			"CWT_Claims that are not a map": func(p, _ map[any]any) { p[uint64(15)] = uint64(5) },
		}
		for name, edit := range cases {
			t.Run(name, func(t *testing.T) {
				bad := reencode(t, good, edit)
				// witness A's bad Receipt beside witness B's untouched one: the stamp stands on B
				s := check(t, cp, inc, []string{b64s(bad), rcpts[1]})
				assert.Equal(t, DoesNotVerify, s.Receipts[0].Status, s.Receipts[0].Reason)
				assert.Contains(t, s.Receipts[0].Reason, why[name], "it fails on the restriction, not on the signature")
				assert.Equal(t, Verified, s.Receipts[1].Status)
				assert.Equal(t, Verified, s.Status, "a failing Receipt takes nothing from a passing one")
				assert.Equal(t, "witness-b", s.Witness)
				assert.Nil(t, s.WitnessedTime, "witnessed, no time")
				// and alone it is a failure
				assert.Equal(t, DoesNotVerify, check(t, cp, inc, []string{b64s(bad)}).Status)
			})
		}
	})

	t.Run("receipts that are not base64url, not Receipts, or signed wrongly", func(t *testing.T) {
		tampered := bytes.Clone(unb64(t, rcpts[0]))
		tampered[len(tampered)-1] ^= 1
		for name, bad := range map[string]string{"padding": rcpts[0] + "=", "not base64url": "@@@@", "not CBOR": "AAAA", "a flipped signature bit": b64s(tampered)} {
			s := check(t, cp, inc, []string{bad})
			assert.Equal(t, DoesNotVerify, s.Status, name)
			s = check(t, cp, inc, []string{bad, rcpts[0]})
			assert.Equal(t, Verified, s.Status, name+" beside a passing Receipt")
			assert.Equal(t, DoesNotVerify, s.Receipts[0].Status, name)
		}
	})

	t.Run("a Receipt of a witness the policy does not list is not checked, not failed", func(t *testing.T) {
		v2 := v
		v2.Witnesses = witness.AnchorWitnessPolicy{}
		body := fileWith(t, evtID, nil, []stampJSON{{Checkpoint: b64s(cp), InclusionProof: inc, Receipts: rcpts}})
		r := v2.Check(Fetched(body), evtID)
		assert.Equal(t, NotChecked, r.Stamps[0].Status)
	})

	t.Run("witness choice among passing Receipts", func(t *testing.T) {
		t1, t2 := unix(t, "2026-12-05T12:00:00Z"), unix(t, "2026-12-05T12:00:30Z")
		a := ReceiptResult{Status: Verified, Witness: "a", RegistrationTime: &t2}
		b := ReceiptResult{Status: Verified, Witness: "b", RegistrationTime: &t1}
		untimed := ReceiptResult{Status: Verified, Witness: "u"}
		failed := ReceiptResult{Status: DoesNotVerify, Witness: "f", RegistrationTime: &t1}
		assert.Equal(t, "b", earliestPassing([]ReceiptResult{a, b}).Witness, "the earlier time wins")
		assert.Equal(t, "b", earliestPassing([]ReceiptResult{b, a}).Witness, "whatever the order")
		assert.Equal(t, "a", earliestPassing([]ReceiptResult{untimed, a, failed}).Witness, "a timed Receipt outranks an untimed one that came first")
		assert.Equal(t, "u", earliestPassing([]ReceiptResult{failed, untimed}).Witness, "with no time, the first that passes")
		b2 := b
		b2.Witness = "b2"
		assert.Equal(t, "b", earliestPassing([]ReceiptResult{b, b2}).Witness, "the first of equal times")
		assert.Nil(t, earliestPassing([]ReceiptResult{failed, {Status: NotChecked}}))
	})

	t.Run("the earliest timed Receipt names the witnessed time", func(t *testing.T) {
		body := fileWith(t, evtID, nil, []stampJSON{{Checkpoint: b64s(cp), InclusionProof: inc, Receipts: []string{rcpts[1], rcpts[0]}}})
		r := v.Check(Fetched(body), evtID)
		assert.Equal(t, "witness-a", r.Stamps[0].Witness, "the untimed Receipt does not outrank a timed one")
		assert.Equal(t, unix(t, stampedAt), *r.Stamps[0].WitnessedTime)
	})

	t.Run("an inclusion proof that is not base64url or not a proof", func(t *testing.T) {
		assert.Equal(t, DoesNotVerify, check(t, cp, "@@", rcpts).Status)
		assert.Equal(t, DoesNotVerify, check(t, cp, "AAAA", rcpts).Status)
	})
}

// --- countersignatures ----------------------------------------------------------

func TestCountersignatures(t *testing.T) {
	v := verifier(t)
	pub, key, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{7}, 64)))
	require.NoError(t, err)
	at := unix(t, "2026-12-03T15:05:00Z")
	c, err := Countersign(key, dealID, at)
	require.NoError(t, err)
	assert.Equal(t, Type, c.Profile)
	assert.Equal(t, "2026-12-03T15:05:00Z", c.ReceivedAt)
	assert.Equal(t, hex.EncodeToString(pub), c.Receiver)

	run := func(c Countersignature) CountersignatureResult {
		b, err := json.Marshal(map[string]any{"type": Type, "record": refOf(dealID), "countersignatures": []Countersignature{c}})
		require.NoError(t, err)
		r := v.Check(Fetched(b), dealID)
		require.Equal(t, Entries, r.Outcome, r.Reason)
		return r.Countersignatures[0]
	}

	assert.Equal(t, Verified, run(c).Status)
	assert.Equal(t, IndependenceNotShown, run(c).Attribution)
	assert.Equal(t, "2026-12-03T15:05:00Z", run(c).ReceivedAt)

	t.Run("a fractional second is truncated by the builder, not carried", func(t *testing.T) {
		c2, err := Countersign(key, dealID, at.Add(1500*time.Millisecond))
		require.NoError(t, err)
		assert.Equal(t, "2026-12-03T15:05:01Z", c2.ReceivedAt)
		assert.Equal(t, Verified, run(c2).Status)
	})

	// resign keeps a field change otherwise valid: only the rule under test fails.
	resign := func(c Countersignature) Countersignature {
		msg, err := c.signedBytes()
		require.NoError(t, err)
		c.Sig = hex.EncodeToString(ed25519.Sign(key, msg))
		return c
	}
	for name, tc := range map[string]struct {
		c   Countersignature
		why string
	}{
		"another profile, signed":       {resign(withField(c, func(c *Countersignature) { c.Profile = "evidence-interop/2" })), "profile"},
		"another record, signed":        {resign(withField(c, func(c *Countersignature) { c.AcceptanceDigest = strings.Repeat("a", 64) })), "names another record"},
		"a time with an offset, signed": {resign(withField(c, func(c *Countersignature) { c.ReceivedAt = "2026-12-03T15:05:00+00:00" })), "received_at is not a time"},
		"a fractional second, signed":   {resign(withField(c, func(c *Countersignature) { c.ReceivedAt = "2026-12-03T15:05:00.5Z" })), "received_at is not a time"},
		"a date with no time, signed":   {resign(withField(c, func(c *Countersignature) { c.ReceivedAt = "2026-12-03" })), "received_at is not a time"},
		"a short receiver, signed":      {resign(withField(c, func(c *Countersignature) { c.Receiver = c.Receiver[:62] })), "hex of the right length"},
		"upper-case receiver, signed":   {resign(withField(c, func(c *Countersignature) { c.Receiver = strings.ToUpper(c.Receiver) })), "hex of the right length"},
		"a flipped signature bit":       {withField(c, func(c *Countersignature) { c.Sig = flipHex(c.Sig) }), "signature does not verify"},
		"a later time, not re-signed":   {withField(c, func(c *Countersignature) { c.ReceivedAt = "2026-12-03T15:06:00Z" }), "signature does not verify"},
		"upper-case signature":          {withField(c, func(c *Countersignature) { c.Sig = strings.ToUpper(c.Sig) }), "hex of the right length"},
		"a signature of the wrong size": {withField(c, func(c *Countersignature) { c.Sig = c.Sig[:126] }), "hex of the right length"},
		"another receiver's key":        {withField(c, func(c *Countersignature) { c.Receiver = merchantKey }), "signature does not verify"},
		"a receiver of small order": {withField(c, func(c *Countersignature) {
			c.Receiver = "01" + strings.Repeat("0", 62)
			c.Sig = "01" + strings.Repeat("0", 126)
		}), "signature does not verify"},
	} {
		t.Run(name, func(t *testing.T) {
			r := run(tc.c)
			assert.Equal(t, DoesNotVerify, r.Status)
			assert.Contains(t, r.Reason, tc.why)
		})
	}

	t.Run("a countersignature copied from another record's file does not verify", func(t *testing.T) {
		other := vectorFile(t, "proofs/deal-7f3a1c-evt_2.proofs.json").Countersignatures[0]
		r := run(other)
		assert.Equal(t, DoesNotVerify, r.Status)
		assert.Equal(t, "names another record", r.Reason)
	})

	t.Run("the merchant's own key", func(t *testing.T) {
		v2 := v
		v2.RecordKeys = []string{c.Receiver}
		b, _ := json.Marshal(map[string]any{"type": Type, "record": refOf(dealID), "countersignatures": []Countersignature{c}})
		assert.Equal(t, Merchant, v2.Check(Fetched(b), dealID).Countersignatures[0].Attribution)
	})
}

func withField(c Countersignature, f func(*Countersignature)) Countersignature {
	f(&c)
	return c
}

func flipHex(s string) string {
	b := []byte(s)
	if b[0] == '0' {
		b[0] = '1'
	} else {
		b[0] = '0'
	}
	return string(b)
}

// --- the builder ----------------------------------------------------------------------

func TestBuilder(t *testing.T) {
	v := verifier(t)
	f := vectorFile(t, "proofs/deal-7f3a1c-evt_2.proofs.json")
	evtID := capsuleID(t, "capsules/deal-7f3a1c-evt_2.json")
	stamp := Stamp{Checkpoint: unb64(t, f.Stamps[0].Checkpoint), InclusionProof: unb64(t, f.Stamps[0].InclusionProof)}
	for _, r := range f.Stamps[0].Receipts {
		stamp.Receipts = append(stamp.Receipts, unb64(t, r))
	}
	_, keyA, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{1}, 64)))
	_, keyB, _ := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{2}, 64)))

	b, err := NewBuilder(evtID)
	require.NoError(t, err)
	empty, err := b.Marshal()
	require.NoError(t, err)
	r := v.Check(Fetched(empty), evtID)
	assert.Equal(t, Entries, r.Outcome)
	assert.Empty(t, r.Stamps)

	t.Run("a built file verifies against its record", func(t *testing.T) {
		require.NoError(t, b.AddStamp(stamp))
		first, err := b.Marshal()
		require.NoError(t, err)
		r := v.Check(Fetched(first), evtID)
		require.Equal(t, Entries, r.Outcome, r.Reason)
		require.Len(t, r.Stamps, 1)
		assert.Equal(t, Verified, r.Stamps[0].Status)
		assert.Equal(t, "witness-a", r.Stamps[0].Witness)

		// Adding a countersignature later keeps the earlier entry as it was.
		c1, err := Countersign(keyA, evtID, unix(t, "2026-12-06T09:00:00Z"))
		require.NoError(t, err)
		b2, err := Continue(first, evtID)
		require.NoError(t, err)
		require.NoError(t, b2.AddCountersignature(c1))
		second, err := b2.Marshal()
		require.NoError(t, err)
		r2 := v.Check(Fetched(second), evtID)
		require.Equal(t, Entries, r2.Outcome, r2.Reason)
		assert.Equal(t, r.Stamps, r2.Stamps, "the earlier stamp is unchanged and still verifies")
		require.Len(t, r2.Countersignatures, 1)
		assert.Equal(t, Verified, r2.Countersignatures[0].Status)

		// And another one after that.
		c2, err := Countersign(keyB, evtID, unix(t, "2026-12-07T09:00:00Z"))
		require.NoError(t, err)
		b3, err := Continue(second, evtID)
		require.NoError(t, err)
		require.NoError(t, b3.AddCountersignature(c2))
		require.NoError(t, b3.AddStamp(stamp))
		third, err := b3.Marshal()
		require.NoError(t, err)
		r3 := v.Check(Fetched(third), evtID)
		require.Equal(t, Entries, r3.Outcome, r3.Reason)
		require.Len(t, r3.Stamps, 2)
		require.Len(t, r3.Countersignatures, 2)
		assert.Equal(t, r2.Stamps[0], r3.Stamps[0])
		assert.Equal(t, r2.Countersignatures[0], r3.Countersignatures[0])
		for _, s := range r3.Stamps {
			assert.Equal(t, Verified, s.Status)
		}
		for _, c := range r3.Countersignatures {
			assert.Equal(t, Verified, c.Status)
		}
		// the earlier entries are the same JSON, member for member
		var a, bb struct {
			Stamps            []json.RawMessage `json:"stamps"`
			Countersignatures []json.RawMessage `json:"countersignatures"`
		}
		require.NoError(t, json.Unmarshal(second, &a))
		require.NoError(t, json.Unmarshal(third, &bb))
		assert.JSONEq(t, string(a.Stamps[0]), string(bb.Stamps[0]))
		assert.JSONEq(t, string(a.Countersignatures[0]), string(bb.Countersignatures[0]))
	})

	t.Run("the builder writes AAC's own file form: its vector rebuilt entry for entry", func(t *testing.T) {
		bb, err := NewBuilder(evtID)
		require.NoError(t, err)
		require.NoError(t, bb.AddStamp(stamp))
		require.NoError(t, bb.AddCountersignature(f.Countersignatures[0]))
		out, err := bb.Marshal()
		require.NoError(t, err)
		var got, want any
		require.NoError(t, json.Unmarshal(out, &got))
		require.NoError(t, json.Unmarshal(vec(t, "proofs/deal-7f3a1c-evt_2.proofs.json"), &want))
		assert.Equal(t, want, got)
	})

	t.Run("it refuses what could not verify", func(t *testing.T) {
		bb, _ := NewBuilder(dealID)
		assert.ErrorContains(t, bb.AddStamp(stamp), "not a stamp of this record")
		assert.ErrorContains(t, bb.AddStamp(Stamp{Checkpoint: stamp.Checkpoint, InclusionProof: stamp.InclusionProof}), "Receipts")
		assert.ErrorContains(t, bb.AddStamp(Stamp{}), "Receipt")
		bad := stamp
		bad.Checkpoint = []byte("nope")
		assert.Error(t, bb.AddStamp(bad))

		other, err := Countersign(keyA, evtID, at0)
		require.NoError(t, err)
		assert.ErrorContains(t, bb.AddCountersignature(other), "names another record")
		forged, err := Countersign(keyA, dealID, at0)
		require.NoError(t, err)
		forged.Sig = flipHex(forged.Sig)
		assert.ErrorContains(t, bb.AddCountersignature(forged), "signature does not verify")
		out, _ := bb.Marshal()
		assert.Equal(t, Entries, v.Check(Fetched(out), dealID).Outcome)
		assert.Empty(t, v.Check(Fetched(out), dealID).Stamps, "a refused entry is not added")
		_, err = NewBuilder("short")
		assert.Error(t, err)
		_, err = Countersign(keyA, "short", at0)
		assert.Error(t, err)
		_, err = Countersign(ed25519.PrivateKey{1}, dealID, at0)
		assert.Error(t, err)
	})

	t.Run("Continue refuses a file that is not usable or is about another record", func(t *testing.T) {
		_, err := Continue([]byte("{}"), evtID)
		assert.ErrorContains(t, err, "not usable")
		_, err = Continue(vec(t, "proofs/deal-7f3a1c.proofs.json"), evtID)
		assert.ErrorContains(t, err, "about another record")
		_, err = Continue([]byte(`{"type":"record-proofs/1","record":`+mustJSON(t, refOf(evtID))+`,"stamps":["x"]}`), evtID)
		assert.ErrorContains(t, err, "not of its form")
		_, err = Continue(vec(t, "proofs/deal-7f3a1c-evt_2.proofs.json"), evtID)
		assert.NoError(t, err)
	})
}

var at0 = time.Date(2026, 12, 3, 15, 5, 0, 0, time.UTC)

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func TestReceiptsOfOtherShapes(t *testing.T) {
	v := verifier(t)
	f := vectorFile(t, "proofs/deal-7f3a1c-evt_2.proofs.json")
	evtID := capsuleID(t, "capsules/deal-7f3a1c-evt_2.json")
	st := f.Stamps[0]
	body := func(receipts string) []byte {
		return []byte(`{"type":"record-proofs/1","record":` + mustJSON(t, refOf(evtID)) + `,"stamps":[{"checkpoint":"` + st.Checkpoint + `","inclusion_proof":"` + st.InclusionProof + `","receipts":` + receipts + `}]}`)
	}
	good := mustJSON(t, st.Receipts[0])

	t.Run("a Receipt that is not a string fails on its own", func(t *testing.T) {
		for _, bad := range []string{"null", "1", "{}", "[]", "true"} {
			r := v.Check(Fetched(body("["+bad+","+good+"]")), evtID)
			require.Equal(t, Entries, r.Outcome, r.Reason)
			s := r.Stamps[0]
			assert.Equal(t, Verified, s.Status, bad)
			assert.Equal(t, DoesNotVerify, s.Receipts[0].Status, bad)
			assert.Equal(t, Verified, s.Receipts[1].Status, bad)
			alone := v.Check(Fetched(body("["+bad+"]")), evtID).Stamps[0]
			assert.Equal(t, DoesNotVerify, alone.Status, bad)
		}
	})

	t.Run("line breaks in base64url are not base64url", func(t *testing.T) {
		for _, ins := range []string{"\\n", "\\r", "\\r\\n"} {
			bad := st.Receipts[0][:20] + ins + st.Receipts[0][20:]
			r := v.Check(Fetched(body(`["`+bad+`","`+st.Receipts[0]+`"]`)), evtID)
			require.Equal(t, Entries, r.Outcome)
			assert.Equal(t, DoesNotVerify, r.Stamps[0].Receipts[0].Status, "%q", ins)
			assert.Equal(t, "not base64url", r.Stamps[0].Receipts[0].Reason)
			assert.Equal(t, Verified, r.Stamps[0].Status)
		}
		cp := strings.Replace(string(body("[]")), st.Checkpoint, st.Checkpoint[:20]+"\\n"+st.Checkpoint[20:], 1)
		r := v.Check(Fetched([]byte(strings.Replace(cp, `"receipts":[]`, `"receipts":[`+mustJSON(t, st.Receipts[0])+`]`, 1))), evtID)
		assert.Equal(t, DoesNotVerify, r.Stamps[0].Status)
		assert.Equal(t, "not base64url", r.Stamps[0].Reason)
	})

	t.Run("the builder refuses a Receipt that is not a Receipt, and one that is not base64url on Continue", func(t *testing.T) {
		b, err := NewBuilder(evtID)
		require.NoError(t, err)
		stamp := Stamp{Checkpoint: unb64(t, st.Checkpoint), InclusionProof: unb64(t, st.InclusionProof)}
		stamp.Receipts = [][]byte{nil}
		assert.Error(t, b.AddStamp(stamp))
		stamp.Receipts = [][]byte{[]byte("not cbor")}
		assert.Error(t, b.AddStamp(stamp))
		stamp.Receipts = [][]byte{unb64(t, st.Receipts[0])}
		assert.NoError(t, b.AddStamp(stamp), "a Receipt in its form is accepted whatever witnesses the reader lists")
		_, err = Continue(body("[null]"), evtID)
		assert.ErrorContains(t, err, "not a string")
	})
}

func TestHTTPSOrigin(t *testing.T) {
	for _, ok := range []string{"https://shop.example", "https://shop.example:8443", "https://a.b.example", "https://SHOP.example"} {
		assert.True(t, isHTTPSOrigin(ok), ok)
	}
	for _, bad := range []string{
		"http://shop.example", "https://", "https://shop.example/", "https://shop.example/x", "https://shop.example?a=b",
		"https://shop.example#f", "https://user@shop.example", "https://shop.example:99999", "https://shop.example:0",
		"https://127.1", "https://127.0.0.1", "https://0x7f.1", "https://[::1]", "https://localhost", "https://shop..example",
		"https://-a.example", "https://shop.example\\x", "https://shop.exam%70le", "https://shop .example", "https://shöp.example",
		"HTTPS://shop.example",
	} {
		assert.False(t, isHTTPSOrigin(bad), bad)
	}
}

func TestMerchantKeyIsTheProfilesRecordKey(t *testing.T) {
	var p struct {
		Keys []map[string]string `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(vec(t, "business-profile.json"), &p))
	for _, k := range p.Keys {
		if k["kid"] == "records-2026" {
			raw, err := base64.RawURLEncoding.DecodeString(k["x"])
			require.NoError(t, err)
			assert.Equal(t, merchantKey, hex.EncodeToString(raw))
			return
		}
	}
	t.Fatal("no records-2026 key in the business profile")
}

func TestCOSEProtectedRejectsNonStrictCBOR(t *testing.T) {
	f := vectorFile(t, "proofs/deal-7f3a1c-evt_2.proofs.json")
	cp := unb64(t, f.Stamps[0].Checkpoint)
	rcpt := unb64(t, f.Stamps[0].Receipts[0])

	hdr, pl, err := coseProtected(cp)
	require.NoError(t, err)
	assert.NotEmpty(t, hdr)
	assert.NotEmpty(t, pl)
	hdr, pl, err = coseProtected(rcpt)
	require.NoError(t, err)
	assert.NotEmpty(t, hdr)
	assert.Nil(t, pl)

	// Minimal valid protected map {1: -8} -> a1 01 27.
	validProt := []byte{0xa1, 0x01, 0x27}
	// Minimal valid payload map {"a": 1} -> a1 61 61 01.
	validPayload := []byte{0xa1, 0x61, 'a', 0x01}
	// Duplicate map keys: {1: -8, 1: -8} -> a2 01 27 01 27.
	dupProt := []byte{0xa2, 0x01, 0x27, 0x01, 0x27}
	// Duplicate map keys: {"a": 1, "a": 2} -> a2 61 61 01 61 61 02.
	dupPayload := []byte{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02}
	// Duplicate map keys in unprotected header: {1: 1, 1: 2} -> a2 01 01 01 02.
	dupUnprot := []byte{0xa2, 0x01, 0x01, 0x01, 0x02}
	// Indefinite-length protected map: {_ 1: -8} -> bf 01 27 ff.
	indefProt := []byte{0xbf, 0x01, 0x27, 0xff}
	// Indefinite-length payload map: {_ "a": 1} -> bf 61 61 01 ff.
	indefPayload := []byte{0xbf, 0x61, 'a', 0x01, 0xff}

	bstr := func(b []byte) []byte {
		require.Less(t, len(b), 24)
		return append([]byte{byte(0x40 | len(b))}, b...)
	}
	wrap := func(prot, unprot, payload []byte) []byte {
		out := []byte{0xd2, 0x84}
		out = append(out, bstr(prot)...)
		out = append(out, unprot...)
		if payload == nil {
			out = append(out, 0xf6)
		} else {
			out = append(out, bstr(payload)...)
		}
		out = append(out, 0x40)
		return out
	}

	// Positive controls proving the helper produces valid COSE_Sign1 envelopes.
	hdr, pl, err = coseProtected(wrap(validProt, []byte{0xa0}, validPayload))
	require.NoError(t, err)
	assert.Equal(t, int64(-8), hdr[uint64(1)])
	assert.Equal(t, uint64(1), pl["a"])
	hdr, pl, err = coseProtected(wrap(validProt, []byte{0xa0}, nil))
	require.NoError(t, err)
	assert.Equal(t, int64(-8), hdr[uint64(1)])
	assert.Nil(t, pl)

	indefArray := []byte{0xd2, 0x9f}
	indefArray = append(indefArray, bstr(validProt)...)
	indefArray = append(indefArray, 0xa0, 0xf6, 0x40, 0xff)

	for name, raw := range map[string][]byte{
		"duplicate key in protected header":   wrap(dupProt, []byte{0xa0}, validPayload),
		"duplicate key in payload":            wrap(validProt, []byte{0xa0}, dupPayload),
		"duplicate key in unprotected header": wrap(validProt, dupUnprot, validPayload),
		"indefinite-length protected map":     wrap(indefProt, []byte{0xa0}, validPayload),
		"indefinite-length payload map":       wrap(validProt, []byte{0xa0}, indefPayload),
		"indefinite-length outer array":       indefArray,
		"null protected header map":           wrap([]byte{0xf6}, []byte{0xa0}, validPayload),
		"null payload map":                    wrap(validProt, []byte{0xa0}, []byte{0xf6}),
		"null unprotected header":             wrap(validProt, []byte{0xf6}, validPayload),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := coseProtected(raw)
			assert.Error(t, err)
		})
	}

	// A receipt carrying a forbidden private-use protected label with more than
	// the CBOR decoder's default 131,072 array elements must still be decoded and
	// refused by receiptPublicFailure rather than failing open.
	t.Run("large private-use protected header does not fail open", func(t *testing.T) {
		big := make([]uint64, 131073)
		em, err := cbor.CoreDetEncOptions().EncMode()
		require.NoError(t, err)
		pb, err := em.Marshal(map[int64]any{1: -8, 395: 1, -65537: big})
		require.NoError(t, err)
		raw, err := em.Marshal(cbor.Tag{Number: 18, Content: []any{pb, map[int64]any{}, nil, make([]byte, 64)}})
		require.NoError(t, err)
		assert.Contains(t, receiptPublicFailure(raw), "protected label outside")
	})
}
