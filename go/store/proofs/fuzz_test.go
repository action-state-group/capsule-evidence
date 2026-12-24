// SPDX-License-Identifier: Apache-2.0

package proofs

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func validProofStatus(s Status) bool {
	return s == Verified || s == DoesNotVerify || s == NotChecked
}

func FuzzProofsCheck(f *testing.F) {
	v := verifier(f)
	evtID := capsuleID(f, "capsules/deal-7f3a1c-evt_2.json")
	f.Add([]byte(`{}`), false)
	f.Add([]byte(`{"type":"record-proofs/1","record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"`+dealID+`"},"stamps":[],"countersignatures":[]}`), false)
	f.Add(vec(f, "proofs/deal-7f3a1c.proofs.json"), false)
	f.Add(vec(f, "proofs/deal-7f3a1c-evt_2.proofs.json"), true)

	f.Fuzz(func(t *testing.T, data []byte, evt bool) {
		if len(data) > 1<<17 {
			return
		}
		// Each file is about one record: asked for another, it is refused
		// before any entry is read.
		id := dealID
		if evt {
			id = evtID
		}
		r := v.Check(Fetched(data), id)
		switch r.Outcome {
		case NotUsable:
			if r.Reason == "" {
				t.Fatalf("NotUsable outcome with empty Reason")
			}
			if len(r.Stamps) != 0 || len(r.Countersignatures) != 0 {
				t.Fatalf("NotUsable outcome carried %d stamps / %d countersignatures", len(r.Stamps), len(r.Countersignatures))
			}
		case Entries:
			for i, s := range r.Stamps {
				if !validProofStatus(s.Status) {
					t.Fatalf("stamp %d has invalid status %q", i, s.Status)
				}
				if s.Status == Verified {
					if s.Witness == "" {
						t.Fatalf("verified stamp %d has empty Witness", i)
					}
					anyVerified := false
					for _, rr := range s.Receipts {
						if rr.Status == Verified {
							anyVerified = true
							break
						}
					}
					if !anyVerified {
						t.Fatalf("verified stamp %d has no verified receipt", i)
					}
				}
			}
			for i, c := range r.Countersignatures {
				if !validProofStatus(c.Status) {
					t.Fatalf("countersignature %d has invalid status %q", i, c.Status)
				}
				if c.Status == Verified {
					if c.Attribution != Merchant && c.Attribution != IndependenceNotShown {
						t.Fatalf("verified countersignature %d has invalid attribution %q", i, c.Attribution)
					}
					if !hex64.MatchString(c.Receiver) {
						t.Fatalf("verified countersignature %d has non-hex64 receiver %q", i, c.Receiver)
					}
				}
			}
		default:
			t.Fatalf("Fetched source returned unexpected outcome %q", r.Outcome)
		}

		if b, err := Continue(data, id); err == nil {
			out, err := b.Marshal()
			if err != nil {
				t.Fatalf("Builder.Marshal failed after Continue succeeded: %v", err)
			}
			r2 := v.Check(Fetched(out), id)
			if r2.Outcome != r.Outcome || len(r2.Stamps) != len(r.Stamps) || len(r2.Countersignatures) != len(r.Countersignatures) {
				t.Fatalf("Continue/Marshal changed Check result: %+v vs %+v", r, r2)
			}
			for i := range r.Stamps {
				if r2.Stamps[i].Status != r.Stamps[i].Status {
					t.Fatalf("Continue/Marshal changed stamp %d status: %q vs %q", i, r.Stamps[i].Status, r2.Stamps[i].Status)
				}
			}
			for i := range r.Countersignatures {
				if r2.Countersignatures[i].Status != r.Countersignatures[i].Status {
					t.Fatalf("Continue/Marshal changed countersignature %d status: %q vs %q", i, r.Countersignatures[i].Status, r2.Countersignatures[i].Status)
				}
			}
		}
	})
}

func FuzzProofsCOSE(f *testing.F) {
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0xf6, 0x40})
	for _, rel := range []string{"proofs/deal-7f3a1c.proofs.json", "proofs/deal-7f3a1c-evt_2.proofs.json"} {
		var doc struct {
			Stamps []struct {
				Checkpoint string   `json:"checkpoint"`
				Receipts   []string `json:"receipts"`
			} `json:"stamps"`
		}
		if json.Unmarshal(vec(f, rel), &doc) == nil {
			for _, s := range doc.Stamps {
				if b, err := base64.RawURLEncoding.DecodeString(s.Checkpoint); err == nil {
					f.Add(b)
				}
				for _, r := range s.Receipts {
					if b, err := base64.RawURLEncoding.DecodeString(r); err == nil {
						f.Add(b)
					}
				}
			}
		}
	}

	f.Fuzz(func(t *testing.T, octets []byte) {
		if len(octets) > 1<<16 {
			return
		}
		_, _, _ = coseProtected(octets)
		_ = receiptPublicFailure(octets)
		cp, why := checkpointPublicFailure(octets)
		if why == "" {
			if cp == nil {
				t.Fatalf("checkpointPublicFailure returned nil checkpoint with empty failure")
			}
			if len(cp.Key) != 32 {
				t.Fatalf("public checkpoint key length %d != 32", len(cp.Key))
			}
			hdr, _, err := coseProtected(octets)
			if err != nil || len(hdr) != 3 {
				t.Fatalf("public checkpoint failed coseProtected or wrong header count: len=%d err=%v", len(hdr), err)
			}
		}
	})
}
