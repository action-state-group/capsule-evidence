// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

// The two versions of the extension's record names (note, section 16): a
// record's own signed names choose the rules, whatever version the merchant's
// profile entry now names. These tests read the neutral records
// (commerce.*, 2026-12-16) and the legacy deal (ucp.*, 2026-12-06) that
// agent-action-capsule's vectors carry, and mutations of them whose
// capsule_ids and producer signatures are recomputed, so a mutated record is
// still correctly linked and signed. The oracle for the rules is
// schemas/check_ucp_extension_examples.py at the pinned commit.

const (
	dealURI    = "https://shop.example/records/deal-7f3a1c.json"
	evtURI     = "https://shop.example/records/deal-7f3a1c-evt_2.json"
	adjURI     = "https://shop.example/records/deal-7f3a1c-adj_1.json"
	termsURI   = "https://shop.example/records/terms-standing.json"
	ldealURI   = "https://shop.example/records/legacy-deal-7f3a1c.json"
	levtURI    = "https://shop.example/records/legacy-deal-7f3a1c-evt_2.json"
	ladjURI    = "https://shop.example/records/legacy-deal-7f3a1c-adj_1.json"
	ltermsURI  = "https://shop.example/records/legacy-terms-standing.json"
	recEvt     = "fulfillment_event/evt_2"
	recAdj     = "adjustment/adj_1"
	roleProofs = "proofs"
)

// recordSigner signs with the example's public record key, derived from a
// public label in the generator.
func recordSigner(t testing.TB) emit.SigningIdentity {
	t.Helper()
	seed := sha256.Sum256([]byte("ucp-extension example: record key"))
	id, err := emit.NewEd25519SigningIdentity(ed25519.NewKeyFromSeed(seed[:]))
	require.NoError(t, err)
	return id
}

// reseal recomputes a capsule's capsule_id and re-signs it with the record
// key, and returns the new id.
func reseal(t testing.TB, m map[string]any) string {
	t.Helper()
	delete(m, "capsule_id")
	delete(m, "signature")
	delete(m, "key_id")
	id, err := canonical.ComputeCapsuleID(m)
	require.NoError(t, err)
	m["capsule_id"] = id
	data, err := canonical.JCS(m)
	require.NoError(t, err)
	signer := recordSigner(t)
	env, err := emit.Sign(emit.BuiltPayload{CapsuleID: id, JSON: data}, signer)
	require.NoError(t, err)
	m["signature"] = hex.EncodeToString(env)
	m["key_id"] = hex.EncodeToString(signer.KeyID())
	return id
}

// edit changes the capsule served at uri, reseals it and every capsule that
// cites it (and the order member's references to them), so the links hold.
// The held checkout is not changed: tests that edit records read the order
// without it.
func (w *elWorld) edit(t testing.TB, uri string, change func(m map[string]any)) {
	t.Helper()
	moved := map[string]string{}
	m := w.capsules[uri].(map[string]any)
	old := m["capsule_id"].(string)
	change(m)
	moved[old] = reseal(t, m)
	for changed := true; changed; {
		changed = false
		for _, v := range w.capsules {
			c := v.(map[string]any)
			refs, _ := c["references"].([]any)
			touched := false
			for _, r := range refs {
				rm := r.(map[string]any)
				if d, _ := rm["digest"].(string); moved[d] != "" && rm["type"] == "agent-action-capsule" {
					rm["digest"] = moved[d]
					touched = true
				}
			}
			if touched {
				was := c["capsule_id"].(string)
				moved[was] = reseal(t, c)
				changed = true
			}
		}
	}
	mem := w.returned[ExtensionMember].(map[string]any)
	fix := func(r map[string]any) {
		if n := moved[r["digest"].(string)]; n != "" {
			r["digest"] = n
		}
	}
	fix(mem["deal"].(map[string]any))
	for _, rv := range mem["records"].([]any) {
		fix(rv.(map[string]any)["record"].(map[string]any))
	}
}

// newLegacyWorld is the 2026-12-06 deal of the vectors: its completed
// checkout, mandate and order, the business profile as the reader retained it
// at that checkout, and the records, which keep the ucp.* names.
func newLegacyWorld(t testing.TB) *elWorld {
	t.Helper()
	w := newWorld(t)
	w.capsules = map[string]any{}
	for _, f := range []struct{ uri, file string }{
		{ltermsURI, "legacy-terms-standing.json"}, {ldealURI, "legacy-deal-7f3a1c.json"},
		{levtURI, "legacy-deal-7f3a1c-evt_2.json"}, {ladjURI, "legacy-deal-7f3a1c-adj_1.json"},
	} {
		w.capsules[f.uri] = parseJSON(t, extFile(t, "vectors/capsules/"+f.file))
	}
	w.profile = parseJSON(t, extFile(t, "vectors/legacy/business-profile.json")).(map[string]any)
	w.held = parseJSON(t, extFile(t, "vectors/legacy/04-complete-checkout-response.json")).(map[string]any)
	w.mandate = parseJSON(t, extFile(t, "vectors/legacy/ap2-checkout-mandate.json")).(map[string]any)["checkout_mandate"].(string)
	w.returned = parseJSON(t, extFile(t, "vectors/legacy/order.json")).(map[string]any)
	return w
}

// editUnsigned changes the deal capsule and gives it its recomputed capsule_id
// without signing it, for a capsule AAC's own builder would refuse; the order
// member cites the new id.
func (w *elWorld) editUnsigned(t testing.TB, change func(m map[string]any)) {
	t.Helper()
	m := w.capsules[dealURI].(map[string]any)
	change(m)
	delete(m, "capsule_id")
	id, err := canonical.ComputeCapsuleID(m)
	require.NoError(t, err)
	m["capsule_id"] = id
	delete(m, "signature")
	delete(m, "key_id")
	entryOf(w)["deal"].(map[string]any)["digest"] = id
}

func entryOf(w *elWorld) map[string]any { return w.returned[ExtensionMember].(map[string]any) }

func TestLegacyDealReadUnderTheNewVersion(t *testing.T) {
	// A 2026-12-06 deal and a later order entry (the return, recorded after the
	// merchant's profile moved to 2026-12-16) read by the 2026-12-06 rules.
	w := newLegacyWorld(t)
	rs := checkBody(t, w.returned, w.policy(t, true))
	allPass(t, rs)
	assert.Equal(t, adapter.Pass, status(t, rs, PropELChain, ""))
	assert.Equal(t, adapter.Pass, status(t, rs, PropELDealRole, "deal"))
	assert.Equal(t, adapter.Pass, status(t, rs, PropELDealMandate, "deal"))
	assert.Equal(t, adapter.Pass, status(t, rs, PropELRecordEntry, recAdj))

	t.Run("a profile entry that names the newer version is not a failure", func(t *testing.T) {
		w2 := w.clone(t)
		entry := w2.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)
		require.Equal(t, "2026-12-06", entry["version"])
		entry["version"] = "2026-12-16"
		entry["schema"] = "https://agentactioncapsule.org/ucp/2026-12-16/schemas/evidence_link.json"
		allPass(t, checkBody(t, w2.returned, w2.policy(t, true)))
	})

	t.Run("the legacy checkout opened on ucp.terms reads under the retained profile", func(t *testing.T) {
		rs := checkBody(t, w.held, w.policy(t, true))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELTermsRole, "terms"))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELTermsStanding, "terms"))
	})

	t.Run("no retained profile: sealed terms are not checked, the shape still is", func(t *testing.T) {
		w2 := w.clone(t)
		p := w2.policy(t, true)
		delete(p.KeySets, KeyProfile)
		rs := checkBody(t, w2.held, p)
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELTermsStanding, "terms"))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELTermsRole, "terms"))
		// A standing-shaped capsule that cites a record is wrong without a profile too,
		// and a per-buyer capsule must name the deal. Each is resealed, so it still resolves.
		for name, tc := range map[string]struct {
			change func(m map[string]any)
			want   string
		}{
			"cites a record": {func(m map[string]any) {
				m["references"] = []any{map[string]any{"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": strings.Repeat("a", 64), "citation_purpose": "acted_on"}}
			}, "cites a record"},
			"names another deal": {func(m map[string]any) { m["effect"].(map[string]any)["external_ref"] = "deal-other" }, "external_ref"},
		} {
			w3 := w.clone(t)
			w3.edit(t, ltermsURI, tc.change)
			w3.held[ExtensionMember].(map[string]any)["terms"].(map[string]any)["digest"] = w3.capsules[ltermsURI].(map[string]any)["capsule_id"]
			p3 := w3.policy(t, true)
			delete(p3.KeySets, KeyProfile)
			r := rowOf(t, checkBody(t, w3.held, p3), PropELTermsRole, "terms")
			assert.Equal(t, adapter.Fail, r.Status, name)
			assert.Contains(t, r.Detail, tc.want, name)
		}
	})

	t.Run("AP2 without the mandate digest, and a digest without AP2", func(t *testing.T) {
		w2 := w.clone(t)
		w2.edit(t, ldealURI, func(m map[string]any) { delete(m["effect"].(map[string]any), "request_digest") })
		w2.held = w.held
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "request_digest")
		w3 := w.clone(t)
		delete(w3.held["ucp"].(map[string]any)["capabilities"].(map[string]any), ap2Capability)
		r = rowOf(t, checkBody(t, w3.returned, w3.policy(t, true)), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "no AP2 mandate")
	})

	t.Run("a legacy deal that carries the typed references of the new shape matches neither version", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, ldealURI, func(m map[string]any) {
			m["references"] = append(m["references"].([]any), map[string]any{"type": TypeUCPCheckout, "digest_alg": "SHA-256", "digest": m["effect"].(map[string]any)["response_digest"], "citation_purpose": "acted_on"})
		})
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, false)), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "terms capsule alone")
	})
}

func TestNeutralDealRecords(t *testing.T) {
	w := newWorld(t)
	mandateDigest := func(w *elWorld) string {
		d, err := canonical.JSONDigest(w.mandate)
		require.NoError(t, err)
		return d
	}
	deal := func(w *elWorld) map[string]any { return w.capsules[dealURI].(map[string]any) }
	order := func(w *elWorld) []adapter.PropertyResult {
		return checkBody(t, w.returned, w.policy(t, true))
	}

	t.Run("the neutral records read by the 2026-12-16 rules", func(t *testing.T) {
		rs := order(w)
		allPass(t, rs)
		assert.Equal(t, adapter.Pass, status(t, rs, PropELDealRole, "deal"))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELDealMandate, "deal"))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELChain, ""))
	})

	// Records are edited without the held checkout, whose digest the deal commits to.
	cases := []struct {
		name   string
		change func(m map[string]any)
		want   string
	}{
		{"a request_digest on a commerce.deal", func(m map[string]any) {
			m["effect"].(map[string]any)["request_digest"] = strings.Repeat("a", 64)
		}, "request_digest"},
		{"no protocol reference", func(m map[string]any) {
			m["references"] = []any{m["references"].([]any)[0], m["references"].([]any)[2]}
		}, "0 protocol references"},
		{"two protocol references", func(m map[string]any) {
			refs := m["references"].([]any)
			m["references"] = append(refs, copyJSON(t, refs[1]))
		}, "2 protocol references"},
		{"a protocol reference that is not the response_digest", func(m map[string]any) {
			m["references"].([]any)[1].(map[string]any)["digest"] = strings.Repeat("b", 64)
		}, "does not equal response_digest"},
		{"an ACP protocol reference on a UCP checkout", func(m map[string]any) {
			m["references"].([]any)[1].(map[string]any)["type"] = TypeACPCheckoutSession
		}, "not ucp.checkout"},
		{"an ACP reference beside the UCP one", func(m map[string]any) {
			refs := m["references"].([]any)
			extra := copyJSON(t, refs[1]).(map[string]any)
			extra["type"] = TypeACPCheckoutSession
			m["references"] = append(refs, extra)
		}, "2 protocol references"},
		{"two approval proofs", func(m map[string]any) {
			refs := m["references"].([]any)
			m["references"] = append(refs, copyJSON(t, refs[2]))
		}, "more than one approval proof"},
		{"a reference not cited acted_on", func(m map[string]any) {
			m["references"].([]any)[1].(map[string]any)["citation_purpose"] = "context"
		}, "acted_on"},
		{"a reference with another digest_alg", func(m map[string]any) {
			m["references"].([]any)[2].(map[string]any)["digest_alg"] = "SHA-512"
		}, "SHA-256 typed digest"},
		{"no terms capsule reference", func(m map[string]any) {
			m["references"] = []any{m["references"].([]any)[1], m["references"].([]any)[2]}
		}, "cites 0 capsules"},
	}
	for _, tc := range cases {
		for _, withHeld := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: ", no held checkout", true: ", held checkout"}[withHeld], func(t *testing.T) {
				w2 := w.clone(t)
				if !withHeld {
					w2.held = nil
				}
				w2.edit(t, dealURI, tc.change)
				rs := checkBody(t, w2.returned, w2.policy(t, true))
				r := rowOf(t, rs, PropELDealRole, "deal")
				assert.Equal(t, adapter.Fail, r.Status)
				assert.Contains(t, r.Detail, tc.want)
				assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""), "an invalid deal is no chain")
			})
		}
	}

	t.Run("digests that are JSON objects do not panic", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		assert.NotPanics(t, func() {
			w2.editUnsigned(t, func(m map[string]any) {
				m["effect"].(map[string]any)["response_digest"] = map[string]any{"a": "x"}
				m["references"].([]any)[1].(map[string]any)["digest"] = map[string]any{"a": "x"}
			})
			r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal")
			assert.Equal(t, adapter.Fail, r.Status)
		})
	})

	t.Run("a reference without a type is malformed, not an unaccepted proof", func(t *testing.T) {
		for _, bad := range []any{nil, "", true} {
			w2 := w.clone(t)
			w2.held = nil
			w2.editUnsigned(t, func(m map[string]any) {
				ref := m["references"].([]any)[2].(map[string]any)
				if bad == nil {
					delete(ref, "type")
				} else {
					ref["type"] = bad
				}
			})
			r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal")
			assert.Equal(t, adapter.Fail, r.Status, "%v", bad)
			assert.Contains(t, r.Detail, "no type")
		}
	})

	t.Run("AAC's own reference metadata is admitted", func(t *testing.T) {
		w2 := w.clone(t)
		w2.edit(t, dealURI, func(m map[string]any) {
			m["references"].([]any)[0].(map[string]any)["retention"] = map[string]any{"declarant": "shop.example", "retained_until": "2030-01-01T00:00:00Z"}
		})
		assert.Equal(t, adapter.Pass, status(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal"))
	})

	t.Run("an entry or per-buyer terms capsule not cited acted_on", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, evtURI, func(m map[string]any) { m["references"].([]any)[0].(map[string]any)["citation_purpose"] = "context" })
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELRecordEntry, recEvt)
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "acted_on")
	})

	t.Run("the 2026-12-06 rules have no citation_purpose rule", func(t *testing.T) {
		lw := newLegacyWorld(t)
		lw.held = nil
		lw.edit(t, levtURI, func(m map[string]any) { delete(m["references"].([]any)[0].(map[string]any), "citation_purpose") })
		assert.Equal(t, adapter.Pass, status(t, checkBody(t, lw.returned, lw.policy(t, true)), PropELRecordEntry, recEvt))
	})

	t.Run("a malformed mandate citation is a failure, not an absent proof", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, dealURI, func(m map[string]any) { m["references"].([]any)[2].(map[string]any)["digest_alg"] = "SHA-512" })
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealMandate, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.NotContains(t, r.Detail, "no approval proof")
	})

	t.Run("references in another order read the same", func(t *testing.T) {
		w2 := w.clone(t)
		w2.edit(t, dealURI, func(m map[string]any) {
			refs := m["references"].([]any)
			m["references"] = []any{refs[2], refs[1], refs[0]}
		})
		allPass(t, checkBody(t, w2.returned, w2.policy(t, true)))
	})

	t.Run("no approval proof is reported, never approved", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, dealURI, func(m map[string]any) { m["references"] = m["references"].([]any)[:2] })
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELDealRole, "deal"))
		r := rowOf(t, rs, PropELDealMandate, "deal")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "no approval proof")
		assert.NotContains(t, r.Detail, "approved by")
	})

	t.Run("an approval proof of a type this reader does not accept is unresolved, not an approval", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, dealURI, func(m map[string]any) { m["references"].([]any)[2].(map[string]any)["type"] = "other.proof" })
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELDealRole, "deal"))
		r := rowOf(t, rs, PropELDealMandate, "deal")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "other.proof")
	})

	t.Run("the cited mandate must be the supplied one", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.mandate = "not-the-mandate"
		assert.Equal(t, adapter.Fail, status(t, order(w2), PropELDealMandate, "deal"))
		w3 := w.clone(t)
		w3.held = nil
		w3.mandate = ""
		r := rowOf(t, order(w3), PropELDealMandate, "deal")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "no mandate was supplied")
	})

	t.Run("a mandate cited by a checkout without AP2", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.held["ucp"].(map[string]any)["capabilities"].(map[string]any), ap2Capability)
		r := rowOf(t, order(w2), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "AP2 mandate")
	})

	t.Run("the cited mandate digest is the JSON digest of the mandate string", func(t *testing.T) {
		assert.Equal(t, mandateDigest(w), deal(w)["references"].([]any)[2].(map[string]any)["digest"])
	})
}

func TestMixedNamesMatchNeitherVersion(t *testing.T) {
	w := newWorld(t)
	retag := func(typ string) func(m map[string]any) {
		return func(m map[string]any) { m["effect"].(map[string]any)["type"] = typ }
	}
	for _, tc := range []struct {
		name string
		uri  string
		typ  string
		row  string
		role string
	}{
		{"legacy terms under a commerce.deal", termsURI, "ucp.terms", PropELDealRole, "deal"},
		{"a legacy entry under a commerce.deal", evtURI, "ucp.order_entry", PropELRecordEntry, recEvt},
		{"a legacy return under a commerce.deal", adjURI, "ucp.order_entry", PropELRecordEntry, recAdj},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w2 := w.clone(t)
			w2.held = nil
			w2.edit(t, tc.uri, retag(tc.typ))
			rs := checkBody(t, w2.returned, w2.policy(t, true))
			r := rowOf(t, rs, tc.row, tc.role)
			assert.Equal(t, adapter.Fail, r.Status)
			assert.Contains(t, r.Detail, "mix the two sets of names")
			assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""))
		})
	}

	lw := newLegacyWorld(t)
	for _, tc := range []struct {
		name string
		uri  string
		typ  string
		row  string
		role string
	}{
		{"commerce terms under a ucp.deal", ltermsURI, "commerce.terms", PropELDealRole, "deal"},
		{"a commerce entry under a ucp.deal", levtURI, "commerce.order_entry", PropELRecordEntry, recEvt},
		{"a commerce return under a ucp.deal", ladjURI, "commerce.order_entry", PropELRecordEntry, recAdj},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w2 := lw.clone(t)
			w2.held = nil
			w2.edit(t, tc.uri, retag(tc.typ))
			rs := checkBody(t, w2.returned, w2.policy(t, true))
			r := rowOf(t, rs, tc.row, tc.role)
			assert.Equal(t, adapter.Fail, r.Status)
			assert.Contains(t, r.Detail, "mix the two sets of names")
			assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""))
		})
	}

	t.Run("a name that is neither version's", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, dealURI, retag("shop.deal"))
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, `"commerce.deal" or "ucp.deal"`)
	})

	t.Run("without the deal capsule the entries still have to agree", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held = nil
		w2.edit(t, evtURI, retag("ucp.order_entry"))
		delete(w2.capsules, dealURI)
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELRecordEntry, recAdj))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""))
	})

	t.Run("an unresolved terms capsule leaves the deal under its own names", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.capsules, termsURI)
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELDealRole, "deal"))
	})
}

func TestMemberAdmitsProofsAndProfileCards(t *testing.T) {
	w := newWorld(t)
	cfg := func(w *elWorld) map[string]any {
		return w.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
	}
	dealRef := func(w *elWorld) map[string]any { return entryOf(w)["deal"].(map[string]any) }

	t.Run("proofs on the deal and on a record are admitted", func(t *testing.T) {
		require.Contains(t, dealRef(w), roleProofs)
		assert.Equal(t, adapter.Pass, status(t, checkBody(t, w.returned, w.policy(t, true)), PropELMember, ""))
	})
	t.Run("proofs must be an HTTPS URL", func(t *testing.T) {
		for _, bad := range []any{"http://shop.example/p.json", "", 7, nil} {
			w2 := w.clone(t)
			dealRef(w2)[roleProofs] = bad
			r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELMember, "")
			assert.Equal(t, adapter.Fail, r.Status, "%v", bad)
		}
	})
	t.Run("proofs are not admitted on the terms reference", func(t *testing.T) {
		w2 := w.clone(t)
		w2.presented[ExtensionMember].(map[string]any)["terms"].(map[string]any)[roleProofs] = "https://shop.example/p.json"
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELMember, ""))
	})

	t.Run("the merchant's card and Evidence Request endpoint are admitted, each alone", func(t *testing.T) {
		require.Contains(t, cfg(w), "history_card")
		require.Contains(t, cfg(w), "evidence_requests")
		assert.Equal(t, adapter.Pass, status(t, checkBody(t, w.presented, w.policy(t, true)), PropELProfile, ""))
		for _, drop := range []string{"history_card", "evidence_requests"} {
			w2 := w.clone(t)
			delete(cfg(w2), drop)
			assert.Equal(t, adapter.Pass, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELProfile, ""), drop)
		}
	})
	t.Run("malformed card and endpoint members are refused", func(t *testing.T) {
		for name, change := range map[string]func(c map[string]any){
			"card without form":          func(c map[string]any) { delete(c["history_card"].(map[string]any), "form") },
			"card with an empty form":    func(c map[string]any) { c["history_card"].(map[string]any)["form"] = "" },
			"card with an http uri":      func(c map[string]any) { c["history_card"].(map[string]any)["uri"] = "http://shop.example/h" },
			"card with an extra member":  func(c map[string]any) { c["history_card"].(map[string]any)["x"] = 1 },
			"card that is not an object": func(c map[string]any) { c["history_card"] = "https://shop.example/h" },
			"endpoint without a uri":     func(c map[string]any) { delete(c["evidence_requests"].(map[string]any), "uri") },
			"endpoint with a form":       func(c map[string]any) { c["evidence_requests"].(map[string]any)["form"] = "x" },
			"endpoint with an http uri":  func(c map[string]any) { c["evidence_requests"].(map[string]any)["uri"] = "http://shop.example/e" },
			"unknown config member":      func(c map[string]any) { c["history"] = true },
		} {
			w2 := w.clone(t)
			change(cfg(w2))
			assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELProfile, ""), name)
		}
	})
	t.Run("the legacy profile is read as before", func(t *testing.T) {
		lw := newLegacyWorld(t)
		assert.Equal(t, adapter.Pass, status(t, checkBody(t, lw.held, lw.policy(t, true)), PropELProfile, ""))
	})
}
