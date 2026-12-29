// SPDX-License-Identifier: Apache-2.0

package ucp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/ucp"
)

func pinFindRow(t *testing.T, rs []adapter.PropertyResult, check, tgt string) adapter.PropertyResult {
	t.Helper()
	for _, r := range rs {
		if adapter.CheckName(r) == check && r.DetailFields["target"] == tgt {
			return r
		}
	}
	t.Fatalf("row %q (target=%q) not found in %+v", check, tgt, rs)
	return adapter.PropertyResult{}
}

func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// TestWireEdgePins records present behaviour for edge-case wire shapes
// (nulls, non-string array elements, mixed-type key_ops, cross-form
// unexpected members, and recorded non-object/null entries) on untouched main
// before replacing untyped JSON maps with typed structs.
func TestWireEdgePins(t *testing.T) {
	const (
		pinX   = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
		pinY   = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
		pinKID = "k1"
	)

	ad := ucp.Adapter{}

	t.Run("key_ops mixed array and null", func(t *testing.T) {
		hdr := b64u(`{"alg":"ES256","kid":"` + pinKID + `"}`)
		raw := []byte(`{"id":"chk_1","status":"ready_for_complete","ap2":{"merchant_authorization":"` + hdr + `..AA"}}`)

		mixedPolicy := adapter.TrustPolicy{
			KeySets: map[string]json.RawMessage{
				ucp.KeySetName: json.RawMessage(`{"keys":[{"kid":"` + pinKID + `","kty":"EC","crv":"P-256","x":"` + pinX + `","y":"` + pinY + `","key_ops":["verify",123]}]}`),
			},
		}
		keyRow := pinFindRow(t, ad.Check(raw, mixedPolicy), ucp.PropMAKey, "")
		assert.Equal(t, adapter.Pass, keyRow.Status)
		assert.Equal(t, `kid "k1"`, keyRow.Detail)

		nullOpsPolicy := adapter.TrustPolicy{
			KeySets: map[string]json.RawMessage{
				ucp.KeySetName: json.RawMessage(`{"keys":[{"kid":"` + pinKID + `","kty":"EC","crv":"P-256","x":"` + pinX + `","y":"` + pinY + `","key_ops":null}]}`),
			},
		}
		keyRow = pinFindRow(t, ad.Check(raw, nullOpsPolicy), ucp.PropMAKey, "")
		assert.Equal(t, adapter.Fail, keyRow.Status)
		assert.Equal(t, `kid "k1" is not listed among the keys usable for verification (a key with that kid is key_ops without "verify")`, keyRow.Detail)
	})

	t.Run("merchant_authorization null and header edge cases", func(t *testing.T) {
		rawNull := []byte(`{"id":"chk_1","status":"ready_for_complete","ap2":{"merchant_authorization":null}}`)
		rs := ad.Check(rawNull, adapter.TrustPolicy{})
		assert.Equal(t, adapter.Pass, pinFindRow(t, rs, ucp.PropMAPresent, "").Status)
		form := pinFindRow(t, rs, ucp.PropMAForm, "")
		assert.Equal(t, adapter.Fail, form.Status)
		assert.Equal(t, "ap2.merchant_authorization is not a string", form.Detail)

		hdrEmptyAlg := b64u(`{"alg":"","kid":"k1"}`)
		rs = ad.Check([]byte(`{"id":"chk_1","ap2":{"merchant_authorization":"`+hdrEmptyAlg+`..AA"}}`), adapter.TrustPolicy{})
		assert.Equal(t, adapter.Pass, pinFindRow(t, rs, ucp.PropMAForm, "").Status)
		algRow := pinFindRow(t, rs, ucp.PropMAAlg, "")
		assert.Equal(t, adapter.Fail, algRow.Status)
		assert.Equal(t, `alg "" is not one AP2 accepts (ES256, ES384, ES512)`, algRow.Detail)

		hdrNullCrit := b64u(`{"alg":"ES256","kid":"k1","crit":null}`)
		rs = ad.Check([]byte(`{"id":"chk_1","ap2":{"merchant_authorization":"`+hdrNullCrit+`..AA"}}`), adapter.TrustPolicy{})
		form = pinFindRow(t, rs, ucp.PropMAForm, "")
		assert.Equal(t, adapter.Fail, form.Status)
		assert.Equal(t, "protected header has crit, and no extension is understood", form.Detail)
	})

	t.Run("judge ucp.status null and profile listsNoKeys shapes", func(t *testing.T) {
		co := []byte(`{"id":"chk_1","status":"ready_for_complete","ucp":{"status":null}}`)
		j := ucp.Judge(co, adapter.TrustPolicy{})
		assert.Equal(t, ucp.NotValid, j.Verdict)
		assert.Contains(t, j.Reasons, `the response's ucp.status is not "success": the seller reports that the operation failed`)

		coGood := []byte(`{"id":"chk_1","status":"ready_for_complete","ap2":{"merchant_authorization":"` + b64u(`{"alg":"ES256","kid":"k1"}`) + `..AA"}}`)
		jNullKey := ucp.Judge(coGood, adapter.TrustPolicy{
			KeySets: map[string]json.RawMessage{ucp.KeyProfile: json.RawMessage(`{"keys":[null]}`)},
		})
		assert.Equal(t, ucp.NotValid, jNullKey.Verdict)
		assert.NotContains(t, jNullKey.Reasons, "the seller profile lists no keys")
		assert.Equal(t, "the trust policy's ucp.keys is unreadable: keys[0] is not an object", pinFindRow(t, jNullKey.Properties, ucp.PropMAKey, "").Detail)

		jBadKeys := ucp.Judge(coGood, adapter.TrustPolicy{
			KeySets: map[string]json.RawMessage{ucp.KeyProfile: json.RawMessage(`{"keys":"bad"}`)},
		})
		assert.Equal(t, ucp.NotValid, jBadKeys.Verdict)
		assert.Contains(t, jBadKeys.Reasons, "the seller profile lists no keys")
	})

	t.Run("evidence_link cross-form members, non-object records and recorded entries", func(t *testing.T) {
		const ext = ucp.ExtensionMember
		zeroHex := "0000000000000000000000000000000000000000000000000000000000000000"

		// Checkout member with order-only "deal" key.
		coWithDeal := []byte(`{"id":"chk_1","status":"ready_for_complete","` + ext + `":{"deal_id":"d1","deal":{},"terms":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + zeroHex + `","uri":"https://shop.example/t.json","document_uri":"https://shop.example/doc.json"}}}`)
		row := pinFindRow(t, ad.Check(coWithDeal, adapter.TrustPolicy{}), ucp.PropELMember, "")
		assert.Equal(t, adapter.Fail, row.Status)
		assert.Equal(t, `unexpected member "deal"`, row.Detail)

		// Order member with checkout-only "terms" key and non-object records element.
		ordBad := []byte(`{"id":"ord_1","checkout_id":"chk_1","` + ext + `":{"deal_id":"d1","terms":{},"records":[123]}}`)
		row = pinFindRow(t, ad.Check(ordBad, adapter.TrustPolicy{}), ucp.PropELMember, "")
		assert.Equal(t, adapter.Fail, row.Status)
		assert.Equal(t, `unexpected member "terms"; records[0]: target is not a fulfillment_event or adjustment with an id`, row.Detail)

		// Mandate embedding null extension member + non-object capsule in RecordedCapsules.
		mandate := b64u(`{"alg":"ES256","kid":"p1"}`) + "." + b64u(`{"id":"chk_1","`+ext+`":null}`) + ".AA"
		coValid := []byte(`{"id":"chk_1","status":"ready_for_complete","` + ext + `":{"deal_id":"d1","terms":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + zeroHex + `","uri":"https://shop.example/t.json","document_uri":"https://shop.example/doc.json"}}}`)
		pol := adapter.TrustPolicy{
			Pins: map[string]string{ucp.PinKeysOrigin: "https://shop.example"},
			Recorded: map[string]json.RawMessage{
				ucp.RecordedMandate:  json.RawMessage(`"` + mandate + `"`),
				ucp.RecordedCapsules: json.RawMessage(`{"https://shop.example/t.json":"not-an-object"}`),
			},
		}
		rs := ad.Check(coValid, pol)
		mm := pinFindRow(t, rs, ucp.PropELMandateMatch, "")
		assert.Equal(t, adapter.Fail, mm.Status)
		assert.Equal(t, "mandate_scope_mismatch: the mandate's embedded checkout carries no extension member", mm.Detail)
		res := pinFindRow(t, rs, ucp.PropELResolved, "terms")
		assert.Equal(t, adapter.NotChecked, res.Status)
		assert.Equal(t, "unresolved: the capsule supplied for https://shop.example/t.json is not an object", res.Detail)

		// RecordedTermsFiles holding JSON null digests to SHA-256("null").
		nullDigest := sha256.Sum256([]byte("null"))
		nullHex := hex.EncodeToString(nullDigest[:])
		capBody := `{"canonicalization_id":"jcs","effect":{"external_ref":"d1","response_digest":"` + nullHex + `","status":"confirmed","type":"commerce.terms"},"format_version":"4","references":[]}`
		// Compute capsule_id = SHA-256(JCS(capBody)) directly because capBody is already canonical JCS.
		capSum := sha256.Sum256([]byte(capBody))
		capID := hex.EncodeToString(capSum[:])
		fullCap := `{"canonicalization_id":"jcs","capsule_id":"` + capID + `","effect":{"external_ref":"d1","response_digest":"` + nullHex + `","status":"confirmed","type":"commerce.terms"},"format_version":"4","references":[]}`
		coTerms := []byte(`{"id":"chk_1","status":"ready_for_complete","` + ext + `":{"deal_id":"d1","terms":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + capID + `","uri":"https://shop.example/t.json","document_uri":"https://shop.example/doc.json"}}}`)
		polNullDoc := adapter.TrustPolicy{
			Pins: map[string]string{ucp.PinKeysOrigin: "https://shop.example"},
			Recorded: map[string]json.RawMessage{
				ucp.RecordedCapsules:   json.RawMessage(`{"https://shop.example/t.json":` + fullCap + `}`),
				ucp.RecordedTermsFiles: json.RawMessage(`{"https://shop.example/doc.json":null}`),
			},
		}
		docRow := pinFindRow(t, ad.Check(coTerms, polNullDoc), ucp.PropELTermsDocument, "terms")
		assert.Equal(t, adapter.Pass, docRow.Status)
		assert.Equal(t, nullHex, docRow.Detail)
	})

	t.Run("profile config record_kids and card_forms edge types", func(t *testing.T) {
		const ext = ucp.ExtensionMember
		zeroHex := "0000000000000000000000000000000000000000000000000000000000000000"
		co := []byte(`{"id":"chk_1","status":"ready_for_complete","` + ext + `":{"deal_id":"d1","terms":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + zeroHex + `","uri":"https://shop.example/t.json","document_uri":"https://shop.example/doc.json"}}}`)
		baseKey := `{"kid":"r1","kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
		sealed := `{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":"` + zeroHex + `","uri":"https://shop.example/s.json","document_uri":"https://shop.example/sdoc.json"}`

		for _, tc := range []struct {
			name   string
			cfg    string
			detail string
		}{
			{"record_kids not array", `{"record_kids":"r1","sealed_terms":` + sealed + `}`, "config.record_kids is empty or absent"},
			{"record_kids non-string member", `{"record_kids":[123],"sealed_terms":` + sealed + `}`, "config.record_kids has a member that is not a string"},
			{"record_kids empty member", `{"record_kids":[""],"sealed_terms":` + sealed + `}`, "config.record_kids has an empty member"},
			{"card_forms null", `{"record_kids":["r1"],"sealed_terms":` + sealed + `,"card_forms":null}`, "config.card_forms is not an array"},
			{"sealed_terms absent", `{"record_kids":["r1"]}`, `config.sealed_terms: type is not "agent-action-capsule"`},
			{"sealed_terms null", `{"record_kids":["r1"],"sealed_terms":null}`, `config.sealed_terms: type is not "agent-action-capsule"`},
			{"sealed_terms number", `{"record_kids":["r1"],"sealed_terms":123}`, `config.sealed_terms: type is not "agent-action-capsule"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				prof := `{"keys":[` + baseKey + `],"ucp":{"capabilities":{"` + ext + `":[{"config":` + tc.cfg + `}]}}}`
				pol := adapter.TrustPolicy{
					Pins: map[string]string{
						ucp.PinKeysOrigin:    "https://shop.example",
						ucp.PinProfileOrigin: "https://shop.example",
					},
					KeySets: map[string]json.RawMessage{
						ucp.KeyProfile: json.RawMessage(prof),
					},
				}
				row := pinFindRow(t, ad.Check(co, pol), ucp.PropELProfile, "")
				require.Equal(t, adapter.Fail, row.Status)
				assert.Equal(t, tc.detail, row.Detail)
			})
		}
	})

	t.Run("single-pass jsonv2 decode preserves exact ijson error text", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			raw    []byte
			detail string
		}{
			{"nested duplicate in unknown member", []byte(`{"id":"chk_1","extra":{"a":1,"a":2}}`), `not I-JSON: duplicate member "a"`},
			{"lone surrogate in unknown member", []byte(`{"id":"chk_1","extra":"\ud800"}`), "not I-JSON: lone high surrogate escape at offset 23"},
			{"trailing data after object", []byte(`{"id":"chk_1"} {}`), "not I-JSON: trailing data after the JSON value"},
			{"invalid UTF-8 in unknown member", []byte("{\"id\":\"chk_1\",\"extra\":\"\xff\"}"), "not I-JSON: not valid UTF-8"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				row := pinFindRow(t, ad.Check(tc.raw, adapter.TrustPolicy{}), ucp.PropCheckoutSchema, "")
				assert.Equal(t, adapter.Fail, row.Status)
				assert.Equal(t, tc.detail, row.Detail)
			})
		}
	})
}
