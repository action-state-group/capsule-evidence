// SPDX-License-Identifier: Apache-2.0

// Standalone generator for fixed-bytes characterization inputs and expected
// outputs of package acp. Run explicitly in a checkout of the pinned release
// tag (go/v0.19.0), never from `go test`:
//
//	mkdir -p /tmp/acp-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/acp-v0190
//	cd /tmp/acp-v0190/go && go run ./store/adapter/acp/testdata/genfixed -out <repo>/go/store/adapter/acp/testdata/fixed
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/acp"
)

type fixedPolicyInput struct {
	Now      string              `json:"now,omitempty"`
	Pins     map[string]string   `json:"pins,omitempty"`
	Keys     map[string][]string `json:"keys,omitempty"`
	KeySets  map[string]string   `json:"key_sets,omitempty"`
	Recorded map[string]string   `json:"recorded,omitempty"`
}

type fixedCheckInput struct {
	Name    string           `json:"name"`
	RawText string           `json:"raw_text,omitempty"`
	RawHex  string           `json:"raw_hex,omitempty"`
	Policy  fixedPolicyInput `json:"policy"`
}

type fixedPropertyRow struct {
	Property     string            `json:"property"`
	Status       adapter.Status    `json:"status"`
	Method       string            `json:"method"`
	Detail       string            `json:"detail"`
	DetailFields map[string]string `json:"detail_fields,omitempty"`
	WireJSON     string            `json:"wire_json"`
}

type fixedCheckExpected struct {
	Name string             `json:"name"`
	Rows []fixedPropertyRow `json:"rows"`
}

type fixedMetadataExpected struct {
	Name         string               `json:"name"`
	NativeObject adapter.NativeObject `json:"native_object"`
}

// Synthetic ACP 2026-04-17 objects (no real credentials or settlement preimages).
const baseCheckoutSession = `{
  "id": "cs_fixed_001",
  "protocol": {
    "version": "2026-04-17"
  },
  "capabilities": {
    "payment": {
      "handlers": []
    },
    "interventions": {
      "supported": [],
      "required": [],
      "enforcement": "conditional"
    }
  },
  "status": "ready_for_payment",
  "currency": "usd",
  "line_items": [
    {
      "id": "li_fixed_1",
      "item": {
        "id": "item_fixed_1"
      },
      "quantity": 1,
      "name": "Fixed Test Widget",
      "unit_amount": 300,
      "totals": [
        {
          "type": "subtotal",
          "display_text": "Subtotal",
          "amount": 300
        },
        {
          "type": "total",
          "display_text": "Total",
          "amount": 300
        }
      ]
    }
  ],
  "totals": [
    {
      "type": "subtotal",
      "display_text": "Subtotal",
      "amount": 300
    },
    {
      "type": "total",
      "display_text": "Total",
      "amount": 300
    }
  ],
  "fulfillment_options": [],
  "messages": [],
  "links": [
    {
      "type": "terms_of_use",
      "url": "https://merchant.example/legal/terms-of-use"
    }
  ]
}`

const baseCheckoutSessionWithOrder = `{
  "id": "cs_fixed_001",
  "protocol": {
    "version": "2026-04-17"
  },
  "capabilities": {
    "payment": {
      "handlers": []
    },
    "interventions": {
      "supported": [],
      "required": [],
      "enforcement": "conditional"
    }
  },
  "status": "completed",
  "currency": "usd",
  "line_items": [
    {
      "id": "li_fixed_1",
      "item": {
        "id": "item_fixed_1"
      },
      "quantity": 1,
      "name": "Fixed Test Widget",
      "unit_amount": 300,
      "totals": [
        {
          "type": "subtotal",
          "display_text": "Subtotal",
          "amount": 300
        },
        {
          "type": "total",
          "display_text": "Total",
          "amount": 300
        }
      ]
    }
  ],
  "totals": [
    {
      "type": "subtotal",
      "display_text": "Subtotal",
      "amount": 300
    },
    {
      "type": "total",
      "display_text": "Total",
      "amount": 300
    }
  ],
  "fulfillment_options": [],
  "messages": [],
  "links": [
    {
      "type": "terms_of_use",
      "url": "https://merchant.example/legal/terms-of-use"
    }
  ],
  "order": {
    "id": "ord_fixed_001",
    "checkout_session_id": "cs_fixed_001",
    "permalink_url": "https://merchant.example/orders/ord_fixed_001"
  }
}`

const baseDelegatePayment = `{
  "id": "vt_fixed_001",
  "created": "2026-10-17T12:00:00Z",
  "metadata": {
    "source": "agent_checkout",
    "merchant_id": "test_merchant"
  }
}`

const baseOrderEvent = `{
  "type": "order_create",
  "data": {
    "type": "order",
    "id": "ord_fixed_001",
    "checkout_session_id": "cs_fixed_001",
    "permalink_url": "https://merchant.example/orders/ord_fixed_001",
    "status": "created",
    "line_items": [
      {
        "id": "li_fixed_1",
        "title": "Fixed Test Widget",
        "quantity": {
          "ordered": 1,
          "current": 1,
          "fulfilled": 0
        },
        "unit_price": 300,
        "subtotal": 300
      }
    ],
    "totals": [
      {
        "type": "subtotal",
        "display_text": "Subtotal",
        "amount": 300
      },
      {
        "type": "total",
        "display_text": "Total",
        "amount": 300
      }
    ]
  }
}`

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func pinDigest(octets []byte) fixedPolicyInput {
	return fixedPolicyInput{
		Pins: map[string]string{acp.PinCarriedDigest: sha256Hex(octets)},
	}
}

func replaceOnce(s, old, newVal string) string {
	if !strings.Contains(s, old) {
		panic(fmt.Sprintf("replaceOnce: %q not found", old))
	}
	return strings.Replace(s, old, newVal, 1)
}

func toTrustPolicy(in fixedPolicyInput) adapter.TrustPolicy {
	var tp adapter.TrustPolicy
	if in.Now != "" {
		tm, err := time.Parse(time.RFC3339, in.Now)
		must(err)
		tp.Now = tm
	}
	if len(in.Pins) > 0 {
		tp.Pins = in.Pins
	}
	if len(in.Keys) > 0 {
		tp.Keys = in.Keys
	}
	if len(in.KeySets) > 0 {
		tp.KeySets = make(map[string]json.RawMessage, len(in.KeySets))
		for k, v := range in.KeySets {
			tp.KeySets[k] = json.RawMessage(v)
		}
	}
	if len(in.Recorded) > 0 {
		tp.Recorded = make(map[string]json.RawMessage, len(in.Recorded))
		for k, v := range in.Recorded {
			tp.Recorded[k] = json.RawMessage(v)
		}
	}
	return tp
}

func decodeInputBytes(in fixedCheckInput) []byte {
	if in.RawHex != "" {
		b, err := hex.DecodeString(in.RawHex)
		must(err)
		return b
	}
	return []byte(in.RawText)
}

func snapshotRows(rs []adapter.PropertyResult) []fixedPropertyRow {
	out := make([]fixedPropertyRow, len(rs))
	for i, r := range rs {
		wire, err := json.Marshal(r)
		must(err)
		out[i] = fixedPropertyRow{
			Property:     r.Property,
			Status:       r.Status,
			Method:       r.Method,
			Detail:       r.Detail,
			DetailFields: r.DetailFields,
			WireJSON:     string(wire),
		}
	}
	return out
}

func buildCheckoutSessionCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	matchP := pinDigest([]byte(baseCheckoutSession))
	mismatchP := fixedPolicyInput{Pins: map[string]string{acp.PinCarriedDigest: strings.Repeat("a", 64)}}
	badPinP := fixedPolicyInput{Pins: map[string]string{acp.PinCarriedDigest: "NOT-64-HEX"}}

	return []fixedCheckInput{
		{Name: "valid-with-digest-pin", RawText: baseCheckoutSession, Policy: matchP},
		{Name: "valid-without-digest-pin", RawText: baseCheckoutSession, Policy: emptyP},
		{Name: "refusal-digest-mismatch", RawText: baseCheckoutSession, Policy: mismatchP},
		{Name: "refusal-digest-whitespace-changed", RawText: baseCheckoutSession + "\n", Policy: matchP},
		{Name: "refusal-malformed-digest-pin", RawText: baseCheckoutSession, Policy: badPinP},
		{Name: "refusal-signature-claim-member", RawText: replaceOnce(baseCheckoutSession, `"currency": "usd",`, `"currency": "usd", "signature": "eyJhbGciOiJFUzI1NiJ9..c2ln",`), Policy: emptyP},
		{Name: "refusal-lone-surrogate", RawText: replaceOnce(baseCheckoutSession, `"usd"`, `"usd\udc00"`), Policy: emptyP},
		{Name: "refusal-invalid-utf8", RawHex: hex.EncodeToString([]byte(replaceOnce(baseCheckoutSession, `"usd"`, "\"usd\xff\""))), Policy: emptyP},
		// Point 3 edge matrix for CheckoutSession:
		{Name: "edge-missing-member", RawText: replaceOnce(baseCheckoutSession, `  "currency": "usd",`+"\n", ""), Policy: emptyP},
		{Name: "edge-extra-member", RawText: replaceOnce(baseCheckoutSession, `"currency": "usd",`, `"currency": "usd", "unexpected_field": "x",`), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text", RawText: replaceOnce(baseCheckoutSession, `"currency": "usd"`, `"currency": 840`), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number", RawText: replaceOnce(baseCheckoutSession, `"unit_amount": 300`, `"unit_amount": "300"`), Policy: emptyP},
		{Name: "edge-null-member", RawText: replaceOnce(baseCheckoutSession, `"currency": "usd"`, `"currency": null`), Policy: emptyP},
		{Name: "edge-case-variant-currency", RawText: replaceOnce(baseCheckoutSession, `"currency": "usd"`, `"Currency": "usd"`), Policy: emptyP},
		{Name: "edge-case-variant-status", RawText: replaceOnce(baseCheckoutSession, `"status": "ready_for_payment"`, `"Status": "ready_for_payment"`), Policy: emptyP},
	}
}

func buildCheckoutSessionWithOrderCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	matchP := pinDigest([]byte(baseCheckoutSessionWithOrder))

	return []fixedCheckInput{
		{Name: "valid-with-digest-pin", RawText: baseCheckoutSessionWithOrder, Policy: matchP},
		{Name: "valid-without-digest-pin", RawText: baseCheckoutSessionWithOrder, Policy: emptyP},
		// Point 3 edge matrix for CheckoutSessionWithOrder:
		{Name: "edge-missing-member-order-permalink", RawText: replaceOnce(baseCheckoutSessionWithOrder, `,
    "permalink_url": "https://merchant.example/orders/ord_fixed_001"`, ""), Policy: emptyP},
		{Name: "edge-extra-member-on-order", RawText: replaceOnce(baseCheckoutSessionWithOrder, `"id": "ord_fixed_001",`, `"id": "ord_fixed_001", "unexpected_field": "x",`), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text", RawText: replaceOnce(baseCheckoutSessionWithOrder, `"id": "ord_fixed_001"`, `"id": 1001`), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number", RawText: replaceOnce(baseCheckoutSessionWithOrder, `"unit_amount": 300`, `"unit_amount": "300"`), Policy: emptyP},
		{Name: "edge-null-member-order", RawText: replaceOnce(baseCheckoutSessionWithOrder, `"order": {
    "id": "ord_fixed_001",
    "checkout_session_id": "cs_fixed_001",
    "permalink_url": "https://merchant.example/orders/ord_fixed_001"
  }`, `"order": null`), Policy: emptyP},
		{Name: "edge-case-variant-order-key", RawText: replaceOnce(baseCheckoutSessionWithOrder, `"order": {`, `"Order": {`), Policy: emptyP},
	}
}

func buildDelegatePaymentCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	matchP := pinDigest([]byte(baseDelegatePayment))

	return []fixedCheckInput{
		{Name: "valid-with-digest-pin", RawText: baseDelegatePayment, Policy: matchP},
		{Name: "valid-without-digest-pin", RawText: baseDelegatePayment, Policy: emptyP},
		// Point 3 edge matrix for DelegatePaymentResponse (schema has no numeric fields; covers wrong type number->text and text->object):
		{Name: "edge-missing-member", RawText: replaceOnce(baseDelegatePayment, `  "created": "2026-10-17T12:00:00Z",`+"\n", ""), Policy: emptyP},
		{Name: "edge-extra-member", RawText: replaceOnce(baseDelegatePayment, `"id": "vt_fixed_001",`, `"id": "vt_fixed_001", "allowance": {},`), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-id", RawText: replaceOnce(baseDelegatePayment, `"id": "vt_fixed_001"`, `"id": 12345`), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-metadata-value", RawText: replaceOnce(baseDelegatePayment, `"source": "agent_checkout"`, `"source": 42`), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-object-metadata", RawText: replaceOnce(baseDelegatePayment, `"metadata": {
    "source": "agent_checkout",
    "merchant_id": "test_merchant"
  }`, `"metadata": "not-an-object"`), Policy: emptyP},
		{Name: "edge-null-member-created", RawText: replaceOnce(baseDelegatePayment, `"created": "2026-10-17T12:00:00Z"`, `"created": null`), Policy: emptyP},
		{Name: "edge-null-member-metadata", RawText: replaceOnce(baseDelegatePayment, `"metadata": {
    "source": "agent_checkout",
    "merchant_id": "test_merchant"
  }`, `"metadata": null`), Policy: emptyP},
		{Name: "edge-case-variant-created", RawText: replaceOnce(baseDelegatePayment, `"created": "2026-10-17T12:00:00Z"`, `"Created": "2026-10-17T12:00:00Z"`), Policy: emptyP},
		{Name: "edge-case-variant-all-keys", RawText: `{"ID":"vt_fixed_001","Created":"2026-10-17T12:00:00Z","Metadata":{}}`, Policy: emptyP},
	}
}

func buildOrderEventAndGeneralRefusalCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	matchP := pinDigest([]byte(baseOrderEvent))

	return []fixedCheckInput{
		{Name: "valid-order-event-with-digest-pin", RawText: baseOrderEvent, Policy: matchP},
		{Name: "valid-order-event-without-digest-pin", RawText: baseOrderEvent, Policy: emptyP},
		{Name: "valid-order-event-unrecognized-event-type", RawText: replaceOnce(baseOrderEvent, `"order_create"`, `"order_archived"`), Policy: emptyP},
		{Name: "refusal-data-client-reference-id-forbidden-in-oas-wh", RawText: replaceOnce(baseOrderEvent, `"type": "order",`, `"type": "order", "client_reference_id": "ref_1",`), Policy: emptyP},
		{Name: "refusal-confirmation-order-notes-forbidden-in-oas-wh", RawText: replaceOnce(baseOrderEvent, `"status": "created",`, `"status": "created", "confirmation": {"confirmation_number": "C1", "order_notes": "note"},`), Policy: emptyP},
		{Name: "refusal-fulfillment-destination-company-forbidden-in-oas-wh", RawText: replaceOnce(baseOrderEvent, `"status": "created",`, `"status": "created", "fulfillments": [{"id": "ful_1", "status": "shipped", "destination": {"name": "Jane", "line_one": "1 Main", "city": "SF", "country": "US", "postal_code": "94105", "company": "Acme"}}],`), Policy: emptyP},
		// General plain-JSON input refusals:
		{Name: "refusal-empty-input", RawText: "", Policy: emptyP},
		{Name: "refusal-malformed-json", RawText: "{", Policy: emptyP},
		{Name: "refusal-json-array", RawText: "[]", Policy: emptyP},
		{Name: "refusal-json-null", RawText: "null", Policy: emptyP},
		{Name: "refusal-unknown-json-object", RawText: `{"hello":"world"}`, Policy: emptyP},
		{Name: "refusal-bare-order-object", RawText: `{"id":"ord_fixed_001","checkout_session_id":"cs_fixed_001","permalink_url":"https://merchant.example/orders/ord_fixed_001"}`, Policy: emptyP},
		{Name: "refusal-duplicate-member", RawText: `{"id":"vt_1","id":"vt_2","created":"2026-10-17T12:00:00Z","metadata":{}}`, Policy: emptyP},
		{Name: "refusal-trailing-json", RawText: `{"id":"vt_1","created":"2026-10-17T12:00:00Z","metadata":{}} {}`, Policy: emptyP},
		// Point 3 edge matrix for WebhookEvent (plain JSON):
		{Name: "edge-missing-member-data-status", RawText: replaceOnce(baseOrderEvent, `    "status": "created",`+"\n", ""), Policy: emptyP},
		{Name: "edge-extra-member-top-level", RawText: replaceOnce(baseOrderEvent, `"type": "order_create",`, `"type": "order_create", "unexpected_field": "x",`), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-type", RawText: replaceOnce(baseOrderEvent, `"type": "order_create"`, `"type": 42`), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number-unit-price", RawText: replaceOnce(baseOrderEvent, `"unit_price": 300`, `"unit_price": "300"`), Policy: emptyP},
		{Name: "edge-null-member-data", RawText: `{"type":"order_create","data":null}`, Policy: emptyP},
		{Name: "edge-case-variant-type-key", RawText: replaceOnce(baseOrderEvent, `"type": "order_create"`, `"Type": "order_create"`), Policy: emptyP},
		{Name: "edge-case-variant-data-status", RawText: replaceOnce(baseOrderEvent, `"status": "created"`, `"Status": "created"`), Policy: emptyP},
	}
}

func buildMCPJSONRPCCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	compactToken := `{"id":"vt_fixed_001","created":"2026-10-17T12:00:00Z","metadata":{"source":"agent_checkout"}}`
	wrap := func(inner string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":%s}`, inner)
	}
	wrapSpaced := fmt.Sprintf("{\n  \"result\" :  \t%s ,\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"req-1\"\n}", compactToken)

	return []fixedCheckInput{
		{Name: "valid-checkout-session-with-result-digest", RawText: wrap(baseCheckoutSession), Policy: pinDigest([]byte(baseCheckoutSession))},
		{Name: "valid-checkout-session-with-order", RawText: wrap(baseCheckoutSessionWithOrder), Policy: pinDigest([]byte(baseCheckoutSessionWithOrder))},
		{Name: "valid-delegate-payment-spaced-result-digest", RawText: wrapSpaced, Policy: pinDigest([]byte(compactToken))},
		{Name: "valid-order-event-in-mcp", RawText: wrap(baseOrderEvent), Policy: emptyP},
		{Name: "refusal-jsonrpc-error-response", RawText: `{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"Payment declined"}}`, Policy: emptyP},
		// Point 3 edge matrix for MCP JSON-RPC carrier:
		{Name: "edge-missing-member-result", RawText: `{"jsonrpc":"2.0","id":1}`, Policy: emptyP},
		{Name: "edge-extra-member-envelope", RawText: fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"unexpected_envelope":"x","result":%s}`, compactToken), Policy: pinDigest([]byte(compactToken))},
		{Name: "edge-wrong-type-number-for-text-jsonrpc", RawText: fmt.Sprintf(`{"jsonrpc":2,"id":1,"result":%s}`, compactToken), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-inner", RawText: wrap(replaceOnce(baseCheckoutSession, `"currency": "usd"`, `"currency": 840`)), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number-inner", RawText: wrap(replaceOnce(baseCheckoutSession, `"unit_amount": 300`, `"unit_amount": "300"`)), Policy: emptyP},
		{Name: "edge-null-member-result", RawText: `{"jsonrpc":"2.0","id":1,"result":null}`, Policy: emptyP},
		{Name: "edge-case-variant-jsonrpc-key", RawText: fmt.Sprintf(`{"JsonRPC":"2.0","id":1,"result":%s}`, compactToken), Policy: emptyP},
		{Name: "edge-case-variant-result-key", RawText: fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"Result":%s}`, compactToken), Policy: emptyP},
	}
}

func buildHTTPMessageCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	validSig := "t=1760702400,v1=" + strings.Repeat("ab", 32)
	httpPost := func(headers []string, body string, lfOnly bool) string {
		sep := "\r\n"
		if lfOnly {
			sep = "\n"
		}
		lines := append([]string{"POST /webhooks/acp/orders HTTP/1.1"}, headers...)
		lines = append(lines, "", body)
		return strings.Join(lines, sep)
	}
	baseHeaders := []string{
		"Host: platform.example",
		"Content-Type: application/json",
		"Merchant-Signature: " + validSig,
	}

	return []fixedCheckInput{
		{Name: "valid-order-event-with-matching-sig-format-and-digest", RawText: httpPost(baseHeaders, baseOrderEvent, false), Policy: pinDigest([]byte(baseOrderEvent))},
		{Name: "valid-order-event-malformed-sig-format", RawText: httpPost([]string{"Host: platform.example", "Merchant-Signature: v1=zz"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "valid-order-event-without-sig-header", RawText: httpPost([]string{"Host: platform.example", "Content-Type: application/json"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "valid-status-line-lf-only-and-identity-encoding", RawText: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Encoding: identity\n\n" + baseOrderEvent, Policy: emptyP},
		{Name: "valid-header-only-no-start-line", RawText: "Merchant-Signature: " + validSig + "\r\nContent-Type: application/json\r\n\r\n" + baseOrderEvent, Policy: pinDigest([]byte(baseOrderEvent))},
		{Name: "valid-header-only-lf-no-sig", RawText: "Content-Type: application/json\n\n" + baseOrderEvent, Policy: emptyP},
		{Name: "valid-mixed-header-case-merchant-signature", RawText: httpPost([]string{"Host: platform.example", "merchant-SIGNATURE: " + validSig}, baseOrderEvent, false), Policy: emptyP},
		{Name: "refusal-http-body-json-array", RawText: "Content-Type: application/json\r\n\r\n[]", Policy: emptyP},
		{Name: "refusal-transfer-encoding-chunked", RawText: httpPost([]string{"Host: platform.example", "Transfer-Encoding: chunked"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "refusal-content-encoding-gzip", RawText: httpPost([]string{"Host: platform.example", "Content-Encoding: gzip"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "refusal-duplicate-header", RawText: httpPost([]string{"Merchant-Signature: a", "merchant-signature: b"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "refusal-malformed-header-line", RawText: httpPost([]string{"NotAHeaderLine"}, baseOrderEvent, false), Policy: emptyP},
		{Name: "refusal-no-blank-line", RawText: "POST /webhooks/acp/orders HTTP/1.1\r\nContent-Type: application/json", Policy: emptyP},
		// Point 3 edge matrix on HTTP message body:
		{Name: "edge-missing-member-data-status", RawText: httpPost(baseHeaders, replaceOnce(baseOrderEvent, `    "status": "created",`+"\n", ""), false), Policy: emptyP},
		{Name: "edge-extra-member-body", RawText: httpPost(baseHeaders, replaceOnce(baseOrderEvent, `"type": "order_create",`, `"type": "order_create", "unexpected_field": "x",`), false), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-body", RawText: httpPost(baseHeaders, replaceOnce(baseOrderEvent, `"type": "order_create"`, `"type": 42`), false), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number-body", RawText: httpPost(baseHeaders, replaceOnce(baseOrderEvent, `"unit_price": 300`, `"unit_price": "300"`), false), Policy: emptyP},
		{Name: "edge-null-member-body-data", RawText: httpPost(baseHeaders, `{"type":"order_create","data":null}`, false), Policy: emptyP},
		{Name: "edge-case-variant-body-data-key", RawText: httpPost(baseHeaders, replaceOnce(baseOrderEvent, `"data": {`, `"Data": {`), false), Policy: emptyP},
	}
}

func makeWrappedEntryJSON(typ, alg, digest, content string, includeContent bool, extra string) string {
	parts := []string{
		fmt.Sprintf(`"type":%q`, typ),
		fmt.Sprintf(`"digest_alg":%q`, alg),
		fmt.Sprintf(`"digest":%q`, digest),
	}
	if includeContent {
		parts = append(parts, fmt.Sprintf(`"content":%q`, content))
	}
	if extra != "" {
		parts = append(parts, extra)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func makeLegJSON(entries ...string) string {
	return `{"settlement":{"wrapped":[` + strings.Join(entries, ",") + `]}}`
}

func buildSettlementLegCases() []fixedCheckInput {
	emptyP := fixedPolicyInput{}
	otherPinP := fixedPolicyInput{Pins: map[string]string{acp.PinCarriedDigest: strings.Repeat("0", 64)}}

	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	validEntry := func(typ, body string) string {
		return makeWrappedEntryJSON(typ, "SHA-256", sha256Hex([]byte(body)), b64(body), true, "")
	}

	sessionEntry := validEntry(acp.WrappedCheckoutSession, baseCheckoutSession)
	withOrderEntry := validEntry(acp.WrappedCheckoutSession, baseCheckoutSessionWithOrder)
	tokenEntry := validEntry(acp.WrappedDelegatePayment, baseDelegatePayment)
	eventEntry := validEntry(acp.WrappedOrderEvent, baseOrderEvent)

	mismatchEntry := makeWrappedEntryJSON(acp.WrappedCheckoutSession, "SHA-256", strings.Repeat("f", 64), b64(baseCheckoutSession), true, "")
	typeKindMismatch := validEntry(acp.WrappedDelegatePayment, baseCheckoutSession)
	digestOnlyEntry := makeWrappedEntryJSON(acp.WrappedDelegatePayment, "SHA-256", sha256Hex([]byte(baseDelegatePayment)), "", false, "")
	sha1Entry := makeWrappedEntryJSON(acp.WrappedDelegatePayment, "SHA-1", sha256Hex([]byte(baseDelegatePayment)), b64(baseDelegatePayment), true, "")
	badDigestEntry := makeWrappedEntryJSON(acp.WrappedDelegatePayment, "SHA-256", "NOT-HEX", b64(baseDelegatePayment), true, "")
	paddedB64Entry := makeWrappedEntryJSON(acp.WrappedDelegatePayment, "SHA-256", sha256Hex([]byte(baseDelegatePayment)), base64.URLEncoding.EncodeToString([]byte(baseDelegatePayment)), true, "")
	nonACPOnly := fmt.Sprintf(`{"type":"x402.payment-payload","digest_alg":"SHA-256","digest":%q}`, strings.Repeat("0", 64))

	// Point 3 edge matrix on Settlement-records leg:
	missingDigestEntry := fmt.Sprintf(`{"type":%q,"digest_alg":"SHA-256","content":%q}`, acp.WrappedDelegatePayment, b64(baseDelegatePayment))
	extraFieldEntry := makeWrappedEntryJSON(acp.WrappedDelegatePayment, "SHA-256", sha256Hex([]byte(baseDelegatePayment)), b64(baseDelegatePayment), true, `"unexpected_field":"x"`)
	numForTextDigestEntry := fmt.Sprintf(`{"type":%q,"digest_alg":"SHA-256","digest":12345,"content":%q}`, acp.WrappedDelegatePayment, b64(baseDelegatePayment))
	numForTextContentEntry := fmt.Sprintf(`{"type":%q,"digest_alg":"SHA-256","digest":%q,"content":12345}`, acp.WrappedDelegatePayment, sha256Hex([]byte(baseDelegatePayment)))
	textForNumInnerEntry := validEntry(acp.WrappedCheckoutSession, replaceOnce(baseCheckoutSession, `"unit_amount": 300`, `"unit_amount": "300"`))
	nullContentEntry := fmt.Sprintf(`{"type":%q,"digest_alg":"SHA-256","digest":%q,"content":null}`, acp.WrappedDelegatePayment, sha256Hex([]byte(baseDelegatePayment)))
	caseTypeEntry := replaceOnce(tokenEntry, `"type":`, `"Type":`)
	caseContentEntry := replaceOnce(tokenEntry, `"content":`, `"Content":`)

	return []fixedCheckInput{
		{Name: "valid-checkout-session-ignores-other-pin", RawText: makeLegJSON(sessionEntry), Policy: otherPinP},
		{Name: "valid-checkout-session-with-order", RawText: makeLegJSON(withOrderEntry), Policy: emptyP},
		{Name: "valid-delegate-payment", RawText: makeLegJSON(tokenEntry), Policy: emptyP},
		{Name: "valid-order-event", RawText: makeLegJSON(eventEntry), Policy: emptyP},
		{Name: "refusal-digest-mismatch-content-still-read", RawText: makeLegJSON(mismatchEntry), Policy: emptyP},
		{Name: "refusal-entry-type-vs-content-kind-mismatch", RawText: makeLegJSON(typeKindMismatch), Policy: emptyP},
		{Name: "refusal-missing-wrapped-array", RawText: `{"settlement":{}}`, Policy: emptyP},
		{Name: "refusal-no-acp-entries-only-x402", RawText: makeLegJSON(nonACPOnly), Policy: emptyP},
		{Name: "refusal-two-acp-entries-ambiguous", RawText: makeLegJSON(tokenEntry, sessionEntry), Policy: emptyP},
		{Name: "refusal-digest-alg-not-sha256", RawText: makeLegJSON(sha1Entry), Policy: emptyP},
		{Name: "refusal-bad-digest-hex", RawText: makeLegJSON(badDigestEntry), Policy: emptyP},
		{Name: "refusal-digest-only-missing-content", RawText: makeLegJSON(digestOnlyEntry), Policy: emptyP},
		{Name: "refusal-content-padded-base64url", RawText: makeLegJSON(paddedB64Entry), Policy: emptyP},
		// Point 3 edge matrix on Settlement-records leg:
		{Name: "edge-missing-member-digest", RawText: makeLegJSON(missingDigestEntry), Policy: emptyP},
		{Name: "edge-extra-member-on-entry", RawText: makeLegJSON(extraFieldEntry), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-digest", RawText: makeLegJSON(numForTextDigestEntry), Policy: emptyP},
		{Name: "edge-wrong-type-number-for-text-content", RawText: makeLegJSON(numForTextContentEntry), Policy: emptyP},
		{Name: "edge-wrong-type-text-for-number-inner-session", RawText: makeLegJSON(textForNumInnerEntry), Policy: emptyP},
		{Name: "edge-null-member-settlement", RawText: `{"settlement":null}`, Policy: emptyP},
		{Name: "edge-null-member-wrapped", RawText: `{"settlement":{"wrapped":null}}`, Policy: emptyP},
		{Name: "edge-null-member-content", RawText: makeLegJSON(nullContentEntry), Policy: emptyP},
		{Name: "edge-case-variant-settlement-key", RawText: replaceOnce(makeLegJSON(tokenEntry), `"settlement":`, `"Settlement":`), Policy: emptyP},
		{Name: "edge-case-variant-wrapped-key", RawText: replaceOnce(makeLegJSON(tokenEntry), `"wrapped":`, `"Wrapped":`), Policy: emptyP},
		{Name: "edge-case-variant-type-key", RawText: makeLegJSON(caseTypeEntry), Policy: emptyP},
		{Name: "edge-case-variant-content-key", RawText: makeLegJSON(caseContentEntry), Policy: emptyP},
	}
}

func marshalCanonical(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	must(enc.Encode(v))
	return buf.Bytes()
}

func writeJSONFile(path string, v any) {
	must(os.MkdirAll(filepath.Dir(path), 0o755))
	must(os.WriteFile(path, marshalCanonical(v), 0o644))
}

func runGroup(outDir, group string, inputs []fixedCheckInput) {
	writeJSONFile(filepath.Join(outDir, "inputs", group+".json"), inputs)
	expected := make([]fixedCheckExpected, len(inputs))
	ad := acp.Adapter{}
	for i, tc := range inputs {
		rs := ad.Check(decodeInputBytes(tc), toTrustPolicy(tc.Policy))
		expected[i] = fixedCheckExpected{
			Name: tc.Name,
			Rows: snapshotRows(rs),
		}
	}
	writeJSONFile(filepath.Join(outDir, "expected", group+".json"), expected)
	fmt.Printf("wrote %s: %d cases\n", group, len(inputs))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	outDir := flag.String("out", filepath.Join("store", "adapter", "acp", "testdata", "fixed"), "output directory for fixed inputs and expected files")
	flag.Parse()

	ad := acp.Adapter{}
	writeJSONFile(filepath.Join(*outDir, "expected", "metadata.json"), fixedMetadataExpected{
		Name:         ad.Name(),
		NativeObject: ad.NativeObject(),
	})
	fmt.Println("wrote metadata")

	runGroup(*outDir, "checkout-session", buildCheckoutSessionCases())
	runGroup(*outDir, "checkout-session-with-order", buildCheckoutSessionWithOrderCases())
	runGroup(*outDir, "delegate-payment", buildDelegatePaymentCases())
	runGroup(*outDir, "order-event", buildOrderEventAndGeneralRefusalCases())
	runGroup(*outDir, "mcp-jsonrpc", buildMCPJSONRPCCases())
	runGroup(*outDir, "http-message", buildHTTPMessageCases())
	runGroup(*outDir, "settlement-leg", buildSettlementLegCases())
}
