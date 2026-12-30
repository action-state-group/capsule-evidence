// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func adaptMeasureAlloc(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	if after.TotalAlloc < before.TotalAlloc {
		return 0
	}
	return after.TotalAlloc - before.TotalAlloc
}

// TestAdaptPinOutputsAdversarialAndNesting pins capsule-adapt's exact JSON
// stdout, stderr, exit codes, adversarial inputs, and nesting-cost allocation
// bound on untouched main.
func TestAdaptPinOutputsAdversarialAndNesting(t *testing.T) {
	// Usage & unknown adapter exact stderr and exit code 2.
	var out, errOut bytes.Buffer
	assert.Equal(t, 2, run(nil, nil, &out, &errOut))
	assert.Empty(t, out.String())
	assert.Equal(t, usage+"\n", errOut.String())

	out.Reset()
	errOut.Reset()
	assert.Equal(t, 2, run([]string{"adapt", "unknown", "-"}, bytes.NewReader(nil), &out, &errOut))
	assert.Empty(t, out.String())
	assert.Equal(t, "unknown adapter \"unknown\"\n"+usage+"\n", errOut.String())

	// Adversarial JSON inputs fed via stdin to ucp/acp with -explain: pin exact exit code and raw stdout bytes.
	const (
		wantUCPCheckoutSchema = `{
  "adapter": "ucp",
  "properties": [
    {
      "detail": {
        "check": "ucp.checkout.schema",
        "object": "ucp.checkout"
      },
      "explanation": "/: missing properties 'ucp', 'id', 'line_items', 'status', 'currency', 'totals', 'links'",
      "method": "ucp-schema validate --response --op read, UCP v2026-08-25",
      "property": "native_check",
      "status": "FAIL"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.present",
        "object": "ucp.checkout"
      },
      "explanation": "the AP2 Mandates Extension is not in the checkout's ucp.capabilities, so the object carries no object signature; holding it proves possession of its octets only",
      "method": "UCP AP2 Mandates §Business Authorization",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.form",
        "object": "ucp.checkout"
      },
      "explanation": "no ap2.merchant_authorization",
      "method": "RFC 7515 Appendix F detached JWS",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.alg",
        "object": "ucp.checkout"
      },
      "explanation": "no ap2.merchant_authorization",
      "method": "AP2 v0.2 algorithm rule",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.key",
        "object": "ucp.checkout"
      },
      "explanation": "no ap2.merchant_authorization",
      "method": "UCP profile keys[] lookup by kid, live",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.signature",
        "object": "ucp.checkout"
      },
      "explanation": "no ap2.merchant_authorization",
      "method": "ES256/ES384/ES512 over JWS signing input of JCS(checkout − ap2)",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.checkout",
        "object": "ucp.checkout"
      },
      "explanation": "the AP2 Mandates Extension is not in the checkout's ucp.capabilities, so the object carries no object signature; holding it proves possession of its octets only",
      "method": "none: UCP defines no object signature for this object",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "property": "ucp.business_trust",
      "status": "NOT_CHECKED",
      "method": "relying party policy (unnamed)",
      "detail": "no business-origin policy was supplied"
    }
  ]
}
`
		wantUCPOrderSchema = `{
  "adapter": "ucp",
  "properties": [
    {
      "detail": {
        "check": "ucp.order.schema",
        "object": "ucp.order"
      },
      "explanation": "/: missing properties 'ucp', 'id', 'permalink_url', 'line_items', 'fulfillment', 'currency', 'totals'",
      "method": "JSON Schema 2020-12, UCP v2026-08-25",
      "property": "native_check",
      "status": "FAIL"
    },
    {
      "detail": {
        "check": "ucp.webhook.components",
        "object": "ucp.order"
      },
      "explanation": "only the body is held, not the signed request",
      "method": "RFC 9421 §2 component set",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.webhook.coverage",
        "object": "ucp.order"
      },
      "explanation": "only the body is held, not the signed request",
      "method": "UCP Identity Resolution Algorithm step 5",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.webhook.content_digest",
        "object": "ucp.order"
      },
      "explanation": "only the body is held, not the signed request",
      "method": "RFC 9530 sha-256 over raw body",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.webhook.key",
        "object": "ucp.order"
      },
      "explanation": "only the body is held, not the signed request",
      "method": "UCP profile keys[] lookup by kid, live",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.webhook.signature",
        "object": "ucp.order"
      },
      "explanation": "only the body is held, not the signed request",
      "method": "RFC 9421 <alg> over signature base",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "detail": {
        "check": "ucp.order",
        "object": "ucp.order"
      },
      "explanation": "the order is not signed as an object; holding it proves possession of its octets only",
      "method": "none: UCP defines no object signature for this object",
      "property": "native_check",
      "status": "NOT_PRESENT"
    },
    {
      "property": "ucp.business_trust",
      "status": "NOT_CHECKED",
      "method": "relying party policy (unnamed)",
      "detail": "no business-origin policy was supplied"
    }
  ]
}
`
		wantUCPDup = `{
  "adapter": "ucp",
  "properties": [
    {
      "detail": {
        "check": "ucp.checkout.schema",
        "object": "ucp.checkout"
      },
      "explanation": "not I-JSON: duplicate member \"a\"",
      "method": "ucp-schema validate --response --op read, UCP v2026-08-25",
      "property": "native_check",
      "status": "FAIL"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.present",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.form",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "RFC 7515 Appendix F detached JWS",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.alg",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "AP2 v0.2 algorithm rule",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.key",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "UCP profile keys[] lookup by kid, live",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.signature",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "ES256/ES384/ES512 over JWS signing input of JCS(checkout − ap2)",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "property": "ucp.business_trust",
      "status": "NOT_CHECKED",
      "method": "relying party policy (unnamed)",
      "detail": "no business-origin policy was supplied"
    }
  ]
}
`
		wantUCPUTF8 = `{
  "adapter": "ucp",
  "properties": [
    {
      "detail": {
        "check": "ucp.checkout.schema",
        "object": "ucp.checkout"
      },
      "explanation": "not I-JSON: not valid UTF-8",
      "method": "ucp-schema validate --response --op read, UCP v2026-08-25",
      "property": "native_check",
      "status": "FAIL"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.present",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.form",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "RFC 7515 Appendix F detached JWS",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.alg",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "AP2 v0.2 algorithm rule",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.key",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "UCP profile keys[] lookup by kid, live",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "detail": {
        "check": "ucp.merchant_authorization.signature",
        "object": "ucp.checkout"
      },
      "explanation": "the object could not be parsed",
      "method": "ES256/ES384/ES512 over JWS signing input of JCS(checkout − ap2)",
      "property": "native_check",
      "status": "NOT_CHECKED"
    },
    {
      "property": "ucp.business_trust",
      "status": "NOT_CHECKED",
      "method": "relying party policy (unnamed)",
      "detail": "no business-origin policy was supplied"
    }
  ]
}
`
		wantACPTwo = `{
  "adapter": "acp",
  "properties": [
    {
      "property": "octets_digest",
      "status": "NOT_PRESENT",
      "method": "SHA-256 over the octets as delivered, compared with the carried digest: the relying party's pin acp.carried_digest (standalone; no wrapping record)",
      "detail": "no carried digest was supplied (trust policy pin acp.carried_digest); the 21 octets' SHA-256 is 27e5ccc6ea07194d1cf6918f5b735507083dd7a3f50d38916729c1530abfe0df"
    },
    {
      "property": "object_form",
      "status": "FAIL",
      "method": "one JSON value, duplicate members rejected; the ACP 2026-04-17 object identified by its members and validated (JSON Schema 2020-12, formats as annotations, no external references) against ACP's published schema vendored at commit 7fdd78df: JS-CHK $defs/CheckoutSession or $defs/CheckoutSessionWithOrder (whole object; the adapter never validates against OAS-CHK, so acp-v0 A-4 does not arise), JS-DP $defs/DelegatePaymentResponse; or the OAS-WH WebhookEvent body with data as OAS-WH EventDataOrder; the octets are not authenticated",
      "detail": "JSON body: not one JSON value: not valid UTF-8"
    }
  ]
}
`
	)
	for name, tc := range map[string]struct {
		adapter string
		input   []byte
		code    int
		want    string
	}{
		"ucp duplicate member":      {"ucp", []byte(`{"a":1,"a":2}`), 1, wantUCPDup},
		"ucp case variant":          {"ucp", []byte(`{"Checkout_ID":"c1"}`), 1, wantUCPCheckoutSchema},
		"ucp number for string":     {"ucp", []byte(`{"checkout_id":123}`), 1, wantUCPOrderSchema},
		"ucp null for string":       {"ucp", []byte(`{"checkout_id":null}`), 1, wantUCPOrderSchema},
		"ucp unknown and empty key": {"ucp", []byte(`{"":1,"extra":2}`), 1, wantUCPCheckoutSchema},
		"ucp >2^53 and 1e400":       {"ucp", []byte(`{"a":9007199254740993,"b":1e400}`), 1, wantUCPCheckoutSchema},
		"ucp invalid UTF-8":         {"ucp", []byte("{\"a\":\"\xff\"}"), 1, wantUCPUTF8},
		"acp duplicate + invalid":   {"acp", []byte("{\"a\":1,\"a\":2,\"b\":\"\xff\"}"), 1, wantACPTwo},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run([]string{"adapt", tc.adapter, "-explain", "-"}, bytes.NewReader(tc.input), &stdout, &stderr)
			assert.Equal(t, tc.code, got)
			assert.Empty(t, stderr.String())
			assert.Equal(t, tc.want, stdout.String())
		})
	}

	// Nesting-cost allocation bound for capsule-adapt reading a deeply nested JSON document (~50 KiB).
	const depth = 200
	key := strings.Repeat("k", 220)
	deep := []byte(strings.Repeat(`{"`+key+`":`, depth) + `"v"` + strings.Repeat(`}`, depth))
	var stdout, stderr bytes.Buffer
	var code int
	alloc := adaptMeasureAlloc(func() {
		code = run([]string{"adapt", "ucp", "-"}, bytes.NewReader(deep), &stdout, &stderr)
	})
	t.Logf("capsule-adapt ucp depth=%d input=%dB alloc=%dB ratio=%.1fx", depth, len(deep), alloc, float64(alloc)/float64(len(deep)))
	assert.Equal(t, 1, code)
	require.True(t, json.Valid(stdout.Bytes()))
	assert.Less(t, alloc, 100*uint64(len(deep)), "capsule-adapt must stay under 100x input size")
}
