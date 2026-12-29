// SPDX-License-Identifier: Apache-2.0

package acp_test

import (
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/acp"
)

func TestSchemaFailureDetailDeterministic(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "several_leaves",
			raw:  `{"type":"order_updated","data":{"type":1,"checkout_session_id":2,"permalink_url":3,"status":4,"id":5,"line_items":"bad","totals":"bad"}}`,
			want: "JSON body: order event body (OAS-WH WebhookEvent, data as OAS-WH EventDataOrder) does not validate: " +
				"at /data/checkout_session_id: got number, want string; " +
				"at /data/id: got number, want string; " +
				"at /data/line_items: got string, want array; " +
				"at /data/permalink_url: got number, want string; " +
				"at /data/status: got number, want string; " +
				"and 2 more",
		},
		{
			name: "several_unknown_fields",
			raw:  `{"id":"vt_01J8Z3WXYZ9ABC","created":"2025-09-29T11:00:00Z","metadata":{"source":"agent_checkout"},"extra_z":1,"extra_a":2,"Extra_B":3,"extra_m":4}`,
			want: "JSON body: DelegatePaymentResponse (JS-DP $defs/DelegatePaymentResponse) does not validate: " +
				"at /: additional properties 'Extra_B', 'extra_a', 'extra_m', 'extra_z' not allowed",
		},
		{
			name: "several_leaves_and_unknown_fields",
			raw:  `{"id":1,"status":2,"currency":3,"line_items":"bad","totals":"bad","links":"bad","extra_z":1,"Extra_B":2,"extra_a":3}`,
			want: "JSON body: CheckoutSession (JS-CHK $defs/CheckoutSession) does not validate: " +
				"at /: additional properties 'Extra_B', 'extra_a', 'extra_z' not allowed; " +
				"at /: missing properties 'fulfillment_options', 'messages', 'capabilities'; " +
				"at /currency: got number, want string; " +
				"at /id: got number, want string; " +
				"at /line_items: got string, want array; " +
				"and 3 more",
		},
	}

	const runs = 100
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			var first string
			for i := range runs {
				rows := acp.Adapter{}.Check(raw, adapter.TrustPolicy{})
				var got *adapter.PropertyResult
				for j := range rows {
					if rows[j].Property == "object_form" {
						got = &rows[j]
						break
					}
				}
				if got == nil {
					t.Fatalf("run %d: missing object_form row", i)
				}
				if got.Status != adapter.Fail {
					t.Fatalf("run %d: status = %s, want FAIL (detail: %s)", i, got.Status, got.Detail)
				}
				if i == 0 {
					first = got.Detail
				} else if got.Detail != first {
					t.Fatalf("run %d: detail varied between runs:\n  first: %s\n  run %d: %s", i, first, i, got.Detail)
				}
			}
			if first != tc.want {
				t.Fatalf("detail mismatch:\n  got:  %s\n  want: %s", first, tc.want)
			}
		})
	}
}
