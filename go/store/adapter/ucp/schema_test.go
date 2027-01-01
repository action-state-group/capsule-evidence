// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"errors"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

func TestSchemaFailureDetailDeterministic(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "several_leaves",
			raw:  `{"id":1,"status":2,"currency":3,"line_items":"bad","totals":"bad","links":"bad","ucp":{"version":99}}`,
			want: "/currency: got number, want string",
		},
		{
			name: "several_unknown_fields",
			raw: `{
				"ucp": {
					"version": "2026-08-25",
					"capabilities": {"dev.ucp.shopping.checkout": [{"version": "2026-08-25"}]},
					"payment_handlers": {
						"dev.ucp.payment.card": [{
							"id": "ph_1",
							"version": "2026-08-25",
							"available_instruments": [{
								"type": "card",
								"constraints": {"extra_z": 1, "extra_a": 2, "Extra_B": 3, "extra_m": 4}
							}]
						}]
					}
				},
				"id": "chk_abc123",
				"status": "completed",
				"currency": "USD",
				"line_items": [{
					"id": "li_1",
					"item": {"id": "item_123", "title": "Widget", "price": 2500},
					"quantity": 2,
					"totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}]
				}],
				"totals": [{"type": "subtotal", "amount": 5000}, {"type": "total", "amount": 5000}],
				"links": [{"type": "terms_of_service", "url": "https://merchant.example/terms", "title": "Terms"}]
			}`,
			want: "/ucp/payment_handlers/dev.ucp.payment.card/0/available_instruments/0/constraints: additional properties 'Extra_B', 'extra_a', 'extra_m', 'extra_z' not allowed",
		},
	}

	const runs = 100
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			var first string
			for i := range runs {
				rows := Adapter{}.Check(raw, adapter.TrustPolicy{})
				var got *adapter.PropertyResult
				for j := range rows {
					if rows[j].DetailFields["check"] == PropCheckoutSchema {
						got = &rows[j]
						break
					}
				}
				if got == nil {
					t.Fatalf("run %d: missing %s row", i, PropCheckoutSchema)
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

// Two leaves at one location are told apart by their message, not by the order
// the schema lists them in (#1585).
func TestFirstLeafBreaksATieByTheMessage(t *testing.T) {
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(`{"allOf":[{"required":["z"]},{"required":["a"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("https://example.test/tie.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("https://example.test/tie.json")
	if err != nil {
		t.Fatal(err)
	}
	var invalid *jsonschema.ValidationError
	if err := schema.Validate(map[string]any{}); !errors.As(err, &invalid) {
		t.Fatalf("validate: %v, want a validation error", err)
	}
	if got, want := firstLeaf(invalid), "/: missing property 'a'"; got != want {
		t.Fatalf("first leaf: got %q, want %q", got, want)
	}
}
