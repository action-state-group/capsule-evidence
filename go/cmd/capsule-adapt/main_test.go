// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/x402"
)

type output struct {
	Adapter    string                   `json:"adapter"`
	Properties []adapter.PropertyResult `json:"properties"`
}

func TestAdaptX402(t *testing.T) {
	td := adapterFixtures(t, "x402")
	// The negative fixtures are evaluated under policy eoa, so their FAIL is
	// a real FAIL; under the default policy they are INCONCLUSIVE (exit 0).
	policy := filepath.Join(td, "trust-policy-eoa.json")
	cases := []struct {
		file  string
		code  int
		props int
		fail  string
	}{
		{"exchange-positive.http", 0, 13, ""},
		{"exchange-signature-bit-flip.http", 1, 13, "native_check"},
		{"leg-payer-observed.json", 0, 18, ""},
		{"leg-payer-observed-signature-bit-flip.json", 1, 18, "native_check"},
		{"payment-payload.json", 0, 13, ""},
		{"payment-payload-signature-bit-flip.json", 1, 13, "native_check"},
	}
	for _, c := range cases {
		for _, viaStdin := range []bool{false, true} {
			var out, errOut bytes.Buffer
			path := filepath.Join(td, c.file)
			arg, in := path, []byte(nil)
			if viaStdin {
				var err error
				if in, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
				arg = "-"
			}
			code := run([]string{"adapt", "x402", "-policy", policy, arg}, bytes.NewReader(in), &out, &errOut)
			if code != c.code {
				t.Fatalf("%s (stdin %v): exit %d, want %d (%s)", c.file, viaStdin, code, c.code, errOut.String())
			}
			var got output
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var fails []string
			for _, p := range got.Properties {
				if p.Status == "FAIL" {
					fails = append(fails, p.Property)
					if p.DetailFields["check"] != "payer_signature" || p.DetailFields["object"] != "x402.payment-payload" {
						t.Errorf("%s: FAIL detail %v", c.file, p.DetailFields)
					}
				}
			}
			if got.Adapter != "x402" || len(got.Properties) != c.props || strings.Join(fails, ",") != c.fail {
				t.Fatalf("%s: %s", c.file, out.String())
			}
		}
	}

	var out, errOut bytes.Buffer
	if code := run([]string{"adapt", "x402", "-policy", filepath.Join(td, "trust-policy.json"), filepath.Join(td, "leg-payer-observed-signature-bit-flip.json")}, nil, &out, &errOut); code != 0 {
		t.Errorf("default policy, signature flip: exit %d, want 0 (INCONCLUSIVE)", code)
	}
	// Method templates print as written ("relying party policy <id>"),
	// with and without -explain, not HTML-escaped.
	for _, explain := range []bool{false, true} {
		out.Reset()
		args := []string{"adapt", "x402", "-policy", policy, filepath.Join(td, "payment-payload-signature-bit-flip.json")}
		if explain {
			args = append(args[:2], append([]string{"-explain"}, args[2:]...)...)
		}
		code := run(args, nil, &out, &errOut)
		if code != 1 || (explain && !strings.Contains(out.String(), `"explanation": "recovers to`)) {
			t.Errorf("%v: exit %d\n%s", args, code, out.String())
		}
		if s := out.String(); !strings.Contains(s, "validAfter < t < validBefore") || strings.Contains(s, `\u003c`) {
			t.Errorf("%v: method HTML-escaped or missing\n%s", args, s)
		}
	}
	out.Reset()
	if code := run([]string{"adapt", "x402", "-declare"}, nil, &out, &errOut); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("-declare: exit %d", code)
	}
	for _, args := range [][]string{nil, {"adapt"}, {"adapt", "nope", "f"}, {"adapt", "x402"}, {"adapt", "x402", "/nonexistent"}} {
		if code := run(args, nil, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestAdaptACP(t *testing.T) {
	td := adapterFixtures(t, "acp")
	policy := filepath.Join(td, "trust-policy.json")
	cases := []struct {
		file   string
		code   int
		digest string
		native string
	}{
		{"checkout-session.json", 0, "PASS", "NOT_PRESENT"},
		{"checkout-session-with-order.json", 1, "FAIL", "NOT_PRESENT,NOT_PRESENT"},
		{"delegate-payment-response.json", 1, "FAIL", "NOT_PRESENT"},
		{"order-event.json", 1, "FAIL", "NOT_PRESENT"},
		{"order-event.http", 1, "FAIL", "NOT_CHECKED"},
		{"mcp-checkout-session.json", 1, "FAIL", "NOT_PRESENT"},
		{"leg-checkout-session.json", 0, "PASS", "NOT_PRESENT"},
	}
	for _, c := range cases {
		for _, viaStdin := range []bool{false, true} {
			var out, errOut bytes.Buffer
			path := filepath.Join(td, c.file)
			arg, in := path, []byte(nil)
			if viaStdin {
				var err error
				if in, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
				arg = "-"
			}
			// The policy pins checkout-session.json's digest, so every other
			// fixture's digest is FAIL against it: the octets are not the
			// ones the pin names.
			code := run([]string{"adapt", "acp", "-policy", policy, arg}, bytes.NewReader(in), &out, &errOut)
			if code != c.code {
				t.Fatalf("%s (stdin %v): exit %d, want %d (%s)", c.file, viaStdin, code, c.code, errOut.String())
			}
			var got output
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var digest string
			var native []string
			for _, p := range got.Properties {
				switch p.Property {
				case "octets_digest":
					digest = string(p.Status)
				case "native_check":
					native = append(native, string(p.Status))
				case "object_form":
					if p.Status != "PASS" {
						t.Fatalf("%s: %s", c.file, out.String())
					}
				}
			}
			if got.Adapter != "acp" || digest != c.digest || strings.Join(native, ",") != c.native {
				t.Fatalf("%s: %s", c.file, out.String())
			}
		}
	}
	var out, errOut bytes.Buffer
	out.Reset()
	if code := run([]string{"adapt", "acp", "-explain", filepath.Join(td, "order-event.http")}, nil, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"check": "order_event_hmac"`) || !strings.Contains(out.String(), `"explanation": "acp-v0 §2.2`) {
		t.Fatalf("-explain: exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"adapt", "acp", "-declare"}, nil, &out, &errOut); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("-declare: exit %d", code)
	}
	if code := run([]string{"adapt", "acp", "/nonexistent"}, nil, &out, &errOut); code != 2 {
		t.Errorf("missing file: exit %d, want 2", code)
	}
}

func TestAdaptUCP(t *testing.T) {
	td := adapterFixtures(t, "ucp")
	policy := filepath.Join(td, "trust-policy.json")
	cases := []struct {
		file  string
		code  int
		props int
		fails string // check names, from detail
	}{
		{"checkout-positive.json", 0, 7, ""},
		{"checkout-member-mutated.json", 1, 7, "ucp.merchant_authorization.signature"},
		{"checkout-no-ap2.json", 0, 8, ""},
		{"order-webhook.http", 0, 7, ""},
		{"order-webhook-body-mutated.http", 1, 7, "ucp.webhook.content_digest"},
		{"order-webhook-example-coverage.http", 1, 7, "ucp.webhook.coverage"},
		{"order-body.json", 0, 8, ""},
		{"checkout-response-signed.http", 0, 8, ""},
		{"checkout-response-body-mutated.http", 1, 8, "ucp.response_signature"},
		{"order-response-signed.http", 0, 9, ""},
		{filepath.Join("aac-vectors", "positive.checkout.json"), 0, 7, ""},
		{filepath.Join("aac-vectors", "native-check-fails.checkout.json"), 1, 7, "ucp.merchant_authorization.signature"},
	}
	for _, c := range cases {
		for _, viaStdin := range []bool{false, true} {
			var out, errOut bytes.Buffer
			path := filepath.Join(td, c.file)
			arg, in := path, []byte(nil)
			if viaStdin {
				var err error
				if in, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
				arg = "-"
			}
			code := run([]string{"adapt", "ucp", "-policy", policy, arg}, bytes.NewReader(in), &out, &errOut)
			if code != c.code {
				t.Fatalf("%s (stdin %v): exit %d, want %d (%s)", c.file, viaStdin, code, c.code, errOut.String())
			}
			var got output
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var fails []string
			for _, p := range got.Properties {
				if p.Status == "FAIL" {
					fails = append(fails, adapter.CheckName(p))
				}
			}
			for _, p := range got.Properties {
				if (p.Property == adapter.NativeCheck || p.Property == "ucp.response_signature") && !strings.HasPrefix(p.DetailFields["object"], "ucp.") {
					t.Fatalf("%s: detail %v has no object", c.file, p.DetailFields)
				}
			}
			if got.Adapter != "ucp" || len(got.Properties) != c.props || strings.Join(fails, ",") != c.fails {
				t.Fatalf("%s: %s", c.file, out.String())
			}
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"adapt", "ucp", "-declare"}, nil, &out, &errOut); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("-declare: exit %d", code)
	}
	if code := run([]string{"adapt", "ucp"}, nil, &out, &errOut); code != 2 {
		t.Fatalf("no file: exit %d, want 2", code)
	}
}

// adapterFixtures is the adapter's testdata in the pinned capsule-evidence
// module, where the adapters and their fixtures live.
func adapterFixtures(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("..", "..", "store", "adapter", name, "testdata")
}

func TestRunDeclaresTheNamedAdapter(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"adapt", "x402", "-declare"}, nil, &out, &errOut); code != 0 {
		t.Fatalf("-declare: exit %d (%s)", code, errOut.String())
	}
	want, err := json.Marshal(x402.Adapter{}.NativeObject())
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := json.Compact(&got, out.Bytes()); err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(got.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("-declare printed %s, want %s", got.String(), want)
	}
}

// Each refusal is given otherwise valid arguments, so it can only come from the
// one thing wrong with them.
func TestRunRefusesBadArguments(t *testing.T) {
	td := adapterFixtures(t, "x402")
	input := filepath.Join(td, "payment-payload.json")
	policy := filepath.Join(td, "trust-policy.json")
	missing := filepath.Join(t.TempDir(), "missing.json")
	for name, c := range map[string]struct {
		args   []string
		reason string
	}{
		"-declare with a file": {[]string{"adapt", "x402", "-declare", input}, "usage"},
		"unknown flag":         {[]string{"adapt", "x402", "-nope", input}, "-nope"},
		"no file":              {[]string{"adapt", "x402", "-policy", policy}, "usage"},
		"two files":            {[]string{"adapt", "x402", input, input}, "usage"},
		"missing policy file":  {[]string{"adapt", "x402", "-policy", missing, input}, "missing.json"},
		"missing input file":   {[]string{"adapt", "x402", "-policy", policy, missing}, "missing.json"},
	} {
		var out, errOut bytes.Buffer
		code := run(c.args, nil, &out, &errOut)
		if code != 2 || out.Len() != 0 || !strings.Contains(strings.ToLower(errOut.String()), c.reason) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 2 and an error naming %q", name, code, out.String(), errOut.String(), c.reason)
		}
	}
}

type stubAdapter struct {
	name    string
	results []adapter.PropertyResult
}

func (s stubAdapter) Name() string                       { return s.name }
func (s stubAdapter) NativeObject() adapter.NativeObject { return adapter.NativeObject{} }
func (s stubAdapter) Check([]byte, adapter.TrustPolicy) []adapter.PropertyResult {
	return s.results
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWith(adapters, args, stdin, stdout, stderr)
}

func TestExplainEmptyAndDetail(t *testing.T) {
	cases := map[string]struct {
		results []adapter.PropertyResult
		want    string
	}{
		"empty": {
			results: nil,
			want:    "[]",
		},
		"detail fields without explanation": {
			results: []adapter.PropertyResult{{
				Property:     adapter.NativeCheck,
				Status:       adapter.NotChecked,
				Method:       "m",
				DetailFields: map[string]string{"check": "c"},
			}},
			want: `[{"property":"native_check","status":"NOT_CHECKED","method":"m","detail":{"check":"c"}}]`,
		},
		"detail fields with explanation": {
			results: []adapter.PropertyResult{{
				Property:     adapter.NativeCheck,
				Status:       adapter.Pass,
				Method:       "m",
				Detail:       "checked ok",
				DetailFields: map[string]string{"check": "c"},
			}},
			want: `[{"detail":{"check":"c"},"explanation":"checked ok","method":"m","property":"native_check","status":"PASS"}]`,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			const adapterName = "stub-explain"
			reg := map[string]adapter.Adapter{adapterName: stubAdapter{name: adapterName, results: c.results}}

			var out, errOut bytes.Buffer
			code := runWith(reg, []string{"adapt", adapterName, "-explain", "-"}, bytes.NewReader(nil), &out, &errOut)
			if code != 0 {
				t.Fatalf("exit %d, want 0 (%s)", code, errOut.String())
			}
			var got struct {
				Adapter    string          `json:"adapter"`
				Properties json.RawMessage `json:"properties"`
			}
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, got.Properties); err != nil {
				t.Fatal(err)
			}
			if got.Adapter != adapterName || compact.String() != c.want {
				t.Fatalf("properties = %s, want %s", compact.String(), c.want)
			}
		})
	}
}
