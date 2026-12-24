// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

// The accepted seller is the extension's own example, not one made with the
// actionstate demo kit, at the point before payment: the checkout presented
// for consent, with no mandate and no completed checkout held.
func beforePayment(t testing.TB) *elWorld {
	w := newWorld(t).clone(t)
	w.mandate, w.held = "", nil
	return w
}

var judgedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func judgePolicy(t testing.TB, w *elWorld) adapter.TrustPolicy {
	p := w.policy(t, true)
	p.Now = judgedAt
	return p
}

func reasonsOf(j Judgement) string { return strings.Join(j.Reasons, "\n") }

// resign signs a changed checkout again with the test key, which the seller's
// profile in p then lists too.
func resign(t testing.TB, w *elWorld, co map[string]any, p *adapter.TrustPolicy) {
	delete(co, "ap2")
	co["ap2"] = map[string]any{"merchant_authorization": signCheckout(t, co, testHeader)}
	profile := copyJSON(t, w.profile).(map[string]any)
	set := parseJSON(t, []byte(testJWKSet())).(map[string]any)
	profile["keys"] = append(profile["keys"].([]any), set["keys"].([]any)...)
	p.KeySets[KeyProfile] = rawJSON(t, profile)
}

func TestJudge(t *testing.T) {
	const termsURI = "https://shop.example/records/terms-standing.json"
	for _, tc := range []struct {
		name   string
		change func(t testing.TB, w *elWorld, co map[string]any, p *adapter.TrustPolicy)
		want   Verdict
		reason string
	}{
		{name: "a good seller", want: Valid},
		{name: "a changed checkout", want: NotValid, reason: PropMASignature,
			change: func(_ testing.TB, _ *elWorld, co map[string]any, _ *adapter.TrustPolicy) { co["currency"] = "EUR" }},
		{name: "a changed record", want: NotValid, reason: PropELCapsuleID,
			change: func(t testing.TB, w *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				w.capsules[termsURI].(map[string]any)["timestamp"] = "2020-01-01T00:00:00Z"
				p.Recorded[RecordedCapsules] = rawJSON(t, w.capsules)
			}},
		{name: "a missing record", want: Unknown, reason: PropELResolved,
			change: func(t testing.TB, w *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				delete(w.capsules, termsURI)
				p.Recorded[RecordedCapsules] = rawJSON(t, w.capsules)
			}},
		{name: "a missing terms file", want: Unknown, reason: PropELTermsDocument,
			change: func(_ testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				delete(p.Recorded, RecordedTermsFiles)
			}},
		{name: "a profile from another origin", want: NotValid, reason: PropELProfile,
			change: func(_ testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				p.Pins[PinProfileOrigin] = "https://other.example"
			}},
		{name: "no keys", want: Unknown, reason: PropMAKey,
			change: func(_ testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) { p.KeySets = nil }},
		{name: "a profile that lists no keys", want: Unknown, reason: "lists no keys",
			change: func(t testing.TB, w *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				delete(w.profile, "keys")
				p.KeySets[KeySetName], p.KeySets[KeyProfile] = rawJSON(t, w.profile), rawJSON(t, w.profile)
			}},
		{name: "a malformed mandate", want: Unknown, reason: "a mandate was supplied",
			change: func(t testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				p.Recorded[RecordedMandate] = rawJSON(t, "not a mandate")
			}},
		{name: "a failed operation", want: Unknown, reason: "ucp.status",
			change: func(t testing.TB, w *elWorld, co map[string]any, p *adapter.TrustPolicy) {
				co["ucp"].(map[string]any)["status"] = "error"
				resign(t, w, co, p)
			}},
		{name: "another key set for the checkout", want: NotValid, reason: PropMAKey,
			change: func(t testing.TB, w *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				// The merchant key that signed stays in KeySetName only.
				w.profile["keys"] = slices.DeleteFunc(w.profile["keys"].([]any), func(k any) bool { return k.(map[string]any)["kty"] == "EC" })
				p.KeySets[KeyProfile] = rawJSON(t, w.profile)
			}},
		{name: "nothing supplied", want: Unknown, reason: PropELProfile,
			change: func(_ testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				*p = adapter.TrustPolicy{Now: judgedAt}
			}},
		{name: "AP2 listed and no signature", want: Unknown, reason: "lists AP2 and carries no merchant_authorization",
			change: func(_ testing.TB, _ *elWorld, co map[string]any, _ *adapter.TrustPolicy) { delete(co, "ap2") }},
		{name: "a seller without AP2", want: Unknown, reason: "does not list AP2, so nothing signs it; that is not a fault of the seller",
			change: func(_ testing.TB, _ *elWorld, co map[string]any, _ *adapter.TrustPolicy) {
				delete(co, "ap2")
				delete(co["ucp"].(map[string]any)["capabilities"].(map[string]any), "dev.ucp.common.payment.ap2_mandate")
			}},
		{name: "no evidence link", want: Unknown, reason: PropELMember,
			change: func(t testing.TB, w *elWorld, co map[string]any, p *adapter.TrustPolicy) {
				delete(co, ExtensionMember)
				resign(t, w, co, p)
			}},
		{name: "a supplied mandate", want: Unknown, reason: "a mandate was supplied",
			change: func(t testing.TB, _ *elWorld, _ map[string]any, p *adapter.TrustPolicy) {
				p.Recorded[RecordedMandate] = rawJSON(t, newWorld(t).mandate)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := beforePayment(t)
			co := copyJSON(t, w.presented).(map[string]any)
			p := judgePolicy(t, w)
			if tc.change != nil {
				tc.change(t, w, co, &p)
			}
			got := Judge(rawJSON(t, co), p)
			assert.Equal(t, tc.want, got.Verdict, "%v", got.Reasons)
			assert.Equal(t, judgedAt, got.CheckedAt)
			if tc.want == Valid {
				assert.Empty(t, got.Reasons)
				return
			}
			assert.Contains(t, reasonsOf(got), tc.reason)
		})
	}
}

// Only a checkout that is waiting for payment can be valid.
func TestJudgeStatus(t *testing.T) {
	w := newWorld(t)
	p := w.policy(t, true)
	p.Now = judgedAt
	got := Judge(rawJSON(t, w.held), p)
	assert.NotEqual(t, Valid, got.Verdict)
	assert.Contains(t, reasonsOf(got), `status is "completed"`)
	assert.Contains(t, reasonsOf(got), "before payment")
}

// The seller signs expires_at with the rest of the checkout, so these are
// signed again with the test key.
func TestJudgeExpiry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expires string
		now     time.Time
		want    Verdict
		reason  string
	}{
		{name: "not yet expired", expires: "2026-12-20T12:00:01Z", now: judgedAt, want: Valid},
		{name: "none stated", now: judgedAt, want: Valid},
		{name: "expired", expires: "2026-12-20T11:59:59Z", now: judgedAt, want: NotValid, reason: "expired"},
		{name: "expiring now", expires: "2026-12-20T12:00:00Z", now: judgedAt, want: NotValid, reason: "expired"},
		{name: "an offset that is no offset", expires: "2026-12-20T12:00:00-24:00", now: judgedAt, want: Unknown, reason: "expires_at"},
		{name: "another such offset", expires: "2026-12-20T12:00:00-00:60", now: judgedAt, want: Unknown, reason: "expires_at"},
		{name: "no clock", expires: "2026-12-20T12:00:01Z", want: Unknown, reason: "expires_at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := beforePayment(t)
			co := copyJSON(t, w.presented).(map[string]any)
			if tc.expires != "" {
				co["expires_at"] = tc.expires
			}
			p := w.policy(t, true)
			p.Now = tc.now
			resign(t, w, co, &p)
			got := Judge(rawJSON(t, co), p)
			assert.Equal(t, tc.want, got.Verdict, "%v", got.Reasons)
			assert.Equal(t, tc.expires, got.ExpiresAt)
			assert.Contains(t, reasonsOf(got), tc.reason)
		})
	}
}

func TestJudgeInputThatIsNotACheckout(t *testing.T) {
	for _, raw := range []string{"", "{", "[]", "null", `{"checkout_id":"chk_1"}`, "HTTP/1.1 200 OK\r\n\r\n{}"} {
		got := Judge([]byte(raw), judgePolicy(t, beforePayment(t)))
		assert.NotEqual(t, Valid, got.Verdict, "%q", raw)
		require.NotEmpty(t, got.Reasons, "%q", raw)
	}
}

// An HTTP response around a checkout is not the checkout: its body would skip
// the status and expiry checks.
func TestJudgeHTTPResponse(t *testing.T) {
	w := beforePayment(t)
	raw := append([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"), rawJSON(t, w.presented)...)
	got := Judge(raw, judgePolicy(t, w))
	assert.Equal(t, Unknown, got.Verdict)
	assert.Empty(t, got.Properties)
}

// Every check the verdict requires is one the adapter reports for the good
// seller, so the list cannot ask for something that never appears.
func TestRequiredChecksAreReported(t *testing.T) {
	w := beforePayment(t)
	rs := Adapter{}.Check(rawJSON(t, w.presented), judgePolicy(t, w))
	for _, c := range requiredChecks {
		r := rowOf(t, rs, c.check, c.target)
		assert.Equal(t, adapter.Pass, r.Status, "%s %s", c.check, c.target)
	}
}
