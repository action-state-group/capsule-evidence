// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

func signedWebhookWithParams(t *testing.T, extraParams string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(orderBody))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	params := `(` + fullComponents + `);created=1760702400` + extraParams + `;keyid="` + testKID + `"`
	fields := map[string]string{
		"@method":        "POST",
		"@authority":     "platform.example",
		"@path":          "/webhooks/ucp/orders",
		"content-digest": digest,
		"content-type":   "application/json",
		"ucp-agent":      `profile="` + fxOrigin + `/.well-known/ucp"`,
	}
	var base strings.Builder
	for _, c := range strings.Fields(fullComponents) {
		name := strings.Trim(c, `"`)
		base.WriteString(`"` + name + `": ` + fields[name] + "\n")
	}
	base.WriteString(`"@signature-params": ` + params)
	sig := sign(t, testKey(t), crypto.SHA256, []byte(base.String()))
	lines := []string{
		"POST /webhooks/ucp/orders HTTP/1.1",
		"Host: platform.example",
		"Content-Type: application/json",
		"UCP-Agent: " + fields["ucp-agent"],
		"Content-Digest: " + digest,
		"Signature-Input: sig1=" + params,
		"Signature: sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":",
		"Content-Length: " + fmt.Sprint(len(orderBody)),
		"",
		orderBody,
	}
	return []byte(strings.Join(lines, "\r\n"))
}

func TestTokenKeyIDAndTagMatchUntypedBehavior(t *testing.T) {
	p := fixturePolicy(t)

	t.Run("webhook_token_keyid_refused", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("testdata", "order-webhook.http"))
		if err != nil {
			t.Fatal(err)
		}
		mutated := strings.Replace(string(raw), `keyid="`+testKID+`"`, `keyid=`+testKID, 1)
		if mutated == string(raw) {
			t.Fatal("mutation did not apply")
		}
		rs := check([]byte(mutated), p)
		st := statuses(rs)
		if st[PropWebhookKey] != adapter.Fail {
			t.Fatalf("%s = %s, want FAIL (%+v)", PropWebhookKey, st[PropWebhookKey], rs)
		}
		for _, r := range rs {
			if r.Property == PropWebhookKey && !strings.Contains(r.Detail, "Signature-Input has no keyid") {
				t.Fatalf("%s detail = %q, want Signature-Input has no keyid", PropWebhookKey, r.Detail)
			}
		}
		if st[PropWebhookSignature] != adapter.NotChecked {
			t.Fatalf("%s = %s, want NOT_CHECKED", PropWebhookSignature, st[PropWebhookSignature])
		}
	})

	t.Run("webhook_token_tag_other_ignored", func(t *testing.T) {
		raw := signedWebhookWithParams(t, `;tag=other`)
		rs := check(raw, p)
		st := statuses(rs)
		if st[PropWebhookSignature] != adapter.Pass {
			t.Fatalf("%s = %s, want PASS (%+v)", PropWebhookSignature, st[PropWebhookSignature], rs)
		}
	})

	t.Run("webhook_token_tag_web_bot_auth_ignored", func(t *testing.T) {
		raw := signedWebhookWithParams(t, `;tag=web-bot-auth`)
		rs := check(raw, p)
		st := statuses(rs)
		if st[PropWebhookSignature] != adapter.Pass {
			t.Fatalf("%s = %s, want PASS (%+v)", PropWebhookSignature, st[PropWebhookSignature], rs)
		}
	})

	t.Run("response_token_keyid_refused", func(t *testing.T) {
		pos := string(responseMessage(t, "200 OK", orderBody, responseComponents))
		mutated := strings.Replace(pos, `keyid="`+testKID+`"`, `keyid=`+testKID, 1)
		if mutated == pos {
			t.Fatal("mutation did not apply")
		}
		rs := check([]byte(mutated), p)
		st := statuses(rs)
		if st[PropResponseSignature] != adapter.Fail {
			t.Fatalf("%s = %s, want FAIL (%+v)", PropResponseSignature, st[PropResponseSignature], rs)
		}
		last := rs[len(rs)-1]
		if !strings.Contains(last.Detail, "Signature-Input has no keyid") {
			t.Fatalf("%s detail = %q, want Signature-Input has no keyid", PropResponseSignature, last.Detail)
		}
	})

	t.Run("response_token_tag_not_checked", func(t *testing.T) {
		pos := string(responseMessage(t, "200 OK", orderBody, responseComponents))
		for _, tag := range []string{"other", "web-bot-auth"} {
			mutated := strings.Replace(pos, `;keyid=`, `;tag=`+tag+`;keyid=`, 1)
			rs := check([]byte(mutated), p)
			st := statuses(rs)
			if st[PropResponseSignature] != adapter.NotChecked {
				t.Fatalf("tag=%s: %s = %s, want NOT_CHECKED (%+v)", tag, PropResponseSignature, st[PropResponseSignature], rs)
			}
		}
	})
}
