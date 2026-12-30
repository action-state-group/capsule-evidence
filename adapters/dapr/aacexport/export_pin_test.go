// SPDX-License-Identifier: Apache-2.0

package aacexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/action-state-group/capsule-evidence/adapters/dapr/daprhistory"
	"github.com/action-state-group/capsule-evidence/adapters/dapr/internal/testfixture"
	emit "github.com/action-state-group/capsule-evidence/go"
)

func deterministicSignerCert(t *testing.T, trustDomain, namespace, appID string) *testfixture.SignerCert {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	spiffeID := "spiffe://" + trustDomain + "/ns/" + namespace + "/" + appID
	uri, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: appID},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		URIs:         []*url.URL{uri},
	}
	// Ed25519 certificate signing is deterministic (nil rand ignored for Ed25519).
	der, err := x509.CreateCertificate(bytes.NewReader(nil), tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &testfixture.SignerCert{Index: 0, SPIFFEID: spiffeID, Priv: priv, Pub: pub, DER: der}
}

func deterministicHistory(t *testing.T, instanceID, terminal, result string, hasResult bool) ([]daprhistory.HistoryEvent, []daprhistory.HistorySignature, []daprhistory.CertEntry) {
	t.Helper()
	signer := deterministicSignerCert(t, "example.org", "default", "order-agent")
	start := time.Date(2026, 7, 16, 12, 0, 0, 0, time.UTC)
	events := testfixture.SimpleHistory(instanceID, "BookVenue", start, terminal)
	if hasResult {
		events[len(events)-1].Attributes = map[string]string{ResultAttribute: result}
	}
	sigs, err := testfixture.SignChain(events, []testfixture.Batch{{From: 0, To: uint64(len(events) - 1), Signer: signer}})
	if err != nil {
		t.Fatalf("SignChain: %v", err)
	}
	return events, sigs, []daprhistory.CertEntry{signer.CertEntry(false)}
}

// TestP16PinFromSignedHistoryExactBytesAndRefusals pins the exact JSON bytes
// and capsule_id of FromSignedHistory and its exact refusal texts.
func TestP16PinFromSignedHistoryExactBytesAndRefusals(t *testing.T) {
	t.Run("confirmed completed history exact capsule bytes and id", func(t *testing.T) {
		events, sigs, certs := deterministicHistory(t, "wf-pin-1", daprhistory.EventExecutionCompleted, `{"booked":true,"seats":9007199254740991}`, true)
		capsule, id, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
		if err != nil {
			t.Fatalf("FromSignedHistory: %v", err)
		}
		const wantID = "713603b5f5580dcc31f3e564f6e0887d9c3aa73ee2d941f47c04ef9175fcf6f0"
		if id != wantID {
			t.Fatalf("capsule_id = %q, want %q", id, wantID)
		}
		gotBytes, err := json.Marshal(capsule)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		const want = `{"action_id":"wf-pin-1","action_type":"fyi","assurance":{"attestation_mode":"self_attested","effect_mode":"confirmed","ledger_mode":"standalone"},"canonicalization_id":"jcs","capsule_id":"713603b5f5580dcc31f3e564f6e0887d9c3aa73ee2d941f47c04ef9175fcf6f0","dapr_workflow":{"cert_count":"1","chain_head_digest":"de50856fa10cdf933ee79db077abe0d3f2337361bafe83241084bba90cda176a","event_count":"4","last_event_type":"ExecutionCompleted","signature_count":"1","spiffe_id":"spiffe://example.org/ns/default/order-agent","trust_domain":"example.org","workflow_name":"BookVenue"},"developer":"spiffe://example.org/ns/default/order-agent","effect":{"effect_attestation":"runtime_claimed","irreversibility_class":"one_way_consequential","response_digest":"0e397e4560b8d11657e464b848394b250b042c4f8074c7a528dbdb669e2c4881","status":"confirmed","type":"dapr.workflow"},"format_version":"4","operator":"example.org","spec_version":"draft-mih-scitt-agent-action-capsule-05","timestamp":"2026-07-16T12:00:03Z"}`
		if string(gotBytes) != want {
			t.Fatalf("capsule bytes mismatch:\ngot:  %s\nwant: %s", gotBytes, want)
		}
		verifyFormat4(t, capsule)
	})

	t.Run("completed with explicit null result is confirmed with digest of null", func(t *testing.T) {
		events, sigs, certs := deterministicHistory(t, "wf-pin-null", daprhistory.EventExecutionCompleted, `null`, true)
		capsule, _, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
		if err != nil {
			t.Fatalf("FromSignedHistory(null result): %v", err)
		}
		wantDigest, err := emit.DigestJSON(json.RawMessage(`null`))
		if err != nil {
			t.Fatalf("DigestJSON(null): %v", err)
		}
		eff := effectOf(t, capsule)
		if eff["status"] != "confirmed" || eff["response_digest"] != wantDigest {
			t.Fatalf("effect = %v, want confirmed + %s", eff, wantDigest)
		}
	})

	t.Run("completed with float without fraction, float with fraction, >2^53, duplicate key, and lone surrogate are refused with exact error texts", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			result string
			want   []string
		}{
			{"float with fraction", `{"n":1.5}`, []string{"refusing to export: the workflow result in event 3 is not a digestible JSON value: canonicalize JSON digest input: float at $.n: §5.1 forbids floating-point values in digest-bearing fields; send a decimal value as a string"}},
			{"float without fraction 1.0", `{"n":1.0}`, []string{"refusing to export: the workflow result in event 3 is not a digestible JSON value: canonicalize JSON digest input: float at $.n: §5.1 forbids floating-point values in digest-bearing fields; send a decimal value as a string"}},
			{"integer +2^53", `{"n":9007199254740992}`, []string{"refusing to export: the workflow result in event 3 is not a digestible JSON value: canonicalize JSON digest input: unsafe integer at $.n: outside ±9007199254740991 (§5.1)"}},
			// encoding/json/v2 chooses "cannot" or "unable to" once per process.
			{"duplicate key", `{"a":1,"a":2}`, []string{
				"refusing to export: the workflow result in event 3 is not a digestible JSON value: marshal JSON digest input: json: cannot marshal from Go jsontext.Value: duplicate object member name \"a\"",
				"refusing to export: the workflow result in event 3 is not a digestible JSON value: marshal JSON digest input: json: unable to marshal from Go jsontext.Value: duplicate object member name \"a\"",
			}},
			{"lone surrogate", `{"a":"\ud800"}`, []string{
				"refusing to export: the workflow result in event 3 is not a digestible JSON value: marshal JSON digest input: json: cannot marshal from Go jsontext.Value: invalid surrogate pair `\\ud800\"}` in string within \"/a\" after offset 6",
				"refusing to export: the workflow result in event 3 is not a digestible JSON value: marshal JSON digest input: json: unable to marshal from Go jsontext.Value: invalid surrogate pair `\\ud800\"}` in string within \"/a\" after offset 6",
			}},
		} {
			events, sigs, certs := deterministicHistory(t, "wf-bad", daprhistory.EventExecutionCompleted, tc.result, true)
			capsule, id, err := FromSignedHistory(events, sigs, certs, daprhistory.VerifyOptions{}, Config{})
			if err == nil {
				t.Errorf("%s: expected refusal, got capsule %v id %q", tc.name, capsule, id)
				continue
			}
			if capsule != nil || id != "" {
				t.Errorf("%s: expected nil capsule and empty id on error", tc.name)
			}
			if got := err.Error(); !slices.Contains(tc.want, got) {
				t.Errorf("%s:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
			}
		}
	})
}
