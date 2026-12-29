// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// The agent-action-capsule vectors for this adapter, vectors/adapters/ucp/,
// copied byte for byte into testdata/aac-vectors/.
//
// Pinned to agent-action-capsule main 75009695 (#300).
const (
	aacUCPCommit     = "750096953995904c997a41ad6baaaf5d75939947"
	aacUCPSumsSHA256 = "43814c37195905953e2aec64d20877ec75264459024095bb162e76503dbc5fca"
)

type aacCase struct {
	Name     string `json:"name"`
	Checkout string `json:"checkout"`
	KeySet   string `json:"key_set"`
	Wrapped  struct {
		Type      string `json:"type"`
		DigestAlg string `json:"digest_alg"`
		Digest    string `json:"digest"`
		Content   string `json:"content"`
	} `json:"wrapped"`
	Expected struct {
		Reports       []adapter.PropertyResult `json:"reports"`
		BusinessTrust adapter.Status           `json:"business_trust"`
		Mapping       map[string]struct {
			Row         int    `json:"row"`
			Status      string `json:"status"`
			Sufficiency string `json:"sufficiency"`
			Verdict     string `json:"verdict"`
		} `json:"mapping"`
	} `json:"expected"`
}

func TestAACVectors(t *testing.T) {
	dir := filepath.Join("testdata", "aac-vectors")
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(sums); hex.EncodeToString(s[:]) != aacUCPSumsSHA256 {
		t.Fatalf("testdata/aac-vectors/SHA256SUMS is not the one pinned at %s", aacUCPCommit)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		want, name, _ := strings.Cut(line, "  ")
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if s := sha256.Sum256(data); hex.EncodeToString(s[:]) != want {
			t.Fatalf("%s does not match SHA256SUMS", name)
		}
	}
	var doc struct {
		UCPCommit string    `json:"ucp_commit"`
		Cases     []aacCase `json:"cases"`
	}
	data, _ := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.UCPCommit != UCPCommit || len(doc.Cases) != 2 {
		t.Fatalf("cases.json: UCP commit %s, %d cases", doc.UCPCommit, len(doc.Cases))
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, c.Checkout))
			if err != nil {
				t.Fatal(err)
			}
			keys, err := os.ReadFile(filepath.Join(dir, c.KeySet))
			if err != nil {
				t.Fatal(err)
			}

			// The wrapped entry's octets are the RFC 8785 form of the whole
			// checkout, ap2 included (§3(a), §6), and its digest is theirs.
			content, err := base64.RawURLEncoding.DecodeString(c.Wrapped.Content)
			if err != nil {
				t.Fatal(err)
			}
			if s := sha256.Sum256(content); c.Wrapped.Type != "ucp.checkout" || c.Wrapped.DigestAlg != "SHA-256" || hex.EncodeToString(s[:]) != c.Wrapped.Digest {
				t.Errorf("wrapped entry: type %s, digest does not match content", c.Wrapped.Type)
			}
			v, err := ijson.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if canon, err := ijson.JCS(v); err != nil || !bytes.Equal(canon, content) {
				t.Errorf("wrapped content is not JCS(checkout)")
			}
			// The wrapped octets give the same results as the file.
			policy := adapter.TrustPolicy{
				Pins:    map[string]string{PinKeysSource: c.KeySet},
				KeySets: map[string]json.RawMessage{KeySetName: keys},
			}
			fromWrapped := check(content, policy)

			// The vectors supply a key set and no trust policy.
			got := check(raw, policy)
			want := c.Expected.Reports
			if len(got) != len(want)+1 {
				t.Fatalf("%d reports, want the %d expected plus %s", len(got), len(want), PropBusinessTrust)
			}
			for i, w := range want {
				g := got[i]
				// The whole detail object is compared: {"check", "object"}.
				if g.Property != w.Property || g.Status != w.Status || w.Detail != "" || !maps.Equal(g.DetailFields, w.DetailFields) {
					t.Errorf("report %d: got %s %v %s, want %s %v %s", i, g.Property, g.DetailFields, g.Status, w.Property, w.DetailFields, w.Status)
				}
				if g.Method != w.Method {
					t.Errorf("%s: method %q, want %q", w.Detail, g.Method, w.Method)
				}
				if fromWrapped[i].Status != g.Status {
					t.Errorf("%s: %s from the wrapped octets, %s from the file", w.Detail, fromWrapped[i].Status, g.Status)
				}
			}
			if bt := got[len(want)]; bt.Property != PropBusinessTrust || bt.Status != c.Expected.BusinessTrust {
				t.Errorf("business_trust: %s %s, want %s", bt.Property, bt.Status, c.Expected.BusinessTrust)
			}

			// §8.1 mapping recorded by the failing case.
			for name, m := range c.Expected.Mapping {
				rel := adapter.IsTheCheck
				if name == "requirement_rests_on_the_check" {
					rel = adapter.SupportedByTheCheck
				}
				ev := adapter.Evaluate(got, adapter.Requirement{ID: name, Relation: rel, DependsOn: []string{PropMASignature}})
				if ev.Row != strconv.Itoa(m.Row) || ev.Status != m.Status || ev.Sufficiency != m.Sufficiency || ev.Verdict != m.Verdict {
					t.Errorf("%s: %+v, want %+v", name, ev, m)
				}
			}
		})
	}
}

func TestECJWKPublicKeyMatchesUncompressed(t *testing.T) {
	// Every EC key in the pinned UCP vector key sets decodes to the exact
	// uncompressed point 0x04 || x || y.
	dir := filepath.Join("testdata", "aac-vectors")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var checkedVectors int
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") || entry.Name() == "cases.json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		ks, err := parseKeySet(raw)
		if err != nil {
			continue
		}
		for _, k := range ks {
			if k.Kty.val != "EC" {
				continue
			}
			pub, err := k.publicKey()
			if err != nil {
				t.Fatalf("%s kid=%s: %v", entry.Name(), k.Kid.val, err)
			}
			ecPub, ok := pub.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("%s kid=%s: got %T, want *ecdsa.PublicKey", entry.Name(), k.Kid.val, pub)
			}
			x, _ := b64url.DecodeString(k.X.val)
			y, _ := b64url.DecodeString(k.Y.val)
			want := append(append([]byte{4}, x...), y...)
			got, err := ecPub.Bytes()
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s kid=%s: Bytes() = %x (err=%v), want %x", entry.Name(), k.Kid.val, got, err, want)
			}
			checkedVectors++
		}
	}
	if checkedVectors == 0 {
		t.Fatal("expected at least one EC key in testdata/aac-vectors")
	}

	// Cover all three supported curves (P-256, P-384, P-521) and off-curve rejection.
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		size  int
	}{
		{"P-256", elliptic.P256(), 32},
		{"P-384", elliptic.P384(), 48},
		{"P-521", elliptic.P521(), 66},
	} {
		priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		uncompressed, err := priv.PublicKey.Bytes()
		if err != nil || len(uncompressed) != 1+2*tc.size {
			t.Fatalf("%s: unexpected uncompressed bytes len=%d err=%v", tc.name, len(uncompressed), err)
		}
		xBytes := uncompressed[1 : 1+tc.size]
		yBytes := uncompressed[1+tc.size:]
		k := jwk{
			Kty: wireStr{kind: '"', val: "EC"},
			Crv: wireStr{kind: '"', val: tc.name},
			X:   wireStr{kind: '"', val: b64url.EncodeToString(xBytes)},
			Y:   wireStr{kind: '"', val: b64url.EncodeToString(yBytes)},
		}
		pub, err := k.publicKey()
		if err != nil {
			t.Fatalf("%s valid key failed: %v", tc.name, err)
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || !ecPub.Equal(&priv.PublicKey) {
			t.Fatalf("%s decoded key does not equal generated public key", tc.name)
		}

		badY := bytes.Clone(yBytes)
		badY[len(badY)-1] ^= 0x01
		zeros := make([]byte, tc.size)
		allFF := bytes.Repeat([]byte{0xff}, tc.size)
		for _, invalid := range []struct {
			label string
			x, y  []byte
		}{
			{"off-curve", xBytes, badY},
			{"zero point", zeros, zeros},
			{"x >= p", allFF, yBytes},
		} {
			bad := jwk{
				Kty: wireStr{kind: '"', val: "EC"},
				Crv: wireStr{kind: '"', val: tc.name},
				X:   wireStr{kind: '"', val: b64url.EncodeToString(invalid.x)},
				Y:   wireStr{kind: '"', val: b64url.EncodeToString(invalid.y)},
			}
			if _, err := bad.publicKey(); err == nil || err.Error() != "EC point is not on the curve" {
				t.Fatalf("%s %s key err = %v, want EC point is not on the curve", tc.name, invalid.label, err)
			}
		}
	}
}
