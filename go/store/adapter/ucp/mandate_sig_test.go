// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store/adapter"
)

// platformKeys is the key set the example platform profile lists, the keys
// of the example mandate's signer.
func platformKeys(t testing.TB) json.RawMessage {
	t.Helper()
	p := parseJSON(t, extFile(t, "examples/platform-profile.json")).(map[string]any)
	return rawJSON(t, p["keys"])
}

// mandateSigRow runs the evidence-link checks of the presented checkout with
// the mandate and the platform key set given and returns the signature row.
func mandateSigRow(t testing.TB, w *elWorld, mandate string, keys json.RawMessage) adapter.PropertyResult {
	t.Helper()
	w = w.clone(t)
	w.mandate = mandate
	p := w.policy(t, true)
	if keys != nil {
		p.KeySets[PlatformKeySetName] = keys
	}
	return rowOf(t, checkBody(t, w.presented, p), PropELMandateSig, "")
}

type testSigner struct {
	key *ecdsa.PrivateKey
	alg string
	crv string
	kid string
}

func newSigner(t testing.TB, alg string) testSigner {
	t.Helper()
	curve := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return testSigner{key: key, alg: alg, crv: curve.Params().Name, kid: "k-" + strings.ToLower(alg)}
}

func (s testSigner) jwks(t testing.TB, extra map[string]any) json.RawMessage {
	t.Helper()
	size := (s.key.Curve.Params().BitSize + 7) / 8
	k := map[string]any{
		"kid": s.kid, "kty": "EC", "crv": s.crv,
		"x": base64.RawURLEncoding.EncodeToString(s.key.X.FillBytes(make([]byte, size))),
		"y": base64.RawURLEncoding.EncodeToString(s.key.Y.FillBytes(make([]byte, size))),
	}
	for n, v := range extra {
		k[n] = v
	}
	return rawJSON(t, map[string]any{"keys": []any{k}})
}

// sign makes a compact JWS over payload with header (alg and kid default to
// the signer's).
func (s testSigner) sign(t testing.TB, header map[string]any, payload string) string {
	t.Helper()
	return s.signSegment(t, header, base64.RawURLEncoding.EncodeToString([]byte(payload)))
}

// signSegment signs header.segment, whatever the payload segment holds.
func (s testSigner) signSegment(t testing.TB, header map[string]any, segment string) string {
	t.Helper()
	h := map[string]any{"alg": s.alg, "kid": s.kid}
	for n, v := range header {
		h[n] = v
	}
	hb, err := json.Marshal(h)
	require.NoError(t, err)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + segment
	hash := map[string]crypto.Hash{"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512}[s.alg]
	if hash == 0 {
		hash = crypto.SHA256
	}
	hh := hash.New()
	hh.Write([]byte(input))
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, hh.Sum(nil))
	require.NoError(t, err)
	size := (s.key.Curve.Params().BitSize + 7) / 8
	sig := append(r.FillBytes(make([]byte, size)), ss.FillBytes(make([]byte, size))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestMandateSignature(t *testing.T) {
	w := newWorld(t)

	t.Run("the example mandate verifies under the platform key", func(t *testing.T) {
		r := mandateSigRow(t, w, w.mandate, platformKeys(t))
		assert.Equal(t, adapter.Pass, r.Status, r.Detail)
		assert.Contains(t, r.Method, "compact JWS")
		assert.NotContains(t, r.Method, "not run")
		assert.Equal(t, `kid "platform-2026"`, r.Detail)
	})

	t.Run("no platform key keeps today's not-checked row", func(t *testing.T) {
		r := mandateSigRow(t, w, w.mandate, nil)
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Equal(t, "the platform key is not an input, so the mandate's signature is not checked", r.Detail)
	})

	t.Run("a tampered payload fails", func(t *testing.T) {
		parts := strings.Split(w.mandate, ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		bad := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "5000", "9000", 1))) + "." + parts[2]
		require.NotEqual(t, w.mandate, bad)
		r := mandateSigRow(t, w, bad, platformKeys(t))
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "does not verify")
	})

	t.Run("a wrong key fails", func(t *testing.T) {
		other := newSigner(t, "ES256")
		other.kid = "platform-2026" // the kid names another key
		r := mandateSigRow(t, w, w.mandate, other.jwks(t, nil))
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "does not verify")
	})

	t.Run("all three algorithms verify and cross-curve keys fail", func(t *testing.T) {
		for _, alg := range []string{"ES256", "ES384", "ES512"} {
			s := newSigner(t, alg)
			m := s.sign(t, nil, `{"id":"chk_7f3a1c"}`)
			r := mandateSigRow(t, w, m, s.jwks(t, nil))
			assert.Equal(t, adapter.Pass, r.Status, "%s: %s", alg, r.Detail)

			// the header claims another algorithm than the key's curve
			wrong := "ES256"
			if alg == "ES256" {
				wrong = "ES384"
			}
			m2 := s.sign(t, map[string]any{"alg": wrong}, `{"id":"chk_7f3a1c"}`)
			r = mandateSigRow(t, w, m2, s.jwks(t, nil))
			assert.Equal(t, adapter.Fail, r.Status, "%s signed, header %s", alg, wrong)
			assert.Contains(t, r.Detail, "as "+wrong+" requires")
		}
	})

	t.Run("an unusable header or key fails or is not checked as the cause says", func(t *testing.T) {
		s := newSigner(t, "ES256")
		keys := s.jwks(t, nil)
		payload := `{"id":"chk_7f3a1c"}`
		cases := []struct {
			name    string
			mandate string
			keys    json.RawMessage
			status  adapter.Status
			detail  string
		}{
			{"alg none", s.sign(t, map[string]any{"alg": "none"}, payload), keys, adapter.Fail, `alg "none" is not one AP2 accepts`},
			{"alg HS256", s.sign(t, map[string]any{"alg": "HS256"}, payload), keys, adapter.Fail, `alg "HS256"`},
			{"crit header", s.sign(t, map[string]any{"crit": []string{"exp"}}, payload), keys, adapter.Fail, "crit"},
			{"another kid", s.sign(t, map[string]any{"kid": "other"}, payload), keys, adapter.Fail, `kid "other" is not listed`},
			{"no kid", s.sign(t, map[string]any{"kid": ""}, payload), keys, adapter.Fail, "no kid"},
			{"key for encryption", s.sign(t, nil, payload), s.jwks(t, map[string]any{"use": "enc"}), adapter.Fail, `use:"enc"`},
			{"key_ops without verify", s.sign(t, nil, payload), s.jwks(t, map[string]any{"key_ops": []string{"sign"}}), adapter.Fail, "key_ops"},
			{"unsupported key type", s.sign(t, nil, payload), rawJSON(t, map[string]any{"keys": []any{map[string]any{"kid": s.kid, "kty": "RSA", "n": "AQAB", "e": "AQAB"}}}), adapter.NotChecked, "kid"},
			{"unreadable key set", s.sign(t, nil, payload), json.RawMessage(`"not a key set"`), adapter.NotChecked, "unreadable"},
			{"header not base64url", "!!." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".AAAA", keys, adapter.Fail, "protected header is not base64url"},
			{"header not an object", base64.RawURLEncoding.EncodeToString([]byte(`[1]`)) + ".e30.AAAA", keys, adapter.Fail, "not a JSON object"},
			{"signature not base64url", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"`+s.kid+`"}`)) + ".e30.@@", keys, adapter.Fail, "signature is not base64url"},
			{"signature of the wrong length", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"`+s.kid+`"}`)) + ".e30.AAAA", keys, adapter.Fail, "does not verify"},
			{"a signed payload that is not base64url", s.signSegment(t, nil, "e30@"), keys, adapter.Fail, "payload is not base64url"},
			{"a signed payload with a line break", s.signSegment(t, nil, "e3\n0"), keys, adapter.Fail, "payload is not base64url"},
			{"a signature with a line break", withBreak(s.sign(t, nil, payload)), keys, adapter.Fail, "signature is not base64url"},
			{"a header with a line break", "ey\nJhbGciOiJFUzI1NiJ9.e30.AAAA", keys, adapter.Fail, "header is not base64url"},
			{"a tilde in the wrong place is not an SD-JWT", "a~b.c.d", keys, adapter.Fail, "header is not base64url"},
			{"a tilde after a malformed JWS", "a.b~WyJzYWx0Il0~", keys, adapter.Fail, "three parts"},
			{"two parts", "a.b", keys, adapter.Fail, "three parts"},
			{"four parts", "a.b.c.d", keys, adapter.Fail, "three parts"},
			{"an SD-JWT is not read", s.sign(t, nil, payload) + "~WyJzYWx0Il0~", keys, adapter.NotChecked, "SD-JWT"},
			{"an SD-JWT with no disclosure", s.sign(t, nil, payload) + "~", keys, adapter.NotChecked, "SD-JWT"},
			{"an SD-JWT with a key-binding JWT", s.sign(t, nil, payload) + "~WyJzYWx0Il0~e30.e30.AAAA", keys, adapter.NotChecked, "SD-JWT"},
			{"a JWS with a bad suffix is not an SD-JWT", s.sign(t, nil, payload) + "~@@@", keys, adapter.Fail, "signature is not base64url"},
			{"a JWS with an empty disclosure is not an SD-JWT", s.sign(t, nil, payload) + "~~WyJzYWx0Il0~", keys, adapter.Fail, "signature is not base64url"},
			{"a JWS with a key-binding token that is not a JWS", s.sign(t, nil, payload) + "~WyJzYWx0Il0~e30", keys, adapter.Fail, "signature is not base64url"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				r := mandateSigRow(t, w, c.mandate, c.keys)
				assert.Equal(t, c.status, r.Status, r.Detail)
				assert.Contains(t, r.Detail, c.detail)
			})
		}
	})

	t.Run("no mandate is still not checked, whatever the key", func(t *testing.T) {
		r := mandateSigRow(t, w, "", platformKeys(t))
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Equal(t, "no mandate was supplied", r.Detail)
	})
}

// withBreak puts a line break inside the signature segment: Go's strict
// base64 decoder skips it, so the same octets would verify.
func withBreak(jws string) string {
	i := strings.LastIndex(jws, ".") + 10
	return jws[:i] + "\n" + jws[i:]
}
