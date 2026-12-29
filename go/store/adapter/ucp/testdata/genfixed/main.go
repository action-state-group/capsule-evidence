// SPDX-License-Identifier: Apache-2.0

// Standalone generator for fixed-bytes characterization inputs and expected
// outputs of package ucp. Run explicitly in a checkout of the pinned release
// tag (go/v0.19.0), never from `go test`:
//
//	mkdir -p /tmp/ucp-v0190 && git archive go/v0.19.0 | tar -x -C /tmp/ucp-v0190
//	cd /tmp/ucp-v0190/go && go run ./store/adapter/ucp/testdata/genfixed -out <repo>/go/store/adapter/ucp/testdata/fixed
//
// Note: Go's crypto/mldsa.PrivateKey.Sign uses hedged signing (the io.Reader
// argument is ignored), so rerunning varies only the ML-DSA signature hex in
// inputs/evidence-link.json; all expected/*.json files reproduce byte for byte.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/veraison/go-cose"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/store/adapter"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
	"github.com/action-state-group/capsule-evidence/go/store/adapter/ucp"
)

// Fixed synthetic test-only constants. No real keys and no settlement preimages.
const (
	testOrigin      = "https://merchant.example"
	testOtherOrigin = "https://other.example"
	testRetainedAt  = "2026-10-17T12:00:00Z"
	testPolicyID    = "test-only-ucp-policy"
	testNowRFC3339  = "2026-12-20T12:00:00Z"

	kidP256        = "test-only-ucp-p256"
	kidP384        = "test-only-ucp-p384"
	kidP521        = "test-only-ucp-p521"
	kidEd25519     = "test-only-ucp-ed25519"
	kidMLDSA65     = "test-only-ucp-mldsa65"
	kidPlatform    = "test-only-ucp-platform-p256"
	kidEnc         = "test-only-ucp-enc"
	kidNoVerify    = "test-only-ucp-no-verify"
	kidUnsupported = "test-only-ucp-rsa"
	kidOffCurve    = "test-only-ucp-off-curve"
)

var b64url = base64.RawURLEncoding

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

type fixedJudgement struct {
	Verdict    ucp.Verdict        `json:"verdict"`
	Covers     string             `json:"covers"`
	CheckedAt  string             `json:"checked_at,omitempty"`
	ExpiresAt  string             `json:"expires_at,omitempty"`
	Expiry     string             `json:"expiry,omitempty"`
	Reasons    []string           `json:"reasons"`
	Properties []fixedPropertyRow `json:"properties"`
	WireJSON   string             `json:"wire_json"`
}

type fixedJudgeExpected struct {
	Name      string         `json:"name"`
	Judgement fixedJudgement `json:"judgement"`
}

type fixedMetadataExpected struct {
	Name         string               `json:"name"`
	NativeObject adapter.NativeObject `json:"native_object"`
}

type testKeys struct {
	p256          *ecdsa.PrivateKey
	p384          *ecdsa.PrivateKey
	p521          *ecdsa.PrivateKey
	platformP256  *ecdsa.PrivateKey
	ed25519Priv   ed25519.PrivateKey
	ed25519Other  ed25519.PrivateKey
	mldsa65Priv   *mldsa.PrivateKey
	edIdentity    emit.SigningIdentity
	otherEdID     emit.SigningIdentity
	mldsaIdentity emit.SigningIdentity
}

// deterministicMLDSASigner uses pure deterministic ML-DSA (FIPS 204, nil rand)
// so generated test inputs are reproducible byte for byte.
type deterministicMLDSASigner struct {
	algorithm cose.Algorithm
	key       *mldsa.PrivateKey
}

func (s deterministicMLDSASigner) Algorithm() cose.Algorithm { return s.algorithm }

func (s deterministicMLDSASigner) Sign(_ io.Reader, content []byte) ([]byte, error) {
	return s.key.Sign(nil, content, &mldsa.Options{})
}

func deriveECKey(curve elliptic.Curve, label string) *ecdsa.PrivateKey {
	size := (curve.Params().BitSize + 7) / 8
	raw := make([]byte, 0, size)
	for counter := byte(1); len(raw) < size; counter++ {
		h := sha512.New()
		h.Write([]byte("TEST-ONLY-UCP-FIXED-KEY:" + label + ":"))
		h.Write([]byte{counter})
		raw = append(raw, h.Sum(nil)...)
	}
	d := new(big.Int).SetBytes(raw[:size])
	order := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	d.Mod(d, order)
	d.Add(d, big.NewInt(1))
	buf := make([]byte, size)
	d.FillBytes(buf)
	k, err := ecdsa.ParseRawPrivateKey(curve, buf)
	must(err)
	return k
}

func deriveEd25519Key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("TEST-ONLY-UCP-FIXED-KEY:" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func deriveMLDSA65Key(label string) *mldsa.PrivateKey {
	seed := sha256.Sum256([]byte("TEST-ONLY-UCP-FIXED-KEY:" + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	must(err)
	return k
}

func newTestKeys() testKeys {
	edPriv := deriveEd25519Key("ed25519-merchant")
	edOther := deriveEd25519Key("ed25519-unlisted")
	mlPriv := deriveMLDSA65Key("mldsa65-merchant")

	edID, err := emit.NewEd25519SigningIdentity(edPriv)
	must(err)
	otherID, err := emit.NewEd25519SigningIdentity(edOther)
	must(err)
	mlID, err := emit.NewSigningIdentity(deterministicMLDSASigner{algorithm: emit.AlgorithmMLDSA65, key: mlPriv}, mlPriv.PublicKey().Bytes())
	must(err)

	return testKeys{
		p256:          deriveECKey(elliptic.P256(), "ec-p256-merchant"),
		p384:          deriveECKey(elliptic.P384(), "ec-p384-merchant"),
		p521:          deriveECKey(elliptic.P521(), "ec-p521-merchant"),
		platformP256:  deriveECKey(elliptic.P256(), "ec-p256-platform"),
		ed25519Priv:   edPriv,
		ed25519Other:  edOther,
		mldsa65Priv:   mlPriv,
		edIdentity:    edID,
		otherEdID:     otherID,
		mldsaIdentity: mlID,
	}
}

func ecPointXY(pub *ecdsa.PublicKey) (string, string) {
	size := (pub.Curve.Params().BitSize + 7) / 8
	uncompressed, err := pub.Bytes()
	must(err)
	x := uncompressed[1 : 1+size]
	y := uncompressed[1+size:]
	return b64url.EncodeToString(x), b64url.EncodeToString(y)
}

func ecJWK(kid, alg, use string, pub *ecdsa.PublicKey, keyOps []string) string {
	x, y := ecPointXY(pub)
	type jwkObj struct {
		KID    string   `json:"kid"`
		Kty    string   `json:"kty"`
		Crv    string   `json:"crv"`
		X      string   `json:"x"`
		Y      string   `json:"y"`
		Use    string   `json:"use,omitempty"`
		Alg    string   `json:"alg,omitempty"`
		KeyOps []string `json:"key_ops,omitempty"`
	}
	b, err := json.Marshal(jwkObj{
		KID:    kid,
		Kty:    "EC",
		Crv:    pub.Curve.Params().Name,
		X:      x,
		Y:      y,
		Use:    use,
		Alg:    alg,
		KeyOps: keyOps,
	})
	must(err)
	return string(b)
}

func ecOffCurveJWK(kid string, pub *ecdsa.PublicKey) string {
	size := (pub.Curve.Params().BitSize + 7) / 8
	uncompressed, err := pub.Bytes()
	must(err)
	x := uncompressed[1 : 1+size]
	y := bytes.Clone(uncompressed[1+size:])
	y[len(y)-1] ^= 0x01
	type jwkObj struct {
		KID string `json:"kid"`
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
		Use string `json:"use"`
		Alg string `json:"alg"`
	}
	b, err := json.Marshal(jwkObj{
		KID: kid,
		Kty: "EC",
		Crv: pub.Curve.Params().Name,
		X:   b64url.EncodeToString(x),
		Y:   b64url.EncodeToString(y),
		Use: "sig",
		Alg: "ES256",
	})
	must(err)
	return string(b)
}

func ed25519JWK(kid string, pub ed25519.PublicKey) string {
	type jwkObj struct {
		KID string `json:"kid"`
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Use string `json:"use"`
		Alg string `json:"alg"`
	}
	b, err := json.Marshal(jwkObj{
		KID: kid,
		Kty: "OKP",
		Crv: "Ed25519",
		X:   b64url.EncodeToString(pub),
		Use: "sig",
		Alg: "EdDSA",
	})
	must(err)
	return string(b)
}

func mldsa65JWK(kid string, pub *mldsa.PublicKey) string {
	type jwkObj struct {
		KID string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Pub string `json:"pub"`
		Use string `json:"use"`
	}
	b, err := json.Marshal(jwkObj{
		KID: kid,
		Kty: "AKP",
		Alg: "ML-DSA-65",
		Pub: b64url.EncodeToString(pub.Bytes()),
		Use: "sig",
	})
	must(err)
	return string(b)
}

func rsaPlaceholderJWK(kid string) string {
	return fmt.Sprintf(`{"kid":%q,"kty":"RSA","n":"AQAB","e":"AQAB","use":"sig"}`, kid)
}

func ed25519Pub(priv ed25519.PrivateKey) ed25519.PublicKey {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		panic("unexpected ed25519 public key type")
	}
	return pub
}

func (tk testKeys) merchantJWKArrayJSON() string {
	entries := []string{
		ecJWK(kidP256, "ES256", "sig", &tk.p256.PublicKey, nil),
		ecJWK(kidP384, "ES384", "sig", &tk.p384.PublicKey, nil),
		ecJWK(kidP521, "ES512", "sig", &tk.p521.PublicKey, nil),
		ed25519JWK(kidEd25519, ed25519Pub(tk.ed25519Priv)),
		ecJWK(kidEnc, "ES256", "enc", &tk.p256.PublicKey, nil),
		ecJWK(kidNoVerify, "ES256", "", &tk.p256.PublicKey, []string{"sign"}),
		rsaPlaceholderJWK(kidUnsupported),
		ecOffCurveJWK(kidOffCurve, &tk.p256.PublicKey),
	}
	return "[" + strings.Join(entries, ",") + "]"
}

func (tk testKeys) merchantKeySetJSON() string {
	return `{"keys":` + tk.merchantJWKArrayJSON() + `}`
}

func (tk testKeys) platformKeySetJSON() string {
	return `{"keys":[` + ecJWK(kidPlatform, "ES256", "sig", &tk.platformP256.PublicKey, nil) + `]}`
}

// signECDSADeterministic produces RFC 6979 fixed-width r||s signature bytes.
func signECDSADeterministic(k *ecdsa.PrivateKey, h crypto.Hash, msg []byte) []byte {
	hh := h.New()
	hh.Write(msg)
	der, err := k.Sign(nil, hh.Sum(nil), h)
	must(err)
	var rs struct{ R, S *big.Int }
	_, err = asn1.Unmarshal(der, &rs)
	must(err)
	size := (k.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	rs.R.FillBytes(out[:size])
	rs.S.FillBytes(out[size:])
	return out
}

func signCheckoutDetached(checkoutJSON []byte, k *ecdsa.PrivateKey, h crypto.Hash, headerJSON string) string {
	v, err := ijson.Parse(checkoutJSON)
	must(err)
	co, ok := v.(map[string]any)
	if !ok {
		panic("checkout JSON must be object")
	}
	payload := map[string]any{}
	for key, val := range co {
		if key != "ap2" {
			payload[key] = val
		}
	}
	canon, err := ijson.JCS(payload)
	must(err)
	encHdr := b64url.EncodeToString([]byte(headerJSON))
	signingInput := encHdr + "." + b64url.EncodeToString(canon)
	sig := signECDSADeterministic(k, h, []byte(signingInput))
	return encHdr + ".." + b64url.EncodeToString(sig)
}

func signCompactJWS(payloadJSON []byte, k *ecdsa.PrivateKey, h crypto.Hash, headerJSON string) string {
	encHdr := b64url.EncodeToString([]byte(headerJSON))
	encPay := b64url.EncodeToString(payloadJSON)
	signingInput := encHdr + "." + encPay
	sig := signECDSADeterministic(k, h, []byte(signingInput))
	return signingInput + "." + b64url.EncodeToString(sig)
}

func setAP2Auth(checkoutJSON []byte, ma string) string {
	return replaceOnce(string(checkoutJSON), `"__MA__"`, mustQuoteJSON(ma))
}

func signCheckoutTemplate(tmpl string, k *ecdsa.PrivateKey, h crypto.Hash, alg, kid string) string {
	hdr := fmt.Sprintf(`{"alg":%q,"kid":%q}`, alg, kid)
	ma := signCheckoutDetached([]byte(tmpl), k, h, hdr)
	return setAP2Auth([]byte(tmpl), ma)
}

func mustQuoteJSON(s string) string {
	b, err := json.Marshal(s)
	must(err)
	return string(b)
}

func replaceOnce(s, old, newVal string) string {
	if !strings.Contains(s, old) {
		panic(fmt.Sprintf("replaceOnce: %q not found in %q", old, s))
	}
	return strings.Replace(s, old, newVal, 1)
}

func (tk testKeys) basePolicy() fixedPolicyInput {
	return fixedPolicyInput{
		Pins: map[string]string{
			ucp.PinKeysOrigin:     testOrigin,
			ucp.PinKeysRetainedAt: testRetainedAt,
			adapter.PinPolicyID:   testPolicyID,
		},
		Keys: map[string][]string{
			ucp.KeyBusinessOrigin: {testOrigin},
		},
		KeySets: map[string]string{
			ucp.KeySetName: tk.merchantKeySetJSON(),
		},
	}
}

func clonePolicy(p fixedPolicyInput) fixedPolicyInput {
	out := fixedPolicyInput{Now: p.Now}
	if p.Pins != nil {
		out.Pins = make(map[string]string, len(p.Pins))
		for k, v := range p.Pins {
			out.Pins[k] = v
		}
	}
	if p.Keys != nil {
		out.Keys = make(map[string][]string, len(p.Keys))
		for k, v := range p.Keys {
			cp := make([]string, len(v))
			copy(cp, v)
			out.Keys[k] = cp
		}
	}
	if p.KeySets != nil {
		out.KeySets = make(map[string]string, len(p.KeySets))
		for k, v := range p.KeySets {
			out.KeySets[k] = v
		}
	}
	if p.Recorded != nil {
		out.Recorded = make(map[string]string, len(p.Recorded))
		for k, v := range p.Recorded {
			out.Recorded[k] = v
		}
	}
	return out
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

func snapshotJudgement(j ucp.Judgement) fixedJudgement {
	wire, err := json.Marshal(j)
	must(err)
	checkedAt := ""
	if !j.CheckedAt.IsZero() {
		checkedAt = j.CheckedAt.Format(time.RFC3339Nano)
	}
	return fixedJudgement{
		Verdict:    j.Verdict,
		Covers:     j.Covers,
		CheckedAt:  checkedAt,
		ExpiresAt:  j.ExpiresAt,
		Expiry:     j.Expiry,
		Reasons:    j.Reasons,
		Properties: snapshotRows(j.Properties),
		WireJSON:   string(wire),
	}
}

const checkoutBaseTemplate = `{
  "ucp": {
    "version": "2026-08-25",
    "capabilities": {
      "dev.ucp.shopping.checkout": [{"version": "2026-08-25"}],
      "dev.ucp.common.payment.ap2_mandate": [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}]
    },
    "payment_handlers": {}
  },
  "id": "chk_fixed_001",
  "status": "completed",
  "currency": "USD",
  "line_items": [
    {
      "id": "li_1",
      "item": {"id": "item_1", "title": "Widget", "price": 2500},
      "quantity": 2,
      "totals": [
        {"type": "subtotal", "amount": 5000},
        {"type": "total", "amount": 5000}
      ]
    }
  ],
  "totals": [
    {"type": "subtotal", "amount": 5000},
    {"type": "tax", "amount": 400},
    {"type": "total", "amount": 5400}
  ],
  "links": [
    {"type": "terms_of_service", "url": "https://merchant.example/terms", "title": "Terms"}
  ],
  "order": {
    "id": "order_fixed_001",
    "permalink_url": "https://merchant.example/orders/order_fixed_001"
  },
  "ap2": {
    "merchant_authorization": "__MA__"
  }
}`

const orderBaseJSON = `{"event_id":"evt_fixed_001","created_time":"2026-10-17T12:00:00Z","ucp":{"version":"2026-08-25","capabilities":{"dev.ucp.shopping.order":[{"version":"2026-08-25"}]}},"id":"order_fixed_001","checkout_id":"chk_fixed_001","permalink_url":"https://merchant.example/orders/order_fixed_001","line_items":[{"id":"li_1","item":{"id":"item_1","title":"Widget","price":2500},"quantity":{"total":2,"fulfilled":0},"totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}],"status":"processing"}],"fulfillment":{},"currency":"USD","totals":[{"type":"subtotal","amount":5000},{"type":"tax","amount":400},{"type":"total","amount":5400}]}`

func buildCheckoutCases(tk testKeys) []fixedCheckInput {
	baseP := tk.basePolicy()
	posES256 := signCheckoutTemplate(checkoutBaseTemplate, tk.p256, crypto.SHA256, "ES256", kidP256)
	posES384 := signCheckoutTemplate(checkoutBaseTemplate, tk.p384, crypto.SHA384, "ES384", kidP384)
	posES512 := signCheckoutTemplate(checkoutBaseTemplate, tk.p521, crypto.SHA512, "ES512", kidP521)

	noAP2 := replaceOnce(checkoutBaseTemplate, `,
      "dev.ucp.common.payment.ap2_mandate": [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}]`, "")
	noAP2 = replaceOnce(noAP2, `,
  "ap2": {
    "merchant_authorization": "__MA__"
  }`, "")

	ap2NoMA := replaceOnce(checkoutBaseTemplate, `,
  "ap2": {
    "merchant_authorization": "__MA__"
  }`, "")

	canceledTmpl := replaceOnce(checkoutBaseTemplate, `"status": "completed"`, `"status": "canceled"`)
	canceledSigned := signCheckoutTemplate(canceledTmpl, tk.p256, crypto.SHA256, "ES256", kidP256)

	bareKeysPolicy := clonePolicy(baseP)
	bareKeysPolicy.KeySets[ucp.KeySetName] = tk.merchantJWKArrayJSON()
	bareKeysPolicy.Pins[ucp.PinOperation] = "update"
	bareKeysPolicy.Pins[ucp.PinKeysSource] = "fixed-keys.json"

	badAlgMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kidP256))
	noKidMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, `{"alg":"ES256"}`)
	critMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q,"crit":["exp"]}`, kidP256))
	unknownKidMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, `{"alg":"ES256","kid":"unknown-kid"}`)
	encKidMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidEnc))
	noVerifyKidMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidNoVerify))
	wrongCurveMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidP384))
	unsupportedKeyMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidUnsupported))
	offCurveKeyMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidOffCurve))
	caseHdrAlgMA := signCheckoutDetached([]byte(checkoutBaseTemplate), tk.p256, crypto.SHA256, fmt.Sprintf(`{"Alg":"ES256","kid":%q}`, kidP256))

	keySetAsPinPolicy := fixedPolicyInput{
		Pins: map[string]string{
			ucp.KeySetName:      tk.merchantKeySetJSON(),
			ucp.PinKeysOrigin:   testOrigin,
			adapter.PinPolicyID: testPolicyID,
		},
	}

	unreadableKeySetPolicy := clonePolicy(baseP)
	unreadableKeySetPolicy.KeySets[ucp.KeySetName] = `{not valid json`

	caseKeySetPolicy := clonePolicy(baseP)
	caseKeySetPolicy.KeySets[ucp.KeySetName] = `{"Keys":` + tk.merchantJWKArrayJSON() + `}`

	rejectedTrustPolicy := clonePolicy(baseP)
	rejectedTrustPolicy.Keys = map[string][]string{
		ucp.KeyBusinessOriginRejected: {testOrigin},
	}

	unlistedTrustPolicy := clonePolicy(baseP)
	unlistedTrustPolicy.Keys = map[string][]string{
		ucp.KeyBusinessOrigin: {testOtherOrigin},
	}

	noOriginTrustPolicy := clonePolicy(baseP)
	delete(noOriginTrustPolicy.Pins, ucp.PinKeysOrigin)

	// Point 3 mandatory edge matrix on Checkout JSON (resigned where valid JSON object so every row is isolated).
	missingCurrency := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `  "currency": "USD",`+"\n", ""), tk.p256, crypto.SHA256, "ES256", kidP256)
	extraMember := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD",`, `"currency": "USD", "unexpected_field": "x",`), tk.p256, crypto.SHA256, "ES256", kidP256)
	numForText := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD"`, `"currency": 840`), tk.p256, crypto.SHA256, "ES256", kidP256)
	textForNum := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `{"type": "subtotal", "amount": 5000}`, `{"type": "subtotal", "amount": "5000"}`), tk.p256, crypto.SHA256, "ES256", kidP256)
	nullCurrency := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD"`, `"currency": null`), tk.p256, crypto.SHA256, "ES256", kidP256)
	nullAP2 := replaceOnce(checkoutBaseTemplate, `"ap2": {
    "merchant_authorization": "__MA__"
  }`, `"ap2": null`)
	caseStatus := signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"status": "completed"`, `"Status": "completed"`), tk.p256, crypto.SHA256, "ES256", kidP256)
	caseAP2 := replaceOnce(posES256, `"ap2": {`, `"AP2": {`)

	return []fixedCheckInput{
		{Name: "valid-es256", RawText: posES256, Policy: baseP},
		{Name: "valid-es384", RawText: posES384, Policy: baseP},
		{Name: "valid-es512", RawText: posES512, Policy: baseP},
		{Name: "valid-no-ap2", RawText: noAP2, Policy: baseP},
		{Name: "valid-bare-keys-array-and-op-pin", RawText: posES256, Policy: bareKeysPolicy},
		{Name: "valid-canceled-status", RawText: canceledSigned, Policy: baseP},
		{Name: "refusal-tampered-signature", RawText: replaceOnce(posES256, `"amount": 5400`, `"amount": 5401`), Policy: baseP},
		{Name: "refusal-ap2-negotiated-missing-ma", RawText: ap2NoMA, Policy: baseP},
		{Name: "refusal-bad-alg-rs256", RawText: setAP2Auth([]byte(checkoutBaseTemplate), badAlgMA), Policy: baseP},
		{Name: "refusal-header-missing-kid", RawText: setAP2Auth([]byte(checkoutBaseTemplate), noKidMA), Policy: baseP},
		{Name: "refusal-header-crit", RawText: setAP2Auth([]byte(checkoutBaseTemplate), critMA), Policy: baseP},
		{Name: "refusal-detached-jws-bad-form", RawText: setAP2Auth([]byte(checkoutBaseTemplate), "not.a.detached.jws"), Policy: baseP},
		{Name: "refusal-ma-not-string", RawText: replaceOnce(checkoutBaseTemplate, `"__MA__"`, `12345`), Policy: baseP},
		{Name: "refusal-unknown-kid", RawText: setAP2Auth([]byte(checkoutBaseTemplate), unknownKidMA), Policy: baseP},
		{Name: "refusal-key-use-enc", RawText: setAP2Auth([]byte(checkoutBaseTemplate), encKidMA), Policy: baseP},
		{Name: "refusal-key-ops-no-verify", RawText: setAP2Auth([]byte(checkoutBaseTemplate), noVerifyKidMA), Policy: baseP},
		{Name: "refusal-key-wrong-curve", RawText: setAP2Auth([]byte(checkoutBaseTemplate), wrongCurveMA), Policy: baseP},
		{Name: "refusal-key-unsupported-kty", RawText: setAP2Auth([]byte(checkoutBaseTemplate), unsupportedKeyMA), Policy: baseP},
		{Name: "refusal-key-off-curve-ec", RawText: setAP2Auth([]byte(checkoutBaseTemplate), offCurveKeyMA), Policy: baseP},
		{Name: "refusal-no-key-set", RawText: posES256, Policy: fixedPolicyInput{}},
		{Name: "refusal-key-set-as-pin", RawText: posES256, Policy: keySetAsPinPolicy},
		{Name: "refusal-key-set-unreadable", RawText: posES256, Policy: unreadableKeySetPolicy},
		{Name: "refusal-business-trust-rejected", RawText: posES256, Policy: rejectedTrustPolicy},
		{Name: "refusal-business-trust-unlisted", RawText: posES256, Policy: unlistedTrustPolicy},
		{Name: "refusal-business-trust-no-origin", RawText: posES256, Policy: noOriginTrustPolicy},
		{Name: "refusal-empty-input", RawText: "", Policy: baseP},
		{Name: "refusal-malformed-json", RawText: "{", Policy: baseP},
		{Name: "refusal-json-array", RawText: "[]", Policy: baseP},
		{Name: "refusal-json-null", RawText: "null", Policy: baseP},
		{Name: "refusal-duplicate-key", RawText: replaceOnce(posES256, `"currency": "USD",`, `"currency": "USD", "currency": "USD",`), Policy: baseP},
		{Name: "refusal-lone-surrogate", RawText: replaceOnce(posES256, `"Widget"`, `"Widget\ud800"`), Policy: baseP},
		{Name: "refusal-invalid-utf8", RawHex: hex.EncodeToString([]byte("{\"id\":\"\xff\"}")), Policy: baseP},
		// Point 3 edge matrix for Checkout JSON:
		{Name: "edge-missing-member", RawText: missingCurrency, Policy: baseP},
		{Name: "edge-extra-member", RawText: extraMember, Policy: baseP},
		{Name: "edge-wrong-type-number-for-text", RawText: numForText, Policy: baseP},
		{Name: "edge-wrong-type-text-for-number", RawText: textForNum, Policy: baseP},
		{Name: "edge-null-member-currency", RawText: nullCurrency, Policy: baseP},
		{Name: "edge-null-member-ap2", RawText: nullAP2, Policy: baseP},
		{Name: "edge-case-variant-status", RawText: caseStatus, Policy: baseP},
		{Name: "edge-case-variant-ap2", RawText: caseAP2, Policy: baseP},
		{Name: "edge-case-variant-jws-header-alg", RawText: setAP2Auth([]byte(checkoutBaseTemplate), caseHdrAlgMA), Policy: baseP},
		{Name: "edge-case-variant-keyset-keys", RawText: posES256, Policy: caseKeySetPolicy},
	}
}

func buildOrderBodyCases(tk testKeys) []fixedCheckInput {
	baseP := tk.basePolicy()
	return []fixedCheckInput{
		{Name: "valid-order-body", RawText: orderBaseJSON, Policy: baseP},
		{Name: "refusal-invalid-line-item-status", RawText: replaceOnce(orderBaseJSON, `"status":"processing"`, `"status":"lost"`), Policy: baseP},
		// Point 3 edge matrix for Order JSON body:
		{Name: "edge-missing-member", RawText: replaceOnce(orderBaseJSON, `"permalink_url":"https://merchant.example/orders/order_fixed_001",`, ""), Policy: baseP},
		{Name: "edge-extra-member", RawText: replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":"USD","unexpected_field":"x"`), Policy: baseP},
		{Name: "edge-wrong-type-number-for-text", RawText: replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":840`), Policy: baseP},
		{Name: "edge-wrong-type-text-for-number", RawText: replaceOnce(orderBaseJSON, `"totals":[{"type":"subtotal","amount":5000},{"type":"tax","amount":400},{"type":"total","amount":5400}]`, `"totals":[{"type":"subtotal","amount":"5000"},{"type":"tax","amount":400},{"type":"total","amount":5400}]`), Policy: baseP},
		{Name: "edge-null-member-currency", RawText: replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":null`), Policy: baseP},
		{Name: "edge-null-member-checkout-id", RawText: replaceOnce(orderBaseJSON, `"checkout_id":"chk_fixed_001"`, `"checkout_id":null`), Policy: baseP},
		{Name: "edge-case-variant-checkout-id", RawText: replaceOnce(orderBaseJSON, `"checkout_id":"chk_fixed_001"`, `"Checkout_ID":"chk_fixed_001"`), Policy: baseP},
		{Name: "edge-case-variant-currency", RawText: replaceOnce(orderBaseJSON, `"currency":"USD"`, `"Currency":"USD"`), Policy: baseP},
	}
}

type webhookOpts struct {
	target         string
	origin         string
	components     string
	extraParams    string
	idempotencyKey string
	useEd25519     bool
	kid            string
}

func (tk testKeys) signWebhook(body string, opts webhookOpts) string {
	if opts.target == "" {
		opts.target = "/webhooks/ucp/orders"
	}
	if opts.origin == "" {
		opts.origin = testOrigin
	}
	if opts.components == "" {
		opts.components = `"@method" "@authority" "@path" "content-digest" "content-type" "ucp-agent"`
	}
	if opts.kid == "" {
		if opts.useEd25519 {
			opts.kid = kidEd25519
		} else {
			opts.kid = kidP256
		}
	}
	sum := sha256.Sum256([]byte(body))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	params := `(` + opts.components + `);created=1760702400;keyid="` + opts.kid + `"` + opts.extraParams

	pathOnly, queryOnly, hasQuery := strings.Cut(opts.target, "?")
	queryVal := "?"
	if hasQuery {
		queryVal = "?" + queryOnly
	}
	fields := map[string]string{
		"@method":         "POST",
		"@authority":      "platform.example",
		"@path":           pathOnly,
		"@query":          queryVal,
		"content-digest":  digest,
		"content-type":    "application/json",
		"ucp-agent":       `profile="` + opts.origin + `/.well-known/ucp"`,
		"idempotency-key": opts.idempotencyKey,
	}
	var base strings.Builder
	for _, c := range strings.Fields(opts.components) {
		name := strings.Trim(c, `"`)
		base.WriteString(`"` + name + `": ` + fields[name] + "\n")
	}
	base.WriteString(`"@signature-params": ` + params)

	var sig []byte
	if opts.useEd25519 {
		sig = ed25519.Sign(tk.ed25519Priv, []byte(base.String()))
	} else {
		sig = signECDSADeterministic(tk.p256, crypto.SHA256, []byte(base.String()))
	}
	lines := []string{
		"POST " + opts.target + " HTTP/1.1",
		"Host: platform.example",
		"Content-Type: application/json",
		"UCP-Agent: " + fields["ucp-agent"],
		"Content-Digest: " + digest,
	}
	if opts.idempotencyKey != "" {
		lines = append(lines, "Idempotency-Key: "+opts.idempotencyKey)
	}
	lines = append(lines,
		"Signature-Input: sig1="+params,
		"Signature: sig1=:"+base64.StdEncoding.EncodeToString(sig)+":",
		"Content-Length: "+fmt.Sprint(len(body)),
		"",
		body,
	)
	return strings.Join(lines, "\r\n")
}

func flipWebhookSigBit(msg string) string {
	idx := strings.Index(msg, "Signature: sig1=:")
	if idx < 0 {
		panic("no Signature header")
	}
	start := idx + len("Signature: sig1=:")
	end := strings.Index(msg[start:], ":")
	if end < 0 {
		panic("unterminated Signature byte sequence")
	}
	raw, err := base64.StdEncoding.DecodeString(msg[start : start+end])
	must(err)
	raw[3] ^= 0x01
	return msg[:start] + base64.StdEncoding.EncodeToString(raw) + msg[start+end:]
}

func buildWebhookCases(tk testKeys) []fixedCheckInput {
	baseP := tk.basePolicy()
	posES256 := tk.signWebhook(orderBaseJSON, webhookOpts{})
	posEd25519 := tk.signWebhook(orderBaseJSON, webhookOpts{useEd25519: true})
	posQueryIdem := tk.signWebhook(orderBaseJSON, webhookOpts{
		target:         "/webhooks/ucp/orders?v=1",
		idempotencyKey: "idem-fixed-1",
		components:     `"@method" "@authority" "@path" "@query" "content-digest" "content-type" "idempotency-key" "ucp-agent"`,
	})
	secondSigValid := replaceOnce(
		replaceOnce(posES256, "Signature-Input: sig1=", `Signature-Input: bad=("@method");keyid="unknown", sig1=`),
		"Signature: sig1=",
		"Signature: bad=:AAAA:, sig1=",
	)
	lowCoverage := tk.signWebhook(orderBaseJSON, webhookOpts{
		components: `"@method" "@authority" "@path" "content-digest" "content-type"`,
	})
	dupComponent := tk.signWebhook(orderBaseJSON, webhookOpts{
		components: `"@method" "@method" "@authority" "@path" "content-digest" "content-type" "ucp-agent"`,
	})
	unknownTag := tk.signWebhook(orderBaseJSON, webhookOpts{extraParams: `;tag="other"`})
	webBotBadTP := tk.signWebhook(orderBaseJSON, webhookOpts{extraParams: `;tag="web-bot-auth"`})
	algMismatch := tk.signWebhook(orderBaseJSON, webhookOpts{extraParams: `;alg="ed25519"`})
	wrongOrigin := tk.signWebhook(orderBaseJSON, webhookOpts{origin: testOtherOrigin})

	sigLineStart := strings.Index(posES256, "Signature: sig1=")
	sigLineEnd := strings.Index(posES256[sigLineStart:], "\r\n")
	noSigHeader := posES256[:sigLineStart] + posES256[sigLineStart+sigLineEnd+2:]

	// Point 3 edge matrix on signed webhook order body (freshly signed so webhook crypto stays valid):
	edgeMissing := tk.signWebhook(replaceOnce(orderBaseJSON, `"permalink_url":"https://merchant.example/orders/order_fixed_001",`, ""), webhookOpts{})
	edgeExtra := tk.signWebhook(replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":"USD","unexpected_field":"x"`), webhookOpts{})
	edgeNumForText := tk.signWebhook(replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":840`), webhookOpts{})
	edgeTextForNum := tk.signWebhook(replaceOnce(orderBaseJSON, `"totals":[{"type":"subtotal","amount":5000},{"type":"tax","amount":400},{"type":"total","amount":5400}]`, `"totals":[{"type":"subtotal","amount":"5000"},{"type":"tax","amount":400},{"type":"total","amount":5400}]`), webhookOpts{})
	edgeNull := tk.signWebhook(replaceOnce(orderBaseJSON, `"currency":"USD"`, `"currency":null`), webhookOpts{})
	edgeCaseBodyKey := tk.signWebhook(replaceOnce(orderBaseJSON, `"currency":"USD"`, `"Currency":"USD"`), webhookOpts{})

	return []fixedCheckInput{
		{Name: "valid-webhook-es256", RawText: posES256, Policy: baseP},
		{Name: "valid-webhook-ed25519", RawText: posEd25519, Policy: baseP},
		{Name: "valid-webhook-query-and-idempotency", RawText: posQueryIdem, Policy: baseP},
		{Name: "valid-webhook-lf-and-mixed-header-case", RawText: strings.ReplaceAll(replaceOnce(posES256, "Content-Type:", "content-TYPE:"), "\r\n", "\n"), Policy: baseP},
		{Name: "valid-webhook-second-sig-passes", RawText: secondSigValid, Policy: baseP},
		{Name: "refusal-body-mutated", RawText: replaceOnce(posES256, `"currency":"USD"`, `"currency":"EUR"`), Policy: baseP},
		{Name: "refusal-sig-bit-flipped", RawText: flipWebhookSigBit(posES256), Policy: baseP},
		{Name: "refusal-coverage-insufficient", RawText: lowCoverage, Policy: baseP},
		{Name: "refusal-covered-header-missing", RawText: replaceOnce(posES256, "Content-Type: application/json\r\n", ""), Policy: baseP},
		{Name: "refusal-duplicate-component", RawText: dupComponent, Policy: baseP},
		{Name: "refusal-unknown-tag", RawText: unknownTag, Policy: baseP},
		{Name: "refusal-web-bot-auth-bad-thumbprint", RawText: webBotBadTP, Policy: baseP},
		{Name: "refusal-alg-mismatch", RawText: algMismatch, Policy: baseP},
		{Name: "refusal-ucp-agent-wrong-origin", RawText: wrongOrigin, Policy: baseP},
		{Name: "refusal-ucp-agent-http-scheme", RawText: replaceOnce(posES256, `profile="https://`, `profile="http://`), Policy: baseP},
		{Name: "refusal-ucp-agent-bad-path", RawText: replaceOnce(posES256, `/.well-known/ucp"`, `/profile"`), Policy: baseP},
		{Name: "refusal-signature-input-malformed", RawText: replaceOnce(posES256, "Signature-Input: sig1=(", "Signature-Input: sig1=(("), Policy: baseP},
		{Name: "refusal-signature-headers-absent", RawText: noSigHeader, Policy: baseP},
		{Name: "refusal-http-unreadable-no-blank-line", RawText: "POST /webhooks/ucp/orders HTTP/1.1\r\nHost: platform.example", Policy: baseP},
		{Name: "refusal-body-not-ijson", RawText: tk.signWebhook("{bad", webhookOpts{}), Policy: baseP},
		// Point 3 edge matrix on Webhook Order body:
		{Name: "edge-missing-member", RawText: edgeMissing, Policy: baseP},
		{Name: "edge-extra-member", RawText: edgeExtra, Policy: baseP},
		{Name: "edge-wrong-type-number-for-text", RawText: edgeNumForText, Policy: baseP},
		{Name: "edge-wrong-type-text-for-number", RawText: edgeTextForNum, Policy: baseP},
		{Name: "edge-null-member", RawText: edgeNull, Policy: baseP},
		{Name: "edge-case-variant-key", RawText: edgeCaseBodyKey, Policy: baseP},
	}
}

func (tk testKeys) signResponse(statusLine, body, components, kid string) string {
	if kid == "" {
		kid = kidP256
	}
	sum := sha256.Sum256([]byte(body))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	lines := []string{
		"HTTP/1.1 " + statusLine,
		"Content-Type: application/json",
		"Content-Digest: " + digest,
	}
	if components != "" {
		params := `(` + components + `);created=1760702400;keyid="` + kid + `"`
		fields := map[string]string{
			"@status":        strings.Fields(statusLine)[0],
			"content-digest": digest,
			"content-type":   "application/json",
		}
		var base strings.Builder
		for _, c := range strings.Fields(components) {
			name := strings.Trim(c, `"`)
			base.WriteString(`"` + name + `": ` + fields[name] + "\n")
		}
		base.WriteString(`"@signature-params": ` + params)
		sig := signECDSADeterministic(tk.p256, crypto.SHA256, []byte(base.String()))
		lines = append(lines,
			"Signature-Input: sig1="+params,
			"Signature: sig1=:"+base64.StdEncoding.EncodeToString(sig)+":",
		)
	}
	lines = append(lines, "", body)
	return strings.Join(lines, "\r\n")
}

func buildResponseCases(tk testKeys) []fixedCheckInput {
	const respComponents = `"@status" "content-digest" "content-type"`
	baseP := tk.basePolicy()
	posCheckout := signCheckoutTemplate(checkoutBaseTemplate, tk.p256, crypto.SHA256, "ES256", kidP256)
	signedCheckoutResp := tk.signResponse("200 OK", posCheckout, respComponents, kidP256)
	signedOrderResp := tk.signResponse("200 OK", orderBaseJSON, respComponents, kidP256)
	unsignedCheckoutResp := tk.signResponse("200 OK", posCheckout, "", kidP256)

	noKeysP := clonePolicy(baseP)
	delete(noKeysP.KeySets, ucp.KeySetName)

	// Point 3 edge matrix on signed HTTP response body:
	edgeMissing := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `  "currency": "USD",`+"\n", ""), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)
	edgeExtra := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD",`, `"currency": "USD", "unexpected_field": "x",`), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)
	edgeNumForText := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD"`, `"currency": 840`), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)
	edgeTextForNum := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `{"type": "subtotal", "amount": 5000}`, `{"type": "subtotal", "amount": "5000"}`), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)
	edgeNullCurrency := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD"`, `"currency": null`), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)
	edgeNullCheckoutID := tk.signResponse("200 OK", replaceOnce(orderBaseJSON, `"checkout_id":"chk_fixed_001"`, `"checkout_id":null`), respComponents, kidP256)
	edgeCaseKey := tk.signResponse("200 OK", signCheckoutTemplate(replaceOnce(checkoutBaseTemplate, `"currency": "USD"`, `"Currency": "USD"`), tk.p256, crypto.SHA256, "ES256", kidP256), respComponents, kidP256)

	return []fixedCheckInput{
		{Name: "valid-checkout-response-signed", RawText: signedCheckoutResp, Policy: baseP},
		{Name: "valid-order-response-signed", RawText: signedOrderResp, Policy: baseP},
		{Name: "valid-checkout-response-unsigned", RawText: unsignedCheckoutResp, Policy: baseP},
		{Name: "refusal-body-whitespace-mutated", RawText: replaceOnce(signedCheckoutResp, `"id": "chk_fixed_001"`, `"id":  "chk_fixed_001"`), Policy: baseP},
		{Name: "refusal-status-not-covered", RawText: tk.signResponse("200 OK", orderBaseJSON, `"content-digest" "content-type"`, kidP256), Policy: baseP},
		{Name: "refusal-covered-header-not-kept", RawText: replaceOnce(signedOrderResp, "Content-Type: application/json\r\n", ""), Policy: baseP},
		{Name: "refusal-unknown-keyid", RawText: tk.signResponse("200 OK", orderBaseJSON, respComponents, "unknown-kid"), Policy: baseP},
		{Name: "refusal-no-key-set", RawText: signedOrderResp, Policy: noKeysP},
		{Name: "refusal-malformed-sig-input", RawText: replaceOnce(signedOrderResp, "Signature-Input: sig1=(", "Signature-Input: sig1=(("), Policy: baseP},
		{Name: "refusal-unreadable-http", RawText: "HTTP/1.1 200 OK\r\nContent-Type: application/json", Policy: baseP},
		// Point 3 edge matrix on Operation HTTP Response body:
		{Name: "edge-missing-member", RawText: edgeMissing, Policy: baseP},
		{Name: "edge-extra-member", RawText: edgeExtra, Policy: baseP},
		{Name: "edge-wrong-type-number-for-text", RawText: edgeNumForText, Policy: baseP},
		{Name: "edge-wrong-type-text-for-number", RawText: edgeTextForNum, Policy: baseP},
		{Name: "edge-null-member-currency", RawText: edgeNullCurrency, Policy: baseP},
		{Name: "edge-null-checkout-id-in-response", RawText: edgeNullCheckoutID, Policy: baseP},
		{Name: "edge-case-variant-key", RawText: edgeCaseKey, Policy: baseP},
	}
}

// --- Evidence link fixture builder -----------------------------------------

func jsonDigestOfText(rawJSON string) string {
	v, err := ijson.Parse([]byte(rawJSON))
	must(err)
	d, err := canonical.JSONDigest(v)
	must(err)
	return d
}

func jsonDigestOfString(s string) string {
	d, err := canonical.JSONDigest(s)
	must(err)
	return d
}

func signCapsule(unsignedJSON string, id emit.SigningIdentity) (capsuleJSON string, capsuleID string) {
	v, err := ijson.Parse([]byte(unsignedJSON))
	must(err)
	m, ok := v.(map[string]any)
	if !ok {
		panic("capsule must be object")
	}
	cid, err := canonical.ComputeCapsuleID(m)
	must(err)
	m["capsule_id"] = cid
	bodyBytes, err := canonical.JCS(m)
	must(err)
	env, err := emit.Sign(emit.BuiltPayload{CapsuleID: cid, JSON: bodyBytes}, id)
	must(err)
	m["signature"] = hex.EncodeToString(env)
	m["key_id"] = hex.EncodeToString(id.KeyID())
	b, err := json.Marshal(m)
	must(err)
	return string(b), cid
}

type elFixtureWorld struct {
	profileJSON             string
	profileMLDSAJSON        string
	termsDocJSON            string
	termsDocDigest          string
	termsCapsuleJSON        string
	termsCapsuleID          string
	termsCapsuleOtherKey    string
	termsCapsuleMLDSA       string
	perBuyerTermsJSON       string
	perBuyerTermsID         string
	legacyTermsCapsuleJSON  string
	legacyTermsCapsuleID    string
	checkoutPresented       string
	checkoutCompleted       string
	legacyCheckoutCompleted string
	mandateJWS              string
	mandateSDJWT            string
	dealCapsuleJSON         string
	dealCapsuleID           string
	dealNoMandateJSON       string
	dealNoMandateID         string
	legacyDealJSON          string
	legacyDealID            string
	evtEntryJSON            string
	evtCapsuleJSON          string
	evtCapsuleID            string
	adjEntryJSON            string
	adjCapsuleJSON          string
	adjCapsuleID            string
	legacyEvtCapsuleJSON    string
	legacyEvtCapsuleID      string
	orderBodyNeutral        string
	orderBodyLegacy         string
	orderBodyMixed          string
	orderBodyNoMandate      string
}

func unsignedCapsuleJSON(actionID, ts, effectJSON, refsJSON string) string {
	refsPart := ""
	if refsJSON != "" {
		refsPart = `,"references":` + refsJSON
	}
	return fmt.Sprintf(`{"spec_version":"draft-mih-scitt-agent-action-capsule-05","format_version":"4","canonicalization_id":"jcs","action_id":%q,"action_type":"fyi","operator":"merchant.example","developer":"merchant.example/orders@1","timestamp":%q,"assurance":{"effect_mode":"confirmed","attestation_mode":"self_attested","ledger_mode":"standalone"},"disposition":{"verdict_class":"executed","decision":"accept","approver":"policy","human_disposed":false},"effect":%s%s}`,
		actionID, ts, effectJSON, refsPart)
}

func buildELWorld(tk testKeys) elFixtureWorld {
	const (
		termsURI       = testOrigin + "/records/terms-standing.json"
		termsDocURI    = testOrigin + "/terms/standing.json"
		perBuyerURI    = testOrigin + "/records/terms-per-buyer.json"
		legacyTermsURI = testOrigin + "/records/legacy-terms.json"
		dealURI        = testOrigin + "/records/deal-001.json"
		dealNoManURI   = testOrigin + "/records/deal-001-nomandate.json"
		legacyDealURI  = testOrigin + "/records/legacy-deal-001.json"
		evtURI         = testOrigin + "/records/deal-001-evt1.json"
		adjURI         = testOrigin + "/records/deal-001-adj1.json"
		legacyEvtURI   = testOrigin + "/records/legacy-deal-001-evt1.json"
		dealID         = "deal_fixed_001"
	)

	var w elFixtureWorld
	w.termsDocJSON = `{"merchant":"merchant.example","return_window_days":30,"version":"1.0"}`
	w.termsDocDigest = jsonDigestOfText(w.termsDocJSON)

	// Standing terms capsule (neutral 2026-12-16: commerce.terms).
	termsUnsigned := unsignedCapsuleJSON("terms-standing", "2026-12-16T12:00:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.terms","response_digest":%q}`, w.termsDocDigest), "")
	w.termsCapsuleJSON, w.termsCapsuleID = signCapsule(termsUnsigned, tk.edIdentity)
	w.termsCapsuleOtherKey, _ = signCapsule(termsUnsigned, tk.otherEdID)
	w.termsCapsuleMLDSA, _ = signCapsule(termsUnsigned, tk.mldsaIdentity)

	// Per-buyer terms capsule citing standing terms.
	perBuyerUnsigned := unsignedCapsuleJSON("terms-per-buyer", "2026-12-16T12:01:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.terms","external_ref":%q,"response_digest":%q}`, dealID, w.termsDocDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"}]`, w.termsCapsuleID))
	w.perBuyerTermsJSON, w.perBuyerTermsID = signCapsule(perBuyerUnsigned, tk.edIdentity)

	// Legacy standing terms capsule (2026-12-06: ucp.terms).
	legacyTermsUnsigned := unsignedCapsuleJSON("legacy-terms", "2026-12-06T12:00:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"ucp.terms","response_digest":%q}`, w.termsDocDigest), "")
	w.legacyTermsCapsuleJSON, w.legacyTermsCapsuleID = signCapsule(legacyTermsUnsigned, tk.edIdentity)

	// Business profiles: Ed25519 record key, and Ed25519 + ML-DSA-65 record keys.
	buildProfile := func(extraKeys []string, recordKids []string) string {
		keys := []string{
			ecJWK(kidP256, "ES256", "sig", &tk.p256.PublicKey, nil),
			ed25519JWK(kidEd25519, ed25519Pub(tk.ed25519Priv)),
		}
		keys = append(keys, extraKeys...)
		rkJSON, err := json.Marshal(recordKids)
		must(err)
		return fmt.Sprintf(`{
  "ucp": {
    "version": "2026-08-25",
    "services": {
      "dev.ucp.shopping": [{"version": "2026-08-25", "endpoint": "%s/ucp"}]
    },
    "capabilities": {
      "%s": [{
        "version": "2026-12-16",
        "config": {
          "record_kids": %s,
          "card_forms": ["aac.history-card/v1"],
          "sealed_terms": {
            "type": "agent-action-capsule",
            "digest_alg": "SHA-256",
            "digest": %q,
            "uri": %q,
            "document_uri": %q
          }
        }
      }]
    }
  },
  "keys": [%s]
}`, testOrigin, ucp.ExtensionMember, string(rkJSON), w.termsCapsuleID, termsURI, termsDocURI, strings.Join(keys, ","))
	}
	w.profileJSON = buildProfile(nil, []string{kidEd25519})
	w.profileMLDSAJSON = buildProfile([]string{mldsa65JWK(kidMLDSA65, tk.mldsa65Priv.PublicKey())}, []string{kidEd25519, kidMLDSA65})

	// Presented checkout (ready_for_complete, before payment, with expires_at and evidence_link).
	presentedTmpl := fmt.Sprintf(`{
  "ucp": {
    "version": "2026-08-25",
    "status": "success",
    "capabilities": {
      "dev.ucp.shopping.checkout": [{"version": "2026-08-25"}],
      "dev.ucp.common.payment.ap2_mandate": [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}],
      "%s": [{"version": "2026-12-16", "extends": "dev.ucp.shopping.checkout"}]
    },
    "payment_handlers": {}
  },
  "id": "chk_el_001",
  "status": "ready_for_complete",
  "expires_at": "2026-12-20T12:05:00Z",
  "currency": "USD",
  "line_items": [
    {
      "id": "li_1",
      "item": {"id": "item_1", "title": "Widget", "price": 2500},
      "quantity": 2,
      "totals": [
        {"type": "subtotal", "amount": 5000},
        {"type": "total", "amount": 5000}
      ]
    }
  ],
  "totals": [
    {"type": "subtotal", "amount": 5000},
    {"type": "tax", "amount": 400},
    {"type": "total", "amount": 5400}
  ],
  "links": [
    {"type": "terms_of_service", "url": "https://merchant.example/terms", "title": "Terms"}
  ],
  "%s": {
    "deal_id": %q,
    "terms": {
      "type": "agent-action-capsule",
      "digest_alg": "SHA-256",
      "digest": %q,
      "uri": %q,
      "document_uri": %q
    }
  },
  "ap2": {
    "merchant_authorization": "__MA__"
  }
}`, ucp.ExtensionMember, ucp.ExtensionMember, dealID, w.termsCapsuleID, termsURI, termsDocURI)
	w.checkoutPresented = signCheckoutTemplate(presentedTmpl, tk.p256, crypto.SHA256, "ES256", kidP256)

	// Completed checkout (status: completed, with order id + evidence_link).
	completedTmpl := replaceOnce(presentedTmpl, `"status": "ready_for_complete",`, `"status": "completed",`)
	completedTmpl = replaceOnce(completedTmpl, `"links": [
    {"type": "terms_of_service", "url": "https://merchant.example/terms", "title": "Terms"}
  ],`, `"links": [
    {"type": "terms_of_service", "url": "https://merchant.example/terms", "title": "Terms"}
  ],
  "order": {
    "id": "order_el_001",
    "permalink_url": "https://merchant.example/orders/order_el_001"
  },`)
	w.checkoutCompleted = signCheckoutTemplate(completedTmpl, tk.p256, crypto.SHA256, "ES256", kidP256)

	// Legacy completed checkout (cites legacyTermsCapsuleID so legacy order chain passes).
	legacyCompletedTmpl := replaceOnce(completedTmpl, w.termsCapsuleID, w.legacyTermsCapsuleID)
	legacyCompletedTmpl = replaceOnce(legacyCompletedTmpl, termsURI, legacyTermsURI)
	w.legacyCheckoutCompleted = signCheckoutTemplate(legacyCompletedTmpl, tk.p256, crypto.SHA256, "ES256", kidP256)

	// Compact JWS mandate embedding the presented checkout, signed by platform P-256 key.
	platformHdr := fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidPlatform)
	w.mandateJWS = signCompactJWS([]byte(w.checkoutPresented), tk.platformP256, crypto.SHA256, platformHdr)
	// SD-JWT form (compact JWS + "~" + disclosure + "~").
	w.mandateSDJWT = w.mandateJWS + "~" + b64url.EncodeToString([]byte(`["salt","claim","val"]`)) + "~"

	// Deal capsules:
	completedDigest := jsonDigestOfText(w.checkoutCompleted)
	legacyCompletedDigest := jsonDigestOfText(w.legacyCheckoutCompleted)
	mandateDigest := jsonDigestOfString(w.mandateJWS)

	dealUnsigned := unsignedCapsuleJSON("deal-001", "2026-12-16T12:02:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.deal","external_ref":%q,"response_digest":%q}`, dealID, completedDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"},{"type":"ucp.checkout","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"},{"type":"ap2.checkout_mandate","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"}]`, w.termsCapsuleID, completedDigest, mandateDigest))
	w.dealCapsuleJSON, w.dealCapsuleID = signCapsule(dealUnsigned, tk.edIdentity)

	dealNoManUnsigned := unsignedCapsuleJSON("deal-001-nomandate", "2026-12-16T12:02:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.deal","external_ref":%q,"response_digest":%q}`, dealID, completedDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"},{"type":"ucp.checkout","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"}]`, w.termsCapsuleID, completedDigest))
	w.dealNoMandateJSON, w.dealNoMandateID = signCapsule(dealNoManUnsigned, tk.edIdentity)

	legacyDealUnsigned := unsignedCapsuleJSON("legacy-deal-001", "2026-12-06T12:02:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"ucp.deal","external_ref":%q,"request_digest":%q,"response_digest":%q}`, dealID, mandateDigest, legacyCompletedDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q}]`, w.legacyTermsCapsuleID))
	w.legacyDealJSON, w.legacyDealID = signCapsule(legacyDealUnsigned, tk.edIdentity)

	// Fulfillment event and adjustment entries + their capsules.
	w.evtEntryJSON = `{"id":"evt_ship_1","occurred_at":"2026-12-17T10:00:00Z","type":"delivered","line_items":[{"id":"li_1","quantity":2}]}`
	w.adjEntryJSON = `{"id":"adj_ref_1","type":"refund","occurred_at":"2026-12-18T10:00:00Z","status":"completed","amount":500}`
	evtDigest := jsonDigestOfText(w.evtEntryJSON)
	adjDigest := jsonDigestOfText(w.adjEntryJSON)

	evtUnsigned := unsignedCapsuleJSON("deal-001-evt1", "2026-12-17T10:00:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.order_entry","external_ref":%q,"response_digest":%q}`, dealID, evtDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"}]`, w.dealCapsuleID))
	w.evtCapsuleJSON, w.evtCapsuleID = signCapsule(evtUnsigned, tk.edIdentity)

	adjUnsigned := unsignedCapsuleJSON("deal-001-adj1", "2026-12-18T10:00:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"commerce.order_entry","external_ref":%q,"response_digest":%q}`, dealID, adjDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"citation_purpose":"acted_on"}]`, w.dealCapsuleID))
	w.adjCapsuleJSON, w.adjCapsuleID = signCapsule(adjUnsigned, tk.edIdentity)

	legacyEvtUnsigned := unsignedCapsuleJSON("legacy-deal-001-evt1", "2026-12-06T10:00:00Z",
		fmt.Sprintf(`{"status":"confirmed","effect_attestation":"runtime_claimed","type":"ucp.order_entry","external_ref":%q,"response_digest":%q}`, dealID, evtDigest),
		fmt.Sprintf(`[{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q}]`, w.legacyDealID))
	w.legacyEvtCapsuleJSON, w.legacyEvtCapsuleID = signCapsule(legacyEvtUnsigned, tk.edIdentity)

	buildOrder := func(dID, dURI string, recordsJSON string) string {
		return fmt.Sprintf(`{"event_id":"evt_ord_1","created_time":"2026-12-18T12:00:00Z","ucp":{"version":"2026-08-25","capabilities":{"dev.ucp.shopping.order":[{"version":"2026-08-25"}],"%s":[{"version":"2026-12-16","extends":"dev.ucp.shopping.order"}]}},"id":"order_el_001","checkout_id":"chk_el_001","permalink_url":"https://merchant.example/orders/order_el_001","line_items":[{"id":"li_1","item":{"id":"item_1","title":"Widget","price":2500},"quantity":{"total":2,"fulfilled":2},"totals":[{"type":"subtotal","amount":5000},{"type":"total","amount":5000}],"status":"fulfilled"}],"fulfillment":{"events":[%s]},"adjustments":[%s],"currency":"USD","totals":[{"type":"subtotal","amount":5000},{"type":"tax","amount":400},{"type":"total","amount":5400}],"%s":{"deal_id":%q,"deal":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"uri":%q},"records":%s}}`,
			ucp.ExtensionMember, w.evtEntryJSON, w.adjEntryJSON, ucp.ExtensionMember, dealID, dID, dURI, recordsJSON)
	}

	neutralRecs := fmt.Sprintf(`[{"target":{"kind":"fulfillment_event","id":"evt_ship_1"},"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"uri":%q}},{"target":{"kind":"adjustment","id":"adj_ref_1"},"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"uri":%q}}]`,
		w.evtCapsuleID, evtURI, w.adjCapsuleID, adjURI)
	legacyRecs := fmt.Sprintf(`[{"target":{"kind":"fulfillment_event","id":"evt_ship_1"},"record":{"type":"agent-action-capsule","digest_alg":"SHA-256","digest":%q,"uri":%q}}]`,
		w.legacyEvtCapsuleID, legacyEvtURI)

	w.orderBodyNeutral = buildOrder(w.dealCapsuleID, dealURI, neutralRecs)
	w.orderBodyLegacy = buildOrder(w.legacyDealID, legacyDealURI, legacyRecs)
	w.orderBodyMixed = buildOrder(w.dealCapsuleID, dealURI, legacyRecs)
	w.orderBodyNoMandate = buildOrder(w.dealNoMandateID, dealNoManURI, `[]`)

	return w
}

func (w elFixtureWorld) policy(tk testKeys, includeMandate, includeHeld, useMLDSAProfile bool) fixedPolicyInput {
	profile := w.profileJSON
	if useMLDSAProfile {
		profile = w.profileMLDSAJSON
	}
	capsules := fmt.Sprintf(`{%q:%s,%q:%s,%q:%s,%q:%s,%q:%s,%q:%s,%q:%s,%q:%s,%q:%s}`,
		testOrigin+"/records/terms-standing.json", w.termsCapsuleJSON,
		testOrigin+"/records/terms-per-buyer.json", w.perBuyerTermsJSON,
		testOrigin+"/records/legacy-terms.json", w.legacyTermsCapsuleJSON,
		testOrigin+"/records/deal-001.json", w.dealCapsuleJSON,
		testOrigin+"/records/deal-001-nomandate.json", w.dealNoMandateJSON,
		testOrigin+"/records/legacy-deal-001.json", w.legacyDealJSON,
		testOrigin+"/records/deal-001-evt1.json", w.evtCapsuleJSON,
		testOrigin+"/records/deal-001-adj1.json", w.adjCapsuleJSON,
		testOrigin+"/records/legacy-deal-001-evt1.json", w.legacyEvtCapsuleJSON,
	)
	termsFiles := fmt.Sprintf(`{%q:%s}`, testOrigin+"/terms/standing.json", w.termsDocJSON)
	p := fixedPolicyInput{
		Pins: map[string]string{
			ucp.PinKeysOrigin:     testOrigin,
			ucp.PinProfileOrigin:  testOrigin,
			ucp.PinKeysRetainedAt: testRetainedAt,
			adapter.PinPolicyID:   testPolicyID,
		},
		Keys: map[string][]string{
			ucp.KeyBusinessOrigin: {testOrigin},
		},
		KeySets: map[string]string{
			ucp.KeySetName:         profile,
			ucp.KeyProfile:         profile,
			ucp.PlatformKeySetName: tk.platformKeySetJSON(),
		},
		Recorded: map[string]string{
			ucp.RecordedCapsules:   capsules,
			ucp.RecordedTermsFiles: termsFiles,
		},
	}
	if includeMandate {
		p.Recorded[ucp.RecordedMandate] = mustQuoteJSON(w.mandateJWS)
	}
	if includeHeld {
		p.Recorded[ucp.RecordedCheckout] = w.checkoutCompleted
	}
	return p
}

func buildEvidenceLinkCases(tk testKeys, w elFixtureWorld) []fixedCheckInput {
	fullP := w.policy(tk, true, true, false)

	// Request half with buyer_card.
	reqHalf := fmt.Sprintf(`{"ucp":{"version":"2026-08-25","capabilities":{"dev.ucp.shopping.checkout":[{"version":"2026-08-25"}],"%s":[{"version":"2026-12-16"}]}},"line_items":[],"currency":"USD","%s":{"buyer_card":{"form":"aac.history-card/v1","digest_alg":"SHA-256","digest":%q,"expected_pin":%q,"uri":"https://buyer.example/cards/1.json"}}}`,
		ucp.ExtensionMember, ucp.ExtensionMember, strings.Repeat("a", 64), strings.Repeat("b", 64))

	// SD-JWT mandate policy.
	sdjwtP := clonePolicy(fullP)
	sdjwtP.Recorded[ucp.RecordedMandate] = mustQuoteJSON(w.mandateSDJWT)

	// Mandate embedding a modified deal_id.
	mismatchCheckout := replaceOnce(w.checkoutPresented, `"deal_fixed_001"`, `"deal_other_999"`)
	mismatchMandate := signCompactJWS([]byte(mismatchCheckout), tk.platformP256, crypto.SHA256, fmt.Sprintf(`{"alg":"ES256","kid":%q}`, kidPlatform))
	mismatchMandateP := clonePolicy(fullP)
	mismatchMandateP.Recorded[ucp.RecordedMandate] = mustQuoteJSON(mismatchMandate)

	// Corrupted mandate signature.
	badSigMandateP := clonePolicy(fullP)
	badSigParts := strings.Split(w.mandateJWS, ".")
	sigBytes, err := b64url.DecodeString(badSigParts[2])
	must(err)
	sigBytes[0] ^= 0x01
	badSigMandateP.Recorded[ucp.RecordedMandate] = mustQuoteJSON(badSigParts[0] + "." + badSigParts[1] + "." + b64url.EncodeToString(sigBytes))

	// Per-buyer terms checkout.
	perBuyerCheckoutTmpl := replaceOnce(
		replaceOnce(w.checkoutPresented, `"merchant_authorization": "`+extractMA(w.checkoutPresented)+`"`, `"merchant_authorization": "__MA__"`),
		w.termsCapsuleID,
		w.perBuyerTermsID,
	)
	perBuyerCheckoutTmpl = replaceOnce(perBuyerCheckoutTmpl, testOrigin+"/records/terms-standing.json", testOrigin+"/records/terms-per-buyer.json")
	perBuyerCheckout := signCheckoutTemplate(perBuyerCheckoutTmpl, tk.p256, crypto.SHA256, "ES256", kidP256)
	perBuyerP := clonePolicy(fullP)
	delete(perBuyerP.Recorded, ucp.RecordedMandate)

	// Unattributed key (valid Ed25519 signature not in record_kids).
	unattribP := clonePolicy(fullP)
	unattribP.Recorded[ucp.RecordedCapsules] = fmt.Sprintf(`{%q:%s}`, testOrigin+"/records/terms-standing.json", w.termsCapsuleOtherKey)

	// Rewritten key_id on standing terms capsule.
	rewrittenKeyIDCapsule := replaceOnce(w.termsCapsuleJSON, hex.EncodeToString(tk.edIdentity.KeyID()), strings.Repeat("0", 64))
	rewrittenKeyIDP := clonePolicy(fullP)
	rewrittenKeyIDP.Recorded[ucp.RecordedCapsules] = fmt.Sprintf(`{%q:%s}`, testOrigin+"/records/terms-standing.json", rewrittenKeyIDCapsule)

	// Terms file digest mismatch.
	badTermsDocP := clonePolicy(fullP)
	badTermsDocP.Recorded[ucp.RecordedTermsFiles] = fmt.Sprintf(`{%q:{"merchant":"merchant.example","return_window_days":7}}`, testOrigin+"/terms/standing.json")

	// Profile from wrong origin.
	wrongOriginProfileP := clonePolicy(fullP)
	wrongOriginProfileP.Pins[ucp.PinProfileOrigin] = testOtherOrigin

	// No profile supplied.
	noProfileP := clonePolicy(fullP)
	delete(noProfileP.KeySets, ucp.KeyProfile)

	// ML-DSA-65 valid record key and ML-DSA-65 unresolved key.
	mldsaValidP := w.policy(tk, false, false, true)
	mldsaValidP.Recorded[ucp.RecordedCapsules] = fmt.Sprintf(`{%q:%s}`, testOrigin+"/records/terms-standing.json", w.termsCapsuleMLDSA)

	mldsaUnresolvedP := w.policy(tk, false, false, false)
	mldsaUnresolvedP.Recorded[ucp.RecordedCapsules] = fmt.Sprintf(`{%q:%s}`, testOrigin+"/records/terms-standing.json", w.termsCapsuleMLDSA)

	// Legacy order with matching completed checkout held (chain PASS) and without held checkout (chain NOT_CHECKED).
	legacyHeldP := clonePolicy(fullP)
	legacyHeldP.Recorded[ucp.RecordedCheckout] = w.legacyCheckoutCompleted
	legacyNoHeldP := clonePolicy(fullP)
	delete(legacyNoHeldP.Recorded, ucp.RecordedCheckout)

	noHeldP := clonePolicy(fullP)
	delete(noHeldP.Recorded, ucp.RecordedCheckout)

	// Webhook and HTTP response carrying evidence_link.
	webhookEL := tk.signWebhook(w.orderBodyNeutral, webhookOpts{})
	const respComponents = `"@status" "content-digest" "content-type"`
	respCheckoutEL := tk.signResponse("200 OK", w.checkoutPresented, respComponents, kidP256)
	respOrderEL := tk.signResponse("200 OK", w.orderBodyNeutral, respComponents, kidP256)

	// Point 3 mandatory edge matrix on Checkout evidence_link member (resigned checkout so only EL member varies):
	resignCheckout := func(mutated string) string {
		tmpl := replaceOnce(mutated, `"merchant_authorization": "`+extractMA(mutated)+`"`, `"merchant_authorization": "__MA__"`)
		return signCheckoutTemplate(tmpl, tk.p256, crypto.SHA256, "ES256", kidP256)
	}
	coELMissing := resignCheckout(replaceOnce(w.checkoutPresented, `    "deal_id": "deal_fixed_001",`+"\n", ""))
	coELExtra := resignCheckout(replaceOnce(w.checkoutPresented, `"deal_id": "deal_fixed_001",`, `"deal_id": "deal_fixed_001", "unexpected_el": "x",`))
	coELNumForText := resignCheckout(replaceOnce(w.checkoutPresented, `"deal_id": "deal_fixed_001"`, `"deal_id": 42`))
	coELTextForNum := resignCheckout(replaceOnce(w.checkoutPresented, `{"type": "subtotal", "amount": 5000}`, `{"type": "subtotal", "amount": "5000"}`))
	coELNullMember := resignCheckout(replaceOnce(w.checkoutPresented, fmt.Sprintf(`"%s": {
    "deal_id": "deal_fixed_001",
    "terms": {
      "type": "agent-action-capsule",
      "digest_alg": "SHA-256",
      "digest": %q,
      "uri": %q,
      "document_uri": %q
    }
  }`, ucp.ExtensionMember, w.termsCapsuleID, testOrigin+"/records/terms-standing.json", testOrigin+"/terms/standing.json"), fmt.Sprintf(`"%s": null`, ucp.ExtensionMember)))
	coELNullTerms := resignCheckout(replaceOnce(w.checkoutPresented, fmt.Sprintf(`"terms": {
      "type": "agent-action-capsule",
      "digest_alg": "SHA-256",
      "digest": %q,
      "uri": %q,
      "document_uri": %q
    }`, w.termsCapsuleID, testOrigin+"/records/terms-standing.json", testOrigin+"/terms/standing.json"), `"terms": null`))
	coELCaseKey := resignCheckout(replaceOnce(w.checkoutPresented, `"deal_id": "deal_fixed_001"`, `"Deal_ID": "deal_fixed_001"`))

	// Point 3 mandatory edge matrix on Order evidence_link member:
	ordELMissing := replaceOnce(w.orderBodyNeutral, `"deal_id":"deal_fixed_001",`, "")
	ordELExtra := replaceOnce(w.orderBodyNeutral, `"deal_id":"deal_fixed_001",`, `"deal_id":"deal_fixed_001","unexpected_el":"x",`)
	ordELNumForText := replaceOnce(w.orderBodyNeutral, `"deal_id":"deal_fixed_001"`, `"deal_id":42`)
	ordELTextForNum := replaceOnce(w.orderBodyNeutral, `"totals":[{"type":"subtotal","amount":5000},{"type":"tax","amount":400},{"type":"total","amount":5400}]`, `"totals":[{"type":"subtotal","amount":"5000"},{"type":"tax","amount":400},{"type":"total","amount":5400}]`)
	recIdx := strings.Index(w.orderBodyNeutral, `"records":[`)
	ordELNullRecords := w.orderBodyNeutral[:recIdx] + `"records":null}}`
	ordELCaseKey := replaceOnce(w.orderBodyNeutral, `"deal_id":"deal_fixed_001"`, `"Deal_ID":"deal_fixed_001"`)

	// Direct mutations of order records[] entries (target kind/id, duplicate target, extra members, bad ref).
	ordELRecBadKind := replaceOnce(w.orderBodyNeutral, `"kind":"fulfillment_event"`, `"kind":"shipment"`)
	ordELRecEmptyID := replaceOnce(w.orderBodyNeutral, `{"kind":"fulfillment_event","id":"evt_ship_1"}`, `{"kind":"fulfillment_event","id":""}`)
	ordELRecDupTarget := replaceOnce(w.orderBodyNeutral, `{"kind":"adjustment","id":"adj_ref_1"}`, `{"kind":"fulfillment_event","id":"evt_ship_1"}`)
	ordELRecExtraTarget := replaceOnce(w.orderBodyNeutral, `{"kind":"fulfillment_event","id":"evt_ship_1"}`, `{"kind":"fulfillment_event","id":"evt_ship_1","extra_t":"x"}`)
	ordELRecExtraEntry := replaceOnce(w.orderBodyNeutral, `{"target":{"kind":"fulfillment_event"`, `{"extra_e":"x","target":{"kind":"fulfillment_event"`)
	ordELRecBadRefAlg := replaceOnce(w.orderBodyNeutral, `"record":{"type":"agent-action-capsule","digest_alg":"SHA-256"`, `"record":{"type":"agent-action-capsule","digest_alg":"SHA-512"`)

	return []fixedCheckInput{
		{Name: "checkout-request-half-buyer-card-valid", RawText: reqHalf, Policy: fullP},
		{Name: "checkout-standing-terms-and-mandate-valid", RawText: w.checkoutPresented, Policy: fullP},
		{Name: "checkout-mandate-sdjwt-not-checked", RawText: w.checkoutPresented, Policy: sdjwtP},
		{Name: "checkout-mandate-scope-mismatch", RawText: w.checkoutPresented, Policy: mismatchMandateP},
		{Name: "checkout-mandate-bad-signature", RawText: w.checkoutPresented, Policy: badSigMandateP},
		{Name: "checkout-per-buyer-terms-valid", RawText: perBuyerCheckout, Policy: perBuyerP},
		{Name: "checkout-terms-unattributed-key", RawText: w.checkoutPresented, Policy: unattribP},
		{Name: "checkout-terms-rewritten-key-id", RawText: w.checkoutPresented, Policy: rewrittenKeyIDP},
		{Name: "checkout-terms-document-digest-mismatch", RawText: w.checkoutPresented, Policy: badTermsDocP},
		{Name: "checkout-profile-wrong-origin", RawText: w.checkoutPresented, Policy: wrongOriginProfileP},
		{Name: "checkout-no-profile", RawText: w.checkoutPresented, Policy: noProfileP},
		{Name: "checkout-mldsa65-record-key-valid", RawText: w.checkoutPresented, Policy: mldsaValidP},
		{Name: "checkout-mldsa65-unresolved-key", RawText: w.checkoutPresented, Policy: mldsaUnresolvedP},
		{Name: "order-neutral-chain-valid", RawText: w.orderBodyNeutral, Policy: fullP},
		{Name: "order-legacy-chain-valid", RawText: w.orderBodyLegacy, Policy: legacyHeldP},
		{Name: "order-legacy-without-held-checkout", RawText: w.orderBodyLegacy, Policy: legacyNoHeldP},
		{Name: "order-mixed-names-fail", RawText: w.orderBodyMixed, Policy: fullP},
		{Name: "order-deal-no-mandate-proof", RawText: w.orderBodyNoMandate, Policy: fullP},
		{Name: "order-missing-held-checkout", RawText: w.orderBodyNeutral, Policy: noHeldP},
		{Name: "order-el-record-bad-target-kind", RawText: ordELRecBadKind, Policy: fullP},
		{Name: "order-el-record-empty-target-id", RawText: ordELRecEmptyID, Policy: fullP},
		{Name: "order-el-record-duplicate-target", RawText: ordELRecDupTarget, Policy: fullP},
		{Name: "order-el-record-extra-target-member", RawText: ordELRecExtraTarget, Policy: fullP},
		{Name: "order-el-record-extra-entry-member", RawText: ordELRecExtraEntry, Policy: fullP},
		{Name: "order-el-record-bad-ref-alg", RawText: ordELRecBadRefAlg, Policy: fullP},
		{Name: "webhook-order-with-evidence-link-valid", RawText: webhookEL, Policy: fullP},
		{Name: "http-response-checkout-with-evidence-link", RawText: respCheckoutEL, Policy: fullP},
		{Name: "http-response-order-with-evidence-link", RawText: respOrderEL, Policy: fullP},
		// Point 3 edge matrix on Checkout evidence_link member:
		{Name: "edge-checkout-el-missing-member", RawText: coELMissing, Policy: fullP},
		{Name: "edge-checkout-el-extra-member", RawText: coELExtra, Policy: fullP},
		{Name: "edge-checkout-el-wrong-type-number-for-text", RawText: coELNumForText, Policy: fullP},
		{Name: "edge-checkout-el-wrong-type-text-for-number", RawText: coELTextForNum, Policy: fullP},
		{Name: "edge-checkout-el-null-member", RawText: coELNullMember, Policy: fullP},
		{Name: "edge-checkout-el-null-terms", RawText: coELNullTerms, Policy: fullP},
		{Name: "edge-checkout-el-case-variant-key", RawText: coELCaseKey, Policy: fullP},
		// Point 3 edge matrix on Order evidence_link member:
		{Name: "edge-order-el-missing-member", RawText: ordELMissing, Policy: fullP},
		{Name: "edge-order-el-extra-member", RawText: ordELExtra, Policy: fullP},
		{Name: "edge-order-el-wrong-type-number-for-text", RawText: ordELNumForText, Policy: fullP},
		{Name: "edge-order-el-wrong-type-text-for-number", RawText: ordELTextForNum, Policy: fullP},
		{Name: "edge-order-el-null-records", RawText: ordELNullRecords, Policy: fullP},
		{Name: "edge-order-el-case-variant-key", RawText: ordELCaseKey, Policy: fullP},
	}
}

func extractMA(checkoutJSON string) string {
	const prefix = `"merchant_authorization": "`
	idx := strings.Index(checkoutJSON, prefix)
	if idx < 0 {
		panic("merchant_authorization not found")
	}
	rest := checkoutJSON[idx+len(prefix):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		panic("merchant_authorization closing quote not found")
	}
	return rest[:end]
}

func buildJudgeCases(tk testKeys, w elFixtureWorld) []fixedCheckInput {
	baseP := w.policy(tk, false, false, false)
	baseP.Now = testNowRFC3339

	resign := func(mutated string) string {
		tmpl := replaceOnce(mutated, `"merchant_authorization": "`+extractMA(mutated)+`"`, `"merchant_authorization": "__MA__"`)
		return signCheckoutTemplate(tmpl, tk.p256, crypto.SHA256, "ES256", kidP256)
	}

	noExpiry := resign(replaceOnce(w.checkoutPresented, `  "expires_at": "2026-12-20T12:05:00Z",`+"\n", ""))
	expired := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"expires_at": "2026-12-20T11:59:59Z"`))
	expiringNow := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"expires_at": "2026-12-20T12:00:00Z"`))
	badOffset := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"expires_at": "2026-12-20T12:05:00-24:00"`))
	failedOp := resign(replaceOnce(w.checkoutPresented, `"status": "success",`, `"status": "error",`))
	ap2NoSig := replaceOnce(w.checkoutPresented, `,
  "ap2": {
    "merchant_authorization": "`+extractMA(w.checkoutPresented)+`"
  }`, "")
	noAP2 := replaceOnce(ap2NoSig, `,
      "dev.ucp.common.payment.ap2_mandate": [{"version": "2026-08-25", "extends": "dev.ucp.shopping.checkout"}]`, "")
	noEL := resign(replaceOnce(w.checkoutPresented, fmt.Sprintf(`  "%s": {
    "deal_id": "deal_fixed_001",
    "terms": {
      "type": "agent-action-capsule",
      "digest_alg": "SHA-256",
      "digest": %q,
      "uri": %q,
      "document_uri": %q
    }
  },
`, ucp.ExtensionMember, w.termsCapsuleID, testOrigin+"/records/terms-standing.json", testOrigin+"/terms/standing.json"), ""))

	noClockP := clonePolicy(baseP)
	noClockP.Now = ""

	wrongOriginP := clonePolicy(baseP)
	wrongOriginP.Pins[ucp.PinProfileOrigin] = testOtherOrigin

	tamperedCapsuleP := clonePolicy(baseP)
	tamperedCapsuleP.Recorded[ucp.RecordedCapsules] = replaceOnce(baseP.Recorded[ucp.RecordedCapsules], `"2026-12-16T12:00:00Z"`, `"2020-01-01T00:00:00Z"`)

	missingCapsuleP := clonePolicy(baseP)
	missingCapsuleP.Recorded[ucp.RecordedCapsules] = `{}`

	missingTermsP := clonePolicy(baseP)
	delete(missingTermsP.Recorded, ucp.RecordedTermsFiles)

	mandateSuppliedP := clonePolicy(baseP)
	mandateSuppliedP.Recorded[ucp.RecordedMandate] = mustQuoteJSON("a.!.b")

	noKeysInProfileP := clonePolicy(baseP)
	idxKeys := strings.Index(w.profileJSON, `,
  "keys": [`)
	profileNoKeys := w.profileJSON[:idxKeys] + "\n}"
	noKeysInProfileP.KeySets[ucp.KeyProfile] = profileNoKeys
	noKeysInProfileP.KeySets[ucp.KeySetName] = profileNoKeys

	emptyP := fixedPolicyInput{Now: testNowRFC3339}

	httpWrapped := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + w.checkoutPresented

	// Point 3 mandatory edge matrix on Judge checkout input (resigned so Judge's own checks are pinned):
	edgeMissingStatus := resign(replaceOnce(w.checkoutPresented, `  "status": "ready_for_complete",`+"\n", ""))
	edgeExtraMember := resign(replaceOnce(w.checkoutPresented, `"currency": "USD",`, `"currency": "USD", "unexpected_field": "x",`))
	edgeNumForTextExpires := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"expires_at": 1797768300`))
	edgeNumForTextStatus := resign(replaceOnce(w.checkoutPresented, `"status": "ready_for_complete"`, `"status": 200`))
	edgeTextForNumAmount := resign(replaceOnce(w.checkoutPresented, `{"type": "subtotal", "amount": 5000}`, `{"type": "subtotal", "amount": "5000"}`))
	edgeNullExpiresAt := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"expires_at": null`))
	edgeCaseStatus := resign(replaceOnce(w.checkoutPresented, `"status": "ready_for_complete"`, `"Status": "ready_for_complete"`))
	edgeCaseExpiresAt := resign(replaceOnce(w.checkoutPresented, `"expires_at": "2026-12-20T12:05:00Z"`, `"Expires_At": "2020-01-01T00:00:00Z"`))

	return []fixedCheckInput{
		{Name: "valid-ready-before-expiry", RawText: w.checkoutPresented, Policy: baseP},
		{Name: "valid-ready-no-expiry", RawText: noExpiry, Policy: baseP},
		{Name: "not-valid-expired", RawText: expired, Policy: baseP},
		{Name: "not-valid-expiring-exactly-now", RawText: expiringNow, Policy: baseP},
		{Name: "not-valid-tampered-checkout", RawText: replaceOnce(w.checkoutPresented, `"currency": "USD"`, `"currency": "EUR"`), Policy: baseP},
		{Name: "not-valid-tampered-terms-capsule", RawText: w.checkoutPresented, Policy: tamperedCapsuleP},
		{Name: "not-valid-profile-wrong-origin", RawText: w.checkoutPresented, Policy: wrongOriginP},
		{Name: "unknown-no-clock-with-expiry", RawText: w.checkoutPresented, Policy: noClockP},
		{Name: "unknown-bad-expires-offset", RawText: badOffset, Policy: baseP},
		{Name: "unknown-completed-status", RawText: w.checkoutCompleted, Policy: baseP},
		{Name: "unknown-failed-ucp-status", RawText: failedOp, Policy: baseP},
		{Name: "unknown-mandate-supplied", RawText: w.checkoutPresented, Policy: mandateSuppliedP},
		{Name: "unknown-profile-lists-no-keys", RawText: w.checkoutPresented, Policy: noKeysInProfileP},
		{Name: "unknown-nothing-supplied", RawText: w.checkoutPresented, Policy: emptyP},
		{Name: "unknown-ap2-without-signature", RawText: ap2NoSig, Policy: baseP},
		{Name: "unknown-no-ap2", RawText: noAP2, Policy: baseP},
		{Name: "unknown-no-evidence-link", RawText: noEL, Policy: baseP},
		{Name: "unknown-missing-terms-capsule", RawText: w.checkoutPresented, Policy: missingCapsuleP},
		{Name: "unknown-missing-terms-file", RawText: w.checkoutPresented, Policy: missingTermsP},
		{Name: "unknown-input-order-json", RawText: orderBaseJSON, Policy: baseP},
		{Name: "unknown-input-http-response", RawText: httpWrapped, Policy: baseP},
		{Name: "unknown-input-empty", RawText: "", Policy: baseP},
		{Name: "unknown-input-array", RawText: "[]", Policy: baseP},
		// Point 3 edge matrix on Judge checkout input:
		{Name: "edge-missing-member-status", RawText: edgeMissingStatus, Policy: baseP},
		{Name: "edge-extra-member", RawText: edgeExtraMember, Policy: baseP},
		{Name: "edge-wrong-type-number-for-text-expires-at", RawText: edgeNumForTextExpires, Policy: baseP},
		{Name: "edge-wrong-type-number-for-text-status", RawText: edgeNumForTextStatus, Policy: baseP},
		{Name: "edge-wrong-type-text-for-number", RawText: edgeTextForNumAmount, Policy: baseP},
		{Name: "edge-null-member-expires-at", RawText: edgeNullExpiresAt, Policy: baseP},
		{Name: "edge-case-variant-status", RawText: edgeCaseStatus, Policy: baseP},
		{Name: "edge-case-variant-expires-at", RawText: edgeCaseExpiresAt, Policy: baseP},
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

func runCheckGroup(outDir, group string, inputs []fixedCheckInput) {
	writeJSONFile(filepath.Join(outDir, "inputs", group+".json"), inputs)
	expected := make([]fixedCheckExpected, len(inputs))
	ad := ucp.Adapter{}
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

func runJudgeGroup(outDir, group string, inputs []fixedCheckInput) {
	writeJSONFile(filepath.Join(outDir, "inputs", group+".json"), inputs)
	expected := make([]fixedJudgeExpected, len(inputs))
	for i, tc := range inputs {
		j := ucp.Judge(decodeInputBytes(tc), toTrustPolicy(tc.Policy))
		expected[i] = fixedJudgeExpected{
			Name:      tc.Name,
			Judgement: snapshotJudgement(j),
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
	outDir := flag.String("out", filepath.Join("store", "adapter", "ucp", "testdata", "fixed"), "output directory for fixed inputs and expected files")
	flag.Parse()

	tk := newTestKeys()
	elW := buildELWorld(tk)

	ad := ucp.Adapter{}
	writeJSONFile(filepath.Join(*outDir, "expected", "metadata.json"), fixedMetadataExpected{
		Name:         ad.Name(),
		NativeObject: ad.NativeObject(),
	})
	fmt.Println("wrote metadata")

	runCheckGroup(*outDir, "checkout", buildCheckoutCases(tk))
	runCheckGroup(*outDir, "order-body", buildOrderBodyCases(tk))
	runCheckGroup(*outDir, "webhook", buildWebhookCases(tk))
	runCheckGroup(*outDir, "response", buildResponseCases(tk))
	runCheckGroup(*outDir, "evidence-link", buildEvidenceLinkCases(tk, elW))
	runJudgeGroup(*outDir, "judge", buildJudgeCases(tk, elW))
}
