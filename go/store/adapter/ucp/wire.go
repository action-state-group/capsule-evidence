// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"

	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// wireStr decodes a JSON member expected to be a string, keeping its JSON
// token kind so callers can distinguish absent (kind == 0), null (kind == 'n'),
// other non-string values, and a string (kind == '"').
type wireStr struct {
	kind jsontext.Kind
	val  string
}

func (s wireStr) present() bool       { return s.kind != 0 }
func (s wireStr) nonNull() bool       { return s.kind != 0 && s.kind != 'n' }
func (s wireStr) valid() bool         { return s.kind == '"' }
func (s wireStr) is(want string) bool { return s.kind == '"' && s.val == want }
func (s wireStr) str() (string, bool) {
	if s.kind != '"' {
		return "", false
	}
	return s.val, true
}

func (s *wireStr) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	s.kind = dec.PeekKind()
	s.val = ""
	if s.kind != '"' {
		return dec.SkipValue()
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	s.val = tok.String()
	return nil
}

// wirePresent records only that a JSON member appeared (regardless of value).
type wirePresent bool

func (p *wirePresent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	*p = true
	return dec.SkipValue()
}

// wireRaw captures a JSON member's raw bytes alongside presence.
type wireRaw struct {
	present bool
	raw     jsontext.Value
}

func (r wireRaw) isObject() bool { return r.present && len(r.raw) > 0 && r.raw.Kind() == '{' }
func (r wireRaw) isNullOrAbsent() bool {
	return !r.present || len(r.raw) == 0 || r.raw.Kind() == 'n'
}

func (r *wireRaw) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	r.present = true
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	r.raw = raw.Clone()
	return nil
}

// wireObj decodes a JSON member expected to be an object into T, ignoring
// non-object values while recording presence.
type wireObj[T any] struct {
	present bool
	val     *T
}

func (o *wireObj[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	o.present = true
	o.val = nil
	if dec.PeekKind() != '{' {
		return dec.SkipValue()
	}
	var v T
	if err := jsonv2.UnmarshalDecode(dec, &v); err != nil {
		return err
	}
	o.val = &v
	return nil
}

// wireRawObj decodes a JSON object into T while keeping its raw JSON octets
// for canonicalization or digesting over the full value with unknown members.
type wireRawObj[T any] struct {
	raw jsontext.Value
	val *T
}

func (o *wireRawObj[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	o.raw = raw.Clone()
	o.val = nil
	if o.raw.Kind() != '{' {
		return nil
	}
	var v T
	if err := jsonv2.Unmarshal(o.raw, &v); err != nil {
		return err
	}
	o.val = &v
	return nil
}

// wireSlice decodes a JSON member expected to be an array, keeping every
// element in order so element-type checks stay exact.
type wireSlice[T any] struct {
	present bool
	valid   bool
	items   []T
}

func (s *wireSlice[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	s.present = true
	s.valid = false
	s.items = nil
	if dec.PeekKind() != '[' {
		return dec.SkipValue()
	}
	if err := jsonv2.UnmarshalDecode(dec, &s.items); err != nil {
		return err
	}
	s.valid = true
	return nil
}

// --- UCP object, JWS header, JWK Set and evidence_link wire structs -------

// ucpObject is a decoded UCP checkout or order JSON object, carrying the raw
// I-JSON octets alongside the typed fields the adapter reads.
type ucpObject struct {
	raw          jsontext.Value
	ID           wireStr                             `json:"id"`
	CheckoutID   wireStr                             `json:"checkout_id"`
	Status       wireStr                             `json:"status"`
	ExpiresAt    wireStr                             `json:"expires_at"`
	UCP          wireObj[ucpMetaWire]                `json:"ucp"`
	AP2          wireObj[ap2SectionWire]             `json:"ap2"`
	Order        wireObj[ucpOrderRefWire]            `json:"order"`
	EvidenceLink wireRaw                             `json:"org.agentactioncapsule.shopping.evidence_link"`
	Fulfillment  wireObj[ucpFulfillmentWire]         `json:"fulfillment"`
	Adjustments  wireSlice[wireRawObj[ucpEntryItem]] `json:"adjustments"`
}

func (o *ucpObject) checkoutMember() *elCheckoutMemberWire {
	if o == nil || !o.EvidenceLink.isObject() {
		return nil
	}
	var m elCheckoutMemberWire
	if err := jsonv2.Unmarshal(o.EvidenceLink.raw, &m); err != nil {
		return nil
	}
	return &m
}

type ucpMetaWire struct {
	Status       wireStr              `json:"status"`
	Capabilities wireObj[ucpCapsWire] `json:"capabilities"`
}

type ucpCapsWire struct {
	AP2Mandate wirePresent `json:"dev.ucp.common.payment.ap2_mandate"`
}

type ap2SectionWire struct {
	MerchantAuthorization wireStr `json:"merchant_authorization"`
}

type ucpOrderRefWire struct {
	ID wireStr `json:"id"`
}

type ucpFulfillmentWire struct {
	Events wireSlice[wireRawObj[ucpEntryItem]] `json:"events"`
}

type ucpEntryItem struct {
	ID wireStr `json:"id"`
}

// jwsHeader is the protected header of an AP2 merchant_authorization or
// checkout_mandate JWS.
type jwsHeader struct {
	Alg  wireStr     `json:"alg"`
	Kid  wireStr     `json:"kid"`
	Crit wirePresent `json:"crit"`
}

type jwkSetWire struct {
	Keys wireSlice[wireObj[jwk]] `json:"keys"`
}

type profileKeysWire struct {
	Keys wireSlice[wirePresent] `json:"keys"`
}

type elProfileDoc struct {
	UCP wireObj[elProfileUCPWire] `json:"ucp"`
}

type elProfileUCPWire struct {
	Capabilities wireObj[elProfileCapsWire]     `json:"capabilities"`
	Services     wireObj[elProfileServicesWire] `json:"services"`
}

type elProfileCapsWire struct {
	EvidenceLink wireSlice[wireObj[elProfileCapEntryWire]] `json:"org.agentactioncapsule.shopping.evidence_link"`
}

type elProfileCapEntryWire struct {
	Config wireObj[elProfileConfigWire] `json:"config"`
}

type elProfileConfigWire struct {
	RecordKids       wireSlice[wireStr]    `json:"record_kids"`
	CardForms        wireSlice[wireStr]    `json:"card_forms"`
	SealedTerms      wireObj[elRefWire]    `json:"sealed_terms"`
	HistoryCard      wireObj[elConfigLink] `json:"history_card"`
	EvidenceRequests wireObj[elConfigLink] `json:"evidence_requests"`
	Extra            jsontext.Value        `json:",embed"`
}

type elConfigLink struct {
	URI   wireStr        `json:"uri"`
	Form  wireStr        `json:"form"`
	Extra jsontext.Value `json:",embed"`
}

type elProfileServicesWire struct {
	Shopping wireSlice[wireObj[elServiceEntryWire]] `json:"dev.ucp.shopping"`
}

type elServiceEntryWire struct {
	Endpoint wireStr `json:"endpoint"`
}

type elCheckoutMemberWire struct {
	DealID    wireStr                  `json:"deal_id"`
	Terms     wireObj[elRefWire]       `json:"terms"`
	BuyerCard wireObj[elBuyerCardWire] `json:"buyer_card"`
	Extra     jsontext.Value           `json:",embed"`
}

type elBuyerCardWire struct {
	Form        wireStr        `json:"form"`
	DigestAlg   wireStr        `json:"digest_alg"`
	Digest      wireStr        `json:"digest"`
	ExpectedPin wireStr        `json:"expected_pin"`
	URI         wireStr        `json:"uri"`
	Extra       jsontext.Value `json:",embed"`
}

type elOrderMemberWire struct {
	DealID  wireStr                               `json:"deal_id"`
	Deal    wireObj[elRefWire]                    `json:"deal"`
	Records wireSlice[wireObj[elOrderRecordWire]] `json:"records"`
	Extra   jsontext.Value                        `json:",embed"`
}

type elOrderRecordWire struct {
	Target wireObj[elOrderTargetWire] `json:"target"`
	Record wireObj[elRefWire]         `json:"record"`
	Extra  jsontext.Value             `json:",embed"`
}

type elOrderTargetWire struct {
	Kind  wireStr        `json:"kind"`
	ID    wireStr        `json:"id"`
	Extra jsontext.Value `json:",embed"`
}

type elRefWire struct {
	Type        wireStr        `json:"type"`
	DigestAlg   wireStr        `json:"digest_alg"`
	Digest      wireStr        `json:"digest"`
	URI         wireStr        `json:"uri"`
	DocumentURI wireStr        `json:"document_uri"`
	Proofs      wireStr        `json:"proofs"`
	Extra       jsontext.Value `json:",embed"`
}

type capsuleWire struct {
	CapsuleID  wireStr                            `json:"capsule_id"`
	Signature  wireStr                            `json:"signature"`
	KeyID      wireStr                            `json:"key_id"`
	Effect     wireObj[capsuleEffectWire]         `json:"effect"`
	References wireSlice[wireObj[capsuleRefWire]] `json:"references"`
}

func (c *capsuleWire) effect() capsuleEffectWire {
	if c == nil || c.Effect.val == nil {
		return capsuleEffectWire{}
	}
	return *c.Effect.val
}

type capsuleEffectWire struct {
	Type           wireStr `json:"type"`
	Status         wireStr `json:"status"`
	ExternalRef    wireStr `json:"external_ref"`
	RequestDigest  wireStr `json:"request_digest"`
	ResponseDigest wireStr `json:"response_digest"`
}

type capsuleRefWire struct {
	Type            wireStr `json:"type"`
	DigestAlg       wireStr `json:"digest_alg"`
	Digest          wireStr `json:"digest"`
	CitationPurpose wireStr `json:"citation_purpose"`
}

// --- I-JSON decoding and raw-JSON boundary helpers ------------------------

// ijsonDecoder validates raw through ijson.Parse (UTF-8, lone surrogates,
// duplicate member names, trailing data) and returns a jsontext.Decoder over
// those validated bytes.
func ijsonDecoder(raw []byte) (*jsontext.Decoder, error) {
	if _, err := ijson.Parse(raw); err != nil {
		return nil, err
	}
	return jsontext.NewDecoder(bytes.NewReader(raw)), nil
}

// parseIJSONObject validates raw as I-JSON and decodes its top-level JSON
// object into T using exact, case-sensitive member matching. It returns
// errNotObject when raw is valid I-JSON whose top-level value is not an object.
func parseIJSONObject[T any](raw []byte) (*T, error) {
	dec, err := ijsonDecoder(raw)
	if err != nil {
		return nil, err
	}
	if dec.PeekKind() != '{' {
		return nil, errNotObject
	}
	var v T
	if err := jsonv2.UnmarshalDecode(dec, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func parseUCPObject(raw []byte) (*ucpObject, error) {
	obj, err := parseIJSONObject[ucpObject](raw)
	if err != nil {
		return nil, err
	}
	obj.raw = jsontext.Value(raw).Clone()
	return obj, nil
}

func parseIJSONString(raw []byte) (string, bool) {
	dec, err := ijsonDecoder(raw)
	if err != nil || dec.PeekKind() != '"' {
		return "", false
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return "", false
	}
	return tok.String(), true
}

// firstExtraKey returns the first member name present in an embedded unknown
// members JSON object ("" is a valid member name), or ("", false) when none.
func firstExtraKey(extra jsontext.Value) (string, bool) {
	if len(extra) == 0 {
		return "", false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(extra))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return "", false
	}
	if dec.PeekKind() == '}' {
		return "", false
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return "", false
	}
	return tok.String(), true
}

func jcsRaw(raw []byte) ([]byte, error) {
	v, err := ijson.Parse(raw)
	if err != nil {
		return nil, err
	}
	return ijson.JCS(v)
}

func jcsWithoutKey(raw []byte, omit string) ([]byte, error) {
	v, err := ijson.Parse(raw)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errNotObject
	}
	delete(m, omit)
	return ijson.JCS(m)
}

func computeCapsuleIDRaw(raw []byte) (string, error) {
	v, err := ijson.Parse(raw)
	if err != nil {
		return "", err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", errNotObject
	}
	return canonical.ComputeCapsuleID(m)
}

func jsonDigestRaw(raw []byte) (string, error) {
	v, err := ijson.Parse(raw)
	if err != nil {
		return "", err
	}
	return canonical.JSONDigest(v)
}

func recordSignerOK(raw []byte, candidates []cosekey.Key) bool {
	v, err := ijson.Parse(raw)
	if err != nil {
		return false
	}
	_, ok := envelope.RecordSigner(v, candidates)
	return ok
}
