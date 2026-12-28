// SPDX-License-Identifier: Apache-2.0

package x402

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

// jsonStr, jsonBool, jsonNum, jsonPresent, jsonObj and jsonObjSlice decode
// JSON object members into typed structs while distinguishing an absent member
// from a present member whose JSON value has the wrong type (including null).
type jsonStr struct {
	present bool
	valid   bool
	val     string
}

func (s jsonStr) str() (string, bool) { return s.val, s.valid }

func (s *jsonStr) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	s.present = true
	if dec.PeekKind() == '"' {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		s.valid, s.val = true, tok.String()
		return nil
	}
	return dec.SkipValue()
}

type jsonBool struct {
	present bool
	valid   bool
	val     bool
}

func (b *jsonBool) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	b.present = true
	if k := dec.PeekKind(); k == 't' || k == 'f' {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		b.valid, b.val = true, tok.Bool()
		return nil
	}
	return dec.SkipValue()
}

type jsonNum struct {
	present bool
	valid   bool
	val     json.Number
}

func (n *jsonNum) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	n.present = true
	if dec.PeekKind() == '0' {
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		n.valid, n.val = true, json.Number(tok.String())
		return nil
	}
	return dec.SkipValue()
}

type jsonPresent bool

func (p *jsonPresent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	*p = true
	return dec.SkipValue()
}

type jsonObj[T any] struct {
	present bool
	val     *T
}

func (o *jsonObj[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	o.present = true
	if dec.PeekKind() != '{' {
		return dec.SkipValue()
	}
	v := new(T)
	if err := jsonv2.UnmarshalDecode(dec, v); err != nil {
		return err
	}
	o.val = v
	return nil
}

type jsonObjSlice[T any] struct {
	present bool
	valid   bool
	items   []T
}

func (s *jsonObjSlice[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	s.present = true
	if dec.PeekKind() != '[' {
		return dec.SkipValue()
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	for dec.PeekKind() != ']' {
		if dec.PeekKind() != '{' {
			if err := dec.SkipValue(); err != nil {
				return err
			}
			continue
		}
		var item T
		if err := jsonv2.UnmarshalDecode(dec, &item); err != nil {
			return err
		}
		s.items = append(s.items, item)
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	s.valid = true
	return nil
}

type namedStr struct {
	name string
	val  jsonStr
}

// legRootWire is the top-level JSON object tested by checkJSON to distinguish
// a settlement-records leg from a bare x402 payment payload.
type legRootWire struct {
	Settlement  jsonObj[legSettlementWire] `json:"settlement"`
	X402Version jsonPresent                `json:"x402Version"`
}

type legSettlementWire struct {
	Wrapped    jsonObjSlice[wrappedEntryWire] `json:"wrapped"`
	Amount     jsonObj[legAmountWire]         `json:"amount"`
	PaymentRef jsonObj[legPaymentRefWire]     `json:"payment_ref"`
}

type wrappedEntryWire struct {
	Type      jsonStr `json:"type"`
	DigestAlg jsonStr `json:"digest_alg"`
	Digest    jsonStr `json:"digest"`
	Content   jsonStr `json:"content"`
}

type legAmountWire struct {
	Value jsonStr `json:"value"`
}

type legPaymentRefWire struct {
	Type    jsonStr `json:"type"`
	Network jsonStr `json:"network"`
}

// paymentPayload is the decoded x402 PaymentPayload wire object.
type paymentPayload struct {
	X402Version jsonNum                  `json:"x402Version"`
	Accepted    jsonObj[paymentAccepted] `json:"accepted"`
	Body        jsonObj[paymentBody]     `json:"payload"`
}

type paymentAccepted struct {
	Scheme  jsonStr               `json:"scheme"`
	Network jsonStr               `json:"network"`
	Asset   jsonStr               `json:"asset"`
	PayTo   jsonStr               `json:"payTo"`
	Amount  jsonStr               `json:"amount"`
	Extra   jsonObj[paymentExtra] `json:"extra"`
}

type paymentExtra struct {
	AssetTransferMethod jsonStr `json:"assetTransferMethod"`
}

type paymentBody struct {
	Signature            jsonStr                  `json:"signature"`
	Authorization        jsonObj[paymentAuthWire] `json:"authorization"`
	Permit2Authorization jsonPresent              `json:"permit2Authorization"`
	PermissionContext    jsonPresent              `json:"permissionContext"`
}

type paymentAuthWire struct {
	From        jsonStr `json:"from"`
	To          jsonStr `json:"to"`
	Value       jsonStr `json:"value"`
	ValidAfter  jsonStr `json:"validAfter"`
	ValidBefore jsonStr `json:"validBefore"`
	Nonce       jsonStr `json:"nonce"`
}

// settleResponseWire is the decoded x402 SettlementResponse wire object.
type settleResponseWire struct {
	Success     jsonBool                      `json:"success"`
	Transaction jsonStr                       `json:"transaction"`
	Network     jsonStr                       `json:"network"`
	ErrorReason jsonStr                       `json:"errorReason"`
	Payer       jsonStr                       `json:"payer"`
	Amount      jsonStr                       `json:"amount"`
	Extensions  jsonObj[settleExtensionsWire] `json:"extensions"`
}

type settleExtensionsWire struct {
	OfferReceipt jsonObj[offerReceiptExtWire] `json:"offer-receipt"`
}

type offerReceiptExtWire struct {
	Info jsonObj[offerReceiptInfoWire] `json:"info"`
}

type offerReceiptInfoWire struct {
	Receipt jsonObj[receiptEnvelope] `json:"receipt"`
}

// receiptEnvelope is the decoded offer-and-receipt extension envelope.
type receiptEnvelope struct {
	Format    jsonStr                 `json:"format"`
	Payload   jsonObj[receiptPayload] `json:"payload"`
	Signature jsonStr                 `json:"signature"`
}

// receiptPayload is the decoded EIP-712 receipt payload across v1, v2 #3186
// and v2 #3140.
type receiptPayload struct {
	Version     jsonNum `json:"version"`
	Network     jsonStr `json:"network"`
	ResourceURL jsonStr `json:"resourceUrl"`
	Payer       jsonStr `json:"payer"`
	IssuedAt    jsonNum `json:"issuedAt"`
	Transaction jsonStr `json:"transaction"`
	// v2 #3186 members
	ResponseHash         jsonStr `json:"responseHash"`
	ResponseHashAlg      jsonStr `json:"responseHashAlg"`
	ResponseHashEncoding jsonStr `json:"responseHashEncoding"`
	// v2 #3140 members
	CommitmentID      jsonStr  `json:"commitmentId"`
	SettlementUnbound jsonBool `json:"settlementUnbound"`
	ContentHash       jsonStr  `json:"contentHash"`
	ContentHashAlg    jsonStr  `json:"contentHashAlg"`
	RequestHash       jsonStr  `json:"requestHash"`
	ReceiptRef        jsonStr  `json:"receiptRef"`
}

func (p *receiptPayload) has3186() bool {
	return p.ResponseHash.present || p.ResponseHashAlg.present || p.ResponseHashEncoding.present
}

func (p *receiptPayload) has3140() bool {
	return p.CommitmentID.present || p.SettlementUnbound.present ||
		p.ContentHash.present || p.ContentHashAlg.present ||
		p.RequestHash.present || p.ReceiptRef.present
}

// parseIJSONObject validates raw as I-JSON through ijson.Parse (keeping x402's
// UTF-8, lone-surrogate, duplicate-member and trailing-data checks identical
// to ACP and UCP) and decodes the top-level JSON object into a typed struct
// with exact, case-sensitive member matching.
func parseIJSONObject[T any](raw []byte) (*T, error) {
	if _, err := ijson.Parse(raw); err != nil {
		return nil, err
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if dec.PeekKind() != '{' {
		return nil, errors.New("not a JSON object")
	}
	v := new(T)
	if err := jsonv2.UnmarshalDecode(dec, v); err != nil {
		return nil, err
	}
	return v, nil
}
