// SPDX-License-Identifier: Apache-2.0

package acp

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/action-state-group/capsule-evidence/go/store/adapter/internal/ijson"
)

var errNotObject = errors.New("not a JSON object")

// memberPresent records only that a JSON object member appeared (regardless of
// its JSON value, including null).
type memberPresent bool

func (p *memberPresent) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	*p = true
	return dec.SkipValue()
}

// entryString decodes a wrapped-entry JSON member expected to be a string,
// distinguishing an absent member from a present non-string (including null).
type entryString struct {
	present bool
	valid   bool
	val     string
}

func (s entryString) str() (string, bool) {
	if !s.valid {
		return "", false
	}
	return s.val, true
}

func (s *entryString) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	s.present = true
	s.valid, s.val = false, ""
	if dec.PeekKind() != '"' {
		return dec.SkipValue()
	}
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	s.valid, s.val = true, tok.String()
	return nil
}

// legRootWire is the top-level JSON object checked by legRoot to detect a
// settlement-records leg and read its settlement.wrapped[] entries.
type legRootWire struct {
	Settlement legSettlementField `json:"settlement"`
}

type legSettlementField struct {
	present bool
	wrapped wrappedList
}

func (f *legSettlementField) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	f.present = true
	f.wrapped = wrappedList{}
	if dec.PeekKind() != '{' {
		return dec.SkipValue()
	}
	var body struct {
		Wrapped wrappedList `json:"wrapped"`
	}
	if err := jsonv2.UnmarshalDecode(dec, &body); err != nil {
		return err
	}
	f.wrapped = body.Wrapped
	return nil
}

type wrappedList struct {
	valid   bool
	entries []wrappedEntry
}

func (l *wrappedList) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	l.valid, l.entries = false, nil
	if dec.PeekKind() != '[' {
		return dec.SkipValue()
	}
	var elems []jsontext.Value
	if err := jsonv2.UnmarshalDecode(dec, &elems); err != nil {
		return err
	}
	for _, elem := range elems {
		if elem.Kind() != '{' {
			continue
		}
		var e wrappedEntry
		if err := jsonv2.Unmarshal(elem, &e); err != nil {
			return err
		}
		l.entries = append(l.entries, e)
	}
	l.valid = true
	return nil
}

type wrappedEntry struct {
	Type      entryString `json:"type"`
	DigestAlg entryString `json:"digest_alg"`
	Digest    entryString `json:"digest"`
	Content   entryString `json:"content"`
}

// rpcEnvelopeWire checks whether a top-level JSON object is a JSON-RPC
// response envelope from ACP's MCP binding.
type rpcEnvelopeWire struct {
	JSONRPC memberPresent `json:"jsonrpc"`
	Error   memberPresent `json:"error"`
}

// acpProbeWire records presence of the top-level members identify inspects to
// classify an ACP object before JSON Schema validation.
type acpProbeWire struct {
	Type              memberPresent `json:"type"`
	Data              memberPresent `json:"data"`
	CheckoutSessionID memberPresent `json:"checkout_session_id"`
	PermalinkURL      memberPresent `json:"permalink_url"`
	Order             memberPresent `json:"order"`
	Status            memberPresent `json:"status"`
	LineItems         memberPresent `json:"line_items"`
	Totals            memberPresent `json:"totals"`
	Currency          memberPresent `json:"currency"`
	Created           memberPresent `json:"created"`
	Metadata          memberPresent `json:"metadata"`
}

// decodeIJSONObject validates raw through ijson.Parse (UTF-8, lone surrogates,
// duplicate member names, trailing data) and decodes the top-level JSON object
// into T with exact, case-sensitive member matching. It returns errNotObject
// when raw is valid I-JSON whose top-level value is not an object.
func decodeIJSONObject[T any](raw []byte) (*T, error) {
	if _, err := ijson.Parse(raw); err != nil {
		return nil, err
	}
	if jsontext.Value(raw).Kind() != '{' {
		return nil, errNotObject
	}
	var dst T
	if err := jsonv2.Unmarshal(raw, &dst); err != nil {
		return nil, err
	}
	return &dst, nil
}
