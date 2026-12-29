// SPDX-License-Identifier: Apache-2.0

// Package httpsig is the HTTP Message Signature (RFC 9421) with a SHA-256
// Content-Digest (RFC 9530) that authenticates the sender of an Evidence
// Request over HTTP, and the RFC 8941 Structured Field parser it reads
// headers with.
package httpsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A minimal RFC 8941 Structured Field parser: Dictionaries whose members are
// Items or Inner Lists, with Parameters; bare items of type Integer, String,
// Token, Byte Sequence and Boolean. Decimals are not used by RFC 9421,
// RFC 9530 or UCP's headers and are refused.

// BareKind names the RFC 8941 bare item type carried by a BareValue.
type BareKind uint8

// Supported RFC 8941 bare item kinds. The zero value is BareInvalid.
const (
	BareInvalid BareKind = iota
	BareInt
	BareString
	BareToken
	BareBytes
	BareBool
)

// BareValue is one RFC 8941 bare item: an Integer, String, Token, Byte
// Sequence, or Boolean. Construct values with IntValue, StringValue,
// TokenValue, BytesValue, or BoolValue and read them with Kind and As*. The
// zero value has Kind BareInvalid and is refused by serialization.
type BareValue struct {
	kind BareKind
	num  int64
	text string
	raw  []byte
}

// IntValue returns an RFC 8941 Integer bare item.
func IntValue(v int64) BareValue { return BareValue{kind: BareInt, num: v} }

// StringValue returns an RFC 8941 String bare item.
func StringValue(v string) BareValue { return BareValue{kind: BareString, text: v} }

// TokenValue returns an RFC 8941 Token bare item.
func TokenValue(v Token) BareValue { return BareValue{kind: BareToken, text: string(v)} }

// BytesValue returns an RFC 8941 Byte Sequence bare item.
func BytesValue(v []byte) BareValue { return BareValue{kind: BareBytes, raw: v} }

// BoolValue returns an RFC 8941 Boolean bare item.
func BoolValue(v bool) BareValue {
	if v {
		return BareValue{kind: BareBool, num: 1}
	}
	return BareValue{kind: BareBool}
}

// Kind returns the RFC 8941 bare item kind carried by v.
func (v BareValue) Kind() BareKind { return v.kind }

// AsInt reports whether v is an Integer bare item and returns its value.
func (v BareValue) AsInt() (int64, bool) {
	if v.kind != BareInt {
		return 0, false
	}
	return v.num, true
}

// AsString reports whether v is a String bare item and returns its value.
func (v BareValue) AsString() (string, bool) {
	if v.kind != BareString {
		return "", false
	}
	return v.text, true
}

// AsToken reports whether v is a Token bare item and returns its value.
func (v BareValue) AsToken() (Token, bool) {
	if v.kind != BareToken {
		return "", false
	}
	return Token(v.text), true
}

// AsBytes reports whether v is a Byte Sequence bare item and returns its value.
func (v BareValue) AsBytes() ([]byte, bool) {
	if v.kind != BareBytes {
		return nil, false
	}
	return v.raw, true
}

// AsBool reports whether v is a Boolean bare item and returns its value.
func (v BareValue) AsBool() (bool, bool) {
	if v.kind != BareBool {
		return false, false
	}
	return v.num != 0, true
}

// String formats the carried bare value for diagnostic messages.
func (v BareValue) String() string {
	switch v.kind {
	case BareInt:
		return strconv.FormatInt(v.num, 10)
	case BareString, BareToken:
		return v.text
	case BareBytes:
		return fmt.Sprint(v.raw)
	case BareBool:
		return strconv.FormatBool(v.num != 0)
	default:
		return "<invalid>"
	}
}

// Param is one parameter of an Item or an Inner List.
type Param struct {
	Key string
	Val BareValue
}

// Token is a bare Token, as distinct from a String.
type Token string

// Item is a bare item with its parameters.
type Item struct {
	Val    BareValue
	Params []Param
}

// Member is one member of a Dictionary.
type Member struct {
	Key    string
	Item   *Item   // set for an Item member
	Inner  []Item  // set for an Inner List member
	Params []Param // the Inner List's parameters
	IsList bool
}

// Param is the named parameter of the member's Inner List or Item.
func (m Member) Param(name string) (BareValue, bool) {
	ps := m.Params
	if !m.IsList && m.Item != nil {
		ps = m.Item.Params
	}
	for _, p := range ps {
		if p.Key == name {
			return p.Val, true
		}
	}
	return BareValue{}, false
}

type sfParser struct {
	s string
	i int
}

func (p *sfParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *sfParser) eof() bool { return p.i >= len(p.s) }

func (p *sfParser) skipSP() {
	for p.peek() == ' ' {
		p.i++
	}
}

func (p *sfParser) skipOWS() {
	for c := p.peek(); c == ' ' || c == '\t'; c = p.peek() {
		p.i++
	}
}

// ParseDictionary parses a Dictionary field value (RFC 8941 §4.2.2). A
// repeated key keeps its last value, as the RFC says, and its first position.
func ParseDictionary(s string) ([]Member, error) {
	p := &sfParser{s: strings.Trim(s, " ")}
	var out []Member
	var idx map[string]int
	for !p.eof() {
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		m := Member{Key: key}
		if p.peek() == '=' {
			p.i++
			if p.peek() == '(' {
				m.IsList = true
				if m.Inner, m.Params, err = p.innerList(); err != nil {
					return nil, err
				}
			} else {
				it, err := p.item()
				if err != nil {
					return nil, err
				}
				m.Item = &it
			}
		} else {
			params, err := p.params()
			if err != nil {
				return nil, err
			}
			m.Item = &Item{Val: BoolValue(true), Params: params}
		}
		out, idx = upsertKeyed(out, idx, key, m, func(x Member) string { return x.Key }, func(dst *Member) { *dst = m })
		p.skipOWS()
		if p.eof() {
			break
		}
		if p.peek() != ',' {
			return nil, fmt.Errorf("expected ',' at %d", p.i)
		}
		p.i++
		p.skipOWS()
		if p.eof() {
			return nil, errors.New("trailing ','")
		}
	}
	return out, nil
}

func (p *sfParser) key() (string, error) {
	start := p.i
	c := p.peek()
	if !(c >= 'a' && c <= 'z') && c != '*' {
		return "", fmt.Errorf("bad key at %d", p.i)
	}
	for c := p.peek(); (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*'; c = p.peek() {
		p.i++
	}
	return p.s[start:p.i], nil
}

func (p *sfParser) innerList() ([]Item, []Param, error) {
	p.i++ // (
	var items []Item
	for !p.eof() {
		p.skipSP()
		if p.peek() == ')' {
			p.i++
			params, err := p.params()
			return items, params, err
		}
		it, err := p.item()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, it)
		if c := p.peek(); c != ' ' && c != ')' {
			return nil, nil, fmt.Errorf("bad inner list at %d", p.i)
		}
	}
	return nil, nil, errors.New("unterminated inner list")
}

func (p *sfParser) item() (Item, error) {
	v, err := p.bare()
	if err != nil {
		return Item{}, err
	}
	params, err := p.params()
	return Item{Val: v, Params: params}, err
}

func (p *sfParser) params() ([]Param, error) {
	var out []Param
	var idx map[string]int
	for p.peek() == ';' {
		p.i++
		p.skipSP()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		v := BoolValue(true)
		if p.peek() == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		out, idx = upsertKeyed(out, idx, k, Param{Key: k, Val: v}, func(x Param) string { return x.Key }, func(dst *Param) { dst.Val = v })
	}
	return out, nil
}

func upsertKeyed[T any](out []T, idx map[string]int, key string, elem T, keyOf func(T) string, update func(*T)) ([]T, map[string]int) {
	if idx == nil {
		for j := range out {
			if keyOf(out[j]) == key {
				update(&out[j])
				return out, nil
			}
		}
		out = append(out, elem)
		if len(out) > 8 {
			idx = make(map[string]int, len(out)*2)
			for j := range out {
				idx[keyOf(out[j])] = j
			}
		}
		return out, idx
	}
	if j, ok := idx[key]; ok {
		update(&out[j])
		return out, idx
	}
	idx[key] = len(out)
	return append(out, elem), idx
}

func (p *sfParser) bare() (BareValue, error) {
	c := p.peek()
	switch {
	case c == '-' || (c >= '0' && c <= '9'):
		start := p.i
		if c == '-' {
			p.i++
		}
		for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
			p.i++
		}
		if p.peek() == '.' {
			return BareValue{}, errors.New("decimals are not supported")
		}
		digits := strings.TrimPrefix(p.s[start:p.i], "-")
		if len(digits) == 0 || len(digits) > 15 {
			return BareValue{}, fmt.Errorf("bad integer at %d", start)
		}
		n, err := strconv.ParseInt(p.s[start:p.i], 10, 64)
		if err != nil {
			return BareValue{}, err
		}
		return IntValue(n), nil
	case c == '"':
		p.i++
		start := p.i
		for !p.eof() {
			c := p.s[p.i]
			if c == '"' {
				out := p.s[start:p.i]
				p.i++
				return StringValue(out), nil
			}
			if c == '\\' {
				out, err := p.unescapeString(start)
				if err != nil {
					return BareValue{}, err
				}
				return StringValue(out), nil
			}
			if c < 0x20 || c > 0x7e {
				return BareValue{}, errors.New("non-ASCII or control character in string")
			}
			p.i++
		}
		return BareValue{}, errors.New("unterminated string")
	case c == ':':
		p.i++
		end := strings.IndexByte(p.s[p.i:], ':')
		if end < 0 {
			return BareValue{}, errors.New("unterminated byte sequence")
		}
		enc := p.s[p.i : p.i+end]
		p.i += end + 1
		// RFC 8941 §4.2.7 forbids whitespace in byte sequences, whereas Go's
		// base64.StdEncoding.DecodeString silently ignores \r and \n.
		if strings.ContainsAny(enc, "\r\n") {
			return BareValue{}, errors.New("byte sequence is not base64")
		}
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return BareValue{}, errors.New("byte sequence is not base64")
		}
		return BytesValue(b), nil
	case c == '?':
		p.i++
		switch p.peek() {
		case '1':
			p.i++
			return BoolValue(true), nil
		case '0':
			p.i++
			return BoolValue(false), nil
		}
		return BareValue{}, errors.New("bad boolean")
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*':
		start := p.i
		for !p.eof() {
			c := p.s[p.i]
			if c <= 0x20 || c >= 0x7f || strings.IndexByte(`"(),;<=>?@[\]{}`, c) >= 0 {
				break
			}
			p.i++
		}
		return TokenValue(Token(p.s[start:p.i])), nil
	}
	return BareValue{}, fmt.Errorf("unexpected %q at %d", c, p.i)
}

func (p *sfParser) unescapeString(start int) (string, error) {
	var b strings.Builder
	b.WriteString(p.s[start:p.i])
	for !p.eof() {
		c := p.s[p.i]
		p.i++
		switch {
		case c == '\\':
			if p.eof() || (p.s[p.i] != '"' && p.s[p.i] != '\\') {
				return "", errors.New("bad escape in string")
			}
			b.WriteByte(p.s[p.i])
			p.i++
		case c == '"':
			return b.String(), nil
		case c < 0x20 || c > 0x7e:
			return "", errors.New("non-ASCII or control character in string")
		default:
			b.WriteByte(c)
		}
	}
	return "", errors.New("unterminated string")
}

// SerializeInnerList writes an Inner List with its parameters (RFC 8941
// §4.1.1.1), as RFC 9421 §2.3 writes @signature-params.
func SerializeInnerList(items []Item, params []Param) (string, error) {
	var buf [256]byte
	out, err := appendInnerList(buf[:0], items, params)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func appendInnerList(dst []byte, items []Item, params []Param) ([]byte, error) {
	dst = append(dst, '(')
	for i, it := range items {
		if i > 0 {
			dst = append(dst, ' ')
		}
		var err error
		if dst, err = appendBare(dst, it.Val); err != nil {
			return nil, err
		}
		if dst, err = appendParams(dst, it.Params); err != nil {
			return nil, err
		}
	}
	dst = append(dst, ')')
	return appendParams(dst, params)
}

func appendParams(dst []byte, params []Param) ([]byte, error) {
	for _, p := range params {
		dst = append(dst, ';')
		dst = append(dst, p.Key...)
		if v, ok := p.Val.AsBool(); ok && v {
			continue
		}
		dst = append(dst, '=')
		var err error
		if dst, err = appendBare(dst, p.Val); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func appendBare(dst []byte, v BareValue) ([]byte, error) {
	switch v.kind {
	case BareInt:
		return strconv.AppendInt(dst, v.num, 10), nil
	case BareString:
		dst = append(dst, '"')
		if !strings.ContainsAny(v.text, `\"`) {
			dst = append(dst, v.text...)
			return append(dst, '"'), nil
		}
		for i := range len(v.text) {
			if c := v.text[i]; c == '\\' || c == '"' {
				dst = append(dst, '\\')
			}
			dst = append(dst, v.text[i])
		}
		return append(dst, '"'), nil
	case BareToken:
		return append(dst, v.text...), nil
	case BareBytes:
		dst = append(dst, ':')
		dst = base64.StdEncoding.AppendEncode(dst, v.raw)
		return append(dst, ':'), nil
	case BareBool:
		if v.num != 0 {
			return append(dst, '?', '1'), nil
		}
		return append(dst, '?', '0'), nil
	}
	return nil, fmt.Errorf("cannot serialize bare item kind %d", v.kind)
}

// SerializeBare writes one bare item (RFC 8941 §4.1.3.1).
func SerializeBare(v BareValue) (string, error) {
	var buf [128]byte
	out, err := appendBare(buf[:0], v)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
