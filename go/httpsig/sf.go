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

// Param is one parameter of an Item or an Inner List.
type Param struct {
	Key string
	Val any // int64, string, Token, []byte, bool
}

// Token is a bare Token, as distinct from a String.
type Token string

// Item is a bare item with its parameters.
type Item struct {
	Val    any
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
func (m Member) Param(name string) (any, bool) {
	ps := m.Params
	if !m.IsList && m.Item != nil {
		ps = m.Item.Params
	}
	for _, p := range ps {
		if p.Key == name {
			return p.Val, true
		}
	}
	return nil, false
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
			m.Item = &Item{Val: true, Params: params}
		}
		if idx == nil {
			replaced := false
			for j := range out {
				if out[j].Key == key {
					out[j], replaced = m, true
					break
				}
			}
			if !replaced {
				out = append(out, m)
				if len(out) > 8 {
					idx = make(map[string]int, len(out)*2)
					for j := range out {
						idx[out[j].Key] = j
					}
				}
			}
		} else if j, ok := idx[key]; ok {
			out[j] = m
		} else {
			idx[key] = len(out)
			out = append(out, m)
		}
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
		var v any = true
		if p.peek() == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		if idx == nil {
			replaced := false
			for j := range out {
				if out[j].Key == k {
					out[j].Val, replaced = v, true
					break
				}
			}
			if !replaced {
				out = append(out, Param{Key: k, Val: v})
				if len(out) > 8 {
					idx = make(map[string]int, len(out)*2)
					for j := range out {
						idx[out[j].Key] = j
					}
				}
			}
		} else if j, ok := idx[k]; ok {
			out[j].Val = v
		} else {
			idx[k] = len(out)
			out = append(out, Param{Key: k, Val: v})
		}
	}
	return out, nil
}

func (p *sfParser) bare() (any, error) {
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
			return nil, errors.New("decimals are not supported")
		}
		digits := strings.TrimPrefix(p.s[start:p.i], "-")
		if len(digits) == 0 || len(digits) > 15 {
			return nil, fmt.Errorf("bad integer at %d", start)
		}
		n, err := strconv.ParseInt(p.s[start:p.i], 10, 64)
		return n, err
	case c == '"':
		p.i++
		start := p.i
		for !p.eof() {
			c := p.s[p.i]
			if c == '"' {
				out := p.s[start:p.i]
				p.i++
				return out, nil
			}
			if c == '\\' {
				return p.unescapeString(start)
			}
			if c < 0x20 || c > 0x7e {
				return nil, errors.New("non-ASCII or control character in string")
			}
			p.i++
		}
		return nil, errors.New("unterminated string")
	case c == ':':
		p.i++
		end := strings.IndexByte(p.s[p.i:], ':')
		if end < 0 {
			return nil, errors.New("unterminated byte sequence")
		}
		enc := p.s[p.i : p.i+end]
		p.i += end + 1
		// RFC 8941 §4.2.7 forbids whitespace in byte sequences, whereas Go's
		// base64.StdEncoding.DecodeString silently ignores \r and \n.
		if strings.ContainsAny(enc, "\r\n") {
			return nil, errors.New("byte sequence is not base64")
		}
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return nil, errors.New("byte sequence is not base64")
		}
		return b, nil
	case c == '?':
		p.i++
		switch p.peek() {
		case '1':
			p.i++
			return true, nil
		case '0':
			p.i++
			return false, nil
		}
		return nil, errors.New("bad boolean")
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '*':
		start := p.i
		for !p.eof() {
			c := p.s[p.i]
			if c <= 0x20 || c >= 0x7f || strings.IndexByte(`"(),;<=>?@[\]{}`, c) >= 0 {
				break
			}
			p.i++
		}
		return Token(p.s[start:p.i]), nil
	}
	return nil, fmt.Errorf("unexpected %q at %d", c, p.i)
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
		if v, ok := p.Val.(bool); ok && v {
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

func appendBare(dst []byte, v any) ([]byte, error) {
	switch t := v.(type) {
	case int64:
		return strconv.AppendInt(dst, t, 10), nil
	case string:
		dst = append(dst, '"')
		if !strings.ContainsAny(t, `\"`) {
			dst = append(dst, t...)
			return append(dst, '"'), nil
		}
		for i := range len(t) {
			if c := t[i]; c == '\\' || c == '"' {
				dst = append(dst, '\\')
			}
			dst = append(dst, t[i])
		}
		return append(dst, '"'), nil
	case Token:
		return append(dst, t...), nil
	case []byte:
		dst = append(dst, ':')
		dst = base64.StdEncoding.AppendEncode(dst, t)
		return append(dst, ':'), nil
	case bool:
		if t {
			return append(dst, '?', '1'), nil
		}
		return append(dst, '?', '0'), nil
	}
	return nil, fmt.Errorf("cannot serialize %T", v)
}

// SerializeBare writes one bare item (RFC 8941 §4.1.3.1).
func SerializeBare(v any) (string, error) {
	var buf [128]byte
	out, err := appendBare(buf[:0], v)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
