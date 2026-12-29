// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func refSerializeBare(v BareValue) (string, error) {
	switch v.Kind() {
	case BareInt:
		n, _ := v.AsInt()
		return strconv.FormatInt(n, 10), nil
	case BareString:
		s, _ := v.AsString()
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
	case BareToken:
		tok, _ := v.AsToken()
		return string(tok), nil
	case BareBytes:
		b, _ := v.AsBytes()
		return ":" + base64.StdEncoding.EncodeToString(b) + ":", nil
	case BareBool:
		if b, _ := v.AsBool(); b {
			return "?1", nil
		}
		return "?0", nil
	}
	return "", fmt.Errorf("cannot serialize bare item kind %d", v.Kind())
}

func refSerializeInnerList(items []Item, params []Param) (string, error) {
	var b strings.Builder
	writeParams := func(ps []Param) error {
		for _, p := range ps {
			b.WriteByte(';')
			b.WriteString(p.Key)
			if v, ok := p.Val.AsBool(); ok && v {
				continue
			}
			s, err := refSerializeBare(p.Val)
			if err != nil {
				return err
			}
			b.WriteByte('=')
			b.WriteString(s)
		}
		return nil
	}
	b.WriteByte('(')
	for i, it := range items {
		if i > 0 {
			b.WriteByte(' ')
		}
		s, err := refSerializeBare(it.Val)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
		if err := writeParams(it.Params); err != nil {
			return "", err
		}
	}
	b.WriteByte(')')
	err := writeParams(params)
	return b.String(), err
}

func TestSerializeMatchesReference(t *testing.T) {
	bareCases := []BareValue{
		IntValue(0),
		IntValue(-3),
		IntValue(math.MaxInt64),
		IntValue(math.MinInt64),
		StringValue(""),
		StringValue("plain"),
		StringValue(`"`),
		StringValue(`\`),
		StringValue(`a"b\c`),
		StringValue(`""\\""\\`),
		StringValue(strings.Repeat(`x"`, 80)), // overflows 128-byte stack scratch buffer
		StringValue("utf8-\u00e9-ok"),
		TokenValue("ed25519"),
		TokenValue("tok:/x"),
		BytesValue([]byte{}),
		BytesValue([]byte{0x01}),
		BytesValue(bytes.Repeat([]byte{0xab}, 32)),
		BytesValue(bytes.Repeat([]byte{0xcd}, 140)), // overflows 128-byte stack scratch buffer
		BoolValue(true),
		BoolValue(false),
	}
	for _, v := range bareCases {
		want, wantErr := refSerializeBare(v)
		got, gotErr := SerializeBare(v)
		require.Equal(t, wantErr, gotErr, "%#v", v)
		assert.Equal(t, want, got, "%#v", v)
	}

	items := []Item{
		{Val: StringValue("@method")},
		{Val: StringValue("@target-uri"), Params: []Param{{Key: "req", Val: BoolValue(true)}, {Key: "esc", Val: StringValue(`a"b\c`)}}},
		{Val: StringValue("content-digest"), Params: []Param{{Key: "flag", Val: BoolValue(false)}, {Key: "n", Val: IntValue(-42)}}},
		{Val: BytesValue(bytes.Repeat([]byte{0xef}, 120))},
		{Val: TokenValue("tok")},
	}
	params := []Param{
		{Key: "created", Val: IntValue(1760702400)},
		{Key: "keyid", Val: StringValue(strings.Repeat("ab", 32))},
		{Key: "alg", Val: StringValue("ed25519")},
		{Key: "long", Val: StringValue(strings.Repeat(`z\`, 120))}, // overflows 256-byte stack scratch buffer
		{Key: "flag", Val: BoolValue(true)},
	}
	wantList, err := refSerializeInnerList(items, params)
	require.NoError(t, err)
	gotList, err := SerializeInnerList(items, params)
	require.NoError(t, err)
	assert.Equal(t, wantList, gotList)
}

func TestStringUnescapeFastAndSlowPaths(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{`a=""`, ""},
		{`a="plain"`, "plain"},
		{`a="\"lead"`, `"lead`},
		{`a="tail\""`, `tail"`},
		{`a="mid\\slash"`, `mid\slash`},
		{`a="mix\\\"and\\\\more"`, `mix\"and\\more`},
		{`a="\\"`, `\`},
	}
	for _, c := range valid {
		m, err := ParseDictionary(c.in)
		require.NoError(t, err, c.in)
		require.Len(t, m, 1)
		assert.Equal(t, StringValue(c.want), m[0].Item.Val, c.in)
	}
	// Boundary printable ASCII characters 0x20 and 0x7e succeed on both paths.
	for _, in := range []struct{ raw, want string }{
		{`a=" ~"`, " ~"},
		{`a="\" ~"`, `" ~`},
	} {
		m, err := ParseDictionary(in.raw)
		require.NoError(t, err, in.raw)
		assert.Equal(t, StringValue(in.want), m[0].Item.Val)
	}

	invalid := []struct {
		raw, wantErr string
	}{
		// Invalid bytes on the fast path (before any backslash).
		{"a=\"\x1f\"", "non-ASCII or control character in string"},
		{"a=\"\x7f\"", "non-ASCII or control character in string"},
		{"a=\"\x80\"", "non-ASCII or control character in string"},
		{"a=\"abc\x1fdef\"", "non-ASCII or control character in string"},
		// Invalid bytes on the slow path (after a backslash escape).
		{"a=\"\\\"\x1f\"", "non-ASCII or control character in string"},
		{"a=\"\\\\\x7f\"", "non-ASCII or control character in string"},
		{"a=\"\\\"\x80\"", "non-ASCII or control character in string"},
		// Bad escapes.
		{`a="\q"`, "bad escape in string"},
		{"a=\"\\\x1f\"", "bad escape in string"},
		{"a=\"\\\x80\"", "bad escape in string"},
		{`a="\`, "bad escape in string"},
		// Unterminated strings on both paths.
		{`a="abc`, "unterminated string"},
		{`a="a\"bc`, "unterminated string"},
	}
	for _, c := range invalid {
		_, err := ParseDictionary(c.raw)
		require.EqualError(t, err, c.wantErr, "%q", c.raw)
	}
}

func TestByteSequenceRejectsCRLF(t *testing.T) {
	// Go's base64.StdEncoding.DecodeString silently strips \r and \n; RFC 8941 §4.2.7 forbids them.
	for _, raw := range []string{
		"a=:YW\r\nJj:",
		"a=:YW\rJj:",
		"a=:YW\nJj:",
		"a=:\r\naGk=:",
		"a=:aGk=\n:",
	} {
		_, err := ParseDictionary(raw)
		require.EqualError(t, err, "byte sequence is not base64", "%q", raw)
	}

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	body := []byte(`{"nonce":"n"}`)
	req := signed(t, key, body, time.Unix(1_700_000_000, 0))
	d := req.Header.Get("Content-Digest")
	req.Header.Set("Content-Digest", d[:12]+"\r\n"+d[12:])
	_, err := Verify(http.MethodPost, uri, req.Header, body)
	require.ErrorIs(t, err, ErrNotVerified)
	assert.Contains(t, err.Error(), "not a Dictionary")
}

func TestDuplicateKeyOrderAcrossThreshold(t *testing.T) {
	// Exercise every size from 1 to 20 keys (crossing the 8-entry map backfill threshold).
	for n := 1; n <= 20; n++ {
		var parts []string
		keys := make([]string, n)
		for i := range n {
			k := fmt.Sprintf("k%d", i)
			keys[i] = k
			parts = append(parts, fmt.Sprintf("%s=%d", k, i))
		}
		// Overwrite first, middle, and last keys to confirm first-seen order and last-seen value.
		want := make(map[string]int64, n)
		for i, k := range keys {
			want[k] = int64(i)
		}
		for _, idx := range []int{0, n / 2, n - 1} {
			val := int64(1000 + idx)
			want[keys[idx]] = val
			parts = append(parts, fmt.Sprintf("%s=%d", keys[idx], val))
		}

		members, err := ParseDictionary(strings.Join(parts, ", "))
		require.NoError(t, err, "n=%d", n)
		require.Len(t, members, n, "n=%d", n)
		for i, k := range keys {
			assert.Equal(t, k, members[i].Key, "n=%d i=%d", n, i)
			assert.Equal(t, IntValue(want[k]), members[i].Item.Val, "n=%d key=%s", n, k)
		}

		// Same check for parameter lists.
		var pparts []string
		for i, k := range keys {
			pparts = append(pparts, fmt.Sprintf("%s=%d", k, i))
		}
		for _, idx := range []int{0, n / 2, n - 1} {
			pparts = append(pparts, fmt.Sprintf("%s=%d", keys[idx], 1000+idx))
		}
		members, err = ParseDictionary("x;" + strings.Join(pparts, ";"))
		require.NoError(t, err, "params n=%d", n)
		require.Len(t, members, 1)
		ps := members[0].Item.Params
		require.Len(t, ps, n, "params n=%d", n)
		for i, k := range keys {
			assert.Equal(t, k, ps[i].Key, "params n=%d i=%d", n, i)
			assert.Equal(t, IntValue(want[k]), ps[i].Val, "params n=%d key=%s", n, k)
		}
	}
}

func TestParseLargeDictionaryAndParamsLinear(t *testing.T) {
	const n = 2000
	var dict strings.Builder
	var params strings.Builder
	params.WriteString("x")
	for i := range n {
		if i > 0 {
			dict.WriteByte(',')
		}
		fmt.Fprintf(&dict, "k%d=%d", i, i)
		fmt.Fprintf(&params, ";p%d=%d", i, i)
	}
	// Replace several keys at the beginning, middle, and end.
	for _, i := range []int{0, 7, 8, 9, n / 2, n - 1} {
		fmt.Fprintf(&dict, ",k%d=%d", i, i+10000)
		fmt.Fprintf(&params, ";p%d=%d", i, i+10000)
	}

	members, err := ParseDictionary(dict.String())
	require.NoError(t, err)
	require.Len(t, members, n)
	assert.Equal(t, "k0", members[0].Key)
	assert.Equal(t, IntValue(10000), members[0].Item.Val)
	assert.Equal(t, "k8", members[8].Key)
	assert.Equal(t, IntValue(10008), members[8].Item.Val)
	assert.Equal(t, fmt.Sprintf("k%d", n-1), members[n-1].Key)
	assert.Equal(t, IntValue(int64(n-1+10000)), members[n-1].Item.Val)
	assert.Equal(t, IntValue(10), members[10].Item.Val)

	pm, err := ParseDictionary(params.String())
	require.NoError(t, err)
	require.Len(t, pm, 1)
	ps := pm[0].Item.Params
	require.Len(t, ps, n)
	assert.Equal(t, "p0", ps[0].Key)
	assert.Equal(t, IntValue(10000), ps[0].Val)
	assert.Equal(t, "p8", ps[8].Key)
	assert.Equal(t, IntValue(10008), ps[8].Val)
	assert.Equal(t, fmt.Sprintf("p%d", n-1), ps[n-1].Key)
	assert.Equal(t, IntValue(int64(n-1+10000)), ps[n-1].Val)
	assert.Equal(t, IntValue(10), ps[10].Val)
}

func TestVerifyHeaderOWSAndNonOWSWhitespace(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	body := []byte(`{"nonce":"ows"}`)

	// HTTP OWS (SP and HTAB) around headers is accepted.
	for _, ws := range []string{" ", "\t", " \t "} {
		req := signed(t, key, body, time.Unix(1_700_000_000, 0))
		for _, h := range []string{"Signature-Input", "Signature", "Content-Digest"} {
			req.Header.Set(h, ws+req.Header.Get(h)+ws)
		}
		got, err := Verify(http.MethodPost, uri, req.Header, body)
		require.NoError(t, err, "ws=%q", ws)
		assert.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)), got.KeyID)
	}

	// Non-OWS whitespace (\v, \f, \r, \n, NBSP) is NOT trimmed and must be rejected.
	for _, ws := range []string{"\v", "\f", "\r", "\n", "\u00a0"} {
		for _, h := range []string{"Signature-Input", "Signature", "Content-Digest"} {
			for _, side := range []string{"leading", "trailing"} {
				req := signed(t, key, body, time.Unix(1_700_000_000, 0))
				v := req.Header.Get(h)
				if side == "leading" {
					req.Header.Set(h, ws+v)
				} else {
					req.Header.Set(h, v+ws)
				}
				_, err := Verify(http.MethodPost, uri, req.Header, body)
				require.ErrorIs(t, err, ErrNotVerified, "ws=%q header=%s side=%s", ws, h, side)
			}
		}
	}

	// Multi-value header joining with OWS trimming still works.
	req := signed(t, key, body, time.Unix(1_700_000_000, 0))
	digest := req.Header.Get("Content-Digest")
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	joinedDigest := "sha-512=:AAAA:, " + digest
	input := bodyComponents + `;keyid="` + id + `";created=1700000000`
	base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + joinedDigest + "\n\"@signature-params\": " + input
	h := http.Header{}
	h.Add("Content-Digest", "\tsha-512=:AAAA:")
	h.Add("Content-Digest", digest+" ")
	h.Set("Signature-Input", "sig1="+input)
	h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
	_, err := Verify(http.MethodPost, uri, h, body)
	require.NoError(t, err)
}

func TestVerifyKeyIDValidationAndLongBase(t *testing.T) {
	// Ensure uppercase hex anywhere in a signed keyid is rejected.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, ed25519.SeedSize))
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	body := []byte("y")

	// Flip a single lowercase hex letter to uppercase.
	idx := strings.IndexAny(id, "abcdef")
	require.GreaterOrEqual(t, idx, 0)
	upperOne := id[:idx] + strings.ToUpper(id[idx:idx+1]) + id[idx+1:]
	for name, badID := range map[string]string{
		"one uppercase": upperOne,
		"all uppercase": strings.ToUpper(id),
		"too short":     id[:62],
		"too long":      id + "00",
		"non-hex":       "g" + id[1:],
	} {
		input := bodyComponents + `;keyid="` + badID + `";created=10`
		base := "\"@method\": POST\n\"@target-uri\": " + uri + "\n\"content-digest\": " + ContentDigest(body) + "\n\"@signature-params\": " + input
		h := http.Header{}
		h.Set("Content-Digest", ContentDigest(body))
		h.Set("Signature-Input", "sig1="+input)
		h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
		_, err := Verify(http.MethodPost, uri, h, body)
		require.ErrorIs(t, err, ErrNotVerified, name)
		assert.Contains(t, err.Error(), "lowercase hex", name)
	}

	// Sign and Verify with a target URI exceeding the 512-byte stack scratch buffer.
	longURI := uri + "?pad=" + strings.Repeat("a", 600)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, longURI, bytes.NewReader(body))
	require.NoError(t, err)
	Sign(req, body, key, time.Unix(1_700_000_000, 0))
	got, err := Verify(http.MethodPost, longURI, req.Header, body)
	require.NoError(t, err)
	assert.Equal(t, id, got.KeyID)
}

func TestVerifyComponentCoverageEdgeCases(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	id := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	body := []byte("z")
	digest := ContentDigest(body)

	signWith := func(components string, baseLines string) http.Header {
		input := components + `;keyid="` + id + `";created=10`
		base := baseLines + `"@signature-params": ` + input
		h := http.Header{}
		h.Set("Content-Digest", digest)
		h.Set("Signature-Input", "sig1="+input)
		h.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
		return h
	}

	// Reordered components still verify when signed in that exact order.
	h := signWith(
		`("content-digest" "@target-uri" "@method")`,
		"\"content-digest\": "+digest+"\n\"@target-uri\": "+uri+"\n\"@method\": POST\n",
	)
	_, err := Verify(http.MethodPost, uri, h, body)
	require.NoError(t, err)

	// Missing component, parameterized component, and non-string component fail with exact messages.
	_, err = Verify(http.MethodPost, uri, signWith(`("@method" "@target-uri")`, "\"@method\": POST\n\"@target-uri\": "+uri+"\n"), body)
	require.ErrorIs(t, err, ErrNotVerified)
	assert.Contains(t, err.Error(), "does not cover all of")

	for name, comps := range map[string]string{
		"parameterized": `("@method";req "@target-uri" "content-digest")`,
		"non-string":    `(1 "@target-uri" "content-digest")`,
	} {
		_, err = Verify(http.MethodPost, uri, signWith(comps, ""), body)
		require.ErrorIs(t, err, ErrNotVerified, name)
		assert.Contains(t, err.Error(), "each once", name)
	}
}
