// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBareValueConstructorsAccessorsAndString(t *testing.T) {
	t.Run("zero_invalid", func(t *testing.T) {
		var v BareValue
		assert.Equal(t, BareInvalid, v.Kind())
		_, ok := v.AsInt()
		assert.False(t, ok)
		_, ok = v.AsString()
		assert.False(t, ok)
		_, ok = v.AsToken()
		assert.False(t, ok)
		_, ok = v.AsBytes()
		assert.False(t, ok)
		_, ok = v.AsBool()
		assert.False(t, ok)
		assert.Equal(t, "<invalid>", v.String())
	})

	t.Run("int", func(t *testing.T) {
		v := IntValue(-42)
		assert.Equal(t, BareInt, v.Kind())
		n, ok := v.AsInt()
		assert.True(t, ok)
		assert.Equal(t, int64(-42), n)
		_, ok = v.AsString()
		assert.False(t, ok)
		_, ok = v.AsBool()
		assert.False(t, ok)
		assert.Equal(t, "-42", v.String())
	})

	t.Run("string", func(t *testing.T) {
		v := StringValue("ed25519")
		assert.Equal(t, BareString, v.Kind())
		s, ok := v.AsString()
		assert.True(t, ok)
		assert.Equal(t, "ed25519", s)
		_, ok = v.AsToken()
		assert.False(t, ok)
		assert.Equal(t, "ed25519", v.String())
	})

	t.Run("token", func(t *testing.T) {
		v := TokenValue(Token("ed25519"))
		assert.Equal(t, BareToken, v.Kind())
		tok, ok := v.AsToken()
		assert.True(t, ok)
		assert.Equal(t, Token("ed25519"), tok)
		_, ok = v.AsString()
		assert.False(t, ok)
		assert.Equal(t, "ed25519", v.String())
	})

	t.Run("bytes", func(t *testing.T) {
		v := BytesValue([]byte{1, 2, 3})
		assert.Equal(t, BareBytes, v.Kind())
		b, ok := v.AsBytes()
		assert.True(t, ok)
		assert.Equal(t, []byte{1, 2, 3}, b)
		_, ok = v.AsString()
		assert.False(t, ok)
		assert.Equal(t, "[1 2 3]", v.String())
	})

	t.Run("bool_true", func(t *testing.T) {
		v := BoolValue(true)
		assert.Equal(t, BareBool, v.Kind())
		b, ok := v.AsBool()
		assert.True(t, ok)
		assert.True(t, b)
		_, ok = v.AsInt()
		assert.False(t, ok)
		assert.Equal(t, "true", v.String())
	})

	t.Run("bool_false", func(t *testing.T) {
		v := BoolValue(false)
		assert.Equal(t, BareBool, v.Kind())
		b, ok := v.AsBool()
		assert.True(t, ok)
		assert.False(t, b)
		assert.Equal(t, "false", v.String())
	})
}
