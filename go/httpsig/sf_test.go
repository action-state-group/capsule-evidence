// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInnerListRoundTrip(t *testing.T) {
	in := `("@method" "@authority" "content-digest");created=1760702400;keyid="k\"1\\";tag="web-bot-auth";x;y=tok;z=?0;n=-3;b=:aGk=:`
	members, err := ParseDictionary("sig1=" + in)
	require.NoError(t, err)
	out, err := SerializeInnerList(members[0].Inner, members[0].Params)
	require.NoError(t, err)
	assert.Equal(t, in, out)
}

func TestParseDictionaryMembers(t *testing.T) {
	members, err := ParseDictionary(" a=1,\tb;p=2 , a=?0, c=tok:/x, d=?1 ")
	require.NoError(t, err)
	require.Len(t, members, 4)
	// A repeated key keeps its last value in its first position.
	assert.Equal(t, "a", members[0].Key)
	assert.Equal(t, BoolValue(false), members[0].Item.Val)
	p, ok := members[1].Param("p")
	assert.True(t, ok)
	assert.Equal(t, IntValue(2), p)
	_, ok = members[1].Param("q")
	assert.False(t, ok)
	assert.Equal(t, TokenValue("tok:/x"), members[2].Item.Val)
}

func TestParseDictionaryRefuses(t *testing.T) {
	for _, bad := range []string{
		`a=(`, `a=("x"`, `a=("x""y")`, `a=(1.5)`, `a=1.5`, `A=1`, `a=:!!:`, `a=:aGk=`, `a="x`, `a="\q"`, "a=\"\x01\"",
		`a=1,`, `a=1 b=2`, `a=-`, `a=1234567890123456`, `a=?2`, `a=#`, `a=1;P=1`, `a=1;p=#`, `a;P`,
	} {
		_, err := ParseDictionary(bad)
		assert.Error(t, err, "%q accepted", bad)
	}
}

func TestSerializeRefusesZeroBareValue(t *testing.T) {
	_, err := SerializeBare(BareValue{})
	require.Error(t, err)
	_, err = SerializeInnerList([]Item{{Val: BareValue{}}}, nil)
	require.Error(t, err)
	_, err = SerializeInnerList(nil, []Param{{Key: "p", Val: BareValue{}}})
	require.Error(t, err)
}

func TestTargetURI(t *testing.T) {
	for in, want := range map[string]string{
		"https://user@Seller.example#f":    "https://Seller.example/",
		"https://seller.example/a%2Fb?q=1": "https://seller.example/a%2Fb?q=1",
		"http://[fe80::1%25en0]:8080/x":    "http://[fe80::1]:8080/x",
		"http://[fe80::1%25en0]/x":         "http://[fe80::1]/x",
		"https://b\u00fccher.example/x":    "https://xn--bcher-kva.example/x",
	} {
		u, err := url.Parse(in)
		require.NoError(t, err)
		assert.Equal(t, want, TargetURI(u), in)
	}
}
