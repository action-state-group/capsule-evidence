// SPDX-License-Identifier: Apache-2.0

package index

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHexID(t *testing.T) {
	valid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	assert.True(t, IsHexID(valid))
	assert.True(t, IsHexID(strings.Repeat("0", 64)))
	assert.True(t, IsHexID(strings.Repeat("f", 64)))

	for _, tc := range []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"length 63", valid[:63]},
		{"length 65", valid + "0"},
		{"uppercase A", "A" + valid[1:]},
		{"uppercase F", valid[:63] + "F"},
		{"slash before 0", "/" + valid[1:]},
		{"colon after 9", ":" + valid[1:]},
		{"backtick before a", "`" + valid[1:]},
		{"g after f", valid[:63] + "g"},
		{"non-ASCII 64 bytes", strings.Repeat("é", 32)},
		{"non-ASCII 64 runes", strings.Repeat("0", 63) + "é"},
		{"newline suffix", valid[:63] + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.False(t, IsHexID(tc.in), "input=%q", tc.in)
		})
	}
}
