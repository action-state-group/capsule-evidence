// SPDX-License-Identifier: Apache-2.0

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rejectFoldedKeysOracle is the original sorted-key implementation before the
// zero-allocation fast path, kept here as the differential oracle.
func rejectFoldedKeysOracle(n jsonNode, path string) error {
	if n.isObject() {
		keys := n.keys()
		seen := make(map[string]string, len(keys))
		for _, key := range keys {
			folded := foldKey(key)
			if other, dup := seen[folded]; dup {
				return fmt.Errorf("%w: %s holds keys %q and %q that differ only by case", ErrInvalid, path, other, key)
			}
			seen[folded] = key
			if err := rejectFoldedKeysOracle(n.get(key), path+"."+key); err != nil {
				return err
			}
		}
	}
	for i, item := range n.items() {
		if err := rejectFoldedKeysOracle(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}

func TestIsLowerASCIIFoldKeyInjective(t *testing.T) {
	seen := make(map[string]byte, 128)
	for b := range byte(0x80) {
		s := string([]byte{b})
		if !isLowerASCII(s) {
			assert.True(t, 'A' <= b && b <= 'Z', "unexpected non-lower ASCII byte %q", b)
			continue
		}
		folded := foldKey(s)
		if prev, dup := seen[folded]; dup {
			t.Fatalf("bytes 0x%02x and 0x%02x both pass isLowerASCII and fold to %q", prev, b, folded)
		}
		seen[folded] = b
	}
	assert.False(t, isLowerASCII("K"))
	assert.False(t, isLowerASCII("ſ"))
	assert.False(t, isLowerASCII("aBc"))
	assert.True(t, isLowerASCII("abc_0123-./:"))
}

func TestRejectFoldedKeysDifferential(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty-object", `{}`},
		{"lower-ascii-valid", `{"records":[{"capsule_id":"abc","model_attestation":{"compute_attestation":{"agent_input_digest":"def"}}}],"checkpoint":{"mmr_size":1}}`},
		{"single-upper-key", `{"Title":1}`},
		{"multi-upper-distinct", `{"Amount":10,"Currency":"EUR","nested":[{"Foo":1,"Bar":2}]}`},
		{"ascii-top-level-dup", `{"disclosures":1,"Disclosures":2}`},
		{"kelvin-dup", `{"kind":1,"Kind":2}`},
		{"long-s-dup", `{"s":1,"ſ":2}`},
		{"sharp-s-dup", `{"ß":1,"ẞ":2}`},
		{"greek-sigma-dup", `{"σ":1,"ς":2}`},
		{"greek-sigma-upper-dup", `{"Σ":1,"ς":2}`},
		{"micro-mu-dup", `{"µ":1,"Μ":2}`},
		{"angstrom-dup", `{"å":1,"Å":2}`},
		{"dotless-i-distinct", `{"ı":1,"I":2,"i":3}`},
		{"nested-array-conflict", `{"a":[1,{"b":1},{"c":2,"C":3}]}`},
		{"multi-conflicts-deterministic-order", `{"z":{"y":1,"Y":2},"a":{"m":1,"M":2},"b":1,"B":2}`},
		{"sibling-and-child-conflict", `{"a":{"x":1,"X":2},"b":1,"B":2}`},
		{"null-and-scalars", `{"a":null,"b":true,"c":false,"d":123,"e":[null,true,"X"]}`},
		{"non-ascii-distinct", `{"α":1,"β":2,"γ":3}`},
		{"mixed-upper-nested-lower-dup", `{"Meta":{"X":1,"Y":2},"items":[{"k":1,"K":2}]}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := decodeJSON([]byte(tc.raw))
			require.NoError(t, err)
			node := jsonNode{value: decoded}
			want := rejectFoldedKeysOracle(node, "$")
			got := rejectFoldedKeys(node, "$")
			if want == nil {
				assert.NoError(t, got)
				return
			}
			require.ErrorIs(t, got, ErrInvalid)
			assert.Equal(t, want.Error(), got.Error(), "error message must match oracle byte-for-byte")
		})
	}

	// Real decoded bundles: match oracle and verify zero allocations on lowercase-ASCII bundle.
	derived, err := os.ReadFile("testdata/derived-report/bundle.json")
	require.NoError(t, err)
	decoded, err := decodeJSON(derived)
	require.NoError(t, err)
	node := jsonNode{value: decoded}
	require.NoError(t, rejectFoldedKeysOracle(node, "$"))
	require.NoError(t, rejectFoldedKeys(node, "$"))

	allocs := testing.AllocsPerRun(10, func() {
		if err := rejectFoldedKeys(node, "$"); err != nil {
			t.Fatal(err)
		}
	})
	assert.Zero(t, allocs, "lowercase-ASCII bundle should scan with zero allocations")

	// Also compare on all local and upstream bundle files.
	patterns := []string{
		"testdata/legacy-citation-purpose/bundle.json",
		"testdata/mldsa_default_bundle.json",
		"testdata/subject/*.json",
	}
	if aacRepo := os.Getenv("AAC_REPO"); aacRepo != "" {
		patterns = append(patterns, filepath.Join(aacRepo, "vectors", "bundle", "bundles", "*.json"))
	}
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		require.NoError(t, err)
		for _, p := range matches {
			raw, err := os.ReadFile(p)
			require.NoError(t, err)
			val, err := decodeJSON(raw)
			require.NoError(t, err)
			n := jsonNode{value: val}
			assert.Equal(t, rejectFoldedKeysOracle(n, "$"), rejectFoldedKeys(n, "$"), p)
		}
	}
}
