// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
)

// jsonNode is one value of a decoded JSON tree, read by exact key the way
// the neutral Evidence Bundle verifier reads it. encoding/json's struct
// decoding matches keys case-insensitively and lets the last duplicate win,
// so it could read a different member than the verifier checked; nothing
// read from a bundle goes through it.
type jsonNode struct {
	value any
}

func (n jsonNode) present() bool { return n.value != nil }

// has reports whether n is an object with key, whatever its value (null
// included), unlike get(key).present().
func (n jsonNode) has(key string) bool {
	m, ok := n.value.(map[string]any)
	if !ok {
		return false
	}
	_, ok = m[key]
	return ok
}

func (n jsonNode) isObject() bool {
	_, ok := n.value.(map[string]any)
	return ok
}

func (n jsonNode) objectLen() (int, bool) {
	m, ok := n.value.(map[string]any)
	if !ok {
		return 0, false
	}
	return len(m), true
}

// keysExactly reports whether n is an object holding exactly names and no
// other member.
func (n jsonNode) keysExactly(names ...string) bool {
	m, ok := n.value.(map[string]any)
	if !ok || len(m) != len(names) {
		return false
	}
	for _, name := range names {
		if _, present := m[name]; !present {
			return false
		}
	}
	return true
}

// get returns the member under exactly key; absent for any other value.
func (n jsonNode) get(key string) jsonNode {
	m, ok := n.value.(map[string]any)
	if !ok {
		return jsonNode{}
	}
	return jsonNode{value: m[key]}
}

func (n jsonNode) keys() []string {
	m, ok := n.value.(map[string]any)
	if !ok {
		return nil
	}
	return sortedKeys(m)
}

func (n jsonNode) arrayLen() (int, bool) {
	list, ok := n.value.([]any)
	if !ok {
		return 0, false
	}
	return len(list), true
}

func (n jsonNode) elem(i int) (jsonNode, bool) {
	list, ok := n.value.([]any)
	if !ok || i < 0 || i >= len(list) {
		return jsonNode{}, false
	}
	return jsonNode{value: list[i]}, true
}

func (n jsonNode) items() []jsonNode {
	list, ok := n.value.([]any)
	if !ok {
		return nil
	}
	out := make([]jsonNode, len(list))
	for i, item := range list {
		out[i] = jsonNode{value: item}
	}
	return out
}

func (n jsonNode) number() (json.Number, bool) {
	num, ok := n.value.(json.Number)
	return num, ok
}

func (n jsonNode) str() (string, bool) {
	s, ok := n.value.(string)
	return s, ok
}

func (n jsonNode) uint() (uint64, bool) {
	number, ok := n.value.(json.Number)
	if !ok || canonical.IsFloat(number) || canonical.IsUnsafeInt(number) {
		return 0, false
	}
	value, err := number.Int64()
	if err != nil || value < 0 {
		return 0, false
	}
	return uint64(value), true
}

// canonical returns the JCS bytes of this subtree.
func (n jsonNode) canonical() (json.RawMessage, error) {
	return canonical.JCS(n.value)
}

// foldKey maps every rune to the smallest member of its Unicode simple-fold
// orbit, so two keys fold equal exactly when strings.EqualFold (and so
// encoding/json's key matching) treats them as equal.
func foldKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}
	return b.String()
}

// isLowerASCII reports whether every byte in s is ASCII and not 'A'..'Z'.
// On that domain foldKey is bijective (mapping 'a'..'z' to 'A'..'Z' and
// leaving every other byte unchanged), so distinct map keys whose names all
// satisfy isLowerASCII can never fold equal.
func isLowerASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 || ('A' <= c && c <= 'Z') {
			return false
		}
	}
	return true
}

func hasFoldedKeyConflict(n jsonNode) bool {
	if x, ok := n.value.(map[string]any); ok {
		checkKeys := len(x) > 1
		allLower := true
		for k, child := range x {
			if checkKeys && allLower && !isLowerASCII(k) {
				allLower = false
			}
			if hasFoldedKeyConflict(jsonNode{value: child}) {
				return true
			}
		}
		if checkKeys && !allLower {
			seen := make(map[string]struct{}, len(x))
			for k := range x {
				folded := foldKey(k)
				if _, dup := seen[folded]; dup {
					return true
				}
				seen[folded] = struct{}{}
			}
		}
		return false
	}
	if x, ok := n.value.([]any); ok {
		for _, item := range x {
			if hasFoldedKeyConflict(jsonNode{value: item}) {
				return true
			}
		}
	}
	return false
}

// rejectFoldedKeys refuses any object, at any depth, holding two keys that
// differ only by case: one reader's "disclosures" is another's "Disclosures".
func rejectFoldedKeys(n jsonNode, path string) error {
	if !hasFoldedKeyConflict(n) {
		return nil
	}
	return rejectFoldedKeysDetail(n, path)
}

func rejectFoldedKeysDetail(n jsonNode, path string) error {
	if n.isObject() {
		keys := n.keys()
		seen := make(map[string]string, len(keys))
		for _, key := range keys {
			folded := foldKey(key)
			if other, dup := seen[folded]; dup {
				return fmt.Errorf("%w: %s holds keys %q and %q that differ only by case", ErrInvalid, path, other, key)
			}
			seen[folded] = key
			if err := rejectFoldedKeysDetail(n.get(key), path+"."+key); err != nil {
				return err
			}
		}
	}
	for i, item := range n.items() {
		if err := rejectFoldedKeysDetail(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return err
		}
	}
	return nil
}
