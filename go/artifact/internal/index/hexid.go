// SPDX-License-Identifier: Apache-2.0

package index

// IsHexID reports whether s is exactly 64 lowercase hexadecimal digits.
func IsHexID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
