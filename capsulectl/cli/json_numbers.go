// SPDX-License-Identifier: Apache-2.0

package cli

// DecodeJSONPreserveNumbers is decodeJSON (seal.go) plus UseNumber: sampling
// params must distinguish an integer literal (digest-safe) from a float
// literal (rejected, same rule canonical.JSONDigest already enforces) by the
// exact text that was written, which plain float64 decoding cannot do --
// 700000 and 700000.0 are indistinguishable as a Go float64 but not as JSON
// text. Same convention as decodeBundleJSON/getCapsule elsewhere in this
// package.
func DecodeJSONPreserveNumbers(label string, raw []byte, v any) error {
	return decodeJSON(label, raw, v, true)
}

// JSONDecodeReason is the reason line for a JSON decode failure on input
// named in, for a plugin that decodes its own files.
func JSONDecodeReason(in string, err error) string {
	reason, _ := jsonDecode(in, err)
	return reason
}
