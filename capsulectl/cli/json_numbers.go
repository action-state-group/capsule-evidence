// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"io"
)

// DecodeJSONPreserveNumbers is decodeJSON (seal.go) plus UseNumber: sampling
// params must distinguish an integer literal (digest-safe) from a float
// literal (rejected, same rule canonical.JSONDigest already enforces) by the
// exact text that was written, which plain float64 decoding cannot do --
// 700000 and 700000.0 are indistinguishable as a Go float64 but not as JSON
// text. Same convention as decodeBundleJSON/getCapsule elsewhere in this
// package.
func DecodeJSONPreserveNumbers(label string, raw []byte, v any) error {
	if len(raw) > MaxInput {
		return InputError("the input exceeds the 12 MiB size limit")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return jsonDecodeError(label, e)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return InputError(label + " must hold exactly one JSON value; more follows it")
	}
	return nil
}

// JSONDecodeReason is the reason line for a JSON decode failure on input
// named in, for a plugin that decodes its own files.
func JSONDecodeReason(in string, err error) string { return jsonDecodeReason(in, err) }
