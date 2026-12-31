// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
)

// DecodeBundleJSON decodes an Evidence Bundle file with aacbundle.Decode
// (numbers kept as json.Number, one JSON object, no trailing data), under
// the input class.
func DecodeBundleJSON(raw []byte) (map[string]interface{}, error) { //nolint:antislop // wraps aacbundle.Decode for exported bundlecheck.DecodeBundleJSON and cli.DecodeBundleJSON
	bundle, err := aacbundle.Decode(raw)
	if err != nil {
		return nil, InputError("the bundle file is not valid JSON")
	}
	return bundle, nil
}
