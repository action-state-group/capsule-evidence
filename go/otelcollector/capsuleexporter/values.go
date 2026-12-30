// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import "go.opentelemetry.io/collector/pdata/pcommon"

// AttributeValue converts one OTLP attribute value to the plain value the
// classifier and the block read: string, bool, int64, float64, or []any of
// those (arrays may nest). A map, bytes or empty value, or an array holding
// one, has no plain form and is dropped (ok false), as the Python port drops
// it, so nothing nested under an allow-listed key can leave the process.
func AttributeValue(value pcommon.Value) (any, bool) { //nolint:antislop // exported signature kept; converts OTLP pcommon.Value to a plain Go scalar or slice
	switch value.Type() {
	case pcommon.ValueTypeStr:
		return value.Str(), true
	case pcommon.ValueTypeBool:
		return value.Bool(), true
	case pcommon.ValueTypeInt:
		return value.Int(), true
	case pcommon.ValueTypeDouble:
		return value.Double(), true
	case pcommon.ValueTypeSlice:
		slice := value.Slice()
		out := make([]any, 0, slice.Len())
		for i := 0; i < slice.Len(); i++ {
			item, ok := AttributeValue(slice.At(i))
			if !ok {
				return nil, false
			}
			out = append(out, item)
		}
		return out, true
	default:
		return nil, false
	}
}

// Attributes converts an OTLP attribute map, dropping values AttributeValue
// cannot convert.
func Attributes(attributes pcommon.Map) map[string]any { //nolint:antislop // exported signature kept; converts an OTLP pcommon.Map of heterogeneous attributes
	out := make(map[string]any, attributes.Len())
	attributes.Range(func(key string, value pcommon.Value) bool {
		if plain, ok := AttributeValue(value); ok {
			out[key] = plain
		}
		return true
	})
	return out
}
