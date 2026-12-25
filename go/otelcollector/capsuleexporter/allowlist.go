// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import "slices"

// Tier is an attribute's data-admission tier in the
// `org.agentactioncapsule.otel` block (draft-palanisamy-scitt-aac-otel-00,
// "Resource attributes" and "GenAI semantic conventions"; the tier names are
// the AAC "Data-Admission Tiers"). The tables, in table.go, are default-deny: a key absent
// from them never leaves the process.
type Tier string

const (
	// ClearSafe values may leave the process as they are.
	ClearSafe Tier = "clear_safe"
	// ClearSafeConditional values are clear only for keys the deployment
	// admits by name (Config.AdmitConditional) after checking the row's
	// condition, which this package cannot check; omitted otherwise.
	ClearSafeConditional Tier = "clear_safe_conditional"
	// DigestOnly values leave only as SHA-256 of the string value.
	DigestOnly Tier = "digest_only"
)

// IsNeverEnters reports whether key is a never-enters row.
func IsNeverEnters(key string) bool {
	return slices.Contains(NeverEnters, key) || hasAnyPrefix(key, NeverEntersPrefixes)
}
