// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
)

// WholeRefusalProfile is part of the bundle check.
const WholeRefusalProfile = bundlecore.WholeRefusalProfile

// ThreeMemberRefusalProfile is part of the bundle check.
const ThreeMemberRefusalProfile = bundlecore.ThreeMemberRefusalProfile

// DigestBoundResponseProfile is part of the bundle check.
const DigestBoundResponseProfile = bundlecore.DigestBoundResponseProfile

// InteropResponseProfile is part of the bundle check.
const InteropResponseProfile = bundlecore.InteropResponseProfile

// ArtifactResponseSigningBody is the exact bytes a signed artifact response
// (DigestBoundResponseProfile) covers: its context and the five members that
// name the request, the anchor and the artifact by digest: AAC's
// aacbundle.ArtifactResponseSigningInput, kept here for a plugin that signs it.
func ArtifactResponseSigningBody(requestDigest, anchor, artifactKind, artifactDigest, issuedAt string) ([]byte, error) {
	return aacbundle.ArtifactResponseSigningInput(requestDigest, anchor, artifactKind, artifactDigest, issuedAt)
}

// BytesDigest is the lowercase hex SHA-256 of data.
func BytesDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
