// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// The one publisher `plugin install --release` accepts unless the command line
// names another. It is never read from anything downloaded.
const (
	releaseSignerRepository = "action-state-group/actionstate"
	releaseSignerWorkflow   = ".github/workflows/release.yml"
	githubActionsIssuer     = "https://token.actions.githubusercontent.com"
)

// releaseSigner is the repository and workflow a release's attestations must
// come from.
type releaseSigner struct{ repository, workflow string }

// identity is the certificate name a release of tag is signed under.
func (s releaseSigner) identity(tag string) string {
	return "https://github.com/" + s.repository + "/" + s.workflow + "@refs/tags/" + tag
}

// releaseAttestation checks that bundleJSON attests digest under identity, and
// returns the commit its certificate names. A test replaces it.
var releaseAttestation = func(bundleJSON, digest []byte, identity string) (string, error) {
	trusted, err := sigstoreTrustedRoot()
	if err != nil {
		return "", trustedRootFailure(err)
	}
	return verifyBundle(trusted, bundleJSON, digest, identity)
}

// trustedRootFailure tells a trusted root that could not be downloaded, which
// says nothing about the release, from one that did not verify.
func trustedRootFailure(err error) error {
	// A fault of the local cache can time out too.
	if cause, ok := readFault(err); ok && !errors.As(err, new(*fs.PathError)) && !errors.As(err, new(*os.LinkError)) {
		return releaseUnread("the Sigstore trusted root, which the attestation check needs, could not be downloaded (%s)", cause)
	}
	return fmt.Errorf("the Sigstore trusted root cannot be had, so nothing can be verified: %w", err)
}

var sigstoreTrustedRoot = sync.OnceValues(func() (root.TrustedMaterial, error) {
	opts := tuf.DefaultOptions()
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	opts.CachePath = filepath.Join(cache, "capsule", "sigstore")
	return root.FetchTrustedRootWithOptions(opts)
})

func verifyBundle(trusted root.TrustedMaterial, bundleJSON, digest []byte, identity string) (string, error) {
	var b bundle.Bundle
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return "", errors.New("the attestation is not a Sigstore bundle")
	}
	return verifyEntity(trusted, &b, digest, identity, verify.WithSignedCertificateTimestamps(1))
}

// verifyEntity requires a transparency log entry and its time, the certificate
// name identity exactly, GitHub Actions as its issuer, and digest among the
// attested subjects.
func verifyEntity(trusted root.TrustedMaterial, entity verify.SignedEntity, digest []byte, identity string, more ...verify.VerifierOption) (string, error) {
	verifier, err := verify.NewVerifier(trusted, append([]verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}, more...)...)
	if err != nil {
		return "", err
	}
	signer, err := verify.NewShortCertificateIdentity(githubActionsIssuer, "", identity, "")
	if err != nil {
		return "", err
	}
	result, err := verifier.Verify(entity, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(signer)))
	if err != nil {
		return "", fmt.Errorf("sha256:%s is not attested by %s: %w", hex.EncodeToString(digest), identity, err)
	}
	if result.Signature == nil || result.Signature.Certificate == nil {
		return "", errors.New("the attestation carries no signing certificate")
	}
	return result.Signature.Certificate.SourceRepositoryDigest, nil
}
