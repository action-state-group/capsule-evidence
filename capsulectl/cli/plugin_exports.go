// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/spf13/cobra"
)

// The capsule file shapes `CapsuleFileShape` reports, for plugin commands that
// read a --capsule file as the base verbs do.
const (
	CapsuleShapeRecord = capsuleShapeRecord
	CapsuleShapeBare   = capsuleShapeBare
	CapsuleShapeSent   = capsuleShapeSent
	// CapsuleShapesAccepted names the accepted shapes in a refusal.
	CapsuleShapesAccepted = capsuleShapesAccepted
)

// CapsuleFileShape reads which shape a capsule file is from its bytes.
func CapsuleFileShape(path string, raw []byte) (string, error) { return capsuleFileShape(path, raw) }

// ProfileTrust is the producer keys the profile trusts, Ed25519 and COSE.
func ProfileTrust(p Profile) ([]ed25519.PublicKey, []cosekey.Key, error) { return profileTrust(p) }

// Disclosures overlays the disclosures the artifacts hold onto the leaves, as
// bundling does.
func Disclosures(ctx context.Context, artifacts BundleArtifacts, leaves [][]byte, payloads string, options BundleOptions) (string, map[string]map[string]interface{}, error) {
	return disclosures(ctx, artifacts, leaves, payloads, options)
}

// DelegateLog hands the command to the log owner's plugin when the profile
// names one, and says whether it did.
//
// A command of a plugin sits below the plugin's own root, which the command
// line leaves out; the log owner knows the command by its path from the core
// ("result build"), so that path is the line it gets.
func DelegateLog(c *cobra.Command, p Profile, args []string) (bool, error) {
	if !p.HasPluginLog() {
		return false, nil
	}
	return runInLogOwnerLine(c, p, func() []string {
		line := CommandLine(c, args)
		if runningPlugin != "" && c.Root().Name() == pluginLauncherPrefix+runningPlugin {
			line = append([]string{runningPlugin}, line...)
		}
		return line
	})
}
