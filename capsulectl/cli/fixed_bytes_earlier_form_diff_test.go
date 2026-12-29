// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
)

// These cases compare cli.BundleVerdict, cli.AssessBundle, and
// cli.VerifyBundleFileWith on an earlier-form checkpoint bundle
// ("checkpoint_earlier_form") against the expected bytes recorded by the
// released capsulectl/v0.1.33 tag.
//
// On main (commit 74523729, #1492 / #1517), bundlecore's verify_bundle.go adds
// the "not_independently_verified" member to reports that carry a passing claim
// with "checkpoint_earlier_form". The capsulectl/v0.1.33 release omitted that
// member. Per the characterization policy, the release bytes are kept intact
// in this dedicated test file and remain red on main for a person to decide.
func TestFixedBytesCLIEarlierFormReleaseDiff(t *testing.T) {
	earlierPath := filepath.Join(cliFixedInputsDir, "earlier-form-bundle.json")

	efBV, efBVRep := cli.BundleVerdict(cliLoadBundle(t, "earlier-form-bundle.json"), nil)
	efABV, efABPV, efABRep, efABErr := cli.AssessBundle(cliLoadBundle(t, "earlier-form-bundle.json"), nil, nil)
	efVBFOut, efVBFErr := cliRunVerifyBundleFileWith(earlierPath, "")

	assertMatchesCLIExpected(t, "earlier-form-cli.v0133.json", map[string]any{
		"bundle_verdict":   map[string]any{"verdict": efBV, "report": efBVRep},
		"assess_bundle":    map[string]any{"verdict": efABV, "page_verdict": efABPV, "report": efABRep, "error": cliErrRecord(efABErr)},
		"verify_file_out":  efVBFOut,
		"verify_file_err":  cliErrRecord(efVBFErr),
		"verify_file_exit": cli.ExitCode(efVBFErr),
	})
}
