// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-evidence/capsulectl/cli"
	"github.com/stretchr/testify/require"
)

// These cases compare cli.BundleVerdict, cli.AssessBundle, and
// cli.VerifyBundleFileWith on an earlier-form checkpoint bundle
// ("checkpoint_earlier_form") against stored expected bytes.
//
// Compared to capsulectl/v0.1.33, PR #1517 (commit 74523729, #1492 / #1497)
// intentionally added "not_independently_verified" to reports carrying a passing
// "checkpoint_earlier_form" claim; every other byte matches capsulectl/v0.1.33.
func TestFixedBytesCLIEarlierForm(t *testing.T) {
	earlierPath := filepath.Join(cliFixedInputsDir, "earlier-form-bundle.json")
	earlierRaw := cliReadInputBytes(t, "earlier-form-bundle.json")

	val1, err := cli.DecodeBundleJSON(earlierRaw)
	require.NoError(t, err)
	efBV, efBVRep := cli.BundleVerdict(val1, nil)
	val2, err := cli.DecodeBundleJSON(earlierRaw)
	require.NoError(t, err)
	efABV, efABPV, efABRep, efABErr := cli.AssessBundle(val2, nil, nil)
	efVBFOut, efVBFErr := cliRunVerifyBundleFileWith(earlierPath, "")

	assertMatchesCLIExpected(t, "earlier-form-cli.json", map[string]any{
		"bundle_verdict":   map[string]any{"verdict": efBV, "report": efBVRep},
		"assess_bundle":    map[string]any{"verdict": efABV, "page_verdict": efABPV, "report": efABRep, "error": cliErrRecord(efABErr)},
		"verify_file_out":  efVBFOut,
		"verify_file_err":  cliErrRecord(efVBFErr),
		"verify_file_exit": cli.ExitCode(efVBFErr),
	})
}
