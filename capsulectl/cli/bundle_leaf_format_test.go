// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AssembleBundle reads the log's own leaf format and passes the producer's
// check in either. The certificate names the new format; the older one is
// what a certificate without the member means.
func TestAssembleBundleReadsTheLogsLeafFormat(t *testing.T) {
	for format, stated := range map[mmr.LeafFormat]any{mmr.LeafFormatMMR01: string(mmr.LeafFormatMMR01), mmr.LeafFormatCLL02: nil} {
		t.Run(string(format), func(t *testing.T) {
			p, key := profileFixture(t)
			store, log, root := checkpointedStoreIn(t, key, p.LogID, format)
			bundle, err := AssembleBundle(t.Context(), store, log, p.LogID, BundleOptions{Root: root, ClosureDepth: 2, Payloads: "none"})
			require.NoError(t, err)
			assert.Equal(t, stated, bundle["completeness_certificate"].(map[string]any)["leaf"])
		})
	}
}
