// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"

	"github.com/action-state-group/capsule-evidence/go/artifact"
)

// ReindexOn runs Lookup.Reindex on a caller-supplied SQLHandle for white-box
// interleaving tests in package mysql_test without duplicating openTestDB.
func (s *Store) ReindexOn(ctx context.Context, tx artifact.SQLHandle, paths []string) error {
	return s.ptr().Lookup.Reindex(ctx, tx, paths)
}
