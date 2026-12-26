// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// A plant cancelled at VACUUM returns context.Canceled itself, not joined or
// wrapped.
func TestPlantPendingReturnsTheVacuumErrorUnwrapped(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := plantPending(ctx, filepath.Join(t.TempDir(), FileName), "book", store.Entry{}, time.Time{})
	require.True(t, err == context.Canceled, "%#v", err) //nolint:errorlint // identity is what is pinned
}

// plantPending makes its scratch directory under the prefix "pending-".
func TestPlantPendingScratchPrefix(t *testing.T) {
	// A file where the directory should be makes MkdirTemp fail and name it.
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	err := plantPending(t.Context(), filepath.Join(file, FileName), "book", store.Entry{}, time.Time{})
	var pathErr *fs.PathError
	require.ErrorAs(t, err, &pathErr)
	require.Regexp(t, `^pending-\d+$`, filepath.Base(pathErr.Path))
}
