// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A copy cancelled at VACUUM returns context.Canceled itself, not joined or
// wrapped.
func TestOnCopyReturnsTheVacuumErrorUnwrapped(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := onCopy(ctx, filepath.Join(t.TempDir(), FileName),
		func(string) error { t.Fatal("acted on a failed copy"); return nil },
		func(context.Context, *sql.DB, *sql.DB) error { t.Fatal("applied a failed copy"); return nil })
	require.True(t, err == context.Canceled, "%#v", err) //nolint:errorlint // identity is what is pinned
}
