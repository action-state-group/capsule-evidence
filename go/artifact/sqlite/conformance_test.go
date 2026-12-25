// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"crypto/ed25519"
	"database/sql"
	"testing"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/capsule-evidence/go/artifact/artifacttest"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
)

func TestConformance(t *testing.T) {
	h := artifacttest.Harness[*sql.DB]{
		NewBacking: openTestDB,
		Open: func(_ *testing.T, db *sql.DB, namespace string, trusted []ed25519.PublicKey) (artifact.Store, error) {
			return sqlitestore.New(db, namespace, trusted)
		},
		OpenWithOptions: func(_ *testing.T, db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (artifact.Store, error) {
			return sqlitestore.New(db, namespace, trusted, opts...)
		},
		Capabilities: artifacttest.Capabilities{Durable: true, SharedBacking: true, DurableIndex: true},
	}
	artifacttest.Run(t, h)
	artifacttest.RunStoredKeys(t, h)
}
