// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"

	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	"github.com/jackc/pgx/v5/pgconn"
)

// Two concurrent first writes of the same record, or a Put racing a Purge, can
// make PostgreSQL abort one transaction with a serialization failure (40001) or
// a deadlock (40P01). Retrying is safe only for our own, fully rolled-back SQL
// transaction; PutTx must never replay a caller's wider workflow transaction.
func retryConflict(ctx context.Context, run func() error) error {
	return sqlclass.Retry(ctx, func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
	}, run)
}
