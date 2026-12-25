// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"errors"

	"github.com/action-state-group/capsule-evidence/go/artifact/internal/sqlclass"
	driver "github.com/go-sql-driver/mysql"
)

// Concurrent duplicate INSERTs may acquire shared unique-index locks before
// upgrading to the parent-row lock. InnoDB can choose either transaction as a
// deadlock victim. Retrying is safe only for our own, fully rolled-back SQL
// transaction; PutTx must never replay a caller's wider workflow transaction.
func retryDeadlock(ctx context.Context, run func() error) error {
	return sqlclass.Retry(ctx, func(err error) bool {
		var mysqlErr *driver.MySQLError
		return errors.As(err, &mysqlErr) && mysqlErr.Number == 1213
	}, run)
}
