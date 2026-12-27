// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"
)

var ErrConflict = errors.New("stored state conflicts with the selected target or identity")

var ErrPending = errors.New("operation durably saved; delivery pending, retry the same frozen request and target")

var ErrReadOnlyCLL = errors.New("operation requires writes; profile is read-only")

var ErrPartial = errors.New("verification incomplete")
