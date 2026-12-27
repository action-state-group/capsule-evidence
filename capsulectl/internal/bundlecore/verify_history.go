// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"
)

// ErrHistoryNotAccepted is the exit of `verify --history` when a History
// fails: an envelope or History property is FAIL, an answer is not
// accepted under PH §6.1, or no reply names a holder key.
var ErrHistoryNotAccepted = errors.New("history not accepted")

// ErrHistoryAnswersNoRequest is the exit of `verify --history` on a stapled
// card that checks out but answers no request of the reader's: nothing
// failed, and request_binding is NOT_PRESENT because a commitment staples the
// reply octets only. It is an ErrPartial (exit 3, "nothing failed, but
// something is left"), not a failure, though the verdict stays NOT_ACCEPTED.
var ErrHistoryAnswersNoRequest = errors.Join(ErrPartial, errors.New("history answers no request"))
