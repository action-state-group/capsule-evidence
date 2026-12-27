// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"
)

// ErrNoAnswer means the profile's transport did not return an answer from the
// party: unreachable, timed out, or refused at the transport. It is never a
// statement about the party's book.
var ErrNoAnswer = errors.New("no answer from the party through the profile's transport")
