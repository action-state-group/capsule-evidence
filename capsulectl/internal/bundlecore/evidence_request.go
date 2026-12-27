// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"errors"
)

// ErrAnswerNotVerified is `request --response` on an answer that does not
// verify under the responder's keys for the request named by --for.
var ErrAnswerNotVerified = errors.New("the answer does not verify")
