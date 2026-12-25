// SPDX-License-Identifier: Apache-2.0

package cli

import "time"

// Clock is the time source for sealed timestamps and for the time a history
// is verified at; tests replace it.
var Clock = func() time.Time { return time.Now().UTC() }
