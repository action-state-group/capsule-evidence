// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"cmp"
	"fmt"
)

// PluginExit is a plugin's own non-zero exit. The plugin has already said
// why on stderr, so capsulectl adds nothing to it (SafeError is empty) and
// exits with the plugin's code (ExitCode). It is the error class of that
// code, so a caller can still tell an input error from a pending one.
type PluginExit struct{ Code int }

func (e *PluginExit) Error() string { return fmt.Sprintf("the plugin exited with status %d", e.Code) }

func (e *PluginExit) Unwrap() error {
	switch e.Code {
	case 2:
		return ErrInput
	case 3:
		return ErrPartial
	case 4:
		return ErrPending
	case 5:
		return ErrConflict
	case 6:
		return ErrAlarm
	case 7:
		return ErrPaused
	}
	return nil
}

func FirstNonEmpty(values ...string) string { return cmp.Or(values...) }
