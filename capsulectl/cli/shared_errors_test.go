// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The paused class keeps its exit code, its printed text and its narration
// class whether a command returns it bare or wrapped.
func TestErrPausedExitCodeAndText(t *testing.T) {
	for name, err := range map[string]error{
		"bare":    ErrPaused,
		"wrapped": fmt.Errorf("check: %w", ErrPaused),
		"joined":  errors.Join(errors.New("other"), ErrPaused),
		"plugin7": &PluginExit{Code: 7},
	} {
		assert.Equal(t, 7, ExitCode(err), name)
		assert.True(t, errors.Is(err, ErrPaused), name)
	}
	const text = "paused: this needs the user's approval first"
	assert.Equal(t, text, SafeError(ErrPaused))
	assert.Equal(t, text, SafeError(fmt.Errorf("check: %w", ErrPaused)))
	assert.Equal(t, "", SafeError(&PluginExit{Code: 7}))
}
