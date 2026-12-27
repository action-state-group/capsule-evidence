// SPDX-License-Identifier: Apache-2.0

package cli

import "github.com/action-state-group/capsule-evidence/capsulectl/internal/bundlecore"

// The error classes a plugin's commands share with the core: SafeError
// prints them and ExitCode maps them, in the plugin's binary as in this one.
var (
	// ErrPaused is part of the bundle check.
	ErrPaused = bundlecore.ErrPaused
	// ErrEmailUnverified is part of the bundle check.
	ErrEmailUnverified = bundlecore.ErrEmailUnverified
	// ErrObjectUnverified is part of the bundle check.
	ErrObjectUnverified = bundlecore.ErrObjectUnverified
	// ErrStatementInvalid is part of the bundle check.
	ErrStatementInvalid = bundlecore.ErrStatementInvalid
)
