// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package cli

// isTerminalInterrupted: a console's Ctrl-C reaches every process attached to
// it, and no other signal can be sent to one, so the launcher only waits.
func isTerminalInterrupted() bool { return true }
