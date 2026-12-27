// SPDX-License-Identifier: Apache-2.0

package bundlecore

// inputFileError reports a user-provided input file (the value of --request,
// --proof, or --capsule) that could not be read. The path came from a flag the
// caller typed, so naming it in full discloses nothing sensitive — unlike the
// profile, driver, or config detail SafeError suppresses. It still carries
// ErrInput (exit code 2); only the SafeError message differs.
type InputFileError struct {
	Path     string
	NotFound bool
}

func (e *InputFileError) Error() string {
	if e.NotFound {
		return "input file not found: " + e.Path
	}
	return "cannot read input file: " + e.Path
}
