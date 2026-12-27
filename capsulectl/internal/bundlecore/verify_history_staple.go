// SPDX-License-Identifier: Apache-2.0

package bundlecore

// ErrChecksNotRun is ErrPartial for a staple where nothing failed but some
// checks could not run here (a key was not given): exit 3, with the checks
// named for the report line.
type ErrChecksNotRun struct {
	Checks []string `json:"-"`
}

func (ErrChecksNotRun) Error() string { return ErrPartial.Error() }

func (e ErrChecksNotRun) Is(target error) bool { return target == ErrPartial }
