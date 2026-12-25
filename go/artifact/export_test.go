// SPDX-License-Identifier: Apache-2.0

package artifact

// VerifyContent is the content check on its own, for the class choice vectors.
func VerifyContent(record Record) error {
	_, err := verifyCapsuleBytes(record)
	return err
}
