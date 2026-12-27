// SPDX-License-Identifier: Apache-2.0

package bundlecore

import (
	"fmt"
	"strings"
)

// LedgerWords is a sentence of the built-in pack; a key it lacks is a defect
// the tests catch.
func LedgerWords(key string, values V) string {
	sentence := BuiltinWording().Entries[key]
	for name, value := range values {
		sentence = strings.ReplaceAll(sentence, "{"+name+"}", fmt.Sprint(value))
	}
	return FirstNonEmpty(sentence, key)
}
