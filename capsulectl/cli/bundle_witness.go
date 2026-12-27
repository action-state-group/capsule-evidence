// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/witness"
)

// witnessRowShape is the shape every witness directory row must have
// (capsule-evidence's witnesses.json format): string name, endpoint and binding,
// and lists of strings for key_ids and public_keys. Other row fields are read
// past. A row of another shape refuses the whole directory as an input
// error; the keys themselves are read by agent-action-capsule's witness
// package.
type witnessRowShape struct {
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint"`
	Binding    string   `json:"binding"`
	KeyIDs     []string `json:"key_ids"`
	PublicKeys []string `json:"public_keys"`
}

// loadWitnessDirectory reads a witness directory file: {"witnesses": [rows]}
// or a bare array of rows. An object without a witnesses array is refused
// rather than read as a directory that trusts no witness.
func LoadWitnessDirectory(path string) (witness.Directory, error) {
	raw, err := ReadInput(path)
	if err != nil {
		return witness.Directory{}, err
	}
	trimmed := strings.TrimLeft(string(raw), " \t\r\n")
	var rows []witnessRowShape
	if strings.HasPrefix(trimmed, "[") {
		err = json.Unmarshal(raw, &rows)
	} else {
		var wrapped struct {
			Witnesses *[]witnessRowShape `json:"witnesses"`
		}
		err = json.Unmarshal(raw, &wrapped)
		if err == nil && wrapped.Witnesses == nil {
			return witness.Directory{}, Hint(ErrInput, "the witness directory has no witnesses array")
		}
	}
	if err != nil {
		return witness.Directory{}, Hint(ErrInput, "the witness directory is not a witnesses.json file")
	}
	directory, err := witness.ParseDirectory(raw)
	if err != nil {
		return witness.Directory{}, Hint(ErrInput, "the witness directory is not a witnesses.json file")
	}
	return directory, nil
}
