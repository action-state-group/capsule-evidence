// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// atifKnown is what this computer keeps about the records it imported: which
// run each is of. The records do not say, since they hold no session id. With
// it, another export of the same run adds only what is new. Without it, such
// an action is recorded again and listed in possible_duplicates.
//
// It is one JSON line per record, under the state directory. It holds digests
// made from the session id, never the id.
type atifKnown struct {
	runs map[string]atifPlace // by the record's action_id
	path string
	file *os.File
	err  error // the first write that failed
}

// atifPlace is one line: the digests of atifFacts and atifCall of the action.
type atifPlace struct {
	ActionID string `json:"action_id"`
	Facts    string `json:"facts"`
	Call     string `json:"call"`
}

func openATIFKnown(p Profile) (*atifKnown, error) {
	dir, err := capsuleStateDir()
	if err != nil {
		return nil, err
	}
	k := &atifKnown{runs: map[string]atifPlace{}, path: filepath.Join(dir, "atif-import", p.Name+".jsonl")}
	raw, err := os.ReadFile(k.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for line := range strings.Lines(string(raw)) {
		var run atifPlace
		// A line that was cut short is as good as none.
		if json.Unmarshal([]byte(line), &run) == nil && run.ActionID != "" {
			k.runs[run.ActionID] = run
		}
	}
	return k, nil
}

// add keeps which run the record of a is of. A failure is kept in err: the
// record is sealed by then.
func (k *atifKnown) add(actionID string, a atifAction) {
	if _, there := k.runs[actionID]; there || k.err != nil {
		return
	}
	if k.file == nil {
		if k.err = os.MkdirAll(filepath.Dir(k.path), 0o700); k.err != nil {
			return
		}
		if k.file, k.err = os.OpenFile(k.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); k.err != nil {
			return
		}
	}
	run := atifPlace{ActionID: actionID, Facts: BytesDigest([]byte(a.facts())), Call: BytesDigest([]byte(a.call()))}
	line, _ := json.Marshal(run)
	// The line break comes first too, so that one after a cut line is whole.
	if _, k.err = io.WriteString(k.file, "\n"+string(line)+"\n"); k.err == nil {
		k.runs[actionID] = run
	}
}

func (k *atifKnown) close() error {
	if k.file == nil {
		return nil
	}
	return k.file.Close()
}
