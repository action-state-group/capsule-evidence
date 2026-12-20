package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The recorder runs once per hook event, so what one run must tell the next
// is kept in files under its state directory:
//
//	lock       held while one run reads the state, seals and writes the state
//	events/    one marker per event being recorded; a marker that outlives
//	           its run is an event that was missed
//	calls/     one file per tool call: its open planned records
//
// Nothing in it is evidence: losing it turns a later outcome into an
// `unmatched` record. The files of finished calls are removed.

const (
	hookMissedSuffix = ".missed"
	// hookMarkerStale is how long a marker may lie unrenamed before its run is
	// taken for dead. It is over any run's own deadline (hookMaxTimeout).
	hookMarkerStale = 2 * time.Minute
	// hookCallsKept is how long a call's file is kept after its last change.
	hookCallsKept = 7 * 24 * time.Hour
)

// hookOpenCall is a call that started and has no outcome yet.
type hookOpenCall struct {
	// Tool and Input are digests: an outcome belongs to this call only when
	// both agree, since a host may use one call id again.
	Tool  string `json:"tool"`
	Input string `json:"input,omitempty"`
	// PlannedID is the planned record, empty when SelfSealing is set.
	PlannedID string `json:"planned_id,omitempty"`
	// SelfSealing says why no planned record was sealed: the call is expected
	// to seal its own ("command" or "declared").
	SelfSealing string `json:"self_sealing,omitempty"`
	// LogSeq is the log's last position before a self-sealing command ran,
	// and ArgvDigest the command its record must name, empty for `publish`.
	LogSeq     uint64 `json:"log_seq,omitempty"`
	ArgvDigest string `json:"argv_digest,omitempty"`
}

// hookCall is everything kept for one call key.
type hookCall struct {
	Open []hookOpenCall `json:"open,omitempty"`
}

func newHookOpenCall(ev hookEvent) hookOpenCall {
	tool, _ := json.Marshal(ev.Tool)
	o := hookOpenCall{Tool: hookDigest(tool)}
	if ev.Input != nil {
		o.Input = hookDigest(ev.Input)
	}
	return o
}

// take removes and returns the open calls ev can belong to: the same tool,
// and the same input when the host sent one both times.
func (c *hookCall) take(ev hookEvent) (matches []hookOpenCall) {
	want := newHookOpenCall(ev)
	c.Open = slices.DeleteFunc(c.Open, func(o hookOpenCall) bool {
		same := o.Tool == want.Tool && (o.Input == want.Input || o.Input == "" || want.Input == "")
		if same {
			matches = append(matches, o)
		}
		return same
	})
	return matches
}

type hookState struct{ dir string }

func (s hookState) lockPath() string           { return filepath.Join(s.dir, "lock") }
func (s hookState) eventsDir() string          { return filepath.Join(s.dir, "events") }
func (s hookState) callsDir() string           { return filepath.Join(s.dir, "calls") }
func (s hookState) callPath(key string) string { return filepath.Join(s.callsDir(), key+".json") }

func (s hookState) init() error {
	return errors.Join(os.MkdirAll(s.eventsDir(), 0o700), os.MkdirAll(s.callsDir(), 0o700))
}

// defaultHookStateDir is the profile's state directory. A host's hook script
// computes the same path, so that it can leave a marker when this program
// does not start at all.
func defaultHookStateDir(profile string) (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "capsule", "hook", profile), nil
}

// hookCallKey names a call's file. With a call id the id decides. Without
// one, calls of the same tool with the same input in one session share a key,
// and an outcome is paired only when exactly one of them is open.
func hookCallKey(host string, ev hookEvent) string {
	parts := []string{host, ev.Session, "id", ev.CallID}
	if ev.CallID == "" {
		parts = []string{host, ev.Session, "call", ev.Tool, hookDigest(ev.Input)}
	}
	b, _ := json.Marshal(parts)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s hookState) loadCall(key string) (hookCall, error) {
	var call hookCall
	raw, err := os.ReadFile(s.callPath(key))
	if errors.Is(err, fs.ErrNotExist) {
		return call, nil
	}
	if err != nil {
		return call, err
	}
	if json.Unmarshal(raw, &call) != nil {
		return hookCall{}, errors.New("the hook state file " + s.callPath(key) + " is not readable JSON; delete it")
	}
	return call, nil
}

func (s hookState) saveCall(key string, call hookCall) error {
	if len(call.Open) == 0 {
		if err := os.Remove(s.callPath(key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(call)
	if err != nil {
		return err
	}
	_, err = os.Lstat(s.callPath(key))
	return AtomicFile(s.callPath(key), raw, err == nil)
}

// missed lists the markers of events whose run failed or died. The caller
// holds the lock and passes its own marker, which is not one of them.
func (s hookState) missed(own string, now time.Time) ([]string, error) {
	entries, err := os.ReadDir(s.eventsDir())
	if err != nil {
		return nil, err
	}
	var missed []string
	for _, e := range entries {
		path := filepath.Join(s.eventsDir(), e.Name())
		if path == own {
			continue
		}
		if !strings.HasSuffix(e.Name(), hookMissedSuffix) {
			info, err := e.Info()
			if err != nil || now.Sub(info.ModTime()) < hookMarkerStale {
				continue
			}
		}
		missed = append(missed, path)
	}
	return missed, nil
}

// prune removes the files of calls that last changed long ago.
func (s hookState) prune(now time.Time) {
	entries, _ := os.ReadDir(s.callsDir())
	for _, e := range entries {
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > hookCallsKept {
			_ = os.Remove(filepath.Join(s.callsDir(), e.Name()))
		}
	}
}
