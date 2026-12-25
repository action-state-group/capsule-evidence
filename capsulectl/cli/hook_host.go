// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
)

// hookHost describes an agent host's hook messages: which member holds what,
// and which event means what. It is read from a file that ships with the
// host's hook, so the core names no host and a new host needs no new code.
type hookHost struct {
	Version string `json:"spec_version"`
	Host    string `json:"host"`
	// Fields names the message's top-level members.
	Fields struct {
		Event   string `json:"event"`
		Session string `json:"session"`
		CallID  string `json:"call_id"`
		Tool    string `json:"tool"`
		Input   string `json:"input"`
		Output  string `json:"output"`
		Error   string `json:"error"`
	} `json:"fields"`
	// Events maps the host's event names; one that is not here records nothing.
	Events map[string]hookHostEvent `json:"events"`
	// ReadOnlyTools are the tools the host itself marks as only reading.
	ReadOnlyTools []string `json:"read_only_tools"`
	// ShellTools maps a shell tool to the input member with its command line.
	ShellTools map[string]string `json:"shell_tools"`
}

type hookHostEvent struct {
	Phase string `json:"phase"`
	// When limits the event to messages whose members have these strings.
	When map[string]string `json:"when"`
}

const (
	hookHostVersion = "capsule-hook-host/v0"
	hookHostMaxSize = 1 << 20
)

var (
	hookHostName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	hookPhases   = map[string]hookPhase{"before": hookBefore, "succeeded": hookSucceeded, "failed": hookFailed, "denied": hookDenied, "session_end": hookSessionEnd}
)

func loadHookHost(path string) (h hookHost, err error) {
	if path == "" {
		return h, InputError("hook needs --host-file, the description that ships with the agent host's hook")
	}
	f, err := os.Open(path)
	if err != nil {
		return h, InputError("cannot read --host-file")
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	raw, err := io.ReadAll(io.LimitReader(f, hookHostMaxSize+1))
	if err != nil || len(raw) > hookHostMaxSize {
		return h, InputError("cannot read --host-file, or it is over 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&h); err != nil {
		return h, InputError("--host-file is not a " + hookHostVersion + " document")
	}
	if h.Version != hookHostVersion || !hookHostName.MatchString(h.Host) || h.Fields.Event == "" || h.Fields.Tool == "" || len(h.Events) == 0 {
		return h, InputError("--host-file needs spec_version " + hookHostVersion + ", host, fields.event, fields.tool and events")
	}
	for name, e := range h.Events {
		if _, ok := hookPhases[e.Phase]; !ok {
			return h, InputError(fmt.Sprintf("--host-file gives event %q an unknown phase", name))
		}
	}
	return h, nil
}

// parse turns one hook message into a hookEvent. Members the description does
// not name are ignored, so a later host version may add some.
func (h hookHost) parse(raw []byte) (hookEvent, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return hookEvent{}, errors.New("the hook message is not a JSON object")
	}
	value := func(field string) json.RawMessage {
		if v := m[field]; field != "" && string(v) != "null" {
			return v
		}
		return nil
	}
	var bad error
	text := func(field string) (s string) {
		if v := value(field); v != nil && json.Unmarshal(v, &s) != nil {
			bad = fmt.Errorf("the hook message's %q is not a string", field)
		}
		return s
	}

	event := text(h.Fields.Event)
	if bad == nil && event == "" {
		bad = errors.New("the hook message names no event")
	}
	if bad != nil {
		return hookEvent{}, bad
	}
	e, known := h.Events[event]
	for field, want := range e.When {
		known = known && text(field) == want
	}
	if bad != nil || !known {
		return hookEvent{}, bad
	}
	ev := hookEvent{Phase: hookPhases[e.Phase], Session: text(h.Fields.Session)}
	if ev.Phase == hookSessionEnd {
		return ev, bad
	}
	ev.CallID, ev.Tool = text(h.Fields.CallID), text(h.Fields.Tool)
	ev.Input, ev.Output, ev.Error = value(h.Fields.Input), value(h.Fields.Output), value(h.Fields.Error)
	if bad == nil && ev.Tool == "" {
		bad = errors.New("the hook message names no tool")
	}
	if bad != nil {
		return hookEvent{}, bad
	}
	ev.ReadOnly = slices.Contains(h.ReadOnlyTools, ev.Tool)
	if member, ok := h.ShellTools[ev.Tool]; ok {
		var in map[string]json.RawMessage
		if json.Unmarshal(ev.Input, &in) == nil {
			_ = json.Unmarshal(in[member], &ev.ShellCommand)
		}
	}
	return ev, nil
}
