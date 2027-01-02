// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// This file reads one finished ATIF v2 "trajectories" document
// (https://github.com/harbor-framework/atif, spec/v2.0/SPEC.md). It keeps
// digests of arguments and output, never the text, so a long run does not have
// to fit in memory. Nothing is returned unless the whole file was read.

const (
	// atifMaxLine is over the 16 MiB a reader must support.
	atifMaxLine = 64 << 20
	// atifHeadSize is how much of a file that is not v2 is looked at to say
	// what it is.
	atifHeadSize = 64 << 10
)

var (
	atifVersion2 = regexp.MustCompile(`^ATIF-v2\.(0|[1-9][0-9]*)$`)
	atifRFC3339  = regexp.MustCompile(`^\d{4}-\d\d-\d\dT([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)
	// atifPrintedID finds the id of a record a command printed.
	atifPrintedID = regexp.MustCompile(`capsule_id[\\":\s]{1,12}([0-9a-f]{64})`)
)

// atifOutcome is what the file says became of an action.
type atifOutcome string

const (
	atifFinished atifOutcome = "finished"         // the file holds a result and no error
	atifErrored  atifOutcome = "errored"          // the file says it failed
	atifRejected atifOutcome = "rejected"         // its approval was refused
	atifTimedOut atifOutcome = "approval_timeout" // nobody approved it in time
	atifDetached atifOutcome = "detached"         // started in the background; its end is not here
	atifNoResult atifOutcome = "no_result"        // the file does not say
	atifUnclear  atifOutcome = "unclear"          // the file contradicts itself
)

// atifAction is one entry of Step.actions[], without its content.
type atifAction struct {
	Line, Index int // where in the file: 1-based line, 0-based position in actions[]
	Session     string
	Trajectory  string
	// Origin is the trajectory a copied step came from, empty for a native one.
	Origin string
	// Home is the trajectory the action ran in, following Origin through
	// copies of copies in this file.
	Home string
	// Number, OriginNumber and HomeNumber are the places of Trajectory, Origin
	// and Home among the file's trajectories, from 1; 0 when it is not there.
	Number, OriginNumber, HomeNumber int
	// Sessions are the ids of every session and trajectory the file names.
	Sessions     []string
	StepID       int64
	StepSource   string
	Agent        string
	ID           string
	ParentID     string
	TaskID       string
	Tool         string
	Canonical    string
	InputDigest  string
	InputAltered bool // the file holds a shortened or redacted version
	Decision     string
	Authority    string
	Outcome      atifOutcome
	OutputDigest string
	OutputAltered,
	ReadOnly bool
	Write       bool // the file calls it a file write, move or delete
	ErrorDigest string
	AssertedAt  string
	AssertedBy  string   // which time of the file AssertedAt is
	PrintedIDs  []string // record ids its output prints
}

type atifDocument struct {
	SHA256       string
	Version      string
	Trajectories int
	// UnknownRecords counts lines of a record type this reader does not know,
	// which the format tells a reader to skip.
	UnknownRecords int
	// Uncounted is the number of trajectories that do not say how many steps
	// they have, so that a missing end cannot be seen.
	Uncounted int
	Actions   []atifAction
}

// atifObject is a JSON object by exact member names: encoding/json's struct
// matching ignores case, so "Errored" would pass for "errored".
type atifObject map[string]json.RawMessage

// has reports a member that is present and not null; the format treats the two
// alike.
func (o atifObject) has(name string) bool {
	raw, ok := o[name]
	return ok && string(raw) != "null"
}

// atifTool is what the file's tool list says about one tool.
type atifTool struct{ readOnly, change, external bool }

type atifTrajectory struct {
	number         int
	session, agent string
	tools          map[string]atifTool
	count          *int64          // step_count, when given
	next           *int64          // the step_id that must come next, nil when any may
	steps, first   int64           // how many, and the first step_id
	parent         *atifTrajectory // holds the steps before this one's first
	actions        map[string]bool
	times          []atifTime
}

// end is the last step_id the trajectory has, its parent's included. A parent
// comes before its child, so this ends.
func (t *atifTrajectory) end() int64 {
	for t.steps == 0 && t.parent != nil {
		t = t.parent
	}
	if t.steps == 0 {
		return 0
	}
	return *t.next - 1
}

// atifTime is a time the file gives and what it is the time of.
type atifTime struct{ of, at string }

type atifReader struct {
	checking     bool // for --check, which writes nothing either way
	doc          atifDocument
	line         int
	created      []atifTime
	manifest     map[string]*int64 // step_count by trajectory, nil when not given
	trajectories map[string]*atifTrajectory
	sessions     map[string]bool // every session and trajectory id the file names
}

// readATIF reads the whole file at path once: the digest is of the same bytes
// that were parsed.
func readATIF(path string, checking bool) (_ atifDocument, err error) {
	if path == "" {
		return atifDocument{}, InputError("import atif needs --file, a finished ATIF v2 file (.atif.jsonl)")
	}
	f, err := os.Open(path)
	if err != nil {
		return atifDocument{}, errors.Join(ErrInput, &InputFileError{Path: path, NotFound: errors.Is(err, fs.ErrNotExist)})
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if info, e := f.Stat(); e != nil || info.IsDir() {
		return atifDocument{}, errors.Join(ErrInput, &InputFileError{Path: path})
	}
	return parseATIF(f, checking)
}

func parseATIF(in io.Reader, checking bool) (atifDocument, error) {
	sum := sha256.New()
	b := bufio.NewReaderSize(io.TeeReader(in, sum), atifHeadSize)
	r := atifReader{sessions: map[string]bool{}, checking: checking, trajectories: map[string]*atifTrajectory{}, manifest: map[string]*int64{}}
	head, err := b.Peek(atifHeadSize)
	if err != nil && !errors.Is(err, io.EOF) {
		return r.doc, err
	}
	if err := r.refuseOther(head); err != nil {
		return r.doc, err
	}
	for {
		line, err := readATIFLine(b)
		if len(line) == 0 && errors.Is(err, io.EOF) {
			break
		}
		r.line++
		if err != nil && !errors.Is(err, io.EOF) {
			return r.doc, r.damaged(err.Error())
		}
		if r.line == 1 {
			line = bytes.TrimPrefix(line, []byte("\ufeff"))
		}
		if len(bytes.TrimSpace(line)) == 0 && r.line > 1 {
			continue
		}
		if err := r.record(line); err != nil {
			return r.doc, err
		}
	}
	if err := r.finish(); err != nil {
		return r.doc, err
	}
	r.doc.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return r.doc, nil
}

func readATIFLine(b *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := b.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > atifMaxLine {
			return nil, fmt.Errorf("it is longer than %d MiB", atifMaxLine>>20)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

func (r *atifReader) damaged(reason string) error {
	return r.refuse(fmt.Sprintf("the ATIF file is damaged at line %d: %s", r.line, reason))
}

func (r *atifReader) refuse(reason string) error {
	if r.checking {
		return InputError("not checked: " + reason)
	}
	return InputError("not imported: " + reason + ". No record was written")
}

// refuseOther names the files that are easily taken for this one.
func (r *atifReader) refuseOther(head []byte) error {
	switch {
	case len(head) == 0:
		return r.refuse("the file is empty")
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}), bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return r.refuse("the file is compressed; decompress it and use the .atif.jsonl file")
	}
	kind, version, whole := atifHead(head)
	switch {
	case kind == "meta":
		return nil
	case kind == "event":
		return r.refuse("this is an ATIF events stream, written while the agent runs; consolidate it and use the .atif.jsonl file")
	case strings.HasPrefix(version, "ATIF-v1"):
		return r.refuse("this is an ATIF v1 file; upgrade it to ATIF v2 first")
	case !whole:
		return nil // record says what is wrong, if anything
	}
	return r.refuse("this is not an ATIF v2 file: its first line is not a meta record")
}

// atifHead reads the type and schema_version of the object a file starts with,
// which may go past head or, in v1, over many lines. whole is false when head
// ends before that is settled.
func atifHead(head []byte) (kind, version string, whole bool) {
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(head, []byte("\ufeff"))))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return "", "", true
	}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return kind, version, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return kind, version, false
		}
		switch name {
		case "type":
			_ = json.Unmarshal(value, &kind)
		case "schema_version":
			_ = json.Unmarshal(value, &version)
		}
	}
	_, err := d.Token()
	return kind, version, err == nil
}

// object decodes raw as an object, or says which one is not.
func (r *atifReader) object(raw json.RawMessage, name string) (atifObject, error) {
	var o atifObject
	if json.Unmarshal(raw, &o) != nil || o == nil {
		return nil, r.damaged(name + " is not an object")
	}
	return o, nil
}

// child is the object member name of o, nil when absent.
func (r *atifReader) child(o atifObject, name string) (atifObject, error) {
	if !o.has(name) {
		return nil, nil
	}
	return r.object(o[name], name)
}

func (r *atifReader) list(o atifObject, name string) ([]json.RawMessage, error) {
	var items []json.RawMessage
	if o.has(name) && json.Unmarshal(o[name], &items) != nil {
		return nil, r.damaged(name + " is not an array")
	}
	return items, nil
}

func (r *atifReader) text(o atifObject, name string) (string, error) {
	s, ok := exactMember[string](o, name)
	if !ok && o.has(name) {
		return "", r.damaged(name + " is not a string")
	}
	return s, nil
}

// texts reads several optional strings of one object.
func (r *atifReader) texts(o atifObject, into map[string]*string) error {
	for name, p := range into {
		s, err := r.text(o, name)
		if err != nil {
			return err
		}
		*p = s
	}
	return nil
}

func (r *atifReader) flag(o atifObject, name string) (*bool, error) {
	v, ok := exactMember[bool](o, name)
	if !ok {
		if o.has(name) {
			return nil, r.damaged(name + " is not true or false")
		}
		return nil, nil
	}
	return &v, nil
}

// integer reads an integer, also one written as a decimal string, as some
// encoders do.
func (r *atifReader) integer(o atifObject, name string) (*int64, error) {
	if !o.has(name) {
		return nil, nil
	}
	raw := string(o[name])
	if s, ok := exactMember[string](o, name); ok {
		raw = s
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		// 2.0 is the integer 2 in JSON.
		f, e := strconv.ParseFloat(raw, 64)
		if n = int64(f); e != nil || float64(n) != f || f > 1<<53 || f < -(1<<53) {
			return nil, r.damaged(name + " is not an integer")
		}
	}
	return &n, nil
}

// time appends the times o gives under names, in that order.
func (r *atifReader) time(times []atifTime, o atifObject, of string, names ...string) ([]atifTime, error) {
	for _, name := range names {
		at, err := r.text(o, name)
		if err != nil {
			return nil, err
		}
		if at == "" {
			continue
		}
		// The format allows lower case letters and a leap second.
		at = strings.ToUpper(at)
		if !atifIsTime(at) {
			return nil, r.damaged(name + " is not an RFC 3339 time")
		}
		times = append(times, atifTime{of + "." + name, at})
	}
	return times, nil
}

// atifIsTime is stricter than time.Parse, which takes a one-digit hour and a
// decimal comma, and takes the leap second, which time.Parse does not: at the
// end of a month in UTC, as the Class 1 check of a sealed time does.
func atifIsTime(at string) bool {
	if !atifRFC3339.MatchString(at) {
		return false
	}
	const second = len("2006-01-02T15:04:")
	leap := at[second:second+2] == "60"
	if leap {
		at = at[:second] + "59" + at[second+2:]
	}
	t, err := time.Parse(time.RFC3339, at)
	next := t.UTC().Add(time.Second)
	return err == nil && (!leap || (next.Day() == 1 && next.Hour() == 0 && next.Minute() == 0))
}

func (r *atifReader) record(line []byte) error {
	if !utf8.Valid(line) {
		return r.damaged("it is not UTF-8 text")
	}
	if !json.Valid(line) {
		return r.damaged("it is not one complete JSON record")
	}
	if checkNoDuplicateMembers(json.NewDecoder(bytes.NewReader(line))) != nil {
		return r.damaged("it repeats a member, or holds a number out of range")
	}
	o, err := r.object(line, "the record")
	if err != nil {
		return err
	}
	kind, err := r.text(o, "type")
	if err != nil {
		return err
	}
	if (r.line == 1) != (kind == "meta") {
		return r.damaged("a meta record must be the first line and only there")
	}
	if kind == "" {
		return r.damaged("it has no type")
	}
	r.names(o)
	if kind != "step" { // a step also holds content, where a name means nothing
		for _, raw := range o {
			r.namesWithin(raw)
		}
	}
	switch kind {
	case "meta", "trajectory", "step":
		body, err := r.child(o, kind)
		if err != nil {
			return err
		}
		if body == nil {
			return r.damaged("the " + kind + " record holds no " + kind)
		}
		if kind == "meta" {
			return r.meta(body)
		}
		var id, session string
		if err := r.texts(o, map[string]*string{"trajectory_id": &id, "session_id": &session}); err != nil {
			return err
		}
		if id == "" {
			return r.damaged("the " + kind + " record has no trajectory_id")
		}
		if kind == "trajectory" {
			return r.trajectory(id, session, body)
		}
		return r.step(id, session, body)
	case "session", "extension":
		return nil
	case "event":
		return r.damaged("a finished file holds no event records")
	default:
		r.doc.UnknownRecords++
		return nil
	}
}

// names keeps the session and trajectory ids an object of the file names, so
// that no record holds one (withoutSessionIDs).
func (r *atifReader) names(o atifObject) {
	for _, name := range []string{"session_id", "trajectory_id", "parent_trajectory_id", "original_trajectory_id"} {
		if id, _ := exactMember[string](o, name); id != "" && id != atifUnknownOrigin {
			r.sessions[id] = true
		}
	}
}

// namesWithin is names for every object in raw, at any depth.
func (r *atifReader) namesWithin(raw json.RawMessage) {
	var o atifObject
	var list []json.RawMessage
	if json.Unmarshal(raw, &o) == nil {
		r.names(o)
		for _, v := range o {
			r.namesWithin(v)
		}
	} else if json.Unmarshal(raw, &list) == nil {
		for _, v := range list {
			r.namesWithin(v)
		}
	}
}

func (r *atifReader) meta(o atifObject) error {
	var version, kind string
	err := r.texts(o, map[string]*string{"schema_version": &version, "document_type": &kind})
	if err != nil {
		return err
	}
	if !atifVersion2.MatchString(version) {
		return r.refuse("this command reads ATIF v2 only, and the file does not say it is ATIF-v2.x")
	}
	if kind == "events" {
		return r.refuse("this is an ATIF events stream, written while the agent runs; consolidate it and use the .atif.jsonl file")
	}
	if kind != "trajectories" {
		return r.refuse("the file's document_type is not trajectories")
	}
	r.doc.Version = version
	if r.created, err = r.time(nil, o, "file", "create_time"); err != nil {
		return err
	}
	manifest, err := r.child(o, "manifest")
	if err != nil {
		return err
	}
	listed, err := r.list(manifest, "trajectories")
	if err != nil {
		return err
	}
	for _, raw := range listed {
		entry, err := r.object(raw, "a manifest entry")
		if err != nil {
			return err
		}
		id, err := r.text(entry, "trajectory_id")
		if err != nil {
			return err
		}
		listed, err := r.child(entry, "trajectory")
		if err != nil {
			return err
		}
		count, err := r.integer(listed, "step_count")
		if err != nil {
			return err
		}
		if id != "" {
			r.manifest[id] = count
		}
	}
	return nil
}

func (r *atifReader) trajectory(id, session string, o atifObject) error {
	if r.trajectories[id] != nil {
		return r.damaged("it repeats a trajectory_id")
	}
	t := &atifTrajectory{number: r.doc.Trajectories + 1, session: session, tools: map[string]atifTool{}, actions: map[string]bool{}}
	var err error
	if t.count, err = r.integer(o, "step_count"); err != nil {
		return err
	}
	if t.next, err = r.integer(o, "first_step_id"); err != nil {
		return err
	}
	excluded, err := r.flag(o, "parent_steps_excluded")
	if err != nil {
		return err
	}
	parent, err := r.text(o, "parent_trajectory_id")
	if err != nil {
		return err
	}
	if excluded != nil && *excluded {
		// The steps before the first one are the parent's, which comes first.
		if t.parent = r.trajectories[parent]; t.parent == nil {
			return r.damaged("a trajectory leaves out steps of a parent that is not before it")
		}
	} else if t.next == nil {
		one := int64(1)
		t.next = &one
	} else if *t.next != 1 {
		return r.damaged("a trajectory starts after step 1 and does not say that its parent holds the steps before")
	}
	if t.times, err = r.time(nil, o, "trajectory", "start_time", "end_time"); err != nil {
		return err
	}
	agent, err := r.child(o, "agent")
	if err != nil {
		return err
	}
	if t.agent, err = r.text(agent, "name"); err != nil {
		return err
	}
	tools, err := r.list(agent, "tools")
	if err != nil {
		return err
	}
	for _, raw := range tools {
		if err := r.tool(t, raw); err != nil {
			return err
		}
	}
	r.trajectories[id] = t
	r.doc.Trajectories++
	return nil
}

func (r *atifReader) tool(t *atifTrajectory, raw json.RawMessage) error {
	o, err := r.object(raw, "a tool definition")
	if err != nil {
		return err
	}
	var name, executor, server string
	if err := r.texts(o, map[string]*string{"name": &name, "executor": &executor, "mcp_server": &server}); err != nil {
		return err
	}
	hints, err := r.child(o, "annotations")
	if err != nil {
		return err
	}
	tool := atifTool{external: executor == "external" || server != ""}
	// The format spells the hints in snake case; a file made from a tool
	// server's own list may keep that server's spelling.
	for _, spelling := range [][2]string{{"read_only_hint", "destructive_hint"}, {"readOnlyHint", "destructiveHint"}} {
		if reads, ok := exactMember[bool](hints, spelling[0]); ok {
			tool.readOnly, tool.change = tool.readOnly || reads, tool.change || !reads
		}
		if destroys, ok := exactMember[bool](hints, spelling[1]); ok {
			tool.change = tool.change || destroys
		}
	}
	// A mark on a tool without a name is not about any action.
	tool.readOnly = tool.readOnly && name != ""
	// A name listed twice only reads when every entry says so.
	if prev, seen := t.tools[name]; seen {
		tool.readOnly = tool.readOnly && prev.readOnly
		tool.change = tool.change || prev.change
		tool.external = tool.external || prev.external
	}
	t.tools[name] = tool
	return nil
}

func (r *atifReader) step(id, session string, o atifObject) error {
	t := r.trajectories[id]
	if t == nil {
		return r.damaged("a step comes before its trajectory")
	}
	if session != "" && t.session != "" && session != t.session {
		return r.damaged("a step names another session than its trajectory")
	}
	n, err := r.integer(o, "step_id")
	if err != nil {
		return err
	}
	if n == nil || *n < 1 || uint64(*n) > cll.MaxPortableInteger || (t.next != nil && *n != *t.next) {
		return r.damaged("a step is missing: step_id does not follow the one before")
	}
	if t.steps == 0 {
		t.first = *n
	}
	following := *n + 1
	t.next = &following
	t.steps++
	r.names(o)
	base := atifAction{Line: r.line, Session: cmp.Or(t.session, session), Trajectory: id, StepID: *n, Agent: t.agent}
	var agent string
	if err := r.texts(o, map[string]*string{"source": &base.StepSource, "original_trajectory_id": &base.Origin, "agent_name": &agent}); err != nil {
		return err
	}
	base.Agent = cmp.Or(agent, base.Agent)
	times, err := r.time(nil, o, "step", "start_time", "end_time")
	if err != nil {
		return err
	}
	times = append(append(times, t.times...), r.created...)
	actions, err := r.list(o, "actions")
	if err != nil {
		return err
	}
	here := map[string]bool{}
	for i, raw := range actions {
		a := base
		a.Index = i
		if err := r.action(&a, t, times, raw); err != nil {
			return err
		}
		if t.actions[a.ID] {
			return r.damaged("it repeats an action_id within its trajectory")
		}
		t.actions[a.ID], here[a.ID] = true, true
		r.doc.Actions = append(r.doc.Actions, a)
	}
	content, err := r.list(o, "content")
	if err != nil {
		return err
	}
	for _, raw := range content {
		part, err := r.object(raw, "a content part")
		if err != nil {
			return err
		}
		id, err := r.text(part, "action_id")
		if err != nil {
			return err
		}
		if id != "" && !here[id] {
			return r.damaged("an action is missing: the step's content names one that its actions do not hold")
		}
	}
	return nil
}

func (r *atifReader) action(a *atifAction, t *atifTrajectory, stepTimes []atifTime, raw json.RawMessage) error {
	o, err := r.object(raw, "an action")
	if err != nil {
		return err
	}
	var executor string
	if err := r.texts(o, map[string]*string{"action_id": &a.ID, "name": &a.Tool, "parent_action_id": &a.ParentID, "task_id": &a.TaskID, "executor": &executor}); err != nil {
		return err
	}
	if a.ID == "" {
		return r.damaged("an action has no action_id")
	}
	times, err := r.time(nil, o, "action", "start_time", "end_time")
	if err != nil {
		return err
	}
	if times = append(times, stepTimes...); len(times) == 0 {
		return r.refuse("the file gives no time at all for an action, and a record made after the fact must say when its source says the action was")
	}
	a.AssertedAt, a.AssertedBy = times[0].at, times[0].of

	args, err := r.child(o, "arguments")
	if err != nil {
		return err
	}
	if args != nil {
		a.InputDigest = hookDigest(o["arguments"])
	}
	canonical, err := r.child(o, "canonical")
	if err != nil {
		return err
	}
	if a.Canonical, err = r.text(canonical, "type"); err != nil {
		return err
	}
	if err := r.variants(canonical, "canonical"); err != nil {
		return err
	}
	if err := r.outcome(a, o, canonical); err != nil {
		return err
	}
	tool := t.tools[a.Tool]
	external := tool.external || executor == "external" || canonical.has("mcp") || atifMCPName(a.Tool)
	a.Write = canonicalWrite(canonical)
	a.ReadOnly = !tool.change && !a.Write && (tool.readOnly || (!external && canonicalRead(canonical)))
	return nil
}

// variants checks that each variant of canonical that is there, also in each
// part of a batch, is an object: canonicalRead and canonicalWrite take a
// variant's absence for an answer, so one that is there must be readable.
func (r *atifReader) variants(canonical atifObject, at string) error {
	for _, name := range slices.Sorted(maps.Keys(canonical)) {
		if !atifCanonicalVariant(name) || !canonical.has(name) {
			continue
		}
		variant, err := r.object(canonical[name], at+"."+name)
		if err != nil {
			return err
		}
		if name != "multi" {
			continue
		}
		parts, err := r.list(variant, "actions")
		if err != nil {
			return err
		}
		for i, raw := range parts {
			where := fmt.Sprintf("%s.multi.actions[%d]", at, i)
			part, err := r.object(raw, where)
			if err != nil {
				return err
			}
			if err := r.variants(part, where); err != nil {
				return err
			}
		}
	}
	return nil
}

// outcome reads what became of the action. A result that is not in the file is
// never taken for a success.
func (r *atifReader) outcome(a *atifAction, o, canonical atifObject) error {
	output, err := r.list(o, "output")
	if err != nil {
		return err
	}
	modified, err := r.child(o, "modified_fields")
	if err != nil {
		return err
	}
	failure, err := r.child(o, "error")
	if err != nil {
		return err
	}
	errored, err := r.flag(o, "errored")
	if err != nil {
		return err
	}
	detached, err := r.flag(o, "task_detached")
	if err != nil {
		return err
	}
	approval, err := r.child(o, "approval")
	if err != nil {
		return err
	}
	if err := r.texts(approval, map[string]*string{"decision": &a.Decision, "authority": &a.Authority}); err != nil {
		return err
	}
	ran, ranBadly, err := r.codes(canonical)
	if err != nil {
		return err
	}

	a.InputAltered, a.OutputAltered = atifAltered(modified, "arguments"), atifAltered(modified, "output")
	for _, part := range output {
		p, err := r.object(part, "an output part")
		if err != nil {
			return err
		}
		a.OutputAltered = a.OutputAltered || p.has("modified_fields")
	}
	if o.has("output") {
		a.OutputDigest = hookDigest(o["output"])
		for _, m := range atifPrintedID.FindAllSubmatch(o["output"], -1) {
			a.PrintedIDs = append(a.PrintedIDs, string(m[1]))
		}
	}
	if failure != nil {
		a.ErrorDigest = hookDigest(o["error"])
	}

	failed := failure != nil || (errored != nil && *errored) || ranBadly
	// A writer leaves out what it does not know, so a stated `errored: false`
	// is a result: a command that prints nothing has only that. An end time
	// alone is not.
	result := o.has("output") || atifAltered(modified, "output") || errored != nil || ran
	switch {
	case approval != nil && a.Decision != "approved" && a.Decision != "rejected" && a.Decision != "timeout":
		a.Outcome = atifUnclear
	case (a.Decision == "rejected" || a.Decision == "timeout") && (ran || (detached != nil && *detached)):
		a.Outcome = atifUnclear // refused, yet it ran or was started
	case a.Decision == "rejected":
		a.Outcome = atifRejected
	case a.Decision == "timeout":
		a.Outcome = atifTimedOut
	case failed:
		a.Outcome = atifErrored
	case detached != nil && *detached:
		a.Outcome = atifDetached
	case result:
		a.Outcome = atifFinished
	default:
		a.Outcome = atifNoResult
	}
	return nil
}

// codes reads the exit codes and HTTP statuses of an action, and of the parts
// of a batch: whether there is one, and whether one says it failed.
func (r *atifReader) codes(canonical atifObject) (ran, failed bool, err error) {
	for _, at := range []struct {
		kind, name string
		bad        func(int64) bool
	}{
		{"shell_command", "exit_code", func(n int64) bool { return n != 0 }},
		{"script_exec", "exit_code", func(n int64) bool { return n != 0 }},
		{"web_fetch", "response_status", func(n int64) bool { return n >= 400 }},
	} {
		variant, err := r.child(canonical, at.kind)
		if err != nil {
			return false, false, err
		}
		n, err := r.integer(variant, at.name)
		if err != nil {
			return false, false, err
		}
		if n != nil {
			ran, failed = true, failed || at.bad(*n)
		}
	}
	batch, err := r.child(canonical, "multi")
	if err != nil {
		return false, false, err
	}
	parts, err := r.list(batch, "actions")
	if err != nil {
		return false, false, err
	}
	for _, raw := range parts {
		part, err := r.object(raw, "a part of a batch")
		if err != nil {
			return false, false, err
		}
		partRan, partFailed, err := r.codes(part)
		if err != nil {
			return false, false, err
		}
		ran, failed = ran || partRan, failed || partFailed
	}
	return ran, failed, nil
}

// atifAltered reports that the file holds field, or a part of it, shortened or
// redacted.
func atifAltered(modified atifObject, field string) bool {
	for name := range modified {
		if (name == field || strings.HasPrefix(name, field+".")) && len(members(modified[name])) > 0 {
			return true
		}
	}
	return false
}

// atifMCPName reports a name that may be a tool server's: mcp__files__read,
// mcp:files:read, call_mcp_tool. A converter that could not tell the server's
// name leaves canonical.mcp out.
func atifMCPName(tool string) bool {
	return strings.Contains(strings.ToLower(tool), "mcp")
}

// canonicalRead reports whether an action's canonical type is a plain read.
// The type is a converter's reading of the tool's name, so the two that also
// cover changes count as reads only with the detail that says so: a search of a
// database may be any SQL, and a fetch with no method may be a POST.
func canonicalRead(canonical atifObject) bool {
	kind := ""
	for name := range canonical {
		if !atifCanonicalVariant(name) || !canonical.has(name) {
			continue
		}
		if kind != "" {
			return false
		}
		kind = name
	}
	if stated, ok := exactMember[string](canonical, "type"); kind == "" || canonical.has("mcp") || (ok && stated != kind) {
		return false
	}
	variant := atifObject(members(canonical[kind]))
	switch kind {
	case "file_read", "file_search", "file_list", "task_status", "task_list", "message_read", "resource_discovery", "skill_reference", "synthetic_context":
		return true
	case "search":
		source, _ := exactMember[string](variant, "source")
		switch source {
		case "web", "codebase", "docs", "knowledge_base", "logs":
			return true
		}
	case "web_fetch":
		method, _ := exactMember[string](variant, "method")
		switch method {
		case "GET", "HEAD", "OPTIONS":
			return true
		}
	}
	// A batch ("multi") is not a read even when every part of it is: a
	// converter leaves out the parts it does not recognize.
	return false
}

// atifCanonicalVariant reports a member of canonical that names the kind of
// action, rather than saying something about it.
func atifCanonicalVariant(name string) bool {
	return name != "type" && name != "reason" && name != "mcp" && name != "extensions"
}

// canonicalWrite reports a canonical type, also of a part of a batch, that no
// read-only mark can be right about.
func canonicalWrite(canonical atifObject) bool {
	stated, _ := exactMember[string](canonical, "type")
	for _, kind := range []string{"file_write", "file_delete", "file_move"} {
		if canonical.has(kind) || stated == kind {
			return true
		}
	}
	parts, _ := exactMember[[]json.RawMessage](members(canonical["multi"]), "actions")
	return slices.ContainsFunc(parts, func(part json.RawMessage) bool { return canonicalWrite(members(part)) })
}

// atifUnknownOrigin is the format's name for an origin that was not known.
const atifUnknownOrigin = "(unknown)"

// settle finds the trajectory each action ran in.
func (r *atifReader) settle() {
	origin := map[[2]string]string{}
	for _, a := range r.doc.Actions {
		origin[[2]string{a.Trajectory, a.ID}] = a.Origin
	}
	sessions := slices.Sorted(maps.Keys(r.sessions))
	for i := range r.doc.Actions {
		a := &r.doc.Actions[i]
		a.Sessions = sessions
		a.Home = a.Trajectory
		for range r.trajectories { // at most one step per trajectory, also in a circle
			next := origin[[2]string{a.Home, a.ID}]
			if next == "" {
				break
			}
			a.Home = next
		}
		number := func(id string) int {
			if t := r.trajectories[id]; t != nil {
				return t.number
			}
			return 0
		}
		a.Number, a.OriginNumber, a.HomeNumber = number(a.Trajectory), number(a.Origin), number(a.Home)
	}
}

// finish checks what only the end of the file shows: a file cut at a line end
// is otherwise well formed.
func (r *atifReader) finish() error {
	if r.doc.Trajectories == 0 {
		return r.refuse("the file holds no trajectory, or is cut short")
	}
	r.settle()
	for id := range r.manifest {
		if r.trajectories[id] == nil {
			return r.refuse("the file is cut short: a trajectory its manifest lists is missing")
		}
	}
	for id, t := range r.trajectories {
		for _, count := range []*int64{t.count, r.manifest[id]} {
			if count != nil && *count != t.steps {
				return r.refuse(fmt.Sprintf("the file is cut short or damaged: a trajectory should have %d steps and %d are there", *count, t.steps))
			}
		}
		if t.count == nil && r.manifest[id] == nil {
			r.doc.Uncounted++
		}
		if t.parent != nil && t.steps > 0 && t.first > t.parent.end()+1 {
			return r.refuse("the file is cut short or damaged: steps are missing between a trajectory and its parent")
		}
	}
	return nil
}
