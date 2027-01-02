// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	emit "github.com/action-state-group/capsule-evidence/go"
	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/spf13/cobra"
)

const (
	atifActionKind      = "atif-action/v0"
	atifSourceType      = "atif-v2-file"
	atifActionPrefix    = "atif:"
	atifOutcomeArtifact = "tool_outcome"
	// atifStatement goes into every record in words, beside the machine
	// readable provenance_mode.
	atifStatement = "Made from a harness log after the run, not observed live. It shows what the file said when it was imported, not that the log is true."
	// liveCallKind is the payload kind of a record a live recorder sealed for
	// one tool call.
	liveCallKind   = "hook-tool-call/v0"
	atifLockSuffix = ".atif-import.lock"
)

func newImportCommand() *cobra.Command {
	group := &cobra.Command{Use: "import", Short: "Record the actions in a finished run's log file"}
	cmd := &cobra.Command{
		Use:   "atif --file FILE",
		Short: "Record the consequential actions in a finished ATIF v2 file (.atif.jsonl)",
		Long: "Reads one finished ATIF v2 trajectories file and seals one record in the profile's log for each action in it that changes something. Plain reads are skipped and counted. " +
			"Every record says it was made from a harness log after the run, and cites the file by SHA-256: it shows what the file said, not that the log is true. " +
			"Arguments, output and error text are recorded as digests. Importing the same file again adds nothing. " +
			"The whole file is read before the first record is written, and a file that cannot be read writes none.",
		Args: NoArgs,
		RunE: runImportATIF,
	}
	f := cmd.Flags()
	f.String("file", "", "The finished ATIF v2 file, not compressed")
	f.Bool("check", false, "Write nothing: check that this file has not changed since its import, and that the log's records match it")
	f.Bool("record-reads", false, "Record every action, plain reads included")
	f.StringSlice("read-only-tool", nil, "A tool, by the exact name in the file, that only reads and is not recorded (repeatable)")
	f.String("operator", "", "The operator identity (default: the profile's operator; one is required)")
	f.String("developer", "", "The developer identity (default capsulectl)")
	group.AddCommand(cmd)
	return group
}

// atifReport is what the import prints. Actions is the sum of Recorded,
// SkippedReads, CopiedSteps, AlreadyRecorded and RecordedLive.
type atifReport struct {
	FileSHA256      string              `json:"file_sha256"`
	SchemaVersion   string              `json:"schema_version"`
	Trajectories    int                 `json:"trajectories"`
	Actions         int                 `json:"actions"`
	Recorded        int                 `json:"recorded"`
	Outcomes        map[atifOutcome]int `json:"outcomes"`
	SkippedReads    int                 `json:"skipped_reads"`
	CopiedSteps     int                 `json:"copied_steps"`
	AlreadyRecorded int                 `json:"already_recorded"`
	RecordedLive    int                 `json:"recorded_live"`
	// PossibleDuplicates are records just written for actions that a live
	// record in this log may also cover.
	PossibleDuplicates []atifDuplicate `json:"possible_duplicates"`
	Notes              []string        `json:"notes"`
}

type atifDuplicate struct {
	TrajectoryID string   `json:"trajectory_id"`
	ActionID     string   `json:"action_id"`
	CapsuleID    string   `json:"capsule_id"`
	MayDuplicate []string `json:"may_duplicate"`
}

type atifCheckReport struct {
	FileSHA256     string `json:"file_sha256"`
	RecordsChecked int    `json:"records_checked"`
	// ActionsWithoutRecord were skipped, already recorded from another file
	// or live, or not reached by an import that stopped.
	ActionsWithoutRecord int `json:"actions_without_record"`
	PayloadsPurged       int `json:"payloads_purged"`
}

func runImportATIF(c *cobra.Command, _ []string) (err error) {
	p, err := Selected(c)
	if err != nil {
		return err
	}
	if p.LogOwner() != "" {
		return InputError("import atif needs a profile whose log the core keeps; profile " + p.Name + " keeps its log in the capsulectl-" + p.LogOwner() + " plugin")
	}
	f := c.Flags()
	path, _ := f.GetString("file")
	if check, _ := f.GetBool("check"); check {
		return checkATIF(c, p, path)
	}
	if p.ReadOnly {
		return ErrReadOnlyCLL
	}
	operator, developer, err := requireCheckOperator(c, p, "import atif")
	if err != nil {
		return err
	}
	key, err := publisherKey(p)
	if err != nil {
		return err
	}
	doc, err := readATIF(path, false)
	if err != nil {
		return err
	}
	lock, err := lockImport(p)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	t, err := OpenTarget(c.Context(), p, UsePublication)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()

	reads, _ := f.GetBool("record-reads")
	readOnly, _ := f.GetStringSlice("read-only-tool")
	known, err := openATIFKnown(p)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, known.close()) }()
	imp := atifImport{doc: doc, target: t, known: known, key: key, operator: operator, developer: developer, recordReads: reads, readOnlyTools: readOnly, now: time.Now}
	report, err := imp.run(c.Context())
	if err != nil {
		return err
	}
	return Output(c, report)
}

// lockImport keeps two imports from writing one log at once: each would find
// the other's records missing. A file store is locked beside its file, so that
// profiles in two config dirs take one lock. A database server is locked per
// config dir; the guide says not to import into one of its logs from two at
// once.
func lockImport(p Profile) (*os.File, error) {
	path, err := importLockPath(p)
	if err != nil {
		return nil, err
	}
	f, err := lockFile(path, atifLockWait, 100*time.Millisecond)
	if errors.Is(err, errLockHeld) {
		return nil, InputError("another import is writing to the log of profile " + p.Name + "; try again when it is done")
	}
	return f, err
}

// atifLockWait is how long an import waits for another to finish.
var atifLockWait = 5 * time.Second

func importLockPath(p Profile) (string, error) {
	switch p.Type {
	case "sqlite", "jsonl":
		store, err := filepath.Abs(p.Connection.Database)
		if err != nil {
			return "", err
		}
		// Two names for one file are one store.
		if resolved, err := filepath.EvalSymlinks(store); err == nil {
			store = resolved
		}
		if p.Type == "jsonl" { // the store is a directory
			return filepath.Join(store, atifLockSuffix[1:]), nil
		}
		return store + atifLockSuffix, nil
	}
	profiles, err := ProfilesDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(profiles), "import-locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	store, err := json.Marshal([]any{p.Type, p.Connection.Host, p.Connection.Port, p.Connection.Database, p.Namespace, p.LogID})
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, checkSHA256Hex(store)+".lock"), nil
}

type atifImport struct {
	doc                 atifDocument
	target              *Target
	known               *atifKnown
	key                 ed25519.PrivateKey
	operator, developer string
	recordReads         bool
	readOnlyTools       []string
	now                 func() time.Time
}

// atifLog is what the log already holds that an import must not repeat.
type atifLog struct {
	ids map[string]bool // ActionIDs of imported records
	// facts are digests of atifFacts of imported records. Of one that does not
	// say which run it is of, what it does say, atifSaid, is added: the digest
	// then comes from a local file.
	facts map[string]bool
	calls map[string]bool // digests of atifCall of records imported from other files
	// unplaced are records imported from other files that do not say which run
	// they are of, when this computer does not know it either, by atifInput.
	unplaced  map[string][]string
	live      []liveCall
	byCall    map[string][]int // places in live by call id
	nameless  map[string]bool  // capsule ids of live records that name no session
	byInput   map[string][]int // places in live by tool and input
	others    map[string]bool  // capsule ids of every record that is not an import
	noCallIDs int              // records of actions that name no call
}

// liveCall is one record of a live recorder, by the fields an action can be
// matched on.
type liveCall struct {
	capsuleID                  string
	session, call, tool, input string
	status                     string    // of its effect: planned, or the outcome
	of                         [2]string // the one action of the file it fits, empty when none or several
	// another says that the file has an action with the call id and input of a
	// record that names no session, so the record is not of one with another id.
	another bool
}

func (imp *atifImport) run(ctx context.Context) (atifReport, error) {
	doc := imp.doc
	report := atifReport{FileSHA256: doc.SHA256, SchemaVersion: doc.Version, Trajectories: doc.Trajectories, Actions: len(doc.Actions),
		Outcomes: map[atifOutcome]int{}, PossibleDuplicates: []atifDuplicate{}, Notes: []string{}}
	held, err := imp.scan(ctx)
	if err != nil {
		return report, err
	}
	// One action per trajectory and id stands for its copies: the original, else
	// the first copy with a result, else the first copy.
	stands := map[[2]string]int{}
	// What an action is in one of its trajectories, it is.
	changes, writes := map[[2]string]bool{}, map[[2]string]bool{}
	for i, a := range doc.Actions {
		if !a.ReadOnly {
			changes[a.identity()] = true
		}
		if a.Write {
			writes[a.identity()] = true
		}
		j, seen := stands[a.identity()]
		if !seen || (doc.Actions[j].Origin != "" && (a.Origin == "" || (doc.Actions[j].Outcome == atifNoResult && a.Outcome != atifNoResult))) {
			stands[a.identity()] = i
		}
	}
	held.claim(doc.Actions)

	type writing struct {
		atifAction
		copied bool
	}
	var write []writing
	liveOnlyPlanned, liveDiffers, sameCall, differentCopies, unknownCopies, hookToo := 0, 0, 0, 0, 0, 0
	for i, a := range doc.Actions {
		original := doc.Actions[stands[a.identity()]]
		copied := stands[a.identity()] != i
		// A copy that knows less than the original (it was made before the
		// result came) is the same action too.
		if copied && a.call() == original.call() && (a.Outcome == atifNoResult || a.sameResult(original)) {
			report.CopiedSteps++
			continue
		}
		if !imp.recordReads && (!changes[a.identity()] || (a.Tool != "" && !writes[a.identity()] && slices.Contains(imp.readOnlyTools, a.Tool))) {
			report.SkippedReads++
			continue
		}
		if held.ids[atifActionID(doc, a)] {
			report.AlreadyRecorded++
			imp.known.add(atifActionID(doc, a), a) // when the run that sealed it could not
			continue
		}
		if a.Home != atifUnknownOrigin && held.has(a) {
			report.AlreadyRecorded++
			continue
		}
		if status := held.recordedLive(a); status != "" {
			report.RecordedLive++
			if status == string(emit.EffectPlanned) {
				liveOnlyPlanned++
			} else if a.Outcome != atifNoResult && status != string(a.Outcome.effect()) {
				liveDiffers++
			}
			continue
		}
		write = append(write, writing{a, copied})
	}
	importedAt := imp.now().UTC()
	for _, a := range write {
		id, err := imp.seal(ctx, a.atifAction, importedAt)
		if err != nil {
			if report.Recorded > 0 {
				return report, errors.Join(Hint(ErrPartial, fmt.Sprintf("%d of %d records were written before this failed; import the same file again to add the rest", report.Recorded, len(write))), err)
			}
			return report, err
		}
		imp.known.add(atifActionID(doc, a.atifAction), a.atifAction)
		report.Recorded++
		report.Outcomes[a.Outcome]++
		if a.Home != atifUnknownOrigin && held.calls[BytesDigest([]byte(a.call()))] {
			sameCall++
		}
		if a.copied {
			differentCopies++
		} else if a.Home == atifUnknownOrigin {
			unknownCopies++
		}
		if may := held.mayDuplicate(a.atifAction); len(may) > 0 {
			if slices.ContainsFunc(may, func(id string) bool { return held.nameless[id] }) {
				hookToo++
			}
			report.PossibleDuplicates = append(report.PossibleDuplicates, atifDuplicate{TrajectoryID: plainID(a.Trajectory), ActionID: plainID(a.ID), CapsuleID: id, MayDuplicate: may})
		}
	}

	note := func(n int, text string) {
		if n > 0 {
			report.Notes = append(report.Notes, fmt.Sprintf("%d %s", n, text))
		}
	}
	note(hookToo, "of the new records may be of an action that a hook recorded in this log too, and the action is then in the log twice: a hook record does not name its session, so the import cannot tell; see possible_duplicates")
	note(len(report.PossibleDuplicates)-hookToo, "of the new records may be of an action that another record in this log is of too, which could not be told for certain: see possible_duplicates")
	if report.Recorded > 0 {
		note(held.noCallIDs, "other records of actions in this log do not name a call, so the import could not tell whether they are of the same actions")
	}
	note(liveOnlyPlanned, "of the actions recorded live have only a planned record there; what the file says of their outcome was not added")
	note(liveDiffers, "of the actions recorded live have another outcome in the file than in the live record; nothing was added")
	note(sameCall, "of the new records have the trajectory, action id, tool and input of a record from another file, with another session, time or result: they may be of the same action")
	note(differentCopies, "of the new records are of copied steps that differ from the original, or from another copy, in the same file")
	note(unknownCopies, "of the new records are of copied steps whose original the file does not name, and may be of an action that is recorded too")
	note(doc.Uncounted, "trajectories do not say how many steps they have, so the import could not tell whether their end is missing")
	note(doc.UnknownRecords, "lines are of a record type this version does not know and were not read")
	if imp.known.err != nil {
		report.Notes = append(report.Notes, "this computer could not keep which run the records are of ("+imp.known.err.Error()+"): another export of the same run may be recorded again, and is then listed in possible_duplicates")
	}
	return report, nil
}

// scan reads the log once.
func (imp *atifImport) scan(ctx context.Context) (atifLog, error) {
	held := atifLog{nameless: map[string]bool{}, unplaced: map[string][]string{}, ids: map[string]bool{}, facts: map[string]bool{}, calls: map[string]bool{}, others: map[string]bool{}, byCall: map[string][]int{}, byInput: map[string][]int{}}
	var bad error
	err := atifEntries(ctx, targetCheckLog{imp.target}, func(id string, rec artifact.Record, read func() atifObject) bool {
		capsule, err := emit.DecodePayload(rec.Capsule)
		if err != nil {
			bad = fmt.Errorf("read record %s: %w", id, err)
			return true
		}
		var payload atifObject
		if read != nil {
			payload = read()
		}
		text := func(name string) string { return atifText(payload, name) }
		// The signed action_id and source type are read, so that a purged
		// payload does not make an action look new; the id alone does not make
		// a record an import.
		mode, _ := capsule["provenance_mode"].(map[string]any)
		ref, _ := mode["source_ref"].(map[string]any)
		if actionID, _ := capsule["action_id"].(string); strings.HasPrefix(actionID, atifActionPrefix) && ref["type"] == atifSourceType {
			held.ids[actionID] = true
			if text("kind") == atifActionKind {
				other := !strings.HasPrefix(actionID, atifActionPrefix+imp.doc.SHA256+":")
				run, known := imp.known.runs[actionID]
				facts := run.Facts + atifSaid(payload)
				if payload.has("trajectory_id") || payload.has("trajectory_id_digest") { // as versions before sealed it
					run, known = atifPlace{Facts: BytesDigest([]byte(atifFacts(payload))), Call: BytesDigest([]byte(atifCall(payload)))}, true
					facts = run.Facts
				}
				switch {
				case known:
					held.facts[facts] = true
					if other {
						held.calls[run.Call] = true
					}
				case other:
					held.unplaced[atifInput(payload)] = append(held.unplaced[atifInput(payload)], id)
				}
			}
			return false
		}
		held.others[id] = true
		if text("kind") == liveCallKind && (text("call_id") != "" || text("call_id_digest") != "" || text("input_digest") != "") {
			effect, _ := capsule["effect"].(map[string]any)
			status, _ := effect["status"].(string)
			either := func(name string) string { return text(name) + "|" + text(name+"_digest") }
			l := liveCall{capsuleID: id, session: either("session_id"), call: either("call_id"), tool: either("tool"), input: text("input_digest"), status: status}
			if l.call != liveField("") {
				held.byCall[l.call] = append(held.byCall[l.call], len(held.live))
			}
			held.byInput[l.tool+" "+l.input] = append(held.byInput[l.tool+" "+l.input], len(held.live))
			held.live = append(held.live, l)
			if l.noSession() {
				held.nameless[id] = true
			}
		} else if capsule["effect"] != nil || text("kind") == checkRecordKind {
			held.noCallIDs++
		}
		return false
	})
	return held, errors.Join(err, bad)
}

// atifEntries calls fn with every record of the log and, when it has a payload
// to read, what reads its members; nil for one purged, absent or not an object,
// as checkScan gives its callback a nil map.
func atifEntries(ctx context.Context, log CheckLog, fn func(id string, rec artifact.Record, payload func() atifObject) bool) error {
	return log.Entries(ctx, func(id string, rec artifact.Record) bool {
		var payload func() atifObject
		if m, err := checkPayloadOf(rec); err == nil && m != nil {
			payload = func() atifObject {
				o := make(atifObject, len(m))
				for name, v := range m {
					// What was decoded from JSON always encodes.
					o[name], _ = json.Marshal(v)
				}
				return o
			}
		}
		return fn(id, rec, payload)
	})
}

// atifPayloadObject is a payload's members by their exact names; a body that
// is not an object has none.
func atifPayloadObject(body []byte) atifObject {
	var o atifObject
	_ = json.Unmarshal(body, &o)
	return o
}

// atifText is the member when it is a string, else empty.
func atifText(o atifObject, name string) string {
	var s string
	if json.Unmarshal(o[name], &s) != nil {
		return ""
	}
	return s
}

// liveField is how a live recorder writes an identifier: as it is when it is
// shaped like one, else as a digest.
func liveField(v string) string {
	if v == "" {
		return "|"
	}
	if GuardMetadata(map[string]string{"value": v}) == nil {
		return v + "|"
	}
	return "|" + textDigest(v)
}

// has reports that an imported record is of a.
func (held atifLog) has(a atifAction) bool {
	facts := BytesDigest([]byte(a.facts()))
	body, _ := json.Marshal(atifPayload(atifDocument{}, a))
	return held.facts[facts] || held.facts[facts+atifSaid(atifPayloadObject(body))]
}

func (l liveCall) sameSession(a atifAction) bool {
	return (a.Session != "" && l.session == liveField(a.Session)) || l.session == liveField(a.Home)
}

func (l liveCall) sameInput(a atifAction) bool {
	return l.input != "" && l.input == a.InputDigest && l.tool == liveField(a.Tool)
}

// noSession is a live record that does not name its session, as the recorder
// has sealed them since it stopped writing the id.
func (l liveCall) noSession() bool { return l.session == "|" }

// fits reports that everything that names the call agrees.
func (l liveCall) fits(a atifAction) bool {
	return l.call == liveField(a.ID) && l.sameSession(a) && l.sameInput(a)
}

// claim finds the one action each live record is of, taking a copied action and
// its original as one. Call ids need only be unique within one trajectory, so
// a record that fits two is not certainly of either. A copy whose original the
// file does not name counts only when nothing else fits.
func (held atifLog) claim(actions []atifAction) {
	named, unnamed := map[int]map[[2]string]bool{}, map[int]map[[2]string]bool{}
	for _, a := range actions {
		fits := named
		if a.Home == atifUnknownOrigin {
			fits = unnamed
		}
		for _, i := range held.byCall[liveField(a.ID)] {
			if l := held.live[i]; l.noSession() && l.sameInput(a) {
				held.live[i].another = true
			}
			if held.live[i].fits(a) {
				if fits[i] == nil {
					fits[i] = map[[2]string]bool{}
				}
				fits[i][a.identity()] = true
			}
		}
	}
	for i := range held.live {
		of := named[i]
		if len(of) == 0 {
			of = unnamed[i]
		}
		if len(of) == 1 {
			for id := range of {
				held.live[i].of = id
			}
		}
	}
}

// recordedLive is the effect status of the live record of a, the outcome
// rather than the plan, or empty when no record is certainly of a.
func (held atifLog) recordedLive(a atifAction) string {
	status := ""
	for _, i := range held.byCall[liveField(a.ID)] {
		l := held.live[i]
		if l.of == a.identity() && l.fits(a) && (status == "" || status == string(emit.EffectPlanned)) {
			status = l.status
		}
	}
	return status
}

// mayDuplicate lists the records that may be of the same action as a but do
// not agree on everything, and those whose id the action's output printed.
func (held atifLog) mayDuplicate(a atifAction) []string {
	may := map[string]bool{}
	for _, i := range held.byCall[liveField(a.ID)] {
		// Two actions with one call id in one session: either may be meant.
		if l := held.live[i]; (l.sameSession(a) || l.noSession()) && (l.of == [2]string{} || l.fits(a)) {
			may[l.capsuleID] = true
		}
	}
	if a.InputDigest != "" {
		for _, i := range held.byInput[liveField(a.Tool)+" "+a.InputDigest] {
			if l := held.live[i]; l.of == [2]string{} && (!l.another || l.call == liveField(a.ID)) {
				may[l.capsuleID] = true
			}
		}
	}
	for _, id := range held.unplaced[a.input()] {
		may[id] = true
	}
	for _, id := range a.PrintedIDs {
		if held.others[id] {
			may[id] = true
		}
	}
	return slices.Sorted(maps.Keys(may))
}

// atifActionID names the action by its place in the exact file.
func atifActionID(doc atifDocument, a atifAction) string {
	return fmt.Sprintf("%s%s:%d:%d", atifActionPrefix, doc.SHA256, a.Line, a.Index)
}

// atifPlainID is an id that goes into a record as it is. The format allows any
// string, so one that is long or holds spaces, and may be content, is digested.
var atifPlainID = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

func plainID(id string) string {
	if atifPlainID.MatchString(id) {
		return id
	}
	return textDigest(id)
}

// atifRecordPayload is the payload of an imported record: the action without
// its content. Trajectory, OriginalTrajectory and FirstTrajectory are places
// among the file's trajectories, from 1; a copy whose original is not in the
// file has Copied alone. The fields, here and in the types below, are in the order of
// their member names, the order the record has always had.
type atifRecordPayload struct {
	ActionID             string         `json:"action_id,omitempty"`
	ActionIDDigest       string         `json:"action_id_digest,omitempty"`
	Agent                string         `json:"agent,omitempty"`
	AgentDigest          string         `json:"agent_digest,omitempty"`
	Approval             *atifApproval  `json:"approval,omitempty"`
	CanonicalType        string         `json:"canonical_type,omitempty"`
	CanonicalTypeDigest  string         `json:"canonical_type_digest,omitempty"`
	Copied               bool           `json:"copied,omitempty"`
	FirstTrajectory      int            `json:"first_trajectory,omitempty"`
	InputAlteredInFile   bool           `json:"input_altered_in_file,omitempty"`
	InputDigest          string         `json:"input_digest,omitempty"`
	Kind                 string         `json:"kind"`
	OriginalTrajectory   int            `json:"original_trajectory,omitempty"`
	ParentActionID       string         `json:"parent_action_id,omitempty"`
	ParentActionIDDigest string         `json:"parent_action_id_digest,omitempty"`
	Result               atifResultDoc  `json:"result"`
	Source               atifSource     `json:"source"`
	Statement            string         `json:"statement"`
	StepID               int64          `json:"step_id"`
	StepSource           string         `json:"step_source,omitempty"`
	StepSourceDigest     string         `json:"step_source_digest,omitempty"`
	TaskID               string         `json:"task_id,omitempty"`
	TaskIDDigest         string         `json:"task_id_digest,omitempty"`
	Time                 atifRecordTime `json:"time"`
	Tool                 string         `json:"tool,omitempty"`
	ToolDigest           string         `json:"tool_digest,omitempty"`
	Trajectory           int            `json:"trajectory,omitempty"`
}

// atifEarlierPayload is the payload as versions before this one sealed it, with
// the ids of the session and its trajectories. The Capsule format admits no
// session id, also no digest of one, and a converter often names a trajectory
// after its session. It is built only to compare: with a record of that time,
// and for what this computer keeps (see atifKnown).
type atifEarlierPayload struct {
	atifRecordPayload
	FirstTrajectoryID          string `json:"first_trajectory_id,omitempty"`
	FirstTrajectoryIDDigest    string `json:"first_trajectory_id_digest,omitempty"`
	OriginalTrajectoryID       string `json:"original_trajectory_id,omitempty"`
	OriginalTrajectoryIDDigest string `json:"original_trajectory_id_digest,omitempty"`
	SessionID                  string `json:"session_id,omitempty"`
	SessionIDDigest            string `json:"session_id_digest,omitempty"`
	TrajectoryID               string `json:"trajectory_id,omitempty"`
	TrajectoryIDDigest         string `json:"trajectory_id_digest,omitempty"`
}

type atifApproval struct {
	Authority string `json:"authority"`
	Decision  string `json:"decision"`
}

type atifSource struct {
	Format string `json:"format"`
	Index  int    `json:"index"`
	Line   int    `json:"line"`
	SHA256 string `json:"sha256"`
}

type atifRecordTime struct {
	AssertedAt string `json:"asserted_at"`
	From       string `json:"from"`
}

// atifResultDoc is an action's outcome, in its payload and as the original
// behind the effect's response digest.
type atifResultDoc struct {
	ErrorDigest         string `json:"error_digest,omitempty"`
	Outcome             string `json:"outcome"`
	OutputAlteredInFile bool   `json:"output_altered_in_file,omitempty"`
	OutputDigest        string `json:"output_digest,omitempty"`
}

// atifPayload describes the action without its content. It depends on the file
// alone, so that --check can build it again.
func atifPayload(doc atifDocument, a atifAction) atifRecordPayload {
	m := atifCommonPayload(doc, a.withoutSessionIDs())
	m.Trajectory, m.Copied, m.OriginalTrajectory = a.Number, a.Origin != "", a.OriginNumber
	if a.Origin != "" && a.Home != a.Origin {
		m.FirstTrajectory = a.HomeNumber
	}
	return m
}

// withoutSessionIDs is a with every name and id left out that is made from the
// id of a session or trajectory of the file: a fork can carry those of its
// original.
func (a atifAction) withoutSessionIDs() atifAction {
	for _, v := range []*string{&a.ID, &a.ParentID, &a.TaskID, &a.Tool, &a.Agent, &a.Canonical, &a.StepSource, &a.Decision, &a.Authority} {
		*v = dropSessionID(*v, a.Sessions...)
	}
	return a
}

// atifMember is an id as a payload holds it: as it is, or as a digest.
type atifMember struct {
	value         string
	plain, digest *string
}

func setATIFMembers(members ...atifMember) {
	for _, f := range members {
		switch {
		case f.value == "":
		case atifPlainID.MatchString(f.value):
			*f.plain = f.value
		default:
			*f.digest = textDigest(f.value)
		}
	}
}

func atifEarlier(doc atifDocument, a atifAction) atifEarlierPayload {
	// For a copy of a copy, where the chain in this file ends.
	first := ""
	if a.Origin != "" && a.Home != a.Origin {
		first = a.Home
	}
	m := atifEarlierPayload{atifRecordPayload: atifCommonPayload(doc, a)}
	setATIFMembers(
		atifMember{a.Trajectory, &m.TrajectoryID, &m.TrajectoryIDDigest},
		atifMember{a.Session, &m.SessionID, &m.SessionIDDigest},
		atifMember{a.Origin, &m.OriginalTrajectoryID, &m.OriginalTrajectoryIDDigest},
		atifMember{first, &m.FirstTrajectoryID, &m.FirstTrajectoryIDDigest},
	)
	return m
}

// atifCommonPayload is what both forms of the payload say.
func atifCommonPayload(doc atifDocument, a atifAction) atifRecordPayload {
	m := atifRecordPayload{
		Kind:      atifActionKind,
		Statement: atifStatement,
		Source:    atifSource{Format: doc.Version, SHA256: doc.SHA256, Line: a.Line, Index: a.Index},
		StepID:    a.StepID,
		Time:      atifRecordTime{AssertedAt: a.AssertedAt, From: a.AssertedBy},
		Result:    atifResult(a),
	}
	type member struct {
		name, value   string
		plain, digest *string
	}
	setATIFMembers(
		atifMember{a.ID, &m.ActionID, &m.ActionIDDigest},
		atifMember{a.ParentID, &m.ParentActionID, &m.ParentActionIDDigest},
		atifMember{a.TaskID, &m.TaskID, &m.TaskIDDigest},
	)
	for _, f := range []member{
		{"tool", a.Tool, &m.Tool, &m.ToolDigest},
		{"agent", a.Agent, &m.Agent, &m.AgentDigest},
		{"canonical_type", a.Canonical, &m.CanonicalType, &m.CanonicalTypeDigest},
		{"step_source", a.StepSource, &m.StepSource, &m.StepSourceDigest},
	} {
		switch {
		case f.value == "":
		case GuardMetadata(map[string]string{f.name: f.value}) == nil:
			*f.plain = f.value
		default:
			*f.digest = textDigest(f.value)
		}
	}
	if a.InputDigest != "" {
		m.InputDigest = a.InputDigest
	}
	m.InputAlteredInFile = a.InputAltered
	if a.Decision != "" || a.Authority != "" {
		guarded := func(name, v string) string {
			if GuardMetadata(map[string]string{name: v}) != nil {
				return textDigest(v)
			}
			return v
		}
		m.Approval = &atifApproval{Authority: guarded("authority", a.Authority), Decision: guarded("decision", a.Decision)}
	}
	return m
}

func atifResult(a atifAction) atifResultDoc {
	return atifResultDoc{Outcome: string(a.Outcome), OutputDigest: a.OutputDigest, ErrorDigest: a.ErrorDigest, OutputAlteredInFile: a.OutputAltered}
}

// identity names the action within the file. A copy whose original is not named
// is nobody's copy as far as the file says.
func (a atifAction) identity() [2]string {
	if a.Home == atifUnknownOrigin {
		return [2]string{atifUnknownOrigin + " in " + a.Trajectory, a.ID}
	}
	return [2]string{a.Home, a.ID}
}

func (a atifAction) sameResult(b atifAction) bool {
	return a.Outcome == b.Outcome && a.OutputDigest == b.OutputDigest && a.ErrorDigest == b.ErrorDigest
}

// facts and call compare the action by the trajectory it ran in.
func (a atifAction) facts() string {
	if a.Origin != "" {
		a.Session = "" // as atifFacts reads a copy
	}
	a.Trajectory, a.Origin = a.Home, ""
	body, _ := json.Marshal(atifEarlier(atifDocument{}, a))
	return atifFacts(atifPayloadObject(body))
}

func (a atifAction) call() string {
	a.Trajectory, a.Origin = a.Home, ""
	body, _ := json.Marshal(atifEarlier(atifDocument{}, a))
	return atifCall(atifPayloadObject(body))
}

// input is atifInput of the record of a.
func (a atifAction) input() string {
	body, _ := json.Marshal(atifPayload(atifDocument{}, a))
	return atifInput(atifPayloadObject(body))
}

// atifInput names the call a payload is about without the run it was made in.
// Calls of different runs can share it.
func atifInput(payload atifObject) string {
	b, _ := json.Marshal([]any{payload["action_id"], payload["action_id_digest"], payload["tool"], payload["tool_digest"], payload["input_digest"]})
	return string(b)
}

// atifCall names the call a payload is about, whatever file it came from.
func atifCall(payload atifObject) string {
	home := []any{payload["trajectory_id"], payload["trajectory_id_digest"]}
	for _, name := range []string{"original_trajectory_id", "first_trajectory_id"} {
		if payload.has(name) || payload.has(name+"_digest") {
			home = []any{payload[name], payload[name+"_digest"]}
		}
	}
	b, _ := json.Marshal([]any{home, payload["action_id"], payload["action_id_digest"], payload["tool"], payload["tool_digest"], payload["input_digest"]})
	return string(b)
}

// atifFacts is the call with its session, time and result. Unrelated runs can
// repeat all the ids, so the time always counts, also when it is only the
// trajectory's, and so does the session the action ran in: a re-export keeps
// it. A copied step holds the session of its copy, not of the action, so for
// one the session is left out; a copy and its original from two files are then
// both recorded, and the note on matching calls says so.
func atifFacts(payload atifObject) string {
	var session []any
	if payload.has("session_id") || payload.has("session_id_digest") {
		session = []any{payload["session_id"], payload["session_id_digest"]}
	}
	for _, name := range []string{"original_trajectory_id", "first_trajectory_id"} {
		if payload.has(name) || payload.has(name+"_digest") {
			session = nil
		}
	}
	b, _ := json.Marshal([]any{atifCall(payload), session, payload["time"], payload["result"]})
	return string(b)
}

// atifSaid is what a record itself says of its action but which run it is of.
func atifSaid(payload atifObject) string {
	b, _ := json.Marshal([]any{atifInput(payload), payload["time"], payload["result"]})
	return string(b)
}

// effect is the AAC effect status of an outcome.
func (o atifOutcome) effect() emit.EffectStatus {
	switch o {
	case atifFinished:
		return emit.EffectConfirmed
	case atifErrored:
		return emit.EffectFailed
	case atifDetached:
		return emit.EffectDispatched
	}
	return emit.EffectPlanned // refused, or not known to have run
}

func (imp *atifImport) seal(ctx context.Context, a atifAction, importedAt time.Time) (string, error) {
	req, err := imp.request(a, importedAt)
	if err != nil {
		return "", err
	}
	pub, err := imp.target.Publish(ctx, req, imp.key)
	return pub.CapsuleID, err
}

func atifEffectType(tool string) string {
	if tool == "" || GuardMetadata(map[string]string{"tool": tool}) != nil {
		return "unnamed_tool"
	}
	return tool
}

func (imp *atifImport) request(a atifAction, importedAt time.Time) (Request, error) {
	body, err := json.Marshal(atifPayload(imp.doc, a))
	if err != nil {
		return Request{}, err
	}
	result, err := json.Marshal(atifResult(a))
	if err != nil {
		return Request{}, err
	}
	effect := &emit.Effect{Type: atifEffectType(a.withoutSessionIDs().Tool), Status: a.Outcome.effect(),
		// The file does not say whether an action can be undone.
		IrreversibilityClass: emit.IrreversibilityNotStated}
	req := Request{
		Version: "capsule-seal-request/v1",
		Capsule: emit.Input{
			ActionID:   atifActionID(imp.doc, a),
			ActionType: emit.ActionTypeFYI,
			Operator:   imp.operator,
			Developer:  imp.developer,
			Timestamp:  importedAt,
			Provenance: emit.ProvenanceCollector,
			Effect:     effect,
			ProvenanceMode: &emit.ProvenanceMode{
				Mode:             emit.ProvenanceModeBackfilled,
				SourceRef:        &emit.Reference{Type: atifSourceType, DigestAlg: "SHA-256", Digest: imp.doc.SHA256},
				SourceAssertedAt: a.AssertedAt,
				ImportBatch:      imp.doc.SHA256,
				ImportedAt:       importedAt.Format("2006-01-02T15:04:05.000000Z"),
				TimeRung:         emit.TimeRungSelfAttested,
			},
		},
		Payload: body,
	}
	if effect.Status != emit.EffectPlanned {
		effect.EffectAttestation = emit.AttestationRuntimeClaimed
	}
	if a.Outcome == atifFinished || a.Outcome == atifErrored {
		if effect.ResponseDigest, err = emit.DigestJSON(json.RawMessage(result)); err != nil {
			return Request{}, err
		}
		req.Artifacts = []artifact.Artifact{{Name: atifOutcomeArtifact, Binding: artifact.EffectResponseDigest, State: artifact.Present, Content: result}}
	}
	return req, nil
}

// atifClaim is what a record of an action says that the file says too.
type atifClaim struct {
	inputDigest, assertedAt string    // inputDigest: of the payload, as the record signs it
	effect                  [4]string // type, status, attestation, response digest
}

// checkATIF compares a file with the records in the log that cite it.
func checkATIF(c *cobra.Command, p Profile, path string) (err error) {
	doc, err := readATIF(path, true)
	if err != nil {
		return err
	}
	t, err := OpenTarget(c.Context(), p, UseRead)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.Close()) }()
	want, earlier := map[string]atifClaim{}, map[string]atifClaim{}
	imp := atifImport{doc: doc}
	seen := map[string]bool{}
	for _, a := range doc.Actions {
		req, err := imp.request(a, time.Time{})
		if err != nil {
			return err
		}
		e := req.Capsule.Effect
		inputDigest, err := emit.DigestJSON(req.Payload)
		if err != nil {
			return err
		}
		want[atifActionID(doc, a)] = atifClaim{inputDigest: inputDigest, assertedAt: a.AssertedAt,
			effect: [4]string{e.Type, string(e.Status), string(e.EffectAttestation), e.ResponseDigest}}
		before := want[atifActionID(doc, a)]
		before.effect[0] = atifEffectType(a.Tool)
		body, err := json.Marshal(atifEarlier(doc, a))
		if err != nil {
			return err
		}
		if before.inputDigest, err = emit.DigestJSON(json.RawMessage(body)); err != nil {
			return err
		}
		earlier[atifActionID(doc, a)] = before
	}
	report := atifCheckReport{FileSHA256: doc.SHA256}
	imported, differ, lost := 0, "", ""
	err = atifEntries(c.Context(), targetCheckLog{t}, func(id string, rec artifact.Record, payload func() atifObject) bool {
		capsule, err := emit.DecodePayload(rec.Capsule)
		if err != nil {
			differ = id
			return true
		}
		mode, _ := capsule["provenance_mode"].(map[string]any)
		ref, _ := mode["source_ref"].(map[string]any)
		if ref["type"] != atifSourceType {
			return false
		}
		imported++
		if ref["digest"] != doc.SHA256 {
			return false
		}
		report.RecordsChecked++
		actionID, _ := capsule["action_id"].(string)
		effect, _ := capsule["effect"].(map[string]any)
		signed := atifClaim{}
		signed.assertedAt, _ = mode["source_asserted_at"].(string)
		for i, name := range []string{"type", "status", "effect_attestation", "response_digest"} {
			signed.effect[i], _ = effect[name].(string)
		}
		attestation, _ := capsule["model_attestation"].(map[string]any)
		compute, _ := attestation["compute_attestation"].(map[string]any)
		signed.inputDigest, _ = compute["agent_input_digest"].(string)
		expected, known := want[actionID]
		seen[actionID] = true
		// The signed digest stands for the payload once it is purged, not
		// when it is absent for any other reason.
		if payload == nil {
			if !payloadPurged(rec) {
				lost = id
				return true
			}
			report.PayloadsPurged++
		}
		if !known || (signed != expected && signed != earlier[actionID]) {
			differ = id
			return true
		}
		return false
	})
	if err != nil {
		return err
	}
	if differ != "" {
		return InputError("record " + differ + " does not say what the file says")
	}
	if lost != "" {
		return InputError("record " + lost + " has no readable payload, and it was not purged")
	}
	if report.RecordsChecked == 0 {
		return InputError(fmt.Sprintf("no record in this log cites these exact bytes (SHA-256 %s); it holds %d records imported from other ATIF files. Either this file has changed since it was imported, or the import recorded nothing from it because its actions were skipped or already recorded", doc.SHA256, imported))
	}
	report.ActionsWithoutRecord = len(doc.Actions) - len(seen)
	return Output(c, report)
}

func payloadPurged(rec artifact.Record) bool {
	return slices.ContainsFunc(rec.Artifacts, func(a artifact.Artifact) bool { return a.Name == "payload" && a.State == artifact.Purged })
}

func textDigest(s string) string {
	b, _ := json.Marshal(s)
	return hookDigest(b)
}
