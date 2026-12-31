// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// The record time vectors (evidencebook#461, docs/design/461-shelf-facts.md
// §2.6): RecordTimePhase runs on the scripted shelf after MigratePhase, and
// RecordTimeJSON is the phase with each step's outcome
// (testdata/shelf/record-time.json); the shelf's dump afterwards is
// after-record-time.json. An implementation agrees when it runs the steps on
// its own shelf after the migrate phase, gets every step's expect, and dumps
// the same bytes. Each witness step carries its receipt, so no
// implementation needs to mint one.

// UnnamedWitnessURL is a witness no record time step names beside the
// script's own: naming only it gives no time.
const UnnamedWitnessURL = "https://unnamed-witness.test"

// RecordTimeStream is the random stream of RecordTimePhase.
const RecordTimeStream = "evidencebook shelf vectors/record-time"

// RecordTimeExpect is the expected outcome of a witness, record_time or handover step.
type RecordTimeExpect struct {
	Error     string          `json:"error,omitempty"`
	State     string          `json:"state,omitempty"`
	Tick      *uint64         `json:"tick,omitempty"`
	Time      json.RawMessage `json:"time,omitempty"`
	Witnessed *bool           `json:"witnessed,omitempty"`
}

// RecordTimeStep is one step of the record time phase: "open", "release", "append"
// and "stamp" as Step; "witness" reports Receipt for the newest finished tick;
// "record_time" calls Shelf.RecordTime; "handover" verifies the newest handover.
type RecordTimeStep struct {
	Op        string                `json:"op"`
	Stream    string                `json:"stream,omitempty"`
	At        int64                 `json:"at,omitempty"`
	Book      string                `json:"book,omitempty"`
	BookID    string                `json:"book_id,omitempty"`
	Subject   string                `json:"subject,omitempty"`
	Payload   string                `json:"payload,omitempty"`
	Position  uint64                `json:"position,omitempty"`
	Witnesses []string              `json:"witnesses,omitempty"`
	IAT       int64                 `json:"-"`
	Receipt   *store.WitnessReceipt `json:"receipt,omitempty"`
	Expect    *RecordTimeExpect     `json:"expect,omitempty"`
}

// RecordTimePhase is the phase before its outcomes (positions are the book
// log's, from 1: deal/a holds 17 after MigratePhase and 20 after its append
// here, the journal 6): a record covered only by
// a receipt with no registration time; a new stamp witnessed with a time,
// which gives every record its checkpoint covers that time; a witness not
// named; a position no fact covers; position 0; the journal; the same
// witness again with an earlier time (kept) and with no time (ignored); and
// the handover, witnessed once its anchor's receipt has a time. Witness
// steps' IAT is seconds after Start, 0 for no registration time.
var RecordTimePhase = []RecordTimeStep{
	{Op: "open", Stream: RecordTimeStream, At: 14400},
	{Op: "record_time", Book: "deal/a", Position: 17, Witnesses: []string{WitnessURL}},
	{Op: "record_time", Book: store.JournalLogID, Position: 1, Witnesses: []string{WitnessURL}},
	{Op: "handover"},
	{Op: "append", Book: "deal/a", Subject: "a", Payload: "a8"},
	{Op: "stamp", At: 14460},
	{Op: "witness", IAT: 14520},
	{Op: "record_time", Book: "deal/a", Position: 20, Witnesses: []string{WitnessURL}},
	{Op: "record_time", Book: "deal/a", Position: 17, Witnesses: []string{UnnamedWitnessURL, WitnessURL}},
	{Op: "record_time", Book: "deal/a", Position: 20, Witnesses: []string{UnnamedWitnessURL}},
	{Op: "record_time", Book: "deal/a", Position: 21, Witnesses: []string{WitnessURL}},
	{Op: "record_time", Book: "deal/a", Position: 0, Witnesses: []string{WitnessURL}},
	{Op: "record_time", Book: store.JournalLogID, Position: 6, Witnesses: []string{WitnessURL}},
	{Op: "witness", IAT: 14490},
	{Op: "record_time", Book: "deal/a", Position: 20, Witnesses: []string{WitnessURL}},
	{Op: "witness"},
	{Op: "record_time", Book: "deal/a", Position: 20, Witnesses: []string{WitnessURL}},
	{Op: "handover"},
	{Op: "release"},
}

// RecordTimeJSON runs RecordTimePhase on dir/shelf.db (after MigratePhase)
// and returns the vector: the phase with each step's receipt and outcome.
func RecordTimeJSON(ctx context.Context, dir string) ([]byte, error) {
	steps := slices.Clone(RecordTimePhase)
	if err := runSteps(ctx, filepath.Join(dir, FileName), "record time step", "the phase left the shelf open", len(steps),
		func(i int) (string, string, int64, bool) { return steps[i].Op, steps[i].Stream, steps[i].At, false },
		func(i int, e *env, _ time.Time) error {
			step := &steps[i]
			switch step.Op {
			case "append":
				return e.append(ctx, step.Book, observation(step.Subject, step.Payload))
			case "stamp":
				at := Start.Add(time.Duration(step.At) * time.Second)
				e.clock.set(at)
				_, err := e.cadence.Stamp(ctx, at)
				return err
			case "witness":
				tick, ok, err := e.cadence.Last(ctx)
				if err != nil || !ok {
					return errors.Join(err, errors.New("no tick to witness"))
				}
				var iat time.Time
				if step.IAT != 0 {
					iat = Start.Add(time.Duration(step.IAT) * time.Second)
				}
				receipt, err := MintReceiptAt(tick.Checkpoint, iat)
				if err != nil {
					return err
				}
				check, err := e.cadence.Witnessed(ctx, tick.N, receipt)
				if err != nil {
					return err
				}
				step.Receipt, step.Expect = &receipt, &RecordTimeExpect{State: check.State, Tick: &tick.N}
			case "record_time":
				if err := e.db.QueryRowContext(ctx, `SELECT book_id FROM shelf_entries WHERE log_id = ? ORDER BY entry_seq LIMIT 1`, step.Book).Scan(&step.BookID); err != nil {
					return fmt.Errorf("the book id of %s: %w", step.Book, err)
				}
				t, ok, err := e.shelf.RecordTime(ctx, step.BookID, step.Position, step.Witnesses)
				switch {
				case errors.Is(err, store.ErrInvalid):
					step.Expect = &RecordTimeExpect{Error: "invalid"}
				case err != nil:
					return err
				case ok:
					step.Expect = &RecordTimeExpect{Time: json.RawMessage(fmt.Sprintf("%q", t.Format(time.RFC3339)))}
				default:
					step.Expect = &RecordTimeExpect{Time: json.RawMessage("null")}
				}
			case "handover":
				h, err := e.cadence.Handover(ctx, 0)
				if err != nil {
					return err
				}
				directory, err := Directory()
				if err != nil {
					return err
				}
				result, err := store.VerifyHandover(h, publicKeyHex(CheckpointKey), directory)
				if err != nil {
					return err
				}
				step.Expect = &RecordTimeExpect{Witnessed: &result.Witnessed}
			default:
				return fmt.Errorf("unknown step %q", step.Op)
			}
			return nil
		},
	); err != nil {
		return nil, err
	}
	return marshal(map[string]any{
		"description": "The record time vectors of evidencebook#461 (docs/design/461-shelf-facts.md §2.6), written by internal/shelfscript (EB_WRITE_SHELF_VECTORS=1 go test ./internal/shelfscript). Run the steps on the scripted shelf after migrate_phase (script.json); every step's expect must match, and the dump afterwards is after-record-time.json. A witness step reports its receipt for the newest finished tick; a record_time step calls RecordTime(book_id, position, witnesses), witnesses being receipt URLs; a handover step hands the shelf over at its newest stamp and verifies it.",
		"steps":       steps,
	})
}
