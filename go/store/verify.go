// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
)

// Verify makes the check Open makes of a book opened without a derived
// index, over every record and log position, and changes nothing. cfg.Store
// is replaced by the journals in dir, read only, and cfg.Substrate must be a
// log opened without an index (OpenCLL). The error names the first record or
// position that fails: a torn final line and a stored record the log does not
// hold are failures, not repaired.
//
// When cfg.Originals is set, each original it holds for a record is read, and
// so checked.
func Verify(ctx context.Context, dir string, cfg Config) (result error) {
	if isIndexed(cfg.Originals) {
		return fmt.Errorf("%w: Verify changes nothing: open the originals without an index", ErrInvalid)
	}
	if log, ok := cfg.Substrate.(*CLLSubstrate); ok {
		if _, indexed := log.log.(*jsonl.Indexed); indexed {
			return fmt.Errorf("%w: Verify changes nothing: open the log without an index", ErrInvalid)
		}
	}
	held := &readOnlyStore{byID: map[string]StoredRecord{}}
	line := 0
	err := readJournal(filepath.Join(dir, "records.jsonl"), func(r StoredRecord) error {
		line++
		record, err := decodeStored(r)
		if err != nil {
			return fmt.Errorf("records.jsonl line %d, record %d (%s): %w", line, r.Seq, r.RecordID, err)
		}
		if r.Seq != uint64(line) || record.Header.BookID != cfg.BookID {
			return fmt.Errorf("%w: records.jsonl line %d holds record %s of book %q at seq %d", ErrCorrupt, line, record.RecordID, record.Header.BookID, r.Seq)
		}
		if err := refuseLegacySubjectRoot(record); err != nil {
			return err
		}
		if _, twice := held.byID[record.RecordID]; twice {
			return fmt.Errorf("%w: records.jsonl line %d stores record %s twice", ErrCorrupt, line, record.RecordID)
		}
		held.byID[record.RecordID] = r
		return nil
	})
	if err != nil {
		// A log position before the bad line is the first failure.
		if earlier := held.matchesLog(ctx, cfg.Substrate); earlier != nil {
			return earlier
		}
		return err
	}
	if err := readJournal(filepath.Join(dir, "checkpoints.jsonl"), func(c Checkpoint) error {
		held.checkpoints = append(held.checkpoints, c)
		return nil
	}); err != nil {
		return err
	}
	cfg.Store, cfg.Substrate = held, readOnlySubstrate{cfg.Substrate}
	cfg.Discovery, cfg.Authenticated = nil, nil
	operational, err := OpenSQLiteIndex("")
	if err != nil {
		return err
	}
	// Only the index made here is released: the substrate and originals are
	// the caller's.
	defer func() { result = errors.Join(result, operational.Release()) }()
	cfg.Operational = operational
	book, err := Open(ctx, cfg)
	if err != nil {
		return err
	}
	if cfg.Originals == nil {
		return nil
	}
	return verifyOriginals(ctx, book.logLocked(), cfg.Originals)
}

// verifyOriginals reads each record's original and requires what the record's
// commitments say the book holds: nothing a lifecycle record withheld or
// deleted.
func verifyOriginals(ctx context.Context, log []Record, originals ArtifactStore) error {
	// A lifecycle record counts only for a record before it, as when read.
	state, seen := map[string]RetentionState{}, map[string]bool{}
	var lifecycle []Record
	for _, record := range log {
		seen[record.RecordID] = true
		if record.Header.RecordType != RecordTypeLifecycle {
			continue
		}
		var statement LifecycleStatement
		if err := json.Unmarshal(record.Header.Statement, &statement); err != nil {
			return fmt.Errorf("%w: lifecycle record %s: %v", ErrCorrupt, record.RecordID, err)
		}
		earlier := record
		earlier.Header.Links = slices.DeleteFunc(slices.Clone(record.Header.Links), func(l Link) bool { return !seen[l.Target] })
		lifecycle = append(lifecycle, earlier)
		for _, cited := range earlier.Header.LinksTo(Cites) {
			state[cited] = statement.RetentionState
		}
	}
	_, erased, err := legacyDeletions(lifecycle)
	if err != nil {
		return err
	}
	for _, record := range log {
		h := record.Header
		held, err := originals.Get(ctx, record.RecordID)
		absent := errors.Is(err, artifact.ErrNotFound)
		if err != nil && !absent {
			return fmt.Errorf("original of record %d (%s): %w", record.Seq, record.RecordID, err)
		}
		current, changed := state[record.RecordID]
		if !changed {
			current = h.RetentionState
		}
		if current == Withheld || current == Deleted || len(h.PayloadCommitments)+len(h.FieldCommitments) == 0 {
			continue
		}
		missing := func(what string) error {
			return fmt.Errorf("%w: record %d (%s) is %s but the artifact store does not hold %s", ErrCorrupt, record.Seq, record.RecordID, current, what)
		}
		if absent {
			return missing("its originals")
		}
		for _, digest := range h.PayloadCommitments {
			if _, _, present := originalBytes(held, digest); !present && !erased[record.RecordID][digest] {
				return missing("payload " + digest)
			}
		}
		for field, commitment := range h.FieldCommitments {
			i := slices.IndexFunc(held.Artifacts, func(a artifact.Artifact) bool {
				return a.Name == openingPrefix+field && a.State == artifact.Present
			})
			if i < 0 {
				return missing("the opening of field " + field)
			}
			if _, err := openingFrom(held.Artifacts[i], commitment); err != nil {
				return fmt.Errorf("record %d (%s): %w", record.Seq, record.RecordID, err)
			}
		}
	}
	return nil
}

// readJournal reads a journal as openJournal does, refusing a torn final line
// instead of truncating it.
func readJournal[T StoredRecord | Checkpoint](path string, apply func(T) error) (result error) {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	reader := bufio.NewReader(file)
	for n := 1; ; n++ {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				return fmt.Errorf("%w: %s line %d is torn: the next write drops it", ErrCorrupt, filepath.Base(path), n)
			}
			return nil
		}
		if err != nil {
			return err
		}
		var value T
		if err := json.Unmarshal(line, &value); err != nil {
			return fmt.Errorf("%w: %s line %d: %v", ErrCorrupt, filepath.Base(path), n, err)
		}
		if err := apply(value); err != nil {
			return err
		}
	}
}

type readOnlyStore struct {
	byID        map[string]StoredRecord
	checkpoints []Checkpoint
}

var errReadOnly = errors.New("the store is open for verification only")

func (s *readOnlyStore) PutRecord(context.Context, StoredRecord) error   { return errReadOnly }
func (s *readOnlyStore) PutCheckpoint(context.Context, Checkpoint) error { return errReadOnly }
func (s *readOnlyStore) Release() error                                  { return nil }
func (s *readOnlyStore) Records(context.Context) ([]StoredRecord, error) {
	return sortedRecords(s.byID), nil
}
func (s *readOnlyStore) Checkpoints(context.Context) ([]Checkpoint, error) {
	return s.checkpoints, nil
}
func (s *readOnlyStore) GetRecord(_ context.Context, id string) (StoredRecord, error) {
	if r, ok := s.byID[id]; ok {
		return r, nil
	}
	return StoredRecord{}, fmt.Errorf("%w: record %s", ErrNotFound, id)
}

// matchesLog compares the log with the records read so far.
func (s *readOnlyStore) matchesLog(ctx context.Context, log Substrate) error {
	records := sortedRecords(s.byID)
	for after := uint64(0); after < uint64(len(records)); {
		entries, err := log.Entries(ctx, after, 0)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return fmt.Errorf("%w: stored record %s is not in the log", ErrCorrupt, records[after].RecordID)
		}
		for _, entry := range entries {
			if entry.Seq > uint64(len(records)) {
				return nil
			}
			if records[entry.Seq-1].RecordID != entry.RecordID {
				return fmt.Errorf("%w: substrate seq %d is not stored record %s", ErrCorrupt, entry.Seq, records[entry.Seq-1].RecordID)
			}
			after = entry.Seq
		}
	}
	return nil
}

// readOnlySubstrate refuses the append with which Open commits a record that
// was stored and not logged.
type readOnlySubstrate struct{ Substrate }

func (s readOnlySubstrate) Append(_ context.Context, recordID string, _ time.Time) (uint64, error) {
	return 0, fmt.Errorf("%w: stored record %s is not in the log: the next write appends it", ErrCorrupt, recordID)
}
