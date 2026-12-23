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
		if _, twice := held.byID[record.RecordID]; twice {
			return fmt.Errorf("%w: records.jsonl line %d stores record %s twice", ErrCorrupt, line, record.RecordID)
		}
		held.byID[record.RecordID] = r
		return nil
	})
	if err != nil {
		return err
	}
	if err := readJournal(filepath.Join(dir, "checkpoints.jsonl"), func(c Checkpoint) error {
		held.checkpoints = append(held.checkpoints, c)
		return nil
	}); err != nil {
		return err
	}
	cfg.Store, cfg.Substrate = held, readOnlySubstrate{cfg.Substrate}
	cfg.Operational, cfg.Discovery, cfg.Authenticated = nil, nil, nil
	book, err := Open(ctx, cfg)
	if err != nil {
		return err
	}
	// Only the index Open made is released: the substrate and originals are
	// the caller's.
	defer func() { result = errors.Join(result, book.operational.Release()) }()
	if cfg.Originals == nil {
		return nil
	}
	for _, record := range book.logLocked() {
		id := record.RecordID
		if _, err := cfg.Originals.Get(ctx, id); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			return fmt.Errorf("original of record %d (%s): %w", record.Seq, id, err)
		}
		// A payload the book says it holds must be there; one erased or
		// withheld by a recorded decision need not.
		for _, digest := range record.Header.PayloadCommitments {
			var erased *UnavailableError
			if _, err := book.ResolvePayload(ctx, id, digest); err != nil && !errors.As(err, &erased) {
				return fmt.Errorf("original of record %d (%s): %w", record.Seq, id, err)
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

// readOnlySubstrate refuses the append with which Open commits a record that
// was stored and not logged.
type readOnlySubstrate struct{ Substrate }

func (s readOnlySubstrate) Append(_ context.Context, recordID string, _ time.Time) (uint64, error) {
	return 0, fmt.Errorf("%w: stored record %s is not in the log: the next write appends it", ErrCorrupt, recordID)
}
