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
func Verify(ctx context.Context, dir string, cfg Config) error {
	records, checkpoints := map[string]StoredRecord{}, []Checkpoint{}
	if err := readJournal(filepath.Join(dir, "records.jsonl"), func(r StoredRecord) { records[r.RecordID] = r }); err != nil {
		return err
	}
	if err := readJournal(filepath.Join(dir, "checkpoints.jsonl"), func(c Checkpoint) { checkpoints = append(checkpoints, c) }); err != nil {
		return err
	}
	held := readOnlyStore{records: sortedRecords(records), checkpoints: checkpoints}
	cfg.Store, cfg.Substrate = held, readOnlySubstrate{cfg.Substrate}
	cfg.Operational, cfg.Discovery, cfg.Authenticated = nil, nil, nil
	// The book is not released: the substrate and originals are the caller's.
	if _, err := Open(ctx, cfg); err != nil {
		return err
	}
	if cfg.Originals == nil {
		return nil
	}
	for _, record := range held.records {
		if _, err := cfg.Originals.Get(ctx, record.RecordID); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			return fmt.Errorf("original of record %d (%s): %w", record.Seq, record.RecordID, err)
		}
	}
	return nil
}

// readJournal reads a journal as openJournal does, refusing a torn final line
// instead of truncating it.
func readJournal[T StoredRecord | Checkpoint](path string, apply func(T)) (result error) {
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
		apply(value)
	}
}

type readOnlyStore struct {
	records     []StoredRecord
	checkpoints []Checkpoint
}

var errReadOnly = errors.New("the store is open for verification only")

func (s readOnlyStore) PutRecord(context.Context, StoredRecord) error   { return errReadOnly }
func (s readOnlyStore) PutCheckpoint(context.Context, Checkpoint) error { return errReadOnly }
func (s readOnlyStore) Records(context.Context) ([]StoredRecord, error) { return s.records, nil }
func (s readOnlyStore) Checkpoints(context.Context) ([]Checkpoint, error) {
	return s.checkpoints, nil
}
func (s readOnlyStore) Release() error { return nil }
func (s readOnlyStore) GetRecord(_ context.Context, id string) (StoredRecord, error) {
	for _, r := range s.records {
		if r.RecordID == id {
			return r, nil
		}
	}
	return StoredRecord{}, fmt.Errorf("%w: record %s", ErrNotFound, id)
}

// readOnlySubstrate refuses the append with which Open commits a record that
// was stored and not logged.
type readOnlySubstrate struct{ Substrate }

func (s readOnlySubstrate) Append(_ context.Context, recordID string, _ time.Time) (uint64, error) {
	return 0, fmt.Errorf("%w: stored record %s is not in the log: the next write appends it", ErrCorrupt, recordID)
}
