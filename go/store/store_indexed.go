// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sync"
)

// openIndexName is the derived index beside an IndexedFileStore's journals.
// Deleting it, with no handle open, costs one full recovery.
const openIndexName = "open-index.db"

// openIndexVersion is the index's layout: one of another version is rebuilt.
const openIndexVersion = 3

const openIndexSchema = `
CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL);
CREATE TABLE journals (name TEXT PRIMARY KEY, covered INTEGER NOT NULL, last_offset INTEGER NOT NULL, last_digest BLOB NOT NULL);
CREATE TABLE positions (record_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL);
CREATE INDEX positions_seq ON positions(seq);
CREATE TABLE checkpoint_ids (id TEXT PRIMARY KEY);
CREATE TABLE book (id INTEGER PRIMARY KEY CHECK (id = 1), book_id TEXT NOT NULL, size INTEGER NOT NULL, last_id TEXT NOT NULL);
CREATE TABLE subjects (root_id TEXT PRIMARY KEY, is_log INTEGER NOT NULL, close_id TEXT NOT NULL);
CREATE INDEX subjects_log ON subjects(is_log);`

// IndexedFileStore is FileStore opened through a derived index, so that
// opening it, adding a record and reading one by id do not cost in proportion
// to its length. The journals are FileStore's, unchanged, and stay the only
// source of truth.
//
// The index is trusted only while each journal has the length the index
// covers and still ends in the line it covers last; otherwise it is rebuilt
// from the journals, and the book opened on it recovers in full. Earlier lines
// are not re-read at open: each record is checked when it is read, and
// VerifyFileStore checks them all. The index has the directory's trust and is
// not authenticated.
//
// A book opened on it (Open) with the default indexes reads only what a write
// or a lookup needs, and loads and verifies its whole history the first time
// an answer is made from it.
type IndexedFileStore struct {
	mu          sync.Mutex
	records     *os.File
	checkpoints *os.File
	db          *sql.DB
	end         int64
	cpEnd       int64
	// broken is set when a line was written and not indexed: the handle then
	// refuses everything, and the next open rebuilds the index.
	broken error
}

var _ Store = (*IndexedFileStore)(nil)

// OpenIndexedFileStore is OpenFileStore through an index. Like it, it creates
// an absent store and truncates a torn final line.
func OpenIndexedFileStore(dir string) (*IndexedFileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &IndexedFileStore{}
	var err error
	if s.records, err = os.OpenFile(filepath.Join(dir, "records.jsonl"), os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, err
	}
	if s.checkpoints, err = os.OpenFile(filepath.Join(dir, "checkpoints.jsonl"), os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, errors.Join(err, s.records.Close())
	}
	path := filepath.Join(dir, openIndexName)
	if s.load(path) {
		return s, nil
	}
	if err := s.rebuild(path); err != nil {
		return nil, errors.Join(err, s.Release())
	}
	return s, nil
}

func openIndexDB(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// A lost index write is found at the next open, so it need not be synced.
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: "_pragma=synchronous(NORMAL)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// load adopts an index that still covers exactly both journals.
func (s *IndexedFileStore) load(path string) bool {
	if _, err := os.Stat(path); err != nil {
		return false
	}
	db, err := openIndexDB(path)
	if err != nil {
		return false
	}
	var version int
	if err := db.QueryRow("SELECT version FROM meta WHERE id=1").Scan(&version); err != nil || version != openIndexVersion {
		_ = db.Close()
		return false
	}
	records, ok := covers(db, "records", s.records)
	checkpoints, cpOK := covers(db, "checkpoints", s.checkpoints)
	if !ok || !cpOK {
		_ = db.Close()
		return false
	}
	s.db, s.end, s.cpEnd = db, records, checkpoints
	return true
}

// covers reports whether the journal is exactly the length the index covers
// and still ends in the line the index covers last.
func covers(db *sql.DB, name string, file *os.File) (int64, bool) {
	var covered, lastOffset int64
	var digest []byte
	if err := db.QueryRow("SELECT covered,last_offset,last_digest FROM journals WHERE name=?", name).Scan(&covered, &lastOffset, &digest); err != nil {
		return 0, false
	}
	info, err := file.Stat()
	if err != nil || info.Size() != covered || lastOffset < 0 || lastOffset > covered {
		return 0, false
	}
	line := make([]byte, covered-lastOffset)
	if _, err := file.ReadAt(line, lastOffset); err != nil {
		return 0, false
	}
	sum := sha256.Sum256(line)
	return covered, bytes.Equal(sum[:], digest) && (covered == 0 || line[len(line)-1] == '\n')
}

func cover(tx *sql.Tx, name string, offset int64, line []byte) error {
	sum := sha256.Sum256(line)
	_, err := tx.Exec("INSERT OR REPLACE INTO journals VALUES (?,?,?,?)", name, offset+int64(len(line)), offset, sum[:])
	return err
}

// scanJournal calls apply with every complete line and its offset, truncates a
// torn final line and returns the length kept and the last line.
func scanJournal(file *os.File, apply func(line []byte, offset int64) error) (end, lastOffset int64, last []byte, err error) {
	reader := bufio.NewReader(io.NewSectionReader(file, 0, 1<<62))
	for {
		line, readErr := reader.ReadBytes('\n')
		if errors.Is(readErr, io.EOF) {
			if len(line) > 0 {
				err = file.Truncate(end)
			}
			return end, lastOffset, last, err
		}
		if readErr != nil {
			return 0, 0, nil, readErr
		}
		if err := apply(line, end); err != nil {
			return 0, 0, nil, fmt.Errorf("%w: %s at offset %d: %v", ErrCorrupt, filepath.Base(file.Name()), end, err)
		}
		lastOffset, last = end, line
		end += int64(len(line))
	}
}

// rebuild writes a new index from the journals. It holds no book state, so the
// next book recovers in full.
func (s *IndexedFileStore) rebuild(path string) (result error) {
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if s.db, err = openIndexDB(path); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The version is written last, so an interrupted rebuild is not adopted.
	if _, err := tx.Exec(openIndexSchema + sqliteSchema); err != nil {
		return err
	}
	end, lastOffset, last, err := scanJournal(s.records, func(line []byte, offset int64) error {
		var record StoredRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT OR REPLACE INTO positions VALUES (?,?,?,?)", record.RecordID, int64(record.Seq), offset, len(line))
		return err
	})
	if err != nil {
		return err
	}
	if err := cover(tx, "records", lastOffset, last); err != nil {
		return err
	}
	s.end = end
	end, lastOffset, last, err = scanJournal(s.checkpoints, func(line []byte, _ int64) error {
		var cp Checkpoint
		if err := json.Unmarshal(line, &cp); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT OR IGNORE INTO checkpoint_ids VALUES (?)", checkpointKey(cp))
		return err
	})
	if err != nil {
		return err
	}
	if err := cover(tx, "checkpoints", lastOffset, last); err != nil {
		return err
	}
	s.cpEnd = end
	if _, err := tx.Exec("INSERT INTO meta VALUES (1,?)", openIndexVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// appendIndexed appends value's line at end, synced, then indexes it.
func (s *IndexedFileStore) appendIndexed(file *os.File, name string, end *int64, value any, index func(*sql.Tx, int64, int) error) error {
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := file.WriteAt(line, *end); err != nil {
		return errors.Join(err, file.Truncate(*end))
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Truncate(*end))
	}
	offset := *end
	*end += int64(len(line))
	indexLine := func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if err := errors.Join(index(tx, offset, len(line)), cover(tx, name, offset, line)); err != nil {
			return errors.Join(err, tx.Rollback())
		}
		return tx.Commit()
	}
	behind := "the open index of " + name + " is behind its journal, reopen the store"
	// Kept if indexLine panics: the line is written and not indexed.
	s.broken = errors.New(behind)
	if err := indexLine(); err != nil {
		s.broken = fmt.Errorf("%s: %w", behind, err)
		return s.broken
	}
	s.broken = nil
	return nil
}

// PutRecord implements Store. A failure to index a written line is returned;
// the index then no longer covers the journal and the next open rebuilds it.
func (s *IndexedFileStore) PutRecord(ctx context.Context, record StoredRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	existing, err := s.read(record.RecordID)
	if err == nil {
		if existing.Seq != record.Seq || !bytes.Equal(existing.Capsule, record.Capsule) {
			return fmt.Errorf("%w: record %s already stored with different content", ErrCorrupt, record.RecordID)
		}
		return nil
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	return s.appendIndexed(s.records, "records", &s.end, record, func(tx *sql.Tx, offset int64, length int) error {
		_, err := tx.Exec("INSERT INTO positions VALUES (?,?,?,?)", record.RecordID, int64(record.Seq), offset, length)
		return err
	})
}

// read reads one record's line. The line must be the record the index names.
func (s *IndexedFileStore) read(recordID string) (StoredRecord, error) {
	if s.broken != nil {
		return StoredRecord{}, s.broken
	}
	var seq uint64
	var offset int64
	var length int
	err := s.db.QueryRow("SELECT seq,offset,length FROM positions WHERE record_id=?", recordID).Scan(&seq, &offset, &length)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredRecord{}, fmt.Errorf("%w: record %s", ErrNotFound, recordID)
	}
	if err != nil {
		return StoredRecord{}, err
	}
	if length <= 0 || offset < 0 || offset+int64(length) > s.end {
		return StoredRecord{}, fmt.Errorf("%w: record %s is indexed outside the journal", ErrCorrupt, recordID)
	}
	line := make([]byte, length)
	if _, err := s.records.ReadAt(line, offset); err != nil {
		return StoredRecord{}, err
	}
	var record StoredRecord
	if err := json.Unmarshal(line, &record); err != nil || record.RecordID != recordID || record.Seq != seq {
		return StoredRecord{}, fmt.Errorf("%w: records.jsonl at offset %d is not record %s", ErrCorrupt, offset, recordID)
	}
	return record, nil
}

// GetRecord implements Store.
func (s *IndexedFileStore) GetRecord(_ context.Context, recordID string) (StoredRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(recordID)
}

// Records implements Store. It reads the whole journal.
func (s *IndexedFileStore) Records(context.Context) ([]StoredRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byID := map[string]StoredRecord{}
	if err := readLines(s.records, s.end, func(record StoredRecord) { byID[record.RecordID] = record }); err != nil {
		return nil, err
	}
	return sortedRecords(byID), nil
}

func readLines[T StoredRecord | Checkpoint](file *os.File, end int64, apply func(T)) error {
	reader := bufio.NewReader(io.NewSectionReader(file, 0, end))
	for offset := int64(0); ; {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var value T
		if err := json.Unmarshal(line, &value); err != nil {
			return fmt.Errorf("%w: %s at offset %d: %v", ErrCorrupt, filepath.Base(file.Name()), offset, err)
		}
		apply(value)
		offset += int64(len(line))
	}
}

// PutCheckpoint implements Store.
func (s *IndexedFileStore) PutCheckpoint(ctx context.Context, cp Checkpoint) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	var held string
	err := s.db.QueryRow("SELECT id FROM checkpoint_ids WHERE id=?", checkpointKey(cp)).Scan(&held)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return s.appendIndexed(s.checkpoints, "checkpoints", &s.cpEnd, cp, func(tx *sql.Tx, _ int64, _ int) error {
		_, err := tx.Exec("INSERT INTO checkpoint_ids VALUES (?)", checkpointKey(cp))
		return err
	})
}

// Checkpoints implements Store. It reads the whole journal.
func (s *IndexedFileStore) Checkpoints(context.Context) ([]Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Checkpoint
	err := readLines(s.checkpoints, s.cpEnd, func(cp Checkpoint) { out = append(out, cp) })
	return out, err
}

// Release implements Store.
func (s *IndexedFileStore) Release() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	return errors.Join(err, s.records.Close(), s.checkpoints.Close())
}
