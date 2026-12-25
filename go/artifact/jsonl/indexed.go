// SPDX-License-Identifier: Apache-2.0

package jsonl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	_ "modernc.org/sqlite" // the derived index
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY CHECK (id = 1), covered INTEGER NOT NULL, last_offset INTEGER NOT NULL, last_digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS lines (capsule_id TEXT PRIMARY KEY, offset INTEGER NOT NULL, length INTEGER NOT NULL);`

// NewIndexed is New through a derived index at indexPath, so that opening the
// store and reading or writing one record do not cost in proportion to the
// file's length.
//
// The file is first read at the first Get or Put, not by NewIndexed, so a
// caller that serializes writers holds its lock by then.
//
// The index is used while the file still holds, where it was, the last line
// the index covers; lines appended after it are scanned in. Otherwise the
// index is rebuilt from the file. Earlier lines are not re-read at open: Get
// checks each record it returns. The index is not authenticated and may be
// deleted. Purge, InitIndex and Reindex read the whole file, as ever.
func NewIndexed(path, indexPath, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	// Checked and opened under one spelling.
	// Both are fixed here, so that a later change of directory cannot make
	// them one file.
	path, indexPath = resolvePath(path), resolvePath(indexPath)
	// SQLite creates and deletes files of these names beside its database.
	if slices.ContainsFunc([]string{"", "-journal", "-wal", "-shm"}, func(suffix string) bool { return sameFile(path, indexPath+suffix) }) {
		return nil, fmt.Errorf("%w: the index path is the store's file", artifact.ErrInvalid)
	}
	// SQLite follows a link and names its own files after the target.
	if info, err := os.Lstat(indexPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: the index path is a symbolic link", artifact.ErrInvalid)
	}
	return &Store{path: path, indexPath: indexPath, config: config, index: make(map[string]indexEntry), partial: true}, nil
}

// resolvePath is path as the file system reads it: absolute, with the links of
// its directory followed and no trailing separator. ".." is not removed by
// name, which would leave a linked directory the wrong way.
func resolvePath(path string) string {
	if !filepath.IsAbs(path) {
		if wd, err := os.Getwd(); err == nil {
			path = wd + string(os.PathSeparator) + path
		}
	}
	dir, name := filepath.Split(strings.TrimRight(path, string(os.PathSeparator)))
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolved, name)
	}
	return path
}

// sameFile reports whether two paths name one file, or would once created.
func sameFile(a, b string) bool {
	if resolvePath(a) == resolvePath(b) {
		return true
	}
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	return errX == nil && errY == nil && os.SameFile(x, y)
}

// Indexed reports whether the store is NewIndexed's, which writes its index
// when it reads.
func (s *Store) Indexed() bool { return s.indexPath != "" }

// withIndex runs f in one transaction on the index. The index is derived data
// rebuilt from s.path: Put and Purge sync s.path before updating or replacing
// the index (on a reopened store, the first lookup in entryLocked scans new
// lines and looks up the ID in one transaction before any sync of s.path).
// During scanning, coveredBy checks the file size and the SHA-256 of the last
// covered line against s.path, rebuilding when the index is missing, the file
// shrank or rewrote that tail, or scanning fails (a SQLite error from
// entryLocked's lookup query after a clean scan is returned as-is, with no
// rebuild). Get still verifies every read record fail-closed, so the index
// does not require its own file or directory sync.
func (s *Store) withIndex(f func(*sql.Tx) error) error {
	return s.withIndexOpen(true, f)
}

// withIndexOpen runs f in one transaction on the index. When create is false,
// it opens without O_CREATE, SQLite opens with mode=rw, and schema creation is
// skipped so a deleted or emptied index file is not treated as an empty index.
func (s *Store) withIndexOpen(create bool, f func(*sql.Tx) error) (result error) {
	absolute := s.indexPath
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	file, err := os.OpenFile(absolute, flags, 0o600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	query := "_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"
	if !create {
		query += "&mode=rw"
	}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: query}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, db.Close()) }()
	tx, err := db.Begin()
	if err != nil {
		if !create {
			// Close the gap if s.indexPath was unlinked between file.Close
			// and SQLite opening it with mode=rw.
			if _, statErr := os.Stat(absolute); errors.Is(statErr, os.ErrNotExist) {
				return errors.Join(statErr, err)
			}
		}
		return err
	}
	if create {
		if _, err := tx.Exec(indexSchema); err != nil {
			return errors.Join(err, tx.Rollback())
		}
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// catchUp brings the index up to the file, once (or again if the index file
// was deleted).
func (s *Store) catchUp() error {
	if s.caughtUp {
		_, err := os.Stat(s.indexPath)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s.caughtUp = false
	}
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s.forgetIndex()
	}
	if err != nil {
		return err
	}
	defer file.Close()
	err = s.scanNew(file)
	if err != nil {
		// A damaged index file is replaced.
		if err := s.forgetIndex(); err != nil {
			return err
		}
		if err := s.scanNew(file); err != nil {
			return fmt.Errorf("jsonl index: %w", err)
		}
	}
	s.caughtUp = true
	return nil
}

func (s *Store) forgetIndex() error {
	if err := os.Remove(s.indexPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// scanNew indexes the complete lines the index does not cover.
func (s *Store) scanNew(file *os.File) error {
	return s.withIndex(func(tx *sql.Tx) error {
		return scanNewTx(tx, file)
	})
}

func scanNewTx(tx *sql.Tx, file *os.File) error {
	start, err := coveredBy(tx, file)
	if err != nil {
		return err
	}
	if start == 0 {
		if _, err := tx.Exec("DELETE FROM lines; DELETE FROM journal"); err != nil {
			return err
		}
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(file, lineBufferSize)
	var lastLine []byte
	var lastOffset int64
	var scanned bool
	for offset := start; ; {
		token, err := readRawLine(reader)
		if err != nil {
			return err
		}
		line, terminated := bytes.CutSuffix(token, []byte{'\n'})
		if !terminated {
			break // the end, or a torn last line; still record any complete lines scanned
		}
		var peek struct {
			CapsuleID string `json:"capsule_id"`
		}
		if err := jsonv2.Unmarshal(line, &peek); err == nil && peek.CapsuleID != "" {
			if _, err := tx.Exec("INSERT OR REPLACE INTO lines VALUES (?,?,?)", peek.CapsuleID, offset, len(token)-1); err != nil {
				return err
			}
		}
		// Copy token because readRawLine may return a slice aliased to
		// reader's internal buffer, which the next read overwrites.
		lastLine = append(lastLine[:0], token...)
		lastOffset = offset
		scanned = true
		offset += int64(len(token))
	}
	if !scanned {
		return nil
	}
	sum := sha256.Sum256(lastLine)
	_, err = tx.Exec("INSERT OR REPLACE INTO journal VALUES (1,?,?,?)", lastOffset+int64(len(lastLine)), lastOffset, sum[:])
	return err
}

func lookupLineTx(tx *sql.Tx, id string) (indexEntry, bool, error) {
	var entry indexEntry
	err := tx.QueryRow("SELECT offset,length FROM lines WHERE capsule_id=?", id).Scan(&entry.offset, &entry.length)
	if errors.Is(err, sql.ErrNoRows) {
		return indexEntry{}, false, nil
	}
	if err != nil {
		return indexEntry{}, false, err
	}
	return entry, true, nil
}

// coveredBy is the length of the file the index covers, 0 when the file no
// longer holds the last covered line where it was.
func coveredBy(tx *sql.Tx, file *os.File) (int64, error) {
	var covered, lastOffset int64
	var digest []byte
	err := tx.QueryRow("SELECT covered,last_offset,last_digest FROM journal WHERE id=1").Scan(&covered, &lastOffset, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if lastOffset < 0 || lastOffset >= covered || covered > info.Size() {
		return 0, nil
	}
	line := make([]byte, covered-lastOffset)
	if _, err := file.ReadAt(line, lastOffset); err != nil {
		return 0, err
	}
	if sum := sha256.Sum256(line); !bytes.Equal(sum[:], digest) {
		return 0, nil
	}
	return covered, nil
}

// entryLocked is where id's record is.
func (s *Store) entryLocked(id string) (indexEntry, bool, error) {
	entry, ok := s.index[id]
	if ok || !s.partial {
		return entry, ok, nil
	}
	if s.caughtUp {
		err := s.withIndexOpen(false, func(tx *sql.Tx) error {
			var lookupErr error
			entry, ok, lookupErr = lookupLineTx(tx, id)
			return lookupErr
		})
		if err == nil {
			return entry, ok, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return indexEntry{}, false, err
		}
		s.caughtUp = false
	}
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return indexEntry{}, false, s.forgetIndex()
	}
	if err != nil {
		return indexEntry{}, false, err
	}
	defer file.Close()
	var scanErr, lookupErr error
	scanAndLookup := func() error {
		scanErr, lookupErr = nil, nil
		return s.withIndex(func(tx *sql.Tx) error {
			if scanErr = scanNewTx(tx, file); scanErr != nil {
				return scanErr
			}
			entry, ok, lookupErr = lookupLineTx(tx, id)
			return lookupErr
		})
	}
	if txErr := scanAndLookup(); txErr != nil {
		if scanErr == nil && lookupErr != nil {
			return indexEntry{}, false, txErr
		}
		// A damaged index file is replaced.
		if err := s.forgetIndex(); err != nil {
			return indexEntry{}, false, err
		}
		if retryErr := scanAndLookup(); retryErr != nil {
			if scanErr == nil && lookupErr != nil {
				return indexEntry{}, false, retryErr
			}
			return indexEntry{}, false, fmt.Errorf("jsonl index: %w", retryErr)
		}
	}
	s.caughtUp = true
	return entry, ok, nil
}

// loadLocked reads the whole file into the in-memory index, for the
// operations that rewrite or list it.
func (s *Store) loadLocked(context.Context) error {
	if !s.partial {
		return nil
	}
	file, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer file.Close()
	s.index, s.order = make(map[string]indexEntry), nil
	if err := s.scanIndex(file); err != nil {
		return err
	}
	s.partial = false
	return nil
}
