// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/action-state-group/capsule-evidence/go/store"
)

// Struct fields below are declared in alphabetical JSON key order so struct
// marshaling matches map key sorting byte for byte.
type dumpRecord struct {
	BookID     string `json:"book_id"`
	RecordID   string `json:"record_id"`
	RecordType string `json:"record_type"`
	Retention  string `json:"retention"`
	Seq        uint64 `json:"seq"`
}

type dumpAnchor struct {
	Anchor              string            `json:"anchor"`
	AnchorTime          string            `json:"anchor_time"`
	Extents             map[string]uint64 `json:"extents"`
	FirstCheckpointTime string            `json:"first_checkpoint_time"`
	Tick                uint64            `json:"tick"`
}

type derivedDump struct {
	records struct {
		Pending map[string]int `json:"pending"`
		Records []dumpRecord   `json:"records"`
	}
	tickRoots []string
	anchors   []dumpAnchor
	chains    map[string]json.RawMessage
}

// Dump is everything the contract fixes in the scripted shelf's file: the
// shelf's tables row for row (stored JSON kept as its text), the CLL entries
// and node digest of every log, and what the shelf derives from them:
// Records, each finished tick's StandardHistoryAnchor, and the cadence chain
// of every checkpoint a tick carries. Two implementations agree when their
// dumps of the same script are equal byte for byte, in the encoding
// testdata/shelf/README.md states (marshal's).
//
// Dump reads a copy of the file, so it never changes the shelf: deriving a
// chain opens a book, and opening a book with a pending record recovers it.
func Dump(ctx context.Context, dir string) ([]byte, error) {
	scratch, err := os.MkdirTemp("", "shelf-dump-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	path := filepath.Join(scratch, FileName)
	if err := vacuumCopy(ctx, filepath.Join(dir, FileName), path); err != nil {
		return nil, err
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	state := map[string]any{}
	var version int
	if err := db.QueryRowContext(ctx, `SELECT version FROM shelf_meta WHERE id = 1`).Scan(&version); err != nil {
		return nil, fmt.Errorf("shelf_meta: %w", err)
	}
	state["shelf_meta"] = map[string]int{"version": version}
	// Each table's query aliases columns to their JSON keys; cols gives one
	// scan/encoding code per column (single-column tables emit bare strings).
	type tableSpec struct{ name, query, cols string }
	tables := []tableSpec{
		{"shelf_logs", `SELECT log_id, kind FROM shelf_logs ORDER BY log_id`, "ss"},
		{"book_records", `SELECT book_id, seq, record_id, header, capsule AS capsule_sha256, envelope AS envelope_sha256 FROM book_records ORDER BY book_id, seq`, "sisrdd"},
		{"book_checkpoints", `SELECT book_id, n, checkpoint_id, checkpoint FROM book_checkpoints ORDER BY book_id, n`, "sisr"},
		{"cadence_logs", `SELECT log_id FROM cadence_logs ORDER BY log_id`, "s"},
		{"cadence_live", `SELECT log_id FROM cadence_live ORDER BY log_id`, "s"},
		{"cadence_witnessed", `SELECT log_id, checkpoint_sha256, mmr_size, tick FROM cadence_witnessed ORDER BY log_id, checkpoint_sha256`, "ssii"},
		{"cadence_ticks", `SELECT tick, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, witnessed, receipt FROM cadence_ticks ORDER BY tick`, "issiiusiS"},
		{"shelf_receipts", `SELECT checkpoint_sha256, witness_id, key_id, receipt, registered_at FROM shelf_receipts ORDER BY checkpoint_sha256, witness_id, key_id`, "ssssI"},
		{"cll_entries", `SELECT log_id, seq, value, appended_at FROM cll_entries ORDER BY log_id, seq`, "sixs"},
	}
	// A shelf of book facts (version 2) also dumps its entry documents and
	// its migration row; the backup's digest is left out, since the backup
	// file is SQLite's own bytes, which no contract fixes.
	if version == store.ShelfVersionFacts {
		tables = append(tables,
			tableSpec{"shelf_entries", `SELECT entry_seq, kind, book_id, log_id, doc, link_opening, status_opening, tick FROM shelf_entries ORDER BY entry_seq`, "isssttti"},
			tableSpec{"shelf_migration", `SELECT state, backup_sha256 != '' AS backed_up FROM shelf_migration ORDER BY id`, "sb"},
		)
	}
	for _, table := range tables {
		rows, err := dumpTable(ctx, db, table.query, table.cols)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table.name, err)
		}
		state[table.name] = rows
	}
	nodes, err := nodeDigests(ctx, db)
	if err != nil {
		return nil, err
	}
	state["cll_nodes_sha256"] = nodes
	derived, err := derive(ctx, path)
	if err != nil {
		return nil, err
	}
	state["records"] = derived.records
	state["tick_roots"] = derived.tickRoots
	state["standard_history_anchors"] = derived.anchors
	state["chains"] = derived.chains
	return marshal(state)
}

// dumpTable queries one table and encodes its rows as JSON. Column codes:
// s=string, i=int64, b=bool, S=nullable string, I=nullable int64, t=[]byte
// as string, r=[]byte as string or null, d=[]byte as SHA-256 hex, u=[]byte as
// base64url, x=[]byte as hex. Single-column tables emit a JSON array of strings.
func dumpTable(ctx context.Context, db *sql.DB, query, cols string) (json.RawMessage, error) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	type cell struct {
		s   string
		i   int64
		b   bool
		ns  sql.NullString
		ni  sql.NullInt64
		raw []byte
	}
	cells := make([]cell, len(cols))
	dests := make([]any, len(cols))
	for i, c := range []byte(cols) {
		dests[i] = map[byte]any{'s': &cells[i].s, 'i': &cells[i].i, 'b': &cells[i].b, 'S': &cells[i].ns, 'I': &cells[i].ni}[c]
		if dests[i] == nil {
			dests[i] = &cells[i].raw
		}
	}
	out := []any{}
	for rows.Next() {
		clear(cells)
		if err := rows.Scan(dests...); err != nil {
			return nil, err
		}
		if len(cols) == 1 {
			out = append(out, cells[0].s)
			continue
		}
		row := make(map[string]any, len(names))
		for i, c := range []byte(cols) {
			var v any
			switch c {
			case 's':
				v = cells[i].s
			case 'i':
				v = cells[i].i
			case 'b':
				v = cells[i].b
			case 'S':
				if cells[i].ns.Valid {
					v = cells[i].ns.String
				}
			case 'I':
				if cells[i].ni.Valid {
					v = cells[i].ni.Int64
				}
			case 't':
				v = string(cells[i].raw)
			case 'r':
				if cells[i].raw != nil {
					v = string(cells[i].raw)
				}
			case 'd':
				v = digest(cells[i].raw)
			case 'u':
				v = base64.RawURLEncoding.EncodeToString(cells[i].raw)
			case 'x':
				v = hex.EncodeToString(cells[i].raw)
			}
			row[names[i]] = v
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// nodeDigests is, per CLL log, SHA-256 of its MMR nodes concatenated in
// position order: the same nodes give every root of every checkpoint.
func nodeDigests(ctx context.Context, db *sql.DB) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT log_id, node FROM cll_nodes ORDER BY log_id, position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := map[string][]byte{}
	for rows.Next() {
		var id string
		var node []byte
		if err := rows.Scan(&id, &node); err != nil {
			return nil, err
		}
		nodes[id] = append(nodes[id], node...)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for id, b := range nodes {
		out[id] = digest(b)
	}
	return out, nil
}

// derive opens the shelf (on the dump's copy) and reads what it derives.
// Records comes first, so it lists a pending record before a chain's book
// open recovers it.
func derive(ctx context.Context, path string) (out derivedDump, err error) {
	e, err := open(ctx, path, "evidencebook shelf vectors/dump", Start.Add(3*time.Hour))
	if err != nil {
		return derivedDump{}, err
	}
	defer func() { err = errors.Join(err, e.release()) }()
	listing, err := e.shelf.Records(ctx)
	if err != nil {
		return derivedDump{}, err
	}
	out.records.Records = make([]dumpRecord, 0, len(listing.Records))
	for _, r := range listing.Records {
		out.records.Records = append(out.records.Records, dumpRecord{
			BookID: r.BookID, RecordID: r.RecordID, RecordType: r.Header.RecordType,
			Retention: string(r.Retention), Seq: r.Seq,
		})
	}
	out.records.Pending = listing.Pending
	if out.records.Pending == nil {
		out.records.Pending = map[string]int{}
	}
	last, ok, err := e.cadence.Last(ctx)
	if err != nil || !ok {
		return derivedDump{}, errors.Join(err, errors.New("the scripted cadence has no tick"))
	}
	out.anchors, out.tickRoots, out.chains = []dumpAnchor{}, []string{}, map[string]json.RawMessage{}
	for n := uint64(1); n <= last.N; n++ {
		tick, err := e.cadence.Get(ctx, n)
		if err != nil {
			return derivedDump{}, err
		}
		if stamp := tick.Leaves.Stamp; stamp != nil {
			// A stamp has no tree root: its last entry, the stamp entry, ends it.
			sum := sha256.Sum256(stamp.Entries[len(stamp.Entries)-1].Doc)
			out.tickRoots = append(out.tickRoots, "stamp:"+hex.EncodeToString(sum[:]))
		} else {
			root, _, err := tick.Leaves.Tree(tick.Leaves.FillerIndex)
			if err != nil {
				return derivedDump{}, err
			}
			out.tickRoots = append(out.tickRoots, hex.EncodeToString(root))
		}
		anchor, err := e.cadence.StandardHistoryAnchor(ctx, n)
		if err != nil {
			return derivedDump{}, err
		}
		out.anchors = append(out.anchors, dumpAnchor{
			Anchor: anchor.Anchor, AnchorTime: anchor.AnchorTime, Extents: anchor.Extents,
			FirstCheckpointTime: anchor.FirstCheckpointTime, Tick: anchor.Tick.N,
		})
		for _, id := range slices.Sorted(maps.Keys(tick.Leaves.Deals)) {
			if tick.Leaves.Deals[id].Statement == "" {
				continue // a fact whose checkpoint did not grow carries no new one
			}
			statement, err := base64.RawURLEncoding.DecodeString(tick.Leaves.Deals[id].Statement)
			if err != nil {
				return derivedDump{}, err
			}
			key := fmt.Sprintf("%d %s", n, id)
			chain, err := e.cadence.Chain(ctx, statement)
			switch {
			case errors.Is(err, store.ErrNotFound):
				out.chains[key] = json.RawMessage(`{"error":"not_found"}`)
			case err != nil:
				return derivedDump{}, fmt.Errorf("chain of %s: %w", key, err)
			default:
				raw, err := json.Marshal(chain)
				if err != nil {
					return derivedDump{}, err
				}
				out.chains[key] = raw
			}
		}
	}
	return out, nil
}
