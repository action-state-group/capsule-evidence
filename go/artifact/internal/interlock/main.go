// SPDX-License-Identifier: Apache-2.0

// Command interlock is the Go adapter of the cross-language artifact store
// interlock (.github/scripts/artifact-store-interlock.sh). It runs one phase of
// test-vectors/artifact-store/interlock.json against one store and prints one
// report line per step; every language's adapter must print the same bytes.
//
//	go run ./artifact/internal/interlock <phase> <jsonl|sqlite|mysql|postgres> <target> <namespace> <vectors-dir>
//
// target is a file path for jsonl and sqlite, and host:port/database for mysql and postgres.
package main

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/action-state-group/capsule-evidence/go/artifact"
	jsonlstore "github.com/action-state-group/capsule-evidence/go/artifact/jsonl"
	mysqlstore "github.com/action-state-group/capsule-evidence/go/artifact/mysql"
	postgresstore "github.com/action-state-group/capsule-evidence/go/artifact/postgres"
	sqlitestore "github.com/action-state-group/capsule-evidence/go/artifact/sqlite"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type step struct {
	Op     string            `json:"op"`
	Record string            `json:"record"`
	ID     *string           `json:"id"`
	Paths  []string          `json:"paths"`
	Where  map[string]string `json:"where"`
}

// plan is interlock.json: steps per phase, the trusted key names per phase (a
// phase without its own entry uses "default"), and the record classes a phase's
// store admits.
type plan struct {
	Trusted map[string][]string `json:"trusted"`
	Admit   map[string][]string `json:"admit"`
	Phases  map[string][]step   `json:"phases"`
}

type vectors struct {
	Keys    map[string]string          `json:"keys"`
	Records map[string]json.RawMessage `json:"records"`
}

var codes = []struct {
	err  error
	code string
}{
	{artifact.ErrInvalid, "invalid"}, {artifact.ErrConflict, "conflict"},
	{artifact.ErrNotFound, "not_found"}, {artifact.ErrPurged, "purged"},
	{artifact.ErrDigestMismatch, "digest_mismatch"}, {artifact.ErrUntrustedSigner, "untrusted_signer"},
	{artifact.ErrCorrupt, "corrupt"}, {artifact.ErrUnsupported, "unsupported"},
}

func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	fmt.Fprintln(os.Stderr, "storage error:", err)
	return "storage_error"
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func openStore(format, target, namespace string, keys []ed25519.PublicKey, options []artifact.Option) (artifact.Store, func(), error) {
	switch format {
	case "jsonl":
		store, err := jsonlstore.New(target, namespace, keys, options...)
		return store, func() {}, err
	case "sqlite":
		uri := (&url.URL{Scheme: "file", Path: target, RawQuery: "mode=rwc"}).String()
		db, err := sql.Open("sqlite", uri)
		if err != nil {
			return nil, nil, err
		}
		db.SetMaxOpenConns(1)
		if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
			_ = db.Close()
			return nil, nil, err
		}
		store, err := sqlitestore.New(db, namespace, keys, options...)
		if err != nil {
			_ = db.Close()
			return nil, nil, err
		}
		return store, func() { _ = db.Close() }, nil
	case "mysql":
		addr, database, _ := strings.Cut(target, "/")
		db, err := sql.Open("mysql", fmt.Sprintf("root@tcp(%s)/%s", addr, database))
		if err != nil {
			return nil, nil, err
		}
		store, err := mysqlstore.New(db, namespace, keys, options...)
		if err != nil {
			_ = db.Close()
			return nil, nil, err
		}
		return store, func() { _ = db.Close() }, nil
	case "postgres":
		db, err := sql.Open("pgx", "postgres://postgres@"+target+"?sslmode=disable")
		if err != nil {
			return nil, nil, err
		}
		store, err := postgresstore.New(db, namespace, keys, options...)
		if err != nil {
			_ = db.Close()
			return nil, nil, err
		}
		return store, func() { _ = db.Close() }, nil
	default:
		return nil, nil, fmt.Errorf("unknown format %q", format)
	}
}

func stepID(v *vectors, s step) (string, error) {
	if s.ID != nil {
		return *s.ID, nil
	}
	raw, ok := v.Records[s.Record]
	if !ok {
		return "", fmt.Errorf("unknown record %q", s.Record)
	}
	var r struct {
		CapsuleID string `json:"capsule_id"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", err
	}
	return r.CapsuleID, nil
}

func execStep(ctx context.Context, store artifact.Store, v *vectors, i int, s step) (string, error) {
	subject := s.Record
	if s.ID != nil {
		quoted, err := jsonv2.Marshal(*s.ID)
		if err != nil {
			return "", err
		}
		subject = string(quoted)
	}
	var result string
	switch s.Op {
	case "put":
		raw, known := v.Records[s.Record]
		if !known {
			return "", fmt.Errorf("unknown record %q", s.Record)
		}
		// A record the codec cannot represent is invalid input.
		var record artifact.Record
		if err := jsonv2.Unmarshal(raw, &record); err != nil {
			result = "invalid"
		} else {
			result = outcome(store.Put(ctx, record))
		}
	case "purge":
		id, err := stepID(v, s)
		if err != nil {
			return "", err
		}
		result = outcome(store.Purge(ctx, id))
	case "init_index":
		// Index steps name their paths or query in compact JSON.
		quoted, err := jsonv2.Marshal(s.Paths)
		if err != nil {
			return "", err
		}
		subject = string(quoted)
		result = outcome(store.(artifact.IndexStore).InitIndex(ctx, s.Paths))
	case "find":
		quoted, err := jsonv2.Marshal(s.Where, jsonv2.Deterministic(true))
		if err != nil {
			return "", err
		}
		subject = string(quoted)
		// The interlock's finds fit one page; IDs print comma-separated.
		page, err := store.(artifact.IndexStore).Find(ctx, artifact.Query{Where: s.Where, Limit: artifact.MaxFindLimit})
		result = outcome(err)
		if err == nil && len(page.IDs) > 0 {
			result += "\t" + strings.Join(page.IDs, ",")
		}
	case "get":
		id, err := stepID(v, s)
		if err != nil {
			return "", err
		}
		got, err := store.Get(ctx, id)
		result = outcome(err)
		if err == nil {
			sum, err := got.StorageChecksum()
			if err != nil {
				return "", err
			}
			sort.Slice(got.Artifacts, func(a, b int) bool { return got.Artifacts[a].Name < got.Artifacts[b].Name })
			encoded, err := jsonv2.Marshal(got)
			if err != nil {
				return "", err
			}
			result += "\t" + sum + "\t" + string(encoded)
		}
	default:
		return "", fmt.Errorf("unknown op %q", s.Op)
	}
	return strings.TrimRight(fmt.Sprintf("%d\t%s %s\t%s", i, s.Op, subject, result), "\t"), nil
}

func run(args []string, out io.Writer) error {
	if len(args) != 5 {
		return fmt.Errorf("usage: interlock <phase> <jsonl|sqlite|mysql|postgres> <target> <namespace> <vectors-dir>")
	}
	phase, format, target, namespace, dir := args[0], args[1], args[2], args[3], args[4]
	var p plan
	var v vectors
	if err := readJSON(filepath.Join(dir, "interlock.json"), &p); err != nil {
		return err
	}
	if err := readJSON(filepath.Join(dir, "vectors.json"), &v); err != nil {
		return err
	}
	steps, ok := p.Phases[phase]
	if !ok {
		return fmt.Errorf("unknown phase %q", phase)
	}
	trusted, ok := p.Trusted[phase]
	if !ok {
		trusted = p.Trusted["default"]
	}
	var keys []ed25519.PublicKey
	for _, name := range trusted {
		hexKey, ok := v.Keys[name]
		if !ok {
			return fmt.Errorf("unknown key %q", name)
		}
		key, err := hex.DecodeString(hexKey)
		if err != nil {
			return err
		}
		keys = append(keys, key)
	}
	var options []artifact.Option
	if names, ok := p.Admit[phase]; ok {
		classes := make([]artifact.Class, 0, len(names))
		for _, name := range names {
			classes = append(classes, artifact.Class(name))
		}
		options = append(options, artifact.Admit(classes...))
	}
	store, closeStore, err := openStore(format, target, namespace, keys, options)
	if err != nil {
		return err
	}
	defer closeStore()
	ctx := context.Background()
	if phase == "write" || phase == "classes-write" {
		if err := store.Init(ctx); err != nil {
			return err
		}
	}
	for i, s := range steps {
		line, err := execStep(ctx, store, &v, i, s)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, line)
	}
	return nil
}
