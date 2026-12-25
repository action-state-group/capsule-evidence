// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUninitializedSQLiteStoreNamesStoreInit(t *testing.T) {
	p, _ := profileFixture(t)
	p.Type = "sqlite"
	p.Connection.Database = filepath.Join(t.TempDir(), "store.db")
	testUninitializedStore(t, p, func() *sql.DB {
		db, _, err := SqliteConnection(p)
		require.NoError(t, err)
		return db
	})
}

// The empty database is this test's own: the shared one already has tables.
func TestUninitializedMySQLStoreNamesStoreInit(t *testing.T) {
	p, _ := mysqlProfile(t)
	suffix := make([]byte, 8)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	name := "capsule_cli_uninit_" + hex.EncodeToString(suffix)
	admin, _, err := mysqlConnection(p)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })
	// name is generated above; an identifier cannot be a query parameter.
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec("DROP DATABASE " + name)
		require.NoError(t, err)
	})
	p.Connection.Database = name
	testUninitializedStore(t, p, func() *sql.DB {
		db, _, err := mysqlConnection(p)
		require.NoError(t, err)
		return db
	})
}

func testUninitializedStore(t *testing.T, p Profile, open func() *sql.DB) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	require.NoError(t, SaveProfile(p, false))
	request := filepath.Join(t.TempDir(), "request.json")
	require.NoError(t, os.WriteFile(request, requestFixture(t), 0o600))
	id := strings.Repeat("ab", 32)
	publish := []string{"publish", "--profile", p.Name, "--request", request}
	list := []string{"cll", "list", "--profile", p.Name}
	get := []string{"get", "--profile", p.Name, "--capsule-id", id}
	// spoken is the error result on stdout, whole.
	spoken := func(stdout, say, refusal string) {
		t.Helper()
		want, err := json.Marshal(map[string]any{"spec_version": "capsule-cli-result/v1", "voice": "error", "hold": true, "say": say, "error": refusal,
			"error_class": "not_set_up", "requirement": "not_set_up", "reason": "Record keeping is not set up on this device yet.",
			"retryable": true, "available_actions": []any{map[string]any{"action": "store init"}}})
		require.NoError(t, err)
		assert.JSONEq(t, string(want), stdout)
	}
	refused := func(args []string, missing string) {
		t.Helper()
		code, stdout, stderr := runCapsulectl(t, args...)
		assert.Equal(t, 1, code, args)
		refusal := "store is not initialized: " + missing + "; check that the profile names the intended store and log, then run `capsulectl store init` with a writable profile for this store"
		assert.Contains(t, stderr, refusal, args)
		spoken(stdout, "That step didn't finish. I'll check what happened before I try it again.\nRecord keeping is not set up on this device yet.", refusal)
	}
	suppressed := func(args []string) {
		t.Helper()
		code, stdout, stderr := runCapsulectl(t, args...)
		var result map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &result), args)
		assert.Equal(t, "That step didn't finish. I'll check what happened before I try it again.\nSomething went wrong on this device.", result["say"], args)
		assert.Equal(t, 1, code, args)
		assert.Contains(t, stderr, "sensitive details suppressed", args)
		assert.NotContains(t, stderr, "store init", args)
	}
	db := open()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}

	// An empty store.
	refused(publish, "it has no log "+strconv.Quote(p.LogID))
	refused(list, "it has no log "+strconv.Quote(p.LogID))
	refused(get, "it has no artifact tables")

	// The log without the artifact tables.
	handle, coordinate, err := connection(p)
	require.NoError(t, err)
	require.NoError(t, handle.Close())
	require.NoError(t, initLog(t.Context(), p, coordinate, p.LogID))
	refused(publish, "it has no artifact tables")

	code, _, stderr := runCapsulectl(t, "store", "init", "--profile", p.Name)
	require.Equal(t, 0, code, stderr)
	code, _, stderr = runCapsulectl(t, publish...)
	require.Equal(t, 0, code, stderr)

	// An initialized store that lacks a record is not an uninitialized one.
	suppressed(get)

	// The schema is there, but not this log.
	other := append(append([]string{}, list...), "--log-id", "other-log")
	refused(other, `it has no log "other-log"`)

	// The artifact tables without the log: a stored record is still readable.
	var stored string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT capsule_id FROM capsule_store_capsules WHERE namespace=?", p.Namespace).Scan(&stored))
	exec("DELETE FROM cll_nodes")
	exec("DELETE FROM cll_entries")
	exec("DELETE FROM cll_meta")
	code, _, stderr = runCapsulectl(t, "get", "--profile", p.Name, "--capsule-id", stored)
	require.Equal(t, 0, code, stderr)
	refused(list, "it has no log "+strconv.Quote(p.LogID))
	code, _, stderr = runCapsulectl(t, "store", "init", "--profile", p.Name)
	require.Equal(t, 0, code, stderr)
	code, _, stderr = runCapsulectl(t, publish...)
	require.Equal(t, 0, code, stderr)

	// Entries without their metadata are damage, not a new store.
	exec("DELETE FROM cll_meta WHERE log_id=?", p.LogID)
	suppressed(list)
	suppressed(publish)
	exec("DROP TABLE cll_meta")
	suppressed(list)
	// Nodes alone are damage too.
	exec("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)", p.LogID, 0, make([]byte, 32))
	exec("DELETE FROM cll_entries")
	suppressed(list)

	// Unreadable metadata likewise.
	exec("DELETE FROM cll_nodes")
	code, _, stderr = runCapsulectl(t, "store", "init", "--profile", p.Name)
	require.Equal(t, 0, code, stderr)
	exec("UPDATE cll_meta SET state=? WHERE log_id=?", []byte("not json"), p.LogID)
	suppressed(list)

	keys, err := ParseKeys(p.TrustedKeys)
	require.NoError(t, err)
	artifacts, err := NewArtifactStore(p, db, keys)
	require.NoError(t, err)
	// Only the artifact tables: the log above stays unreadable.
	testArtifactLeftovers(t, p, db, func() { require.NoError(t, artifacts.Init(t.Context())) }, func() { suppressed(get) })
}

// A row left in any artifact table, beside a lost one, is damage.
func testArtifactLeftovers(t *testing.T, p Profile, db *sql.DB, init, suppressed func()) {
	t.Helper()
	off := "PRAGMA foreign_keys=OFF"
	if p.Type == "mysql" {
		off = "SET FOREIGN_KEY_CHECKS=0"
	}
	// One connection a statement, so the foreign key setting holds for it.
	// It is given back at once: the sqlite handle has no second one.
	exec := func(query string, args ...any) {
		t.Helper()
		conn, err := db.Conn(t.Context())
		require.NoError(t, err)
		defer func() { require.NoError(t, conn.Close()) }()
		_, err = conn.ExecContext(t.Context(), off)
		require.NoError(t, err)
		_, err = conn.ExecContext(t.Context(), query, args...)
		require.NoError(t, err, query)
	}
	id := strings.Repeat("cd", 32)
	rows := map[string]func(){
		"capsule_store_capsules": func() {
			exec("INSERT INTO capsule_store_capsules(namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256) VALUES(?,?,?,?,?)", p.Namespace, id, []byte("c"), []byte("e"), id)
		},
		"capsule_store_artifacts": func() {
			exec("INSERT INTO capsule_store_artifacts(namespace,capsule_id,name,digest_field,content_sha256,retention_state) VALUES(?,?,?,?,?,?)", p.Namespace, id, "payload", "payload_digest", "", "never_retained")
		},
		"capsule_store_index_paths": func() {
			exec("INSERT INTO capsule_store_index_paths(namespace,paths) VALUES(?,?)", p.Namespace, "[]")
		},
		"capsule_store_index_records": func() {
			exec("INSERT INTO capsule_store_index_records(namespace,capsule_id) VALUES(?,?)", p.Namespace, id)
		},
		"capsule_store_index": func() {
			exec("INSERT INTO capsule_store_index(namespace,path,value_sha256,seq) VALUES(?,?,?,?)", p.Namespace, "a", id, 1)
		},
	}
	require.Len(t, rows, len(artifactRows))
	// get reads both of these, so losing either one reaches the refusal.
	reset := func() {
		for table := range rows {
			exec("DROP TABLE IF EXISTS " + table)
		}
		init()
	}
	for table, insert := range rows {
		reset()
		insert()
		lost := "capsule_store_capsules"
		if table == lost {
			// get misses the record before it reads the artifacts table.
			lost = "capsule_store_artifacts"
			exec("UPDATE capsule_store_capsules SET capsule_id=?", strings.Repeat("ab", 32))
		}
		exec("DROP TABLE " + lost)
		suppressed()
	}
}

func TestStoreInitHelpClaimsNoProfileWrite(t *testing.T) {
	out, err := invoke(t, "", "store", "init", "--help")
	require.NoError(t, err)
	assert.Contains(t, out, "Create the store's artifact tables and CLL log. Writes nothing to the profile, except that with --record-key ml-dsa-65 the log's plugin may add the new record key to trusted_cose_keys")
	assert.NotContains(t, out, "store_id")
}
