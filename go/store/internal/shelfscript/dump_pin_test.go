// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDumpPinEdgeCases pins Dump's exact bytes and error texts on untouched
// main for cases the stored vectors do not isolate: version 1 vs version 2
// table sets, NULL receipt, NULL vs non-NULL registered_at, empty tables
// marshaling as [] rather than null, non-JSON and NULL rawJSON columns, and
// queries failing partway.
func TestDumpPinEdgeCases(t *testing.T) {
	ctx := context.Background()

	t.Run("version 1 and version 2 table sets match vectors byte for byte", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		v1Bytes, err := Dump(ctx, dir)
		require.NoError(t, err)
		wantV1, err := os.ReadFile(filepath.Join(vectorDir, "after-write.json"))
		require.NoError(t, err)
		assert.Equal(t, string(wantV1), string(v1Bytes))

		var v1 map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(v1Bytes, &v1))
		assert.JSONEq(t, `{"version":1}`, string(v1["shelf_meta"]))
		assert.NotContains(t, v1, "shelf_entries")
		assert.NotContains(t, v1, "shelf_migration")

		require.NoError(t, Continue(ctx, dir))
		require.NoError(t, Migrate(ctx, dir))
		v2Bytes, err := Dump(ctx, dir)
		require.NoError(t, err)
		wantV2, err := os.ReadFile(filepath.Join(vectorDir, "after-migrate.json"))
		require.NoError(t, err)
		assert.Equal(t, string(wantV2), string(v2Bytes))

		var v2 map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(v2Bytes, &v2))
		assert.JSONEq(t, `{"version":2}`, string(v2["shelf_meta"]))
		assert.Contains(t, v2, "shelf_entries")
		assert.Contains(t, v2, "shelf_migration")
	})

	t.Run("empty tables print [] and NULL receipt prints null", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		require.NoError(t, Run(ctx, path, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"}, // unwitnessed: receipt IS NULL
			{Op: "release"},
		}))
		// Empty cadence_live (a scalar string table) as well so both scalar
		// and object empty tables are checked.
		db, err := openDB(path)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `DELETE FROM cadence_live`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		got, err := Dump(ctx, dir)
		require.NoError(t, err)

		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(got, &top))
		for _, emptyTable := range []string{"book_records", "book_checkpoints", "cadence_live", "cadence_witnessed", "shelf_receipts"} {
			assert.Equal(t, "[]", string(top[emptyTable]), "empty %s must be [] and not null", emptyTable)
		}
		assert.JSONEq(t, `{"pending":{},"records":[]}`, string(top["records"]))
		assert.Contains(t, string(top["cadence_ticks"]), `"receipt": null`)
		assert.JSONEq(t, `{"1 legacy/old":{"error":"not_found"}}`, string(top["chains"]))

		// Pin the exact bytes of the whole minimal dump on main.
		const wantMinimal = "{\n" +
			"  \"book_checkpoints\": [],\n" +
			"  \"book_records\": [],\n" +
			"  \"cadence_live\": [],\n" +
			"  \"cadence_logs\": [\n" +
			"    \"legacy/old\"\n" +
			"  ],\n" +
			"  \"cadence_ticks\": [\n" +
			"    {\n" +
			"      \"at\": \"2026-10-31T12:00:00Z\",\n" +
			"      \"checkpoint\": \"0oRYiqQBJwN4H2FwcGxpY2F0aW9uL2NsbC1jaGVja3BvaW50K2Nib3IEWCDtVKWfsaw6USOTUTYpQbho6Fpg49eySF2CiCHcemnCeQ-iAXgdZGVhbC1jYWRlbmNlLzAxMjM0NTY3ODlhYmNkZWYCeB1kZWFsLWNhZGVuY2UvMDEyMzQ1Njc4OWFiY2RlZqBYh6Zka2luZG5jbGwtY2hlY2twb2ludGhsb2dfc2l6ZQdpaXNzdWVkX2F0dDIwMjYtMTAtMzFUMTI6MDA6MDBaaXByZXZfc2l6ZQBqY29tbWl0bWVudFggvcJr1PPDDcdFBXo2Sclz7lVsNUexIQ60UM7D8WyuYVlvcHJldl9jb21taXRtZW50QFhAL3eQabqVVzSLkWuSXtMTrYZtzBWfFHTzGbvIdC3yBgvY1LVwjHzwc-ky4w6pacABnKWhUSFqSiIV9cymexKVAw\",\n" +
			"      \"checkpoint_size\": 7,\n" +
			"      \"due_next\": \"2026-10-31T12:05:27Z\",\n" +
			"      \"entry_seq\": 1,\n" +
			"      \"leaves\": \"{\\\"deals\\\":{\\\"legacy/old\\\":{\\\"log_id\\\":\\\"legacy/old\\\",\\\"size\\\":1,\\\"checkpoint_sha256\\\":\\\"6b2aab8015acb9043da14c7d35bd48038b98a5282aca62ff4b59e73e181f8532\\\",\\\"salt\\\":\\\"6e24ffc3363596912c3a12363ca33f41cf132ce6f45647b9e6284e4ed3fb3fb9\\\",\\\"index\\\":16206,\\\"statement\\\":\\\"0oRYYqQBJwN4H2FwcGxpY2F0aW9uL2NsbC1jaGVja3BvaW50K2Nib3IEWCDtVKWfsaw6USOTUTYpQbho6Fpg49eySF2CiCHcemnCeQ-iAWpsZWdhY3kvb2xkAmpsZWdhY3kvb2xkoFiHpmRraW5kbmNsbC1jaGVja3BvaW50aGxvZ19zaXplAWlpc3N1ZWRfYXR0MjAyNi0xMC0zMVQxMjowMDowMFppcHJldl9zaXplAGpjb21taXRtZW50WCAJZudfEATc-pkGFgCfRDOMIVnN6zSabG0Uy1ngzTDYVm9wcmV2X2NvbW1pdG1lbnRAWECma6YWNmiodlv87GFyK2epo1JW7_51peUFwjWac81Z2k_gpqAeONoZOVmF_VKOXWVY405qOXyPFpwX2uWWkvwN\\\"}},\\\"filler_index\\\":43847,\\\"filler_nonce\\\":\\\"e3658dedd8dbd0c6e3a3d6a58d28590cfdef85e2dad4f3b7ca510b16e2fd4727\\\"}\",\n" +
			"      \"receipt\": null,\n" +
			"      \"tick\": 1,\n" +
			"      \"witnessed\": 0\n" +
			"    }\n" +
			"  ],\n" +
			"  \"cadence_witnessed\": [],\n" +
			"  \"chains\": {\n" +
			"    \"1 legacy/old\": {\n" +
			"      \"error\": \"not_found\"\n" +
			"    }\n" +
			"  },\n" +
			"  \"cll_entries\": [\n" +
			"    {\n" +
			"      \"appended_at\": \"2026-10-31T12:00:00.000Z\",\n" +
			"      \"log_id\": \"deal-cadence/0123456789abcdef\",\n" +
			"      \"seq\": 1,\n" +
			"      \"value\": \"c17bb7788565ecde1076d1baf240780d59261606792a0deec5ffd75c688a62f7\"\n" +
			"    },\n" +
			"    {\n" +
			"      \"appended_at\": \"2026-10-31T12:00:00.000Z\",\n" +
			"      \"log_id\": \"deal-cadence/0123456789abcdef\",\n" +
			"      \"seq\": 2,\n" +
			"      \"value\": \"11526dc079bd7d7ca8895da7f72ade10db31799ff82a156b73ed3cc4387eba48\"\n" +
			"    },\n" +
			"    {\n" +
			"      \"appended_at\": \"2026-10-31T12:00:00.000Z\",\n" +
			"      \"log_id\": \"deal-cadence/0123456789abcdef\",\n" +
			"      \"seq\": 3,\n" +
			"      \"value\": \"40c011cfd1fa35775f6460866f40e30220ba7b7eb28af6b0ce37f09234c819d4\"\n" +
			"    },\n" +
			"    {\n" +
			"      \"appended_at\": \"2026-10-31T12:00:00.000Z\",\n" +
			"      \"log_id\": \"deal-cadence/0123456789abcdef\",\n" +
			"      \"seq\": 4,\n" +
			"      \"value\": \"42ef490aa9e9777e8da2de0ce4ea5f9b76778acb812eb4d376fd2e6f2ea8ac1a\"\n" +
			"    },\n" +
			"    {\n" +
			"      \"appended_at\": \"2026-10-31T12:00:00.000Z\",\n" +
			"      \"log_id\": \"legacy/old\",\n" +
			"      \"seq\": 1,\n" +
			"      \"value\": \"998eedf8e2c8ee68a291e970e1f34b84c6627e8801392bf114520e9c9ae1d1d5\"\n" +
			"    }\n" +
			"  ],\n" +
			"  \"cll_nodes_sha256\": {\n" +
			"    \"deal-cadence/0123456789abcdef\": \"9ae53384ebffc89edad991758b63af41c1b3795477255b83576fd9568005158c\",\n" +
			"    \"legacy/old\": \"dd748ae931ce9ad99cb270807e3fb624e20eb46e3822665013a1274c18785b57\"\n" +
			"  },\n" +
			"  \"records\": {\n" +
			"    \"pending\": {},\n" +
			"    \"records\": []\n" +
			"  },\n" +
			"  \"shelf_logs\": [\n" +
			"    {\n" +
			"      \"kind\": \"host\",\n" +
			"      \"log_id\": \"legacy/old\"\n" +
			"    }\n" +
			"  ],\n" +
			"  \"shelf_meta\": {\n" +
			"    \"version\": 1\n" +
			"  },\n" +
			"  \"shelf_receipts\": [],\n" +
			"  \"standard_history_anchors\": [\n" +
			"    {\n" +
			"      \"anchor\": \"75267ba5f39423a8dfc847eccf5f6697228504f762cb501ca1421aced950cff0\",\n" +
			"      \"anchor_time\": \"2026-10-31T12:00:00Z\",\n" +
			"      \"extents\": {\n" +
			"        \"legacy/old\": 1\n" +
			"      },\n" +
			"      \"first_checkpoint_time\": \"2026-10-31T12:00:00Z\",\n" +
			"      \"tick\": 1\n" +
			"    }\n" +
			"  ],\n" +
			"  \"tick_roots\": [\n" +
			"    \"c17bb7788565ecde1076d1baf240780d59261606792a0deec5ffd75c688a62f7\"\n" +
			"  ]\n" +
			"}\n"
		assert.Equal(t, wantMinimal, string(got))
	})

	t.Run("NULL registered_at and non-NULL registered_at in shelf_receipts", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		require.NoError(t, Run(ctx, path, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick", Witness: true},
			{Op: "release"},
		}))
		db, err := openDB(path)
		require.NoError(t, err)
		// Add a second receipt row with a non-NULL registered_at alongside the
		// witnessed tick's NULL registered_at row.
		_, err = db.ExecContext(ctx,
			`INSERT INTO shelf_receipts (checkpoint_sha256, witness_id, key_id, receipt, registered_at) VALUES ('0000', 'w2', 'k2', 'r2', 1793462520)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		got, err := Dump(ctx, dir)
		require.NoError(t, err)
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(got, &top))
		var rows []map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(top["shelf_receipts"], &rows))
		require.Len(t, rows, 2)
		assert.Equal(t, `"0000"`, string(rows[0]["checkpoint_sha256"]))
		assert.Equal(t, `"w2"`, string(rows[0]["witness_id"]))
		assert.Equal(t, `"k2"`, string(rows[0]["key_id"]))
		assert.Equal(t, `"r2"`, string(rows[0]["receipt"]))
		assert.Equal(t, `1793462520`, string(rows[0]["registered_at"]))
		assert.Equal(t, `"75267ba5f39423a8dfc847eccf5f6697228504f762cb501ca1421aced950cff0"`, string(rows[1]["checkpoint_sha256"]))
		assert.Equal(t, `"https://witness.test"`, string(rows[1]["witness_id"]))
		assert.Equal(t, `null`, string(rows[1]["registered_at"]))
		assert.Contains(t, string(top["cadence_ticks"]), `"witnessed": 1`)
		assert.NotContains(t, string(top["cadence_ticks"]), `"receipt": null`)
	})

	t.Run("empty version 2 table prints []", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, Write(ctx, dir))
		require.NoError(t, Continue(ctx, dir))
		require.NoError(t, Migrate(ctx, dir))
		db, err := openDB(filepath.Join(dir, FileName))
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `DELETE FROM shelf_migration`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		got, err := Dump(ctx, dir)
		require.NoError(t, err)
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(got, &top))
		assert.Equal(t, "[]", string(top["shelf_migration"]))
	})

	t.Run("header and checkpoint columns that are not JSON or NULL", func(t *testing.T) {
		// 1. book_checkpoints.checkpoint is not JSON and NULL: Dump succeeds
		// and emits the non-JSON bytes as a JSON string and NULL as null.
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		require.NoError(t, Run(ctx, path, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"},
			{Op: "release"},
		}))
		db, err := openDB(path)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `DROP TABLE book_checkpoints`)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `CREATE TABLE book_checkpoints (book_id TEXT, n INTEGER, checkpoint_id TEXT, checkpoint BLOB)`)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `INSERT INTO book_checkpoints (book_id, n, checkpoint_id, checkpoint) VALUES ('b', 1, 'c1', 'not json <tag> {'), ('b', 2, 'c2', NULL)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		got, err := Dump(ctx, dir)
		require.NoError(t, err)
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(got, &top))
		const wantCheckpoints = "[\n" +
			"    {\n" +
			"      \"book_id\": \"b\",\n" +
			"      \"checkpoint\": \"not json \\u003ctag\\u003e {\",\n" +
			"      \"checkpoint_id\": \"c1\",\n" +
			"      \"n\": 1\n" +
			"    },\n" +
			"    {\n" +
			"      \"book_id\": \"b\",\n" +
			"      \"checkpoint\": null,\n" +
			"      \"checkpoint_id\": \"c2\",\n" +
			"      \"n\": 2\n" +
			"    }\n" +
			"  ]"
		assert.Equal(t, wantCheckpoints, string(top["book_checkpoints"]))

		// 2. book_records.header is not JSON: Dump scans book_records without
		// parsing header, then derive's Shelf.Records reports ErrCorrupt.
		dir2 := t.TempDir()
		require.NoError(t, Write(ctx, dir2))
		db2, err := openDB(filepath.Join(dir2, FileName))
		require.NoError(t, err)
		var recID string
		require.NoError(t, db2.QueryRowContext(ctx, `SELECT record_id FROM book_records WHERE book_id = 'deal/a' AND seq = 1`).Scan(&recID))
		_, err = db2.ExecContext(ctx, `UPDATE book_records SET header = 'not json {' WHERE book_id = 'deal/a' AND seq = 1`)
		require.NoError(t, err)
		require.NoError(t, db2.Close())

		_, err = Dump(ctx, dir2)
		require.Error(t, err)
		assert.Equal(t, "evidencebook: corrupt: header of "+recID+" in deal/a: invalid character 'o' in literal null (expecting 'u')", err.Error())
	})

	t.Run("query fails partway", func(t *testing.T) {
		// 1. Object table (shelf_logs): row 1 scans cleanly, row 2 fails Scan on NULL kind.
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		require.NoError(t, Run(ctx, path, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"},
			{Op: "release"},
		}))
		db, err := openDB(path)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `DROP TABLE shelf_logs`)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `CREATE TABLE shelf_logs (log_id TEXT, kind TEXT)`)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, `INSERT INTO shelf_logs (log_id, kind) VALUES ('a', 'book'), ('b', NULL)`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		_, err = Dump(ctx, dir)
		require.Error(t, err)
		assert.Equal(t, `shelf_logs: sql: Scan error on column index 1, name "kind": converting NULL to string is unsupported`, err.Error())

		// 2. Scalar table (cadence_logs): row 1 scans cleanly, row 2 fails Scan on NULL log_id.
		dir2 := t.TempDir()
		path2 := filepath.Join(dir2, FileName)
		require.NoError(t, Run(ctx, path2, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"},
			{Op: "release"},
		}))
		db2, err := openDB(path2)
		require.NoError(t, err)
		_, err = db2.ExecContext(ctx, `DROP TABLE cadence_logs`)
		require.NoError(t, err)
		_, err = db2.ExecContext(ctx, `CREATE TABLE cadence_logs (log_id TEXT)`)
		require.NoError(t, err)
		_, err = db2.ExecContext(ctx, `INSERT INTO cadence_logs (log_id) VALUES ('a'), (NULL)`)
		require.NoError(t, err)
		require.NoError(t, db2.Close())

		_, err = Dump(ctx, dir2)
		require.Error(t, err)
		assert.Equal(t, `cadence_logs: sql: Scan error on column index 0, name "log_id": converting NULL to string is unsupported`, err.Error())

		// 3. Mid-iteration rows.Err() failure via a view whose second row raises a SQLite error.
		dir3 := t.TempDir()
		path3 := filepath.Join(dir3, FileName)
		require.NoError(t, Run(ctx, path3, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"},
			{Op: "release"},
		}))
		db3, err := openDB(path3)
		require.NoError(t, err)
		_, err = db3.ExecContext(ctx, `DROP TABLE cadence_live`)
		require.NoError(t, err)
		_, err = db3.ExecContext(ctx, `CREATE VIEW cadence_live AS SELECT 'a' AS log_id UNION ALL SELECT json('{bad') AS log_id`)
		require.NoError(t, err)
		require.NoError(t, db3.Close())

		_, err = Dump(ctx, dir3)
		require.Error(t, err)
		assert.Equal(t, `cadence_live: SQL logic error: malformed JSON (1)`, err.Error())

		// 4. Missing shelf_meta row fails with shelf_meta prefix.
		dir4 := t.TempDir()
		path4 := filepath.Join(dir4, FileName)
		require.NoError(t, Run(ctx, path4, []Step{
			{Op: "open", Stream: WriteStream},
			{Op: "host_append", N: 1},
			{Op: "tick"},
			{Op: "release"},
		}))
		db4, err := openDB(path4)
		require.NoError(t, err)
		_, err = db4.ExecContext(ctx, `DELETE FROM shelf_meta`)
		require.NoError(t, err)
		require.NoError(t, db4.Close())

		_, err = Dump(ctx, dir4)
		require.Error(t, err)
		assert.Equal(t, `shelf_meta: sql: no rows in result set`, err.Error())
	})
}
