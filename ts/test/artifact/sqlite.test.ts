import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SqliteArtifactStore } from "../../src/artifact/sqlite.js";
import { makeRecord, utf8 } from "./fixture.js";
describe("SqliteArtifactStore", () => {
  let db: Database.Database;
  beforeEach(() => {
    db = new Database(":memory:");
    db.pragma("foreign_keys = ON");
  });
  afterEach(() => {
    db.close();
  });
  async function store(
    trusted: Uint8Array,
    namespace = "test",
  ): Promise<SqliteArtifactStore> {
    const s = new SqliteArtifactStore(db, namespace, [trusted]);
    await s.init();
    return s;
  }
  it("fails closed on a corrupted stored original", async () => {
    const { record, trusted } = await makeRecord();
    const s = await store(trusted);
    await s.put(record);
    // Corrupt the stored bytes of an unbound attachment directly.
    db.prepare(
      "UPDATE capsule_store_artifacts SET content_bytes=? WHERE name='private_note'",
    ).run(Buffer.from("tampered"));
    await expect(s.get(record.capsuleId)).rejects.toMatchObject({
      code: "corrupt",
    });
  });

  it("rolls back a write after asynchronous verification rejects", async () => {
    const { record, trusted } = await makeRecord();
    const s = await store(trusted);
    const invalid = {
      ...record,
      artifacts: record.artifacts.map((a) =>
        a.name === "payload" ? { ...a, content: utf8('{"wrong":true}') } : a,
      ),
    };
    await expect(s.put(invalid)).rejects.toMatchObject({
      code: "digest_mismatch",
    });
    expect(db.inTransaction).toBe(false);
    expect(
      db.prepare("SELECT count(*) AS count FROM capsule_store_capsules").get(),
    ).toEqual({ count: 0 });
    await s.put(record);
    expect((await s.get(record.capsuleId)).capsuleId).toBe(record.capsuleId);
  });

  it("joins a caller transaction only through awaited operations", async () => {
    const { record, trusted } = await makeRecord();
    const s = await store(trusted);
    db.exec("CREATE TABLE application_rows (id TEXT PRIMARY KEY)");
    db.exec("BEGIN");
    try {
      db.prepare("INSERT INTO application_rows VALUES (?)").run("business-row");
      await s.putTx(record);
      expect((await s.getTx(record.capsuleId)).capsuleId).toBe(
        record.capsuleId,
      );
      await s.putTx({ ...record, producerEnvelope: utf8("invalid") });
      throw new Error("invalid envelope was admitted");
    } catch (error) {
      db.exec("ROLLBACK");
      expect(error).toMatchObject({ code: "invalid" });
    }
    expect(
      db.prepare("SELECT count(*) AS count FROM application_rows").get(),
    ).toEqual({ count: 0 });
    expect(
      db.prepare("SELECT count(*) AS count FROM capsule_store_capsules").get(),
    ).toEqual({ count: 0 });
    expect(db.inTransaction).toBe(false);
  });
});

describe("a store with a lost table (capsule-evidence#1415)", () => {
  const tables = [
    "capsule_store_capsules",
    "capsule_store_artifacts",
    "capsule_store_index_paths",
    "capsule_store_index_records",
    "capsule_store_index",
  ];
  it("is refused and left as it was; the older layout is upgraded", async () => {
    const db = new Database(":memory:");
    const s = new SqliteArtifactStore(db, "test", [new Uint8Array(32)]);
    await s.init();
    await s.init();
    db.exec(
      "INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256) VALUES ('n','i','c','e','s')",
    );
    const rows = () => db.prepare("SELECT * FROM capsule_store_capsules").all();
    const before = rows();
    for (const table of tables) {
      db.exec(`ALTER TABLE ${table} RENAME TO lost_${table}`);
      await expect(s.init()).rejects.toMatchObject({ code: "invalid" });
      await expect(s.init()).rejects.toThrow(table);
      expect(() => db.prepare(`SELECT 1 FROM ${table}`)).toThrow();
      db.exec(`CREATE VIEW ${table} AS SELECT 1 AS x`);
      await expect(s.init()).rejects.toMatchObject({ code: "invalid" });
      db.exec(`DROP VIEW ${table}`);
      db.exec(`ALTER TABLE lost_${table} RENAME TO ${table}`);
    }
    for (const table of tables.slice(2)) db.exec(`DROP TABLE ${table}`);
    await s.init();
    for (const table of tables) db.prepare(`SELECT 1 FROM ${table}`);
    expect(rows()).toEqual(before);
    db.close();
  });
  it("finds a table spelled in another case", async () => {
    const db = new Database(":memory:");
    db.exec("CREATE TABLE CAPSULE_STORE_CAPSULES (x)");
    const s = new SqliteArtifactStore(db, "test", [new Uint8Array(32)]);
    await expect(s.init()).rejects.toMatchObject({ code: "invalid" });
    db.close();
  });
});
