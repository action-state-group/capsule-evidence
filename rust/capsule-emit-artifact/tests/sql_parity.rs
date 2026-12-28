// SPDX-License-Identifier: Apache-2.0
//! The SQL stores' behaviour under other constraints, deadlocks, concurrent
//! index declaration and non-text classes (#1414).
#![cfg(all(feature = "sqlite", feature = "mysql", feature = "postgres"))]

use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

use capsule_evidence_artifact::mysql::MysqlStore;
use capsule_evidence_artifact::postgres::postgres::{Client, NoTls};
use capsule_evidence_artifact::postgres::PostgresStore;
use capsule_evidence_artifact::sqlite::SqliteStore;
use capsule_evidence_artifact::{conformance, decode_record, IndexStore, Query, Record, Store};
use mysql::prelude::Queryable;
use rusqlite::Connection;

fn record() -> (Record, Vec<u8>) {
    let v = conformance::vectors();
    let key = v.keys["trusted"].clone();
    let key = (0..key.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap())
        .collect();
    (
        decode_record(&serde_json::to_vec(&v.records["basic"]).unwrap()).unwrap(),
        key,
    )
}

fn unique() -> String {
    format!(
        "zz-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

/// A server's address; `None` skips the test, except under CI.
fn server(name: &str) -> Option<String> {
    let found = std::env::var(name).ok();
    assert!(
        found.is_some() || std::env::var_os("CI").is_none(),
        "set {name}"
    );
    found
}

/// A file database: `setup` runs on a second connection, before or after init.
fn sqlite(
    setup_first: &str,
    setup_after: &str,
) -> (SqliteStore, Record, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("artifacts.db").to_str().unwrap().to_owned();
    let (item, key) = record();
    Connection::open(&path)
        .unwrap()
        .execute_batch(setup_first)
        .unwrap();
    let store = SqliteStore::new(Connection::open(&path).unwrap(), "zz", [key]).unwrap();
    store.init().unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(setup_after)
        .unwrap();
    (store, item, path, dir)
}

fn trigger(body: &str) {
    let (store, item, _, _dir) = sqlite(
        "",
        &format!("CREATE TABLE audit(k TEXT UNIQUE); INSERT INTO audit VALUES('x'); CREATE TABLE other(n CHECK(n>0));
         CREATE TRIGGER t BEFORE INSERT ON capsule_store_capsules BEGIN {body}; END;"),
    );
    let got = format!("{:?}", store.put(&item));
    assert!(
        got.contains("constraint") || got.contains("application rule") || got.contains("Sql"),
        "put = {got}"
    );
}

#[test]
fn sqlite_trigger_abort_is_not_a_duplicate() {
    trigger("SELECT RAISE(ABORT,'application rule')");
}
#[test]
fn sqlite_trigger_unique_is_not_a_duplicate() {
    trigger("INSERT INTO audit VALUES('x')");
}
#[test]
fn sqlite_trigger_check_is_not_a_duplicate() {
    trigger("INSERT INTO other VALUES(0)");
}

#[test]
fn sqlite_backfill_skips_non_text_class() {
    let (store, item, path, _dir) = sqlite("", "");
    store.put(&item).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE capsule_store_capsules SET record_class=CAST('entry' AS BLOB)")
        .unwrap();
    store.init_index(&["operator"]).unwrap();
    assert!(
        store.find(&Query::default()).unwrap().ids.is_empty(),
        "indexed a row that get() calls corrupt"
    );
}

#[test]
fn sqlite_backfill_does_not_drop_a_refused_row() {
    let (store, item, _, _dir) = sqlite(
        "CREATE TABLE capsule_store_index_records (seq INTEGER PRIMARY KEY AUTOINCREMENT, namespace TEXT NOT NULL,
         capsule_id TEXT NOT NULL CHECK (length(capsule_id) < 8), ts TEXT, UNIQUE (namespace, capsule_id))",
        "",
    );
    store.put(&item).unwrap();
    if store.reindex(&["operator"]).is_ok() {
        assert_eq!(
            store.find(&Query::default()).unwrap().ids,
            vec![item.capsule_id.clone()]
        );
    }
}

fn mysql_pool(addr: &str, extra: &'static str) -> mysql::Pool {
    let opts = mysql::Opts::from_url(&format!("mysql://root@{addr}/capsule_storage_test")).unwrap();
    let mut builder = mysql::OptsBuilder::from_opts(opts);
    builder = builder.init(vec![extra]);
    mysql::Pool::new(builder).unwrap()
}

#[test]
fn mysql_purge_retries_a_deadlock() {
    // One connection, so the session variable the trigger reads is the store's.
    let Some(addr) = server("CAPSULE_STORAGE_TEST_MYSQL") else {
        return;
    };
    let url = format!(
        "mysql://root@{addr}/capsule_storage_test?pool_min=1&pool_max=1&reset_connection=false"
    );
    let pool = mysql::Pool::new(url.as_str()).unwrap();
    let (item, key) = record();
    let store = MysqlStore::new(pool.clone(), &unique(), [key]).unwrap();
    store.init().unwrap();
    store.put(&item).unwrap();
    let trigger = format!("zz_dl_rs_{}", &unique()[3..]);
    {
        let mut conn = pool.get_conn().unwrap();
        conn.query_drop("SET @zz=0").unwrap();
        conn.query_drop(format!("CREATE TRIGGER {trigger} BEFORE UPDATE ON capsule_store_artifacts FOR EACH ROW BEGIN IF @zz=0 THEN SET @zz=1; SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO=1213; END IF; END")).unwrap();
    }
    let got = store.purge(&item.capsule_id);
    pool.get_conn()
        .unwrap()
        .query_drop(format!("DROP TRIGGER {trigger}"))
        .unwrap();
    got.unwrap();
}

#[test]
fn postgres_purge_retries_a_deadlock() {
    let Some(addr) = server("CAPSULE_STORAGE_TEST_POSTGRES") else {
        return;
    };
    let url = format!("postgresql://postgres@{addr}/capsule_storage_test");
    let (item, key) = record();
    let ns = unique();
    let store = PostgresStore::new(Client::connect(&url, NoTls).unwrap(), &ns, [key]).unwrap();
    store.init().unwrap();
    store.put(&item).unwrap();
    let mut admin = Client::connect(&url, NoTls).unwrap();
    let name = format!("zz_dl_rs_{}", &ns[3..]);
    admin.batch_execute(&format!("CREATE SEQUENCE {name}_seq; CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF nextval('{name}_seq')=1 THEN RAISE EXCEPTION 'x' USING ERRCODE='40P01'; END IF; RETURN NEW; END $$; CREATE TRIGGER {name} BEFORE UPDATE ON capsule_store_artifacts FOR EACH ROW WHEN (NEW.namespace = '{ns}') EXECUTE FUNCTION {name}()")).unwrap();
    let got = store.purge(&item.capsule_id);
    admin.batch_execute(&format!("DROP TRIGGER {name} ON capsule_store_artifacts; DROP FUNCTION {name}; DROP SEQUENCE {name}_seq")).unwrap();
    got.unwrap();
}

fn declare(reindex: bool) {
    let Some(addr) = server("CAPSULE_STORAGE_TEST_MYSQL") else {
        return;
    };
    let pool = mysql_pool(&addr, "SET SESSION transaction_isolation='READ-COMMITTED'");
    let (item, key) = record();
    let mut errors = Vec::new();
    for round in 0..10 {
        let ns = format!("{}-{round}", unique());
        let first = MysqlStore::new(pool.clone(), &ns, [key.clone()]).unwrap();
        first.init().unwrap();
        first.put(&item).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (pool, ns, key, barrier) =
                    (pool.clone(), ns.clone(), key.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let store = MysqlStore::new(pool, &ns, [key]).unwrap();
                    barrier.wait();
                    if reindex {
                        store.reindex(&["operator"])
                    } else {
                        store.init_index(&["operator"])
                    }
                    .map_err(|e| e.to_string())
                })
            })
            .collect();
        errors.extend(threads.into_iter().filter_map(|t| t.join().unwrap().err()));
    }
    assert!(
        errors.is_empty(),
        "{} of 80 calls failed: {}",
        errors.len(),
        errors[0]
    );
}

#[test]
fn mysql_concurrent_init_index_under_read_committed() {
    declare(false);
}
#[test]
fn mysql_concurrent_reindex_under_read_committed() {
    declare(true);
}
