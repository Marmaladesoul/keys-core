//! Schema migrations for the `keys-engine` `SQLCipher` database.
//!
//! Migrations are an ordered, append-only list of `(version, name, sql)`
//! records held in the [`MIGRATIONS`] array. Each is applied inside a
//! transaction; the `schema_version` table tracks the highest applied
//! version. [`apply_pending`] is idempotent: it scans the array, applies
//! anything strictly above the recorded version, and rejects databases
//! whose recorded version exceeds the binary's max known version.
//!
//! ## Adding a migration
//!
//! Append a new [`Migration`] entry to [`MIGRATIONS`] with a strictly
//! higher `version` and never edit a previously-shipped migration. Old
//! files in the wild have already executed v1; rewriting v1's SQL
//! changes nothing about their schema and confuses future readers.

use rusqlite::{Connection, params};

/// A single, atomically-applied schema migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Strictly increasing version number. v1 is the first migration.
    pub version: u32,
    /// Human-readable name. Surfaces in error messages and tests.
    pub name: &'static str,
    /// SQL body. Run inside a transaction via [`Connection::execute_batch`].
    pub sql: &'static str,
}

/// Ordered list of all migrations the binary knows about.
///
/// Order MUST match the `version` field. The last entry's `version` is
/// the binary's max-known schema version.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: include_str!("migrations/0001_initial_schema.sql"),
    },
    Migration {
        version: 2,
        name: "entry_custom_field",
        sql: include_str!("migrations/0002_entry_custom_field.sql"),
    },
    Migration {
        version: 3,
        name: "meta",
        sql: include_str!("migrations/0003_meta.sql"),
    },
    Migration {
        version: 4,
        name: "group_sort_order",
        sql: include_str!("migrations/0004_group_sort_order.sql"),
    },
    Migration {
        version: 5,
        name: "entry_has_totp",
        sql: include_str!("migrations/0005_entry_has_totp.sql"),
    },
    Migration {
        version: 6,
        name: "entry_custom_data",
        sql: include_str!("migrations/0006_entry_custom_data.sql"),
    },
    Migration {
        version: 7,
        name: "owner_conflict_rows",
        sql: include_str!("migrations/0007_owner_conflict_rows.sql"),
    },
    Migration {
        version: 8,
        name: "entry_previous_parent",
        sql: include_str!("migrations/0008_entry_previous_parent.sql"),
    },
    Migration {
        version: 9,
        name: "conflict_entry_attachment",
        sql: include_str!("migrations/0009_conflict_entry_attachment.sql"),
    },
    Migration {
        version: 10,
        name: "entry_location_changed",
        sql: include_str!("migrations/0010_entry_location_changed.sql"),
    },
    Migration {
        version: 11,
        name: "group_location_changed",
        sql: include_str!("migrations/0011_group_location_changed.sql"),
    },
    Migration {
        version: 12,
        name: "persistence_watermark",
        sql: include_str!("migrations/0012_persistence_watermark.sql"),
    },
    Migration {
        version: 13,
        name: "conflict_entry_whole",
        sql: include_str!("migrations/0013_conflict_entry_whole.sql"),
    },
    Migration {
        version: 14,
        name: "peer_applied_head",
        sql: include_str!("migrations/0014_peer_applied_head.sql"),
    },
    Migration {
        version: 15,
        name: "facet_bundle",
        sql: include_str!("migrations/0015_facet_bundle.sql"),
    },
];

/// Errors surfaced by the migration runner.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum MigrationError {
    /// The database has been migrated to a schema version newer than
    /// anything this binary knows how to read. Refuse to open; an older
    /// binary touching a newer schema is the path to data loss.
    #[error(
        "database schema version {file_current} is newer than this binary supports (max {binary_max}); upgrade the application"
    )]
    SchemaTooNew {
        /// Highest version known to this binary.
        binary_max: u32,
        /// Version recorded in the database file.
        file_current: u32,
    },

    /// A SQLite-level error from `rusqlite`.
    #[error("sqlite error during migration: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Apply every migration whose version is strictly greater than the
/// version recorded in `schema_version`. Each migration runs in its own
/// transaction.
///
/// # Errors
///
/// - [`MigrationError::SchemaTooNew`] if the database has been migrated
///   past anything this binary knows about.
/// - [`MigrationError::Sqlite`] for any underlying `rusqlite` error.
pub fn apply_pending(conn: &mut Connection) -> Result<(), MigrationError> {
    // The `schema_version` table is itself part of the migration
    // infrastructure, not migration v1. Create it idempotently so a
    // fresh DB has somewhere to record version 0 (i.e. no migrations
    // yet applied) and an existing DB doesn't conflict.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (\
            version INTEGER NOT NULL PRIMARY KEY\
         )",
    )?;

    let current: u32 = {
        let raw: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )?;
        u32::try_from(raw).unwrap_or(0)
    };

    let binary_max = MIGRATIONS.last().map_or(0, |m| m.version);

    if current > binary_max {
        return Err(MigrationError::SchemaTooNew {
            binary_max,
            file_current: current,
        });
    }

    for migration in MIGRATIONS {
        if migration.version <= current {
            // Fast path: the pre-loop read already shows this applied, so a
            // fully-migrated open (the common case) opens no transaction and
            // takes no write lock at all.
            continue;
        }
        let tx = conn.transaction()?;
        // The pre-loop read was taken before we held the write lock. Another
        // process opening the same fresh mirror may have applied this
        // migration in the gap; now that the write lock (IMMEDIATE, set at
        // open) has serialised us behind it, re-read the version inside the
        // transaction and skip what it already did, rather than applying the
        // same migration a second time.
        let applied: u32 = {
            let raw: i64 = tx.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |row| row.get(0),
            )?;
            u32::try_from(raw).unwrap_or(0)
        };
        // A newer build may have committed migrations past what this binary
        // knows while we waited for the lock. The pre-loop `SchemaTooNew`
        // check was against the stale read; apply it to the re-read too, so
        // an older build refuses rather than skipping its own migration and
        // returning Ok against a schema it doesn't understand. (The tx rolls
        // back on this early return.)
        if applied > binary_max {
            return Err(MigrationError::SchemaTooNew {
                binary_max,
                file_current: applied,
            });
        }
        if migration.version <= applied {
            continue;
        }
        tx.execute_batch(migration.sql)?;
        tx.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![migration.version],
        )?;
        tx.commit()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    use super::*;

    fn fresh_conn() -> Connection {
        Connection::open_in_memory().expect("open in-memory db")
    }

    /// A database at schema `version`: migrations v1..=`version` only,
    /// replaying the applier's own steps, so a test can seed old-shape
    /// rows and then run the real applier for the remainder.
    fn migrated_through(version: u32) -> Connection {
        let conn = fresh_conn();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (\
                version INTEGER NOT NULL PRIMARY KEY\
             )",
        )
        .expect("bootstrap schema_version");
        for migration in MIGRATIONS.iter().filter(|m| m.version <= version) {
            conn.execute_batch(migration.sql)
                .expect("apply earlier migration");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                params![migration.version],
            )
            .expect("record version");
        }
        conn
    }

    /// Serialises the two concurrent-applier tests below: they share the
    /// one-shot busy-handler signal, so they must not run at the same time.
    static CONCURRENT_APPLIER_TEST: Mutex<()> = Mutex::new(());

    /// The applier thread's busy handler sends on this the first time its
    /// `BEGIN IMMEDIATE` meets the held lock — i.e. once it has finished its
    /// pre-loop version read and is now waiting. The main thread blocks on the
    /// receiving end, so there is no sleep and no race over "has it read yet".
    static APPLIER_BLOCKED: Mutex<Option<mpsc::SyncSender<()>>> = Mutex::new(None);

    fn signal_when_applier_blocks(_attempts: i32) -> bool {
        if let Some(tx) = APPLIER_BLOCKED.lock().unwrap().take() {
            let _ = tx.send(());
        }
        // Keep waiting for the lock; a tiny pause so we don't hot-spin while
        // the stand-in finishes and commits.
        std::thread::sleep(Duration::from_millis(1));
        true
    }

    /// A WAL mirror on disk at `version`: `schema_version` present and
    /// migrations v1..=`version` applied, so a test can start an applier part
    /// way through.
    fn file_mirror_at(path: &std::path::Path, version: u32) {
        let conn = Connection::open(path).expect("create mirror");
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             CREATE TABLE IF NOT EXISTS schema_version (\
                version INTEGER NOT NULL PRIMARY KEY\
             )",
        )
        .expect("init mirror");
        for migration in MIGRATIONS.iter().filter(|m| m.version <= version) {
            conn.execute_batch(migration.sql)
                .expect("apply earlier migration");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                params![migration.version],
            )
            .expect("record version");
        }
    }

    /// Run `apply_pending` on a fresh applier while a stand-in "other process"
    /// holds the write lock on a mirror at `start_version`. The applier reads
    /// that version, then blocks at its first `BEGIN IMMEDIATE`; once it is
    /// *provably* blocked — its busy handler has signalled, so no sleep and no
    /// race — `while_blocked` runs on the stand-in and the stand-in commits,
    /// releasing the lock. The applier then wakes, re-reads the version inside
    /// its transaction, and finishes. Returns the applier's result and the
    /// mirror's final recorded version.
    fn with_blocked_applier(
        start_version: u32,
        while_blocked: impl FnOnce(&Connection),
    ) -> (Result<(), MigrationError>, i64) {
        let _serialised = CONCURRENT_APPLIER_TEST.lock().unwrap();

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("schema.db");
        file_mirror_at(&path, start_version);

        // The stand-in grabs and holds the write lock, so our applier reads the
        // starting version then blocks.
        let blocker = Connection::open(&path).expect("open blocker");
        blocker
            .execute_batch("PRAGMA busy_timeout = 0")
            .expect("blocker busy_timeout");
        blocker
            .execute_batch("BEGIN IMMEDIATE")
            .expect("blocker takes the write lock");

        let (tx, rx) = mpsc::sync_channel::<()>(1);
        *APPLIER_BLOCKED.lock().unwrap() = Some(tx);

        // The applier, configured as the engine opens it: IMMEDIATE write
        // transactions, and a busy handler that signals the moment BEGIN waits.
        let mut applier = Connection::open(&path).expect("open applier");
        applier.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        applier
            .busy_handler(Some(signal_when_applier_blocks))
            .expect("applier busy handler");

        let worker = std::thread::spawn(move || apply_pending(&mut applier).map(|()| applier));

        // Deterministic hand-off: proceed only once the applier is blocked at
        // BEGIN, which means it has already done its pre-loop read.
        rx.recv()
            .expect("applier reached its blocked BEGIN IMMEDIATE");
        *APPLIER_BLOCKED.lock().unwrap() = None;

        while_blocked(&blocker);
        blocker.execute_batch("COMMIT").expect("blocker commits");

        let result = worker.join().expect("applier thread").map(|_applier| ());
        let version: i64 = Connection::open(&path)
            .expect("reopen mirror")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("read final version");
        (result, version)
    }

    /// The in-transaction re-read (the migration applier's concurrency guard):
    /// when another process applies the pending migrations in the gap between
    /// the applier's pre-loop version read and its acquiring the write lock,
    /// the applier must re-read the version *inside* its transaction and skip
    /// what that process already did — never run the same migration a second
    /// time (which errors, since the schema already has it). Deterministic: the
    /// applier is held at its BEGIN until it has provably read version 0, so
    /// without the re-read it re-runs migration v1 and this test is red.
    #[test]
    fn a_concurrent_applier_reruns_nothing_after_re_reading_the_version() {
        let latest = MIGRATIONS.last().unwrap().version;
        let (result, version) = with_blocked_applier(0, |blocker| {
            for migration in MIGRATIONS {
                blocker
                    .execute_batch(migration.sql)
                    .expect("blocker applies migration");
                blocker
                    .execute(
                        "INSERT INTO schema_version (version) VALUES (?1)",
                        params![migration.version],
                    )
                    .expect("blocker records version");
            }
        });
        result.expect("re-reading the version lets the applier skip, not double-apply");
        assert_eq!(
            version,
            i64::from(latest),
            "the mirror ends at the latest version, each migration applied exactly once"
        );
    }

    /// The in-transaction re-read also refuses a schema newer than this binary:
    /// if a newer build commits migrations past `binary_max` in the gap, the
    /// applier's re-read catches it and returns [`MigrationError::SchemaTooNew`]
    /// rather than skipping its own migration and reporting success against a
    /// schema it can't read. The pre-loop `SchemaTooNew` check never saw it —
    /// the stale read was still in range — so this exercises the in-transaction
    /// check specifically.
    #[test]
    fn a_concurrent_applier_refuses_a_schema_newer_than_it_knows() {
        let binary_max = MIGRATIONS.last().unwrap().version;
        let newer = binary_max + 1;
        let (result, version) = with_blocked_applier(0, |blocker| {
            // A newer build's version, past what this binary knows. Only the
            // recorded version matters to the guard, so no real schema change
            // is needed.
            blocker
                .execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    params![newer],
                )
                .expect("blocker records a newer version");
        });
        match result {
            Err(MigrationError::SchemaTooNew {
                binary_max: bm,
                file_current,
            }) => {
                assert_eq!(bm, binary_max);
                assert_eq!(file_current, newer);
            }
            other => panic!("expected SchemaTooNew from the in-transaction re-read, got {other:?}"),
        }
        assert_eq!(
            version,
            i64::from(newer),
            "the refused applier wrote nothing; only the newer version stands"
        );
    }

    #[test]
    fn migrations_array_is_strictly_increasing_and_starts_at_one() {
        assert!(!MIGRATIONS.is_empty(), "must ship at least one migration");
        assert_eq!(MIGRATIONS[0].version, 1, "first migration is v1");
        for pair in MIGRATIONS.windows(2) {
            assert!(
                pair[1].version > pair[0].version,
                "migration versions must strictly increase: {:?} -> {:?}",
                pair[0],
                pair[1],
            );
        }
    }

    /// Migration 0012's watermark triggers must cover every table whose
    /// rows project into the KDBX — and must NOT cover the tables whose
    /// writes are mirror-local (bumping on those would either re-dirty
    /// every save, e.g. the save-time blob GC, or owe phantom writes).
    ///
    /// A future migration adding a projected table MUST add its three
    /// `mutation_seq_*` triggers (and add the table to `PROJECTED`
    /// here); adding a mirror-local table goes in `MIRROR_LOCAL`. A
    /// table in neither list fails the test — the decision is forced,
    /// never silently defaulted.
    #[test]
    fn watermark_trigger_coverage_is_complete() {
        // Tables whose rows project into the KDBX. `setting` is special
        // (only `meta.%` keys project) and asserted separately.
        const PROJECTED: &[&str] = &[
            "entry",
            "entry_attachment",
            "entry_custom_data",
            "entry_custom_field",
            "entry_facets",
            "entry_history",
            "entry_protected",
            "entry_tag",
            "group",
            "group_facets",
            "meta_custom_data",
            "meta_custom_icon",
            "meta_deleted_object",
            "tag",
        ];
        // Mirror-local tables: never projected, must not bump.
        const MIRROR_LOCAL: &[&str] = &[
            "attachment_blob", // content-addressed pool; save-time GC must not re-dirty
            "conflict_entry",
            "conflict_entry_blob_ref",
            "peer_applied_head", // the peer copy last merged per owner; describes this mirror
            "smart_folder",      // engine-local sidebar state
            "schema_version",    // migration bookkeeping
            "setting",           // handled by the conditional meta.% triggers
        ];

        let mut conn = fresh_conn();
        apply_pending(&mut conn).expect("apply");

        let tables: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .expect("prepare")
            .query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();

        let trigger_count = |table: &str| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'trigger' AND tbl_name = ?1 AND name LIKE 'mutation_seq_%'",
                params![table],
                |r| r.get(0),
            )
            .expect("trigger count")
        };

        for table in &tables {
            let table = table.as_str();
            if PROJECTED.contains(&table) {
                assert_eq!(
                    trigger_count(table),
                    3,
                    "projected table `{table}` must carry INSERT/UPDATE/DELETE \
                     mutation_seq triggers"
                );
            } else if MIRROR_LOCAL.contains(&table) {
                // `setting` carries the three conditional meta.% triggers;
                // `attachment_blob` one, for its projected Protected flag
                // (migration 0015); every other mirror-local table none.
                let want = match table {
                    "setting" => 3,
                    "attachment_blob" => 1,
                    _ => 0,
                };
                assert_eq!(
                    trigger_count(table),
                    want,
                    "mirror-local table `{table}` has unexpected mutation_seq triggers"
                );
            } else {
                panic!(
                    "table `{table}` is in neither PROJECTED nor MIRROR_LOCAL — \
                     decide whether its rows project into the KDBX and add it \
                     (plus triggers in a new migration if projected)"
                );
            }
        }
    }

    /// Migration 0012's watermark seeding is fail-safe asymmetric: a
    /// database that already holds vault content when the migration
    /// lands must come up DIRTY (its divergence from the KDBX is
    /// unknowable, and false-clean loses an unsaved mutation), while a
    /// brand-new database comes up settled.
    #[test]
    fn watermark_upgrade_seeds_existing_content_dirty() {
        let read_seq = |conn: &Connection, key: &str| -> i64 {
            conn.query_row(
                "SELECT value FROM setting WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .expect("read watermark row")
        };

        // Fresh database: every migration applies in one pass, no
        // content exists at 0012 time → settled 0/0.
        let mut fresh = fresh_conn();
        apply_pending(&mut fresh).expect("apply fresh");
        assert_eq!(read_seq(&fresh, "persistence.mutation_seq"), 0);
        assert_eq!(read_seq(&fresh, "persistence.persisted_seq"), 0);

        // Upgrade: build a pre-0012 database, give it vault content,
        // then run the real applier for the remainder → dirty 1/0.
        let mut upgraded = migrated_through(11);
        upgraded
            .execute(
                "INSERT INTO \"group\" (uuid, parent_uuid, name, created_at, modified_at)
                 VALUES ('root-uuid', NULL, 'Root', 0, 0)",
                [],
            )
            .expect("seed root group");

        apply_pending(&mut upgraded).expect("apply remainder");
        assert_eq!(
            read_seq(&upgraded, "persistence.mutation_seq"),
            1,
            "an upgraded mirror with existing content must read dirty"
        );
        assert_eq!(read_seq(&upgraded, "persistence.persisted_seq"), 0);
    }

    /// Migration 0013 replaces the per-facet conflict tables with one
    /// record per `(owner, entry)`. Rows parked under the old shape are
    /// dropped (they can't be re-sealed in SQL; the migration's header
    /// says what that costs), and their pool blobs stop being GC roots.
    #[test]
    fn whole_entry_upgrade_drops_old_parked_rows() {
        let mut conn = migrated_through(12);
        conn.execute_batch(
            "INSERT INTO conflict_entry (owner, entry_uuid, title) VALUES ('peer', 'e', 't');
             INSERT INTO conflict_entry_protected (owner, entry_uuid, field_name, wrapped_blob)
                 VALUES ('peer', 'e', 'Password', x'00');
             INSERT INTO conflict_entry_custom_field (owner, entry_uuid, field_name, value)
                 VALUES ('peer', 'e', 'note', 'v');
             INSERT INTO conflict_entry_attachment (owner, entry_uuid, attachment_name, blob_sha256)
                 VALUES ('peer', 'e', 'doc.txt', x'aa');",
        )
        .expect("seed old-shape parked rows");

        apply_pending(&mut conn).expect("apply 0013");

        let parked: i64 = conn
            .query_row("SELECT COUNT(*) FROM conflict_entry", [], |r| r.get(0))
            .expect("count");
        assert_eq!(parked, 0, "old-shape rows are dropped");
        let old_tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN \
                     ('conflict_entry_protected', 'conflict_entry_custom_field', \
                      'conflict_entry_attachment')",
                [],
                |r| r.get(0),
            )
            .expect("count tables");
        assert_eq!(old_tables, 0, "per-facet tables are gone");
        let columns: Vec<String> = conn
            .prepare("SELECT name FROM pragma_table_info('conflict_entry') ORDER BY cid")
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        assert_eq!(columns, ["owner", "entry_uuid", "entry_json"]);
    }

    #[test]
    fn apply_pending_records_max_version() {
        let mut conn = fresh_conn();
        apply_pending(&mut conn).expect("apply");
        let v: i64 = conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .expect("query");
        assert_eq!(
            u32::try_from(v).expect("non-negative"),
            MIGRATIONS.last().unwrap().version,
        );
    }

    #[test]
    fn apply_pending_is_idempotent() {
        let mut conn = fresh_conn();
        apply_pending(&mut conn).expect("first");
        apply_pending(&mut conn).expect("second");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM schema_version", [], |r| r.get(0))
            .expect("query");
        assert_eq!(
            usize::try_from(count).expect("non-negative"),
            MIGRATIONS.len()
        );
    }

    #[test]
    fn apply_pending_rejects_schema_newer_than_binary() {
        let mut conn = fresh_conn();
        apply_pending(&mut conn).expect("apply");
        let future = MIGRATIONS.last().unwrap().version + 1;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            params![future],
        )
        .expect("insert future");

        let err = apply_pending(&mut conn).expect_err("must reject");
        match err {
            MigrationError::SchemaTooNew {
                binary_max,
                file_current,
            } => {
                assert_eq!(binary_max, MIGRATIONS.last().unwrap().version);
                assert_eq!(file_current, future);
            }
            other => panic!("expected SchemaTooNew, got {other:?}"),
        }
    }
}
