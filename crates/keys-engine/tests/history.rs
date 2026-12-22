//! Integration tests for [`Engine::history`] (task 3.1 completion).
//!
//! Companion to `history_wrap.rs` (which covers reveal of protected
//! history fields). This file focuses on the structural-list surface:
//! ordering, empty-history behaviour, missing-entry errors, and the
//! invariant that protected plaintext never appears in the
//! [`HistoricEntry`] payload.

use std::sync::Arc;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{CustomFieldValue, HistoryPolicy, NewEntry};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{DbKey, Engine, EngineError, HistoricCustomField, KeyProvider, KeyProviderError};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

// ── test wiring (same shape as tests/history_wrap.rs) ──────────────────

#[derive(Debug)]
struct FixedKey([u8; 32]);

impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(self.0))
    }
}

#[derive(Debug, Clone)]
struct FixedProtector([u8; 32]);

impl FieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes(self.0))
    }
}

const SESSION_KEY_BYTES: [u8; 32] = [0x6c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

fn fresh_kdbx() -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(b"pw");
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector())).expect("create")
}

fn open_engine(path: &std::path::Path) -> Engine {
    Engine::open(path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open engine")
}

// ── tests ──────────────────────────────────────────────────────────────

#[test]
fn history_returns_empty_for_entry_without_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(root, NewEntry::new("solo"))
        .expect("add entry");

    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    assert!(
        history.is_empty(),
        "expected empty history, got {history:?}"
    );
}

#[test]
fn history_returns_snapshots_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("v0")
                .username("user-v0")
                .url("https://v0.example"),
        )
        .expect("add");

    // Three snapshotting edits — each one freezes the previous state
    // as a history snapshot and applies the new state to the live row.
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
        e.set_username("user-v1");
        e.set_url("https://v1.example");
    })
    .expect("edit v1");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v2");
        e.set_username("user-v2");
        e.set_url("https://v2.example");
    })
    .expect("edit v2");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v3");
        e.set_username("user-v3");
        e.set_url("https://v3.example");
    })
    .expect("edit v3");

    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    assert_eq!(history.len(), 3);

    // Oldest-first, with monotonically increasing history_index.
    assert_eq!(history[0].history_index, 0);
    assert_eq!(history[1].history_index, 1);
    assert_eq!(history[2].history_index, 2);

    assert_eq!(history[0].title, "v0");
    assert_eq!(history[0].username, "user-v0");
    assert_eq!(history[0].url, "https://v0.example");

    assert_eq!(history[1].title, "v1");
    assert_eq!(history[2].title, "v2");
}

#[test]
fn history_does_not_include_protected_plaintext() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("api").password(SecretString::from("ancient-secret")),
        )
        .expect("add");
    // Seed a protected custom field on the live entry…
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.set_custom_field(
            "Token",
            CustomFieldValue::Protected(SecretString::from("ancient-token")),
        );
    })
    .expect("set token");
    // …then rotate, snapshotting the prior state into history.
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_password(SecretString::from("modern-secret"));
        e.set_custom_field(
            "Token",
            CustomFieldValue::Protected(SecretString::from("modern-token")),
        );
    })
    .expect("rotate");

    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    assert_eq!(history.len(), 1, "one history snapshot expected");

    let snap = &history[0];
    // A withheld field has nowhere to put a value, and the listing has no
    // password field.
    assert_eq!(snap.custom_fields, [withheld("Token", true)]);
}

fn plain(name: &str, value: &str) -> HistoricCustomField {
    HistoricCustomField::Plain {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn withheld(name: &str, is_protected: bool) -> HistoricCustomField {
    HistoricCustomField::Withheld {
        name: name.to_owned(),
        is_protected,
    }
}

#[test]
fn a_field_protected_anywhere_has_no_value_in_any_version() {
    // `Pin` is plain in the first version, then protected in the live entry.
    // `Code` is protected in the middle version only. Both were stored in
    // the clear at some point, and neither value may be listed. `Site` was
    // never protected, so its value is. The flag stays what each version's is.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    let clear = |v: &str| CustomFieldValue::Plain(v.to_owned());
    let sealed = |v: &str| CustomFieldValue::Protected(SecretString::from(v.to_owned()));
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.set_custom_field("Pin", clear("pin-in-the-clear"));
        e.set_custom_field("Code", clear("code-in-the-clear"));
        e.set_custom_field("Site", clear("site-a"));
    })
    .expect("seed");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_custom_field("Code", sealed("code-sealed"));
        e.set_custom_field("Site", clear("site-b"));
    })
    .expect("protect Code");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_custom_field("Code", clear("code-live"));
        e.set_custom_field("Pin", sealed("pin-sealed"));
    })
    .expect("protect Pin");
    let mut engine = open_engine(&dir.path().join("keys.db"));
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    let fields: Vec<_> = history.iter().map(|v| v.custom_fields.clone()).collect();
    assert_eq!(
        fields,
        [
            vec![
                withheld("Code", false),
                withheld("Pin", false),
                plain("Site", "site-a"),
            ],
            vec![
                withheld("Code", true),
                withheld("Pin", false),
                plain("Site", "site-b"),
            ],
        ]
    );
    // The value is still there for a caller that asks for it.
    let pin = engine
        .reveal_history_field(id.0, &history[0].id, "Pin")
        .expect("reveal");
    assert_eq!(pin.expose_secret(), "pin-in-the-clear");
}

#[test]
fn an_unprotected_login_code_secret_is_withheld_and_nothing_prints_a_value() {
    // Another client can store a login-code secret unprotected. The listing
    // says so, and doesn't carry it; nor does `Debug` show any value.
    const SEED: &str = "JBSWY3DPEHPK3PXP";
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("v0")
                .username("user-in-v0")
                .url(format!("otpauth://totp/x?secret={SEED}")),
        )
        .expect("add");
    let clear = |v: &str| CustomFieldValue::Plain(v.to_owned());
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        for name in [
            "HmacOtp-Secret-Hex",
            "OTPAuth",
            "TOTP",
            "TOTP Seed",
            "TimeOtp-Secret-Base32",
            "otp",
        ] {
            e.set_custom_field(name, clear(SEED));
        }
        e.set_custom_field("TOTP Settings", clear("30;6"));
        e.set_notes("note-in-v0");
    })
    .expect("seed");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| e.set_title("v1"))
        .expect("edit");
    let mut engine = open_engine(&dir.path().join("keys.db"));
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    assert_eq!(
        history[0].custom_fields,
        [
            withheld("HmacOtp-Secret-Hex", false),
            withheld("OTPAuth", false),
            withheld("TOTP", false),
            withheld("TOTP Seed", false),
            plain("TOTP Settings", "30;6"),
            withheld("TimeOtp-Secret-Base32", false),
            withheld("otp", false),
        ]
    );
    let seed = engine
        .reveal_history_field(id.0, &history[0].id, "otp")
        .expect("reveal");
    assert_eq!(seed.expose_secret(), SEED);

    let printed = format!("{history:?} {:?}", history[0].id);
    assert!(printed.contains("TOTP Settings"), "names can show");
    for hidden in [
        SEED,
        "30;6",
        "user-in-v0",
        "note-in-v0",
        history[0].id.as_str(),
    ] {
        assert!(!printed.contains(hidden), "Debug shows {hidden}: {printed}");
    }
}

#[test]
fn a_listed_attachment_can_be_read_by_the_name_listed() {
    // A vault file can't hold a vertical tab, so a saved file drops it. The
    // listing and the read have to agree on that before a save too.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v\u{b}0")).expect("add");
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.attach("no\u{b}tes.txt", b"contents".to_vec(), false);
    })
    .expect("attach");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| e.set_title("v1"))
        .expect("edit");
    let mut engine = open_engine(&dir.path().join("keys.db"));
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let version = &engine.history(id.0).expect("history")[0];
    assert_eq!(version.title, "v0");
    let name = &version.attachments[0].name;
    assert_eq!(name, "notes.txt");
    let bytes = engine
        .history_attachment_bytes(id.0, &version.id, name)
        .expect("the listed name reads");
    assert_eq!(bytes, b"contents");
}

#[test]
fn history_populates_widened_structural_fields() {
    // Phase 6.5 widening: HistoricEntry now mirrors EntryFull's
    // structural shape — notes, tags, icon, timestamps, strength
    // bucket/entropy, url_host — rather than the narrower
    // title/username/url shape.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("v0")
                .username("alice")
                .url("https://v0.example/path")
                .password(SecretString::from("Tr0ub4dor&3-original")),
        )
        .expect("add");

    // Seed v0 metadata, then snapshot-edit to v1. v0 is what lands
    // in history; v1 is the live row.
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.set_notes("old notes");
        e.set_tags(vec!["one".into(), "two".into()]);
        e.set_icon_id(7);
    })
    .expect("seed v0 metadata");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
        e.set_notes("new notes");
        e.set_tags(vec!["three".into()]);
        e.set_icon_id(3);
        e.set_password(SecretString::from("rotated-password-789!"));
    })
    .expect("edit v1");

    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let history = engine.history(id.0).expect("history");
    assert_eq!(history.len(), 1);
    let snap = &history[0];

    assert_eq!(snap.title, "v0");
    assert_eq!(snap.username, "alice");
    assert_eq!(snap.url, "https://v0.example/path");
    assert_eq!(snap.url_host, "v0.example");
    assert_eq!(snap.notes, "old notes");
    assert_eq!(snap.tags, vec!["one".to_string(), "two".to_string()]);
    match snap.icon {
        keys_engine::IconRef::Builtin(7) => {}
        ref other => panic!("expected Builtin(7), got {other:?}"),
    }
    // Snapshot password is non-empty → strength must populate.
    assert!(
        snap.password_strength_bucket.is_some(),
        "expected strength bucket on non-empty snapshot password"
    );
    assert!(
        snap.password_entropy.unwrap_or(0.0) > 0.0,
        "expected positive entropy"
    );
    assert!(snap.created_at > 0, "created_at should be populated");
    assert!(snap.modified_at > 0, "modified_at should be populated");
}

#[test]
fn history_returns_not_found_for_missing_uuid() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let kdbx = fresh_kdbx();

    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    let err = engine
        .history(Uuid::new_v4())
        .expect_err("missing uuid should be NotFound");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "entry"),
        other => panic!("expected NotFound {{ entity: \"entry\" }}, got {other:?}"),
    }
}
