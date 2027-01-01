//! Integration tests for [`Engine::search_by_service`] (task 7.2).
//!
//! Exercises the two matching tiers (same host, same PSL site), scheme-less
//! stored URLs, recycle-bin exclusion, and ranking by recency.

use std::sync::Arc;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::NewEntry;
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{DbKey, Engine, KeyProvider, KeyProviderError, PermanentDelete};
use secrecy::SecretString;
use uuid::Uuid;

// ── test wiring (mirrors crates/keys-engine/tests/search.rs) ────────────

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

const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

fn fresh_kdbx() -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(b"pw");
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector())).expect("create")
}

fn open_engine(path: &std::path::Path) -> Engine {
    Engine::open(path, &FixedKey(DB_KEY_BYTES), protector()).expect("open engine")
}

fn engine_with<F>(setup: F) -> (Engine, tempfile::TempDir)
where
    F: FnOnce(&mut Kdbx<Unlocked>),
{
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    setup(&mut kdbx);
    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    (engine, dir)
}

// ── tests ──────────────────────────────────────────────────────────────

#[test]
fn search_by_service_empty_identifier_returns_empty() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("g").url("https://google.com"))
            .expect("add");
    });

    let got = engine.search_by_service("", 10).expect("search");
    assert!(got.is_empty(), "got {got:?}");
    let got = engine.search_by_service("   ", 10).expect("ws");
    assert!(got.is_empty(), "got {got:?}");
}

#[test]
fn search_by_service_zero_limit_returns_empty() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("g").url("https://google.com"))
            .expect("add");
    });

    let rows = engine.search_by_service("google.com", 0).expect("search");
    assert!(rows.is_empty(), "got {rows:?}");
}

#[test]
fn search_by_service_exact_host_match() {
    // Tier 1 — exact url_host equality.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("google").url("https://google.com"))
            .expect("add");
        kdbx.add_entry(root, NewEntry::new("github").url("https://github.com"))
            .expect("add");
    });

    let rows = engine.search_by_service("google.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "google");
}

#[test]
fn search_by_service_exact_host_case_insensitive() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        // url_host is lowercased at ingest, so this stores `google.com`.
        kdbx.add_entry(root, NewEntry::new("g").url("https://Google.COM"))
            .expect("add");
    });

    let rows = engine.search_by_service("GOOGLE.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
}

#[test]
fn search_by_service_full_url_identifier() {
    // Identifier is a full URL — host should be extracted and used
    // for matching.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(
            root,
            NewEntry::new("google").url("https://accounts.google.com"),
        )
        .expect("add");
    });

    let rows = engine
        .search_by_service("https://accounts.google.com/signin?continue=/", 10)
        .expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "google");
}

#[test]
fn search_by_service_etld1_subdomain_to_apex() {
    // Tier 2 — identifier is a subdomain, entry is at apex.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("g-apex").url("https://google.com"))
            .expect("add");
    });

    let rows = engine
        .search_by_service("accounts.google.com", 10)
        .expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "g-apex");
}

#[test]
fn search_by_service_etld1_apex_to_subdomain() {
    // Tier 2 — identifier is the apex, entry is on a subdomain.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(
            root,
            NewEntry::new("g-sub").url("https://accounts.google.com"),
        )
        .expect("add");
    });

    let rows = engine.search_by_service("google.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "g-sub");
}

#[test]
fn search_by_service_etld1_handles_two_label_suffix() {
    // bbc.co.uk should match news.bbc.co.uk via eTLD+1.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("bbc").url("https://news.bbc.co.uk"))
            .expect("add");
    });

    let rows = engine.search_by_service("bbc.co.uk", 10).expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "bbc");
}

#[test]
fn search_by_service_matches_a_custom_scheme_host_exactly() {
    // A non-special scheme still carries a host (`url_host` is
    // `my-service-marker`), matched exactly under that scheme; a bare
    // identifier is a web host, so it doesn't reach it.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(
            root,
            NewEntry::new("legacy").url("legacy-app-id://my-service-marker/x"),
        )
        .expect("add");
    });

    let rows = engine
        .search_by_service("legacy-app-id://my-service-marker", 10)
        .expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "legacy");
    let rows = engine
        .search_by_service("my-service-marker", 10)
        .expect("search");
    assert_eq!(rows.len(), 0, "got {rows:?}");
    let rows = engine
        .search_by_service("legacy-app-id://service-marker", 10)
        .expect("search");
    assert_eq!(rows.len(), 0, "got {rows:?}");
}

#[test]
fn search_by_service_ranks_tiers_in_order() {
    // Same host ranks ahead of same site; text that merely contains
    // the identifier is no match at all.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(
            root,
            NewEntry::new("substr").url("notes-about-google.com-here"),
        )
        .expect("add");
        kdbx.add_entry(
            root,
            NewEntry::new("lookalike").url("https://notgoogle.com"),
        )
        .expect("add");
        kdbx.add_entry(
            root,
            NewEntry::new("etld1").url("https://accounts.google.com"),
        )
        .expect("add");
        kdbx.add_entry(root, NewEntry::new("exact").url("https://google.com"))
            .expect("add");
    });

    let rows = engine.search_by_service("google.com", 10).expect("search");
    let titles: Vec<&str> = rows.iter().map(|r| r.title.as_str()).collect();
    assert_eq!(titles, ["exact", "etld1"]);
}

#[test]
fn search_by_service_reads_a_scheme_less_url_as_a_host() {
    // No scheme, so `url_host` is empty; the stored URL is read as a
    // bare host under the same rules as the identifier.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("bare").url("example.net/login"))
            .expect("add");
    });

    for identifier in ["example.net", "https://accounts.example.net/x"] {
        let rows = engine.search_by_service(identifier, 10).expect("search");
        assert_eq!(rows.len(), 1, "{identifier}");
        assert_eq!(rows[0].title, "bare", "{identifier}");
    }
    for identifier in ["net", "notexample.net", "pal.example.org"] {
        let rows = engine.search_by_service(identifier, 10).expect("search");
        assert_eq!(rows.len(), 0, "{identifier}: got {rows:?}");
    }
}

#[test]
fn search_by_service_keeps_tenants_ips_and_non_web_urls_apart() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        for (title, url) in [
            ("alice", "https://alice.github.io"),
            ("bob", "https://bob.github.io"),
            ("router", "http://10.0.1.1/"),
            ("loopback6", "http://[::1]:8080/"),
            ("support-mail", "mailto:help@example.com"),
            ("bank-app", "androidapp://com.mybank.app"),
        ] {
            kdbx.add_entry(root, NewEntry::new(title).url(url))
                .expect("add");
        }
    });

    let titles = |identifier: &str| -> Vec<String> {
        engine
            .search_by_service(identifier, 10)
            .expect("search")
            .into_iter()
            .map(|r| r.title)
            .collect()
    };
    assert_eq!(titles("https://docs.alice.github.io/"), ["alice"]);
    assert_eq!(titles("github.io"), [] as [&str; 0]);
    assert_eq!(titles("192.168.1.1"), [] as [&str; 0]);
    assert_eq!(titles("http://10.0.1.1:8443/"), ["router"]);
    assert_eq!(titles("http://[::1]/"), ["loopback6"]);
    // A `mailto:` URL names no site; an app package is no web host, not
    // even the one its name spells, and is found under its own scheme.
    assert_eq!(titles("example.com"), [] as [&str; 0]);
    assert_eq!(titles("https://mybank.app"), [] as [&str; 0]);
    assert_eq!(titles("com.mybank.app"), [] as [&str; 0]);
    assert_eq!(titles("androidapp://com.mybank.app"), ["bank-app"]);
}

/// A non-web entry is offered only to an identifier of its own scheme
/// and host, and a non-web identifier gets no web entry; same-site means
/// the same registrable domain, not a label suffix; and `www.` as a
/// public-suffix tenant's own name is not stripped.
#[test]
fn search_by_service_matches_scheme_kind_and_registrable_domain() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        for (title, url) in [
            ("cash-app", "androidapp://com.squareup.cash"),
            ("paypal", "https://www.paypal.com/signin"),
            ("router", "http://10.0.1.1/"),
            ("bucket", "https://mybucket.s3.amazonaws.com"),
            ("www-tenant", "https://www.github.io"),
        ] {
            kdbx.add_entry(root, NewEntry::new(title).url(url))
                .expect("add");
        }
    });

    let titles = |identifier: &str| -> Vec<String> {
        engine
            .search_by_service(identifier, 10)
            .expect("search")
            .into_iter()
            .map(|r| r.title)
            .collect()
    };
    let none: [&str; 0] = [];
    // An app entry is not offered on the web page its package reverses to.
    assert_eq!(titles("https://com.squareup.cash/"), none);
    assert_eq!(titles("androidapp://com.squareup.cash"), ["cash-app"]);
    // A non-web host is exact: `www.` names another app.
    assert_eq!(titles("androidapp://www.com.squareup.cash"), none);
    // A non-web identifier gets no web entry, and its opaque host is no
    // site an IP entry could fall under.
    assert_eq!(titles("androidapp://login.paypal.com"), none);
    assert_eq!(titles("foo://1.1"), none);
    // One S3 bucket is its own site, not part of `amazonaws.com`.
    assert_eq!(titles("https://console.amazonaws.com"), none);
    assert_eq!(titles("https://mybucket.s3.amazonaws.com/x"), ["bucket"]);
    // `www.github.io` is a tenant, not GitHub's own `github.io`.
    assert_eq!(titles("https://github.io"), none);
    assert_eq!(titles("https://www.github.io/login"), ["www-tenant"]);
}

/// A stored `www.` host is the page's own site whichever way the
/// identifier spells it: exact tier, ahead of a sibling subdomain. The
/// sibling is newer and sorts first by uuid, so it would win any tie.
#[test]
fn search_by_service_stored_www_host_is_an_exact_match() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(
            root,
            NewEntry::new("www")
                .url("https://www.example.com")
                .with_uuid(Uuid::from_u128(u128::MAX)),
        )
        .expect("add");
        kdbx.add_entry(
            root,
            NewEntry::new("sibling")
                .url("https://mail.example.com")
                .with_uuid(Uuid::from_u128(1)),
        )
        .expect("add");
    });

    for identifier in ["https://www.example.com/login", "example.com"] {
        let rows = engine.search_by_service(identifier, 10).expect("search");
        assert_eq!(rows.len(), 2, "{identifier}");
        assert_eq!(rows[0].title, "www", "{identifier}");
    }
}

#[test]
fn search_by_service_excludes_recycled_entries() {
    let (mut engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("alive").url("https://google.com"))
            .expect("add");
        kdbx.add_entry(root, NewEntry::new("doomed").url("https://google.com"))
            .expect("add");
    });

    // A `Vault::empty`-based fixture has the bin DISABLED, under which
    // `recycle_entry` permanently deletes — the exclusion would pass
    // vacuously with no recycled row ever existing. Enable the bin so
    // "doomed" genuinely sits in it.
    engine.set_recycle_bin(true, None).expect("enable bin");

    // Find the "doomed" uuid and recycle it.
    let doomed_uuid: Uuid = {
        let all = engine
            .search_by_service("google.com", 10)
            .expect("pre-recycle");
        all.iter()
            .find(|s| s.title == "doomed")
            .expect("doomed present")
            .uuid
    };
    engine
        .recycle_entry(doomed_uuid, PermanentDelete::Allow)
        .expect("recycle");

    let rows = engine.search_by_service("google.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "alive");
}

#[test]
fn search_by_service_bin_filter_is_by_subtree_membership_not_flag() {
    // The discriminating warm-mirror case (mirrors
    // search_bin_filter_is_by_subtree_membership_not_flag in search.rs):
    // recycling a GROUP re-parents it under the bin but leaves its
    // descendant entries' `is_recycled = 0` until the next ingest
    // re-derives the flag from ancestry. A flag-based filter would keep
    // serving the buried entry to the service lookup in exactly the
    // state a client fills from right after the mutation.
    let (mut engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("alive").url("https://google.com"))
            .expect("add");
    });
    engine.set_recycle_bin(true, None).expect("enable bin");
    engine.ensure_recycle_bin().expect("ensure bin");

    let root = engine
        .group_tree()
        .expect("tree")
        .into_iter()
        .find(|g| g.parent_uuid.is_none())
        .expect("root")
        .uuid;
    let doomed_group = engine
        .create_group(
            root,
            keys_engine::NewGroupFields {
                name: "Doomed".into(),
                notes: String::new(),
                icon: keys_engine::IconRef::Builtin(0),
            },
        )
        .expect("create group");
    engine
        .create_entry(
            doomed_group,
            keys_engine::NewEntryFields {
                title: "buried".into(),
                username: String::new(),
                url: "https://google.com".into(),
                notes: String::new(),
                password: SecretString::from("pw"),
                icon: keys_engine::IconRef::Builtin(0),
                expires_at: None,
                custom_fields: Vec::new(),
                tags: Vec::new(),
            },
        )
        .expect("create entry");

    // Both visible while the group is live.
    assert_eq!(
        engine
            .search_by_service("google.com", 10)
            .expect("pre-recycle")
            .len(),
        2
    );

    engine.recycle_group(doomed_group).expect("recycle group");

    // Warm mirror, flag still 0 on the buried entry — membership must
    // decide anyway.
    let rows = engine.search_by_service("google.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "alive");
}

#[test]
fn search_by_service_with_bin_disabled_treats_every_entry_as_live() {
    // Disabling the bin erases the live/binned distinction (matching
    // Engine::search's ExcludeRecycled): entries still sitting under
    // the old bin subtree come back into lookup results rather than
    // being filtered by their stale `is_recycled` flag.
    let (mut engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("alive").url("https://google.com"))
            .expect("add");
        kdbx.add_entry(root, NewEntry::new("binned").url("https://google.com"))
            .expect("add");
    });
    engine.set_recycle_bin(true, None).expect("enable bin");

    let binned_uuid: Uuid = engine
        .search_by_service("google.com", 10)
        .expect("pre-recycle")
        .iter()
        .find(|s| s.title == "binned")
        .expect("binned present")
        .uuid;
    engine
        .recycle_entry(binned_uuid, PermanentDelete::Allow)
        .expect("recycle");
    assert_eq!(
        engine
            .search_by_service("google.com", 10)
            .expect("bin on")
            .len(),
        1
    );

    engine.set_recycle_bin(false, None).expect("disable bin");

    let rows = engine.search_by_service("google.com", 10).expect("bin off");
    assert_eq!(rows.len(), 2);
}

#[test]
fn search_by_service_respects_limit() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        for i in 0..5 {
            kdbx.add_entry(
                root,
                NewEntry::new(format!("g{i}")).url("https://google.com"),
            )
            .expect("add");
        }
    });

    let rows = engine.search_by_service("google.com", 3).expect("search");
    assert_eq!(rows.len(), 3);
}

#[test]
fn search_by_service_no_match_returns_empty() {
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("g").url("https://google.com"))
            .expect("add");
    });

    let rows = engine
        .search_by_service("unrelated.example", 10)
        .expect("search");
    assert!(rows.is_empty(), "got {rows:?}");
}

#[test]
fn search_by_service_bare_host_identifier_works() {
    // Bare hostname (no scheme) — url::Url::parse fails, fallback
    // treats the input as a host directly.
    let (engine, _dir) = engine_with(|kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("g").url("https://google.com"))
            .expect("add");
    });

    let rows = engine.search_by_service("google.com", 10).expect("search");
    assert_eq!(rows.len(), 1);
}
