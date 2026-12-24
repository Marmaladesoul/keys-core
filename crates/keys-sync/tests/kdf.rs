//! Adopting and declining a peer's changed KDF settings (S3, S6, S12).
//!
//! A copy whose settings are within bounds waits for the user, kept in the
//! core's temp directory. Adopting it does only local work and covers
//! exactly the copy shown; declining it is kept across restarts, so the
//! same settings from the same device aren't asked about again.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{Account, Device, FakeEngine, FakeNet, Peer, SETTLE, until, vault, wanted};
use keys_sync::{
    ContentHash, DocId, IngestError, IngestOutcome, KdfBounds, KdfCostId, PeerKdf, PeerKdfChange,
    RefusalKind, SyncHint, SyncProblem, VaultId, VerbError,
};
// Only the tests behind `testing` name it.
#[cfg(feature = "testing")]
use keys_sync::status::MAX_KDF_CHANGES_PER_VAULT;

/// The settings a copy demands, by its first byte: `a…` one setting, `b…`
/// another, anything else none (it merges).
fn kdf_by_first_byte(copy: &[u8]) -> Result<IngestOutcome, IngestError> {
    let cost = match copy.first() {
        Some(b'a') => KdfCostId([0xaa; 32]),
        Some(b'b') => KdfCostId([0xbb; 32]),
        _ => return Ok(IngestOutcome::Merged),
    };
    Err(IngestError::KdfChange(PeerKdf {
        proposed: "Argon2id".to_owned(),
        bounds: KdfBounds::Within {
            weakens: false,
            strengthens: false,
            exceeds_constrained: false,
        },
        cost,
    }))
}

struct Two {
    net: FakeNet,
    account: Account,
    mine: Arc<Device>,
    other: Arc<Device>,
    me: Peer,
    v: VaultId,
    doc: DocId,
    engine: Arc<FakeEngine>,
}

async fn two() -> Two {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let v = vault("v");
    me.files.set(&v, b"one");
    let engine = me.unlock(&v).await;
    engine.script(kdf_by_first_byte);
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    Two {
        net,
        account,
        mine,
        other,
        me,
        v,
        doc,
        engine,
    }
}

impl Two {
    async fn asked(&self) -> PeerKdfChange {
        until("the question", || {
            self.me.status(&self.v).kdf_changes.len() == 1
        })
        .await;
        self.me.status(&self.v).kdf_changes[0].clone()
    }

    fn declined(&self) -> bool {
        self.me
            .status(&self.v)
            .problems
            .contains(&SyncProblem::PeerCopyRefused {
                owner: self.other.id(),
                kind: RefusalKind::KdfDeclined,
            })
    }

    fn temp_files(&self) -> Vec<PathBuf> {
        temp_files(&self.me.dirs.path().join("tmp"))
    }

    async fn rounds(&self, n: usize) {
        for _ in 0..n {
            self.me
                .service
                .hint(SyncHint::FileMayHaveChanged(self.v.clone()));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

fn temp_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

fn vault_file() -> PathBuf {
    PathBuf::from("/vaults/v.kdbx")
}

fn save_temp_dir() -> PathBuf {
    PathBuf::from("/save-temp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adopting_merges_the_copy_shown_and_lets_it_go() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;
    assert_eq!(change.hash, ContentHash::of(b"a-theirs"));
    assert_eq!(t.temp_files().len(), 1, "the copy waits, kept");

    let adopted =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(adopted, Ok(IngestOutcome::Merged));
    assert_eq!(
        *t.engine.adopted.lock().unwrap(),
        vec![(
            t.other.id(),
            b"a-theirs".to_vec(),
            KdfCostId([0xaa; 32]),
            vault_file(),
            Some(save_temp_dir())
        )]
    );
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
    until("the kept copy to go", || t.temp_files().is_empty()).await;

    // Answered: there is nothing left to adopt, and the copy isn't asked
    // about or merged again.
    let again =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(again, Err(VerbError::NoSuchKdfChange));
    t.rounds(3).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 1);
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_does_not_wait_for_the_network() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;

    // The document stops answering: a round's listing waits out the
    // transport's timeout. The adoption, local work only, doesn't.
    let faults = t.me.faults();
    faults
        .hang_list
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let adopted = tokio::time::timeout(
        common::tunables().transport_call_timeout / 2,
        t.me.service.adopt_peer_kdf(
            t.v.clone(),
            change.owner,
            change.hash,
            vault_file(),
            Some(save_temp_dir()),
        ),
    )
    .await;
    faults
        .hang_list
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(adopted, Ok(Ok(IngestOutcome::Merged)));
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_from_a_device_no_longer_in_the_roster_cannot_be_adopted() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;

    t.me.service.set_roster(t.account.roster(&[&t.mine]));
    until("the question to go", || {
        t.me.status(&t.v).kdf_changes.is_empty()
    })
    .await;
    until("the kept copy to go", || t.temp_files().is_empty()).await;
    let adopted =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(adopted, Err(VerbError::NoSuchKdfChange));
    assert_eq!(*t.engine.adopted.lock().unwrap(), Vec::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_copy_shown_can_be_adopted() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;

    let other_hash =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                ContentHash::of(b"something else"),
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(other_hash, Err(VerbError::NoSuchKdfChange));
    let other_device =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                t.mine.id(),
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(other_device, Err(VerbError::NoSuchKdfChange));

    // The kept copy changed under the core: it isn't the one shown.
    let kept = t.temp_files();
    assert_eq!(kept.len(), 1, "one kept copy");
    std::fs::write(&kept[0], b"a-swapped").expect("swap");
    let swapped =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(swapped, Err(VerbError::NoSuchKdfChange));
    assert_eq!(*t.engine.adopted.lock().unwrap(), Vec::new());

    // The next round fetches the copy again and asks again.
    t.rounds(2).await;
    let asked_again = t.asked().await;
    assert_eq!(asked_again.hash, change.hash);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adopting_needs_the_vault_unlocked() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;
    t.me.service.detach_engine(t.v.clone());
    let locked =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(locked, Err(VerbError::VaultLocked));
    assert_eq!(*t.engine.adopted.lock().unwrap(), Vec::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_copy_replaces_the_question() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-first");
    let first = t.asked().await;
    t.net.publish_as(&t.other, t.doc, 2, b"a-second");
    until("the newer question", || {
        t.me.status(&t.v)
            .kdf_changes
            .first()
            .is_some_and(|c| c.hash == ContentHash::of(b"a-second"))
    })
    .await;
    until("one kept copy", || t.temp_files().len() == 1).await;
    let stale =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                first.owner,
                first.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(stale, Err(VerbError::NoSuchKdfChange));
}

/// S12: a decline is kept across a relaunch, so a device can't ask again on
/// every launch with the same settings; other settings are asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decline_outlasts_a_relaunch_for_the_same_settings_only() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-first");
    let change = t.asked().await;
    let declined =
        t.me.service
            .decline_peer_kdf(t.v.clone(), change.owner, change.hash)
            .await;
    assert_eq!(declined, Ok(()));
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
    assert!(t.declined());
    until("the kept copy to go", || t.temp_files().is_empty()).await;

    // A later copy with the same settings: refused, not asked.
    t.net.publish_as(&t.other, t.doc, 2, b"a-second");
    until("the second copy to be read", || {
        t.engine.ingest_count() == 2
    })
    .await;
    t.rounds(2).await;
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
    assert!(t.declined());

    t.me.service.shutdown().await;
    let again = t.me.relaunch();
    again
        .service
        .set_roster(t.account.roster(&[&t.mine, &t.other]));
    again
        .service
        .set_desired(vec![wanted(&t.v, Some(t.doc))])
        .await
        .expect("desired");
    // Scripted before it is attached, so no copy merges unscripted.
    let engine = FakeEngine::new(&t.v, &again.files);
    engine.script(kdf_by_first_byte);
    again.attach(&t.v, &engine).await;
    t.net.publish_as(&t.other, t.doc, 3, b"a-third");
    until("the third copy to be read", || engine.ingest_count() >= 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(again.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
    assert!(
        again
            .status(&t.v)
            .problems
            .contains(&SyncProblem::PeerCopyRefused {
                owner: t.other.id(),
                kind: RefusalKind::KdfDeclined,
            })
    );

    // Other settings are a new question.
    t.net.publish_as(&t.other, t.doc, 4, b"b-fourth");
    until("the new question", || {
        again.status(&t.v).kdf_changes.len() == 1
    })
    .await;
}

/// A copy of the device's that merges makes its decline moot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merged_copy_clears_the_decline() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-first");
    let change = t.asked().await;
    t.me.service
        .decline_peer_kdf(t.v.clone(), change.owner, change.hash)
        .await
        .expect("decline");
    // The device's settings came back into line with the vault's.
    t.net.publish_as(&t.other, t.doc, 2, b"plain");
    until("the merge", || !t.declined()).await;
    // Its old settings would be asked about again now.
    t.net.publish_as(&t.other, t.doc, 3, b"a-again");
    until("the question again", || {
        t.me.status(&t.v).kdf_changes.len() == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_on_a_vault_not_syncing_is_refused() {
    let t = two().await;
    let other = vault("other");
    let refused =
        t.me.service
            .decline_peer_kdf(other, t.other.id(), ContentHash::of(b"x"))
            .await;
    assert_eq!(refused, Err(VerbError::NotRunning));
}

/// The settings a copy demands, by its first byte: `s…` stronger, `w…`
/// weaker, `c…` stronger but past what a memory-constrained process can
/// open; anything else none (it merges).
fn kdf_by_strength(copy: &[u8]) -> Result<IngestOutcome, IngestError> {
    let (bounds, cost) = match copy.first() {
        Some(b's') => (STRONGER, KdfCostId([0x5e; 32])),
        Some(b'w') => (WEAKER, KdfCostId([0x3a; 32])),
        Some(b'c') => (
            KdfBounds::Within {
                weakens: false,
                strengthens: true,
                exceeds_constrained: true,
            },
            KdfCostId([0xc0; 32]),
        ),
        // Neither weaker nor stronger: only the parallelism differs.
        Some(b'p') => (
            KdfBounds::Within {
                weakens: false,
                strengthens: false,
                exceeds_constrained: false,
            },
            KdfCostId([0x9a; 32]),
        ),
        _ => return Ok(IngestOutcome::Merged),
    };
    Err(IngestError::KdfChange(PeerKdf {
        proposed: "Argon2id".to_owned(),
        bounds,
        cost,
    }))
}

const STRONGER: KdfBounds = KdfBounds::Within {
    weakens: false,
    strengthens: true,
    exceeds_constrained: false,
};

const WEAKER: KdfBounds = KdfBounds::Within {
    weakens: true,
    strengthens: false,
    exceeds_constrained: false,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_stronger_settings_every_process_can_open_are_adopted_without_asking() {
    for (copy, unasked) in [
        (&b"s-stronger"[..], true),
        (b"w-weaker", false),
        (b"c-past-autofill", false),
        (b"p-other-threads", false),
    ] {
        let t = two().await;
        t.engine.script(kdf_by_strength);
        t.net.publish_as(&t.other, t.doc, 1, copy);
        let change = t.asked().await;
        assert_eq!(
            change.adopt_without_asking,
            unasked,
            "{}",
            String::from_utf8_lossy(copy)
        );
        // Nothing is adopted until the client asks for it.
        tokio::time::sleep(SETTLE).await;
        assert_eq!(t.engine.adopt_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unasked_adoption_whose_copy_fails_to_open_waits_for_the_user() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    t.engine.adopt_refuses_key.store(true, Ordering::SeqCst);
    t.net.publish_as(&t.other, t.doc, 1, b"s-stronger");
    let change = t.asked().await;
    assert!(change.adopt_without_asking);

    let adopted =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(
        adopted,
        Err(VerbError::AdoptFailed(
            keys_sync::MergeFailure::WrongKeyForCopy
        ))
    );
    // Still waiting, now for the user, and not offered unasked again by
    // later rounds while the same copy waits.
    t.rounds(3).await;
    tokio::time::sleep(SETTLE).await;
    let waiting = t.me.status(&t.v).kdf_changes;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].hash, change.hash);
    assert!(!waiting[0].adopt_without_asking);
    assert_eq!(t.engine.adopt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(t.engine.ingest_count(), 1, "the copy isn't fetched again");

    // The user can still adopt it once it opens.
    t.engine.adopt_refuses_key.store(false, Ordering::SeqCst);
    let adopted =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(adopted, Ok(IngestOutcome::Merged));
}

/// An unasked adoption is judged against the vault's settings as they are
/// when it runs: if they have moved since the change was raised (another
/// adoption, or a change made here) so the copy would now weaken the vault,
/// it is refused and raised again for the user, never adopted unasked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unasked_adoption_the_vault_has_since_outgrown_waits_for_the_user() {
    let t = two().await;
    let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let judge = Arc::clone(&moved);
    t.engine.script(move |copy| {
        if judge.load(Ordering::SeqCst) {
            Err(IngestError::KdfChange(PeerKdf {
                proposed: "Argon2id".to_owned(),
                bounds: WEAKER,
                cost: KdfCostId([0x5e; 32]),
            }))
        } else {
            kdf_by_strength(copy)
        }
    });
    t.net.publish_as(&t.other, t.doc, 1, b"s-stronger");
    let change = t.asked().await;
    assert!(change.adopt_without_asking);

    // The vault's settings move past the copy's before the client adopts.
    moved.store(true, Ordering::SeqCst);
    *t.engine.judged_now.lock().unwrap() = Some(WEAKER);
    let adopted =
        t.me.service
            .adopt_peer_kdf(
                t.v.clone(),
                change.owner,
                change.hash,
                vault_file(),
                Some(save_temp_dir()),
            )
            .await;
    assert_eq!(adopted, Err(VerbError::NoSuchKdfChange));
    assert!(t.engine.adopted.lock().unwrap().is_empty());

    // Raised again, judged afresh: a weakening, for the user.
    until("the change to be raised again", || {
        t.me.status(&t.v)
            .kdf_changes
            .first()
            .is_some_and(|c| c.hash == change.hash && c.weakens)
    })
    .await;
    let again = &t.me.status(&t.v).kdf_changes[0];
    assert!(!again.adopt_without_asking);
}

// ---- another account's devices ------------------------------------------

/// Another account's device's copy is never marked to adopt without asking,
/// however much stronger its settings; and a change one of the account's own
/// devices proposed stops being, once that device is only another account's.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_accounts_stronger_settings_always_wait_for_the_user() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    let them = Account::new();
    let theirs = them.device();
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&theirs])]));
    t.net.publish_as(&theirs, t.doc, 1, b"s-stronger");
    let change = t.asked().await;
    assert_eq!(change.owner, theirs.id());
    assert!(!change.adopt_without_asking);
    // The user can still say yes.
    t.me.service
        .adopt_peer_kdf(
            t.v.clone(),
            change.owner,
            change.hash,
            vault_file(),
            Some(save_temp_dir()),
        )
        .await
        .expect("adopted");

    let t = two().await;
    t.engine.script(kdf_by_strength);
    t.net.publish_as(&t.other, t.doc, 1, b"s-stronger");
    assert!(t.asked().await.adopt_without_asking);
    // The device leaves the account, and another account lists it as its own.
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&t.other])]));
    t.me.service.set_roster(t.account.roster(&[&t.mine]));
    until("the change to wait for the user", || {
        t.me.status(&t.v)
            .kdf_changes
            .iter()
            .any(|change| !change.adopt_without_asking)
    })
    .await;
}

/// However many questions another account's devices raise, one of the
/// account's own devices' is still asked.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_accounts_questions_do_not_crowd_out_an_own_devices() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    // One account each: an account's devices share one budget of merges.
    let theirs: Vec<_> = (0..MAX_KDF_CHANGES_PER_VAULT)
        .map(|_| {
            let account = Account::new();
            let device = account.device();
            (account, device)
        })
        .collect();
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others(std::array::from_fn::<_, MAX_KDF_CHANGES_PER_VAULT, _>(
            |i| theirs[i].0.listing(&[&theirs[i].1]),
        )),
    );
    for (_, device) in &theirs {
        t.net.publish_as(device, t.doc, 1, b"w-weaker");
    }
    until("their questions", || {
        t.me.status(&t.v).kdf_changes.len() == MAX_KDF_CHANGES_PER_VAULT
    })
    .await;
    t.net.publish_as(&t.other, t.doc, 1, b"s-stronger");
    until("the own device's question", || {
        t.me.status(&t.v)
            .kdf_changes
            .iter()
            .any(|change| change.owner == t.other.id() && change.adopt_without_asking)
    })
    .await;
}

/// However many devices another account asks a question from, one waits at a
/// time, so a third account's is still asked.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_accounts_questions_do_not_crowd_out_a_third_accounts() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    let (many, one) = common::hostile_then_honest();
    let asking: Vec<_> = (0..common::tunables().derive_burst)
        .map(|_| many.device())
        .collect();
    let honest = one.device();
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([
            many.listing(&asking.iter().collect::<Vec<_>>()),
            one.listing(&[&honest]),
        ]),
    );
    for device in &asking {
        t.net.publish_as(device, t.doc, 1, b"w-weaker");
    }
    until("their budget to run dry", || {
        t.engine.ingest_count() == asking.len()
    })
    .await;
    t.net.publish_as(&honest, t.doc, 1, b"s-stronger");
    until("the third account's question", || {
        t.me.status(&t.v)
            .kdf_changes
            .iter()
            .any(|change| change.owner == honest.id())
    })
    .await;
    assert_eq!(t.me.status(&t.v).kdf_changes.len(), 2, "one each");
}

/// What the user declined from one account is asked about all the same from
/// another, and is still declined from the first once it has been off the
/// vault's list.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_declined_from_one_account_are_asked_about_from_another() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    let (first, second) = (Account::new(), Account::new());
    let (of_first, of_second) = (first.device(), second.device());
    let list = |accounts| {
        t.me.service
            .set_other_accounts_for_testing(t.v.clone(), accounts);
    };
    list(common::others([first.listing(&[&of_first])]));
    t.net.publish_as(&of_first, t.doc, 1, b"w-weaker");
    let change = t.asked().await;
    t.me.service
        .decline_peer_kdf(t.v.clone(), change.owner, change.hash)
        .await
        .expect("declined");

    list(common::others([second.listing(&[&of_second])]));
    t.net.publish_as(&of_second, t.doc, 1, b"w-the same");
    assert_eq!(t.asked().await.owner, of_second.id());

    list(common::others([first.listing(&[&of_first])]));
    t.net.publish_as(&of_first, t.doc, 2, b"w-weaker again");
    let refused = SyncProblem::PeerCopyRefused {
        owner: of_first.id(),
        kind: RefusalKind::KdfDeclined,
    };
    let ingested = t.engine.ingest_count();
    until("the first's to be read again", || {
        t.engine.ingest_count() > ingested
    })
    .await;
    // The refusal from before it was off the list still shows, so it says
    // nothing yet: what the round reading this copy did does.
    tokio::time::sleep(SETTLE).await;
    let status = t.me.status(&t.v);
    assert!(status.problems.contains(&refused));
    assert_eq!(status.kdf_changes, []);
}

/// Settings declined from one of another account's devices aren't asked
/// about again from another of them.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_accounts_declined_settings_are_not_asked_about_from_its_next_device() {
    let t = two().await;
    t.engine.script(kdf_by_strength);
    let them = Account::new();
    let (first, next) = (them.device(), them.device());
    let listed = || common::others([them.listing(&[&first, &next])]);
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), listed());
    t.net.publish_as(&first, t.doc, 1, b"w-weaker");
    let change = t.asked().await;
    t.me.service
        .decline_peer_kdf(t.v.clone(), change.owner, change.hash)
        .await
        .expect("declined");
    t.net.publish_as(&next, t.doc, 1, b"w-weaker still");
    let refused = SyncProblem::PeerCopyRefused {
        owner: next.id(),
        kind: RefusalKind::KdfDeclined,
    };
    until("the next device's to be refused", || {
        t.me.status(&t.v).problems.contains(&refused)
    })
    .await;
    assert_eq!(t.me.status(&t.v).kdf_changes, []);

    // One of the account's own devices is still asked about.
    t.net.publish_as(&t.other, t.doc, 1, b"w-weaker too");
    assert_eq!(t.asked().await.owner, t.other.id());
}

/// After three different settings declined from one account, whichever of its
/// devices asked, it isn't asked about again, across a relaunch too, until the
/// user asks to be. Another account is asked about as before.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_declined_often_enough_asks_no_more_until_the_user_says_so() {
    let t = two().await;
    let settings_by_first_byte = |copy: &[u8]| {
        let mut change = kdf_by_strength(b"weaker");
        if let Err(IngestError::KdfChange(peer)) = &mut change {
            peer.cost = KdfCostId([copy[0]; 32]);
        }
        change
    };
    t.engine.script(settings_by_first_byte);
    let (them, others) = (Account::new(), Account::new());
    let theirs = [them.device(), them.device()];
    let another = others.device();
    let listed = || {
        common::others([
            them.listing(&[&theirs[0], &theirs[1]]),
            others.listing(&[&another]),
        ])
    };
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), listed());
    for (sequence, copy) in (1..).zip([b"1", b"2", b"3"]) {
        // One of its devices, then the other.
        let device = &theirs[copy[0] as usize % 2];
        t.net.publish_as(device, t.doc, sequence, copy);
        let change = t.asked().await;
        t.me.service
            .decline_peer_kdf(t.v.clone(), change.owner, change.hash)
            .await
            .expect("declined");
    }

    t.me.service.shutdown().await;
    // Reading again what was declined takes merges from the account's
    // budget too, so asking again can wait for one to come back.
    let again = t.me.relaunch_tuned(keys_sync::Tunables {
        derive_refill: Duration::from_secs(1),
        ..common::tunables()
    });
    again
        .service
        .set_roster(t.account.roster(&[&t.mine, &t.other]));
    again
        .service
        .set_desired(vec![wanted(&t.v, Some(t.doc))])
        .await
        .expect("desired");
    again
        .service
        .set_other_accounts_for_testing(t.v.clone(), listed());
    let engine = FakeEngine::new(&t.v, &again.files);
    engine.script(settings_by_first_byte);
    again.attach(&t.v, &engine).await;
    t.net
        .publish_as(&theirs[0], t.doc, 9, b"4 never seen before");
    let refused = SyncProblem::PeerCopyRefused {
        owner: theirs[0].id(),
        kind: RefusalKind::KdfDeclined,
    };
    until("the fourth to be refused unasked", || {
        again.status(&t.v).problems.contains(&refused)
    })
    .await;
    assert_eq!(again.status(&t.v).kdf_changes, []);
    t.net
        .publish_as(&another, t.doc, 1, b"4 from another account");
    until("the other account's to be asked about", || {
        let changes = again.status(&t.v).kdf_changes;
        changes.iter().map(|c| c.owner).eq([another.id()])
    })
    .await;

    again
        .service
        .ask_about_peer_kdf_again(t.v.clone(), theirs[0].id())
        .await
        .expect("asked again");
    until("the account to be asked about again", || {
        let status = again.status(&t.v);
        // One of its devices asks at a time, whichever is read first.
        let asked = (status.kdf_changes.iter()).any(|c| c.owner != another.id());
        asked && !status.problems.contains(&refused)
    })
    .await;
}

/// Asking about an account again with none named is answered so: waiting for
/// a read of the fleet document wouldn't help.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asking_again_with_no_account_named_says_so() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, theirs) = (account.device(), Account::new().device());
    let me = Peer::start(&net, &mine);
    let v = vault("v");
    me.files.set(&v, b"one");
    me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    me.service.create_doc(v.clone()).await.expect("create");
    let asked = me.service.ask_about_peer_kdf_again(v, theirs.id()).await;
    assert_eq!(asked, Err(VerbError::NoAccount));
}
