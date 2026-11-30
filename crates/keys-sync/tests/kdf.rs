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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adopting_merges_the_copy_shown_and_lets_it_go() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 1, b"a-theirs");
    let change = t.asked().await;
    assert_eq!(change.hash, ContentHash::of(b"a-theirs"));
    assert_eq!(t.temp_files().len(), 1, "the copy waits, kept");

    let adopted =
        t.me.service
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
            .await;
    assert_eq!(adopted, Ok(IngestOutcome::Merged));
    assert_eq!(
        *t.engine.adopted.lock().unwrap(),
        vec![(
            t.other.id(),
            b"a-theirs".to_vec(),
            KdfCostId([0xaa; 32]),
            vault_file()
        )]
    );
    assert_eq!(t.me.status(&t.v).kdf_changes, Vec::<PeerKdfChange>::new());
    until("the kept copy to go", || t.temp_files().is_empty()).await;

    // Answered: there is nothing left to adopt, and the copy isn't asked
    // about or merged again.
    let again =
        t.me.service
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
        t.me.service
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file()),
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
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
            )
            .await;
    assert_eq!(other_hash, Err(VerbError::NoSuchKdfChange));
    let other_device =
        t.me.service
            .adopt_peer_kdf(t.v.clone(), t.mine.id(), change.hash, vault_file())
            .await;
    assert_eq!(other_device, Err(VerbError::NoSuchKdfChange));

    // The kept copy changed under the core: it isn't the one shown.
    let kept = t.temp_files();
    assert_eq!(kept.len(), 1, "one kept copy");
    std::fs::write(&kept[0], b"a-swapped").expect("swap");
    let swapped =
        t.me.service
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
            .adopt_peer_kdf(t.v.clone(), first.owner, first.hash, vault_file())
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
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
            .adopt_peer_kdf(t.v.clone(), change.owner, change.hash, vault_file())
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
