//! The `save-owed` and `lock` verbs: `Engine::save_owed` and
//! `Engine::save_owed_and_close`, with what a scenario needs to put in their
//! way.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use clap::Args;
use keys_ffi::{Engine, EngineError, SaveOwedError, SaveOwedOutcome, SavedState};

use crate::{Session, adapters, create_entry_in, kdf};

/// The gap between two `--edit-during` edits: short against a key
/// derivation, so several land in each save.
const EDIT_GAP: Duration = Duration::from_millis(20);
/// The gap between two `--file-keeps-changing` changes: shorter than any
/// merge or save, so each of them finds the file changed again.
const CHANGE_GAP: Duration = Duration::from_millis(1);
/// The entry a vault unlocked again part-way through a lock creates.
const AGAIN_TITLE: &str = "Unlocked again";

#[derive(Args)]
pub(crate) struct SaveOwedArgs {
    /// Path to the .kdbx vault.
    vault: PathBuf,
    /// First create an entry with this title, unsaved. Repeatable.
    #[arg(long = "edit")]
    edits: Vec<String>,
    /// While the call runs, create this many entries ("During 1", …) from
    /// another thread. Each that was accepted is printed with its title.
    /// The call is repeated for as long as it answers that the vault kept
    /// changing.
    #[arg(long, default_value_t = 0)]
    edit_during: usize,
    /// Rename this file over the vault at the `--land-at`-th session key
    /// request the call makes: another writer, part-way through.
    #[arg(long)]
    land_file: Option<PathBuf>,
    /// Which session key request `--land-file` waits for, 1 being the first.
    #[arg(long, default_value = "1")]
    land_at: NonZeroUsize,
    /// Die, as if killed, at the call's session key request of this number, 1
    /// being the first. A number past the last lets the call finish.
    #[arg(long, conflicts_with = "land_file")]
    die_at: Option<NonZeroUsize>,
    /// Move the vault file here once the vault is open, before the call.
    #[arg(long)]
    move_file_to: Option<PathBuf>,
    /// The directory for the save's temporary file.
    #[arg(long)]
    temp_dir: Option<PathBuf>,
    /// Give the vault file a new date over and over while the call runs, as
    /// a writer that never stops would.
    #[arg(long, conflicts_with_all = ["edit_during", "land_file", "die_at"])]
    file_keeps_changing: bool,
    /// (`lock` only.) Close whatever the answer, as a client that keeps its
    /// mirror does: ask once more if the vault kept changing, and close the
    /// engine on a refusal, leaving what's owed to the mirror.
    #[arg(long, conflicts_with = "edit_during")]
    then_close: bool,
    /// (`lock` only.) At the call's session key request of this number, 1
    /// being the first, unlock the vault again over the same mirror and
    /// create an entry ("Unlocked again"), before the call goes on. It's
    /// locked in its turn after this call. A number past the last does
    /// nothing.
    #[arg(long, conflicts_with_all = ["land_file", "die_at"])]
    unlock_again_at: Option<NonZeroUsize>,
}

impl SaveOwedArgs {
    pub(crate) fn vault(&self) -> &Path {
        &self.vault
    }
}

/// Run the call and print what it did: `outcome=<…> held=<n>`, or
/// `refused=<case> dirty=<bool>` and a failing exit. The session isn't
/// flushed afterwards, so what a refusal leaves owed is still owed.
pub(crate) async fn run(session: Session, args: SaveOwedArgs, close: bool) -> Result<()> {
    anyhow::ensure!(
        close || !(args.then_close || args.unlock_again_at.is_some()),
        "--then-close and --unlock-again-at are for `lock`"
    );
    for title in args.edits {
        create_entry_in(
            &session.engine,
            title,
            String::new(),
            String::new(),
            None,
            None,
        )?;
    }
    if let Some(to) = args.move_file_to {
        std::fs::rename(&args.vault, to).context("move the vault file away")?;
    }
    if let Some(landing) = args.land_file {
        let vault = args.vault.clone();
        adapters::on_key_request(args.land_at, move || {
            std::fs::rename(landing, vault).expect("rename the landing file over the vault");
        });
    }
    if let Some(nth) = args.die_at {
        // No destructor runs, so nothing is flushed or closed on the way out.
        adapters::on_key_request(nth, || std::process::abort());
    }
    let unlocked_again = args
        .unlock_again_at
        .map(|nth| unlock_again_at(nth, &session));
    let call_done = Arc::new(AtomicBool::new(false));
    let changer = args.file_keeps_changing.then(|| {
        let vault = args.vault.clone();
        let done = Arc::clone(&call_done);
        std::thread::spawn(move || change_until(&vault, &done))
    });
    let editor = (args.edit_during > 0).then(|| {
        let engine = Arc::clone(&session.engine);
        let count = args.edit_during;
        std::thread::spawn(move || edit_until_closed(&engine, count))
    });

    let temp_dir = args.temp_dir.map(|d| d.to_string_lossy().into_owned());
    let result = if args.then_close {
        settle(&session, temp_dir, close).await
    } else {
        loop {
            let result = call(&session, temp_dir.clone(), close).await;
            if editor.is_none() || !matches!(result, Err(SaveOwedError::KeptChanging)) {
                break result;
            }
            eprintln!("note: the vault kept changing; asking again");
        }
    };
    call_done.store(true, Ordering::SeqCst);
    if let Some(changer) = changer {
        changer.join().expect("the changing thread")?;
    }
    if let Some(editor) = editor {
        for title in editor.join().expect("the editing thread") {
            println!("accepted: {title}");
        }
    }
    report(&session, result, close, args.then_close)?;
    if let Some(unlocked_again) = unlocked_again
        && let Some(again) = unlocked_again.take()?
    {
        println!("unlocked again");
        let result = settle(&again, None, true).await;
        report(&again, result, true, false)?;
    }
    Ok(())
}

/// Print what the call answered. A refusal is an error, unless `then_close`:
/// then the engine is closed over it.
fn report(
    session: &Session,
    result: Result<SavedState, SaveOwedError>,
    close: bool,
    then_close: bool,
) -> Result<()> {
    match result {
        Ok(SavedState {
            outcome,
            held_conflicts,
            entries_held_in_part,
        }) => {
            println!(
                "outcome={} held={}",
                outcome_name(outcome),
                held_conflicts.len()
            );
            if !entries_held_in_part.is_empty() {
                println!("held-in-part={}", entries_held_in_part.len());
            }
            if close {
                anyhow::ensure!(
                    matches!(
                        session.engine.persistence_state(),
                        Err(EngineError::NotFound { .. })
                    ),
                    "the engine is still open after a lock that succeeded"
                );
            }
            Ok(())
        }
        Err(e) => {
            let state = session
                .engine
                .persistence_state()
                .map_err(|e| anyhow::anyhow!("the engine isn't open after a refusal: {e:?}"))?;
            println!("refused={} dirty={}", case_name(&e), state.is_dirty);
            if !then_close {
                return Err(e.into());
            }
            session
                .engine
                .close()
                .map_err(|e| anyhow::anyhow!("close: {e:?}"))?;
            println!("closed");
            Ok(())
        }
    }
}

pub(crate) fn outcome_name(outcome: SaveOwedOutcome) -> &'static str {
    match outcome {
        SaveOwedOutcome::NothingOwed => "nothing-owed",
        SaveOwedOutcome::Saved => "saved",
        SaveOwedOutcome::Merged { wrote: true } => "merged-and-saved",
        SaveOwedOutcome::Merged { wrote: false } => "merged",
    }
}

/// The variant's name alone: what a scenario matches on.
pub(crate) fn case_name(refusal: &SaveOwedError) -> String {
    let debug = format!("{refusal:?}");
    let name = debug.split([' ', '{']).next().unwrap_or(&debug);
    name.to_owned()
}

/// Save what `session` owes, and `close` it, asking once more if the vault
/// kept changing. After a refusal the engine is still open: a client locking
/// then closes it, and the mirror keeps what's owed.
pub(crate) async fn settle(
    session: &Session,
    temp_dir: Option<String>,
    close: bool,
) -> Result<SavedState, SaveOwedError> {
    match call(session, temp_dir.clone(), close).await {
        Err(SaveOwedError::KeptChanging) => {
            eprintln!("note: the vault kept changing; asking once more");
            call(session, temp_dir, close).await
        }
        answered => answered,
    }
}

async fn call(
    session: &Session,
    temp_dir: Option<String>,
    close: bool,
) -> Result<SavedState, SaveOwedError> {
    let path = session.vault_path.to_string_lossy().into_owned();
    let password = session.password.clone();
    let keyfile = session.keyfile.clone();
    let engine = &session.engine;
    if close {
        engine
            .save_owed_and_close(path, password, keyfile, temp_dir, kdf::approved())
            .await
    } else {
        engine
            .save_owed(path, password, keyfile, temp_dir, kdf::approved())
            .await
    }
}

/// Create up to `count` entries, stopping once the engine is closed. Returns
/// the titles it accepted.
fn edit_until_closed(engine: &Engine, count: usize) -> Vec<String> {
    let mut accepted = Vec::new();
    for n in 1..=count {
        let title = format!("During {n}");
        if create_entry_in(
            engine,
            title.clone(),
            String::new(),
            String::new(),
            None,
            None,
        )
        .is_err()
        {
            break;
        }
        accepted.push(title);
        std::thread::sleep(EDIT_GAP);
    }
    accepted
}

/// Give `vault` a date it hasn't had, over and over, until `done`.
fn change_until(vault: &Path, done: &AtomicBool) -> Result<()> {
    let mut date = SystemTime::now();
    while !done.load(Ordering::SeqCst) {
        date += Duration::from_secs(1);
        std::fs::File::options()
            .write(true)
            .open(vault)
            .and_then(|file| file.set_modified(date))
            .context("give the vault file another date")?;
        std::thread::sleep(CHANGE_GAP);
    }
    Ok(())
}

/// What `--unlock-again-at` leaves behind.
struct UnlockedAgain(mpsc::Receiver<Result<Session>>);

impl UnlockedAgain {
    /// The vault unlocked again; none if the lock never reached the request
    /// that sets it off.
    fn take(self) -> Result<Option<Session>> {
        if adapters::disarm() {
            return Ok(None);
        }
        self.0.recv().context("the unlocking thread")?.map(Some)
    }
}

/// At the `nth` session key request, unlock `session`'s vault again as the
/// app would and edit it, holding the request until that's done: left to
/// race, a slow machine would finish the lock first and test nothing. The
/// engine asks for the key before it opens a transaction, never inside one,
/// so the second engine can write meanwhile.
fn unlock_again_at(nth: NonZeroUsize, session: &Session) -> UnlockedAgain {
    let (vault, password, keyfile) = (
        session.vault_path.clone(),
        session.password.clone(),
        session.keyfile.clone(),
    );
    let (send, receive) = mpsc::channel();
    adapters::on_key_request(nth, move || {
        // A thread of its own, as the request can come from inside a runtime.
        let again = std::thread::spawn(move || unlock_and_edit(&vault, &password, keyfile))
            .join()
            .expect("the unlocking thread");
        let _ = send.send(again);
    });
    UnlockedAgain(receive)
}

fn unlock_and_edit(vault: &Path, password: &str, keyfile: Option<Vec<u8>>) -> Result<Session> {
    // The open-time sync runs even where the scenario has the first engine
    // skip its own.
    let session = tokio::runtime::Runtime::new()?
        .block_on(async {
            let session = Session::open_mirror(vault, password, None, None, keyfile).await?;
            session.sync_on_open().await?;
            anyhow::Ok(session)
        })
        .context("unlock the vault again")?;
    create_entry_in(
        &session.engine,
        AGAIN_TITLE.to_owned(),
        String::new(),
        String::new(),
        None,
        None,
    )?;
    Ok(session)
}
