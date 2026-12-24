//! The `save-owed` and `lock` verbs: `Engine::save_owed` and
//! `Engine::save_owed_and_close`, with what a scenario needs to put in their
//! way.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;
use keys_ffi::{Engine, EngineError, SaveOwedError, SaveOwedOutcome, SavedState};

use crate::{Session, adapters, create_entry_in, kdf};

/// The gap between two `--edit-during` edits: short against a key
/// derivation, so several land in each save.
const EDIT_GAP: Duration = Duration::from_millis(20);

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
    for title in args.edits {
        create_entry_in(&session.engine, title, String::new(), String::new(), None)?;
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
    let editor = (args.edit_during > 0).then(|| {
        let engine = Arc::clone(&session.engine);
        let count = args.edit_during;
        std::thread::spawn(move || edit_until_closed(&engine, count))
    });

    let temp_dir = args.temp_dir.map(|d| d.to_string_lossy().into_owned());
    let result = loop {
        let result = call(&session, temp_dir.clone(), close).await;
        if editor.is_none() || !matches!(result, Err(SaveOwedError::KeptChanging)) {
            break result;
        }
        eprintln!("note: the vault kept changing; asking again");
    };
    if let Some(editor) = editor {
        for title in editor.join().expect("the editing thread") {
            println!("accepted: {title}");
        }
    }

    match result {
        Ok(SavedState {
            outcome,
            held_conflicts,
            unmerged_entries,
            old_versions_missing,
        }) => {
            let outcome = match outcome {
                SaveOwedOutcome::NothingOwed => "nothing-owed",
                SaveOwedOutcome::Saved => "saved",
                SaveOwedOutcome::Merged { wrote: true } => "merged-and-saved",
                SaveOwedOutcome::Merged { wrote: false } => "merged",
            };
            println!("outcome={outcome} held={}", held_conflicts.len());
            if !unmerged_entries.is_empty() {
                println!("unmerged={}", unmerged_entries.len());
            }
            if !old_versions_missing.is_empty() {
                println!("old-versions-missing={}", old_versions_missing.len());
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
            // The variant's name alone: what a scenario matches on.
            let debug = format!("{e:?}");
            let case = debug.split([' ', '{']).next().unwrap_or(&debug);
            let state = session
                .engine
                .persistence_state()
                .map_err(|e| anyhow::anyhow!("the engine isn't open after a refusal: {e:?}"))?;
            println!("refused={case} dirty={}", state.is_dirty);
            Err(e.into())
        }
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
        if create_entry_in(engine, title.clone(), String::new(), String::new(), None).is_err() {
            break;
        }
        accepted.push(title);
        std::thread::sleep(EDIT_GAP);
    }
    accepted
}
